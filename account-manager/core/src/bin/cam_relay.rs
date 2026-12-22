//! `cam-relay`: standalone headless relay for the MARS Workbench core.
//!
//! The listener, translation, routing and FR-9 behavior are exactly the
//! library relay's. This binary only resolves configuration from flags and
//! environment variables (flags win), enforces the exposure policy, and owns
//! process lifecycle. It never reads `CredentialStore` or any managed vendor
//! account home, and the relay's own bearer token is read from an environment
//! variable so it never appears on a command line. In routed mode, upstream
//! credentials come exclusively from `CODING_AGENT_MANAGER_RELAY_TARGET_*`
//! environment groups (only an explicit allowlist of non-credential inbound
//! headers is forwarded). In legacy `--mode fixed`, upstream credentials come from
//! `CODING_AGENT_MANAGER_RELAY_UPSTREAM_*` when configured; when upstream auth
//! is unset and inbound and upstream dialects match, the library relay retains
//! its same-dialect inbound auth header passthrough (if relay bearer auth is
//! enabled, `Authorization` is stripped while `x-api-key` and `x-goog-api-key`
//! still pass through; if relay bearer auth is unset, `Authorization` also
//! passes through).

use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::net::IpAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use coding_agent_manager_lib::model::{ReasoningBudgetConfig, RelaySettings};
use coding_agent_manager_lib::paths;
use coding_agent_manager_lib::quota_cache::global_observed_quota_cache;
use coding_agent_manager_lib::relay::{
    load_relay_settings, load_route_rules, require_relay_settings, require_route_rules,
    routed_targets_from_environment, AdapterQuotaSource, CoreTranslator, RelayConfig, RelayServer,
    RelayTarget, WireFormat, RELAY_SETTINGS_FILE, ROUTE_RULES_FILE,
};

const ENV_BIND: &str = "CODING_AGENT_MANAGER_RELAY_BIND";
const ENV_PORT: &str = "CODING_AGENT_MANAGER_RELAY_PORT";
const ENV_ALLOW_NON_LOOPBACK: &str = "CODING_AGENT_MANAGER_RELAY_ALLOW_NON_LOOPBACK";
const ENV_ROUTE_RULES: &str = "CODING_AGENT_MANAGER_RELAY_ROUTE_RULES";
const ENV_SETTINGS: &str = "CODING_AGENT_MANAGER_RELAY_SETTINGS";
const DEFAULT_AUTH_TOKEN_ENV: &str = "CODING_AGENT_MANAGER_RELAY_AUTH_TOKEN";

const HELP: &str = "\
cam-relay - headless MARS Workbench relay

USAGE:
    cam-relay [OPTIONS]

OPTIONS:
    --bind <ip>                 Listen address (env CODING_AGENT_MANAGER_RELAY_BIND, default 127.0.0.1)
    --port <u16>                Listen port (env CODING_AGENT_MANAGER_RELAY_PORT, default 8787)
    --allow-non-loopback        Explicit opt-in for a non-loopback bind
                                (env CODING_AGENT_MANAGER_RELAY_ALLOW_NON_LOOPBACK=1|true).
                                Also requires a non-empty RFC 6750 bearer auth token.
                                The listener serves plain HTTP: terminate TLS in front of it
                                and keep the backend on a trusted interface or network.
    --auth-token-env <VAR>      Name of the environment variable holding the relay bearer token
                                (default CODING_AGENT_MANAGER_RELAY_AUTH_TOKEN). The token is
                                never accepted on the command line.
    --mode <routed|fixed>       Request mode (CLI flag only, default routed).
                                --mode fixed uses only CODING_AGENT_MANAGER_RELAY_UPSTREAM_*;
                                routed uses only route rules and
                                CODING_AGENT_MANAGER_RELAY_TARGET_*.
                                There is never an implicit fallback between them.
    --route-rules <path>        route-rules.json (env CODING_AGENT_MANAGER_RELAY_ROUTE_RULES).
                                Default: the data-directory file; a missing default means no
                                rules, a missing explicit path is an error. Standalone cam-relay
                                starts with an empty in-memory quota cache populated only from
                                forwarded upstream response headers, so every provider with a
                                maxUtilization rule must have a reachable, forwardable ungated
                                route (and the gated rule itself must be forwardable and not
                                permanently shadowed by an earlier ungated rule or an earlier
                                same-provider, same-target-model gated rule with >= ceiling).
    --relay-settings <path>     relay-settings.json (env CODING_AGENT_MANAGER_RELAY_SETTINGS),
                                same missing-file rules.
    --check-config              Validate everything without binding a socket, then exit
    --help                      Print this help
    --version                   Print the version
";

enum Outcome {
    Exit(ExitCode),
    Run(Settings),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Routed,
    Fixed,
}

impl Mode {
    fn label(self) -> &'static str {
        match self {
            Self::Routed => "routed",
            Self::Fixed => "fixed",
        }
    }
}

struct Settings {
    config: RelayConfig,
    mode: Mode,
    explicit_rules: Option<PathBuf>,
    explicit_settings: Option<PathBuf>,
    check_only: bool,
}

#[derive(Default)]
struct Flags {
    bind: Option<String>,
    port: Option<String>,
    allow_non_loopback: bool,
    auth_token_env: Option<String>,
    mode: Option<String>,
    route_rules: Option<String>,
    relay_settings: Option<String>,
    check_config: bool,
    help: bool,
    version: bool,
}

/// A secret-free, static-or-derived failure message.
struct CliError {
    usage: bool,
    message: String,
}

fn fail(message: impl Into<String>) -> CliError {
    CliError {
        usage: false,
        message: message.into(),
    }
}

fn usage(message: impl Into<String>) -> CliError {
    CliError {
        usage: true,
        message: message.into(),
    }
}

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    match prepare(args) {
        Ok(Outcome::Exit(code)) => code,
        Ok(Outcome::Run(settings)) => run(settings),
        Err(error) => {
            eprintln!("cam-relay: {}", error.message);
            if error.usage {
                eprintln!("Try `cam-relay --help`.");
                ExitCode::from(2)
            } else {
                ExitCode::from(1)
            }
        }
    }
}

fn recognized_flag(name: &str) -> Option<&'static str> {
    match name {
        "--bind" => Some("--bind"),
        "--port" => Some("--port"),
        "--allow-non-loopback" => Some("--allow-non-loopback"),
        "--auth-token-env" => Some("--auth-token-env"),
        "--mode" => Some("--mode"),
        "--route-rules" => Some("--route-rules"),
        "--relay-settings" => Some("--relay-settings"),
        "--check-config" => Some("--check-config"),
        "--help" | "-h" => Some("--help"),
        "--version" | "-V" => Some("--version"),
        _ => None,
    }
}

fn parse_flags(args: Vec<OsString>) -> Result<Flags, CliError> {
    let mut flags = Flags::default();
    let mut seen: HashSet<&'static str> = HashSet::new();
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        let arg = arg
            .into_string()
            .map_err(|_| usage("arguments must be valid UTF-8"))?;
        let (name, inline) = match arg.split_once('=') {
            Some((name, value)) if name.starts_with("--") => {
                (name.to_owned(), Some(value.to_owned()))
            }
            _ => (arg, None),
        };
        let canonical = recognized_flag(&name).ok_or_else(|| usage("unknown argument"))?;
        if !seen.insert(canonical) {
            return Err(usage(format!("duplicate flag {canonical}")));
        }
        let takes_value = !matches!(
            canonical,
            "--allow-non-loopback" | "--check-config" | "--help" | "--version"
        );
        if !takes_value {
            if inline.is_some() {
                return Err(usage(format!("{canonical} does not take a value")));
            }
            match canonical {
                "--allow-non-loopback" => flags.allow_non_loopback = true,
                "--check-config" => flags.check_config = true,
                "--help" => flags.help = true,
                _ => flags.version = true,
            }
            continue;
        }
        let value = match inline {
            Some(value) => value,
            None => {
                let next = iter
                    .next()
                    .ok_or_else(|| usage(format!("{canonical} requires a value")))?
                    .into_string()
                    .map_err(|_| usage("arguments must be valid UTF-8"))?;
                let maybe_flag = next.split_once('=').map_or(next.as_str(), |(n, _)| n);
                if recognized_flag(maybe_flag).is_some() {
                    return Err(usage(format!("{canonical} requires a value")));
                }
                next
            }
        };
        let slot = match canonical {
            "--bind" => &mut flags.bind,
            "--port" => &mut flags.port,
            "--auth-token-env" => &mut flags.auth_token_env,
            "--mode" => &mut flags.mode,
            "--route-rules" => &mut flags.route_rules,
            _ => &mut flags.relay_settings,
        };
        *slot = Some(value);
    }
    Ok(flags)
}

/// Read an optional environment variable; non-Unicode is an error and an
/// empty value counts as unset.
fn env_value(name: &str) -> Result<Option<String>, CliError> {
    match std::env::var(name) {
        Ok(value) if value.is_empty() => Ok(None),
        Ok(value) => Ok(Some(value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(fail(format!(
            "environment variable {name} is not valid UTF-8"
        ))),
    }
}

fn env_flag(name: &str) -> Result<bool, CliError> {
    match env_value(name)?.as_deref() {
        None => Ok(false),
        Some("1" | "true") => Ok(true),
        Some("0" | "false") => Ok(false),
        Some(_) => Err(fail(format!("{name} must be one of 1, true, 0, false"))),
    }
}

fn valid_env_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn prepare(args: Vec<OsString>) -> Result<Outcome, CliError> {
    let flags = parse_flags(args)?;
    if flags.help {
        print!("{HELP}");
        return Ok(Outcome::Exit(ExitCode::SUCCESS));
    }
    if flags.version {
        println!("cam-relay {}", env!("CARGO_PKG_VERSION"));
        return Ok(Outcome::Exit(ExitCode::SUCCESS));
    }

    let bind = match flags.bind {
        Some(value) => value,
        None => env_value(ENV_BIND)?.unwrap_or_else(|| "127.0.0.1".to_owned()),
    };
    let address: IpAddr = bind
        .parse()
        .map_err(|_| fail("the bind address must be an IP address"))?;
    let port = match flags.port {
        Some(value) => value,
        None => env_value(ENV_PORT)?.unwrap_or_else(|| "8787".to_owned()),
    };
    let port: u16 = port
        .parse()
        .map_err(|_| fail("the port must be an integer from 0 to 65535"))?;

    let allow_non_loopback = flags.allow_non_loopback || env_flag(ENV_ALLOW_NON_LOOPBACK)?;
    if !address.is_loopback() && !allow_non_loopback {
        return Err(fail(
            "a non-loopback bind requires explicit --allow-non-loopback (or \
             CODING_AGENT_MANAGER_RELAY_ALLOW_NON_LOOPBACK=1)",
        ));
    }

    let auth_token = read_auth_token(flags.auth_token_env)?;
    if !address.is_loopback() && auth_token.is_none() {
        return Err(fail("a non-loopback bind requires a non-empty auth token"));
    }
    let config = RelayConfig {
        bind_address: address.to_string(),
        port,
        auth_token,
    };
    config.validate().map_err(|error| fail(error.to_string()))?;

    let mode = match flags.mode.as_deref() {
        None | Some("routed") => Mode::Routed,
        Some("fixed") => Mode::Fixed,
        Some(_) => return Err(fail("the mode must be `routed` or `fixed`")),
    };

    let (explicit_rules, explicit_settings) = match mode {
        Mode::Fixed => {
            if flags.route_rules.is_some() || flags.relay_settings.is_some() {
                return Err(fail(
                    "route rules and relay settings apply only to routed mode",
                ));
            }
            (None, None)
        }
        Mode::Routed => {
            let explicit_rules = match flags.route_rules {
                Some(value) => Some(value),
                None => env_value(ENV_ROUTE_RULES)?,
            }
            .map(PathBuf::from);
            let explicit_settings = match flags.relay_settings {
                Some(value) => Some(value),
                None => env_value(ENV_SETTINGS)?,
            }
            .map(PathBuf::from);
            (explicit_rules, explicit_settings)
        }
    };

    Ok(Outcome::Run(Settings {
        config,
        mode,
        explicit_rules,
        explicit_settings,
        check_only: flags.check_config,
    }))
}

/// Resolve the relay's own bearer token from the named environment variable.
/// The default variable may be unset; an explicitly named one must exist.
/// Error messages stay static so a mistyped secret can never be echoed.
fn read_auth_token(custom_name: Option<String>) -> Result<Option<String>, CliError> {
    let explicit = custom_name.is_some();
    let name = custom_name.unwrap_or_else(|| DEFAULT_AUTH_TOKEN_ENV.to_owned());
    if !valid_env_name(&name) {
        return Err(usage("--auth-token-env must be a valid variable name"));
    }
    match std::env::var(&name) {
        Ok(token) if token.trim().is_empty() => Err(fail(
            "the configured auth token environment variable is set but empty",
        )),
        Ok(token) => Ok(Some(token)),
        Err(std::env::VarError::NotPresent) if explicit => Err(fail(
            "the configured auth token environment variable is not set",
        )),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(fail(
            "the configured auth token environment variable is not valid UTF-8",
        )),
    }
}

enum Plan {
    Routed {
        rules: Vec<coding_agent_manager_lib::model::RouteRule>,
        settings: RelaySettings,
        targets: Vec<coding_agent_manager_lib::relay::RoutedRelayTarget>,
    },
    Fixed(Box<RelayTarget>),
}

fn build_plan(settings: &Settings) -> Result<Plan, CliError> {
    let bind_address: IpAddr = settings
        .config
        .bind_address
        .parse()
        .map_err(|_| fail("the bind address must be an IP address"))?;
    match settings.mode {
        Mode::Fixed => match RelayTarget::from_environment().map_err(|e| fail(e.to_string()))? {
            Some(target) => {
                if settings.config.port != 0
                    && target.targets_listener(bind_address, settings.config.port)
                {
                    return Err(fail(
                        "relay upstream endpoint cannot target the relay listener itself",
                    ));
                }
                Ok(Plan::Fixed(Box::new(target)))
            }
            None => Err(fail(
                "fixed mode requires CODING_AGENT_MANAGER_RELAY_UPSTREAM_URL",
            )),
        },
        Mode::Routed => {
            let rules = match &settings.explicit_rules {
                Some(path) => require_route_rules(path),
                None => load_route_rules(&default_data_file(ROUTE_RULES_FILE)?),
            }
            .map_err(|e| fail(e.to_string()))?;
            let relay_settings = match &settings.explicit_settings {
                Some(path) => require_relay_settings(path),
                None => load_relay_settings(&default_data_file(RELAY_SETTINGS_FILE)?),
            }
            .map_err(|e| fail(e.to_string()))?;
            if relay_settings.allow_managed_api_key_targets {
                return Err(fail(
                    "headless cam-relay never reads CredentialStore; disable allowManagedApiKeyTargets in relay-settings.json and supply CODING_AGENT_MANAGER_RELAY_TARGET_* variables",
                ));
            }
            let targets =
                routed_targets_from_environment(&rules).map_err(|e| fail(e.to_string()))?;
            if settings.config.port != 0
                && targets
                    .iter()
                    .any(|target| target.targets_listener(bind_address, settings.config.port))
            {
                return Err(fail(
                    "relay upstream endpoint cannot target the relay listener itself",
                ));
            }
            let target_dialects: HashMap<&str, WireFormat> = targets
                .iter()
                .map(|target| (target.provider_id(), target.dialect()))
                .collect();
            if rules
                .iter()
                .any(|rule| !target_dialects.contains_key(rule.provider_id.as_str()))
            {
                return Err(fail(
                    "a route rule names a provider with no CODING_AGENT_MANAGER_RELAY_TARGET_* configuration",
                ));
            }
            if rules.iter().any(|rule| {
                rule.max_utilization.is_some()
                    && rule_is_statically_unforwardable(rule, &target_dialects, &relay_settings)
            }) {
                return Err(fail(
                    "a route rule sets maxUtilization on an openai-images-generations target with an effective reasoning budget; image generation rejects reasoning budgets before forwarding",
                ));
            }
            let witness_char = fresh_witness_char(&rules);
            let reachable_ungated_providers = reachable_ungated_seed_providers(
                &rules,
                &target_dialects,
                &relay_settings,
                witness_char,
            );
            if rules.iter().enumerate().any(|(index, rule)| {
                rule.max_utilization.is_some()
                    && (!rule_is_reachable(
                        &rules,
                        index,
                        &target_dialects,
                        &relay_settings,
                        &reachable_ungated_providers,
                        witness_char,
                    ) || !reachable_ungated_providers.contains(rule.provider_id.as_str()))
            }) {
                return Err(fail(
                    "a route rule sets maxUtilization but is shadowed or its provider lacks a reachable ungated seed route; standalone cam-relay populates quota observations only from forwarded upstream response headers",
                ));
            }
            Ok(Plan::Routed {
                rules,
                settings: relay_settings,
                targets,
            })
        }
    }
}

/// Compute the providers that can reach at least one forwardable ungated route
/// from a cold start (empty quota cache and no active 429 throttles) so they
/// can seed standalone `cam-relay`'s in-memory quota cache from upstream
/// response headers.
///
/// Computes the least fixed point outward from `∅`: a provider becomes
/// reachable (and therefore capable of receiving a 429 throttle that allows
/// fallthrough past its rules to later providers) only once it has a
/// forwardable ungated rule that at least one inbound witness model can reach
/// under the current reachable-provider set. This rejects circular
/// cross-provider shadowing deadlocks where neither provider can send the first
/// upstream request at cold start.
fn reachable_ungated_seed_providers<'a>(
    rules: &'a [coding_agent_manager_lib::model::RouteRule],
    target_dialects: &HashMap<&'a str, WireFormat>,
    relay_settings: &RelaySettings,
    witness_char: char,
) -> HashSet<&'a str> {
    let mut reachable: HashSet<&'a str> = HashSet::new();
    loop {
        let mut grew = false;
        for (index, rule) in rules.iter().enumerate() {
            if rule.max_utilization.is_some()
                || reachable.contains(rule.provider_id.as_str())
                || rule_is_statically_unforwardable(rule, target_dialects, relay_settings)
            {
                continue;
            }
            if rule_is_reachable(
                rules,
                index,
                target_dialects,
                relay_settings,
                &reachable,
                witness_char,
            ) {
                reachable.insert(rule.provider_id.as_str());
                grew = true;
            }
        }
        if !grew {
            return reachable;
        }
    }
}

/// True when translation always rejects `rule` before any upstream request can
/// be sent, regardless of the inbound payload.
///
/// Image generation rejects any effective reasoning budget (per-route or
/// `relay-settings.json` default) unconditionally because image requests have
/// no inbound reasoning field that could override it. Chat, Responses,
/// Messages, and Gemini targets can still forward when an inbound request
/// supplies its own dialect-native reasoning field.
fn rule_is_statically_unforwardable(
    rule: &coding_agent_manager_lib::model::RouteRule,
    target_dialects: &HashMap<&str, WireFormat>,
    relay_settings: &RelaySettings,
) -> bool {
    target_dialects
        .get(rule.provider_id.as_str())
        .is_some_and(|dialect| *dialect == WireFormat::OpenAiImagesGenerations)
        && (rule.reasoning_budget.is_some() || relay_settings.default_reasoning_budget.is_some())
}

/// Finite set of inbound request profiles covering every distinct set of
/// `(target_dialect, effective_reasoning_budget)` rules that a single HTTP
/// request body and inbound endpoint can simultaneously translate to in
/// `relay::translate_request`.
#[derive(Clone, Copy)]
enum RequestProfile {
    /// OpenAI Chat/Responses, Anthropic Messages, or Gemini with
    /// `maxOutputTokens` and no inbound reasoning field.
    ChatPlain,
    /// OpenAI Chat/Responses or Gemini carrying an inbound categorical
    /// reasoning effort (overriding rule/default budgets).
    ChatWithEffort,
    /// Anthropic Messages or Gemini carrying an inbound numeric thinking
    /// budget (`>= 1024`, overriding rule/default budgets).
    ChatWithBudget,
    /// Gemini `generateContent` with one text prompt and no `generationConfig`
    /// (translates to Gemini, OpenAI Chat/Responses, and OpenAI Images, but not
    /// Anthropic Messages which requires `max_tokens`).
    GeminiMinimal,
    /// OpenAI `/v1/images/generations` (translates to OpenAI Images and Gemini
    /// only when no effective reasoning budget applies).
    OpenAiImage,
}

const REQUEST_PROFILES: [RequestProfile; 5] = [
    RequestProfile::ChatPlain,
    RequestProfile::ChatWithEffort,
    RequestProfile::ChatWithBudget,
    RequestProfile::GeminiMinimal,
    RequestProfile::OpenAiImage,
];

impl RequestProfile {
    fn can_forward_rule(
        self,
        rule: &coding_agent_manager_lib::model::RouteRule,
        target_dialects: &HashMap<&str, WireFormat>,
        relay_settings: &RelaySettings,
    ) -> bool {
        let Some(&dialect) = target_dialects.get(rule.provider_id.as_str()) else {
            return false;
        };
        let effective_budget = rule
            .reasoning_budget
            .as_ref()
            .or(relay_settings.default_reasoning_budget.as_ref());
        match self {
            Self::ChatPlain => match dialect {
                WireFormat::OpenAiChatCompletions | WireFormat::OpenAiResponses => matches!(
                    effective_budget,
                    None | Some(ReasoningBudgetConfig::Effort { .. })
                ),
                WireFormat::AnthropicMessages => match effective_budget {
                    None => true,
                    Some(ReasoningBudgetConfig::BudgetTokens { budget_tokens }) => {
                        *budget_tokens >= 1024
                    }
                    Some(ReasoningBudgetConfig::Effort { .. }) => false,
                },
                WireFormat::GeminiGenerateContent => true,
                WireFormat::OpenAiImagesGenerations => false,
            },
            Self::ChatWithEffort => matches!(
                dialect,
                WireFormat::OpenAiChatCompletions
                    | WireFormat::OpenAiResponses
                    | WireFormat::GeminiGenerateContent
            ),
            Self::ChatWithBudget => matches!(
                dialect,
                WireFormat::AnthropicMessages | WireFormat::GeminiGenerateContent
            ),
            Self::GeminiMinimal => match dialect {
                WireFormat::OpenAiImagesGenerations => effective_budget.is_none(),
                WireFormat::OpenAiChatCompletions | WireFormat::OpenAiResponses => matches!(
                    effective_budget,
                    None | Some(ReasoningBudgetConfig::Effort { .. })
                ),
                WireFormat::GeminiGenerateContent => true,
                WireFormat::AnthropicMessages => false,
            },
            Self::OpenAiImage => {
                matches!(
                    dialect,
                    WireFormat::OpenAiImagesGenerations | WireFormat::GeminiGenerateContent
                ) && effective_budget.is_none()
            }
        }
    }
}

/// True when at least one concrete `(inbound_profile, witness_model)` request
/// can flow through the full prefix `rules[..index]` and translate into
/// `rules[index]` under `reachable_providers`.
fn rule_is_reachable(
    rules: &[coding_agent_manager_lib::model::RouteRule],
    index: usize,
    target_dialects: &HashMap<&str, WireFormat>,
    relay_settings: &RelaySettings,
    reachable_providers: &HashSet<&str>,
    witness_char: char,
) -> bool {
    let witnesses = witness_models(rules, index, witness_char);
    REQUEST_PROFILES.into_iter().any(|profile| {
        profile.can_forward_rule(&rules[index], target_dialects, relay_settings)
            && witnesses.iter().any(|model| {
                witness_reaches_rule(
                    rules,
                    index,
                    model,
                    profile,
                    target_dialects,
                    relay_settings,
                    reachable_providers,
                )
            })
    })
}

/// Simulate one concrete `(profile, model)` request matching `rules[index]` in
/// order through `rules[..index]`, tracking the minimal antichain of provider
/// sets that must remain simultaneously 429-throttled to reach each step
/// without terminating early:
/// - An earlier matching rule that cannot be skipped by quota on a provider
///   outside `reachable_providers` can never forward or be 429-throttled, so
///   execution always stops there.
/// - If a matching rule's provider is already throttled in the current pass,
///   `select_next` skips it in-memory with zero upstream I/O and zero clock
///   advancement (even if the rule itself is forwardable under `profile`).
/// - If a matching rule cannot translate `profile` (for example, an
///   incompatible target dialect or incompatible reasoning budget) and cannot
///   be skipped by quota, bypassing it requires its provider to already be
///   throttled without advancing the clock.
/// - Executing a matching rule that CAN translate `profile` on a reachable
///   provider not yet throttled in the current pass can receive a slow HTTP 429,
///   allowing all prior cooldowns to expire and collapsing the throttle set to
///   `{prov}`.
fn witness_reaches_rule<'a>(
    rules: &'a [coding_agent_manager_lib::model::RouteRule],
    index: usize,
    model: &str,
    profile: RequestProfile,
    target_dialects: &HashMap<&str, WireFormat>,
    relay_settings: &RelaySettings,
    reachable_providers: &HashSet<&str>,
) -> bool {
    let candidate = &rules[index];
    let mut states: Vec<HashSet<&'a str>> = vec![HashSet::new()];
    for earlier in &rules[..index] {
        if !model_matches(&earlier.match_model, model) {
            continue;
        }
        let prov = earlier.provider_id.as_str();
        let prov_reachable = reachable_providers.contains(prov);
        let unforwardable = !profile.can_forward_rule(earlier, target_dialects, relay_settings);
        let quota_can_skip = match earlier.max_utilization {
            None => false,
            Some(earlier_ceiling) => {
                !(prov == candidate.provider_id
                    && candidate.max_utilization.is_some_and(|candidate_ceiling| {
                        earlier.target_model.trim() == candidate.target_model.trim()
                            && earlier_ceiling >= candidate_ceiling
                    }))
            }
        };

        let mut next_states: Vec<HashSet<&'a str>> = Vec::new();
        let mut can_attempt_upstream = false;
        if quota_can_skip {
            for state in &states {
                if !state.contains(prov) {
                    can_attempt_upstream = true;
                }
                insert_minimal_state(&mut next_states, state.clone());
            }
        } else {
            if !prov_reachable {
                return false;
            }
            for state in &states {
                if state.contains(prov) {
                    insert_minimal_state(&mut next_states, state.clone());
                } else if unforwardable {
                    let mut updated = state.clone();
                    updated.insert(prov);
                    insert_minimal_state(&mut next_states, updated);
                } else {
                    can_attempt_upstream = true;
                }
            }
        }
        if can_attempt_upstream && prov_reachable && !unforwardable {
            let mut singleton = HashSet::new();
            singleton.insert(prov);
            insert_minimal_state(&mut next_states, singleton);
        }
        if next_states.is_empty() {
            return false;
        }
        states = next_states;
    }
    states
        .iter()
        .any(|throttled| !throttled.contains(candidate.provider_id.as_str()))
}

fn insert_minimal_state<'a>(states: &mut Vec<HashSet<&'a str>>, candidate: HashSet<&'a str>) {
    if states.iter().any(|existing| existing.is_subset(&candidate)) {
        return;
    }
    states.retain(|existing| !candidate.is_subset(existing));
    states.push(candidate);
}

/// Pick a non-whitespace Unicode scalar that does not appear in any rule's
/// `match_model`, so appending it to a prefix `p` produces a witness matching
/// `p*` without matching any exact pattern or strictly longer prefix in `rules`.
fn fresh_witness_char(rules: &[coding_agent_manager_lib::model::RouteRule]) -> char {
    let used: HashSet<char> = rules
        .iter()
        .flat_map(|rule| rule.match_model.chars())
        .collect();
    (0x21u32..=0x10_FFFF)
        .filter_map(char::from_u32)
        .filter(|ch| !ch.is_whitespace())
        .find(|candidate| !used.contains(candidate))
        .unwrap_or('\u{10FFFF}')
}

/// Enumerate one representative witness model per pattern-equivalence class
/// contained in `rules[index].match_model`. Every inbound model matching
/// `rules[index]` matches the exact same subset of `rules[..=index]` as at
/// least one returned witness.
fn witness_models(
    rules: &[coding_agent_manager_lib::model::RouteRule],
    index: usize,
    witness_char: char,
) -> Vec<String> {
    let pattern = &rules[index].match_model;
    let Some(prefix) = pattern.strip_suffix('*') else {
        return vec![pattern.clone()];
    };
    let mut witnesses = Vec::new();
    let mut seen = HashSet::new();
    let mut push = |model: String| {
        if seen.insert(model.clone()) {
            witnesses.push(model);
        }
    };
    push(format!("{prefix}{witness_char}"));
    for rule in &rules[..index] {
        if let Some(other_prefix) = rule.match_model.strip_suffix('*') {
            if other_prefix.starts_with(prefix) {
                push(format!("{other_prefix}{witness_char}"));
            }
        } else if rule.match_model.starts_with(prefix) {
            push(rule.match_model.clone());
        }
    }
    witnesses
}

fn model_matches(pattern: &str, inbound_model: &str) -> bool {
    pattern.strip_suffix('*').map_or_else(
        || pattern == inbound_model,
        |prefix| inbound_model.starts_with(prefix),
    )
}

fn default_data_file(name: &str) -> Result<PathBuf, CliError> {
    paths::project_dirs()
        .map(|dirs| dirs.data_dir().join(name))
        .ok_or_else(|| fail("the application data directory could not be resolved"))
}

fn run(settings: Settings) -> ExitCode {
    let plan = match build_plan(&settings) {
        Ok(plan) => plan,
        Err(error) => {
            eprintln!("cam-relay: {}", error.message);
            return ExitCode::from(1);
        }
    };
    let summary = match &plan {
        Plan::Routed { rules, targets, .. } => {
            format!("rules={} targets={}", rules.len(), targets.len())
        }
        Plan::Fixed(_) => "target=1".to_owned(),
    };
    let auth = if settings.config.auth_token.is_some() {
        "required"
    } else {
        "none"
    };
    if settings.check_only {
        eprintln!(
            "cam-relay: configuration valid: mode={} bind={} port={} auth={auth} {summary}",
            settings.mode.label(),
            settings.config.bind_address,
            settings.config.port,
        );
        return ExitCode::SUCCESS;
    }

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(_) => {
            eprintln!("cam-relay: the async runtime could not be started");
            return ExitCode::from(1);
        }
    };
    runtime.block_on(serve(settings, plan, auth, summary))
}

async fn serve(settings: Settings, plan: Plan, auth: &str, summary: String) -> ExitCode {
    let mut shutdown = match ShutdownSignals::register() {
        Ok(signals) => signals,
        Err(code) => return code,
    };
    let started = match plan {
        Plan::Fixed(target) => {
            RelayServer::start(settings.config, Some(*target), Arc::new(CoreTranslator)).await
        }
        Plan::Routed {
            rules,
            settings: relay_settings,
            targets,
        } => {
            let cache = global_observed_quota_cache();
            RelayServer::start_routed_with_settings(
                settings.config,
                rules,
                relay_settings,
                targets,
                Arc::new(AdapterQuotaSource::new(Arc::clone(&cache))),
                cache,
                Arc::new(CoreTranslator),
            )
            .await
        }
    };
    let server = match started {
        Ok(server) => server,
        Err(error) => {
            eprintln!("cam-relay: {error}");
            return ExitCode::from(1);
        }
    };
    let status = server.status();
    let listen_addr = status
        .bind_address
        .parse::<IpAddr>()
        .map(|ip| std::net::SocketAddr::new(ip, status.port).to_string())
        .unwrap_or_else(|_| format!("{}:{}", status.bind_address, status.port));
    eprintln!(
        "cam-relay: listening on {listen_addr} mode={} auth={auth} {summary} prefixes={}",
        settings.mode.label(),
        status.prefixes.join(","),
    );
    shutdown.wait().await;
    eprintln!("cam-relay: shutting down");
    match server.stop().await {
        Ok(_) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("cam-relay: {error}");
            ExitCode::from(1)
        }
    }
}

#[cfg(unix)]
struct ShutdownSignals {
    terminate: tokio::signal::unix::Signal,
    interrupt: tokio::signal::unix::Signal,
}

#[cfg(unix)]
impl ShutdownSignals {
    fn register() -> Result<Self, ExitCode> {
        use tokio::signal::unix::{signal, SignalKind};
        let terminate = signal(SignalKind::terminate()).map_err(|_| {
            eprintln!("cam-relay: could not register SIGTERM handler");
            ExitCode::from(1)
        })?;
        let interrupt = signal(SignalKind::interrupt()).map_err(|_| {
            eprintln!("cam-relay: could not register SIGINT handler");
            ExitCode::from(1)
        })?;
        Ok(Self {
            terminate,
            interrupt,
        })
    }

    async fn wait(&mut self) {
        tokio::select! {
            _ = self.interrupt.recv() => {}
            _ = self.terminate.recv() => {}
        }
    }
}

#[cfg(windows)]
struct ShutdownSignals {
    ctrl_c: tokio::signal::windows::CtrlC,
    ctrl_break: tokio::signal::windows::CtrlBreak,
}

#[cfg(windows)]
impl ShutdownSignals {
    fn register() -> Result<Self, ExitCode> {
        let ctrl_c = tokio::signal::windows::ctrl_c().map_err(|_| {
            eprintln!("cam-relay: could not register Ctrl+C handler");
            ExitCode::from(1)
        })?;
        let ctrl_break = tokio::signal::windows::ctrl_break().map_err(|_| {
            eprintln!("cam-relay: could not register Ctrl+Break handler");
            ExitCode::from(1)
        })?;
        Ok(Self { ctrl_c, ctrl_break })
    }

    async fn wait(&mut self) {
        tokio::select! {
            _ = self.ctrl_c.recv() => {}
            _ = self.ctrl_break.recv() => {}
        }
    }
}
