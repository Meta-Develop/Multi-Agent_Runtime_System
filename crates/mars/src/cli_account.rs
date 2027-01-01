//! `mars account`: multi-account registration, pinning, automatic selection
//! policy and usage inspection backed by the managed account registry.
//!
//! The command surface is platform independent; the implementation uses
//! `coding_agent_manager_lib`, which is only built on Linux and macOS, so other
//! platforms get a stub that fails with an informative error.
//!
//! Secrets never pass through this module: API keys are accepted only through
//! the *name* of an environment variable (`--api-key-env`) and are handed to
//! the provider adapter, which writes them straight to the credential store.
//! Nothing here prints, logs or serializes credential material.

use anyhow::Result;
use clap::{Args, Subcommand, ValueEnum};
use std::path::PathBuf;

/// Canonical provider ids plus the ergonomic aliases accepted on the command line.
const PROVIDER_ALIASES: &[(&str, &str)] = &[
    ("codex", "codex-cli"),
    ("codex-cli", "codex-cli"),
    ("claude", "claude-code"),
    ("claude-code", "claude-code"),
    ("antigravity", "antigravity-cli"),
    ("agy", "antigravity-cli"),
    ("antigravity-cli", "antigravity-cli"),
    ("vibe", "vibe-cli"),
    ("vibe-cli", "vibe-cli"),
    ("grok", "grok-cli"),
    ("grok-build", "grok-cli"),
    ("grok-cli", "grok-cli"),
    ("gemini", "gemini-cli"),
    ("gemini-cli", "gemini-cli"),
    ("cursor", "cursor"),
    ("copilot", "github-copilot"),
    ("github-copilot", "github-copilot"),
    ("deepseek", "deepseek-cli"),
    ("dsh", "deepseek-cli"),
    ("deepseek-cli", "deepseek-cli"),
    ("opencode", "opencode-cli"),
    ("opencode-cli", "opencode-cli"),
    ("fireworks", "fireworks-nexus"),
    ("fireworks-nexus", "fireworks-nexus"),
    ("nexus", "fireworks-nexus"),
];

/// Resolve a provider id or alias (case-insensitive) to its canonical id.
fn resolve_provider(raw: &str) -> Result<&'static str, String> {
    let needle = raw.trim().to_ascii_lowercase();
    PROVIDER_ALIASES
        .iter()
        .find(|(alias, _)| *alias == needle)
        .map(|(_, canonical)| *canonical)
        .ok_or_else(|| {
            let accepted = PROVIDER_ALIASES
                .iter()
                .map(|(alias, _)| *alias)
                .collect::<Vec<_>>()
                .join(", ");
            format!(
                "unknown provider `{}`; expected one of: {accepted}",
                raw.trim()
            )
        })
}

fn parse_provider(raw: &str) -> Result<String, String> {
    resolve_provider(raw).map(str::to_owned)
}

#[derive(Debug, Args)]
pub(super) struct AccountCommand {
    #[command(subcommand)]
    command: AccountSubcommand,
}

#[derive(Debug, Args)]
struct CommonArgs {
    /// Account data directory (default: the Coding Agent Manager application directory).
    #[arg(long, value_name = "DIR")]
    data_dir: Option<PathBuf>,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Subcommand)]
enum AccountSubcommand {
    /// List registered accounts per provider with their selection mode.
    List(ListArgs),
    /// Register a new account through the provider adapter.
    Add(AddArgs),
    /// Pin a provider to one account (disables automatic selection).
    Use(UseArgs),
    /// Return a provider to automatic selection across all complete accounts.
    Auto(AutoArgs),
    /// Remove a registered account (requires --yes).
    Remove(RemoveArgs),
    /// Show per-account usage, ranking and reset timing.
    Usage(UsageArgs),
    /// Configure per-account soft/hard usage thresholds and a reserve floor.
    Limits(LimitsArgs),
    /// Manage manually announced quota resets.
    ResetOverride(ResetOverrideArgs),
}

#[derive(Debug, Args)]
struct ResetOverrideArgs {
    #[command(subcommand)]
    command: ResetOverrideSubcommand,
}

#[derive(Debug, Subcommand)]
enum ResetOverrideSubcommand {
    /// Set an upcoming reset for a provider or one account.
    Set(ResetOverrideSetArgs),
    /// List upcoming overrides.
    List(ListArgs),
    /// Remove the override for a provider or one account.
    Clear(ResetOverrideScopeArgs),
}

#[derive(Debug, Args)]
struct ResetOverrideScopeArgs {
    #[arg(value_name = "PROVIDER", value_parser = parse_provider)]
    provider: String,
    #[arg(long, value_name = "ACCOUNT_ID")]
    account: Option<String>,
    #[command(flatten)]
    common: CommonArgs,
}

#[derive(Debug, Args)]
#[command(group(clap::ArgGroup::new("reset_time").required(true).args(["at", "in_duration"])))]
struct ResetOverrideSetArgs {
    #[command(flatten)]
    scope: ResetOverrideScopeArgs,
    /// Absolute reset time.
    #[arg(long, value_name = "RFC3339")]
    at: Option<String>,
    /// Time until reset, for example 30m or 1h30m.
    #[arg(long = "in", value_name = "DURATION")]
    in_duration: Option<String>,
    /// Optional note about the reset announcement.
    #[arg(long, value_name = "TEXT")]
    note: Option<String>,
}

#[derive(Debug, Args)]
struct ListArgs {
    /// Restrict to one provider (id or alias such as `codex`, `claude`, `agy`).
    #[arg(long, value_name = "PROVIDER", value_parser = parse_provider)]
    provider: Option<String>,
    #[command(flatten)]
    common: CommonArgs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum AuthKindArg {
    Oauth,
    ApiKey,
}

#[derive(Debug, Args)]
struct AddArgs {
    /// Provider id or alias (`codex`, `claude`, `agy`, `vibe`, `grok`, `gemini`, `copilot`, ...).
    #[arg(value_name = "PROVIDER", value_parser = parse_provider)]
    provider: String,
    /// Human-readable account label (never put a secret here).
    #[arg(long, value_name = "NAME")]
    label: Option<String>,
    /// Authentication kind; defaults to the provider's OAuth flow when it has one.
    #[arg(long, visible_alias = "auth", value_enum)]
    auth_kind: Option<AuthKindArg>,
    /// Name of the environment variable that holds the API key (the value is never printed).
    #[arg(long, value_name = "ENV_VAR")]
    api_key_env: Option<String>,
    /// Rejected: raw API keys are never accepted on the command line.
    #[arg(long = "api-key", hide = true, value_name = "KEY")]
    raw_api_key: Option<String>,
    #[command(flatten)]
    common: CommonArgs,
}

#[derive(Debug, Args)]
struct UseArgs {
    #[arg(value_name = "PROVIDER", value_parser = parse_provider)]
    provider: String,
    #[arg(value_name = "ACCOUNT_ID")]
    account_id: String,
    #[command(flatten)]
    common: CommonArgs,
}

#[derive(Debug, Args)]
struct AutoArgs {
    #[arg(value_name = "PROVIDER", value_parser = parse_provider)]
    provider: String,
    #[command(flatten)]
    common: CommonArgs,
}

#[derive(Debug, Args)]
struct RemoveArgs {
    #[arg(value_name = "PROVIDER", value_parser = parse_provider)]
    provider: String,
    #[arg(value_name = "ACCOUNT_ID")]
    account_id: String,
    /// Confirm the deletion of the stored account metadata.
    #[arg(long)]
    yes: bool,
    #[command(flatten)]
    common: CommonArgs,
}

#[derive(Debug, Args)]
struct UsageArgs {
    /// Provider id or alias; omit to show every provider with registered accounts.
    #[arg(value_name = "PROVIDER", value_parser = parse_provider)]
    provider: Option<String>,
    /// Show only this account (requires PROVIDER); ranking still considers all accounts.
    #[arg(long, value_name = "ACCOUNT_ID")]
    account: Option<String>,
    /// Run a live per-account observation first and persist the snapshots.
    #[arg(long)]
    refresh: bool,
    #[command(flatten)]
    common: CommonArgs,
}

#[derive(Debug, Args)]
struct LimitsArgs {
    #[arg(value_name = "PROVIDER", value_parser = parse_provider)]
    provider: String,
    #[arg(value_name = "ACCOUNT_ID")]
    account_id: String,
    /// Soft threshold (fraction of a provider window, 0.0-1.0): deprioritize and warn.
    #[arg(long, value_name = "FRACTION")]
    soft: Option<f64>,
    /// Hard threshold (fraction, 0.0-1.0): never auto-select at or above it.
    #[arg(long, value_name = "FRACTION")]
    hard: Option<f64>,
    /// Reserve floor (fraction, 0.0-1.0): always keep this share of the window unspent.
    #[arg(long, value_name = "FRACTION")]
    reserve: Option<f64>,
    /// Remove the soft threshold only.
    #[arg(long, conflicts_with = "soft")]
    clear_soft: bool,
    /// Remove the hard threshold only.
    #[arg(long, conflicts_with = "hard")]
    clear_hard: bool,
    /// Remove the reserve floor only.
    #[arg(long, conflicts_with = "reserve")]
    clear_reserve_floor: bool,
    /// Remove every configured limit of the account.
    #[arg(long, conflicts_with_all = ["soft", "hard", "reserve", "clear_soft", "clear_hard", "clear_reserve_floor"])]
    clear: bool,
    #[command(flatten)]
    common: CommonArgs,
}

impl AccountCommand {
    pub(super) fn run(self) -> Result<()> {
        imp::run(self.command)
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
mod imp {
    use super::AccountSubcommand;
    use anyhow::{bail, Result};

    pub(super) fn run(_command: AccountSubcommand) -> Result<()> {
        bail!("`mars account` is only available on Linux and macOS: the account manager is not built for this platform")
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod imp {
    use super::{
        AccountSubcommand, AddArgs, AuthKindArg, AutoArgs, CommonArgs, LimitsArgs, ListArgs,
        RemoveArgs, ResetOverrideSubcommand, UsageArgs, UseArgs,
    };
    use anyhow::{anyhow, bail, Context, Result};
    use coding_agent_manager_lib::account_authority::{
        GeminiLoginPort, LoginPort, StoredAccountRegistry,
    };
    use coding_agent_manager_lib::account_limits::{AccountLimitsStore, LimitUpdate, LimitsPatch};
    use coding_agent_manager_lib::account_selection::{
        best_eligible, rank_accounts, AccountCandidateUsage, AccountEligibility,
        AccountSelectionMode, ProviderSelectionPolicy, SelectionPolicyStore,
    };
    use coding_agent_manager_lib::account_usage::{
        build_account_detail, totals_by_unit, AccountDetailInput, AccountUsageDetail,
        AccountUsageLedger, UnitTotal, UsageRecorder,
    };
    use coding_agent_manager_lib::login::{
        LoginAccountBinding, LoginService, LoginStartRequest, LoginState,
    };
    use coding_agent_manager_lib::model::{
        AuthKind, QuotaSnapshot, StoredAccountMaterial, StoredAccountMetadata, StoredAccountState,
    };
    use coding_agent_manager_lib::providers::antigravity_cli::AntigravityCliAdapter;
    use coding_agent_manager_lib::providers::claude_code::ClaudeCodeAdapter;
    use coding_agent_manager_lib::providers::codex_cli::CodexCliAdapter;
    use coding_agent_manager_lib::providers::cursor::CursorAdapter;
    use coding_agent_manager_lib::providers::deepseek_cli::DeepSeekCliAdapter;
    use coding_agent_manager_lib::providers::fireworks_nexus::FireworksNexusAdapter;
    use coding_agent_manager_lib::providers::gemini_cli::GeminiCliAdapter;
    use coding_agent_manager_lib::providers::github_copilot::{
        GithubCopilotAdapter, TOKEN_IMPORT_ENV as COPILOT_TOKEN_ENV,
    };
    use coding_agent_manager_lib::providers::grok_cli::GrokCliAdapter;
    use coding_agent_manager_lib::providers::opencode_cli::OpencodeCliAdapter;
    use coding_agent_manager_lib::providers::vibe_cli::VibeCliAdapter;
    use coding_agent_manager_lib::providers::{
        self, observe::observe_all_accounts_with_deadline, ObservationOutcome, ObserveCategory,
        ProviderAdapter,
    };
    use coding_agent_manager_lib::quota_cache::ObservedQuotaCache;
    use coding_agent_manager_lib::reset_override::{
        ManualResetOverride, ResetOverrideSource, ResetOverrideStore,
    };
    use coding_agent_manager_lib::{fsx, paths, storage};
    use serde_json::{json, Value};
    use std::path::PathBuf;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    const REFRESH_DEADLINE: Duration = Duration::from_secs(45);
    const LOGIN_POLL: Duration = Duration::from_millis(500);
    const LOGIN_TIMEOUT: Duration = Duration::from_secs(10 * 60);

    /// Retired providers hidden from unfiltered `mars account list` when they have no stored accounts.
    const RETIRED_PROVIDER_IDS: &[&str] = &["cursor", "gemini-cli"];

    /// Providers whose OAuth account enrollment runs through the managed login service.
    const LOGIN_SERVICE_PROVIDERS: &[&str] = &[
        "gemini-cli",
        "fireworks-nexus",
        "codex-cli",
        "claude-code",
        "grok-cli",
        "cursor",
    ];

    pub(super) fn run(command: AccountSubcommand) -> Result<()> {
        match command {
            AccountSubcommand::List(args) => list(args),
            AccountSubcommand::Add(args) => add(args),
            AccountSubcommand::Use(args) => use_account(args),
            AccountSubcommand::Auto(args) => auto(args),
            AccountSubcommand::Remove(args) => remove(args),
            AccountSubcommand::Usage(args) => usage(args),
            AccountSubcommand::Limits(args) => limits(args),
            AccountSubcommand::ResetOverride(args) => reset_override(args.command),
        }
    }

    // ---- context -------------------------------------------------------

    struct AccountContext {
        data_dir: PathBuf,
        /// `--data-dir` was supplied (adapters must be re-rooted there).
        custom: bool,
        registry: StoredAccountRegistry,
    }

    impl AccountContext {
        fn resolve(common: &CommonArgs) -> Result<Self> {
            let (data_dir, custom) = match common.data_dir.as_deref() {
                Some(dir) => (
                    std::path::absolute(dir)
                        .with_context(|| format!("cannot resolve --data-dir {}", dir.display()))?,
                    true,
                ),
                None => (
                    paths::project_dirs()
                        .context("the account data directory is unavailable on this host")?
                        .data_dir()
                        .to_path_buf(),
                    false,
                ),
            };
            let registry = StoredAccountRegistry::new(paths::stored_accounts_path(&data_dir));
            Ok(Self {
                data_dir,
                custom,
                registry,
            })
        }

        fn policy_store(&self) -> Result<SelectionPolicyStore> {
            SelectionPolicyStore::load(&self.data_dir).context("cannot load the selection policy")
        }

        fn adapter(&self, provider: &str) -> Result<Box<dyn ProviderAdapter>> {
            if !self.custom {
                return providers::find(provider)
                    .ok_or_else(|| anyhow!("no adapter is registered for provider `{provider}`"));
            }
            let dir = self.data_dir.clone();
            let adapter: Box<dyn ProviderAdapter> = match provider {
                "claude-code" => Box::new(ClaudeCodeAdapter::default().with_data_dir(dir)),
                "codex-cli" => Box::new(CodexCliAdapter::for_authority_root(dir)),
                "cursor" => Box::new(CursorAdapter::default().with_data_dir(dir)),
                "grok-cli" => Box::new(GrokCliAdapter::default().with_data_dir(dir)),
                "antigravity-cli" => {
                    Box::new(AntigravityCliAdapter::default().with_data_dir(dir))
                }
                "vibe-cli" => Box::new(VibeCliAdapter::default().with_data_dir(dir)),
                "deepseek-cli" => Box::new(DeepSeekCliAdapter::default().with_data_dir(dir)),
                "opencode-cli" => Box::new(OpencodeCliAdapter::default().with_data_dir(dir)),
                "fireworks-nexus" => Box::new(FireworksNexusAdapter::default().with_data_dir(dir)),
                "github-copilot" => Box::new(GithubCopilotAdapter::default().with_data_dir(dir)),
                other => bail!(
                    "provider `{other}` cannot be re-rooted at a custom --data-dir; use the default account directory"
                ),
            };
            Ok(adapter)
        }

        fn accounts(&self, provider: &str) -> Result<Vec<StoredAccountMetadata>> {
            self.registry
                .provider_accounts_snapshot(provider)
                .with_context(|| format!("cannot read the {provider} account registry"))
        }

        fn find_account(&self, provider: &str, account_id: &str) -> Result<StoredAccountMetadata> {
            self.accounts(provider)?
                .into_iter()
                .find(|account| account.id == account_id)
                .ok_or_else(|| {
                    anyhow!("no account `{account_id}` is registered for provider `{provider}`")
                })
        }
    }

    fn all_provider_ids() -> Vec<&'static str> {
        providers::registry()
            .iter()
            .map(|adapter| adapter.id())
            .collect()
    }

    fn provider_ids(filter: Option<&str>) -> Vec<String> {
        match filter {
            Some(provider) => vec![provider.to_owned()],
            None => all_provider_ids().into_iter().map(str::to_owned).collect(),
        }
    }

    fn print_json(value: &Value) -> Result<()> {
        println!("{}", serde_json::to_string_pretty(value)?);
        Ok(())
    }

    fn mode_name(mode: AccountSelectionMode) -> &'static str {
        match mode {
            AccountSelectionMode::Auto => "auto",
            AccountSelectionMode::Pinned => "pinned",
        }
    }

    fn state_name(state: StoredAccountState) -> &'static str {
        match state {
            StoredAccountState::Pending => "pending",
            StoredAccountState::Complete => "complete",
            StoredAccountState::Deleting => "deleting",
        }
    }

    fn auth_kind_name(kind: AuthKind) -> &'static str {
        match kind {
            AuthKind::OAuth => "oauth",
            AuthKind::ApiKey => "api-key",
            AuthKind::Unknown => "unknown",
        }
    }

    // ---- list ----------------------------------------------------------

    fn collect_list_entries(
        context: &AccountContext,
        policies: &SelectionPolicyStore,
        filter: Option<&str>,
    ) -> Result<Vec<(String, ProviderSelectionPolicy, Vec<StoredAccountMetadata>)>> {
        let explicit_filter = filter.is_some();
        let mut entries = Vec::new();
        for provider in provider_ids(filter) {
            let accounts = context.accounts(&provider)?;
            if !explicit_filter
                && RETIRED_PROVIDER_IDS.contains(&provider.as_str())
                && accounts.is_empty()
            {
                continue;
            }
            let policy = policies.policy_for(&provider);
            entries.push((provider, policy, accounts));
        }
        Ok(entries)
    }

    fn list(args: ListArgs) -> Result<()> {
        let context = AccountContext::resolve(&args.common)?;
        let policies = context.policy_store()?;
        let adapters = providers::registry();
        let mut providers_json = Vec::new();
        let mut text = String::new();
        for (provider, policy, accounts) in
            collect_list_entries(&context, &policies, args.provider.as_deref())?
        {
            let harness = adapters
                .iter()
                .find(|adapter| adapter.id() == provider)
                .and_then(|adapter| adapter.default_execution_harness());
            let pinned = policy.pinned_account_id.as_deref();
            text.push_str(&format!(
                "{provider}  mode={}{}{}\n",
                mode_name(policy.mode),
                pinned.map_or(String::new(), |id| format!(" pinned={id}")),
                harness.map_or(String::new(), |name| format!(" harness={name}"))
            ));
            if accounts.is_empty() {
                text.push_str("  (no accounts registered)\n");
            }
            for account in &accounts {
                let is_pinned = pinned == Some(account.id.as_str());
                text.push_str(&format!(
                    "  {}{}  label={:?}  state={}  auth={}{}{}\n",
                    if account.is_selected { "* " } else { "  " },
                    account.id,
                    account.label,
                    state_name(account.state),
                    auth_kind_name(account.auth_kind),
                    if account.is_selected {
                        "  selected"
                    } else {
                        ""
                    },
                    if is_pinned { "  pinned" } else { "" },
                ));
            }
            providers_json.push(json!({
                "provider_id": provider,
                "default_execution_harness": harness,
                "selection_mode": mode_name(policy.mode),
                "pinned_account_id": policy.pinned_account_id,
                "accounts": accounts.iter().map(|account| json!({
                    "account_id": account.id,
                    "label": account.label,
                    "state": state_name(account.state),
                    "auth_kind": auth_kind_name(account.auth_kind),
                    "is_selected": account.is_selected,
                    "is_pinned": pinned == Some(account.id.as_str()),
                })).collect::<Vec<_>>(),
            }));
        }
        if args.common.json {
            print_json(&json!({ "providers": providers_json }))
        } else {
            print!("{text}");
            Ok(())
        }
    }

    // ---- add -----------------------------------------------------------

    /// Environment variable the adapter itself reads for API-key imports.
    fn canonical_api_key_env(provider: &str) -> Option<&'static str> {
        match provider {
            "gemini-cli" => Some("GEMINI_API_KEY"),
            "vibe-cli" => Some("MISTRAL_API_KEY"),
            "deepseek-cli" => Some("DEEPSEEK_API_KEY"),
            "opencode-cli" => Some("OPENCODE_API_KEY"),
            "fireworks-nexus" => Some(providers::fireworks_nexus::API_KEY_ENV),
            "github-copilot" => Some(COPILOT_TOKEN_ENV[0]),
            _ => None,
        }
    }

    fn env_name_is_valid(name: &str) -> bool {
        !name.is_empty()
            && !name.starts_with(|c: char| c.is_ascii_digit())
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    }

    fn slug(label: &str) -> String {
        let mut out = String::new();
        for character in label.chars() {
            if character.is_ascii_alphanumeric() {
                out.push(character.to_ascii_lowercase());
            } else if !out.ends_with('-') && !out.is_empty() {
                out.push('-');
            }
        }
        out.trim_matches('-').chars().take(48).collect()
    }

    fn derive_account_id(label: Option<&str>, existing: &[StoredAccountMetadata]) -> String {
        let base = label.map(slug).filter(|s| !s.is_empty());
        let base = base.unwrap_or_else(|| "account".to_owned());
        let taken = |candidate: &str| {
            existing
                .iter()
                .any(|account| account.id.eq_ignore_ascii_case(candidate))
        };
        if !taken(&base) {
            return base;
        }
        (2u32..)
            .map(|n| format!("{base}-{n}"))
            .find(|candidate| !taken(candidate))
            .unwrap_or(base)
    }

    fn add(args: AddArgs) -> Result<()> {
        if args.raw_api_key.is_some() {
            bail!(
                "refusing a raw API key on the command line; export it in an environment variable and pass --api-key-env <VAR>"
            );
        }
        let provider = args.provider.as_str();
        let context = AccountContext::resolve(&args.common)?;
        let adapter = context.adapter(provider)?;

        let auth_kind = match (args.auth_kind, args.api_key_env.is_some()) {
            (Some(AuthKindArg::Oauth), true) => {
                bail!("--api-key-env is only valid with --auth-kind api-key")
            }
            (Some(AuthKindArg::Oauth), false) => AuthKind::OAuth,
            (Some(AuthKindArg::ApiKey), _) | (None, true) => AuthKind::ApiKey,
            (None, false) => {
                if adapter.managed_account_plan_for(AuthKind::OAuth).is_some() {
                    AuthKind::OAuth
                } else {
                    AuthKind::ApiKey
                }
            }
        };
        let plan = adapter.managed_account_plan_for(auth_kind).ok_or_else(|| {
            anyhow!(
                "provider `{provider}` does not support managed {} accounts",
                auth_kind_name(auth_kind)
            )
        })?;

        if let Some(label) = args.label.as_deref() {
            if label.trim().is_empty() || label.len() > 256 || label.chars().any(char::is_control) {
                bail!("the account label is empty, too long or contains control characters");
            }
        }
        let existing = context.accounts(provider)?;
        let account_id = derive_account_id(args.label.as_deref(), &existing);
        let label = args.label.clone().unwrap_or_else(|| account_id.clone());

        fsx::create_dir_all_private(&context.data_dir)
            .with_context(|| format!("cannot prepare {}", context.data_dir.display()))?;

        if auth_kind == AuthKind::ApiKey {
            prepare_api_key_env(provider, args.api_key_env.as_deref())?;
        }
        let store = (plan.material == StoredAccountMaterial::CredentialStore)
            .then(storage::default_store)
            .transpose()
            .context("a credential store is required for API-key accounts")?;

        if auth_kind == AuthKind::OAuth && LOGIN_SERVICE_PROVIDERS.contains(&provider) {
            if context.custom {
                bail!(
                    "OAuth enrollment for `{provider}` uses the managed login service and requires the default account directory (omit --data-dir)"
                );
            }
            login_via_service(&context, provider, &account_id, &label)?;
        } else {
            providers::add_managed_account_for(
                &context.registry,
                adapter.as_ref(),
                &account_id,
                &label,
                store.as_deref(),
                Some(auth_kind),
            )
            .with_context(|| format!("cannot register the {provider} account"))?;
        }

        let account = context.find_account(provider, &account_id)?;
        if args.common.json {
            print_json(&json!({
                "provider_id": provider,
                "account_id": account.id,
                "label": account.label,
                "auth_kind": auth_kind_name(account.auth_kind),
                "state": state_name(account.state),
            }))
        } else {
            println!(
                "registered {provider} account {} ({}, {}, {})",
                account.id,
                account.label,
                auth_kind_name(account.auth_kind),
                state_name(account.state)
            );
            Ok(())
        }
    }

    /// Validate the named env var holds a key and expose it to the adapter,
    /// which only ever reads its own fixed variable. The value is never printed.
    fn prepare_api_key_env(provider: &str, named: Option<&str>) -> Result<()> {
        let canonical = canonical_api_key_env(provider).ok_or_else(|| {
            anyhow!("provider `{provider}` does not import API keys from the environment")
        })?;
        let source = match named {
            Some(name) => name,
            // Copilot reads a documented chain; use the first variable that is set.
            None if provider == "github-copilot" => COPILOT_TOKEN_ENV
                .iter()
                .copied()
                .find(|name| std::env::var_os(name).is_some_and(|value| !value.is_empty()))
                .unwrap_or(canonical),
            None => canonical,
        };
        if !env_name_is_valid(source) {
            bail!("`{source}` is not a valid environment variable name");
        }
        let value = std::env::var_os(source)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                anyhow!(
                    "environment variable `{source}` is not set or empty; export the API key there"
                )
            })?;
        if source != canonical {
            // In-process only, before any worker thread exists; never forwarded to children.
            std::env::set_var(canonical, value);
        }
        Ok(())
    }

    fn login_via_service(
        context: &AccountContext,
        provider: &str,
        account_id: &str,
        label: &str,
    ) -> Result<()> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .context("cannot start the login runtime")?;
        let service = LoginService::new(context.registry_clone(), runtime.handle().clone());
        let port = GeminiLoginPort::new(
            service,
            GeminiCliAdapter::default(),
            ClaudeCodeAdapter::default(),
        );
        let idempotency_key = format!(
            "mars-account-add-{provider}-{account_id}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.as_nanos())
        );
        let started = port
            .start(LoginStartRequest {
                provider_id: provider.to_owned(),
                account_id: account_id.to_owned(),
                label: label.to_owned(),
                auth_kind: AuthKind::OAuth,
                idempotency_key,
                device_auth: false,
                reauthenticate: false,
            })
            .with_context(|| format!("cannot start the {provider} login"))?;
        eprintln!(
            "Sign-in started for {provider}; complete it in the browser window or terminal prompt."
        );

        let binding: LoginAccountBinding = started.binding.clone();
        let deadline = Instant::now() + LOGIN_TIMEOUT;
        let mut announced_url = false;
        loop {
            if !announced_url {
                if let Ok(Some(authorization)) = port.authorization(&started.handle, &binding) {
                    eprintln!("Authorization URL: {}", authorization.authorization_url);
                    announced_url = true;
                }
            }
            let status = port
                .status(&started.handle, &binding)
                .context("cannot read the login status")?;
            match status.state {
                LoginState::Ready => return Ok(()),
                LoginState::Failed | LoginState::Cancelled | LoginState::Unknown => {
                    bail!(
                        "{provider} login did not complete ({})",
                        status
                            .failure_reason
                            .as_deref()
                            .unwrap_or("no reason reported")
                    );
                }
                LoginState::WaitingForUser | LoginState::InProgress => {}
            }
            if Instant::now() >= deadline {
                let _ = port.cancel(&started.handle, &binding);
                bail!("{provider} login timed out and was cancelled");
            }
            std::thread::sleep(LOGIN_POLL);
        }
    }

    impl AccountContext {
        fn registry_clone(&self) -> StoredAccountRegistry {
            StoredAccountRegistry::new(paths::stored_accounts_path(&self.data_dir))
        }
    }

    // ---- use / auto ----------------------------------------------------

    fn use_account(args: UseArgs) -> Result<()> {
        let context = AccountContext::resolve(&args.common)?;
        let provider = args.provider.as_str();
        let account = context.find_account(provider, &args.account_id)?;
        if account.state != StoredAccountState::Complete {
            bail!(
                "account `{}` is {} and cannot be pinned; only complete accounts can be selected",
                account.id,
                state_name(account.state)
            );
        }
        let mut policies = context.policy_store()?;
        let revision = context
            .registry
            .selection_revision(provider)
            .context("cannot read the selection revision")?;
        context
            .registry
            .select_complete_fenced(
                provider,
                &account.id,
                Some(account.account_incarnation.as_str()),
                Some(revision),
            )
            .with_context(|| format!("cannot select account `{}`", account.id))?;
        let policy = policies
            .set_pinned(provider, &account.id)
            .context("cannot persist the pinned selection policy")?;
        report_policy(&policy, args.common.json)
    }

    fn auto(args: AutoArgs) -> Result<()> {
        let context = AccountContext::resolve(&args.common)?;
        let mut policies = context.policy_store()?;
        let policy = policies
            .set_auto(&args.provider)
            .context("cannot persist the automatic selection policy")?;
        report_policy(&policy, args.common.json)
    }

    fn report_policy(policy: &ProviderSelectionPolicy, json_output: bool) -> Result<()> {
        if json_output {
            print_json(&json!({
                "provider_id": policy.provider_id,
                "selection_mode": mode_name(policy.mode),
                "pinned_account_id": policy.pinned_account_id,
            }))
        } else {
            match policy.pinned_account_id.as_deref() {
                Some(account) => println!("{} pinned to {account}", policy.provider_id),
                None => println!(
                    "{} uses automatic selection across all complete accounts",
                    policy.provider_id
                ),
            }
            Ok(())
        }
    }

    // ---- remove --------------------------------------------------------

    fn remove(args: RemoveArgs) -> Result<()> {
        let provider = args.provider.as_str();
        if !args.yes {
            bail!(
                "refusing to remove account `{}` of {provider} without --yes",
                args.account_id
            );
        }
        let context = AccountContext::resolve(&args.common)?;
        let account = context.find_account(provider, &args.account_id)?;
        let adapter = context.adapter(provider)?;
        // The cleanup runs inside the locked registry transaction: a leased
        // account fails busy BEFORE anything is touched, and a failing cleanup
        // keeps the registry entry so retrying the removal retries the cleanup.
        // Every cleanup step runs regardless of the others' failures.
        let mut was_pinned = false;
        let mut selection_mode = "auto";
        let data_dir = context.data_dir.clone();
        let account_id = account.id.clone();
        let incarnation = account.account_incarnation.clone();
        let cleanup = |_: &coding_agent_manager_lib::model::StoredAccountMetadata| -> std::result::Result<(), coding_agent_manager_lib::error::Error> {
            let mut failures: Vec<String> = Vec::new();
            match context.policy_store().and_then(|mut policies| {
                let pinned = policies
                    .clear_pin_if_matches(provider, &account_id)
                    .map_err(anyhow::Error::from)?;
                Ok((pinned, mode_name(policies.policy_for(provider).mode)))
            }) {
                Ok((pinned, mode)) => {
                    was_pinned = pinned;
                    selection_mode = mode;
                }
                Err(error) => failures.push(format!("clearing its pin failed: {error:#}")),
            }
            let ledger = paths::usage_ledger_path(&data_dir);
            // The watermark is written even when no ledger exists yet, so a relay
            // that later merges an older in-flight observation discards it. A
            // failed persist fails the cleanup.
            if let Err(error) = ObservedQuotaCache::with_persistence(ledger)
                .try_invalidate_account_incarnation(provider, &account_id, Some(incarnation.as_str()))
            {
                failures.push(format!("persisting its quota invalidation failed: {error:#}"));
            }
            // Limits and durable local usage belong to the removed account only.
            if let Err(error) = AccountLimitsStore::load(&data_dir).and_then(|mut limits| {
                limits.clear_account_incarnation(provider, &account_id, incarnation.as_str())
            }) {
                failures.push(format!("clearing its limits failed: {error:#}"));
            }
            let usage_path = paths::account_usage_path(&data_dir);
            if usage_path.exists() {
                if let Err(error) = UsageRecorder::new(&data_dir).invalidate_account(
                    provider,
                    &account_id,
                    Some(incarnation.as_str()),
                    unix_now(),
                ) {
                    failures.push(format!("clearing its local usage failed: {error:#}"));
                }
            }
            if failures.is_empty() {
                Ok(())
            } else {
                Err(coding_agent_manager_lib::error::Error::ConfigWrite {
                    provider: provider.to_owned(),
                    reason: format!(
                        "cleanup failed and the account was kept, retry the removal: {}",
                        failures.join("; ")
                    ),
                })
            }
        };
        providers::delete_managed_account_fenced_with_cleanup(
            &context.registry,
            adapter.as_ref(),
            &account.id,
            Some(account.account_incarnation.as_str()),
            cleanup,
            storage::default_store,
        )
        .with_context(|| format!("cannot remove account `{}`", account.id))?;

        if args.common.json {
            print_json(&json!({
                "provider_id": provider,
                "account_id": account.id,
                "removed": true,
                "pin_cleared": was_pinned,
                "selection_mode": selection_mode,
            }))
        } else {
            println!(
                "removed {provider} account {}{}",
                account.id,
                if was_pinned {
                    "; the provider is back on automatic selection"
                } else {
                    ""
                }
            );
            Ok(())
        }
    }

    // ---- time helpers --------------------------------------------------
    //
    // The ranking API takes `time::OffsetDateTime`. This crate has no direct
    // `time` dependency, so instants are converted through `SystemTime`
    // (std `From` impls) and RFC 3339 is handled with plain integer math.

    fn unix_now() -> i64 {
        unix_from_instant(SystemTime::now())
    }

    fn instant_from_unix<T: From<SystemTime>>(unix: i64) -> T {
        let at = if unix >= 0 {
            UNIX_EPOCH + Duration::from_secs(unix.unsigned_abs())
        } else {
            UNIX_EPOCH - Duration::from_secs(unix.unsigned_abs())
        };
        T::from(at)
    }

    fn unix_from_instant<T: Into<SystemTime>>(instant: T) -> i64 {
        match instant.into().duration_since(UNIX_EPOCH) {
            Ok(elapsed) => i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX),
            Err(before) => -i64::try_from(before.duration().as_secs()).unwrap_or(i64::MAX),
        }
    }

    fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
        let year = if month <= 2 { year - 1 } else { year };
        let era = year.div_euclid(400);
        let year_of_era = year - era * 400;
        let shifted_month = (month + 9) % 12;
        let day_of_year = (153 * shifted_month + 2) / 5 + day - 1;
        let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
        era * 146_097 + day_of_era - 719_468
    }

    fn civil_from_days(days: i64) -> (i64, i64, i64) {
        let z = days + 719_468;
        let era = z.div_euclid(146_097);
        let day_of_era = z - era * 146_097;
        let year_of_era =
            (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
        let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
        let shifted_month = (5 * day_of_year + 2) / 153;
        let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
        let month = if shifted_month < 10 {
            shifted_month + 3
        } else {
            shifted_month - 9
        };
        let year = year_of_era + era * 400 + i64::from(month <= 2);
        (year, month, day)
    }

    fn digits(bytes: &[u8], start: usize, end: usize) -> Option<i64> {
        let slice = bytes.get(start..end)?;
        if slice.is_empty() || !slice.iter().all(u8::is_ascii_digit) {
            return None;
        }
        std::str::from_utf8(slice).ok()?.parse().ok()
    }

    /// Parse `YYYY-MM-DDTHH:MM:SS[.fraction](Z|+HH:MM|-HH:MM)` to unix seconds.
    fn parse_rfc3339_unix(raw: &str) -> Option<i64> {
        let bytes = raw.trim().as_bytes();
        if bytes.len() < 20
            || bytes.get(4) != Some(&b'-')
            || bytes.get(7) != Some(&b'-')
            || !matches!(bytes.get(10), Some(b'T' | b't'))
            || bytes.get(13) != Some(&b':')
            || bytes.get(16) != Some(&b':')
        {
            return None;
        }
        let (year, month, day) = (
            digits(bytes, 0, 4)?,
            digits(bytes, 5, 7)?,
            digits(bytes, 8, 10)?,
        );
        let (hour, minute, second) = (
            digits(bytes, 11, 13)?,
            digits(bytes, 14, 16)?,
            digits(bytes, 17, 19)?,
        );
        if !(1..=12).contains(&month)
            || !(1..=31).contains(&day)
            || hour > 23
            || minute > 59
            || second > 60
        {
            return None;
        }
        let mut cursor = 19;
        if bytes.get(cursor) == Some(&b'.') {
            cursor += 1;
            let fraction_start = cursor;
            while bytes.get(cursor).is_some_and(u8::is_ascii_digit) {
                cursor += 1;
            }
            if cursor == fraction_start {
                return None;
            }
        }
        let offset_seconds = match bytes.get(cursor)? {
            b'Z' | b'z' if cursor + 1 == bytes.len() => 0,
            sign @ (b'+' | b'-')
                if cursor + 6 == bytes.len() && bytes.get(cursor + 3) == Some(&b':') =>
            {
                let hours = digits(bytes, cursor + 1, cursor + 3)?;
                let minutes = digits(bytes, cursor + 4, cursor + 6)?;
                if hours > 23 || minutes > 59 {
                    return None;
                }
                let total = hours * 3_600 + minutes * 60;
                if *sign == b'-' {
                    -total
                } else {
                    total
                }
            }
            _ => return None,
        };
        Some(
            days_from_civil(year, month, day) * 86_400 + hour * 3_600 + minute * 60 + second
                - offset_seconds,
        )
    }

    fn format_rfc3339_unix(unix: i64) -> String {
        let days = unix.div_euclid(86_400);
        let seconds = unix.rem_euclid(86_400);
        let (year, month, day) = civil_from_days(days);
        format!(
            "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
            seconds / 3_600,
            seconds % 3_600 / 60,
            seconds % 60
        )
    }

    fn countdown(seconds: i64) -> String {
        if seconds <= 0 {
            return "reset due".to_owned();
        }
        let (days, hours, minutes) = (
            seconds / 86_400,
            seconds % 86_400 / 3_600,
            seconds % 3_600 / 60,
        );
        if days > 0 {
            format!("in {days}d {hours}h")
        } else if hours > 0 {
            format!("in {hours}h {minutes:02}m")
        } else if minutes > 0 {
            format!("in {minutes}m")
        } else {
            format!("in {seconds}s")
        }
    }

    fn parse_reset_duration_seconds(mut input: &str) -> Option<i64> {
        let mut total = 0_i64;
        while !input.is_empty() {
            let end = input.bytes().position(|byte| !byte.is_ascii_digit())?;
            let (digits, unit_and_rest) = input.split_at(end);
            let (unit, rest) = unit_and_rest.split_at_checked(1)?;
            let scale = match unit {
                "s" => 1,
                "m" => 60,
                "h" => 3_600,
                "d" => 86_400,
                _ => return None,
            };
            let seconds = digits.parse::<i64>().ok()?.checked_mul(scale)?;
            total = total.checked_add(seconds)?;
            input = rest;
        }
        (total > 0).then_some(total)
    }

    fn reset_override_json(entry: &ManualResetOverride) -> Value {
        json!({
            "provider_id": entry.provider_id,
            "account_id": entry.account_id,
            "resets_at": entry.resets_at,
            "created_at": entry.created_at,
            "source": entry.source,
            "note": entry.note,
        })
    }

    fn reset_override_scope(account: Option<&str>) -> String {
        account.map_or_else(|| "all accounts".to_owned(), |id| format!("account {id}"))
    }

    fn reset_override_text(entry: &ManualResetOverride) -> String {
        let scope = reset_override_scope(entry.account_id.as_deref());
        let note = reset_override_note(entry);
        format!(
            "{}  {}  resets={}{note}",
            entry.provider_id, scope, entry.resets_at
        )
    }

    fn reset_override_note(entry: &ManualResetOverride) -> String {
        entry
            .note
            .as_deref()
            .map_or_else(String::new, |note| format!("  note={note}"))
    }

    fn reset_override(command: ResetOverrideSubcommand) -> Result<()> {
        match command {
            ResetOverrideSubcommand::Set(args) => {
                let context = AccountContext::resolve(&args.scope.common)?;
                let now = SystemTime::now();
                let now_unix = unix_from_instant(now);
                let resets_at = match (args.at, args.in_duration) {
                    (Some(at), None) => at,
                    (None, Some(duration)) => {
                        let seconds = parse_reset_duration_seconds(&duration)
                            .context("--in requires a positive duration such as 30m or 1h30m")?;
                        let at = now_unix
                            .checked_add(seconds)
                            .filter(|at| *at < days_from_civil(10_000, 1, 1) * 86_400)
                            .context("--in produces a reset outside the RFC3339 date range")?;
                        format_rfc3339_unix(at)
                    }
                    _ => bail!("specify exactly one of --at or --in"),
                };
                // Keep passed boundaries available if this set replaces one.
                let previous = ResetOverrideStore::load(&context.data_dir)?;
                let mut store = ResetOverrideStore::load(&context.data_dir)?;
                let entry = store.set_override(
                    ManualResetOverride {
                        provider_id: args.scope.provider,
                        account_id: args.scope.account,
                        resets_at,
                        created_at: format_rfc3339_unix(now_unix),
                        source: ResetOverrideSource::Manual,
                        note: args.note,
                    },
                    now.into(),
                )?;
                let cache = ObservedQuotaCache::with_persistence(paths::usage_ledger_path(
                    &context.data_dir,
                ));
                cache.apply_reset_overrides(&previous, now.into());
                if args.scope.common.json {
                    print_json(&reset_override_json(&entry))
                } else {
                    println!("{}", reset_override_text(&entry));
                    Ok(())
                }
            }
            ResetOverrideSubcommand::List(args) => {
                let context = AccountContext::resolve(&args.common)?;
                let store = ResetOverrideStore::load(&context.data_dir)?;
                let entries = store.list_active(args.provider.as_deref(), SystemTime::now().into());
                if args.common.json {
                    let entries: Vec<_> = entries.iter().map(reset_override_json).collect();
                    print_json(&json!({ "overrides": entries }))
                } else {
                    if entries.is_empty() {
                        println!("No active reset overrides.");
                    }
                    for entry in &entries {
                        println!("{}", reset_override_text(entry));
                    }
                    Ok(())
                }
            }
            ResetOverrideSubcommand::Clear(args) => {
                let context = AccountContext::resolve(&args.common)?;
                let mut store = ResetOverrideStore::load(&context.data_dir)?;
                let removed = store.clear_override(&args.provider, args.account.as_deref())?;
                if args.common.json {
                    print_json(&json!({
                        "provider_id": args.provider,
                        "account_id": args.account,
                        "removed": removed,
                    }))
                } else {
                    let scope = reset_override_scope(args.account.as_deref());
                    let status = if removed {
                        "Removed reset override"
                    } else {
                        "No matching reset override"
                    };
                    println!("{status} for {} ({scope}).", args.provider);
                    Ok(())
                }
            }
        }
    }

    // ---- usage ---------------------------------------------------------

    const CACHE_ONLY_UNKNOWN_QUOTA_HINT: &str =
        "hint: showing cached ledger only; pass --refresh to probe live quotas";

    fn cache_only_unknown_quota_hint(
        refreshed: bool,
        has_unknown_quota: bool,
    ) -> Option<&'static str> {
        (!refreshed && has_unknown_quota).then_some(CACHE_ONLY_UNKNOWN_QUOTA_HINT)
    }

    fn filter_account_snapshots(
        snapshots: Vec<QuotaSnapshot>,
        account_id: &str,
        account_incarnation: &str,
    ) -> Vec<QuotaSnapshot> {
        snapshots
            .into_iter()
            .filter(|snapshot| snapshot.account_id == account_id)
            .map(|mut snapshot| {
                snapshot.account_incarnation = Some(account_incarnation.to_owned());
                snapshot
            })
            .collect()
    }

    struct ObservedWindow {
        utilization: f32,
        window_label: Option<String>,
        resets_at_unix: Option<i64>,
    }

    fn usage(args: UsageArgs) -> Result<()> {
        if args.account.is_some() && args.provider.is_none() {
            bail!("--account requires a PROVIDER");
        }
        let context = AccountContext::resolve(&args.common)?;
        let policies = context.policy_store()?;
        let overrides = ResetOverrideStore::load(&context.data_dir)?;
        let ledger_path = paths::usage_ledger_path(&context.data_dir);
        let cache = ObservedQuotaCache::with_persistence(ledger_path);
        let usage_ledger = AccountUsageLedger::load(
            &paths::account_usage_path(&context.data_dir),
            instant_from_unix(unix_now()),
        )
        .context("cannot load the durable account usage ledger")?;
        let limit_store = AccountLimitsStore::load(&context.data_dir)
            .context("cannot load the account limits")?;
        let mut wall_time = SystemTime::now();
        cache.apply_reset_overrides(&overrides, wall_time.into());

        let mut refresh_notes: Vec<(String, String, String)> = Vec::new();
        let mut providers_json = Vec::new();
        let mut text = String::new();
        let mut has_unknown_quota = false;

        for provider in provider_ids(args.provider.as_deref()) {
            let complete: Vec<StoredAccountMetadata> = context
                .accounts(&provider)?
                .into_iter()
                .filter(|account| account.state == StoredAccountState::Complete)
                .collect();
            if let Some(wanted) = args.account.as_deref() {
                if !complete.iter().any(|account| account.id == wanted) {
                    bail!("no complete account `{wanted}` is registered for provider `{provider}`");
                }
            }
            if complete.is_empty() && args.provider.is_none() {
                continue;
            }
            if args.refresh && !complete.is_empty() {
                refresh_provider(&context, &cache, &provider, &complete, &mut refresh_notes)?;
                wall_time = SystemTime::now();
                cache.apply_reset_overrides(&overrides, wall_time.into());
            }

            let policy = policies.policy_for(&provider);
            let now_unix = unix_from_instant(wall_time);
            let now = wall_time.into();
            let provider_override = overrides
                .list_active(Some(&provider), now)
                .into_iter()
                .find(|entry| entry.account_id.is_none());
            let mut windows: Vec<Option<ObservedWindow>> = Vec::new();
            let mut details: Vec<AccountUsageDetail> = Vec::new();
            let mut candidates = Vec::new();
            for account in &complete {
                let incarnation = Some(account.account_incarnation.as_str());
                let snapshots = cache.snapshots_for_account_incarnation_at(
                    &provider,
                    &account.id,
                    incarnation,
                    now,
                );
                let window = usage_ledger
                    .governing_window(
                        &provider,
                        &account.id,
                        &account.account_incarnation,
                        &snapshots,
                        now,
                    )
                    .map(|governing| ObservedWindow {
                        utilization: governing.utilization,
                        window_label: governing.snapshot.window_label.clone(),
                        resets_at_unix: governing
                            .snapshot
                            .resets_at
                            .as_deref()
                            .and_then(parse_rfc3339_unix),
                    });
                let account_limits =
                    limit_store.limits_for(&provider, &account.id, &account.account_incarnation);
                let throttled = cache.throttle_until_for_incarnation_at(
                    &provider,
                    &account.id,
                    incarnation,
                    now,
                );
                details.push(build_account_detail(&AccountDetailInput {
                    provider_id: &provider,
                    account_id: &account.id,
                    account_incarnation: &account.account_incarnation,
                    snapshots: &snapshots,
                    throttled_until: throttled,
                    ledger: &usage_ledger,
                    limits: account_limits,
                    now,
                }));
                let burn = window.as_ref().and_then(|window| {
                    cache.learned_burn_rate(&provider, &account.id, window.window_label.as_deref())
                });
                candidates.push(AccountCandidateUsage {
                    account_id: account.id.clone(),
                    is_selected: account.is_selected,
                    utilization: window.as_ref().map(|w| w.utilization),
                    window_label: window.as_ref().and_then(|w| w.window_label.clone()),
                    resets_at: window
                        .as_ref()
                        .and_then(|w| w.resets_at_unix)
                        .map(instant_from_unix),
                    manual_resets_at: overrides.effective_manual_reset_at(
                        &provider,
                        &account.id,
                        now,
                    ),
                    learned_burn_rate_per_hour: burn.map(|rate| rate.utilization_per_hour),
                    burn_rate_samples: burn.map_or(0, |rate| rate.sample_count),
                    throttled_until: throttled,
                    has_overage: false,
                    soft_threshold: account_limits.soft_threshold,
                    hard_ceiling: account_limits.hard_ceiling(),
                });
                windows.push(window);
            }
            let ranked = rank_accounts(&candidates, now);
            let winner = (policy.mode == AccountSelectionMode::Auto)
                .then(|| best_eligible(&ranked).map(|best| best.account_id.clone()))
                .flatten();
            let pinned = policy.pinned_account_id.as_deref();

            text.push_str(&format!(
                "{provider}  mode={}{}\n",
                mode_name(policy.mode),
                pinned.map_or(String::new(), |id| format!(" pinned={id}"))
            ));
            if let Some(entry) = &provider_override {
                text.push_str(&format!(
                    "  Manual reset override: {}\n",
                    reset_override_text(entry)
                ));
            }
            if ranked.is_empty() {
                text.push_str("  (no complete accounts registered)\n");
            }
            let mut rows = Vec::new();
            for (index, entry) in ranked.iter().enumerate() {
                if args
                    .account
                    .as_deref()
                    .is_some_and(|wanted| wanted != entry.account_id)
                {
                    continue;
                }
                let Some(position) = complete.iter().position(|a| a.id == entry.account_id) else {
                    continue;
                };
                let account = &complete[position];
                let window = windows[position].as_ref();
                let candidate = &candidates[position];
                let manual_override =
                    overrides.effective_manual_override(&provider, &account.id, now);
                let eligibility = match entry.eligibility {
                    AccountEligibility::Throttled => "throttled",
                    AccountEligibility::Exhausted => "exhausted",
                    AccountEligibility::LimitReached => "limit_reached",
                    AccountEligibility::LimitUnverifiable => "limit_unverifiable",
                    AccountEligibility::Eligible if entry.utilization.is_none() => "unknown_quota",
                    AccountEligibility::Eligible if entry.near_exhaustion => "near_exhaustion",
                    AccountEligibility::Eligible => "eligible",
                };
                if eligibility == "unknown_quota" {
                    has_unknown_quota = true;
                }
                let effective_reset = entry.resets_at.map(unix_from_instant);
                let resets_at = window.and_then(|w| w.resets_at_unix);
                let throttled_until = entry.throttled_until.map(unix_from_instant);
                let is_winner = winner.as_deref() == Some(entry.account_id.as_str());
                let is_pinned = pinned == Some(entry.account_id.as_str());
                let reset_text = match effective_reset {
                    Some(at) => {
                        format!("{} ({})", format_rfc3339_unix(at), countdown(at - now_unix))
                    }
                    None => "unknown".to_owned(),
                };
                let retry = throttled_until.map_or_else(String::new, |until| {
                    format!("  retry {}", countdown(until - now_unix))
                });
                let tags = [
                    is_winner.then_some("  auto-selected"),
                    is_pinned.then_some("  pinned"),
                ]
                .into_iter()
                .flatten()
                .collect::<String>();
                let manual = manual_override.as_ref().map_or_else(String::new, |entry| {
                    let scope = reset_override_scope(entry.account_id.as_deref());
                    let note = if entry.account_id.is_some() {
                        reset_override_note(entry)
                    } else {
                        String::new()
                    };
                    format!("  manual_reset={} ({scope}){note}", entry.resets_at)
                });
                let burn = candidate
                    .learned_burn_rate_per_hour
                    .map_or_else(String::new, |rate| {
                        format!(
                            "  burn={:.2}%/h ({} samples)",
                            rate * 100.0,
                            candidate.burn_rate_samples
                        )
                    });
                let boost = if entry.burn_down_boost > 0.0 {
                    format!("  burn_down_boost={:.3}", entry.burn_down_boost)
                } else {
                    String::new()
                };
                text.push_str(&format!(
                    "  #{rank} {marker}{id}  {eligibility}  window={window}  used={used}  resets={reset_text}{retry}{manual}{burn}{boost}{tags}\n",
                    rank = index + 1,
                    marker = if is_winner { "> " } else { "" },
                    id = entry.account_id,
                    window = window
                        .and_then(|w| w.window_label.as_deref())
                        .unwrap_or("unknown"),
                    used = entry
                        .utilization
                        .map_or_else(|| "unknown".to_owned(), |u| format!("{:.0}%", u * 100.0)),
                    tags = tags,
                ));
                text.push_str(&detail_text(&details[position]));
                rows.push(json!({
                    "rank": index + 1,
                    "account_id": entry.account_id,
                    "label": account.label,
                    "eligibility": eligibility,
                    "window_label": window.and_then(|w| w.window_label.clone()),
                    "utilization": entry.utilization,
                    "resets_at": resets_at.map(format_rfc3339_unix),
                    "resets_in_seconds": resets_at.map(|at| (at - now_unix).max(0)),
                    "resets_in": resets_at.map(|at| countdown(at - now_unix)),
                    "effective_resets_at": effective_reset.map(format_rfc3339_unix),
                    "manual_reset_override": manual_override.as_ref().map(reset_override_json),
                    "learned_burn_rate_per_hour": candidate.learned_burn_rate_per_hour,
                    "burn_rate_samples": candidate.burn_rate_samples,
                    "burn_down_boost": entry.burn_down_boost,
                    "throttled_until": throttled_until.map(format_rfc3339_unix),
                    "is_auto_selected": is_winner,
                    "is_pinned": is_pinned,
                    "is_selected": account.is_selected,
                    // Desktop wire shape: unit-tagged windows with provenance,
                    // active reservations, limits and exhaustion warnings.
                    "detail": serde_json::to_value(&details[position])?,
                }));
            }
            let totals = totals_by_unit(
                complete
                    .iter()
                    .zip(details.iter())
                    .map(|(account, detail)| (account.id.as_str(), detail)),
            );
            text.push_str(&totals_text(&totals));
            providers_json.push(json!({
                "provider_id": provider,
                "selection_mode": mode_name(policy.mode),
                "pinned_account_id": policy.pinned_account_id,
                "auto_selected_account_id": winner,
                "provider_reset_override": provider_override.as_ref().map(reset_override_json),
                "accounts": rows,
                "totals_by_unit": serde_json::to_value(&totals)?,
            }));
        }

        if args.common.json {
            let notes: Vec<Value> = refresh_notes
                .iter()
                .map(|(provider, account, message)| {
                    json!({ "provider_id": provider, "account_id": account, "message": message })
                })
                .collect();
            print_json(&json!({
                "refreshed": args.refresh,
                "providers": providers_json,
                "refresh_notes": notes,
            }))
        } else {
            for (provider, account, message) in &refresh_notes {
                text.push_str(&format!("note: {provider}/{account}: {message}\n"));
            }
            if let Some(hint) = cache_only_unknown_quota_hint(args.refresh, has_unknown_quota) {
                text.push_str(hint);
                text.push('\n');
            }
            if text.is_empty() {
                text.push_str("no accounts registered\n");
            }
            print!("{text}");
            Ok(())
        }
    }

    fn fraction_text(value: Option<f64>) -> String {
        value.map_or_else(|| "-".to_owned(), |v| format!("{:.0}%", v * 100.0))
    }

    fn amount_text(value: f64) -> String {
        if value.fract() == 0.0 {
            format!("{value:.0}")
        } else {
            format!("{value:.2}")
        }
    }

    /// Indented detail lines for one account: local consumption/reservations
    /// with provenance, configured limits and exhaustion warnings.
    fn detail_text(detail: &AccountUsageDetail) -> String {
        let mut text = String::new();
        for window in &detail.windows {
            let consumed = window
                .consumed
                .map_or_else(|| "no signal".to_owned(), amount_text);
            text.push_str(&format!(
                "      window {} [{}] {consumed} {:?}  reserved={}  source={:?}\n",
                window.window_label,
                window.resets_at.as_deref().unwrap_or("reset unknown"),
                window.unit,
                amount_text(window.reserved),
                window.provenance,
            ));
        }
        if let Some(limits) = &detail.limits {
            text.push_str(&format!(
                "      limits soft={} hard={} reserve={} state={:?}\n",
                fraction_text(limits.soft_threshold),
                fraction_text(limits.hard_threshold),
                fraction_text(limits.reserve_floor),
                detail.limit_state,
            ));
        }
        for warning in &detail.warnings {
            text.push_str(&format!("      warning: {}\n", warning.message));
        }
        text
    }

    fn totals_text(totals: &[UnitTotal]) -> String {
        if totals.is_empty() {
            return String::new();
        }
        let mut text =
            String::from("  totals by unit (incomparable units are never summed together):\n");
        for total in totals {
            text.push_str(&format!(
                "    {:?}: consumed={} reserved={} accounts={}{}\n",
                total.unit,
                total.consumed.map_or_else(|| "n/a".to_owned(), amount_text),
                total.reserved.map_or_else(|| "n/a".to_owned(), amount_text),
                total.accounts,
                if total.excluded_stale > 0 {
                    format!(" stale_excluded={}", total.excluded_stale)
                } else {
                    String::new()
                },
            ));
        }
        text
    }

    // ---- limits --------------------------------------------------------

    fn limits(args: LimitsArgs) -> Result<()> {
        let context = AccountContext::resolve(&args.common)?;
        let account = context.find_account(&args.provider, &args.account_id)?;
        // Only the fields named on the command line change; every omitted limit
        // keeps its stored value, so `--soft` alone never drops `--hard`.
        let field = |set: Option<f64>, clear: bool| match (set, clear) {
            (Some(value), _) => LimitUpdate::Set(value),
            (None, true) => LimitUpdate::Clear,
            (None, false) => LimitUpdate::Keep,
        };
        let patch = if args.clear {
            LimitsPatch {
                soft_threshold: LimitUpdate::Clear,
                hard_threshold: LimitUpdate::Clear,
                reserve_floor: LimitUpdate::Clear,
            }
        } else {
            LimitsPatch {
                soft_threshold: field(args.soft, args.clear_soft),
                hard_threshold: field(args.hard, args.clear_hard),
                reserve_floor: field(args.reserve, args.clear_reserve_floor),
            }
        };
        if patch.is_noop() {
            bail!(
                "pass at least one of --soft, --hard, --reserve, --clear-soft, --clear-hard, --clear-reserve-floor (or --clear)"
            );
        }
        let mut store = AccountLimitsStore::load(&context.data_dir)
            .context("cannot load the account limits")?;
        let requested = store
            .update(
                &args.provider,
                &account.id,
                &account.account_incarnation,
                patch,
            )
            .context("cannot persist the account limits")?;
        if args.common.json {
            print_json(&json!({
                "provider_id": args.provider,
                "account_id": account.id,
                "limits": serde_json::to_value(requested)?,
                "effective_hard_ceiling": requested.hard_ceiling(),
            }))
        } else {
            if requested.is_empty() {
                println!("cleared limits of {} account {}", args.provider, account.id);
            } else {
                println!(
                    "{} account {}: soft={} hard={} reserve={}",
                    args.provider,
                    account.id,
                    fraction_text(requested.soft_threshold),
                    fraction_text(requested.hard_threshold),
                    fraction_text(requested.reserve_floor),
                );
            }
            Ok(())
        }
    }

    fn refresh_provider(
        context: &AccountContext,
        cache: &ObservedQuotaCache,
        provider: &str,
        complete: &[StoredAccountMetadata],
        notes: &mut Vec<(String, String, String)>,
    ) -> Result<()> {
        let adapter = context.adapter(provider)?;
        let needs_store = complete
            .iter()
            .any(|account| account.material == StoredAccountMaterial::CredentialStore);
        let store = needs_store.then(|| storage::default_store().ok()).flatten();
        let outcomes = observe_all_accounts_with_deadline(
            &context.registry,
            adapter.as_ref(),
            &[ObserveCategory::Quota],
            store.as_deref(),
            Some(Instant::now() + REFRESH_DEADLINE),
        )
        .with_context(|| format!("cannot observe {provider} accounts"))?;
        for outcome in outcomes {
            let note = |message: String| (provider.to_owned(), outcome.account_id.clone(), message);
            match outcome.result {
                Err(error) => notes.push(note(format!("observation failed: {error}"))),
                Ok(result) => match result.quota {
                    Some(quota) => match (quota.outcome, quota.content) {
                        (ObservationOutcome::Observed, Some(content)) => {
                            let snapshots = filter_account_snapshots(
                                content.snapshots,
                                &outcome.account_id,
                                &outcome.account_incarnation,
                            );
                            if snapshots.is_empty() {
                                notes.push(note(
                                    "the provider reported no quota windows".to_owned(),
                                ));
                            } else {
                                cache.record_all_for_incarnation(
                                    provider,
                                    Some(outcome.account_incarnation.as_str()),
                                    snapshots,
                                );
                            }
                        }
                        (ObservationOutcome::Failed { error }, _) => {
                            notes
                                .push(note(format!("quota observation failed: {}", error.message)));
                        }
                        (other, _) => notes.push(note(format!("quota not observed ({other:?})"))),
                    },
                    None => notes.push(note("quota was not reported".to_owned())),
                },
            }
        }
        let live: Vec<(String, String)> = complete
            .iter()
            .map(|account| (account.id.clone(), account.account_incarnation.clone()))
            .collect();
        cache.prune_stale_incarnations(provider, &live);
        cache.flush();
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn rfc3339_round_trips_and_honors_offsets() {
            assert_eq!(parse_rfc3339_unix("1970-01-01T00:00:00Z"), Some(0));
            assert_eq!(
                parse_rfc3339_unix("2026-12-28T10:00:00+09:00"),
                parse_rfc3339_unix("2026-12-28T01:00:00Z")
            );
            let unix = parse_rfc3339_unix("2026-12-28T10:15:30.250Z").expect("parse");
            assert_eq!(format_rfc3339_unix(unix), "2026-12-28T10:15:30Z");
            assert_eq!(parse_rfc3339_unix("not a time"), None);
            assert_eq!(parse_rfc3339_unix("2026-13-01T00:00:00Z"), None);
        }

        #[test]
        fn countdown_is_human_readable() {
            assert_eq!(countdown(0), "reset due");
            assert_eq!(countdown(45), "in 45s");
            assert_eq!(countdown(600), "in 10m");
            assert_eq!(countdown(3_900), "in 1h 05m");
            assert_eq!(countdown(190_000), "in 2d 4h");
        }

        #[test]
        fn account_ids_are_derived_and_deduplicated() {
            assert_eq!(derive_account_id(Some("Work Laptop!"), &[]), "work-laptop");
            assert_eq!(derive_account_id(None, &[]), "account");
        }

        #[test]
        fn list_hides_retired_providers_when_empty_and_keeps_them_when_explicit_or_populated() {
            let dir = tempfile::tempdir().expect("tempdir");
            let common = CommonArgs {
                data_dir: Some(dir.path().to_path_buf()),
                json: false,
            };
            let context = AccountContext::resolve(&common).expect("resolve context");
            let policies = context.policy_store().expect("policy store");

            // Unfiltered empty list omits retired providers and includes opencode-cli & grok-cli.
            let default_ids: Vec<String> = collect_list_entries(&context, &policies, None)
                .expect("collect default list")
                .into_iter()
                .map(|(id, _, _)| id)
                .collect();
            assert!(!default_ids.iter().any(|id| id == "cursor"));
            assert!(!default_ids.iter().any(|id| id == "gemini-cli"));
            assert!(default_ids.iter().any(|id| id == "grok-cli"));
            assert!(default_ids.iter().any(|id| id == "opencode-cli"));
            assert!(default_ids.iter().any(|id| id == "fireworks-nexus"));

            // Explicit filter still returns retired providers even when empty.
            for retired in RETIRED_PROVIDER_IDS {
                let filtered: Vec<String> =
                    collect_list_entries(&context, &policies, Some(retired))
                        .expect("collect filtered list")
                        .into_iter()
                        .map(|(id, _, _)| id)
                        .collect();
                assert_eq!(filtered, vec![(*retired).to_owned()]);
            }

            // Storing an account under a retired provider brings it back in unfiltered list.
            context
                .registry
                .begin_add(
                    "cursor",
                    "legacy",
                    "Legacy",
                    AuthKind::OAuth,
                    StoredAccountMaterial::VendorHome,
                )
                .expect("begin add");
            context
                .registry
                .complete_add("cursor", "legacy")
                .expect("complete add");
            let populated_ids: Vec<String> = collect_list_entries(&context, &policies, None)
                .expect("collect populated list")
                .into_iter()
                .map(|(id, _, _)| id)
                .collect();
            assert!(populated_ids.iter().any(|id| id == "cursor"));
            assert!(!populated_ids.iter().any(|id| id == "gemini-cli"));
        }

        #[test]
        fn cache_only_hint_appears_only_when_not_refreshed_and_unknown_quota_present() {
            assert_eq!(
                cache_only_unknown_quota_hint(false, true),
                Some("hint: showing cached ledger only; pass --refresh to probe live quotas")
            );
            assert_eq!(cache_only_unknown_quota_hint(false, false), None);
            assert_eq!(cache_only_unknown_quota_hint(true, true), None);
            assert_eq!(cache_only_unknown_quota_hint(true, false), None);
        }

        #[test]
        fn filter_account_snapshots_keeps_only_matching_account_and_stamps_incarnation() {
            let make_snapshot = |account_id: &str, util: f32| QuotaSnapshot {
                account_id: account_id.to_owned(),
                model: None,
                utilization: util,
                window_label: Some("monthly".to_owned()),
                resets_at: Some("2027-02-01T00:00:00Z".to_owned()),
                captured_at: "2027-01-01T00:00:00Z".to_owned(),
                source: coding_agent_manager_lib::model::QuotaSource::Api,
                account_incarnation: Some("stale-inc".to_owned()),
            };
            let filtered = filter_account_snapshots(
                vec![
                    make_snapshot("acc-a", 0.4),
                    make_snapshot("acc-b", 0.9),
                    make_snapshot("acc-a", 0.6),
                ],
                "acc-a",
                "inc-live",
            );
            assert_eq!(filtered.len(), 2);
            assert!(filtered.iter().all(|s| s.account_id == "acc-a"));
            assert!(filtered
                .iter()
                .all(|s| s.account_incarnation.as_deref() == Some("inc-live")));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::resolve_provider;

    #[test]
    fn aliases_resolve_to_canonical_provider_ids() {
        for (alias, canonical) in [
            ("codex", "codex-cli"),
            ("Claude", "claude-code"),
            ("agy", "antigravity-cli"),
            ("antigravity", "antigravity-cli"),
            ("vibe", "vibe-cli"),
            ("grok", "grok-cli"),
            ("grok-build", "grok-cli"),
            ("gemini", "gemini-cli"),
            ("cursor", "cursor"),
            ("copilot", "github-copilot"),
            ("github-copilot", "github-copilot"),
            ("deepseek", "deepseek-cli"),
            ("dsh", "deepseek-cli"),
            ("deepseek-cli", "deepseek-cli"),
            ("opencode", "opencode-cli"),
            ("opencode-cli", "opencode-cli"),
            ("fireworks", "fireworks-nexus"),
            ("fireworks-nexus", "fireworks-nexus"),
            ("nexus", "fireworks-nexus"),
        ] {
            assert_eq!(resolve_provider(alias).as_deref(), Ok(canonical));
        }
        assert!(resolve_provider("nope").is_err());
    }
}
