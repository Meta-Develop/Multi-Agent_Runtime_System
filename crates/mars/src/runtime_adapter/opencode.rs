//! Pure launch contract and environment helpers for OpenCode CLI (`opencode`).
//!
//! Protocol pin: OpenCode CLI **1.19.6**.
//! - Both access modes read the prompt from piped stdin.
//! - Non-interactive read-only Researcher/Auditor mode invokes
//!   `opencode run --pure --agent plan -m <model> [--variant <effort>]`
//!   with `OPENCODE_CONFIG_CONTENT` denying `edit`, `bash`, and `task`.
//! - Non-interactive writable terminal Worker mode uses `--auto` with
//!   `OPENCODE_CONFIG_CONTENT` denying `task` subagents under MARS outer
//!   managed-worktree confinement.
//! - Private state isolation binds `XDG_DATA_HOME`, `XDG_CONFIG_HOME`,
//!   `XDG_STATE_HOME`, and `XDG_CACHE_HOME` under the parent-owned staging root.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::Path;

use anyhow::{bail, Context, Result};

/// Pinned OpenCode CLI version target.
#[allow(dead_code)]
pub const PROTOCOL_VERSION: &str = "1.19.6";

const MAX_MODEL_ID_LEN: usize = 128;
const MIN_TOKEN_BYTES: usize = 16;
const MAX_TOKEN_BYTES: usize = 64 * 1024;
const API_KEY_FILE: &str = "api-key";

/// Default immutable read-only argument template for OpenCode CLI.
/// When `{effort}` is unset/empty, the adapter renderer drops `--variant`.
pub fn immutable_argument_template() -> Vec<String> {
    [
        "run",
        "--pure",
        "--agent",
        "plan",
        "-m",
        "{model}",
        "--variant",
        "{effort}",
    ]
    .into_iter()
    .map(str::to_string)
    .collect()
}

/// Immutable writable argument template for a terminal Worker inside a
/// managed child worktree.
pub fn writable_argument_template() -> Vec<String> {
    [
        "run",
        "--pure",
        "--auto",
        "-m",
        "{model}",
        "--variant",
        "{effort}",
    ]
    .into_iter()
    .map(str::to_string)
    .collect()
}

/// Validate a conservative OpenCode model identifier (supports provider prefixes
/// such as `opencode/claude-sonnet-4-6`).
pub fn validate_model(model: Option<&str>) -> Result<&str> {
    let model = model.context("OpenCode launch requires an explicit model id")?;
    let mut chars = model.chars();
    let Some(first) = chars.next() else {
        bail!("OpenCode model id is empty");
    };
    if !first.is_ascii_alphanumeric()
        || model.contains("..")
        || !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '-' | '/'))
        || model.len() > MAX_MODEL_ID_LEN
    {
        bail!("OpenCode model id is not a conservative provider slug");
    }
    Ok(model)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Provider {
    Zen,
    Fireworks,
}

impl Provider {
    #[cfg(target_os = "linux")]
    pub(crate) fn provider_id(self) -> &'static str {
        match self {
            Self::Zen => crate::account_authority::OPENCODE_CLI_PROVIDER_ID,
            Self::Fireworks => crate::account_authority::FIREWORKS_NEXUS_PROVIDER_ID,
        }
    }

    fn key(self) -> &'static str {
        match self {
            Self::Zen => "opencode",
            Self::Fireworks => "fireworks-ai",
        }
    }
}

pub(crate) fn fireworks_model(model: Option<&str>) -> Result<String> {
    let raw = model.context("Fireworks Nexus requires an explicit model")?;
    let slug = raw.strip_prefix("fireworks-ai/").unwrap_or(raw);
    let leaf = slug
        .strip_prefix("accounts/fireworks/models/")
        .unwrap_or(slug);
    validate_model(Some(leaf))?;
    if leaf.contains('/') {
        bail!("Fireworks Nexus requires a Fireworks model slug");
    }
    Ok(format!("fireworks-ai/{slug}"))
}

/// Validate an optional reasoning effort passed to `--variant`.
pub fn validate_effort(effort: Option<&str>) -> Result<Option<&str>> {
    let Some(effort) = effort.filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    if !matches!(
        effort,
        "none" | "minimal" | "low" | "medium" | "high" | "xhigh" | "max"
    ) {
        bail!("OpenCode reasoning effort {effort:?} is not a canonical effort level");
    }
    Ok(Some(effort))
}

pub fn token_acceptable(value: &str) -> bool {
    (MIN_TOKEN_BYTES..=MAX_TOKEN_BYTES).contains(&value.len())
        && !value.bytes().any(|byte| byte.is_ascii_control())
}

/// Apply private XDG isolation and non-interactive OpenCode privacy variables.
pub fn apply_base_environment(
    xdg_data_home: &Path,
    xdg_config_home: &Path,
    xdg_state_home: &Path,
    xdg_cache_home: &Path,
    environment: &mut BTreeMap<String, String>,
) -> Result<()> {
    let to_utf8 = |path: &Path, label: &str| -> Result<String> {
        path.to_str()
            .filter(|value| !value.is_empty())
            .map(str::to_string)
            .with_context(|| format!("private {label} is not valid UTF-8"))
    };
    environment.insert(
        "XDG_DATA_HOME".to_string(),
        to_utf8(xdg_data_home, "XDG_DATA_HOME")?,
    );
    environment.insert(
        "XDG_CONFIG_HOME".to_string(),
        to_utf8(xdg_config_home, "XDG_CONFIG_HOME")?,
    );
    environment.insert(
        "XDG_STATE_HOME".to_string(),
        to_utf8(xdg_state_home, "XDG_STATE_HOME")?,
    );
    environment.insert(
        "XDG_CACHE_HOME".to_string(),
        to_utf8(xdg_cache_home, "XDG_CACHE_HOME")?,
    );
    environment.insert("OPENCODE_DISABLE_AUTOUPDATE".to_string(), "1".to_string());
    environment.insert(
        "OPENCODE_DISABLE_DEFAULT_PLUGINS".to_string(),
        "1".to_string(),
    );
    environment.insert("OPENCODE_DISABLE_CLAUDE_CODE".to_string(), "1".to_string());
    environment.insert(
        "OPENCODE_EXPERIMENTAL_BACKGROUND_SUBAGENTS".to_string(),
        "0".to_string(),
    );
    environment.insert("NO_COLOR".to_string(), "1".to_string());
    environment.insert("TERM".to_string(), "dumb".to_string());
    Ok(())
}

/// Build the `OPENCODE_CONFIG_CONTENT` JSON payload enforcing permission
/// confinement (denying `edit`, `bash`, and `task` in read-only mode; denying
/// `task` subagents in writable mode) and optionally pointing OpenCode at the
/// Lima host relay.
pub fn config_content(read_only: bool, host_relay: Option<(SocketAddr, &str)>) -> Result<String> {
    config_content_for_provider(read_only, Provider::Zen, host_relay)
}

pub(crate) fn config_content_for_provider(
    read_only: bool,
    provider: Provider,
    host_relay: Option<(SocketAddr, &str)>,
) -> Result<String> {
    let permission = if read_only {
        serde_json::json!({
            "edit": "deny",
            "bash": "deny",
            "task": "deny",
        })
    } else {
        serde_json::json!({
            "task": "deny",
        })
    };
    let mut payload = serde_json::Map::new();
    payload.insert("permission".to_string(), permission);
    if provider == Provider::Fireworks {
        payload.insert(
            "enabled_providers".into(),
            serde_json::json!([provider.key()]),
        );
    }
    if let Some((address, token)) = host_relay {
        if !token_acceptable(token) {
            bail!("Lima host OpenCode relay token is outside safe bounds");
        }
        payload.insert(
            "provider".to_string(),
            serde_json::json!({
                (provider.key()): {
                    "options": {
                        "baseURL": format!("http://{address}/v1"),
                        "apiKey": token,
                    }
                }
            }),
        );
    }
    serde_json::to_string(&serde_json::Value::Object(payload))
        .context("encode OPENCODE_CONFIG_CONTENT")
}

/// Build the `OPENCODE_CONFIG_CONTENT` JSON payload pointing OpenCode at the
/// Lima host relay while preserving permission confinement.
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
pub fn host_relay_config_content(
    address: SocketAddr,
    token: &str,
    read_only: bool,
) -> Result<String> {
    config_content(read_only, Some((address, token)))
}

/// Configure zero-credential Lima host-relay routing for OpenCode CLI.
/// Strips `OPENCODE_API_KEY` and injects `OPENCODE_CONFIG_CONTENT`.
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
pub fn apply_host_relay_token_environment(
    environment: &mut BTreeMap<String, String>,
    address: SocketAddr,
    token: &str,
    read_only: bool,
) -> Result<()> {
    apply_provider_relay(environment, Provider::Zen, address, token, read_only)
}

pub(crate) fn apply_provider_relay(
    environment: &mut BTreeMap<String, String>,
    provider: Provider,
    address: SocketAddr,
    token: &str,
    read_only: bool,
) -> Result<()> {
    let config_content = config_content_for_provider(read_only, provider, Some((address, token)))?;
    environment.remove("FIREWORKS_API_KEY");
    environment.remove("OPENCODE_API_KEY");
    environment.insert("OPENCODE_DISABLE_AUTOUPDATE".to_string(), "1".to_string());
    environment.insert(
        "OPENCODE_DISABLE_DEFAULT_PLUGINS".to_string(),
        "1".to_string(),
    );
    environment.insert("OPENCODE_DISABLE_CLAUDE_CODE".to_string(), "1".to_string());
    environment.insert(
        "OPENCODE_EXPERIMENTAL_BACKGROUND_SUBAGENTS".to_string(),
        "0".to_string(),
    );
    environment.insert("OPENCODE_CONFIG_CONTENT".to_string(), config_content);
    Ok(())
}

/// Apply the active Linux Lima host relay for `opencode-cli`, if present.
/// Returns `Ok(true)` when a verified relay was applied, `Ok(false)` when no
/// host relay is active.
#[cfg(target_os = "linux")]
pub fn apply_host_relay_environment(
    environment: &mut BTreeMap<String, String>,
    read_only: bool,
) -> Result<bool> {
    let Some(relay) =
        crate::macos_vm_cam::active_relay_for(crate::account_authority::OPENCODE_CLI_PROVIDER_ID)
    else {
        return Ok(false);
    };
    relay.verify_ready()?;
    let token = std::str::from_utf8(relay.token.expose())
        .context("Lima host OpenCode relay token is not valid UTF-8")?;
    apply_host_relay_token_environment(environment, relay.address, token, read_only)?;
    Ok(true)
}

/// Read an owner-only (`0600`) `api-key` file from a verified managed
/// `opencode-cli` `VendorHome` directory without following symlinks.
#[cfg_attr(not(any(unix, test)), allow(dead_code))]
pub fn read_managed_home_api_key(managed_home: &Path) -> Result<Option<String>> {
    use std::io::Read;

    let path = managed_home.join(API_KEY_FILE);
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
    }
    let file = match options.open(&path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error)
                .with_context(|| format!("failed to open OpenCode api-key {}", path.display()));
        }
    };
    let opened = file.metadata().with_context(|| {
        format!(
            "failed to inspect opened OpenCode api-key {}",
            path.display()
        )
    })?;
    if !opened.is_file() {
        bail!("OpenCode api-key {} is not a regular file", path.display());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        // SAFETY: geteuid has no preconditions and cannot fail.
        if opened.uid() != unsafe { libc::geteuid() } {
            bail!(
                "OpenCode api-key {} must be owned by the current user",
                path.display()
            );
        }
        if opened.permissions().mode() & 0o077 != 0 {
            bail!(
                "OpenCode api-key {} must be owner-only (0600)",
                path.display()
            );
        }
    }
    if usize::try_from(opened.len()).map_or(true, |len| len > MAX_TOKEN_BYTES) {
        bail!(
            "OpenCode api-key {} exceeds {MAX_TOKEN_BYTES} bytes",
            path.display()
        );
    }
    let mut raw = zeroize::Zeroizing::new(Vec::new());
    file.take(MAX_TOKEN_BYTES as u64 + 1)
        .read_to_end(&mut raw)
        .with_context(|| format!("failed to read OpenCode api-key {}", path.display()))?;
    if raw.len() > MAX_TOKEN_BYTES {
        bail!(
            "OpenCode api-key {} exceeds {MAX_TOKEN_BYTES} bytes",
            path.display()
        );
    }
    let text = std::str::from_utf8(&raw)
        .context("OpenCode api-key file is not valid UTF-8")?
        .trim();
    if !token_acceptable(text) {
        bail!("OpenCode api-key is empty, too short, or contains control characters");
    }
    Ok(Some(text.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn fireworks_models_stay_on_provider() -> Result<()> {
        for slug in ["test-model", "accounts/fireworks/models/test-model"] {
            let expected = format!("fireworks-ai/{slug}");
            assert_eq!(fireworks_model(Some(slug))?, expected);
            assert_eq!(fireworks_model(Some(&expected))?, expected);
        }
        for invalid in ["opencode/test", "fireworks-ai/", "a/../b", "--flag", "a b"] {
            assert!(fireworks_model(Some(invalid)).is_err());
        }
        Ok(())
    }

    #[test]
    fn templates_enforce_pure_and_auto_distinction() {
        let ro = immutable_argument_template();
        assert_eq!(
            ro,
            vec![
                "run",
                "--pure",
                "--agent",
                "plan",
                "-m",
                "{model}",
                "--variant",
                "{effort}",
            ]
        );
        assert!(!ro.contains(&"--auto".to_string()));

        let rw = writable_argument_template();
        assert_eq!(
            rw,
            vec![
                "run",
                "--pure",
                "--auto",
                "-m",
                "{model}",
                "--variant",
                "{effort}",
            ]
        );
        assert!(!rw.contains(&"--agent".to_string()));
        assert!(!token_acceptable("short-token-15b"));
        assert!(token_acceptable("valid-token-16by"));
    }

    #[test]
    fn host_relay_env_strips_api_key_and_writes_config_content() -> Result<()> {
        let mut env = BTreeMap::from([(
            "OPENCODE_API_KEY".to_string(),
            "oc_ambient_leak_012345".to_string(),
        )]);
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 5, 2)), 4343);
        apply_host_relay_token_environment(
            &mut env,
            addr,
            "opencode-relay-bearer-token-0123",
            true,
        )?;
        assert!(!env.contains_key("OPENCODE_API_KEY"));
        assert_eq!(
            env.get("OPENCODE_DISABLE_AUTOUPDATE").map(String::as_str),
            Some("1")
        );
        assert_eq!(
            env.get("OPENCODE_DISABLE_DEFAULT_PLUGINS")
                .map(String::as_str),
            Some("1")
        );
        let content = env
            .get("OPENCODE_CONFIG_CONTENT")
            .context("missing OPENCODE_CONFIG_CONTENT")?;
        let parsed: serde_json::Value = serde_json::from_str(content)?;
        assert_eq!(
            parsed["provider"]["opencode"]["options"]["baseURL"],
            "http://192.168.5.2:4343/v1"
        );
        assert_eq!(
            parsed["provider"]["opencode"]["options"]["apiKey"],
            "opencode-relay-bearer-token-0123"
        );
        assert_eq!(
            parsed["permission"],
            serde_json::json!({"edit": "deny", "bash": "deny", "task": "deny"})
        );

        let mut rw_env = BTreeMap::new();
        apply_host_relay_token_environment(
            &mut rw_env,
            addr,
            "opencode-relay-bearer-token-0123",
            false,
        )?;
        let rw_parsed: serde_json::Value =
            serde_json::from_str(rw_env.get("OPENCODE_CONFIG_CONTENT").unwrap())?;
        assert_eq!(rw_parsed["permission"], serde_json::json!({"task": "deny"}));

        let local_ro: serde_json::Value = serde_json::from_str(&config_content(true, None)?)?;
        assert_eq!(
            local_ro["permission"],
            serde_json::json!({"edit": "deny", "bash": "deny", "task": "deny"})
        );
        assert!(local_ro.get("provider").is_none());

        let local_rw: serde_json::Value = serde_json::from_str(&config_content(false, None)?)?;
        assert_eq!(local_rw["permission"], serde_json::json!({"task": "deny"}));
        assert!(local_rw.get("provider").is_none());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn read_managed_home_api_key_enforces_0600() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir()?;
        let api_key = dir.path().join("api-key");
        std::fs::write(&api_key, "oc_secret_key_01234567\n")?;
        std::fs::set_permissions(&api_key, std::fs::Permissions::from_mode(0o644))?;
        assert!(read_managed_home_api_key(dir.path()).is_err());

        std::fs::set_permissions(&api_key, std::fs::Permissions::from_mode(0o600))?;
        assert_eq!(
            read_managed_home_api_key(dir.path())?,
            Some("oc_secret_key_01234567".to_string())
        );
        Ok(())
    }
}
