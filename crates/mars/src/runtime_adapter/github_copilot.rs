//! Pure launch contract and environment helpers for GitHub Copilot CLI (`copilot`).
//!
//! Protocol pin: GitHub Copilot CLI **1.0.129**.
//! - Non-interactive read-only Researcher/Auditor mode restricts available tools to
//!   read-only inspection (`--no-auto-update --disable-builtin-mcps --disallow-temp-dir
//!   --no-ask-user --available-tools view grep glob`).
//! - Non-interactive writable terminal Worker mode uses `--allow-all-tools` with
//!   `--excluded-tools task` and `--disallow-temp-dir` (never `--allow-all`, which
//!   would disable path/URL verification) under MARS outer managed-worktree confinement.
//! - Private state isolation binds `COPILOT_HOME` and `COPILOT_CACHE_HOME` under the
//!   parent-owned staging root and disables auto-updates (`COPILOT_AUTO_UPDATE=false`).

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::Path;

use anyhow::{bail, Context, Result};

/// Pinned GitHub Copilot CLI version target.
#[allow(dead_code)]
pub const PROTOCOL_VERSION: &str = "1.0.129";
/// Read-only inspection tools permitted for Researcher/Auditor launches.
#[allow(dead_code)]
pub const READ_ONLY_TOOLS: [&str; 3] = ["view", "grep", "glob"];

const MAX_MODEL_ID_LEN: usize = 128;
const MIN_TOKEN_BYTES: usize = 16;
const MAX_TOKEN_BYTES: usize = 64 * 1024;
const OAUTH_TOKEN_FILE: &str = "oauth-token";
const API_KEY_FILE: &str = "api-key";

/// Default immutable read-only argument template for GitHub Copilot CLI.
pub fn immutable_argument_template() -> Vec<String> {
    [
        "--no-auto-update",
        "--disable-builtin-mcps",
        "--disallow-temp-dir",
        "--no-ask-user",
        "--available-tools",
        "view",
        "grep",
        "glob",
        "--model",
        "{model}",
        "-p",
        "{prompt_text}",
    ]
    .into_iter()
    .map(str::to_string)
    .collect()
}

/// Immutable writable argument template for a terminal Worker inside a
/// managed child worktree.
pub fn writable_argument_template() -> Vec<String> {
    [
        "--no-auto-update",
        "--disable-builtin-mcps",
        "--disallow-temp-dir",
        "--no-ask-user",
        "--excluded-tools",
        "task",
        "--allow-all-tools",
        "--model",
        "{model}",
        "-p",
        "{prompt_text}",
    ]
    .into_iter()
    .map(str::to_string)
    .collect()
}

/// Validate a conservative GitHub Copilot model identifier.
pub fn validate_model(model: Option<&str>) -> Result<&str> {
    let model = model.context("GitHub Copilot launch requires an explicit model id")?;
    let mut chars = model.chars();
    let Some(first) = chars.next() else {
        bail!("GitHub Copilot model id is empty");
    };
    if !first.is_ascii_alphanumeric()
        || model.contains("..")
        || !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '-' | '/'))
        || model.len() > MAX_MODEL_ID_LEN
    {
        bail!("GitHub Copilot model id is not a conservative provider slug");
    }
    Ok(model)
}

pub fn token_acceptable(value: &str) -> bool {
    (MIN_TOKEN_BYTES..=MAX_TOKEN_BYTES).contains(&value.len())
        && !value.bytes().any(|byte| byte.is_ascii_control())
}

/// Apply private isolation and non-interactive terminal environment variables.
pub fn apply_base_environment(
    copilot_home: &Path,
    copilot_cache_home: &Path,
    environment: &mut BTreeMap<String, String>,
) -> Result<()> {
    let home = copilot_home
        .to_str()
        .filter(|value| !value.is_empty())
        .context("private COPILOT_HOME is not valid UTF-8")?;
    let cache = copilot_cache_home
        .to_str()
        .filter(|value| !value.is_empty())
        .context("private COPILOT_CACHE_HOME is not valid UTF-8")?;
    environment.insert("COPILOT_HOME".to_string(), home.to_string());
    environment.insert("COPILOT_CACHE_HOME".to_string(), cache.to_string());
    environment.insert("COPILOT_AUTO_UPDATE".to_string(), "false".to_string());
    environment.insert("NO_COLOR".to_string(), "1".to_string());
    environment.insert("TERM".to_string(), "dumb".to_string());
    Ok(())
}

/// Configure zero-credential Lima host-relay routing for GitHub Copilot CLI.
/// Strips any GitHub token variables so Copilot routes strictly through the
/// ephemeral host broker using the per-run bearer token.
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
pub fn apply_host_relay_token_environment(
    environment: &mut BTreeMap<String, String>,
    address: SocketAddr,
    token: &str,
) -> Result<()> {
    if !token_acceptable(token) {
        bail!("Lima host GitHub Copilot relay token is outside safe bounds");
    }
    environment.remove("COPILOT_GITHUB_TOKEN");
    environment.remove("GH_TOKEN");
    environment.remove("GITHUB_TOKEN");
    environment.insert("COPILOT_OFFLINE".to_string(), "true".to_string());
    environment.insert("COPILOT_AUTO_UPDATE".to_string(), "false".to_string());
    environment.insert("COPILOT_PROVIDER_TYPE".to_string(), "openai".to_string());
    environment.insert(
        "COPILOT_PROVIDER_BASE_URL".to_string(),
        format!("http://{address}"),
    );
    environment.insert(
        "COPILOT_PROVIDER_BEARER_TOKEN".to_string(),
        token.to_string(),
    );
    Ok(())
}

/// Apply the active Linux Lima host relay for `github-copilot`, if present.
/// Returns `Ok(true)` when a verified relay was applied, `Ok(false)` when no
/// host relay is active.
#[cfg(target_os = "linux")]
pub fn apply_host_relay_environment(environment: &mut BTreeMap<String, String>) -> Result<bool> {
    let Some(relay) =
        crate::macos_vm_cam::active_relay_for(crate::account_authority::GITHUB_COPILOT_PROVIDER_ID)
    else {
        return Ok(false);
    };
    relay.verify_ready()?;
    let token = std::str::from_utf8(relay.token.expose())
        .context("Lima host GitHub Copilot relay token is not valid UTF-8")?;
    apply_host_relay_token_environment(environment, relay.address, token)?;
    Ok(true)
}

/// Read an owner-only (`0600`) token file (`oauth-token`, then `api-key`) from
/// a verified managed `github-copilot` `VendorHome` directory without following
/// symlinks.
#[cfg_attr(not(any(unix, test)), allow(dead_code))]
pub fn read_managed_home_token(managed_home: &Path) -> Result<Option<String>> {
    for name in [OAUTH_TOKEN_FILE, API_KEY_FILE] {
        if let Some(token) = read_private_secret_file(&managed_home.join(name), name)? {
            return Ok(Some(token));
        }
    }
    Ok(None)
}

fn read_private_secret_file(path: &Path, label: &str) -> Result<Option<String>> {
    use std::io::Read;

    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
    }
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error).with_context(|| {
                format!("failed to open GitHub Copilot {label} {}", path.display())
            });
        }
    };
    let opened = file.metadata().with_context(|| {
        format!(
            "failed to inspect opened GitHub Copilot {label} {}",
            path.display()
        )
    })?;
    if !opened.is_file() {
        bail!(
            "GitHub Copilot {label} {} is not a regular file",
            path.display()
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        // SAFETY: geteuid has no preconditions and cannot fail.
        if opened.uid() != unsafe { libc::geteuid() } {
            bail!(
                "GitHub Copilot {label} {} must be owned by the current user",
                path.display()
            );
        }
        if opened.permissions().mode() & 0o077 != 0 {
            bail!(
                "GitHub Copilot {label} {} must be owner-only (0600)",
                path.display()
            );
        }
    }
    if usize::try_from(opened.len()).map_or(true, |len| len > MAX_TOKEN_BYTES) {
        bail!(
            "GitHub Copilot {label} {} exceeds {MAX_TOKEN_BYTES} bytes",
            path.display()
        );
    }
    let mut raw = zeroize::Zeroizing::new(Vec::new());
    file.take(MAX_TOKEN_BYTES as u64 + 1)
        .read_to_end(&mut raw)
        .with_context(|| format!("failed to read GitHub Copilot {label} {}", path.display()))?;
    if raw.len() > MAX_TOKEN_BYTES {
        bail!(
            "GitHub Copilot {label} {} exceeds {MAX_TOKEN_BYTES} bytes",
            path.display()
        );
    }
    let text = std::str::from_utf8(&raw)
        .context("GitHub Copilot token file is not valid UTF-8")?
        .trim();
    if !token_acceptable(text) {
        bail!("GitHub Copilot {label} token is empty, too short, or contains control characters");
    }
    Ok(Some(text.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn templates_enforce_read_only_vs_writable_tools() {
        let ro = immutable_argument_template();
        assert_eq!(
            ro,
            vec![
                "--no-auto-update",
                "--disable-builtin-mcps",
                "--disallow-temp-dir",
                "--no-ask-user",
                "--available-tools",
                "view",
                "grep",
                "glob",
                "--model",
                "{model}",
                "-p",
                "{prompt_text}",
            ]
        );
        assert!(!ro.contains(&"--allow-all".to_string()));
        assert!(!ro.contains(&"--allow-all-tools".to_string()));

        let rw = writable_argument_template();
        assert_eq!(
            rw,
            vec![
                "--no-auto-update",
                "--disable-builtin-mcps",
                "--disallow-temp-dir",
                "--no-ask-user",
                "--excluded-tools",
                "task",
                "--allow-all-tools",
                "--model",
                "{model}",
                "-p",
                "{prompt_text}",
            ]
        );
        assert!(!rw.contains(&"--allow-all".to_string()));
        assert!(!rw.contains(&"--available-tools".to_string()));
        assert!(!token_acceptable("short-token-15b"));
        assert!(token_acceptable("valid-token-16by"));
    }

    #[test]
    fn host_relay_env_strips_github_tokens_and_injects_relay_fields() -> Result<()> {
        let mut env = BTreeMap::from([
            ("COPILOT_GITHUB_TOKEN".to_string(), "gho_leak".to_string()),
            ("GH_TOKEN".to_string(), "ghp_leak".to_string()),
            ("GITHUB_TOKEN".to_string(), "ghs_leak".to_string()),
        ]);
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 5, 2)), 4242);
        apply_host_relay_token_environment(&mut env, addr, "copilot-relay-bearer-token-0123")?;
        assert!(!env.contains_key("COPILOT_GITHUB_TOKEN"));
        assert!(!env.contains_key("GH_TOKEN"));
        assert!(!env.contains_key("GITHUB_TOKEN"));
        assert_eq!(env.get("COPILOT_OFFLINE").map(String::as_str), Some("true"));
        assert_eq!(
            env.get("COPILOT_AUTO_UPDATE").map(String::as_str),
            Some("false")
        );
        assert_eq!(
            env.get("COPILOT_PROVIDER_TYPE").map(String::as_str),
            Some("openai")
        );
        assert_eq!(
            env.get("COPILOT_PROVIDER_BASE_URL").map(String::as_str),
            Some("http://192.168.5.2:4242")
        );
        assert_eq!(
            env.get("COPILOT_PROVIDER_BEARER_TOKEN").map(String::as_str),
            Some("copilot-relay-bearer-token-0123")
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn read_managed_home_token_prefers_oauth_and_enforces_0600() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir()?;
        let api_key = dir.path().join("api-key");
        std::fs::write(&api_key, "ghu_api_key_token_012345\n")?;
        std::fs::set_permissions(&api_key, std::fs::Permissions::from_mode(0o644))?;
        assert!(read_managed_home_token(dir.path()).is_err());

        std::fs::set_permissions(&api_key, std::fs::Permissions::from_mode(0o600))?;
        assert_eq!(
            read_managed_home_token(dir.path())?,
            Some("ghu_api_key_token_012345".to_string())
        );

        let oauth = dir.path().join("oauth-token");
        std::fs::write(&oauth, "gho_oauth_token_987654\n")?;
        std::fs::set_permissions(&oauth, std::fs::Permissions::from_mode(0o600))?;
        assert_eq!(
            read_managed_home_token(dir.path())?,
            Some("gho_oauth_token_987654".to_string())
        );
        Ok(())
    }
}
