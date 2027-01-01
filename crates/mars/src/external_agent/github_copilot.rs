//! Parent-held GitHub Copilot CLI (`copilot`) launch staging and credential custody.
//!
//! Each attempt receives private `0700` `COPILOT_HOME`, `COPILOT_CACHE_HOME`,
//! `HOME`, and `TMPDIR` below the output staging root.
//! - On Linux with an active Lima host relay for `github-copilot`, verifies
//!   relay readiness fail-closed, strips all GitHub tokens, and configures
//!   `COPILOT_OFFLINE=true`, `COPILOT_PROVIDER_TYPE=openai`,
//!   `COPILOT_PROVIDER_BASE_URL`, and `COPILOT_PROVIDER_BEARER_TOKEN` with zero
//!   guest credentials.
//! - When running locally with a CAM `github-copilot` account (no VM relay),
//!   reads `COPILOT_GITHUB_TOKEN` from the verified managed `VendorHome` `0600`
//!   `oauth-token` or `api-key` file (or ambient `COPILOT_GITHUB_TOKEN` when
//!   unmanaged).

use super::*;

#[cfg(any(target_os = "linux", all(test, unix)))]
struct HostRelayEnvironment {
    address: std::net::SocketAddr,
    token: zeroize::Zeroizing<String>,
}

/// Held private directories for one GitHub Copilot attempt.
pub(super) struct GithubCopilotStaging {
    home: SecureOutputRoot,
    cache: SecureOutputRoot,
    tmp: SecureOutputRoot,
    redaction_tokens: Vec<String>,
    #[cfg(any(target_os = "linux", all(test, unix)))]
    host_relay: Option<HostRelayEnvironment>,
    local_token: Option<zeroize::Zeroizing<String>>,
}

impl GithubCopilotStaging {
    /// Token values to register with [`CredentialRedactor`] before launch.
    pub(super) fn redaction_tokens(&self) -> &[String] {
        &self.redaction_tokens
    }

    /// Removes the private directories only after target quiescence.
    pub(super) fn cleanup(self) -> Result<()> {
        for directory in [self.tmp, self.cache, self.home] {
            directory
                .verify_path_identity()
                .context("staged GitHub Copilot directory identity changed before removal")?;
            fs::remove_dir_all(directory.path()).with_context(|| {
                format!(
                    "failed to remove staged GitHub Copilot directory {}",
                    directory.path().display()
                )
            })?;
        }
        Ok(())
    }
}

thread_local! {
    static ASSIGNED_ACCOUNT_HOME: std::cell::RefCell<Option<PathBuf>> =
        const { std::cell::RefCell::new(None) };
}

#[must_use = "the assignment ends when the guard is dropped"]
pub(crate) struct AssignedGithubCopilotAccountHome {
    previous: Option<PathBuf>,
}

impl Drop for AssignedGithubCopilotAccountHome {
    fn drop(&mut self) {
        let previous = self.previous.take();
        ASSIGNED_ACCOUNT_HOME.with(|slot| *slot.borrow_mut() = previous);
    }
}

#[cfg_attr(
    not(any(target_os = "linux", target_os = "macos", test)),
    allow(dead_code)
)]
pub(crate) fn assign_managed_account_home(home: &Path) -> Result<AssignedGithubCopilotAccountHome> {
    if !home.is_absolute() {
        bail!("managed GitHub Copilot account home must be an absolute path");
    }
    let previous = ASSIGNED_ACCOUNT_HOME.with(|slot| slot.borrow_mut().replace(home.to_path_buf()));
    Ok(AssignedGithubCopilotAccountHome { previous })
}

fn assigned_account_home() -> Option<PathBuf> {
    ASSIGNED_ACCOUNT_HOME.with(|slot| slot.borrow().clone())
}

/// Checks whether a live host-relayed or local GitHub Copilot credential is available on Linux.
#[cfg(target_os = "linux")]
pub(crate) fn has_usable_credential() -> bool {
    if let Some(relay) =
        crate::macos_vm_cam::active_relay_for(crate::account_authority::GITHUB_COPILOT_PROVIDER_ID)
    {
        return relay.verify_ready().is_ok();
    }
    ["COPILOT_GITHUB_TOKEN", "GH_TOKEN", "GITHUB_TOKEN"]
        .into_iter()
        .any(|key| {
            std::env::var(key)
                .ok()
                .is_some_and(|v| crate::runtime_adapter::github_copilot::token_acceptable(&v))
        })
}

/// Stages private `0700` Copilot directories below `staging_root`.
pub(super) fn stage(staging_root: &mut SecureOutputRoot) -> Result<GithubCopilotStaging> {
    #[cfg(target_os = "linux")]
    if let Some(relay) =
        crate::macos_vm_cam::active_relay_for(crate::account_authority::GITHUB_COPILOT_PROVIDER_ID)
    {
        relay.verify_ready()?;
        let token = std::str::from_utf8(relay.token.expose())
            .context("Lima host GitHub Copilot relay token is not valid UTF-8")?;
        return stage_host_relay(staging_root, relay.address, token);
    }
    let local_token = match assigned_account_home() {
        Some(home) => crate::runtime_adapter::github_copilot::read_managed_home_token(&home)?
            .map(zeroize::Zeroizing::new),
        None => {
            #[cfg(test)]
            {
                None
            }
            #[cfg(not(test))]
            {
                ["COPILOT_GITHUB_TOKEN", "GH_TOKEN", "GITHUB_TOKEN"]
                    .into_iter()
                    .find_map(|key| std::env::var(key).ok())
                    .filter(|v| crate::runtime_adapter::github_copilot::token_acceptable(v))
                    .map(zeroize::Zeroizing::new)
            }
        }
    };
    stage_dirs(staging_root, None, local_token)
}

#[cfg(any(target_os = "linux", all(test, unix)))]
pub(super) fn stage_host_relay(
    staging_root: &mut SecureOutputRoot,
    address: std::net::SocketAddr,
    token: &str,
) -> Result<GithubCopilotStaging> {
    if !crate::runtime_adapter::github_copilot::token_acceptable(token) {
        bail!("Lima host GitHub Copilot relay token is outside safe bounds");
    }
    stage_dirs(
        staging_root,
        Some(HostRelayEnvironment {
            address,
            token: zeroize::Zeroizing::new(token.to_string()),
        }),
        None,
    )
}

fn stage_dirs(
    staging_root: &mut SecureOutputRoot,
    #[cfg(any(target_os = "linux", all(test, unix)))] host_relay: Option<HostRelayEnvironment>,
    #[cfg(not(any(target_os = "linux", all(test, unix))))] _host_relay: Option<()>,
    local_token: Option<zeroize::Zeroizing<String>>,
) -> Result<GithubCopilotStaging> {
    staging_root.verify_path_identity()?;
    let home = staging_root
        .create_child(OsStr::new("copilot-home"))
        .context("failed to stage the private COPILOT_HOME")?;
    let cache = staging_root
        .create_child(OsStr::new("copilot-cache"))
        .context("failed to stage the private COPILOT_CACHE_HOME")?;
    let tmp = staging_root
        .create_child(OsStr::new("copilot-tmp"))
        .context("failed to stage the private Copilot TMPDIR")?;
    let mut redaction_tokens = Vec::new();
    #[cfg(any(target_os = "linux", all(test, unix)))]
    if let Some(relay) = &host_relay {
        redaction_tokens.push(relay.token.as_str().to_string());
    }
    if let Some(token) = &local_token {
        redaction_tokens.push(token.as_str().to_string());
    }
    Ok(GithubCopilotStaging {
        home,
        cache,
        tmp,
        redaction_tokens,
        #[cfg(any(target_os = "linux", all(test, unix)))]
        host_relay,
        local_token,
    })
}

/// Applies private Copilot isolation and auth/relay environment variables.
pub(super) fn apply_environment(
    staging: &GithubCopilotStaging,
    environment: &mut BTreeMap<String, String>,
) -> Result<()> {
    let home = staging
        .home
        .path()
        .to_str()
        .context("private COPILOT_HOME is not valid UTF-8")?;
    let tmp = staging
        .tmp
        .path()
        .to_str()
        .context("private Copilot TMPDIR is not valid UTF-8")?;
    environment.insert("HOME".to_string(), home.to_string());
    environment.insert("TMPDIR".to_string(), tmp.to_string());
    crate::runtime_adapter::github_copilot::apply_base_environment(
        staging.home.path(),
        staging.cache.path(),
        environment,
    )?;
    #[cfg(any(target_os = "linux", all(test, unix)))]
    if let Some(relay) = &staging.host_relay {
        #[cfg(target_os = "linux")]
        if let Some(active) = crate::macos_vm_cam::active_relay_for(
            crate::account_authority::GITHUB_COPILOT_PROVIDER_ID,
        ) {
            active.verify_ready()?;
        }
        return crate::runtime_adapter::github_copilot::apply_host_relay_token_environment(
            environment,
            relay.address,
            relay.token.as_str(),
        );
    }
    let Some(token) = &staging.local_token else {
        bail!(
            "COPILOT_GITHUB_TOKEN or a managed GitHub Copilot account token is required for the GitHub Copilot launch"
        );
    };
    environment.remove("GH_TOKEN");
    environment.remove("GITHUB_TOKEN");
    environment.insert(
        "COPILOT_GITHUB_TOKEN".to_string(),
        token.as_str().to_string(),
    );
    Ok(())
}

/// Seals the private runtime home so the shared runner does not overwrite
/// the projected HOME, TMPDIR, COPILOT_HOME, and COPILOT_CACHE_HOME.
pub(super) fn seal_private_runtime_home(
    spec: &mut crate::process_runner::ProcessSpec,
) -> Result<()> {
    let EnvironmentMode::ClearAndSet(environment) = &spec.environment else {
        bail!("private GitHub Copilot directories require a sanitized environment");
    };
    for key in [
        "HOME",
        "TMPDIR",
        "COPILOT_HOME",
        "COPILOT_CACHE_HOME",
        "COPILOT_AUTO_UPDATE",
    ] {
        if !environment.contains_key(key) {
            bail!("private GitHub Copilot environment is missing {key}");
        }
    }
    spec.private_runtime_home = false;
    Ok(())
}
