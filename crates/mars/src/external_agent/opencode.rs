//! Parent-held OpenCode CLI (`opencode`) launch staging and credential custody.
//!
//! Each attempt receives private `0700` `XDG_DATA_HOME`, `XDG_CONFIG_HOME`,
//! `XDG_STATE_HOME`, `XDG_CACHE_HOME`, `HOME`, and `TMPDIR` below the output
//! staging root.
//! - On Linux with an active Lima host relay for `opencode-cli`, verifies relay
//!   readiness fail-closed, strips `OPENCODE_API_KEY`, and injects
//!   `OPENCODE_CONFIG_CONTENT` routing `provider.opencode.options` to the
//!   ephemeral host relay with zero guest credentials.
//! - When running locally with a CAM `opencode-cli` account (no VM relay),
//!   reads `OPENCODE_API_KEY` from the verified managed `VendorHome` `0600`
//!   `api-key` file (or ambient `OPENCODE_API_KEY` when unmanaged).

use super::*;

#[cfg(any(target_os = "linux", all(test, unix)))]
struct HostRelayEnvironment {
    address: std::net::SocketAddr,
    token: zeroize::Zeroizing<String>,
}

/// Held private directories for one OpenCode attempt.
pub(super) struct OpenCodeStaging {
    home: SecureOutputRoot,
    tmp: SecureOutputRoot,
    xdg_data: SecureOutputRoot,
    xdg_config: SecureOutputRoot,
    xdg_state: SecureOutputRoot,
    xdg_cache: SecureOutputRoot,
    redaction_tokens: Vec<String>,
    #[cfg(any(target_os = "linux", all(test, unix)))]
    host_relay: Option<HostRelayEnvironment>,
    local_api_key: Option<zeroize::Zeroizing<String>>,
}

impl OpenCodeStaging {
    /// Token values to register with [`CredentialRedactor`] before launch.
    pub(super) fn redaction_tokens(&self) -> &[String] {
        &self.redaction_tokens
    }

    /// Removes the private directories only after target quiescence.
    pub(super) fn cleanup(self) -> Result<()> {
        for directory in [
            self.tmp,
            self.xdg_cache,
            self.xdg_state,
            self.xdg_config,
            self.xdg_data,
            self.home,
        ] {
            directory
                .verify_path_identity()
                .context("staged OpenCode directory identity changed before removal")?;
            fs::remove_dir_all(directory.path()).with_context(|| {
                format!(
                    "failed to remove staged OpenCode directory {}",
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
pub(crate) struct AssignedOpenCodeAccountHome {
    previous: Option<PathBuf>,
}

impl Drop for AssignedOpenCodeAccountHome {
    fn drop(&mut self) {
        let previous = self.previous.take();
        ASSIGNED_ACCOUNT_HOME.with(|slot| *slot.borrow_mut() = previous);
    }
}

#[cfg_attr(
    not(any(target_os = "linux", target_os = "macos", test)),
    allow(dead_code)
)]
pub(crate) fn assign_managed_account_home(home: &Path) -> Result<AssignedOpenCodeAccountHome> {
    if !home.is_absolute() {
        bail!("managed OpenCode account home must be an absolute path");
    }
    let previous = ASSIGNED_ACCOUNT_HOME.with(|slot| slot.borrow_mut().replace(home.to_path_buf()));
    Ok(AssignedOpenCodeAccountHome { previous })
}

fn assigned_account_home() -> Option<PathBuf> {
    ASSIGNED_ACCOUNT_HOME.with(|slot| slot.borrow().clone())
}

/// Checks whether a live host-relayed or local OpenCode credential is available on Linux.
#[cfg(target_os = "linux")]
pub(crate) fn has_usable_credential() -> bool {
    if let Some(relay) =
        crate::macos_vm_cam::active_relay_for(crate::account_authority::OPENCODE_CLI_PROVIDER_ID)
    {
        return relay.verify_ready().is_ok();
    }
    std::env::var("OPENCODE_API_KEY")
        .ok()
        .is_some_and(|v| crate::runtime_adapter::opencode::token_acceptable(&v))
}

/// Stages private `0700` OpenCode XDG directories below `staging_root`.
pub(super) fn stage(staging_root: &mut SecureOutputRoot) -> Result<OpenCodeStaging> {
    #[cfg(target_os = "linux")]
    if let Some(relay) =
        crate::macos_vm_cam::active_relay_for(crate::account_authority::OPENCODE_CLI_PROVIDER_ID)
    {
        relay.verify_ready()?;
        let token = std::str::from_utf8(relay.token.expose())
            .context("Lima host OpenCode relay token is not valid UTF-8")?;
        return stage_host_relay(staging_root, relay.address, token);
    }
    let local_api_key = match assigned_account_home() {
        Some(home) => crate::runtime_adapter::opencode::read_managed_home_api_key(&home)?
            .map(zeroize::Zeroizing::new),
        None => {
            #[cfg(test)]
            {
                None
            }
            #[cfg(not(test))]
            {
                std::env::var("OPENCODE_API_KEY")
                    .ok()
                    .filter(|v| crate::runtime_adapter::opencode::token_acceptable(v))
                    .map(zeroize::Zeroizing::new)
            }
        }
    };
    stage_dirs(staging_root, None, local_api_key)
}

#[cfg(any(target_os = "linux", all(test, unix)))]
pub(super) fn stage_host_relay(
    staging_root: &mut SecureOutputRoot,
    address: std::net::SocketAddr,
    token: &str,
) -> Result<OpenCodeStaging> {
    if !crate::runtime_adapter::opencode::token_acceptable(token) {
        bail!("Lima host OpenCode relay token is outside safe bounds");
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
    local_api_key: Option<zeroize::Zeroizing<String>>,
) -> Result<OpenCodeStaging> {
    staging_root.verify_path_identity()?;
    let home = staging_root
        .create_child(OsStr::new("opencode-home"))
        .context("failed to stage the private OpenCode HOME")?;
    let tmp = staging_root
        .create_child(OsStr::new("opencode-tmp"))
        .context("failed to stage the private OpenCode TMPDIR")?;
    let xdg_data = staging_root
        .create_child(OsStr::new("opencode-xdg-data"))
        .context("failed to stage the private OpenCode XDG_DATA_HOME")?;
    let xdg_config = staging_root
        .create_child(OsStr::new("opencode-xdg-config"))
        .context("failed to stage the private OpenCode XDG_CONFIG_HOME")?;
    let xdg_state = staging_root
        .create_child(OsStr::new("opencode-xdg-state"))
        .context("failed to stage the private OpenCode XDG_STATE_HOME")?;
    let xdg_cache = staging_root
        .create_child(OsStr::new("opencode-xdg-cache"))
        .context("failed to stage the private OpenCode XDG_CACHE_HOME")?;
    let mut redaction_tokens = Vec::new();
    #[cfg(any(target_os = "linux", all(test, unix)))]
    if let Some(relay) = &host_relay {
        redaction_tokens.push(relay.token.as_str().to_string());
    }
    if let Some(api_key) = &local_api_key {
        redaction_tokens.push(api_key.as_str().to_string());
    }
    Ok(OpenCodeStaging {
        home,
        tmp,
        xdg_data,
        xdg_config,
        xdg_state,
        xdg_cache,
        redaction_tokens,
        #[cfg(any(target_os = "linux", all(test, unix)))]
        host_relay,
        local_api_key,
    })
}

/// Applies private OpenCode isolation and auth/relay environment variables.
pub(super) fn apply_environment(
    staging: &OpenCodeStaging,
    read_only: bool,
    environment: &mut BTreeMap<String, String>,
) -> Result<()> {
    let home = staging
        .home
        .path()
        .to_str()
        .context("private OpenCode HOME is not valid UTF-8")?;
    let tmp = staging
        .tmp
        .path()
        .to_str()
        .context("private OpenCode TMPDIR is not valid UTF-8")?;
    environment.insert("HOME".to_string(), home.to_string());
    environment.insert("TMPDIR".to_string(), tmp.to_string());
    crate::runtime_adapter::opencode::apply_base_environment(
        staging.xdg_data.path(),
        staging.xdg_config.path(),
        staging.xdg_state.path(),
        staging.xdg_cache.path(),
        environment,
    )?;
    #[cfg(any(target_os = "linux", all(test, unix)))]
    if let Some(relay) = &staging.host_relay {
        #[cfg(target_os = "linux")]
        if let Some(active) = crate::macos_vm_cam::active_relay_for(
            crate::account_authority::OPENCODE_CLI_PROVIDER_ID,
        ) {
            active.verify_ready()?;
        }
        return crate::runtime_adapter::opencode::apply_host_relay_token_environment(
            environment,
            relay.address,
            relay.token.as_str(),
            read_only,
        );
    }
    let Some(api_key) = &staging.local_api_key else {
        bail!(
            "OPENCODE_API_KEY or a managed OpenCode account api-key is required for the OpenCode launch"
        );
    };
    let config_content = crate::runtime_adapter::opencode::config_content(read_only, None)?;
    environment.insert("OPENCODE_CONFIG_CONTENT".to_string(), config_content);
    environment.insert("OPENCODE_API_KEY".to_string(), api_key.as_str().to_string());
    Ok(())
}

/// Seals the private runtime home so the shared runner does not overwrite
/// the projected HOME, TMPDIR, and XDG_* directories.
pub(super) fn seal_private_runtime_home(
    spec: &mut crate::process_runner::ProcessSpec,
) -> Result<()> {
    let EnvironmentMode::ClearAndSet(environment) = &spec.environment else {
        bail!("private OpenCode directories require a sanitized environment");
    };
    for key in [
        "HOME",
        "TMPDIR",
        "XDG_DATA_HOME",
        "XDG_CONFIG_HOME",
        "XDG_STATE_HOME",
        "XDG_CACHE_HOME",
        "OPENCODE_DISABLE_AUTOUPDATE",
        "OPENCODE_CONFIG_CONTENT",
    ] {
        if !environment.contains_key(key) {
            bail!("private OpenCode environment is missing {key}");
        }
    }
    spec.private_runtime_home = false;
    Ok(())
}
