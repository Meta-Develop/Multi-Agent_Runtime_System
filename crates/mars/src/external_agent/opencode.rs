//! Parent-held OpenCode CLI (`opencode`) launch staging and credential custody.
//!
//! Each attempt receives private `0700` `XDG_DATA_HOME`, `XDG_CONFIG_HOME`,
//! `XDG_STATE_HOME`, `XDG_CACHE_HOME`, `HOME`, and `TMPDIR` below the output
//! staging root.
//! - On Linux with a Lima relay for the selected provider, verifies relay
//!   readiness fail-closed, strips both API key variables, and injects
//!   `OPENCODE_CONFIG_CONTENT` routing the selected provider to the
//!   ephemeral host relay with zero guest credentials.
//! - Local Fireworks launches require a matching managed Fireworks home.
//! - When running locally with a CAM `opencode-cli` account (no VM relay),
//!   reads `OPENCODE_API_KEY` from the verified managed `VendorHome` `0600`
//!   `api-key` file (or ambient `OPENCODE_API_KEY` when unmanaged).

use super::*;
use crate::runtime_adapter::opencode::Provider;

#[cfg(any(target_os = "linux", all(test, unix)))]
struct HostRelayEnvironment {
    address: std::net::SocketAddr,
    token: zeroize::Zeroizing<String>,
}

/// Held private directories for one OpenCode attempt.
pub(super) struct OpenCodeStaging {
    provider: Provider,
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

#[derive(Clone)]
enum AccountHome {
    Zen(PathBuf),
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    Fireworks {
        data_dir: PathBuf,
        account_id: String,
    },
}

thread_local! {
    static ASSIGNED_ACCOUNT_HOME: std::cell::RefCell<Option<AccountHome>> =
        const { std::cell::RefCell::new(None) };
}

#[must_use = "the assignment ends when the guard is dropped"]
pub(crate) struct AssignedOpenCodeAccountHome {
    previous: Option<AccountHome>,
}

impl Drop for AssignedOpenCodeAccountHome {
    fn drop(&mut self) {
        let previous = self.previous.take();
        ASSIGNED_ACCOUNT_HOME.with(|slot| *slot.borrow_mut() = previous);
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) fn assign_managed_account_home(
    provider: &str,
    home: &Path,
    data_dir: &Path,
    account_id: &str,
) -> Result<AssignedOpenCodeAccountHome> {
    if !home.is_absolute() {
        bail!("managed OpenCode account home must be an absolute path");
    }
    let assigned = match provider {
        crate::account_authority::OPENCODE_CLI_PROVIDER_ID => AccountHome::Zen(home.to_owned()),
        crate::account_authority::FIREWORKS_NEXUS_PROVIDER_ID => AccountHome::Fireworks {
            data_dir: data_dir.to_owned(),
            account_id: account_id.to_owned(),
        },
        _ => bail!("unsupported OpenCode account provider"),
    };
    let previous = ASSIGNED_ACCOUNT_HOME.with(|slot| slot.borrow_mut().replace(assigned));
    Ok(AssignedOpenCodeAccountHome { previous })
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
pub(super) fn stage(
    staging_root: &mut SecureOutputRoot,
    invocation: ExternalAgentInvocation,
) -> Result<OpenCodeStaging> {
    let provider = match invocation {
        ExternalAgentInvocation::OpenCode => Provider::Zen,
        ExternalAgentInvocation::FireworksNexus => Provider::Fireworks,
        _ => bail!("unsupported OpenCode invocation"),
    };
    #[cfg(target_os = "linux")]
    if let Some(relay) = crate::macos_vm_cam::active_relay_for(provider.provider_id()) {
        relay.verify_ready()?;
        let token = std::str::from_utf8(relay.token.expose())
            .context("Lima host OpenCode relay token is not valid UTF-8")?;
        return stage_host_relay(staging_root, provider, relay.address, token);
    }
    let assigned = ASSIGNED_ACCOUNT_HOME.with(|slot| slot.borrow().clone());
    let local_api_key = match (provider, assigned) {
        (Provider::Zen, Some(AccountHome::Zen(home))) => {
            crate::runtime_adapter::opencode::read_managed_home_api_key(&home)?
                .map(zeroize::Zeroizing::new)
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        (
            Provider::Fireworks,
            Some(AccountHome::Fireworks {
                data_dir,
                account_id,
            }),
        ) => {
            let bytes =
                coding_agent_manager_lib::providers::fireworks_nexus::read_managed_credential(
                    &data_dir,
                    &account_id,
                )?
                .context("managed Fireworks Nexus credential missing")?;
            Some(zeroize::Zeroizing::new(
                std::str::from_utf8(&bytes)?.to_owned(),
            ))
        }
        (Provider::Zen, None) => {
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
        _ => bail!("OpenCode launch requires a matching managed provider account"),
    };
    stage_dirs(staging_root, provider, None, local_api_key)
}

#[cfg(any(target_os = "linux", all(test, unix)))]
pub(super) fn stage_host_relay(
    staging_root: &mut SecureOutputRoot,
    provider: Provider,
    address: std::net::SocketAddr,
    token: &str,
) -> Result<OpenCodeStaging> {
    if !crate::runtime_adapter::opencode::token_acceptable(token) {
        bail!("Lima host OpenCode relay token is outside safe bounds");
    }
    stage_dirs(
        staging_root,
        provider,
        Some(HostRelayEnvironment {
            address,
            token: zeroize::Zeroizing::new(token.to_string()),
        }),
        None,
    )
}

fn stage_dirs(
    staging_root: &mut SecureOutputRoot,
    provider: Provider,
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
        provider,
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
        if let Some(active) = crate::macos_vm_cam::active_relay_for(staging.provider.provider_id())
        {
            active.verify_ready()?;
        }
        return crate::runtime_adapter::opencode::apply_provider_relay(
            environment,
            staging.provider,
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
    environment.remove("OPENCODE_API_KEY");
    environment.remove("FIREWORKS_API_KEY");
    let config_content = crate::runtime_adapter::opencode::config_content_for_provider(
        read_only,
        staging.provider,
        None,
    )?;
    environment.insert("OPENCODE_CONFIG_CONTENT".to_string(), config_content);
    let key = match staging.provider {
        Provider::Zen => "OPENCODE_API_KEY",
        Provider::Fireworks => "FIREWORKS_API_KEY",
    };
    environment.insert(key.to_string(), api_key.as_str().to_string());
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

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn fireworks_local_requires_matching_account() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let data = dir.path().canonicalize()?;
        let mut root = SecureOutputRoot::open_or_create(&data.join("output"))?;
        let provider = crate::account_authority::FIREWORKS_NEXUS_PROVIDER_ID;
        let home =
            coding_agent_manager_lib::providers::managed_account_dir(&data, provider, "work");
        for path in [
            &data,
            &data.join("accounts"),
            &data.join("accounts").join(provider),
            &home,
        ] {
            fs::create_dir_all(path)?;
            fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
        }
        let key = "FAKE-fireworks-test-key";
        fs::write(home.join("api-key"), key)?;
        fs::set_permissions(home.join("api-key"), fs::Permissions::from_mode(0o600))?;
        let invocation = ExternalAgentInvocation::FireworksNexus;
        assert!(stage(&mut root, invocation).is_err());
        let _guard = assign_managed_account_home(provider, &home, &data, "work")?;
        assert!(stage(&mut root, ExternalAgentInvocation::OpenCode).is_err());
        let staged = stage(&mut root, invocation)?;
        let mut env = BTreeMap::from([("OPENCODE_API_KEY".into(), "FAKE-zen".into())]);
        apply_environment(&staged, true, &mut env)?;
        assert!(!env.contains_key("OPENCODE_API_KEY"));
        assert!(env["FIREWORKS_API_KEY"] == key);
        staged.cleanup()
    }

    #[test]
    fn fireworks_relay_isolated_and_redacted() -> Result<()> {
        let dir = tempfile::tempdir()?;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
        let mut root = SecureOutputRoot::open_private(&dir.path().canonicalize()?)?;
        let token = "FAKE-private-relay-token";
        let staged = stage_host_relay(
            &mut root,
            Provider::Fireworks,
            "127.0.0.1:9876".parse()?,
            token,
        )?;
        for read_only in [true, false] {
            let mut env = BTreeMap::from([
                ("OPENCODE_API_KEY".into(), "FAKE-zen".into()),
                ("FIREWORKS_API_KEY".into(), "FAKE-local".into()),
            ]);
            apply_environment(&staged, read_only, &mut env)?;
            assert!(
                !env.contains_key("OPENCODE_API_KEY") && !env.contains_key("FIREWORKS_API_KEY")
            );
            let config: serde_json::Value = serde_json::from_str(&env["OPENCODE_CONFIG_CONTENT"])?;
            assert!(config["provider"].get("opencode").is_none());
            let options = &config["provider"]["fireworks-ai"]["options"];
            assert_eq!(options["baseURL"], "http://127.0.0.1:9876/v1");
            assert!(options["apiKey"] == token);
            let redactor = CredentialRedactor::from_runtime(&env, None, None)?;
            assert!(redactor.redact_string(token) == "[REDACTED]");
            assert!(staged.redaction_tokens().iter().any(|t| t == token));
            assert_eq!(config["permission"]["task"], "deny");
            for key in ["edit", "bash"] {
                assert_eq!(
                    config["permission"][key].as_str(),
                    read_only.then_some("deny")
                );
            }
            for key in [
                "HOME",
                "TMPDIR",
                "XDG_DATA_HOME",
                "XDG_STATE_HOME",
                "XDG_CONFIG_HOME",
                "XDG_CACHE_HOME",
            ] {
                assert_eq!(fs::metadata(&env[key])?.permissions().mode() & 0o777, 0o700);
            }
        }
        staged.cleanup()
    }
}
