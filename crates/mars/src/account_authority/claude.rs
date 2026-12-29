//! Selected CAM Claude OAuth authority held for one managed native launch.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use super::selected_launch::{LaunchAdmission, SelectedLaunch};
use anyhow::{anyhow, bail, Context, Result};
use coding_agent_manager_lib::account_authority::{
    authority_id_for, SelectedAccountBinding, SelectedUseLease, StoredAccountRegistry,
};
use coding_agent_manager_lib::paths::{project_dirs, stored_accounts_path};
use coding_agent_manager_lib::providers::claude_code::ClaudeCodeAdapter;
use coding_agent_manager_lib::providers::launch_lifecycle::CredentialEnvironmentInput;
use coding_agent_manager_lib::providers::ProviderAdapter;
use coding_agent_manager_lib::storage::Secret;

use crate::artifacts::state_auth::sha256_hex;
use crate::macos_vm_cam::GuestRelay;
use crate::runtime_adapter::claude::ClaudeRelayUpstream;

#[cfg(test)]
use serde_json::Value;

use super::{
    require_carried_claude_launch_binding, FrozenClaudeSelectedBinding, CLAUDE_CODE_PROVIDER_ID,
};

use super::claude_credential::{
    now_unix_millis, open_credential_file, read_oauth_grant, verify_credential_source,
    CredentialIdentity,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ManagedClaudeAccountSelectionEvidence {
    pub provider_id: String,
    pub account_id: String,
    pub account_incarnation: String,
    pub selection_revision: u64,
    pub authority_id: Option<String>,
}

/// Frozen selection, use lease, managed vendor home, and one in-memory OAuth grant.
pub(crate) struct ClaudeLaunchAuthority {
    binding: SelectedAccountBinding,
    authority_id: Option<String>,
    pub(crate) launch: SelectedLaunch,
    #[cfg(test)]
    managed_home: PathBuf,
    managed_data_root: PathBuf,
    child_config_home: tempfile::TempDir,
    source: ClaudeCredentialSource,
    child_oauth_grant: Option<Secret>,
    /// Catalog-designated auxiliary model; `None` fails closed.
    auxiliary_model: Option<String>,
}

enum ClaudeCredentialSource {
    Local(Box<LocalClaudeCredential>),
    Lima(Arc<GuestRelay>),
}

struct LocalClaudeCredential {
    registry: StoredAccountRegistry,
    socket_path: Option<PathBuf>,
    _selected_use_lease: SelectedUseLease,
    credential_path: PathBuf,
    credential_file: File,
    credential_identity: CredentialIdentity,
    oauth_expires_at_unix_millis: u64,
    oauth_grant: Option<Secret>,
}

impl ClaudeLaunchAuthority {
    pub(crate) fn selection_evidence(&self) -> ManagedClaudeAccountSelectionEvidence {
        ManagedClaudeAccountSelectionEvidence {
            provider_id: self.binding.provider_id.clone(),
            account_id: self.binding.account_id.clone(),
            account_incarnation: self.binding.account_incarnation.clone(),
            selection_revision: self.binding.selection_revision,
            authority_id: self.authority_id.clone(),
        }
    }

    pub(crate) fn auxiliary_model(&self) -> Option<&str> {
        self.auxiliary_model.as_deref()
    }

    #[cfg(test)]
    pub(crate) fn managed_home(&self) -> &Path {
        &self.managed_home
    }

    pub(crate) fn managed_data_root(&self) -> &Path {
        &self.managed_data_root
    }

    pub(crate) fn child_config_home(&self) -> &Path {
        self.child_config_home.path()
    }

    pub(crate) fn account_binding_string(&self) -> String {
        format!(
            "{}:{}:{}:{}:{}",
            self.authority_id.as_deref().unwrap_or("local-registry"),
            self.binding.provider_id,
            self.binding.account_id,
            self.binding.account_incarnation,
            self.binding.selection_revision
        )
    }

    pub(crate) fn relay_upstream(&mut self) -> Result<ClaudeRelayUpstream> {
        match &mut self.source {
            ClaudeCredentialSource::Local(local) => local
                .oauth_grant
                .take()
                .map(ClaudeRelayUpstream::Local)
                .context("Claude OAuth grant was already consumed for this launch"),
            ClaudeCredentialSource::Lima(relay) => Ok(ClaudeRelayUpstream::Lima(Arc::clone(relay))),
        }
    }

    pub(crate) fn take_child_oauth_grant(&mut self) -> Result<Secret> {
        self.child_oauth_grant
            .take()
            .context("Claude child OAuth grant was already consumed for this launch")
    }

    pub(crate) fn oauth_grant_bytes(&self) -> Result<&[u8]> {
        match &self.source {
            ClaudeCredentialSource::Local(local) => local
                .oauth_grant
                .as_ref()
                .map(Secret::expose)
                .context("Claude OAuth grant was already consumed for this launch"),
            ClaudeCredentialSource::Lima(relay) => Ok(relay.token.expose()),
        }
    }

    pub(crate) fn apply_launch_environment(&self, environment: &mut BTreeMap<String, String>) {
        for name in [
            "ANTHROPIC_API_KEY",
            "ANTHROPIC_AUTH_TOKEN",
            "CLAUDE_CODE_OAUTH_TOKEN",
            "CLAUDE_SECURESTORAGE_CONFIG_DIR",
        ] {
            environment.remove(name);
        }
        environment.insert(
            "CLAUDE_CONFIG_DIR".to_string(),
            self.child_config_home.path().to_string_lossy().into_owned(),
        );
    }

    pub(crate) fn verify_binding_unchanged(&self) -> Result<()> {
        let local = match &self.source {
            ClaudeCredentialSource::Lima(relay) => return relay.verify_ready(),
            ClaudeCredentialSource::Local(local) => local,
        };
        if super::cam_socket_for_frozen_selection(local.socket_path.as_deref())?
            != local.socket_path
        {
            return Err(anyhow!(
                "selected Claude authority socket configuration changed"
            ));
        }
        if let Some(socket_path) = &local.socket_path {
            let authority_id = super::socket_client::authority_id_via_authority_socket(socket_path)
                .context("failed to revalidate Coding Agent Manager Claude authority socket")?;
            if self.authority_id.as_deref() != Some(authority_id.as_str()) {
                bail!("Coding Agent Manager Claude authority changed after reservation");
            }
        }
        let account = local
            .registry
            .complete(CLAUDE_CODE_PROVIDER_ID, &self.binding.account_id)
            .context("leased Coding Agent Manager Claude account is no longer complete")?;
        if account.account_incarnation != self.binding.account_incarnation {
            bail!("leased Coding Agent Manager Claude account was replaced");
        }
        if let Some(expected) = &self.authority_id {
            if authority_id_for(local.registry.metadata_path()) != *expected {
                bail!("Coding Agent Manager Claude authority identity changed after reservation");
            }
        }
        verify_credential_source(
            &local.credential_file,
            &local.credential_path,
            &local.credential_identity,
        )?;
        if local.oauth_expires_at_unix_millis <= now_unix_millis()? {
            bail!("managed Claude OAuth access token expired while the launch was held");
        }
        Ok(())
    }
}

/// Advisory only. Launch still freezes the binding and revalidates the grant under lease.
#[cfg(not(test))]
pub(crate) fn claude_launch_ready(deadline_unix_millis: u64) -> bool {
    if let Some(relay) = crate::macos_vm_cam::active_relay() {
        return deadline_unix_millis < relay.deadline_unix_millis && relay.verify_ready().is_ok();
    }
    project_dirs().is_some_and(|dirs| {
        super::claude_readiness::registry_grant_covers(dirs.data_dir(), deadline_unix_millis)
    })
}

pub(crate) fn acquire_claude_launch_authority(
    carried: Option<&FrozenClaudeSelectedBinding>,
    deadline_unix_millis: u64,
    admission: Option<LaunchAdmission<'_>>,
) -> Result<ClaudeLaunchAuthority> {
    if let Some(relay) = crate::macos_vm_cam::active_relay() {
        return acquire_from_lima(relay, carried, deadline_unix_millis, admission);
    }
    let socket_path = super::cam_socket_for_frozen_selection(
        carried.and_then(|frozen| frozen.authority_socket.as_deref()),
    )?;
    let frozen = require_carried_claude_launch_binding(carried, socket_path.is_some())?;
    let data_dir = project_dirs()
        .map(|dirs| dirs.data_dir().to_path_buf())
        .context("Coding Agent Manager data directory is unavailable")?;
    let registry = StoredAccountRegistry::new(stored_accounts_path(&data_dir));
    // Multi-account `Auto` accepts any complete account of the frozen
    // incarnation; `Pinned` and single-account providers stay strict.
    let reconciled = frozen
        .map(|frozen| reconcile_frozen(&registry, frozen))
        .transpose()?;
    let frozen = reconciled.as_ref();
    if let (Some(socket_path), Some(frozen)) = (socket_path.as_ref(), frozen) {
        let live =
            super::selected_binding_via_authority_socket(socket_path, CLAUDE_CODE_PROVIDER_ID)
                .context("failed to revalidate Coding Agent Manager Claude selection")?;
        let Some((authority_id, binding)) = live else {
            bail!("no complete selected Coding Agent Manager Claude account");
        };
        if frozen.authority_id.as_deref() != Some(authority_id.as_str())
            || !frozen.matches_selected_binding(&binding)
        {
            bail!("Coding Agent Manager Claude selection changed after observation");
        }
    }

    acquire_from_registry(
        &registry,
        &data_dir,
        frozen,
        socket_path,
        deadline_unix_millis,
        admission,
    )
}

fn reconcile_frozen(
    registry: &StoredAccountRegistry,
    frozen: &FrozenClaudeSelectedBinding,
) -> Result<FrozenClaudeSelectedBinding> {
    let mut refreshed = frozen.clone();
    refreshed.selection_revision = super::auto_selection::reconciled_selection_revision(
        registry,
        &frozen.to_selected_binding(),
        frozen.authority_id.as_deref(),
    )?;
    Ok(refreshed)
}

fn acquire_from_lima(
    relay: Arc<GuestRelay>,
    carried: Option<&FrozenClaudeSelectedBinding>,
    deadline_unix_millis: u64,
    admission: Option<LaunchAdmission<'_>>,
) -> Result<ClaudeLaunchAuthority> {
    let catalog = &relay.catalog;
    let binding = &catalog.binding;
    let frozen = carried.context("Lima Claude launch lost its selected account binding")?;
    if frozen.authority_socket.is_some()
        || frozen.authority_id.as_deref() != Some(catalog.authority_id.as_str())
        || !frozen.matches_selected_binding(binding)
    {
        bail!("Lima Claude launch authority disagrees with the host catalog binding");
    }
    if deadline_unix_millis >= relay.deadline_unix_millis {
        bail!("Lima host Claude relay cannot cover the assignment deadline (at most one hour from bridge startup, bounded by OAuth expiry)");
    }
    let managed_data_root = project_dirs()
        .context("Coding Agent Manager data directory is unavailable")?
        .data_dir()
        .to_path_buf();
    let (launch, (child_config_home, child_oauth_grant)) =
        SelectedLaunch::prepare_vm_claude(catalog, admission, || {
            relay.verify_ready()?;
            let root = guest_volatile_runtime_root()?;
            Ok((
                create_child_oauth_home(deadline_unix_millis, &root)?,
                removed_environment(),
            ))
        })?;
    let auxiliary_model = catalog.auxiliary_model_id().map(str::to_owned);
    Ok(ClaudeLaunchAuthority {
        binding: binding.clone(),
        authority_id: Some(catalog.authority_id.clone()),
        launch,
        #[cfg(test)]
        managed_home: managed_data_root.clone(),
        managed_data_root,
        child_config_home,
        source: ClaudeCredentialSource::Lima(relay),
        child_oauth_grant: Some(child_oauth_grant),
        auxiliary_model,
    })
}

fn guest_volatile_runtime_root() -> Result<PathBuf> {
    use std::os::unix::ffi::OsStrExt;

    let root = crate::process_runner::trusted_linux_runtime_root()?;
    if fs::canonicalize(&root)? != root {
        bail!("Lima Claude synthetic grant needs a canonical runtime directory");
    }
    let path = std::ffi::CString::new(root.as_os_str().as_bytes())?;
    let mut info = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: path is NUL-terminated and statfs initializes info on success.
    if unsafe { libc::statfs(path.as_ptr(), info.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error()).context("inspect Lima runtime filesystem");
    }
    // SAFETY: statfs succeeded above.
    if unsafe { info.assume_init() }.f_type != libc::TMPFS_MAGIC {
        bail!("Lima Claude synthetic grant requires a tmpfs runtime directory");
    }
    Ok(root)
}

fn acquire_from_registry(
    registry: &StoredAccountRegistry,
    data_dir: &Path,
    frozen: Option<&FrozenClaudeSelectedBinding>,
    socket_path: Option<PathBuf>,
    deadline_unix_millis: u64,
    admission: Option<LaunchAdmission<'_>>,
) -> Result<ClaudeLaunchAuthority> {
    let current = registry
        .selected_binding(CLAUDE_CODE_PROVIDER_ID)
        .context("failed to read Coding Agent Manager Claude selection")?
        .context("no complete selected Coding Agent Manager Claude account")?;
    let (binding, authority_id) = if let Some(frozen) = frozen {
        if let Some(expected) = &frozen.authority_id {
            if authority_id_for(registry.metadata_path()) != *expected {
                bail!("Coding Agent Manager Claude execution authority does not match observation");
            }
        }
        if !frozen.matches_selected_binding(&current) {
            bail!("Coding Agent Manager Claude selection changed after observation");
        }
        (frozen.to_selected_binding(), frozen.authority_id.clone())
    } else {
        (current, None)
    };
    let selected_use_lease = registry
        .acquire_selected_use(&binding)
        .context("failed to acquire selected Coding Agent Manager Claude account")?;
    let (
        launch,
        (
            _managed_home,
            credential_path,
            credential_file,
            oauth_grant,
            credential_identity,
            oauth_expires_at_unix_millis,
            child_config_home,
            child_oauth_grant,
            auxiliary_model,
        ),
    ) = SelectedLaunch::prepare_material(registry, &binding, admission, |account| {
        let managed_home = super::claude_readiness::managed_oauth_home(data_dir, account)?;
        let credential_path = managed_home.join(".credentials.json");
        let mut credential_file = open_credential_file(&credential_path)?;
        let (oauth_grant, credential_identity, oauth_expires_at_unix_millis) =
            read_oauth_grant(&mut credential_file, deadline_unix_millis)?;
        let (child_config_home, child_oauth_grant) =
            create_child_oauth_home(deadline_unix_millis, &std::env::temp_dir())?;
        // Catalog attributes only; any absent, unreadable or ambiguous cache
        // leaves the auxiliary model unset.
        let auxiliary_model = ClaudeCodeAdapter::default()
            .with_data_dir(data_dir)
            .managed_auxiliary_model_id_for_account(account);
        Ok((
            (
                managed_home,
                credential_path,
                credential_file,
                oauth_grant,
                credential_identity,
                oauth_expires_at_unix_millis,
                child_config_home,
                child_oauth_grant,
                auxiliary_model,
            ),
            removed_environment(),
        ))
    })?;
    Ok(ClaudeLaunchAuthority {
        binding,
        authority_id,
        launch,
        #[cfg(test)]
        managed_home: _managed_home,
        managed_data_root: data_dir.to_path_buf(),
        child_config_home,
        source: ClaudeCredentialSource::Local(Box::new(LocalClaudeCredential {
            registry: StoredAccountRegistry::new(registry.metadata_path()),
            socket_path,
            _selected_use_lease: selected_use_lease,
            credential_path,
            credential_file,
            credential_identity,
            oauth_expires_at_unix_millis,
            oauth_grant: Some(oauth_grant),
        })),
        child_oauth_grant: Some(child_oauth_grant),
        auxiliary_model,
    })
}

fn removed_environment() -> Vec<CredentialEnvironmentInput> {
    [
        "ANTHROPIC_API_KEY",
        "ANTHROPIC_AUTH_TOKEN",
        "CLAUDE_CODE_OAUTH_TOKEN",
        "CLAUDE_SECURESTORAGE_CONFIG_DIR",
    ]
    .into_iter()
    .map(|name| CredentialEnvironmentInput::Removed(name.into()))
    .collect()
}

fn create_child_oauth_home(
    deadline_unix_millis: u64,
    parent: &Path,
) -> Result<(tempfile::TempDir, Secret)> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let home = tempfile::Builder::new()
        .prefix("mars-claude-child-config-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(parent)
        .context("failed to create the private Claude child config home")?;
    fs::set_permissions(home.path(), fs::Permissions::from_mode(0o700))?;
    let mut random = [0u8; 32];
    OpenOptions::new()
        .read(true)
        .open("/dev/urandom")
        .context("failed to open the kernel random source for the Claude child grant")?
        .read_exact(&mut random)
        .context("failed to read the Claude child grant")?;
    let token = format!("mars-child-oauth-{}", sha256_hex(&random));
    random.fill(0);
    let expires_at = deadline_unix_millis
        .checked_add(60_000)
        .context("Claude child OAuth expiry overflowed")?;
    let mut encoded = serde_json::to_vec(&serde_json::json!({
        "claudeAiOauth": {
            "accessToken": token.as_str(),
            "refreshToken": "mars-child-refresh-disabled",
            "expiresAt": expires_at,
            "scopes": ["user:inference"]
        },
        "organizationUuid": "mars-child-isolated"
    }))?;
    let credential_path = home.path().join(".credentials.json");
    let mut credential = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&credential_path)
        .context("failed to create the Claude child credential file")?;
    let write_result = credential
        .write_all(&encoded)
        .and_then(|()| credential.sync_all());
    encoded.fill(0);
    write_result.context("failed to write the Claude child credential file")?;
    Ok((home, Secret::new(token.into_bytes())))
}

#[cfg(test)]
pub(crate) fn acquire_claude_launch_authority_from(
    registry: &StoredAccountRegistry,
    data_dir: &Path,
    frozen: Option<&FrozenClaudeSelectedBinding>,
    deadline_unix_millis: u64,
) -> Result<ClaudeLaunchAuthority> {
    acquire_from_registry(registry, data_dir, frozen, None, deadline_unix_millis, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claude_selected_lifecycle_covers_production_construction_and_exit() -> Result<()> {
        use super::super::selected_launch::tests::{exercise, SCENARIOS};
        let _socket =
            super::super::authority_socket_config::CamAuthoritySocketTestGuard::install(None);
        for scenario in SCENARIOS {
            let (_root, registry, data, deadline) = selected_fixture()?;
            fs::write(
                data.join("accounts")
                    .join(CLAUDE_CODE_PROVIDER_ID)
                    .join("work/.credentials.json"),
                fixture_credentials(
                    "synthetic-lifecycle-material",
                    deadline.saturating_add(60_000),
                ),
            )?;
            exercise(
                &registry,
                CLAUDE_CODE_PROVIDER_ID,
                scenario,
                |admission| {
                    let authority = acquire_from_registry(
                        &registry,
                        &data,
                        None,
                        None,
                        deadline,
                        Some(admission),
                    )?;
                    let material = std::str::from_utf8(authority.oauth_grant_bytes()?)?.to_string();
                    Ok((authority, material))
                },
                |authority| &authority.launch,
            );
        }
        Ok(())
    }
    use coding_agent_manager_lib::model::{AuthKind, StoredAccountMaterial};
    use std::fs;

    fn fixture_credentials(token: &str, expires_at: u64) -> String {
        format!(
            "{{\"claudeAiOauth\":{{\"accessToken\":\"{token}\",\"refreshToken\":\"fake-refresh\",\"expiresAt\":{expires_at}}},\"organizationUuid\":\"fake-org\"}}"
        )
    }

    fn selected_fixture() -> Result<(tempfile::TempDir, StoredAccountRegistry, PathBuf, u64)> {
        let root = tempfile::tempdir()?;
        let data = root.path().join("data");
        fs::create_dir_all(&data)?;
        let registry = StoredAccountRegistry::new(stored_accounts_path(&data));
        registry.begin_add(
            CLAUDE_CODE_PROVIDER_ID,
            "work",
            "Work",
            AuthKind::OAuth,
            StoredAccountMaterial::VendorHome,
        )?;
        registry.complete_add(CLAUDE_CODE_PROVIDER_ID, "work")?;
        registry.select_complete_revision(CLAUDE_CODE_PROVIDER_ID, "work", None)?;
        let home = data
            .join("accounts")
            .join(CLAUDE_CODE_PROVIDER_ID)
            .join("work");
        fs::create_dir_all(&home)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&home, fs::Permissions::from_mode(0o700))?;
        }
        let deadline = now_unix_millis()?.saturating_add(60_000);
        let credentials = home.join(".credentials.json");
        fs::write(
            &credentials,
            fixture_credentials("fake-oauth-access-token", deadline.saturating_add(60_000)),
        )?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&credentials, fs::Permissions::from_mode(0o600))?;
        }
        Ok((root, registry, data, deadline))
    }

    fn write_catalog_cache(data: &Path, models: serde_json::Value) -> Result<()> {
        let dir = data
            .join("accounts")
            .join(CLAUDE_CODE_PROVIDER_ID)
            .join("work/cache/model-catalog");
        fs::create_dir_all(&dir)?;
        fs::write(
            dir.join("catalog.json"),
            serde_json::json!({
                "version": 2,
                "fetchedAt": 1_797_889_531_499i64,
                "staleAt": 1_797_893_131_499i64,
                "catalog": {"surface": "cc", "config": {"id": "catalog", "models": models}}
            })
            .to_string(),
        )?;
        Ok(())
    }

    #[test]
    fn native_launch_authority_binds_catalog_auxiliary_model_and_fails_closed() -> Result<()> {
        let main = serde_json::json!({
            "id": "claude-main-fixture", "section": "main",
            "thinking": {"type": "effort", "effort_options": [{"id": "low"}]},
            "runtime": {"effort_levels": ["low"]}
        });
        let aux = serde_json::json!({
            "id": "claude-aux-native", "section": "overflow", "thinking": {"type": "none"}
        });
        let acquire = |data: &Path, registry: &StoredAccountRegistry, deadline| {
            acquire_claude_launch_authority_from(registry, data, None, deadline)
        };

        // Absent cache: fails closed.
        let (_root, registry, data, deadline) = selected_fixture()?;
        assert_eq!(acquire(&data, &registry, deadline)?.auxiliary_model(), None);

        // Qualifying overflow entry: designated from catalog attributes.
        write_catalog_cache(&data, serde_json::json!([main.clone(), aux.clone()]))?;
        assert_eq!(
            acquire(&data, &registry, deadline)?.auxiliary_model(),
            Some("claude-aux-native")
        );

        // Ambiguous designation: fails closed.
        let second = serde_json::json!({
            "id": "claude-aux-second", "section": "overflow", "thinking": {"type": "none"}
        });
        write_catalog_cache(&data, serde_json::json!([main, aux, second]))?;
        assert_eq!(acquire(&data, &registry, deadline)?.auxiliary_model(), None);
        Ok(())
    }

    #[test]
    fn claude_launch_endpoint_changes_after_acquire_are_refused() -> Result<()> {
        let (_root, registry, data, deadline) = selected_fixture()?;
        super::super::launch_endpoint_tests::assert_endpoint_changes_refused(
            |socket_path| {
                acquire_from_registry(&registry, &data, None, socket_path, deadline, None)
            },
            |authority| authority.verify_binding_unchanged(),
        )
    }

    #[test]
    fn selected_managed_oauth_grant_is_bound_and_revalidated() -> Result<()> {
        let _socket =
            super::super::authority_socket_config::CamAuthoritySocketTestGuard::install(None);
        let (_root, registry, data, deadline) = selected_fixture()?;
        let binding = registry
            .selected_binding(CLAUDE_CODE_PROVIDER_ID)?
            .context("selected binding")?;
        let frozen = FrozenClaudeSelectedBinding::from_selected_binding(
            Some(authority_id_for(registry.metadata_path())),
            &binding,
        );
        let mut authority =
            acquire_claude_launch_authority_from(&registry, &data, Some(&frozen), deadline)?;
        assert_eq!(authority.oauth_grant_bytes()?, b"fake-oauth-access-token");
        let mut environment = BTreeMap::from([
            ("ANTHROPIC_API_KEY".to_string(), "ambient".to_string()),
            ("ANTHROPIC_AUTH_TOKEN".to_string(), "ambient".to_string()),
            ("CLAUDE_CODE_OAUTH_TOKEN".to_string(), "ambient".to_string()),
            (
                "CLAUDE_SECURESTORAGE_CONFIG_DIR".to_string(),
                "/ambient".to_string(),
            ),
        ]);
        authority.apply_launch_environment(&mut environment);
        assert!(!environment.contains_key("ANTHROPIC_API_KEY"));
        assert!(!environment.contains_key("ANTHROPIC_AUTH_TOKEN"));
        assert!(!environment.contains_key("CLAUDE_CODE_OAUTH_TOKEN"));
        assert!(!environment.contains_key("CLAUDE_SECURESTORAGE_CONFIG_DIR"));
        assert_eq!(
            environment.get("CLAUDE_CONFIG_DIR").map(String::as_str),
            authority.child_config_home().to_str()
        );
        assert_ne!(authority.child_config_home(), authority.managed_home());
        assert_ne!(authority.child_config_home(), authority.managed_data_root());
        let child_credential_path = authority.child_config_home().join(".credentials.json");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(authority.child_config_home())?
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
            assert_eq!(
                fs::metadata(&child_credential_path)?.permissions().mode() & 0o777,
                0o600
            );
        }
        let child_credentials = fs::read(child_credential_path)?;
        assert!(!child_credentials
            .windows(b"fake-oauth-access-token".len())
            .any(|window| window == b"fake-oauth-access-token"));
        let child_grant = authority.take_child_oauth_grant()?;
        assert!(child_credentials
            .windows(child_grant.expose().len())
            .any(|window| window == child_grant.expose()));
        let child_json: Value = serde_json::from_slice(&child_credentials)?;
        assert_eq!(
            child_json["claudeAiOauth"]["scopes"],
            serde_json::json!(["user:inference"])
        );
        registry.begin_add(
            CLAUDE_CODE_PROVIDER_ID,
            "personal",
            "Personal",
            AuthKind::OAuth,
            StoredAccountMaterial::VendorHome,
        )?;
        registry.complete_add(CLAUDE_CODE_PROVIDER_ID, "personal")?;
        registry.select_complete_revision(CLAUDE_CODE_PROVIDER_ID, "personal", None)?;
        authority.verify_binding_unchanged()?;
        registry.begin_delete(CLAUDE_CODE_PROVIDER_ID, "personal")?;
        registry.finish_delete(CLAUDE_CODE_PROVIDER_ID, "personal")?;
        authority.verify_binding_unchanged()?;
        assert!(registry
            .begin_delete(CLAUDE_CODE_PROVIDER_ID, "work")
            .is_err());
        let original = fs::read(registry.metadata_path())?;
        for (field, value) in [
            ("accountIncarnation", "0".repeat(32)),
            ("state", "deleting".into()),
        ] {
            let mut document: Value = serde_json::from_slice(&original)?;
            document["accounts"][0][field] = value.into();
            fs::write(registry.metadata_path(), serde_json::to_vec(&document)?)?;
            assert!(authority.verify_binding_unchanged().is_err(), "{field}");
        }
        fs::write(registry.metadata_path(), original)?;
        authority.verify_binding_unchanged()?;
        let ClaudeCredentialSource::Local(local) = &mut authority.source else {
            bail!("expected local Claude credential source");
        };
        local.oauth_expires_at_unix_millis = now_unix_millis()?.saturating_sub(1);
        assert!(authority.verify_binding_unchanged().is_err());
        let ClaudeCredentialSource::Local(local) = &mut authority.source else {
            bail!("expected local Claude credential source");
        };
        local.oauth_expires_at_unix_millis = deadline.saturating_add(60_000);
        fs::write(
            authority.managed_home().join(".credentials.json"),
            fixture_credentials(
                "changed-oauth-access-token",
                deadline.saturating_add(60_000),
            ),
        )?;
        assert!(authority.verify_binding_unchanged().is_err());
        Ok(())
    }

    #[test]
    fn duplicate_oauth_keys_and_deadline_shortfall_are_refused() -> Result<()> {
        let (_root, registry, data, deadline) = selected_fixture()?;
        let home = data
            .join("accounts")
            .join(CLAUDE_CODE_PROVIDER_ID)
            .join("work");
        let path = home.join(".credentials.json");
        fs::write(
            &path,
            format!(
                "{{\"claudeAiOauth\":{{\"accessToken\":\"first-fake-token\",\"accessToken\":\"second-fake-token\",\"expiresAt\":{}}}}}",
                deadline.saturating_add(60_000)
            ),
        )?;
        let duplicate_error =
            acquire_claude_launch_authority_from(&registry, &data, None, deadline)
                .err()
                .expect("duplicate OAuth keys must fail");
        let duplicate_error = format!("{duplicate_error:#}");
        assert!(!duplicate_error.contains("first-fake-token"));
        assert!(!duplicate_error.contains("second-fake-token"));
        fs::write(
            &path,
            r#"{"claudeAiOauth":{"accessToken":"must-not-be-copied-before-expiry-validation","expiresAt":"invalid"}}"#,
        )?;
        let malformed_error =
            acquire_claude_launch_authority_from(&registry, &data, None, deadline)
                .err()
                .expect("malformed OAuth metadata must fail");
        assert!(
            !format!("{malformed_error:#}").contains("must-not-be-copied-before-expiry-validation")
        );
        fs::write(
            &path,
            fixture_credentials("fake-oauth-access-token", deadline),
        )?;
        let error = acquire_claude_launch_authority_from(&registry, &data, None, deadline)
            .err()
            .expect("a grant expiring at the deadline must fail");
        assert_eq!(
            error.root_cause().to_string(),
            "managed Claude OAuth access token does not cover the launch deadline"
        );
        Ok(())
    }
}
