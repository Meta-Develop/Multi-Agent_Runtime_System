use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use coding_agent_manager_lib::error::{Error, Result};
use coding_agent_manager_lib::model::{
    Account, AuthKind, InstallState, Maturity, ProviderDescriptor, StoredAccountMaterial,
    StoredAccountMetadata, StoredAccountState,
};
use coding_agent_manager_lib::providers::antigravity_cli::AntigravityCliAdapter;
use coding_agent_manager_lib::providers::deepseek_cli::DeepSeekCliAdapter;
use coding_agent_manager_lib::providers::github_copilot::GithubCopilotAdapter;
use coding_agent_manager_lib::providers::opencode_cli::OpencodeCliAdapter;
use coding_agent_manager_lib::providers::vibe_cli::VibeCliAdapter;
use coding_agent_manager_lib::providers::{
    add_managed_account, delete_managed_account, launch_spec_for, managed_account_dir,
    select_launch_account, spawn_launch, ActivationMechanism, LaunchSpec, ManagedAccountPlan,
    ProviderAdapter, StoredAccountRegistry,
};
use coding_agent_manager_lib::storage::{CredentialStore, Secret, SecretRef};

const FAKE_SECRET: &[u8] = b"FAKE-gemini-key-launch-contract";

#[derive(Default)]
struct FakeStore {
    values: Mutex<HashMap<SecretRef, Vec<u8>>>,
    fail_put: AtomicBool,
    fail_delete: AtomicBool,
}

impl FakeStore {
    fn contains(&self, provider_id: &str, account_id: &str) -> bool {
        self.values
            .lock()
            .expect("fake store lock")
            .contains_key(&SecretRef::for_account(provider_id, account_id))
    }
}

impl CredentialStore for FakeStore {
    fn id(&self) -> &'static str {
        "launch-contract-fake"
    }

    fn is_available(&self) -> bool {
        true
    }

    fn put(&self, key: &SecretRef, secret: &Secret) -> Result<()> {
        if self.fail_put.load(Ordering::SeqCst) {
            return Err(Error::CredentialStoreUnavailable(
                "fixture store refused put".to_string(),
            ));
        }
        self.values
            .lock()
            .expect("fake store lock")
            .insert(key.clone(), secret.expose().to_vec());
        Ok(())
    }

    fn get(&self, key: &SecretRef) -> Result<Option<Secret>> {
        Ok(self
            .values
            .lock()
            .expect("fake store lock")
            .get(key)
            .cloned()
            .map(Secret::new))
    }

    fn delete(&self, key: &SecretRef) -> Result<()> {
        if self.fail_delete.load(Ordering::SeqCst) {
            return Err(Error::CredentialStoreUnavailable(
                "fixture store refused delete".to_string(),
            ));
        }
        self.values.lock().expect("fake store lock").remove(key);
        Ok(())
    }
}

struct ProbeAdapter {
    provider_id: &'static str,
    spec: LaunchSpec,
    reject_account: Option<String>,
}

impl ProbeAdapter {
    fn new(provider_id: &'static str, spec: LaunchSpec) -> Self {
        Self {
            provider_id,
            spec,
            reject_account: None,
        }
    }

    fn rejecting(provider_id: &'static str, account_id: &str) -> Self {
        Self {
            provider_id,
            spec: LaunchSpec::new("unused"),
            reject_account: Some(account_id.to_string()),
        }
    }
}

impl ProviderAdapter for ProbeAdapter {
    fn id(&self) -> &'static str {
        self.provider_id
    }

    fn descriptor(&self) -> ProviderDescriptor {
        ProviderDescriptor {
            id: self.provider_id.to_string(),
            display_name: "Probe".to_string(),
            vendor: "Fixture".to_string(),
            auth_kinds: vec![AuthKind::ApiKey],
            maturity: Maturity::Experimental,
            install_state: InstallState::Installed,
            capabilities: Vec::new(),
        }
    }

    fn config_paths(&self) -> Vec<PathBuf> {
        Vec::new()
    }

    fn detect(&self) -> InstallState {
        InstallState::Installed
    }

    fn list_accounts(&self) -> Result<Vec<Account>> {
        Ok(Vec::new())
    }

    fn activation_mechanism(&self) -> ActivationMechanism {
        ActivationMechanism::LaunchEnvironment
    }

    fn launch_spec(&self, account: &StoredAccountMetadata) -> Result<LaunchSpec> {
        if self.reject_account.as_deref() == Some(account.id.as_str()) {
            return Err(Error::ConfigWrite {
                provider: self.provider_id.to_string(),
                reason: "fixture launch selection is unavailable".to_string(),
            });
        }
        Ok(self.spec.clone())
    }

    fn activate_account(&self, _account_id: &str) -> Result<()> {
        Err(Error::NotImplemented("probe activate_account"))
    }
}

struct ManagedProbeAdapter {
    provider_id: &'static str,
    plan: ManagedAccountPlan,
    vendor_home: Option<PathBuf>,
}

impl ProviderAdapter for ManagedProbeAdapter {
    fn id(&self) -> &'static str {
        self.provider_id
    }

    fn descriptor(&self) -> ProviderDescriptor {
        ProviderDescriptor {
            id: self.provider_id.to_string(),
            display_name: "Managed probe".to_string(),
            vendor: "Fixture".to_string(),
            auth_kinds: vec![self.plan.auth_kind],
            maturity: Maturity::Experimental,
            install_state: InstallState::Installed,
            capabilities: Vec::new(),
        }
    }

    fn config_paths(&self) -> Vec<PathBuf> {
        Vec::new()
    }

    fn detect(&self) -> InstallState {
        InstallState::Installed
    }

    fn list_accounts(&self) -> Result<Vec<Account>> {
        Ok(Vec::new())
    }

    fn managed_account_plan(&self) -> Option<ManagedAccountPlan> {
        Some(self.plan)
    }

    fn provision_stored_account(&self, _account: &StoredAccountMetadata) -> Result<Option<Secret>> {
        match self.plan.material {
            StoredAccountMaterial::CredentialStore => Ok(Some(Secret::new(FAKE_SECRET.to_vec()))),
            StoredAccountMaterial::VendorHome => {
                let home = self.vendor_home.as_ref().expect("vendor-home path");
                fs::create_dir_all(home).expect("create fake vendor home");
                fs::write(home.join("auth.json"), b"FAKE-vendor-written-auth")
                    .expect("write fake vendor auth");
                Ok(None)
            }
        }
    }

    fn validate_stored_account_delete(&self, _account: &StoredAccountMetadata) -> Result<()> {
        Ok(())
    }

    fn activate_account(&self, _account_id: &str) -> Result<()> {
        Err(Error::NotImplemented("managed probe activate_account"))
    }
}

fn metadata_path(dir: &tempfile::TempDir) -> PathBuf {
    coding_agent_manager_lib::paths::stored_accounts_path(dir.path())
}

fn selected_account(provider_id: &str, material: StoredAccountMaterial) -> StoredAccountMetadata {
    StoredAccountMetadata {
        id: "work".to_string(),
        provider_id: provider_id.to_string(),
        label: "Work".to_string(),
        auth_kind: AuthKind::ApiKey,
        state: StoredAccountState::Complete,
        material,
        is_selected: true,
        account_incarnation: "0123456789abcdef0123456789abcdef".to_string(),
    }
}

#[test]
fn child_environment_probe() {
    let Some(output) = std::env::var_os("CAM_LAUNCH_PROBE_FILE") else {
        return;
    };
    let document = serde_json::json!({
        "plain": std::env::var("CAM_PLAIN_SELECTION").ok(),
        "secret": std::env::var("CAM_SECRET_SELECTION").ok(),
        "pathWasRemoved": std::env::var_os("PATH").is_none(),
        "cwd": std::env::current_dir().ok(),
    });
    fs::write(output, serde_json::to_vec(&document).expect("probe JSON"))
        .expect("write child probe output");
}

#[test]
fn core_sets_and_removes_exact_child_environment_without_mutating_its_own() {
    let dir = tempfile::tempdir().expect("tempdir");
    let output = dir.path().join("child-environment.json");
    let spec = LaunchSpec::new(std::env::current_exe().expect("current test executable"))
        .current_dir(dir.path())
        .arg("--exact")
        .arg("child_environment_probe")
        .arg("--nocapture")
        .set_plain_env("CAM_LAUNCH_PROBE_FILE", output.as_os_str())
        .set_plain_env("CAM_PLAIN_SELECTION", "selected-home")
        .set_secret_env("CAM_SECRET_SELECTION")
        .remove_env("PATH");
    let adapter = ProbeAdapter::new("gemini-cli", spec);
    let account = selected_account("gemini-cli", StoredAccountMaterial::CredentialStore);
    let store = FakeStore::default();
    store
        .put(
            &SecretRef::for_account("gemini-cli", "work"),
            &Secret::new(FAKE_SECRET.to_vec()),
        )
        .expect("seed fake credential");

    let spec = launch_spec_for(&adapter, &account).expect("validated adapter launch spec");
    assert!(spec.requires_credential());
    let status = spawn_launch(spec, &account, Some(&store))
        .expect("spawn probe")
        .wait()
        .expect("wait for probe");
    assert!(status.success(), "child probe failed: {status}");

    let observed: serde_json::Value =
        serde_json::from_slice(&fs::read(output).expect("read probe output"))
            .expect("parse probe output");
    assert_eq!(observed["plain"], "selected-home");
    assert_eq!(
        observed["secret"],
        std::str::from_utf8(FAKE_SECRET).unwrap()
    );
    assert_eq!(observed["pathWasRemoved"], true);
    let observed_cwd = PathBuf::from(observed["cwd"].as_str().expect("child cwd path"));
    assert!(observed_cwd.is_absolute(), "child cwd must be absolute");
    assert_eq!(
        observed_cwd.canonicalize().expect("canonical child cwd"),
        dir.path().canonicalize().expect("canonical expected cwd")
    );
    assert!(std::env::var_os("CAM_PLAIN_SELECTION").is_none());
    assert!(std::env::var_os("CAM_SECRET_SELECTION").is_none());
    assert!(std::env::var_os("PATH").is_some());
}

#[test]
fn github_copilot_launch_replaces_its_token_and_removes_lower_precedence_variables() {
    let home = tempfile::tempdir().expect("home");
    let data = home.path().join(".coding-agent-manager");
    let adapter = GithubCopilotAdapter::with_home(home.path()).with_data_dir(&data);
    let cred_account = selected_account("github-copilot", StoredAccountMaterial::CredentialStore);

    let spec = launch_spec_for(&adapter, &cred_account).expect("copilot credential launch spec");
    assert!(spec.requires_credential(), "the token comes from the store");
    assert!(
        spec.plain_environment().is_empty(),
        "no token or home may be declared as plain data"
    );
    let mut removed = spec.environment_removals();
    removed.sort();
    assert_eq!(removed, vec!["GH_TOKEN", "GITHUB_TOKEN"]);

    // OAuth VendorHome launches from its private 0600 file without CredentialStore.
    let mut oauth_account = selected_account("github-copilot", StoredAccountMaterial::VendorHome);
    oauth_account.auth_kind = AuthKind::OAuth;
    let managed = data.join("accounts/github-copilot").join(&oauth_account.id);
    coding_agent_manager_lib::fsx::create_dir_all_private(&managed).expect("private dir");
    coding_agent_manager_lib::fsx::write_atomic(&managed.join("oauth-token"), b"FAKE-oauth-token")
        .expect("private token");
    let oauth_spec = launch_spec_for(&adapter, &oauth_account).expect("copilot oauth launch spec");
    assert!(
        !oauth_spec.requires_credential(),
        "VendorHome OAuth must not require CredentialStore"
    );
    assert!(
        oauth_spec.plain_environment().is_empty(),
        "no token text may be declared as plain data"
    );
    let mut oauth_removed = oauth_spec.environment_removals();
    oauth_removed.sort();
    assert_eq!(oauth_removed, vec!["GH_TOKEN", "GITHUB_TOKEN"]);

    // An ApiKey + VendorHome binding is never a valid Copilot lifecycle.
    let mut invalid = selected_account("github-copilot", StoredAccountMaterial::VendorHome);
    invalid.auth_kind = AuthKind::ApiKey;
    assert!(launch_spec_for(&adapter, &invalid).is_err());
}

#[test]
fn deepseek_cli_launch_uses_private_file_secret_without_credential_store() {
    let home = tempfile::tempdir().expect("home");
    let data = home.path().join(".coding-agent-manager");
    let adapter = DeepSeekCliAdapter::with_home(home.path()).with_data_dir(&data);
    let account = selected_account("deepseek-cli", StoredAccountMaterial::VendorHome);
    let managed = data.join("accounts/deepseek-cli").join(&account.id);
    coding_agent_manager_lib::fsx::create_dir_all_private(&managed).expect("private dir");
    coding_agent_manager_lib::fsx::write_atomic(
        &managed.join("api-key"),
        b"sk-FAKE-deepseek-launch-contract-key",
    )
    .expect("private api key");

    let spec = launch_spec_for(&adapter, &account).expect("deepseek launch spec");
    assert!(
        !spec.requires_credential(),
        "DeepSeek VendorHome must not touch CredentialStore"
    );
    assert!(
        spec.has_private_file_secret(),
        "DeepSeek launch must inject DEEPSEEK_API_KEY via private file secret"
    );
    assert!(
        spec.plain_environment().is_empty(),
        "no API key may appear in plain_environment"
    );

    let invalid = selected_account("deepseek-cli", StoredAccountMaterial::CredentialStore);
    assert!(launch_spec_for(&adapter, &invalid).is_err());
}

#[test]
fn opencode_cli_launch_uses_private_file_secret_and_isolated_xdg_without_credential_store() {
    let home = tempfile::tempdir().expect("home");
    let data = home.path().join(".coding-agent-manager");
    let adapter = OpencodeCliAdapter::with_home(home.path()).with_data_dir(&data);
    let account = selected_account("opencode-cli", StoredAccountMaterial::VendorHome);
    let managed = data.join("accounts/opencode-cli").join(&account.id);
    coding_agent_manager_lib::fsx::create_dir_all_private(&managed).expect("private dir");
    coding_agent_manager_lib::fsx::write_atomic(
        &managed.join("api-key"),
        b"sk-FAKE-opencode-launch-contract-key",
    )
    .expect("private api key");

    let spec = launch_spec_for(&adapter, &account).expect("opencode launch spec");
    assert!(
        !spec.requires_credential(),
        "OpenCode VendorHome must not touch CredentialStore"
    );
    assert!(
        spec.has_private_file_secret(),
        "OpenCode launch must inject OPENCODE_API_KEY via private file secret"
    );
    let plain: HashMap<String, std::ffi::OsString> = spec.plain_environment().into_iter().collect();
    assert_eq!(plain.len(), 4, "expected only the 4 XDG_*_HOME variables");
    assert_eq!(
        plain.get("XDG_DATA_HOME").map(PathBuf::from),
        Some(managed.join("data"))
    );
    assert_eq!(
        plain.get("XDG_CONFIG_HOME").map(PathBuf::from),
        Some(managed.join("config"))
    );
    assert_eq!(
        plain.get("XDG_STATE_HOME").map(PathBuf::from),
        Some(managed.join("state"))
    );
    assert_eq!(
        plain.get("XDG_CACHE_HOME").map(PathBuf::from),
        Some(managed.join("cache"))
    );
    assert!(
        !plain.contains_key("OPENCODE_API_KEY"),
        "raw API key must never appear in plain_environment"
    );

    let invalid = selected_account("opencode-cli", StoredAccountMaterial::CredentialStore);
    assert!(launch_spec_for(&adapter, &invalid).is_err());
}

#[test]
fn launch_rejects_metadata_for_a_different_adapter() {
    let adapter = ProbeAdapter::new("gemini-cli", LaunchSpec::new("unused"));
    let account = selected_account("grok-cli", StoredAccountMaterial::VendorHome);
    let error = launch_spec_for(&adapter, &account).err().expect("mismatch");
    assert!(matches!(error, Error::UnknownProvider(ref id) if id == "grok-cli"));
}

#[test]
fn selection_is_persisted_only_after_adapter_validation() {
    let dir = tempfile::tempdir().expect("tempdir");
    let registry = StoredAccountRegistry::new(metadata_path(&dir));
    registry
        .begin_add(
            "grok-cli",
            "work",
            "Work",
            AuthKind::OAuth,
            StoredAccountMaterial::VendorHome,
        )
        .expect("begin add");
    registry
        .complete_add("grok-cli", "work")
        .expect("complete add");
    let adapter = ProbeAdapter::new("grok-cli", LaunchSpec::new("grok").current_dir(dir.path()));
    select_launch_account(&registry, &adapter, "work").expect("validated selection");
    assert_eq!(
        registry
            .selected("grok-cli")
            .expect("load selection")
            .expect("selected account")
            .id,
        "work"
    );
}

#[test]
fn select_launch_account_bumps_selection_revision_under_cas() {
    let dir = tempfile::tempdir().expect("tempdir");
    let registry = StoredAccountRegistry::new(metadata_path(&dir));
    for id in ["personal", "work"] {
        registry
            .begin_add(
                "grok-cli",
                id,
                id,
                AuthKind::OAuth,
                StoredAccountMaterial::VendorHome,
            )
            .expect("begin add");
        registry.complete_add("grok-cli", id).expect("complete add");
    }
    registry
        .select_complete("grok-cli", "personal")
        .expect("seed current selection");
    let revision_before = registry
        .selection_revision("grok-cli")
        .expect("read revision before select");

    let adapter = ProbeAdapter::new("grok-cli", LaunchSpec::new("grok").current_dir(dir.path()));
    select_launch_account(&registry, &adapter, "work").expect("validated selection switch");

    let error = registry
        .select_complete_revision("grok-cli", "personal", Some(revision_before))
        .expect_err("pre-select revision must be stale after CAS persist");
    assert!(matches!(error, Error::StaleSelection { .. }));
    assert_eq!(
        registry
            .selected("grok-cli")
            .expect("load selection")
            .expect("selected account")
            .id,
        "work"
    );
}

#[test]
fn refused_launch_validation_leaves_previous_selection_intact() {
    let dir = tempfile::tempdir().expect("tempdir");
    let registry = StoredAccountRegistry::new(metadata_path(&dir));
    for id in ["personal", "work"] {
        registry
            .begin_add(
                "grok-cli",
                id,
                id,
                AuthKind::OAuth,
                StoredAccountMaterial::VendorHome,
            )
            .expect("begin add");
        registry.complete_add("grok-cli", id).expect("complete add");
    }
    registry
        .select_complete("grok-cli", "personal")
        .expect("seed previous selection");

    let error = select_launch_account(
        &registry,
        &ProbeAdapter::rejecting("grok-cli", "work"),
        "work",
    )
    .expect_err("adapter validation must refuse");
    assert!(!error.to_string().contains("FAKE-"));
    assert_eq!(
        registry
            .selected("grok-cli")
            .expect("load selection")
            .expect("previous selection")
            .id,
        "personal"
    );
}

#[test]
fn refused_current_validation_preserves_it_and_refuses_target() {
    let dir = tempfile::tempdir().expect("tempdir");
    let registry = StoredAccountRegistry::new(metadata_path(&dir));
    for id in ["personal", "work"] {
        registry
            .begin_add(
                "grok-cli",
                id,
                id,
                AuthKind::OAuth,
                StoredAccountMaterial::VendorHome,
            )
            .expect("begin add");
        registry.complete_add("grok-cli", id).expect("complete add");
    }
    registry
        .select_complete("grok-cli", "personal")
        .expect("seed current selection");

    select_launch_account(
        &registry,
        &ProbeAdapter::rejecting("grok-cli", "personal"),
        "work",
    )
    .expect_err("current selection validation must refuse");
    assert_eq!(
        registry
            .selected("grok-cli")
            .expect("load selection")
            .expect("current selection")
            .id,
        "personal"
    );
}

#[test]
fn metadata_is_versioned_durable_selected_and_contains_no_secret_or_secret_ref() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = metadata_path(&dir);
    let registry = StoredAccountRegistry::new(&path);
    let store = FakeStore::default();
    registry
        .add_with_secret(
            "gemini-cli",
            "work",
            "Work",
            AuthKind::ApiKey,
            &Secret::new(FAKE_SECRET.to_vec()),
            &store,
        )
        .expect("add credential-backed metadata");
    registry
        .select_complete("gemini-cli", "work")
        .expect("select complete account");

    let bytes = fs::read(&path).expect("read metadata");
    let text = String::from_utf8(bytes).expect("metadata UTF-8");
    assert!(text.contains(r#""schemaVersion": 2"#), "{text}");
    assert!(text.contains(r#""accountIncarnation""#), "{text}");
    assert!(!text.contains("FAKE-"), "metadata serialized a credential");
    assert!(
        !text.contains("gemini-cli/work"),
        "metadata serialized a derived SecretRef"
    );

    let reopened = StoredAccountRegistry::new(&path);
    let account = reopened
        .selected("gemini-cli")
        .expect("load durable selection")
        .expect("selected account");
    assert_eq!(account.state, StoredAccountState::Complete);
    assert_eq!(account.material, StoredAccountMaterial::CredentialStore);
    assert!(!format!("{account:?}").contains("FAKE-"));
}

#[test]
fn core_managed_credential_lifecycle_uses_only_credential_store() {
    let dir = tempfile::tempdir().expect("tempdir");
    let registry = StoredAccountRegistry::new(metadata_path(&dir));
    let store = FakeStore::default();
    let adapter = ManagedProbeAdapter {
        provider_id: "gemini-cli",
        plan: ManagedAccountPlan {
            auth_kind: AuthKind::ApiKey,
            material: StoredAccountMaterial::CredentialStore,
        },
        vendor_home: None,
    };

    add_managed_account(&registry, &adapter, "work", "Work", Some(&store)).expect("managed add");
    assert!(store.contains("gemini-cli", "work"));
    assert_eq!(
        registry
            .complete("gemini-cli", "work")
            .expect("complete metadata")
            .material,
        StoredAccountMaterial::CredentialStore
    );
    assert!(!fs::read_to_string(metadata_path(&dir))
        .expect("metadata text")
        .contains("FAKE-"));

    delete_managed_account(&registry, &adapter, "work", Some(&store)).expect("managed delete");
    assert!(!store.contains("gemini-cli", "work"));
    assert!(registry.load().expect("metadata after delete").is_empty());
}

#[test]
fn core_managed_delete_forgets_metadata_but_retains_vendor_home() {
    let dir = tempfile::tempdir().expect("tempdir");
    let registry = StoredAccountRegistry::new(metadata_path(&dir));
    let vendor_home = dir.path().join("accounts/grok-cli/work");
    let adapter = ManagedProbeAdapter {
        provider_id: "grok-cli",
        plan: ManagedAccountPlan {
            auth_kind: AuthKind::OAuth,
            material: StoredAccountMaterial::VendorHome,
        },
        vendor_home: Some(vendor_home.clone()),
    };

    add_managed_account(&registry, &adapter, "work", "Work", None).expect("managed add");
    assert!(vendor_home.join("auth.json").is_file());
    delete_managed_account(&registry, &adapter, "work", None).expect("managed delete");
    assert!(
        vendor_home.join("auth.json").is_file(),
        "generic deletion must retain the vendor-written home"
    );
    assert!(registry.load().expect("metadata after delete").is_empty());
}

#[test]
fn failed_add_is_pending_and_recovery_removes_metadata_and_any_credential() {
    let dir = tempfile::tempdir().expect("tempdir");
    let registry = StoredAccountRegistry::new(metadata_path(&dir));
    let store = FakeStore::default();
    store.fail_put.store(true, Ordering::SeqCst);
    let error = registry
        .add_with_secret(
            "gemini-cli",
            "work",
            "Work",
            AuthKind::ApiKey,
            &Secret::new(FAKE_SECRET.to_vec()),
            &store,
        )
        .expect_err("fixture put must fail");
    assert!(!error.to_string().contains("FAKE-"));
    let accounts = registry.load().expect("load pending metadata");
    assert_eq!(accounts.len(), 1);
    assert_eq!(accounts[0].state, StoredAccountState::Pending);

    store.fail_put.store(false, Ordering::SeqCst);
    registry.recover(Some(&store)).expect("recover pending add");
    assert!(registry.load().expect("load recovered metadata").is_empty());
    assert!(!store.contains("gemini-cli", "work"));
}

#[test]
fn recovery_preserves_pending_vendor_home_for_provider_specific_validation() {
    let dir = tempfile::tempdir().expect("tempdir");
    let registry = StoredAccountRegistry::new(metadata_path(&dir));
    registry
        .begin_add(
            "grok-cli",
            "work",
            "Work",
            AuthKind::OAuth,
            StoredAccountMaterial::VendorHome,
        )
        .expect("begin vendor-home add");
    registry.recover(None).expect("generic recovery");
    let accounts = registry.load().expect("load metadata");
    assert_eq!(accounts.len(), 1);
    assert_eq!(accounts[0].state, StoredAccountState::Pending);
    assert_eq!(accounts[0].material, StoredAccountMaterial::VendorHome);
}

#[test]
fn failed_delete_is_durable_unselected_and_recovery_finishes_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let registry = StoredAccountRegistry::new(metadata_path(&dir));
    let store = FakeStore::default();
    registry
        .add_with_secret(
            "gemini-cli",
            "work",
            "Work",
            AuthKind::ApiKey,
            &Secret::new(FAKE_SECRET.to_vec()),
            &store,
        )
        .expect("add account");
    registry
        .select_complete("gemini-cli", "work")
        .expect("select account");
    store.fail_delete.store(true, Ordering::SeqCst);
    let error = registry
        .delete("gemini-cli", "work", Some(&store))
        .expect_err("fixture delete must fail");
    assert!(!error.to_string().contains("FAKE-"));
    let deleting = registry.load().expect("load deleting metadata");
    assert_eq!(deleting[0].state, StoredAccountState::Deleting);
    assert!(!deleting[0].is_selected);
    assert!(registry
        .selected("gemini-cli")
        .expect("selection")
        .is_none());

    store.fail_delete.store(false, Ordering::SeqCst);
    registry.recover(Some(&store)).expect("recover deletion");
    assert!(registry.load().expect("load recovered metadata").is_empty());
    assert!(!store.contains("gemini-cli", "work"));
}

#[test]
fn newer_metadata_schema_is_refused_without_echoing_document_contents() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = metadata_path(&dir);
    fs::write(
        &path,
        br#"{"schemaVersion":3,"accounts":[{"id":"work","providerId":"gemini-cli","label":"FAKE-must-not-echo","authKind":"api-key","state":"complete","material":"credential-store","isSelected":false}]}"#,
    )
    .expect("write newer metadata fixture");
    let error = StoredAccountRegistry::new(path)
        .load()
        .expect_err("newer schema must be refused");
    let message = error.to_string();
    assert!(
        message.contains("unsupported schema version 3"),
        "{message}"
    );
    assert!(!message.contains("FAKE-"), "error echoed document contents");
}

// ---------------------------------------------------------------------------
// Antigravity CLI (`HOME` isolation) and Mistral Vibe (`VIBE_HOME` / API key)
// ---------------------------------------------------------------------------

const AGY_TOKEN: &str = ".gemini/antigravity-cli/antigravity-oauth-token-unified";
const VIBE_TOKEN: &str = "oidc_tokens.json";

struct VendorFixture {
    _root: tempfile::TempDir,
    user_home: PathBuf,
    data_dir: PathBuf,
    workspace: PathBuf,
}

impl VendorFixture {
    fn new() -> Self {
        let root = tempfile::tempdir().expect("tempdir");
        let user_home = root.path().join("user-home");
        let data_dir = root.path().join("data");
        let workspace = root.path().join("workspace");
        for directory in [&user_home, &workspace] {
            fs::create_dir_all(directory).expect("fixture directory");
        }
        Self {
            _root: root,
            user_home,
            data_dir,
            workspace,
        }
    }

    fn antigravity(&self) -> AntigravityCliAdapter {
        AntigravityCliAdapter::with_home(&self.user_home)
            .with_data_dir(&self.data_dir)
            .with_working_directory(&self.workspace)
            .with_program("/bin/true")
    }

    fn vibe(&self) -> VibeCliAdapter {
        VibeCliAdapter::with_home(&self.user_home)
            .with_data_dir(&self.data_dir)
            .with_working_directory(&self.workspace)
            .with_program("/bin/true")
    }

    fn home(&self, provider_id: &str, account_id: &str) -> PathBuf {
        managed_account_dir(&self.data_dir, provider_id, account_id)
    }

    /// Stage an owner-only managed home holding a FAKE token document.
    fn stage_home(&self, provider_id: &str, account_id: &str, token_relative: &str) -> PathBuf {
        let home = self.home(provider_id, account_id);
        let token = home.join(token_relative);
        fs::create_dir_all(token.parent().expect("token parent")).expect("managed home");
        fs::write(&token, br#"{"access_token":"FAKE-launch-contract-token"}"#).expect("token");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut directory = token.parent().map(PathBuf::from);
            while let Some(current) = directory {
                fs::set_permissions(&current, fs::Permissions::from_mode(0o700))
                    .expect("private directory");
                if current == home {
                    break;
                }
                directory = current.parent().map(PathBuf::from);
            }
            fs::set_permissions(&token, fs::Permissions::from_mode(0o600)).expect("private token");
        }
        home
    }
}

fn vendor_metadata(
    provider_id: &str,
    auth_kind: AuthKind,
    material: StoredAccountMaterial,
) -> StoredAccountMetadata {
    StoredAccountMetadata {
        id: "work".to_string(),
        provider_id: provider_id.to_string(),
        label: "Work".to_string(),
        auth_kind,
        state: StoredAccountState::Complete,
        material,
        is_selected: true,
        account_incarnation: "0123456789abcdef0123456789abcdef".to_string(),
    }
}

fn oauth_home_metadata(provider_id: &str) -> StoredAccountMetadata {
    vendor_metadata(
        provider_id,
        AuthKind::OAuth,
        StoredAccountMaterial::VendorHome,
    )
}

#[test]
fn antigravity_launch_selects_only_the_managed_home_and_keeps_ambient_environment() {
    let fixture = VendorFixture::new();
    let home = fixture.stage_home("antigravity-cli", "work", AGY_TOKEN);
    let account = oauth_home_metadata("antigravity-cli");

    let spec = launch_spec_for(&fixture.antigravity(), &account).expect("antigravity launch spec");
    assert!(!spec.requires_credential());
    assert_eq!(
        spec.plain_environment(),
        vec![
            ("HOME".to_string(), home.as_os_str().to_os_string()),
            ("AGY_CLI_FORCE_FILE_TOKEN_STORAGE".to_string(), "1".into()),
        ]
    );
    assert!(
        spec.environment_removals().is_empty(),
        "PATH, TMPDIR and the rest of the environment must stay untouched"
    );
}

#[test]
fn vibe_oauth_launch_selects_vibe_home_and_removes_ambient_api_key() {
    let fixture = VendorFixture::new();
    let home = fixture.stage_home("vibe-cli", "work", VIBE_TOKEN);
    let account = oauth_home_metadata("vibe-cli");

    let spec = launch_spec_for(&fixture.vibe(), &account).expect("vibe oauth launch spec");
    assert!(!spec.requires_credential());
    assert_eq!(
        spec.plain_environment(),
        vec![
            ("VIBE_HOME".to_string(), home.as_os_str().to_os_string()),
            ("VIBE_TOKEN_STORE".to_string(), "file".into()),
        ]
    );
    assert_eq!(
        spec.environment_removals(),
        vec!["MISTRAL_API_KEY".to_string()],
        "an ambient API key must not override the selected OIDC account"
    );
}

#[test]
fn vibe_api_key_launch_injects_only_the_stored_credential() {
    let fixture = VendorFixture::new();
    let account = vendor_metadata(
        "vibe-cli",
        AuthKind::ApiKey,
        StoredAccountMaterial::CredentialStore,
    );

    let spec = launch_spec_for(&fixture.vibe(), &account).expect("vibe api-key launch spec");
    assert!(spec.requires_credential());
    assert!(
        spec.plain_environment().is_empty(),
        "an API-key launch must not select a vendor home or carry key text"
    );
    assert!(spec.environment_removals().is_empty());
    assert!(
        !fixture.data_dir.exists(),
        "an API-key launch must not create a managed home"
    );
}

#[test]
fn antigravity_and_vibe_refuse_foreign_incomplete_and_mismatched_metadata() {
    let fixture = VendorFixture::new();
    fixture.stage_home("antigravity-cli", "work", AGY_TOKEN);
    fixture.stage_home("vibe-cli", "work", VIBE_TOKEN);

    let agy = fixture.antigravity();
    let vibe = fixture.vibe();

    // Metadata belonging to the other provider.
    let error = launch_spec_for(&agy, &oauth_home_metadata("vibe-cli"))
        .err()
        .expect("foreign metadata");
    assert!(matches!(error, Error::UnknownProvider(ref id) if id == "vibe-cli"));
    let error = launch_spec_for(&vibe, &oauth_home_metadata("antigravity-cli"))
        .err()
        .expect("foreign metadata");
    assert!(matches!(error, Error::UnknownProvider(ref id) if id == "antigravity-cli"));

    // Incomplete accounts never launch.
    for (adapter, provider) in [
        (&agy as &dyn ProviderAdapter, "antigravity-cli"),
        (&vibe as &dyn ProviderAdapter, "vibe-cli"),
    ] {
        for state in [StoredAccountState::Pending, StoredAccountState::Deleting] {
            let mut account = oauth_home_metadata(provider);
            account.state = state;
            assert!(
                launch_spec_for(adapter, &account).is_err(),
                "{provider} launched a {state:?} account"
            );
        }
    }

    // Antigravity has no API-key lifecycle; Vibe pairs each kind with one material.
    assert!(launch_spec_for(
        &agy,
        &vendor_metadata(
            "antigravity-cli",
            AuthKind::ApiKey,
            StoredAccountMaterial::CredentialStore
        )
    )
    .is_err());
    assert!(launch_spec_for(
        &vibe,
        &vendor_metadata(
            "vibe-cli",
            AuthKind::ApiKey,
            StoredAccountMaterial::VendorHome
        )
    )
    .is_err());
    assert!(launch_spec_for(
        &vibe,
        &vendor_metadata(
            "vibe-cli",
            AuthKind::OAuth,
            StoredAccountMaterial::CredentialStore
        )
    )
    .is_err());

    // Path-escape ids never reach the filesystem.
    for provider in ["antigravity-cli", "vibe-cli"] {
        let mut account = oauth_home_metadata(provider);
        account.id = "../etc".to_string();
        let adapter: &dyn ProviderAdapter = if provider == "antigravity-cli" {
            &agy
        } else {
            &vibe
        };
        assert!(launch_spec_for(adapter, &account).is_err());
    }
}

#[test]
fn antigravity_and_vibe_selection_requires_a_validated_managed_home() {
    let fixture = VendorFixture::new();
    let metadata_dir = tempfile::tempdir().expect("metadata tempdir");
    let registry = StoredAccountRegistry::new(metadata_path(&metadata_dir));
    for provider in ["antigravity-cli", "vibe-cli"] {
        for id in ["personal", "work"] {
            registry
                .begin_add(
                    provider,
                    id,
                    id,
                    AuthKind::OAuth,
                    StoredAccountMaterial::VendorHome,
                )
                .expect("begin add");
            registry.complete_add(provider, id).expect("complete add");
        }
    }
    fixture.stage_home("antigravity-cli", "personal", AGY_TOKEN);
    fixture.stage_home("vibe-cli", "personal", VIBE_TOKEN);

    for (provider, adapter) in [
        (
            "antigravity-cli",
            Box::new(fixture.antigravity()) as Box<dyn ProviderAdapter>,
        ),
        ("vibe-cli", Box::new(fixture.vibe())),
    ] {
        select_launch_account(&registry, adapter.as_ref(), "personal")
            .expect("validated selection");
        // `work` has registry metadata but no vendor token on disk.
        let error = select_launch_account(&registry, adapter.as_ref(), "work")
            .expect_err("token-less home must be refused");
        assert!(!error.to_string().contains("FAKE-"));
        assert_eq!(
            registry
                .selected(provider)
                .expect("load selection")
                .expect("previous selection")
                .id,
            "personal",
            "{provider}: a refused switch must keep the previous selection"
        );
    }
}

#[cfg(unix)]
#[test]
fn antigravity_and_vibe_refuse_loose_permissions_and_symlinked_tokens() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let fixture = VendorFixture::new();
    for (provider, token_relative) in [("antigravity-cli", AGY_TOKEN), ("vibe-cli", VIBE_TOKEN)] {
        let adapter: Box<dyn ProviderAdapter> = if provider == "antigravity-cli" {
            Box::new(fixture.antigravity())
        } else {
            Box::new(fixture.vibe())
        };
        let account = oauth_home_metadata(provider);
        let home = fixture.stage_home(provider, "work", token_relative);
        let token = home.join(token_relative);
        launch_spec_for(adapter.as_ref(), &account).expect("baseline launch");

        fs::set_permissions(&token, fs::Permissions::from_mode(0o644)).expect("loosen token");
        let error = launch_spec_for(adapter.as_ref(), &account)
            .err()
            .expect("group/world-readable token");
        assert!(!error.to_string().contains("FAKE-"), "{error}");
        fs::set_permissions(&token, fs::Permissions::from_mode(0o600)).expect("restore token");

        let target = home.join("elsewhere.json");
        fs::write(&target, br#"{"access_token":"FAKE-symlink-target"}"#).expect("target");
        fs::remove_file(&token).expect("remove token");
        symlink(&target, &token).expect("symlink token");
        let error = launch_spec_for(adapter.as_ref(), &account)
            .err()
            .expect("symlinked token");
        assert!(!error.to_string().contains("FAKE-"), "{error}");
    }
}
