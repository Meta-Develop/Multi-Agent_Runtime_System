use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use coding_agent_manager_lib::account_authority::{ObservationOutcome, StoredAccountRegistry};
use coding_agent_manager_lib::model::{
    AuthKind, QuotaSource, StoredAccountMaterial, StoredAccountMetadata, StoredAccountState,
};
use coding_agent_manager_lib::providers::deepseek_cli::{
    DeepSeekCliAdapter, API_KEY_ENV, PROVIDER_ID,
};
#[cfg(unix)]
use coding_agent_manager_lib::providers::spawn_launch;
use coding_agent_manager_lib::providers::{
    add_managed_account, delete_managed_account, launch_spec_for, managed_account_dir,
    select_launch_account, ActivationMechanism, ProviderAdapter,
};

const FAKE_KEY: &str = "sk-FAKE-deepseek-test-key-0123456789";

static ENV_MUTEX: Mutex<()> = Mutex::new(());

struct Fixture {
    _root: tempfile::TempDir,
    home: PathBuf,
    data_dir: PathBuf,
    workspace: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let root = tempfile::tempdir().expect("tempdir");
        let home = root.path().join("home");
        let data_dir = root.path().join("data");
        let workspace = root.path().join("workspace");
        for dir in [&home, &workspace] {
            fs::create_dir_all(dir).expect("mkdir");
        }
        coding_agent_manager_lib::fsx::create_dir_all_private(&data_dir).expect("private data dir");
        Self {
            _root: root,
            home,
            data_dir,
            workspace,
        }
    }

    fn registry(&self) -> StoredAccountRegistry {
        StoredAccountRegistry::new(coding_agent_manager_lib::paths::stored_accounts_path(
            &self.data_dir,
        ))
    }

    fn adapter(&self) -> DeepSeekCliAdapter {
        DeepSeekCliAdapter::with_home(&self.home)
            .with_data_dir(&self.data_dir)
            .with_working_directory(&self.workspace)
            .with_program("/bin/true")
    }

    fn key_path(&self, account_id: &str) -> PathBuf {
        managed_account_dir(&self.data_dir, PROVIDER_ID, account_id).join("api-key")
    }
}

#[test]
fn provision_from_deepseek_api_key_env_writes_0600_vendor_home_with_zero_keychain() {
    let _guard = ENV_MUTEX.lock().expect("env mutex");
    let fixture = Fixture::new();
    let registry = fixture.registry();

    let prev = std::env::var_os(API_KEY_ENV);
    std::env::set_var(API_KEY_ENV, FAKE_KEY);
    let adapter = DeepSeekCliAdapter::default()
        .with_data_dir(&fixture.data_dir)
        .with_working_directory(&fixture.workspace);
    let add_result = add_managed_account(&registry, &adapter, "primary", "Primary", None);
    match prev {
        Some(val) => std::env::set_var(API_KEY_ENV, val),
        None => std::env::remove_var(API_KEY_ENV),
    }
    add_result.expect("add managed account without CredentialStore");

    let stored = registry
        .complete(PROVIDER_ID, "primary")
        .expect("complete account");
    assert_eq!(stored.auth_kind, AuthKind::ApiKey);
    assert_eq!(stored.material, StoredAccountMaterial::VendorHome);

    let key_path = fixture.key_path("primary");
    assert!(key_path.is_file(), "api-key file must exist");
    assert_eq!(fs::read_to_string(&key_path).expect("read key"), FAKE_KEY);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir_mode = fs::symlink_metadata(key_path.parent().unwrap())
            .expect("dir meta")
            .permissions()
            .mode()
            & 0o777;
        let file_mode = fs::symlink_metadata(&key_path)
            .expect("file meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700, "managed dir must be 0700");
        assert_eq!(file_mode, 0o600, "api-key file must be 0600");
    }

    let metadata_text = fs::read_to_string(registry.metadata_path()).expect("read metadata");
    assert!(
        !metadata_text.contains(FAKE_KEY),
        "registry metadata must never contain the API key"
    );

    let auth = adapter
        .observe_auth_for_account(&stored, None)
        .expect("observe auth");
    assert_eq!(auth.outcome, ObservationOutcome::Observed);
}

#[test]
fn launch_injects_deepseek_api_key_via_private_file_secret_without_plain_env() {
    let fixture = Fixture::new();
    let registry = fixture.registry();
    let adapter = fixture.adapter().with_test_api_key(FAKE_KEY);

    assert_eq!(
        adapter.activation_mechanism(),
        ActivationMechanism::LaunchEnvironment
    );

    add_managed_account(&registry, &adapter, "work", "Work", None).expect("add account");
    select_launch_account(&registry, &adapter, "work").expect("select account");
    let selected = registry
        .selected(PROVIDER_ID)
        .expect("load selected")
        .expect("selected account");

    let spec = launch_spec_for(&adapter, &selected).expect("launch spec");
    assert!(
        !spec.requires_credential(),
        "must not require CredentialStore"
    );
    assert!(
        spec.has_private_file_secret(),
        "must use set_private_file_secret_env"
    );
    assert!(
        spec.plain_environment().is_empty(),
        "raw API key must never appear in plain_environment"
    );

    // Verify actual child process spawn receives DEEPSEEK_API_KEY without a CredentialStore.
    #[cfg(unix)]
    {
        let out_file = fixture.workspace.join("env-check.txt");
        let script = fixture.workspace.join("check-dsh.sh");
        fs::write(
            &script,
            format!(
                "#!/bin/sh\nprintf '%s' \"$DEEPSEEK_API_KEY\" > '{}'\n",
                out_file.display()
            ),
        )
        .expect("write script");
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).expect("chmod");
        }
        let launch_adapter = fixture.adapter().with_program(&script);
        let spec = launch_spec_for(&launch_adapter, &selected).expect("script launch spec");
        let status = spawn_launch(spec, &selected, None)
            .expect("spawn child without CredentialStore")
            .wait()
            .expect("wait child");
        assert!(status.success(), "child script failed: {status}");
        assert_eq!(
            fs::read_to_string(&out_file).expect("read child output"),
            FAKE_KEY
        );
    }
}

#[test]
fn balance_api_parses_positive_exhausted_and_fail_closed_responses() {
    let fixture = Fixture::new();
    let registry = fixture.registry();
    let setup_adapter = fixture.adapter().with_test_api_key(FAKE_KEY);
    add_managed_account(&registry, &setup_adapter, "work", "Work", None).expect("add account");
    let account = registry.complete(PROVIDER_ID, "work").expect("complete");

    // 1. Positive USD balance (prefers USD over CNY).
    let seen_key = Arc::new(Mutex::new(String::new()));
    let seen_clone = Arc::clone(&seen_key);
    let positive_adapter = fixture.adapter().with_balance_probe(Arc::new(move |key, _| {
        *seen_clone.lock().unwrap() = key.to_string();
        Ok(br#"{
            "is_available": true,
            "balance_infos": [
                {"currency": "CNY", "total_balance": "50.00", "granted_balance": "0.00", "topped_up_balance": "50.00"},
                {"currency": "USD", "total_balance": "12.34", "granted_balance": "2.34", "topped_up_balance": "10.00"}
            ]
        }"#
        .to_vec())
    }));
    let (snapshots, plan) = positive_adapter
        .quota_and_plan_for_account_with_deadline(&account, None)
        .expect("positive balance probe");
    assert_eq!(*seen_key.lock().unwrap(), FAKE_KEY);
    assert_eq!(snapshots.len(), 1);
    assert_eq!(snapshots[0].window_label.as_deref(), Some("balance"));
    assert_eq!(snapshots[0].utilization, 0.0);
    assert_eq!(snapshots[0].source, QuotaSource::Api);
    assert_eq!(
        snapshots[0].account_incarnation.as_deref(),
        Some(account.account_incarnation.as_str())
    );
    assert_eq!(plan.as_deref(), Some("USD 12.34 available"));

    // 2. Exhausted / unavailable balance (`is_available: false`).
    let unavailable_adapter = fixture.adapter().with_balance_probe(Arc::new(|_, _| {
        Ok(br#"{
            "is_available": false,
            "balance_infos": [
                {"currency": "USD", "total_balance": "0.00"}
            ]
        }"#
        .to_vec())
    }));
    let (snapshots, plan) = unavailable_adapter
        .quota_and_plan_for_account_with_deadline(&account, None)
        .expect("unavailable balance probe");
    assert_eq!(snapshots.len(), 1);
    assert_eq!(snapshots[0].window_label.as_deref(), Some("balance"));
    assert_eq!(snapshots[0].utilization, 1.0);
    assert_eq!(snapshots[0].source, QuotaSource::Api);
    assert_eq!(plan, None);

    // 3. Zero total_balance even when is_available is true.
    let zero_adapter = fixture.adapter().with_balance_probe(Arc::new(|_, _| {
        Ok(br#"{
            "is_available": true,
            "balance_infos": [
                {"currency": "USD", "total_balance": "0.00"}
            ]
        }"#
        .to_vec())
    }));
    let (snapshots, plan) = zero_adapter
        .quota_and_plan_for_account_with_deadline(&account, None)
        .expect("zero balance probe");
    assert_eq!(snapshots.len(), 1);
    assert_eq!(snapshots[0].utilization, 1.0);
    assert_eq!(plan, None);

    // 4. Malformed JSON, missing `is_available`, and transport errors all fail closed.
    for payload in [
        Ok(b"not-json".to_vec()),
        Ok(br#"{"balance_infos":[{"currency":"USD","total_balance":"12.34"}]}"#.to_vec()),
        Ok(br#"{"is_available": true, "balance_infos": []}"#.to_vec()),
        Err("HTTP 500".to_string()),
    ] {
        let probe_adapter = fixture
            .adapter()
            .with_balance_probe(Arc::new(move |_, _| payload.clone()));
        let (snapshots, plan) = probe_adapter
            .quota_and_plan_for_account_with_deadline(&account, None)
            .expect("fail closed must return Ok(([], None))");
        assert!(snapshots.is_empty(), "must not fabricate quota snapshots");
        assert_eq!(plan, None, "must not fabricate plan label");
    }
}

#[cfg(unix)]
#[test]
fn symlinked_or_world_readable_api_key_is_rejected_fail_closed() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let fixture = Fixture::new();
    let registry = fixture.registry();
    let adapter = fixture.adapter().with_test_api_key(FAKE_KEY);
    add_managed_account(&registry, &adapter, "work", "Work", None).expect("add account");
    let account = registry.complete(PROVIDER_ID, "work").expect("complete");
    let key_path = fixture.key_path("work");

    // World-readable api-key must be rejected.
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).expect("chmod 0644");
    assert!(launch_spec_for(&adapter, &account).is_err());
    assert!(adapter.validate_stored_account_delete(&account).is_err());
    let auth = adapter
        .observe_auth_for_account(&account, None)
        .expect("observe auth");
    assert!(
        matches!(auth.outcome, ObservationOutcome::Failed { .. }),
        "expected Failed auth observation, got {:?}",
        auth.outcome
    );

    let probe_adapter = fixture.adapter().with_balance_probe(Arc::new(|_, _| {
        panic!("balance probe must not run with world-readable key")
    }));
    let (snapshots, plan) = probe_adapter
        .quota_and_plan_for_account_with_deadline(&account, None)
        .expect("fail closed");
    assert!(snapshots.is_empty());
    assert_eq!(plan, None);

    // Symlinked api-key must be rejected.
    let target = fixture.workspace.join("outside-key");
    fs::write(&target, FAKE_KEY).expect("write target");
    fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
    fs::remove_file(&key_path).expect("remove key");
    symlink(&target, &key_path).expect("symlink key");

    assert!(launch_spec_for(&adapter, &account).is_err());
    assert!(adapter.validate_stored_account_delete(&account).is_err());
    let auth = adapter
        .observe_auth_for_account(&account, None)
        .expect("observe auth");
    assert!(
        matches!(auth.outcome, ObservationOutcome::Failed { .. }),
        "expected Failed auth observation, got {:?}",
        auth.outcome
    );
}

#[test]
fn clean_delete_removes_managed_account_and_directory() {
    let fixture = Fixture::new();
    let registry = fixture.registry();
    let adapter = fixture.adapter().with_test_api_key(FAKE_KEY);
    let ambient_dsh = fixture.home.join(".dsh");
    fs::create_dir_all(&ambient_dsh).expect("mkdir ambient .dsh");
    fs::write(ambient_dsh.join("config.json"), b"{\"theme\":\"dark\"}").expect("ambient config");

    add_managed_account(&registry, &adapter, "work", "Work", None).expect("add account");
    let home = managed_account_dir(&fixture.data_dir, PROVIDER_ID, "work");
    assert!(home.join("api-key").is_file());

    delete_managed_account(&registry, &adapter, "work", None).expect("managed delete");
    assert!(registry.load().expect("load registry").is_empty());
    assert!(
        !home.exists(),
        "managed directory must be removed by delete_managed_account"
    );
    assert_eq!(
        fs::read(ambient_dsh.join("config.json")).expect("ambient untouched"),
        b"{\"theme\":\"dark\"}"
    );

    let missing_err = adapter.delete_account("work");
    assert!(
        missing_err.is_err(),
        "delete_account after managed delete must return UnknownAccount"
    );

    // Verify invalid metadata state is refused.
    let pending = StoredAccountMetadata {
        id: "work".to_string(),
        provider_id: PROVIDER_ID.to_string(),
        label: "Work".to_string(),
        auth_kind: AuthKind::ApiKey,
        state: StoredAccountState::Pending,
        material: StoredAccountMaterial::VendorHome,
        is_selected: false,
        account_incarnation: "0123456789abcdef0123456789abcdef".to_string(),
    };
    assert!(launch_spec_for(&adapter, &pending).is_err());
}

#[test]
fn observe_models_fetches_and_caches_deepseek_catalog_and_respects_offline_hermetic_mode() {
    use coding_agent_manager_lib::account_authority::{ModelAccessOutcome, ObservationOutcome};

    let fixture = Fixture::new();
    let registry = fixture.registry();
    let adapter = fixture.adapter().with_test_api_key(FAKE_KEY);
    add_managed_account(&registry, &adapter, "work", "Work", None).expect("add account");
    let account = registry.complete(PROVIDER_ID, "work").expect("complete");
    let home = managed_account_dir(&fixture.data_dir, PROVIDER_ID, "work");

    // Hermetic adapter without probe stays strictly offline.
    let offline = adapter
        .observe_models_for_account(&account)
        .expect("offline observe");
    assert_eq!(offline.outcome, ObservationOutcome::Unknown);

    // With injected models_probe, fetches `/models`, writes 0600 cache, and returns non-stale Observed.
    let probe_adapter = fixture.adapter().with_models_probe(Arc::new(|key, _| {
        assert_eq!(key, FAKE_KEY);
        Ok(
            br#"{"object":"list","data":[{"id":"deepseek-chat"},{"id":"deepseek-reasoner"}]}"#
                .to_vec(),
        )
    }));
    let observed = probe_adapter
        .observe_models_for_account(&account)
        .expect("probed observe");
    assert_eq!(observed.outcome, ObservationOutcome::Observed);
    let content = observed.content.expect("models content");
    assert_eq!(content.models.len(), 2);
    assert_eq!(content.models[0].model_id, "deepseek-chat");
    assert_eq!(content.models[1].model_id, "deepseek-reasoner");
    assert_eq!(content.models[0].access, ModelAccessOutcome::UnknownAccess);
    assert!(!content.provenance.expect("provenance").stale);

    let cache_path = home.join("model_catalog_cache.json");
    assert!(cache_path.is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&cache_path)
                .expect("cache meta")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    // Subsequent observation reads the fresh 0600 cache offline without calling the probe.
    let cached = adapter
        .observe_models_for_account(&account)
        .expect("cached observe");
    assert_eq!(cached.outcome, ObservationOutcome::Observed);
    let cached_content = cached.content.expect("cached content");
    assert_eq!(cached_content.models.len(), 2);
    assert!(!cached_content.provenance.expect("provenance").stale);
}
