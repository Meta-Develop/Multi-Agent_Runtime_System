use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;

use coding_agent_manager_lib::account_authority::{ObservationOutcome, StoredAccountRegistry};
use coding_agent_manager_lib::model::{
    AuthKind, StoredAccountMaterial, StoredAccountMetadata, StoredAccountState,
};
use coding_agent_manager_lib::providers::opencode_cli::{
    OpencodeCliAdapter, API_KEY_ENV, PROVIDER_ID,
};
#[cfg(unix)]
use coding_agent_manager_lib::providers::spawn_launch;
use coding_agent_manager_lib::providers::{
    add_managed_account, delete_managed_account, launch_spec_for, managed_account_dir,
    select_launch_account, ActivationMechanism, ProviderAdapter,
};

const FAKE_KEY: &str = "sk-FAKE-opencode-test-key-0123456789";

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

    fn adapter(&self) -> OpencodeCliAdapter {
        OpencodeCliAdapter::with_home(&self.home)
            .with_data_dir(&self.data_dir)
            .with_working_directory(&self.workspace)
            .with_program("/bin/true")
    }

    fn account_home(&self, account_id: &str) -> PathBuf {
        managed_account_dir(&self.data_dir, PROVIDER_ID, account_id)
    }

    fn key_path(&self, account_id: &str) -> PathBuf {
        self.account_home(account_id).join("api-key")
    }
}

#[test]
fn provision_from_opencode_api_key_env_writes_0600_vendor_home_and_xdg_dirs_with_zero_keychain() {
    let _guard = ENV_MUTEX.lock().expect("env mutex");
    let fixture = Fixture::new();
    let registry = fixture.registry();

    let prev = std::env::var_os(API_KEY_ENV);
    std::env::set_var(API_KEY_ENV, FAKE_KEY);
    let adapter = OpencodeCliAdapter::default()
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

    let account_home = fixture.account_home("primary");
    let key_path = fixture.key_path("primary");
    assert!(key_path.is_file(), "api-key file must exist");
    assert_eq!(fs::read_to_string(&key_path).expect("read key"), FAKE_KEY);

    for subdir in ["data", "config", "state", "cache"] {
        let dir = account_home.join(subdir);
        assert!(dir.is_dir(), "isolated XDG {subdir} dir must exist");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::symlink_metadata(&dir)
                .expect("xdg dir meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o700, "XDG {subdir} dir must be 0700");
        }
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir_mode = fs::symlink_metadata(&account_home)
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
fn launch_injects_opencode_api_key_via_private_file_secret_and_isolates_xdg() {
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

    let account_home = fixture.account_home("work");
    let plain: HashMap<String, std::ffi::OsString> = spec.plain_environment().into_iter().collect();
    assert_eq!(
        plain.get("XDG_DATA_HOME").map(PathBuf::from),
        Some(account_home.join("data"))
    );
    assert_eq!(
        plain.get("XDG_CONFIG_HOME").map(PathBuf::from),
        Some(account_home.join("config"))
    );
    assert_eq!(
        plain.get("XDG_STATE_HOME").map(PathBuf::from),
        Some(account_home.join("state"))
    );
    assert_eq!(
        plain.get("XDG_CACHE_HOME").map(PathBuf::from),
        Some(account_home.join("cache"))
    );
    assert!(
        !plain.contains_key(API_KEY_ENV),
        "raw API key must never appear in plain_environment"
    );

    // Verify actual child process spawn receives OPENCODE_API_KEY and isolated XDG vars without a CredentialStore.
    #[cfg(unix)]
    {
        let out_file = fixture.workspace.join("env-check.txt");
        let script = fixture.workspace.join("check-opencode.sh");
        fs::write(
            &script,
            format!(
                "#!/bin/sh\nprintf '%s|%s|%s|%s|%s' \"$OPENCODE_API_KEY\" \"$XDG_DATA_HOME\" \"$XDG_CONFIG_HOME\" \"$XDG_STATE_HOME\" \"$XDG_CACHE_HOME\" > '{}'\n",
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
        let expected = format!(
            "{FAKE_KEY}|{}|{}|{}|{}",
            account_home.join("data").display(),
            account_home.join("config").display(),
            account_home.join("state").display(),
            account_home.join("cache").display(),
        );
        assert_eq!(
            fs::read_to_string(&out_file).expect("read child output"),
            expected
        );
    }
}

#[cfg(unix)]
#[test]
fn symlinked_or_world_readable_api_key_or_xdg_dir_is_rejected_fail_closed() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let fixture = Fixture::new();
    let registry = fixture.registry();
    let adapter = fixture.adapter().with_test_api_key(FAKE_KEY);
    add_managed_account(&registry, &adapter, "work", "Work", None).expect("add account");
    let account = registry.complete(PROVIDER_ID, "work").expect("complete");
    let key_path = fixture.key_path("work");
    let data_subdir = fixture.account_home("work").join("data");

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

    // Restore 0600 on key, then test symlinked XDG subdir.
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
    let outside_dir = fixture.workspace.join("outside-xdg");
    fs::create_dir_all(&outside_dir).expect("mkdir outside");
    fs::set_permissions(&outside_dir, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
    fs::remove_dir(&data_subdir).expect("remove data subdir");
    symlink(&outside_dir, &data_subdir).expect("symlink data subdir");
    assert!(launch_spec_for(&adapter, &account).is_err());
    assert!(adapter.validate_stored_account_delete(&account).is_err());

    // Restore real 0700 data subdir, then test symlinked api-key.
    fs::remove_file(&data_subdir).expect("remove symlink");
    coding_agent_manager_lib::fsx::create_dir_all_private(&data_subdir).expect("recreate data");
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

    add_managed_account(&registry, &adapter, "work", "Work", None).expect("add account");
    let home = managed_account_dir(&fixture.data_dir, PROVIDER_ID, "work");
    assert!(home.join("api-key").is_file());

    delete_managed_account(&registry, &adapter, "work", None).expect("managed delete");
    assert!(registry.load().expect("load registry").is_empty());

    adapter
        .delete_account("work")
        .expect("delete managed vendor home");
    assert!(!home.exists(), "managed directory must be removed");

    let missing_err = adapter.delete_account("work");
    assert!(
        missing_err.is_err(),
        "second delete must return UnknownAccount"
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
