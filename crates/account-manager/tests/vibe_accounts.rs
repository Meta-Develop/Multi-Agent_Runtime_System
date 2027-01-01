//! Mistral Vibe multi-account lifecycle (OAuth `VIBE_HOME` and API key),
//! launch isolation, billing-based live quota and secret hygiene.
//!
//! Hermetic: no test resolves the real home, reads the real `~/.vibe`, reads
//! the process `MISTRAL_API_KEY`, starts the real `vibe`, or touches the
//! network. The billing transport is an injected local closure; a hermetic
//! adapter without one never probes.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[cfg(unix)]
use coding_agent_manager_lib::account_authority::{
    ModelAccessOutcome, ModelCatalogSourceKind, ObservationOutcome, ObserveCategory,
};
use coding_agent_manager_lib::error::{Error, Result};
use coding_agent_manager_lib::model::{
    Account, AuthKind, QuotaSource, StoredAccountMaterial, StoredAccountMetadata,
    StoredAccountState,
};
use coding_agent_manager_lib::paths::stored_accounts_path;
#[cfg(unix)]
use coding_agent_manager_lib::providers::observe::observe_account_with_deadline;
use coding_agent_manager_lib::providers::vibe_cli::{
    parse_vibe_billing_budget, validate_api_base, BillingBodies, BillingProbe, VibeCliAdapter,
};
use coding_agent_manager_lib::providers::{
    add_managed_account, add_managed_account_for, delete_managed_account, launch_spec_for,
    managed_account_dir, select_launch_account, ProviderAdapter, StoredAccountRegistry,
};
use coding_agent_manager_lib::storage::{CredentialStore, Secret, SecretRef};

const PROVIDER_ID: &str = "vibe-cli";
const AMBIENT_ID: &str = "vibe-cli-on-disk";
const TOKENS_FILE: &str = "oidc_tokens.json";
const WHOAMI_FILE: &str = "whoami_cache.json";
const FAKE_KEY_WORK: &str = "FAKE-vibe-key-work-0001";
const FAKE_KEY_PERSONAL: &str = "FAKE-vibe-key-personal-0002";

fn fixture_path(relative: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/vibe-cli")
        .join(relative)
}

fn body(name: &str) -> Vec<u8> {
    fs::read(fixture_path(name)).unwrap_or_else(|error| panic!("read fixture {name}: {error}"))
}

fn copy_tree(source: &Path, destination: &Path) {
    fs::create_dir_all(destination).expect("create fixture destination");
    for entry in fs::read_dir(source).expect("read fixture source") {
        let entry = entry.expect("fixture entry");
        let target = destination.join(entry.file_name());
        let kind = entry.file_type().expect("fixture file type");
        if kind.is_dir() {
            copy_tree(&entry.path(), &target);
        } else if kind.is_file() {
            fs::copy(entry.path(), target).expect("copy fixture file");
        } else {
            panic!("fixture contains a non-regular entry");
        }
    }
}

fn tree_bytes(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    fn visit(root: &Path, current: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) {
        for entry in fs::read_dir(current).expect("read tree") {
            let entry = entry.expect("tree entry");
            let kind = entry.file_type().expect("tree file type");
            let relative = entry
                .path()
                .strip_prefix(root)
                .expect("relative path")
                .to_path_buf();
            if kind.is_dir() {
                visit(root, &entry.path(), out);
            } else if kind.is_file() {
                out.insert(relative, fs::read(entry.path()).expect("read tree file"));
            } else {
                panic!("test tree contains a non-regular entry");
            }
        }
    }
    let mut out = BTreeMap::new();
    visit(root, root, &mut out);
    out
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("set permissions");
}

#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32) {}

/// Stand-in for `vibe --setup`: writes an owner-only OIDC token file unique to
/// the account (the managed home's directory name).
fn fake_oidc_login(home: &Path) -> io::Result<i32> {
    let account = home
        .file_name()
        .and_then(|name| name.to_str())
        .expect("managed home name");
    let text = String::from_utf8(body("oidc-tokens.template.json"))
        .expect("template UTF-8")
        .replace("ACCOUNT", account);
    let tokens = home.join(TOKENS_FILE);
    fs::write(&tokens, text)?;
    set_mode(&tokens, 0o600);
    Ok(0)
}

fn failing_login(_home: &Path) -> io::Result<i32> {
    Ok(3)
}

fn forbidden_login(_home: &Path) -> io::Result<i32> {
    panic!("this lifecycle must not run an interactive login")
}

#[derive(Default)]
struct FakeStore {
    values: Mutex<HashMap<SecretRef, Vec<u8>>>,
}

impl FakeStore {
    fn value(&self, account_id: &str) -> Option<Vec<u8>> {
        self.values
            .lock()
            .expect("store lock")
            .get(&SecretRef::for_account(PROVIDER_ID, account_id))
            .cloned()
    }
}

impl CredentialStore for FakeStore {
    fn id(&self) -> &'static str {
        "vibe-fixture"
    }

    fn is_available(&self) -> bool {
        true
    }

    fn put(&self, key: &SecretRef, secret: &Secret) -> Result<()> {
        self.values
            .lock()
            .expect("store lock")
            .insert(key.clone(), secret.expose().to_vec());
        Ok(())
    }

    fn get(&self, key: &SecretRef) -> Result<Option<Secret>> {
        Ok(self
            .values
            .lock()
            .expect("store lock")
            .get(key)
            .cloned()
            .map(Secret::new))
    }

    fn delete(&self, key: &SecretRef) -> Result<()> {
        self.values.lock().expect("store lock").remove(key);
        Ok(())
    }
}

struct Fixture {
    _root: tempfile::TempDir,
    #[cfg_attr(not(unix), allow(dead_code))]
    root: PathBuf,
    user_home: PathBuf,
    data_dir: PathBuf,
    workspace: PathBuf,
    registry: StoredAccountRegistry,
}

impl Fixture {
    fn new() -> Self {
        let temp = tempfile::tempdir().expect("tempdir");
        let root = temp.path().to_path_buf();
        let user_home = root.join("user-home");
        let data_dir = root.join("data");
        let workspace = root.join("workspace");
        copy_tree(&fixture_path("home"), &user_home);
        fs::create_dir_all(&workspace).expect("workspace");
        let registry = StoredAccountRegistry::new(stored_accounts_path(&data_dir));
        Self {
            _root: temp,
            root,
            user_home,
            data_dir,
            workspace,
            registry,
        }
    }

    fn adapter(&self) -> VibeCliAdapter {
        VibeCliAdapter::with_home(&self.user_home)
            .with_data_dir(&self.data_dir)
            .with_working_directory(&self.workspace)
            .with_program("/bin/true")
            .with_login_runner(fake_oidc_login)
    }

    fn ambient_dir(&self) -> PathBuf {
        self.user_home.join(".vibe")
    }

    fn home(&self, account_id: &str) -> PathBuf {
        managed_account_dir(&self.data_dir, PROVIDER_ID, account_id)
    }

    fn tokens(&self, account_id: &str) -> PathBuf {
        self.home(account_id).join(TOKENS_FILE)
    }

    fn add_oauth(&self, adapter: &VibeCliAdapter, account_id: &str) {
        add_managed_account(&self.registry, adapter, account_id, account_id, None)
            .expect("add Vibe OAuth fixture account");
    }

    fn add_api_key(&self, key: &str, store: &FakeStore, account_id: &str) {
        let adapter = self.adapter().with_test_api_key(key);
        add_managed_account_for(
            &self.registry,
            &adapter,
            account_id,
            account_id,
            Some(store),
            Some(AuthKind::ApiKey),
        )
        .expect("add Vibe API-key fixture account");
    }

    fn account(&self, account_id: &str) -> StoredAccountMetadata {
        self.registry
            .account(PROVIDER_ID, account_id)
            .expect("stored account")
    }

    fn write_tokens(&self, account_id: &str, text: &str) {
        let path = self.tokens(account_id);
        let _ = fs::remove_file(&path);
        fs::write(&path, text).expect("write token fixture");
        set_mode(&path, 0o600);
    }

    fn write_whoami(&self, account_id: &str, bytes: &[u8]) {
        let path = self.home(account_id).join(WHOAMI_FILE);
        fs::write(&path, bytes).expect("write whoami fixture");
        set_mode(&path, 0o600);
    }
}

fn surfaces<T: serde::Serialize + std::fmt::Debug>(value: &T) -> String {
    format!(
        "{value:?} {}",
        serde_json::to_string(value).expect("serialise surface")
    )
}

fn ids(accounts: &[Account]) -> Vec<&str> {
    accounts.iter().map(|account| account.id.as_str()).collect()
}

// ---------------------------------------------------------------------------
// OAuth (`VIBE_HOME`) lifecycle and isolation
// ---------------------------------------------------------------------------

#[test]
fn oauth_accounts_are_isolated_listed_switched_and_launched() {
    let fixture = Fixture::new();
    let adapter = fixture.adapter();
    let ambient_before = tree_bytes(&fixture.ambient_dir());

    fixture.add_oauth(&adapter, "personal");
    fixture.add_oauth(&adapter, "work");

    assert_ne!(fixture.home("personal"), fixture.home("work"));
    let personal = fs::read(fixture.tokens("personal")).expect("personal tokens");
    let work = fs::read(fixture.tokens("work")).expect("work tokens");
    assert_ne!(personal, work);

    let accounts = adapter.list_accounts().expect("list accounts");
    assert_eq!(ids(&accounts), vec!["personal", AMBIENT_ID, "work"]);
    let ambient = accounts
        .iter()
        .find(|account| account.id == AMBIENT_ID)
        .expect("ambient row");
    assert!(!ambient.is_stored && !ambient.is_selected_for_launch && !ambient.is_active);
    for stored in accounts.iter().filter(|account| account.id != AMBIENT_ID) {
        assert!(stored.is_stored && !stored.is_incomplete && !stored.is_selected_for_launch);
        assert_eq!(stored.auth_kind, AuthKind::OAuth);
    }

    for selected in ["personal", "work"] {
        select_launch_account(&fixture.registry, &adapter, selected).expect("select account");
        let current = fixture
            .registry
            .selected(PROVIDER_ID)
            .expect("selection lookup")
            .expect("selected account");
        assert_eq!(current.id, selected);

        let spec = launch_spec_for(&adapter, &current).expect("launch spec");
        assert!(!spec.requires_credential());
        assert_eq!(
            spec.plain_environment(),
            vec![
                (
                    "VIBE_HOME".to_string(),
                    fixture.home(selected).as_os_str().to_os_string()
                ),
                ("VIBE_TOKEN_STORE".to_string(), "file".into()),
            ]
        );
        assert_eq!(
            spec.environment_removals(),
            vec!["MISTRAL_API_KEY".to_string()],
            "an ambient key must not override the selected OIDC account"
        );
    }

    assert_eq!(tree_bytes(&fixture.ambient_dir()), ambient_before);
    assert_eq!(
        fs::read(fixture.tokens("personal")).expect("after"),
        personal
    );
    assert_eq!(fs::read(fixture.tokens("work")).expect("after"), work);
    let surfaces = surfaces(&accounts);
    assert!(
        !surfaces.contains("FAKE-"),
        "account surface leaked: {surfaces}"
    );
}

#[test]
fn oauth_delete_removes_metadata_and_managed_home_while_preserving_sibling_and_ambient() {
    let fixture = Fixture::new();
    let adapter = fixture.adapter();
    fixture.add_oauth(&adapter, "personal");
    fixture.add_oauth(&adapter, "work");
    select_launch_account(&fixture.registry, &adapter, "work").expect("select work");
    let ambient_before = tree_bytes(&fixture.ambient_dir());
    let personal_before = tree_bytes(&fixture.home("personal"));
    assert!(fixture.tokens("work").is_file());

    delete_managed_account(&fixture.registry, &adapter, "work", None).expect("delete work");

    assert_eq!(
        ids(&adapter.list_accounts().expect("list after delete")),
        vec!["personal", AMBIENT_ID]
    );
    assert!(fixture
        .registry
        .selected(PROVIDER_ID)
        .expect("selection lookup")
        .is_none());
    assert!(
        !fixture.home("work").exists(),
        "delete must remove the app-owned managed directory"
    );
    assert_eq!(tree_bytes(&fixture.home("personal")), personal_before);
    assert_eq!(tree_bytes(&fixture.ambient_dir()), ambient_before);
}

#[cfg(unix)]
#[test]
fn managed_vibe_homes_are_owner_only() {
    use std::os::unix::fs::PermissionsExt;

    let fixture = Fixture::new();
    fixture.add_oauth(&fixture.adapter(), "work");
    for directory in [
        &fixture.data_dir,
        &fixture.data_dir.join("accounts"),
        &fixture.data_dir.join("accounts").join(PROVIDER_ID),
        &fixture.home("work"),
    ] {
        let mode = fs::metadata(directory)
            .expect("directory")
            .permissions()
            .mode();
        assert_eq!(mode & 0o077, 0, "{} is not owner-only", directory.display());
    }
}

#[test]
fn failed_oauth_login_leaves_an_incomplete_account_that_cannot_launch() {
    let fixture = Fixture::new();
    let adapter = fixture.adapter().with_login_runner(failing_login);
    let error = add_managed_account(&fixture.registry, &adapter, "work", "Work", None)
        .expect_err("login failure");
    for rendered in [error.to_string(), format!("{error:?}")] {
        assert!(!rendered.contains("FAKE-"), "{rendered}");
    }
    let accounts = adapter.list_accounts().expect("list after failed add");
    let work = accounts
        .iter()
        .find(|account| account.id == "work")
        .expect("pending row");
    assert!(work.is_incomplete && !work.is_selected_for_launch);
    assert!(select_launch_account(&fixture.registry, &adapter, "work").is_err());
}

#[test]
fn pending_home_with_valid_tokens_revalidates_without_a_second_login() {
    let fixture = Fixture::new();
    fixture.add_oauth(&fixture.adapter(), "work");
    let tokens = fs::read(fixture.tokens("work")).expect("tokens");
    let mut pending = fixture.account("work");
    pending.state = StoredAccountState::Pending;
    pending.is_selected = false;

    let recovering = fixture.adapter().with_login_runner(forbidden_login);
    assert!(recovering
        .provision_stored_account(&pending)
        .expect("recovery revalidation")
        .is_none());
    assert_eq!(fs::read(fixture.tokens("work")).expect("after"), tokens);
}

#[test]
fn ambient_session_unsafe_ids_and_mismatched_metadata_are_never_managed() {
    let fixture = Fixture::new();
    let adapter = fixture.adapter();
    fixture.add_oauth(&adapter, "work");
    let template = fixture.account("work");
    let ambient_before = tree_bytes(&fixture.ambient_dir());

    for bad_id in [AMBIENT_ID, "../etc", "a/b", ".", ""] {
        let mut account = template.clone();
        account.id = bad_id.to_string();
        assert!(
            launch_spec_for(&adapter, &account).is_err(),
            "launch `{bad_id}`"
        );
        assert!(adapter.validate_stored_account_delete(&account).is_err());
        assert!(adapter.quota_for_account(&account).is_err());
        let mut pending = account;
        pending.state = StoredAccountState::Pending;
        pending.is_selected = false;
        assert!(adapter.provision_stored_account(&pending).is_err());
    }

    // Each auth kind is pinned to exactly one material.
    let mut wrong = template.clone();
    wrong.material = StoredAccountMaterial::CredentialStore;
    assert!(launch_spec_for(&adapter, &wrong).is_err());
    let mut wrong = template.clone();
    wrong.auth_kind = AuthKind::ApiKey;
    assert!(launch_spec_for(&adapter, &wrong).is_err());
    let mut foreign = template;
    foreign.provider_id = "antigravity-cli".to_string();
    assert!(launch_spec_for(&adapter, &foreign).is_err());
    assert!(adapter
        .managed_account_plan_for(AuthKind::Unknown)
        .is_none());

    assert_eq!(tree_bytes(&fixture.ambient_dir()), ambient_before);
    assert!(!fixture
        .data_dir
        .join("accounts")
        .join(PROVIDER_ID)
        .join("etc")
        .exists());
}

// ---------------------------------------------------------------------------
// API-key lifecycle (`CredentialStore`)
// ---------------------------------------------------------------------------

#[test]
fn api_key_accounts_store_in_vendor_home_without_credential_store_and_legacy_store_still_works() {
    let fixture = Fixture::new();
    let store = FakeStore::default();
    let ambient_before = tree_bytes(&fixture.ambient_dir());

    // Provisioning succeeds with ZERO CredentialStore (store = None) and writes 0600 `api-key`.
    let work_adapter = fixture.adapter().with_test_api_key(FAKE_KEY_WORK);
    add_managed_account_for(
        &fixture.registry,
        &work_adapter,
        "work",
        "work",
        None,
        Some(AuthKind::ApiKey),
    )
    .expect("add work API-key without store");
    let personal_adapter = fixture.adapter().with_test_api_key(FAKE_KEY_PERSONAL);
    add_managed_account_for(
        &fixture.registry,
        &personal_adapter,
        "personal",
        "personal",
        None,
        Some(AuthKind::ApiKey),
    )
    .expect("add personal API-key without store");

    assert_eq!(store.value("work"), None);
    assert_eq!(store.value("personal"), None);
    let work_key_path = fixture.home("work").join("api-key");
    let personal_key_path = fixture.home("personal").join("api-key");
    assert_eq!(
        fs::read(&work_key_path).expect("work api-key"),
        FAKE_KEY_WORK.as_bytes()
    );
    assert_eq!(
        fs::read(&personal_key_path).expect("personal api-key"),
        FAKE_KEY_PERSONAL.as_bytes()
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(fixture.home("work"))
                .expect("dir meta")
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(&work_key_path)
                .expect("file meta")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    assert_eq!(
        fixture.account("work").material,
        StoredAccountMaterial::VendorHome
    );

    let adapter = fixture.adapter();
    let accounts = adapter.list_accounts().expect("list accounts");
    assert_eq!(ids(&accounts), vec!["personal", AMBIENT_ID, "work"]);
    for stored in accounts.iter().filter(|account| account.id != AMBIENT_ID) {
        assert_eq!(stored.auth_kind, AuthKind::ApiKey);
        assert!(stored.is_stored && !stored.is_incomplete && !stored.is_active);
        assert!(stored.masked_identity.is_none());
    }
    let listed = surfaces(&accounts);
    assert!(
        !listed.contains("FAKE-"),
        "account surface leaked: {listed}"
    );
    // The metadata registry holds neither the key nor its derived SecretRef.
    let metadata = fs::read_to_string(stored_accounts_path(&fixture.data_dir)).expect("metadata");
    assert!(!metadata.contains("FAKE-") && !metadata.contains("vibe-cli/work"));

    select_launch_account(&fixture.registry, &adapter, "work").expect("select work");
    let selected = fixture
        .registry
        .selected(PROVIDER_ID)
        .expect("selection lookup")
        .expect("selected account");
    let spec = launch_spec_for(&adapter, &selected).expect("launch spec");
    assert!(
        !spec.requires_credential(),
        "VendorHome API-key launch must not require CredentialStore"
    );
    assert!(
        spec.plain_environment().is_empty(),
        "launch spec must carry no key text in plain_environment"
    );
    assert!(spec.environment_removals().is_empty());
    assert_eq!(tree_bytes(&fixture.ambient_dir()), ambient_before);

    // Deleting a VendorHome API-key account succeeds with credential_store = None
    // and cleanly removes its managed directory without touching siblings or ambient files.
    delete_managed_account(&fixture.registry, &adapter, "work", None).expect("delete work");
    assert!(fixture.registry.account(PROVIDER_ID, "work").is_err());
    assert!(
        !fixture.home("work").exists(),
        "managed Vibe API-key home must be removed on delete"
    );
    assert_eq!(
        fs::read(&personal_key_path).expect("sibling key retained"),
        FAKE_KEY_PERSONAL.as_bytes()
    );
    assert_eq!(tree_bytes(&fixture.ambient_dir()), ambient_before);

    // Legacy CredentialStore-backed API-key accounts remain launchable, observable, and deletable.
    fixture
        .registry
        .add_with_secret(
            PROVIDER_ID,
            "legacy-key",
            "Legacy Key",
            AuthKind::ApiKey,
            &Secret::new(FAKE_KEY_WORK.as_bytes().to_vec()),
            &store,
        )
        .expect("seed legacy CredentialStore account");
    let legacy = fixture.account("legacy-key");
    assert_eq!(legacy.material, StoredAccountMaterial::CredentialStore);
    let legacy_spec = launch_spec_for(&adapter, &legacy).expect("legacy launch spec");
    assert!(legacy_spec.requires_credential());
    delete_managed_account(&fixture.registry, &adapter, "legacy-key", Some(&store))
        .expect("delete legacy CredentialStore account");
    assert_eq!(store.value("legacy-key"), None);
}

#[test]
fn oauth_and_api_key_accounts_coexist_and_switch() {
    let fixture = Fixture::new();
    let store = FakeStore::default();
    let adapter = fixture.adapter();
    fixture.add_oauth(&adapter, "oidc");
    fixture.add_api_key(FAKE_KEY_WORK, &store, "key");

    let accounts = adapter.list_accounts().expect("list accounts");
    let kind = |id: &str| {
        accounts
            .iter()
            .find(|account| account.id == id)
            .map(|account| account.auth_kind)
    };
    assert_eq!(kind("oidc"), Some(AuthKind::OAuth));
    assert_eq!(kind("key"), Some(AuthKind::ApiKey));

    select_launch_account(&fixture.registry, &adapter, "key").expect("select key");
    let key_spec = launch_spec_for(&adapter, &fixture.account("key")).expect("key spec");
    assert!(
        !key_spec.requires_credential(),
        "VendorHome API-key account launches from private file without CredentialStore"
    );

    select_launch_account(&fixture.registry, &adapter, "oidc").expect("select oidc");
    assert_eq!(
        fixture
            .registry
            .selected(PROVIDER_ID)
            .expect("selection lookup")
            .expect("selected")
            .id,
        "oidc"
    );
    let oidc_spec = launch_spec_for(&adapter, &fixture.account("oidc")).expect("oidc spec");
    assert!(!oidc_spec.requires_credential());
    assert_eq!(oidc_spec.environment_removals(), vec!["MISTRAL_API_KEY"]);
}

#[test]
fn api_key_import_fails_closed_without_echoing_any_key_text() {
    let invalid = [
        ("missing key", None),
        ("empty key", Some("")),
        ("whitespace in key", Some("FAKE-key with space")),
        ("control character in key", Some("FAKE-key\nline")),
    ];
    for (label, key) in invalid {
        let fixture = Fixture::new();
        let store = FakeStore::default();
        let mut adapter = fixture.adapter();
        if let Some(key) = key {
            adapter = adapter.with_test_api_key(key);
        }
        let error = add_managed_account_for(
            &fixture.registry,
            &adapter,
            "work",
            "Work",
            Some(&store),
            Some(AuthKind::ApiKey),
        )
        .expect_err(label);
        for rendered in [error.to_string(), format!("{error:?}")] {
            assert!(!rendered.contains("FAKE-"), "{label}: {rendered}");
        }
        assert_eq!(store.value("work"), None, "{label}: stored a rejected key");
        assert!(
            !adapter
                .list_accounts()
                .expect("list")
                .iter()
                .any(|account| account.id == "work" && !account.is_incomplete),
            "{label}: a rejected key produced a complete account"
        );
    }
}

#[cfg(unix)]
#[test]
fn launched_children_receive_exact_credentials_and_home() {
    use std::process::Command;

    const CHILD_MARKER: &str = "CAM_VIBE_SPAWN_CHILD";
    const INHERITED_KEY: &str = "FAKE-inherited-ambient-key";
    const OPERATOR_HOME: &str = "/operator/vibe-home";
    if std::env::var_os(CHILD_MARKER).is_none() {
        let status = Command::new(std::env::current_exe().expect("test executable"))
            .arg("--exact")
            .arg("launched_children_receive_exact_credentials_and_home")
            .arg("--nocapture")
            .env(CHILD_MARKER, "1")
            .env("MISTRAL_API_KEY", INHERITED_KEY)
            .env("VIBE_HOME", OPERATOR_HOME)
            .status()
            .expect("spawn hermetic environment child");
        assert!(status.success(), "environment child failed: {status}");
        return;
    }

    let fixture = Fixture::new();
    let observation = fixture.root.join("launch-observation.txt");
    let script = fixture.root.join("vibe-launch-fixture");
    fs::write(
        &script,
        format!(
            "#!/bin/sh\nprintf '%s|%s|%s|%s' \"${{VIBE_HOME-unset}}\" \"${{MISTRAL_API_KEY-unset}}\" \"$PWD\" \"${{VIBE_TOKEN_STORE-unset}}\" > '{}'\n",
            observation.display()
        ),
    )
    .expect("write launch fixture");
    set_mode(&script, 0o700);

    let store = FakeStore::default();
    let adapter = fixture.adapter().with_program(&script);
    fixture.add_oauth(&adapter, "oidc");
    fixture.add_api_key(FAKE_KEY_WORK, &store, "key");
    let workspace = fixture.workspace.canonicalize().expect("workspace");
    let parent_key = std::env::var_os("MISTRAL_API_KEY");
    let parent_home = std::env::var_os("VIBE_HOME");

    let run = |account_id: &str| -> String {
        select_launch_account(&fixture.registry, &adapter, account_id).expect("select");
        let selected = fixture.account(account_id);
        for attempt in 0..10 {
            let spec = launch_spec_for(&adapter, &selected).expect("launch spec");
            match coding_agent_manager_lib::providers::spawn_launch(spec, &selected, Some(&store)) {
                Ok(mut child) => {
                    assert!(child.wait().expect("wait").success());
                    return fs::read_to_string(&observation).expect("observation");
                }
                Err(error) if attempt < 9 && format!("{error}").contains("ExecutableFileBusy") => {
                    std::thread::sleep(Duration::from_millis(25));
                }
                Err(error) => panic!("spawn launch fixture: {error}"),
            }
        }
        unreachable!("retry loop always returns or panics")
    };
    let split = |text: &str| -> Vec<String> { text.split('|').map(str::to_string).collect() };

    // OAuth: the managed home replaces the operator's, and the inherited key
    // is removed from the actual child.
    let oidc = split(&run("oidc"));
    assert_eq!(oidc[0], fixture.home("oidc").to_string_lossy());
    assert_eq!(
        oidc[1], "unset",
        "inherited MISTRAL_API_KEY must be removed"
    );
    assert_eq!(Path::new(&oidc[2]).canonicalize().expect("cwd"), workspace);
    assert_eq!(
        oidc[3], "file",
        "isolated VIBE_HOME launch must pin VIBE_TOKEN_STORE=file"
    );

    // API key: the stored secret replaces the inherited one; no key text was
    // ever part of the launch spec.
    let key = split(&run("key"));
    assert_eq!(key[1], FAKE_KEY_WORK);
    assert_ne!(key[1], INHERITED_KEY);
    assert_eq!(
        key[0], OPERATOR_HOME,
        "API-key launch leaves VIBE_HOME alone"
    );
    assert_eq!(Path::new(&key[2]).canonicalize().expect("cwd"), workspace);

    assert_eq!(std::env::var_os("MISTRAL_API_KEY"), parent_key);
    assert_eq!(std::env::var_os("VIBE_HOME"), parent_home);
}

// ---------------------------------------------------------------------------
// Live quota: monthly budget through an injected billing transport
// ---------------------------------------------------------------------------

type Calls = Arc<Mutex<Vec<(String, String, Duration)>>>;

/// Records every call (`api_base`, bearer, timeout) and answers via `answer`.
fn recording_probe(
    calls: &Calls,
    answer: impl Fn(&str) -> Option<BillingBodies> + Send + Sync + 'static,
) -> BillingProbe {
    let calls = Arc::clone(calls);
    Arc::new(move |api_base, bearer, timeout| {
        calls
            .lock()
            .expect("calls lock")
            .push((api_base.to_string(), bearer.to_string(), timeout));
        answer(bearer)
    })
}

fn budget_answer(budget: &'static str) -> impl Fn(&str) -> Option<BillingBodies> + Send + Sync {
    move |_| Some((body(budget), Some(body("billing-subscription.json"))))
}

fn new_calls() -> Calls {
    Arc::new(Mutex::new(Vec::new()))
}

fn call_count(calls: &Calls) -> usize {
    calls.lock().expect("calls lock").len()
}

type Answer = Arc<dyn Fn(&str) -> Option<BillingBodies> + Send + Sync>;

struct QuotaFixture {
    fixture: Fixture,
    calls: Calls,
    answer: Answer,
}

impl QuotaFixture {
    fn new(answer: impl Fn(&str) -> Option<BillingBodies> + Send + Sync + 'static) -> Self {
        Self {
            fixture: Fixture::new(),
            calls: new_calls(),
            answer: Arc::new(answer),
        }
    }

    fn adapter(&self) -> VibeCliAdapter {
        let answer = Arc::clone(&self.answer);
        self.fixture
            .adapter()
            .with_billing_probe(recording_probe(&self.calls, move |bearer| answer(bearer)))
    }
}

#[test]
fn billing_uses_each_accounts_own_bearer_and_maps_the_monthly_budget() {
    let quota = QuotaFixture::new(budget_answer("billing-budget.json"));
    let adapter = quota.adapter();
    quota.fixture.add_oauth(&adapter, "personal");
    quota.fixture.add_oauth(&adapter, "work");

    for id in ["personal", "work"] {
        let account = quota.fixture.account(id);
        let before = call_count(&quota.calls);
        let (snapshots, plan) = adapter
            .quota_and_plan_for_account_with_deadline(&account, None)
            .expect("quota");
        assert_eq!(
            call_count(&quota.calls),
            before + 1,
            "one probe feeds both fields"
        );
        let (api_base, bearer, timeout) = quota
            .calls
            .lock()
            .expect("calls lock")
            .last()
            .cloned()
            .expect("probe call");
        assert_eq!(api_base, "https://api.mistral.ai");
        assert_eq!(bearer, format!("FAKE-vibe-access-token-{id}"));
        assert!(timeout <= Duration::from_secs(4), "{timeout:?}");

        assert_eq!(snapshots.len(), 1, "{snapshots:?}");
        let snapshot = &snapshots[0];
        assert_eq!(snapshot.account_id, id);
        assert_eq!(snapshot.model, None);
        assert!(
            (snapshot.utilization - 0.425).abs() < 1e-4,
            "{}",
            snapshot.utilization
        );
        assert_eq!(snapshot.window_label.as_deref(), Some("monthly"));
        assert_eq!(snapshot.resets_at.as_deref(), Some("2099-01-01T00:00:00Z"));
        assert_eq!(snapshot.source, QuotaSource::Api);
        assert_eq!(
            snapshot.account_incarnation.as_deref(),
            Some(account.account_incarnation.as_str())
        );
        assert_eq!(plan.as_deref(), Some("Pro"));

        assert_eq!(adapter.quota_for_account(&account).expect("quota").len(), 1);
        assert_eq!(
            adapter
                .plan_label_for_account(&account)
                .expect("plan")
                .as_deref(),
            Some("Pro")
        );
    }
    assert!(adapter.quota().expect("provider quota").is_empty());
}

#[test]
fn exhausted_budget_reports_full_utilization_and_surfaces_payg_in_the_plan() {
    for (budget, expected_plan) in [
        ("billing-budget-exhausted.json", "Pro"),
        ("billing-budget-exhausted-payg.json", "Pro (PAYG)"),
    ] {
        let quota = QuotaFixture::new(budget_answer(budget));
        let adapter = quota.adapter();
        quota.fixture.add_oauth(&adapter, "work");
        let (snapshots, plan) = adapter
            .quota_and_plan_for_account_with_deadline(&quota.fixture.account("work"), None)
            .expect("quota");
        assert_eq!(snapshots.len(), 1, "{budget}");
        assert_eq!(snapshots[0].utilization, 1.0, "{budget}");
        assert_eq!(snapshots[0].window_label.as_deref(), Some("monthly"));
        assert_eq!(plan.as_deref(), Some(expected_plan), "{budget}");
    }
}

#[test]
fn the_bearer_is_only_sent_to_pinned_mistral_origins() {
    let eu = br#"{"payload":{"api_base":"https://API.EU.mistral.ai/v1/"}}"#;
    let cases: [(&str, Vec<u8>, Option<&str>); 6] = [
        (
            "no whoami cache",
            Vec::new(),
            Some("https://api.mistral.ai"),
        ),
        (
            "allowed default origin",
            body("whoami-allowed.json"),
            Some("https://api.mistral.ai"),
        ),
        (
            "allowed EU origin",
            eu.to_vec(),
            Some("https://api.eu.mistral.ai"),
        ),
        ("look-alike host", body("whoami-tampered.json"), None),
        (
            "plain http",
            br#"{"payload":{"api_base":"http://api.mistral.ai"}}"#.to_vec(),
            None,
        ),
        (
            "foreign path or port",
            br#"{"payload":{"api_base":"https://api.mistral.ai:8443/evil"}}"#.to_vec(),
            None,
        ),
    ];
    for (label, whoami, expected_base) in cases {
        let quota = QuotaFixture::new(budget_answer("billing-budget.json"));
        let adapter = quota.adapter();
        quota.fixture.add_oauth(&adapter, "work");
        if !whoami.is_empty() {
            quota.fixture.write_whoami("work", &whoami);
        }
        let snapshots = adapter
            .quota_for_account(&quota.fixture.account("work"))
            .expect("quota");
        let calls = quota.calls.lock().expect("calls lock").clone();
        match expected_base {
            Some(base) => {
                assert_eq!(snapshots.len(), 1, "{label}");
                assert_eq!(calls.len(), 1, "{label}");
                assert_eq!(calls[0].0, base, "{label}");
            }
            None => {
                assert!(snapshots.is_empty(), "{label}");
                assert!(
                    calls.is_empty(),
                    "{label}: bearer would have been sent anyway"
                );
            }
        }
    }
}

#[test]
fn unusable_tokens_never_reach_the_transport() {
    let cases = [
        (
            "expired token",
            r#"{"access_token":"FAKE-expired","expires_at":1}"#,
        ),
        (
            "empty bearer",
            r#"{"access_token":"  ","expires_at":4102444800}"#,
        ),
        (
            "no access token",
            r#"{"refresh_token":"FAKE-refresh-only"}"#,
        ),
        ("not JSON", "FAKE-not-json"),
        ("not an object", r#"["FAKE-array"]"#),
    ];
    for (label, tokens) in cases {
        let quota = QuotaFixture::new(budget_answer("billing-budget.json"));
        let adapter = quota.adapter();
        quota.fixture.add_oauth(&adapter, "work");
        quota.fixture.write_tokens("work", tokens);
        let (snapshots, plan) = adapter
            .quota_and_plan_for_account_with_deadline(&quota.fixture.account("work"), None)
            .unwrap_or_else(|error| panic!("{label}: {error}"));
        assert!(snapshots.is_empty() && plan.is_none(), "{label}");
        assert_eq!(call_count(&quota.calls), 0, "{label}: probe was called");
    }

    // Millisecond epochs in the future are accepted; the envelope layout works.
    let quota = QuotaFixture::new(budget_answer("billing-budget.json"));
    let adapter = quota.adapter();
    quota.fixture.add_oauth(&adapter, "work");
    quota.fixture.write_tokens(
        "work",
        r#"{"cli-oidc:v1:tokens":"{\"access_token\":\"FAKE-envelope\",\"expires_at\":4102444800000}"}"#,
    );
    assert_eq!(
        adapter
            .quota_for_account(&quota.fixture.account("work"))
            .expect("envelope")
            .len(),
        1
    );
    assert_eq!(
        quota.calls.lock().expect("calls lock")[0].1,
        "FAKE-envelope"
    );
}

#[cfg(unix)]
#[test]
fn symlinked_or_oversize_token_files_never_reach_the_transport() {
    let quota = QuotaFixture::new(budget_answer("billing-budget.json"));
    let adapter = quota.adapter();
    quota.fixture.add_oauth(&adapter, "work");
    let account = quota.fixture.account("work");

    let tokens = quota.fixture.tokens("work");
    let target = quota.fixture.home("work").join("elsewhere.json");
    fs::write(
        &target,
        br#"{"access_token":"FAKE-symlink","expires_at":4102444800}"#,
    )
    .expect("target");
    fs::remove_file(&tokens).expect("remove tokens");
    std::os::unix::fs::symlink(&target, &tokens).expect("symlink");
    assert!(adapter
        .quota_for_account(&account)
        .expect("symlink")
        .is_empty());

    fs::remove_file(&tokens).expect("remove symlink");
    let oversize = format!(
        r#"{{"access_token":"FAKE-big","expires_at":4102444800,"pad":"{}"}}"#,
        "x".repeat(70_000)
    );
    quota.fixture.write_tokens("work", &oversize);
    assert!(adapter
        .quota_for_account(&account)
        .expect("oversize")
        .is_empty());
    assert_eq!(call_count(&quota.calls), 0);
}

#[test]
fn every_billing_failure_fails_closed_without_fabricating_numbers() {
    let cases: [(&str, Option<BillingBodies>); 5] = [
        ("transport failure", None),
        (
            "malformed budget",
            Some((body("billing-malformed.json"), None)),
        ),
        ("empty budget body", Some((Vec::new(), None))),
        ("budget without vibe_budget", Some((b"{}".to_vec(), None))),
        ("oversize budget body", Some((vec![b' '; 70_000], None))),
    ];
    for (label, response) in cases {
        let quota = QuotaFixture::new(move |_| response.clone());
        let adapter = quota.adapter();
        quota.fixture.add_oauth(&adapter, "work");
        let (snapshots, plan) = adapter
            .quota_and_plan_for_account_with_deadline(&quota.fixture.account("work"), None)
            .unwrap_or_else(|error| panic!("{label}: {error}"));
        assert!(snapshots.is_empty(), "{label}: fabricated {snapshots:?}");
        assert_eq!(plan, None, "{label}");
        assert_eq!(
            call_count(&quota.calls),
            1,
            "{label}: the probe should have run"
        );
    }
}

#[test]
fn a_malformed_subscription_does_not_discard_a_valid_budget() {
    let quota =
        QuotaFixture::new(|_| Some((body("billing-budget.json"), Some(b"FAKE-not-json".to_vec()))));
    let adapter = quota.adapter();
    quota.fixture.add_oauth(&adapter, "work");
    let (snapshots, plan) = adapter
        .quota_and_plan_for_account_with_deadline(&quota.fixture.account("work"), None)
        .expect("quota");
    assert_eq!(snapshots.len(), 1);
    assert_eq!(plan, None, "no plan name without a subscription body");
}

#[test]
fn only_complete_oauth_accounts_with_time_left_probe() {
    let quota = QuotaFixture::new(budget_answer("billing-budget.json"));
    let adapter = quota.adapter();
    let store = FakeStore::default();
    quota.fixture.add_oauth(&adapter, "work");
    quota.fixture.add_api_key(FAKE_KEY_WORK, &store, "key");

    // API-key accounts have no OIDC session to read.
    let (snapshots, plan) = adapter
        .quota_and_plan_for_account_with_deadline(&quota.fixture.account("key"), None)
        .expect("api-key quota");
    assert!(snapshots.is_empty() && plan.is_none());

    // Pending accounts do not probe.
    let mut pending = quota.fixture.account("work");
    pending.state = StoredAccountState::Pending;
    pending.is_selected = false;
    assert!(adapter
        .quota_for_account(&pending)
        .expect("pending")
        .is_empty());

    // An exhausted caller deadline does not probe.
    let (snapshots, _) = adapter
        .quota_and_plan_for_account_with_deadline(
            &quota.fixture.account("work"),
            Some(Instant::now()),
        )
        .expect("expired deadline");
    assert!(snapshots.is_empty());
    assert_eq!(call_count(&quota.calls), 0);

    // A tight deadline bounds the transport timeout.
    let (snapshots, _) = adapter
        .quota_and_plan_for_account_with_deadline(
            &quota.fixture.account("work"),
            Some(Instant::now() + Duration::from_millis(900)),
        )
        .expect("bounded deadline");
    assert_eq!(snapshots.len(), 1);
    let timeout = quota.calls.lock().expect("calls lock")[0].2;
    assert!(timeout <= Duration::from_millis(900), "{timeout:?}");
}

#[test]
fn a_hermetic_adapter_without_an_injected_transport_never_probes() {
    let fixture = Fixture::new();
    let adapter = fixture.adapter();
    fixture.add_oauth(&adapter, "work");
    let account = fixture.account("work");
    assert!(adapter
        .quota_for_account(&account)
        .expect("quota")
        .is_empty());
    assert_eq!(
        adapter.plan_label_for_account(&account).expect("plan"),
        None
    );
}

// ---------------------------------------------------------------------------
// Pure parsers and allowlist
// ---------------------------------------------------------------------------

#[test]
fn budget_parser_maps_fixtures_and_fails_closed() {
    let parsed = parse_vibe_billing_budget(
        &body("billing-budget.json"),
        Some(&body("billing-subscription.json")),
    )
    .expect("budget");
    assert_eq!(parsed.remaining_basis_points, 5_750);
    assert_eq!(parsed.reset_time.as_deref(), Some("2099-01-01T00:00:00Z"));
    assert!(!parsed.payg_enabled);
    assert_eq!(parsed.plan_name.as_deref(), Some("Pro"));

    let exhausted = parse_vibe_billing_budget(&body("billing-budget-exhausted-payg.json"), None)
        .expect("exhausted");
    assert_eq!(exhausted.remaining_basis_points, 0);
    assert!(exhausted.payg_enabled);

    assert!(parse_vibe_billing_budget(&body("billing-malformed.json"), None).is_none());
    for bad in [
        &b""[..],
        b"{}",
        b"[]",
        br#"{"vibe_budget":{"initial_budget":0,"usage_percentage":10}}"#,
        br#"{"vibe_budget":{"initial_budget":150,"usage_percentage":-1}}"#,
        br#"{"vibe_budget":{"initial_budget":150}}"#,
        br#"{"vibe_budget":{"usage_percentage":10}}"#,
    ] {
        assert!(
            parse_vibe_billing_budget(bad, None).is_none(),
            "{}",
            String::from_utf8_lossy(bad)
        );
    }

    // Usage above 100% clamps to exhausted rather than wrapping.
    let over = parse_vibe_billing_budget(
        br#"{"vibe_budget":{"initial_budget":150,"usage_percentage":250}}"#,
        None,
    )
    .expect("over-budget");
    assert_eq!(over.remaining_basis_points, 0);
}

#[test]
fn api_base_allowlist_accepts_only_canonical_mistral_origins() {
    for (raw, canonical) in [
        ("https://api.mistral.ai", "https://api.mistral.ai"),
        ("https://api.mistral.ai/", "https://api.mistral.ai"),
        ("https://api.mistral.ai/v1", "https://api.mistral.ai"),
        ("HTTPS://API.MISTRAL.AI/v1/", "https://api.mistral.ai"),
        ("https://api.eu.mistral.ai", "https://api.eu.mistral.ai"),
        ("https://api.us.mistral.ai/v1", "https://api.us.mistral.ai"),
    ] {
        assert_eq!(validate_api_base(raw).as_deref(), Some(canonical), "{raw}");
    }
    for raw in [
        "",
        "http://api.mistral.ai",
        "https://api.mistral.ai.evil.example",
        "https://evil.example/api.mistral.ai",
        "https://api.mistral.ai:8443",
        "https://api.mistral.ai/v2",
        "https://user@api.mistral.ai",
        "https://mistral.ai",
        "//api.mistral.ai",
    ] {
        assert!(validate_api_base(raw).is_none(), "{raw}");
    }
}

// ---------------------------------------------------------------------------
// Secret hygiene
// ---------------------------------------------------------------------------

#[test]
fn no_token_or_key_material_reaches_snapshots_accounts_debug_or_errors() {
    let quota = QuotaFixture::new(budget_answer("billing-budget.json"));
    let store = FakeStore::default();
    let adapter = quota.adapter().with_test_api_key(FAKE_KEY_WORK);
    quota.fixture.add_oauth(&adapter, "work");
    quota.fixture.add_api_key(FAKE_KEY_PERSONAL, &store, "key");
    let account = quota.fixture.account("work");

    let snapshots = adapter.quota_for_account(&account).expect("quota");
    assert!(!snapshots.is_empty());
    assert_eq!(
        quota.calls.lock().expect("calls lock")[0].1,
        "FAKE-vibe-access-token-work",
        "the probe is the one place the bearer is allowed to appear"
    );

    let mut rendered = vec![
        surfaces(&snapshots),
        format!("{adapter:?}"),
        surfaces(&adapter.list_accounts().expect("accounts")),
        format!("{account:?}"),
        format!("{:?}", quota.fixture.account("key")),
    ];
    let mut escaped = account.clone();
    escaped.id = "../etc".to_string();
    let mut wrong_material = account;
    wrong_material.material = StoredAccountMaterial::CredentialStore;
    for error in [
        adapter.quota_for_account(&escaped).expect_err("escape"),
        launch_spec_for(&adapter, &escaped).err().expect("escape"),
        launch_spec_for(&adapter, &wrong_material)
            .err()
            .expect("mismatch"),
        Error::UnknownAccount("work".to_string()),
    ] {
        rendered.push(error.to_string());
        rendered.push(format!("{error:?}"));
    }
    for surface in rendered {
        assert!(!surface.contains("FAKE-"), "secret surfaced: {surface}");
    }
}

#[cfg(unix)]
#[test]
fn observe_models_for_account_reads_managed_cache_and_refuses_symlinks() {
    let quota = QuotaFixture::new(budget_answer("billing-budget.json"));
    let store = FakeStore::default();
    let adapter = quota.adapter().with_test_api_key(FAKE_KEY_WORK);
    quota.fixture.add_oauth(&adapter, "work");
    quota.fixture.add_api_key(FAKE_KEY_PERSONAL, &store, "key");

    let oauth_account = quota.fixture.account("work");
    let api_account = quota.fixture.account("key");

    // Absent cache file -> Unknown (never fabricated).
    assert_eq!(
        adapter
            .observe_models_for_account(&oauth_account)
            .expect("absent cache")
            .outcome,
        ObservationOutcome::Unknown
    );
    // API-key accounts have no managed vendor home -> Unknown.
    assert_eq!(
        adapter
            .observe_models_for_account(&api_account)
            .expect("api key account")
            .outcome,
        ObservationOutcome::Unknown
    );

    // Valid managed `model_catalog_cache.json` -> Observed with efforts.
    let cache_path = quota.fixture.home("work").join("model_catalog_cache.json");
    fs::write(
        &cache_path,
        serde_json::to_vec(&serde_json::json!({
            "oidc:v1:acc": {
                "stored_at_timestamp": 1_797_809_898i64,
                "payload": {
                    "models": [
                        {
                            "id": "mistral-5-0-flash",
                            "parameters": {"reasoning": ["low", "high", "max"]}
                        }
                    ]
                }
            }
        }))
        .expect("serialize cache"),
    )
    .expect("write cache");

    let observed = adapter
        .observe_models_for_account(&oauth_account)
        .expect("observe models");
    assert_eq!(observed.outcome, ObservationOutcome::Observed);
    let content = observed.content.expect("content");
    assert_eq!(content.models.len(), 1);
    assert_eq!(content.models[0].model_id, "mistral-5-0-flash");
    assert_eq!(
        content.models[0].supported_efforts.as_deref(),
        Some(&["low".to_string(), "high".to_string(), "max".to_string()][..])
    );
    assert_eq!(content.models[0].access, ModelAccessOutcome::UnknownAccess);
    assert_eq!(
        content.provenance.as_ref().map(|p| p.source_kind),
        Some(ModelCatalogSourceKind::ManagedHomeCache)
    );

    // Combined observation collects Models + Quota cleanly.
    let registry = StoredAccountRegistry::new(stored_accounts_path(&quota.fixture.data_dir));
    let combined = observe_account_with_deadline(
        &registry,
        &adapter,
        &oauth_account.id,
        &oauth_account.account_incarnation,
        &[ObserveCategory::Models, ObserveCategory::Quota],
        None,
        None,
    )
    .expect("combined observation");
    assert_eq!(
        combined.models.as_ref().map(|c| &c.outcome),
        Some(&ObservationOutcome::Observed)
    );
    assert_eq!(
        combined.quota.as_ref().map(|c| &c.outcome),
        Some(&ObservationOutcome::Observed)
    );

    // Symlinked cache file must fail closed (O_NOFOLLOW).
    let outside = quota.fixture.root.join("outside-cache.json");
    fs::write(&outside, fs::read(&cache_path).expect("copy")).expect("write outside");
    fs::remove_file(&cache_path).expect("remove regular");
    std::os::unix::fs::symlink(&outside, &cache_path).expect("symlink cache");
    assert!(matches!(
        adapter
            .observe_models_for_account(&oauth_account)
            .expect("symlink observation")
            .outcome,
        ObservationOutcome::Failed { .. }
    ));
}

#[test]
fn vibe_323_tenant_envelope_and_real_edu_budget_map_cleanly() {
    let real_budget = br#"{"vibe_budget":{"usage_percentage":96.900384444,"initial_budget":150.0,"reset_at":"2027-01-01T00:00:00Z","payg_enabled":false}}"#;
    let real_sub = br#"{"plan_name":"EDU","vibe_payg_enabled":false}"#;
    let quota = QuotaFixture::new(move |_| Some((real_budget.to_vec(), Some(real_sub.to_vec()))));
    let adapter = quota.adapter();
    quota.fixture.add_oauth(&adapter, "edu");
    quota.fixture.write_tokens(
        "edu",
        &serde_json::json!({
            "version": 1,
            "entries": {
                "cli-oidc:v1:tokens": serde_json::json!({
                    "access_token": "FAKE-vibe-edu-token",
                    "expires_at": 4_102_444_800.0,
                    "tenant": {
                        "selection": "default",
                        "organization_id": "org-edu-0001",
                        "workspace_id": "ws-edu-0001"
                    }
                }).to_string()
            }
        })
        .to_string(),
    );

    let (snapshots, plan) = adapter
        .quota_and_plan_for_account_with_deadline(&quota.fixture.account("edu"), None)
        .expect("edu quota");
    assert_eq!(snapshots.len(), 1);
    assert!((snapshots[0].utilization - 0.969).abs() < 1e-3);
    assert_eq!(snapshots[0].window_label.as_deref(), Some("monthly"));
    assert_eq!(
        snapshots[0].resets_at.as_deref(),
        Some("2027-01-01T00:00:00Z")
    );
    assert_eq!(plan.as_deref(), Some("EDU"));
    assert_eq!(
        quota.calls.lock().expect("calls lock")[0].1,
        "FAKE-vibe-edu-token"
    );
}
