//! GitHub Copilot multi-account lifecycle (token and OAuth device flow), launch
//! isolation, `/copilot_internal/user` live quota and secret hygiene.
//!
//! Hermetic: no test resolves the real home, reads the process `GH_TOKEN` /
//! `COPILOT_GITHUB_TOKEN` / `GITHUB_TOKEN`, starts the real `copilot`, opens a
//! real keychain or touches the network. The usage transport and the OAuth
//! device flow are injected local closures; a hermetic adapter without one
//! never probes.

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use coding_agent_manager_lib::error::{Error, Result};
use coding_agent_manager_lib::model::{
    Account, AuthKind, Maturity, ProviderCapability, QuotaSnapshot, QuotaSource,
    StoredAccountMaterial, StoredAccountMetadata, StoredAccountState,
};
use coding_agent_manager_lib::paths::stored_accounts_path;
use coding_agent_manager_lib::providers::github_copilot::{
    parse_copilot_user_quota, GithubCopilotAdapter, QuotaRunner,
};
use coding_agent_manager_lib::providers::{
    add_managed_account, add_managed_account_for, delete_managed_account, launch_spec_for,
    select_launch_account, ActivationMechanism, ObservationOutcome, ObserveCategory,
    ProviderAdapter, StoredAccountRegistry,
};
use coding_agent_manager_lib::storage::{CredentialStore, Secret, SecretRef};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use zeroize::Zeroizing;

const PROVIDER_ID: &str = "github-copilot";
const FAKE_TOKEN_WORK: &str = "FAKE-copilot-token-work-0001";
const FAKE_TOKEN_PERSONAL: &str = "FAKE-copilot-token-personal-0002";
const FAKE_TOKEN_OAUTH: &str = "FAKE-copilot-oauth-token-0003";

fn fixture_path(relative: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/github-copilot")
        .join(relative)
}

fn body(name: &str) -> Vec<u8> {
    fs::read(fixture_path(name)).unwrap_or_else(|error| panic!("read fixture {name}: {error}"))
}

fn fixed_now() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("fixed timestamp")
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
        "copilot-fixture"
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
        for directory in [&user_home, &workspace] {
            fs::create_dir_all(directory).expect("fixture directory");
        }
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

    fn adapter(&self) -> GithubCopilotAdapter {
        GithubCopilotAdapter::with_home(&self.user_home)
            .with_data_dir(&self.data_dir)
            .with_working_directory(&self.workspace)
            .with_program("/bin/true")
    }

    fn add_token(&self, token: &str, store: &FakeStore, account_id: &str) {
        let adapter = self.adapter().with_test_token(token);
        add_managed_account_for(
            &self.registry,
            &adapter,
            account_id,
            account_id,
            Some(store),
            Some(AuthKind::ApiKey),
        )
        .expect("add Copilot token fixture account");
    }

    fn add_oauth(&self, token: &'static str, account_id: &str) {
        let adapter = self
            .adapter()
            .with_device_flow_runner(Arc::new(move || Ok(Zeroizing::new(token.to_string()))));
        add_managed_account_for(
            &self.registry,
            &adapter,
            account_id,
            account_id,
            None,
            Some(AuthKind::OAuth),
        )
        .expect("add Copilot OAuth fixture account");
    }

    fn account(&self, account_id: &str) -> StoredAccountMetadata {
        self.registry
            .account(PROVIDER_ID, account_id)
            .expect("stored account")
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
// Descriptor and detect
// ---------------------------------------------------------------------------

#[test]
fn descriptor_advertises_the_experimental_multi_account_lifecycle() {
    let fixture = Fixture::new();
    let descriptor = fixture.adapter().descriptor();
    assert_eq!(descriptor.maturity, Maturity::Experimental);
    assert_eq!(
        descriptor.auth_kinds,
        vec![AuthKind::OAuth, AuthKind::ApiKey]
    );
    for capability in [
        ProviderCapability::AddAccount,
        ProviderCapability::SwitchAccount,
        ProviderCapability::DeleteAccount,
        ProviderCapability::LaunchTool,
    ] {
        assert!(
            descriptor.capabilities.contains(&capability),
            "missing {capability:?}"
        );
    }
    assert_eq!(
        fixture.adapter().activation_mechanism(),
        ActivationMechanism::LaunchEnvironment
    );
}

#[test]
fn listing_an_absent_registry_creates_no_lock_file_or_directory() {
    let fixture = Fixture::new();
    let accounts = fixture.adapter().list_accounts().expect("list accounts");
    assert!(accounts.is_empty());
    assert!(
        !fixture.data_dir.exists(),
        "a read-only list must not create the data directory or its lock file"
    );
}

#[test]
fn detect_ignores_gh_and_an_empty_copilot_directory() {
    let fixture = Fixture::new();
    fs::create_dir_all(fixture.user_home.join(".copilot")).expect("empty .copilot");
    let bin = fixture.user_home.join(".local").join("bin");
    fs::create_dir_all(&bin).expect("bin");
    fs::write(bin.join("gh"), b"").expect("gh stand-in");
    assert_eq!(
        fixture.adapter().detect(),
        coding_agent_manager_lib::model::InstallState::NotInstalled
    );
    fs::write(
        fixture.user_home.join(".copilot").join("config.json"),
        b"{}",
    )
    .expect("config");
    assert_eq!(
        fixture.adapter().detect(),
        coding_agent_manager_lib::model::InstallState::Installed
    );
}

// ---------------------------------------------------------------------------
// Token and OAuth lifecycle
// ---------------------------------------------------------------------------

#[test]
fn token_accounts_store_in_vendor_home_without_credential_store_and_legacy_store_still_works() {
    let fixture = Fixture::new();
    let store = FakeStore::default();

    // Provisioning succeeds with ZERO CredentialStore (store = None) and writes 0600 `api-key`.
    let work_adapter = fixture.adapter().with_test_token(FAKE_TOKEN_WORK);
    add_managed_account_for(
        &fixture.registry,
        &work_adapter,
        "work",
        "work",
        None,
        Some(AuthKind::ApiKey),
    )
    .expect("add work token without store");
    let personal_adapter = fixture.adapter().with_test_token(FAKE_TOKEN_PERSONAL);
    add_managed_account_for(
        &fixture.registry,
        &personal_adapter,
        "personal",
        "personal",
        None,
        Some(AuthKind::ApiKey),
    )
    .expect("add personal token without store");

    assert_eq!(store.value("work"), None);
    assert_eq!(store.value("personal"), None);
    let work_path = fixture
        .data_dir
        .join("accounts/github-copilot/work/api-key");
    let personal_path = fixture
        .data_dir
        .join("accounts/github-copilot/personal/api-key");
    assert_eq!(
        fs::read(&work_path).expect("work api-key"),
        FAKE_TOKEN_WORK.as_bytes()
    );
    assert_eq!(
        fs::read(&personal_path).expect("personal api-key"),
        FAKE_TOKEN_PERSONAL.as_bytes()
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(work_path.parent().expect("parent"))
                .expect("dir meta")
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(&work_path)
                .expect("file meta")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    assert!(
        !fixture.user_home.join(".copilot").exists(),
        "enrollment must not write Copilot's own state"
    );

    let adapter = fixture.adapter();
    let accounts = adapter.list_accounts().expect("list accounts");
    assert_eq!(ids(&accounts), vec!["personal", "work"]);
    for stored in &accounts {
        assert_eq!(stored.auth_kind, AuthKind::ApiKey);
        assert!(stored.is_stored && !stored.is_incomplete && !stored.is_active);
        assert!(stored.masked_identity.is_none());
    }
    let listed = surfaces(&accounts);
    assert!(
        !listed.contains("FAKE-"),
        "account surface leaked: {listed}"
    );
    // The metadata registry holds neither the token nor its derived SecretRef.
    let metadata = fs::read_to_string(stored_accounts_path(&fixture.data_dir)).expect("metadata");
    assert!(!metadata.contains("FAKE-") && !metadata.contains("github-copilot/work"));

    delete_managed_account(&fixture.registry, &adapter, "work", None).expect("delete work");
    assert!(fixture.registry.account(PROVIDER_ID, "work").is_err());
    assert!(
        !fixture
            .data_dir
            .join("accounts/github-copilot/work")
            .exists(),
        "managed directory must be removed by delete_managed_account"
    );
    assert_eq!(
        fs::read(&personal_path).expect("sibling key retained"),
        FAKE_TOKEN_PERSONAL.as_bytes()
    );

    // Legacy CredentialStore-backed API-key accounts remain launchable and deletable.
    fixture
        .registry
        .add_with_secret(
            PROVIDER_ID,
            "legacy-key",
            "Legacy Key",
            AuthKind::ApiKey,
            &Secret::new(FAKE_TOKEN_WORK.as_bytes().to_vec()),
            &store,
        )
        .expect("seed legacy CredentialStore account");
    let legacy = fixture.account("legacy-key");
    assert_eq!(legacy.material, StoredAccountMaterial::CredentialStore);
    assert!(launch_spec_for(&adapter, &legacy)
        .expect("legacy launch spec")
        .requires_credential());
    delete_managed_account(&fixture.registry, &adapter, "legacy-key", Some(&store))
        .expect("delete legacy CredentialStore account");
    assert_eq!(store.value("legacy-key"), None);
}

#[test]
fn oauth_device_flow_accounts_store_the_token_in_vendor_home_and_coexist_with_token_accounts() {
    let fixture = Fixture::new();
    let store = FakeStore::default();

    // OAuth succeeds with ZERO CredentialStore (store = None) and writes 0600 VendorHome file.
    fixture.add_oauth(FAKE_TOKEN_OAUTH, "oidc");
    fixture.add_token(FAKE_TOKEN_WORK, &store, "key");

    assert_eq!(
        store.value("oidc"),
        None,
        "OAuth account must not touch CredentialStore"
    );
    let token_path = fixture
        .data_dir
        .join("accounts/github-copilot/oidc/oauth-token");
    assert_eq!(
        fs::read(&token_path).expect("oauth-token"),
        FAKE_TOKEN_OAUTH.as_bytes()
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir_mode = fs::metadata(token_path.parent().expect("parent"))
            .expect("dir meta")
            .permissions()
            .mode()
            & 0o777;
        let file_mode = fs::metadata(&token_path)
            .expect("file meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700, "managed home must be 0700");
        assert_eq!(file_mode, 0o600, "oauth-token must be 0600");
    }
    assert_eq!(fixture.account("oidc").auth_kind, AuthKind::OAuth);
    assert_eq!(
        fixture.account("oidc").material,
        StoredAccountMaterial::VendorHome
    );
    assert_eq!(fixture.account("key").auth_kind, AuthKind::ApiKey);
    assert_eq!(
        fixture.account("key").material,
        StoredAccountMaterial::VendorHome
    );

    let adapter = fixture.adapter();
    assert!(
        adapter.config_paths().contains(&token_path),
        "config_paths must include managed VendorHome oauth-token path"
    );
    select_launch_account(&fixture.registry, &adapter, "oidc").expect("select oidc");
    let accounts = adapter.list_accounts().expect("list");
    let selected: Vec<&str> = accounts
        .iter()
        .filter(|account| account.is_selected_for_launch)
        .map(|account| account.id.as_str())
        .collect();
    assert_eq!(selected, vec!["oidc"]);

    select_launch_account(&fixture.registry, &adapter, "key").expect("switch to key");
    let accounts = adapter.list_accounts().expect("list");
    let selected: Vec<&str> = accounts
        .iter()
        .filter(|account| account.is_selected_for_launch)
        .map(|account| account.id.as_str())
        .collect();
    assert_eq!(selected, vec!["key"], "exactly one account is selected");
    assert!(!surfaces(&accounts).contains("FAKE-"));

    // Deleting VendorHome OAuth account succeeds without CredentialStore and removes the managed dir.
    delete_managed_account(&fixture.registry, &adapter, "oidc", None).expect("delete oidc");
    assert!(fixture.registry.account(PROVIDER_ID, "oidc").is_err());
    assert!(
        !token_path.parent().expect("dir").exists(),
        "delete_managed_account must remove the managed directory"
    );
    assert!(
        adapter.delete_account("oidc").is_err(),
        "second delete must return UnknownAccount"
    );
}

#[test]
fn observe_models_fetches_and_caches_copilot_catalog_and_respects_offline_hermetic_mode() {
    use coding_agent_manager_lib::account_authority::{ModelAccessOutcome, ObservationOutcome};

    let fixture = Fixture::new();
    fixture.add_oauth(FAKE_TOKEN_OAUTH, "oidc");
    let account = fixture.account("oidc");
    let adapter = fixture.adapter();

    // Hermetic adapter without probe stays strictly offline.
    let offline = adapter
        .observe_models_for_account(&account)
        .expect("offline observe");
    assert_eq!(offline.outcome, ObservationOutcome::Unknown);

    let probe_adapter = fixture.adapter().with_models_probe(Arc::new(|token, _| {
        assert_eq!(token, FAKE_TOKEN_OAUTH);
        Ok(br#"{"data":[{"id":"gpt-4o"},{"id":"claude-3.7-sonnet"}]}"#.to_vec())
    }));
    let observed = probe_adapter
        .observe_models_for_account(&account)
        .expect("probed observe");
    assert_eq!(observed.outcome, ObservationOutcome::Observed);
    let content = observed.content.expect("models content");
    assert_eq!(content.models.len(), 2);
    assert_eq!(content.models[0].model_id, "claude-3.7-sonnet");
    assert_eq!(content.models[1].model_id, "gpt-4o");
    assert_eq!(content.models[0].access, ModelAccessOutcome::UnknownAccess);
    assert!(!content.provenance.expect("provenance").stale);

    let cache_path = fixture
        .data_dir
        .join("accounts/github-copilot/oidc/model_catalog_cache.json");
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

    // Subsequent observation reads fresh cache offline without invoking the probe.
    let cached = adapter
        .observe_models_for_account(&account)
        .expect("cached observe");
    assert_eq!(cached.outcome, ObservationOutcome::Observed);
    assert!(
        !cached
            .content
            .expect("cached content")
            .provenance
            .expect("provenance")
            .stale
    );
}

#[test]
fn a_failed_or_unavailable_device_flow_leaves_no_complete_account_and_no_secret() {
    let fixture = Fixture::new();
    let store = FakeStore::default();

    let failing = fixture.adapter().with_device_flow_runner(Arc::new(|| {
        Err("the GitHub device authorization was denied".to_string())
    }));
    let denied = add_managed_account_for(
        &fixture.registry,
        &failing,
        "work",
        "Work",
        Some(&store),
        Some(AuthKind::OAuth),
    )
    .expect_err("denied device flow");
    assert!(denied.to_string().contains("denied"), "{denied}");

    // A hermetic adapter without a runner must not reach the network.
    let hermetic = add_managed_account(
        &fixture.registry,
        &fixture.adapter(),
        "other",
        "Other",
        None,
    )
    .expect_err("hermetic device flow");
    assert!(
        hermetic.to_string().contains("hermetic"),
        "unexpected refusal: {hermetic}"
    );

    // A runner returning an unusable token is rejected, never stored.
    let bad = fixture.adapter().with_device_flow_runner(Arc::new(|| {
        Ok(Zeroizing::new("FAKE token with space".into()))
    }));
    let rejected = add_managed_account_for(
        &fixture.registry,
        &bad,
        "bad",
        "Bad",
        Some(&store),
        Some(AuthKind::OAuth),
    )
    .expect_err("unusable token");
    assert!(!rejected.to_string().contains("FAKE"), "{rejected}");

    for id in ["work", "other", "bad"] {
        assert_eq!(store.value(id), None, "{id}: stored a secret");
        assert!(
            !fixture
                .adapter()
                .list_accounts()
                .expect("list")
                .iter()
                .any(|account| account.id == id && !account.is_incomplete),
            "{id}: a failed enrollment produced a complete account"
        );
    }
}

#[test]
fn token_import_fails_closed_without_echoing_any_token_text() {
    let invalid = [
        ("missing token", None),
        ("empty token", Some("")),
        ("whitespace in token", Some("FAKE-token with space")),
        ("control character in token", Some("FAKE-token\nline")),
        ("non-ascii token", Some("FAKE-tökén")),
    ];
    for (label, token) in invalid {
        let fixture = Fixture::new();
        let store = FakeStore::default();
        let mut adapter = fixture.adapter();
        if let Some(token) = token {
            adapter = adapter.with_test_token(token);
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
        assert_eq!(
            store.value("work"),
            None,
            "{label}: stored a rejected token"
        );
        assert!(
            !adapter
                .list_accounts()
                .expect("list")
                .iter()
                .any(|account| account.id == "work" && !account.is_incomplete),
            "{label}: a rejected token produced a complete account"
        );
    }
}

#[test]
fn unsafe_ids_and_mismatched_metadata_are_never_managed() {
    let fixture = Fixture::new();
    let store = FakeStore::default();
    fixture.add_token(FAKE_TOKEN_WORK, &store, "work");
    let adapter = fixture.adapter();
    let good = fixture.account("work");

    let mut escaped = good.clone();
    escaped.id = "../etc".to_string();
    let mut wrong_provider = good.clone();
    wrong_provider.provider_id = "vibe-cli".to_string();
    let mut unknown_kind = good.clone();
    unknown_kind.auth_kind = AuthKind::Unknown;
    for (label, account) in [
        ("escaped id", &escaped),
        ("wrong provider", &wrong_provider),
        ("unknown auth kind", &unknown_kind),
    ] {
        assert!(
            launch_spec_for(&adapter, account).is_err(),
            "{label}: launch_spec must refuse"
        );
        assert!(
            adapter.validate_stored_account_delete(account).is_err(),
            "{label}: delete validation must refuse"
        );
    }
    assert!(launch_spec_for(&adapter, &good).is_ok());

    // A pending account cannot launch.
    let pending = StoredAccountMetadata {
        state: StoredAccountState::Pending,
        is_selected: false,
        ..good
    };
    assert!(matches!(
        adapter.launch_spec(&pending),
        Err(Error::UnknownAccount(_))
    ));
}

// ---------------------------------------------------------------------------
// Launch environment
// ---------------------------------------------------------------------------

#[test]
fn launch_spec_injects_the_stored_token_and_removes_ambient_github_tokens() {
    let fixture = Fixture::new();
    let store = FakeStore::default();
    fixture.add_token(FAKE_TOKEN_WORK, &store, "work");
    fixture.add_oauth(FAKE_TOKEN_OAUTH, "oidc");
    let adapter = fixture.adapter();

    fixture
        .registry
        .add_with_secret(
            PROVIDER_ID,
            "legacy-key",
            "Legacy Key",
            AuthKind::ApiKey,
            &Secret::new(FAKE_TOKEN_PERSONAL.as_bytes().to_vec()),
            &store,
        )
        .expect("seed legacy credential-store token");

    for (id, expects_store) in [("work", false), ("oidc", false), ("legacy-key", true)] {
        select_launch_account(&fixture.registry, &adapter, id).expect("select");
        let selected = fixture
            .registry
            .selected(PROVIDER_ID)
            .expect("selection lookup")
            .expect("selected account");
        assert_eq!(selected.id, id);
        let spec = launch_spec_for(&adapter, &selected).expect("launch spec");
        assert_eq!(spec.requires_credential(), expects_store);
        assert!(
            spec.plain_environment().is_empty(),
            "launch spec must carry no token text"
        );
        let mut removals = spec.environment_removals();
        removals.sort();
        assert_eq!(removals, vec!["GH_TOKEN", "GITHUB_TOKEN"]);
        assert!(!format!("{:?}", surfaces(&selected)).contains("FAKE-"));
    }
}

#[cfg(unix)]
#[test]
fn launched_children_receive_the_exact_token_and_no_ambient_github_token() {
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;

    const CHILD_MARKER: &str = "CAM_COPILOT_SPAWN_CHILD";
    const INHERITED: &str = "FAKE-inherited-ambient-token";
    if std::env::var_os(CHILD_MARKER).is_none() {
        let status = Command::new(std::env::current_exe().expect("test executable"))
            .arg("--exact")
            .arg("launched_children_receive_the_exact_token_and_no_ambient_github_token")
            .arg("--nocapture")
            .env(CHILD_MARKER, "1")
            .env("COPILOT_GITHUB_TOKEN", INHERITED)
            .env("GH_TOKEN", INHERITED)
            .env("GITHUB_TOKEN", INHERITED)
            .status()
            .expect("spawn hermetic environment child");
        assert!(status.success(), "environment child failed: {status}");
        return;
    }

    let fixture = Fixture::new();
    let observation = fixture.root.join("launch-observation.txt");
    let script = fixture.root.join("copilot-launch-fixture");
    fs::write(
        &script,
        format!(
            "#!/bin/sh\nprintf '%s|%s|%s|%s' \"${{COPILOT_GITHUB_TOKEN-unset}}\" \"${{GH_TOKEN-unset}}\" \"${{GITHUB_TOKEN-unset}}\" \"$PWD\" > '{}'\n",
            observation.display()
        ),
    )
    .expect("write launch fixture");
    fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).expect("chmod");

    let store = FakeStore::default();
    let adapter = fixture.adapter().with_program(&script);
    fixture.add_token(FAKE_TOKEN_WORK, &store, "work");
    fixture.add_oauth(FAKE_TOKEN_OAUTH, "oidc");
    let workspace = fixture.workspace.canonicalize().expect("workspace");
    let parent = [
        std::env::var_os("COPILOT_GITHUB_TOKEN"),
        std::env::var_os("GH_TOKEN"),
        std::env::var_os("GITHUB_TOKEN"),
    ];

    let run = |account_id: &str, with_store: bool| -> Vec<String> {
        select_launch_account(&fixture.registry, &adapter, account_id).expect("select");
        let selected = fixture.account(account_id);
        let store_opt: Option<&dyn CredentialStore> = with_store.then_some(&store);
        for attempt in 0..10 {
            let spec = launch_spec_for(&adapter, &selected).expect("launch spec");
            match coding_agent_manager_lib::providers::spawn_launch(spec, &selected, store_opt) {
                Ok(mut child) => {
                    assert!(child.wait().expect("wait").success());
                    return fs::read_to_string(&observation)
                        .expect("observation")
                        .split('|')
                        .map(str::to_string)
                        .collect();
                }
                Err(error) if attempt < 9 && format!("{error}").contains("ExecutableFileBusy") => {
                    std::thread::sleep(Duration::from_millis(25));
                }
                Err(error) => panic!("spawn launch fixture: {error}"),
            }
        }
        unreachable!("retry loop always returns or panics")
    };

    for (id, token, with_store) in [
        ("work", FAKE_TOKEN_WORK, true),
        ("oidc", FAKE_TOKEN_OAUTH, false),
    ] {
        let seen = run(id, with_store);
        assert_eq!(
            seen[0], token,
            "{id}: stored token replaces the inherited one"
        );
        assert_ne!(seen[0], INHERITED);
        assert_eq!(seen[1], "unset", "{id}: inherited GH_TOKEN must be removed");
        assert_eq!(
            seen[2], "unset",
            "{id}: inherited GITHUB_TOKEN must be removed"
        );
        assert_eq!(
            std::path::Path::new(&seen[3]).canonicalize().expect("cwd"),
            workspace
        );
    }

    assert_eq!(std::env::var_os("COPILOT_GITHUB_TOKEN"), parent[0]);
    assert_eq!(std::env::var_os("GH_TOKEN"), parent[1]);
    assert_eq!(std::env::var_os("GITHUB_TOKEN"), parent[2]);
}

// ---------------------------------------------------------------------------
// `/copilot_internal/user` parsing
// ---------------------------------------------------------------------------

fn by_model<'a>(snapshots: &'a [QuotaSnapshot], model: &str) -> &'a QuotaSnapshot {
    snapshots
        .iter()
        .find(|snapshot| snapshot.model.as_deref() == Some(model))
        .unwrap_or_else(|| panic!("no `{model}` bucket in {snapshots:?}"))
}

#[test]
fn parser_maps_every_bounded_bucket_and_skips_unlimited_ones() {
    let (snapshots, plan) =
        parse_copilot_user_quota("work", &body("user-multi-bucket.json"), fixed_now())
            .expect("parse multi-bucket payload");
    let models: Vec<&str> = snapshots
        .iter()
        .filter_map(|snapshot| snapshot.model.as_deref())
        .collect();
    assert_eq!(
        models,
        vec!["completions", "premium_interactions"],
        "the unlimited `chat` bucket must be skipped"
    );
    assert_eq!(plan.as_deref(), Some("Copilot Pro+"));

    let premium = by_model(&snapshots, "premium_interactions");
    assert!((premium.utilization - 0.25).abs() < 1e-6, "{premium:?}");
    let completions = by_model(&snapshots, "completions");
    assert!(
        (completions.utilization - 0.75).abs() < 1e-6,
        "{completions:?}"
    );
    let captured = fixed_now().format(&Rfc3339).expect("format");
    for snapshot in &snapshots {
        assert_eq!(snapshot.account_id, "work");
        assert_eq!(snapshot.window_label.as_deref(), Some("monthly"));
        assert_eq!(
            snapshot.resets_at.as_deref(),
            Some("2099-01-01T00:00:00.000Z"),
            "the RFC 3339 reset wins over the date-only field"
        );
        assert_eq!(snapshot.captured_at, captured);
        assert_eq!(snapshot.source, QuotaSource::Api);
        assert_eq!(snapshot.account_incarnation, None);
    }
}

#[test]
fn parser_falls_back_to_the_date_only_reset_and_derives_percent_from_counts() {
    let (snapshots, plan) =
        parse_copilot_user_quota("work", &body("user-date-fallback.json"), fixed_now())
            .expect("parse date-fallback payload");
    assert_eq!(plan.as_deref(), Some("Copilot Business"));
    assert_eq!(snapshots.len(), 1, "{snapshots:?}");
    assert_eq!(snapshots[0].model.as_deref(), Some("premium_interactions"));
    assert_eq!(snapshots[0].utilization, 0.0);
    assert_eq!(
        snapshots[0].resets_at.as_deref(),
        Some("2027-02-01T00:00:00Z")
    );
}

#[test]
fn parser_reads_the_legacy_monthly_quota_shape() {
    let (snapshots, plan) =
        parse_copilot_user_quota("work", &body("user-legacy.json"), fixed_now())
            .expect("parse legacy payload");
    assert_eq!(plan.as_deref(), Some("Copilot Free"));
    assert_eq!(snapshots.len(), 2, "{snapshots:?}");
    assert!((by_model(&snapshots, "chat").utilization - 0.8).abs() < 1e-6);
    assert_eq!(by_model(&snapshots, "completions").utilization, 0.0);
    for snapshot in &snapshots {
        assert_eq!(snapshot.resets_at.as_deref(), Some("2027-03-01T00:00:00Z"));
        assert_eq!(snapshot.window_label.as_deref(), Some("monthly"));
    }
}

#[test]
fn parser_never_fabricates_numbers_for_unlimited_or_out_of_range_buckets() {
    let (snapshots, plan) =
        parse_copilot_user_quota("work", &body("user-all-unlimited.json"), fixed_now())
            .expect("parse all-unlimited payload");
    assert!(snapshots.is_empty(), "{snapshots:?}");
    assert_eq!(plan.as_deref(), Some("Copilot Enterprise"));

    let (snapshots, plan) =
        parse_copilot_user_quota("work", &body("user-out-of-range.json"), fixed_now())
            .expect("parse out-of-range payload");
    assert!(
        snapshots.is_empty(),
        "out-of-range or missing percentages must be skipped: {snapshots:?}"
    );
    assert_eq!(plan.as_deref(), Some("Copilot Pro"));
}

#[test]
fn parser_fails_closed_on_malformed_or_oversize_input() {
    // A valid payload cut off mid-document, as a dropped connection would leave it.
    let truncated = {
        let full = body("user-multi-bucket.json");
        full[..full.len() / 2].to_vec()
    };
    let oversize = {
        let mut bytes = vec![b' '; 64 * 1024 + 1];
        bytes.extend_from_slice(b"{}");
        bytes
    };
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("truncated JSON", truncated),
        (
            "snapshots not an object",
            body("user-snapshots-not-object.json"),
        ),
        ("empty body", Vec::new()),
        ("not JSON", b"<html>rate limited</html>".to_vec()),
        ("array root", b"[]".to_vec()),
        ("string root", b"\"pro\"".to_vec()),
        ("oversize body", oversize),
    ];
    for (label, bytes) in cases {
        let result = parse_copilot_user_quota("work", &bytes, fixed_now());
        assert!(result.is_err(), "{label}: expected a closed failure");
    }
}

#[test]
fn parser_plan_labels_are_formatted_bounded_and_printable() {
    let plan = |json: &str| {
        parse_copilot_user_quota("work", json.as_bytes(), fixed_now())
            .expect("parse plan payload")
            .1
    };
    assert_eq!(
        plan(r#"{"copilot_plan":"individual"}"#).as_deref(),
        Some("Copilot Pro")
    );
    assert_eq!(
        plan(r#"{"copilot_plan":"business"}"#).as_deref(),
        Some("Copilot Business")
    );
    assert_eq!(
        plan(r#"{"copilot_plan":"team_plus"}"#).as_deref(),
        Some("team_plus"),
        "an unknown plan keeps the vendor string"
    );
    assert_eq!(plan(r#"{"copilot_plan":"bad\u0007plan"}"#), None);
    assert_eq!(plan(r#"{"copilot_plan":""}"#), None);
    assert_eq!(
        plan(&format!(r#"{{"copilot_plan":"{}"}}"#, "x".repeat(65))),
        None
    );
    assert_eq!(plan(r#"{}"#), None);
}

#[test]
fn parser_drops_an_invalid_reset_instead_of_guessing() {
    let json = r#"{"quota_reset_date_utc":"soon","quota_reset_date":"2027-13-45",
        "quota_snapshots":{"chat":{"percent_remaining":50.0,"unlimited":false}}}"#;
    let (snapshots, _) =
        parse_copilot_user_quota("work", json.as_bytes(), fixed_now()).expect("parse");
    assert_eq!(snapshots.len(), 1);
    assert_eq!(snapshots[0].resets_at, None);
    assert!((snapshots[0].utilization - 0.5).abs() < 1e-6);
}

// ---------------------------------------------------------------------------
// Live quota through an injected transport
// ---------------------------------------------------------------------------

type Calls = Arc<Mutex<Vec<(String, Duration)>>>;
type Answer = Box<dyn Fn(&str) -> std::result::Result<Vec<u8>, String> + Send + Sync>;

/// Records every call (`token`, timeout) and answers via `answer`.
fn recording_runner(
    calls: &Calls,
    answer: impl Fn(&str) -> std::result::Result<Vec<u8>, String> + Send + Sync + 'static,
) -> QuotaRunner {
    let calls = Arc::clone(calls);
    Arc::new(move |token, timeout| {
        calls
            .lock()
            .expect("calls lock")
            .push((token.to_string(), timeout));
        answer(token)
    })
}

fn fixture_answer(
    name: &'static str,
) -> impl Fn(&str) -> std::result::Result<Vec<u8>, String> + Send + Sync {
    move |_| Ok(body(name))
}

struct QuotaFixture {
    fixture: Fixture,
    store: FakeStore,
    calls: Calls,
}

impl QuotaFixture {
    fn new() -> Self {
        Self {
            fixture: Fixture::new(),
            store: FakeStore::default(),
            calls: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn adapter(
        &self,
        answer: impl Fn(&str) -> std::result::Result<Vec<u8>, String> + Send + Sync + 'static,
    ) -> GithubCopilotAdapter {
        self.fixture
            .adapter()
            .with_quota_runner(recording_runner(&self.calls, answer))
    }

    fn call_count(&self) -> usize {
        self.calls.lock().expect("calls lock").len()
    }
}

#[test]
fn live_quota_uses_each_accounts_own_token_and_maps_every_bucket() {
    let quota = QuotaFixture::new();
    quota
        .fixture
        .add_token(FAKE_TOKEN_WORK, &quota.store, "work");
    quota
        .fixture
        .add_token(FAKE_TOKEN_PERSONAL, &quota.store, "personal");
    let adapter = quota.adapter(fixture_answer("user-multi-bucket.json"));

    for (id, token) in [("work", FAKE_TOKEN_WORK), ("personal", FAKE_TOKEN_PERSONAL)] {
        let account = quota.fixture.account(id);
        let before = quota.call_count();
        let (snapshots, plan) = adapter
            .quota_and_plan_for_account_with_store_and_deadline(&account, Some(&quota.store), None)
            .expect("quota");
        assert_eq!(
            quota.call_count(),
            before + 1,
            "one probe feeds both fields"
        );
        let (sent, timeout) = quota
            .calls
            .lock()
            .expect("calls lock")
            .last()
            .cloned()
            .expect("probe call");
        assert_eq!(sent, token, "{id}: the account's own token is sent");
        assert!(timeout <= Duration::from_secs(5), "{timeout:?}");

        assert_eq!(snapshots.len(), 2, "{snapshots:?}");
        assert_eq!(plan.as_deref(), Some("Copilot Pro+"));
        for snapshot in &snapshots {
            assert_eq!(snapshot.account_id, id);
            assert_eq!(snapshot.source, QuotaSource::Api);
            assert_eq!(
                snapshot.account_incarnation.as_deref(),
                Some(account.account_incarnation.as_str())
            );
        }
    }
    assert!(adapter.quota().expect("provider quota").is_empty());
    assert!(
        adapter
            .quota_for_account(&quota.fixture.account("work"))
            .expect("store-less account quota")
            .is_empty(),
        "without the store there is no credential, hence no signal"
    );
}

#[test]
fn observation_reports_live_quota_from_vendor_home_without_credential_store_and_legacy_store() {
    let quota = QuotaFixture::new();
    quota.fixture.add_oauth(FAKE_TOKEN_OAUTH, "oauth-work");
    quota
        .fixture
        .add_token(FAKE_TOKEN_WORK, &quota.store, "key-work");
    let adapter = quota.adapter(fixture_answer("user-multi-bucket.json"));
    let categories = BTreeSet::from([ObserveCategory::Quota, ObserveCategory::Auth]);

    // VendorHome OAuth observes auth and quota with credential_store = None!
    let oauth_account = quota.fixture.account("oauth-work");
    let payload = adapter
        .observe_account(&oauth_account, &categories, None)
        .expect("observe vendor-home oauth without store");
    let observed = payload.quota.expect("quota category");
    assert_eq!(observed.outcome, ObservationOutcome::Observed);
    let content = observed.content.expect("observed quota");
    assert_eq!(content.snapshots.len(), 2);
    assert_eq!(content.plan_label.as_deref(), Some("Copilot Pro+"));
    assert_eq!(
        payload.auth.expect("auth category").outcome,
        ObservationOutcome::Observed
    );

    // VendorHome API key observes auth and quota with credential_store = None!
    let key_account = quota.fixture.account("key-work");
    let payload = adapter
        .observe_account(&key_account, &categories, None)
        .expect("observe vendor-home api-key without store");
    assert_eq!(
        payload.quota.expect("quota category").outcome,
        ObservationOutcome::Observed
    );
    assert_eq!(
        payload.auth.expect("auth category").outcome,
        ObservationOutcome::Observed
    );

    // Legacy CredentialStore API key observes with store, and returns Unknown without store.
    quota
        .fixture
        .registry
        .add_with_secret(
            PROVIDER_ID,
            "legacy-key-work",
            "Legacy Key Work",
            AuthKind::ApiKey,
            &Secret::new(FAKE_TOKEN_WORK.as_bytes().to_vec()),
            &quota.store,
        )
        .expect("seed legacy credential-store key");
    let legacy_key_account = quota.fixture.account("legacy-key-work");
    let payload = adapter
        .observe_account(&legacy_key_account, &categories, Some(&quota.store))
        .expect("observe legacy api-key with store");
    assert_eq!(
        payload.quota.expect("quota category").outcome,
        ObservationOutcome::Observed
    );
    assert_eq!(
        payload.auth.expect("auth category").outcome,
        ObservationOutcome::Observed
    );

    let before = quota.call_count();
    let payload = adapter
        .observe_account(&legacy_key_account, &categories, None)
        .expect("observe legacy api-key without a store");
    assert_eq!(
        payload.quota.expect("quota category").outcome,
        ObservationOutcome::Unknown
    );
    assert_eq!(quota.call_count(), before, "no store means no probe");
}

#[test]
fn every_probe_failure_fails_closed_without_fabricating_numbers_or_leaking_the_token() {
    let failures: Vec<(&str, Answer)> = vec![
        (
            "transport error",
            Box::new(|_| Err("the GitHub Copilot usage request returned HTTP 401".to_string())),
        ),
        (
            "malformed body",
            Box::new(|_| {
                let full = body("user-multi-bucket.json");
                Ok(full[..full.len() / 2].to_vec())
            }),
        ),
        (
            "wrong shape",
            Box::new(|_| Ok(body("user-snapshots-not-object.json"))),
        ),
        ("empty body", Box::new(|_| Ok(Vec::new()))),
    ];
    for (label, answer) in failures {
        let quota = QuotaFixture::new();
        quota
            .fixture
            .add_token(FAKE_TOKEN_WORK, &quota.store, "work");
        let adapter = quota.adapter(answer);
        let account = quota.fixture.account("work");
        let error = adapter
            .quota_and_plan_for_account_with_store_and_deadline(&account, Some(&quota.store), None)
            .expect_err(label);
        for rendered in [error.to_string(), format!("{error:?}")] {
            assert!(!rendered.contains("FAKE-"), "{label}: {rendered}");
        }

        // Observation maps the error to a failed category, never to a number.
        let payload = adapter
            .observe_account(
                &account,
                &BTreeSet::from([ObserveCategory::Quota]),
                Some(&quota.store),
            )
            .expect("observe payload");
        let category = payload.quota.expect("quota category");
        assert!(
            matches!(category.outcome, ObservationOutcome::Failed { .. }),
            "{label}: {:?}",
            category.outcome
        );
        assert!(category.content.is_none(), "{label}");
        assert!(
            !surfaces(&category).contains("FAKE-"),
            "{label}: observation leaked"
        );
    }
}

#[test]
fn only_complete_accounts_with_a_credential_and_time_left_probe() {
    let quota = QuotaFixture::new();
    quota
        .fixture
        .add_token(FAKE_TOKEN_WORK, &quota.store, "work");
    let adapter = quota.adapter(fixture_answer("user-multi-bucket.json"));
    let account = quota.fixture.account("work");
    let none = || (Vec::<QuotaSnapshot>::new(), None::<String>);

    // Pending accounts never probe.
    let pending = StoredAccountMetadata {
        state: StoredAccountState::Pending,
        is_selected: false,
        ..account.clone()
    };
    let result = adapter
        .quota_and_plan_for_account_with_store_and_deadline(&pending, Some(&quota.store), None)
        .expect("pending is no signal");
    assert_eq!(result, none());

    // A missing credential on a legacy CredentialStore account is no signal.
    let legacy_account = StoredAccountMetadata {
        material: StoredAccountMaterial::CredentialStore,
        ..account.clone()
    };
    let missing = FakeStore::default();
    let result = adapter
        .quota_and_plan_for_account_with_store_and_deadline(&legacy_account, Some(&missing), None)
        .expect("missing credential is no signal");
    assert_eq!(result, none());

    // No store at all on a legacy CredentialStore account is no signal.
    let result = adapter
        .quota_and_plan_for_account_with_store_and_deadline(&legacy_account, None, None)
        .expect("no store is no signal");
    assert_eq!(result, none());

    // An elapsed deadline never reaches the transport.
    let result = adapter
        .quota_and_plan_for_account_with_store_and_deadline(
            &account,
            Some(&quota.store),
            Some(Instant::now()),
        )
        .expect("elapsed deadline is no signal");
    assert_eq!(result, none());
    assert_eq!(quota.call_count(), 0, "none of the above may probe");

    // A remaining deadline bounds the transport timeout.
    adapter
        .quota_and_plan_for_account_with_store_and_deadline(
            &account,
            Some(&quota.store),
            Some(Instant::now() + Duration::from_millis(900)),
        )
        .expect("bounded probe");
    let (_, timeout) = quota
        .calls
        .lock()
        .expect("calls lock")
        .last()
        .cloned()
        .expect("probe call");
    assert!(timeout <= Duration::from_millis(900), "{timeout:?}");
}

#[test]
fn a_hermetic_adapter_without_an_injected_transport_never_probes() {
    let fixture = Fixture::new();
    let store = FakeStore::default();
    fixture.add_token(FAKE_TOKEN_WORK, &store, "work");
    // No quota runner: `with_home` is hermetic, so the real endpoint must not
    // be contacted. (If it were, this test would fail or hang offline.)
    let adapter = fixture.adapter();
    let result = adapter
        .quota_and_plan_for_account_with_store_and_deadline(
            &fixture.account("work"),
            Some(&store),
            Some(Instant::now() + Duration::from_secs(1)),
        )
        .expect("hermetic quota");
    assert!(result.0.is_empty() && result.1.is_none());
}

// ---------------------------------------------------------------------------
// Secret hygiene
// ---------------------------------------------------------------------------

#[test]
fn no_token_material_reaches_snapshots_accounts_debug_or_errors() {
    let quota = QuotaFixture::new();
    quota
        .fixture
        .add_token(FAKE_TOKEN_WORK, &quota.store, "work");
    quota.fixture.add_oauth(FAKE_TOKEN_OAUTH, "oidc");
    let adapter = quota
        .adapter(fixture_answer("user-multi-bucket.json"))
        .with_test_token(FAKE_TOKEN_PERSONAL);
    let account = quota.fixture.account("work");

    let (snapshots, plan) = adapter
        .quota_and_plan_for_account_with_store_and_deadline(&account, Some(&quota.store), None)
        .expect("quota");
    assert!(!snapshots.is_empty());
    assert_eq!(
        quota.calls.lock().expect("calls lock")[0].0,
        FAKE_TOKEN_WORK,
        "the probe is the one place the token is allowed to appear"
    );

    let mut rendered = vec![
        surfaces(&snapshots),
        format!("{plan:?}"),
        format!("{adapter:?}"),
        surfaces(&adapter.list_accounts().expect("accounts")),
        format!("{account:?}"),
        format!("{:?}", quota.fixture.account("oidc")),
    ];
    let mut escaped = account.clone();
    escaped.id = "../etc".to_string();
    let mut wrong_kind = account;
    wrong_kind.auth_kind = AuthKind::Unknown;
    for error in [
        adapter
            .quota_and_plan_for_account_with_store_and_deadline(&escaped, Some(&quota.store), None)
            .expect_err("escape"),
        launch_spec_for(&adapter, &escaped).err().expect("escape"),
        launch_spec_for(&adapter, &wrong_kind)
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
fn vendor_home_oauth_rejects_symlink_world_readable_and_oversize_token_files() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    // 1. World-readable oauth-token (0644) is rejected fail-closed.
    {
        let fixture = Fixture::new();
        fixture.add_oauth(FAKE_TOKEN_OAUTH, "oidc");
        let token_path = fixture
            .data_dir
            .join("accounts/github-copilot/oidc/oauth-token");
        fs::set_permissions(&token_path, fs::Permissions::from_mode(0o644)).expect("chmod 0644");
        let adapter = fixture.adapter();
        let account = fixture.account("oidc");
        assert!(
            launch_spec_for(&adapter, &account).is_err(),
            "world-readable oauth-token must be rejected for launch"
        );
        let auth = adapter
            .observe_auth_for_account(&account, None)
            .expect("observe");
        assert!(
            matches!(auth.outcome, ObservationOutcome::Failed { .. }),
            "world-readable oauth-token must fail auth observation, got {:?}",
            auth.outcome
        );
    }

    // 2. Symlinked oauth-token is rejected fail-closed.
    {
        let fixture = Fixture::new();
        fixture.add_oauth(FAKE_TOKEN_OAUTH, "oidc");
        let token_path = fixture
            .data_dir
            .join("accounts/github-copilot/oidc/oauth-token");
        let outside = fixture.root.join("outside-token");
        fs::write(&outside, FAKE_TOKEN_OAUTH).expect("outside token");
        fs::set_permissions(&outside, fs::Permissions::from_mode(0o600)).expect("chmod");
        fs::remove_file(&token_path).expect("remove real token");
        symlink(&outside, &token_path).expect("symlink token");
        let adapter = fixture.adapter();
        let account = fixture.account("oidc");
        assert!(
            launch_spec_for(&adapter, &account).is_err(),
            "symlinked oauth-token must be rejected"
        );
        assert!(
            adapter.validate_stored_account_delete(&account).is_err(),
            "symlinked oauth-token must be rejected on delete validation"
        );
    }

    // 3. Oversize oauth-token (> 4096 bytes) is rejected fail-closed.
    {
        let fixture = Fixture::new();
        fixture.add_oauth(FAKE_TOKEN_OAUTH, "oidc");
        let token_path = fixture
            .data_dir
            .join("accounts/github-copilot/oidc/oauth-token");
        fs::write(&token_path, vec![b'a'; 4097]).expect("oversize token");
        fs::set_permissions(&token_path, fs::Permissions::from_mode(0o600)).expect("chmod");
        let adapter = fixture.adapter();
        let account = fixture.account("oidc");
        assert!(
            launch_spec_for(&adapter, &account).is_err(),
            "oversize oauth-token must be rejected"
        );
    }

    // 4. Symlinked managed account directory is rejected fail-closed.
    {
        let fixture = Fixture::new();
        fixture.add_oauth(FAKE_TOKEN_OAUTH, "oidc");
        let managed_dir = fixture.data_dir.join("accounts/github-copilot/oidc");
        let outside_dir = fixture.root.join("outside-dir");
        fs::create_dir_all(&outside_dir).expect("outside dir");
        fs::set_permissions(&outside_dir, fs::Permissions::from_mode(0o700)).expect("chmod");
        fs::remove_dir_all(&managed_dir).expect("remove real dir");
        symlink(&outside_dir, &managed_dir).expect("symlink dir");
        let adapter = fixture.adapter();
        let account = fixture.account("oidc");
        assert!(
            launch_spec_for(&adapter, &account).is_err(),
            "symlinked managed home must be rejected"
        );
        assert!(
            adapter.delete_account("oidc").is_err(),
            "symlinked managed home must be refused by delete_account"
        );
    }
}
