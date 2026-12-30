//! Antigravity CLI (`agy`) multi-account lifecycle, launch isolation, live
//! quota parsing and secret hygiene, against a hermetic home and a fake `agy`.
//!
//! No test resolves the real home, touches the real `~/.gemini`, uses the
//! network, or starts the real `agy`.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::time::{Duration, Instant};

#[cfg(unix)]
use coding_agent_manager_lib::account_authority::{
    ModelAccessOutcome, ModelCatalogSourceKind, ObservationOutcome, ObserveCategory,
};
use coding_agent_manager_lib::model::{
    Account, AuthKind, StoredAccountMaterial, StoredAccountMetadata, StoredAccountState,
};
#[cfg(unix)]
use coding_agent_manager_lib::model::{QuotaSnapshot, QuotaSource};
use coding_agent_manager_lib::paths::stored_accounts_path;
use coding_agent_manager_lib::providers::antigravity_cli::{
    parse_antigravity_models_observation, parse_antigravity_usage_snapshots, AntigravityCliAdapter,
};
#[cfg(unix)]
use coding_agent_manager_lib::providers::observe::observe_account_with_deadline;
#[cfg(unix)]
use coding_agent_manager_lib::providers::spawn_launch;
use coding_agent_manager_lib::providers::{
    add_managed_account, delete_managed_account, launch_spec_for, managed_account_dir,
    select_launch_account, ProviderAdapter, StoredAccountRegistry,
};

const PROVIDER_ID: &str = "antigravity-cli";
const AMBIENT_ID: &str = "antigravity-cli-on-disk";
const TOKEN_RELATIVE: &str = ".gemini/antigravity-cli/antigravity-oauth-token-unified";

fn fixture_path(relative: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/antigravity-cli")
        .join(relative)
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

/// Stand-in for `agy login`: writes an owner-only token store whose content is
/// unique to the account (the managed home's directory name).
fn fake_login(home: &Path) -> io::Result<i32> {
    let account = home
        .file_name()
        .and_then(|name| name.to_str())
        .expect("managed home name");
    let body = fs::read_to_string(fixture_path("managed-token.template.json"))?
        .replace("ACCOUNT", account);
    let token = home.join(TOKEN_RELATIVE);
    let session = token.parent().expect("token parent");
    fs::create_dir_all(session)?;
    fs::write(&token, body)?;
    set_mode(&token, 0o600);
    Ok(0)
}

fn failing_login(_home: &Path) -> io::Result<i32> {
    Ok(3)
}

fn empty_token_login(home: &Path) -> io::Result<i32> {
    let token = home.join(TOKEN_RELATIVE);
    fs::create_dir_all(token.parent().expect("token parent"))?;
    fs::write(&token, b"")?;
    set_mode(&token, 0o600);
    Ok(0)
}

fn forbidden_login(_home: &Path) -> io::Result<i32> {
    panic!("a structurally complete pending home must not run login again")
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

    fn adapter(&self) -> AntigravityCliAdapter {
        AntigravityCliAdapter::with_home(&self.user_home)
            .with_data_dir(&self.data_dir)
            .with_working_directory(&self.workspace)
            .with_program("/bin/true")
            .with_login_runner(fake_login)
    }

    fn home(&self, account_id: &str) -> PathBuf {
        managed_account_dir(&self.data_dir, PROVIDER_ID, account_id)
    }

    fn token(&self, account_id: &str) -> PathBuf {
        self.home(account_id).join(TOKEN_RELATIVE)
    }

    fn add(&self, adapter: &AntigravityCliAdapter, account_id: &str) {
        add_managed_account(&self.registry, adapter, account_id, account_id, None)
            .expect("add Antigravity fixture account");
    }

    fn account(&self, account_id: &str) -> StoredAccountMetadata {
        self.registry
            .account(PROVIDER_ID, account_id)
            .expect("stored account")
    }

    fn ambient_dir(&self) -> PathBuf {
        self.user_home.join(".gemini")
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
// Multi-account lifecycle and isolation
// ---------------------------------------------------------------------------

#[test]
fn accounts_are_added_listed_switched_and_launched_in_isolated_homes() {
    let fixture = Fixture::new();
    let adapter = fixture.adapter();
    let ambient_before = tree_bytes(&fixture.ambient_dir());

    fixture.add(&adapter, "personal");
    fixture.add(&adapter, "work");

    // Each account owns a distinct home and its own token content.
    assert_ne!(fixture.home("personal"), fixture.home("work"));
    let personal_token = fs::read(fixture.token("personal")).expect("personal token");
    let work_token = fs::read(fixture.token("work")).expect("work token");
    assert_ne!(personal_token, work_token);
    assert!(String::from_utf8_lossy(&personal_token).contains("personal"));
    assert!(String::from_utf8_lossy(&work_token).contains("work"));

    // The operator's own session is listed read-only, never as a stored row.
    let accounts = adapter.list_accounts().expect("list accounts");
    assert_eq!(ids(&accounts), vec![AMBIENT_ID, "personal", "work"]);
    let ambient = accounts
        .iter()
        .find(|account| account.id == AMBIENT_ID)
        .expect("ambient row");
    assert!(!ambient.is_stored && !ambient.is_selected_for_launch && !ambient.is_active);
    assert!(ambient.account_incarnation.is_none());
    for stored in accounts.iter().filter(|account| account.id != AMBIENT_ID) {
        assert!(stored.is_stored && !stored.is_incomplete && !stored.is_selected_for_launch);
        assert_eq!(stored.auth_kind, AuthKind::OAuth);
        assert!(stored.account_incarnation.is_some());
    }

    // Switching selection switches only the HOME handed to a launch.
    for (selected, other) in [("personal", "work"), ("work", "personal")] {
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
                    "HOME".to_string(),
                    fixture.home(selected).as_os_str().to_os_string()
                ),
                ("AGY_CLI_FORCE_FILE_TOKEN_STORAGE".to_string(), "1".into()),
            ]
        );
        assert!(spec.environment_removals().is_empty());

        let listed = adapter.list_accounts().expect("list after selection");
        assert!(listed
            .iter()
            .find(|account| account.id == selected)
            .is_some_and(|account| account.is_selected_for_launch));
        assert!(listed
            .iter()
            .find(|account| account.id == other)
            .is_some_and(|account| !account.is_selected_for_launch));
    }

    // Nothing but the two managed homes was written; the operator's own
    // `~/.gemini` and both tokens are byte-identical after selection/launch.
    assert_eq!(tree_bytes(&fixture.ambient_dir()), ambient_before);
    assert_eq!(
        fs::read(fixture.token("personal")).expect("personal token after"),
        personal_token
    );
    assert_eq!(
        fs::read(fixture.token("work")).expect("work token after"),
        work_token
    );

    // Account IPC surfaces never carry token material.
    let surfaces = surfaces(&accounts);
    assert!(
        !surfaces.contains("FAKE-"),
        "account surface leaked: {surfaces}"
    );
}

#[cfg(unix)]
#[test]
fn managed_homes_are_owner_only() {
    use std::os::unix::fs::PermissionsExt;

    let fixture = Fixture::new();
    fixture.add(&fixture.adapter(), "work");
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
fn delete_forgets_metadata_and_retains_the_vendor_home() {
    let fixture = Fixture::new();
    let adapter = fixture.adapter();
    fixture.add(&adapter, "personal");
    fixture.add(&adapter, "work");
    select_launch_account(&fixture.registry, &adapter, "work").expect("select work");
    let ambient_before = tree_bytes(&fixture.ambient_dir());
    let personal_before = tree_bytes(&fixture.home("personal"));
    let work_token = fs::read(fixture.token("work")).expect("work token");

    delete_managed_account(&fixture.registry, &adapter, "work", None).expect("delete work");

    assert_eq!(
        ids(&adapter.list_accounts().expect("list after delete")),
        vec![AMBIENT_ID, "personal"]
    );
    assert!(fixture.registry.account(PROVIDER_ID, "work").is_err());
    assert!(
        fixture
            .registry
            .selected(PROVIDER_ID)
            .expect("selection lookup")
            .is_none(),
        "deleting the selected account must clear the selection"
    );
    assert_eq!(
        fs::read(fixture.token("work")).expect("retained token"),
        work_token,
        "delete must retain the vendor home"
    );
    assert_eq!(tree_bytes(&fixture.home("personal")), personal_before);
    assert_eq!(tree_bytes(&fixture.ambient_dir()), ambient_before);
}

#[test]
fn failed_or_unusable_login_leaves_an_incomplete_account_that_cannot_launch() {
    for (label, runner) in [
        (
            "non-zero exit",
            failing_login as fn(&Path) -> io::Result<i32>,
        ),
        ("empty token store", empty_token_login),
    ] {
        let fixture = Fixture::new();
        let adapter = fixture.adapter().with_login_runner(runner);
        let error = add_managed_account(&fixture.registry, &adapter, "work", "Work", None)
            .expect_err(label);
        for rendered in [error.to_string(), format!("{error:?}")] {
            assert!(!rendered.contains("FAKE-"), "{label}: {rendered}");
        }

        let accounts = adapter.list_accounts().expect("list after failed add");
        let work = accounts
            .iter()
            .find(|account| account.id == "work")
            .expect("pending row");
        assert!(
            work.is_incomplete && !work.is_selected_for_launch,
            "{label}"
        );
        assert!(
            select_launch_account(&fixture.registry, &adapter, "work").is_err(),
            "{label}: an incomplete account must not become selectable"
        );
    }
}

#[test]
fn pending_home_with_a_valid_token_revalidates_without_a_second_login() {
    let fixture = Fixture::new();
    let adapter = fixture.adapter();
    fixture.add(&adapter, "work");
    let token = fs::read(fixture.token("work")).expect("token");

    let mut pending = fixture.account("work");
    pending.state = StoredAccountState::Pending;
    pending.is_selected = false;
    let recovering = fixture.adapter().with_login_runner(forbidden_login);
    assert!(recovering
        .provision_stored_account(&pending)
        .expect("recovery revalidation")
        .is_none());
    assert_eq!(fs::read(fixture.token("work")).expect("token after"), token);

    // A complete or selected record is never re-provisioned.
    let mut complete = pending.clone();
    complete.state = StoredAccountState::Complete;
    assert!(recovering.provision_stored_account(&complete).is_err());
    let mut selected = pending;
    selected.is_selected = true;
    assert!(recovering.provision_stored_account(&selected).is_err());
}

#[test]
fn ambient_session_and_unsafe_ids_are_never_managed() {
    let fixture = Fixture::new();
    let adapter = fixture.adapter();
    fixture.add(&adapter, "work");
    let template = fixture.account("work");
    let ambient_before = tree_bytes(&fixture.ambient_dir());

    for bad_id in [AMBIENT_ID, "../etc", "a/b", ".", ""] {
        let mut account = template.clone();
        account.id = bad_id.to_string();
        assert!(
            launch_spec_for(&adapter, &account).is_err(),
            "launch accepted `{bad_id}`"
        );
        assert!(
            adapter.validate_stored_account_delete(&account).is_err(),
            "delete accepted `{bad_id}`"
        );
        let mut pending = account;
        pending.state = StoredAccountState::Pending;
        pending.is_selected = false;
        assert!(
            adapter.provision_stored_account(&pending).is_err(),
            "provision accepted `{bad_id}`"
        );
    }
    assert_eq!(tree_bytes(&fixture.ambient_dir()), ambient_before);
    assert!(!fixture
        .data_dir
        .join("accounts")
        .join(PROVIDER_ID)
        .join("etc")
        .exists());
}

#[test]
fn mismatched_metadata_is_refused() {
    let fixture = Fixture::new();
    let adapter = fixture.adapter();
    fixture.add(&adapter, "work");
    let template = fixture.account("work");

    let mut api_key = template.clone();
    api_key.auth_kind = AuthKind::ApiKey;
    api_key.material = StoredAccountMaterial::CredentialStore;
    assert!(launch_spec_for(&adapter, &api_key).is_err());
    assert!(adapter.managed_account_plan_for(AuthKind::ApiKey).is_none());

    let mut foreign = template;
    foreign.provider_id = "vibe-cli".to_string();
    assert!(launch_spec_for(&adapter, &foreign).is_err());
}

#[test]
fn quota_and_plan_are_empty_without_an_account_scope() {
    let fixture = Fixture::new();
    let adapter = fixture.adapter();
    assert!(adapter.quota().expect("provider quota").is_empty());
    assert_eq!(adapter.plan_label().expect("provider plan"), None);
}

#[cfg(unix)]
#[test]
fn launched_child_receives_the_managed_home_and_keeps_the_rest_of_the_environment() {
    let fixture = Fixture::new();
    let observation = fixture.root.join("launch-observation.txt");
    let script = fixture.root.join("agy-launch-fixture");
    write_script(
        &script,
        &format!(
            "#!/bin/sh\nprintf '%s\\n%s\\n%s\\n%s\\n' \"$HOME\" \"$AGY_CLI_FORCE_FILE_TOKEN_STORAGE\" \"${{PATH+path-kept}}\" \"$PWD\" > '{}'\n",
            observation.display()
        ),
    );
    let adapter = fixture.adapter().with_program(&script);
    fixture.add(&adapter, "work");
    select_launch_account(&fixture.registry, &adapter, "work").expect("select work");
    let selected = fixture
        .registry
        .selected(PROVIDER_ID)
        .expect("selection lookup")
        .expect("selected account");
    let home_before = std::env::var_os("HOME");

    let status = spawn_retrying(&adapter, &selected);
    assert!(status.success(), "launch fixture failed: {status}");
    assert_eq!(std::env::var_os("HOME"), home_before, "parent HOME mutated");

    let observed = fs::read_to_string(observation).expect("observation");
    let lines = observed.lines().collect::<Vec<_>>();
    assert_eq!(lines[0], fixture.home("work").to_string_lossy());
    assert_eq!(lines[1], "1");
    assert_eq!(lines[2], "path-kept", "PATH must not be removed");
    assert_eq!(
        Path::new(lines[3]).canonicalize().expect("child cwd"),
        fixture.workspace.canonicalize().expect("workspace")
    );
}

// ---------------------------------------------------------------------------
// Live quota (`agy usage --json`)
// ---------------------------------------------------------------------------

#[cfg(unix)]
fn write_script(path: &Path, body: &str) {
    fs::write(path, body).expect("write script");
    set_mode(path, 0o700);
}

/// A freshly written executable can briefly report "text file busy" while a
/// sibling test's fork still holds the write descriptor.
#[cfg(unix)]
fn spawn_retrying(
    adapter: &AntigravityCliAdapter,
    account: &StoredAccountMetadata,
) -> std::process::ExitStatus {
    for attempt in 0..10 {
        let spec = launch_spec_for(adapter, account).expect("launch spec");
        match spawn_launch(spec, account, None) {
            Ok(mut child) => return child.wait().expect("wait for launch fixture"),
            Err(error) if attempt < 9 && format!("{error}").contains("ExecutableFileBusy") => {
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(error) => panic!("spawn launch fixture: {error}"),
        }
    }
    unreachable!("retry loop always returns or panics")
}

#[cfg(unix)]
struct UsageFixture {
    fixture: Fixture,
    observation: PathBuf,
}

#[cfg(unix)]
impl UsageFixture {
    /// A fake `agy` whose `usage --json` prints `payload`, preceded by
    /// `extra` shell, and records what it was run with.
    fn new(payload: &str, extra: &str) -> Self {
        let fixture = Fixture::new();
        let observation = fixture.root.join("usage-observation.txt");
        let script = fixture.root.join("agy");
        write_script(
            &script,
            &format!(
                "#!/bin/sh\nprintf '%s|%s|%s|%s|%s' \"$HOME\" \"$NO_COLOR\" \"$TERM\" \"$AGY_CLI_FORCE_FILE_TOKEN_STORAGE\" \"$*\" > '{obs}'\n{extra}\ncat '{payload}'\n",
                obs = observation.display(),
                payload = fixture_path(payload).display(),
            ),
        );
        Self {
            fixture,
            observation,
        }
    }

    fn adapter(&self) -> AntigravityCliAdapter {
        self.fixture
            .adapter()
            .with_program(self.fixture.root.join("agy"))
    }

    fn observed(&self) -> Option<String> {
        fs::read_to_string(&self.observation).ok()
    }
}

#[cfg(unix)]
fn by_window<'a>(snapshots: &'a [QuotaSnapshot], model: &str, window: &str) -> &'a QuotaSnapshot {
    snapshots
        .iter()
        .find(|snapshot| {
            snapshot.model.as_deref() == Some(model)
                && snapshot.window_label.as_deref() == Some(window)
        })
        .unwrap_or_else(|| panic!("no snapshot for {model}/{window}: {snapshots:?}"))
}

#[cfg(unix)]
#[test]
fn usage_runs_in_each_accounts_home_and_maps_every_enabled_window() {
    let usage = UsageFixture::new("usage-multi-window.json", "");
    let adapter = usage.adapter();
    usage.fixture.add(&adapter, "personal");
    usage.fixture.add(&adapter, "work");

    for id in ["personal", "work"] {
        let account = usage.fixture.account(id);
        let (snapshots, plan) = adapter
            .quota_and_plan_for_account_with_deadline(&account, None)
            .expect("quota");
        assert_eq!(plan, None);
        let observed = usage.observed().expect("usage observation");
        assert_eq!(
            observed,
            format!("{}|1|dumb|1|usage --json", usage.fixture.home(id).display()),
            "agy usage must run with the account's own HOME"
        );

        // The disabled Claude/GPT five-hour bucket is skipped, not 0% used.
        assert_eq!(snapshots.len(), 3, "{snapshots:?}");
        let weekly = by_window(&snapshots, "Gemini Models", "weekly");
        assert!((weekly.utilization - 0.637).abs() < 1e-4);
        assert_eq!(weekly.resets_at.as_deref(), Some("2026-12-27T14:54:52Z"));
        let five_hour = by_window(&snapshots, "Gemini Models", "5h");
        assert!((five_hour.utilization - 0.0905).abs() < 1e-4);
        assert_eq!(five_hour.resets_at.as_deref(), Some("2026-12-27T18:00:00Z"));
        let exhausted = by_window(&snapshots, "Claude and GPT models", "weekly");
        assert_eq!(exhausted.utilization, 1.0);
        assert_eq!(exhausted.resets_at, None);
        for snapshot in &snapshots {
            assert_eq!(snapshot.account_id, id);
            assert_eq!(snapshot.source, QuotaSource::Api);
            assert_eq!(
                snapshot.account_incarnation.as_deref(),
                Some(account.account_incarnation.as_str())
            );
            assert!(!snapshot.captured_at.is_empty());
        }
        let again = adapter.quota_for_account(&account).expect("quota only");
        assert_eq!(
            without_capture_time(&again),
            without_capture_time(&snapshots)
        );
    }
}

#[cfg(unix)]
fn without_capture_time(snapshots: &[QuotaSnapshot]) -> Vec<QuotaSnapshot> {
    snapshots
        .iter()
        .cloned()
        .map(|snapshot| QuotaSnapshot {
            captured_at: String::new(),
            ..snapshot
        })
        .collect()
}

#[cfg(unix)]
#[test]
fn tabular_usage_output_is_parsed_when_json_is_unavailable() {
    let usage = UsageFixture::new("usage-table.txt", "");
    let adapter = usage.adapter();
    usage.fixture.add(&adapter, "work");
    let snapshots = adapter
        .quota_for_account(&usage.fixture.account("work"))
        .expect("quota");
    assert_eq!(snapshots.len(), 1, "{snapshots:?}");
    assert_eq!(snapshots[0].window_label.as_deref(), Some("weekly"));
    assert!((snapshots[0].utilization - 0.64).abs() < 1e-4);
}

/// Every probe failure is "no signal": an empty vector, never an error and
/// never an invented number.
#[cfg(unix)]
#[test]
fn every_probe_failure_fails_closed_without_fabricating_numbers() {
    // (label, payload fixture, extra shell run before printing the payload)
    let cases: [(&str, &str, &str); 5] = [
        (
            "non-zero exit",
            "usage-multi-window.json",
            "exec 1>&-; exit 1",
        ),
        ("malformed document", "usage-malformed.json", ""),
        ("non-success status", "usage-failed-status.json", ""),
        (
            "empty output",
            "usage-multi-window.json",
            "exec 1>&-; exit 0",
        ),
        (
            "oversize output",
            "usage-multi-window.json",
            "head -c 300000 /dev/zero | tr '\\0' ' '; exit 0",
        ),
    ];
    for (label, payload, extra) in cases {
        let usage = UsageFixture::new(payload, extra);
        let adapter = usage.adapter();
        usage.fixture.add(&adapter, "work");
        let account = usage.fixture.account("work");
        let (snapshots, plan) = adapter
            .quota_and_plan_for_account_with_deadline(&account, None)
            .unwrap_or_else(|error| panic!("{label}: probe failure became an error: {error}"));
        assert!(snapshots.is_empty(), "{label}: fabricated {snapshots:?}");
        assert_eq!(plan, None, "{label}");
        assert!(
            usage.observed().is_some(),
            "{label}: the fake agy never ran, so this case proved nothing"
        );
    }
}

#[cfg(unix)]
#[test]
fn a_hung_probe_is_bounded_by_the_timeout_and_the_caller_deadline() {
    let usage = UsageFixture::new("usage-multi-window.json", "exec sleep 30");
    let adapter = usage
        .adapter()
        .with_usage_timeout(Duration::from_millis(300));
    usage.fixture.add(&adapter, "work");
    let account = usage.fixture.account("work");

    let started = Instant::now();
    assert!(adapter
        .quota_for_account(&account)
        .expect("timeout is no signal")
        .is_empty());
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "probe was not bounded: {:?}",
        started.elapsed()
    );

    // A caller deadline that has already passed never starts the binary.
    let _ = fs::remove_file(&usage.observation);
    let (snapshots, plan) = usage
        .fixture
        .adapter()
        .with_program(usage.fixture.root.join("agy"))
        .quota_and_plan_for_account_with_deadline(&account, Some(Instant::now()))
        .expect("expired deadline");
    assert!(snapshots.is_empty() && plan.is_none());
    assert!(usage.observed().is_none(), "expired deadline still ran agy");
}

#[cfg(unix)]
#[test]
fn a_missing_binary_pending_account_or_unsafe_token_never_probes() {
    let usage = UsageFixture::new("usage-multi-window.json", "");
    let adapter = usage.adapter();
    usage.fixture.add(&adapter, "work");
    let account = usage.fixture.account("work");

    // Missing binary.
    let missing = usage
        .fixture
        .adapter()
        .with_program(usage.fixture.root.join("no-such-agy"));
    assert!(missing
        .quota_for_account(&account)
        .expect("missing")
        .is_empty());

    // Pending (not yet complete) account.
    let mut pending = account.clone();
    pending.state = StoredAccountState::Pending;
    pending.is_selected = false;
    assert!(adapter
        .quota_for_account(&pending)
        .expect("pending")
        .is_empty());

    // Group/world-readable token store.
    let token = usage.fixture.token("work");
    set_mode(&token, 0o644);
    assert!(adapter
        .quota_for_account(&account)
        .expect("loose")
        .is_empty());
    set_mode(&token, 0o600);

    // Missing token store.
    let kept = fs::read(&token).expect("token");
    fs::remove_file(&token).expect("remove token");
    assert!(adapter
        .quota_for_account(&account)
        .expect("no token")
        .is_empty());
    fs::write(&token, kept).expect("restore token");
    set_mode(&token, 0o600);

    assert!(
        usage.observed().is_none(),
        "agy usage ran although the account was not probe-safe"
    );
    // Sanity: the same fixture does produce a signal once everything is sound.
    assert!(!adapter
        .quota_for_account(&account)
        .expect("sound")
        .is_empty());
}

#[cfg(unix)]
#[test]
fn quota_for_a_foreign_or_mismatched_account_is_an_error_not_a_probe() {
    let usage = UsageFixture::new("usage-multi-window.json", "");
    let adapter = usage.adapter();
    usage.fixture.add(&adapter, "work");
    let mut foreign = usage.fixture.account("work");
    foreign.provider_id = "vibe-cli".to_string();
    assert!(adapter.quota_for_account(&foreign).is_err());
    let mut escape = usage.fixture.account("work");
    escape.id = "../etc".to_string();
    assert!(adapter.quota_for_account(&escape).is_err());
    assert!(usage.observed().is_none());
}

// ---------------------------------------------------------------------------
// Pure parser
// ---------------------------------------------------------------------------

const CAPTURED: &str = "2026-12-27T13:22:00Z";

#[test]
fn parser_handles_the_fixture_documents_and_rejects_bad_input() {
    let json = fs::read(fixture_path("usage-multi-window.json")).expect("fixture");
    let parsed = parse_antigravity_usage_snapshots("work", Some("inc"), &json, CAPTURED)
        .expect("multi-window document");
    assert_eq!(parsed.len(), 3);
    assert!(parsed
        .iter()
        .all(|snapshot| snapshot.captured_at == CAPTURED));

    let table = fs::read(fixture_path("usage-table.txt")).expect("fixture");
    assert_eq!(
        parse_antigravity_usage_snapshots("work", None, &table, CAPTURED)
            .expect("table")
            .len(),
        1
    );

    for name in ["usage-malformed.json", "usage-failed-status.json"] {
        let bytes = fs::read(fixture_path(name)).expect("fixture");
        assert!(
            parse_antigravity_usage_snapshots("work", None, &bytes, CAPTURED).is_none(),
            "{name}"
        );
    }
    assert!(parse_antigravity_usage_snapshots("work", None, b"", CAPTURED).is_none());
    assert!(
        parse_antigravity_usage_snapshots("work", None, &vec![b' '; 300_000], CAPTURED).is_none()
    );
}

#[test]
fn an_out_of_range_fraction_is_rejected_rather_than_clamped() {
    for fraction in ["-0.1", "1.0001", "\"NaN\"", "null"] {
        let document = format!(
            r#"{{"groups":[{{"name":"G","buckets":[{{"id":"a","window":"weekly","remaining_fraction":{fraction}}}]}}]}}"#
        );
        assert!(
            parse_antigravity_usage_snapshots("work", None, document.as_bytes(), CAPTURED)
                .is_none(),
            "{fraction}"
        );
    }
}

#[test]
fn an_invalid_reset_time_is_dropped_but_the_number_is_kept() {
    let document = br#"{"groups":[{"name":"G","buckets":[{"id":"a","window":"weekly","remaining_fraction":0.5,"reset_time":"FAKE-not-a-time"}]}]}"#;
    let parsed =
        parse_antigravity_usage_snapshots("work", None, document, CAPTURED).expect("document");
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].resets_at, None);
    assert!((parsed[0].utilization - 0.5).abs() < 1e-6);
}

// ---------------------------------------------------------------------------
// Secret hygiene
// ---------------------------------------------------------------------------

#[cfg(unix)]
#[test]
fn no_token_material_reaches_snapshots_accounts_debug_or_errors() {
    let usage = UsageFixture::new("usage-multi-window.json", "echo FAKE-agy-stderr-secret >&2");
    let adapter = usage.adapter();
    usage.fixture.add(&adapter, "work");
    let account = usage.fixture.account("work");

    let snapshots = adapter.quota_for_account(&account).expect("quota");
    assert!(!snapshots.is_empty());
    let mut rendered = vec![
        surfaces(&snapshots),
        format!("{adapter:?}"),
        surfaces(&adapter.list_accounts().expect("accounts")),
        format!("{account:?}"),
    ];

    let mut escaped = account.clone();
    escaped.id = "../etc".to_string();
    for error in [
        adapter.quota_for_account(&escaped).expect_err("escape"),
        launch_spec_for(&adapter, &escaped).err().expect("escape"),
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
fn observe_models_for_account_runs_in_isolated_home_and_supports_text_and_json() {
    use std::os::unix::fs::PermissionsExt;

    let fixture = Fixture::new();
    let script_path = fixture.root.join("fake-agy-models");
    let env_log = fixture.root.join("models-env.log");
    let script = format!(
        "#!/bin/sh\nprintf '%s|%s|%s|%s|%s|%s' \"$HOME\" \"$NO_COLOR\" \"$TERM\" \"$SSH_CONNECTION\" \"$AGY_CLI_FORCE_FILE_TOKEN_STORAGE\" \"$*\" > '{}'\nif [ \"$1\" = \"models\" ]; then\n  printf 'Available models:\\n  * gemini-4-neon-high  (Frontier)\\n  - gemini-4-carbon-medium  (Balanced)\\n'\n  exit 0\nfi\ncat '{}'\n",
        env_log.display(),
        fixture_path("usage-multi-window.json").display()
    );
    fs::write(&script_path, script).expect("write fake agy");
    fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755)).expect("chmod fake agy");

    let adapter = fixture.adapter().with_program(&script_path);
    fixture.add(&adapter, "work");
    let account = fixture.account("work");

    let observed_models = adapter
        .observe_models_for_account(&account)
        .expect("observe models");
    assert_eq!(observed_models.outcome, ObservationOutcome::Observed);
    let content = observed_models.content.expect("models content");
    assert_eq!(content.models.len(), 2);
    assert_eq!(content.models[0].model_id, "gemini-4-carbon-medium");
    assert_eq!(
        content.models[0].supported_efforts.as_deref(),
        Some(&["medium".to_string()][..])
    );
    assert_eq!(content.models[1].model_id, "gemini-4-neon-high");
    assert_eq!(
        content.models[1].supported_efforts.as_deref(),
        Some(&["high".to_string()][..])
    );
    assert!(content
        .models
        .iter()
        .all(|m| m.access == ModelAccessOutcome::UnknownAccess));
    assert_eq!(
        content.provenance.as_ref().map(|p| p.source_kind),
        Some(ModelCatalogSourceKind::AuthenticatedCatalog)
    );
    assert_eq!(
        fs::read_to_string(&env_log).expect("env log"),
        format!("{}|1|dumb|1|1|models", fixture.home("work").display())
    );

    // Combined CAM observation collects both Models and Quota for the exact account.
    let registry = StoredAccountRegistry::new(stored_accounts_path(&fixture.data_dir));
    let combined = observe_account_with_deadline(
        &registry,
        &adapter,
        &account.id,
        &account.account_incarnation,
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

    // JSON `agy models` output with explicit thinking_levels is parsed cleanly.
    let json_obs = parse_antigravity_models_observation(
        br#"{"models":[{"id":"gemini-4-neon-high","thinking_levels":["low","high","xhigh"]}]}"#,
        CAPTURED,
    )
    .expect("json models");
    assert_eq!(
        json_obs.models[0].supported_efforts.as_deref(),
        Some(&["low".to_string(), "high".to_string(), "xhigh".to_string()][..])
    );
    assert!(parse_antigravity_models_observation(b"", CAPTURED).is_none());
    assert!(parse_antigravity_models_observation(b"Not authenticated", CAPTURED).is_none());
}

#[test]
fn parsers_handle_carriage_return_spinner_prefixes() {
    let spinner_models = "\r⠋ Fetching available models...\r⠙ Fetching available models...\rgemini-4-neon-high  Gemini Neon (High)\r\ngemini-4-neon-medium  Gemini Neon (Medium)\r\r\n";
    let observed = parse_antigravity_models_observation(spinner_models.as_bytes(), CAPTURED)
        .expect("spinner-prefixed models");
    let model_ids: Vec<&str> = observed
        .models
        .iter()
        .map(|model| model.model_id.as_str())
        .collect();
    assert_eq!(
        model_ids,
        vec!["gemini-4-neon-high", "gemini-4-neon-medium"]
    );
    assert_eq!(
        observed.models[0].supported_efforts.as_deref(),
        Some(&["high".to_string()][..])
    );

    let trailing_cr_model = "gemini-4-neon-high  Gemini Neon (High)\r";
    let trailing_observed =
        parse_antigravity_models_observation(trailing_cr_model.as_bytes(), CAPTURED)
            .expect("trailing CR model line");
    assert_eq!(trailing_observed.models.len(), 1);
    assert_eq!(trailing_observed.models[0].model_id, "gemini-4-neon-high");

    let spinner_json_models = "\r⠋ Fetching available models...\r{\"models\":[{\"id\":\"gemini-4-neon-high\",\"thinking_levels\":[\"low\",\"high\"]}]}\r";
    let json_models =
        parse_antigravity_models_observation(spinner_json_models.as_bytes(), CAPTURED)
            .expect("spinner-prefixed JSON models");
    assert_eq!(json_models.models.len(), 1);
    assert_eq!(json_models.models[0].model_id, "gemini-4-neon-high");
    assert_eq!(
        json_models.models[0].supported_efforts.as_deref(),
        Some(&["low".to_string(), "high".to_string()][..])
    );

    let spinner_usage = "\r⠋ Fetching usage...\r⠙ Fetching usage...\rGemini Models\tWeekly Limit Remaining\t36%\t2026-12-27T14:54:52Z\r";
    let snapshots =
        parse_antigravity_usage_snapshots("work", None, spinner_usage.as_bytes(), CAPTURED)
            .expect("spinner-prefixed usage");
    assert_eq!(snapshots.len(), 1);
    assert_eq!(snapshots[0].window_label.as_deref(), Some("weekly"));
    assert!((snapshots[0].utilization - 0.64).abs() < 1e-4);

    let spinner_json_usage = "\r⠋ Fetching usage...\r{\"status\":\"SUCCESS\",\"command\":{\"data\":{\"groups\":[{\"name\":\"Gemini Models\",\"buckets\":[{\"id\":\"gemini-weekly\",\"name\":\"Weekly Limit Remaining\",\"window\":\"weekly\",\"remaining_fraction\":0.36,\"reset_time\":\"2026-12-27T14:54:52Z\"}]}]}}}\r";
    let json_snapshots =
        parse_antigravity_usage_snapshots("work", None, spinner_json_usage.as_bytes(), CAPTURED)
            .expect("spinner-prefixed JSON usage");
    assert_eq!(json_snapshots.len(), 1);
    assert_eq!(json_snapshots[0].window_label.as_deref(), Some("weekly"));
    assert!((json_snapshots[0].utilization - 0.64).abs() < 1e-4);
}
