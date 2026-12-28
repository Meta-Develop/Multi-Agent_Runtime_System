//! Integration coverage for Claude Code OAuth add, list, switch, and delete.
//!
//! These tests compile the library without `cfg(test)`, so they drive only the
//! public adapter hooks (`with_home`, `with_data_dir`, `with_login_runner`,
//! `with_tool_running`). Fault injection stays in the unit suite.

use std::fs;
use std::path::Path;

use coding_agent_manager_lib::backup::BackupStore;
use coding_agent_manager_lib::error::Error;
use coding_agent_manager_lib::model::{
    AuthKind, ProviderCapability, QuotaSource, StoredAccountMaterial, StoredAccountMetadata,
    StoredAccountState,
};
use coding_agent_manager_lib::providers::claude_code::{
    parse_claude_oauth_usage_snapshots, ClaudeCodeAdapter,
};
use coding_agent_manager_lib::providers::{managed_account_dir, ProviderAdapter};

const FIXTURE_ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/claude-code");
const FAKE_PREFIX: &str = "FAKE-";
const ACCOUNT: &str = "acct-work";

fn copy_tree(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap_or_else(|error| {
        panic!("create {}: {error}", dst.display());
    });
    for entry in fs::read_dir(src).unwrap_or_else(|error| {
        panic!("read_dir {}: {error}", src.display());
    }) {
        let entry = entry.expect("dirent");
        let to = dst.join(entry.file_name());
        if entry.file_type().expect("file type").is_dir() {
            copy_tree(&entry.path(), &to);
        } else {
            fs::copy(entry.path(), &to).unwrap_or_else(|error| {
                panic!(
                    "copy {} -> {}: {error}",
                    entry.path().display(),
                    to.display()
                );
            });
        }
    }
}

fn staged(name: &str) -> tempfile::TempDir {
    let src = Path::new(FIXTURE_ROOT).join(name);
    let temp = tempfile::tempdir().expect("tempdir");
    copy_tree(&src, temp.path());
    temp
}

fn login_writes_managed_oauth(dir: &Path) -> std::io::Result<i32> {
    copy_tree(&Path::new(FIXTURE_ROOT).join("managed-oauth"), dir);
    Ok(0)
}

fn login_must_not_run(_dir: &Path) -> std::io::Result<i32> {
    panic!("claude auth login must not run");
}

fn assert_no_fake(where_: &str, text: &str) {
    assert!(
        !text.contains(FAKE_PREFIX),
        "{where_} leaked fixture secret material: {text}"
    );
}

fn read_object(path: &Path) -> serde_json::Map<String, serde_json::Value> {
    serde_json::from_str(&fs::read_to_string(path).expect("read")).expect("json object")
}

fn adapter(home: &Path, data: &Path) -> ClaudeCodeAdapter {
    ClaudeCodeAdapter::with_home(home)
        .with_data_dir(data)
        .with_tool_running(false)
        .with_login_runner(login_must_not_run)
}

#[test]
fn add_list_switch_delete_round_trip() {
    let live = staged("switch-live");
    let data = tempfile::tempdir().expect("data");
    let before_identity = read_object(&live.path().join(".claude.json"));
    let before_settings = fs::read(live.path().join(".claude/settings.json")).expect("settings");
    let before_session = fs::read(live.path().join(".claude/projects/keep.json")).expect("session");

    adapter(live.path(), data.path())
        .with_login_runner(login_writes_managed_oauth)
        .add_account(ACCOUNT)
        .expect("add");

    let listed = adapter(live.path(), data.path())
        .list_accounts()
        .expect("list after add");
    let stored = listed
        .iter()
        .find(|account| account.id == ACCOUNT)
        .expect("stored");
    assert!(stored.is_stored);
    assert!(!stored.is_active);
    assert_eq!(stored.auth_kind, AuthKind::OAuth);
    assert_eq!(stored.masked_identity.as_deref(), Some("****0002"));
    assert!(listed
        .iter()
        .any(|account| account.id == "claude-code-on-disk"));
    let json = serde_json::to_string(&listed).expect("json");
    assert!(!json.contains('@'), "email leaked: {json}");
    assert_no_fake("list after add", &json);

    adapter(live.path(), data.path())
        .activate_account(ACCOUNT)
        .expect("switch");

    let after_identity = read_object(&live.path().join(".claude.json"));
    let after_credentials = read_object(&live.path().join(".claude/.credentials.json"));
    let stored_oauth = read_object(
        &data
            .path()
            .join("accounts/claude-code")
            .join(ACCOUNT)
            .join(".credentials.json"),
    );
    let stored_identity = read_object(
        &data
            .path()
            .join("accounts/claude-code")
            .join(ACCOUNT)
            .join(".claude.json"),
    );
    assert_eq!(
        after_credentials.get("claudeAiOauth"),
        stored_oauth.get("claudeAiOauth")
    );
    assert_eq!(
        after_identity.get("oauthAccount"),
        stored_identity.get("oauthAccount")
    );
    for key in [
        "userID",
        "machineID",
        "mcpServers",
        "projects",
        "cachedUsageUtilization",
        "futureIdentityKey",
    ] {
        assert_eq!(before_identity.get(key), after_identity.get(key), "{key}");
    }
    assert_eq!(
        fs::read(live.path().join(".claude/settings.json")).expect("settings after"),
        before_settings
    );
    assert_eq!(
        fs::read(live.path().join(".claude/projects/keep.json")).expect("session after"),
        before_session
    );

    let after_switch = adapter(live.path(), data.path())
        .list_accounts()
        .expect("list after switch");
    let active = after_switch
        .iter()
        .find(|account| account.id == ACCOUNT)
        .expect("active stored");
    assert!(active.is_active);
    assert!(after_switch
        .iter()
        .all(|account| account.id != "claude-code-on-disk"));

    adapter(live.path(), data.path())
        .delete_account(ACCOUNT)
        .expect("delete");
    assert!(fs::symlink_metadata(data.path().join("accounts/claude-code").join(ACCOUNT)).is_err());
    let after_delete = adapter(live.path(), data.path())
        .list_accounts()
        .expect("list after delete");
    assert!(after_delete.iter().all(|account| account.id != ACCOUNT));
    assert!(after_identity.get("oauthAccount").is_some());
}

#[test]
fn descriptor_advertises_oauth_add_switch_and_delete() {
    let home = tempfile::tempdir().expect("home");
    let descriptor = ClaudeCodeAdapter::with_home(home.path()).descriptor();
    assert_eq!(
        descriptor.capabilities,
        vec![
            ProviderCapability::AddAccount,
            ProviderCapability::SwitchAccount,
            ProviderCapability::DeleteAccount,
            ProviderCapability::LaunchTool,
        ]
    );
    assert_eq!(
        descriptor.auth_kinds,
        vec![AuthKind::OAuth, AuthKind::ApiKey]
    );
}

#[test]
fn list_accounts_restores_a_journaled_pair() {
    let live = staged("switch-live");
    let data = tempfile::tempdir().expect("data");
    let credentials = live.path().join(".claude/.credentials.json");
    let identity = live.path().join(".claude.json");
    let before_credentials = fs::read(&credentials).expect("credentials");
    let before_identity = fs::read(&identity).expect("identity");

    let store = BackupStore::new(data.path().join("backups"));
    let backup = store
        .snapshot(
            "claude-code",
            &[
                credentials.clone(),
                identity.clone(),
                live.path().join(".claude/settings.json"),
            ],
        )
        .expect("snapshot");
    fs::write(
        &credentials,
        r#"{"claudeAiOauth":{"accessToken":"FAKE-partial"}}"#,
    )
    .expect("partial credentials");
    fs::write(&identity, r#"{"oauthAccount":{},"userID":"FAKE-partial"}"#)
        .expect("partial identity");

    let journal = data.path().join("claude-code/switch.journal");
    fs::create_dir_all(journal.parent().expect("journal parent")).expect("journal dir");
    fs::write(
        &journal,
        format!(
            "{{\"schema_version\":1,\"backup_id\":\"{}\"}}\n",
            backup.as_str()
        ),
    )
    .expect("journal");

    let accounts = adapter(live.path(), data.path())
        .list_accounts()
        .expect("recover");
    assert_eq!(
        fs::read(&credentials).expect("restored credentials"),
        before_credentials
    );
    assert_eq!(
        fs::read(&identity).expect("restored identity"),
        before_identity
    );
    assert!(fs::symlink_metadata(&journal).is_err());
    assert!(accounts.iter().any(|account| account.is_active));
    assert_no_fake(
        "integration recover list",
        &serde_json::to_string(&accounts).expect("json"),
    );
}

#[test]
fn activate_account_refuses_an_unsafe_id() {
    let live = staged("switch-live");
    let data = tempfile::tempdir().expect("data");
    let error = adapter(live.path(), data.path())
        .activate_account("../etc")
        .expect_err("unsafe");
    assert!(
        matches!(error, Error::UnknownAccount(ref id) if id == "../etc"),
        "{error:?}"
    );
}

// ---- live /api/oauth/usage probe (hermetic: stub runner, no network) -------

const FAR_FUTURE_MS: i64 = 4_102_444_800_000;
const USAGE_FILE: &str = "usage-fixture.json";

/// Stub transport: returns the usage body staged beside the credentials the
/// adapter validated, so each account can only ever see its own home.
fn staged_usage_runner(dir: &Path) -> std::io::Result<Vec<u8>> {
    fs::read(dir.join(USAGE_FILE))
}

fn write_login(dir: &Path, token: &str, expires_at: i64, usage: &str) {
    fs::create_dir_all(dir).expect("login dir");
    fs::write(
        dir.join(".credentials.json"),
        format!(
            r#"{{"claudeAiOauth":{{"accessToken":"{token}","refreshToken":"FAKE-refresh","expiresAt":{expires_at}}}}}"#
        ),
    )
    .expect("credentials");
    fs::write(dir.join(USAGE_FILE), usage).expect("usage");
}

fn managed_login(data: &Path, id: &str, token: &str, expires_at: i64, usage: &str) {
    let dir = managed_account_dir(data, "claude-code", id);
    write_login(&dir, token, expires_at, usage);
    fs::write(
        dir.join(".claude.json"),
        r#"{"oauthAccount":{"billingType":"max"}}"#,
    )
    .expect("identity");
}

fn oauth_account(id: &str) -> StoredAccountMetadata {
    StoredAccountMetadata {
        id: id.to_string(),
        provider_id: "claude-code".to_string(),
        label: id.to_string(),
        auth_kind: AuthKind::OAuth,
        state: StoredAccountState::Complete,
        material: StoredAccountMaterial::VendorHome,
        is_selected: false,
        account_incarnation: format!("incarnation-{id}"),
    }
}

#[test]
fn usage_parser_is_public_and_maps_windows_and_extra_usage() {
    let now = time::OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("now");
    let body = br#"{
        "five_hour":{"utilization":25,"resets_at":"2027-01-01T05:00:00Z"},
        "seven_day":{"utilization":250,"resets_at":"2027-01-07T00:00:00Z"},
        "seven_day_opus":{"utilization":50},
        "extra_usage":{"is_enabled":true}
    }"#;
    let (snapshots, extra) = parse_claude_oauth_usage_snapshots("acct", body, now).expect("parse");
    assert!(extra);
    assert_eq!(snapshots.len(), 3);
    assert!(snapshots.iter().all(|s| s.source == QuotaSource::Api));
    assert_eq!(snapshots[0].window_label.as_deref(), Some("5h"));
    assert!((snapshots[0].utilization - 0.25).abs() < 1e-6);
    assert!(
        (snapshots[1].utilization - 1.0).abs() < f32::EPSILON,
        "clamped"
    );
    assert_eq!(snapshots[2].model.as_deref(), Some("opus"));
    for bad in [
        &b""[..],
        b"{}",
        b"[]",
        br#"{"five_hour":{"utilization":-3}}"#,
        br#"{"five_hour":{"utilization":3,"resets_at":"FAKE-soon"}}"#,
    ] {
        let error = parse_claude_oauth_usage_snapshots("acct", bad, now).expect_err("closed");
        assert_no_fake("usage parse error", &error);
    }
}

#[test]
fn two_managed_accounts_report_independent_usage_without_ambient_reads() {
    let home = tempfile::tempdir().expect("home");
    let data = tempfile::tempdir().expect("data");
    // The ambient login carries a loud signal that must never be attributed.
    write_login(
        &home.path().join(".claude"),
        "FAKE-ambient-token",
        FAR_FUTURE_MS,
        r#"{"five_hour":{"utilization":99}}"#,
    );
    managed_login(
        data.path(),
        "acct-one",
        "FAKE-token-one",
        FAR_FUTURE_MS,
        r#"{"five_hour":{"utilization":10},"extra_usage":{"is_enabled":true}}"#,
    );
    managed_login(
        data.path(),
        "acct-two",
        "FAKE-token-two",
        FAR_FUTURE_MS,
        r#"{"five_hour":{"utilization":60},"seven_day":{"utilization":30}}"#,
    );
    let adapter = ClaudeCodeAdapter::with_home(home.path())
        .with_data_dir(data.path())
        .with_quota_runner(staged_usage_runner);

    let (one, plan_one) = adapter
        .quota_and_plan_for_account_with_deadline(&oauth_account("acct-one"), None)
        .expect("one");
    let (two, plan_two) = adapter
        .quota_and_plan_for_account_with_deadline(&oauth_account("acct-two"), None)
        .expect("two");
    assert_eq!(one.len(), 1);
    assert_eq!(two.len(), 2);
    assert!(one.iter().all(|s| s.account_id == "acct-one"));
    assert!(two.iter().all(|s| s.account_id == "acct-two"));
    assert!((one[0].utilization - 0.10).abs() < 1e-6);
    assert!((two[0].utilization - 0.60).abs() < 1e-6);
    assert_eq!(plan_one.as_deref(), Some("max (extra usage)"));
    assert_eq!(plan_two.as_deref(), Some("max"));
    assert_eq!(
        adapter
            .quota_for_account(&oauth_account("acct-two"))
            .expect("two only")
            .len(),
        2
    );
    assert!(one.iter().chain(&two).all(|s| s.utilization < 0.9));
    assert_no_fake(
        "usage output",
        &format!("{one:?} {two:?} {plan_one:?} {plan_two:?} {adapter:?}"),
    );
}

#[test]
fn expired_or_missing_credentials_return_empty_without_invoking_transport() {
    fn must_not_run(_: &Path) -> std::io::Result<Vec<u8>> {
        panic!("transport must not run without a live, unexpired token");
    }
    let home = tempfile::tempdir().expect("home");
    let data = tempfile::tempdir().expect("data");
    managed_login(data.path(), "acct-old", "FAKE-token", 1_000, "{}");
    fs::create_dir_all(managed_account_dir(data.path(), "claude-code", "acct-bare"))
        .expect("bare home");
    let adapter = ClaudeCodeAdapter::with_home(home.path())
        .with_data_dir(data.path())
        .with_quota_runner(must_not_run);
    for id in ["acct-old", "acct-bare", "acct-nonexistent"] {
        let (snapshots, plan) = adapter
            .quota_and_plan_for_account_with_deadline(&oauth_account(id), None)
            .expect(id);
        assert!(snapshots.is_empty(), "{id}");
        assert!(plan.is_none(), "{id}");
        assert!(adapter
            .quota_for_account(&oauth_account(id))
            .expect(id)
            .is_empty());
    }
    // Ambient quota with no login at all is empty too.
    assert!(adapter.quota().expect("ambient").is_empty());
}

#[test]
fn injected_home_without_runner_never_reaches_the_network() {
    let home = tempfile::tempdir().expect("home");
    let data = tempfile::tempdir().expect("data");
    write_login(
        &home.path().join(".claude"),
        "FAKE-ambient",
        FAR_FUTURE_MS,
        "{}",
    );
    managed_login(data.path(), "acct-one", "FAKE-token", FAR_FUTURE_MS, "{}");
    let adapter = ClaudeCodeAdapter::with_home(home.path()).with_data_dir(data.path());
    assert!(adapter.quota().expect("ambient").is_empty());
    assert!(adapter
        .quota_for_account(&oauth_account("acct-one"))
        .expect("managed")
        .is_empty());
}

#[test]
fn failing_or_hostile_transport_fails_closed_without_secret_leaks() {
    fn failing(_: &Path) -> std::io::Result<Vec<u8>> {
        Err(std::io::Error::other("FAKE-token-leak"))
    }
    fn hostile(_: &Path) -> std::io::Result<Vec<u8>> {
        Ok(br#"{"five_hour":{"utilization":"FAKE-token-leak"}}"#.to_vec())
    }
    let home = tempfile::tempdir().expect("home");
    let data = tempfile::tempdir().expect("data");
    managed_login(
        data.path(),
        "acct-one",
        "FAKE-token-leak",
        FAR_FUTURE_MS,
        "{}",
    );
    for runner in [failing as fn(&Path) -> std::io::Result<Vec<u8>>, hostile] {
        let adapter = ClaudeCodeAdapter::with_home(home.path())
            .with_data_dir(data.path())
            .with_quota_runner(runner);
        let outcome = adapter
            .quota_and_plan_for_account_with_deadline(&oauth_account("acct-one"), None)
            .expect("closed");
        assert!(outcome.0.is_empty() && outcome.1.is_none());
        assert_no_fake("debug", &format!("{adapter:?} {outcome:?}"));
    }
}
