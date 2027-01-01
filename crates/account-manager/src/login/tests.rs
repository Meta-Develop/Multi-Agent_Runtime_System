use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier, Mutex, MutexGuard};
use std::thread;
use std::time::Duration;

use tokio::runtime::Runtime;

use crate::login::{LoginAccountBinding, LoginService, LoginStartRequest, LoginState};
use crate::model::{AuthKind, StoredAccountState};
use crate::paths;
use crate::providers::{
    claude_code::ClaudeCodeAdapter, codex_cli::CodexCliAdapter, gemini_cli::GeminiCliAdapter,
    grok_cli::GrokCliAdapter, StoredAccountRegistry,
};

use super::LoginStatus;
#[cfg(unix)]
use super::{run_vendor_oauth_handoff, LoginUrlHandoff};
use super::{
    vendor_authorization_url, ActiveLoginAuthorization, LoginAuthorization, LoginBrowserMode,
    OAuthLoginRunError,
};

const PROVIDER_ID: &str = "gemini-cli";
const CODEX_PROVIDER_ID: &str = "codex-cli";
const CODEX_AUTH_FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/codex-cli/managed-oauth/auth.json"
);
const CLAUDE_PROVIDER_ID: &str = "claude-code";
const CLAUDE_OAUTH_FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/claude-code/managed-oauth"
);
const GROK_PROVIDER_ID: &str = "grok-cli";
const GROK_AUTH_FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/grok/valid-auth.json"
);

fn oauth_adapter(
    completer: fn(&Path) -> crate::error::Result<()>,
) -> (tempfile::TempDir, GeminiCliAdapter, StoredAccountRegistry) {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    let data = dir.path().join("data");
    let cwd = dir.path().join("workspace");
    std::fs::create_dir_all(home.join(".gemini")).expect("home settings dir");
    std::fs::create_dir_all(cwd.join(".gemini")).expect("workspace settings dir");
    std::fs::write(
        home.join(".gemini/settings.json"),
        r#"{"security":{"auth":{"selectedType":"gemini-api-key"}}}"#,
    )
    .expect("settings");
    let adapter = GeminiCliAdapter::with_test_context(
        home,
        data.clone(),
        cwd,
        dir.path().join("system/settings.json"),
        dir.path().join("system/system-defaults.json"),
        None,
    )
    .with_oauth_completer(completer);
    let registry = StoredAccountRegistry::new(paths::stored_accounts_path(&data));
    (dir, adapter, registry)
}

fn cancel_driver_adapter() -> (tempfile::TempDir, GeminiCliAdapter, StoredAccountRegistry) {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    let data = dir.path().join("data");
    let cwd = dir.path().join("workspace");
    std::fs::create_dir_all(home.join(".gemini")).expect("home settings dir");
    std::fs::create_dir_all(cwd.join(".gemini")).expect("workspace settings dir");
    std::fs::write(
        home.join(".gemini/settings.json"),
        r#"{"security":{"auth":{"selectedType":"gemini-api-key"}}}"#,
    )
    .expect("settings");
    let adapter = GeminiCliAdapter::with_test_context(
        home,
        data.clone(),
        cwd,
        dir.path().join("system/settings.json"),
        dir.path().join("system/system-defaults.json"),
        None,
    )
    .with_test_oauth_watch_cancel_driver();
    let registry = StoredAccountRegistry::new(paths::stored_accounts_path(&data));
    (dir, adapter, registry)
}

fn service(registry: &StoredAccountRegistry) -> (Runtime, LoginService) {
    let runtime = Runtime::new().expect("runtime");
    let service = LoginService::new(
        StoredAccountRegistry::new(registry.metadata_path().to_path_buf()),
        runtime.handle().clone(),
    );
    (runtime, service)
}

fn service_with_retain(
    registry: &StoredAccountRegistry,
    retain: Duration,
) -> (Runtime, LoginService) {
    let runtime = Runtime::new().expect("runtime");
    let service = LoginService::with_operation_retain(
        StoredAccountRegistry::new(registry.metadata_path().to_path_buf()),
        runtime.handle().clone(),
        retain,
    );
    (runtime, service)
}

fn start_request(account_id: &str, key: &str) -> LoginStartRequest {
    LoginStartRequest {
        provider_id: PROVIDER_ID.to_string(),
        account_id: account_id.to_string(),
        label: account_id.to_string(),
        auth_kind: AuthKind::OAuth,
        idempotency_key: key.to_string(),
        device_auth: false,
        reauthenticate: false,
    }
}

fn codex_oauth_adapter(
    runner: fn(&Path) -> std::io::Result<i32>,
) -> (tempfile::TempDir, CodexCliAdapter, StoredAccountRegistry) {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    let data = dir.path().join("data");
    std::fs::create_dir_all(home.join(".codex")).expect("home settings dir");
    let adapter = CodexCliAdapter::with_home(&home)
        .with_data_dir(&data)
        .with_login_runner(runner);
    let registry = StoredAccountRegistry::new(paths::stored_accounts_path(&data));
    (dir, adapter, registry)
}

fn codex_cancel_driver_adapter() -> (tempfile::TempDir, CodexCliAdapter, StoredAccountRegistry) {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    let data = dir.path().join("data");
    std::fs::create_dir_all(home.join(".codex")).expect("home settings dir");
    let adapter = CodexCliAdapter::with_home(&home)
        .with_data_dir(&data)
        .with_test_oauth_watch_cancel_driver();
    let registry = StoredAccountRegistry::new(paths::stored_accounts_path(&data));
    (dir, adapter, registry)
}

fn codex_start_request(account_id: &str, key: &str) -> LoginStartRequest {
    LoginStartRequest {
        provider_id: CODEX_PROVIDER_ID.to_string(),
        account_id: account_id.to_string(),
        label: account_id.to_string(),
        auth_kind: AuthKind::OAuth,
        idempotency_key: key.to_string(),
        device_auth: false,
        reauthenticate: false,
    }
}

fn write_codex_auth_fixture(home: &Path) -> std::io::Result<i32> {
    std::fs::copy(CODEX_AUTH_FIXTURE, home.join("auth.json"))?;
    Ok(0)
}

fn claude_oauth_adapter(
    runner: fn(&Path) -> std::io::Result<i32>,
) -> (tempfile::TempDir, ClaudeCodeAdapter, StoredAccountRegistry) {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    let data = dir.path().join("data");
    std::fs::create_dir_all(home.join(".claude")).expect("home config dir");
    let adapter = ClaudeCodeAdapter::with_home(&home)
        .with_data_dir(&data)
        .with_login_runner(runner);
    let registry = StoredAccountRegistry::new(paths::stored_accounts_path(&data));
    (dir, adapter, registry)
}

fn claude_start_request(account_id: &str, key: &str) -> LoginStartRequest {
    LoginStartRequest {
        provider_id: CLAUDE_PROVIDER_ID.to_string(),
        account_id: account_id.to_string(),
        label: account_id.to_string(),
        auth_kind: AuthKind::OAuth,
        idempotency_key: key.to_string(),
        device_auth: false,
        reauthenticate: false,
    }
}

fn write_claude_oauth_fixture(home: &Path) -> std::io::Result<i32> {
    let src = Path::new(CLAUDE_OAUTH_FIXTURE);
    std::fs::copy(
        src.join(".credentials.json"),
        home.join(".credentials.json"),
    )?;
    std::fs::copy(src.join(".claude.json"), home.join(".claude.json"))?;
    Ok(0)
}

fn grok_oauth_adapter(
    runner: fn(&Path) -> std::io::Result<i32>,
) -> (tempfile::TempDir, GrokCliAdapter, StoredAccountRegistry) {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    let data = dir.path().join("data");
    std::fs::create_dir_all(home.join(".grok")).expect("home settings dir");
    let adapter = GrokCliAdapter::with_home(&home)
        .with_data_dir(&data)
        .with_login_runner(runner);
    let registry = StoredAccountRegistry::new(paths::stored_accounts_path(&data));
    (dir, adapter, registry)
}

fn grok_cancel_driver_adapter() -> (tempfile::TempDir, GrokCliAdapter, StoredAccountRegistry) {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    let data = dir.path().join("data");
    std::fs::create_dir_all(home.join(".grok")).expect("home settings dir");
    let adapter = GrokCliAdapter::with_home(&home)
        .with_data_dir(&data)
        .with_test_oauth_watch_cancel_driver();
    let registry = StoredAccountRegistry::new(paths::stored_accounts_path(&data));
    (dir, adapter, registry)
}

fn grok_start_request(account_id: &str, key: &str) -> LoginStartRequest {
    LoginStartRequest {
        provider_id: GROK_PROVIDER_ID.to_string(),
        account_id: account_id.to_string(),
        label: account_id.to_string(),
        auth_kind: AuthKind::OAuth,
        idempotency_key: key.to_string(),
        device_auth: false,
        reauthenticate: false,
    }
}

fn write_grok_auth_fixture(home: &Path) -> std::io::Result<i32> {
    std::fs::copy(GROK_AUTH_FIXTURE, home.join("auth.json"))?;
    Ok(0)
}

fn wait_for_state(
    runtime: &Runtime,
    service: &LoginService,
    status: &LoginStatus,
    target: LoginState,
) {
    for _ in 0..200 {
        let current = service
            .status(&status.handle, &status.binding)
            .expect("status");
        if current.state == target {
            return;
        }
        assert!(
            !matches!(
                current.state,
                LoginState::Ready
                    | LoginState::Failed
                    | LoginState::Cancelled
                    | LoginState::Unknown
            ),
            "expected {target:?}, observed {:?}: {:?}",
            current.state,
            current.failure_reason
        );
        runtime.block_on(async { tokio::time::sleep(Duration::from_millis(10)).await });
    }
    let current = service
        .status(&status.handle, &status.binding)
        .expect("status");
    panic!(
        "timed out waiting for {target:?}, observed {:?}: {:?}",
        current.state, current.failure_reason
    );
}

fn write_oauth_files(home: &Path) -> crate::error::Result<()> {
    crate::providers::gemini_oauth::write_fake_oauth_home(home, None)
}

fn fail_oauth(_home: &Path) -> crate::error::Result<()> {
    Err(crate::error::Error::ConfigWrite {
        provider: PROVIDER_ID.to_string(),
        reason: "injected FAKE-token at /tmp/secret/oauth failed".to_string(),
    })
}

fn panic_if_oauth_runs(_home: &Path) -> crate::error::Result<()> {
    panic!("interactive OAuth must not run for a recovered home marker")
}

static GATED_COMPLETER_READY: AtomicBool = AtomicBool::new(false);
static GATED_COMPLETER_RELEASE: AtomicBool = AtomicBool::new(false);
static RACE_COMPLETER_STARTED: AtomicBool = AtomicBool::new(false);
static RACE_COMPLETER_RELEASE: AtomicBool = AtomicBool::new(false);

static COMPLETER_SYNC_GLOBALS: Mutex<()> = Mutex::new(());

struct CompleterSyncGuard {
    _lock: MutexGuard<'static, ()>,
}

impl CompleterSyncGuard {
    fn acquire() -> Self {
        let lock = COMPLETER_SYNC_GLOBALS.lock().expect("completer sync");
        GATED_COMPLETER_READY.store(false, Ordering::SeqCst);
        GATED_COMPLETER_RELEASE.store(false, Ordering::SeqCst);
        RACE_COMPLETER_STARTED.store(false, Ordering::SeqCst);
        RACE_COMPLETER_RELEASE.store(false, Ordering::SeqCst);
        Self { _lock: lock }
    }
}

impl Drop for CompleterSyncGuard {
    fn drop(&mut self) {
        GATED_COMPLETER_RELEASE.store(true, Ordering::SeqCst);
        RACE_COMPLETER_RELEASE.store(true, Ordering::SeqCst);
    }
}

const COMPLETER_SYNC_WAIT: Duration = Duration::from_secs(5);

fn wait_for_completer_flag(flag: &AtomicBool) {
    let deadline = std::time::Instant::now() + COMPLETER_SYNC_WAIT;
    while !flag.load(Ordering::SeqCst) {
        if std::time::Instant::now() >= deadline {
            panic!("timed out waiting for completer synchronization");
        }
        thread::sleep(Duration::from_millis(1));
    }
}

fn gated_completer(home: &Path) -> crate::error::Result<()> {
    GATED_COMPLETER_READY.store(true, Ordering::SeqCst);
    while !GATED_COMPLETER_RELEASE.load(Ordering::SeqCst) {
        std::thread::yield_now();
    }
    write_oauth_files(home)
}

#[test]
fn ready_completes_registry_row_without_changing_selection() {
    let (_dir, adapter, registry) = oauth_adapter(write_oauth_files);
    let (runtime, service) = service(&registry);
    let started = service
        .start(start_request("work", "key-ready"), &adapter)
        .expect("start");
    wait_for_state(&runtime, &service, &started, LoginState::Ready);
    let row = registry.account(PROVIDER_ID, "work").expect("account");
    assert_eq!(row.state, StoredAccountState::Complete);
    assert!(!row.is_selected);
    assert!(registry.selected(PROVIDER_ID).expect("selected").is_none());
}

#[test]
fn idempotency_replay_returns_same_handle_without_second_pending_row() {
    let (_dir, adapter, registry) = oauth_adapter(write_oauth_files);
    let (runtime, service) = service(&registry);
    let first = service
        .start(start_request("work", "same-key"), &adapter)
        .expect("first start");
    let second = service
        .start(start_request("work", "same-key"), &adapter)
        .expect("replay");
    assert_eq!(first.handle, second.handle);
    assert_eq!(first.binding, second.binding);
    wait_for_state(&runtime, &service, &first, LoginState::Ready);
    let rows: Vec<_> = registry
        .load()
        .expect("load")
        .into_iter()
        .filter(|row| row.id == "work")
        .collect();
    assert_eq!(rows.len(), 1);
}

#[test]
fn idempotency_mismatch_is_refused_without_extra_pending_row() {
    let (_dir, adapter, registry) = oauth_adapter(write_oauth_files);
    let (_runtime, service) = service(&registry);
    service
        .start(start_request("work", "same-key"), &adapter)
        .expect("start");
    let mut replay = start_request("work", "same-key");
    replay.label = "different-label".to_string();
    assert!(service.start(replay, &adapter).is_err());
    assert_eq!(
        registry
            .load()
            .expect("load")
            .into_iter()
            .filter(|row| row.id == "work")
            .count(),
        1
    );
}

#[test]
fn concurrent_idempotency_duplicate_start_is_serialized() {
    let (_dir, adapter, registry) = oauth_adapter(write_oauth_files);
    let (runtime, service) = service(&registry);
    let service = Arc::new(service);
    let adapter = Arc::new(adapter);
    let barrier = Arc::new(Barrier::new(2));
    let request = start_request("work", "concurrent-key");
    let mut handles = Vec::new();
    for _ in 0..2 {
        let service = Arc::clone(&service);
        let adapter = Arc::clone(&adapter);
        let barrier = Arc::clone(&barrier);
        let request = request.clone();
        handles.push(thread::spawn(move || {
            barrier.wait();
            service.start(request, adapter.as_ref())
        }));
    }
    let first = handles.pop().expect("thread").join().expect("join");
    let second = handles.pop().expect("thread").join().expect("join");
    match (first, second) {
        (Ok(left), Ok(right)) => assert_eq!(left.handle, right.handle),
        (Ok(_), Err(crate::error::Error::AccountAuthorityBusy { .. }))
        | (Err(crate::error::Error::AccountAuthorityBusy { .. }), Ok(_)) => {}
        (Err(left), Err(right)) => panic!("both failed: {left:?} {right:?}"),
        other => panic!("unexpected concurrent login results: {other:?}"),
    }
    let _ = runtime;
}

#[test]
fn failed_login_leaves_recoverable_pending_row_and_terminal_state() {
    let (_dir, adapter, registry) = oauth_adapter(fail_oauth);
    let (runtime, service) = service(&registry);
    let started = service
        .start(start_request("work", "key-fail"), &adapter)
        .expect("start");
    wait_for_state(&runtime, &service, &started, LoginState::Failed);
    let status = service
        .status(&started.handle, &started.binding)
        .expect("status");
    assert_eq!(status.state, LoginState::Failed);
    let reason = status.failure_reason.expect("reason");
    assert!(!reason.contains("FAKE-"));
    assert!(!reason.contains("/tmp/secret"));
    let row = registry.account(PROVIDER_ID, "work").expect("pending");
    assert_eq!(row.state, StoredAccountState::Pending);
}

#[test]
fn cancelled_login_confirmed_by_owned_async_oauth_fixture() {
    let (_dir, adapter, registry) = cancel_driver_adapter();
    let (runtime, service) = service(&registry);
    let started = service
        .start(start_request("work", "key-cancel"), &adapter)
        .expect("start");
    service
        .cancel(&started.handle, &started.binding)
        .expect("cancel");
    wait_for_state(&runtime, &service, &started, LoginState::Cancelled);
    let row = registry.account(PROVIDER_ID, "work").expect("pending");
    assert_eq!(row.state, StoredAccountState::Pending);
}

#[test]
fn cancel_does_not_prematurely_report_cancelled_before_oauth_finishes() {
    let _sync = CompleterSyncGuard::acquire();
    let (_dir, adapter, registry) = oauth_adapter(gated_completer);
    let (runtime, service) = service(&registry);
    let started = service
        .start(start_request("work", "key-gated-cancel"), &adapter)
        .expect("start");
    wait_for_completer_flag(&GATED_COMPLETER_READY);
    let mid = service
        .cancel(&started.handle, &started.binding)
        .expect("cancel");
    assert_ne!(mid.state, LoginState::Cancelled);
    assert_ne!(mid.state, LoginState::Ready);
    GATED_COMPLETER_RELEASE.store(true, Ordering::SeqCst);
    wait_for_state(&runtime, &service, &started, LoginState::Ready);
}

fn race_completer(home: &Path) -> crate::error::Result<()> {
    RACE_COMPLETER_STARTED.store(true, Ordering::SeqCst);
    while !RACE_COMPLETER_RELEASE.load(Ordering::SeqCst) {
        std::thread::yield_now();
    }
    write_oauth_files(home)
}

#[test]
fn cancel_vs_ready_race_reports_ready_after_commit() {
    let _sync = CompleterSyncGuard::acquire();
    let (_dir, adapter, registry) = oauth_adapter(race_completer);
    let (runtime, service) = service(&registry);
    let started = service
        .start(start_request("work", "key-race"), &adapter)
        .expect("start");
    wait_for_completer_flag(&RACE_COMPLETER_STARTED);
    let mid = service
        .cancel(&started.handle, &started.binding)
        .expect("cancel");
    assert_ne!(mid.state, LoginState::Ready);
    RACE_COMPLETER_RELEASE.store(true, Ordering::SeqCst);
    wait_for_state(&runtime, &service, &started, LoginState::Ready);
    let final_status = service
        .cancel(&started.handle, &started.binding)
        .expect("cancel after ready");
    assert_eq!(final_status.state, LoginState::Ready);
}

#[test]
fn validate_start_request_accepts_gemini_codex_claude_grok_cursor_and_github_copilot() {
    for provider_id in [
        "gemini-cli",
        "codex-cli",
        "claude-code",
        "grok-cli",
        "cursor",
        "github-copilot",
    ] {
        let mut request = start_request("work", "key");
        request.provider_id = provider_id.to_string();
        assert!(
            super::validate_start_request(&request).is_ok(),
            "{provider_id} must be allow-listed"
        );
    }
}

#[test]
fn github_copilot_start_with_gemini_adapter_is_unknown_provider() {
    let (_dir, adapter, registry) = oauth_adapter(write_oauth_files);
    let (_runtime, service) = service(&registry);
    let mut request = start_request("work", "key");
    request.provider_id = "github-copilot".to_string();
    let error = service.start(request, &adapter).expect_err("start");
    assert!(
        matches!(error, crate::error::Error::UnknownProvider(ref id) if id == "github-copilot"),
        "github-copilot must not start Gemini OAuth, got {error:?}"
    );
}

#[test]
fn claude_cursor_and_grok_start_with_gemini_adapter_is_unknown_provider() {
    let (_dir, adapter, registry) = oauth_adapter(write_oauth_files);
    let (_runtime, service) = service(&registry);
    for provider_id in ["claude-code", "cursor", "grok-cli"] {
        let mut request = start_request("work", "key");
        request.provider_id = provider_id.to_string();
        assert!(
            matches!(
                service.start(request, &adapter),
                Err(crate::error::Error::UnknownProvider(id)) if id == provider_id
            ),
            "{provider_id} must not start Gemini OAuth"
        );
    }
}

#[test]
fn claude_oauth_ready_completes_registry_row_without_changing_selection() {
    let (_dir, adapter, registry) = claude_oauth_adapter(write_claude_oauth_fixture);
    let (runtime, service) = service(&registry);
    let started = service
        .start_pending_oauth(claude_start_request("work", "key-claude-ready"), &adapter)
        .expect("start");
    wait_for_state(&runtime, &service, &started, LoginState::Ready);
    let row = registry
        .account(CLAUDE_PROVIDER_ID, "work")
        .expect("account");
    assert_eq!(row.state, StoredAccountState::Complete);
    assert!(!row.is_selected);
    assert!(registry
        .selected(CLAUDE_PROVIDER_ID)
        .expect("selected")
        .is_none());
}

#[test]
fn codex_oauth_ready_completes_registry_row_without_changing_selection() {
    let (_dir, adapter, registry) = codex_oauth_adapter(write_codex_auth_fixture);
    let (runtime, service) = service(&registry);
    let started = service
        .start_pending_oauth(codex_start_request("work", "key-codex-ready"), &adapter)
        .expect("start");
    wait_for_state(&runtime, &service, &started, LoginState::Ready);
    let row = registry
        .account(CODEX_PROVIDER_ID, "work")
        .expect("account");
    assert_eq!(row.state, StoredAccountState::Complete);
    assert!(!row.is_selected);
    assert!(registry
        .selected(CODEX_PROVIDER_ID)
        .expect("selected")
        .is_none());
}

#[test]
fn codex_oauth_cancelled_login_confirmed_by_owned_async_oauth_fixture() {
    let (_dir, adapter, registry) = codex_cancel_driver_adapter();
    let (runtime, service) = service(&registry);
    let started = service
        .start_pending_oauth(codex_start_request("work", "key-codex-cancel"), &adapter)
        .expect("start");
    service
        .cancel(&started.handle, &started.binding)
        .expect("cancel");
    wait_for_state(&runtime, &service, &started, LoginState::Cancelled);
    let row = registry
        .account(CODEX_PROVIDER_ID, "work")
        .expect("pending");
    assert_eq!(row.state, StoredAccountState::Pending);
}

#[test]
fn grok_oauth_ready_completes_registry_row_without_changing_selection() {
    let (_dir, adapter, registry) = grok_oauth_adapter(write_grok_auth_fixture);
    let (runtime, service) = service(&registry);
    let started = service
        .start_pending_oauth(grok_start_request("work", "key-grok-ready"), &adapter)
        .expect("start");
    wait_for_state(&runtime, &service, &started, LoginState::Ready);
    let row = registry.account(GROK_PROVIDER_ID, "work").expect("account");
    assert_eq!(row.state, StoredAccountState::Complete);
    assert!(!row.is_selected);
    assert!(registry
        .selected(GROK_PROVIDER_ID)
        .expect("selected")
        .is_none());
}

#[test]
fn grok_oauth_cancelled_login_confirmed_by_owned_async_oauth_fixture() {
    let (_dir, adapter, registry) = grok_cancel_driver_adapter();
    let (runtime, service) = service(&registry);
    let started = service
        .start_pending_oauth(grok_start_request("work", "key-grok-cancel"), &adapter)
        .expect("start");
    service
        .cancel(&started.handle, &started.binding)
        .expect("cancel");
    wait_for_state(&runtime, &service, &started, LoginState::Cancelled);
    let row = registry.account(GROK_PROVIDER_ID, "work").expect("pending");
    assert_eq!(row.state, StoredAccountState::Pending);
}

#[test]
fn unknown_handle_cancel_reports_unknown_without_registry_mutation() {
    let (_dir, _adapter, registry) = oauth_adapter(write_oauth_files);
    let (_runtime, service) = service(&registry);
    let binding = LoginAccountBinding {
        provider_id: PROVIDER_ID.to_string(),
        account_id: "missing".to_string(),
        account_incarnation: "0123456789abcdef0123456789abcdef".to_string(),
    };
    let handle = crate::login::LoginHandle("unknown-handle".to_string());
    let status = service.cancel(&handle, &binding).expect("cancel");
    assert_eq!(status.state, LoginState::Unknown);
    assert!(registry.load().expect("load").is_empty());
}

#[test]
fn cancel_after_ready_reports_ready() {
    let (_dir, adapter, registry) = oauth_adapter(write_oauth_files);
    let (runtime, service) = service(&registry);
    let started = service
        .start(start_request("work", "key-ready-cancel"), &adapter)
        .expect("start");
    wait_for_state(&runtime, &service, &started, LoginState::Ready);
    let status = service
        .cancel(&started.handle, &started.binding)
        .expect("cancel");
    assert_eq!(status.state, LoginState::Ready);
}

#[test]
fn active_login_blocks_delete_until_async_login_settles() {
    let _sync = CompleterSyncGuard::acquire();
    let (_dir, adapter, registry) = oauth_adapter(gated_completer);
    let (runtime, service) = service(&registry);
    let started = service
        .start(start_request("work", "key-delete-block"), &adapter)
        .expect("start");
    wait_for_completer_flag(&GATED_COMPLETER_READY);
    assert!(registry.begin_delete(PROVIDER_ID, "work").is_err());
    GATED_COMPLETER_RELEASE.store(true, Ordering::SeqCst);
    wait_for_state(&runtime, &service, &started, LoginState::Ready);
    registry
        .begin_delete(PROVIDER_ID, "work")
        .expect("delete after settle");
}

#[test]
fn service_drop_leaves_unknown_status_without_aborting_inflight_writer() {
    let (_dir, adapter, registry) = cancel_driver_adapter();
    let (runtime, service) = service(&registry);
    let started = service
        .start(start_request("work", "key-drop"), &adapter)
        .expect("start");
    drop(service);
    let service = LoginService::new(
        StoredAccountRegistry::new(registry.metadata_path().to_path_buf()),
        runtime.handle().clone(),
    );
    let status = service
        .status(&started.handle, &started.binding)
        .expect("status");
    assert_eq!(status.state, LoginState::Unknown);
}

#[test]
fn unfinished_expiry_signals_cancel_and_retains_handle_until_settled() {
    let (_dir, adapter, registry) = cancel_driver_adapter();
    let (runtime, service) = service_with_retain(&registry, Duration::from_millis(400));
    let started = service
        .start(start_request("work", "key-expiry"), &adapter)
        .expect("start");
    runtime.block_on(async { tokio::time::sleep(Duration::from_millis(450)).await });
    let mid = service
        .status(&started.handle, &started.binding)
        .expect("status");
    assert_ne!(mid.state, LoginState::Unknown);
    let cancel = service
        .cancel(&started.handle, &started.binding)
        .expect("cancel");
    assert_ne!(cancel.state, LoginState::Unknown);
    wait_for_state(&runtime, &service, &started, LoginState::Cancelled);
    registry.begin_delete(PROVIDER_ID, "work").expect("delete");
}

#[test]
fn recovered_valid_home_marker_completes_without_oauth_completer() {
    let (_dir, adapter, registry) = oauth_adapter(write_oauth_files);
    let (runtime, service) = service(&registry);
    let first = service
        .start(start_request("work", "key-first"), &adapter)
        .expect("start");
    wait_for_state(&runtime, &service, &first, LoginState::Ready);
    registry.begin_delete(PROVIDER_ID, "work").expect("delete");
    registry.finish_delete(PROVIDER_ID, "work").expect("finish");
    let adapter = adapter.with_oauth_completer(panic_if_oauth_runs);
    let second = service
        .start(start_request("work", "key-recover"), &adapter)
        .expect("recover");
    wait_for_state(&runtime, &service, &second, LoginState::Ready);
    assert!(registry.selected(PROVIDER_ID).expect("selected").is_none());
}

#[cfg(unix)]
#[test]
fn corrupt_oauth_marker_prepare_is_fail_closed() {
    use std::os::unix::fs::symlink;
    let (dir, adapter, registry) = oauth_adapter(write_oauth_files);
    let account = registry
        .begin_add(
            PROVIDER_ID,
            "work",
            "Work",
            AuthKind::OAuth,
            crate::model::StoredAccountMaterial::VendorHome,
        )
        .expect("pending");
    let data = dir.path().join("data");
    let home = crate::providers::managed_account_dir(&data, PROVIDER_ID, "work");
    std::fs::create_dir_all(home.join(".gemini")).expect("dir");
    symlink(home.as_path(), home.join(".gemini/oauth_creds.json")).expect("symlink");
    assert!(adapter.prepare_pending_oauth_home(&account).is_err());
}

#[test]
fn stale_incarnation_commit_with_material_is_outcome_unknown() {
    let (dir, adapter, registry) = oauth_adapter(write_oauth_files);
    let data = dir.path().join("data");
    let first = registry
        .begin_add(
            PROVIDER_ID,
            "work",
            "Work",
            AuthKind::OAuth,
            crate::model::StoredAccountMaterial::VendorHome,
        )
        .expect("begin");
    let home = crate::providers::managed_account_dir(&data, PROVIDER_ID, "work");
    std::fs::create_dir_all(home.join(".gemini")).expect("dir");
    crate::providers::gemini_oauth::write_fake_oauth_home(&home, None).expect("marker");
    registry.begin_delete(PROVIDER_ID, "work").expect("delete");
    registry.finish_delete(PROVIDER_ID, "work").expect("finish");
    let second = registry
        .begin_add(
            PROVIDER_ID,
            "work",
            "Work",
            AuthKind::OAuth,
            crate::model::StoredAccountMaterial::VendorHome,
        )
        .expect("readd");
    assert!(matches!(
        registry.complete_pending_if_incarnation_matches(
            PROVIDER_ID,
            "work",
            &first.account_incarnation,
            AuthKind::OAuth,
            crate::model::StoredAccountMaterial::VendorHome,
        ),
        Err(crate::error::Error::StaleAccount { .. })
    ));
    assert!(home.join(".gemini/oauth_creds.json").is_file());
    assert_ne!(second.account_incarnation, first.account_incarnation);

    assert!(matches!(
        super::commit_managed_login_after_oauth(&registry, &adapter, &home, &first, first.material),
        super::ManagedLoginCommitOutcome::OutcomeUnknown
    ));
    assert_eq!(
        registry
            .account(PROVIDER_ID, "work")
            .expect("replacement row")
            .state,
        StoredAccountState::Pending
    );
}

#[test]
fn caller_managed_url_is_bound_to_handle_incarnation_and_live_deadline() {
    let (_dir, adapter, registry) = cancel_driver_adapter();
    let (_runtime, service) = service(&registry);
    let status = service
        .start_with_browser_mode(
            start_request("handoff", "handoff-key"),
            &adapter,
            LoginBrowserMode::CallerManaged,
        )
        .expect("start");
    let operation = Arc::clone(
        service
            .inner
            .lock()
            .expect("inner")
            .operations
            .get(&status.handle)
            .expect("operation"),
    );
    let handoff = operation.url_handoff();
    let publish = || ActiveLoginAuthorization {
        public: LoginAuthorization {
            authorization_url: "https://accounts.google.com/o/oauth2/v2/auth?state=FAKE-handoff"
                .into(),
            user_code: None,
            expires_at_unix_ms: None,
        },
        valid_until: std::time::Instant::now() + Duration::from_secs(5),
    };
    assert!(handoff.publish(publish()));
    assert!(service
        .authorization(&status.handle, &status.binding)
        .expect("bound URL")
        .is_some());
    let mut wrong = status.binding.clone();
    wrong.account_incarnation = "fedcba9876543210fedcba9876543210".into();
    assert!(service.authorization(&status.handle, &wrong).is_err());
    let unknown = serde_json::from_str("\"unrecognized-handle\"").expect("handle");
    assert!(service
        .authorization(&unknown, &status.binding)
        .expect("unknown")
        .is_none());
    assert!(
        service
            .start(start_request("handoff", "handoff-key"), &adapter)
            .is_err(),
        "idempotent replay may not change browser ownership"
    );
    operation
        .state
        .lock()
        .expect("state")
        .authorization
        .as_mut()
        .expect("URL")
        .valid_until = std::time::Instant::now();
    assert!(service
        .authorization(&status.handle, &status.binding)
        .expect("expired URL")
        .is_none());
    assert!(handoff.publish(publish()));
    service
        .cancel(&status.handle, &status.binding)
        .expect("cancel");
    assert!(service
        .authorization(&status.handle, &status.binding)
        .expect("cancelled URL")
        .is_none());
    assert!(
        !handoff.publish(publish()),
        "late publication after cancellation refused"
    );
}

#[test]
fn caller_managed_url_is_removed_for_every_terminal_outcome_and_producer_drop() {
    for terminal in ["ready", "failed", "cancelled", "unknown", "drop"] {
        let (_dir, adapter, registry) = cancel_driver_adapter();
        let (_runtime, service) = service(&registry);
        let status = service
            .start_with_browser_mode(
                start_request("handoff", "handoff-key"),
                &adapter,
                LoginBrowserMode::CallerManaged,
            )
            .expect("start");
        let operation = Arc::clone(
            service
                .inner
                .lock()
                .expect("inner")
                .operations
                .get(&status.handle)
                .expect("operation"),
        );
        let handoff = operation.url_handoff();
        assert!(handoff.publish(ActiveLoginAuthorization {
            public: LoginAuthorization {
                authorization_url:
                    "https://accounts.google.com/o/oauth2/v2/auth?state=FAKE-terminal".into(),
                user_code: None,
                expires_at_unix_ms: None
            },
            valid_until: std::time::Instant::now() + Duration::from_secs(5),
        }));
        assert!(service
            .authorization(&status.handle, &status.binding)
            .expect("URL")
            .is_some());
        match terminal {
            "ready" => operation.mark_ready(),
            "failed" => operation.mark_failed("fixture failure".into()),
            "cancelled" => operation.mark_cancelled(),
            "unknown" => operation.mark_commit_outcome_unknown(),
            "drop" => drop(handoff),
            _ => unreachable!(),
        }
        assert!(service
            .authorization(&status.handle, &status.binding)
            .expect("terminal URL")
            .is_none());
    }
}

fn native_authorization_fixture(provider: &str) -> String {
    let (endpoint, callback) = match provider {
        "codex-cli" => (
            "https://auth.openai.com/oauth/authorize",
            "http://localhost:1455/auth/callback",
        ),
        "grok-cli" => (
            "https://auth.x.ai/oauth2/authorize",
            "http://127.0.0.1:32123/callback",
        ),
        "gemini-cli" => (
            "https://accounts.google.com/o/oauth2/v2/auth",
            "http://127.0.0.1:32123/oauth2callback",
        ),
        _ => unreachable!(),
    };
    let mut url = reqwest::Url::parse(endpoint).expect("fixture endpoint");
    url.query_pairs_mut().extend_pairs([
        ("response_type", "code"),
        ("client_id", "fixture-client"),
        ("redirect_uri", callback),
        ("state", "fixture-state"),
        ("code_challenge_method", "S256"),
        (
            "code_challenge",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ),
    ]);
    url.to_string()
}

#[test]
fn native_handoff_accepts_only_official_pkce_authorization_without_secret_fields() {
    for provider in ["codex-cli", "grok-cli", "gemini-cli"] {
        let url = native_authorization_fixture(provider);
        assert_eq!(
            vendor_authorization_url(provider, &format!("  {url}")),
            Some(url.clone())
        );
        for field in [
            "code",
            "access_token",
            "refresh_token",
            "id_token",
            "client_secret",
            "code_verifier",
        ] {
            assert!(vendor_authorization_url(
                provider,
                &format!("{url}&{field}=FAKE-private-material")
            )
            .is_none());
        }
        assert!(vendor_authorization_url(provider, &url.replace("https://", "http://")).is_none());
        assert!(
            vendor_authorization_url(provider, &format!("{url}#FAKE-private-fragment")).is_none()
        );
        assert!(vendor_authorization_url(provider, &url.replace("S256", "plain")).is_none());
        let mut hostile_redirect = reqwest::Url::parse(&url).expect("URL");
        let pairs: Vec<_> = hostile_redirect
            .query_pairs()
            .into_owned()
            .map(|(key, value)| {
                let value = if key == "redirect_uri" {
                    "https://example.invalid/callback".to_string()
                } else {
                    value
                };
                (key, value)
            })
            .collect();
        hostile_redirect
            .query_pairs_mut()
            .clear()
            .extend_pairs(pairs);
        assert!(vendor_authorization_url(provider, hostile_redirect.as_str()).is_none());
        let wrong_provider = if provider == "codex-cli" {
            "grok-cli"
        } else {
            "codex-cli"
        };
        assert!(vendor_authorization_url(wrong_provider, &url).is_none());
    }
}

#[cfg(unix)]
#[tokio::test]
async fn native_handoff_discards_raw_output_and_cancels_only_its_owned_fixture_child() {
    let url = native_authorization_fixture("codex-cli");
    let (published_tx, mut published_rx) = tokio::sync::mpsc::unbounded_channel();
    let handoff = LoginUrlHandoff::new(move |authorization| {
        published_tx
            .send(authorization.map(|value| value.public.authorization_url))
            .is_ok()
    });
    let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
    let mut command = std::process::Command::new("/bin/sh");
    command.args([
        "-c", "test \"$BROWSER\" = /bin/true || exit 7; printf 'FAKE-BEARER-PRIVATE\\n'; printf 'FAKE-CODE-PRIVATE\\n%s\\n' \"$1\" >&2; exec sleep 30",
        "owned-native-login-fixture", &url,
    ]);
    let task = tokio::spawn(run_vendor_oauth_handoff(
        command,
        "codex-cli",
        cancel_rx,
        handoff,
    ));
    let published = tokio::time::timeout(Duration::from_secs(2), published_rx.recv())
        .await
        .expect("bounded publication")
        .expect("publication");
    assert_eq!(published, Some(url));
    cancel_tx.send(true).expect("owned cancel");
    let result = tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .expect("bounded owned-child cancellation")
        .expect("task");
    assert!(matches!(result, Err(OAuthLoginRunError::Cancelled)));
    assert_eq!(
        published_rx.recv().await,
        Some(None),
        "producer drop invalidates URL"
    );
    assert!(
        published_rx.recv().await.is_none(),
        "raw output never entered the handoff"
    );
}

fn cursor_authorization_fixture() -> String {
    format!(
        "https://cursor.com/loginDeepControl?challenge={}&uuid=01234567-89ab-4cde-8fab-0123456789ab&mode=login&redirectTarget=cli",
        "A".repeat(43),
    )
}

#[test]
fn cursor_handoff_accepts_only_public_native_cli_challenge_requests() {
    let url = cursor_authorization_fixture();
    assert_eq!(vendor_authorization_url("cursor", &url), Some(url.clone()));
    assert_eq!(
        vendor_authorization_url(
            "cursor",
            &format!("Open a browser and navigate to this link: {url}")
        ),
        Some(url.clone()),
    );
    for rejected in [
        url.replace("https://", "http://"),
        url.replace("cursor.com", "cursor.com.example.invalid"),
        url.replace("cursor.com", "auth.cursor.com"),
        url.replace("cursor.com", "owner@cursor.com"),
        url.replace("cursor.com", "cursor.com:444"),
        url.replace("/loginDeepControl", "/callback"),
        url.replace("mode=login", "mode=other"),
        url.replace("redirectTarget=cli", "redirectTarget=editor"),
        url.replace("&mode=login", ""),
        url.replace("01234567-89ab-4cde-8fab-0123456789ab", "not-a-uuid"),
        url.replace("-4cde-", "-1cde-"),
        url.replace("-8fab-", "-0fab-"),
        url.replace(&"A".repeat(43), &"A".repeat(42)),
        url.replace(&"A".repeat(43), &"!".repeat(43)),
        format!("{url}#private-fragment"),
        format!("{url}&uuid=01234567-89ab-4cde-8fab-0123456789ab"),
        format!("{url}&redirectTarget=https://example.invalid"),
        format!("{url}&supportsSelectedTeamLogin=true"),
        format!("unrecognized output {url}"),
        format!("{url}\x1b[0m"),
    ] {
        assert!(vendor_authorization_url("cursor", &rejected).is_none());
    }
    for secret in [
        "verifier",
        "code",
        "access_token",
        "refresh_token",
        "id_token",
        "client_secret",
    ] {
        assert!(
            vendor_authorization_url("cursor", &format!("{url}&{secret}=FAKE-private")).is_none()
        );
    }
    assert!(
        vendor_authorization_url("cursor", &native_authorization_fixture("codex-cli")).is_none()
    );
    assert!(vendor_authorization_url("codex-cli", &url).is_none());
}

#[cfg(unix)]
#[tokio::test]
async fn cursor_native_handoff_reads_separate_output_channels_and_reaps_on_cancel() {
    for channel in ["stdout", "stderr"] {
        let url = cursor_authorization_fixture();
        let (published_tx, mut published_rx) = tokio::sync::mpsc::unbounded_channel();
        let handoff = LoginUrlHandoff::new(move |authorization| {
            published_tx
                .send(authorization.map(|value| value.public.authorization_url))
                .is_ok()
        });
        let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
        let mut command = std::process::Command::new("/bin/sh");
        command.args([
            "-c",
            "printf 'FAKE-PRIVATE-STDERR\\n' >&2; printf 'FAKE-PRIVATE-STDOUT\\n'; if test \"$2\" = stderr; then printf 'Open a browser and navigate to this link: %s\\n' \"$1\" >&2; else printf 'Open a browser and navigate to this link: %s\\n' \"$1\"; fi; exec sleep 30",
            "owned-cursor-login-fixture", &url, channel,
        ]);
        let task = tokio::spawn(run_vendor_oauth_handoff(
            command, "cursor", cancel_rx, handoff,
        ));
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), published_rx.recv())
                .await
                .expect("bounded URL"),
            Some(Some(url)),
        );
        cancel_tx.send(true).expect("cancel owned child");
        let result = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("bounded kill and reap")
            .expect("task");
        assert!(matches!(result, Err(OAuthLoginRunError::Cancelled)));
        assert_eq!(published_rx.recv().await, Some(None));
        assert!(
            published_rx.recv().await.is_none(),
            "raw output was never published"
        );
    }
}

#[cfg(unix)]
#[tokio::test]
async fn cursor_caller_managed_operation_binds_native_url_and_refuses_stale_or_late_actions() {
    use crate::providers::cursor::CursorAdapter;
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().expect("owned fixture");
    let root = std::fs::canonicalize(dir.path()).expect("fresh trusted root");
    let data = root.join("data");
    let cwd = root.join("workspace");
    std::fs::create_dir(&cwd).expect("workspace");
    let program = root.join("inert-cursor-login");
    let url = cursor_authorization_fixture();
    std::fs::write(&program, format!(
        "#!/bin/sh\ntest \"$1\" = login && test \"$NO_OPEN_BROWSER\" = 1 && test \"$BROWSER\" = /bin/true && test \"$AGENT_CLI_CREDENTIAL_STORE\" = file && test \"$CURSOR_CONFIG_DIR\" = \"$HOME/.cursor\" && test -z \"${{CURSOR_API_KEY+x}}\" || exit 7\nprintf 'FAKE-PRIVATE-NOT-A-URL\\n' >&2\nprintf 'Open a browser and navigate to this link: %s\\n' '{url}'\nexec sleep 30\n",
    )).expect("inert script, no provider or credential writes");
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o700))
        .expect("owned executable");
    let adapter = CursorAdapter::default()
        .with_data_dir(&data)
        .with_working_directory(&cwd)
        .with_program(program);
    let registry = StoredAccountRegistry::new(paths::stored_accounts_path(&data));
    let service = LoginService::new(
        StoredAccountRegistry::new(registry.metadata_path().to_path_buf()),
        tokio::runtime::Handle::current(),
    );
    let request = LoginStartRequest {
        provider_id: "cursor".into(),
        ..start_request("handoff", "cursor-handoff")
    };
    let status = service
        .start_pending_oauth_with_browser_mode(
            request.clone(),
            &adapter,
            LoginBrowserMode::CallerManaged,
        )
        .expect("Cursor caller-managed start");
    let authorization = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Some(value) = service
                .authorization(&status.handle, &status.binding)
                .expect("bound action")
            {
                break value;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("actual adapter stdout reached operation");
    assert_eq!(authorization.authorization_url, url);
    assert!(authorization.expires_at_unix_ms.is_some());
    let public_status = service
        .status(&status.handle, &status.binding)
        .expect("bound live status");
    assert!(!format!("{public_status:?}").contains("cursor.com"));
    let replay = service
        .start_pending_oauth_with_browser_mode(
            request.clone(),
            &adapter,
            LoginBrowserMode::CallerManaged,
        )
        .expect("same-mode idempotency");
    assert_eq!(replay.handle, status.handle);
    assert!(
        service.start_pending_oauth(request, &adapter).is_err(),
        "automatic replay cannot steal browser ownership"
    );
    let mut stale = status.binding.clone();
    stale.account_incarnation = "stale-incarnation".into();
    assert!(service.authorization(&status.handle, &stale).is_err());
    assert!(service.cancel(&status.handle, &stale).is_err());
    let unknown = serde_json::from_str("\"stale-cursor-handle\"").expect("opaque handle");
    assert!(service
        .authorization(&unknown, &status.binding)
        .expect("unknown handle")
        .is_none());
    let operation = Arc::clone(
        service
            .inner
            .lock()
            .expect("inner")
            .operations
            .get(&status.handle)
            .expect("operation"),
    );
    operation
        .state
        .lock()
        .expect("state")
        .authorization
        .as_mut()
        .expect("URL")
        .valid_until = std::time::Instant::now();
    assert!(service
        .authorization(&status.handle, &status.binding)
        .expect("expired")
        .is_none());
    service
        .cancel(&status.handle, &status.binding)
        .expect("cancel");
    assert!(service
        .authorization(&status.handle, &status.binding)
        .expect("cancelled")
        .is_none());
    let late = operation.url_handoff();
    assert!(!late.publish(ActiveLoginAuthorization {
        public: LoginAuthorization {
            authorization_url: url,
            user_code: None,
            expires_at_unix_ms: None
        },
        valid_until: std::time::Instant::now() + Duration::from_secs(5),
    }));
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if service
                .status(&status.handle, &status.binding)
                .expect("status")
                .state
                == LoginState::Cancelled
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("owned child reaped before terminal cancellation");
    assert_eq!(
        registry
            .account("cursor", "handoff")
            .expect("pending account")
            .state,
        StoredAccountState::Pending
    );
    assert!(
        !data
            .join("accounts/cursor/handoff/.cursor/auth.json")
            .exists(),
        "fixture never manufactures authentication"
    );
}

#[tokio::test]
async fn authority_login_port_carries_cursor_caller_mode_without_starting_a_provider() {
    use crate::account_authority::{GeminiLoginPort, LoginPort};
    use crate::providers::cursor::CursorAdapter;

    let dir = tempfile::tempdir().expect("owned fixture");
    let root = std::fs::canonicalize(dir.path()).expect("fresh trusted root");
    let data = root.join("data");
    let registry = StoredAccountRegistry::new(paths::stored_accounts_path(&data));
    let service = LoginService::new(
        StoredAccountRegistry::new(registry.metadata_path().to_path_buf()),
        tokio::runtime::Handle::current(),
    );
    let cursor = CursorAdapter::with_home(&root)
        .with_data_dir(&data)
        .with_working_directory(&root)
        .with_test_oauth_watch_cancel_driver();
    let port = GeminiLoginPort::new(
        service,
        GeminiCliAdapter::default(),
        ClaudeCodeAdapter::default(),
    )
    .with_cursor_adapter(cursor);
    let request = LoginStartRequest {
        provider_id: "cursor".into(),
        ..start_request("port-handoff", "cursor-port-handoff")
    };
    let status = port
        .start_with_browser_mode(request.clone(), LoginBrowserMode::CallerManaged)
        .expect("concrete authority port admits Cursor owner-managed mode");
    assert_eq!(status.binding.provider_id, "cursor");
    assert_eq!(status.binding.account_id, "port-handoff");
    assert_eq!(status.state, LoginState::WaitingForUser);
    assert!(port
        .authorization(&status.handle, &status.binding)
        .expect("no invented URL")
        .is_none());
    assert_eq!(
        port.start_with_browser_mode(request.clone(), LoginBrowserMode::CallerManaged)
            .expect("same-mode replay")
            .handle,
        status.handle,
    );
    assert!(
        port.start(request).is_err(),
        "automatic replay cannot change browser ownership"
    );
    let mut stale = status.binding.clone();
    stale.account_incarnation = "stale-incarnation".into();
    assert!(port.cancel(&status.handle, &stale).is_err());
    port.cancel(&status.handle, &status.binding)
        .expect("owned cancel");
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if port
                .status(&status.handle, &status.binding)
                .expect("bound status")
                .state
                == LoginState::Cancelled
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("inert driver honours cancellation");
    assert_eq!(
        registry
            .account("cursor", "port-handoff")
            .expect("pending row")
            .state,
        StoredAccountState::Pending
    );
}

#[test]
fn claude_code_authorization_url_accepts_opaque_and_pkce_and_rejects_hostile() {
    let opaque_claude =
        "https://claude.ai/oauth/authorize?z-JX4IQO4dqCQi_t3SH9574TEjXEkw0J_uAL0eD-rUy-o";
    let opaque_console =
        "https://console.anthropic.com/oauth/authorize?z-JX4IQO4dqCQi_t3SH9574TEjXEkw0J_uAL0eD-rUy-o";
    assert_eq!(
        vendor_authorization_url("claude-code", &format!("  {opaque_claude}  ")),
        Some(opaque_claude.to_string())
    );
    assert_eq!(
        vendor_authorization_url("claude-code", opaque_console),
        Some(opaque_console.to_string())
    );

    let mut pkce = reqwest::Url::parse("https://claude.ai/oauth/authorize").expect("pkce url");
    pkce.query_pairs_mut().extend_pairs([
        ("response_type", "code"),
        ("client_id", "claude-cli-fixture"),
        ("redirect_uri", "http://localhost:54321/callback"),
        ("state", "fixture-state"),
        ("code_challenge_method", "S256"),
        (
            "code_challenge",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ),
    ]);
    let pkce_str = pkce.to_string();
    assert_eq!(
        vendor_authorization_url("claude-code", &pkce_str),
        Some(pkce_str.clone())
    );
    let console_pkce = pkce_str.replace("claude.ai", "console.anthropic.com");
    assert_eq!(
        vendor_authorization_url("claude-code", &console_pkce),
        Some(console_pkce)
    );
    let cai_pkce = format!(
        "{}&code=true",
        pkce_str.replace(
            "https://claude.ai/oauth/authorize",
            "https://claude.com/cai/oauth/authorize"
        )
    );
    assert_eq!(
        vendor_authorization_url("claude-code", &cai_pkce),
        Some(cai_pkce.clone())
    );

    for rejected in [
        opaque_claude.replace("https://", "http://"),
        opaque_claude.replace("claude.ai", "evil.example"),
        opaque_claude.replace("claude.ai", "claude.ai.evil.example"),
        opaque_claude.replace("claude.ai", "user@claude.ai"),
        opaque_claude.replace("claude.ai", "claude.ai:444"),
        opaque_claude.replace("/oauth/authorize", "/oauth/callback"),
        format!("{opaque_claude}#fragment"),
        format!("{opaque_claude}\x1b[0m"),
        "https://claude.ai/oauth/authorize?short".to_string(),
        format!("https://claude.ai/oauth/authorize?{}", "a".repeat(257)),
        "https://claude.ai/oauth/authorize?bad$chars_1234567890".to_string(),
        "https://claude.ai/oauth/authorize".to_string(),
        format!("{pkce_str}&code=FAKE-auth-code"),
        format!("{pkce_str}&code=true"),
        cai_pkce.replace("code=true", "code=FAKE-auth-code"),
        cai_pkce.replace(
            "https://claude.com/cai/oauth/authorize",
            "https://claude.com/oauth/authorize",
        ),
        format!("{pkce_str}&access_token=FAKE-token"),
        pkce_str.replace("S256", "plain"),
        pkce_str.replace("%2Fcallback", "%2Fother"),
        pkce_str.replace("localhost%3A54321", "example.invalid%3A54321"),
    ] {
        assert!(
            vendor_authorization_url("claude-code", &rejected).is_none(),
            "should reject: {rejected}"
        );
    }
}

#[test]
fn antigravity_authorization_url_accepts_google_oauth_and_rejects_hostile() {
    let mut url = reqwest::Url::parse("https://accounts.google.com/o/oauth2/auth").expect("url");
    url.query_pairs_mut().extend_pairs([
        ("access_type", "offline"),
        ("client_id", "fixture-agy-client.apps.googleusercontent.com"),
        (
            "code_challenge",
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        ),
        ("code_challenge_method", "S256"),
        ("prompt", "consent"),
        ("redirect_uri", "http://localhost:53827/auth/callback"),
        ("response_type", "code"),
        ("scope", "https://www.googleapis.com/auth/flexible-api"),
        ("state", "fixture-agy-state"),
    ]);
    let valid = url.to_string();
    assert_eq!(
        vendor_authorization_url("antigravity-cli", &format!("  {valid}  ")),
        Some(valid.clone())
    );
    for rejected in [
        valid.replace("https://", "http://"),
        valid.replace("accounts.google.com", "accounts.google.com.evil.example"),
        valid.replace("/o/oauth2/auth", "/o/oauth2/v2/auth"),
        valid.replace("%2Fauth%2Fcallback", "%2Foauth2callback"),
        format!("{valid}#fragment"),
        format!("{valid}&code=FAKE-code"),
        format!("{valid}&refresh_token=FAKE-refresh"),
    ] {
        assert!(
            vendor_authorization_url("antigravity-cli", &rejected).is_none(),
            "should reject: {rejected}"
        );
    }
    assert!(vendor_authorization_url("gemini-cli", &valid).is_none());
}

#[cfg(unix)]
#[tokio::test]
async fn claude_and_antigravity_handoff_capture_stdout_and_reap_on_cancel() {
    let cases = [
        (
            "claude-code",
            "https://claude.ai/oauth/authorize?z-JX4IQO4dqCQi_t3SH9574TEjXEkw0J_uAL0eD-rUy-o"
                .to_string(),
        ),
        (
            "antigravity-cli",
            format!(
                "https://accounts.google.com/o/oauth2/auth?access_type=offline&client_id=fixture&code_challenge={}&code_challenge_method=S256&prompt=consent&redirect_uri=http%3A%2F%2Flocalhost%3A53827%2Fauth%2Fcallback&response_type=code&scope=https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fflexible-api&state=fixture-state",
                "C".repeat(43)
            ),
        ),
    ];
    for (provider, url) in cases {
        let (published_tx, mut published_rx) = tokio::sync::mpsc::unbounded_channel();
        let handoff = LoginUrlHandoff::new(move |authorization| {
            published_tx
                .send(authorization.map(|value| value.public.authorization_url))
                .is_ok()
        });
        let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
        let mut command = std::process::Command::new("/bin/sh");
        command.args([
            "-c",
            "test \"$BROWSER\" = /bin/true || exit 7; printf 'Opening browser...\\n  %s\\n' \"$1\"; exec sleep 30",
            "owned-stdout-login-fixture",
            &url,
        ]);
        let task = tokio::spawn(run_vendor_oauth_handoff(
            command, provider, cancel_rx, handoff,
        ));
        let published = tokio::time::timeout(Duration::from_secs(2), published_rx.recv())
            .await
            .expect("bounded stdout publication")
            .expect("publication");
        assert_eq!(published, Some(url));
        cancel_tx.send(true).expect("cancel");
        let result = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("bounded reap")
            .expect("task");
        assert!(matches!(result, Err(OAuthLoginRunError::Cancelled)));
        assert_eq!(published_rx.recv().await, Some(None));
    }
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn macos_vendor_oauth_handoff_prepends_private_noop_open_dir_and_cleans_up() {
    use std::os::unix::fs::PermissionsExt;

    let url = format!(
        "https://accounts.google.com/o/oauth2/auth?access_type=offline&client_id=fixture&code_challenge={}&code_challenge_method=S256&prompt=consent&redirect_uri=http%3A%2F%2Flocalhost%3A53827%2Fauth%2Fcallback&response_type=code&scope=https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fflexible-api&state=fixture-state",
        "E".repeat(43)
    );

    // 1. Normal completion: child sees private 0o700 dir with `open -> /usr/bin/true`
    //    prepended to its explicit PATH, `open` succeeds as a no-op, and the dir is
    //    removed when the login task finishes.
    {
        let scratch = tempfile::tempdir().expect("tempdir");
        let path_file = scratch.path().join("child-path.txt");
        let release_file = scratch.path().join("release");
        let (published_tx, mut published_rx) = tokio::sync::mpsc::unbounded_channel();
        let handoff = LoginUrlHandoff::new(move |authorization| {
            published_tx
                .send(authorization.map(|value| value.public.authorization_url))
                .is_ok()
        });
        let (_cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
        let mut command = std::process::Command::new("/bin/sh");
        command.env("PATH", "/usr/bin:/bin").args([
            "-c",
            "printf '%s' \"$PATH\" > \"$1\"; printf '%s\\n' \"$2\"; while [ ! -f \"$3\" ]; do sleep 0.02; done; open https://example.invalid",
            "macos-open-complete-fixture",
            path_file.to_str().expect("path file"),
            &url,
            release_file.to_str().expect("release file"),
        ]);
        let task = tokio::spawn(run_vendor_oauth_handoff(
            command,
            "antigravity-cli",
            cancel_rx,
            handoff,
        ));
        let published = tokio::time::timeout(Duration::from_secs(2), published_rx.recv())
            .await
            .expect("published url")
            .expect("channel");
        assert_eq!(published, Some(url.clone()));

        let child_path = std::fs::read_to_string(&path_file).expect("child PATH");
        let entries: Vec<_> = std::env::split_paths(&child_path).collect();
        assert!(entries.len() >= 3, "unexpected PATH: {child_path}");
        assert_eq!(entries[1], Path::new("/usr/bin"));
        assert_eq!(entries[2], Path::new("/bin"));
        let noop_dir = entries[0].clone();
        let metadata = std::fs::symlink_metadata(&noop_dir).expect("noop dir metadata");
        assert!(metadata.is_dir() && !metadata.file_type().is_symlink());
        assert_eq!(metadata.permissions().mode() & 0o777, 0o700);
        let open_link = noop_dir.join("open");
        assert_eq!(
            std::fs::read_link(&open_link).expect("open symlink"),
            Path::new("/usr/bin/true")
        );

        std::fs::write(&release_file, b"go").expect("release child");
        let result = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("bounded finish")
            .expect("task join");
        assert!(result.is_ok(), "expected macOS vendor handoff to succeed");
        assert!(
            !noop_dir.exists(),
            "noop open directory was not cleaned up on completion: {}",
            noop_dir.display()
        );
    }

    // 2. Cancellation: child is reaped and the temporary directory is cleaned up.
    {
        let scratch = tempfile::tempdir().expect("tempdir");
        let path_file = scratch.path().join("child-path-cancel.txt");
        let (published_tx, mut published_rx) = tokio::sync::mpsc::unbounded_channel();
        let handoff = LoginUrlHandoff::new(move |authorization| {
            published_tx
                .send(authorization.map(|value| value.public.authorization_url))
                .is_ok()
        });
        let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
        let mut command = std::process::Command::new("/bin/sh");
        command.args([
            "-c",
            "printf '%s' \"$PATH\" > \"$1\"; printf '%s\\n' \"$2\"; exec sleep 30",
            "macos-open-cancel-fixture",
            path_file.to_str().expect("path file"),
            &url,
        ]);
        let task = tokio::spawn(run_vendor_oauth_handoff(
            command,
            "antigravity-cli",
            cancel_rx,
            handoff,
        ));
        let published = tokio::time::timeout(Duration::from_secs(2), published_rx.recv())
            .await
            .expect("published url")
            .expect("channel");
        assert_eq!(published, Some(url));

        let child_path = std::fs::read_to_string(&path_file).expect("child PATH");
        let noop_dir = std::env::split_paths(&child_path)
            .next()
            .expect("first PATH entry");
        let metadata = std::fs::symlink_metadata(&noop_dir).expect("noop dir metadata");
        assert_eq!(metadata.permissions().mode() & 0o777, 0o700);
        assert_eq!(
            std::fs::read_link(noop_dir.join("open")).expect("open symlink"),
            Path::new("/usr/bin/true")
        );

        cancel_tx.send(true).expect("cancel");
        let result = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("bounded cancel")
            .expect("task join");
        assert!(matches!(result, Err(OAuthLoginRunError::Cancelled)));
        assert!(
            !noop_dir.exists(),
            "noop open directory was not cleaned up on cancel: {}",
            noop_dir.display()
        );
    }
}

#[test]
fn claude_caller_managed_honors_login_runner_and_refuses_injected_home_without_runner() {
    let (_dir, adapter, registry) = claude_oauth_adapter(write_claude_oauth_fixture);
    let (runtime, login_service) = service(&registry);
    let started = login_service
        .start_pending_oauth_with_browser_mode(
            claude_start_request("work", "claude-cm-runner"),
            &adapter,
            LoginBrowserMode::CallerManaged,
        )
        .expect("start caller-managed with login_runner");
    wait_for_state(&runtime, &login_service, &started, LoginState::Ready);
    let row = registry.account(CLAUDE_PROVIDER_ID, "work").expect("row");
    assert_eq!(row.state, StoredAccountState::Complete);

    // Without a login_runner, an injected home refuses spawning real `claude`.
    let dir2 = tempfile::tempdir().expect("tempdir");
    let home2 = dir2.path().join("home");
    let data2 = dir2.path().join("data");
    std::fs::create_dir_all(home2.join(".claude")).expect("mkdir");
    let hermetic = ClaudeCodeAdapter::with_home(&home2).with_data_dir(&data2);
    let registry2 = StoredAccountRegistry::new(paths::stored_accounts_path(&data2));
    let (runtime2, login_service2) = service(&registry2);
    let started2 = login_service2
        .start_pending_oauth_with_browser_mode(
            claude_start_request("hermetic", "claude-cm-refuse"),
            &hermetic,
            LoginBrowserMode::CallerManaged,
        )
        .expect("start");
    wait_for_state(&runtime2, &login_service2, &started2, LoginState::Failed);
}

#[test]
fn antigravity_and_vibe_login_lifecycle_complete_through_service_and_port() {
    use crate::account_authority::{GeminiLoginPort, LoginPort};
    use crate::providers::antigravity_cli::AntigravityCliAdapter;
    use crate::providers::vibe_cli::VibeCliAdapter;

    fn write_antigravity_token(home: &Path) -> std::io::Result<i32> {
        let dir = home.join(".gemini/antigravity-cli");
        std::fs::create_dir_all(&dir)?;
        let token = dir.join("antigravity-oauth-token-unified");
        std::fs::write(&token, b"{\"access_token\":\"fixture\"}")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600))?;
        }
        Ok(0)
    }

    fn write_vibe_tokens(home: &Path) -> std::io::Result<i32> {
        let token = home.join("oidc_tokens.json");
        std::fs::write(&token, b"{\"access_token\":\"fixture\"}")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600))?;
        }
        Ok(0)
    }

    let dir = tempfile::tempdir().expect("tempdir");
    let root = std::fs::canonicalize(dir.path()).expect("canon");
    let home = root.join("home");
    let data = root.join("data");
    std::fs::create_dir_all(&home).expect("home");
    let registry = StoredAccountRegistry::new(paths::stored_accounts_path(&data));
    let runtime = Runtime::new().expect("runtime");
    let login_service = LoginService::new(
        StoredAccountRegistry::new(registry.metadata_path().to_path_buf()),
        runtime.handle().clone(),
    );

    let agy = AntigravityCliAdapter::with_home(&home)
        .with_data_dir(&data)
        .with_login_runner(write_antigravity_token);
    let vibe = VibeCliAdapter::with_home(&home)
        .with_data_dir(&data)
        .with_login_runner(write_vibe_tokens);

    let port = GeminiLoginPort::new(
        login_service,
        GeminiCliAdapter::default(),
        ClaudeCodeAdapter::default(),
    )
    .with_antigravity_adapter(agy)
    .with_vibe_adapter(vibe);

    // Antigravity CLI via CallerManaged (with login_runner override).
    let agy_started = port
        .start_with_browser_mode(
            LoginStartRequest {
                provider_id: "antigravity-cli".into(),
                account_id: "agy-work".into(),
                label: "Antigravity Work".into(),
                auth_kind: AuthKind::OAuth,
                idempotency_key: "agy-port-ready".into(),
                device_auth: false,
                reauthenticate: false,
            },
            LoginBrowserMode::CallerManaged,
        )
        .expect("antigravity start");
    for _ in 0..200 {
        let current = port
            .status(&agy_started.handle, &agy_started.binding)
            .expect("status");
        if current.state == LoginState::Ready {
            break;
        }
        runtime.block_on(async { tokio::time::sleep(Duration::from_millis(10)).await });
    }
    assert_eq!(
        port.status(&agy_started.handle, &agy_started.binding)
            .expect("final agy status")
            .state,
        LoginState::Ready
    );
    assert_eq!(
        registry
            .account("antigravity-cli", "agy-work")
            .expect("agy row")
            .state,
        StoredAccountState::Complete
    );

    // Vibe CLI via Automatic mode.
    let vibe_started = port
        .start(LoginStartRequest {
            provider_id: "vibe-cli".into(),
            account_id: "vibe-work".into(),
            label: "Vibe Work".into(),
            auth_kind: AuthKind::OAuth,
            idempotency_key: "vibe-port-ready".into(),
            device_auth: false,
            reauthenticate: false,
        })
        .expect("vibe start");
    for _ in 0..200 {
        let current = port
            .status(&vibe_started.handle, &vibe_started.binding)
            .expect("status");
        if current.state == LoginState::Ready {
            break;
        }
        runtime.block_on(async { tokio::time::sleep(Duration::from_millis(10)).await });
    }
    assert_eq!(
        port.status(&vibe_started.handle, &vibe_started.binding)
            .expect("final vibe status")
            .state,
        LoginState::Ready
    );
    assert_eq!(
        registry
            .account("vibe-cli", "vibe-work")
            .expect("vibe row")
            .state,
        StoredAccountState::Complete
    );
}

#[test]
fn github_copilot_authorization_url_and_user_code_fail_closed() {
    assert_eq!(
        vendor_authorization_url("github-copilot", "  https://github.com/login/device  "),
        Some("https://github.com/login/device".to_string())
    );
    assert_eq!(
        vendor_authorization_url("github-copilot", "https://github.com:443/login/device"),
        Some("https://github.com/login/device".to_string())
    );
    for rejected in [
        "http://github.com/login/device",
        "https://github.com/login/device/",
        "https://github.com/login/device?user_code=ABCD-1234",
        "https://github.com/login/device#fragment",
        "https://github.com:444/login/device",
        "https://user@github.com/login/device",
        "https://evil.example/login/device",
        "https://github.com.evil.example/login/device",
        "https://github.com/login/oauth/authorize",
        "https://github.com/login/device\x1b[0m",
    ] {
        assert!(
            vendor_authorization_url("github-copilot", rejected).is_none(),
            "should reject: {rejected}"
        );
    }
    assert!(super::valid_device_user_code("ABCD-1234"));
    assert!(super::valid_device_user_code("1234"));
    assert!(!super::valid_device_user_code("ABC"));
    assert!(!super::valid_device_user_code(&"A".repeat(65)));
    assert!(!super::valid_device_user_code("ABCD 1234"));
    assert!(!super::valid_device_user_code("ABCD_1234"));
}

#[test]
fn github_copilot_pending_oauth_publishes_user_code_stores_token_and_cancels() {
    use crate::account_authority::{GeminiLoginPort, LoginPort};
    use crate::model::StoredAccountMaterial;
    use crate::providers::github_copilot::GithubCopilotAdapter;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let dir = tempfile::tempdir().expect("tempdir");
    let data = dir.path().join("data");
    let registry = StoredAccountRegistry::new(crate::paths::stored_accounts_path(&data));
    let runtime = tokio::runtime::Runtime::new().expect("runtime");

    let call_count = Arc::new(AtomicUsize::new(0));
    let transport_calls = Arc::clone(&call_count);
    let copilot = GithubCopilotAdapter::with_home(dir.path().join("home"))
        .with_data_dir(&data)
        .with_credential_store_factory(Arc::new(|| {
            Err(crate::error::Error::CredentialStoreUnavailable(
                "GitHub Copilot OAuth must not touch CredentialStore".to_string(),
            ))
        }))
        .with_device_flow_transport(Arc::new(move |url, _fields| {
            let n = transport_calls.fetch_add(1, Ordering::SeqCst);
            if url.ends_with("/login/device/code") {
                Ok(br#"{"device_code":"FAKE-dev-code","user_code":"WXYZ-9876","verification_uri":"https://github.com/login/device","expires_in":900,"interval":1}"#.to_vec())
            } else if n <= 1 {
                Ok(br#"{"access_token":"FAKE-copilot-oauth-token","token_type":"bearer"}"#.to_vec())
            } else {
                Ok(br#"{"error":"authorization_pending"}"#.to_vec())
            }
        }));

    let service = LoginService::new(
        StoredAccountRegistry::new(registry.metadata_path().to_path_buf()),
        runtime.handle().clone(),
    );
    let port = GeminiLoginPort::new(
        service,
        GeminiCliAdapter::default(),
        ClaudeCodeAdapter::default(),
    )
    .with_copilot_adapter(copilot);

    let started = port
        .start_with_browser_mode(
            LoginStartRequest {
                provider_id: "github-copilot".into(),
                account_id: "copilot-work".into(),
                label: "Copilot Work".into(),
                auth_kind: AuthKind::OAuth,
                idempotency_key: "copilot-ready-key".into(),
                device_auth: false,
                reauthenticate: false,
            },
            LoginBrowserMode::CallerManaged,
        )
        .expect("copilot start");

    let mut observed_auth = None;
    let mut ready = false;
    for _ in 0..300 {
        if observed_auth.is_none() {
            if let Some(auth) = port
                .authorization(&started.handle, &started.binding)
                .expect("authorization")
            {
                observed_auth = Some(auth);
            }
        }
        let status = port
            .status(&started.handle, &started.binding)
            .expect("status");
        if status.state == LoginState::Ready {
            ready = true;
            break;
        }
        runtime.block_on(async { tokio::time::sleep(Duration::from_millis(20)).await });
    }
    assert!(ready, "github-copilot login did not reach Ready");
    let auth = observed_auth.expect("expected device authorization to be published");
    assert_eq!(auth.authorization_url, "https://github.com/login/device");
    assert_eq!(auth.user_code.as_deref(), Some("WXYZ-9876"));
    assert!(auth.expires_at_unix_ms.is_some());
    assert!(port
        .authorization(&started.handle, &started.binding)
        .expect("cleared after ready")
        .is_none());
    let row = registry
        .account("github-copilot", "copilot-work")
        .expect("row");
    assert_eq!(row.state, StoredAccountState::Complete);
    assert_eq!(row.material, StoredAccountMaterial::VendorHome);
    let token_path = data.join("accounts/github-copilot/copilot-work/oauth-token");
    assert_eq!(
        std::fs::read(&token_path).expect("token file"),
        b"FAKE-copilot-oauth-token"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&token_path)
            .expect("token metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "oauth-token must be 0600");
    }

    // Verify cancellation stops polling promptly without storing a token.
    let cancel_copilot = GithubCopilotAdapter::with_home(dir.path().join("home-cancel"))
        .with_data_dir(&data)
        .with_credential_store_factory(Arc::new(|| {
            Err(crate::error::Error::CredentialStoreUnavailable(
                "GitHub Copilot OAuth must not touch CredentialStore".to_string(),
            ))
        }))
        .with_device_flow_transport(Arc::new(move |url, _fields| {
            if url.ends_with("/login/device/code") {
                Ok(br#"{"device_code":"FAKE-dev-cancel","user_code":"CANC-1234","verification_uri":"https://github.com/login/device","expires_in":900,"interval":30}"#.to_vec())
            } else {
                Ok(br#"{"error":"authorization_pending"}"#.to_vec())
            }
        }));
    let cancel_service = LoginService::new(
        StoredAccountRegistry::new(registry.metadata_path().to_path_buf()),
        runtime.handle().clone(),
    );
    let cancel_port = GeminiLoginPort::new(
        cancel_service,
        GeminiCliAdapter::default(),
        ClaudeCodeAdapter::default(),
    )
    .with_copilot_adapter(cancel_copilot);
    let started_cancel = cancel_port
        .start_with_browser_mode(
            LoginStartRequest {
                provider_id: "github-copilot".into(),
                account_id: "copilot-cancel".into(),
                label: "Copilot Cancel".into(),
                auth_kind: AuthKind::OAuth,
                idempotency_key: "copilot-cancel-key".into(),
                device_auth: false,
                reauthenticate: false,
            },
            LoginBrowserMode::CallerManaged,
        )
        .expect("copilot cancel start");
    let mut published = false;
    for _ in 0..100 {
        if let Some(auth) = cancel_port
            .authorization(&started_cancel.handle, &started_cancel.binding)
            .expect("auth")
        {
            assert_eq!(auth.user_code.as_deref(), Some("CANC-1234"));
            published = true;
            break;
        }
        runtime.block_on(async { tokio::time::sleep(Duration::from_millis(10)).await });
    }
    assert!(published, "device code should be published before cancel");
    let cancel_start = std::time::Instant::now();
    cancel_port
        .cancel(&started_cancel.handle, &started_cancel.binding)
        .expect("cancel");
    let mut cancelled = false;
    for _ in 0..100 {
        if cancel_port
            .status(&started_cancel.handle, &started_cancel.binding)
            .expect("status")
            .state
            == LoginState::Cancelled
        {
            cancelled = true;
            break;
        }
        runtime.block_on(async { tokio::time::sleep(Duration::from_millis(10)).await });
    }
    assert!(cancelled, "cancel must transition to Cancelled promptly");
    assert!(
        cancel_start.elapsed() < Duration::from_secs(2),
        "cancellation must not block on the 30s poll interval"
    );
    assert!(
        !data
            .join("accounts/github-copilot/copilot-cancel/oauth-token")
            .exists(),
        "cancelled login must not write oauth-token"
    );
}

#[test]
fn github_copilot_automatic_mode_is_refused_before_registry_registration() {
    use crate::account_authority::{GeminiLoginPort, LoginPort};
    use crate::providers::github_copilot::GithubCopilotAdapter;

    let dir = tempfile::tempdir().expect("tempdir");
    let data = dir.path().join("data");
    std::fs::create_dir_all(&data).expect("data");
    let registry = StoredAccountRegistry::new(paths::stored_accounts_path(&data));
    let runtime = Runtime::new().expect("runtime");

    let copilot = GithubCopilotAdapter::with_home(dir.path().join("home"))
        .with_data_dir(&data)
        .with_credential_store_factory(Arc::new(|| {
            panic!("credential store must never be opened in Automatic mode")
        }))
        .with_device_flow_transport(Arc::new(|_url, _fields| {
            panic!("transport must never be called in Automatic mode")
        }));

    let service = LoginService::new(
        StoredAccountRegistry::new(registry.metadata_path().to_path_buf()),
        runtime.handle().clone(),
    );
    let port = GeminiLoginPort::new(
        service,
        GeminiCliAdapter::default(),
        ClaudeCodeAdapter::default(),
    )
    .with_copilot_adapter(copilot);

    let request = LoginStartRequest {
        provider_id: "github-copilot".into(),
        account_id: "copilot-auto".into(),
        label: "Copilot Auto".into(),
        auth_kind: AuthKind::OAuth,
        idempotency_key: "copilot-auto-key".into(),
        device_auth: false,
        reauthenticate: false,
    };

    let err_start = port
        .start(request.clone())
        .expect_err("automatic start must fail closed");
    assert!(
        matches!(
            err_start,
            crate::error::Error::NotImplemented("automatic browser login for device flow")
        ),
        "unexpected error: {err_start:?}"
    );
    let err_mode = port
        .start_with_browser_mode(request, LoginBrowserMode::Automatic)
        .expect_err("automatic browser mode must fail closed");
    assert!(
        matches!(
            err_mode,
            crate::error::Error::NotImplemented("automatic browser login for device flow")
        ),
        "unexpected error: {err_mode:?}"
    );
    assert!(
        registry.load().expect("registry load").is_empty(),
        "refused automatic start must not register a pending account"
    );
}

#[test]
fn sanitize_login_authorization_enforces_provider_and_user_code_format() {
    use super::{sanitize_login_authorization, valid_login_authorization_user_code};

    let valid = LoginAuthorization {
        authorization_url: "https://github.com/login/device".into(),
        user_code: Some("ABCD-1234".into()),
        expires_at_unix_ms: None,
    };
    assert!(valid_login_authorization_user_code(
        "github-copilot",
        &valid
    ));
    assert!(sanitize_login_authorization("github-copilot", valid.clone()).is_some());
    assert!(valid_login_authorization_user_code("codex-cli", &valid));
    assert!(sanitize_login_authorization("codex-cli", valid.clone()).is_some());
    for non_device in ["claude-code", "antigravity-cli", "gemini-cli", "cursor"] {
        assert!(!valid_login_authorization_user_code(non_device, &valid));
        assert!(sanitize_login_authorization(non_device, valid.clone()).is_none());
    }

    for bad in ["gho_secret_token", "ABCD\n1234", "", "AB", &"A".repeat(65)] {
        for device_provider in ["github-copilot", "codex-cli"] {
            let auth = LoginAuthorization {
                authorization_url: "https://github.com/login/device".into(),
                user_code: Some(bad.to_string()),
                expires_at_unix_ms: None,
            };
            assert!(!valid_login_authorization_user_code(device_provider, &auth));
            assert!(sanitize_login_authorization(device_provider, auth).is_none());
        }
    }
}

#[test]
fn codex_device_authorization_url_and_code_extraction_fail_closed() {
    use super::{extract_codex_device_user_code, vendor_authorization_url};

    let device_url = "https://auth.openai.com/codex/device";
    assert_eq!(
        vendor_authorization_url("codex-cli", device_url),
        Some(device_url.to_string())
    );
    assert_eq!(
        vendor_authorization_url("codex-cli", "   https://auth.openai.com/codex/device  "),
        Some(device_url.to_string())
    );
    for rejected in [
        "http://auth.openai.com/codex/device",
        "https://auth.openai.com/codex/device?foo=bar",
        "https://auth.openai.com/codex/device#frag",
        "https://auth.openai.com/codex/device/",
        "https://auth.openai.com/device",
        "https://auth.openai.com:444/codex/device",
        "https://user@auth.openai.com/codex/device",
        "https://evil.example/codex/device",
    ] {
        assert!(
            vendor_authorization_url("codex-cli", rejected).is_none(),
            "codex-cli must reject {rejected}"
        );
    }
    assert!(vendor_authorization_url("claude-code", device_url).is_none());
    assert!(vendor_authorization_url("github-copilot", device_url).is_none());

    assert_eq!(
        extract_codex_device_user_code("   VN73-N2PIQ  "),
        Some("VN73-N2PIQ".to_string())
    );
    assert_eq!(
        extract_codex_device_user_code("ABCD-1234-EF56"),
        Some("ABCD-1234-EF56".to_string())
    );
    for rejected in [
        "Welcome to Codex [v0.177.4]",
        "v0.177.4",
        "VN73N2PIQ",
        "vn73-n2piq",
        "A-B",
        "-VN73-N2PIQ",
        "VN73--N2PIQ",
        "VN73-N2PIQ-",
        "https://auth.openai.com/codex/device",
        &format!("{}-{}", "A".repeat(17), "B".repeat(4)),
    ] {
        assert!(
            extract_codex_device_user_code(rejected).is_none(),
            "device code extractor must reject {rejected:?}"
        );
    }
}

#[cfg(unix)]
#[tokio::test]
async fn codex_device_handoff_captures_stdout_url_and_code_and_reaps_on_cancel() {
    use super::run_vendor_oauth_device_handoff;

    let (published_tx, mut published_rx) = tokio::sync::mpsc::unbounded_channel();
    let handoff = LoginUrlHandoff::new(move |authorization| {
        published_tx
            .send(authorization.map(|value| value.public))
            .is_ok()
    });
    let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
    let mut command = std::process::Command::new("/bin/sh");
    command.args([
        "-c",
        "test \"$BROWSER\" = /bin/true && test \"$NO_COLOR\" = 1 || exit 7; \
         printf 'Welcome to Codex [v0.177.4]\\n'; \
         printf 'PRE-PROMPT-CODE\\n'; \
         printf 'OpenAI\\x27s command-line coding agent\\n\\n'; \
         printf 'Follow these steps to sign in with ChatGPT using device code authorization:\\n\\n'; \
         printf '1. Open this link in your browser and sign in to your account\\n'; \
         printf '   https://auth.openai.com/codex/device\\n\\n'; \
         printf '2. Enter this one-time code (expires in 15 minutes)\\n'; \
         printf '   VN73-N2PIQ\\n\\n'; \
         printf 'Continue only if you started this login in Codex.\\n'; \
         exec sleep 30",
        "owned-codex-device-fixture",
    ]);
    let task = tokio::spawn(run_vendor_oauth_device_handoff(
        command,
        "codex-cli",
        cancel_rx,
        handoff,
    ));
    let published = tokio::time::timeout(Duration::from_secs(2), published_rx.recv())
        .await
        .expect("bounded device publication")
        .expect("publication")
        .expect("authorization");
    assert_eq!(
        published.authorization_url,
        "https://auth.openai.com/codex/device"
    );
    assert_eq!(published.user_code.as_deref(), Some("VN73-N2PIQ"));
    assert!(published.expires_at_unix_ms.is_some());

    cancel_tx.send(true).expect("cancel owned child");
    let result = tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .expect("bounded kill and reap")
        .expect("task");
    assert!(matches!(result, Err(OAuthLoginRunError::Cancelled)));
    assert!(
        matches!(published_rx.recv().await, Some(None)),
        "producer drop invalidates device authorization"
    );
    assert!(published_rx.recv().await.is_none());
}

#[test]
fn device_auth_refuses_non_codex_and_automatic_mode_before_begin_add() {
    let (_grok_dir, grok_adapter, grok_registry) = grok_oauth_adapter(write_grok_auth_fixture);
    let (_grok_rt, grok_service) = service(&grok_registry);
    let mut grok_req = grok_start_request("grok-dev", "grok-device-key");
    grok_req.device_auth = true;
    let err = grok_service
        .start_pending_oauth_with_browser_mode(
            grok_req,
            &grok_adapter,
            LoginBrowserMode::CallerManaged,
        )
        .expect_err("non-codex device auth must fail closed");
    assert!(
        matches!(
            err,
            crate::error::Error::NotImplemented("device auth login")
        ),
        "unexpected error: {err:?}"
    );
    assert!(
        grok_registry.load().expect("registry").is_empty(),
        "refused non-codex device auth must not register pending account"
    );

    let (_codex_dir, codex_adapter, codex_registry) = codex_oauth_adapter(write_codex_auth_fixture);
    let (_codex_rt, codex_service) = service(&codex_registry);
    let mut codex_req = codex_start_request("codex-dev-auto", "codex-device-auto-key");
    codex_req.device_auth = true;
    let err = codex_service
        .start_pending_oauth_with_browser_mode(
            codex_req,
            &codex_adapter,
            LoginBrowserMode::Automatic,
        )
        .expect_err("automatic browser mode for device auth must fail closed");
    assert!(
        matches!(
            err,
            crate::error::Error::NotImplemented("automatic browser login for device flow")
        ),
        "unexpected error: {err:?}"
    );
    assert!(
        codex_registry.load().expect("registry").is_empty(),
        "refused automatic codex device auth must not register pending account"
    );
}

#[test]
fn device_auth_idempotency_fingerprint_rejects_flag_mismatch() {
    let (_dir, adapter, registry) = codex_cancel_driver_adapter();
    let (_rt, service) = service(&registry);
    let req = codex_start_request("codex-fp", "shared-fp-key");
    let started = service
        .start_pending_oauth_with_browser_mode(
            req.clone(),
            &adapter,
            LoginBrowserMode::CallerManaged,
        )
        .expect("initial start");
    let mut different = req;
    different.device_auth = true;
    let err = service
        .start_pending_oauth_with_browser_mode(different, &adapter, LoginBrowserMode::CallerManaged)
        .expect_err("reusing idempotency key with different device_auth must fail closed");
    assert!(matches!(err, crate::error::Error::ConfigWrite { .. }));
    let _ = service.cancel(&started.handle, &started.binding);
}

#[tokio::test]
async fn codex_adapter_refuses_device_auth_without_handoff() {
    let (_dir, adapter, _registry) = codex_oauth_adapter(write_codex_auth_fixture);
    let (_tx, rx) = tokio::sync::watch::channel(false);
    let result = adapter
        .run_pending_oauth_login_with_device_auth(
            Path::new("/nonexistent"),
            crate::providers::PendingOAuthHomePlan::NeedsInteractiveOAuth,
            rx,
            None,
            true,
        )
        .await;
    assert!(
        matches!(result, Err(OAuthLoginRunError::Failed(_))),
        "device_auth without handoff must fail closed immediately"
    );
}

#[cfg(unix)]
#[test]
fn antigravity_readd_with_leftover_token_runs_interactive_oauth_and_creates_session_marker() {
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static RUNS: AtomicUsize = AtomicUsize::new(0);
    RUNS.store(0, Ordering::SeqCst);

    fn write_agy_token(home: &Path) -> std::io::Result<i32> {
        RUNS.fetch_add(1, Ordering::SeqCst);
        let dir = home.join(".gemini/antigravity-cli");
        std::fs::create_dir_all(&dir)?;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
        let token = dir.join("antigravity-oauth-token-unified");
        std::fs::write(&token, b"FAKE-fresh-agy-token\n")?;
        std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600))?;
        Ok(0)
    }

    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    let data = dir.path().join("data");
    let slot_dir = data.join("accounts/antigravity-cli/agy-readd");
    let session_dir = slot_dir.join(".gemini/antigravity-cli");
    for d in [
        &home,
        &data,
        &data.join("accounts"),
        &data.join("accounts/antigravity-cli"),
        &slot_dir,
        &slot_dir.join(".gemini"),
        &session_dir,
    ] {
        std::fs::create_dir_all(d).expect("mkdir");
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    }
    // Leftover token from a previously deleted/forgotten account, without `-session`.
    let old_token = session_dir.join("antigravity-oauth-token-unified");
    std::fs::write(&old_token, b"FAKE-old-agy-token\n").expect("write old token");
    std::fs::set_permissions(&old_token, std::fs::Permissions::from_mode(0o600)).expect("chmod");

    let registry = StoredAccountRegistry::new(paths::stored_accounts_path(&data));
    let adapter = crate::providers::antigravity_cli::AntigravityCliAdapter::with_home(&home)
        .with_data_dir(&data)
        .with_login_runner(write_agy_token);
    let (rt, service) = service(&registry);
    let started = service
        .start_pending_oauth(
            LoginStartRequest {
                provider_id: "antigravity-cli".into(),
                account_id: "agy-readd".into(),
                label: "Antigravity Re-add".into(),
                auth_kind: AuthKind::OAuth,
                idempotency_key: "agy-readd-leftover".into(),
                device_auth: false,
                reauthenticate: false,
            },
            &adapter,
        )
        .expect("start");
    wait_for_state(&rt, &service, &started, LoginState::Ready);
    assert_eq!(
        RUNS.load(Ordering::SeqCst),
        1,
        "re-adding an Antigravity account with a leftover token must still run interactive OAuth"
    );
    assert!(
        session_dir
            .join("antigravity-oauth-token-unified-session")
            .is_file(),
        "finish_pending_oauth_login must ensure -session companion exists"
    );
}

#[test]
fn reauthenticate_pending_account_transitions_to_complete_including_auth_kind_upgrade() {
    use crate::model::StoredAccountMaterial;
    use crate::providers::github_copilot::GithubCopilotAdapter;

    // 1. Pending Claude OAuth slot retries in place and becomes Complete.
    {
        let (_dir, adapter, registry) = claude_oauth_adapter(write_claude_oauth_fixture);
        let initial = registry
            .begin_add(
                CLAUDE_PROVIDER_ID,
                "retry-claude",
                "Retry Claude",
                AuthKind::OAuth,
                StoredAccountMaterial::VendorHome,
            )
            .expect("begin pending");
        let (rt, service) = service(&registry);
        let mut req = claude_start_request("retry-claude", "reauth-pending-claude");
        req.reauthenticate = true;
        let started = service
            .start_pending_oauth(req, &adapter)
            .expect("reauth start");
        assert_ne!(
            started.binding.account_incarnation,
            initial.account_incarnation
        );
        wait_for_state(&rt, &service, &started, LoginState::Ready);
        let row = registry
            .account(CLAUDE_PROVIDER_ID, "retry-claude")
            .expect("row");
        assert_eq!(row.state, StoredAccountState::Complete);
        assert_eq!(row.auth_kind, AuthKind::OAuth);
    }

    // 2. Pending ApiKey Copilot slot upgrades to OAuth VendorHome in place via reauthenticate: true.
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let data = dir.path().join("data");
        let registry = StoredAccountRegistry::new(paths::stored_accounts_path(&data));
        let initial = registry
            .begin_add(
                "github-copilot",
                "copilot-slot",
                "Copilot Slot",
                AuthKind::ApiKey,
                StoredAccountMaterial::CredentialStore,
            )
            .expect("begin pending api-key");
        let adapter = GithubCopilotAdapter::with_home(dir.path().join("home"))
            .with_data_dir(&data)
            .with_credential_store_factory(Arc::new(|| {
                Err(crate::error::Error::CredentialStoreUnavailable(
                    "GitHub Copilot OAuth re-auth must not touch CredentialStore".to_string(),
                ))
            }))
            .with_device_flow_transport(Arc::new(move |url, _fields| {
                if url.ends_with("/login/device/code") {
                    Ok(br#"{"device_code":"FAKE-reauth-code","user_code":"ABCD-1234","verification_uri":"https://github.com/login/device","expires_in":900,"interval":1}"#.to_vec())
                } else {
                    Ok(br#"{"access_token":"gho_FAKEreauth0123456789","token_type":"bearer"}"#.to_vec())
                }
            }));
        let (rt, service) = service(&registry);
        let started = service
            .start_pending_oauth_with_browser_mode(
                LoginStartRequest {
                    provider_id: "github-copilot".into(),
                    account_id: "copilot-slot".into(),
                    label: "Copilot Slot".into(),
                    auth_kind: AuthKind::OAuth,
                    idempotency_key: "reauth-copilot-upgrade".into(),
                    device_auth: false,
                    reauthenticate: true,
                },
                &adapter,
                LoginBrowserMode::CallerManaged,
            )
            .expect("reauth copilot");
        assert_ne!(
            started.binding.account_incarnation,
            initial.account_incarnation
        );
        wait_for_state(&rt, &service, &started, LoginState::Ready);
        let row = registry
            .account("github-copilot", "copilot-slot")
            .expect("row");
        assert_eq!(row.state, StoredAccountState::Complete);
        assert_eq!(row.auth_kind, AuthKind::OAuth);
        assert_eq!(row.material, StoredAccountMaterial::VendorHome);
        assert_eq!(
            std::fs::read(data.join("accounts/github-copilot/copilot-slot/oauth-token"))
                .expect("token file"),
            b"gho_FAKEreauth0123456789"
        );
    }
}

#[test]
fn reauthenticate_legacy_credential_store_copilot_oauth_upgrades_to_vendor_home() {
    use crate::model::StoredAccountMaterial;
    use crate::providers::github_copilot::GithubCopilotAdapter;

    let dir = tempfile::tempdir().expect("tempdir");
    let data = dir.path().join("data");
    let registry = StoredAccountRegistry::new(paths::stored_accounts_path(&data));
    registry
        .begin_add(
            "github-copilot",
            "legacy-oauth",
            "Legacy OAuth",
            AuthKind::OAuth,
            StoredAccountMaterial::CredentialStore,
        )
        .expect("begin legacy oauth");
    registry
        .complete_add("github-copilot", "legacy-oauth")
        .expect("complete legacy oauth");
    registry
        .select_complete("github-copilot", "legacy-oauth")
        .expect("select legacy oauth");

    // 1. Cancelling re-auth preserves the Complete + selected legacy CredentialStore binding.
    {
        let cancel_adapter = GithubCopilotAdapter::with_home(dir.path().join("home"))
            .with_data_dir(&data)
            .with_credential_store_factory(Arc::new(|| {
                Err(crate::error::Error::CredentialStoreUnavailable(
                    "re-auth must not touch CredentialStore".to_string(),
                ))
            }))
            .with_device_flow_transport(Arc::new(move |url, _fields| {
                if url.ends_with("/login/device/code") {
                    Ok(br#"{"device_code":"FAKE-cancel-legacy","user_code":"CANC-5678","verification_uri":"https://github.com/login/device","expires_in":900,"interval":30}"#.to_vec())
                } else {
                    Ok(br#"{"error":"authorization_pending"}"#.to_vec())
                }
            }));
        let (rt, svc) = service(&registry);
        let started = svc
            .start_pending_oauth_with_browser_mode(
                LoginStartRequest {
                    provider_id: "github-copilot".into(),
                    account_id: "legacy-oauth".into(),
                    label: "Legacy OAuth".into(),
                    auth_kind: AuthKind::OAuth,
                    idempotency_key: "reauth-legacy-cancel".into(),
                    device_auth: false,
                    reauthenticate: true,
                },
                &cancel_adapter,
                LoginBrowserMode::CallerManaged,
            )
            .expect("start cancel reauth");
        svc.cancel(&started.handle, &started.binding)
            .expect("cancel");
        wait_for_state(&rt, &svc, &started, LoginState::Cancelled);
        let row = registry
            .account("github-copilot", "legacy-oauth")
            .expect("row after cancel");
        assert_eq!(row.state, StoredAccountState::Complete);
        assert!(row.is_selected, "selection must be preserved on cancel");
        assert_eq!(
            row.material,
            StoredAccountMaterial::CredentialStore,
            "cancelled re-auth must not prematurely flip material"
        );
    }

    // 2. Completing re-auth writes 0600 oauth-token in VendorHome without opening CredentialStore
    //    and upgrades material to VendorHome while preserving Complete + is_selected.
    {
        let upgrade_adapter = GithubCopilotAdapter::with_home(dir.path().join("home"))
            .with_data_dir(&data)
            .with_credential_store_factory(Arc::new(|| {
                Err(crate::error::Error::CredentialStoreUnavailable(
                    "re-auth must not touch CredentialStore".to_string(),
                ))
            }))
            .with_device_flow_transport(Arc::new(move |url, _fields| {
                if url.ends_with("/login/device/code") {
                    Ok(br#"{"device_code":"FAKE-upgrade-legacy","user_code":"UPGR-9999","verification_uri":"https://github.com/login/device","expires_in":900,"interval":1}"#.to_vec())
                } else {
                    Ok(br#"{"access_token":"gho_FAKEupgraded0123456789","token_type":"bearer"}"#.to_vec())
                }
            }));
        let (rt, svc) = service(&registry);
        let started = svc
            .start_pending_oauth_with_browser_mode(
                LoginStartRequest {
                    provider_id: "github-copilot".into(),
                    account_id: "legacy-oauth".into(),
                    label: "Legacy OAuth".into(),
                    auth_kind: AuthKind::OAuth,
                    idempotency_key: "reauth-legacy-upgrade".into(),
                    device_auth: false,
                    reauthenticate: true,
                },
                &upgrade_adapter,
                LoginBrowserMode::CallerManaged,
            )
            .expect("start upgrade reauth");
        wait_for_state(&rt, &svc, &started, LoginState::Ready);
        let row = registry
            .account("github-copilot", "legacy-oauth")
            .expect("row after upgrade");
        assert_eq!(row.state, StoredAccountState::Complete);
        assert!(row.is_selected, "selection must be preserved on upgrade");
        assert_eq!(row.auth_kind, AuthKind::OAuth);
        assert_eq!(row.material, StoredAccountMaterial::VendorHome);
        let token_path = data.join("accounts/github-copilot/legacy-oauth/oauth-token");
        assert_eq!(
            std::fs::read(&token_path).expect("upgraded token file"),
            b"gho_FAKEupgraded0123456789"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&token_path)
                .expect("token metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
    }
}

#[test]
fn reauthenticate_complete_account_preserves_complete_on_cancel_and_updates_on_success() {
    use crate::model::StoredAccountMaterial;

    // 1. Cancelling re-auth on a Complete + selected account NEVER downgrades it.
    let (_dir, cancel_adapter, registry) = codex_cancel_driver_adapter();
    let initial = registry
        .begin_add(
            CODEX_PROVIDER_ID,
            "work",
            "Work",
            AuthKind::OAuth,
            StoredAccountMaterial::VendorHome,
        )
        .expect("begin");
    registry
        .complete_add(CODEX_PROVIDER_ID, "work")
        .expect("complete");
    registry
        .select_complete(CODEX_PROVIDER_ID, "work")
        .expect("select");

    let (rt, service) = service(&registry);
    let mut cancel_req = codex_start_request("work", "reauth-cancel-key");
    cancel_req.reauthenticate = true;
    let started = service
        .start_pending_oauth(cancel_req, &cancel_adapter)
        .expect("start reauth");
    let _ = service
        .cancel(&started.handle, &started.binding)
        .expect("cancel");
    wait_for_state(&rt, &service, &started, LoginState::Cancelled);
    let after_cancel = registry.account(CODEX_PROVIDER_ID, "work").expect("row");
    assert_eq!(after_cancel.state, StoredAccountState::Complete);
    assert!(
        after_cancel.is_selected,
        "cancelling re-auth must preserve selection"
    );

    // 2. Succeeding re-auth on a Complete + selected account runs fresh OAuth and keeps it Complete + selected.
    let data = registry
        .metadata_path()
        .parent()
        .expect("data dir")
        .to_path_buf();
    let ok_adapter = CodexCliAdapter::with_home(data.parent().expect("root").join("home"))
        .with_data_dir(&data)
        .with_login_runner(write_codex_auth_fixture);
    let mut ok_req = codex_start_request("work", "reauth-ok-key");
    ok_req.reauthenticate = true;
    let started_ok = service
        .start_pending_oauth(ok_req, &ok_adapter)
        .expect("start ok reauth");
    assert_ne!(
        started_ok.binding.account_incarnation,
        initial.account_incarnation
    );
    wait_for_state(&rt, &service, &started_ok, LoginState::Ready);
    let after_ok = registry.account(CODEX_PROVIDER_ID, "work").expect("row");
    assert_eq!(after_ok.state, StoredAccountState::Complete);
    assert!(after_ok.is_selected);
    assert_eq!(
        after_ok.account_incarnation,
        started_ok.binding.account_incarnation
    );
}

#[test]
fn reauthenticate_nonexistent_account_fails_closed_with_unknown_account() {
    let (_dir, adapter, registry) = codex_oauth_adapter(write_codex_auth_fixture);
    let (_rt, service) = service(&registry);
    let mut req = codex_start_request("does-not-exist", "reauth-missing-key");
    req.reauthenticate = true;
    let err = service
        .start_pending_oauth(req, &adapter)
        .expect_err("nonexistent account must fail closed");
    assert!(
        matches!(err, crate::error::Error::UnknownAccount(ref id) if id == "does-not-exist"),
        "expected UnknownAccount, got {err:?}"
    );
    assert!(registry.load().expect("registry").is_empty());
}

#[test]
fn vibe_authorization_url_validates_mistral_pkce_and_loopback_redirect() {
    let valid_127 = "https://auth.mistral.ai/oauth2/auth?response_type=code&client_id=829da7e7-628f-4795-829a-8cca609c76d4&redirect_uri=http%3A%2F%2F127.0.0.1%3A8766%2Fcallback&scope=openid+offline_access+email+profile&state=MDhAH3oXYvqbqsxvkDcxg9c2Q2qDAFxHHl9lF-UGOZQ&nonce=kPZ58A6M7M8z1ayyYenQbu1apojboqkolDDIZwuXUTA&audience=https%3A%2F%2Fapi.mistral.ai&code_challenge=UhTvYv2QFbXgFIRlNyL_d7XQ1cJxw1-y6Fjjfk3GUjU&code_challenge_method=S256";
    assert_eq!(
        vendor_authorization_url("vibe-cli", &format!("  {valid_127}  ")),
        Some(valid_127.to_string())
    );

    let valid_localhost = "https://AUTH.MISTRAL.AI:443/authorize?response_type=code&client_id=test-client&redirect_uri=http%3A%2F%2Flocalhost%3A43123%2Fcallback&state=state123&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256";
    assert!(vendor_authorization_url("vibe-cli", valid_localhost).is_some());

    let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    for rejected in [
        // Wrong scheme / host / port / userinfo / fragment
        format!("http://auth.mistral.ai/oauth2/auth?response_type=code&client_id=cid&redirect_uri=http%3A%2F%2F127.0.0.1%3A8766%2Fcallback&state=s1&code_challenge={challenge}&code_challenge_method=S256"),
        format!("https://evil.example/oauth2/auth?response_type=code&client_id=cid&redirect_uri=http%3A%2F%2F127.0.0.1%3A8766%2Fcallback&state=s1&code_challenge={challenge}&code_challenge_method=S256"),
        format!("https://auth.mistral.ai.evil.example/oauth2/auth?response_type=code&client_id=cid&redirect_uri=http%3A%2F%2F127.0.0.1%3A8766%2Fcallback&state=s1&code_challenge={challenge}&code_challenge_method=S256"),
        format!("https://auth.mistral.ai:8443/oauth2/auth?response_type=code&client_id=cid&redirect_uri=http%3A%2F%2F127.0.0.1%3A8766%2Fcallback&state=s1&code_challenge={challenge}&code_challenge_method=S256"),
        format!("https://user@auth.mistral.ai/oauth2/auth?response_type=code&client_id=cid&redirect_uri=http%3A%2F%2F127.0.0.1%3A8766%2Fcallback&state=s1&code_challenge={challenge}&code_challenge_method=S256"),
        format!("https://auth.mistral.ai/oauth2/auth?response_type=code&client_id=cid&redirect_uri=http%3A%2F%2F127.0.0.1%3A8766%2Fcallback&state=s1&code_challenge={challenge}&code_challenge_method=S256#frag"),
        // Non-authorize paths on auth.mistral.ai
        format!("https://auth.mistral.ai/oauth2/sessions/logout?response_type=code&client_id=cid&redirect_uri=http%3A%2F%2F127.0.0.1%3A8766%2Fcallback&state=s1&code_challenge={challenge}&code_challenge_method=S256"),
        format!("https://auth.mistral.ai/userinfo?response_type=code&client_id=cid&redirect_uri=http%3A%2F%2F127.0.0.1%3A8766%2Fcallback&state=s1&code_challenge={challenge}&code_challenge_method=S256"),
        // Missing or invalid PKCE / OAuth params
        format!("https://auth.mistral.ai/oauth2/auth?response_type=token&client_id=cid&redirect_uri=http%3A%2F%2F127.0.0.1%3A8766%2Fcallback&state=s1&code_challenge={challenge}&code_challenge_method=S256"),
        format!("https://auth.mistral.ai/oauth2/auth?response_type=code&client_id=cid&redirect_uri=http%3A%2F%2F127.0.0.1%3A8766%2Fcallback&state=s1&code_challenge={challenge}&code_challenge_method=plain"),
        "https://auth.mistral.ai/oauth2/auth?response_type=code&client_id=cid&redirect_uri=http%3A%2F%2F127.0.0.1%3A8766%2Fcallback&state=s1&code_challenge=&code_challenge_method=S256".to_string(),
        "https://auth.mistral.ai/oauth2/auth?response_type=code&client_id=cid&redirect_uri=http%3A%2F%2F127.0.0.1%3A8766%2Fcallback&state=s1&code_challenge=too-short&code_challenge_method=S256".to_string(),
        format!("https://auth.mistral.ai/oauth2/auth?response_type=code&client_id=cid&redirect_uri=http%3A%2F%2F127.0.0.1%3A8766%2Fcallback&state=s1&code_challenge={challenge}X&code_challenge_method=S256"),
        format!("https://auth.mistral.ai/oauth2/auth?response_type=code&client_id=&redirect_uri=http%3A%2F%2F127.0.0.1%3A8766%2Fcallback&state=s1&code_challenge={challenge}&code_challenge_method=S256"),
        // Missing or empty state
        format!("https://auth.mistral.ai/oauth2/auth?response_type=code&client_id=cid&redirect_uri=http%3A%2F%2F127.0.0.1%3A8766%2Fcallback&code_challenge={challenge}&code_challenge_method=S256"),
        format!("https://auth.mistral.ai/oauth2/auth?response_type=code&client_id=cid&redirect_uri=http%3A%2F%2F127.0.0.1%3A8766%2Fcallback&state=&code_challenge={challenge}&code_challenge_method=S256"),
        // Non-callback / non-loopback or malformed redirect_uri
        format!("https://auth.mistral.ai/oauth2/auth?response_type=code&client_id=cid&redirect_uri=https%3A%2F%2Fevil.example%2Fcallback&state=s1&code_challenge={challenge}&code_challenge_method=S256"),
        format!("https://auth.mistral.ai/oauth2/auth?response_type=code&client_id=cid&redirect_uri=http%3A%2F%2F127.0.0.1%2Fcallback&state=s1&code_challenge={challenge}&code_challenge_method=S256"),
        format!("https://auth.mistral.ai/oauth2/auth?response_type=code&client_id=cid&redirect_uri=http%3A%2F%2F127.0.0.1%3A0%2Fcallback&state=s1&code_challenge={challenge}&code_challenge_method=S256"),
        format!("https://auth.mistral.ai/oauth2/auth?response_type=code&client_id=cid&redirect_uri=http%3A%2F%2F127.0.0.1%3A8766%2Fother&state=s1&code_challenge={challenge}&code_challenge_method=S256"),
        format!("https://auth.mistral.ai/oauth2/auth?response_type=code&client_id=cid&redirect_uri=http%3A%2F%2Fuser%40127.0.0.1%3A8766%2Fcallback&state=s1&code_challenge={challenge}&code_challenge_method=S256"),
        format!("https://auth.mistral.ai/oauth2/auth?response_type=code&client_id=cid&redirect_uri=http%3A%2F%2F127.0.0.1%3A8766%2Fcallback%23frag&state=s1&code_challenge={challenge}&code_challenge_method=S256"),
        // Secret, unknown, or disallowed query parameters
        format!("https://auth.mistral.ai/oauth2/auth?response_type=code&client_id=cid&redirect_uri=http%3A%2F%2F127.0.0.1%3A8766%2Fcallback&state=s1&code_challenge={challenge}&code_challenge_method=S256&code=leaked"),
        format!("https://auth.mistral.ai/oauth2/auth?response_type=code&client_id=cid&redirect_uri=http%3A%2F%2F127.0.0.1%3A8766%2Fcallback&state=s1&code_challenge={challenge}&code_challenge_method=S256&code_verifier=secret-verifier"),
        format!("https://auth.mistral.ai/oauth2/auth?response_type=code&client_id=cid&redirect_uri=http%3A%2F%2F127.0.0.1%3A8766%2Fcallback&state=s1&code_challenge={challenge}&code_challenge_method=S256&post_logout_redirect_uri=https%3A%2F%2Fevil.example"),
        format!("https://auth.mistral.ai/oauth2/auth?response_type=code&client_id=cid&redirect_uri=http%3A%2F%2F127.0.0.1%3A8766%2Fcallback&state=s1&code_challenge={challenge}&code_challenge_method=S256&return_to=https%3A%2F%2Fevil.example"),
        // Control characters / whitespace
        format!("https://auth.mistral.ai/oauth2/auth?response_type=code&client_id=cid&redirect_uri=http%3A%2F%2F127.0.0.1%3A8766%2Fcallback&state=s1&code_challenge={challenge}&code_challenge_method=S256\x1b[0m"),
        format!("https://auth.mistral.ai/oauth2/auth?response_type=code&client_id=cid&redirect_uri=http%3A%2F%2F127.0.0.1%3A8766%2Fcallback&state=s1&code_challenge={challenge}&code_challenge_method=S256 extra"),
    ] {
        assert_eq!(
            vendor_authorization_url("vibe-cli", &rejected),
            None,
            "must reject {rejected}"
        );
    }
}

#[cfg(unix)]
#[test]
fn vibe_oauth_handoff_captures_stdout_authorization_url() {
    let runtime = Runtime::new().expect("runtime");
    let expected = "https://auth.mistral.ai/oauth2/auth?response_type=code&client_id=829da7e7-628f-4795-829a-8cca609c76d4&redirect_uri=http%3A%2F%2F127.0.0.1%3A8766%2Fcallback&state=state123&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256";
    let mut command = std::process::Command::new("/bin/sh");
    command
        .arg("-c")
        .arg(format!("printf '%s\\n' '{expected}'"));
    let published = Arc::new(Mutex::new(None::<String>));
    let slot = Arc::clone(&published);
    let handoff = LoginUrlHandoff::new(move |authorization| {
        if let Some(auth) = authorization {
            *slot.lock().expect("slot") = Some(auth.public.authorization_url);
        }
        true
    });
    let (_cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
    assert!(runtime
        .block_on(run_vendor_oauth_handoff(
            command, "vibe-cli", cancel_rx, handoff,
        ))
        .is_ok());
    assert_eq!(published.lock().expect("slot").as_deref(), Some(expected));
}

#[test]
fn fireworks_authorization_requires_pinned_https_and_public_material() {
    for host in ["fireworks.ai", "app.fireworks.ai", "nexus.fireworks.ai"] {
        let url = format!("https://{host}/authorize?state=FAKE-state");
        assert_eq!(
            vendor_authorization_url("fireworks-nexus", &format!("Visit {url}")),
            Some(url)
        );
    }
    for url in [
        "http://fireworks.ai/login",
        "https://fireworks.ai:444/login",
        "https://fireworks.ai.example.org/",
        "https://other@fireworks.ai/",
        "https://@fireworks.ai/",
        "https://app.fireworks.ai/?access_token=FAKE-invalid",
        "https://nexus.fireworks.ai/#token=FAKE-invalid",
    ] {
        assert!(vendor_authorization_url("fireworks-nexus", url).is_none());
    }
}

#[cfg(unix)]
#[test]
fn fireworks_login_service_cancels_and_replays_without_committing() {
    use crate::providers::fireworks_nexus::FireworksNexusAdapter;
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let registry = StoredAccountRegistry::new(paths::stored_accounts_path(&data));
    let (runtime, service) = service(&registry);
    let adapter = FireworksNexusAdapter::with_home(dir.path())
        .with_data_dir(&data)
        .with_oauth_login_runner(Arc::new(|| {
            let mut cmd = std::process::Command::new("/bin/sh");
            let script = "echo https://fireworks.ai.example.org/; echo https://app.fireworks.ai/login; exec /bin/sleep 10";
            cmd.args(["-c",script]);
            cmd
        }));
    let mut request = start_request("work", "fireworks-cancel");
    request.provider_id = "fireworks-nexus".into();
    let start = || {
        service
            .start_pending_oauth_with_browser_mode(
                request.clone(),
                &adapter,
                LoginBrowserMode::CallerManaged,
            )
            .unwrap()
    };
    let status = start();
    assert_eq!(start().handle, status.handle);
    let auth = (0..200)
        .find_map(|_| {
            thread::sleep(Duration::from_millis(10));
            service
                .authorization(&status.handle, &status.binding)
                .unwrap()
        })
        .unwrap();
    assert_eq!(auth.authorization_url, "https://app.fireworks.ai/login");
    service.cancel(&status.handle, &status.binding).unwrap();
    wait_for_state(&runtime, &service, &status, LoginState::Cancelled);
    assert!(service
        .authorization(&status.handle, &status.binding)
        .unwrap()
        .is_none());
    assert!(registry.complete("fireworks-nexus", "work").is_err());
}
