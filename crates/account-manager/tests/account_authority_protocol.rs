//! Headless account-authority protocol v1 contract tests.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use coding_agent_manager_lib::account_authority::{
    authority_id_for, decode_request, dispatch, map_core_error, AuthorityContext,
    AuthorityServerConfig, ErrorCode, GeminiLoginPort, LoginPort, StoredAccountRegistry,
    ADVERTISED_OPERATIONS, PROTOCOL_VERSION,
};
#[cfg(not(unix))]
use coding_agent_manager_lib::account_authority::{
    listen, ListenError, SafeSocketPath, SocketPathError,
};
use coding_agent_manager_lib::error::Error;
use coding_agent_manager_lib::login::{
    LoginAccountBinding, LoginAuthorization, LoginBrowserMode, LoginHandle, LoginService,
    LoginStartRequest, LoginState, LoginStatus,
};
use coding_agent_manager_lib::model::{
    Account, AuthKind, InstallState, Maturity, ProviderDescriptor, StoredAccountMaterial,
    StoredAccountState,
};
use coding_agent_manager_lib::paths::stored_accounts_path;
use coding_agent_manager_lib::providers::{
    antigravity_cli::AntigravityCliAdapter, claude_code::ClaudeCodeAdapter, cursor::CursorAdapter,
    gemini_cli::GeminiCliAdapter, vibe_cli::VibeCliAdapter, ProviderAdapter,
};

struct ActivateProbeAdapter {
    activated: Arc<AtomicBool>,
    local_accounts: Vec<Account>,
}

impl ProviderAdapter for ActivateProbeAdapter {
    fn id(&self) -> &'static str {
        "gemini-cli"
    }

    fn descriptor(&self) -> ProviderDescriptor {
        ProviderDescriptor {
            id: "gemini-cli".to_string(),
            display_name: "Gemini".to_string(),
            vendor: "test".to_string(),
            auth_kinds: vec![AuthKind::OAuth],
            maturity: Maturity::Experimental,
            install_state: InstallState::Unknown,
            capabilities: Vec::new(),
        }
    }

    fn config_paths(&self) -> Vec<std::path::PathBuf> {
        Vec::new()
    }

    fn detect(&self) -> InstallState {
        InstallState::Unknown
    }

    fn list_accounts(&self) -> coding_agent_manager_lib::error::Result<Vec<Account>> {
        Ok(self.local_accounts.clone())
    }

    fn activate_account(&self, _account_id: &str) -> coding_agent_manager_lib::error::Result<()> {
        self.activated.store(true, Ordering::SeqCst);
        Ok(())
    }
}

struct FakeLogin {
    starts: Mutex<Vec<LoginStartRequest>>,
    by_key: Mutex<std::collections::HashMap<String, (LoginStartRequest, LoginStatus)>>,
}

impl FakeLogin {
    fn new() -> Self {
        Self {
            starts: Mutex::new(Vec::new()),
            by_key: Mutex::new(std::collections::HashMap::new()),
        }
    }
}

impl LoginPort for FakeLogin {
    fn start(
        &self,
        request: LoginStartRequest,
    ) -> coding_agent_manager_lib::error::Result<LoginStatus> {
        self.starts.lock().expect("starts").push(request.clone());
        let mut by_key = self.by_key.lock().expect("by_key");
        if let Some((previous, status)) = by_key.get(&request.idempotency_key) {
            if previous != &request {
                return Err(Error::ConfigWrite {
                    provider: request.provider_id,
                    reason: "idempotency key was reused with a different login request".to_string(),
                });
            }
            return Ok(status.clone());
        }
        let status = LoginStatus {
            handle: serde_json::from_str("\"login-handle-1\"").expect("handle"),
            binding: LoginAccountBinding {
                provider_id: request.provider_id.clone(),
                account_id: request.account_id.clone(),
                account_incarnation: "0123456789abcdef0123456789abcdef".to_string(),
            },
            state: LoginState::WaitingForUser,
            failure_reason: None,
        };
        by_key.insert(request.idempotency_key.clone(), (request, status.clone()));
        Ok(status)
    }

    fn status(
        &self,
        handle: &LoginHandle,
        binding: &LoginAccountBinding,
    ) -> coding_agent_manager_lib::error::Result<LoginStatus> {
        let by_key = self.by_key.lock().expect("by_key");
        if let Some((_, status)) = by_key
            .values()
            .find(|(_, status)| status.handle == *handle && status.binding == *binding)
        {
            return Ok(status.clone());
        }
        Ok(LoginStatus {
            handle: handle.clone(),
            binding: binding.clone(),
            state: LoginState::Unknown,
            failure_reason: None,
        })
    }

    fn cancel(
        &self,
        handle: &LoginHandle,
        binding: &LoginAccountBinding,
    ) -> coding_agent_manager_lib::error::Result<LoginStatus> {
        self.status(handle, binding)
    }
}

fn isolated_registry() -> (tempfile::TempDir, StoredAccountRegistry) {
    let dir = tempfile::tempdir().expect("tempdir");
    let data = dir.path().join("data");
    std::fs::create_dir_all(&data).expect("data");
    let registry = StoredAccountRegistry::new(stored_accounts_path(&data));
    (dir, registry)
}

fn local_observation_account() -> Account {
    Account {
        id: "on-disk-local".to_string(),
        provider_id: "gemini-cli".to_string(),
        label: "Local observation".to_string(),
        masked_identity: None,
        auth_kind: AuthKind::OAuth,
        is_active: false,
        is_selected_for_launch: false,
        is_stored: false,
        is_incomplete: false,
        expires_at: None,
        account_incarnation: None,
    }
}

fn context_with_probe(
    registry: StoredAccountRegistry,
    activated: Arc<AtomicBool>,
) -> AuthorityContext {
    let adapter = Arc::new(ActivateProbeAdapter {
        activated,
        local_accounts: vec![local_observation_account()],
    });
    AuthorityContext::new(registry)
        .without_registry_fallback()
        .with_adapter(adapter)
}

fn seed_complete(registry: &StoredAccountRegistry, account_id: &str) -> String {
    let account = registry
        .begin_add(
            "gemini-cli",
            account_id,
            account_id,
            AuthKind::OAuth,
            StoredAccountMaterial::VendorHome,
        )
        .expect("begin");
    registry
        .complete_add("gemini-cli", account_id)
        .expect("complete");
    account.account_incarnation
}

fn dispatch_json(ctx: &AuthorityContext, json: &str) -> serde_json::Value {
    let decoded = decode_request(json.as_bytes()).expect("decode");
    let response = dispatch(ctx, &decoded);
    serde_json::to_value(response).expect("response json")
}

#[cfg(not(unix))]
#[test]
fn unix_authority_listen_is_unsupported_on_this_platform() {
    let (_dir, registry) = isolated_registry();
    let config = AuthorityServerConfig::new(AuthorityContext::new(registry)).expect("config");
    match listen(SafeSocketPath::unsupported_platform(), config) {
        Err(ListenError::SocketPath(SocketPathError::UnsupportedPlatform)) => {}
        Err(error) => panic!("unexpected listen error: {error:?}"),
        Ok(_) => panic!("expected listen to fail on this platform"),
    }
}

#[test]
fn decode_unknown_duplicate_and_version_are_refused() {
    let unknown = decode_request(
        br#"{"protocolVersion":1,"requestId":"r1","operation":"authority.describe","extra":true}"#,
    )
    .expect_err("unknown field");
    assert_eq!(unknown.code, ErrorCode::InvalidRequest);
    assert_eq!(unknown.request_id, "r1");

    let duplicate = decode_request(
        br#"{"protocolVersion":1,"protocolVersion":1,"requestId":"r1","operation":"authority.describe"}"#,
    )
    .expect_err("duplicate");
    assert_eq!(duplicate.code, ErrorCode::InvalidRequest);

    let version = decode_request(
        br#"{"protocolVersion":2,"requestId":"r2","operation":"authority.describe"}"#,
    )
    .expect_err("version");
    assert_eq!(version.code, ErrorCode::UnsupportedVersion);
    assert_eq!(version.request_id, "r2");
}

fn operation_prepare_body() -> serde_json::Value {
    serde_json::json!({
        "protocolVersion": PROTOCOL_VERSION,
        "requestId": "prep",
        "operation": "operation.prepare",
        "binding": {
            "providerId": "gemini-cli",
            "accountId": "work",
            "accountIncarnation": "inc-1",
            "selectionRevision": 1
        },
        "operationKind": "work-proposal",
        "modelId": "gemini-2.5-pro",
        "reasoningEffort": "high",
        "prompt": "propose the next edit",
        "context": "",
        "callerPolicyDigest": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "admissionRequirements": [],
        "idempotencyKey": "prep-1"
    })
}

#[test]
fn decode_refuses_operation_prepare_without_closed_fields() {
    let error = decode_request(
        br#"{"protocolVersion":1,"requestId":"prep","operation":"operation.prepare"}"#,
    )
    .expect_err("missing prepare fields");
    assert_eq!(error.code, ErrorCode::InvalidRequest);
    assert_eq!(error.request_id, "prep");
}

#[test]
fn dispatch_refuses_well_formed_operation_prepare_until_advertised() {
    let (_dir, registry) = isolated_registry();
    let ctx = AuthorityContext::new(registry).without_registry_fallback();
    let decoded = decode_request(operation_prepare_body().to_string().as_bytes())
        .expect("well-formed prepare decodes");
    let response = serde_json::to_value(dispatch(&ctx, &decoded)).expect("json");
    assert_eq!(response["error"]["code"], "unsupported-operation");
    assert_eq!(
        response["error"]["message"],
        "operation.prepare is not advertised until a provider \
advertises work-proposal tool restrictions"
    );
    assert!(response["result"].is_null());
    assert!(!ADVERTISED_OPERATIONS.contains(&"operation.prepare"));
}

const OPERATION_DIGEST: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn operation_lifecycle_body(operation: &str) -> serde_json::Value {
    serde_json::json!({
        "protocolVersion": PROTOCOL_VERSION,
        "requestId": operation,
        "operation": operation,
        "handle": "opaque-handle",
        "digest": OPERATION_DIGEST,
    })
}

#[test]
fn decode_refuses_operation_lifecycle_without_closed_fields() {
    for operation in ["operation.start", "operation.status", "operation.cancel"] {
        let error = decode_request(
            format!(
                r#"{{"protocolVersion":1,"requestId":"{operation}","operation":"{operation}"}}"#
            )
            .as_bytes(),
        )
        .expect_err("missing lifecycle fields");
        assert_eq!(error.code, ErrorCode::InvalidRequest);
        assert_eq!(error.request_id, operation);
    }
}

#[test]
fn decode_accepts_operation_lifecycle_handle_and_digest() {
    for operation in ["operation.start", "operation.status", "operation.cancel"] {
        decode_request(operation_lifecycle_body(operation).to_string().as_bytes())
            .unwrap_or_else(|_| panic!("well-formed {operation} decodes"));
    }
}

#[test]
fn dispatch_refuses_well_formed_operation_lifecycle_until_advertised() {
    let (_dir, registry) = isolated_registry();
    let ctx = AuthorityContext::new(registry).without_registry_fallback();
    for operation in ["operation.start", "operation.status", "operation.cancel"] {
        let decoded = decode_request(operation_lifecycle_body(operation).to_string().as_bytes())
            .expect("decode");
        let response = serde_json::to_value(dispatch(&ctx, &decoded)).expect("json");
        assert_eq!(response["error"]["code"], "unsupported-operation");
        assert_eq!(
            response["error"]["message"],
            format!(
                "{operation} is not advertised until a provider \
advertises work-proposal tool restrictions"
            )
        );
        assert!(response["result"].is_null());
        assert!(!ADVERTISED_OPERATIONS.contains(&operation));
    }
}

#[test]
fn operation_lifecycle_operations_stay_unadvertised() {
    assert_eq!(ADVERTISED_OPERATIONS.len(), 11);
    for operation in [
        "operation.prepare",
        "operation.start",
        "operation.status",
        "operation.cancel",
    ] {
        assert!(!ADVERTISED_OPERATIONS.contains(&operation));
    }
}

#[test]
fn decode_refuses_operation_prepare_with_unknown_kind_or_digest() {
    let mut kind = operation_prepare_body();
    kind["operationKind"] = serde_json::json!("reset-probe");
    let kind_error = decode_request(kind.to_string().as_bytes()).expect_err("kind");
    assert_eq!(kind_error.code, ErrorCode::InvalidRequest);

    let mut digest = operation_prepare_body();
    digest["callerPolicyDigest"] = serde_json::json!("not-a-digest");
    let digest_error = decode_request(digest.to_string().as_bytes()).expect_err("digest");
    assert_eq!(digest_error.code, ErrorCode::InvalidRequest);
}

#[test]
fn dispatch_refuses_unknown_login_start() {
    let (_dir, registry) = isolated_registry();
    let login = Arc::new(FakeLogin::new());
    let ctx = AuthorityContext::new(registry)
        .without_registry_fallback()
        .with_login(Arc::clone(&login) as Arc<dyn LoginPort>);
    let body = serde_json::json!({
        "protocolVersion": PROTOCOL_VERSION,
        "requestId": "login",
        "operation": "login.start",
        "providerId": "not-a-provider",
        "accountId": "work",
        "label": "Work",
        "authKind": "oauth",
        "idempotencyKey": "key-1"
    });
    let response = dispatch_json(&ctx, &body.to_string());
    assert_eq!(response["error"]["code"], "unsupported-operation");
    assert_eq!(
        response["error"]["message"],
        "login.start is implemented for Gemini, Codex, Claude, Grok, Cursor, GitHub Copilot, Antigravity, and Vibe only"
    );
    assert!(login.starts.lock().expect("starts").is_empty());
}

#[test]
fn dispatch_accepts_claude_and_cursor_login_start() {
    let (_dir, registry) = isolated_registry();
    let login = Arc::new(FakeLogin::new());
    let ctx = AuthorityContext::new(registry)
        .without_registry_fallback()
        .with_login(Arc::clone(&login) as Arc<dyn LoginPort>);
    for provider_id in ["claude-code", "cursor", "github-copilot"] {
        let body = serde_json::json!({
            "protocolVersion": PROTOCOL_VERSION,
            "requestId": "login",
            "operation": "login.start",
            "providerId": provider_id,
            "accountId": "work",
            "label": "Work",
            "authKind": "oauth",
            "idempotencyKey": format!("key-{provider_id}")
        });
        let response = dispatch_json(&ctx, &body.to_string());
        assert!(response["error"].is_null(), "{provider_id}");
        assert_eq!(response["result"]["handle"], "login-handle-1");
        assert_eq!(response["result"]["state"], "waiting-for-user");
        assert_eq!(
            response["result"]["binding"]["providerId"], provider_id,
            "{provider_id}"
        );
    }
    assert_eq!(login.starts.lock().expect("starts").len(), 3);
}

fn write_claude_managed_oauth(home: &std::path::Path) -> std::io::Result<i32> {
    const FIXTURE: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/claude-code/managed-oauth"
    );
    let src = std::path::Path::new(FIXTURE);
    std::fs::copy(
        src.join(".credentials.json"),
        home.join(".credentials.json"),
    )?;
    std::fs::copy(src.join(".claude.json"), home.join(".claude.json"))?;
    Ok(0)
}

#[test]
fn production_login_port_starts_claude_code() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    let data = dir.path().join("data");
    std::fs::create_dir_all(home.join(".claude")).expect("home");
    std::fs::create_dir_all(&data).expect("data");
    let claude = ClaudeCodeAdapter::with_home(&home)
        .with_data_dir(&data)
        .with_login_runner(write_claude_managed_oauth);
    let registry = StoredAccountRegistry::new(stored_accounts_path(&data));
    let runtime = tokio::runtime::Runtime::new().expect("runtime");
    let service = LoginService::new(
        StoredAccountRegistry::new(registry.metadata_path().to_path_buf()),
        runtime.handle().clone(),
    );
    let ctx = AuthorityContext::new(registry).without_registry_fallback();
    let config = AuthorityServerConfig::new(ctx)
        .expect("config")
        .with_login_port(Arc::new(GeminiLoginPort::new(
            service,
            GeminiCliAdapter::default(),
            claude,
        )));
    let body = serde_json::json!({
        "protocolVersion": PROTOCOL_VERSION,
        "requestId": "login",
        "operation": "login.start",
        "providerId": "claude-code",
        "accountId": "work",
        "label": "Work",
        "authKind": "oauth",
        "idempotencyKey": "key-claude-code"
    });
    let response = dispatch_json(&config.context, &body.to_string());
    assert!(response["error"].is_null(), "{response}");
    assert_eq!(response["result"]["state"], "waiting-for-user");
    assert_eq!(response["result"]["binding"]["providerId"], "claude-code");
}

#[test]
fn production_login_port_supports_antigravity_vibe_and_claude_browser_modes() {
    fn fake_antigravity_login(home: &std::path::Path) -> std::io::Result<i32> {
        use std::io::Write;
        let dir = home.join(".gemini/antigravity-cli");
        std::fs::create_dir_all(&dir)?;
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut token = options.open(dir.join("antigravity-oauth-token-unified"))?;
        token.write_all(b"FAKE-antigravity-token\n")?;
        Ok(0)
    }

    fn fake_vibe_login(home: &std::path::Path) -> std::io::Result<i32> {
        use std::io::Write;
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut token = options.open(home.join("oidc_tokens.json"))?;
        token.write_all(br#"{"access_token":"FAKE-vibe-token"}"#)?;
        Ok(0)
    }

    let (dir, registry) = isolated_registry();
    let home = dir.path().join("home");
    let data = dir.path().join("data");
    let cwd = dir.path().join("cwd");
    std::fs::create_dir_all(home.join(".claude")).expect("home");
    std::fs::create_dir_all(&cwd).expect("cwd");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for path in [&home, &data, &cwd] {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
                .expect("private fixture directory");
        }
    }
    let claude = ClaudeCodeAdapter::with_home(&home)
        .with_data_dir(&data)
        .with_login_runner(write_claude_managed_oauth);
    let antigravity = AntigravityCliAdapter::with_home(&home)
        .with_data_dir(&data)
        .with_working_directory(&cwd)
        .with_login_runner(fake_antigravity_login);
    let vibe = VibeCliAdapter::with_home(&home)
        .with_data_dir(&data)
        .with_working_directory(&cwd)
        .with_login_runner(fake_vibe_login);
    let runtime = tokio::runtime::Runtime::new().expect("runtime");
    let service = LoginService::new(
        StoredAccountRegistry::new(registry.metadata_path().to_path_buf()),
        runtime.handle().clone(),
    );
    let ctx = AuthorityContext::new(registry).without_registry_fallback();
    let config = AuthorityServerConfig::new(ctx)
        .expect("config")
        .with_login_port(Arc::new(
            GeminiLoginPort::new(service, GeminiCliAdapter::default(), claude)
                .with_antigravity_adapter(antigravity)
                .with_vibe_adapter(vibe),
        ));

    // Vibe reaches GeminiLoginPort over protocol and refuses caller-managed browser mode.
    let vibe_caller_managed = serde_json::json!({
        "protocolVersion": PROTOCOL_VERSION,
        "requestId": "login-vibe-cm",
        "operation": "login.start",
        "providerId": "vibe-cli",
        "accountId": "work",
        "label": "Work",
        "authKind": "oauth",
        "idempotencyKey": "key-vibe-cm",
        "browserMode": "caller-managed"
    });
    let refused = dispatch_json(&config.context, &vibe_caller_managed.to_string());
    assert_eq!(refused["error"]["code"], "unsupported-operation");
    assert_eq!(refused["error"]["message"], "operation is not implemented");
    assert!(config.context.registry.load().expect("metadata").is_empty());

    // Vibe succeeds in automatic mode, and Antigravity + Claude accept caller-managed mode.
    for (provider_id, browser_mode, key) in [
        ("vibe-cli", None, "key-vibe-auto"),
        ("antigravity-cli", Some("caller-managed"), "key-agy-cm"),
        ("claude-code", Some("caller-managed"), "key-claude-cm"),
    ] {
        let mut body = serde_json::json!({
            "protocolVersion": PROTOCOL_VERSION,
            "requestId": format!("login-{provider_id}"),
            "operation": "login.start",
            "providerId": provider_id,
            "accountId": "work",
            "label": "Work",
            "authKind": "oauth",
            "idempotencyKey": key
        });
        if let Some(mode) = browser_mode {
            body.as_object_mut()
                .expect("object")
                .insert("browserMode".to_string(), serde_json::json!(mode));
        }
        let started = dispatch_json(&config.context, &body.to_string());
        assert!(started["error"].is_null(), "{provider_id}: {started}");
        assert_eq!(started["result"]["state"], "waiting-for-user");
        assert_eq!(started["result"]["binding"]["providerId"], provider_id);

        let status_body = serde_json::json!({
            "protocolVersion": PROTOCOL_VERSION,
            "requestId": format!("status-{provider_id}"),
            "operation": "login.status",
            "handle": started["result"]["handle"],
            "binding": started["result"]["binding"]
        });
        let mut ready = false;
        for _ in 0..200 {
            let status = dispatch_json(&config.context, &status_body.to_string());
            assert!(status["error"].is_null(), "{provider_id}: {status}");
            if status["result"]["state"] == "ready" {
                ready = true;
                break;
            }
            runtime.block_on(async {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            });
        }
        assert!(
            ready,
            "{provider_id} login did not complete within 200 polls"
        );
    }
}

#[test]
fn production_login_port_starts_cursor_and_github_copilot() {
    fn fake_cursor_login(home: &std::path::Path) -> std::io::Result<i32> {
        use std::io::Write;

        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut auth = options.open(home.join(".cursor/auth.json"))?;
        auth.write_all(b"FAKE-cursor-oauth-fixture\n")?;
        Ok(0)
    }

    let (dir, registry) = isolated_registry();
    let home = dir.path().join("home");
    let data = dir.path().join("data");
    let cwd = dir.path().join("cwd");
    std::fs::create_dir_all(&home).expect("home");
    std::fs::create_dir_all(&cwd).expect("cwd");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for path in [&home, &data, &cwd] {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
                .expect("private fixture directory");
        }
    }
    let program = cwd.join("fixture-cursor-agent-must-not-run");
    assert!(!program.exists());
    let managed_home = data.join("accounts/cursor/work");
    assert!(!managed_home.exists());
    let cursor = CursorAdapter::with_home(&home)
        .with_data_dir(&data)
        .with_working_directory(&cwd)
        .with_program(&program)
        .with_login_runner(fake_cursor_login);
    let runtime = tokio::runtime::Runtime::new().expect("runtime");
    let service = LoginService::new(
        StoredAccountRegistry::new(registry.metadata_path().to_path_buf()),
        runtime.handle().clone(),
    );
    let copilot =
        coding_agent_manager_lib::providers::github_copilot::GithubCopilotAdapter::with_home(
            dir.path().join("copilot-home"),
        )
        .with_data_dir(&data)
        .with_credential_store_factory(Arc::new(|| {
            #[derive(Default)]
            struct InMemoryStore(
                std::sync::Mutex<
                    std::collections::HashMap<
                        coding_agent_manager_lib::storage::SecretRef,
                        Vec<u8>,
                    >,
                >,
            );
            impl coding_agent_manager_lib::storage::CredentialStore for InMemoryStore {
                fn id(&self) -> &'static str {
                    "protocol-test-memory"
                }
                fn is_available(&self) -> bool {
                    true
                }
                fn put(
                    &self,
                    key: &coding_agent_manager_lib::storage::SecretRef,
                    secret: &coding_agent_manager_lib::storage::Secret,
                ) -> coding_agent_manager_lib::error::Result<()> {
                    self.0
                        .lock()
                        .expect("lock")
                        .insert(key.clone(), secret.expose().to_vec());
                    Ok(())
                }
                fn get(
                    &self,
                    key: &coding_agent_manager_lib::storage::SecretRef,
                ) -> coding_agent_manager_lib::error::Result<
                    Option<coding_agent_manager_lib::storage::Secret>,
                > {
                    Ok(self
                        .0
                        .lock()
                        .expect("lock")
                        .get(key)
                        .map(|bytes| coding_agent_manager_lib::storage::Secret::new(bytes.clone())))
                }
                fn delete(
                    &self,
                    key: &coding_agent_manager_lib::storage::SecretRef,
                ) -> coding_agent_manager_lib::error::Result<()> {
                    self.0.lock().expect("lock").remove(key);
                    Ok(())
                }
            }
            static SHARED: std::sync::OnceLock<Arc<InMemoryStore>> = std::sync::OnceLock::new();
            let shared = Arc::clone(SHARED.get_or_init(|| Arc::new(InMemoryStore::default())));
            struct SharedRef(Arc<InMemoryStore>);
            impl coding_agent_manager_lib::storage::CredentialStore for SharedRef {
                fn id(&self) -> &'static str {
                    self.0.id()
                }
                fn is_available(&self) -> bool {
                    self.0.is_available()
                }
                fn put(
                    &self,
                    key: &coding_agent_manager_lib::storage::SecretRef,
                    secret: &coding_agent_manager_lib::storage::Secret,
                ) -> coding_agent_manager_lib::error::Result<()> {
                    self.0.put(key, secret)
                }
                fn get(
                    &self,
                    key: &coding_agent_manager_lib::storage::SecretRef,
                ) -> coding_agent_manager_lib::error::Result<
                    Option<coding_agent_manager_lib::storage::Secret>,
                > {
                    self.0.get(key)
                }
                fn delete(
                    &self,
                    key: &coding_agent_manager_lib::storage::SecretRef,
                ) -> coding_agent_manager_lib::error::Result<()> {
                    self.0.delete(key)
                }
            }
            Ok(Box::new(SharedRef(shared)))
        }))
        .with_device_flow_transport(Arc::new(|url, _fields| {
            if url.ends_with("/login/device/code") {
                Ok(br#"{"device_code":"FAKE-proto-dev","user_code":"PROT-2026","verification_uri":"https://github.com/login/device","expires_in":900,"interval":1}"#.to_vec())
            } else {
                Ok(br#"{"access_token":"FAKE-proto-copilot-token","token_type":"bearer"}"#.to_vec())
            }
        }));
    let ctx = AuthorityContext::new(registry).without_registry_fallback();
    let config = AuthorityServerConfig::new(ctx)
        .expect("config")
        .with_login_port(Arc::new(
            GeminiLoginPort::new(
                service,
                GeminiCliAdapter::default(),
                ClaudeCodeAdapter::default(),
            )
            .with_cursor_adapter(cursor)
            .with_copilot_adapter(copilot),
        ));
    let provider_id = "github-copilot";
    // Automatic mode (omitted browserMode) must fail closed before registry registration.
    let auto_body = serde_json::json!({
        "protocolVersion": PROTOCOL_VERSION,
        "requestId": "login-auto",
        "operation": "login.start",
        "providerId": provider_id,
        "accountId": "work",
        "label": "Work",
        "authKind": "oauth",
        "idempotencyKey": "key-github-copilot-auto"
    });
    let refused_auto = dispatch_json(&config.context, &auto_body.to_string());
    assert_eq!(refused_auto["error"]["code"], "unsupported-operation");
    assert!(
        config.context.registry.load().expect("metadata").is_empty(),
        "automatic github-copilot start must not register a pending account"
    );

    let body = serde_json::json!({
        "protocolVersion": PROTOCOL_VERSION,
        "requestId": "login",
        "operation": "login.start",
        "providerId": provider_id,
        "accountId": "work",
        "label": "Work",
        "authKind": "oauth",
        "idempotencyKey": format!("key-{provider_id}"),
        "browserMode": "caller-managed"
    });
    let started_copilot = dispatch_json(&config.context, &body.to_string());
    assert!(started_copilot["error"].is_null(), "{started_copilot}");
    assert_eq!(started_copilot["result"]["state"], "waiting-for-user");
    assert_eq!(
        started_copilot["result"]["binding"]["providerId"],
        provider_id
    );
    let copilot_status_body = serde_json::json!({
        "protocolVersion": PROTOCOL_VERSION,
        "requestId": "status-copilot",
        "operation": "login.status",
        "handle": started_copilot["result"]["handle"],
        "binding": started_copilot["result"]["binding"]
    });
    let mut saw_user_code = false;
    let mut copilot_ready = false;
    for _ in 0..300 {
        let status = dispatch_json(&config.context, &copilot_status_body.to_string());
        assert!(status["error"].is_null(), "{status}");
        if status["result"]["authorization"]["userCode"] == "PROT-2026" {
            assert_eq!(
                status["result"]["authorization"]["authorizationUrl"],
                "https://github.com/login/device"
            );
            saw_user_code = true;
        }
        if status["result"]["state"] == "ready" {
            copilot_ready = true;
            break;
        }
        runtime.block_on(async {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        });
    }
    assert!(
        saw_user_code,
        "github-copilot must surface userCode over protocol"
    );
    assert!(copilot_ready, "github-copilot login did not reach ready");
    assert!(!managed_home.exists());

    let body = serde_json::json!({
        "protocolVersion": PROTOCOL_VERSION,
        "requestId": "login-cursor",
        "operation": "login.start",
        "providerId": "cursor",
        "accountId": "work",
        "label": "Work",
        "authKind": "oauth",
        "idempotencyKey": "key-cursor"
    });
    let started = dispatch_json(&config.context, &body.to_string());
    assert!(started["error"].is_null(), "{started}");
    assert_eq!(started["result"]["state"], "waiting-for-user");
    assert_eq!(started["result"]["binding"]["providerId"], "cursor");
    assert_eq!(started["result"]["binding"]["accountId"], "work");
    let status_body = serde_json::json!({
        "protocolVersion": PROTOCOL_VERSION,
        "requestId": "cursor-status",
        "operation": "login.status",
        "handle": started["result"]["handle"],
        "binding": started["result"]["binding"]
    });
    let mut ready = false;
    for _ in 0..200 {
        let status = dispatch_json(&config.context, &status_body.to_string());
        assert!(status["error"].is_null(), "{status}");
        assert_eq!(status["result"]["binding"], started["result"]["binding"]);
        if status["result"]["state"] == "ready" {
            ready = true;
            break;
        }
        assert!(
            matches!(
                status["result"]["state"].as_str(),
                Some("waiting-for-user" | "in-progress")
            ),
            "{status}"
        );
        runtime.block_on(async {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        });
    }
    assert!(ready, "fake Cursor login did not complete within 200 polls");
    let account = config
        .context
        .registry
        .complete("cursor", "work")
        .expect("complete");
    assert_eq!(account.state, StoredAccountState::Complete);
    assert!(!account.is_selected);
    assert!(config
        .context
        .registry
        .selected_binding("cursor")
        .expect("selection")
        .is_none());
    let copilot_account = config
        .context
        .registry
        .complete("github-copilot", "work")
        .expect("complete copilot");
    assert_eq!(copilot_account.state, StoredAccountState::Complete);
    assert!(!copilot_account.is_selected);
    assert_eq!(config.context.registry.load().expect("metadata").len(), 2);
    assert_eq!(
        std::fs::read(managed_home.join(".cursor/auth.json"))
            .expect("fake runner output")
            .as_slice(),
        b"FAKE-cursor-oauth-fixture\n"
    );
    assert!(!home.join(".cursor").exists());
    assert!(!program.exists());
}

#[test]
fn dispatch_accepts_codex_cli_login_start() {
    let (_dir, registry) = isolated_registry();
    let login = Arc::new(FakeLogin::new());
    let ctx = AuthorityContext::new(registry)
        .without_registry_fallback()
        .with_login(Arc::clone(&login) as Arc<dyn LoginPort>);
    let body = serde_json::json!({
        "protocolVersion": PROTOCOL_VERSION,
        "requestId": "login",
        "operation": "login.start",
        "providerId": "codex-cli",
        "accountId": "work",
        "label": "Work",
        "authKind": "oauth",
        "idempotencyKey": "key-1"
    });
    let response = dispatch_json(&ctx, &body.to_string());
    assert!(response["error"].is_null());
    assert_eq!(response["result"]["handle"], "login-handle-1");
    assert_eq!(response["result"]["state"], "waiting-for-user");
    assert_eq!(login.starts.lock().expect("starts").len(), 1);
}

#[test]
fn dispatch_accepts_grok_cli_login_start() {
    let (_dir, registry) = isolated_registry();
    let login = Arc::new(FakeLogin::new());
    let ctx = AuthorityContext::new(registry)
        .without_registry_fallback()
        .with_login(Arc::clone(&login) as Arc<dyn LoginPort>);
    let body = serde_json::json!({
        "protocolVersion": PROTOCOL_VERSION,
        "requestId": "login",
        "operation": "login.start",
        "providerId": "grok-cli",
        "accountId": "work",
        "label": "Work",
        "authKind": "oauth",
        "idempotencyKey": "key-1"
    });
    let response = dispatch_json(&ctx, &body.to_string());
    assert!(response["error"].is_null());
    assert_eq!(response["result"]["handle"], "login-handle-1");
    assert_eq!(response["result"]["state"], "waiting-for-user");
    assert_eq!(login.starts.lock().expect("starts").len(), 1);
}

#[test]
fn error_body_has_no_path_or_secret() {
    let response = map_core_error(
        "err",
        &Error::ConfigRead {
            provider: "gemini-cli".to_string(),
            reason: r"failed D:\secrets\stored-accounts.json with FAKE-token".to_string(),
        },
    );
    let json = serde_json::to_string(&response).expect("json");
    assert!(!json.contains("D:"));
    assert!(!json.contains('\\'));
    assert!(!json.contains('/'));
    assert!(!json.contains("stored-accounts"));
    assert!(!json.contains("FAKE-"));
    assert!(!json.contains("secrets"));
    assert_eq!(
        response.error.expect("error").code,
        ErrorCode::StateUnavailable
    );
}

#[test]
fn authority_id_is_stable_hex_and_not_a_path() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = stored_accounts_path(dir.path());
    let first = authority_id_for(&path);
    let second = authority_id_for(&path);
    assert_eq!(first, second);
    assert_eq!(first.len(), 64);
    assert!(first.bytes().all(|byte| byte.is_ascii_hexdigit()));
    assert_eq!(first, first.to_ascii_lowercase());
    assert!(!first.contains('/'));
    assert!(!first.contains('\\'));
    assert!(!first.contains("stored-accounts"));
    assert!(!first.contains(':'));
}

#[test]
fn describe_lists_closed_operations_and_unselected_revision() {
    let (_dir, registry) = isolated_registry();
    let ctx = AuthorityContext::new(registry).without_registry_fallback();
    let describe = dispatch_json(
        &ctx,
        r#"{"protocolVersion":1,"requestId":"d","operation":"authority.describe"}"#,
    );
    let operations = describe["result"]["operations"]
        .as_array()
        .expect("operations");
    let names: Vec<_> = operations
        .iter()
        .map(|value| value.as_str().expect("op"))
        .collect();
    assert_eq!(names, ADVERTISED_OPERATIONS);
    assert!(!names.iter().any(|name| name.starts_with("operation.")));
    assert!(!names.iter().any(|name| name.contains("reset")));

    let unselected = dispatch_json(
        &ctx,
        r#"{"protocolVersion":1,"requestId":"g","operation":"selection.get","providerId":"gemini-cli"}"#,
    );
    assert_eq!(unselected["result"]["selected"], false);
    assert_eq!(unselected["result"]["authorityId"], ctx.authority_id);
    assert!(unselected["result"]["selectionRevision"].is_number());
}

#[test]
fn selection_set_compares_incarnation_and_does_not_activate() {
    let (_dir, registry) = isolated_registry();
    let incarnation = seed_complete(&registry, "work");
    let activated = Arc::new(AtomicBool::new(false));
    let ctx = context_with_probe(registry, Arc::clone(&activated));

    let stale_incarnation = dispatch_json(
        &ctx,
        &serde_json::json!({
            "protocolVersion": 1,
            "requestId": "stale-inc",
            "operation": "selection.set",
            "providerId": "gemini-cli",
            "accountId": "work",
            "accountIncarnation": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "selectionRevision": 0
        })
        .to_string(),
    );
    assert_eq!(stale_incarnation["error"]["code"], "stale-account");
    assert!(!activated.load(Ordering::SeqCst));

    let stale_revision = dispatch_json(
        &ctx,
        &serde_json::json!({
            "protocolVersion": 1,
            "requestId": "stale-rev",
            "operation": "selection.set",
            "providerId": "gemini-cli",
            "accountId": "work",
            "accountIncarnation": incarnation.clone(),
            "selectionRevision": 99
        })
        .to_string(),
    );
    assert_eq!(stale_revision["error"]["code"], "stale-selection");
    assert!(!activated.load(Ordering::SeqCst));

    let selected = dispatch_json(
        &ctx,
        &serde_json::json!({
            "protocolVersion": 1,
            "requestId": "set",
            "operation": "selection.set",
            "providerId": "gemini-cli",
            "accountId": "work",
            "accountIncarnation": incarnation,
            "selectionRevision": 0
        })
        .to_string(),
    );
    assert_eq!(selected["result"]["selected"], true);
    assert_eq!(selected["result"]["accountId"], "work");
    assert!(!activated.load(Ordering::SeqCst));

    // Replacing an unselected target under the same ID leaves selectionRevision unchanged,
    // so selection.set MUST atomically compare incarnation and refuse the predecessor token.
    let old_inc = seed_complete(&ctx.registry, "secondary");
    let rev_before = ctx
        .registry
        .selection_revision("gemini-cli")
        .expect("rev before");
    ctx.registry
        .begin_delete("gemini-cli", "secondary")
        .expect("begin delete unselected");
    ctx.registry
        .finish_delete("gemini-cli", "secondary")
        .expect("finish delete unselected");
    let new_inc = seed_complete(&ctx.registry, "secondary");
    assert_ne!(old_inc, new_inc);
    assert_eq!(
        ctx.registry
            .selection_revision("gemini-cli")
            .expect("rev after"),
        rev_before,
        "replacing an unselected target must not change selectionRevision"
    );

    let replaced = dispatch_json(
        &ctx,
        &serde_json::json!({
            "protocolVersion": 1,
            "requestId": "replaced-unselected",
            "operation": "selection.set",
            "providerId": "gemini-cli",
            "accountId": "secondary",
            "accountIncarnation": old_inc,
            "selectionRevision": rev_before
        })
        .to_string(),
    );
    assert_eq!(replaced["error"]["code"], "stale-account");
    let current = ctx
        .registry
        .selected("gemini-cli")
        .expect("selected")
        .expect("still work");
    assert_eq!(current.id, "work");
}

#[test]
fn remote_selection_set_rejects_codex_account_with_missing_or_incompatible_auth_json() {
    use coding_agent_manager_lib::providers::codex_cli::CodexCliAdapter;

    let (dir, registry) = isolated_registry();
    let data = dir.path().join("data");
    let work = registry
        .begin_add(
            "codex-cli",
            "work",
            "Work",
            AuthKind::OAuth,
            StoredAccountMaterial::VendorHome,
        )
        .expect("begin");
    registry
        .complete_add("codex-cli", "work")
        .expect("complete");
    let adapter =
        Arc::new(CodexCliAdapter::with_home(dir.path().join("home")).with_data_dir(&data));
    let ctx = AuthorityContext::new(registry)
        .without_registry_fallback()
        .with_adapter(adapter);

    let req = serde_json::json!({
        "protocolVersion": 1,
        "requestId": "codex-select",
        "operation": "selection.set",
        "providerId": "codex-cli",
        "accountId": "work",
        "accountIncarnation": work.account_incarnation,
        "selectionRevision": 0
    })
    .to_string();

    // Missing managed auth.json must be refused before selection.
    let missing = dispatch_json(&ctx, &req);
    assert!(
        missing.get("error").is_some(),
        "missing auth.json must fail: {missing}"
    );
    assert!(ctx
        .registry
        .selected("codex-cli")
        .expect("selected")
        .is_none());

    // Incompatible API-key auth.json in an OAuth slot must also be refused.
    let slot_dir = data.join("accounts/codex-cli/work");
    std::fs::create_dir_all(&slot_dir).expect("mkdir");
    std::fs::write(
        slot_dir.join("auth.json"),
        br#"{"OPENAI_API_KEY":"FAKE-api-key-not-oauth"}"#,
    )
    .expect("write api key");
    let incompatible = dispatch_json(&ctx, &req);
    assert!(
        incompatible.get("error").is_some(),
        "incompatible auth.json must fail: {incompatible}"
    );
    assert!(ctx
        .registry
        .selected("codex-cli")
        .expect("selected")
        .is_none());

    // Valid OAuth auth.json passes provider validation and commits selection.
    std::fs::write(
        slot_dir.join("auth.json"),
        br#"{"tokens":{"access_token":"FAKE-oauth-token","account_id":"acct-work"}}"#,
    )
    .expect("write oauth");
    let ok = dispatch_json(&ctx, &req);
    assert_eq!(ok["result"]["selected"], true);
    assert_eq!(ok["result"]["accountId"], "work");
}

#[test]
fn list_separates_records_from_local_observations() {
    let (_dir, registry) = isolated_registry();
    let incarnation = seed_complete(&registry, "work");
    let ctx = context_with_probe(registry, Arc::new(AtomicBool::new(false)));
    let listed = dispatch_json(
        &ctx,
        r#"{"protocolVersion":1,"requestId":"list","operation":"accounts.list","providerId":"gemini-cli"}"#,
    );
    let records = listed["result"]["records"].as_array().expect("records");
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["id"], "work");
    assert_eq!(records[0]["accountIncarnation"], incarnation);
    let local = &listed["result"]["localObservations"];
    assert_eq!(local["outcome"], "observed");
    assert_eq!(local["accounts"][0]["id"], "on-disk-local");
    assert_eq!(local["accounts"][0]["isStored"], false);
    assert_ne!(records[0]["id"], local["accounts"][0]["id"]);
}

#[test]
fn observe_refuses_cross_authority_before_lease_and_keeps_unknown_quota() {
    let (_dir, registry) = isolated_registry();
    let incarnation = seed_complete(&registry, "work");
    let binding = registry
        .select_complete_revision("gemini-cli", "work", None)
        .expect("select");
    assert_eq!(binding.account_incarnation, incarnation);
    let ctx = context_with_probe(registry, Arc::new(AtomicBool::new(false)));

    let cross = dispatch_json(
        &ctx,
        &serde_json::json!({
            "protocolVersion": 1,
            "requestId": "cross",
            "operation": "account.observe",
            "authorityId": "0".repeat(64),
            "binding": binding.clone(),
            "categories": ["quota"]
        })
        .to_string(),
    );
    assert_eq!(cross["error"]["code"], "access-denied");
    let lock_dir = ctx
        .registry
        .metadata_path()
        .parent()
        .expect("parent")
        .join("stored-account-use-locks");
    assert!(
        !lock_dir.exists()
            || std::fs::read_dir(&lock_dir)
                .expect("locks")
                .next()
                .is_none()
    );

    let observed = dispatch_json(
        &ctx,
        &serde_json::json!({
            "protocolVersion": 1,
            "requestId": "obs",
            "operation": "account.observe",
            "authorityId": ctx.authority_id,
            "binding": {
                "providerId": "gemini-cli",
                "accountId": "work",
                "accountIncarnation": incarnation,
                "selectionRevision": binding.selection_revision
            },
            "categories": ["quota"]
        })
        .to_string(),
    );
    let json = observed.to_string();
    assert!(observed["error"].is_null());
    assert_eq!(observed["result"]["quota"]["outcome"]["kind"], "unknown");
    assert!(!json.contains("utilization"));
}

#[test]
fn login_delegates_to_login_service_idempotent_replay() {
    let (_dir, registry) = isolated_registry();
    let login = Arc::new(FakeLogin::new());
    let ctx = AuthorityContext::new(registry)
        .without_registry_fallback()
        .with_login(Arc::clone(&login) as Arc<dyn LoginPort>);
    let body = serde_json::json!({
        "protocolVersion": 1,
        "requestId": "start",
        "operation": "login.start",
        "providerId": "gemini-cli",
        "accountId": "work",
        "label": "Work",
        "authKind": "oauth",
        "idempotencyKey": "same-key"
    });
    let first = dispatch_json(&ctx, &body.to_string());
    let second = dispatch_json(&ctx, &body.to_string());
    assert_eq!(first["result"]["handle"], "login-handle-1");
    assert_eq!(first["result"]["handle"], second["result"]["handle"]);
    assert_eq!(first["result"]["state"], "waiting-for-user");
    assert_eq!(login.starts.lock().expect("starts").len(), 2);
}

#[cfg(unix)]
mod unix {
    use super::*;
    use std::io::{Read, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixStream;
    use std::thread;
    use std::time::Instant;

    use std::time::Duration;

    use coding_agent_manager_lib::account_authority::{
        listen, resolve_socket_path, AuthorityServerConfig, ListenError, PeerPolicy,
        MAX_REQUEST_BYTES, REQUEST_IO_DEADLINE,
    };

    fn private_tempdir() -> (tempfile::TempDir, std::path::PathBuf) {
        use std::fs;

        let dir = tempfile::tempdir().expect("tempdir");
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).expect("chmod");
        let canonical = fs::canonicalize(dir.path()).expect("canonical");
        (dir, canonical)
    }

    fn serve_once(listener: coding_agent_manager_lib::account_authority::AuthorityListener) {
        serve_n(listener, 1);
    }

    fn serve_n(
        listener: coding_agent_manager_lib::account_authority::AuthorityListener,
        count: usize,
    ) {
        thread::spawn(move || {
            for _ in 0..count {
                let _ = listener.accept_once();
            }
        });
    }

    fn write_frame(stream: &mut UnixStream, body: &[u8]) {
        stream
            .write_all(&(body.len() as u32).to_be_bytes())
            .expect("len");
        stream.write_all(body).expect("body");
    }

    fn read_frame(stream: &mut UnixStream) -> Vec<u8> {
        let mut len = [0u8; 4];
        stream.read_exact(&mut len).expect("len");
        let n = u32::from_be_bytes(len) as usize;
        let mut body = vec![0u8; n];
        stream.read_exact(&mut body).expect("body");
        body
    }

    fn exchange(path: &std::path::Path, json: &str) -> serde_json::Value {
        let mut stream = UnixStream::connect(path).expect("connect");
        write_frame(&mut stream, json.as_bytes());
        let body = read_frame(&mut stream);
        serde_json::from_slice(&body).expect("json")
    }

    fn listen_fixture(
        ctx: AuthorityContext,
    ) -> (
        tempfile::TempDir,
        coding_agent_manager_lib::account_authority::AuthorityListener,
    ) {
        let (dir, root) = private_tempdir();
        let socket = root.join("account.sock");
        let path = resolve_socket_path(&socket).expect("safe");
        let listener =
            listen(path, AuthorityServerConfig::new(ctx).expect("config")).expect("listen");
        (dir, listener)
    }

    #[test]
    fn unselected_revision_is_present_for_cas() {
        let (_dir, registry) = isolated_registry();
        let ctx = AuthorityContext::new(registry).without_registry_fallback();
        let authority_id = ctx.authority_id.clone();
        let (_guard, listener) = listen_fixture(ctx);
        let path = listener.path().to_path_buf();
        serve_once(listener);
        let response = exchange(
            &path,
            r#"{"protocolVersion":1,"requestId":"g","operation":"selection.get","providerId":"gemini-cli"}"#,
        );
        assert_eq!(response["result"]["selected"], false);
        assert_eq!(response["result"]["authorityId"], authority_id);
        assert!(response["result"]["selectionRevision"].is_number());
    }

    #[test]
    fn describe_lists_the_closed_ops() {
        let (_dir, registry) = isolated_registry();
        let ctx = AuthorityContext::new(registry).without_registry_fallback();
        let (_guard, listener) = listen_fixture(ctx);
        let path = listener.path().to_path_buf();
        serve_once(listener);
        let response = exchange(
            &path,
            r#"{"protocolVersion":1,"requestId":"d","operation":"authority.describe"}"#,
        );
        let operations = response["result"]["operations"].as_array().expect("ops");
        assert_eq!(operations.len(), 11);
        let names: Vec<_> = operations
            .iter()
            .map(|value| value.as_str().expect("op"))
            .collect();
        assert_eq!(names, ADVERTISED_OPERATIONS);
    }

    #[test]
    fn peer_mismatch_returns_zero_bytes() {
        let (_dir, registry) = isolated_registry();
        let ctx = AuthorityContext::new(registry).without_registry_fallback();
        let (guard, root) = private_tempdir();
        let socket = root.join("account.sock");
        let path = resolve_socket_path(&socket).expect("safe");
        let config = AuthorityServerConfig::new(ctx)
            .expect("config")
            .with_peer_policy(PeerPolicy::DenyAll);
        let listener = listen(path, config).expect("listen");
        let socket_path = listener.path().to_path_buf();
        serve_once(listener);
        let mut stream = UnixStream::connect(&socket_path).expect("connect");
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).expect("eof");
        assert!(buf.is_empty());
        drop(guard);
    }

    #[test]
    fn oversized_prefix_is_refused() {
        let (_dir, registry) = isolated_registry();
        let ctx = AuthorityContext::new(registry).without_registry_fallback();
        let (_guard, listener) = listen_fixture(ctx);
        let path = listener.path().to_path_buf();
        serve_once(listener);
        let mut stream = UnixStream::connect(&path).expect("connect");
        let oversize = (MAX_REQUEST_BYTES as u32).saturating_add(1).to_be_bytes();
        stream.write_all(&oversize).expect("prefix");
        let body = read_frame(&mut stream);
        let response: serde_json::Value = serde_json::from_slice(&body).expect("json");
        assert_eq!(response["error"]["code"], "invalid-request");
    }

    #[test]
    fn idle_deadline_closes_without_hanging() {
        let (_dir, registry) = isolated_registry();
        let ctx = AuthorityContext::new(registry).without_registry_fallback();
        let (guard, root) = private_tempdir();
        let socket = root.join("account.sock");
        let path = resolve_socket_path(&socket).expect("safe");
        let config = AuthorityServerConfig::new(ctx)
            .expect("config")
            .tighten_request_io_deadline(Duration::from_millis(200))
            .expect("tighten");
        let listener = listen(path, config).expect("listen");
        let socket_path = listener.path().to_path_buf();
        let started = Instant::now();
        let joined = thread::spawn(move || listener.accept_once());
        let mut stream = UnixStream::connect(&socket_path).expect("connect");
        joined.join().expect("accept").expect("once");
        stream
            .set_read_timeout(Some(REQUEST_IO_DEADLINE))
            .expect("read deadline");
        let mut buf = Vec::new();
        stream
            .read_to_end(&mut buf)
            .expect("idle connection closes");
        assert!(buf.is_empty());
        assert!(started.elapsed() < REQUEST_IO_DEADLINE);
        drop(guard);
    }

    #[test]
    fn socket_mode_is_0600() {
        use std::fs;
        let (_dir, registry) = isolated_registry();
        let ctx = AuthorityContext::new(registry).without_registry_fallback();
        let (_guard, listener) = listen_fixture(ctx);
        let metadata = fs::symlink_metadata(listener.path()).expect("lstat");
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
    }

    #[test]
    fn stale_non_socket_leaf_is_not_unlinked() {
        use std::fs;
        let (guard, root) = private_tempdir();
        let socket = root.join("account.sock");
        fs::write(&socket, b"not-a-socket").expect("file");
        let path = resolve_socket_path(&socket).expect("safe");
        let (_dir, registry) = isolated_registry();
        let ctx = AuthorityContext::new(registry).without_registry_fallback();
        match listen(path, AuthorityServerConfig::new(ctx).expect("config")) {
            Err(ListenError::NotASocket) => {}
            Err(error) => panic!("unexpected listen error: {error:?}"),
            Ok(_) => panic!("expected NotASocket"),
        }
        assert_eq!(fs::read(&socket).expect("kept"), b"not-a-socket");
        drop(guard);
    }

    #[test]
    fn login_delegates_over_socket_with_idempotent_replay() {
        let (_dir, registry) = isolated_registry();
        let login = Arc::new(FakeLogin::new());
        let ctx = AuthorityContext::new(registry)
            .without_registry_fallback()
            .with_login(Arc::clone(&login) as Arc<dyn LoginPort>);
        let (_guard, listener) = listen_fixture(ctx);
        let path = listener.path().to_path_buf();
        serve_n(listener, 2);
        let body = serde_json::json!({
            "protocolVersion": 1,
            "requestId": "start",
            "operation": "login.start",
            "providerId": "gemini-cli",
            "accountId": "work",
            "label": "Work",
            "authKind": "oauth",
            "idempotencyKey": "same-key"
        })
        .to_string();
        let first = exchange(&path, &body);
        let second = exchange(&path, &body);
        assert_eq!(first["result"]["handle"], "login-handle-1");
        assert_eq!(second["result"]["handle"], "login-handle-1");
        assert_eq!(login.starts.lock().expect("starts").len(), 2);
    }
}

#[test]
fn login_browser_mode_defaults_to_automatic_and_rejects_unknown_values() {
    let (_dir, registry) = isolated_registry();
    let login = Arc::new(FakeLogin::new());
    let ctx = AuthorityContext::new(registry)
        .without_registry_fallback()
        .with_login(Arc::clone(&login) as Arc<dyn LoginPort>);
    let mut body = serde_json::json!({"protocolVersion":1,"requestId":"mode","operation":"login.start","providerId":"gemini-cli","accountId":"work","label":"Work","authKind":"oauth","idempotencyKey":"mode"});
    assert!(
        dispatch_json(&ctx, &body.to_string())["error"].is_null(),
        "legacy request uses automatic port"
    );
    body["browserMode"] = serde_json::json!("caller-managed");
    let manual = dispatch_json(&ctx, &body.to_string());
    assert_eq!(
        manual["error"]["code"], "unsupported-operation",
        "a port without caller-managed capability refuses explicit mode"
    );
    assert_eq!(login.starts.lock().expect("starts").len(), 1);
    body["browserMode"] = serde_json::json!("arbitrary-opener");
    assert_eq!(
        decode_request(body.to_string().as_bytes())
            .expect_err("closed mode")
            .code,
        ErrorCode::InvalidRequest
    );
}

struct HandoffLogin {
    login: FakeLogin,
    live: AtomicBool,
}

impl LoginPort for HandoffLogin {
    fn start(
        &self,
        request: LoginStartRequest,
    ) -> coding_agent_manager_lib::error::Result<LoginStatus> {
        self.login.start(request)
    }
    fn start_with_browser_mode(
        &self,
        request: LoginStartRequest,
        mode: LoginBrowserMode,
    ) -> coding_agent_manager_lib::error::Result<LoginStatus> {
        assert_eq!(mode, LoginBrowserMode::CallerManaged);
        self.live.store(true, Ordering::SeqCst);
        self.start(request)
    }
    fn status(
        &self,
        handle: &LoginHandle,
        binding: &LoginAccountBinding,
    ) -> coding_agent_manager_lib::error::Result<LoginStatus> {
        self.login.status(handle, binding)
    }
    fn cancel(
        &self,
        handle: &LoginHandle,
        binding: &LoginAccountBinding,
    ) -> coding_agent_manager_lib::error::Result<LoginStatus> {
        self.live.store(false, Ordering::SeqCst);
        let mut status = self.status(handle, binding)?;
        status.state = LoginState::Cancelled;
        Ok(status)
    }
    fn authorization(
        &self,
        handle: &LoginHandle,
        binding: &LoginAccountBinding,
    ) -> coding_agent_manager_lib::error::Result<Option<LoginAuthorization>> {
        let status = self.status(handle, binding)?;
        Ok(
            (self.live.load(Ordering::SeqCst) && status.state == LoginState::WaitingForUser).then(
                || LoginAuthorization {
                    authorization_url:
                        "https://accounts.google.com/o/oauth2/v2/auth?state=FAKE-protocol".into(),
                    user_code: None,
                    expires_at_unix_ms: None,
                },
            ),
        )
    }
}

#[test]
fn login_url_wire_status_binds_handle_and_clears_after_cancel() {
    let (_dir, registry) = isolated_registry();
    let ctx = AuthorityContext::new(registry)
        .without_registry_fallback()
        .with_login(Arc::new(HandoffLogin {
            login: FakeLogin::new(),
            live: AtomicBool::new(false),
        }));
    let start = serde_json::json!({"protocolVersion":1,"requestId":"start-url","operation":"login.start","providerId":"gemini-cli","accountId":"work","label":"Work","authKind":"oauth","idempotencyKey":"url-key","browserMode":"caller-managed"});
    let response = dispatch_json(&ctx, &start.to_string());
    assert!(response["error"].is_null());
    assert!(response["result"]["authorization"]["authorizationUrl"]
        .as_str()
        .expect("public URL")
        .starts_with("https://accounts.google.com/"));
    assert!(
        response["result"]["authorization"]
            .get("expiresAtUnixMs")
            .is_none(),
        "unknown expiry must remain absent"
    );
    let legacy: LoginStatus = serde_json::from_value(response["result"].clone())
        .expect("legacy GUI status remains compatible");
    let mut status = serde_json::json!({"protocolVersion":1,"requestId":"get-url","operation":"login.status","handle":legacy.handle,"binding":legacy.binding});
    let active = dispatch_json(&ctx, &status.to_string());
    assert_eq!(
        active["result"]["authorization"],
        response["result"]["authorization"]
    );
    let mut wrong = status.clone();
    wrong["binding"]["accountIncarnation"] = serde_json::json!("fedcba9876543210fedcba9876543210");
    assert!(dispatch_json(&ctx, &wrong.to_string())["result"]
        .get("authorization")
        .is_none());
    status["operation"] = serde_json::json!("login.cancel");
    let cancelled = dispatch_json(&ctx, &status.to_string());
    assert_eq!(cancelled["result"]["state"], "cancelled");
    assert!(cancelled["result"].get("authorization").is_none());
    for key in [
        "code_verifier",
        "access_token",
        "refresh_token",
        "FAKE-owner-code",
    ] {
        assert!(!response.to_string().contains(key));
    }
}

#[test]
fn production_port_refuses_caller_managed_mode_for_other_providers_before_registration() {
    let (_dir, registry) = isolated_registry();
    let runtime = tokio::runtime::Runtime::new().expect("runtime");
    let service = LoginService::new(
        StoredAccountRegistry::new(registry.metadata_path().to_path_buf()),
        runtime.handle().clone(),
    );
    let ctx = AuthorityServerConfig::new(AuthorityContext::new(registry))
        .expect("config")
        .with_gemini_login(service, GeminiCliAdapter::default())
        .context;
    let provider = "vibe-cli";
    let body = serde_json::json!({"protocolVersion":1,"requestId":"other-mode","operation":"login.start","providerId":provider,"accountId":"work","label":"Work","authKind":"oauth","idempotencyKey":format!("other-mode-{provider}"),"browserMode":"caller-managed"});
    let response = dispatch_json(&ctx, &body.to_string());
    assert_eq!(response["error"]["code"], "unsupported-operation");
    assert!(ctx.registry.load().expect("metadata").is_empty());
}

#[test]
fn observe_accepts_a_specific_unselected_account_without_changing_selection() {
    let (_dir, registry) = isolated_registry();
    seed_complete(&registry, "work");
    let selected = registry
        .select_complete_revision("gemini-cli", "work", None)
        .expect("select");
    let other_incarnation = seed_complete(&registry, "other");
    let ctx = context_with_probe(registry, Arc::new(AtomicBool::new(false)));

    let observed = dispatch_json(
        &ctx,
        &serde_json::json!({
            "protocolVersion": 1,
            "requestId": "per-account",
            "operation": "account.observe",
            "authorityId": ctx.authority_id,
            "providerId": "gemini-cli",
            "accountId": "other",
            "accountIncarnation": other_incarnation,
            "categories": ["quota"]
        })
        .to_string(),
    );
    assert!(observed["error"].is_null(), "{observed}");
    assert_eq!(observed["result"]["binding"]["accountId"], "other");
    assert_eq!(
        observed["result"]["binding"]["accountIncarnation"],
        other_incarnation
    );
    assert_eq!(observed["result"]["quota"]["outcome"]["kind"], "unknown");
    assert!(!observed.to_string().contains("utilization"));

    // Observation never moves the selection.
    let still_selected = ctx
        .registry
        .selected_binding("gemini-cli")
        .expect("binding")
        .expect("selected");
    assert_eq!(still_selected, selected);
}

#[test]
fn observe_per_account_form_is_closed_and_fail_closed() {
    let (_dir, registry) = isolated_registry();
    let incarnation = seed_complete(&registry, "work");
    let binding = registry
        .select_complete_revision("gemini-cli", "work", None)
        .expect("select");
    let ctx = context_with_probe(registry, Arc::new(AtomicBool::new(false)));
    let authority_id = ctx.authority_id.clone();
    let send = |extra: serde_json::Value| {
        let mut body = serde_json::json!({
            "protocolVersion": 1,
            "requestId": "closed",
            "operation": "account.observe",
            "authorityId": authority_id,
            "categories": ["quota"]
        });
        for (key, value) in extra.as_object().expect("object") {
            body[key] = value.clone();
        }
        let decoded = decode_request(body.to_string().as_bytes());
        match decoded {
            Ok(decoded) => serde_json::to_value(dispatch(&ctx, &decoded)).expect("json"),
            Err(failure) => serde_json::json!({
                "error": { "code": serde_json::to_value(failure.code).expect("code") }
            }),
        }
    };

    // `binding` and the per-account fields are mutually exclusive.
    let both = send(serde_json::json!({
        "binding": binding.clone(),
        "providerId": "gemini-cli",
        "accountId": "work",
        "accountIncarnation": incarnation
    }));
    assert_eq!(both["error"]["code"], "invalid-request");

    // Partial per-account fields and a missing identity are refused.
    let partial = send(serde_json::json!({
        "providerId": "gemini-cli",
        "accountId": "work"
    }));
    assert_eq!(partial["error"]["code"], "invalid-request");
    let none = send(serde_json::json!({}));
    assert_eq!(none["error"]["code"], "invalid-request");
    let blank = send(serde_json::json!({
        "providerId": "gemini-cli",
        "accountId": "",
        "accountIncarnation": incarnation
    }));
    assert_eq!(blank["error"]["code"], "invalid-request");

    // A stale incarnation never observes (and never auto-selects).
    let stale = send(serde_json::json!({
        "providerId": "gemini-cli",
        "accountId": "work",
        "accountIncarnation": "0".repeat(32)
    }));
    assert!(!stale["error"].is_null(), "{stale}");
    assert!(stale["result"].is_null());

    // Unknown providers are refused.
    let unknown = send(serde_json::json!({
        "providerId": "no-such-provider",
        "accountId": "work",
        "accountIncarnation": incarnation
    }));
    assert!(!unknown["error"].is_null(), "{unknown}");

    // Another authority cannot observe through this one.
    let cross = serde_json::json!({
        "protocolVersion": 1,
        "requestId": "cross",
        "operation": "account.observe",
        "authorityId": "0".repeat(64),
        "providerId": "gemini-cli",
        "accountId": "work",
        "accountIncarnation": incarnation,
        "categories": ["quota"]
    });
    let denied = dispatch_json(&ctx, &cross.to_string());
    assert_eq!(denied["error"]["code"], "access-denied");
}

#[test]
fn login_start_protocol_parses_device_auth_and_rejects_non_boolean() {
    let (_dir, registry) = isolated_registry();
    let handoff = Arc::new(HandoffLogin {
        login: FakeLogin::new(),
        live: AtomicBool::new(false),
    });
    let ctx = AuthorityContext::new(registry)
        .without_registry_fallback()
        .with_login(handoff.clone());

    let device_start = serde_json::json!({
        "protocolVersion": 1,
        "requestId": "codex-device-start",
        "operation": "login.start",
        "providerId": "codex-cli",
        "accountId": "work",
        "label": "Work",
        "authKind": "oauth",
        "idempotencyKey": "codex-device-key",
        "browserMode": "caller-managed",
        "deviceAuth": true
    });
    decode_request(device_start.to_string().as_bytes()).expect("decode deviceAuth");
    let response = dispatch_json(&ctx, &device_start.to_string());
    assert!(response["error"].is_null(), "unexpected error: {response}");

    // Omitting deviceAuth defaults to false.
    let default_start = serde_json::json!({
        "protocolVersion": 1,
        "requestId": "codex-default-start",
        "operation": "login.start",
        "providerId": "codex-cli",
        "accountId": "work-default",
        "label": "Work Default",
        "authKind": "oauth",
        "idempotencyKey": "codex-default-key",
        "browserMode": "caller-managed"
    });
    decode_request(default_start.to_string().as_bytes()).expect("decode default deviceAuth");
    let default_response = dispatch_json(&ctx, &default_start.to_string());
    assert!(
        default_response["error"].is_null(),
        "unexpected error: {default_response}"
    );

    let starts = handoff.login.starts.lock().expect("starts");
    assert_eq!(starts.len(), 2);
    assert!(starts[0].device_auth);
    assert!(!starts[1].device_auth);
    drop(starts);

    // Non-boolean deviceAuth values fail closed with InvalidRequest.
    for invalid in [
        serde_json::json!("true"),
        serde_json::json!(1),
        serde_json::json!(null),
        serde_json::json!([]),
    ] {
        let mut bad = device_start.clone();
        bad["deviceAuth"] = invalid;
        let err = decode_request(bad.to_string().as_bytes())
            .expect_err("non-boolean deviceAuth must be rejected");
        assert_eq!(err.code, ErrorCode::InvalidRequest);
    }
}

#[test]
fn login_start_reauthenticate_parses_strictly_and_forwards() {
    let (_dir, registry) = isolated_registry();
    let login = Arc::new(FakeLogin::new());
    let ctx = AuthorityContext::new(registry)
        .without_registry_fallback()
        .with_login(login.clone());

    let reauth_start = serde_json::json!({
        "protocolVersion": 1,
        "requestId": "reauth-start",
        "operation": "login.start",
        "providerId": "claude-code",
        "accountId": "work",
        "label": "Work",
        "authKind": "oauth",
        "idempotencyKey": "reauth-key",
        "reauthenticate": true
    });
    decode_request(reauth_start.to_string().as_bytes()).expect("decode reauthenticate");
    let response = dispatch_json(&ctx, &reauth_start.to_string());
    assert!(response["error"].is_null(), "unexpected error: {response}");

    let default_start = serde_json::json!({
        "protocolVersion": 1,
        "requestId": "default-start",
        "operation": "login.start",
        "providerId": "claude-code",
        "accountId": "work-2",
        "label": "Work 2",
        "authKind": "oauth",
        "idempotencyKey": "default-key"
    });
    decode_request(default_start.to_string().as_bytes()).expect("decode default reauthenticate");
    let default_response = dispatch_json(&ctx, &default_start.to_string());
    assert!(
        default_response["error"].is_null(),
        "unexpected error: {default_response}"
    );

    let starts = login.starts.lock().expect("starts");
    assert_eq!(starts.len(), 2);
    assert!(starts[0].reauthenticate);
    assert!(!starts[1].reauthenticate);
    drop(starts);

    for invalid in [
        serde_json::json!("true"),
        serde_json::json!(1),
        serde_json::json!(null),
        serde_json::json!([]),
    ] {
        let mut bad = reauth_start.clone();
        bad["reauthenticate"] = invalid;
        let err = decode_request(bad.to_string().as_bytes())
            .expect_err("non-boolean reauthenticate must be rejected");
        assert_eq!(err.code, ErrorCode::InvalidRequest);
    }
}
