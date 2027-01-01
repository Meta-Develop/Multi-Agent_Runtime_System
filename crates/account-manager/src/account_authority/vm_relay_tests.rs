//! Synthetic custody fixtures only: no vendor home, keychain, network provider
//! or live authority is consulted.

use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::net::{Ipv4Addr, TcpStream};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

use super::*;
use crate::account_authority::{
    AccountObserveResult, CategoryObservation, ModelAccessOutcome, ModelCatalogProvenance,
    ModelCatalogSourceKind, ModelsObservation, ObservedModel,
};
use crate::{paths, providers};

const ACCOUNT: &str = "test-account";
const SYNTHETIC_GRANT: &str = "synthetic-test-grant";

fn registry_with_selected_account(data: &Path) -> StoredAccountRegistry {
    let registry = StoredAccountRegistry::new(paths::stored_accounts_path(data));
    registry
        .begin_add(
            CLAUDE_CODE,
            ACCOUNT,
            "Test account",
            AuthKind::OAuth,
            StoredAccountMaterial::VendorHome,
        )
        .unwrap();
    registry.complete_add(CLAUDE_CODE, ACCOUNT).unwrap();
    registry
        .select_complete_revision(CLAUDE_CODE, ACCOUNT, None)
        .unwrap();
    registry
}

fn private_home(data: &Path) -> std::path::PathBuf {
    let home = providers::managed_account_dir(data, CLAUDE_CODE, ACCOUNT);
    fs::create_dir_all(&home).unwrap();
    fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();
    home
}

fn write_private(path: &Path, value: &serde_json::Value) {
    let file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    serde_json::to_writer(file, value).unwrap();
}

fn grant(expires_at: u64) -> serde_json::Value {
    serde_json::json!({"claudeAiOauth": {
        "accessToken": SYNTHETIC_GRANT,
        "refreshToken": "synthetic-refresh-must-stay-on-host",
        "expiresAt": expires_at,
    }})
}

fn catalog(registry: &StoredAccountRegistry, binding: &SelectedAccountBinding) -> VmCamCatalog {
    VmCamCatalog::from_observation(
        &authority_id_for(registry.metadata_path()),
        binding,
        &AccountObserveResult {
            binding: binding.clone(),
            observed_at: "2026-12-24T00:00:00Z".into(),
            auth: None,
            models: Some(CategoryObservation::observed(ModelsObservation {
                models: vec![ObservedModel {
                    model_id: "claude-fixture".into(),
                    supported_efforts: Some(vec!["high".into()]),
                    default_effort: Some("high".into()),
                    access: ModelAccessOutcome::UnknownAccess,
                }],
                provenance: Some(ModelCatalogProvenance {
                    source_kind: ModelCatalogSourceKind::ManagedHomeCache,
                    fetched_at: Some("2026-12-24T00:00:00Z".into()),
                    client_version: Some("fixture".into()),
                    stale: false,
                    principal_binding: None,
                    access_basis: None,
                }),
            })),
            quota: None,
        },
    )
    .unwrap()
}

fn readiness_status(packet: &VmRunPacket) -> String {
    let timeout = Duration::from_secs(5);
    let mut stream =
        TcpStream::connect_timeout(&(Ipv4Addr::LOCALHOST, packet.relay_port).into(), timeout)
            .unwrap();
    stream.set_read_timeout(Some(timeout)).unwrap();
    stream.set_write_timeout(Some(timeout)).unwrap();
    write!(
        stream,
        "GET /mars-vm/ready HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
        packet.relay_token
    )
    .unwrap();
    let mut status = String::new();
    BufReader::new(stream).read_line(&mut status).unwrap();
    status
}

#[test]
fn replacing_managed_credentials_revokes_host_relay_admission() {
    let data = tempfile::tempdir().unwrap();
    let registry = registry_with_selected_account(data.path());
    let (session, binding) = open_host_session(&registry, CLAUDE_CODE, "egress").unwrap();
    let home = private_home(data.path());
    let credentials = home.join(".credentials.json");
    let replacement = home.join("replacement.json");
    let value = grant(now_unix_millis().unwrap() + MAX_RELAY_LIFETIME_MILLIS);
    write_private(&credentials, &value);
    write_private(&replacement, &value);

    let (relay, packet) =
        VmHostRelay::start(&session, &registry, catalog(&registry, &binding)).unwrap();
    assert!(relay.is_live());
    assert_eq!(relay.binding(), &binding);
    assert_eq!(packet.relay_token.len(), 64);
    assert!(packet.relay_deadline_unix_millis <= relay.deadline_unix_millis());
    let encoded = serde_json::to_string(&packet).unwrap();
    assert!(!encoded.contains(SYNTHETIC_GRANT));
    assert!(!encoded.contains("synthetic-refresh"));
    assert!(!format!("{packet:?}").contains(&packet.relay_token));
    assert_eq!(readiness_status(&packet), "HTTP/1.1 204 No Content\r\n");
    // Atomic replacement uses identical contents, so only file identity changes.
    fs::rename(replacement, credentials).unwrap();
    session.verify_active().unwrap();
    assert_eq!(
        readiness_status(&packet),
        "HTTP/1.1 503 Service Unavailable\r\n"
    );
    drop(relay);
    assert!(session.verify_active().is_err());
}

#[test]
fn relay_refuses_expiring_grants_other_providers_and_foreign_catalogs() {
    let data = tempfile::tempdir().unwrap();
    let registry = registry_with_selected_account(data.path());
    let (session, binding) = open_host_session(&registry, CLAUDE_CODE, "egress").unwrap();
    let home = private_home(data.path());
    write_private(
        &home.join(".credentials.json"),
        &grant(now_unix_millis().unwrap() + 1_000),
    );
    let good = catalog(&registry, &binding);
    assert_eq!(
        preflight_relay(&session, &registry, &good),
        Err(VmRelayError::HostCredentialUnavailable)
    );
    let mut foreign = good.clone();
    foreign.authority_id = "other-authority".into();
    assert!(matches!(
        VmHostRelay::start(&session, &registry, foreign),
        Err(VmRelayError::Cam(VmCamError::CatalogBinding))
    ));
    assert!(matches!(
        open_host_session(&registry, "codex-cli", "egress"),
        Err(VmRelayError::Cam(VmCamError::AuthorityUnavailable))
    ));
    assert!(matches!(
        open_host_session(&registry, "unknown-provider", "egress"),
        Err(VmRelayError::Cam(VmCamError::UnsupportedProvider))
    ));
}

#[test]
fn offline_profile_refuses_before_registry_access() {
    let data = tempfile::tempdir().unwrap();
    let metadata = data.path().join("must-not-exist/stored-accounts.json");
    let registry = StoredAccountRegistry::new(&metadata);
    for provider in [
        CLAUDE_CODE,
        "codex-cli",
        "gemini-cli",
        "grok-cli",
        "cursor",
        "antigravity-cli",
        "vibe-cli",
        "github-copilot",
        "unknown-provider",
    ] {
        for profile in ["none", "unknown"] {
            let assessment = assess_host_broker(&registry, provider, profile);
            assert_eq!(
                assessment.state,
                VmHostBrokerState::Offline,
                "{provider} {profile}"
            );
            assert_eq!(
                assessment.execution_state(true),
                VmExecutionState::Offline,
                "{provider} {profile}"
            );
            assert!(assessment.binding_sha256.is_none());
        }
    }
    assert!(!metadata.parent().unwrap().exists());
}

#[test]
fn assessment_classifies_providers_without_touching_host_state() {
    let data = tempfile::tempdir().unwrap();
    let registry = StoredAccountRegistry::new(data.path().join("missing/stored-accounts.json"));
    for provider in ["gemini-cli", "grok-cli", "cursor", "github-copilot"] {
        let assessment = assess_host_broker(&registry, provider, "egress");
        assert_eq!(
            assessment.state,
            VmHostBrokerState::GuestLoginRequired,
            "{provider}"
        );
        assert_eq!(
            assessment.execution_state(true),
            VmExecutionState::GuestLoginRequired,
            "{provider}"
        );
        assert!(
            assessment
                .reason
                .contains("separately authenticated, CAM-managed guest account"),
            "{provider}: {}",
            assessment.reason
        );
    }
    for unknown in ["future-runtime", "unknown-provider", ""] {
        let assessment = assess_host_broker(&registry, unknown, "egress");
        assert_eq!(assessment.state, VmHostBrokerState::Unsupported);
        assert_eq!(
            assessment.execution_state(true),
            VmExecutionState::Unsupported
        );
    }
    for provider in [CLAUDE_CODE, VIBE_CLI, CODEX_CLI, ANTIGRAVITY_CLI] {
        assert_eq!(
            execution_support(provider),
            VmCamExecutionSupport::HostBrokerRequired,
            "{provider}"
        );
    }
    assert!(!data.path().join("missing").exists());

    // Host-brokerable providers require a selected host sign-in.
    for provider in [CLAUDE_CODE, VIBE_CLI, CODEX_CLI, ANTIGRAVITY_CLI] {
        let assessment = assess_host_broker(&registry, provider, "egress");
        assert_eq!(
            assessment.execution_support,
            VmCamExecutionSupport::HostBrokerRequired,
            "{provider}"
        );
        assert_eq!(
            assessment.state,
            VmHostBrokerState::HostSignInRequired,
            "{provider}"
        );
        assert_eq!(
            assessment.execution_state(true),
            VmExecutionState::HostSignInRequired,
            "{provider}"
        );
    }
}

#[test]
fn open_host_session_and_assess_session_cover_guest_login_providers() {
    let data = tempfile::tempdir().unwrap();
    let registry = StoredAccountRegistry::new(paths::stored_accounts_path(data.path()));
    for (provider, auth_kind, material) in [
        (
            "gemini-cli",
            AuthKind::OAuth,
            StoredAccountMaterial::VendorHome,
        ),
        (
            "github-copilot",
            AuthKind::OAuth,
            StoredAccountMaterial::CredentialStore,
        ),
    ] {
        registry
            .begin_add(provider, ACCOUNT, "Test account", auth_kind, material)
            .unwrap();
        registry.complete_add(provider, ACCOUNT).unwrap();
        registry
            .select_complete_revision(provider, ACCOUNT, None)
            .unwrap();
        let (session, binding) = open_host_session(&registry, provider, "egress").unwrap();
        let assessment = assess_session(&session, &registry);
        assert_eq!(
            assessment.execution_support,
            VmCamExecutionSupport::GuestLoginRequired
        );
        assert_eq!(assessment.state, VmHostBrokerState::GuestLoginRequired);
        assert_eq!(
            assessment.execution_state(true),
            VmExecutionState::GuestLoginRequired
        );
        assert_eq!(
            assessment.selection_revision,
            Some(binding.selection_revision)
        );
        assert!(assessment.binding_sha256.is_some());
        assert!(assessment.relay_deadline_unix_millis.is_none());
        let report = serde_json::to_string(&assessment).unwrap();
        assert!(!report.contains(ACCOUNT));
        assert!(!report.contains(&binding.account_incarnation));
        session.revoke();
    }

    // Host-brokerable providers without stored credentials report HostSignInRequired.
    for (provider, auth_kind, material) in [
        (
            VIBE_CLI,
            AuthKind::ApiKey,
            StoredAccountMaterial::CredentialStore,
        ),
        (
            CODEX_CLI,
            AuthKind::OAuth,
            StoredAccountMaterial::VendorHome,
        ),
        (
            ANTIGRAVITY_CLI,
            AuthKind::OAuth,
            StoredAccountMaterial::VendorHome,
        ),
    ] {
        registry
            .begin_add(provider, ACCOUNT, "Test account", auth_kind, material)
            .unwrap();
        registry.complete_add(provider, ACCOUNT).unwrap();
        registry
            .select_complete_revision(provider, ACCOUNT, None)
            .unwrap();
        let (session, binding) = open_host_session(&registry, provider, "egress").unwrap();
        let assessment = assess_session(&session, &registry);
        assert_eq!(
            assessment.execution_support,
            VmCamExecutionSupport::HostBrokerRequired,
            "{provider}"
        );
        assert_eq!(
            assessment.state,
            VmHostBrokerState::HostSignInRequired,
            "{provider}"
        );
        assert_eq!(
            assessment.execution_state(true),
            VmExecutionState::HostSignInRequired,
            "{provider}"
        );
        assert_eq!(
            assessment.selection_revision,
            Some(binding.selection_revision)
        );
        assert!(assessment.binding_sha256.is_some());
        assert!(assessment.relay_deadline_unix_millis.is_none());
        let report = serde_json::to_string(&assessment).unwrap();
        assert!(!report.contains(ACCOUNT));
        assert!(!report.contains(&binding.account_incarnation));
        session.revoke();
    }
}

#[test]
fn assess_host_broker_reaches_host_ready_and_refuses_non_oauth_claude() {
    let data = tempfile::tempdir().unwrap();
    let registry = registry_with_selected_account(data.path());
    let home = private_home(data.path());
    write_private(
        &home.join(".credentials.json"),
        &grant(now_unix_millis().unwrap() + MAX_RELAY_LIFETIME_MILLIS),
    );
    write_managed_claude_catalog(&home, true);

    let ready = assess_host_broker(&registry, CLAUDE_CODE, "egress");
    assert_eq!(ready.state, VmHostBrokerState::HostReady);
    assert_eq!(ready.execution_state(false), VmExecutionState::HostSignedIn);
    assert_eq!(
        ready.execution_state(true),
        VmExecutionState::VmExecutionReady
    );
    assert!(ready.binding_sha256.is_some());
    assert!(ready.catalog_sha256.is_some());
    assert!(ready.relay_deadline_unix_millis.is_some());

    // A CredentialStore API-key Claude entry is refused fail-closed for the OAuth VM relay.
    let api_data = tempfile::tempdir().unwrap();
    let api_registry = StoredAccountRegistry::new(paths::stored_accounts_path(api_data.path()));
    api_registry
        .begin_add(
            CLAUDE_CODE,
            "api-account",
            "API account",
            AuthKind::ApiKey,
            StoredAccountMaterial::CredentialStore,
        )
        .unwrap();
    api_registry
        .complete_add(CLAUDE_CODE, "api-account")
        .unwrap();
    api_registry
        .select_complete_revision(CLAUDE_CODE, "api-account", None)
        .unwrap();
    let api_assessment = assess_host_broker(&api_registry, CLAUDE_CODE, "egress");
    assert_eq!(api_assessment.state, VmHostBrokerState::HostSignInRequired);
    assert_eq!(
        api_assessment.execution_state(true),
        VmExecutionState::HostSignInRequired
    );
    assert!(api_assessment.relay_deadline_unix_millis.is_none());
}

#[test]
fn assessment_requires_host_selection_and_custody_before_catalog() {
    let data = tempfile::tempdir().unwrap();
    let empty = StoredAccountRegistry::new(paths::stored_accounts_path(data.path()));
    let unselected = assess_host_broker(&empty, CLAUDE_CODE, "egress");
    assert_eq!(unselected.state, VmHostBrokerState::HostSignInRequired);
    assert!(unselected.reason.contains("ambient guest login is refused"));

    let registry = registry_with_selected_account(data.path());
    let missing_credential = assess_host_broker(&registry, CLAUDE_CODE, "egress");
    assert_eq!(
        missing_credential.state,
        VmHostBrokerState::HostSignInRequired
    );
    assert!(missing_credential.binding_sha256.is_some());
    assert!(missing_credential.catalog_sha256.is_none());

    // A signed-in account without an observed catalog is a distinct state.
    let home = private_home(data.path());
    write_private(
        &home.join(".credentials.json"),
        &grant(now_unix_millis().unwrap() + MAX_RELAY_LIFETIME_MILLIS),
    );
    let unobserved = assess_host_broker(&registry, CLAUDE_CODE, "egress");
    assert_eq!(unobserved.state, VmHostBrokerState::CatalogUnobserved);
    assert_eq!(
        unobserved.execution_state(true),
        VmExecutionState::CatalogUnobserved
    );
    let report = serde_json::to_string(&unobserved).unwrap();
    for secret in [
        ACCOUNT,
        SYNTHETIC_GRANT,
        "synthetic-refresh",
        ".credentials",
    ] {
        assert!(!report.contains(secret), "assessment leaked {secret}");
    }
    let (session, _) = open_host_session(&registry, CLAUDE_CODE, "egress").unwrap();
    session.verify_active().unwrap();
}

#[test]
fn host_ready_needs_a_broker_route_to_become_vm_ready() {
    let mut assessment =
        VmHostBrokerAssessment::new(CLAUDE_CODE, VmHostBrokerState::HostReady, "fixture");
    assert_eq!(
        assessment.execution_state(false),
        VmExecutionState::HostSignedIn
    );
    assert_eq!(
        assessment.execution_state(true),
        VmExecutionState::VmExecutionReady
    );
    assessment.state = VmHostBrokerState::CatalogUnobserved;
    assert_eq!(
        assessment.execution_state(true),
        VmExecutionState::CatalogUnobserved
    );
}

#[test]
fn binding_digest_matches_the_doctor_contract() {
    let binding = SelectedAccountBinding {
        provider_id: CLAUDE_CODE.into(),
        account_id: "fixture-private-account".into(),
        account_incarnation: "fixture-incarnation".into(),
        selection_revision: 1,
    };
    let expected = format!(
        "{:x}",
        Sha256::digest(
            serde_json::to_vec(&("mars-lima-cam-doctor-binding-v1", "authority", &binding))
                .unwrap()
        )
    );
    assert_eq!(vm_binding_sha256("authority", &binding), expected);
}

#[test]
fn relay_admits_only_selectable_models_without_a_designated_auxiliary() {
    let data = tempfile::tempdir().unwrap();
    let registry = registry_with_selected_account(data.path());
    let (_session, binding) = open_host_session(&registry, CLAUDE_CODE, "egress").unwrap();
    let plain = catalog(&registry, &binding);
    assert_eq!(plain.auxiliary_model_id(), None);
    assert_eq!(relay_models(&plain).unwrap(), vec!["claude-fixture"]);
}

#[test]
fn relay_admits_the_catalog_designated_auxiliary_without_duplicates() {
    let data = tempfile::tempdir().unwrap();
    let registry = registry_with_selected_account(data.path());
    let (_session, binding) = open_host_session(&registry, CLAUDE_CODE, "egress").unwrap();
    let plain = catalog(&registry, &binding);
    let with_aux = plain
        .clone()
        .with_auxiliary_model_id(Some("claude-aux-fixture".into()))
        .unwrap();
    assert_eq!(with_aux.auxiliary_model_id(), Some("claude-aux-fixture"));
    assert_ne!(with_aux.sha256, plain.sha256);
    with_aux
        .validate(&authority_id_for(registry.metadata_path()), &binding)
        .unwrap();
    assert_eq!(
        relay_models(&with_aux).unwrap(),
        vec!["claude-fixture", "claude-aux-fixture"]
    );
    let already_selectable = plain
        .with_auxiliary_model_id(Some("claude-fixture".into()))
        .unwrap();
    assert_eq!(
        relay_models(&already_selectable).unwrap(),
        vec!["claude-fixture"]
    );
}

#[test]
fn catalog_refuses_malformed_or_unsealed_auxiliary_model_ids() {
    let data = tempfile::tempdir().unwrap();
    let registry = registry_with_selected_account(data.path());
    let (_session, binding) = open_host_session(&registry, CLAUDE_CODE, "egress").unwrap();
    let plain = catalog(&registry, &binding);
    for bad in ["", " claude", "claude aux", "claude\n", "-claude", "a/b"] {
        assert!(
            plain
                .clone()
                .with_auxiliary_model_id(Some(bad.into()))
                .is_err(),
            "{bad:?}"
        );
    }
    let mut tampered = plain.clone();
    tampered.auxiliary_model_id = Some("claude-injected".into());
    assert!(tampered
        .validate(&authority_id_for(registry.metadata_path()), &binding)
        .is_err());
    tampered.auxiliary_model_id = Some("bad id".into());
    tampered.sha256 = tampered.digest().unwrap();
    assert!(tampered
        .validate(&authority_id_for(registry.metadata_path()), &binding)
        .is_err());
}

fn write_managed_claude_catalog(home: &Path, aux: bool) {
    let dir = home.join("cache/model-catalog");
    fs::create_dir_all(&dir).unwrap();
    let mut models = vec![serde_json::json!({
        "id": "claude-main-fixture",
        "section": "main",
        "thinking": {
            "type": "effort",
            "effort_options": [{"id": "low"}, {"id": "high"}]
        },
        "runtime": {"effort_levels": ["low", "high"], "default_effort": "high"}
    })];
    if aux {
        models.push(serde_json::json!({
            "id": "claude-aux-from-cache",
            "section": "overflow",
            "thinking": {"type": "none"}
        }));
    }
    let catalog = serde_json::json!({
        "version": 2,
        "fetchedAt": 1_797_889_531_499i64,
        "catalog": {"surface": "cc", "config": {"models": models}}
    });
    fs::write(
        dir.join("managed.json"),
        serde_json::to_vec(&catalog).unwrap(),
    )
    .unwrap();
}

fn production_catalog(data: &Path, home_dir: &Path, aux: bool) -> VmCamCatalog {
    let registry = registry_with_selected_account(data);
    let home = private_home(data);
    write_managed_claude_catalog(&home, aux);
    let binding = registry.selected_binding(CLAUDE_CODE).unwrap().unwrap();
    let adapter =
        providers::claude_code::ClaudeCodeAdapter::with_home(home_dir).with_data_dir(data);
    let context = Arc::new(
        AuthorityContext::new(StoredAccountRegistry::new(registry.metadata_path()))
            .without_registry_fallback()
            .with_adapter(Arc::new(adapter)),
    );
    prepare_session("egress", context, binding)
        .unwrap()
        .catalog()
        .unwrap()
}

#[test]
fn production_catalog_designates_the_auxiliary_from_the_managed_cache_end_to_end() {
    let data = tempfile::tempdir().unwrap();
    let ambient = tempfile::tempdir().unwrap();
    let catalog = production_catalog(data.path(), ambient.path(), true);
    assert_eq!(catalog.auxiliary_model_id(), Some("claude-aux-from-cache"));
    assert_eq!(
        relay_models(&catalog).unwrap(),
        vec!["claude-main-fixture", "claude-aux-from-cache"]
    );
}

#[test]
fn production_catalog_leaves_the_auxiliary_unset_without_a_designating_cache_entry() {
    let data = tempfile::tempdir().unwrap();
    let ambient = tempfile::tempdir().unwrap();
    let catalog = production_catalog(data.path(), ambient.path(), false);
    assert_eq!(catalog.auxiliary_model_id(), None);
    assert_eq!(relay_models(&catalog).unwrap(), vec!["claude-main-fixture"]);
}

#[test]
fn vibe_oidc_parser_fails_closed_on_malformed_or_header_unsafe_tokens_and_expiry() {
    // Non-string and header-unsafe id_token values must fail closed without falling back to access_token.
    for bad_id_token in [
        serde_json::json!(12345),
        serde_json::json!(true),
        serde_json::json!({}),
        serde_json::json!([]),
        serde_json::json!("FAKE-id\r\nX-Injected: 1"),
        serde_json::json!("FAKE-id\u{0000}null"),
        serde_json::json!("FAKE-id\r\n"),
        serde_json::json!("\r\n"),
        serde_json::json!("FAKE-id\u{0007}ctl"),
        serde_json::json!("FAKE-id\u{007f}del"),
        serde_json::json!("FAKE-id日本語"),
    ] {
        let flat = serde_json::json!({
            "access_token": "FAKE-vibe-valid-access",
            "expires_at": 4_102_444_800.0,
            "id_token": bad_id_token,
            "id_token_expires_at": 4_102_444_800.0
        });
        assert!(
            extract_vibe_oidc_grant(&flat).is_none(),
            "flat doc must fail closed for bad id_token={bad_id_token}"
        );
        let envelope = serde_json::json!({
            "version": 1,
            "entries": {
                "cli-oidc:v1:tokens": flat.to_string()
            }
        });
        assert!(
            extract_vibe_oidc_grant(&envelope).is_none(),
            "envelope must fail closed for bad id_token={bad_id_token}"
        );
    }

    // Header-unsafe or non-string access_token in access_token-only mode also fails closed.
    for bad_access_token in [
        serde_json::json!(12345),
        serde_json::json!(true),
        serde_json::json!({}),
        serde_json::json!([]),
        serde_json::json!("FAKE-acc\r\nX-Injected: 1"),
        serde_json::json!("FAKE-acc\u{0000}null"),
        serde_json::json!("FAKE-acc\u{0007}ctl"),
        serde_json::json!("FAKE-acc日本語"),
    ] {
        let doc = serde_json::json!({
            "access_token": bad_access_token,
            "expires_at": 4_102_444_800.0
        });
        assert!(
            extract_vibe_oidc_grant(&doc).is_none(),
            "must fail closed for bad access_token={bad_access_token}"
        );
    }

    // Non-null malformed expiry fails closed in both id_token and access_token-only modes.
    for bad_expiry in [
        serde_json::json!("not-a-number"),
        serde_json::json!(0),
        serde_json::json!(-1),
        serde_json::json!({}),
        serde_json::json!([]),
        serde_json::json!(true),
    ] {
        let id_token_doc = serde_json::json!({
            "access_token": "FAKE-vibe-access",
            "expires_at": 4_102_444_800.0,
            "id_token": "FAKE-vibe-id",
            "id_token_expires_at": bad_expiry
        });
        assert!(
            extract_vibe_oidc_grant(&id_token_doc).is_none(),
            "must fail closed for bad id_token_expires_at={bad_expiry}"
        );
        let access_only_doc = serde_json::json!({
            "access_token": "FAKE-vibe-access",
            "expires_at": bad_expiry
        });
        assert!(
            extract_vibe_oidc_grant(&access_only_doc).is_none(),
            "must fail closed for bad expires_at={bad_expiry}"
        );
    }
}

#[test]
fn claude_relay_auto_refreshes_expired_relay_oauth_and_updates_file_atomically() {
    use axum::body::{Body, Bytes};
    use axum::http::{HeaderMap, Response, StatusCode};
    use axum::routing::post;
    use axum::Router;
    use std::sync::{mpsc, Arc, Mutex};

    fn json_response(status: StatusCode, value: serde_json::Value) -> Response<Body> {
        Response::builder()
            .status(status)
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&value).unwrap()))
            .unwrap()
    }

    let data = tempfile::tempdir().unwrap();
    let registry = registry_with_selected_account(data.path());
    let (session, binding) = open_host_session(&registry, CLAUDE_CODE, "egress").unwrap();
    let home = private_home(data.path());
    let relay_path = home.join(".relay-oauth.json");
    let expired_at = now_unix_millis().unwrap().saturating_sub(5_000);
    write_private(
        &relay_path,
        &serde_json::json!({
            "claudeAiOauth": {
                "accessToken": "FAKE-stale-claude-access",
                "refreshToken": "FAKE-valid-claude-refresh",
                "expiresAt": expired_at
            },
            "organizationUuid": "40339d8a-9a18-4646-9800-099ed77c5555"
        }),
    );

    let seen_refresh_body: Arc<Mutex<Option<serde_json::Value>>> = Arc::new(Mutex::new(None));
    let seen_upstream_auth: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let refresh_body_clone = Arc::clone(&seen_refresh_body);
    let upstream_auth_clone = Arc::clone(&seen_upstream_auth);

    let (port_tx, port_rx) = mpsc::channel();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let server_thread = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let app = Router::new()
                .route(
                    "/v1/oauth/token",
                    post(move |raw: Bytes| {
                        let slot = Arc::clone(&refresh_body_clone);
                        async move {
                            let body: serde_json::Value = serde_json::from_slice(&raw).unwrap();
                            *slot.lock().unwrap() = Some(body);
                            json_response(
                                StatusCode::OK,
                                serde_json::json!({
                                    "access_token": "FAKE-refreshed-claude-access",
                                    "refresh_token": "FAKE-rotated-claude-refresh",
                                    "expires_in": 3600,
                                    "token_type": "Bearer"
                                }),
                            )
                        }
                    }),
                )
                .route(
                    "/v1/messages",
                    post(move |headers: HeaderMap| {
                        let auth_slot = Arc::clone(&upstream_auth_clone);
                        async move {
                            *auth_slot.lock().unwrap() = headers
                                .get("authorization")
                                .and_then(|v| v.to_str().ok())
                                .map(str::to_owned);
                            json_response(
                                StatusCode::OK,
                                serde_json::json!({
                                    "id": "msg_test",
                                    "type": "message",
                                    "role": "assistant",
                                    "content": [{"type": "text", "text": "ok"}],
                                    "model": "claude-fixture",
                                    "stop_reason": "end_turn"
                                }),
                            )
                        }
                    }),
                );
            let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
                .await
                .unwrap();
            let port = listener.local_addr().unwrap().port();
            port_tx.send(port).unwrap();
            axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = shutdown_rx.await;
                })
                .await
                .unwrap();
        });
    });
    let server_port = port_rx.recv().unwrap();
    let token_url = format!("http://127.0.0.1:{server_port}/v1/oauth/token");

    // Non-loopback token URL override is refused fail-closed.
    let good = catalog(&registry, &binding);
    assert_eq!(
        preflight_relay_with_oauth_token_url(
            &session,
            &registry,
            &good,
            "https://example.invalid/v1/oauth/token"
        ),
        Err(VmRelayError::HostCredentialUnavailable)
    );

    // Loopback refresh succeeds, atomically updates `.relay-oauth.json` (0600),
    // and starts a live Claude host relay forwarding the refreshed access token.
    let (relay, packet) = VmHostRelay::start_for_provider_with_loopback_endpoints(
        &session,
        &registry,
        good,
        server_port,
        Some(&token_url),
    )
    .unwrap();
    assert!(relay.is_live());
    assert!(relay.deadline_unix_millis() > now_unix_millis().unwrap() + 60_000);

    let refresh_req = seen_refresh_body
        .lock()
        .unwrap()
        .clone()
        .expect("refresh request sent");
    assert_eq!(refresh_req["grant_type"], "refresh_token");
    assert_eq!(refresh_req["refresh_token"], "FAKE-valid-claude-refresh");
    assert_eq!(
        refresh_req["client_id"],
        crate::providers::claude_code::claude_oauth::CLIENT_ID
    );

    // Persisted `.relay-oauth.json` is 0600 and holds the refreshed credentials.
    assert_eq!(
        fs::metadata(&relay_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let updated: serde_json::Value =
        serde_json::from_slice(&fs::read(&relay_path).unwrap()).unwrap();
    assert_eq!(
        updated["claudeAiOauth"]["accessToken"],
        "FAKE-refreshed-claude-access"
    );
    assert_eq!(
        updated["claudeAiOauth"]["refreshToken"],
        "FAKE-rotated-claude-refresh"
    );
    assert!(
        updated["claudeAiOauth"]["expiresAt"].as_u64().unwrap()
            > now_unix_millis().unwrap() + 3_000_000
    );
    assert_eq!(
        updated["organizationUuid"],
        "40339d8a-9a18-4646-9800-099ed77c5555"
    );

    // Issue a live request through the relay and verify it forwards the refreshed token.
    let client_rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let status = client_rt.block_on(async {
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        client
            .post(format!(
                "http://127.0.0.1:{}/v1/messages",
                packet.relay_port
            ))
            .bearer_auth(&packet.relay_token)
            .json(&serde_json::json!({
                "model": "claude-fixture",
                "max_tokens": 16,
                "messages": [{"role": "user", "content": "hi"}]
            }))
            .send()
            .await
            .unwrap()
            .status()
    });
    drop(client_rt);
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        seen_upstream_auth.lock().unwrap().as_deref(),
        Some("Bearer FAKE-refreshed-claude-access")
    );

    drop(relay);
    let _ = shutdown_tx.send(());
    server_thread.join().unwrap();
}

#[test]
fn claude_relay_refresh_failure_fails_closed_without_corrupting_relay_oauth() {
    use axum::http::StatusCode;
    use axum::routing::post;
    use axum::Router;
    use std::sync::mpsc;

    let data = tempfile::tempdir().unwrap();
    let registry = registry_with_selected_account(data.path());
    let (session, binding) = open_host_session(&registry, CLAUDE_CODE, "egress").unwrap();
    let home = private_home(data.path());
    let relay_path = home.join(".relay-oauth.json");
    let original = serde_json::json!({
        "claudeAiOauth": {
            "accessToken": "FAKE-expired-access",
            "refreshToken": "FAKE-revoked-refresh",
            "expiresAt": now_unix_millis().unwrap().saturating_sub(10_000)
        }
    });
    write_private(&relay_path, &original);
    let original_bytes = fs::read(&relay_path).unwrap();

    let (port_tx, port_rx) = mpsc::channel();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let server_thread = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let app = Router::new().route(
                "/v1/oauth/token",
                post(|| async { (StatusCode::UNAUTHORIZED, "FAKE-secret-upstream-error") }),
            );
            let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
                .await
                .unwrap();
            let port = listener.local_addr().unwrap().port();
            port_tx.send(port).unwrap();
            axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = shutdown_rx.await;
                })
                .await
                .unwrap();
        });
    });
    let server_port = port_rx.recv().unwrap();
    let token_url = format!("http://127.0.0.1:{server_port}/v1/oauth/token");

    let good = catalog(&registry, &binding);
    let err = preflight_relay_with_oauth_token_url(&session, &registry, &good, &token_url)
        .expect_err("revoked refresh token must fail closed");
    assert_eq!(err, VmRelayError::HostCredentialUnavailable);
    assert!(!err.to_string().contains("FAKE-"));
    assert_eq!(
        fs::read(&relay_path).unwrap(),
        original_bytes,
        "failed refresh must leave .relay-oauth.json untouched"
    );

    let _ = shutdown_tx.send(());
    server_thread.join().unwrap();
}

#[test]
fn claude_relay_revoked_or_superseded_session_never_refreshes_or_mutates_relay_oauth() {
    use axum::body::Body;
    use axum::http::{Response, StatusCode};
    use axum::routing::post;
    use axum::Router;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{mpsc, Arc};

    let data = tempfile::tempdir().unwrap();
    let registry = registry_with_selected_account(data.path());
    let home = private_home(data.path());
    let relay_path = home.join(".relay-oauth.json");
    let original = serde_json::json!({
        "claudeAiOauth": {
            "accessToken": "FAKE-expired-access",
            "refreshToken": "FAKE-valid-refresh-must-not-rotate",
            "expiresAt": now_unix_millis().unwrap().saturating_sub(10_000)
        },
        "organizationUuid": "40339d8a-9a18-4646-9800-099ed77c5555"
    });
    write_private(&relay_path, &original);
    let original_bytes = fs::read(&relay_path).unwrap();

    let request_count = Arc::new(AtomicUsize::new(0));
    let request_count_server = Arc::clone(&request_count);
    let (port_tx, port_rx) = mpsc::channel();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let server_thread = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let app = Router::new().route(
                "/v1/oauth/token",
                post(move || {
                    let count = Arc::clone(&request_count_server);
                    async move {
                        count.fetch_add(1, Ordering::SeqCst);
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/json")
                            .body(Body::from(
                                serde_json::to_vec(&serde_json::json!({
                                    "access_token": "FAKE-should-never-be-minted",
                                    "refresh_token": "FAKE-should-never-rotate",
                                    "expires_in": 3600,
                                    "token_type": "Bearer"
                                }))
                                .unwrap(),
                            ))
                            .unwrap()
                    }
                }),
            );
            let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
                .await
                .unwrap();
            let port = listener.local_addr().unwrap().port();
            port_tx.send(port).unwrap();
            axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = shutdown_rx.await;
                })
                .await
                .unwrap();
        });
    });
    let server_port = port_rx.recv().unwrap();
    let token_url = format!("http://127.0.0.1:{server_port}/v1/oauth/token");

    // Case 1: Explicitly revoked session must fail closed before any OAuth refresh.
    let (revoked_session, revoked_binding) =
        open_host_session(&registry, CLAUDE_CODE, "egress").unwrap();
    let revoked_catalog = catalog(&registry, &revoked_binding);
    revoked_session.revoke();

    assert_eq!(
        preflight_relay_with_oauth_token_url(
            &revoked_session,
            &registry,
            &revoked_catalog,
            &token_url,
        ),
        Err(VmRelayError::Cam(VmCamError::AuthorityUnavailable))
    );
    assert!(matches!(
        VmHostRelay::start_for_provider_with_loopback_endpoints(
            &revoked_session,
            &registry,
            revoked_catalog,
            server_port,
            Some(&token_url),
        ),
        Err(VmRelayError::Cam(VmCamError::AuthorityUnavailable))
    ));
    assert_eq!(request_count.load(Ordering::SeqCst), 0);
    assert_eq!(
        fs::read(&relay_path).unwrap(),
        original_bytes,
        "revoked session must leave .relay-oauth.json untouched"
    );

    // Case 2: Selection-superseded session must also fail closed before any OAuth refresh.
    let (superseded_session, superseded_binding) =
        open_host_session(&registry, CLAUDE_CODE, "egress").unwrap();
    let superseded_catalog = catalog(&registry, &superseded_binding);
    registry
        .begin_add(
            CLAUDE_CODE,
            "other-account",
            "Other account",
            AuthKind::OAuth,
            StoredAccountMaterial::VendorHome,
        )
        .unwrap();
    registry.complete_add(CLAUDE_CODE, "other-account").unwrap();
    registry
        .select_complete_revision(CLAUDE_CODE, "other-account", None)
        .unwrap();

    assert_eq!(
        preflight_relay_with_oauth_token_url(
            &superseded_session,
            &registry,
            &superseded_catalog,
            &token_url,
        ),
        Err(VmRelayError::Cam(VmCamError::AuthorityUnavailable))
    );
    assert!(matches!(
        VmHostRelay::start_for_provider_with_loopback_endpoints(
            &superseded_session,
            &registry,
            superseded_catalog,
            server_port,
            Some(&token_url),
        ),
        Err(VmRelayError::Cam(VmCamError::AuthorityUnavailable))
    ));
    assert_eq!(request_count.load(Ordering::SeqCst), 0);
    assert_eq!(
        fs::read(&relay_path).unwrap(),
        original_bytes,
        "selection-superseded session must leave .relay-oauth.json untouched"
    );

    let _ = shutdown_tx.send(());
    server_thread.join().unwrap();
}

fn synthetic_jwt_with_exp(exp_secs: u64) -> String {
    let header =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","typ":"JWT"}"#);
    let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(format!(r#"{{"sub":"user-1","exp":{exp_secs}}}"#).as_bytes());
    format!("{header}.{payload}.FAKE-signature")
}

fn write_private_overwrite(path: &Path, value: &serde_json::Value) {
    let file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    serde_json::to_writer(file, value).unwrap();
}

#[test]
fn codex_oauth_host_relay_forwards_backend_api_strips_spoofed_account_id_and_rejects_expired_jwt() {
    use axum::body::Body;
    use axum::http::{HeaderMap, Response, StatusCode};
    use axum::routing::post;
    use axum::Router;
    use std::sync::{mpsc, Arc, Mutex};

    let data = tempfile::tempdir().unwrap();
    let registry = StoredAccountRegistry::new(paths::stored_accounts_path(data.path()));
    registry
        .begin_add(
            CODEX_CLI,
            ACCOUNT,
            "Codex OAuth",
            AuthKind::OAuth,
            StoredAccountMaterial::VendorHome,
        )
        .unwrap();
    registry.complete_add(CODEX_CLI, ACCOUNT).unwrap();
    registry
        .select_complete_revision(CODEX_CLI, ACCOUNT, None)
        .unwrap();
    let (session, binding) = open_host_session(&registry, CODEX_CLI, "egress").unwrap();
    let home = providers::managed_account_dir(data.path(), CODEX_CLI, ACCOUNT);
    fs::create_dir_all(&home).unwrap();
    fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();
    let auth_path = home.join("auth.json");
    let good = catalog(&registry, &binding);

    let now_secs = now_unix_millis().unwrap() / 1000;

    // 1. Expired and within-skew JWT `exp` values are rejected cleanly.
    for bad_exp in [now_secs.saturating_sub(120), now_secs + 10] {
        write_private_overwrite(
            &auth_path,
            &serde_json::json!({
                "auth_mode": "chatgpt",
                "tokens": {
                    "access_token": synthetic_jwt_with_exp(bad_exp),
                    "account_id": "acct-host-123"
                }
            }),
        );
        assert_eq!(
            preflight_relay(&session, &registry, &good),
            Err(VmRelayError::HostCredentialUnavailable)
        );
    }

    // 2. Header-unsafe `account_id` fails closed.
    let valid_jwt = synthetic_jwt_with_exp(now_secs + 1800);
    write_private_overwrite(
        &auth_path,
        &serde_json::json!({
            "auth_mode": "chatgpt",
            "tokens": {
                "access_token": &valid_jwt,
                "account_id": "acct\r\nX-Injected: 1"
            }
        }),
    );
    assert_eq!(
        preflight_relay(&session, &registry, &good),
        Err(VmRelayError::HostCredentialUnavailable)
    );

    // 3. Valid OAuth auth.json forwards `/backend-api/codex/responses` with host JWT + ChatGPT-Account-Id,
    //    strips spoofed guest ChatGPT-Account-Id, rejects disallowed paths, and revokes on file replacement.
    let valid_doc = serde_json::json!({
        "auth_mode": "chatgpt",
        "tokens": {
            "access_token": &valid_jwt,
            "account_id": "acct-host-123",
            "refresh_token": "FAKE-codex-refresh-must-stay-on-host"
        }
    });
    write_private_overwrite(&auth_path, &valid_doc);

    let seen_headers: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_clone = Arc::clone(&seen_headers);
    let (port_tx, port_rx) = mpsc::channel();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let server_thread = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let app = Router::new().route(
                "/backend-api/codex/responses",
                post(move |headers: HeaderMap| {
                    let seen = Arc::clone(&seen_clone);
                    async move {
                        let mut guard = seen.lock().unwrap();
                        for (k, v) in &headers {
                            if let Ok(val) = v.to_str() {
                                guard.push((k.as_str().to_owned(), val.to_owned()));
                            }
                        }
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/json")
                            .body(Body::from(r#"{"id":"resp_codex","status":"completed"}"#))
                            .unwrap()
                    }
                }),
            );
            let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
                .await
                .unwrap();
            let port = listener.local_addr().unwrap().port();
            port_tx.send(port).unwrap();
            axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = shutdown_rx.await;
                })
                .await
                .unwrap();
        });
    });
    let upstream_port = port_rx.recv().unwrap();

    let (relay, packet) = VmHostRelay::start_for_provider_with_loopback_upstream(
        &session,
        &registry,
        good,
        upstream_port,
    )
    .unwrap();
    assert!(relay.is_live());
    let encoded_packet = serde_json::to_string(&packet).unwrap();
    assert!(!encoded_packet.contains(&valid_jwt));
    assert!(!encoded_packet.contains("FAKE-codex-refresh"));

    let client_rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    client_rt.block_on(async {
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let base = format!("http://127.0.0.1:{}", packet.relay_port);

        // Allowed `/backend-api/codex/responses` succeeds and strips spoofed `ChatGPT-Account-Id`.
        let ok = client
            .post(format!("{base}/backend-api/codex/responses"))
            .bearer_auth(&packet.relay_token)
            .header("ChatGPT-Account-Id", "spoofed-guest-acct")
            .json(&serde_json::json!({"model": "gpt-5.4", "input": "hi"}))
            .send()
            .await
            .unwrap();
        assert_eq!(ok.status(), StatusCode::OK);

        // Disallowed paths and path traversal are refused with 404.
        for bad in [
            "/v1/unauthorized",
            "/backend-api/../v1/secret",
            "/backend-api/%2e%2e/secret",
            "/userinfo",
        ] {
            let status = client
                .post(format!("{base}{bad}"))
                .bearer_auth(&packet.relay_token)
                .json(&serde_json::json!({}))
                .send()
                .await
                .unwrap()
                .status();
            assert_eq!(status, StatusCode::NOT_FOUND, "{bad}");
        }
    });
    drop(client_rt);

    let captured = seen_headers.lock().unwrap().clone();
    assert!(
        captured
            .iter()
            .any(|(k, v)| k == "authorization" && v == &format!("Bearer {valid_jwt}")),
        "expected host JWT authorization header, got: {captured:?}"
    );
    let acct_headers: Vec<&str> = captured
        .iter()
        .filter(|(k, _)| k == "chatgpt-account-id")
        .map(|(_, v)| v.as_str())
        .collect();
    assert_eq!(acct_headers, vec!["acct-host-123"]);
    assert!(!captured.iter().any(|(_, v)| v == "spoofed-guest-acct"));

    // Replacing auth.json revokes live relay admission.
    let replacement = home.join("auth.replacement.json");
    write_private(&replacement, &valid_doc);
    fs::rename(replacement, &auth_path).unwrap();
    assert_eq!(
        readiness_status(&packet),
        "HTTP/1.1 503 Service Unavailable\r\n"
    );

    drop(relay);
    let _ = shutdown_tx.send(());
    server_thread.join().unwrap();
}

#[test]
fn antigravity_oauth_host_relay_forwards_v1internal_and_userinfo_rejects_expired_and_revokes() {
    use axum::body::Body;
    use axum::http::{HeaderMap, Response, StatusCode};
    use axum::routing::{get, post};
    use axum::Router;
    use std::sync::{mpsc, Arc, Mutex};
    use time::{format_description::well_known::Rfc3339, Duration as TimeDuration, OffsetDateTime};

    let data = tempfile::tempdir().unwrap();
    let registry = StoredAccountRegistry::new(paths::stored_accounts_path(data.path()));
    registry
        .begin_add(
            ANTIGRAVITY_CLI,
            ACCOUNT,
            "Antigravity OAuth",
            AuthKind::OAuth,
            StoredAccountMaterial::VendorHome,
        )
        .unwrap();
    registry.complete_add(ANTIGRAVITY_CLI, ACCOUNT).unwrap();
    registry
        .select_complete_revision(ANTIGRAVITY_CLI, ACCOUNT, None)
        .unwrap();
    let (session, binding) = open_host_session(&registry, ANTIGRAVITY_CLI, "egress").unwrap();
    let home = providers::managed_account_dir(data.path(), ANTIGRAVITY_CLI, ACCOUNT);
    let token_dir = home.join(".gemini/antigravity-cli");
    fs::create_dir_all(&token_dir).unwrap();
    fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();
    let token_path = token_dir.join("antigravity-oauth-token-unified");
    let good = catalog(&registry, &binding);

    let now = OffsetDateTime::now_utc();
    let expired_rfc3339 = (now - TimeDuration::seconds(120)).format(&Rfc3339).unwrap();
    let skewed_rfc3339 = (now + TimeDuration::seconds(15)).format(&Rfc3339).unwrap();
    let future_rfc3339 = (now + TimeDuration::seconds(1800))
        .format(&Rfc3339)
        .unwrap();

    // 1. Expired and within-60s-skew tokens are refused cleanly.
    for bad_expiry in [&expired_rfc3339, &skewed_rfc3339] {
        write_private_overwrite(
            &token_path,
            &serde_json::json!({
                "unified": true,
                "auth_method": "consumer",
                "id_token_email": "user@example.invalid",
                "token": {
                    "access_token": "FAKE-google-access-token",
                    "token_type": "Bearer",
                    "refresh_token": "FAKE-google-refresh-must-stay-on-host",
                    "expiry": bad_expiry
                }
            }),
        );
        assert_eq!(
            preflight_relay(&session, &registry, &good),
            Err(VmRelayError::HostCredentialUnavailable)
        );
    }

    // 2. Valid Google OAuth token forwards POST /v1internal:loadCodeAssist and GET /userinfo.
    let valid_doc = serde_json::json!({
        "unified": true,
        "auth_method": "consumer",
        "id_token_email": "user@example.invalid",
        "token": {
            "access_token": "FAKE-google-live-token",
            "token_type": "Bearer",
            "refresh_token": "FAKE-google-refresh-must-stay-on-host",
            "expiry": future_rfc3339
        }
    });
    write_private_overwrite(&token_path, &valid_doc);

    let seen_primary: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_userinfo: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_primary_clone = Arc::clone(&seen_primary);
    let seen_userinfo_clone = Arc::clone(&seen_userinfo);

    let (ports_tx, ports_rx) = mpsc::channel();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let server_thread = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let primary_app = Router::new().route(
                "/v1internal:loadCodeAssist",
                post(move |headers: HeaderMap| {
                    let seen = Arc::clone(&seen_primary_clone);
                    async move {
                        let mut guard = seen.lock().unwrap();
                        for (k, v) in &headers {
                            if let Ok(val) = v.to_str() {
                                guard.push((k.as_str().to_owned(), val.to_owned()));
                            }
                        }
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/json")
                            .body(Body::from(r#"{"cloudaicompanionProject":"proj-1"}"#))
                            .unwrap()
                    }
                }),
            );
            let userinfo_app = Router::new().route(
                "/oauth2/v2/userinfo",
                get(move |headers: HeaderMap| {
                    let seen = Arc::clone(&seen_userinfo_clone);
                    async move {
                        let mut guard = seen.lock().unwrap();
                        for (k, v) in &headers {
                            if let Ok(val) = v.to_str() {
                                guard.push((k.as_str().to_owned(), val.to_owned()));
                            }
                        }
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/json")
                            .body(Body::from(r#"{"email":"user@example.invalid"}"#))
                            .unwrap()
                    }
                }),
            );
            let primary_listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
                .await
                .unwrap();
            let userinfo_listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
                .await
                .unwrap();
            let primary_port = primary_listener.local_addr().unwrap().port();
            let userinfo_port = userinfo_listener.local_addr().unwrap().port();
            ports_tx.send((primary_port, userinfo_port)).unwrap();
            let (s1, r1) = tokio::sync::oneshot::channel::<()>();
            let (s2, r2) = tokio::sync::oneshot::channel::<()>();
            let t1 = tokio::spawn(async move {
                axum::serve(primary_listener, primary_app)
                    .with_graceful_shutdown(async move {
                        let _ = r1.await;
                    })
                    .await
                    .unwrap();
            });
            let t2 = tokio::spawn(async move {
                axum::serve(userinfo_listener, userinfo_app)
                    .with_graceful_shutdown(async move {
                        let _ = r2.await;
                    })
                    .await
                    .unwrap();
            });
            let _ = shutdown_rx.await;
            let _ = s1.send(());
            let _ = s2.send(());
            let _ = t1.await;
            let _ = t2.await;
        });
    });
    let (primary_port, userinfo_port) = ports_rx.recv().unwrap();
    let userinfo_url = format!("http://127.0.0.1:{userinfo_port}/oauth2/v2/userinfo");

    let (relay, packet) = VmHostRelay::start_for_provider_with_loopback_upstream_and_userinfo(
        &session,
        &registry,
        good,
        primary_port,
        Some(&userinfo_url),
    )
    .unwrap();
    assert!(relay.is_live());
    let encoded_packet = serde_json::to_string(&packet).unwrap();
    assert!(!encoded_packet.contains("FAKE-google-live-token"));
    assert!(!encoded_packet.contains("FAKE-google-refresh"));

    let client_rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    client_rt.block_on(async {
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let base = format!("http://127.0.0.1:{}", packet.relay_port);

        // Primary route: POST /v1internal:loadCodeAssist
        let load = client
            .post(format!("{base}/v1internal:loadCodeAssist"))
            .bearer_auth(&packet.relay_token)
            .header("chatgpt-account-id", "spoofed")
            .json(&serde_json::json!({"metadata": {"ideType": "ANTIGRAVITY"}}))
            .send()
            .await
            .unwrap();
        assert_eq!(load.status(), StatusCode::OK);
        let load_json: serde_json::Value = load.json().await.unwrap();
        assert_eq!(load_json["cloudaicompanionProject"], "proj-1");

        // Secondary exact route: GET /userinfo
        let info = client
            .get(format!("{base}/userinfo"))
            .bearer_auth(&packet.relay_token)
            .header("chatgpt-account-id", "spoofed")
            .send()
            .await
            .unwrap();
        assert_eq!(info.status(), StatusCode::OK);
        let info_json: serde_json::Value = info.json().await.unwrap();
        assert_eq!(info_json["email"], "user@example.invalid");

        // Disallowed routes are refused with 404.
        for bad in ["/v1/evil", "/v1internal:../evil", "/userinfo?extra=1"] {
            let status = client
                .post(format!("{base}{bad}"))
                .bearer_auth(&packet.relay_token)
                .json(&serde_json::json!({}))
                .send()
                .await
                .unwrap()
                .status();
            assert_eq!(status, StatusCode::NOT_FOUND, "{bad}");
        }
        let post_userinfo = client
            .post(format!("{base}/userinfo"))
            .bearer_auth(&packet.relay_token)
            .send()
            .await
            .unwrap()
            .status();
        assert_eq!(post_userinfo, StatusCode::NOT_FOUND);
    });
    drop(client_rt);

    let primary_headers = seen_primary.lock().unwrap().clone();
    assert!(primary_headers
        .iter()
        .any(|(k, v)| k == "authorization" && v == "Bearer FAKE-google-live-token"));
    assert!(!primary_headers
        .iter()
        .any(|(k, _)| k == "chatgpt-account-id"));

    let userinfo_headers = seen_userinfo.lock().unwrap().clone();
    assert!(userinfo_headers
        .iter()
        .any(|(k, v)| k == "authorization" && v == "Bearer FAKE-google-live-token"));
    assert!(!userinfo_headers
        .iter()
        .any(|(k, _)| k == "chatgpt-account-id"));

    // Replacing antigravity-oauth-token-unified revokes relay admission.
    let replacement = token_dir.join("token.replacement");
    write_private(&replacement, &valid_doc);
    fs::rename(replacement, &token_path).unwrap();
    assert_eq!(
        readiness_status(&packet),
        "HTTP/1.1 503 Service Unavailable\r\n"
    );

    drop(relay);
    let _ = shutdown_tx.send(());
    server_thread.join().unwrap();
}

#[test]
fn claude_legacy_claude_json_only_home_detects_keychain_oauth_from_disk_without_spawn() {
    let data = tempfile::tempdir().unwrap();
    let registry = registry_with_selected_account(data.path());
    let (session, binding) = open_host_session(&registry, CLAUDE_CODE, "egress").unwrap();
    let home = private_home(data.path());
    // Write only `.claude.json` containing `oauthAccount` (no `.credentials.json` or `.relay-oauth.json`).
    write_private(
        &home.join(".claude.json"),
        &serde_json::json!({
            "oauthAccount": {
                "emailAddress": "legacy@example.invalid"
            }
        }),
    );

    let good = catalog(&registry, &binding);
    let result = preflight_relay(&session, &registry, &good);
    #[cfg(target_os = "macos")]
    assert_eq!(
        result,
        Err(VmRelayError::HostKeychainBackedOAuth),
        "macOS .claude.json-only legacy home must return HostKeychainBackedOAuth purely from disk"
    );
    #[cfg(not(target_os = "macos"))]
    assert_eq!(result, Err(VmRelayError::HostCredentialUnavailable));

    // A `.claude.json` without `oauthAccount` must return HostCredentialUnavailable even on macOS.
    fs::remove_file(home.join(".claude.json")).unwrap();
    write_private(
        &home.join(".claude.json"),
        &serde_json::json!({ "projects": {} }),
    );
    assert_eq!(
        preflight_relay(&session, &registry, &good),
        Err(VmRelayError::HostCredentialUnavailable)
    );
}

#[test]
fn claude_and_vibe_api_key_custody_accepts_hyphenated_api_key_file_without_credential_store() {
    use std::os::unix::fs::PermissionsExt;

    for (provider, account_id, key_text) in [
        (CLAUDE_CODE, "claude-api", "sk-ant-FAKE-hyphen-key-0001"),
        (VIBE_CLI, "vibe-api", "FAKE-mistral-hyphen-key-0001"),
    ] {
        let data = tempfile::tempdir().unwrap();
        let data_path = data.path();
        fs::set_permissions(data_path, fs::Permissions::from_mode(0o700)).unwrap();
        let registry = StoredAccountRegistry::new(paths::stored_accounts_path(data_path));
        registry
            .begin_add(
                provider,
                account_id,
                account_id,
                AuthKind::ApiKey,
                StoredAccountMaterial::VendorHome,
            )
            .unwrap();
        registry.complete_add(provider, account_id).unwrap();
        registry.select_complete(provider, account_id).unwrap();

        let home = providers::managed_account_dir(data_path, provider, account_id);
        fs::create_dir_all(&home).unwrap();
        for dir in [
            data_path.join("accounts"),
            data_path.join("accounts").join(provider),
            home.clone(),
        ] {
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let key_path = home.join("api-key");
        fs::write(&key_path, key_text.as_bytes()).unwrap();
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();

        let (session, binding) = open_host_session(&registry, provider, "egress").unwrap();
        let cat = catalog(&registry, &binding);
        let deadline = preflight_relay(&session, &registry, &cat).unwrap_or_else(|err| {
            panic!("{provider} VendorHome `api-key` preflight failed: {err}")
        });
        assert!(deadline > now_unix_millis().unwrap());
    }
}

#[test]
fn antigravity_refresh_command_strips_relay_override_env_vars() {
    let home = tempfile::tempdir().unwrap();
    let command = antigravity_refresh_command(Path::new("/usr/bin/agy"), home.path());
    let envs: std::collections::HashMap<_, _> = command.get_envs().collect();
    assert_eq!(
        envs.get(std::ffi::OsStr::new("HOME")),
        Some(&Some(home.path().as_os_str()))
    );
    for removed in [
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "XDG_STATE_HOME",
        "CLOUD_CODE_URL",
        "USER_INFO_OVERRIDE_URL",
    ] {
        assert_eq!(
            envs.get(std::ffi::OsStr::new(removed)),
            Some(&None),
            "{removed} must be removed from host-side Antigravity token refresh"
        );
    }
}
