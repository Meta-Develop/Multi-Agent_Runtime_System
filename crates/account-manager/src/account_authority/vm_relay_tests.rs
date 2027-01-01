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
    for provider in [
        "codex-cli",
        "gemini-cli",
        "grok-cli",
        "cursor",
        "antigravity-cli",
        "github-copilot",
    ] {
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
    assert_eq!(
        execution_support("vibe-cli"),
        VmCamExecutionSupport::HostBrokerRequired
    );
    assert!(!data.path().join("missing").exists());

    // Host-brokerable providers (claude-code and vibe-cli) require a selected host sign-in.
    let vibe_assessment = assess_host_broker(&registry, "vibe-cli", "egress");
    assert_eq!(
        vibe_assessment.execution_support,
        VmCamExecutionSupport::HostBrokerRequired
    );
    assert_eq!(vibe_assessment.state, VmHostBrokerState::HostSignInRequired);
    assert_eq!(
        vibe_assessment.execution_state(true),
        VmExecutionState::HostSignInRequired
    );
}

#[test]
fn open_host_session_and_assess_session_cover_guest_login_providers() {
    let data = tempfile::tempdir().unwrap();
    let registry = StoredAccountRegistry::new(paths::stored_accounts_path(data.path()));
    for (provider, auth_kind, material) in [
        (
            "antigravity-cli",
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

    // vibe-cli is host-brokerable; without stored credentials it reports HostSignInRequired.
    registry
        .begin_add(
            "vibe-cli",
            ACCOUNT,
            "Test account",
            AuthKind::ApiKey,
            StoredAccountMaterial::CredentialStore,
        )
        .unwrap();
    registry.complete_add("vibe-cli", ACCOUNT).unwrap();
    registry
        .select_complete_revision("vibe-cli", ACCOUNT, None)
        .unwrap();
    let (vibe_session, vibe_binding) = open_host_session(&registry, "vibe-cli", "egress").unwrap();
    let vibe_assessment = assess_session(&vibe_session, &registry);
    assert_eq!(
        vibe_assessment.execution_support,
        VmCamExecutionSupport::HostBrokerRequired
    );
    assert_eq!(vibe_assessment.state, VmHostBrokerState::HostSignInRequired);
    assert_eq!(
        vibe_assessment.execution_state(true),
        VmExecutionState::HostSignInRequired
    );
    assert_eq!(
        vibe_assessment.selection_revision,
        Some(vibe_binding.selection_revision)
    );
    assert!(vibe_assessment.binding_sha256.is_some());
    assert!(vibe_assessment.relay_deadline_unix_millis.is_none());
    let vibe_report = serde_json::to_string(&vibe_assessment).unwrap();
    assert!(!vibe_report.contains(ACCOUNT));
    assert!(!vibe_report.contains(&vibe_binding.account_incarnation));
    vibe_session.revoke();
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
