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
