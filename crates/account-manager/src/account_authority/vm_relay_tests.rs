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
    for provider in ["gemini-cli", "cursor"] {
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
    let all_brokered = [
        CLAUDE_CODE,
        VIBE_CLI,
        CODEX_CLI,
        ANTIGRAVITY_CLI,
        GROK_CLI,
        DEEPSEEK_CLI,
        GITHUB_COPILOT,
        OPENCODE_CLI,
    ];
    for provider in all_brokered {
        assert_eq!(
            execution_support(provider),
            VmCamExecutionSupport::HostBrokerRequired,
            "{provider}"
        );
    }
    assert!(!data.path().join("missing").exists());

    // Host-brokerable providers require a selected host sign-in.
    for provider in all_brokered {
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
        ("cursor", AuthKind::OAuth, StoredAccountMaterial::VendorHome),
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
        (GROK_CLI, AuthKind::OAuth, StoredAccountMaterial::VendorHome),
        (
            DEEPSEEK_CLI,
            AuthKind::ApiKey,
            StoredAccountMaterial::VendorHome,
        ),
        (
            GITHUB_COPILOT,
            AuthKind::OAuth,
            StoredAccountMaterial::VendorHome,
        ),
        (
            OPENCODE_CLI,
            AuthKind::ApiKey,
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
    assert_eq!(packet.auth_kind, Some(AuthKind::OAuth));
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

fn setup_provider_home(
    data: &Path,
    provider: &str,
    auth_kind: AuthKind,
) -> (StoredAccountRegistry, std::path::PathBuf) {
    fs::set_permissions(data, fs::Permissions::from_mode(0o700)).unwrap();
    let registry = StoredAccountRegistry::new(paths::stored_accounts_path(data));
    registry
        .begin_add(
            provider,
            ACCOUNT,
            "Test account",
            auth_kind,
            StoredAccountMaterial::VendorHome,
        )
        .unwrap();
    registry.complete_add(provider, ACCOUNT).unwrap();
    registry
        .select_complete_revision(provider, ACCOUNT, None)
        .unwrap();
    let home = providers::managed_account_dir(data, provider, ACCOUNT);
    fs::create_dir_all(&home).unwrap();
    for dir in [
        data.join("accounts"),
        data.join("accounts").join(provider),
        home.clone(),
    ] {
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    (registry, home)
}

#[test]
fn grok_oidc_and_api_key_host_relay_custody_forwards_enforces_expiry_and_revokes() {
    use axum::body::Body;
    use axum::http::{HeaderMap, Response, StatusCode};
    use axum::routing::post;
    use axum::Router;
    use std::sync::{mpsc, Arc, Mutex};
    use time::{format_description::well_known::Rfc3339, Duration as TimeDuration, OffsetDateTime};

    let data = tempfile::tempdir().unwrap();
    let (registry, home) = setup_provider_home(data.path(), GROK_CLI, AuthKind::OAuth);
    let (session, binding) = open_host_session(&registry, GROK_CLI, "egress").unwrap();
    let cat = catalog(&registry, &binding);
    let auth_path = home.join("auth.json");
    let now = OffsetDateTime::now_utc();

    // 1. Expired OIDC token within GRANT_MARGIN_MILLIS fails closed.
    let expired_ts = (now + TimeDuration::seconds(10)).format(&Rfc3339).unwrap();
    write_private_overwrite(
        &auth_path,
        &serde_json::json!({
            "https://accounts.x.ai::client-1": {
                "key": "FAKE-grok-expiring-token",
                "expires_at": expired_ts
            }
        }),
    );
    assert_eq!(
        preflight_relay(&session, &registry, &cat),
        Err(VmRelayError::HostCredentialUnavailable)
    );

    // 2. Valid OIDC session token routes to cli-chat-proxy.grok.com and forwards /v1/chat/completions.
    let future_ts = (now + TimeDuration::seconds(1800))
        .format(&Rfc3339)
        .unwrap();
    let valid_oidc = serde_json::json!({
        "https://accounts.x.ai::client-1": {
            "key": "FAKE-grok-oidc-session-token",
            "expires_at": future_ts
        }
    });
    write_private_overwrite(&auth_path, &valid_oidc);
    let custody = account_custody(&session, &registry, CustodyMode::OfflineAssessment).unwrap();
    assert_eq!(custody.upstream_base_url, GROK_OIDC_API_BASE_URL);
    assert_eq!(custody.allowed_paths, GROK_ALLOWED_PATHS);
    assert!(custody.allowed_path_prefixes.is_empty());

    type CapturedAuthRequests = Arc<Mutex<Vec<(String, Option<String>)>>>;
    let seen_requests: CapturedAuthRequests = Arc::new(Mutex::new(Vec::new()));
    let seen_clone_1 = Arc::clone(&seen_requests);
    let seen_clone_2 = Arc::clone(&seen_requests);
    let seen_clone_3 = Arc::clone(&seen_requests);
    let (port_tx, port_rx) = mpsc::channel();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let server_thread = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let record = |path: &'static str, slot: CapturedAuthRequests| {
                move |headers: HeaderMap| {
                    let slot = Arc::clone(&slot);
                    async move {
                        let auth = headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_owned);
                        slot.lock().unwrap().push((path.to_owned(), auth));
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/json")
                            .body(Body::from(r#"{"id":"chatcmpl-grok","choices":[]}"#))
                            .unwrap()
                    }
                }
            };
            let app = Router::new()
                .route(
                    "/v1/chat/completions",
                    post(record("/v1/chat/completions", seen_clone_1)),
                )
                .route("/v1/responses", post(record("/v1/responses", seen_clone_2)))
                .route(
                    "/v1/models",
                    axum::routing::get(record("/v1/models", seen_clone_3)),
                );
            let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
                .await
                .unwrap();
            port_tx.send(listener.local_addr().unwrap().port()).unwrap();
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
        cat.clone(),
        upstream_port,
    )
    .unwrap();
    assert!(!serde_json::to_string(&packet)
        .unwrap()
        .contains("FAKE-grok-oidc-session-token"));

    let client_rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    client_rt.block_on(async {
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let base = format!("http://127.0.0.1:{}", packet.relay_port);
        assert_eq!(
            client
                .post(format!("{base}/v1/chat/completions"))
                .bearer_auth(&packet.relay_token)
                .json(&serde_json::json!({"model": "claude-fixture", "messages": []}))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            client
                .post(format!("{base}/v1/responses"))
                .bearer_auth(&packet.relay_token)
                .json(&serde_json::json!({"model": "claude-fixture", "input": "hi"}))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            client
                .get(format!("{base}/v1/models"))
                .bearer_auth(&packet.relay_token)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        // Unlisted or missing model must fail closed with 403 on all inference paths.
        for path in ["/v1/chat/completions", "/v1/responses"] {
            assert_eq!(
                client
                    .post(format!("{base}{path}"))
                    .bearer_auth(&packet.relay_token)
                    .json(&serde_json::json!({"model": "unlisted-model", "messages": []}))
                    .send()
                    .await
                    .unwrap()
                    .status(),
                StatusCode::FORBIDDEN,
                "unlisted model must be rejected on {path}"
            );
            assert_eq!(
                client
                    .post(format!("{base}{path}"))
                    .bearer_auth(&packet.relay_token)
                    .json(&serde_json::json!({"messages": []}))
                    .send()
                    .await
                    .unwrap()
                    .status(),
                StatusCode::FORBIDDEN,
                "missing model must be rejected on {path}"
            );
        }
        // Arbitrary /v1/other is 404; wrong method on /v1/models or inference paths is 405.
        assert_eq!(
            client
                .post(format!("{base}/v1/other"))
                .bearer_auth(&packet.relay_token)
                .json(&serde_json::json!({"model": "claude-fixture"}))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            client
                .delete(format!("{base}/v1/models"))
                .bearer_auth(&packet.relay_token)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::METHOD_NOT_ALLOWED
        );
        assert_eq!(
            client
                .get(format!("{base}/v1/chat/completions"))
                .bearer_auth(&packet.relay_token)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::METHOD_NOT_ALLOWED
        );
    });
    drop(client_rt);
    let captured = seen_requests.lock().unwrap().clone();
    assert_eq!(
        captured,
        vec![
            (
                "/v1/chat/completions".to_owned(),
                Some("Bearer FAKE-grok-oidc-session-token".to_owned())
            ),
            (
                "/v1/responses".to_owned(),
                Some("Bearer FAKE-grok-oidc-session-token".to_owned())
            ),
            (
                "/v1/models".to_owned(),
                Some("Bearer FAKE-grok-oidc-session-token".to_owned())
            ),
        ]
    );

    // Atomic replacement revokes admission.
    let replacement = home.join("auth.replacement.json");
    write_private(&replacement, &valid_oidc);
    fs::rename(replacement, &auth_path).unwrap();
    assert_eq!(
        readiness_status(&packet),
        "HTTP/1.1 503 Service Unavailable\r\n"
    );
    drop(relay);
    let _ = shutdown_tx.send(());
    server_thread.join().unwrap();

    // 3. `xai::api_key` entry routes to https://api.x.ai/.
    let (session2, binding2) = open_host_session(&registry, GROK_CLI, "egress").unwrap();
    write_private_overwrite(
        &auth_path,
        &serde_json::json!({
            "xai::api_key": { "key": "FAKE-xai-api-key-1234567890" }
        }),
    );
    let api_custody =
        account_custody(&session2, &registry, CustodyMode::OfflineAssessment).unwrap();
    assert_eq!(api_custody.upstream_base_url, GROK_API_KEY_BASE_URL);
    assert_eq!(api_custody.allowed_paths, GROK_ALLOWED_PATHS);
    assert!(api_custody.allowed_path_prefixes.is_empty());
    assert!(preflight_relay(&session2, &registry, &catalog(&registry, &binding2)).is_ok());

    // 4. Standalone `api-key` file also routes to https://api.x.ai/.
    fs::remove_file(&auth_path).unwrap();
    let key_file = home.join("api-key");
    fs::write(&key_file, b"FAKE-xai-file-key-1234567890").unwrap();
    fs::set_permissions(&key_file, fs::Permissions::from_mode(0o600)).unwrap();
    let file_custody =
        account_custody(&session2, &registry, CustodyMode::OfflineAssessment).unwrap();
    assert_eq!(file_custody.upstream_base_url, GROK_API_KEY_BASE_URL);
    assert_eq!(file_custody.allowed_paths, GROK_ALLOWED_PATHS);
    assert!(file_custody.allowed_path_prefixes.is_empty());
}

#[test]
fn deepseek_and_opencode_host_relay_custody_forwards_and_preserves_base_path() {
    use axum::body::Body;
    use axum::http::{HeaderMap, Response, StatusCode};
    use axum::routing::{get, post};
    use axum::Router;
    use std::sync::{mpsc, Arc, Mutex};

    // DeepSeek custody forwards exact paths only and enforces scope.models.
    let ds_data = tempfile::tempdir().unwrap();
    let (ds_reg, ds_home) = setup_provider_home(ds_data.path(), DEEPSEEK_CLI, AuthKind::ApiKey);
    let ds_key_path = ds_home.join("api-key");
    fs::write(&ds_key_path, b"sk-FAKE-deepseek-key-0123456789").unwrap();
    fs::set_permissions(&ds_key_path, fs::Permissions::from_mode(0o600)).unwrap();
    let (ds_session, ds_binding) = open_host_session(&ds_reg, DEEPSEEK_CLI, "egress").unwrap();
    let ds_cat = catalog(&ds_reg, &ds_binding);
    let ds_custody = account_custody(&ds_session, &ds_reg, CustodyMode::OfflineAssessment).unwrap();
    assert_eq!(ds_custody.upstream_base_url, DEEPSEEK_API_BASE_URL);
    assert_eq!(ds_custody.allowed_paths, DEEPSEEK_ALLOWED_PATHS);
    assert!(ds_custody.allowed_path_prefixes.is_empty());

    let seen_paths: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_clone = Arc::clone(&seen_paths);
    let (port_tx, port_rx) = mpsc::channel();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let server_thread = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let record = |path: &'static str, slot: Arc<Mutex<Vec<(String, String)>>>| {
                move |headers: HeaderMap| {
                    let slot = Arc::clone(&slot);
                    async move {
                        let auth = headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_owned();
                        slot.lock().unwrap().push((path.to_owned(), auth));
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/json")
                            .body(Body::from(r#"{"ok":true}"#))
                            .unwrap()
                    }
                }
            };
            let app = Router::new()
                .route(
                    "/chat/completions",
                    post(record("/chat/completions", Arc::clone(&seen_clone))),
                )
                .route("/models", get(record("/models", Arc::clone(&seen_clone))))
                .route(
                    "/v1/chat/completions",
                    post(record("/v1/chat/completions", Arc::clone(&seen_clone))),
                )
                .route(
                    "/v1/models",
                    get(record("/v1/models", Arc::clone(&seen_clone))),
                )
                .route(
                    "/zen/v1/chat/completions",
                    post(record("/zen/v1/chat/completions", Arc::clone(&seen_clone))),
                )
                .route(
                    "/zen/v1/responses",
                    post(record("/zen/v1/responses", Arc::clone(&seen_clone))),
                )
                .route(
                    "/zen/v1/messages",
                    post(record("/zen/v1/messages", Arc::clone(&seen_clone))),
                )
                .route(
                    "/zen/v1/models",
                    get(record("/zen/v1/models", Arc::clone(&seen_clone))),
                );
            let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
                .await
                .unwrap();
            port_tx.send(listener.local_addr().unwrap().port()).unwrap();
            axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = shutdown_rx.await;
                })
                .await
                .unwrap();
        });
    });
    let upstream_port = port_rx.recv().unwrap();

    let (ds_relay, ds_packet) = VmHostRelay::start_for_provider_with_loopback_upstream(
        &ds_session,
        &ds_reg,
        ds_cat,
        upstream_port,
    )
    .unwrap();
    let client_rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    client_rt.block_on(async {
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let base = format!("http://127.0.0.1:{}", ds_packet.relay_port);
        assert_eq!(
            client
                .post(format!("{base}/chat/completions"))
                .bearer_auth(&ds_packet.relay_token)
                .json(&serde_json::json!({"model": "claude-fixture", "messages": []}))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            client
                .get(format!("{base}/models"))
                .bearer_auth(&ds_packet.relay_token)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            client
                .post(format!("{base}/v1/chat/completions"))
                .bearer_auth(&ds_packet.relay_token)
                .json(&serde_json::json!({"model": "claude-fixture", "messages": []}))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            client
                .get(format!("{base}/v1/models"))
                .bearer_auth(&ds_packet.relay_token)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        // Model outside catalog is refused with 403 on all DeepSeek inference paths.
        for path in ["/chat/completions", "/v1/chat/completions"] {
            assert_eq!(
                client
                    .post(format!("{base}{path}"))
                    .bearer_auth(&ds_packet.relay_token)
                    .json(&serde_json::json!({"model": "unlisted-model", "messages": []}))
                    .send()
                    .await
                    .unwrap()
                    .status(),
                StatusCode::FORBIDDEN
            );
        }
        // Arbitrary /v1/other is 404 and DELETE /v1/models is 405.
        assert_eq!(
            client
                .post(format!("{base}/v1/other"))
                .bearer_auth(&ds_packet.relay_token)
                .json(&serde_json::json!({"model": "claude-fixture"}))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            client
                .delete(format!("{base}/v1/models"))
                .bearer_auth(&ds_packet.relay_token)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::METHOD_NOT_ALLOWED
        );
    });
    drop(ds_relay);

    // OpenCode custody targets `https://opencode.ai/zen/` and `/zen/` prefix is preserved on
    // both `handle_fixed_request` (`/v1/chat/completions`) and passthrough (`/v1/responses`,
    // `/v1/messages`, `/v1/models`), with model-allowlist enforced on all POST inference paths.
    let oc_data = tempfile::tempdir().unwrap();
    let (oc_reg, oc_home) = setup_provider_home(oc_data.path(), OPENCODE_CLI, AuthKind::ApiKey);
    let oc_key_path = oc_home.join("api-key");
    fs::write(&oc_key_path, b"oc-FAKE-opencode-key-0123456789").unwrap();
    fs::set_permissions(&oc_key_path, fs::Permissions::from_mode(0o600)).unwrap();
    let (oc_session, oc_binding) = open_host_session(&oc_reg, OPENCODE_CLI, "egress").unwrap();
    let oc_cat = catalog(&oc_reg, &oc_binding);
    let oc_custody = account_custody(&oc_session, &oc_reg, CustodyMode::OfflineAssessment).unwrap();
    assert_eq!(oc_custody.upstream_base_url, OPENCODE_API_BASE_URL);
    assert_eq!(oc_custody.allowed_paths, OPENCODE_ALLOWED_PATHS);
    assert!(oc_custody.allowed_path_prefixes.is_empty());
    assert!(preflight_relay(&oc_session, &oc_reg, &oc_cat).is_ok());

    let (oc_relay, oc_packet) = VmHostRelay::start_for_provider_with_loopback_upstream(
        &oc_session,
        &oc_reg,
        oc_cat,
        upstream_port,
    )
    .unwrap();
    client_rt.block_on(async {
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let base = format!("http://127.0.0.1:{}", oc_packet.relay_port);
        for path in ["/v1/chat/completions", "/v1/responses", "/v1/messages"] {
            assert_eq!(
                client
                    .post(format!("{base}{path}"))
                    .bearer_auth(&oc_packet.relay_token)
                    .json(&serde_json::json!({"model": "claude-fixture", "messages": []}))
                    .send()
                    .await
                    .unwrap()
                    .status(),
                StatusCode::OK,
                "OpenCode admitted model must succeed on {path}"
            );
            assert_eq!(
                client
                    .post(format!("{base}{path}"))
                    .bearer_auth(&oc_packet.relay_token)
                    .json(&serde_json::json!({"model": "unlisted-model", "messages": []}))
                    .send()
                    .await
                    .unwrap()
                    .status(),
                StatusCode::FORBIDDEN,
                "OpenCode unlisted model must return 403 on {path}"
            );
        }
        assert_eq!(
            client
                .get(format!("{base}/v1/models"))
                .bearer_auth(&oc_packet.relay_token)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            client
                .post(format!("{base}/v1/other"))
                .bearer_auth(&oc_packet.relay_token)
                .json(&serde_json::json!({"model": "claude-fixture"}))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            client
                .delete(format!("{base}/v1/models"))
                .bearer_auth(&oc_packet.relay_token)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::METHOD_NOT_ALLOWED
        );
    });
    drop(oc_relay);
    drop(client_rt);

    let captured = seen_paths.lock().unwrap().clone();
    assert!(captured.contains(&(
        "/chat/completions".into(),
        "Bearer sk-FAKE-deepseek-key-0123456789".into()
    )));
    assert!(captured.contains(&(
        "/models".into(),
        "Bearer sk-FAKE-deepseek-key-0123456789".into()
    )));
    assert!(captured.contains(&(
        "/v1/chat/completions".into(),
        "Bearer sk-FAKE-deepseek-key-0123456789".into()
    )));
    assert!(captured.contains(&(
        "/v1/models".into(),
        "Bearer sk-FAKE-deepseek-key-0123456789".into()
    )));
    assert!(captured.contains(&(
        "/zen/v1/chat/completions".into(),
        "Bearer oc-FAKE-opencode-key-0123456789".into()
    )));
    assert!(captured.contains(&(
        "/zen/v1/responses".into(),
        "Bearer oc-FAKE-opencode-key-0123456789".into()
    )));
    assert!(captured.contains(&(
        "/zen/v1/messages".into(),
        "Bearer oc-FAKE-opencode-key-0123456789".into()
    )));
    assert!(captured.contains(&(
        "/zen/v1/models".into(),
        "Bearer oc-FAKE-opencode-key-0123456789".into()
    )));

    let _ = shutdown_tx.send(());
    server_thread.join().unwrap();
}

#[test]
fn github_copilot_host_relay_exchanges_session_token_strips_spoofed_headers_and_refuses_bad_exchange(
) {
    use axum::body::Body;
    use axum::http::{HeaderMap, Response, StatusCode};
    use axum::routing::{get, post};
    use axum::Router;
    use std::sync::{mpsc, Arc, Mutex};

    let data = tempfile::tempdir().unwrap();
    let (registry, home) = setup_provider_home(data.path(), GITHUB_COPILOT, AuthKind::OAuth);
    let token_path = home.join("oauth-token");
    fs::write(&token_path, b"gho_FAKE_github_oauth_token_123456").unwrap();
    fs::set_permissions(&token_path, fs::Permissions::from_mode(0o600)).unwrap();

    let (session, binding) = open_host_session(&registry, GITHUB_COPILOT, "egress").unwrap();
    let cat = catalog(&registry, &binding);

    // Offline assessment (`preflight_relay`, `assess_session`, `assess_host_broker`) validates
    // private token custody strictly on disk without making any network call.
    let offline_custody =
        account_custody(&session, &registry, CustodyMode::OfflineAssessment).unwrap();
    assert_eq!(offline_custody.allowed_paths, GITHUB_COPILOT_ALLOWED_PATHS);
    assert!(offline_custody.allowed_path_prefixes.is_empty());
    let offline_deadline = preflight_relay(&session, &registry, &cat).unwrap();
    assert!(offline_deadline > now_unix_millis().unwrap());
    let session_assessment = assess_session(&session, &registry);
    assert_eq!(
        session_assessment.execution_support,
        VmCamExecutionSupport::HostBrokerRequired
    );
    assert_eq!(
        session_assessment.state,
        VmHostBrokerState::CatalogUnobserved,
        "offline assess_session must pass custody without network exchange or live catalog fetch"
    );
    assert!(!home.join("model_catalog_cache.json").exists());

    // Non-loopback override is rejected fail-closed in LiveRelay mode.
    assert_eq!(
        preflight_relay_with_oauth_token_url(
            &session,
            &registry,
            &cat,
            "https://evil.invalid/copilot_internal/v2/token"
        ),
        Err(VmRelayError::HostCredentialUnavailable)
    );

    // Start loopback mock server covering exchange + Copilot API + error/expiry cases.
    type CapturedHeaderRequests = Arc<Mutex<Vec<(String, Vec<(String, String)>)>>>;
    let seen_exchange: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_api: CapturedHeaderRequests = Arc::new(Mutex::new(Vec::new()));
    let seen_exchange_clone = Arc::clone(&seen_exchange);
    let seen_api_clone = Arc::clone(&seen_api);

    let (port_tx, port_rx) = mpsc::channel();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let server_thread = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
                .await
                .unwrap();
            let port = listener.local_addr().unwrap().port();
            port_tx.send(port).unwrap();

            let record_api = |path: &'static str, slot: CapturedHeaderRequests| {
                move |headers: HeaderMap| {
                    let slot = Arc::clone(&slot);
                    async move {
                        let captured: Vec<(String, String)> = headers
                            .iter()
                            .filter_map(|(k, v)| {
                                v.to_str()
                                    .ok()
                                    .map(|val| (k.as_str().to_owned(), val.to_owned()))
                            })
                            .collect();
                        slot.lock().unwrap().push((path.to_owned(), captured));
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/json")
                            .body(Body::from(r#"{"id":"copilot-1","choices":[]}"#))
                            .unwrap()
                    }
                }
            };

            let app = Router::new()
                .route(
                    "/copilot_internal/v2/token",
                    get(move |headers: HeaderMap| {
                        let slot = Arc::clone(&seen_exchange_clone);
                        async move {
                            let mut guard = slot.lock().unwrap();
                            for (k, v) in &headers {
                                if let Ok(val) = v.to_str() {
                                    guard.push((k.as_str().to_owned(), val.to_owned()));
                                }
                            }
                            let exp_secs = now_unix_millis().unwrap() / 1000 + 1800;
                            Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/json")
                                .body(Body::from(
                                    serde_json::to_vec(&serde_json::json!({
                                        "token": "tid=FAKE_copilot_session_token",
                                        "expires_at": exp_secs,
                                        "endpoints": {
                                            "api": format!("http://127.0.0.1:{port}")
                                        }
                                    }))
                                    .unwrap(),
                                ))
                                .unwrap()
                        }
                    }),
                )
                .route(
                    "/copilot_internal/v2/expired",
                    get(|| async move {
                        let exp_secs = now_unix_millis().unwrap() / 1000 + 5;
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/json")
                            .body(Body::from(
                                serde_json::to_vec(&serde_json::json!({
                                    "token": "tid=FAKE_expiring_token",
                                    "expires_at": exp_secs,
                                    "endpoints": { "api": "https://api.githubcopilot.com" }
                                }))
                                .unwrap(),
                            ))
                            .unwrap()
                    }),
                )
                .route(
                    "/copilot_internal/v2/bad_origin",
                    get(|| async move {
                        let exp_secs = now_unix_millis().unwrap() / 1000 + 1800;
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/json")
                            .body(Body::from(
                                serde_json::to_vec(&serde_json::json!({
                                    "token": "tid=FAKE_token",
                                    "expires_at": exp_secs,
                                    "endpoints": { "api": "https://evil.example.com" }
                                }))
                                .unwrap(),
                            ))
                            .unwrap()
                    }),
                )
                .route(
                    "/copilot_internal/v2/fail",
                    get(|| async { (StatusCode::UNAUTHORIZED, "unauthorized") }),
                )
                .route(
                    "/chat/completions",
                    post(record_api("/chat/completions", Arc::clone(&seen_api_clone))),
                )
                .route(
                    "/v1/chat/completions",
                    post(record_api(
                        "/v1/chat/completions",
                        Arc::clone(&seen_api_clone),
                    )),
                )
                .route(
                    "/responses",
                    post(record_api("/responses", Arc::clone(&seen_api_clone))),
                )
                .route(
                    "/v1/responses",
                    post(record_api("/v1/responses", Arc::clone(&seen_api_clone))),
                )
                .route(
                    "/models",
                    get(|| async {
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/json")
                            .body(Body::from(r#"{"data":[{"id":"gpt-4o"}]}"#))
                            .unwrap()
                    }),
                )
                .route(
                    "/v1/models",
                    get(|| async {
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/json")
                            .body(Body::from(r#"{"data":[{"id":"gpt-4o"}]}"#))
                            .unwrap()
                    }),
                );
            axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = shutdown_rx.await;
                })
                .await
                .unwrap();
        });
    });
    let mock_port = port_rx.recv().unwrap();

    // Error, expiring, and untrusted-origin exchange responses all fail closed on live start.
    for bad_path in ["expired", "bad_origin", "fail"] {
        let url = format!("http://127.0.0.1:{mock_port}/copilot_internal/v2/{bad_path}");
        assert_eq!(
            preflight_relay_with_oauth_token_url(&session, &registry, &cat, &url),
            Err(VmRelayError::HostCredentialUnavailable),
            "expected failure for {bad_path}"
        );
        assert!(matches!(
            VmHostRelay::start_for_provider_with_loopback_endpoints(
                &session,
                &registry,
                cat.clone(),
                mock_port,
                Some(&url),
            ),
            Err(VmRelayError::HostCredentialUnavailable)
        ));
    }

    // Valid exchange starts relay using exchanged session token, injects Copilot headers,
    // strips spoofed guest Copilot headers, and enforces exact paths + scope.models.
    let exchange_url = format!("http://127.0.0.1:{mock_port}/copilot_internal/v2/token");
    let (relay, packet) = VmHostRelay::start_for_provider_with_loopback_endpoints(
        &session,
        &registry,
        cat.clone(),
        mock_port,
        Some(&exchange_url),
    )
    .unwrap();
    let encoded = serde_json::to_string(&packet).unwrap();
    assert!(!encoded.contains("gho_FAKE_github_oauth_token_123456"));
    assert!(!encoded.contains("tid=FAKE_copilot_session_token"));

    let client_rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    client_rt.block_on(async {
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let base = format!("http://127.0.0.1:{}", packet.relay_port);
        for path in [
            "/chat/completions",
            "/v1/chat/completions",
            "/responses",
            "/v1/responses",
        ] {
            let resp = client
                .post(format!("{base}{path}"))
                .bearer_auth(&packet.relay_token)
                .header("Copilot-Integration-Id", "spoofed-client")
                .header("Editor-Version", "spoofed/0.0")
                .header("Openai-Intent", "spoofed-intent")
                .json(&serde_json::json!({"model": "claude-fixture", "messages": []}))
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "Copilot admitted on {path}");
            let denied = client
                .post(format!("{base}{path}"))
                .bearer_auth(&packet.relay_token)
                .json(&serde_json::json!({"model": "unlisted-model", "messages": []}))
                .send()
                .await
                .unwrap();
            assert_eq!(
                denied.status(),
                StatusCode::FORBIDDEN,
                "Copilot unlisted model must be 403 on {path}"
            );
        }
        for models_path in ["/models", "/v1/models"] {
            assert_eq!(
                client
                    .get(format!("{base}{models_path}"))
                    .bearer_auth(&packet.relay_token)
                    .send()
                    .await
                    .unwrap()
                    .status(),
                StatusCode::OK
            );
        }
        assert_eq!(
            client
                .post(format!("{base}/v1/other"))
                .bearer_auth(&packet.relay_token)
                .json(&serde_json::json!({"model": "claude-fixture"}))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            client
                .delete(format!("{base}/v1/models"))
                .bearer_auth(&packet.relay_token)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::METHOD_NOT_ALLOWED
        );
    });
    drop(client_rt);

    let exchange_headers = seen_exchange.lock().unwrap().clone();
    assert!(exchange_headers
        .iter()
        .any(|(k, v)| k == "authorization" && v == "token gho_FAKE_github_oauth_token_123456"));
    assert!(exchange_headers
        .iter()
        .any(|(k, v)| k == "user-agent" && v == COPILOT_EXCHANGE_USER_AGENT));

    let api_calls = seen_api.lock().unwrap().clone();
    let seen_api_paths: Vec<&str> = api_calls.iter().map(|(p, _)| p.as_str()).collect();
    assert_eq!(
        seen_api_paths,
        vec![
            "/chat/completions",
            "/v1/chat/completions",
            "/responses",
            "/v1/responses",
        ]
    );
    for (path, api_headers) in &api_calls {
        assert!(
            api_headers
                .iter()
                .any(|(k, v)| k == "authorization" && v == "Bearer tid=FAKE_copilot_session_token"),
            "{path} missing exchanged Copilot session token"
        );
        assert!(
            !api_headers
                .iter()
                .any(|(_, v)| v.contains("gho_FAKE_github_oauth_token")),
            "raw GitHub token must never be forwarded to Copilot API ({path})"
        );
        assert_eq!(
            api_headers
                .iter()
                .filter(|(k, _)| k == "copilot-integration-id")
                .map(|(_, v)| v.as_str())
                .collect::<Vec<_>>(),
            vec!["vscode-chat"]
        );
        assert_eq!(
            api_headers
                .iter()
                .filter(|(k, _)| k == "editor-version")
                .map(|(_, v)| v.as_str())
                .collect::<Vec<_>>(),
            vec!["vscode/1.99.0"]
        );
        assert_eq!(
            api_headers
                .iter()
                .filter(|(k, _)| k == "openai-intent")
                .map(|(_, v)| v.as_str())
                .collect::<Vec<_>>(),
            vec!["conversation-panel"]
        );
    }

    // Also exercise `fetch_copilot_models_with_exchange` against the same loopback mock server.
    let models_body = crate::providers::github_copilot::fetch_copilot_models_with_exchange(
        &Secret::new(b"gho_FAKE_github_oauth_token_123456".to_vec()),
        Some(&exchange_url),
        Duration::from_secs(5),
    )
    .expect("copilot models fetch via exchange");
    assert!(std::str::from_utf8(&models_body)
        .unwrap()
        .contains("gpt-4o"));

    // Replacing oauth-token revokes live relay admission.
    let replacement = home.join("oauth-token.replacement");
    fs::write(&replacement, b"gho_FAKE_github_oauth_token_123456").unwrap();
    fs::set_permissions(&replacement, fs::Permissions::from_mode(0o600)).unwrap();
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
fn validate_copilot_api_endpoint_rejects_non_default_https_ports() {
    assert_eq!(
        validate_copilot_api_endpoint("https://api.githubcopilot.com", false).as_deref(),
        Some("https://api.githubcopilot.com/")
    );
    assert_eq!(
        validate_copilot_api_endpoint("https://api.enterprise.githubcopilot.com/", false)
            .as_deref(),
        Some("https://api.enterprise.githubcopilot.com/")
    );
    // Explicit non-default HTTPS ports must be rejected fail-closed.
    for bad in [
        "https://api.githubcopilot.com:8443",
        "https://api.githubcopilot.com:8443/",
        "https://api.enterprise.githubcopilot.com:8443",
        "https://evil.example.com",
        "http://api.githubcopilot.com",
        "http://127.0.0.1:8080",
    ] {
        assert_eq!(
            validate_copilot_api_endpoint(bad, false),
            None,
            "must reject {bad}"
        );
    }
    assert_eq!(
        validate_copilot_api_endpoint("http://127.0.0.1:8080", true).as_deref(),
        Some("http://127.0.0.1:8080/")
    );
}

#[test]
fn assess_session_with_no_catalog_cache_stays_offline_and_fast_for_auto_fetch_providers() {
    use time::{format_description::well_known::Rfc3339, Duration as TimeDuration, OffsetDateTime};

    let future_ts = (OffsetDateTime::now_utc() + TimeDuration::hours(2))
        .format(&Rfc3339)
        .unwrap();
    let grok_auth = serde_json::to_vec(&serde_json::json!({
        "https://accounts.x.ai::client-1": {
            "key": "FAKE-grok-offline-assess-token",
            "expires_at": future_ts
        }
    }))
    .unwrap();

    let cases: [(&str, AuthKind, &str, &[u8], &str); 4] = [
        (
            GITHUB_COPILOT,
            AuthKind::OAuth,
            "oauth-token",
            b"gho_FAKE_github_oauth_token_offline_1234",
            "model_catalog_cache.json",
        ),
        (
            DEEPSEEK_CLI,
            AuthKind::ApiKey,
            "api-key",
            b"sk-FAKE-deepseek-key-0123456789",
            "model_catalog_cache.json",
        ),
        (
            OPENCODE_CLI,
            AuthKind::ApiKey,
            "api-key",
            b"oc-FAKE-opencode-key-0123456789",
            "model_catalog_cache.json",
        ),
        (
            GROK_CLI,
            AuthKind::OAuth,
            "auth.json",
            &grok_auth,
            "models_cache.json",
        ),
    ];

    for (provider, auth_kind, cred_file, cred_bytes, cache_file) in cases {
        let data = tempfile::tempdir().unwrap();
        let data_root = data.path().canonicalize().unwrap();
        let (registry, home) = setup_provider_home(&data_root, provider, auth_kind);
        let cred_path = home.join(cred_file);
        fs::write(&cred_path, cred_bytes).unwrap();
        fs::set_permissions(&cred_path, fs::Permissions::from_mode(0o600)).unwrap();

        let account = registry.complete(provider, ACCOUNT).unwrap();
        let context = authority_context_for_registry(&registry, provider);
        let adapter = context.adapters.get(provider).unwrap();
        let obs_started = Instant::now();
        let obs = adapter.observe_models_for_account(&account).unwrap();
        let obs_elapsed = obs_started.elapsed();
        assert_eq!(
            obs.outcome,
            crate::account_authority::ObservationOutcome::Unknown,
            "{provider} without cache must observe Unknown offline"
        );
        assert!(
            obs_elapsed < Duration::from_millis(100),
            "{provider} observe_models_for_account took {:?}, expected <100ms strictly offline",
            obs_elapsed
        );

        let (session, _) = open_host_session(&registry, provider, "egress").unwrap();
        let started = Instant::now();
        let assessment = assess_session(&session, &registry);
        let elapsed = started.elapsed();

        assert_eq!(
            assessment.state,
            VmHostBrokerState::CatalogUnobserved,
            "{provider} without cache must report CatalogUnobserved (got {:?}: {})",
            assessment.state,
            assessment.reason
        );
        // Allow brief contention on the process-global StoredAccountRegistry
        // mutex during parallel `cargo test --lib` runs, while remaining far
        // below any live HTTPS probe timeout (5s-10s).
        assert!(
            elapsed < Duration::from_secs(1),
            "{provider} assess_session took {:?}, expected strictly offline execution",
            elapsed
        );
        assert!(
            !home.join(cache_file).exists(),
            "{provider} offline assess_session must not write {cache_file}"
        );
        session.revoke();
    }
}

#[test]
fn fireworks_relay_pins_inference_and_revokes_on_credential_replacement() {
    for (kind, name, bytes) in [
        (AuthKind::ApiKey, "api-key", "FAKE-fireworks-relay-key"),
        (
            AuthKind::OAuth,
            "credentials.json",
            r#"{"accessToken":"FAKE-fireworks-relay-key"}"#,
        ),
    ] {
        let root = tempfile::tempdir().unwrap();
        let (registry, home) = setup_provider_home(root.path(), FIREWORKS_NEXUS, kind);
        let path = home.join(name);
        crate::fsx::write_atomic(&path, bytes.as_bytes()).unwrap();
        let (session, _) = open_host_session(&registry, FIREWORKS_NEXUS, "egress").unwrap();
        let custody = account_custody(&session, &registry, CustodyMode::OfflineAssessment).unwrap();
        assert_eq!(
            custody.upstream_base_url,
            "https://api.fireworks.ai/inference/"
        );
        assert_eq!(custody.allowed_paths, FIREWORKS_ALLOWED_PATHS);
        assert!(custody.allowed_path_prefixes.is_empty());
        assert!(
            matches!(custody.upstream_auth,RelayUpstreamAuth::Bearer(key) if key.expose()==b"FAKE-fireworks-relay-key")
        );
        let guard = custody.file_guard.unwrap();
        assert!(guard.verify());
        crate::fsx::write_atomic(&path, b"FAKE-fireworks-replacement").unwrap();
        assert!(!guard.verify());
    }
}
