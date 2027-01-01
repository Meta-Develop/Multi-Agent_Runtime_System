//! VM authority capability tests. All accounts and observations are synthetic;
//! no vendor home, credential store, network, or live authority is consulted.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use coding_agent_manager_lib::account_authority::vm_bridge::{
    execution_support, execution_support_for, guest_login_guidance, prepare_session, VmCamCatalog,
    VmCamError, VmCamExecutionSupport,
};
use coding_agent_manager_lib::account_authority::{
    AccountObserveResult, AuthorityContext, CategoryObservation, ErrorCode, ModelAccessOutcome,
    ModelCatalogProvenance, ModelCatalogSourceKind, ModelsObservation, ObservationError,
    ObservationErrorKind, ObservationOutcome, ObserveCategory, ObservedModel,
    SelectedAccountBinding, StoredAccountRegistry, MAX_REQUEST_BYTES,
};
use coding_agent_manager_lib::error::{Error, Result};
use coding_agent_manager_lib::model::{
    Account, AuthKind, InstallState, ProviderDescriptor, StoredAccountMaterial,
    StoredAccountMetadata,
};
use coding_agent_manager_lib::providers::observe::AdapterObservePayload;
use coding_agent_manager_lib::providers::ProviderAdapter;
use coding_agent_manager_lib::storage::CredentialStore;
use serde_json::{json, Value};

struct FixtureAdapter {
    calls: Arc<AtomicUsize>,
    fail_models: bool,
}

impl ProviderAdapter for FixtureAdapter {
    fn id(&self) -> &'static str {
        "claude-code"
    }
    fn descriptor(&self) -> ProviderDescriptor {
        panic!("not used by VM metadata capability")
    }
    fn config_paths(&self) -> Vec<PathBuf> {
        Vec::new()
    }
    fn detect(&self) -> InstallState {
        InstallState::Unknown
    }
    fn list_accounts(&self) -> Result<Vec<Account>> {
        panic!("no ambient account enumeration")
    }
    fn activate_account(&self, _: &str) -> Result<()> {
        Err(Error::NotImplemented("activate"))
    }
    fn observe_account_for_binding(
        &self,
        account: &StoredAccountMetadata,
        binding: &SelectedAccountBinding,
        categories: &BTreeSet<ObserveCategory>,
        store: Option<&dyn CredentialStore>,
    ) -> Result<AdapterObservePayload> {
        assert_eq!(account.id, binding.account_id);
        assert!(store.is_none());
        self.calls.fetch_add(1, Ordering::SeqCst);
        let models = if self.fail_models {
            CategoryObservation::failed(ObservationError {
                kind: ObservationErrorKind::Other,
                message: "FAKE-sensitive-provider-detail".into(),
            })
        } else {
            CategoryObservation::observed(
                observation(binding.clone())
                    .models
                    .unwrap()
                    .content
                    .unwrap(),
            )
        };
        Ok(AdapterObservePayload {
            auth: None,
            models: categories
                .contains(&ObserveCategory::Models)
                .then_some(models),
            quota: None,
        })
    }
}

fn fixture(
    fail_models: bool,
) -> (
    tempfile::TempDir,
    Arc<AuthorityContext>,
    SelectedAccountBinding,
    Arc<AtomicUsize>,
) {
    let temp = tempfile::tempdir().unwrap();
    let registry = StoredAccountRegistry::new(temp.path().join("stored-accounts.json"));
    add_account(&registry, "work");
    registry.select_complete("claude-code", "work").unwrap();
    let binding = registry.selected_binding("claude-code").unwrap().unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let context = AuthorityContext::new(registry)
        .without_registry_fallback()
        .with_adapter(Arc::new(FixtureAdapter {
            calls: Arc::clone(&calls),
            fail_models,
        }));
    (temp, Arc::new(context), binding, calls)
}

fn add_account(registry: &StoredAccountRegistry, id: &str) {
    registry
        .begin_add(
            "claude-code",
            id,
            id,
            AuthKind::OAuth,
            StoredAccountMaterial::VendorHome,
        )
        .unwrap();
    registry.complete_add("claude-code", id).unwrap();
}

fn observation(binding: SelectedAccountBinding) -> AccountObserveResult {
    AccountObserveResult {
        binding,
        observed_at: "2026-12-24T00:00:00Z".into(),
        auth: None,
        quota: None,
        models: Some(CategoryObservation::observed(ModelsObservation {
            models: vec![ObservedModel {
                model_id: "FAKE-model".into(),
                supported_efforts: Some(vec!["high".into()]),
                default_effort: Some("high".into()),
                access: ModelAccessOutcome::UnknownAccess,
            }],
            provenance: Some(ModelCatalogProvenance {
                source_kind: ModelCatalogSourceKind::ManagedHomeCache,
                fetched_at: Some("2026-12-23T00:00:00Z".into()),
                client_version: Some("FAKE-client".into()),
                stale: false,
                principal_binding: None,
                access_basis: None,
            }),
        })),
    }
}

fn request(operation: &str, params: Value) -> Vec<u8> {
    let mut request = json!({"protocolVersion":1,"requestId":"test","operation":operation});
    request
        .as_object_mut()
        .unwrap()
        .extend(params.as_object().unwrap().clone());
    serde_json::to_vec(&request).unwrap()
}

#[test]
fn offline_and_unknown_profiles_refuse_before_any_registry_or_adapter_access() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("must-not-exist/stored-accounts.json");
    let context = Arc::new(
        AuthorityContext::new(StoredAccountRegistry::new(&path)).without_registry_fallback(),
    );
    let binding = SelectedAccountBinding {
        provider_id: "claude-code".into(),
        account_id: "work".into(),
        account_incarnation: "FAKE-incarnation".into(),
        selection_revision: 1,
    };
    for (profile, error) in [
        ("none", VmCamError::Offline),
        ("unknown", VmCamError::NetworkProfile),
    ] {
        assert!(
            matches!(prepare_session(profile, Arc::clone(&context), binding.clone()), Err(actual) if actual == error)
        );
    }
    assert!(!path.parent().unwrap().exists());
}

#[test]
fn scoped_endpoint_refuses_host_mutations_and_other_accounts_without_probing() {
    let (_temp, context, binding, calls) = fixture(false);
    let session = prepare_session("egress", context, binding.clone()).unwrap();
    for (operation, params) in [
        (
            "selection.set",
            json!({"providerId":"claude-code","accountId":"work","accountIncarnation":binding.account_incarnation,"selectionRevision":binding.selection_revision}),
        ),
        ("accounts.list", json!({"providerId":"claude-code"})),
        ("selection.get", json!({"providerId":"codex-cli"})),
        (
            "login.start",
            json!({"providerId":"claude-code","accountId":"work","label":"work","authKind":"oauth","idempotencyKey":"test"}),
        ),
        (
            "launch.start",
            json!({"authorityId":"host","serviceId":"service","binding":binding,"idempotencyKey":"test"}),
        ),
        (
            "operation.start",
            json!({"handle":"FAKE-handle","digest":"0".repeat(64)}),
        ),
    ] {
        let response = session.dispatch(&request(operation, params));
        assert!(response.error.is_some(), "{operation} unexpectedly allowed");
        assert!(response.result.is_none());
    }
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[test]
fn describe_advertises_only_scoped_metadata_and_never_execution_readiness() {
    let (_temp, context, binding, _) = fixture(false);
    let session = prepare_session("apple_nat", context, binding.clone()).unwrap();
    let result = session
        .dispatch(&request("authority.describe", json!({})))
        .result
        .unwrap();
    assert_eq!(
        result["operations"],
        json!([
            "authority.describe",
            "selection.get",
            "account.observe",
            "vm.catalog.get"
        ])
    );
    assert_eq!(result["vmExecutionReady"], false);
    assert_eq!(
        result["vmAccountBinding"],
        serde_json::to_value(&binding).unwrap()
    );
    assert!(result.get("launchServiceId").is_none());
    let selected = session
        .dispatch(&request(
            "selection.get",
            json!({"providerId":"claude-code"}),
        ))
        .result
        .unwrap();
    assert_eq!(selected["accountIncarnation"], binding.account_incarnation);
}

#[test]
fn observation_is_bound_and_catalog_preserves_provenance_without_inventing_access() {
    let (_temp, context, binding, calls) = fixture(false);
    let authority_id = context.authority_id.clone();
    let session = prepare_session("apple_nat", context, binding.clone()).unwrap();
    let catalog = session.catalog().unwrap();
    catalog.validate(&authority_id, &binding).unwrap();
    assert_eq!(
        catalog.models,
        observation(binding.clone())
            .models
            .unwrap()
            .content
            .unwrap()
    );
    assert_eq!(
        catalog.models.models[0].access,
        ModelAccessOutcome::UnknownAccess
    );
    assert_eq!(
        catalog
            .models
            .provenance
            .as_ref()
            .unwrap()
            .principal_binding,
        None
    );
    let response = session.dispatch(&request(
        "account.observe",
        json!({"authorityId":authority_id,"binding":binding,"categories":["models"]}),
    ));
    let observed: AccountObserveResult = serde_json::from_value(response.result.unwrap()).unwrap();
    assert_eq!(observed.binding, binding);
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    let readiness = session.readiness().unwrap();
    assert!(readiness.metadata_bridge_ready && readiness.catalog_observed);
    assert!(!readiness.vm_execution_ready);
}

#[test]
fn another_authority_account_incarnation_or_revision_is_refused_without_probing() {
    let (_temp, context, binding, calls) = fixture(false);
    let authority_id = context.authority_id.clone();
    let session = prepare_session("apple_nat", context, binding.clone()).unwrap();
    for field in [
        "providerId",
        "accountId",
        "accountIncarnation",
        "selectionRevision",
    ] {
        let mut other = serde_json::to_value(&binding).unwrap();
        other[field] = if field == "selectionRevision" {
            json!(binding.selection_revision + 1)
        } else {
            json!("other")
        };
        let response = session.dispatch(&request(
            "account.observe",
            json!({"authorityId":authority_id,"binding":other,"categories":["models"]}),
        ));
        assert!(response.error.is_some());
    }
    let response = session.dispatch(&request(
        "account.observe",
        json!({"authorityId":"other","binding":binding,"categories":["models"]}),
    ));
    assert_eq!(response.error.unwrap().code, ErrorCode::AccessDenied);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[test]
fn selection_changes_and_revocation_fail_closed_without_ambient_fallback() {
    let (_temp, context, binding, _) = fixture(false);
    let session = prepare_session("apple_nat", Arc::clone(&context), binding).unwrap();
    add_account(&context.registry, "other");
    context
        .registry
        .select_complete("claude-code", "other")
        .unwrap();
    assert_eq!(session.catalog(), Err(VmCamError::AuthorityUnavailable));
    assert!(session
        .dispatch(&request("authority.describe", json!({})))
        .error
        .is_some());
    let selected = context
        .registry
        .selected_binding("claude-code")
        .unwrap()
        .unwrap();
    let second = prepare_session("apple_nat", context, selected).unwrap();
    second.revoke();
    assert!(second.readiness().is_err());
    assert!(second
        .dispatch(&request(
            "selection.get",
            json!({"providerId":"claude-code"})
        ))
        .error
        .is_some());
}

#[test]
fn envelope_tampering_and_cross_session_replay_are_refused() {
    let (_temp, context, binding, _) = fixture(false);
    let envelope = VmCamCatalog::from_observation(
        &context.authority_id,
        &binding,
        &observation(binding.clone()),
    )
    .unwrap();
    let value = serde_json::to_value(&envelope).unwrap();
    let mut replacements = vec![];
    for (field, replacement) in [
        ("authorityId", json!("other")),
        ("schemaVersion", json!(2)),
        ("observedAt", json!("2026-12-25T00:00:00Z")),
        ("sha256", json!("0".repeat(64))),
    ] {
        let mut changed = value.clone();
        changed[field] = replacement;
        replacements.push(changed);
    }
    let mut changed = value.clone();
    changed["models"]["models"][0]["supportedEfforts"] = json!(["low"]);
    replacements.push(changed);
    let mut changed = value;
    changed["binding"]["accountIncarnation"] = json!("other");
    replacements.push(changed);
    for changed in replacements {
        let changed: VmCamCatalog = serde_json::from_value(changed).unwrap();
        assert!(changed.validate(&context.authority_id, &binding).is_err());
    }
    assert!(envelope.validate("other-authority", &binding).is_err());
}

#[test]
fn unobserved_stale_unusable_and_mismatched_principal_catalogs_refuse() {
    let (_temp, context, binding, _) = fixture(false);
    let base = observation(binding.clone());
    let mut cases = vec![];
    let mut changed = base.clone();
    changed.models = None;
    cases.push(changed);
    let mut changed = base.clone();
    changed.models.as_mut().unwrap().outcome = ObservationOutcome::Unknown;
    cases.push(changed);
    let mut changed = base.clone();
    changed
        .models
        .as_mut()
        .unwrap()
        .content
        .as_mut()
        .unwrap()
        .provenance
        .as_mut()
        .unwrap()
        .stale = true;
    cases.push(changed);
    let mut changed = base.clone();
    changed
        .models
        .as_mut()
        .unwrap()
        .content
        .as_mut()
        .unwrap()
        .models[0]
        .supported_efforts = None;
    cases.push(changed);
    let mut changed = base;
    let mut principal = binding.clone();
    principal.account_id = "other".into();
    changed
        .models
        .as_mut()
        .unwrap()
        .content
        .as_mut()
        .unwrap()
        .provenance
        .as_mut()
        .unwrap()
        .principal_binding = Some(principal);
    cases.push(changed);
    for changed in cases {
        assert!(VmCamCatalog::from_observation(&context.authority_id, &binding, &changed).is_err());
    }
}

#[test]
fn provider_errors_are_scrubbed_and_failed_catalog_never_becomes_vm_ready() {
    let (_temp, context, binding, _) = fixture(true);
    let authority_id = context.authority_id.clone();
    let session = prepare_session("apple_nat", context, binding.clone()).unwrap();
    let response = session.dispatch(&request(
        "account.observe",
        json!({"authorityId":authority_id,"binding":binding,"categories":["models"]}),
    ));
    let text = serde_json::to_string(&response).unwrap();
    assert!(!text.contains("FAKE-sensitive-provider-detail"));
    assert!(text.contains("host CAM account observation failed"));
    let readiness = session.readiness().unwrap();
    assert!(!readiness.catalog_observed && !readiness.vm_execution_ready);
}

#[test]
fn malformed_duplicate_and_oversized_requests_fail_without_provider_access() {
    let (_temp, context, binding, calls) = fixture(false);
    let session = prepare_session("apple_nat", context, binding).unwrap();
    for bytes in [b"{".to_vec(), br#"{"protocolVersion":1,"requestId":"test","operation":"authority.describe","operation":"login.start"}"#.to_vec(), vec![b'x'; MAX_REQUEST_BYTES+1]] {
        assert!(session.dispatch(&bytes).error.is_some());
    }
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[test]
fn runtime_support_is_closed_and_does_not_claim_oauth_execution() {
    for brokered in [
        "claude-code",
        "vibe-cli",
        "codex-cli",
        "antigravity-cli",
        "grok-cli",
        "deepseek-cli",
        "github-copilot",
        "opencode-cli",
        "fireworks-nexus",
    ] {
        assert_eq!(
            execution_support(brokered),
            VmCamExecutionSupport::HostBrokerRequired,
            "{brokered}"
        );
        assert_eq!(guest_login_guidance(brokered), None, "{brokered}");
    }
    for provider in ["gemini-cli", "cursor"] {
        assert_eq!(
            execution_support(provider),
            VmCamExecutionSupport::GuestLoginRequired,
            "{provider}"
        );
        assert!(
            guest_login_guidance(provider).is_some(),
            "expected guidance for {provider}"
        );
    }
    for unknown in ["future-runtime", "unknown-provider", ""] {
        assert_eq!(
            execution_support(unknown),
            VmCamExecutionSupport::UnsupportedProvider,
            "{unknown}"
        );
        assert_eq!(guest_login_guidance(unknown), None, "{unknown}");
    }
    // Every registered CAM provider adapter must have an explicit VM contract.
    for adapter in coding_agent_manager_lib::providers::registry() {
        assert_ne!(
            execution_support(adapter.id()),
            VmCamExecutionSupport::UnsupportedProvider,
            "registered provider {} must not fall through to UnsupportedProvider",
            adapter.id()
        );
    }
}

#[test]
fn execution_support_for_distinguishes_codex_api_key_vs_oauth_and_vibe_and_agy() {
    for provider in [
        "claude-code",
        "vibe-cli",
        "codex-cli",
        "antigravity-cli",
        "grok-cli",
        "deepseek-cli",
        "github-copilot",
        "opencode-cli",
        "fireworks-nexus",
    ] {
        assert_eq!(
            execution_support_for(provider, None),
            VmCamExecutionSupport::HostBrokerRequired,
            "{provider}"
        );
        assert_eq!(
            execution_support_for(provider, Some(AuthKind::OAuth)),
            VmCamExecutionSupport::HostBrokerRequired,
            "{provider}/oauth"
        );
        assert_eq!(
            execution_support_for(provider, Some(AuthKind::ApiKey)),
            VmCamExecutionSupport::HostBrokerRequired,
            "{provider}/api-key"
        );
        assert_eq!(guest_login_guidance(provider), None, "{provider}");
    }
    assert!(guest_login_guidance("gemini-cli")
        .unwrap()
        .contains("mars account add gemini"));
    assert!(guest_login_guidance("cursor")
        .unwrap()
        .contains("mars account add cursor"));
}

#[test]
fn catalog_rpc_exports_verified_envelope_and_refuses_unknown_parameters() {
    let (_temp, context, binding, calls) = fixture(false);
    let authority_id = context.authority_id.clone();
    let session = prepare_session("apple_nat", context, binding.clone()).unwrap();
    let response = session.dispatch(&request("vm.catalog.get", json!({})));
    let catalog: VmCamCatalog = serde_json::from_value(response.result.unwrap()).unwrap();
    catalog.validate(&authority_id, &binding).unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    for params in [
        json!({"authorityId":"other"}),
        json!({"endpoint":"https://example.invalid"}),
    ] {
        let response = session.dispatch(&request("vm.catalog.get", params));
        assert_eq!(response.error.unwrap().code, ErrorCode::InvalidRequest);
    }
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn selected_account_use_lease_stays_on_host_until_session_is_dropped() {
    let (_temp, context, binding, _) = fixture(false);
    let session = prepare_session("apple_nat", Arc::clone(&context), binding).unwrap();
    assert!(context
        .registry
        .begin_delete("claude-code", "work")
        .is_err());
    drop(session);
    assert!(context.registry.begin_delete("claude-code", "work").is_ok());
}

#[test]
fn catalog_response_respects_tightened_authority_response_ceiling() {
    let (_temp, mut context, binding, _) = fixture(false);
    Arc::get_mut(&mut context)
        .unwrap()
        .bounds
        .max_response_bytes = 512;
    let session = prepare_session("apple_nat", context, binding).unwrap();
    let response = session.dispatch(&request("vm.catalog.get", json!({})));
    assert!(response.result.is_none());
    assert_eq!(response.error.unwrap().code, ErrorCode::Unavailable);
}

#[cfg(unix)]
#[test]
fn framed_same_uid_transport_serves_only_the_scoped_capability() {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    let (_temp, context, binding, _) = fixture(false);
    let session = prepare_session("apple_nat", context, binding).unwrap();
    let (server, mut client) = UnixStream::pair().unwrap();
    let thread = std::thread::spawn(move || session.serve_connection(server).unwrap());
    let body = request("authority.describe", json!({}));
    client
        .write_all(&(body.len() as u32).to_be_bytes())
        .unwrap();
    client.write_all(&body).unwrap();
    let mut length = [0; 4];
    client.read_exact(&mut length).unwrap();
    let mut bytes = vec![0; u32::from_be_bytes(length) as usize];
    client.read_exact(&mut bytes).unwrap();
    let response: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(response["result"]["vmExecutionReady"], false);
    thread.join().unwrap();
}

#[cfg(unix)]
#[test]
fn scoped_transport_honors_tightened_request_limits_before_provider_access() {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    let (_temp, mut context, binding, calls) = fixture(false);
    Arc::get_mut(&mut context).unwrap().bounds.max_request_bytes = 32;
    let session = prepare_session("apple_nat", context, binding).unwrap();
    let (server, mut client) = UnixStream::pair().unwrap();
    let thread = std::thread::spawn(move || session.serve_connection(server).unwrap());
    client.write_all(&33_u32.to_be_bytes()).unwrap();
    let mut length = [0; 4];
    client.read_exact(&mut length).unwrap();
    let mut bytes = vec![0; u32::from_be_bytes(length) as usize];
    client.read_exact(&mut bytes).unwrap();
    let response: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(response["error"]["code"], "invalid-request");
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    thread.join().unwrap();
}

#[cfg(unix)]
#[test]
fn partial_guest_requests_cannot_extend_the_host_request_deadline() {
    use coding_agent_manager_lib::account_authority::REQUEST_IO_DEADLINE;
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    let (_temp, context, binding, calls) = fixture(false);
    let session = prepare_session("apple_nat", context, binding).unwrap();
    let (server, mut client) = UnixStream::pair().unwrap();
    // Leave scheduling headroom for the server's compiled deadline while
    // the client keeps the incomplete frame open.
    client
        .set_read_timeout(Some(REQUEST_IO_DEADLINE + Duration::from_secs(3)))
        .unwrap();
    client.write_all(&[0]).unwrap();
    let thread = std::thread::spawn(move || session.serve_connection(server).unwrap());
    assert_eq!(client.read(&mut [0_u8; 1]).unwrap(), 0);
    thread.join().unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[test]
fn open_host_session_honors_auto_and_pinned_selection_policies_and_fails_closed_offline() {
    use coding_agent_manager_lib::account_authority::vm_relay::{
        open_host_session, VmRelayError, VmRunPacket,
    };
    use coding_agent_manager_lib::account_selection::SelectionPolicyStore;
    use coding_agent_manager_lib::paths;

    // Offline and unknown network profiles fail closed before touching registry or policy files.
    let missing_dir = tempfile::tempdir().unwrap();
    let absent_metadata = missing_dir
        .path()
        .join("must-not-exist/stored-accounts.json");
    let absent_registry = StoredAccountRegistry::new(&absent_metadata);
    assert!(matches!(
        open_host_session(&absent_registry, "claude-code", "none"),
        Err(VmRelayError::Cam(VmCamError::Offline))
    ));
    assert!(matches!(
        open_host_session(&absent_registry, "claude-code", "invalid-profile"),
        Err(VmRelayError::Cam(VmCamError::NetworkProfile))
    ));
    assert!(!absent_metadata.parent().unwrap().exists());

    // Auto mode: a complete account with legacy is_selected == false succeeds without manual selection.
    let data = tempfile::tempdir().unwrap();
    let registry = StoredAccountRegistry::new(paths::stored_accounts_path(data.path()));
    add_account(&registry, "auto-acct");
    assert!(registry.selected_binding("claude-code").unwrap().is_none());

    let (session, binding) = open_host_session(&registry, "claude-code", "egress").unwrap();
    assert_eq!(binding.account_id, "auto-acct");
    session.verify_active().unwrap();
    drop(session);

    // apple_nat profile is also accepted consistently.
    let (nat_session, nat_binding) =
        open_host_session(&registry, "claude-code", "apple_nat").unwrap();
    assert_eq!(nat_binding.account_id, "auto-acct");
    nat_session.verify_active().unwrap();
    drop(nat_session);

    // Pinned mode: pins the exact complete account even when another account was selected.
    add_account(&registry, "pinned-acct");
    let mut policies = SelectionPolicyStore::load(data.path()).unwrap();
    policies.set_pinned("claude-code", "pinned-acct").unwrap();

    let (pinned_session, pinned_binding) =
        open_host_session(&registry, "claude-code", "egress").unwrap();
    assert_eq!(pinned_binding.account_id, "pinned-acct");
    pinned_session.verify_active().unwrap();
    drop(pinned_session);

    // Pinned mode fails closed when the pinned account is missing or incomplete.
    policies.set_pinned("claude-code", "missing-acct").unwrap();
    assert!(matches!(
        open_host_session(&registry, "claude-code", "egress"),
        Err(VmRelayError::Cam(VmCamError::AuthorityUnavailable))
    ));

    // VmRunPacket defaults `exclusive` to true for backwards compatibility and preserves explicit false.
    let catalog = VmCamCatalog::from_observation(
        &coding_agent_manager_lib::account_authority::authority_id_for(registry.metadata_path()),
        &pinned_binding,
        &observation(pinned_binding.clone()),
    )
    .unwrap();
    let legacy_json = json!({
        "catalog": catalog,
        "relay_port": 12345,
        "relay_token": "a".repeat(64),
        "relay_deadline_unix_millis": 9_999_999_999_999u64
    });
    let legacy_packet: VmRunPacket = serde_json::from_value(legacy_json).unwrap();
    assert!(legacy_packet.exclusive);
    assert_eq!(legacy_packet.auth_kind, None);

    let additive_json = json!({
        "catalog": legacy_packet.catalog,
        "relay_port": 12345,
        "relay_token": "a".repeat(64),
        "relay_deadline_unix_millis": 9_999_999_999_999u64,
        "exclusive": false
    });
    let additive_packet: VmRunPacket = serde_json::from_value(additive_json).unwrap();
    assert!(!additive_packet.exclusive);
}

#[test]
fn vm_run_packet_v2_roundtrip_legacy_compat_and_duplicate_provider_refusal() {
    use coding_agent_manager_lib::account_authority::vm_relay::{
        decode_vm_run_packet, VmRelayAttachment, VmRelayError, VmRunPacket, VmRunPacketV2,
        VM_RUN_PACKET_V2_SCHEMA_VERSION,
    };

    let claude_binding = SelectedAccountBinding {
        provider_id: "claude-code".into(),
        account_id: "work".into(),
        account_incarnation: "0".repeat(32),
        selection_revision: 1,
    };
    let vibe_binding = SelectedAccountBinding {
        provider_id: "vibe-cli".into(),
        account_id: "mistral".into(),
        account_incarnation: "1".repeat(32),
        selection_revision: 2,
    };
    let claude_catalog = VmCamCatalog::from_observation(
        "authority-1",
        &claude_binding,
        &observation(claude_binding.clone()),
    )
    .unwrap();
    let vibe_catalog = VmCamCatalog::from_observation(
        "authority-1",
        &vibe_binding,
        &observation(vibe_binding.clone()),
    )
    .unwrap();

    // 1. V2 multi-relay roundtrip.
    let v2 = VmRunPacketV2 {
        schema_version: VM_RUN_PACKET_V2_SCHEMA_VERSION,
        relays: vec![
            VmRelayAttachment {
                auth_kind: None,
                catalog: claude_catalog.clone(),
                relay_port: 41001,
                relay_token: "a".repeat(64),
                relay_deadline_unix_millis: 9_999_999_999_999,
            },
            VmRelayAttachment {
                auth_kind: None,
                catalog: vibe_catalog.clone(),
                relay_port: 41002,
                relay_token: "b".repeat(64),
                relay_deadline_unix_millis: 9_999_999_999_999,
            },
        ],
        exclusive: false,
    };
    assert!(!format!("{v2:?}").contains(&"a".repeat(64)));
    let encoded_v2 = serde_json::to_vec(&v2).unwrap();
    let decoded_v2 = decode_vm_run_packet(&encoded_v2).unwrap();
    assert_eq!(decoded_v2.schema_version, VM_RUN_PACKET_V2_SCHEMA_VERSION);
    assert!(!decoded_v2.exclusive);
    assert_eq!(decoded_v2.relays.len(), 2);
    assert_eq!(
        decoded_v2.relays[0].catalog.binding.provider_id,
        "claude-code"
    );
    assert_eq!(decoded_v2.relays[1].catalog.binding.provider_id, "vibe-cli");

    // 2. Legacy single-relay VmRunPacket decodes cleanly to VmRunPacketV2.
    let legacy = VmRunPacket {
        auth_kind: None,
        catalog: claude_catalog.clone(),
        relay_port: 41003,
        relay_token: "c".repeat(64),
        relay_deadline_unix_millis: 9_999_999_999_999,
        exclusive: true,
    };
    let decoded_legacy = decode_vm_run_packet(&serde_json::to_vec(&legacy).unwrap()).unwrap();
    assert_eq!(
        decoded_legacy.schema_version,
        VM_RUN_PACKET_V2_SCHEMA_VERSION
    );
    assert!(decoded_legacy.exclusive);
    assert_eq!(decoded_legacy.relays.len(), 1);
    assert_eq!(decoded_legacy.relays[0].relay_port, 41003);

    // 3. Duplicate provider_id is refused.
    let dup_provider = VmRunPacketV2 {
        schema_version: VM_RUN_PACKET_V2_SCHEMA_VERSION,
        relays: vec![
            VmRelayAttachment {
                auth_kind: None,
                catalog: claude_catalog.clone(),
                relay_port: 41001,
                relay_token: "a".repeat(64),
                relay_deadline_unix_millis: 9_999_999_999_999,
            },
            VmRelayAttachment {
                auth_kind: None,
                catalog: claude_catalog.clone(),
                relay_port: 41002,
                relay_token: "b".repeat(64),
                relay_deadline_unix_millis: 9_999_999_999_999,
            },
        ],
        exclusive: true,
    };
    assert_eq!(
        decode_vm_run_packet(&serde_json::to_vec(&dup_provider).unwrap()).unwrap_err(),
        VmRelayError::InvalidRunPacket
    );

    // 4. Duplicate port or token, or empty relays, are refused.
    let dup_port = VmRunPacketV2 {
        schema_version: VM_RUN_PACKET_V2_SCHEMA_VERSION,
        relays: vec![
            VmRelayAttachment {
                auth_kind: None,
                catalog: claude_catalog.clone(),
                relay_port: 41001,
                relay_token: "a".repeat(64),
                relay_deadline_unix_millis: 9_999_999_999_999,
            },
            VmRelayAttachment {
                auth_kind: None,
                catalog: vibe_catalog,
                relay_port: 41001,
                relay_token: "b".repeat(64),
                relay_deadline_unix_millis: 9_999_999_999_999,
            },
        ],
        exclusive: true,
    };
    assert_eq!(
        decode_vm_run_packet(&serde_json::to_vec(&dup_port).unwrap()).unwrap_err(),
        VmRelayError::InvalidRunPacket
    );
    let empty_relays = VmRunPacketV2 {
        schema_version: VM_RUN_PACKET_V2_SCHEMA_VERSION,
        relays: Vec::new(),
        exclusive: true,
    };
    assert_eq!(
        decode_vm_run_packet(&serde_json::to_vec(&empty_relays).unwrap()).unwrap_err(),
        VmRelayError::InvalidRunPacket
    );
}

#[test]
fn host_relay_custody_required_maps_to_host_signed_in_never_vm_ready() {
    use coding_agent_manager_lib::account_authority::vm_relay::{
        VmExecutionState, VmHostBrokerAssessment, VmHostBrokerState,
    };

    let assessment = VmHostBrokerAssessment::new(
        "claude-code",
        VmHostBrokerState::HostRelayCustodyRequired,
        "macOS Keychain-backed Claude OAuth requires file-backed relay custody",
    );
    assert_eq!(
        assessment.state,
        VmHostBrokerState::HostRelayCustodyRequired
    );
    assert_eq!(
        assessment.execution_state(false),
        VmExecutionState::HostSignedIn
    );
    assert_eq!(
        assessment.execution_state(true),
        VmExecutionState::HostSignedIn
    );
}

#[cfg(unix)]
#[test]
fn vibe_host_relay_custody_and_expired_oidc_refusal_and_claude_relay_oauth_fallback() {
    use coding_agent_manager_lib::account_authority::claude_credential::now_unix_millis;
    use coding_agent_manager_lib::account_authority::vm_relay::{
        open_host_session, preflight_relay, VmHostRelay, VmRelayError, MAX_RELAY_LIFETIME_MILLIS,
    };
    use coding_agent_manager_lib::{paths, providers};
    use std::fs::{self, OpenOptions};
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    let data = tempfile::tempdir().unwrap();
    let registry = StoredAccountRegistry::new(paths::stored_accounts_path(data.path()));
    registry
        .begin_add(
            "vibe-cli",
            "vibe-acct",
            "Vibe",
            AuthKind::OAuth,
            StoredAccountMaterial::VendorHome,
        )
        .unwrap();
    registry.complete_add("vibe-cli", "vibe-acct").unwrap();
    registry.select_complete("vibe-cli", "vibe-acct").unwrap();

    let (session, binding) = open_host_session(&registry, "vibe-cli", "egress").unwrap();
    let home = providers::managed_account_dir(data.path(), "vibe-cli", "vibe-acct");
    fs::create_dir_all(&home).unwrap();
    fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();

    let authority_id =
        coding_agent_manager_lib::account_authority::authority_id_for(registry.metadata_path());
    let catalog =
        VmCamCatalog::from_observation(&authority_id, &binding, &observation(binding.clone()))
            .unwrap();

    // Expired OIDC token is refused fail-closed.
    let tokens_path = home.join("oidc_tokens.json");
    let expired = json!({
        "access_token": "FAKE-vibe-expired-token",
        "expires_at": (now_unix_millis().unwrap() / 1000).saturating_sub(60),
        "tenant": {
            "organization_id": "org-123",
            "workspace_id": "ws-456"
        }
    });
    {
        let file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(&tokens_path)
            .unwrap();
        serde_json::to_writer(file, &expired).unwrap();
    }
    assert_eq!(
        preflight_relay(&session, &registry, &catalog),
        Err(VmRelayError::HostCredentialUnavailable)
    );

    // Fresh OIDC token succeeds and starts a live Vibe host relay.
    let future_secs = (now_unix_millis().unwrap() + MAX_RELAY_LIFETIME_MILLIS) / 1000;
    let valid = json!({
        "access_token": "FAKE-vibe-live-token",
        "expires_at": future_secs,
        "tenant": {
            "organization_id": "org-123",
            "workspace_id": "ws-456"
        }
    });
    {
        let file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(&tokens_path)
            .unwrap();
        serde_json::to_writer(file, &valid).unwrap();
    }
    let (relay, packet) = VmHostRelay::start_for_provider(&session, &registry, catalog).unwrap();
    assert!(relay.is_live());
    assert_eq!(packet.catalog.binding.provider_id, "vibe-cli");
    assert_eq!(packet.relay_token.len(), 64);
    drop(relay);

    // Claude `.relay-oauth.json` file-backed custody fallback works when `.credentials.json` is absent.
    add_account(&registry, "claude-relay-fallback");
    registry
        .select_complete("claude-code", "claude-relay-fallback")
        .unwrap();
    let (claude_session, claude_binding) =
        open_host_session(&registry, "claude-code", "egress").unwrap();
    let claude_home =
        providers::managed_account_dir(data.path(), "claude-code", "claude-relay-fallback");
    fs::create_dir_all(&claude_home).unwrap();
    fs::set_permissions(&claude_home, fs::Permissions::from_mode(0o700)).unwrap();
    {
        let file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(claude_home.join(".relay-oauth.json"))
            .unwrap();
        serde_json::to_writer(
            file,
            &json!({
                "claudeAiOauth": {
                    "accessToken": "FAKE-claude-relay-token",
                    "expiresAt": now_unix_millis().unwrap() + MAX_RELAY_LIFETIME_MILLIS
                }
            }),
        )
        .unwrap();
    }
    let claude_catalog = VmCamCatalog::from_observation(
        &authority_id,
        &claude_binding,
        &observation(claude_binding.clone()),
    )
    .unwrap();
    assert!(preflight_relay(&claude_session, &registry, &claude_catalog).is_ok());
}

#[test]
fn start_vm_provider_injects_extra_headers_and_enforces_path_allowlist() {
    use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
    use axum::routing::post;
    use axum::Router;
    use coding_agent_manager_lib::relay::{RelayServer, RelayUpstreamAuth, WireFormat};
    use coding_agent_manager_lib::storage::Secret;
    use std::sync::Mutex;

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let seen_headers: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
        let seen_clone = Arc::clone(&seen_headers);
        let upstream_app = Router::new().route(
            "/v1/chat/completions",
            post(move |headers: HeaderMap| {
                let seen = Arc::clone(&seen_clone);
                async move {
                    let mut guard = seen.lock().unwrap();
                    for (k, v) in &headers {
                        if let Ok(val) = v.to_str() {
                            guard.push((k.as_str().to_owned(), val.to_owned()));
                        }
                    }
                    let payload = serde_json::to_vec(&json!({
                        "id": "chatcmpl-test",
                        "object": "chat.completion",
                        "created": 0,
                        "model": "mistral-large-latest",
                        "choices": [{
                            "index": 0,
                            "message": {"role": "assistant", "content": "ok"},
                            "finish_reason": "stop"
                        }]
                    }))
                    .unwrap();
                    axum::http::Response::builder()
                        .header("content-type", "application/json")
                        .body(axum::body::Body::from(payload))
                        .unwrap()
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let upstream_port = listener.local_addr().unwrap().port();
        let upstream_task = tokio::spawn(async move {
            axum::serve(listener, upstream_app).await.unwrap();
        });

        let token = "d".repeat(64);
        let server = RelayServer::start_vm_provider(
            token.clone(),
            &format!("http://127.0.0.1:{upstream_port}/"),
            WireFormat::OpenAiChatCompletions,
            RelayUpstreamAuth::bearer(Secret::new(b"FAKE-upstream-mistral-bearer".to_vec())),
            &["/v1/chat/completions"],
            vec![
                (
                    HeaderName::from_static("x-external-organization-id"),
                    HeaderValue::from_static("org-injected"),
                ),
                (
                    HeaderName::from_static("x-external-workspace-id"),
                    HeaderValue::from_static("ws-injected"),
                ),
            ],
            ["mistral-large-latest".to_owned()],
            || true,
        )
        .await
        .unwrap();

        let base = format!("http://127.0.0.1:{}", server.status().port);
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        // Disallowed paths are rejected with 404.
        for disallowed in ["/v1/messages", "/v1/responses"] {
            let status = client
                .post(format!("{base}{disallowed}"))
                .bearer_auth(&token)
                .json(&json!({"model": "mistral-large-latest"}))
                .send()
                .await
                .unwrap()
                .status();
            assert_eq!(status, StatusCode::NOT_FOUND, "{disallowed}");
        }

        // Allowed path succeeds and injects host tenant headers, overriding any guest attempt.
        let ok = client
            .post(format!("{base}/v1/chat/completions"))
            .bearer_auth(&token)
            .header("x-external-organization-id", "spoofed-org")
            .json(&json!({
                "model": "mistral-large-latest",
                "messages": [{"role": "user", "content": "hi"}]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(ok.status(), StatusCode::OK);

        let captured = seen_headers.lock().unwrap().clone();
        assert!(captured
            .iter()
            .any(|(k, v)| k == "x-external-organization-id" && v == "org-injected"));
        assert!(captured
            .iter()
            .any(|(k, v)| k == "x-external-workspace-id" && v == "ws-injected"));
        assert!(!captured.iter().any(|(_, v)| v == "spoofed-org"));
        assert!(captured
            .iter()
            .any(|(k, v)| k == "authorization" && v == "Bearer FAKE-upstream-mistral-bearer"));

        server.stop().await.unwrap();
        upstream_task.abort();
    });
}

#[test]
fn start_vm_provider_strips_spoofed_guest_tenant_headers_when_empty_or_partial() {
    use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
    use axum::routing::post;
    use axum::Router;
    use coding_agent_manager_lib::relay::{RelayServer, RelayUpstreamAuth, WireFormat};
    use coding_agent_manager_lib::storage::Secret;
    use std::sync::Mutex;

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        type CapturedHeaderBatch = Vec<Vec<(String, String)>>;
        let seen_headers: Arc<Mutex<CapturedHeaderBatch>> = Arc::new(Mutex::new(Vec::new()));
        let seen_clone = Arc::clone(&seen_headers);
        let upstream_app = Router::new().route(
            "/v1/chat/completions",
            post(move |headers: HeaderMap| {
                let seen = Arc::clone(&seen_clone);
                async move {
                    let captured = headers
                        .iter()
                        .filter_map(|(k, v)| {
                            v.to_str()
                                .ok()
                                .map(|val| (k.as_str().to_owned(), val.to_owned()))
                        })
                        .collect();
                    seen.lock().unwrap().push(captured);
                    let payload = serde_json::to_vec(&json!({
                        "id": "chatcmpl-test",
                        "object": "chat.completion",
                        "created": 0,
                        "model": "mistral-large-latest",
                        "choices": [{
                            "index": 0,
                            "message": {"role": "assistant", "content": "ok"},
                            "finish_reason": "stop"
                        }]
                    }))
                    .unwrap();
                    axum::http::Response::builder()
                        .header("content-type", "application/json")
                        .body(axum::body::Body::from(payload))
                        .unwrap()
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let upstream_port = listener.local_addr().unwrap().port();
        let upstream_task = tokio::spawn(async move {
            axum::serve(listener, upstream_app).await.unwrap();
        });

        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let token = "e".repeat(64);
        let tenant_headers = [
            ("x-external-organization-id", "spoofed-org"),
            ("x-external-workspace-id", "spoofed-ws"),
            ("openai-organization", "spoofed-openai-org"),
            ("openai-project", "spoofed-openai-proj"),
            ("chatgpt-account-id", "spoofed-chatgpt-acct"),
        ];

        // Case 1: empty extra_headers -> all 4 guest-supplied tenant headers must be stripped.
        let empty_server = RelayServer::start_vm_provider(
            token.clone(),
            &format!("http://127.0.0.1:{upstream_port}/"),
            WireFormat::OpenAiChatCompletions,
            RelayUpstreamAuth::bearer(Secret::new(b"FAKE-upstream-bearer".to_vec())),
            &["/v1/chat/completions"],
            Vec::new(),
            ["mistral-large-latest".to_owned()],
            || true,
        )
        .await
        .unwrap();
        let mut req = client
            .post(format!(
                "http://127.0.0.1:{}/v1/chat/completions",
                empty_server.status().port
            ))
            .bearer_auth(&token);
        for (name, value) in tenant_headers {
            req = req.header(name, value);
        }
        let resp = req
            .json(&json!({
                "model": "mistral-large-latest",
                "messages": [{"role": "user", "content": "hi"}]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        empty_server.stop().await.unwrap();

        // Case 2: partial extra_headers -> configured header is overwritten; unconfigured ones are stripped.
        let partial_server = RelayServer::start_vm_provider(
            token.clone(),
            &format!("http://127.0.0.1:{upstream_port}/"),
            WireFormat::OpenAiChatCompletions,
            RelayUpstreamAuth::bearer(Secret::new(b"FAKE-upstream-bearer".to_vec())),
            &["/v1/chat/completions"],
            vec![(
                HeaderName::from_static("x-external-organization-id"),
                HeaderValue::from_static("org-host-bound"),
            )],
            ["mistral-large-latest".to_owned()],
            || true,
        )
        .await
        .unwrap();
        let mut req = client
            .post(format!(
                "http://127.0.0.1:{}/v1/chat/completions",
                partial_server.status().port
            ))
            .bearer_auth(&token);
        for (name, value) in tenant_headers {
            req = req.header(name, value);
        }
        let resp = req
            .json(&json!({
                "model": "mistral-large-latest",
                "messages": [{"role": "user", "content": "hi"}]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        partial_server.stop().await.unwrap();
        upstream_task.abort();

        let captured = seen_headers.lock().unwrap();
        assert_eq!(captured.len(), 2);

        // Verify Case 1 (empty extra_headers): zero tenant headers forwarded.
        for (name, _) in tenant_headers {
            assert!(
                !captured[0].iter().any(|(k, _)| k == name),
                "empty extra_headers leaked guest header {name}: {:?}",
                captured[0]
            );
        }

        // Verify Case 2 (partial extra_headers): only configured org header forwarded with host value.
        let org_values: Vec<&str> = captured[1]
            .iter()
            .filter(|(k, _)| k == "x-external-organization-id")
            .map(|(_, v)| v.as_str())
            .collect();
        assert_eq!(org_values, vec!["org-host-bound"]);
        for name in [
            "x-external-workspace-id",
            "openai-organization",
            "openai-project",
            "chatgpt-account-id",
        ] {
            assert!(
                !captured[1].iter().any(|(k, _)| k == name),
                "partial extra_headers leaked guest header {name}: {:?}",
                captured[1]
            );
        }
    });
}

#[cfg(unix)]
#[test]
fn vibe_host_relay_forwards_oidc_id_token_with_tenant_headers_and_rejects_expired_id_token() {
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::post;
    use axum::Router;
    use coding_agent_manager_lib::account_authority::claude_credential::now_unix_millis;
    use coding_agent_manager_lib::account_authority::vm_relay::{
        open_host_session, preflight_relay, VmHostRelay, VmRelayError, MAX_RELAY_LIFETIME_MILLIS,
    };
    use coding_agent_manager_lib::{paths, providers};
    use std::fs::{self, OpenOptions};
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    use std::sync::{mpsc, Mutex};

    let data = tempfile::tempdir().unwrap();
    let registry = StoredAccountRegistry::new(paths::stored_accounts_path(data.path()));
    registry
        .begin_add(
            "vibe-cli",
            "vibe-oidc",
            "Vibe OIDC",
            AuthKind::OAuth,
            StoredAccountMaterial::VendorHome,
        )
        .unwrap();
    registry.complete_add("vibe-cli", "vibe-oidc").unwrap();
    registry.select_complete("vibe-cli", "vibe-oidc").unwrap();

    let (session, binding) = open_host_session(&registry, "vibe-cli", "egress").unwrap();
    let home = providers::managed_account_dir(data.path(), "vibe-cli", "vibe-oidc");
    fs::create_dir_all(&home).unwrap();
    fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();

    let authority_id =
        coding_agent_manager_lib::account_authority::authority_id_for(registry.metadata_path());
    let catalog =
        VmCamCatalog::from_observation(&authority_id, &binding, &observation(binding.clone()))
            .unwrap();
    let tokens_path = home.join("oidc_tokens.json");

    let write_tokens = |doc: &Value| {
        let file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(&tokens_path)
            .unwrap();
        serde_json::to_writer(file, doc).unwrap();
    };

    let now_secs = now_unix_millis().unwrap() / 1000;

    // 1. Expired `id_token_expires_at` must be rejected even when `expires_at` is still in the future.
    let expired_id_token_envelope = json!({
        "version": 1,
        "entries": {
            "cli-oidc:v1:tokens": json!({
                "access_token": "FAKE-vibe-access-token",
                "expires_at": now_secs + (MAX_RELAY_LIFETIME_MILLIS / 1000),
                "id_token": "FAKE-vibe-expired-id-token",
                "id_token_expires_at": now_secs.saturating_sub(60),
                "tenant": {
                    "organization_id": "org-vibe-123",
                    "workspace_id": "ws-vibe-456"
                }
            }).to_string()
        }
    });
    write_tokens(&expired_id_token_envelope);
    assert_eq!(
        preflight_relay(&session, &registry, &catalog),
        Err(VmRelayError::HostCredentialUnavailable)
    );
    assert!(matches!(
        VmHostRelay::start_for_provider(&session, &registry, catalog.clone()),
        Err(VmRelayError::HostCredentialUnavailable)
    ));

    // 2. Valid OIDC envelope with both `id_token` and `access_token` must forward
    //    `Bearer <id_token>` (not `access_token`) + tenant headers and bound relay lifetime by `id_token_expires_at`.
    let id_token_exp_secs = now_secs + 600;
    let access_token_exp_secs = now_secs + (MAX_RELAY_LIFETIME_MILLIS / 1000);
    let live_envelope = json!({
        "version": 1,
        "entries": {
            "cli-oidc:v1:tokens": json!({
                "access_token": "FAKE-vibe-access-token",
                "expires_at": access_token_exp_secs,
                "id_token": "  FAKE-vibe-live-id-token  ",
                "id_token_expires_at": id_token_exp_secs,
                "tenant": {
                    "organization_id": "org-vibe-123",
                    "workspace_id": "ws-vibe-456"
                }
            }).to_string()
        }
    });
    write_tokens(&live_envelope);

    let seen_headers: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_clone = Arc::clone(&seen_headers);
    let (port_tx, port_rx) = mpsc::channel();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let upstream_thread = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let upstream_app = Router::new().route(
                "/v1/chat/completions",
                post(move |headers: HeaderMap| {
                    let seen = Arc::clone(&seen_clone);
                    async move {
                        let mut guard = seen.lock().unwrap();
                        for (k, v) in &headers {
                            if let Ok(val) = v.to_str() {
                                guard.push((k.as_str().to_owned(), val.to_owned()));
                            }
                        }
                        let payload = serde_json::to_vec(&json!({
                            "id": "chatcmpl-vibe-oidc",
                            "object": "chat.completion",
                            "created": 0,
                            "model": "FAKE-model",
                            "choices": [{
                                "index": 0,
                                "message": {"role": "assistant", "content": "ok"},
                                "finish_reason": "stop"
                            }]
                        }))
                        .unwrap();
                        axum::http::Response::builder()
                            .header("content-type", "application/json")
                            .body(axum::body::Body::from(payload))
                            .unwrap()
                    }
                }),
            );
            let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
                .await
                .unwrap();
            let port = listener.local_addr().unwrap().port();
            port_tx.send(port).unwrap();
            axum::serve(listener, upstream_app)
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
        catalog,
        upstream_port,
    )
    .unwrap();
    assert!(relay.is_live());
    assert_eq!(relay.deadline_unix_millis(), id_token_exp_secs * 1000);

    let client_rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let status = client_rt.block_on(async {
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        client
            .post(format!(
                "http://127.0.0.1:{}/v1/chat/completions",
                packet.relay_port
            ))
            .bearer_auth(&packet.relay_token)
            .header("x-external-organization-id", "spoofed-org")
            .json(&json!({
                "model": "FAKE-model",
                "messages": [{"role": "user", "content": "ping"}]
            }))
            .send()
            .await
            .unwrap()
            .status()
    });
    drop(client_rt);
    assert_eq!(status, StatusCode::OK);

    let captured = seen_headers.lock().unwrap().clone();
    assert!(
        captured
            .iter()
            .any(|(k, v)| k == "authorization" && v == "Bearer FAKE-vibe-live-id-token"),
        "expected upstream Authorization to carry OIDC id_token, got: {captured:?}"
    );
    assert!(
        !captured
            .iter()
            .any(|(_, v)| v.contains("FAKE-vibe-access-token")),
        "upstream request must not forward OIDC access_token: {captured:?}"
    );
    assert!(captured
        .iter()
        .any(|(k, v)| k == "x-external-organization-id" && v == "org-vibe-123"));
    assert!(captured
        .iter()
        .any(|(k, v)| k == "x-external-workspace-id" && v == "ws-vibe-456"));
    assert!(!captured.iter().any(|(_, v)| v == "spoofed-org"));

    drop(relay);
    let _ = shutdown_tx.send(());
    upstream_thread.join().unwrap();
}

#[cfg(unix)]
#[test]
fn vibe_host_relay_fails_closed_on_malformed_or_header_unsafe_id_token_and_expiry() {
    use coding_agent_manager_lib::account_authority::claude_credential::now_unix_millis;
    use coding_agent_manager_lib::account_authority::vm_relay::{
        open_host_session, preflight_relay, VmHostRelay, VmRelayError, MAX_RELAY_LIFETIME_MILLIS,
    };
    use coding_agent_manager_lib::{paths, providers};
    use std::fs::{self, OpenOptions};
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    let data = tempfile::tempdir().unwrap();
    let registry = StoredAccountRegistry::new(paths::stored_accounts_path(data.path()));
    registry
        .begin_add(
            "vibe-cli",
            "vibe-malformed",
            "Vibe Malformed",
            AuthKind::OAuth,
            StoredAccountMaterial::VendorHome,
        )
        .unwrap();
    registry.complete_add("vibe-cli", "vibe-malformed").unwrap();
    registry
        .select_complete("vibe-cli", "vibe-malformed")
        .unwrap();

    let (session, binding) = open_host_session(&registry, "vibe-cli", "egress").unwrap();
    let home = providers::managed_account_dir(data.path(), "vibe-cli", "vibe-malformed");
    fs::create_dir_all(&home).unwrap();
    fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();

    let authority_id =
        coding_agent_manager_lib::account_authority::authority_id_for(registry.metadata_path());
    let catalog =
        VmCamCatalog::from_observation(&authority_id, &binding, &observation(binding.clone()))
            .unwrap();
    let tokens_path = home.join("oidc_tokens.json");
    let future_secs = (now_unix_millis().unwrap() + MAX_RELAY_LIFETIME_MILLIS) / 1000;

    let write_tokens = |doc: &Value| {
        let file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(&tokens_path)
            .unwrap();
        serde_json::to_writer(file, doc).unwrap();
    };

    // 1. Non-string and header-unsafe id_token must fail closed without falling back to access_token.
    for bad_id_token in [
        json!(12345),
        json!(true),
        json!({}),
        json!([]),
        json!("FAKE-id\r\nX-Injected: 1"),
        json!("FAKE-id\u{0000}null"),
        json!("FAKE-id\r\n"),
        json!("FAKE-id\u{0007}ctl"),
    ] {
        let envelope = json!({
            "version": 1,
            "entries": {
                "cli-oidc:v1:tokens": json!({
                    "access_token": "FAKE-vibe-valid-access",
                    "expires_at": future_secs,
                    "id_token": bad_id_token,
                    "id_token_expires_at": future_secs
                }).to_string()
            }
        });
        write_tokens(&envelope);
        assert_eq!(
            preflight_relay(&session, &registry, &catalog),
            Err(VmRelayError::HostCredentialUnavailable),
            "preflight_relay must reject bad id_token={bad_id_token}"
        );
        assert!(
            matches!(
                VmHostRelay::start_for_provider(&session, &registry, catalog.clone()),
                Err(VmRelayError::HostCredentialUnavailable)
            ),
            "start_for_provider must reject bad id_token={bad_id_token}"
        );
    }

    // 2. Malformed non-null id_token_expires_at or expires_at must fail closed.
    for bad_expiry in [json!("not-a-number"), json!(0), json!(-1), json!({})] {
        let bad_id_expiry = json!({
            "version": 1,
            "entries": {
                "cli-oidc:v1:tokens": json!({
                    "access_token": "FAKE-vibe-valid-access",
                    "expires_at": future_secs,
                    "id_token": "FAKE-vibe-valid-id",
                    "id_token_expires_at": bad_expiry
                }).to_string()
            }
        });
        write_tokens(&bad_id_expiry);
        assert_eq!(
            preflight_relay(&session, &registry, &catalog),
            Err(VmRelayError::HostCredentialUnavailable),
            "preflight_relay must reject bad id_token_expires_at={bad_expiry}"
        );

        let bad_access_expiry = json!({
            "access_token": "FAKE-vibe-valid-access",
            "expires_at": bad_expiry
        });
        write_tokens(&bad_access_expiry);
        assert_eq!(
            preflight_relay(&session, &registry, &catalog),
            Err(VmRelayError::HostCredentialUnavailable),
            "preflight_relay must reject bad expires_at={bad_expiry}"
        );
    }
}

#[cfg(unix)]
#[test]
fn claude_native_pkce_login_lands_relay_oauth_and_auto_refreshes_for_live_host_relay() {
    use axum::body::{Body, Bytes};
    use axum::http::{HeaderMap, Response, StatusCode};
    use axum::routing::{get, post};
    use axum::Router;
    use coding_agent_manager_lib::account_authority::claude_credential::now_unix_millis;
    use coding_agent_manager_lib::account_authority::vm_relay::{open_host_session, VmHostRelay};
    use coding_agent_manager_lib::providers::claude_code::claude_oauth::{
        run_managed_oauth_login_with_url_channel, ClaudeOAuthEndpoints,
    };
    use coding_agent_manager_lib::{paths, providers};
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::{mpsc, Mutex};
    use std::time::Duration;

    fn json_response(status: StatusCode, value: Value) -> Response<Body> {
        Response::builder()
            .status(status)
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&value).unwrap()))
            .unwrap()
    }

    let seen_upstream_auth: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_clone = Arc::clone(&seen_upstream_auth);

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
                    post(|raw: Bytes| async move {
                        let body: Value = serde_json::from_slice(&raw).unwrap();
                        match body["grant_type"].as_str() {
                            Some("authorization_code") => json_response(
                                StatusCode::OK,
                                json!({
                                    "access_token": "FAKE-bridge-initial-access",
                                    "refresh_token": "FAKE-bridge-refresh-1",
                                    "expires_in": 3600,
                                    "token_type": "Bearer"
                                }),
                            ),
                            Some("refresh_token") => {
                                assert_eq!(body["refresh_token"], "FAKE-bridge-refresh-1");
                                json_response(
                                    StatusCode::OK,
                                    json!({
                                        "access_token": "FAKE-bridge-refreshed-access",
                                        "refresh_token": "FAKE-bridge-refresh-2",
                                        "expires_in": 3600,
                                        "token_type": "Bearer"
                                    }),
                                )
                            }
                            other => panic!("unexpected grant_type: {other:?}"),
                        }
                    }),
                )
                .route(
                    "/api/oauth/profile",
                    get(|| async {
                        json_response(
                            StatusCode::OK,
                            json!({
                                "account": {
                                    "uuid": "bridge-acct-uuid",
                                    "email": "bridge@example.invalid"
                                },
                                "organization": {
                                    "uuid": "bridge-org-uuid-1234",
                                    "billing_type": "pro"
                                }
                            }),
                        )
                    }),
                )
                .route(
                    "/v1/messages",
                    post(move |headers: HeaderMap| {
                        let seen = Arc::clone(&seen_clone);
                        async move {
                            if let Some(auth) =
                                headers.get("authorization").and_then(|v| v.to_str().ok())
                            {
                                seen.lock().unwrap().push(auth.to_owned());
                            }
                            json_response(
                                StatusCode::OK,
                                json!({
                                    "id": "msg_bridge",
                                    "type": "message",
                                    "role": "assistant",
                                    "content": [{"type": "text", "text": "ok"}],
                                    "model": "FAKE-model",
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

    let data = tempfile::tempdir().unwrap();
    let registry = StoredAccountRegistry::new(paths::stored_accounts_path(data.path()));
    add_account(&registry, "claude-pkce");
    registry
        .select_complete("claude-code", "claude-pkce")
        .unwrap();
    let home = providers::managed_account_dir(data.path(), "claude-code", "claude-pkce");
    fs::create_dir_all(&home).unwrap();
    fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();

    // 1. Complete native PKCE login into the managed home (zero Keychain).
    let endpoints = ClaudeOAuthEndpoints {
        authorize_url: "https://claude.ai/oauth/authorize".into(),
        token_url: format!("http://127.0.0.1:{server_port}/v1/oauth/token"),
        profile_url: format!("http://127.0.0.1:{server_port}/api/oauth/profile"),
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let (url_tx, url_rx) = tokio::sync::oneshot::channel();
        let (_cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
        let home_clone = home.clone();
        let endpoints_clone = endpoints.clone();
        let login_task = tokio::spawn(async move {
            run_managed_oauth_login_with_url_channel(
                &home_clone,
                cancel_rx,
                url_tx,
                &endpoints_clone,
                Duration::from_secs(15),
            )
            .await
        });
        let auth_url = url_rx.await.unwrap();
        assert_eq!(
            coding_agent_manager_lib::login::vendor_authorization_url("claude-code", &auth_url)
                .as_deref(),
            Some(auth_url.as_str())
        );
        let parsed = reqwest::Url::parse(&auth_url).unwrap();
        let state = parsed
            .query_pairs()
            .find(|(k, _)| k == "state")
            .unwrap()
            .1
            .into_owned();
        let redirect = parsed
            .query_pairs()
            .find(|(k, _)| k == "redirect_uri")
            .unwrap()
            .1
            .into_owned();
        let cb_port = reqwest::Url::parse(&redirect).unwrap().port().unwrap();
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let resp = client
            .get(format!(
                "http://127.0.0.1:{cb_port}/callback?code=FAKE-bridge-code&state={state}"
            ))
            .header("host", format!("localhost:{cb_port}"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        login_task.await.unwrap().unwrap();
    });

    let relay_path = home.join(".relay-oauth.json");
    assert_eq!(
        fs::metadata(&relay_path).unwrap().permissions().mode() & 0o777,
        0o600
    );

    // 2. Simulate token aging into the 60s skew window and verify VmHostRelay auto-refreshes it.
    let mut doc: Value = serde_json::from_slice(&fs::read(&relay_path).unwrap()).unwrap();
    doc["claudeAiOauth"]["expiresAt"] = json!(now_unix_millis().unwrap() + 15_000);
    fs::write(&relay_path, serde_json::to_vec(&doc).unwrap()).unwrap();
    fs::set_permissions(&relay_path, fs::Permissions::from_mode(0o600)).unwrap();

    let (session, binding) = open_host_session(&registry, "claude-code", "egress").unwrap();
    let authority_id =
        coding_agent_manager_lib::account_authority::authority_id_for(registry.metadata_path());
    let catalog =
        VmCamCatalog::from_observation(&authority_id, &binding, &observation(binding.clone()))
            .unwrap();

    let token_url = format!("http://127.0.0.1:{server_port}/v1/oauth/token");
    let (relay, packet) = VmHostRelay::start_for_provider_with_loopback_endpoints(
        &session,
        &registry,
        catalog,
        server_port,
        Some(&token_url),
    )
    .unwrap();
    assert!(relay.is_live());

    let status = rt.block_on(async {
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        client
            .post(format!(
                "http://127.0.0.1:{}/v1/messages",
                packet.relay_port
            ))
            .bearer_auth(&packet.relay_token)
            .json(&json!({
                "model": "FAKE-model",
                "max_tokens": 8,
                "messages": [{"role": "user", "content": "hello"}]
            }))
            .send()
            .await
            .unwrap()
            .status()
    });
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        seen_upstream_auth.lock().unwrap().as_slice(),
        &["Bearer FAKE-bridge-refreshed-access".to_owned()]
    );

    let persisted: Value = serde_json::from_slice(&fs::read(&relay_path).unwrap()).unwrap();
    assert_eq!(
        persisted["claudeAiOauth"]["accessToken"],
        "FAKE-bridge-refreshed-access"
    );
    assert_eq!(
        persisted["claudeAiOauth"]["refreshToken"],
        "FAKE-bridge-refresh-2"
    );
    assert_eq!(
        fs::metadata(&relay_path).unwrap().permissions().mode() & 0o777,
        0o600
    );

    drop(relay);
    let _ = shutdown_tx.send(());
    server_thread.join().unwrap();
}

#[cfg(unix)]
#[test]
fn codex_api_key_host_relay_forwards_responses_and_models_and_strips_chatgpt_account_id() {
    use axum::body::Body;
    use axum::http::{HeaderMap, Response, StatusCode};
    use axum::routing::{get, post};
    use axum::Router;
    use coding_agent_manager_lib::account_authority::vm_relay::{open_host_session, VmHostRelay};
    use coding_agent_manager_lib::{paths, providers};
    use std::fs::{self, OpenOptions};
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    use std::sync::{mpsc, Mutex};

    let data = tempfile::tempdir().unwrap();
    let registry = StoredAccountRegistry::new(paths::stored_accounts_path(data.path()));
    registry
        .begin_add(
            "codex-cli",
            "codex-api",
            "Codex API",
            AuthKind::ApiKey,
            StoredAccountMaterial::VendorHome,
        )
        .unwrap();
    registry.complete_add("codex-cli", "codex-api").unwrap();
    registry.select_complete("codex-cli", "codex-api").unwrap();

    let (session, binding) = open_host_session(&registry, "codex-cli", "egress").unwrap();
    let home = providers::managed_account_dir(data.path(), "codex-cli", "codex-api");
    fs::create_dir_all(&home).unwrap();
    fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();
    {
        let file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(home.join("auth.json"))
            .unwrap();
        serde_json::to_writer(file, &json!({"OPENAI_API_KEY": "FAKE-openai-api-key"})).unwrap();
    }

    let authority_id =
        coding_agent_manager_lib::account_authority::authority_id_for(registry.metadata_path());
    let catalog =
        VmCamCatalog::from_observation(&authority_id, &binding, &observation(binding.clone()))
            .unwrap();

    type CapturedRequestHeaders = Vec<(String, Vec<(String, String)>)>;
    let seen_paths_and_headers: Arc<Mutex<CapturedRequestHeaders>> =
        Arc::new(Mutex::new(Vec::new()));
    let seen_clone_1 = Arc::clone(&seen_paths_and_headers);
    let seen_clone_2 = Arc::clone(&seen_paths_and_headers);

    let (port_tx, port_rx) = mpsc::channel();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let upstream_thread = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let app = Router::new()
                .route(
                    "/v1/responses",
                    post(move |headers: HeaderMap| {
                        let seen = Arc::clone(&seen_clone_1);
                        async move {
                            let hdrs = headers
                                .iter()
                                .filter_map(|(k, v)| {
                                    v.to_str()
                                        .ok()
                                        .map(|val| (k.as_str().to_owned(), val.to_owned()))
                                })
                                .collect();
                            seen.lock().unwrap().push(("/v1/responses".into(), hdrs));
                            Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/json")
                                .body(Body::from(r#"{"id":"resp_api","status":"completed"}"#))
                                .unwrap()
                        }
                    }),
                )
                .route(
                    "/v1/models",
                    get(move |headers: HeaderMap| {
                        let seen = Arc::clone(&seen_clone_2);
                        async move {
                            let hdrs = headers
                                .iter()
                                .filter_map(|(k, v)| {
                                    v.to_str()
                                        .ok()
                                        .map(|val| (k.as_str().to_owned(), val.to_owned()))
                                })
                                .collect();
                            seen.lock().unwrap().push(("/v1/models".into(), hdrs));
                            Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/json")
                                .body(Body::from(r#"{"data":[{"id":"FAKE-model"}]}"#))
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
        catalog,
        upstream_port,
    )
    .unwrap();

    assert_eq!(packet.auth_kind, Some(AuthKind::ApiKey));
    let client_rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    client_rt.block_on(async {
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let base = format!("http://127.0.0.1:{}", packet.relay_port);

        let resp = client
            .post(format!("{base}/v1/responses"))
            .bearer_auth(&packet.relay_token)
            .header("chatgpt-account-id", "spoofed-acct")
            .json(&json!({"model": "FAKE-model", "input": "hello"}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let models = client
            .get(format!("{base}/v1/models"))
            .bearer_auth(&packet.relay_token)
            .header("chatgpt-account-id", "spoofed-acct")
            .send()
            .await
            .unwrap();
        assert_eq!(models.status(), StatusCode::OK);

        let disallowed = client
            .post(format!("{base}/v1/unauthorized"))
            .bearer_auth(&packet.relay_token)
            .json(&json!({"model": "FAKE-model"}))
            .send()
            .await
            .unwrap();
        assert_eq!(disallowed.status(), StatusCode::NOT_FOUND);
    });
    drop(client_rt);

    let captured = seen_paths_and_headers.lock().unwrap();
    assert_eq!(captured.len(), 2);
    for (path, hdrs) in captured.iter() {
        assert!(
            hdrs.iter()
                .any(|(k, v)| k == "authorization" && v == "Bearer FAKE-openai-api-key"),
            "{path} missing host API key auth: {hdrs:?}"
        );
        assert!(
            !hdrs.iter().any(|(k, _)| k == "chatgpt-account-id"),
            "{path} leaked spoofed chatgpt-account-id: {hdrs:?}"
        );
    }

    drop(relay);
    let _ = shutdown_tx.send(());
    upstream_thread.join().unwrap();
}

#[cfg(unix)]
#[test]
fn integration_assess_session_stays_offline_for_tempdir_registry_without_catalog_cache() {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::time::{Duration, Instant};

    use coding_agent_manager_lib::account_authority::vm_relay::{
        assess_session, open_host_session, VmHostBrokerState,
    };
    use coding_agent_manager_lib::{paths, providers};
    use time::{format_description::well_known::Rfc3339, Duration as TimeDuration, OffsetDateTime};

    let future_ts = (OffsetDateTime::now_utc() + TimeDuration::hours(2))
        .format(&Rfc3339)
        .unwrap();
    let grok_auth = serde_json::to_vec(&json!({
        "https://accounts.x.ai::client-1": {
            "key": "FAKE-grok-integration-offline-token",
            "expires_at": future_ts
        }
    }))
    .unwrap();

    let cases: [(&str, AuthKind, &str, &[u8], &str); 5] = [
        (
            "fireworks-nexus",
            AuthKind::ApiKey,
            "api-key",
            b"FAKE-fireworks-integration-0123",
            "model_catalog_cache.json",
        ),
        (
            "github-copilot",
            AuthKind::OAuth,
            "oauth-token",
            b"gho_FAKE_github_oauth_token_integration",
            "model_catalog_cache.json",
        ),
        (
            "deepseek-cli",
            AuthKind::ApiKey,
            "api-key",
            b"sk-FAKE-deepseek-key-integration-0123",
            "model_catalog_cache.json",
        ),
        (
            "opencode-cli",
            AuthKind::ApiKey,
            "api-key",
            b"oc-FAKE-opencode-key-integration-0123",
            "model_catalog_cache.json",
        ),
        (
            "grok-cli",
            AuthKind::OAuth,
            "auth.json",
            &grok_auth,
            "models_cache.json",
        ),
    ];

    for (provider, auth_kind, cred_file, cred_bytes, cache_file) in cases {
        let data = tempfile::tempdir().unwrap();
        let data_root = data.path().canonicalize().unwrap();
        fs::set_permissions(&data_root, fs::Permissions::from_mode(0o700)).unwrap();
        let registry = StoredAccountRegistry::new(paths::stored_accounts_path(&data_root));
        registry
            .begin_add(
                provider,
                "work",
                "Work",
                auth_kind,
                StoredAccountMaterial::VendorHome,
            )
            .unwrap();
        registry.complete_add(provider, "work").unwrap();
        registry
            .select_complete_revision(provider, "work", None)
            .unwrap();

        let home = providers::managed_account_dir(&data_root, provider, "work");
        fs::create_dir_all(&home).unwrap();
        for dir in [
            data_root.join("accounts"),
            data_root.join("accounts").join(provider),
            home.clone(),
        ] {
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let cred_path = home.join(cred_file);
        fs::write(&cred_path, cred_bytes).unwrap();
        fs::set_permissions(&cred_path, fs::Permissions::from_mode(0o600)).unwrap();

        let (session, _) = open_host_session(&registry, provider, "egress").unwrap();
        let started = Instant::now();
        let assessment = assess_session(&session, &registry);
        let elapsed = started.elapsed();

        assert_eq!(
            assessment.state,
            VmHostBrokerState::CatalogUnobserved,
            "{provider} integration assess_session without cache must report CatalogUnobserved (got {:?}: {})",
            assessment.state,
            assessment.reason
        );
        assert!(
            elapsed < Duration::from_millis(100),
            "{provider} integration assess_session took {:?}, expected <100ms strictly offline",
            elapsed
        );
        assert!(
            !home.join(cache_file).exists(),
            "{provider} integration offline assess_session must not write {cache_file}"
        );
        session.revoke();
    }
}
