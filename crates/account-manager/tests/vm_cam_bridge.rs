//! VM authority capability tests. All accounts and observations are synthetic;
//! no vendor home, credential store, network, or live authority is consulted.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use coding_agent_manager_lib::account_authority::vm_bridge::{
    execution_support, prepare_session, VmCamCatalog, VmCamError, VmCamExecutionSupport,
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
    assert_eq!(
        execution_support("claude-code"),
        VmCamExecutionSupport::HostBrokerRequired
    );
    for provider in [
        "codex-cli",
        "gemini-cli",
        "grok-cli",
        "cursor",
        "antigravity-cli",
        "vibe-cli",
        "github-copilot",
        "deepseek-cli",
        "opencode-cli",
    ] {
        assert_eq!(
            execution_support(provider),
            VmCamExecutionSupport::GuestLoginRequired,
            "{provider}"
        );
    }
    for unknown in ["future-runtime", "unknown-provider", ""] {
        assert_eq!(
            execution_support(unknown),
            VmCamExecutionSupport::UnsupportedProvider,
            "{unknown}"
        );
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
