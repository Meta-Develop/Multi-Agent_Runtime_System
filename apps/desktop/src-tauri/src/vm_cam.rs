//! Host-to-Lima CAM broker for MARS Desktop.
//!
//! Desktop hosts one expiring relay per brokered guest run. Only an expiring
//! random relay capability and the digest-bound account catalog reach the guest.
//! OAuth access and refresh material, cookies, vendor homes and account ids stay
//! on the host. Attachment fails closed: a missing host account, catalog,
//! custody, Lima route or binding fence means no run, never an ambient guest
//! login. Dropping a relay revokes its lease and stops its loopback listener.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

use crate::account_authority::vm_bridge::{
    execution_support, guest_login_guidance, VmCamExecutionSupport,
};
use crate::account_authority::vm_relay::{
    assess_host_broker, open_host_session, vm_binding_sha256, VmExecutionState,
    VmHostBrokerAssessment, VmHostBrokerState, VmHostRelay, VmRelayError, VmRunPacket,
};
use crate::account_authority::{authority_id_for, StoredAccountRegistry};
use crate::session_client::{failure, SessionError, SessionRun};
use crate::session_routes::{Execution, Identity, RouteHandle, RouteKind, SessionState};

const BROKERED_PROVIDERS: [&str; 4] = ["claude-code", "vibe-cli", "codex-cli", "antigravity-cli"];
const KEYCHAIN_CUSTODY_REASON: &str = "Host Claude OAuth sign-in is backed by macOS Keychain; Lima brokering requires file-backed relay custody (.credentials.json or .relay-oauth.json) or an API-key Claude account.";

/// Renderer-selected host broker for a Start. It carries no account id: the
/// binding digest fences the launch to the selection the operator reviewed.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HostBrokerSelection {
    pub provider_id: String,
    pub binding_sha256: String,
}

impl HostBrokerSelection {
    pub(crate) fn valid(&self) -> bool {
        BROKERED_PROVIDERS.contains(&self.provider_id.as_str())
            && self.binding_sha256.len() == 64
            && self
                .binding_sha256
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    }
}

/// Relays for brokered runs, keyed by workbench run id.
#[derive(Clone, Default)]
pub struct VmRelayRegistry {
    relays: Arc<Mutex<HashMap<String, VmHostRelay>>>,
}

impl VmRelayRegistry {
    fn with<T>(&self, action: impl FnOnce(&mut HashMap<String, VmHostRelay>) -> T) -> Option<T> {
        let mut relays = self.relays.lock().ok()?;
        relays.retain(|_, relay| relay.is_live());
        Some(action(&mut relays))
    }

    /// Keep `relay` for `run_id` unless that run already owns a live relay. A
    /// replayed Start never replaces or stacks a second capability.
    pub(crate) fn adopt(&self, run_id: &str, relay: VmHostRelay) {
        let mut discarded = None;
        self.with(|relays| {
            if relays.contains_key(run_id) {
                discarded = Some(relay);
            } else {
                relays.insert(run_id.to_owned(), relay);
            }
        });
        drop(discarded);
    }

    /// Release relays for runs the workbench reports as terminal.
    pub(crate) fn release_terminal(&self, runs: &[SessionRun]) {
        let mut released = Vec::new();
        self.with(|relays| {
            for run in runs.iter().filter(|run| run.terminal) {
                if let Some(relay) = relays.remove(&run.run_id) {
                    released.push(relay);
                }
            }
        });
        drop(released);
    }

    // Only called from the #[cfg(unix)] exchange test in session_routes.rs.
    #[cfg(all(test, unix))]
    pub(crate) fn is_empty_for_test(&self) -> bool {
        self.with(|relays| relays.is_empty()).unwrap_or(false)
    }

    fn diagnostics(&self, provider_id: &str) -> (usize, Option<u64>) {
        self.with(|relays| {
            let deadlines = relays
                .values()
                .filter(|relay| relay.binding().provider_id == provider_id)
                .map(VmHostRelay::deadline_unix_millis);
            let mut count = 0;
            let mut earliest: Option<u64> = None;
            for deadline in deadlines {
                count += 1;
                earliest = Some(earliest.map_or(deadline, |current| current.min(deadline)));
            }
            (count, earliest)
        })
        .unwrap_or((0, None))
    }
}

fn host_registry() -> Result<StoredAccountRegistry, SessionError> {
    match crate::authority_client::account_authority() {
        Ok(crate::authority_client::AccountAuthority::InProcess(registry)) => Ok(registry),
        Ok(crate::authority_client::AccountAuthority::Remote(_)) => Err(failure(
            "host_broker_unavailable",
            "An external account authority cannot broker VM execution. Use the MARS Desktop local account store; ambient guest login is not used.",
            false,
        )),
        Err(_) => Err(failure(
            "host_broker_unavailable",
            "The MARS Desktop account store is unavailable; ambient guest login is not used.",
            false,
        )),
    }
}

fn relay_failure(error: VmRelayError) -> SessionError {
    let message = format!("{error}. The run was not started; ambient guest login is not used.");
    failure("host_broker_unavailable", &message, false)
}

fn route_refusal() -> SessionError {
    failure(
        "host_broker_route",
        "Host-brokered accounts run only on a verified local Lima VM route.",
        false,
    )
}

#[cfg(target_os = "macos")]
fn lima_network_profile(instance: &str) -> Result<String, SessionError> {
    crate::session_routes::lima_network_profile(instance)
}

#[cfg(not(target_os = "macos"))]
fn lima_network_profile(_instance: &str) -> Result<String, SessionError> {
    Err(route_refusal())
}

/// Open a relay for one fresh brokered Start on a verified Lima route.
pub(crate) fn attach_start(
    execution: &Execution,
    selection: &HostBrokerSelection,
) -> Result<(VmHostRelay, VmRunPacket), SessionError> {
    let Identity::Lima { instance } = &execution.identity else {
        return Err(route_refusal());
    };
    if !selection.valid() {
        return Err(failure(
            "host_broker_invalid",
            "Only claude-code, vibe-cli, codex-cli, and antigravity-cli host accounts can be brokered into a Lima VM.",
            false,
        ));
    }
    // The offline check precedes every account-store operation.
    let profile = lima_network_profile(instance)?;
    let registry = host_registry()?;
    let (session, binding) =
        open_host_session(&registry, &selection.provider_id, &profile).map_err(relay_failure)?;
    if vm_binding_sha256(&authority_id_for(registry.metadata_path()), &binding)
        != selection.binding_sha256
    {
        session.revoke();
        return Err(failure(
            "stale_selection",
            "The host account selection changed. Check VM readiness again before starting.",
            false,
        ));
    }
    let catalog = session
        .catalog()
        .map_err(|error| relay_failure(error.into()))?;
    VmHostRelay::start_for_provider(&session, &registry, catalog).map_err(relay_failure)
}

/// Route-side facts for one readiness check.
#[derive(Debug, Clone, Default)]
struct RouteCheck {
    handle: Option<RouteHandle>,
    kind: Option<RouteKind>,
    network_profile: Option<String>,
    broker_ready: bool,
    reason: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VmCamReadinessView {
    pub provider_id: String,
    pub state: VmExecutionState,
    pub execution_support: VmCamExecutionSupport,
    pub host_signed_in: bool,
    pub vm_execution_ready: bool,
    pub reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub guest_login_guidance: Option<String>,
    pub route_kind: Option<RouteKind>,
    pub broker_route_ready: bool,
    pub route_reason: Option<String>,
    pub selection_revision: Option<u64>,
    pub binding_sha256: Option<String>,
    pub catalog_sha256: Option<String>,
    pub catalog_observed_at: Option<String>,
    pub relay_deadline_unix_millis: Option<u64>,
    pub active_relays: usize,
    pub active_relay_deadline_unix_millis: Option<u64>,
}

fn view(
    assessment: VmHostBrokerAssessment,
    route: RouteCheck,
    relays: (usize, Option<u64>),
) -> VmCamReadinessView {
    let brokered = assessment.execution_support == VmCamExecutionSupport::HostBrokerRequired;
    let broker_route_ready =
        brokered && route.broker_ready && assessment.state == VmHostBrokerState::HostReady;
    let state = assessment.execution_state(broker_route_ready);
    let host_signed_in = matches!(
        assessment.state,
        VmHostBrokerState::HostReady
            | VmHostBrokerState::CatalogUnobserved
            | VmHostBrokerState::HostRelayCustodyRequired
    );
    let vm_execution_ready = state == VmExecutionState::VmExecutionReady;
    let guidance = (assessment.state == VmHostBrokerState::GuestLoginRequired)
        .then(|| guest_login_guidance(&assessment.provider_id).map(str::to_owned))
        .flatten();
    let reason = if assessment.state == VmHostBrokerState::HostRelayCustodyRequired {
        if assessment.reason.contains("Keychain") {
            assessment.reason
        } else {
            KEYCHAIN_CUSTODY_REASON.to_owned()
        }
    } else {
        assessment.reason
    };
    VmCamReadinessView {
        state,
        provider_id: assessment.provider_id,
        execution_support: assessment.execution_support,
        host_signed_in,
        vm_execution_ready,
        reason,
        guest_login_guidance: guidance,
        route_kind: route.kind,
        broker_route_ready,
        route_reason: route.reason.filter(|_| brokered),
        selection_revision: assessment.selection_revision,
        binding_sha256: assessment.binding_sha256,
        catalog_sha256: assessment.catalog_sha256,
        catalog_observed_at: assessment.catalog_observed_at,
        relay_deadline_unix_millis: assessment.relay_deadline_unix_millis,
        active_relays: relays.0,
        active_relay_deadline_unix_millis: relays.1,
    }
}

fn route_check(route: Option<&RouteHandle>, state: &SessionState) -> RouteCheck {
    let selected = match route {
        Some(route) => Some(route.clone()),
        None => state.discover().ok().and_then(|found| found.selected),
    };
    let Some(selected) = selected else {
        return RouteCheck {
            reason: Some("Choose and connect a local Lima VM route in Sessions.".into()),
            ..RouteCheck::default()
        };
    };
    let execution = match state.resolve(Some(&selected)) {
        Ok(execution) => execution,
        Err(error) => {
            return RouteCheck {
                reason: Some(error.message),
                ..RouteCheck::default()
            }
        }
    };
    let handle = Some(selected);
    let kind = Some(execution.route_kind());
    let Identity::Lima { instance } = &execution.identity else {
        return RouteCheck {
            kind,
            reason: Some(
                "Host-brokered accounts run only on a verified local Lima VM route.".into(),
            ),
            ..RouteCheck::default()
        };
    };
    match lima_network_profile(instance) {
        Ok(profile) => RouteCheck {
            handle,
            kind,
            network_profile: Some(profile),
            broker_ready: false,
            reason: None,
        },
        Err(error) => RouteCheck {
            kind,
            reason: Some(error.message),
            ..RouteCheck::default()
        },
    }
}

/// Read-only readiness: opens no relay, contacts no provider, and probes the
/// guest only once the host side is ready.
pub(crate) fn readiness(
    provider_id: &str,
    route: Option<&RouteHandle>,
    state: &SessionState,
    registry: impl FnOnce() -> Result<StoredAccountRegistry, SessionError>,
    verify_route: impl FnOnce(&RouteHandle) -> Result<(), SessionError>,
) -> VmCamReadinessView {
    let relays = state.vm_relays.diagnostics(provider_id);
    let support = execution_support(provider_id);
    if support != VmCamExecutionSupport::HostBrokerRequired {
        let state = if support == VmCamExecutionSupport::GuestLoginRequired {
            VmHostBrokerState::GuestLoginRequired
        } else {
            VmHostBrokerState::Unsupported
        };
        let reason = if state == VmHostBrokerState::GuestLoginRequired {
            match guest_login_guidance(provider_id) {
                Some(guidance) => format!(
                    "This provider is not brokered from the host; sign in to a separately authenticated, CAM-managed guest account. {guidance}"
                ),
                None => "This provider is not brokered from the host; sign in to a separately authenticated, CAM-managed guest account.".to_owned(),
            }
        } else {
            "VM execution is unsupported for this provider.".to_owned()
        };
        return view(
            VmHostBrokerAssessment::new(provider_id, state, reason),
            RouteCheck::default(),
            relays,
        );
    }
    let mut check = route_check(route, state);
    let assessment = match registry() {
        // An unknown route still reports host sign-in; only a Lima record can
        // declare the guest network profile, and `none` refuses before access.
        Ok(registry) => assess_host_broker(
            &registry,
            provider_id,
            check.network_profile.as_deref().unwrap_or("egress"),
        ),
        Err(error) => VmHostBrokerAssessment::new(
            provider_id,
            VmHostBrokerState::HostSignInRequired,
            error.message,
        ),
    };
    if assessment.state == VmHostBrokerState::HostReady && check.network_profile.is_some() {
        if let Some(handle) = &check.handle {
            match verify_route(handle) {
                Ok(()) => check.broker_ready = true,
                Err(error) => check.reason = Some(error.message),
            }
        }
    }
    view(assessment, check, relays)
}

fn verify_lima_route(route: &RouteHandle, state: &SessionState) -> Result<(), SessionError> {
    state.resolve(Some(route))?.verify_before_exec().map(|_| ())
}

#[cfg(feature = "desktop")]
#[tauri::command]
pub async fn vm_cam_readiness(
    provider_id: String,
    route: Option<RouteHandle>,
    state: tauri::State<'_, SessionState>,
) -> Result<VmCamReadinessView, SessionError> {
    if provider_id.is_empty()
        || provider_id.len() > 64
        || !provider_id
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    {
        return Err(failure("invalid_provider", "Unknown provider.", false));
    }
    let state = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        readiness(
            &provider_id,
            route.as_ref(),
            &state,
            host_registry,
            |route| verify_lima_route(route, &state),
        )
    })
    .await
    .map_err(|_| {
        failure(
            "readiness_unavailable",
            "VM readiness could not be checked. Nothing was started.",
            false,
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const CLAUDE_PROVIDER: &str = "claude-code";

    fn assessment(state: VmHostBrokerState) -> VmHostBrokerAssessment {
        let mut assessment = VmHostBrokerAssessment::new(CLAUDE_PROVIDER, state, "fixture");
        assessment.binding_sha256 = Some("a".repeat(64));
        assessment
    }

    fn lima_route(ready: bool) -> RouteCheck {
        RouteCheck {
            handle: None,
            kind: Some(RouteKind::Lima),
            network_profile: Some("egress".into()),
            broker_ready: ready,
            reason: None,
        }
    }

    #[test]
    fn vm_ready_requires_host_ready_and_a_verified_lima_route() {
        let ready = view(
            assessment(VmHostBrokerState::HostReady),
            lima_route(true),
            (0, None),
        );
        assert_eq!(ready.state, VmExecutionState::VmExecutionReady);
        assert!(ready.host_signed_in);
        assert!(ready.vm_execution_ready);
        assert!(ready.broker_route_ready);
        let unrouted = view(
            assessment(VmHostBrokerState::HostReady),
            lima_route(false),
            (0, None),
        );
        assert_eq!(unrouted.state, VmExecutionState::HostSignedIn);
        assert!(unrouted.host_signed_in);
        assert!(!unrouted.vm_execution_ready);
        for (host, expected) in [
            (
                VmHostBrokerState::CatalogUnobserved,
                VmExecutionState::CatalogUnobserved,
            ),
            (
                VmHostBrokerState::HostSignInRequired,
                VmExecutionState::HostSignInRequired,
            ),
            (VmHostBrokerState::Offline, VmExecutionState::Offline),
        ] {
            let result = view(assessment(host), lima_route(true), (0, None));
            assert_eq!(result.state, expected);
            assert!(!result.vm_execution_ready);
        }
    }

    #[test]
    fn keychain_custody_required_reports_host_signed_in_but_not_vm_ready() {
        let custody = view(
            assessment(VmHostBrokerState::HostRelayCustodyRequired),
            lima_route(true),
            (0, None),
        );
        assert_eq!(custody.state, VmExecutionState::HostSignedIn);
        assert!(custody.host_signed_in);
        assert!(!custody.vm_execution_ready);
        assert!(!custody.broker_route_ready);
        assert!(custody.reason.contains("Keychain"));
        assert!(custody.reason.contains("file-backed relay custody"));
    }

    #[test]
    fn guest_login_and_unsupported_providers_never_claim_a_broker_route() {
        let state = SessionState::for_test(Vec::new());
        let no_store = || -> Result<StoredAccountRegistry, SessionError> {
            panic!("guest-login providers never open the host store")
        };
        for provider in [
            "gemini-cli",
            "grok-cli",
            "cursor",
            "github-copilot",
            "deepseek-cli",
            "opencode-cli",
        ] {
            let view = readiness(provider, None, &state, no_store, |_| {
                panic!("no guest probe")
            });
            assert_eq!(
                view.state,
                VmExecutionState::GuestLoginRequired,
                "{provider}"
            );
            assert_eq!(
                view.execution_support,
                VmCamExecutionSupport::GuestLoginRequired,
                "{provider}"
            );
            assert!(!view.host_signed_in && !view.vm_execution_ready);
            assert!(
                !view.broker_route_ready && view.route_reason.is_none(),
                "{provider}"
            );
            assert!(
                view.reason
                    .contains("separately authenticated, CAM-managed guest account"),
                "{provider}: {}",
                view.reason
            );
            assert!(
                view.guest_login_guidance.is_some(),
                "expected guest login guidance for {provider}"
            );
        }
        let gemini = readiness("gemini-cli", None, &state, no_store, |_| {
            panic!("no guest probe")
        });
        assert!(gemini
            .guest_login_guidance
            .as_deref()
            .unwrap()
            .contains("mars account add gemini"));
        let grok = readiness("grok-cli", None, &state, no_store, |_| {
            panic!("no guest probe")
        });
        assert!(grok
            .guest_login_guidance
            .as_deref()
            .unwrap()
            .contains("mars account add grok"));

        let other = readiness("future-runtime", None, &state, no_store, |_| {
            panic!("no guest probe")
        });
        assert_eq!(other.state, VmExecutionState::Unsupported);
        assert_eq!(
            other.execution_support,
            VmCamExecutionSupport::UnsupportedProvider
        );
        assert!(other.guest_login_guidance.is_none());
    }

    #[test]
    fn host_brokerable_providers_are_brokerable_in_readiness_and_selection() {
        let state = SessionState::for_test(Vec::new());
        let data = tempfile::tempdir().unwrap();
        let metadata = crate::paths::stored_accounts_path(data.path());
        for provider in BROKERED_PROVIDERS {
            let view = readiness(
                provider,
                None,
                &state,
                || Ok(StoredAccountRegistry::new(&metadata)),
                |_| panic!("no guest probe without a route"),
            );
            assert_eq!(
                view.execution_support,
                VmCamExecutionSupport::HostBrokerRequired,
                "{provider}"
            );
            assert_eq!(
                view.state,
                VmExecutionState::HostSignInRequired,
                "{provider}"
            );
            assert!(view.guest_login_guidance.is_none(), "{provider}");
        }
    }

    #[test]
    fn readiness_view_serializes_digests_but_no_account_material() {
        let report = serde_json::to_value(view(
            assessment(VmHostBrokerState::HostReady),
            lima_route(true),
            (1, Some(42)),
        ))
        .unwrap();
        assert_eq!(report["state"], "vm-execution-ready");
        assert_eq!(report["executionSupport"], "host-broker-required");
        assert_eq!(report["hostSignedIn"], true);
        assert_eq!(report["vmExecutionReady"], true);
        assert_eq!(report["activeRelays"], 1);
        assert_eq!(report["bindingSha256"], "a".repeat(64));
        let keys: Vec<_> = report.as_object().unwrap().keys().cloned().collect();
        for forbidden in ["accountId", "accountIncarnation", "token", "path", "home"] {
            assert!(
                keys.iter().all(|key| !key
                    .to_ascii_lowercase()
                    .contains(&forbidden.to_ascii_lowercase())),
                "{forbidden} leaked into {keys:?}"
            );
        }
    }

    #[test]
    fn broker_selection_accepts_host_brokerable_providers_with_a_digest_fence() {
        for provider in ["claude-code", "vibe-cli", "codex-cli", "antigravity-cli"] {
            let valid = HostBrokerSelection {
                provider_id: provider.into(),
                binding_sha256: "0123456789abcdef".repeat(4),
            };
            assert!(valid.valid(), "{provider}");
        }
        let base = HostBrokerSelection {
            provider_id: CLAUDE_PROVIDER.into(),
            binding_sha256: "0123456789abcdef".repeat(4),
        };
        for invalid in [
            HostBrokerSelection {
                provider_id: "grok-cli".into(),
                ..base.clone()
            },
            HostBrokerSelection {
                provider_id: "deepseek-cli".into(),
                ..base.clone()
            },
            HostBrokerSelection {
                provider_id: "github-copilot".into(),
                ..base.clone()
            },
            HostBrokerSelection {
                binding_sha256: "A".repeat(64),
                ..base.clone()
            },
            HostBrokerSelection {
                binding_sha256: "a".repeat(63),
                ..base.clone()
            },
        ] {
            assert!(!invalid.valid());
        }
    }

    #[test]
    fn non_lima_routes_refuse_broker_attachment_before_account_access() {
        let selection = HostBrokerSelection {
            provider_id: CLAUDE_PROVIDER.into(),
            binding_sha256: "a".repeat(64),
        };
        for identity in [
            Identity::Ssh,
            Identity::Wsl {
                distribution: "Ubuntu".into(),
            },
        ] {
            let execution = Execution {
                identity,
                executable: std::path::PathBuf::from("/nonexistent/route"),
            };
            let error = attach_start(&execution, &selection).err().unwrap();
            assert_eq!(error.code, "host_broker_route");
        }
    }

    #[test]
    fn readiness_without_a_selected_route_reports_host_state_only() {
        let state = SessionState::for_test(Vec::new());
        let data = tempfile::tempdir().unwrap();
        let metadata = crate::paths::stored_accounts_path(data.path());
        let view = readiness(
            CLAUDE_PROVIDER,
            None,
            &state,
            || Ok(StoredAccountRegistry::new(&metadata)),
            |_| panic!("no guest probe without a route"),
        );
        assert!(!view.broker_route_ready);
        assert_eq!(view.state, VmExecutionState::HostSignInRequired);
        assert!(view.route_reason.is_some());
        let refused = readiness(
            CLAUDE_PROVIDER,
            None,
            &state,
            || {
                Err(failure(
                    "host_broker_unavailable",
                    "external authority",
                    false,
                ))
            },
            |_| panic!("no guest probe without a route"),
        );
        assert_eq!(refused.state, VmExecutionState::HostSignInRequired);
        assert_eq!(refused.reason, "external authority");
    }
}
