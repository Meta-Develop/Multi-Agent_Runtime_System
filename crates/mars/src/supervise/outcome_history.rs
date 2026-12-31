//! Parent-owned attempt evidence and a frozen, authenticated selector history.
//! The artifact store supplies the only authenticity boundary. A digest here is
//! replay provenance, not an independent signature or a source of authority.

use super::environment_observation::{
    environment_cost_microunits_from_account_observe, AccountObserveOutcomeKind,
};
use super::*;
use crate::external_agent::{CodexParentEvidence, CodexParentResolutionStatus, ExternalAgentRun};
use crate::llm::provider::ModelPricing;
use crate::optimizer::switch_cost::TransitionClass;
use crate::runtime_adapter::grok::{
    GrokAcpNativeCostEquivalent, GrokAcpParentEvidence, GrokAcpParentResolvedField,
};
use crate::runtime_adapter::IdentityBasis;
use crate::selection::{
    ApiTokenPricing, CandidateKey, FailureClass, ModelPrior, OutcomeRecord, OutcomeResult,
    PlannerAmplificationTelemetry, ReasoningEffort, RuntimeCatalog, TaskProfile,
    MIN_MEASURED_SWITCH_CALIBRATION_SAMPLES,
};
use crate::supervise_budget::BudgetReservationId;
use std::collections::BTreeMap;
use std::sync::Mutex;

pub(super) const ATTEMPT_EVIDENCE_VERSION: u32 = 1;
pub(super) const ATTEMPT_AMPLIFICATION_VERSION: u32 = 1;
pub(super) const ATTEMPT_LINEAGE_VERSION: u32 = 1;
pub(super) const ATTEMPT_EVIDENCE_DIR: &str = "selection-attempts";
pub(super) const ATTEMPT_AMPLIFICATION_INFIX: &str = ".amplification-";
pub(super) const ATTEMPT_LINEAGE_INFIX: &str = ".lineage-";
const MAX_LINEAGE_ANCESTOR_DEPTH: usize = 32;
const PARENT_AUTHORIZED_RETRY_CAUSE: &str = "parent_authorized_retry";
const PARENT_CAPACITY_RETRY_CAUSE: &str = "transient_provider_capacity:bounded_delay_then_reselect";
const PARENT_AUDITOR_AUTHORIZED_RETRY_CAUSE: &str = "parent_auditor_authorized_retry";
const FINAL_PARENT_ASSIGNMENT_REVIEW_CAUSE: &str = "final_parent_assignment_review";
const DATED_PLAN_COST_MICROUNITS_PER_USD: f64 = 100_000.0;
const DATED_PLAN_TOKENS_PER_MILLION: f64 = 1_000_000.0;

/// Companion authenticated downstream amplification record stored under
/// `selection-attempts/<assignment>.amplification-<attempt>.json`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AttemptAmplificationEvidence {
    pub version: u32,
    pub run_id: String,
    pub assignment_id: String,
    pub attempt: usize,
    pub telemetry: PlannerAmplificationTelemetry,
}

/// Companion runtime-neutral lineage and token observation record stored under
/// `selection-attempts/<assignment>.lineage-<attempt>.json`.
///
/// Links child worker attempts back to their parent planner/coordinator
/// assignment and retains runtime-neutral observed token and conflict counts
/// without altering legacy `AttemptOutcomeEvidence` wire schemas.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AttemptLineageEvidence {
    pub version: u32,
    pub run_id: String,
    pub assignment_id: String,
    pub attempt: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_assignment_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_conflicts: Option<u32>,
}

/// Authenticated transition observation fitted from consecutive verified attempts.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AuthenticatedTransitionSample {
    pub class: TransitionClass,
    pub from_candidate: CandidateKey,
    pub to_candidate: CandidateKey,
    pub observed_cost_microunits: u64,
}

/// Measured transition-cost fitting and oscillation telemetry derived from
/// authenticated `selection-attempts/` history.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AuthenticatedOscillationTelemetry {
    pub calibration_threshold: u32,
    pub observed_attempts: u32,
    pub transition_count: u32,
    pub switch_count: u32,
    pub oscillation_count: u32,
    pub model_change_samples: u32,
    pub runtime_change_samples: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fitted_model_change_microunits: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fitted_runtime_change_microunits: Option<u64>,
}

impl Default for AuthenticatedOscillationTelemetry {
    fn default() -> Self {
        Self {
            calibration_threshold: MIN_MEASURED_SWITCH_CALIBRATION_SAMPLES,
            observed_attempts: 0,
            transition_count: 0,
            switch_count: 0,
            oscillation_count: 0,
            model_change_samples: 0,
            runtime_change_samples: 0,
            fitted_model_change_microunits: None,
            fitted_runtime_change_microunits: None,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct AuthenticatedTransitionCalibration {
    pub samples: Vec<AuthenticatedTransitionSample>,
    pub telemetry: AuthenticatedOscillationTelemetry,
}

impl AuthenticatedTransitionCalibration {
    pub(super) fn has_measured_samples(&self) -> bool {
        self.telemetry.model_change_samples > 0 || self.telemetry.runtime_change_samples > 0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AttemptSelectionBinding {
    pub role: AgentRole,
    pub event_assignment_id: Option<String>,
    pub event_attempt: usize,
    pub normalized_input_sha256: String,
    pub task: TaskProfile,
    /// Remains absent until the parent validates an assignment-specific shape.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assignment_shape_identity: Option<crate::selection::AssignmentShapeIdentity>,
    pub requested_candidate: CandidateKey,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::supervise) struct AttemptAttributableCosts {
    pub execution_cost_microunits: Option<u64>,
    pub review_cost_microunits: Option<u64>,
    pub rework_cost_microunits: Option<u64>,
    pub rereview_cost_microunits: Option<u64>,
    pub environment_cost_microunits: Option<u64>,
}

impl AttemptAttributableCosts {
    pub(in crate::supervise) fn complete(&self) -> Option<[u64; 5]> {
        Some([
            self.execution_cost_microunits?,
            self.review_cost_microunits?,
            self.rework_cost_microunits?,
            self.rereview_cost_microunits?,
            self.environment_cost_microunits?,
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AttemptOutcomeEvidence {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pricing: Vec<OutcomeChargePricing>,
    pub version: u32,
    pub run_id: String,
    pub assignment_id: String,
    pub attempt: usize,
    pub verified_execution: bool,
    pub selection: Option<AttemptSelectionBinding>,
    pub requested_runtime: String,
    pub requested_model: Option<String>,
    pub requested_effort: Option<String>,
    /// Launch identity from parent-held evidence. The retained wire name does
    /// not imply a provider observation; the basis fields distinguish requests.
    pub observed_candidate: Option<CandidateKey>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_basis: Option<IdentityBasis>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effort_basis: Option<IdentityBasis>,
    /// A retry is a parent decision (`Rejected` + retry cause). Terminal accept
    /// is stamped by the parent as `Accepted` with
    /// `final_parent_assignment_review`. Frozen history still infers a missing
    /// terminal result from a prior run's authenticated final assignment report.
    pub parent_result: Option<OutcomeResult>,
    pub parent_cause: Option<String>,
    pub failure_class: Option<FailureClass>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quality_failure_mode: Option<crate::selection::QualityFailureMode>,
    pub costs: AttemptAttributableCosts,
    /// Parent-owned continuation proof for review-cycle attribution across gate
    /// retries. Absent on legacy rows and when the parent cannot reconstruct
    /// earlier dispatched review cycles.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_phase_continuation: Option<AttemptParentPhaseContinuation>,
}

/// Authenticated parent control-flow proof carried on attempt evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AttemptParentPhaseContinuation {
    pub prior_dispatched_review_cycles: ParentPriorDispatchedReviewCycleProof,
}

/// Whether the parent can prove how many review cycles actually dispatched before
/// this worker attempt began.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub(super) enum ParentPriorDispatchedReviewCycleProof {
    KnownNone,
    KnownPrior {
        completed_dispatched_review_cycles: usize,
    },
    Unknown,
}

impl<'de> Deserialize<'de> for AttemptParentPhaseContinuation {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Current {
            prior_dispatched_review_cycles: ParentPriorDispatchedReviewCycleProof,
        }
        #[derive(Deserialize)]
        struct Legacy {
            completed_dispatched_review_cycles: usize,
        }
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Helper {
            Current(Current),
            Legacy(Legacy),
        }
        match Helper::deserialize(deserializer)? {
            Helper::Current(current) => Ok(Self {
                prior_dispatched_review_cycles: current.prior_dispatched_review_cycles,
            }),
            Helper::Legacy(legacy) => Ok(Self {
                prior_dispatched_review_cycles: if legacy.completed_dispatched_review_cycles == 0 {
                    ParentPriorDispatchedReviewCycleProof::KnownNone
                } else {
                    ParentPriorDispatchedReviewCycleProof::KnownPrior {
                        completed_dispatched_review_cycles: legacy
                            .completed_dispatched_review_cycles,
                    }
                },
            }),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ParentDispatchedReviewCycleSlot {
    FirstCycle,
    SubsequentCycle,
    Unknown,
}

/// True when the attempt is nonpublishable simulation or deterministic fake
/// runtime, the collected run has no verified external child process tree, and
/// parent-observed Grok ACP or Codex spend is absent (environment-native spend
/// unproven).
pub(super) fn worker_attempt_proven_no_environment_native_spend(
    execution_runtime: SupervisorExecutionRuntime,
    requested_runtime: &str,
    external_run: Option<&ExternalAgentRun>,
    environment_cost_microunits: Option<u64>,
) -> bool {
    if environment_cost_microunits.is_some() {
        return false;
    }
    if execution_runtime != SupervisorExecutionRuntime::NonpublishableSimulation
        && requested_runtime != "fake"
    {
        return false;
    }
    match external_run {
        None => requested_runtime == "fake",
        Some(run) => {
            if run.grok_acp_parent_evidence.is_some() || run.codex_parent_evidence.is_some() {
                return false;
            }
            run.process_tree.is_none()
        }
    }
}

#[allow(clippy::too_many_arguments)]
#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn record_child_attempt_outcome(
    artifacts: &Mutex<SharedSupervisorArtifacts<'_>>,
    run_id: &RunId,
    assignment_id: &str,
    attempt: usize,
    role: AgentRole,
    events: &[SupervisorSelectionEvent],
    initial_events: &[SupervisorSelectionEvent],
    requested_runtime: &str,
    requested_model: Option<&str>,
    requested_effort: Option<&str>,
    verified_execution: bool,
    retried: bool,
    execution_runtime: SupervisorExecutionRuntime,
    external_run: Option<&ExternalAgentRun>,
    dated_plan_pricing: &BTreeMap<String, ModelPricing>,
    parent_phase_continuation: Option<AttemptParentPhaseContinuation>,
) -> Result<AttemptOutcomeEvidence> {
    record_child_attempt_outcome_with_account_observe(
        artifacts,
        run_id,
        assignment_id,
        attempt,
        role,
        events,
        initial_events,
        requested_runtime,
        requested_model,
        requested_effort,
        verified_execution,
        retried,
        execution_runtime,
        external_run,
        dated_plan_pricing,
        parent_phase_continuation,
        None,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_child_attempt_outcome_evidence(
    run_id: &RunId,
    assignment_id: &str,
    attempt: usize,
    role: AgentRole,
    events: &[SupervisorSelectionEvent],
    initial_events: &[SupervisorSelectionEvent],
    requested_runtime: &str,
    requested_model: Option<&str>,
    requested_effort: Option<&str>,
    verified_execution: bool,
    retried: bool,
    external_run: Option<&ExternalAgentRun>,
    dated_plan_pricing: &BTreeMap<String, ModelPricing>,
    parent_phase_continuation: Option<AttemptParentPhaseContinuation>,
    account_observe: Option<(AccountObserveOutcomeKind, Option<u64>)>,
    settlement: Option<(&RunBudgetLedger, BudgetReservationId)>,
) -> Result<AttemptOutcomeEvidence> {
    let selection =
        selection_binding_for_attempt(role, assignment_id, attempt, events, initial_events);
    let selection_event =
        selection_event_for_attempt(role, assignment_id, attempt, events, initial_events);
    let frozen_catalogs =
        selection_event.map(|event| event.provenance.normalized_input.catalogs.as_slice());
    let frozen_priors =
        selection_event.map(|event| event.provenance.normalized_input.priors.models.as_slice());
    let (observed_candidate, mut worker_observed_microunits) =
        parent_attempt_observation_with_priors(
            external_run,
            role,
            requested_runtime,
            requested_model,
            requested_effort,
            frozen_catalogs,
            frozen_priors,
            dated_plan_pricing,
        );
    let (model_basis, effort_basis) = parent_attempt_identity_basis(
        external_run,
        requested_model,
        requested_effort,
        observed_candidate.as_ref(),
    );
    let mut pricing = Vec::new();
    if let Some((ledger, reservation_id)) = settlement {
        let charge = settled_outcome_charge(ledger, reservation_id)?;
        let native_cost = external_run.and_then(native_outcome_cost_microunits);
        worker_observed_microunits = native_cost
            .or_else(|| charge.as_ref().and_then(settled_charge_microunits))
            .or(worker_observed_microunits);
        if let Some(charge) = outcome_charge_pricing(
            ledger,
            reservation_id,
            charge,
            native_cost,
            if attempt == 1 {
                OutcomeCostPhase::Execution
            } else {
                OutcomeCostPhase::Rework
            },
        ) {
            pricing.push(charge);
        }
    }
    let (execution_cost_microunits, rework_cost_microunits) =
        classify_worker_observed_spend(attempt, worker_observed_microunits);
    let environment_cost_microunits = account_observe.and_then(|(kind, microunits)| {
        environment_cost_microunits_from_account_observe(kind, microunits)
    });
    Ok(AttemptOutcomeEvidence {
        pricing,
        version: ATTEMPT_EVIDENCE_VERSION,
        run_id: run_id.as_str().to_string(),
        assignment_id: assignment_id.to_string(),
        attempt,
        verified_execution,
        selection,
        requested_runtime: requested_runtime.to_string(),
        requested_model: requested_model.map(str::to_string),
        requested_effort: requested_effort.map(str::to_string),
        observed_candidate,
        model_basis,
        effort_basis,
        parent_result: retried.then_some(OutcomeResult::Rejected),
        parent_cause: if retried
            && external_run.is_some_and(|run| run.provider_capacity_failure().is_some())
        {
            Some(PARENT_CAPACITY_RETRY_CAUSE.to_string())
        } else {
            retried.then(|| PARENT_AUTHORIZED_RETRY_CAUSE.to_string())
        },
        failure_class: external_run
            .filter(|run| run.provider_capacity_failure().is_some())
            .map(|_| FailureClass::Environment),
        quality_failure_mode: None,
        costs: AttemptAttributableCosts {
            execution_cost_microunits,
            rework_cost_microunits,
            environment_cost_microunits,
            ..AttemptAttributableCosts::default()
        },
        parent_phase_continuation,
    })
}

#[allow(clippy::too_many_arguments)]
pub(super) fn record_child_attempt_outcome_with_account_observe(
    artifacts: &Mutex<SharedSupervisorArtifacts<'_>>,
    run_id: &RunId,
    assignment_id: &str,
    attempt: usize,
    role: AgentRole,
    events: &[SupervisorSelectionEvent],
    initial_events: &[SupervisorSelectionEvent],
    requested_runtime: &str,
    requested_model: Option<&str>,
    requested_effort: Option<&str>,
    verified_execution: bool,
    retried: bool,
    execution_runtime: SupervisorExecutionRuntime,
    external_run: Option<&ExternalAgentRun>,
    dated_plan_pricing: &BTreeMap<String, ModelPricing>,
    parent_phase_continuation: Option<AttemptParentPhaseContinuation>,
    account_observe: Option<(AccountObserveOutcomeKind, Option<u64>)>,
    settlement: Option<(&RunBudgetLedger, BudgetReservationId)>,
) -> Result<AttemptOutcomeEvidence> {
    let mut evidence = build_child_attempt_outcome_evidence(
        run_id,
        assignment_id,
        attempt,
        role,
        events,
        initial_events,
        requested_runtime,
        requested_model,
        requested_effort,
        verified_execution,
        retried,
        external_run,
        dated_plan_pricing,
        parent_phase_continuation,
        account_observe,
        settlement,
    )?;
    write_attempt_evidence(artifacts, &evidence)?;
    let selection_event =
        selection_event_for_attempt(role, assignment_id, attempt, events, initial_events);
    let parent_assignment_id = selection_event.and_then(|event| event.parent_assignment_id.clone());
    let settled_charge = match settlement {
        Some((ledger, reservation_id)) => settled_outcome_charge(ledger, reservation_id)?,
        None => None,
    };
    let observed_tokens = observed_attempt_tokens(
        requested_runtime,
        role,
        requested_model,
        external_run,
        settled_charge.as_ref(),
    );
    if parent_assignment_id.is_some() || observed_tokens.is_some() {
        record_attempt_lineage_evidence(
            artifacts,
            run_id,
            assignment_id,
            attempt,
            parent_assignment_id.clone(),
            observed_tokens,
            None,
        )?;
    }
    if parent_assignment_id.is_some() {
        refresh_linked_parent_amplification_telemetry(artifacts, run_id)?;
    }
    if worker_attempt_proven_no_environment_native_spend(
        execution_runtime,
        requested_runtime,
        external_run,
        evidence.costs.environment_cost_microunits,
    ) {
        persist_proven_no_environment_attributable_cost(artifacts, &mut evidence)?;
    }
    Ok(evidence)
}

fn observed_attempt_tokens(
    requested_runtime: &str,
    role: AgentRole,
    requested_model: Option<&str>,
    external_run: Option<&ExternalAgentRun>,
    settled_charge: Option<&BudgetChargeReport>,
) -> Option<u64> {
    if let Some(charge) = settled_charge {
        if charge.usage_complete && charge.tokens > 0 {
            if let Ok(tokens) = u64::try_from(charge.tokens) {
                return Some(tokens);
            }
        }
    }
    let external_run = external_run?;
    if let Some(usage) = external_run.authenticated_codex_usage() {
        let total = u64::try_from(usage.input_tokens)
            .ok()?
            .checked_add(u64::try_from(usage.output_tokens).ok()?)?;
        if total > 0 {
            return Some(total);
        }
    }
    if let Some(usage) = external_run.authenticated_claude_usage() {
        let total = u64::try_from(usage.input_tokens)
            .ok()?
            .checked_add(u64::try_from(usage.output_tokens).ok()?)?;
        if total > 0 {
            return Some(total);
        }
    }
    if let Some((usage, complete)) = super::reporting::cursor_managed_usage(external_run) {
        if complete {
            let total = u64::try_from(usage.total_tokens).ok()?;
            if total > 0 {
                return Some(total);
            }
        }
    }
    if requested_runtime == "antigravity"
        && external_run.exit_code == Some(0)
        && !external_run.timed_out
        && external_run.error.is_none()
        && external_run.publishable
        && external_run.stdout.target_launch_attempted
        && !external_run.stdout.raw_capture_truncated()
    {
        let mode = if role == AgentRole::Worker {
            crate::runtime_adapter::antigravity::AntigravityStreamMode::WritableWorktree
        } else {
            crate::runtime_adapter::antigravity::AntigravityStreamMode::ReadOnly
        };
        if let Ok(parsed) = crate::runtime_adapter::antigravity::parse_event_stream_with_mode(
            external_run.stdout_bytes(),
            requested_model,
            mode,
        ) {
            if let Some(usage) = parsed.usage {
                let total = usage.input_tokens.checked_add(usage.output_tokens)?;
                if total > 0 {
                    return Some(total);
                }
            }
        }
    }
    None
}

pub(super) fn settled_outcome_charge(
    ledger: &RunBudgetLedger,
    reservation_id: BudgetReservationId,
) -> Result<Option<BudgetChargeReport>> {
    Ok(ledger
        .report()?
        .charges
        .into_iter()
        .find(|charge| charge.reservation_id == reservation_id.get()))
}

fn settled_charge_microunits(charge: &BudgetChargeReport) -> Option<u64> {
    if !charge.usage_complete {
        return None;
    }
    let amount = charge.cost_usd? * DATED_PLAN_COST_MICROUNITS_PER_USD;
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    (amount.is_finite() && amount >= 0.0 && amount.round() < u64::MAX as f64)
        .then(|| amount.round() as u64)
}

fn outcome_charge_pricing(
    ledger: &RunBudgetLedger,
    reservation_id: BudgetReservationId,
    charge: Option<BudgetChargeReport>,
    native_cost: Option<u64>,
    phase: OutcomeCostPhase,
) -> Option<OutcomeChargePricing> {
    let mut pricing = charge.map(|charge| charge.pricing).or_else(|| {
        native_cost.map(|_| ChargePricing {
            basis: ChargePricingBasis::ProviderNativeCostEquivalent,
            contract: ledger
                .operator_pricing
                .as_ref()
                .map(|view| view.provenance()),
            runtime: Some("grok".to_string()),
            model: None,
        })
    })?;
    if native_cost.is_some() {
        pricing.basis = ChargePricingBasis::ProviderNativeCostEquivalent;
    }
    Some(OutcomeChargePricing {
        reservation_id: reservation_id.get(),
        phase,
        pricing,
    })
}

fn classify_worker_observed_spend(
    attempt: usize,
    observed_microunits: Option<u64>,
) -> (Option<u64>, Option<u64>) {
    match attempt {
        1 => (observed_microunits, Some(0)),
        _ => (Some(0), observed_microunits),
    }
}

fn selection_event_for_attempt<'a>(
    role: AgentRole,
    assignment_id: &str,
    attempt: usize,
    events: &'a [SupervisorSelectionEvent],
    initial_events: &'a [SupervisorSelectionEvent],
) -> Option<&'a SupervisorSelectionEvent> {
    events
        .iter()
        .rev()
        .find(|event| {
            event.role == role
                && event.assignment_id.as_deref() == Some(assignment_id)
                && (event.attempt == attempt || attempt == 1 && event.attempt == 0)
        })
        .or_else(|| {
            initial_events.iter().find(|event| {
                event.role == role && event.assignment_id.is_none() && event.attempt == 0
            })
        })
}

fn parent_attempt_identity_basis(
    external_run: Option<&ExternalAgentRun>,
    requested_model: Option<&str>,
    requested_effort: Option<&str>,
    candidate: Option<&CandidateKey>,
) -> (Option<IdentityBasis>, Option<IdentityBasis>) {
    let Some(run) = external_run.filter(|_| candidate.is_some()) else {
        return (None, None);
    };
    if let Some(evidence) = run.authenticated_codex_evidence() {
        let basis = |reported: Option<&str>, bound: Option<&str>, requested: Option<&str>| {
            if reported.is_some() {
                Some(IdentityBasis::ProviderReported)
            } else if requested.is_some() && bound == requested {
                Some(IdentityBasis::Requested)
            } else {
                None
            }
        };
        return (
            basis(
                evidence.observed_model.known(),
                evidence.requested_model.as_deref(),
                requested_model,
            ),
            basis(
                evidence.observed_effort.known(),
                evidence.requested_effort.as_deref(),
                requested_effort,
            ),
        );
    }
    if let Some(evidence) = &run.grok_acp_parent_evidence {
        // Client/session acknowledgements are never provider observations.
        let basis = |acknowledged: Option<&str>, bound: Option<&str>, requested: Option<&str>| {
            (requested.is_some() && acknowledged == requested && bound == requested)
                .then_some(IdentityBasis::Requested)
        };
        return (
            basis(
                resolved_field_known(&evidence.client_resolved_model),
                evidence.requested_model.as_deref(),
                requested_model,
            ),
            basis(
                resolved_field_known(&evidence.client_resolved_effort),
                evidence.requested_effort.as_deref(),
                requested_effort,
            ),
        );
    }
    (None, None)
}

#[cfg(all(test, target_os = "linux"))]
pub(super) fn parent_attempt_observation(
    external_run: Option<&ExternalAgentRun>,
    role: AgentRole,
    requested_runtime: &str,
    requested_model: Option<&str>,
    requested_effort: Option<&str>,
    frozen_catalogs: Option<&[RuntimeCatalog]>,
    dated_plan_pricing: &BTreeMap<String, ModelPricing>,
) -> (Option<CandidateKey>, Option<u64>) {
    parent_attempt_observation_with_priors(
        external_run,
        role,
        requested_runtime,
        requested_model,
        requested_effort,
        frozen_catalogs,
        None,
        dated_plan_pricing,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn parent_attempt_observation_with_priors(
    external_run: Option<&ExternalAgentRun>,
    role: AgentRole,
    requested_runtime: &str,
    requested_model: Option<&str>,
    _requested_effort: Option<&str>,
    frozen_catalogs: Option<&[RuntimeCatalog]>,
    frozen_priors: Option<&[ModelPrior]>,
    dated_plan_pricing: &BTreeMap<String, ModelPricing>,
) -> (Option<CandidateKey>, Option<u64>) {
    let Some(external_run) = external_run else {
        return (None, None);
    };
    if external_run.grok_acp_parent_evidence.is_some()
        && external_run.codex_parent_evidence.is_some()
    {
        return (None, None);
    }
    match (
        external_run.grok_acp_parent_evidence.as_ref(),
        external_run.authenticated_codex_evidence(),
    ) {
        (Some(_), Some(_)) => (None, None),
        (Some(parent_evidence), None) => {
            let observed_candidate =
                complete_grok_acp_session(parent_evidence).and_then(|(model, effort)| {
                    frozen_catalogs.and_then(|catalogs| {
                        candidate_key_from_admitted_catalogs(catalogs, model, effort)
                    })
                });
            let execution_cost_microunits = attributable_execution_cost_microunits(parent_evidence);
            (observed_candidate, execution_cost_microunits)
        }
        (None, Some(parent_evidence)) => {
            let observed_candidate =
                complete_codex_session(parent_evidence).and_then(|(model, effort)| {
                    frozen_catalogs.and_then(|catalogs| {
                        candidate_key_from_admitted_catalogs(catalogs, model, effort)
                    })
                });
            let execution_cost_microunits =
                attributable_codex_execution_cost_microunits_with_priors(
                    external_run,
                    dated_plan_pricing,
                    frozen_priors,
                );
            (observed_candidate, execution_cost_microunits)
        }
        (None, None) if requested_runtime == "antigravity" => observe_antigravity_parent_attempt(
            external_run,
            role,
            requested_model,
            dated_plan_pricing,
            frozen_priors,
        ),
        (None, None) => (None, None),
    }
}

fn observe_antigravity_parent_attempt(
    external_run: &ExternalAgentRun,
    role: AgentRole,
    requested_model: Option<&str>,
    dated_plan_pricing: &BTreeMap<String, ModelPricing>,
    frozen_priors: Option<&[ModelPrior]>,
) -> (Option<CandidateKey>, Option<u64>) {
    if external_run.exit_code != Some(0)
        || external_run.timed_out
        || external_run.error.is_some()
        || !external_run.publishable
        || !external_run.stdout.target_launch_attempted
        || external_run.stdout.raw_capture_truncated()
    {
        return (None, None);
    }
    let mode = if role == AgentRole::Worker {
        crate::runtime_adapter::antigravity::AntigravityStreamMode::WritableWorktree
    } else {
        crate::runtime_adapter::antigravity::AntigravityStreamMode::ReadOnly
    };
    let Ok(parsed) = crate::runtime_adapter::antigravity::parse_event_stream_with_mode(
        external_run.stdout_bytes(),
        requested_model,
        mode,
    ) else {
        return (None, None);
    };
    if !parsed.completed || parsed.model_contradicted {
        return (None, None);
    }
    let Ok(canonical_run_cwd) = std::fs::canonicalize(&external_run.cwd) else {
        return (None, None);
    };
    let Ok(canonical_init_cwd) = std::fs::canonicalize(&parsed.cwd) else {
        return (None, None);
    };
    if canonical_init_cwd != canonical_run_cwd {
        return (None, None);
    }
    // Neither immutable Antigravity template renders reasoning effort, and
    // `init.model` does not attest backend served-model provenance, so do not
    // synthesize an observed calibration candidate from requested inputs.
    let execution_cost_microunits = parsed.usage.and_then(|usage| {
        dated_plan_pricing
            .get(&parsed.model)
            .copied()
            .filter(|pricing| pricing.is_valid())
            .and_then(|pricing| {
                dated_plan_token_cost_microunits(pricing, usage.input_tokens, usage.output_tokens)
            })
            .or_else(|| {
                attributable_catalog_prior_token_cost_microunits(
                    "antigravity",
                    &parsed.model,
                    usage.input_tokens,
                    0,
                    usage.output_tokens,
                    frozen_priors,
                )
            })
    });
    (None, execution_cost_microunits)
}

fn complete_codex_session(evidence: &CodexParentEvidence) -> Option<(&str, ReasoningEffort)> {
    if evidence.resolution_status != CodexParentResolutionStatus::Complete.label() {
        return None;
    }
    let model = evidence.usage_model()?;
    let effort_label = evidence
        .observed_effort
        .known()
        .or(evidence.requested_effort.as_deref())?;
    let effort = reasoning_effort_from_observed_label(effort_label)?;
    Some((model, effort))
}

fn complete_grok_acp_session(evidence: &GrokAcpParentEvidence) -> Option<(&str, ReasoningEffort)> {
    if evidence.resolution_status != "complete" || evidence.permission_escalation_refused {
        return None;
    }
    let model = resolved_field_known(&evidence.client_resolved_model)?;
    let effort_label = resolved_field_known(&evidence.client_resolved_effort)?;
    let effort = reasoning_effort_from_observed_label(effort_label)?;
    Some((model, effort))
}

fn resolved_field_known(field: &GrokAcpParentResolvedField) -> Option<&str> {
    match field {
        GrokAcpParentResolvedField::Known(value) => Some(value.as_str()),
        GrokAcpParentResolvedField::Unknown => None,
    }
}

fn reasoning_effort_from_observed_label(label: &str) -> Option<ReasoningEffort> {
    Some(match label {
        "none" => ReasoningEffort::None,
        "minimal" => ReasoningEffort::Minimal,
        "low" => ReasoningEffort::Low,
        "medium" => ReasoningEffort::Medium,
        "high" => ReasoningEffort::High,
        "xhigh" => ReasoningEffort::Xhigh,
        "max" => ReasoningEffort::Max,
        "ultra" => ReasoningEffort::Ultra,
        _ => return None,
    })
}

fn candidate_key_from_admitted_catalogs(
    catalogs: &[RuntimeCatalog],
    model: &str,
    effort: ReasoningEffort,
) -> Option<CandidateKey> {
    for catalog in catalogs {
        for listed in &catalog.models {
            if listed.model == model && listed.supported_efforts.contains(&effort) {
                return Some(CandidateKey {
                    account_id: None,
                    runtime: catalog.runtime.clone(),
                    model: model.to_string(),
                    effort,
                });
            }
        }
    }
    None
}

fn attributable_execution_cost_microunits(evidence: &GrokAcpParentEvidence) -> Option<u64> {
    complete_grok_acp_session(evidence)?;
    match &evidence.native_cost_equivalent_microunits {
        GrokAcpNativeCostEquivalent::Known { microunits, .. } => Some(*microunits),
        GrokAcpNativeCostEquivalent::Unknown { .. } => None,
    }
}

pub(super) fn native_outcome_cost_microunits(run: &ExternalAgentRun) -> Option<u64> {
    if run.codex_parent_evidence.is_some() {
        return None;
    }
    attributable_execution_cost_microunits(run.grok_acp_parent_evidence.as_ref()?)
}

#[cfg(test)]
fn attributable_codex_execution_cost_microunits(
    external_run: &ExternalAgentRun,
    dated_plan_pricing: &BTreeMap<String, ModelPricing>,
) -> Option<u64> {
    attributable_codex_execution_cost_microunits_with_priors(external_run, dated_plan_pricing, None)
}

fn attributable_codex_execution_cost_microunits_with_priors(
    external_run: &ExternalAgentRun,
    dated_plan_pricing: &BTreeMap<String, ModelPricing>,
    frozen_priors: Option<&[ModelPrior]>,
) -> Option<u64> {
    let (model, _) = complete_codex_session(external_run.authenticated_codex_evidence()?)?;
    let usage = external_run.authenticated_codex_usage()?;
    let input_tokens = u64::try_from(usage.input_tokens).ok()?;
    let output_tokens = u64::try_from(usage.output_tokens).ok()?;
    if let Some(pricing) = dated_plan_pricing
        .get(model)
        .copied()
        .filter(|pricing| pricing.is_valid())
    {
        return dated_plan_token_cost_microunits(pricing, input_tokens, output_tokens);
    }
    attributable_catalog_prior_token_cost_microunits(
        "codex",
        model,
        input_tokens,
        0,
        output_tokens,
        frozen_priors,
    )
}

fn attributable_catalog_prior_token_cost_microunits(
    runtime: &str,
    model: &str,
    uncached_input_tokens: u64,
    cached_input_tokens: u64,
    output_tokens: u64,
    frozen_priors: Option<&[ModelPrior]>,
) -> Option<u64> {
    let pricing = frozen_priors?
        .iter()
        .find(|prior| prior.runtime == runtime && prior.model == model)
        .and_then(|prior| prior.api_pricing)?;
    api_token_pricing_cost_microunits(
        pricing,
        uncached_input_tokens,
        cached_input_tokens,
        output_tokens,
    )
}

/// Convert observed token counts and catalog/operator `ApiTokenPricing`
/// (micro-USD per 1M tokens) into attributable outcome cost microunits
/// (1 USD = 100,000 microunits = 10 micro-USD per microunit).
pub(super) fn api_token_pricing_cost_microunits(
    pricing: ApiTokenPricing,
    uncached_input_tokens: u64,
    cached_input_tokens: u64,
    output_tokens: u64,
) -> Option<u64> {
    if pricing.input_microusd_per_mtok == 0
        && pricing.cached_input_microusd_per_mtok == 0
        && pricing.output_microusd_per_mtok == 0
    {
        return None;
    }
    let total_pico_usd = u128::from(uncached_input_tokens)
        .checked_mul(u128::from(pricing.input_microusd_per_mtok))?
        .checked_add(
            u128::from(cached_input_tokens)
                .checked_mul(u128::from(pricing.cached_input_microusd_per_mtok))?,
        )?
        .checked_add(
            u128::from(output_tokens).checked_mul(u128::from(pricing.output_microusd_per_mtok))?,
        )?;
    let rounded = total_pico_usd.checked_add(5_000_000)? / 10_000_000;
    u64::try_from(rounded).ok()
}

#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn dated_plan_token_cost_microunits(
    pricing: ModelPricing,
    input_tokens: u64,
    output_tokens: u64,
) -> Option<u64> {
    let usd = (input_tokens as f64 * pricing.input_usd_per_million_tokens
        + output_tokens as f64 * pricing.output_usd_per_million_tokens)
        / DATED_PLAN_TOKENS_PER_MILLION;
    if !usd.is_finite() || usd < 0.0 {
        return None;
    }
    let microunits = usd * DATED_PLAN_COST_MICROUNITS_PER_USD;
    if !microunits.is_finite() || microunits < 0.0 {
        return None;
    }
    let rounded = microunits.round();
    if !rounded.is_finite() || rounded < 0.0 || rounded > u64::MAX as f64 {
        return None;
    }
    Some(rounded as u64)
}

#[cfg(test)]
fn attributable_parent_auditor_cost_microunits(
    external_run: &ExternalAgentRun,
    dated_plan_pricing: &BTreeMap<String, ModelPricing>,
) -> Option<u64> {
    if external_run.grok_acp_parent_evidence.is_some()
        && external_run.codex_parent_evidence.is_some()
    {
        return None;
    }
    match (
        external_run.grok_acp_parent_evidence.as_ref(),
        external_run.authenticated_codex_evidence(),
    ) {
        (Some(_), Some(_)) => None,
        (Some(parent_evidence), None) => attributable_execution_cost_microunits(parent_evidence),
        (None, Some(_)) => {
            attributable_codex_execution_cost_microunits(external_run, dated_plan_pricing)
        }
        (None, None) => None,
    }
}

/// Parent-owned review dispatch costs for one worker attempt on one assignment.
///
/// A stacked-lens pass is persistable only when every planned lens either
/// executed a parent auditor dispatch or the pass short-circuited before any
/// dispatch (see `parent_review_dispatch_set_is_complete`). Partial stacks after
/// at least one dispatch retain `None` rather than a partial sum.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ParentWorkerAttemptReviewCostBinding {
    pricing: Vec<OutcomeChargePricing>,
    assignment_id: String,
    worker_attempt: usize,
    review_cycle_slot: ParentDispatchedReviewCycleSlot,
    total_microunits: Option<u64>,
    parent_auditor_invocations: usize,
    planned_lens_count: usize,
    lenses_undispatched_without_run: usize,
    parent_review_stack_short_circuited: bool,
}

impl ParentWorkerAttemptReviewCostBinding {
    pub(super) fn bind(
        assignment_id: &str,
        worker_attempt: usize,
        review_cycle_slot: ParentDispatchedReviewCycleSlot,
    ) -> Self {
        Self {
            pricing: Vec::new(),
            assignment_id: assignment_id.to_string(),
            worker_attempt,
            review_cycle_slot,
            total_microunits: None,
            parent_auditor_invocations: 0,
            planned_lens_count: 0,
            lenses_undispatched_without_run: 0,
            parent_review_stack_short_circuited: false,
        }
    }

    pub(super) fn review_cycle_slot(&self) -> ParentDispatchedReviewCycleSlot {
        self.review_cycle_slot
    }

    /// True when at least one parent auditor process actually dispatched in this
    /// stacked review cycle (independent of complete lens telemetry).
    pub(super) fn parent_review_cycle_actually_dispatched(&self) -> bool {
        self.parent_auditor_invocations > 0
    }

    pub(super) fn begin_stacked_parent_review_lenses(&mut self, planned_lens_count: usize) {
        self.planned_lens_count = planned_lens_count;
        self.lenses_undispatched_without_run = 0;
        self.parent_review_stack_short_circuited = false;
    }

    pub(super) fn record_parent_auditor_lens_undispatched(&mut self) {
        self.lenses_undispatched_without_run += 1;
    }

    pub(super) fn mark_parent_review_stack_short_circuited(&mut self) {
        self.parent_review_stack_short_circuited = true;
    }

    pub(super) fn parent_review_dispatch_set_is_complete(&self) -> bool {
        if self.parent_review_stack_short_circuited {
            return false;
        }
        if self.planned_lens_count == 0 {
            return true;
        }
        self.lenses_undispatched_without_run == 0
            && self.parent_auditor_invocations == self.planned_lens_count
    }

    #[cfg(test)]
    pub(super) fn observe_parent_auditor_external_run(
        &mut self,
        external_run: &ExternalAgentRun,
        dated_plan_pricing: &BTreeMap<String, ModelPricing>,
    ) {
        self.parent_auditor_invocations += 1;
        let addend = attributable_parent_auditor_cost_microunits(external_run, dated_plan_pricing);
        self.add_observed_cost(addend);
    }

    pub(super) fn observe_settled_parent_auditor(
        &mut self,
        ledger: &RunBudgetLedger,
        reservation_id: BudgetReservationId,
        native_cost: Option<u64>,
    ) -> Result<()> {
        self.parent_auditor_invocations += 1;
        let charge = settled_outcome_charge(ledger, reservation_id);
        let addend = native_cost.or_else(|| {
            charge
                .as_ref()
                .ok()
                .and_then(|charge| charge.as_ref())
                .and_then(settled_charge_microunits)
        });
        self.add_observed_cost(addend);
        if let Some(charge) = outcome_charge_pricing(
            ledger,
            reservation_id,
            charge?,
            native_cost,
            match self.review_cycle_slot {
                ParentDispatchedReviewCycleSlot::FirstCycle => OutcomeCostPhase::Review,
                ParentDispatchedReviewCycleSlot::SubsequentCycle => OutcomeCostPhase::Rereview,
                ParentDispatchedReviewCycleSlot::Unknown => OutcomeCostPhase::UnknownReview,
            },
        ) {
            self.pricing.push(charge);
        }
        Ok(())
    }

    fn add_observed_cost(&mut self, addend: Option<u64>) {
        self.total_microunits = match (self.total_microunits, addend) {
            (_, None) => None,
            (None, Some(microunits)) if self.parent_auditor_invocations == 1 => Some(microunits),
            (None, Some(_)) => None,
            (Some(current), Some(microunits)) => current.checked_add(microunits),
        };
    }

    fn persistable_review_phase_cost_microunits(&self) -> Option<Option<u64>> {
        if self.parent_auditor_invocations == 0 {
            return None;
        }
        if self.review_cycle_slot == ParentDispatchedReviewCycleSlot::Unknown {
            return None;
        }
        Some(if self.parent_review_dispatch_set_is_complete() {
            self.total_microunits
        } else {
            None
        })
    }
}

#[cfg(test)]
impl ParentWorkerAttemptReviewCostBinding {
    pub(super) fn review_total_microunits(&self) -> Option<u64> {
        self.total_microunits
    }

    pub(super) fn parent_auditor_invocation_count(&self) -> usize {
        self.parent_auditor_invocations
    }

    pub(super) fn parent_review_dispatch_set_complete_for_test(&self) -> bool {
        self.parent_review_dispatch_set_is_complete()
    }
}

pub(super) fn persist_worker_attempt_review_cost(
    artifacts: &Mutex<SharedSupervisorArtifacts<'_>>,
    binding: &ParentWorkerAttemptReviewCostBinding,
    attempt_record: &mut AttemptOutcomeEvidence,
) -> Result<()> {
    if attempt_record.assignment_id != binding.assignment_id
        || attempt_record.attempt != binding.worker_attempt
    {
        bail!(
            "review cost binding {}/{} does not match attempt record {}/{}",
            binding.assignment_id,
            binding.worker_attempt,
            attempt_record.assignment_id,
            attempt_record.attempt
        );
    }
    for charge in &binding.pricing {
        if !attempt_record.pricing.contains(charge) {
            attempt_record.pricing.push(charge.clone());
        }
    }
    let Some(microunits) = binding.persistable_review_phase_cost_microunits() else {
        return write_attempt_evidence(artifacts, attempt_record);
    };
    match binding.review_cycle_slot() {
        ParentDispatchedReviewCycleSlot::FirstCycle => {
            attempt_record.costs.review_cost_microunits = microunits;
            if microunits.is_some() {
                attempt_record.costs.rereview_cost_microunits = Some(0);
            }
        }
        ParentDispatchedReviewCycleSlot::SubsequentCycle => {
            attempt_record.costs.rereview_cost_microunits = microunits;
            if microunits.is_some() {
                attempt_record.costs.review_cost_microunits = Some(0);
            }
        }
        ParentDispatchedReviewCycleSlot::Unknown => {}
    }
    write_attempt_evidence(artifacts, attempt_record)?;
    Ok(())
}

/// Proven zero only when the attempt path cannot incur environment-native spend
/// (no real external launch). Callers must establish that proof separately.
pub(super) fn persist_proven_no_environment_attributable_cost(
    artifacts: &Mutex<SharedSupervisorArtifacts<'_>>,
    attempt_record: &mut AttemptOutcomeEvidence,
) -> Result<()> {
    if attempt_record.costs.environment_cost_microunits.is_some() {
        return Ok(());
    }
    attempt_record.costs.environment_cost_microunits = Some(0);
    write_attempt_evidence(artifacts, attempt_record)?;
    Ok(())
}

pub(super) fn persist_proven_no_parent_review_cycle_costs(
    artifacts: &Mutex<SharedSupervisorArtifacts<'_>>,
    attempt_record: &mut AttemptOutcomeEvidence,
) -> Result<()> {
    attempt_record.costs.review_cost_microunits = Some(0);
    attempt_record.costs.rereview_cost_microunits = Some(0);
    write_attempt_evidence(artifacts, attempt_record)?;
    Ok(())
}

pub(super) fn persist_proven_worker_attempt_bypassed_parent_review(
    artifacts: &Mutex<SharedSupervisorArtifacts<'_>>,
    attempt_record: &mut AttemptOutcomeEvidence,
) -> Result<()> {
    persist_proven_no_parent_review_cycle_costs(artifacts, attempt_record)
}

pub(super) fn prior_dispatched_review_cycle_count(
    proof: &ParentPriorDispatchedReviewCycleProof,
) -> Option<usize> {
    match proof {
        ParentPriorDispatchedReviewCycleProof::KnownNone => Some(0),
        ParentPriorDispatchedReviewCycleProof::KnownPrior {
            completed_dispatched_review_cycles,
        } => Some(*completed_dispatched_review_cycles),
        ParentPriorDispatchedReviewCycleProof::Unknown => None,
    }
}

pub(super) fn attempt_parent_phase_continuation_from_count(
    completed_parent_review_cycles: Option<usize>,
) -> AttemptParentPhaseContinuation {
    AttemptParentPhaseContinuation {
        prior_dispatched_review_cycles: match completed_parent_review_cycles {
            None => ParentPriorDispatchedReviewCycleProof::Unknown,
            Some(0) => ParentPriorDispatchedReviewCycleProof::KnownNone,
            Some(completed_dispatched_review_cycles) => {
                ParentPriorDispatchedReviewCycleProof::KnownPrior {
                    completed_dispatched_review_cycles,
                }
            }
        },
    }
}

pub(super) fn sync_attempt_parent_phase_continuation(
    attempt_record: &mut AttemptOutcomeEvidence,
    completed_parent_review_cycles: Option<usize>,
) {
    attempt_record.parent_phase_continuation = Some(attempt_parent_phase_continuation_from_count(
        completed_parent_review_cycles,
    ));
}

pub(super) fn persist_attempt_parent_phase_continuation(
    artifacts: &Mutex<SharedSupervisorArtifacts<'_>>,
    attempt_record: &mut AttemptOutcomeEvidence,
    completed_parent_review_cycles: Option<usize>,
) -> Result<()> {
    sync_attempt_parent_phase_continuation(attempt_record, completed_parent_review_cycles);
    write_attempt_evidence(artifacts, attempt_record)?;
    Ok(())
}

pub(super) fn review_cycle_slot_for_completed_dispatched_cycles(
    completed_parent_review_cycles: Option<usize>,
) -> ParentDispatchedReviewCycleSlot {
    match completed_parent_review_cycles {
        Some(0) => ParentDispatchedReviewCycleSlot::FirstCycle,
        Some(_) => ParentDispatchedReviewCycleSlot::SubsequentCycle,
        None => ParentDispatchedReviewCycleSlot::Unknown,
    }
}

#[cfg(test)]
pub(super) fn review_cycle_slot_from_continuation(
    continuation: Option<&AttemptParentPhaseContinuation>,
) -> ParentDispatchedReviewCycleSlot {
    review_cycle_slot_for_completed_dispatched_cycles(continuation.and_then(|proof| {
        prior_dispatched_review_cycle_count(&proof.prior_dispatched_review_cycles)
    }))
}

pub(super) fn authenticated_prior_dispatched_review_cycle_proof(
    repo: &Path,
    source_run_id: &RunId,
    assignment_id: &str,
) -> Result<ParentPriorDispatchedReviewCycleProof> {
    let reader = ArtifactRunReader::open(repo, RunArtifactFamily::Supervise, source_run_id)
        .with_context(|| {
            format!(
                "phase continuation source run '{}' is not authenticated",
                source_run_id.as_str()
            )
        })?;
    let mut latest_attempt = 0usize;
    let mut latest_continuation = None;
    for file in &reader.finalization().files {
        if !file.path.starts_with(ATTEMPT_EVIDENCE_DIR)
            || file.path.extension().and_then(|ext| ext.to_str()) != Some("json")
        {
            continue;
        }
        let name = file
            .path
            .file_name()
            .and_then(|name| name.to_str())
            .with_context(|| {
                format!("attempt evidence path '{}' is invalid", file.path.display())
            })?;
        if attempt_amplification_name_parts(name).is_some()
            || attempt_lineage_name_parts(name).is_some()
        {
            continue;
        }
        let (assignment, attempt_label) = name
            .strip_suffix(".json")
            .and_then(|name| name.rsplit_once(".attempt-"))
            .with_context(|| format!("attempt evidence filename '{}' is invalid", name))?;
        if assignment != assignment_id {
            continue;
        }
        let attempt = attempt_label
            .parse::<usize>()
            .with_context(|| format!("attempt evidence ordinal '{}' is invalid", attempt_label))?;
        if attempt <= latest_attempt {
            continue;
        }
        let bytes = reader
            .read(&file.path)
            .with_context(|| format!("attempt evidence '{}' is unreadable", file.path.display()))?;
        let evidence =
            serde_json::from_slice::<AttemptOutcomeEvidence>(&bytes).with_context(|| {
                format!("attempt evidence '{}' is invalid JSON", file.path.display())
            })?;
        if evidence.assignment_id != assignment_id || evidence.attempt != attempt {
            continue;
        }
        latest_attempt = attempt;
        latest_continuation = evidence.parent_phase_continuation;
    }
    if latest_attempt == 0 {
        return Ok(ParentPriorDispatchedReviewCycleProof::Unknown);
    }
    Ok(latest_continuation
        .map(|continuation| continuation.prior_dispatched_review_cycles)
        .unwrap_or(ParentPriorDispatchedReviewCycleProof::Unknown))
}

pub(super) fn advance_completed_parent_review_cycles_after_actual_dispatch(
    completed_parent_review_cycles: &mut Option<usize>,
    binding: &ParentWorkerAttemptReviewCostBinding,
) {
    if binding.parent_review_cycle_actually_dispatched() {
        *completed_parent_review_cycles = Some(completed_parent_review_cycles.unwrap_or(0) + 1);
    }
}

/// Single production seam: persist review/rereview phase costs (partial stacks stay
/// `None`), advance the dispatched-cycle counter only after actual auditor dispatch,
/// and persist authenticated continuation proof.
pub(super) fn finalize_parent_review_cycle_attribution_for_worker_attempt(
    artifacts: &Mutex<SharedSupervisorArtifacts<'_>>,
    binding: &ParentWorkerAttemptReviewCostBinding,
    attempt_record: &mut AttemptOutcomeEvidence,
    completed_parent_review_cycles: &mut Option<usize>,
) -> Result<()> {
    persist_worker_attempt_review_cost(artifacts, binding, attempt_record)?;
    advance_completed_parent_review_cycles_after_actual_dispatch(
        completed_parent_review_cycles,
        binding,
    );
    if binding.parent_review_cycle_actually_dispatched() {
        persist_attempt_parent_phase_continuation(
            artifacts,
            attempt_record,
            *completed_parent_review_cycles,
        )?;
    }
    Ok(())
}

pub(super) fn persist_review_cycle_attribution_or_chain_primary(
    artifacts: &Mutex<SharedSupervisorArtifacts<'_>>,
    binding: &ParentWorkerAttemptReviewCostBinding,
    attempt_record: &mut AttemptOutcomeEvidence,
    completed_parent_review_cycles: &mut Option<usize>,
    primary_error: Option<anyhow::Error>,
) -> Result<()> {
    match finalize_parent_review_cycle_attribution_for_worker_attempt(
        artifacts,
        binding,
        attempt_record,
        completed_parent_review_cycles,
    ) {
        Ok(()) => {
            if let Some(primary_error) = primary_error {
                return Err(primary_error);
            }
            Ok(())
        }
        Err(finalize_error) => {
            if let Some(primary_error) = primary_error {
                return Err(primary_error).context(format!(
                    "review cycle attribution persistence failed: {finalize_error:#}"
                ));
            }
            Err(finalize_error)
        }
    }
}

fn selection_binding_for_attempt(
    role: AgentRole,
    assignment_id: &str,
    attempt: usize,
    events: &[SupervisorSelectionEvent],
    initial_events: &[SupervisorSelectionEvent],
) -> Option<AttemptSelectionBinding> {
    selection_event_for_attempt(role, assignment_id, attempt, events, initial_events).and_then(
        |event| {
            let choice = event.provenance.choice.as_ref()?;
            Some(AttemptSelectionBinding {
                role,
                event_assignment_id: event.assignment_id.clone(),
                event_attempt: event.attempt,
                normalized_input_sha256: event
                    .provenance
                    .input_digests
                    .normalized_input
                    .value
                    .clone(),
                task: event.provenance.normalized_task.clone(),
                assignment_shape_identity: event
                    .provenance
                    .normalized_input
                    .assignment_shape_identity
                    .clone(),
                requested_candidate: choice.candidate.clone(),
            })
        },
    )
}

fn write_attempt_evidence(
    artifacts: &Mutex<SharedSupervisorArtifacts<'_>>,
    evidence: &AttemptOutcomeEvidence,
) -> Result<()> {
    let relative = PathBuf::from(ATTEMPT_EVIDENCE_DIR).join(format!(
        "{}.attempt-{}.json",
        evidence.assignment_id, evidence.attempt
    ));
    with_supervisor_artifacts(artifacts, |writer, _| {
        writer.write_json(
            &relative,
            evidence,
            ArtifactFileDisposition::PrivateEvidence,
        )?;
        Ok(())
    })
}

fn attempt_amplification_relative_path(assignment_id: &str, attempt: usize) -> PathBuf {
    PathBuf::from(ATTEMPT_EVIDENCE_DIR).join(format!(
        "{assignment_id}{ATTEMPT_AMPLIFICATION_INFIX}{attempt}.json"
    ))
}

fn attempt_amplification_name_parts(name: &str) -> Option<(&str, &str)> {
    name.strip_suffix(".json")
        .and_then(|stem| stem.rsplit_once(ATTEMPT_AMPLIFICATION_INFIX))
}

fn attempt_lineage_relative_path(assignment_id: &str, attempt: usize) -> PathBuf {
    PathBuf::from(ATTEMPT_EVIDENCE_DIR).join(format!(
        "{assignment_id}{ATTEMPT_LINEAGE_INFIX}{attempt}.json"
    ))
}

fn attempt_lineage_name_parts(name: &str) -> Option<(&str, &str)> {
    name.strip_suffix(".json")
        .and_then(|stem| stem.rsplit_once(ATTEMPT_LINEAGE_INFIX))
}

pub(super) fn record_attempt_lineage_evidence(
    artifacts: &Mutex<SharedSupervisorArtifacts<'_>>,
    run_id: &RunId,
    assignment_id: &str,
    attempt: usize,
    parent_assignment_id: Option<String>,
    observed_tokens: Option<u64>,
    observed_conflicts: Option<u32>,
) -> Result<AttemptLineageEvidence> {
    if attempt == 0 {
        bail!("attempt lineage evidence requires attempt >= 1");
    }
    let evidence = AttemptLineageEvidence {
        version: ATTEMPT_LINEAGE_VERSION,
        run_id: run_id.as_str().to_string(),
        assignment_id: assignment_id.to_string(),
        attempt,
        parent_assignment_id,
        observed_tokens,
        observed_conflicts,
    };
    let relative = attempt_lineage_relative_path(assignment_id, attempt);
    with_supervisor_artifacts(artifacts, |writer, _| {
        writer.write_json(
            &relative,
            &evidence,
            ArtifactFileDisposition::PrivateEvidence,
        )?;
        Ok(())
    })?;
    Ok(evidence)
}

fn refresh_linked_parent_amplification_telemetry(
    artifacts: &Mutex<SharedSupervisorArtifacts<'_>>,
    run_id: &RunId,
) -> Result<()> {
    let run_dir =
        with_supervisor_artifacts(artifacts, |writer, _| Ok(writer.run_dir().to_path_buf()))?;
    let attempt_load = load_this_run_attempt_evidence(&run_dir)?;
    let (lineage_map, _) = load_this_run_lineage_evidence(&run_dir)?;
    let linked = compute_linked_planner_amplification_from_attempts(
        &attempt_load.evidence,
        &lineage_map,
        &BTreeMap::new(),
        &BTreeMap::new(),
    );
    for ((linked_run_id, assignment_id, attempt), telemetry) in linked {
        if linked_run_id == run_id.as_str() {
            record_attempt_amplification_telemetry(
                artifacts,
                run_id,
                &assignment_id,
                attempt,
                telemetry,
            )?;
        }
    }
    Ok(())
}

fn attempt_observed_cost_microunits(costs: &AttemptAttributableCosts) -> Option<u64> {
    if let Some([execution, review, rework, rereview, environment]) = costs.complete() {
        return execution
            .checked_add(review)?
            .checked_add(rework)?
            .checked_add(rereview)?
            .checked_add(environment);
    }
    let parts = [
        costs.execution_cost_microunits,
        costs.review_cost_microunits,
        costs.rework_cost_microunits,
        costs.rereview_cost_microunits,
        costs.environment_cost_microunits,
    ];
    if parts.iter().all(Option::is_none) {
        return None;
    }
    parts.into_iter().flatten().try_fold(0u64, u64::checked_add)
}

fn is_descendant_of(
    run_id: &str,
    assignment_id: &str,
    ancestor_id: &str,
    parent_by_run_assignment: &BTreeMap<(String, String), String>,
) -> bool {
    if assignment_id == ancestor_id {
        return false;
    }
    let mut current = assignment_id;
    let mut visited = BTreeSet::new();
    for _ in 0..MAX_LINEAGE_ANCESTOR_DEPTH {
        if !visited.insert(current) {
            return false;
        }
        let Some(parent) = parent_by_run_assignment.get(&(run_id.to_string(), current.to_string()))
        else {
            return false;
        };
        if parent == ancestor_id {
            return true;
        }
        current = parent.as_str();
    }
    false
}

struct LinkedPlannerAmplification {
    telemetry: BTreeMap<AttemptAmplificationKey, PlannerAmplificationTelemetry>,
    linked_parents: BTreeSet<AttemptAmplificationKey>,
}

/// Compute real planner-to-worker amplification telemetry by linking each
/// planner/coordinator attempt to its descendant child worker attempts via
/// observed `parent_assignment_id` / schedule lineage across all runtimes.
///
/// Never self-counts a planner's own tokens or cost as downstream worker
/// spend, and returns no entry (`None`) whenever an attempt has no linked
/// downstream worker attempts or lacks complete observed tokens/cost.
pub(super) fn compute_linked_planner_amplification_from_attempts(
    attempts: &[AttemptOutcomeEvidence],
    lineage_by_attempt: &BTreeMap<(String, String, usize), AttemptLineageEvidence>,
    schedule_parents: &BTreeMap<String, String>,
    conflict_counts_by_assignment: &BTreeMap<String, u32>,
) -> BTreeMap<(String, String, usize), PlannerAmplificationTelemetry> {
    compute_linked_planner_amplification_with_parents(
        attempts,
        lineage_by_attempt,
        schedule_parents,
        conflict_counts_by_assignment,
    )
    .telemetry
}

fn compute_linked_planner_amplification_with_parents(
    attempts: &[AttemptOutcomeEvidence],
    lineage_by_attempt: &BTreeMap<AttemptAmplificationKey, AttemptLineageEvidence>,
    schedule_parents: &BTreeMap<String, String>,
    conflict_counts_by_assignment: &BTreeMap<String, u32>,
) -> LinkedPlannerAmplification {
    compute_linked_planner_amplification_with_exclusions(
        attempts,
        lineage_by_attempt,
        schedule_parents,
        conflict_counts_by_assignment,
        &BTreeSet::new(),
        &BTreeSet::new(),
    )
}

fn compute_linked_planner_amplification_with_exclusions(
    attempts: &[AttemptOutcomeEvidence],
    lineage_by_attempt: &BTreeMap<AttemptAmplificationKey, AttemptLineageEvidence>,
    schedule_parents: &BTreeMap<String, String>,
    conflict_counts_by_assignment: &BTreeMap<String, u32>,
    tainted_assignments: &BTreeSet<String>,
    non_worker_assignments: &BTreeSet<String>,
) -> LinkedPlannerAmplification {
    let mut run_ids = BTreeSet::<&str>::new();
    for row in attempts {
        run_ids.insert(row.run_id.as_str());
    }
    for (run_id, _, _) in lineage_by_attempt.keys() {
        run_ids.insert(run_id.as_str());
    }

    let mut parent_by_run_assignment: BTreeMap<(String, String), String> = BTreeMap::new();
    for run_id in &run_ids {
        for (child, parent) in schedule_parents {
            parent_by_run_assignment
                .entry(((*run_id).to_string(), child.clone()))
                .or_insert_with(|| parent.clone());
        }
    }
    for ((l_run_id, l_assignment_id, _), lineage) in lineage_by_attempt {
        if let Some(parent) = lineage.parent_assignment_id.as_ref() {
            parent_by_run_assignment
                .insert((l_run_id.clone(), l_assignment_id.clone()), parent.clone());
        }
    }
    for row in attempts {
        if let Some(parent) = schedule_parents.get(&row.assignment_id) {
            parent_by_run_assignment
                .entry((row.run_id.clone(), row.assignment_id.clone()))
                .or_insert_with(|| parent.clone());
        }
        let key = (row.run_id.clone(), row.assignment_id.clone(), row.attempt);
        if let Some(parent) = lineage_by_attempt
            .get(&key)
            .and_then(|lineage| lineage.parent_assignment_id.as_ref())
        {
            parent_by_run_assignment.insert(
                (row.run_id.clone(), row.assignment_id.clone()),
                parent.clone(),
            );
        }
    }

    // Track verified attempt keys and the latest verified attempt per
    // (run_id, assignment_id) so linked downstream children attach once to the
    // parent's latest verified attempt rather than being double-counted onto
    // superseded parent retries.
    let mut verified_attempt_keys: BTreeSet<AttemptAmplificationKey> = BTreeSet::new();
    let mut latest_verified_attempt: BTreeMap<(String, String), usize> = BTreeMap::new();
    for row in attempts {
        if row.verified_execution && row.attempt > 0 {
            verified_attempt_keys.insert((
                row.run_id.clone(),
                row.assignment_id.clone(),
                row.attempt,
            ));
            latest_verified_attempt
                .entry((row.run_id.clone(), row.assignment_id.clone()))
                .and_modify(|max_attempt| *max_attempt = (*max_attempt).max(row.attempt))
                .or_insert(row.attempt);
        }
    }

    let mut result = BTreeMap::new();
    let mut linked_parents = BTreeSet::new();
    for parent in attempts {
        if !parent.verified_execution || parent.attempt == 0 {
            continue;
        }
        let parent_key = (
            parent.run_id.clone(),
            parent.assignment_id.clone(),
            parent.attempt,
        );
        let linked_children: Vec<&AttemptOutcomeEvidence> = attempts
            .iter()
            .filter(|candidate| {
                candidate.verified_execution
                    && candidate.attempt > 0
                    && candidate.run_id == parent.run_id
                    && candidate.assignment_id != parent.assignment_id
                    && candidate.selection.as_ref().map_or(
                        !non_worker_assignments.contains(&candidate.assignment_id),
                        |binding| binding.role == AgentRole::Worker,
                    )
                    && is_descendant_of(
                        &parent.run_id,
                        &candidate.assignment_id,
                        &parent.assignment_id,
                        &parent_by_run_assignment,
                    )
            })
            .collect();
        let has_tainted_descendant = tainted_assignments.iter().any(|tainted_id| {
            tainted_id != &parent.assignment_id
                && is_descendant_of(
                    &parent.run_id,
                    tainted_id,
                    &parent.assignment_id,
                    &parent_by_run_assignment,
                )
        }) || lineage_by_attempt.keys().any(|key| {
            key.0 == parent.run_id
                && key.1 != parent.assignment_id
                && !verified_attempt_keys.contains(key)
                && is_descendant_of(
                    &parent.run_id,
                    &key.1,
                    &parent.assignment_id,
                    &parent_by_run_assignment,
                )
        });
        if linked_children.is_empty() && !has_tainted_descendant {
            continue;
        }
        linked_parents.insert(parent_key.clone());
        if has_tainted_descendant {
            continue;
        }

        if latest_verified_attempt
            .get(&(parent.run_id.clone(), parent.assignment_id.clone()))
            .copied()
            != Some(parent.attempt)
        {
            continue;
        }
        let Some(planner_tokens) = lineage_by_attempt
            .get(&parent_key)
            .and_then(|lineage| lineage.observed_tokens)
            .filter(|tokens| *tokens > 0)
        else {
            continue;
        };

        let mut downstream_worker_tokens = 0u64;
        let mut downstream_worker_cost_microunits = 0u64;
        let mut churn_count = 0u32;
        let mut complete = true;
        // Track per-child-assignment (max_attempt, rejected_attempt_count, attempt_conflicts).
        let mut per_child_stats: BTreeMap<&str, (usize, u32, u32)> = BTreeMap::new();

        for child in &linked_children {
            let child_key = (
                child.run_id.clone(),
                child.assignment_id.clone(),
                child.attempt,
            );
            let Some(child_tokens) = lineage_by_attempt
                .get(&child_key)
                .and_then(|lineage| lineage.observed_tokens)
            else {
                complete = false;
                break;
            };
            let Some(child_cost) = attempt_observed_cost_microunits(&child.costs) else {
                complete = false;
                break;
            };
            let Some(next_tokens) = downstream_worker_tokens.checked_add(child_tokens) else {
                complete = false;
                break;
            };
            let Some(next_cost) = downstream_worker_cost_microunits.checked_add(child_cost) else {
                complete = false;
                break;
            };
            downstream_worker_tokens = next_tokens;
            downstream_worker_cost_microunits = next_cost;

            let is_rejected_or_retry = child.parent_result == Some(OutcomeResult::Rejected)
                || matches!(
                    child.parent_cause.as_deref(),
                    Some(
                        PARENT_AUTHORIZED_RETRY_CAUSE
                            | PARENT_CAPACITY_RETRY_CAUSE
                            | PARENT_AUDITOR_AUTHORIZED_RETRY_CAUSE
                    )
                );
            if is_rejected_or_retry {
                churn_count = churn_count.saturating_add(1);
            }
            let child_conflicts = lineage_by_attempt
                .get(&child_key)
                .and_then(|lineage| lineage.observed_conflicts)
                .unwrap_or(0);
            let entry = per_child_stats
                .entry(child.assignment_id.as_str())
                .or_insert((0, 0, 0));
            entry.0 = entry.0.max(child.attempt);
            if is_rejected_or_retry {
                entry.1 = entry.1.saturating_add(1);
            }
            entry.2 = entry.2.saturating_add(child_conflicts);
        }

        if !complete {
            continue;
        }

        let mut retry_count = 0u32;
        let mut conflict_count = 0u32;
        for (child_assignment, (max_attempt, rejected_attempts, attempt_conflicts)) in
            per_child_stats
        {
            let retries_for_child =
                u32::try_from(max_attempt.saturating_sub(1)).unwrap_or(u32::MAX);
            retry_count = retry_count.saturating_add(retries_for_child.max(rejected_attempts));
            let report_conflicts = conflict_counts_by_assignment
                .get(child_assignment)
                .copied()
                .unwrap_or(0);
            conflict_count = conflict_count.saturating_add(attempt_conflicts.max(report_conflicts));
        }

        if let Some(telemetry) = PlannerAmplificationTelemetry::from_observed(
            planner_tokens,
            downstream_worker_tokens,
            downstream_worker_cost_microunits,
            retry_count,
            churn_count,
            conflict_count,
            parent.parent_result,
        ) {
            result.insert(parent_key, telemetry);
        }
    }

    LinkedPlannerAmplification {
        telemetry: result,
        linked_parents,
    }
}

/// Bind authenticated downstream planner-to-worker amplification telemetry onto
/// `selection-attempts/<assignment>.amplification-<attempt>.json`.
pub(super) fn record_attempt_amplification_telemetry(
    artifacts: &Mutex<SharedSupervisorArtifacts<'_>>,
    run_id: &RunId,
    assignment_id: &str,
    attempt: usize,
    telemetry: PlannerAmplificationTelemetry,
) -> Result<AttemptAmplificationEvidence> {
    if attempt == 0 {
        bail!("attempt amplification telemetry requires attempt >= 1");
    }
    telemetry
        .validate()
        .map_err(|reason| anyhow!("invalid attempt amplification telemetry: {reason}"))?;
    let evidence = AttemptAmplificationEvidence {
        version: ATTEMPT_AMPLIFICATION_VERSION,
        run_id: run_id.as_str().to_string(),
        assignment_id: assignment_id.to_string(),
        attempt,
        telemetry,
    };
    let relative = attempt_amplification_relative_path(assignment_id, attempt);
    with_supervisor_artifacts(artifacts, |writer, _| {
        writer.write_json(
            &relative,
            &evidence,
            ArtifactFileDisposition::PrivateEvidence,
        )?;
        Ok(())
    })?;
    Ok(evidence)
}

/// Fit measured transition-cost samples and oscillation telemetry from a set of
/// authenticated `AttemptOutcomeEvidence` rows.
///
/// Only consecutive attempts (`attempt -> attempt + 1`) belonging to the exact
/// same `(run_id, role, assignment_id)` are paired as transitions. Destination
/// baselines strictly exclude the current transition row (using independent
/// non-switch observations of the destination candidate), and any switch sample
/// without an independent baseline is skipped rather than synthesizing a zero
/// delta. Fitted class costs are emitted only once the class sample count
/// reaches `MIN_MEASURED_SWITCH_CALIBRATION_SAMPLES`.
pub(super) fn fit_transition_calibration_from_attempts(
    attempts: &[AttemptOutcomeEvidence],
) -> AuthenticatedTransitionCalibration {
    type AssignmentLaneKey = (String, AgentRole, String);
    type BaselineEntry<'a> = (&'a str, &'a str, usize, u64);

    let mut verified_by_assignment: BTreeMap<
        AssignmentLaneKey,
        Vec<(&AttemptOutcomeEvidence, u64)>,
    > = BTreeMap::new();
    let mut observed_attempts = 0u32;

    for row in attempts {
        if !row.verified_execution || row.attempt == 0 {
            continue;
        }
        let Some(binding) = row.selection.as_ref() else {
            continue;
        };
        let Some(observed) = row.observed_candidate.as_ref() else {
            continue;
        };
        if observed != &binding.requested_candidate {
            continue;
        }
        let Some([execution, review, rework, rereview, environment]) = row.costs.complete() else {
            continue;
        };
        let Some(total_cost) = execution
            .checked_add(review)
            .and_then(|v| v.checked_add(rework))
            .and_then(|v| v.checked_add(rereview))
            .and_then(|v| v.checked_add(environment))
        else {
            continue;
        };
        observed_attempts = observed_attempts.saturating_add(1);
        verified_by_assignment
            .entry((row.run_id.clone(), binding.role, row.assignment_id.clone()))
            .or_default()
            .push((row, total_cost));
    }

    // Sort each assignment's attempts by ordinal and identify independent
    // non-switch baseline costs per (role, candidate), strictly excluding
    // switch attempts so newly seen destinations never produce a synthetic 0.
    let mut non_switch_baselines: BTreeMap<(AgentRole, CandidateKey), Vec<BaselineEntry<'_>>> =
        BTreeMap::new();
    for ((_, role, _), sequence) in &mut verified_by_assignment {
        sequence.sort_by_key(|(row, _)| row.attempt);
        let mut prev_attempt: Option<(usize, &CandidateKey)> = None;
        for (row, total_cost) in sequence.iter() {
            let Some(observed) = row.observed_candidate.as_ref() else {
                continue;
            };
            let is_switch = match prev_attempt {
                Some((prev_ord, prev_cand)) if row.attempt == prev_ord.saturating_add(1) => {
                    prev_cand.runtime != observed.runtime || prev_cand.model != observed.model
                }
                _ => false,
            };
            if !is_switch {
                non_switch_baselines
                    .entry((*role, observed.clone()))
                    .or_default()
                    .push((
                        row.run_id.as_str(),
                        row.assignment_id.as_str(),
                        row.attempt,
                        *total_cost,
                    ));
            }
            prev_attempt = Some((row.attempt, observed));
        }
    }

    let mut samples = Vec::new();
    let mut transition_count = 0u32;
    let mut switch_count = 0u32;
    let mut oscillation_count = 0u32;
    let mut model_change_costs: Vec<u64> = Vec::new();
    let mut runtime_change_costs: Vec<u64> = Vec::new();

    for ((run_id, role, _assignment_id), sequence) in verified_by_assignment {
        let mut trajectory: Vec<(&CandidateKey, usize, u64, &AttemptOutcomeEvidence)> = Vec::new();
        for (row, total_cost) in sequence {
            let Some(observed) = row.observed_candidate.as_ref() else {
                continue;
            };
            if let Some((prev_candidate, prev_attempt, _, _)) = trajectory.last().copied() {
                if row.attempt != prev_attempt.saturating_add(1) {
                    trajectory.clear();
                    trajectory.push((observed, row.attempt, total_cost, row));
                    continue;
                }
                transition_count = transition_count.saturating_add(1);
                let class = if prev_candidate.runtime != observed.runtime {
                    TransitionClass::RuntimeAdapterChange
                } else if prev_candidate.model != observed.model {
                    TransitionClass::ModelChangeSameRuntime
                } else {
                    TransitionClass::Continue
                };
                if class.is_switch() {
                    switch_count = switch_count.saturating_add(1);
                    if trajectory.len() >= 2 {
                        let two_back = trajectory[trajectory.len() - 2].0;
                        if two_back.runtime == observed.runtime
                            && two_back.model == observed.model
                            && (prev_candidate.runtime != observed.runtime
                                || prev_candidate.model != observed.model)
                        {
                            oscillation_count = oscillation_count.saturating_add(1);
                        }
                    }
                    // Strictly leave-one-out independent non-switch baseline
                    // for the destination candidate (preferring same-run
                    // observations, then cross-run for the same role). Skip
                    // any switch sample that lacks an independent baseline.
                    let baseline = non_switch_baselines
                        .get(&(role, observed.clone()))
                        .and_then(|entries| {
                            let same_run = entries
                                .iter()
                                .filter(|(b_run, b_assign, b_attempt, _)| {
                                    *b_run == run_id.as_str()
                                        && (*b_assign != row.assignment_id.as_str()
                                            || *b_attempt != row.attempt)
                                })
                                .map(|(_, _, _, cost)| *cost)
                                .min();
                            same_run.or_else(|| {
                                entries
                                    .iter()
                                    .filter(|(b_run, b_assign, b_attempt, _)| {
                                        *b_run != row.run_id.as_str()
                                            || *b_assign != row.assignment_id.as_str()
                                            || *b_attempt != row.attempt
                                    })
                                    .map(|(_, _, _, cost)| *cost)
                                    .min()
                            })
                        });
                    if let Some(baseline) = baseline {
                        let rework_overhead = row
                            .costs
                            .rework_cost_microunits
                            .unwrap_or(0)
                            .saturating_add(row.costs.rereview_cost_microunits.unwrap_or(0));
                        let delta_overhead = total_cost.saturating_sub(baseline);
                        let observed_cost_microunits = rework_overhead.max(delta_overhead);
                        match class {
                            TransitionClass::ModelChangeSameRuntime => {
                                model_change_costs.push(observed_cost_microunits);
                            }
                            TransitionClass::RuntimeAdapterChange => {
                                runtime_change_costs.push(observed_cost_microunits);
                            }
                            TransitionClass::Continue | TransitionClass::FreshSessionOrWorktree => {
                            }
                        }
                        samples.push(AuthenticatedTransitionSample {
                            class,
                            from_candidate: prev_candidate.clone(),
                            to_candidate: observed.clone(),
                            observed_cost_microunits,
                        });
                    }
                }
            }
            trajectory.push((observed, row.attempt, total_cost, row));
        }
    }

    let model_change_samples = u32::try_from(model_change_costs.len()).unwrap_or(u32::MAX);
    let runtime_change_samples = u32::try_from(runtime_change_costs.len()).unwrap_or(u32::MAX);
    let fitted_model_change_microunits =
        if model_change_samples >= MIN_MEASURED_SWITCH_CALIBRATION_SAMPLES {
            mean_u64(&model_change_costs)
        } else {
            None
        };
    let fitted_runtime_change_microunits =
        if runtime_change_samples >= MIN_MEASURED_SWITCH_CALIBRATION_SAMPLES {
            mean_u64(&runtime_change_costs)
        } else {
            None
        };

    AuthenticatedTransitionCalibration {
        samples,
        telemetry: AuthenticatedOscillationTelemetry {
            calibration_threshold: MIN_MEASURED_SWITCH_CALIBRATION_SAMPLES,
            observed_attempts,
            transition_count,
            switch_count,
            oscillation_count,
            model_change_samples,
            runtime_change_samples,
            fitted_model_change_microunits,
            fitted_runtime_change_microunits,
        },
    }
}

fn mean_u64(values: &[u64]) -> Option<u64> {
    if values.is_empty() {
        return None;
    }
    let sum = values
        .iter()
        .try_fold(0u128, |acc, value| acc.checked_add(u128::from(*value)))?;
    let count = u128::try_from(values.len()).ok()?;
    let rounded = sum.checked_add(count / 2)?.checked_div(count)?;
    u64::try_from(rounded).ok()
}

pub(super) fn record_parent_auditor_retry(
    artifacts: &Mutex<SharedSupervisorArtifacts<'_>>,
    original: &AttemptOutcomeEvidence,
    failure_class: Option<FailureClass>,
) -> Result<()> {
    let mut rejected = original.clone();
    rejected.parent_result = Some(OutcomeResult::Rejected);
    rejected.parent_cause = Some(PARENT_AUDITOR_AUTHORIZED_RETRY_CAUSE.to_string());
    rejected.failure_class = failure_class;
    write_attempt_evidence(artifacts, &rejected)
}

#[cfg(test)]
pub(super) fn apply_parent_terminal_assignment_result(
    original: &AttemptOutcomeEvidence,
    result: OutcomeResult,
    failure_class: Option<FailureClass>,
) -> Result<AttemptOutcomeEvidence> {
    apply_parent_terminal_assignment_result_with_mode(original, result, failure_class, None)
}

pub(super) fn apply_parent_terminal_assignment_result_with_mode(
    original: &AttemptOutcomeEvidence,
    result: OutcomeResult,
    failure_class: Option<FailureClass>,
    quality_failure_mode: Option<crate::selection::QualityFailureMode>,
) -> Result<AttemptOutcomeEvidence> {
    if original.parent_result.is_some() {
        bail!("terminal assignment stamp refuses to overwrite an existing parent_result");
    }
    match result {
        OutcomeResult::Accepted | OutcomeResult::Rejected => {}
        OutcomeResult::Blocked => {
            bail!("terminal assignment stamp refuses Blocked; persist only Accepted or Rejected");
        }
    }
    let mut stamped = original.clone();
    stamped.parent_result = Some(result);
    stamped.parent_cause = Some(FINAL_PARENT_ASSIGNMENT_REVIEW_CAUSE.to_string());
    stamped.failure_class = failure_class;
    stamped.quality_failure_mode =
        if result == OutcomeResult::Rejected && failure_class == Some(FailureClass::ModelQuality) {
            quality_failure_mode
        } else {
            None
        };
    Ok(stamped)
}

/// Rewrite this-run attempt evidence after the parent reaches a terminal
/// assignment result. Keeps costs and selection binding; does not invent costs.
pub(super) fn record_parent_terminal_assignment_result(
    artifacts: &Mutex<SharedSupervisorArtifacts<'_>>,
    original: &AttemptOutcomeEvidence,
    result: OutcomeResult,
    failure_class: Option<FailureClass>,
    quality_failure_mode: Option<crate::selection::QualityFailureMode>,
) -> Result<AttemptOutcomeEvidence> {
    let stamped = apply_parent_terminal_assignment_result_with_mode(
        original,
        result,
        failure_class,
        quality_failure_mode,
    )?;
    write_attempt_evidence(artifacts, &stamped)?;
    sync_attempt_amplification_review_outcome(artifacts, &stamped, result)?;
    Ok(stamped)
}

fn sync_attempt_amplification_review_outcome(
    artifacts: &Mutex<SharedSupervisorArtifacts<'_>>,
    evidence: &AttemptOutcomeEvidence,
    result: OutcomeResult,
) -> Result<()> {
    let relative = attempt_amplification_relative_path(&evidence.assignment_id, evidence.attempt);
    with_supervisor_artifacts(artifacts, |writer, _| {
        let full_path = writer.run_dir().join(&relative);
        if !full_path.exists() {
            return Ok(());
        }
        let bytes =
            read_bounded_regular_file_nofollow(&full_path, THIS_RUN_ATTEMPT_EVIDENCE_MAX_BYTES)
                .with_context(|| {
                    format!(
                "attempt amplification evidence '{}' failed bounded read during terminal stamp",
                relative.display()
            )
                })?;
        let mut amp =
            serde_json::from_slice::<AttemptAmplificationEvidence>(&bytes).with_context(|| {
                format!(
                    "attempt amplification evidence '{}' is invalid JSON",
                    relative.display()
                )
            })?;
        if amp.version != ATTEMPT_AMPLIFICATION_VERSION
            || amp.run_id != evidence.run_id
            || amp.assignment_id != evidence.assignment_id
            || amp.attempt != evidence.attempt
        {
            bail!(
                "attempt amplification evidence '{}' binding mismatch during terminal stamp",
                relative.display()
            );
        }
        amp.telemetry.parent_review_outcome = Some(result);
        amp.telemetry.validate().map_err(|reason| {
            anyhow!("invalid amplification telemetry on terminal stamp: {reason}")
        })?;
        writer.write_json(&relative, &amp, ArtifactFileDisposition::PrivateEvidence)?;
        Ok(())
    })
}

fn parent_result_is_live_authenticated_stamp(row: &AttemptOutcomeEvidence) -> bool {
    matches!(
        (row.parent_result, row.parent_cause.as_deref()),
        (
            Some(OutcomeResult::Rejected),
            Some(
                PARENT_AUTHORIZED_RETRY_CAUSE
                    | PARENT_CAPACITY_RETRY_CAUSE
                    | PARENT_AUDITOR_AUTHORIZED_RETRY_CAUSE,
            ),
        ) | (
            Some(OutcomeResult::Accepted | OutcomeResult::Rejected),
            Some(FINAL_PARENT_ASSIGNMENT_REVIEW_CAUSE),
        )
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct FrozenOutcomeHistory {
    pub provenance: crate::selection::AuthenticatedOutcomeHistoryProvenance,
    rows: Vec<OutcomeRecord>,
    transition_calibration: AuthenticatedTransitionCalibration,
}

impl FrozenOutcomeHistory {
    pub fn outcomes_for(&self, task: &TaskProfile) -> Vec<OutcomeRecord> {
        self.outcomes_for_shape(task, None)
    }

    pub(super) fn outcomes_for_shape(
        &self,
        task: &TaskProfile,
        identity: Option<&crate::selection::AssignmentShapeIdentity>,
    ) -> Vec<OutcomeRecord> {
        self.rows
            .iter()
            .filter(|row| &row.task == task && row.assignment_shape_identity.as_ref() == identity)
            .cloned()
            .collect()
    }

    pub(super) fn transition_calibration(&self) -> &AuthenticatedTransitionCalibration {
        &self.transition_calibration
    }
}

pub(super) fn load_frozen_outcome_history(
    repo: &Path,
    current_run: &RunId,
) -> Result<FrozenOutcomeHistory> {
    let mut sources = Vec::new();
    let mut exclusions = Vec::new();
    let mut candidates: BTreeMap<(String, String, usize), Vec<Option<OutcomeRecord>>> =
        BTreeMap::new();
    let mut authenticated_attempts: Vec<AttemptOutcomeEvidence> = Vec::new();
    for summary in crate::artifacts::list_runs(repo, RunArtifactFamily::Supervise)?.runs {
        if summary.run_id == current_run.as_str() {
            continue;
        }
        let Ok(run_id) = RunId::new(&summary.run_id) else {
            exclusions.push(format!("{}:invalid_run_id", summary.run_id));
            continue;
        };
        let Ok(reader) = ArtifactRunReader::open(repo, RunArtifactFamily::Supervise, &run_id)
        else {
            exclusions.push(format!("{}:unfinalized_or_unauthenticated", summary.run_id));
            continue;
        };
        let final_relative = RunArtifactFamily::Supervise.final_report_relative_path();
        let Ok(final_bytes) = reader.read(&final_relative) else {
            exclusions.push(format!("{}:missing_final_report", summary.run_id));
            continue;
        };
        let Ok(report) = serde_json::from_slice::<SupervisorFinalReport>(&final_bytes) else {
            exclusions.push(format!("{}:invalid_final_report", summary.run_id));
            continue;
        };
        if report.run_id != run_id
            || report.repo != Path::new(".")
            || report.run_dir
                != RunArtifactFamily::Supervise
                    .run_root()
                    .join(run_id.as_str())
            || report.run_lifecycle != SupervisorRunLifecycle::Finalized
            || report.runtime == SupervisorRuntime::Fake
            || report.evidence_only_reaudit.is_some()
        {
            exclusions.push(format!("{}:invalid_or_simulation_source", summary.run_id));
            continue;
        }
        let final_sha = crate::artifacts::state_auth::sha256_hex(&final_bytes);
        let mut last_attempt_by_assignment = BTreeMap::<String, usize>::new();
        let mut manifest_attempt_counts = BTreeMap::<(String, String, usize), usize>::new();
        let mut amplification_by_attempt =
            BTreeMap::<(String, String, usize), Option<PlannerAmplificationTelemetry>>::new();
        let mut lineage_by_attempt =
            BTreeMap::<(String, String, usize), AttemptLineageEvidence>::new();
        let mut tainted_assignments = BTreeSet::<String>::new();
        let mut rejected_lineage_parents = BTreeMap::<String, String>::new();
        for file in &reader.finalization().files {
            if !file.path.starts_with(ATTEMPT_EVIDENCE_DIR)
                || file
                    .path
                    .extension()
                    .and_then(|extension| extension.to_str())
                    != Some("json")
            {
                continue;
            }
            let Some(name) = file.path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            if let Some((assignment, ordinal)) = attempt_amplification_name_parts(name) {
                let source = format!(
                    "{}:{}:{}:{}",
                    run_id.as_str(),
                    file.path.display(),
                    final_sha,
                    file.sha256
                );
                let Ok(ordinal) = ordinal.parse::<usize>() else {
                    exclusions.push(format!("{source}:invalid_amplification_binding"));
                    continue;
                };
                let Ok(bytes) = reader.read(&file.path) else {
                    exclusions.push(format!("{source}:unreadable_amplification"));
                    continue;
                };
                let Ok(amp) = serde_json::from_slice::<AttemptAmplificationEvidence>(&bytes) else {
                    exclusions.push(format!("{source}:invalid_amplification"));
                    continue;
                };
                let expected_path = attempt_amplification_relative_path(assignment, ordinal);
                if amp.version != ATTEMPT_AMPLIFICATION_VERSION
                    || amp.run_id != run_id.as_str()
                    || amp.assignment_id != assignment
                    || amp.attempt == 0
                    || amp.attempt != ordinal
                    || file.path != expected_path
                    || amp.telemetry.validate().is_err()
                {
                    exclusions.push(format!("{source}:invalid_amplification_binding"));
                    continue;
                }
                let key = (amp.run_id, amp.assignment_id, amp.attempt);
                match amplification_by_attempt.get_mut(&key) {
                    Some(slot) => {
                        *slot = None;
                        exclusions.push(format!("{source}:duplicate_amplification"));
                    }
                    None => {
                        amplification_by_attempt.insert(key, Some(amp.telemetry));
                    }
                }
                continue;
            }
            if let Some((assignment, ordinal)) = attempt_lineage_name_parts(name) {
                let bytes = reader.read(&file.path).ok();
                let raw_json = bytes
                    .as_deref()
                    .and_then(|slice| serde_json::from_slice::<serde_json::Value>(slice).ok());
                let raw_assignment_id = raw_json
                    .as_ref()
                    .and_then(|raw| raw.get("assignment_id"))
                    .and_then(serde_json::Value::as_str)
                    .filter(|id| !id.is_empty())
                    .map(str::to_string);
                let raw_parent_id = raw_json
                    .as_ref()
                    .and_then(|raw| raw.get("parent_assignment_id"))
                    .and_then(serde_json::Value::as_str)
                    .filter(|id| !id.is_empty())
                    .map(str::to_string);
                let mut taint_rejected_lineage = || {
                    if !assignment.is_empty() {
                        tainted_assignments.insert(assignment.to_string());
                        if let Some(parent) = raw_parent_id.as_ref() {
                            rejected_lineage_parents
                                .entry(assignment.to_string())
                                .or_insert_with(|| parent.clone());
                        }
                    }
                    if let Some(raw_id) = raw_assignment_id.as_ref() {
                        tainted_assignments.insert(raw_id.clone());
                        if let Some(parent) = raw_parent_id.as_ref() {
                            rejected_lineage_parents
                                .entry(raw_id.clone())
                                .or_insert_with(|| parent.clone());
                        }
                    }
                };
                let (Ok(ordinal), Some(bytes)) = (ordinal.parse::<usize>(), bytes) else {
                    taint_rejected_lineage();
                    continue;
                };
                let Ok(lineage) = serde_json::from_slice::<AttemptLineageEvidence>(&bytes) else {
                    taint_rejected_lineage();
                    continue;
                };
                let expected_path = attempt_lineage_relative_path(assignment, ordinal);
                if lineage.version == ATTEMPT_LINEAGE_VERSION
                    && lineage.run_id == run_id.as_str()
                    && lineage.assignment_id == assignment
                    && lineage.attempt == ordinal
                    && lineage.attempt > 0
                    && file.path == expected_path
                {
                    let key = (
                        lineage.run_id.clone(),
                        lineage.assignment_id.clone(),
                        lineage.attempt,
                    );
                    if lineage_by_attempt.insert(key, lineage).is_some() {
                        taint_rejected_lineage();
                    }
                } else {
                    taint_rejected_lineage();
                }
                continue;
            }
            if let Ok(bytes) = reader.read(&file.path) {
                if let Ok(attempt) = serde_json::from_slice::<AttemptOutcomeEvidence>(&bytes) {
                    if attempt.run_id == run_id.as_str() && attempt.attempt > 0 {
                        *manifest_attempt_counts
                            .entry((attempt.run_id, attempt.assignment_id, attempt.attempt))
                            .or_default() += 1;
                    }
                }
            }
            let Some((assignment, ordinal)) = name
                .strip_suffix(".json")
                .and_then(|name| name.rsplit_once(".attempt-"))
            else {
                continue;
            };
            if let Ok(ordinal) = ordinal.parse::<usize>() {
                last_attempt_by_assignment
                    .entry(assignment.to_string())
                    .and_modify(|last| *last = (*last).max(ordinal))
                    .or_insert(ordinal);
            }
        }
        let mut report_non_worker_assignments = BTreeSet::<String>::new();
        let mut trusted_worker_assignments = BTreeSet::<String>::new();
        for item in &report.orchestrator_reports {
            if item.role == AgentRole::Worker {
                trusted_worker_assignments.insert(item.id.clone());
            } else {
                report_non_worker_assignments.insert(item.id.clone());
            }
        }
        for id in &report_non_worker_assignments {
            trusted_worker_assignments.remove(id);
        }
        for item in &report.orchestrator_reports {
            for worker in &item.worker_reports {
                if worker.role == AgentRole::Worker
                    && (item.role == AgentRole::Worker || worker.id != item.id)
                    && !report_non_worker_assignments.contains(&worker.id)
                {
                    trusted_worker_assignments.insert(worker.id.clone());
                }
            }
        }
        let mut selection_non_worker_assignments = BTreeSet::<String>::new();
        let mut selection_worker_assignments = BTreeSet::<String>::new();
        let mut selection_attempt_positive_workers = BTreeSet::<String>::new();
        if let Some(decisions) = report
            .role_economics_profile
            .as_ref()
            .and_then(|profile| profile.execution.as_ref())
            .map(|execution| &execution.selection_decisions)
        {
            for event in decisions {
                let Some(assignment_id) = &event.assignment_id else {
                    continue;
                };
                match event.role {
                    AgentRole::Worker => {
                        selection_worker_assignments.insert(assignment_id.clone());
                        if event.attempt > 0 {
                            selection_attempt_positive_workers.insert(assignment_id.clone());
                        }
                    }
                    // Secondary review/gate selection decisions share the evaluated
                    // assignment's id and never classify a worker assignment as non-worker.
                    AgentRole::Auditor | AgentRole::GateClassifier => {}
                    AgentRole::Supervisor
                    | AgentRole::ChildOrchestrator
                    | AgentRole::Researcher => {
                        selection_non_worker_assignments.insert(assignment_id.clone());
                    }
                }
            }
        }
        for id in selection_worker_assignments {
            if !report_non_worker_assignments.contains(&id)
                && (!selection_non_worker_assignments.contains(&id)
                    || selection_attempt_positive_workers.contains(&id))
            {
                trusted_worker_assignments.insert(id);
            }
        }
        let mut non_worker_assignments = report_non_worker_assignments;
        for id in selection_non_worker_assignments {
            if !trusted_worker_assignments.contains(&id) {
                non_worker_assignments.insert(id);
            }
        }
        let mut run_validated_rows: Vec<(String, AttemptOutcomeEvidence)> = Vec::new();
        let mut run_amplification_attempts: Vec<AttemptOutcomeEvidence> = Vec::new();
        for file in &reader.finalization().files {
            if !file.path.starts_with(ATTEMPT_EVIDENCE_DIR)
                || file.path.extension().and_then(|s| s.to_str()) != Some("json")
            {
                continue;
            }
            if file
                .path
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| {
                    attempt_amplification_name_parts(name).is_some()
                        || attempt_lineage_name_parts(name).is_some()
                })
            {
                continue;
            }
            let filename_assignment = file
                .path
                .file_name()
                .and_then(|name| name.to_str())
                .and_then(this_run_attempt_name_parts)
                .map(|(assignment, _)| assignment.to_string());
            let source = format!(
                "{}:{}:{}:{}",
                run_id.as_str(),
                file.path.display(),
                final_sha,
                file.sha256
            );
            let Ok(bytes) = reader.read(&file.path) else {
                exclusions.push(format!("{}:unreadable_attempt", source));
                if let Some(assignment) = filename_assignment {
                    tainted_assignments.insert(assignment);
                }
                continue;
            };
            let Ok(mut row) = serde_json::from_slice::<AttemptOutcomeEvidence>(&bytes) else {
                exclusions.push(format!("{}:invalid_attempt", source));
                if let Some(assignment) = filename_assignment {
                    tainted_assignments.insert(assignment);
                }
                if let Some(assignment) = serde_json::from_slice::<serde_json::Value>(&bytes)
                    .ok()
                    .and_then(|raw| {
                        raw.get("assignment_id")
                            .and_then(serde_json::Value::as_str)
                            .map(str::to_string)
                    })
                {
                    if !assignment.is_empty() {
                        tainted_assignments.insert(assignment);
                    }
                }
                continue;
            };
            if row.version != ATTEMPT_EVIDENCE_VERSION
                || row.run_id != run_id.as_str()
                || row.attempt == 0
            {
                exclusions.push(format!("{}:invalid_attempt_binding", source));
                if let Some(assignment) = filename_assignment {
                    tainted_assignments.insert(assignment);
                }
                if !row.assignment_id.is_empty() {
                    tainted_assignments.insert(row.assignment_id);
                }
                continue;
            }
            if manifest_attempt_counts
                .get(&(row.run_id.clone(), row.assignment_id.clone(), row.attempt))
                .copied()
                .unwrap_or(0)
                != 1
            {
                exclusions.push(format!("{}:duplicate_attempt", source));
                if let Some(assignment) = filename_assignment {
                    tainted_assignments.insert(assignment);
                }
                tainted_assignments.insert(row.assignment_id);
                continue;
            }
            if !row.verified_execution {
                exclusions.push(format!("{}:synthetic_execution", source));
                if let Some(assignment) = filename_assignment {
                    tainted_assignments.insert(assignment);
                }
                if !row.assignment_id.is_empty() {
                    tainted_assignments.insert(row.assignment_id);
                }
                continue;
            }
            let expected_path = PathBuf::from(ATTEMPT_EVIDENCE_DIR).join(format!(
                "{}.attempt-{}.json",
                row.assignment_id, row.attempt
            ));
            if file.path != expected_path {
                exclusions.push(format!("{}:path_binding_mismatch", source));
                if let Some(assignment) = filename_assignment {
                    tainted_assignments.insert(assignment);
                }
                tainted_assignments.insert(row.assignment_id);
                continue;
            }
            let final_assignments = report
                .orchestrator_reports
                .iter()
                .filter(|item| item.id == row.assignment_id)
                .collect::<Vec<_>>();
            let has_ambiguous_final_result = final_assignments.len() > 1
                || row.selection.as_ref().is_some_and(|binding| {
                    final_assignments
                        .first()
                        .is_some_and(|item| item.role != binding.role)
                })
                || (row.parent_result.is_some()
                    && !parent_result_is_live_authenticated_stamp(&row));
            let infer_terminal_parent_result = |candidate: &mut AttemptOutcomeEvidence| {
                if candidate.parent_result.is_none()
                    && last_attempt_by_assignment.get(&candidate.assignment_id)
                        == Some(&candidate.attempt)
                {
                    candidate.parent_result = final_assignments.first().and_then(|item| {
                        if item.accepted && !item.rejected {
                            Some(OutcomeResult::Accepted)
                        } else if item.rejected && !item.accepted {
                            Some(OutcomeResult::Rejected)
                        } else {
                            None
                        }
                    });
                    candidate.parent_cause = candidate
                        .parent_result
                        .map(|_| FINAL_PARENT_ASSIGNMENT_REVIEW_CAUSE.to_string());
                }
            };
            let Some(binding) = row.selection.as_ref() else {
                exclusions.push(format!("{}:missing_selection", source));
                if has_ambiguous_final_result {
                    tainted_assignments.insert(row.assignment_id);
                } else {
                    infer_terminal_parent_result(&mut row);
                    run_amplification_attempts.push(row);
                }
                continue;
            };
            let matching_event_count = report
                .role_economics_profile
                .as_ref()
                .and_then(|profile| profile.execution.as_ref())
                .into_iter()
                .flat_map(|execution| &execution.selection_decisions)
                .filter(|event| {
                    event.role == binding.role
                        && event.assignment_id == binding.event_assignment_id
                        && event.attempt == binding.event_attempt
                        && event.provenance.input_digests.normalized_input.value
                            == binding.normalized_input_sha256
                        && event.provenance.normalized_task == binding.task
                        && event.provenance.normalized_input.task == binding.task
                        && event.provenance.normalized_input.assignment_shape_identity
                            == binding.assignment_shape_identity
                        && event
                            .provenance
                            .choice
                            .as_ref()
                            .map(|choice| &choice.candidate)
                            == Some(&binding.requested_candidate)
                })
                .count();
            if matching_event_count != 1
                || !(binding.event_attempt == 0 && binding.event_assignment_id.is_none()
                    || row.attempt == 1
                        && binding.event_attempt == 0
                        && binding.event_assignment_id.as_deref()
                            == Some(row.assignment_id.as_str())
                    || binding.event_attempt == row.attempt
                        && binding.event_assignment_id.as_deref()
                            == Some(row.assignment_id.as_str()))
            {
                exclusions.push(format!("{}:selection_binding_mismatch", source));
                if has_ambiguous_final_result {
                    tainted_assignments.insert(row.assignment_id);
                } else {
                    row.selection = None;
                    infer_terminal_parent_result(&mut row);
                    run_amplification_attempts.push(row);
                }
                continue;
            }
            if has_ambiguous_final_result {
                exclusions.push(format!("{}:ambiguous_or_unreviewed_result", source));
                tainted_assignments.insert(row.assignment_id);
                continue;
            }
            if row.parent_result.is_none() {
                if last_attempt_by_assignment.get(&row.assignment_id) != Some(&row.attempt) {
                    exclusions.push(format!("{}:superseded_attempt", source));
                    run_amplification_attempts.push(row);
                    continue;
                }
                infer_terminal_parent_result(&mut row);
            }
            sources.push(source.clone());
            run_amplification_attempts.push(row.clone());
            run_validated_rows.push((source, row));
        }

        let mut schedule_parents = rejected_lineage_parents;
        for trace in &report.assignment_traceability {
            if let Some(parent) = &trace.parent_assignment_id {
                schedule_parents.insert(trace.assignment_id.clone(), parent.clone());
            }
        }
        if let Some(decisions) = report
            .role_economics_profile
            .as_ref()
            .and_then(|profile| profile.execution.as_ref())
            .map(|execution| &execution.selection_decisions)
        {
            for event in decisions {
                if let (Some(assignment_id), Some(parent)) =
                    (&event.assignment_id, &event.parent_assignment_id)
                {
                    schedule_parents
                        .entry(assignment_id.clone())
                        .or_insert_with(|| parent.clone());
                }
            }
        }
        for orchestrator in &report.orchestrator_reports {
            for worker in &orchestrator.worker_reports {
                if worker.id != orchestrator.id {
                    schedule_parents
                        .entry(worker.id.clone())
                        .or_insert_with(|| orchestrator.id.clone());
                }
            }
        }
        let conflict_counts_by_assignment = observed_conflict_counts_from_final_report(&report);
        let linked = compute_linked_planner_amplification_with_exclusions(
            &run_amplification_attempts,
            &lineage_by_attempt,
            &schedule_parents,
            &conflict_counts_by_assignment,
            &tainted_assignments,
            &non_worker_assignments,
        );

        for (source, row) in run_validated_rows {
            let key = (row.run_id.clone(), row.assignment_id.clone(), row.attempt);
            let amplification = if linked.linked_parents.contains(&key) {
                linked.telemetry.get(&key).cloned()
            } else {
                amplification_by_attempt
                    .get(&key)
                    .and_then(|value| value.clone())
            };
            let projected = project_numeric_row_with_amplification(&row, amplification);
            if projected.is_none() {
                exclusions.push(format!("{}:unknown_or_ineligible_numeric_evidence", source));
            } else {
                authenticated_attempts.push(row);
            }
            candidates.entry(key).or_default().push(projected);
        }
    }
    let mut rows = Vec::new();
    for (key, mut group) in candidates {
        if group.len() == 1 {
            if let Some(row) = group.remove(0) {
                rows.push(row);
            }
        } else {
            exclusions.push(format!("{}:{}:{}:duplicate_attempt", key.0, key.1, key.2));
        }
    }
    rows.sort_by(|a, b| a.attempt_id.cmp(&b.attempt_id));
    sources.sort();
    exclusions.sort();
    let transition_calibration = fit_transition_calibration_from_attempts(&authenticated_attempts);
    let snapshot_bytes =
        serde_json::to_vec(&(sources.as_slice(), exclusions.as_slice(), rows.as_slice()))?;
    Ok(FrozenOutcomeHistory {
        provenance: crate::selection::AuthenticatedOutcomeHistoryProvenance {
            snapshot_sha256: crate::artifacts::state_auth::sha256_hex(&snapshot_bytes),
            source_digests: sources,
            exclusions,
            projected_attempt_count: rows.len(),
        },
        rows,
        transition_calibration,
    })
}

#[cfg(test)]
fn project_numeric_row(row: &AttemptOutcomeEvidence) -> Option<OutcomeRecord> {
    project_numeric_row_with_amplification(row, None)
}

fn project_numeric_row_with_amplification(
    row: &AttemptOutcomeEvidence,
    amplification: Option<PlannerAmplificationTelemetry>,
) -> Option<OutcomeRecord> {
    let binding = row.selection.as_ref()?;
    let observed = row.observed_candidate.as_ref()?;
    if observed != &binding.requested_candidate {
        return None;
    }
    // Neither immutable Antigravity template renders reasoning effort and
    // `init.model` lacks backend served-model provenance, so exclude legacy
    // version-1 Antigravity observations synthesized from requested inputs.
    if observed.runtime == "antigravity" || row.requested_runtime == "antigravity" {
        return None;
    }
    let requested_effort = match binding.requested_candidate.effort {
        crate::selection::ReasoningEffort::None => "none",
        crate::selection::ReasoningEffort::Minimal => "minimal",
        crate::selection::ReasoningEffort::Low => "low",
        crate::selection::ReasoningEffort::Medium => "medium",
        crate::selection::ReasoningEffort::High => "high",
        crate::selection::ReasoningEffort::Xhigh => "xhigh",
        crate::selection::ReasoningEffort::Max => "max",
        crate::selection::ReasoningEffort::Ultra => "ultra",
    };
    if row.requested_runtime != binding.requested_candidate.runtime
        || row.requested_model.as_deref() != Some(binding.requested_candidate.model.as_str())
        || row.requested_effort.as_deref() != Some(requested_effort)
    {
        return None;
    }
    let result = row.parent_result?;
    let [execution, review, rework, rereview, environment] = row.costs.complete()?;
    if let Some(telemetry) = amplification.as_ref() {
        telemetry.validate().ok()?;
        if let Some(review_outcome) = telemetry.parent_review_outcome {
            if review_outcome != result {
                return None;
            }
        }
    }
    let attempt_id = format!("{}:{}:{}", row.run_id, row.assignment_id, row.attempt);
    Some(OutcomeRecord {
        pricing: row.pricing.clone(),
        attempt_id,
        task: binding.task.clone(),
        assignment_shape_identity: binding.assignment_shape_identity.clone(),
        candidate: observed.clone(),
        result,
        failure_class: row.failure_class,
        quality_failure_mode: if result == OutcomeResult::Rejected
            && row.failure_class == Some(FailureClass::ModelQuality)
        {
            row.quality_failure_mode
        } else {
            None
        },
        execution_cost_microunits: execution,
        review_cost_microunits: review,
        rework_cost_microunits: rework,
        rereview_cost_microunits: rereview,
        environment_cost_microunits: environment,
        environment_failures: Vec::new(),
        fixed_cause_relaunch: None,
        amplification,
    })
}

/// Convert this-run attempt evidence into a selector outcome only when the
/// parent already recorded a terminal accepted or rejected result. Cost-only
/// rows and attempts without `parent_result` do not invent quality.
#[cfg(test)]
pub(super) fn outcome_record_from_this_run_attempt(
    evidence: &AttemptOutcomeEvidence,
) -> Option<OutcomeRecord> {
    match evidence.parent_result {
        Some(OutcomeResult::Accepted | OutcomeResult::Rejected) => project_numeric_row(evidence),
        Some(OutcomeResult::Blocked) | None => None,
    }
}

#[cfg(test)]
pub(super) fn this_run_outcome_records<'a>(
    evidence: impl IntoIterator<Item = &'a AttemptOutcomeEvidence>,
) -> Vec<OutcomeRecord> {
    let mut rows = evidence
        .into_iter()
        .filter_map(outcome_record_from_this_run_attempt)
        .collect::<Vec<_>>();
    rows.sort_by(|left, right| left.attempt_id.cmp(&right.attempt_id));
    rows
}

const THIS_RUN_ATTEMPT_EVIDENCE_MAX_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ThisRunAttemptLoad {
    pub evidence: Vec<AttemptOutcomeEvidence>,
    pub exclusions: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ThisRunOutcomeLoad {
    pub records: Vec<OutcomeRecord>,
    pub exclusions: Vec<String>,
}

fn this_run_attempt_name_parts(name: &str) -> Option<(&str, &str)> {
    name.strip_suffix(".json")
        .and_then(|stem| stem.rsplit_once(".attempt-"))
}

fn this_run_exclusion(name: &str, reason: &str) -> String {
    format!("{name}:{reason}")
}

/// Load live `selection-attempts/*.json` rows for same-run reselect.
///
/// A well-named `*.attempt-<n>.json` file that fails the authenticated bounded
/// read fails the this-run merge closed. Junk names that only look similar, and
/// parse or assignment/ordinal binding failures, become recorded exclusions
/// with the same `{source}:{reason}` shape as frozen history. Non-json names
/// stay soft-skipped. Corrupt bytes never become an `OutcomeRecord`.
pub(super) fn load_this_run_attempt_evidence(run_dir: &Path) -> Result<ThisRunAttemptLoad> {
    let attempts_dir = run_dir.join(ATTEMPT_EVIDENCE_DIR);
    let entries = match std::fs::read_dir(&attempts_dir) {
        Ok(entries) => entries,
        Err(_) => {
            return Ok(ThisRunAttemptLoad {
                evidence: Vec::new(),
                exclusions: Vec::new(),
            });
        }
    };
    let mut rows = Vec::new();
    let mut exclusions = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|extension| extension.to_str()) != Some("json") {
            continue;
        }
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        let Some((assignment, ordinal)) = this_run_attempt_name_parts(name) else {
            continue;
        };
        let Ok(ordinal) = ordinal.parse::<usize>() else {
            exclusions.push(this_run_exclusion(name, "invalid_attempt_name"));
            continue;
        };
        let bytes = read_bounded_regular_file_nofollow(&path, THIS_RUN_ATTEMPT_EVIDENCE_MAX_BYTES)
            .with_context(|| {
                format!("this-run attempt evidence '{name}' failed authenticated bounded read")
            })?;
        let Ok(evidence) = serde_json::from_slice::<AttemptOutcomeEvidence>(&bytes) else {
            exclusions.push(this_run_exclusion(name, "invalid_attempt"));
            continue;
        };
        if evidence.attempt == 0
            || evidence.attempt != ordinal
            || evidence.assignment_id != assignment
        {
            exclusions.push(this_run_exclusion(name, "invalid_attempt_binding"));
            continue;
        }
        rows.push(evidence);
    }
    rows.sort_by(|left, right| {
        (&left.assignment_id, left.attempt).cmp(&(&right.assignment_id, right.attempt))
    });
    exclusions.sort();
    Ok(ThisRunAttemptLoad {
        evidence: rows,
        exclusions,
    })
}

pub(super) fn load_this_run_outcome_records(run_dir: &Path) -> Result<ThisRunOutcomeLoad> {
    let load = load_this_run_attempt_evidence(run_dir)?;
    let (amplification, amp_exclusions) = load_this_run_amplification_evidence(run_dir)?;
    let (lineage, lineage_exclusions) = load_this_run_lineage_evidence(run_dir)?;
    let linked = compute_linked_planner_amplification_with_parents(
        &load.evidence,
        &lineage,
        &BTreeMap::new(),
        &BTreeMap::new(),
    );
    let mut records = load
        .evidence
        .iter()
        .filter_map(|row| match row.parent_result {
            Some(OutcomeResult::Accepted | OutcomeResult::Rejected) => {
                let key = (row.run_id.clone(), row.assignment_id.clone(), row.attempt);
                let resolved_amp = if linked.linked_parents.contains(&key) {
                    linked.telemetry.get(&key).cloned()
                } else {
                    amplification.get(&key).cloned()
                };
                project_numeric_row_with_amplification(row, resolved_amp)
            }
            Some(OutcomeResult::Blocked) | None => None,
        })
        .collect::<Vec<_>>();
    records.sort_by(|left, right| left.attempt_id.cmp(&right.attempt_id));
    let mut exclusions = load.exclusions;
    exclusions.extend(amp_exclusions);
    exclusions.extend(lineage_exclusions);
    exclusions.sort();
    Ok(ThisRunOutcomeLoad {
        records,
        exclusions,
    })
}

fn observed_conflict_counts_from_final_report(
    report: &SupervisorFinalReport,
) -> BTreeMap<String, u32> {
    let mut seen_denial_ids = BTreeSet::new();
    let mut counts = BTreeMap::<String, u32>::new();
    let is_conflict_denial = |denial: &crate::gate_denial::GateDenial| {
        matches!(
            denial.reason,
            crate::gate_denial::GateDenialReason::ClaimConflict
                | crate::gate_denial::GateDenialReason::MergeRemediation {
                    blocker: crate::merge::ApplyBlocker::ApplyCheckFailed
                        | crate::merge::ApplyBlocker::StaleBase
                        | crate::merge::ApplyBlocker::PrimaryStateChanged,
                }
        )
    };
    for orchestrator in &report.orchestrator_reports {
        for denial in &orchestrator.gate_denials {
            if is_conflict_denial(denial) && seen_denial_ids.insert(denial.denial_id.clone()) {
                *counts.entry(orchestrator.id.clone()).or_default() += 1;
            }
        }
    }
    for denial in &report.gate_denials {
        if is_conflict_denial(denial) && seen_denial_ids.insert(denial.denial_id.clone()) {
            *counts.entry(denial.context.owner.clone()).or_default() += 1;
        }
    }
    counts
}

type AttemptAmplificationKey = (String, String, usize);
type ThisRunAmplificationLoad = (
    BTreeMap<AttemptAmplificationKey, PlannerAmplificationTelemetry>,
    Vec<String>,
);
type ThisRunLineageLoad = (
    BTreeMap<AttemptAmplificationKey, AttemptLineageEvidence>,
    Vec<String>,
);

fn load_this_run_lineage_evidence(run_dir: &Path) -> Result<ThisRunLineageLoad> {
    let attempts_dir = run_dir.join(ATTEMPT_EVIDENCE_DIR);
    let entries = match std::fs::read_dir(&attempts_dir) {
        Ok(entries) => entries,
        Err(_) => return Ok((BTreeMap::new(), Vec::new())),
    };
    let mut lineage_map = BTreeMap::new();
    let mut exclusions = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("json") {
            continue;
        }
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        let Some((assignment, ordinal)) = attempt_lineage_name_parts(name) else {
            continue;
        };
        let Ok(ordinal) = ordinal.parse::<usize>() else {
            exclusions.push(this_run_exclusion(name, "invalid_lineage_name"));
            continue;
        };
        let bytes = read_bounded_regular_file_nofollow(&path, THIS_RUN_ATTEMPT_EVIDENCE_MAX_BYTES)
            .with_context(|| {
                format!("this-run lineage evidence '{name}' failed authenticated bounded read")
            })?;
        let Ok(evidence) = serde_json::from_slice::<AttemptLineageEvidence>(&bytes) else {
            exclusions.push(this_run_exclusion(name, "invalid_lineage"));
            continue;
        };
        if evidence.version != ATTEMPT_LINEAGE_VERSION
            || evidence.attempt == 0
            || evidence.attempt != ordinal
            || evidence.assignment_id != assignment
        {
            exclusions.push(this_run_exclusion(name, "invalid_lineage_binding"));
            continue;
        }
        lineage_map.insert(
            (
                evidence.run_id.clone(),
                evidence.assignment_id.clone(),
                evidence.attempt,
            ),
            evidence,
        );
    }
    exclusions.sort();
    Ok((lineage_map, exclusions))
}

fn load_this_run_amplification_evidence(run_dir: &Path) -> Result<ThisRunAmplificationLoad> {
    let attempts_dir = run_dir.join(ATTEMPT_EVIDENCE_DIR);
    let entries = match std::fs::read_dir(&attempts_dir) {
        Ok(entries) => entries,
        Err(_) => return Ok((BTreeMap::new(), Vec::new())),
    };
    let mut telemetry_map = BTreeMap::new();
    let mut exclusions = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("json") {
            continue;
        }
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        let Some((assignment, ordinal)) = attempt_amplification_name_parts(name) else {
            continue;
        };
        let Ok(ordinal) = ordinal.parse::<usize>() else {
            exclusions.push(this_run_exclusion(name, "invalid_amplification_name"));
            continue;
        };
        let bytes = read_bounded_regular_file_nofollow(&path, THIS_RUN_ATTEMPT_EVIDENCE_MAX_BYTES)
            .with_context(|| {
                format!(
                    "this-run amplification evidence '{name}' failed authenticated bounded read"
                )
            })?;
        let Ok(evidence) = serde_json::from_slice::<AttemptAmplificationEvidence>(&bytes) else {
            exclusions.push(this_run_exclusion(name, "invalid_amplification"));
            continue;
        };
        if evidence.version != ATTEMPT_AMPLIFICATION_VERSION
            || evidence.attempt == 0
            || evidence.attempt != ordinal
            || evidence.assignment_id != assignment
            || evidence.telemetry.validate().is_err()
        {
            exclusions.push(this_run_exclusion(name, "invalid_amplification_binding"));
            continue;
        }
        telemetry_map.insert(
            (evidence.run_id, evidence.assignment_id, evidence.attempt),
            evidence.telemetry,
        );
    }
    exclusions.sort();
    Ok((telemetry_map, exclusions))
}

#[cfg(test)]
pub(super) fn test_trusted_grok_parent_auditor_external_run(
    command: &crate::external_agent::ExternalAgentCommand,
    microunits: u64,
    cost_usd_ticks: u64,
) -> ExternalAgentRun {
    let mut external_run = super::tests::injected_verified_run(command);
    external_run.grok_acp_parent_evidence = Some(GrokAcpParentEvidence {
        protocol: "grok_acp_stdio".to_string(),
        session_id: "trusted-parent-auditor-session".to_string(),
        requested_model: None,
        requested_effort: None,
        client_resolved_model: GrokAcpParentResolvedField::Known("grok-code-fast-1".to_string()),
        client_resolved_effort: GrokAcpParentResolvedField::Known("high".to_string()),
        resolution_status: "complete".to_string(),
        terminal_usage: None,
        native_cost_equivalent_microunits: GrokAcpNativeCostEquivalent::Known {
            cost_usd_ticks,
            microunits,
        },
        permission_escalation_refused: false,
        structured_output: None,
        structured_output_error: None,
        final_text: None,
        stop_reason: None,
    });
    external_run
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::external_agent::{
        CodexParentEvidence, CodexParentResolvedField, CodexParentTurnUsage,
        CodexServerRerouteEvidence,
    };
    use crate::selection::{
        AuthorityRole, Boundedness, ContextSize, ReasoningEffort, RiskLevel, TaskHorizon,
    };

    fn fixture() -> AttemptOutcomeEvidence {
        let candidate = CandidateKey {
            account_id: None,
            runtime: "codex".to_string(),
            model: "fixture-model".to_string(),
            effort: ReasoningEffort::High,
        };
        AttemptOutcomeEvidence {
            pricing: Vec::new(),
            version: ATTEMPT_EVIDENCE_VERSION,
            run_id: "run-1".to_string(),
            assignment_id: "assignment-1".to_string(),
            attempt: 1,
            verified_execution: true,
            selection: Some(AttemptSelectionBinding {
                role: AgentRole::Worker,
                event_assignment_id: None,
                event_attempt: 0,
                normalized_input_sha256: "fixture-digest".to_string(),
                task: TaskProfile {
                    task_class: "localized_code_change".to_string(),
                    risk: RiskLevel::Medium,
                    boundedness: Boundedness::Bounded,
                    context: ContextSize::Medium,
                    horizon: TaskHorizon::Medium,
                    authority_role: AuthorityRole::TerminalLeaf,
                },
                assignment_shape_identity: None,
                requested_candidate: candidate.clone(),
            }),
            requested_runtime: "codex".to_string(),
            requested_model: Some("fixture-model".to_string()),
            requested_effort: Some("high".to_string()),
            model_basis: None,
            effort_basis: None,
            observed_candidate: Some(candidate),
            parent_result: Some(OutcomeResult::Accepted),
            parent_cause: Some(FINAL_PARENT_ASSIGNMENT_REVIEW_CAUSE.to_string()),
            failure_class: None,
            quality_failure_mode: None,
            costs: AttemptAttributableCosts {
                execution_cost_microunits: Some(5),
                review_cost_microunits: Some(2),
                rework_cost_microunits: Some(0),
                rereview_cost_microunits: Some(0),
                environment_cost_microunits: Some(0),
            },
            parent_phase_continuation: None,
        }
    }

    #[test]
    fn capacity_retry_is_an_authenticated_environment_outcome() {
        let mut row = fixture();
        row.parent_result = Some(OutcomeResult::Rejected);
        row.parent_cause = Some(PARENT_CAPACITY_RETRY_CAUSE.to_string());
        row.failure_class = Some(FailureClass::Environment);
        assert!(parent_result_is_live_authenticated_stamp(&row));
        let record = serde_json::to_value(&row).unwrap();
        assert_eq!(record["failure_class"], "environment");
        assert!(record["parent_cause"]
            .as_str()
            .unwrap()
            .contains("bounded_delay_then_reselect"));
    }

    #[test]
    fn outcome_exports_retain_settled_contract_and_unpriced_costs() -> Result<()> {
        for priced in [true, false] {
            let (_temp, repo) = super::super::tests::injected_repository();
            let run_id = RunId::new(if priced {
                "priced-outcome"
            } else {
                "unpriced-outcome"
            })?;
            let mut writer = ArtifactRunWriter::reserve(
                &repo,
                RunArtifactFamily::Supervise,
                run_id.clone(),
                "mars-supervise",
            )?;
            let mut journal = None;
            let mut kpis = AutonomyKpiCollector::default();
            let artifacts = Mutex::new(SharedSupervisorArtifacts {
                writer: &mut writer,
                journal: &mut journal,
                autonomy_kpis: &mut kpis,
                checkpoint: None,
            });
            let mut plan: SupervisorPlan = serde_json::from_value(json!({}))?;
            plan.model_pricing.insert(
                "fixture-model".to_string(),
                ModelPricing {
                    input_usd_per_million_tokens: 99.0,
                    output_usd_per_million_tokens: 99.0,
                },
            );
            let mut ledger = RunBudgetLedger::new(RunBudgetLimits::default())?;
            operator_pricing::synthetic_ledger(&plan, &mut ledger);
            let provenance = ledger.report()?.pricing_contract;
            let reserve_charge = |role| -> Result<BudgetReservation> {
                let BudgetAdmission::Admitted { reservation, .. } =
                    ledger.reserve(BudgetReservationRequest {
                        role,
                        tokens: 10,
                        cost_usd: Some(0.5),
                    })?
                else {
                    panic!("reservation")
                };
                ledger.reconcile_priced_dispatch(
                    reservation.id,
                    UsageMeasurement::Reliable {
                        tokens: 10,
                        cost_usd: priced.then_some(0.125),
                    },
                    Some("codex"),
                    Some(ChargePricing {
                        basis: if priced {
                            ChargePricingBasis::OperatorContractEstimate
                        } else {
                            ChargePricingBasis::Unpriced
                        },
                        contract: provenance.clone(),
                        runtime: Some("codex".to_string()),
                        model: priced.then(|| "fixture-model".to_string()),
                    }),
                )?;
                Ok(reservation)
            };
            let worker = reserve_charge(AgentRole::Worker)?;
            let mut row = record_child_attempt_outcome_with_account_observe(
                &artifacts,
                &run_id,
                "assignment-1",
                1,
                AgentRole::Worker,
                &[],
                &[],
                "codex",
                Some("fixture-model"),
                Some("high"),
                true,
                false,
                SupervisorExecutionRuntime::Verified,
                None,
                &plan.model_pricing,
                None,
                None,
                Some((&ledger, worker.id)),
            )?;
            assert_eq!(
                row.costs.execution_cost_microunits,
                priced.then_some(12_500)
            );
            assert_eq!(row.pricing[0].pricing.contract, provenance);
            assert_eq!(row.pricing[0].pricing.model.is_some(), priced);
            let auditor = reserve_charge(AgentRole::Auditor)?;
            let mut review = ParentWorkerAttemptReviewCostBinding::bind(
                "assignment-1",
                1,
                ParentDispatchedReviewCycleSlot::FirstCycle,
            );
            review.begin_stacked_parent_review_lenses(1);
            review.observe_settled_parent_auditor(&ledger, auditor.id, None)?;
            persist_worker_attempt_review_cost(&artifacts, &review, &mut row)?;
            assert_eq!(row.costs.review_cost_microunits, priced.then_some(12_500));
            assert_eq!(row.pricing[1].phase, OutcomeCostPhase::Review);
            let fixture = fixture();
            row.selection = fixture.selection;
            row.observed_candidate = fixture.observed_candidate;
            row.parent_result = Some(OutcomeResult::Accepted);
            row.costs.environment_cost_microunits = Some(0);
            let projected = outcome_record_from_this_run_attempt(&row);
            if priced {
                let projected = projected.expect("complete numeric outcome");
                assert_eq!(projected.pricing, row.pricing);
                let mut json = serde_json::to_value(&projected)?;
                let decoded: OutcomeRecord = serde_json::from_value(json.clone())?;
                assert_eq!(decoded, projected);
                json.as_object_mut().unwrap().remove("pricing");
                assert!(serde_json::from_value::<OutcomeRecord>(json)?
                    .pricing
                    .is_empty());
            } else {
                assert!(
                    projected.is_none(),
                    "unknown cost cannot become numeric zero"
                );
            }
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn antigravity_production_recorder_with_unpriced_settlement_preserves_dated_plan_cost(
    ) -> Result<()> {
        for with_dated_pricing in [true, false] {
            let (_temp, repo) = super::super::tests::injected_repository();
            let run_id = RunId::new(if with_dated_pricing {
                "agy-priced-settlement"
            } else {
                "agy-unpriced-settlement"
            })?;
            let mut writer = ArtifactRunWriter::reserve(
                &repo,
                RunArtifactFamily::Supervise,
                run_id.clone(),
                "mars-supervise",
            )?;
            let mut journal = None;
            let mut kpis = AutonomyKpiCollector::default();
            let artifacts = Mutex::new(SharedSupervisorArtifacts {
                writer: &mut writer,
                journal: &mut journal,
                autonomy_kpis: &mut kpis,
                checkpoint: None,
            });
            let mut plan: SupervisorPlan = serde_json::from_value(json!({}))?;
            plan.model_pricing.insert(
                "unrelated-model".to_string(),
                ModelPricing {
                    input_usd_per_million_tokens: 1.0,
                    output_usd_per_million_tokens: 1.0,
                },
            );
            if with_dated_pricing {
                plan.model_pricing.insert(
                    "gemini-4-carbon-medium".to_string(),
                    ModelPricing {
                        input_usd_per_million_tokens: 0.75,
                        output_usd_per_million_tokens: 3.0,
                    },
                );
            }
            let mut ledger = RunBudgetLedger::new(RunBudgetLimits::default())?;
            operator_pricing::synthetic_ledger(&plan, &mut ledger);
            let provenance = ledger.report()?.pricing_contract;
            let BudgetAdmission::Admitted { reservation, .. } =
                ledger.reserve(BudgetReservationRequest {
                    role: AgentRole::Worker,
                    tokens: 60_000,
                    cost_usd: None,
                })?
            else {
                panic!("reservation")
            };
            // Production settlement leaves Antigravity cost_usd=None (unpriced stream).
            ledger.reconcile_priced_dispatch(
                reservation.id,
                UsageMeasurement::Reliable {
                    tokens: 60_000,
                    cost_usd: None,
                },
                Some("antigravity"),
                Some(ChargePricing {
                    basis: ChargePricingBasis::Unpriced,
                    contract: provenance,
                    runtime: Some("antigravity".to_string()),
                    model: Some("gemini-4-carbon-medium".to_string()),
                }),
            )?;

            let stream_bytes = [
                json!({
                    "event": "init",
                    "conversation_id": "conv-prod-1",
                    "init": {
                        "model": "gemini-4-carbon-medium",
                        "cwd": repo.display().to_string(),
                        "tools": ["replace_file_content"]
                    }
                })
                .to_string(),
                json!({
                    "event": "result",
                    "result": {
                        "conversation_id": "conv-prod-1",
                        "status": "SUCCESS",
                        "response": "{\"status\":\"succeeded\"}",
                        "usage": {
                            "input_tokens": 50_000,
                            "output_tokens": 10_000,
                            "total_tokens": 60_000
                        }
                    }
                })
                .to_string(),
            ]
            .join("\n")
            .into_bytes();
            let mut stdout = crate::external_agent::CapturedOutput::from_captured_bytes_for_test(
                &crate::process_runner::CapturedBytes::from_bytes_for_test(stream_bytes),
            );
            stdout.target_launch_attempted = true;
            let run = ExternalAgentRun {
                command: vec!["/usr/local/bin/agy".to_string()],
                cwd: repo.clone(),
                timeout_seconds: 30,
                exit_code: Some(0),
                duration_ms: 100,
                timed_out: false,
                process_tree: Some(crate::process_runner::ProcessTreeEvidence::VerifiedEmpty(
                    crate::process_runner::ContainmentBackend::SystemdUserService,
                )),
                side_effects: Some(
                    crate::process_runner::SideEffectConfinementEvidence::Verified(
                        crate::process_runner::SideEffectConfinementProfileKind::ExternalCodex,
                    ),
                ),
                publishable: true,
                program_trust: crate::external_agent::ExternalProgramTrust::ExplicitCustom,
                codex_permissions: None,
                stdout,
                stderr: crate::external_agent::CapturedOutput::default(),
                error: None,
                output_last_message: Some(b"{\"status\":\"succeeded\"}".to_vec()),
                grok_stream_usage_evidence: None,
                grok_acp_parent_evidence: None,
                cursor_managed_parent_evidence: None,
                codex_parent_evidence: None,
            };

            let row = record_child_attempt_outcome_with_account_observe(
                &artifacts,
                &run_id,
                "agy-worker-1",
                1,
                AgentRole::Worker,
                &[],
                &[],
                "antigravity",
                Some("gemini-4-carbon-medium"),
                Some("medium"),
                true,
                false,
                SupervisorExecutionRuntime::Verified,
                Some(&run),
                &plan.model_pricing,
                None,
                None,
                Some((&ledger, reservation.id)),
            )?;
            // 50k * 0.75/1M + 10k * 3.0/1M = $0.0675 * 100,000 = 6,750 microunits.
            assert_eq!(
                row.costs.execution_cost_microunits,
                with_dated_pricing.then_some(6_750)
            );
        }
        Ok(())
    }

    #[test]
    fn antigravity_parent_attempt_omits_observed_candidate_without_rendered_effort_or_served_model(
    ) -> Result<()> {
        let temp = tempfile::tempdir()?;
        let stream_bytes = [
            json!({
                "event": "init",
                "conversation_id": "conv-obs-1",
                "init": {
                    "model": "gemini-4-carbon-medium",
                    "cwd": temp.path().display().to_string(),
                    "tools": ["replace_file_content"]
                }
            })
            .to_string(),
            json!({
                "event": "result",
                "result": {
                    "conversation_id": "conv-obs-1",
                    "status": "SUCCESS",
                    "response": "{\"status\":\"succeeded\"}",
                    "usage": {
                        "input_tokens": 50_000,
                        "output_tokens": 10_000,
                        "total_tokens": 60_000
                    }
                }
            })
            .to_string(),
        ]
        .join("\n")
        .into_bytes();
        let mut stdout = crate::external_agent::CapturedOutput::from_captured_bytes_for_test(
            &crate::process_runner::CapturedBytes::from_bytes_for_test(stream_bytes),
        );
        stdout.target_launch_attempted = true;
        let run = ExternalAgentRun {
            command: vec!["/usr/local/bin/agy".to_string()],
            cwd: temp.path().to_path_buf(),
            timeout_seconds: 30,
            exit_code: Some(0),
            duration_ms: 100,
            timed_out: false,
            process_tree: None,
            side_effects: None,
            publishable: true,
            program_trust: crate::external_agent::ExternalProgramTrust::ExplicitCustom,
            codex_permissions: None,
            stdout,
            stderr: crate::external_agent::CapturedOutput::default(),
            error: None,
            output_last_message: Some(b"{\"status\":\"succeeded\"}".to_vec()),
            grok_stream_usage_evidence: None,
            grok_acp_parent_evidence: None,
            cursor_managed_parent_evidence: None,
            codex_parent_evidence: None,
        };
        let mut pricing = BTreeMap::new();
        pricing.insert(
            "gemini-4-carbon-medium".to_string(),
            ModelPricing {
                input_usd_per_million_tokens: 0.75,
                output_usd_per_million_tokens: 3.0,
            },
        );
        let (observed_candidate, cost) = observe_antigravity_parent_attempt(
            &run,
            AgentRole::Worker,
            Some("gemini-4-carbon-medium"),
            &pricing,
            None,
        );
        assert!(observed_candidate.is_none());
        assert_eq!(cost, Some(6_750));

        // Legacy version-1 Antigravity rows that still carry an observed_candidate
        // synthesized from requested effort and init.model must be excluded from
        // numeric calibration projection.
        let mut legacy_row = fixture();
        let legacy_candidate = CandidateKey {
            account_id: None,
            runtime: "antigravity".to_string(),
            model: "gemini-4-carbon-medium".to_string(),
            effort: ReasoningEffort::Medium,
        };
        legacy_row.requested_runtime = "antigravity".to_string();
        legacy_row.requested_model = Some("gemini-4-carbon-medium".to_string());
        legacy_row.requested_effort = Some("medium".to_string());
        legacy_row.observed_candidate = Some(legacy_candidate.clone());
        legacy_row
            .selection
            .as_mut()
            .expect("selection")
            .requested_candidate = legacy_candidate;
        assert!(project_numeric_row(&legacy_row).is_none());
        Ok(())
    }

    #[test]
    fn assignment_shape_identity_is_optional_and_preserved_without_inference() -> Result<()> {
        let legacy = fixture();
        let wire = serde_json::to_value(&legacy)?;
        assert!(wire["selection"].get("assignment_shape_identity").is_none());
        let decoded: AttemptOutcomeEvidence = serde_json::from_value(wire)?;
        assert!(decoded
            .selection
            .unwrap()
            .assignment_shape_identity
            .is_none());
        let mut bound = legacy;
        bound.selection.as_mut().unwrap().assignment_shape_identity =
            Some(crate::selection::AssignmentShapeIdentity::v1("a".repeat(64)).unwrap());
        let decoded: AttemptOutcomeEvidence = serde_json::from_slice(&serde_json::to_vec(&bound)?)?;
        assert_eq!(decoded, bound);
        let mut wire = serde_json::to_value(&bound)?;
        wire["selection"]["assignment_shape_identity"]["version"] = serde_json::json!(2);
        assert!(serde_json::from_value::<AttemptOutcomeEvidence>(wire).is_err());
        assert!(crate::selection::AssignmentShapeIdentity::v1("not-a-digest".into()).is_err());
        Ok(())
    }

    #[test]
    fn assignment_identity_flows_from_dispatch_to_history_and_cost_cohorts() -> Result<()> {
        let mut input = crate::selection::selection_test_base_input();
        let identity = crate::selection::AssignmentShapeIdentity::v1("c".repeat(64)).unwrap();
        input.assignment_shape_identity = Some(identity.clone());
        let provenance = crate::selection::select(&input)?;
        let event = SupervisorSelectionEvent {
            assignment_id: Some("assignment-1".into()),
            parent_assignment_id: None,
            attempt: 0,
            role: AgentRole::Worker,
            primary_cause: SupervisorSelectionEventCause::Initial,
            provenance,
        };
        let binding = selection_binding_for_attempt(
            AgentRole::Worker,
            "assignment-1",
            1,
            std::slice::from_ref(&event),
            &[],
        )
        .context("assignment binding")?;
        assert_eq!(binding.assignment_shape_identity, Some(identity.clone()));
        let mut evidence = fixture();
        evidence.requested_runtime = binding.requested_candidate.runtime.clone();
        evidence.requested_model = Some(binding.requested_candidate.model.clone());
        evidence.requested_effort = Some(binding.requested_candidate.effort.as_str().into());
        evidence.observed_candidate = Some(binding.requested_candidate.clone());
        evidence.selection = Some(binding);
        let row = project_numeric_row(&evidence).context("projected history")?;
        assert_eq!(row.assignment_shape_identity, Some(identity.clone()));
        let frozen = FrozenOutcomeHistory {
            provenance: crate::selection::AuthenticatedOutcomeHistoryProvenance {
                snapshot_sha256: "d".repeat(64),
                source_digests: Vec::new(),
                exclusions: Vec::new(),
                projected_attempt_count: 1,
            },
            rows: vec![row],
            transition_calibration: AuthenticatedTransitionCalibration::default(),
        };
        assert_eq!(
            frozen
                .outcomes_for_shape(&input.task, Some(&identity))
                .len(),
            1
        );
        assert!(frozen.outcomes_for(&input.task).is_empty());
        assert!(frozen
            .outcomes_for_shape(
                &input.task,
                Some(&crate::selection::AssignmentShapeIdentity::v1("e".repeat(64)).unwrap())
            )
            .is_empty());
        let record = super::super::accepted_task_cost::attempt_cost_record(
            evidence.selection,
            evidence.costs,
            evidence.parent_result,
        );
        let cohorts = super::super::accepted_task_cost::rollup_selection_cost_cohorts(&[record])?;
        assert_eq!(cohorts.lanes.len(), 1);
        assert_eq!(cohorts.lanes[0].lane.assignment_shape_identity, identity);
        Ok(())
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum AuthenticatedFixtureMode {
        Initial,
        DebugOverride,
        AssignmentDegrade,
        AuditorRetry,
        TerminalAccept,
    }

    fn write_authenticated_fixture(
        repo: &Path,
        run_name: &str,
        accepted: bool,
        duplicate: bool,
        synthetic: bool,
        foreign_report: bool,
        mode: AuthenticatedFixtureMode,
    ) -> Result<()> {
        let run_id = RunId::new(run_name)?;
        let decision = crate::selection::select(&crate::selection::selection_test_base_input())?;
        let selected = decision
            .choice
            .as_ref()
            .context("fixture selector choice")?;
        let mut evidence = fixture();
        evidence.run_id = run_name.to_string();
        evidence.verified_execution = !synthetic;
        evidence.selection = Some(AttemptSelectionBinding {
            role: AgentRole::Worker,
            event_assignment_id: None,
            event_attempt: 0,
            normalized_input_sha256: decision.input_digests.normalized_input.value.clone(),
            task: decision.normalized_task.clone(),
            assignment_shape_identity: None,
            requested_candidate: selected.candidate.clone(),
        });
        evidence.requested_runtime = selected.candidate.runtime.clone();
        evidence.requested_model = Some(selected.candidate.model.clone());
        evidence.requested_effort = Some(
            match selected.candidate.effort {
                ReasoningEffort::None => "none",
                ReasoningEffort::Minimal => "minimal",
                ReasoningEffort::Low => "low",
                ReasoningEffort::Medium => "medium",
                ReasoningEffort::High => "high",
                ReasoningEffort::Xhigh => "xhigh",
                ReasoningEffort::Max => "max",
                ReasoningEffort::Ultra => "ultra",
            }
            .to_string(),
        );
        evidence.observed_candidate = Some(selected.candidate.clone());
        evidence.parent_result = None;
        evidence.parent_cause = None;
        let mut profile: RoleEconomicsProfile = serde_json::from_str(include_str!(
            "../../tests/fixtures/supervise/supervisor-final-economics-v4.json"
        ))?;
        let initial_event = SupervisorSelectionEvent {
            assignment_id: (mode == AuthenticatedFixtureMode::AssignmentDegrade)
                .then(|| "assignment-1".to_string()),
            parent_assignment_id: None,
            attempt: 0,
            role: AgentRole::Worker,
            primary_cause: match mode {
                AuthenticatedFixtureMode::Initial
                | AuthenticatedFixtureMode::AuditorRetry
                | AuthenticatedFixtureMode::TerminalAccept => {
                    SupervisorSelectionEventCause::Initial
                }
                AuthenticatedFixtureMode::DebugOverride => {
                    SupervisorSelectionEventCause::DebugOverride
                }
                AuthenticatedFixtureMode::AssignmentDegrade => {
                    SupervisorSelectionEventCause::BudgetDegrade
                }
            },
            provenance: decision,
        };
        evidence.selection = selection_binding_for_attempt(
            AgentRole::Worker,
            "assignment-1",
            1,
            if mode == AuthenticatedFixtureMode::AssignmentDegrade {
                std::slice::from_ref(&initial_event)
            } else {
                &[]
            },
            std::slice::from_ref(&initial_event),
        );
        profile
            .execution
            .as_mut()
            .context("fixture execution")?
            .selection_decisions = vec![initial_event];
        if mode == AuthenticatedFixtureMode::AuditorRetry {
            let execution = profile.execution.as_mut().context("fixture execution")?;
            let mut retry_event = execution.selection_decisions[0].clone();
            retry_event.assignment_id = Some("assignment-1".to_string());
            retry_event.attempt = 2;
            retry_event.primary_cause = SupervisorSelectionEventCause::Retry;
            execution.selection_decisions.push(retry_event);
        }
        let mut assignment: OrchestratorReviewReport = serde_json::from_str(
            &super::super::tests::sample_child_report_json("assignment-1"),
        )?;
        assignment.role = AgentRole::Worker;
        assignment.accepted = accepted;
        assignment.rejected = !accepted;
        assignment.status = if accepted {
            ReviewStatus::Succeeded
        } else {
            ReviewStatus::Failed
        };
        let mut report = super::super::tests::artifact_test_final_report(&run_id);
        report.runtime = SupervisorRuntime::Codex;
        report.publishable = accepted;
        report.success = accepted;
        report.accepted = accepted;
        report.rejected = !accepted;
        report.status = assignment.status;
        report.role_economics_profile = Some(profile);
        report.orchestrator_reports = vec![assignment];
        if foreign_report {
            report.repo = PathBuf::from("foreign-repository");
        }
        let mut writer = ArtifactRunWriter::reserve(
            repo,
            RunArtifactFamily::Supervise,
            run_id,
            "mars-supervise",
        )?;
        if mode == AuthenticatedFixtureMode::AuditorRetry {
            evidence.parent_result = Some(OutcomeResult::Rejected);
            evidence.parent_cause = Some(PARENT_AUDITOR_AUTHORIZED_RETRY_CAUSE.to_string());
        }
        if mode == AuthenticatedFixtureMode::TerminalAccept {
            evidence.parent_result = Some(OutcomeResult::Accepted);
            evidence.parent_cause = Some(FINAL_PARENT_ASSIGNMENT_REVIEW_CAUSE.to_string());
        }
        writer.write_json(
            Path::new("selection-attempts/assignment-1.attempt-1.json"),
            &evidence,
            ArtifactFileDisposition::PrivateEvidence,
        )?;
        if mode == AuthenticatedFixtureMode::AuditorRetry {
            let mut second = evidence.clone();
            second.attempt = 2;
            second.selection = selection_binding_for_attempt(
                AgentRole::Worker,
                "assignment-1",
                2,
                &report
                    .role_economics_profile
                    .as_ref()
                    .and_then(|profile| profile.execution.as_ref())
                    .context("fixture execution")?
                    .selection_decisions,
                &[],
            );
            second.parent_result = None;
            second.parent_cause = None;
            writer.write_json(
                Path::new("selection-attempts/assignment-1.attempt-2.json"),
                &second,
                ArtifactFileDisposition::PrivateEvidence,
            )?;
        }
        if duplicate {
            writer.write_json(
                Path::new("selection-attempts/duplicate.json"),
                &evidence,
                ArtifactFileDisposition::PrivateEvidence,
            )?;
        }
        let final_relative = RunArtifactFamily::Supervise.final_report_relative_path();
        writer.write_json(
            &final_relative,
            &report,
            ArtifactFileDisposition::Publishable,
        )?;
        writer.finalize(&final_relative, false)?;
        Ok(())
    }

    #[test]
    fn authenticated_accepted_and_rejected_attempts_project_and_freeze() -> Result<()> {
        let (_temp, repo) = super::super::tests::injected_repository();
        write_authenticated_fixture(
            &repo,
            "accepted-history",
            true,
            false,
            false,
            false,
            AuthenticatedFixtureMode::Initial,
        )?;
        write_authenticated_fixture(
            &repo,
            "rejected-history",
            false,
            false,
            false,
            false,
            AuthenticatedFixtureMode::Initial,
        )?;
        let current = RunId::new("next-run")?;
        let frozen = load_frozen_outcome_history(&repo, &current)?;
        assert_eq!(frozen.rows.len(), 2);
        assert!(frozen
            .rows
            .iter()
            .any(|row| row.result == OutcomeResult::Accepted));
        assert!(frozen
            .rows
            .iter()
            .any(|row| row.result == OutcomeResult::Rejected));
        assert_eq!(frozen.provenance.projected_attempt_count, 2);
        assert_eq!(frozen.provenance.source_digests.len(), 2);
        write_authenticated_fixture(
            &repo,
            "later-history",
            true,
            false,
            false,
            false,
            AuthenticatedFixtureMode::Initial,
        )?;
        assert_eq!(frozen.rows.len(), 2);
        let later = load_frozen_outcome_history(&repo, &current)?;
        assert_eq!(later.rows.len(), 3);
        assert_ne!(
            frozen.provenance.snapshot_sha256,
            later.provenance.snapshot_sha256
        );
        Ok(())
    }

    #[test]
    fn authenticated_exact_bound_outcome_changes_existing_selector_score() -> Result<()> {
        let (_temp, repo) = super::super::tests::injected_repository();
        write_authenticated_fixture(
            &repo,
            "selector-influence-history",
            true,
            false,
            false,
            false,
            AuthenticatedFixtureMode::Initial,
        )?;
        let frozen = load_frozen_outcome_history(&repo, &RunId::new("next-run")?)?;
        let mut input = crate::selection::selection_test_base_input();
        let baseline = crate::selection::select(&input)?;
        let candidate = baseline
            .choice
            .as_ref()
            .context("baseline choice")?
            .candidate
            .clone();
        input.outcomes = frozen.outcomes_for(&input.task);
        assert_eq!(input.outcomes.len(), 1);
        assert_eq!(input.outcomes[0].candidate, candidate);
        let with_history = crate::selection::select(&input)?;
        let score_for = |decision: &crate::selection::SelectionProvenance| {
            decision
                .candidate_set
                .iter()
                .find(|item| item.candidate == candidate)
                .and_then(|item| item.score.as_ref())
                .map(|score| score.expected_total_cost_per_accepted_task_microunits)
        };
        assert_ne!(score_for(&baseline), score_for(&with_history));
        assert_ne!(
            baseline.input_digests.normalized_input.value,
            with_history.input_digests.normalized_input.value
        );
        Ok(())
    }

    #[test]
    fn authenticated_auditor_retry_keeps_original_rejected_attempt() -> Result<()> {
        let (_temp, repo) = super::super::tests::injected_repository();
        write_authenticated_fixture(
            &repo,
            "auditor-retry-history",
            true,
            false,
            false,
            false,
            AuthenticatedFixtureMode::AuditorRetry,
        )?;
        let frozen = load_frozen_outcome_history(&repo, &RunId::new("next-run")?)?;
        assert_eq!(frozen.rows.len(), 2);
        assert_eq!(
            frozen.rows[0].attempt_id,
            "auditor-retry-history:assignment-1:1"
        );
        assert_eq!(frozen.rows[0].result, OutcomeResult::Rejected);
        assert_eq!(
            frozen.rows[1].attempt_id,
            "auditor-retry-history:assignment-1:2"
        );
        assert_eq!(frozen.rows[1].result, OutcomeResult::Accepted);
        assert!(!frozen
            .provenance
            .exclusions
            .iter()
            .any(|item| item.contains("superseded_attempt")));
        let reader = ArtifactRunReader::open(
            &repo,
            RunArtifactFamily::Supervise,
            &RunId::new("auditor-retry-history")?,
        )?;
        let first: AttemptOutcomeEvidence = serde_json::from_slice(
            &reader.read(Path::new("selection-attempts/assignment-1.attempt-1.json"))?,
        )?;
        assert_eq!(
            first.parent_cause.as_deref(),
            Some("parent_auditor_authorized_retry")
        );
        assert_eq!(first.selection, fixture_selection_for_row(&reader, &first)?);
        let second: AttemptOutcomeEvidence = serde_json::from_slice(
            &reader.read(Path::new("selection-attempts/assignment-1.attempt-2.json"))?,
        )?;
        assert_ne!(first.selection, second.selection);
        Ok(())
    }

    fn fixture_selection_for_row(
        reader: &ArtifactRunReader,
        row: &AttemptOutcomeEvidence,
    ) -> Result<Option<AttemptSelectionBinding>> {
        let report: SupervisorFinalReport = serde_json::from_slice(
            &reader.read(RunArtifactFamily::Supervise.final_report_relative_path())?,
        )?;
        let events = &report
            .role_economics_profile
            .as_ref()
            .and_then(|profile| profile.execution.as_ref())
            .context("fixture execution")?
            .selection_decisions;
        Ok(selection_binding_for_attempt(
            AgentRole::Worker,
            &row.assignment_id,
            row.attempt,
            events,
            events,
        ))
    }

    #[test]
    fn authenticated_degraded_first_attempt_uses_assignment_event_zero() -> Result<()> {
        let (_temp, repo) = super::super::tests::injected_repository();
        write_authenticated_fixture(
            &repo,
            "degraded-first-history",
            true,
            false,
            false,
            false,
            AuthenticatedFixtureMode::AssignmentDegrade,
        )?;
        let frozen = load_frozen_outcome_history(&repo, &RunId::new("next-run")?)?;
        assert_eq!(frozen.rows.len(), 1);
        assert_eq!(
            frozen.rows[0].attempt_id,
            "degraded-first-history:assignment-1:1"
        );
        assert!(!frozen
            .provenance
            .exclusions
            .iter()
            .any(|item| item.contains("selection_binding_mismatch")));
        Ok(())
    }

    #[test]
    fn authenticated_debug_override_binds_initial_choice() -> Result<()> {
        let (_temp, repo) = super::super::tests::injected_repository();
        write_authenticated_fixture(
            &repo,
            "debug-override-history",
            true,
            false,
            false,
            false,
            AuthenticatedFixtureMode::DebugOverride,
        )?;
        let frozen = load_frozen_outcome_history(&repo, &RunId::new("next-run")?)?;
        assert_eq!(frozen.rows.len(), 1);
        assert_eq!(
            frozen.rows[0].attempt_id,
            "debug-override-history:assignment-1:1"
        );
        assert_eq!(frozen.provenance.projected_attempt_count, 1);
        Ok(())
    }

    #[test]
    fn duplicate_synthetic_and_foreign_rows_cannot_enter_numeric_history() -> Result<()> {
        let (_temp, repo) = super::super::tests::injected_repository();
        write_authenticated_fixture(
            &repo,
            "duplicate-history",
            true,
            true,
            false,
            false,
            AuthenticatedFixtureMode::Initial,
        )?;
        write_authenticated_fixture(
            &repo,
            "synthetic-history",
            true,
            false,
            true,
            false,
            AuthenticatedFixtureMode::Initial,
        )?;
        write_authenticated_fixture(
            &repo,
            "foreign-history",
            true,
            false,
            false,
            true,
            AuthenticatedFixtureMode::Initial,
        )?;
        let frozen = load_frozen_outcome_history(&repo, &RunId::new("next-run")?)?;
        assert!(frozen.rows.is_empty());
        for reason in [
            "duplicate_attempt",
            "synthetic_execution",
            "invalid_or_simulation_source",
        ] {
            assert!(frozen
                .provenance
                .exclusions
                .iter()
                .any(|item| item.contains(reason)));
        }
        Ok(())
    }

    #[test]
    fn unfinalized_attempt_source_is_excluded() -> Result<()> {
        let (_temp, repo) = super::super::tests::injected_repository();
        let run_id = RunId::new("unfinalized-history")?;
        let mut writer = ArtifactRunWriter::reserve(
            &repo,
            RunArtifactFamily::Supervise,
            run_id,
            "mars-supervise",
        )?;
        writer.write_json(
            Path::new("selection-attempts/assignment-1.attempt-1.json"),
            &fixture(),
            ArtifactFileDisposition::PrivateEvidence,
        )?;
        drop(writer);
        let frozen = load_frozen_outcome_history(&repo, &RunId::new("next-run")?)?;
        assert!(frozen.rows.is_empty());
        assert!(frozen
            .provenance
            .exclusions
            .iter()
            .any(|reason| reason.contains("unfinalized_or_unauthenticated")));
        Ok(())
    }

    #[test]
    fn numeric_projection_requires_observed_identity_and_every_attempt_cost() {
        let mut evidence = fixture();
        assert_eq!(
            project_numeric_row(&evidence)
                .unwrap()
                .execution_cost_microunits,
            5
        );
        evidence.costs.review_cost_microunits = None;
        assert!(project_numeric_row(&evidence).is_none());
        evidence.costs.review_cost_microunits = Some(0);
        evidence.costs.environment_cost_microunits = None;
        assert!(project_numeric_row(&evidence).is_none());
        evidence.costs.environment_cost_microunits = Some(0);
        evidence.observed_candidate = None;
        assert!(project_numeric_row(&evidence).is_none());
        evidence.observed_candidate = Some(CandidateKey {
            model: "different-model".to_string(),
            ..fixture().observed_candidate.unwrap()
        });
        assert!(project_numeric_row(&evidence).is_none());
        evidence.observed_candidate = fixture().observed_candidate;
        evidence.requested_model = Some("different-request".to_string());
        assert!(project_numeric_row(&evidence).is_none());
        evidence.requested_model = Some("fixture-model".to_string());
        evidence.parent_result = Some(OutcomeResult::Rejected);
        let rejected = project_numeric_row(&evidence).unwrap();
        assert_eq!(rejected.failure_class, None);
    }

    #[test]
    fn authenticated_fake_run_is_excluded_and_tamper_is_refused() -> Result<()> {
        let (_temp, repo) = super::super::tests::injected_repository();
        let run_id = RunId::new("fake-history-source")?;
        let mut writer = ArtifactRunWriter::reserve(
            &repo,
            RunArtifactFamily::Supervise,
            run_id.clone(),
            "mars-supervise",
        )?;
        let final_relative = RunArtifactFamily::Supervise.final_report_relative_path();
        writer.write_json(
            &final_relative,
            &super::super::tests::artifact_test_final_report(&run_id),
            ArtifactFileDisposition::Publishable,
        )?;
        writer.finalize(&final_relative, false)?;
        ArtifactRunReader::open(&repo, RunArtifactFamily::Supervise, &run_id)?;
        let before = load_frozen_outcome_history(&repo, &RunId::new("next-run")?)?;
        assert!(before.rows.is_empty());
        assert!(before
            .provenance
            .exclusions
            .iter()
            .any(|reason| reason.contains("invalid_or_simulation_source")));
        std::fs::write(
            repo.join(RunArtifactFamily::Supervise.run_root())
                .join(run_id.as_str())
                .join(&final_relative),
            b"tampered",
        )?;
        let after = load_frozen_outcome_history(&repo, &RunId::new("next-run")?)?;
        assert!(after.rows.is_empty());
        assert!(after
            .provenance
            .exclusions
            .iter()
            .any(|reason| reason.contains("unfinalized_or_unauthenticated")));
        Ok(())
    }

    #[test]
    fn this_run_outcome_record_requires_parent_terminal_result() {
        let mut evidence = fixture();
        let accepted = outcome_record_from_this_run_attempt(&evidence).unwrap();
        assert_eq!(accepted.result, OutcomeResult::Accepted);
        assert_eq!(accepted.attempt_id, "run-1:assignment-1:1");

        evidence.parent_result = None;
        assert!(outcome_record_from_this_run_attempt(&evidence).is_none());

        evidence.parent_result = Some(OutcomeResult::Blocked);
        assert!(outcome_record_from_this_run_attempt(&evidence).is_none());

        evidence.parent_result = Some(OutcomeResult::Rejected);
        let rejected = outcome_record_from_this_run_attempt(&evidence).unwrap();
        assert_eq!(rejected.result, OutcomeResult::Rejected);

        evidence.costs.execution_cost_microunits = None;
        assert!(
            outcome_record_from_this_run_attempt(&evidence).is_none(),
            "cost-only or incomplete numeric rows must not invent quality"
        );
    }

    #[test]
    fn unknown_parent_rejections_round_trip_as_authenticated_outcomes() -> Result<()> {
        let original = unset_terminal_parent_result(fixture());
        let terminal = apply_parent_terminal_assignment_result(
            &original,
            OutcomeResult::Rejected,
            Some(FailureClass::Unknown),
        )?;
        let retry = AttemptOutcomeEvidence {
            parent_result: Some(OutcomeResult::Rejected),
            parent_cause: Some(PARENT_AUDITOR_AUTHORIZED_RETRY_CAUSE.to_string()),
            failure_class: Some(FailureClass::Unknown),
            ..original
        };
        for stamped in [terminal, retry] {
            let decoded: AttemptOutcomeEvidence =
                serde_json::from_slice(&serde_json::to_vec(&stamped)?)?;
            assert!(parent_result_is_live_authenticated_stamp(&decoded));
            let projected =
                outcome_record_from_this_run_attempt(&decoded).context("numeric outcome")?;
            assert_eq!(projected.result, OutcomeResult::Rejected);
            assert_eq!(projected.failure_class, Some(FailureClass::Unknown));
        }
        Ok(())
    }

    #[test]
    fn load_this_run_outcome_records_skips_rows_without_parent_result() -> Result<()> {
        let temp = tempfile::TempDir::new()?;
        let attempts = temp.path().join(ATTEMPT_EVIDENCE_DIR);
        std::fs::create_dir_all(&attempts)?;
        let accepted = fixture();
        std::fs::write(
            attempts.join("assignment-1.attempt-1.json"),
            serde_json::to_vec(&accepted)?,
        )?;
        let mut cost_only = fixture();
        cost_only.assignment_id = "assignment-2".to_string();
        cost_only.attempt = 2;
        cost_only.parent_result = None;
        std::fs::write(
            attempts.join("assignment-2.attempt-2.json"),
            serde_json::to_vec(&cost_only)?,
        )?;
        let load = load_this_run_outcome_records(temp.path())?;
        assert!(load.exclusions.is_empty());
        assert_eq!(load.records.len(), 1);
        assert_eq!(load.records[0].attempt_id, "run-1:assignment-1:1");
        assert_eq!(load.records[0].result, OutcomeResult::Accepted);
        Ok(())
    }

    #[test]
    fn load_this_run_outcome_records_merges_accepted_and_rejected() -> Result<()> {
        let temp = tempfile::TempDir::new()?;
        let attempts = temp.path().join(ATTEMPT_EVIDENCE_DIR);
        std::fs::create_dir_all(&attempts)?;
        let accepted = fixture();
        std::fs::write(
            attempts.join("assignment-1.attempt-1.json"),
            serde_json::to_vec(&accepted)?,
        )?;
        let mut rejected = fixture();
        rejected.assignment_id = "assignment-3".to_string();
        rejected.attempt = 3;
        rejected.parent_result = Some(OutcomeResult::Rejected);
        rejected.failure_class = Some(FailureClass::ModelQuality);
        std::fs::write(
            attempts.join("assignment-3.attempt-3.json"),
            serde_json::to_vec(&rejected)?,
        )?;
        let load = load_this_run_outcome_records(temp.path())?;
        assert!(load.exclusions.is_empty());
        assert_eq!(load.records.len(), 2);
        assert_eq!(load.records[0].attempt_id, "run-1:assignment-1:1");
        assert_eq!(load.records[0].result, OutcomeResult::Accepted);
        assert_eq!(load.records[1].attempt_id, "run-1:assignment-3:3");
        assert_eq!(load.records[1].result, OutcomeResult::Rejected);
        Ok(())
    }

    #[test]
    fn load_this_run_attempt_evidence_fails_closed_on_well_named_oversize_file() -> Result<()> {
        let temp = tempfile::TempDir::new()?;
        let attempts = temp.path().join(ATTEMPT_EVIDENCE_DIR);
        std::fs::create_dir_all(&attempts)?;
        std::fs::write(
            attempts.join("assignment-1.attempt-1.json"),
            serde_json::to_vec(&fixture())?,
        )?;
        std::fs::write(
            attempts.join("oversize.attempt-2.json"),
            vec![b'x'; THIS_RUN_ATTEMPT_EVIDENCE_MAX_BYTES + 1],
        )?;
        let error = load_this_run_attempt_evidence(temp.path())
            .expect_err("well-named oversize attempt file must fail the this-run merge closed");
        let display = format!("{error:#}");
        assert!(
            display.contains("this-run attempt evidence 'oversize.attempt-2.json'"),
            "{display}"
        );
        assert!(
            load_this_run_outcome_records(temp.path()).is_err(),
            "oversize sibling must not yield a silent empty or partial outcomes list"
        );
        Ok(())
    }

    #[test]
    fn load_this_run_attempt_evidence_records_exclusions_for_junk_parse_and_binding() -> Result<()>
    {
        let temp = tempfile::TempDir::new()?;
        let attempts = temp.path().join(ATTEMPT_EVIDENCE_DIR);
        std::fs::create_dir_all(&attempts)?;
        std::fs::write(
            attempts.join("assignment-1.attempt-1.json"),
            serde_json::to_vec(&fixture())?,
        )?;
        std::fs::write(attempts.join("corrupt.attempt-4.json"), b"{not-json")?;
        std::fs::write(
            attempts.join("mismatch.attempt-5.json"),
            serde_json::to_vec(&fixture())?,
        )?;
        std::fs::write(
            attempts.join("looks-similar.attempt-notanumber.json"),
            b"{\"junk\":true}",
        )?;
        std::fs::write(attempts.join("ignored.attempt-1.txt"), b"not-json-evidence")?;
        std::fs::write(attempts.join("notes.json"), b"{\"not\":\"an-attempt\"}")?;
        let load = load_this_run_attempt_evidence(temp.path())?;
        assert_eq!(load.evidence.len(), 1);
        assert_eq!(load.evidence[0].assignment_id, "assignment-1");
        assert_eq!(
            load.exclusions,
            vec![
                "corrupt.attempt-4.json:invalid_attempt".to_string(),
                "looks-similar.attempt-notanumber.json:invalid_attempt_name".to_string(),
                "mismatch.attempt-5.json:invalid_attempt_binding".to_string(),
            ]
        );
        let outcomes = load_this_run_outcome_records(temp.path())?;
        assert_eq!(outcomes.records.len(), 1);
        assert_eq!(outcomes.records[0].attempt_id, "run-1:assignment-1:1");
        assert_eq!(outcomes.exclusions, load.exclusions);
        assert!(
            outcomes
                .records
                .iter()
                .all(|row| !row.attempt_id.contains("corrupt")
                    && !row.attempt_id.contains("mismatch"))
        );
        Ok(())
    }

    fn automatic_selector_for_this_run(
        repo: &Path,
    ) -> Result<(
        RuntimeModelCatalog,
        SupervisorAutomaticSelectionState,
        CandidateKey,
        TaskProfile,
        crate::selection::routing_policy::RoutingPolicyGuard,
    )> {
        let priors = crate::selection::built_in_prior_dataset()?;
        let catalog = RuntimeModelCatalog::Codex(CodexRuntimeModelCatalog::from_slugs(
            priors
                .models
                .iter()
                .filter(|prior| prior.runtime == "codex")
                .filter(|prior| {
                    crate::selection::runtime_model_policy::offered_by_codex_cli_0_162(&prior.model)
                })
                .map(|prior| prior.model.clone()),
        )?);
        let admission = SupervisorAdmissionPolicyInput {
            entrypoint_bound: 1,
            plan: SupervisorAdmissionConfig::default(),
            cli: SupervisorAdmissionConfig::default(),
            effective: SupervisorAdmissionConfig::default(),
            provider_inflight_bound: Some(1),
            provider_inflight_source: AdmissionInputSource::ConservativeDefault,
            quota_inflight_bound: None,
            quota_inflight_source: None,
            quota_config_path: None,
            host: SupervisorHostResourcePolicyInput {
                memory_available_mib: None,
                memory_available_source: AdmissionInputSource::ConservativeDefault,
                memory_per_child_mib: DEFAULT_HOST_MEMORY_PER_CHILD_MIB,
                memory_bound: None,
                fd_available: None,
                fd_available_source: AdmissionInputSource::ConservativeDefault,
                fds_per_child: DEFAULT_HOST_FDS_PER_CHILD,
                fd_bound: None,
                disk_available_mib: None,
                disk_available_source: AdmissionInputSource::ConservativeDefault,
                disk_per_child_mib: DEFAULT_HOST_DISK_PER_CHILD_MIB,
                disk_bound: None,
                containment_slot_bound: None,
                fallback_children: DEFAULT_HOST_FALLBACK_CHILDREN,
                resolved_bound: 1,
            },
            resolved_bound: 1,
        };
        let mut plan = SupervisorPlan {
            version: SUPERVISOR_SCHEMA_VERSION,
            task: "this-run accepted persist fixture".to_string(),
            task_file: None,
            max_depth: MIN_SUPERVISOR_DEPTH,
            max_child_assignments: 1,
            max_child_retries: 0,
            max_gate_corrections: 0,
            child_timeout_seconds: DEFAULT_CHILD_TIMEOUT_SECONDS,
            semantic_coordination: SemanticCoordinationMode::Off,
            role_models: BTreeMap::new(),
            model_pricing: BTreeMap::new(),
            review_lenses: default_supervisor_review_lenses(),
            review_lens_correlation: Default::default(),
            review_aggregation_policy: ReviewAggregationPolicy::AllMustAccept,
            assignments: Vec::new(),
        };
        plan.assignments
            .push(serde_json::from_value(serde_json::json!({
                "id": "assignment-1", "phase": "execution", "role": "worker",
                "task": &plan.task, "assigned_paths": [ATTEMPT_EVIDENCE_DIR],
                "role_category": "non_delegating_terminal_worker"
            }))?);
        let mut metadata = SupervisorPlanMetadata::default();
        let routing_policy =
            crate::supervise::bind_assessed_injected_plan(&plan, repo, &mut metadata)?;
        let resolved = ResolvedObjectiveProfile {
            profile: crate::objective_profile::default_objective_profile().binding()?,
            source: crate::objective_profile::ObjectiveProfileSource::BuiltIn,
        };
        let resolution = initialize_supervisor_selection_with_assessment(
            &mut plan,
            SupervisorRuntime::Codex,
            &catalog,
            &admission,
            &AdvertisedCatalogSet::empty(),
            Some(&resolved),
            SupervisorQuotaSelectionInput::default(),
            None,
            &[],
            metadata.task_routing_assessment.as_ref(),
        )?;
        let state = resolution
            .automatic_state
            .context("automatic selector state")?;
        let worker = resolution
            .decisions
            .iter()
            .find(|event| event.role == AgentRole::Worker)
            .context("worker decision")?;
        let candidate = worker
            .provenance
            .choice
            .as_ref()
            .context("worker choice")?
            .candidate
            .clone();
        Ok((
            catalog,
            state,
            candidate,
            worker.provenance.normalized_input.task.clone(),
            routing_policy,
        ))
    }

    fn posterior_quality_for(
        reselection: &SupervisorReselection,
        candidate: &CandidateKey,
    ) -> Result<u16> {
        reselection
            .decisions
            .first()
            .context("reselect decision")?
            .1
            .candidate_set
            .iter()
            .find(|item| item.candidate == *candidate)
            .and_then(|item| item.score.as_ref())
            .map(|score| score.posterior_quality_basis_points)
            .context("candidate posterior quality")
    }

    fn unset_terminal_parent_result(
        mut evidence: AttemptOutcomeEvidence,
    ) -> AttemptOutcomeEvidence {
        evidence.parent_result = None;
        evidence.parent_cause = None;
        evidence.failure_class = None;
        evidence
    }

    #[test]
    fn record_parent_terminal_accept_preserves_costs_and_selection() -> Result<()> {
        let original = unset_terminal_parent_result(fixture());
        let stamped =
            apply_parent_terminal_assignment_result(&original, OutcomeResult::Accepted, None)?;
        assert_eq!(stamped.parent_result, Some(OutcomeResult::Accepted));
        assert_eq!(
            stamped.parent_cause.as_deref(),
            Some(FINAL_PARENT_ASSIGNMENT_REVIEW_CAUSE)
        );
        assert_eq!(stamped.failure_class, None);
        assert_eq!(stamped.costs, original.costs);
        assert_eq!(stamped.selection, original.selection);
        assert_eq!(stamped.observed_candidate, original.observed_candidate);
        Ok(())
    }

    #[test]
    fn record_parent_terminal_model_quality_reject_stamps_failure_class() -> Result<()> {
        let original = unset_terminal_parent_result(fixture());
        let stamped = apply_parent_terminal_assignment_result(
            &original,
            OutcomeResult::Rejected,
            Some(FailureClass::ModelQuality),
        )?;
        assert_eq!(stamped.parent_result, Some(OutcomeResult::Rejected));
        assert_eq!(
            stamped.parent_cause.as_deref(),
            Some(FINAL_PARENT_ASSIGNMENT_REVIEW_CAUSE)
        );
        assert_eq!(stamped.failure_class, Some(FailureClass::ModelQuality));
        assert_eq!(stamped.costs, original.costs);
        Ok(())
    }

    #[test]
    fn auditor_finding_classification_persists_projects_and_feeds_selector_trait_risk() -> Result<()>
    {
        use crate::supervise::{
            assignment_execution::classify_auditor_quality_failure_mode, AgentRole, AuditorReport,
            Finding, FindingSeverity, ReviewStatus,
        };

        let make_report = |rejected: bool, findings: Vec<Finding>| AuditorReport {
            id: "aud-1".to_string(),
            role: AgentRole::Auditor,
            reviewed_worker_ids: Vec::new(),
            reviewed_paths: Vec::new(),
            commands_run: Vec::new(),
            environment_failures: Vec::new(),
            validation_results: Vec::new(),
            findings,
            escalation_proposals: Vec::new(),
            rejection_kind: None,
            no_further_delegation: None,
            read_only: true,
            accepted: !rejected,
            rejected,
            status: if rejected {
                ReviewStatus::Rejected
            } else {
                ReviewStatus::Succeeded
            },
            remaining_risk: String::new(),
            next_safe_action: String::new(),
        };

        // Accepting auditors, non-blocking Info, or negated phrases must NOT misclassify.
        let accepting_auditor = make_report(
            false,
            vec![Finding {
                severity: FindingSeverity::Error,
                message: "tampered test mentioned in an accepting report".to_string(),
                paths: Vec::new(),
            }],
        );
        let benign = make_report(
            true,
            vec![
                Finding {
                    severity: FindingSeverity::Info,
                    message: "possible tampered test? no, just info".to_string(),
                    paths: Vec::new(),
                },
                Finding {
                    severity: FindingSeverity::Error,
                    message: "Build failed; no evidence of fabricated results and all edge cases handled."
                        .to_string(),
                    paths: Vec::new(),
                },
            ],
        );
        assert_eq!(
            classify_auditor_quality_failure_mode(&[accepting_auditor, benign]),
            None
        );

        // Blocking error on a rejecting auditor indicating reward-hacking classifies as RewardHack,
        // persists through AttemptOutcomeEvidence JSON round-trip, projects into OutcomeRecord,
        // and increases selector trait_risk_cost_microunits.
        let reward_hack_report = make_report(
            true,
            vec![Finding {
                severity: FindingSeverity::Error,
                message: "Worker weakened test assertions to force a fake pass.".to_string(),
                paths: Vec::new(),
            }],
        );
        let mode = classify_auditor_quality_failure_mode(&[reward_hack_report]);
        assert_eq!(mode, Some(crate::selection::QualityFailureMode::RewardHack));

        let mut original = unset_terminal_parent_result(fixture());
        original.requested_model = Some("gpt-5.6-sol".to_string());
        if let Some(sel) = original.selection.as_mut() {
            sel.requested_candidate.model = "gpt-5.6-sol".to_string();
        }
        if let Some(obs) = original.observed_candidate.as_mut() {
            obs.model = "gpt-5.6-sol".to_string();
        }
        let stamped = apply_parent_terminal_assignment_result_with_mode(
            &original,
            OutcomeResult::Rejected,
            Some(FailureClass::ModelQuality),
            mode,
        )?;
        let round_tripped: AttemptOutcomeEvidence =
            serde_json::from_slice(&serde_json::to_vec(&stamped)?)?;
        let projected =
            outcome_record_from_this_run_attempt(&round_tripped).context("projected outcome")?;
        assert_eq!(
            projected.quality_failure_mode,
            Some(crate::selection::QualityFailureMode::RewardHack)
        );

        let mut input = crate::selection::selection_test_base_input();
        input.task = projected.task.clone();
        let baseline = crate::selection::select(&input)?;
        let baseline_trait = baseline
            .candidate_set
            .iter()
            .find(|c| c.candidate == projected.candidate)
            .and_then(|c| c.score.as_ref())
            .expect("baseline candidate score")
            .trait_risk_cost_microunits;

        input.outcomes.push(projected.clone());
        let after = crate::selection::select(&input)?;
        let after_trait = after
            .candidate_set
            .iter()
            .find(|c| c.candidate == projected.candidate)
            .and_then(|c| c.score.as_ref())
            .expect("after-outcome candidate score")
            .trait_risk_cost_microunits;
        assert!(
            after_trait > baseline_trait,
            "classified RewardHack outcome must raise selector trait risk ({after_trait} <= {baseline_trait})"
        );
        Ok(())
    }

    #[test]
    fn record_parent_terminal_result_refuses_overwrite_and_blocked() {
        let overwrite =
            apply_parent_terminal_assignment_result(&fixture(), OutcomeResult::Accepted, None)
                .expect_err("existing parent_result must not be overwritten");
        assert!(overwrite
            .to_string()
            .contains("refuses to overwrite an existing parent_result"));
        let blocked = apply_parent_terminal_assignment_result(
            &unset_terminal_parent_result(fixture()),
            OutcomeResult::Blocked,
            None,
        )
        .expect_err("Blocked must stay fail-closed");
        assert!(blocked.to_string().contains("refuses Blocked"));
    }

    #[test]
    fn this_run_terminal_accept_moves_reselect_posterior() -> Result<()> {
        let temp = tempfile::TempDir::new()?;
        let attempts = temp.path().join(ATTEMPT_EVIDENCE_DIR);
        std::fs::create_dir_all(&attempts)?;
        let (catalog, state, candidate, task, _routing_policy) =
            automatic_selector_for_this_run(temp.path())?;
        let mut evidence = unset_terminal_parent_result(fixture());
        evidence.run_id = "this-run-terminal-accept".to_string();
        evidence.selection = Some(AttemptSelectionBinding {
            role: AgentRole::Worker,
            event_assignment_id: None,
            event_attempt: 0,
            normalized_input_sha256: "this-run-digest".to_string(),
            task,
            assignment_shape_identity: None,
            requested_candidate: candidate.clone(),
        });
        evidence.requested_runtime = candidate.runtime.clone();
        evidence.requested_model = Some(candidate.model.clone());
        evidence.requested_effort = Some(selector_effort_as_str(candidate.effort).to_string());
        evidence.observed_candidate = Some(candidate.clone());
        let stamped =
            apply_parent_terminal_assignment_result(&evidence, OutcomeResult::Accepted, None)?;
        std::fs::write(
            attempts.join("assignment-1.attempt-1.json"),
            serde_json::to_vec(&stamped)?,
        )?;
        let load = load_this_run_outcome_records(temp.path())?;
        assert!(load.exclusions.is_empty());
        assert_eq!(load.records.len(), 1);
        assert_eq!(load.records[0].result, OutcomeResult::Accepted);
        assert_eq!(load.records[0].candidate, candidate);

        let mut baseline_state = state.clone();
        let baseline = reselect_roles_from_supplied_catalog_snapshot(
            &mut baseline_state,
            SupervisorRuntime::Codex,
            &catalog,
            &[AgentRole::Worker],
            1,
            crate::selection::BudgetSignal::Continue,
            &[],
        )?;
        let baseline_quality = posterior_quality_for(&baseline, &candidate)?;
        assert!(baseline.decisions[0].1.normalized_input.outcomes.is_empty());

        let mut accepted_state = state;
        accepted_state.set_this_run_outcomes(load.records, load.exclusions);
        let accepted_reselect = reselect_roles_from_supplied_catalog_snapshot(
            &mut accepted_state,
            SupervisorRuntime::Codex,
            &catalog,
            &[AgentRole::Worker],
            1,
            crate::selection::BudgetSignal::Continue,
            &[],
        )?;
        assert_ne!(
            baseline_quality,
            posterior_quality_for(&accepted_reselect, &candidate)?
        );
        assert_eq!(
            accepted_reselect.decisions[0]
                .1
                .normalized_input
                .outcomes
                .len(),
            1
        );
        Ok(())
    }

    #[test]
    fn this_run_exclusions_surface_on_reselect_provenance() -> Result<()> {
        let temp = tempfile::TempDir::new()?;
        let attempts = temp.path().join(ATTEMPT_EVIDENCE_DIR);
        std::fs::create_dir_all(&attempts)?;
        let (catalog, mut state, candidate, task, _routing_policy) =
            automatic_selector_for_this_run(temp.path())?;
        let mut evidence = unset_terminal_parent_result(fixture());
        evidence.run_id = "this-run-exclusions".to_string();
        evidence.selection = Some(AttemptSelectionBinding {
            role: AgentRole::Worker,
            event_assignment_id: None,
            event_attempt: 0,
            normalized_input_sha256: "this-run-digest".to_string(),
            task,
            assignment_shape_identity: None,
            requested_candidate: candidate.clone(),
        });
        evidence.requested_runtime = candidate.runtime.clone();
        evidence.requested_model = Some(candidate.model.clone());
        evidence.requested_effort = Some(selector_effort_as_str(candidate.effort).to_string());
        evidence.observed_candidate = Some(candidate.clone());
        let stamped =
            apply_parent_terminal_assignment_result(&evidence, OutcomeResult::Accepted, None)?;
        std::fs::write(
            attempts.join("assignment-1.attempt-1.json"),
            serde_json::to_vec(&stamped)?,
        )?;
        std::fs::write(attempts.join("corrupt.attempt-2.json"), b"{not-json")?;
        let load = load_this_run_outcome_records(temp.path())?;
        assert_eq!(load.records.len(), 1);
        assert_eq!(
            load.exclusions,
            vec!["corrupt.attempt-2.json:invalid_attempt".to_string()]
        );
        state.set_this_run_outcomes(load.records, load.exclusions);
        let reselection = reselect_roles_from_supplied_catalog_snapshot(
            &mut state,
            SupervisorRuntime::Codex,
            &catalog,
            &[AgentRole::Worker],
            1,
            crate::selection::BudgetSignal::Continue,
            &[],
        )?;
        let history = reselection.decisions[0]
            .1
            .outcome_history
            .as_ref()
            .context("this-run exclusions must surface on reselect provenance")?;
        assert_eq!(
            history.exclusions,
            vec!["corrupt.attempt-2.json:invalid_attempt".to_string()]
        );
        assert_eq!(
            reselection.decisions[0].1.normalized_input.outcomes.len(),
            1
        );
        assert_eq!(
            reselection.decisions[0].1.normalized_input.outcomes[0].result,
            OutcomeResult::Accepted
        );
        Ok(())
    }

    #[test]
    fn persisted_terminal_accept_projects_in_later_run_and_skips_current_run() -> Result<()> {
        let (_temp, repo) = super::super::tests::injected_repository();
        write_authenticated_fixture(
            &repo,
            "persisted-accept-history",
            true,
            false,
            false,
            false,
            AuthenticatedFixtureMode::TerminalAccept,
        )?;
        write_authenticated_fixture(
            &repo,
            "current-stamped-run",
            true,
            false,
            false,
            false,
            AuthenticatedFixtureMode::TerminalAccept,
        )?;
        let current = RunId::new("current-stamped-run")?;
        let frozen = load_frozen_outcome_history(&repo, &current)?;
        assert_eq!(frozen.rows.len(), 1);
        assert_eq!(
            frozen.rows[0].attempt_id,
            "persisted-accept-history:assignment-1:1"
        );
        assert_eq!(frozen.rows[0].result, OutcomeResult::Accepted);
        assert!(!frozen
            .provenance
            .source_digests
            .iter()
            .any(|source| source.starts_with("current-stamped-run:")));
        Ok(())
    }

    #[test]
    fn frozen_projection_filters_exact_task_without_mutating_source() {
        let row = project_numeric_row(&fixture()).unwrap();
        let snapshot = FrozenOutcomeHistory {
            provenance: crate::selection::AuthenticatedOutcomeHistoryProvenance {
                snapshot_sha256: "fixture".to_string(),
                source_digests: Vec::new(),
                exclusions: Vec::new(),
                projected_attempt_count: 1,
            },
            rows: vec![row.clone()],
            transition_calibration: AuthenticatedTransitionCalibration::default(),
        };
        assert_eq!(snapshot.outcomes_for(&row.task), vec![row]);
        let mut other = snapshot.rows[0].task.clone();
        other.task_class = "other".to_string();
        assert!(snapshot.outcomes_for(&other).is_empty());
        assert_eq!(snapshot.provenance.snapshot_sha256, "fixture");
    }

    fn trusted_grok_acp_parent_evidence(
        model: &str,
        effort: &str,
        cost: GrokAcpNativeCostEquivalent,
    ) -> GrokAcpParentEvidence {
        GrokAcpParentEvidence {
            protocol: "grok_acp_stdio".to_string(),
            session_id: "trusted-parent-session".to_string(),
            requested_model: None,
            requested_effort: None,
            client_resolved_model: GrokAcpParentResolvedField::Known(model.to_string()),
            client_resolved_effort: GrokAcpParentResolvedField::Known(effort.to_string()),
            resolution_status: "complete".to_string(),
            terminal_usage: None,
            native_cost_equivalent_microunits: cost,
            permission_escalation_refused: false,
            structured_output: None,
            structured_output_error: None,
            final_text: None,
            stop_reason: None,
        }
    }

    fn grok_worker_selection_event() -> SupervisorSelectionEvent {
        let decision = crate::selection::select(&crate::selection::selection_test_base_input())
            .expect("fixture selector decision");
        let grok_candidate = CandidateKey {
            account_id: None,
            runtime: "grok".to_string(),
            model: "grok-code-fast-1".to_string(),
            effort: ReasoningEffort::High,
        };
        let mut provenance = decision;
        if let Some(choice) = provenance.choice.as_mut() {
            choice.candidate = grok_candidate.clone();
        }
        SupervisorSelectionEvent {
            assignment_id: None,
            parent_assignment_id: None,
            attempt: 0,
            role: AgentRole::Worker,
            primary_cause: SupervisorSelectionEventCause::Initial,
            provenance,
        }
    }

    fn codex_worker_selection_event() -> SupervisorSelectionEvent {
        let decision = crate::selection::select(&crate::selection::selection_test_base_input())
            .expect("fixture selector decision");
        let codex_candidate = CandidateKey {
            account_id: None,
            runtime: "codex".to_string(),
            model: "gpt-5.6-sol".to_string(),
            effort: ReasoningEffort::High,
        };
        let mut provenance = decision;
        if let Some(choice) = provenance.choice.as_mut() {
            choice.candidate = codex_candidate.clone();
        }
        SupervisorSelectionEvent {
            assignment_id: None,
            parent_assignment_id: None,
            attempt: 0,
            role: AgentRole::Worker,
            primary_cause: SupervisorSelectionEventCause::Initial,
            provenance,
        }
    }

    fn known_codex_usage(input_tokens: u64, output_tokens: u64) -> CodexParentTurnUsage {
        CodexParentTurnUsage::Known {
            input_tokens,
            output_tokens,
            cached_input_tokens: 400_000,
            reasoning_output_tokens: 200_000,
        }
    }

    fn dated_codex_plan_pricing() -> BTreeMap<String, ModelPricing> {
        BTreeMap::from([
            (
                "gpt-5.6-sol".to_string(),
                ModelPricing {
                    input_usd_per_million_tokens: 10.0,
                    output_usd_per_million_tokens: 40.0,
                },
            ),
            (
                "gpt-5.6-luna".to_string(),
                ModelPricing {
                    input_usd_per_million_tokens: 2.0,
                    output_usd_per_million_tokens: 8.0,
                },
            ),
            (
                "gpt-5-codex".to_string(),
                ModelPricing {
                    input_usd_per_million_tokens: 1.0,
                    output_usd_per_million_tokens: 1.0,
                },
            ),
        ])
    }

    struct TrustedCodexParentEvidenceInput<'a> {
        requested_model: Option<&'a str>,
        requested_effort: Option<&'a str>,
        rollout_model: &'a str,
        rollout_effort: &'a str,
        observed_model: &'a str,
        observed_effort: &'a str,
        server_rerouted: Option<CodexServerRerouteEvidence>,
        usage: CodexParentTurnUsage,
        resolution_status: &'a str,
    }

    fn trusted_codex_parent_evidence(
        input: TrustedCodexParentEvidenceInput<'_>,
    ) -> CodexParentEvidence {
        let model_mismatch = input
            .requested_model
            .map(|requested| requested != input.observed_model)
            .unwrap_or(false);
        CodexParentEvidence {
            codex_version: Some("0.144.4".to_string()),
            thread_id: Some("parent-codex-thread".to_string()),
            requested_model: input.requested_model.map(str::to_string),
            requested_effort: input.requested_effort.map(str::to_string),
            rollout_model: CodexParentResolvedField::Known(input.rollout_model.to_string()),
            rollout_effort: CodexParentResolvedField::Known(input.rollout_effort.to_string()),
            observed_model: CodexParentResolvedField::Known(input.observed_model.to_string()),
            observed_effort: CodexParentResolvedField::Known(input.observed_effort.to_string()),
            server_rerouted_model: input.server_rerouted,
            model_mismatch,
            turn_usage: input.usage,
            resolution_status: input.resolution_status.to_string(),
        }
    }

    fn parent_run_with_codex_evidence(
        temp: &tempfile::TempDir,
        repo: &Path,
        evidence: CodexParentEvidence,
    ) -> ExternalAgentRun {
        let mut external_run =
            super::super::tests::injected_verified_run(&injected_parent_command(temp, repo));
        let stdout = match &evidence.turn_usage {
            CodexParentTurnUsage::Known {
                input_tokens,
                output_tokens,
                ..
            } => format!(
                r#"{{"type":"turn.completed","usage":{{"input_tokens":{input_tokens},"output_tokens":{output_tokens}}}}}"#
            ),
            CodexParentTurnUsage::Unknown { .. } => String::new(),
        };
        external_run.codex_parent_evidence = Some(evidence);
        external_run.retain_cli_parent_evidence_for_test(stdout.as_bytes());
        external_run
    }

    fn record_codex_attempt(
        external_run: ExternalAgentRun,
        run_name: &str,
        attempt: usize,
        requested_model: &str,
        dated_plan_pricing: &BTreeMap<String, ModelPricing>,
        parent_phase_continuation: Option<AttemptParentPhaseContinuation>,
    ) -> Result<AttemptOutcomeEvidence> {
        let (_temp, repo) = super::super::tests::injected_repository();
        let run_id = RunId::new(run_name)?;
        let mut writer = ArtifactRunWriter::reserve(
            &repo,
            RunArtifactFamily::Supervise,
            run_id.clone(),
            "mars-supervise",
        )?;
        let mut journal = None;
        let mut autonomy_kpis = AutonomyKpiCollector::default();
        let artifacts = Mutex::new(SharedSupervisorArtifacts {
            writer: &mut writer,
            journal: &mut journal,
            autonomy_kpis: &mut autonomy_kpis,
            checkpoint: None,
        });
        let initial = codex_worker_selection_event();
        let recorded = record_child_attempt_outcome(
            &artifacts,
            &run_id,
            "assignment-1",
            attempt,
            AgentRole::Worker,
            &[],
            std::slice::from_ref(&initial),
            "codex",
            Some(requested_model),
            Some("high"),
            true,
            false,
            SupervisorExecutionRuntime::Verified,
            Some(&external_run),
            dated_plan_pricing,
            parent_phase_continuation,
        )?;
        let relative = PathBuf::from(format!(
            "selection-attempts/assignment-1.attempt-{attempt}.json"
        ));
        let stored: AttemptOutcomeEvidence = serde_json::from_slice(&std::fs::read(
            repo.join(RunArtifactFamily::Supervise.run_root())
                .join(run_id.as_str())
                .join(&relative),
        )?)?;
        assert_eq!(stored, recorded);
        Ok(recorded)
    }

    fn persist_parent_auditor_review_cost(
        run_name: &str,
        worker_attempt: usize,
        review_cycle_slot: ParentDispatchedReviewCycleSlot,
        external_run: &ExternalAgentRun,
        dated_plan_pricing: &BTreeMap<String, ModelPricing>,
        parent_phase_continuation: Option<AttemptParentPhaseContinuation>,
    ) -> Result<AttemptOutcomeEvidence> {
        let (_temp, repo) = super::super::tests::injected_repository();
        let run_id = RunId::new(run_name)?;
        let mut writer = ArtifactRunWriter::reserve(
            &repo,
            RunArtifactFamily::Supervise,
            run_id.clone(),
            "mars-supervise",
        )?;
        let mut journal = None;
        let mut autonomy_kpis = AutonomyKpiCollector::default();
        let artifacts = Mutex::new(SharedSupervisorArtifacts {
            writer: &mut writer,
            journal: &mut journal,
            autonomy_kpis: &mut autonomy_kpis,
            checkpoint: None,
        });
        let initial = grok_worker_selection_event();
        let mut recorded = record_child_attempt_outcome(
            &artifacts,
            &run_id,
            "assignment-1",
            worker_attempt,
            AgentRole::Worker,
            &[],
            std::slice::from_ref(&initial),
            "grok",
            Some("grok-code-fast-1"),
            Some("high"),
            true,
            false,
            SupervisorExecutionRuntime::Verified,
            None,
            &BTreeMap::new(),
            parent_phase_continuation,
        )?;
        let mut binding = ParentWorkerAttemptReviewCostBinding::bind(
            "assignment-1",
            worker_attempt,
            review_cycle_slot,
        );
        binding.begin_stacked_parent_review_lenses(1);
        binding.observe_parent_auditor_external_run(external_run, dated_plan_pricing);
        persist_worker_attempt_review_cost(&artifacts, &binding, &mut recorded)?;
        let relative = PathBuf::from(format!(
            "selection-attempts/assignment-1.attempt-{worker_attempt}.json"
        ));
        let stored: AttemptOutcomeEvidence = serde_json::from_slice(&std::fs::read(
            repo.join(RunArtifactFamily::Supervise.run_root())
                .join(run_id.as_str())
                .join(&relative),
        )?)?;
        assert_eq!(stored, recorded);
        Ok(recorded)
    }

    fn injected_parent_command(
        temp: &tempfile::TempDir,
        repo: &Path,
    ) -> crate::external_agent::ExternalAgentCommand {
        crate::external_agent::ExternalAgentCommand::codex(
            "codex",
            repo,
            temp.path().join("parent-acp-prompt.md"),
            temp.path().join("parent-acp-events.jsonl"),
            temp.path().join("parent-acp-report.json"),
            std::time::Duration::from_secs(1),
        )
    }

    fn record_attempt_with_parent_run(
        external_run: Option<ExternalAgentRun>,
        run_name: &str,
    ) -> Result<(AttemptOutcomeEvidence, tempfile::TempDir, PathBuf, RunId)> {
        let (temp, repo) = super::super::tests::injected_repository();
        let run_id = RunId::new(run_name)?;
        let mut writer = ArtifactRunWriter::reserve(
            &repo,
            RunArtifactFamily::Supervise,
            run_id.clone(),
            "mars-supervise",
        )?;
        let mut journal = None;
        let mut autonomy_kpis = AutonomyKpiCollector::default();
        let artifacts = Mutex::new(SharedSupervisorArtifacts {
            writer: &mut writer,
            journal: &mut journal,
            autonomy_kpis: &mut autonomy_kpis,
            checkpoint: None,
        });
        let initial = grok_worker_selection_event();
        let recorded = record_child_attempt_outcome(
            &artifacts,
            &run_id,
            "assignment-1",
            1,
            AgentRole::Worker,
            &[],
            std::slice::from_ref(&initial),
            "grok",
            Some("grok-code-fast-1"),
            Some("high"),
            true,
            false,
            SupervisorExecutionRuntime::Verified,
            external_run.as_ref(),
            &BTreeMap::new(),
            None,
        )?;
        let relative = PathBuf::from("selection-attempts/assignment-1.attempt-1.json");
        let stored_path = repo
            .join(RunArtifactFamily::Supervise.run_root())
            .join(run_id.as_str())
            .join(&relative);
        let stored: AttemptOutcomeEvidence = serde_json::from_slice(&std::fs::read(&stored_path)?)?;
        assert_eq!(stored, recorded);
        Ok((recorded, temp, repo, run_id))
    }

    fn parent_run_with_trusted_acp(
        temp: &tempfile::TempDir,
        repo: &Path,
        model: &str,
        cost: GrokAcpNativeCostEquivalent,
    ) -> ExternalAgentRun {
        let mut external_run =
            super::super::tests::injected_verified_run(&injected_parent_command(temp, repo));
        external_run.grok_acp_parent_evidence =
            Some(trusted_grok_acp_parent_evidence(model, "high", cost));
        external_run
    }

    #[test]
    fn record_child_attempt_outcome_retains_parent_acp_identity_and_execution_cost() -> Result<()> {
        let (temp, repo) = super::super::tests::injected_repository();
        let external_run = parent_run_with_trusted_acp(
            &temp,
            &repo,
            "grok-code-fast-1",
            GrokAcpNativeCostEquivalent::Known {
                cost_usd_ticks: 20_000_000,
                microunits: 200,
            },
        );
        let (recorded, _, _, _) =
            record_attempt_with_parent_run(Some(external_run), "parent-acp-outcome-record")?;
        let observed = recorded
            .observed_candidate
            .as_ref()
            .expect("mapped observed candidate");
        assert_eq!(observed.runtime, "grok");
        assert_eq!(observed.model, "grok-code-fast-1");
        assert_eq!(observed.effort, ReasoningEffort::High);
        assert_eq!(recorded.costs.execution_cost_microunits, Some(200));
        assert_eq!(recorded.costs.rework_cost_microunits, Some(0));
        assert!(recorded.costs.environment_cost_microunits.is_none());
        assert!(project_numeric_row(&recorded).is_none());
        Ok(())
    }

    #[test]
    fn worker_retry_observed_spend_attributes_to_rework_not_execution() -> Result<()> {
        let (temp, repo) = super::super::tests::injected_repository();
        let external_run = parent_run_with_trusted_acp(
            &temp,
            &repo,
            "grok-code-fast-1",
            GrokAcpNativeCostEquivalent::Known {
                cost_usd_ticks: 10_000_000,
                microunits: 88,
            },
        );
        let run_id = RunId::new("worker-rework-phase")?;
        let mut writer = ArtifactRunWriter::reserve(
            &repo,
            RunArtifactFamily::Supervise,
            run_id.clone(),
            "mars-supervise",
        )?;
        let mut journal = None;
        let mut autonomy_kpis = AutonomyKpiCollector::default();
        let artifacts = Mutex::new(SharedSupervisorArtifacts {
            writer: &mut writer,
            journal: &mut journal,
            autonomy_kpis: &mut autonomy_kpis,
            checkpoint: None,
        });
        let initial = grok_worker_selection_event();
        let recorded = record_child_attempt_outcome(
            &artifacts,
            &run_id,
            "assignment-1",
            2,
            AgentRole::Worker,
            &[],
            std::slice::from_ref(&initial),
            "grok",
            Some("grok-code-fast-1"),
            Some("high"),
            true,
            false,
            SupervisorExecutionRuntime::Verified,
            Some(&external_run),
            &BTreeMap::new(),
            Some(attempt_parent_phase_continuation_from_count(Some(0))),
        )?;
        assert_eq!(recorded.costs.execution_cost_microunits, Some(0));
        assert_eq!(recorded.costs.rework_cost_microunits, Some(88));
        assert!(recorded.costs.environment_cost_microunits.is_none());
        Ok(())
    }

    #[test]
    fn observed_requested_mismatch_is_recorded_but_not_numeric_eligible() -> Result<()> {
        let (temp, repo) = super::super::tests::injected_repository();
        let external_run = parent_run_with_trusted_acp(
            &temp,
            &repo,
            "gpt-5.6-sol",
            GrokAcpNativeCostEquivalent::Known {
                cost_usd_ticks: 10_000_000,
                microunits: 100,
            },
        );
        let (recorded, _, _, _) =
            record_attempt_with_parent_run(Some(external_run), "parent-acp-mismatch-record")?;
        assert_eq!(
            recorded
                .observed_candidate
                .as_ref()
                .map(|key| key.model.as_str()),
            Some("gpt-5.6-sol")
        );
        assert!(project_numeric_row(&recorded).is_none());
        Ok(())
    }

    #[test]
    fn incomplete_parent_acp_observation_cannot_promote_identity_or_cost() -> Result<()> {
        let (temp, repo) = super::super::tests::injected_repository();
        let mut external_run = parent_run_with_trusted_acp(
            &temp,
            &repo,
            "grok-code-fast-1",
            GrokAcpNativeCostEquivalent::Known {
                cost_usd_ticks: 1,
                microunits: 0,
            },
        );
        external_run
            .grok_acp_parent_evidence
            .as_mut()
            .expect("parent evidence")
            .resolution_status = "incomplete".to_string();
        let (recorded, _, _, _) =
            record_attempt_with_parent_run(Some(external_run), "parent-acp-incomplete-record")?;
        assert!(recorded.observed_candidate.is_none());
        assert!(recorded.costs.execution_cost_microunits.is_none());
        Ok(())
    }

    #[test]
    fn missing_parent_run_cannot_fabricate_observation() -> Result<()> {
        let (recorded, _, _, _) =
            record_attempt_with_parent_run(None, "parent-acp-missing-run-record")?;
        assert!(recorded.observed_candidate.is_none());
        assert!(recorded.costs.execution_cost_microunits.is_none());
        Ok(())
    }

    #[test]
    fn partial_parent_execution_cost_excludes_numeric_projection() -> Result<()> {
        let (temp, repo) = super::super::tests::injected_repository();
        let external_run = parent_run_with_trusted_acp(
            &temp,
            &repo,
            "grok-code-fast-1",
            GrokAcpNativeCostEquivalent::Unknown {
                reason: "terminal usage marked incomplete or cost partial".to_string(),
            },
        );
        let (recorded, _, _, _) =
            record_attempt_with_parent_run(Some(external_run), "parent-acp-partial-cost-record")?;
        assert!(recorded.observed_candidate.is_some());
        assert!(recorded.costs.execution_cost_microunits.is_none());
        assert!(project_numeric_row(&recorded).is_none());
        Ok(())
    }

    fn parent_auditor_run_with_trusted_acp_on(
        temp: &tempfile::TempDir,
        repo: &Path,
        microunits: u64,
        cost_usd_ticks: u64,
    ) -> ExternalAgentRun {
        let mut external_run =
            super::super::tests::injected_verified_run(&injected_parent_command(temp, repo));
        external_run.grok_acp_parent_evidence = Some(trusted_grok_acp_parent_evidence(
            "grok-code-fast-1",
            "high",
            GrokAcpNativeCostEquivalent::Known {
                cost_usd_ticks,
                microunits,
            },
        ));
        external_run
    }

    #[test]
    fn parent_review_cost_binding_sums_stacked_auditor_dispatches() {
        let (temp, repo) = super::super::tests::injected_repository();
        let mut binding = ParentWorkerAttemptReviewCostBinding::bind(
            "assignment-a",
            1,
            ParentDispatchedReviewCycleSlot::FirstCycle,
        );
        binding.begin_stacked_parent_review_lenses(2);
        binding.observe_parent_auditor_external_run(
            &parent_auditor_run_with_trusted_acp_on(&temp, &repo, 11, 1_100_000),
            &BTreeMap::new(),
        );
        binding.observe_parent_auditor_external_run(
            &parent_auditor_run_with_trusted_acp_on(&temp, &repo, 29, 2_900_000),
            &BTreeMap::new(),
        );
        assert_eq!(binding.parent_auditor_invocation_count(), 2);
        assert_eq!(binding.review_total_microunits(), Some(40));
        assert!(binding.parent_review_dispatch_set_complete_for_test());
        assert!(binding.parent_review_cycle_actually_dispatched());
    }

    #[test]
    fn partial_lens_dispatch_advances_cycle_counter_without_complete_telemetry() {
        let (temp, repo) = super::super::tests::injected_repository();
        let mut binding = ParentWorkerAttemptReviewCostBinding::bind(
            "assignment-a",
            1,
            ParentDispatchedReviewCycleSlot::FirstCycle,
        );
        binding.begin_stacked_parent_review_lenses(2);
        binding.observe_parent_auditor_external_run(
            &parent_auditor_run_with_trusted_acp_on(&temp, &repo, 7, 700_000),
            &BTreeMap::new(),
        );
        binding.record_parent_auditor_lens_undispatched();
        assert!(binding.parent_review_cycle_actually_dispatched());
        assert!(!binding.parent_review_dispatch_set_complete_for_test());
        let mut completed_parent_review_cycles = Some(0usize);
        advance_completed_parent_review_cycles_after_actual_dispatch(
            &mut completed_parent_review_cycles,
            &binding,
        );
        assert_eq!(completed_parent_review_cycles, Some(1));
        assert_eq!(
            review_cycle_slot_for_completed_dispatched_cycles(completed_parent_review_cycles),
            ParentDispatchedReviewCycleSlot::SubsequentCycle
        );
        assert_eq!(
            binding.persistable_review_phase_cost_microunits(),
            Some(None)
        );
    }

    #[test]
    fn parent_review_cost_binding_unknown_contaminates_total() {
        let (temp, repo) = super::super::tests::injected_repository();
        let mut binding = ParentWorkerAttemptReviewCostBinding::bind(
            "assignment-a",
            1,
            ParentDispatchedReviewCycleSlot::FirstCycle,
        );
        binding.begin_stacked_parent_review_lenses(2);
        binding.observe_parent_auditor_external_run(
            &parent_auditor_run_with_trusted_acp_on(&temp, &repo, 5, 500_000),
            &BTreeMap::new(),
        );
        let mut incomplete = parent_auditor_run_with_trusted_acp_on(&temp, &repo, 0, 0);
        incomplete
            .grok_acp_parent_evidence
            .as_mut()
            .expect("parent evidence")
            .resolution_status = "incomplete".to_string();
        binding.observe_parent_auditor_external_run(&incomplete, &BTreeMap::new());
        assert_eq!(binding.parent_auditor_invocation_count(), 2);
        assert!(binding.review_total_microunits().is_none());
    }

    #[test]
    fn parent_review_cost_binding_overflow_makes_total_unknown() {
        let (temp, repo) = super::super::tests::injected_repository();
        let ticks_per_microunit = 100_000;
        let microunits = u64::MAX / ticks_per_microunit;
        let run = parent_auditor_run_with_trusted_acp_on(
            &temp,
            &repo,
            microunits,
            microunits * ticks_per_microunit,
        );
        let dispatch_count =
            usize::try_from(u64::MAX / microunits + 1).expect("overflow dispatch count fits usize");
        let mut binding = ParentWorkerAttemptReviewCostBinding::bind(
            "assignment-a",
            1,
            ParentDispatchedReviewCycleSlot::FirstCycle,
        );
        binding.begin_stacked_parent_review_lenses(dispatch_count);
        for _ in 0..dispatch_count {
            binding.observe_parent_auditor_external_run(&run, &BTreeMap::new());
        }
        assert_eq!(binding.parent_auditor_invocation_count(), dispatch_count);
        assert!(binding.review_total_microunits().is_none());
    }

    #[test]
    fn parent_review_cost_binding_isolated_per_assignment_attempt() {
        let (temp, repo) = super::super::tests::injected_repository();
        let mut first = ParentWorkerAttemptReviewCostBinding::bind(
            "assignment-a",
            1,
            ParentDispatchedReviewCycleSlot::FirstCycle,
        );
        let mut second = ParentWorkerAttemptReviewCostBinding::bind(
            "assignment-a",
            2,
            ParentDispatchedReviewCycleSlot::SubsequentCycle,
        );
        let mut other = ParentWorkerAttemptReviewCostBinding::bind(
            "assignment-b",
            1,
            ParentDispatchedReviewCycleSlot::FirstCycle,
        );
        first.begin_stacked_parent_review_lenses(1);
        second.begin_stacked_parent_review_lenses(1);
        other.begin_stacked_parent_review_lenses(1);
        first.observe_parent_auditor_external_run(
            &parent_auditor_run_with_trusted_acp_on(&temp, &repo, 11, 1_100_000),
            &BTreeMap::new(),
        );
        second.observe_parent_auditor_external_run(
            &parent_auditor_run_with_trusted_acp_on(&temp, &repo, 22, 2_200_000),
            &BTreeMap::new(),
        );
        other.observe_parent_auditor_external_run(
            &parent_auditor_run_with_trusted_acp_on(&temp, &repo, 33, 3_300_000),
            &BTreeMap::new(),
        );
        assert_eq!(first.review_total_microunits(), Some(11));
        assert_eq!(second.review_total_microunits(), Some(22));
        assert_eq!(other.review_total_microunits(), Some(33));
    }

    #[test]
    fn persist_worker_attempt_review_cost_rejects_partial_stacked_lens_sum() -> Result<()> {
        let (temp, repo) = super::super::tests::injected_repository();
        let run_id = RunId::new("review-cost-partial-stack")?;
        let mut writer = ArtifactRunWriter::reserve(
            &repo,
            RunArtifactFamily::Supervise,
            run_id.clone(),
            "mars-supervise",
        )?;
        let mut journal = None;
        let mut autonomy_kpis = AutonomyKpiCollector::default();
        let artifacts = Mutex::new(SharedSupervisorArtifacts {
            writer: &mut writer,
            journal: &mut journal,
            autonomy_kpis: &mut autonomy_kpis,
            checkpoint: None,
        });
        let initial = grok_worker_selection_event();
        let mut recorded = record_child_attempt_outcome(
            &artifacts,
            &run_id,
            "assignment-1",
            1,
            AgentRole::Worker,
            &[],
            std::slice::from_ref(&initial),
            "grok",
            Some("grok-code-fast-1"),
            Some("high"),
            true,
            false,
            SupervisorExecutionRuntime::Verified,
            None,
            &BTreeMap::new(),
            None,
        )?;
        let mut binding = ParentWorkerAttemptReviewCostBinding::bind(
            "assignment-1",
            1,
            ParentDispatchedReviewCycleSlot::FirstCycle,
        );
        binding.begin_stacked_parent_review_lenses(2);
        binding.observe_parent_auditor_external_run(
            &parent_auditor_run_with_trusted_acp_on(&temp, &repo, 50, 5_000_000),
            &BTreeMap::new(),
        );
        binding.record_parent_auditor_lens_undispatched();
        assert!(!binding.parent_review_dispatch_set_complete_for_test());
        persist_worker_attempt_review_cost(&artifacts, &binding, &mut recorded)?;
        assert!(recorded.costs.review_cost_microunits.is_none());
        let stored: AttemptOutcomeEvidence = serde_json::from_slice(&std::fs::read(
            repo.join(RunArtifactFamily::Supervise.run_root())
                .join(run_id.as_str())
                .join("selection-attempts/assignment-1.attempt-1.json"),
        )?)?;
        assert!(stored.costs.review_cost_microunits.is_none());
        Ok(())
    }

    #[test]
    fn persist_worker_attempt_review_cost_rejects_assignment_attempt_mismatch() -> Result<()> {
        let (temp, repo) = super::super::tests::injected_repository();
        let run_id = RunId::new("review-cost-binding-mismatch")?;
        let mut writer = ArtifactRunWriter::reserve(
            &repo,
            RunArtifactFamily::Supervise,
            run_id.clone(),
            "mars-supervise",
        )?;
        let mut journal = None;
        let mut autonomy_kpis = AutonomyKpiCollector::default();
        let artifacts = Mutex::new(SharedSupervisorArtifacts {
            writer: &mut writer,
            journal: &mut journal,
            autonomy_kpis: &mut autonomy_kpis,
            checkpoint: None,
        });
        let initial = grok_worker_selection_event();
        let mut recorded = record_child_attempt_outcome(
            &artifacts,
            &run_id,
            "assignment-1",
            1,
            AgentRole::Worker,
            &[],
            std::slice::from_ref(&initial),
            "grok",
            Some("grok-code-fast-1"),
            Some("high"),
            true,
            false,
            SupervisorExecutionRuntime::Verified,
            None,
            &BTreeMap::new(),
            None,
        )?;
        let mut binding = ParentWorkerAttemptReviewCostBinding::bind(
            "other-assignment",
            1,
            ParentDispatchedReviewCycleSlot::FirstCycle,
        );
        binding.begin_stacked_parent_review_lenses(1);
        binding.observe_parent_auditor_external_run(
            &parent_auditor_run_with_trusted_acp_on(&temp, &repo, 1, 100_000),
            &BTreeMap::new(),
        );
        let error = persist_worker_attempt_review_cost(&artifacts, &binding, &mut recorded)
            .expect_err("binding mismatch must fail closed");
        assert!(error.to_string().contains("does not match attempt record"));
        drop(temp);
        Ok(())
    }

    #[test]
    fn persist_worker_attempt_review_cost_preserves_execution_and_identity() -> Result<()> {
        let (temp, repo) = super::super::tests::injected_repository();
        let run_id = RunId::new("review-cost-persist-record")?;
        let external_run = parent_run_with_trusted_acp(
            &temp,
            &repo,
            "grok-code-fast-1",
            GrokAcpNativeCostEquivalent::Known {
                cost_usd_ticks: 20_000_000,
                microunits: 200,
            },
        );
        let mut writer = ArtifactRunWriter::reserve(
            &repo,
            RunArtifactFamily::Supervise,
            run_id.clone(),
            "mars-supervise",
        )?;
        let mut journal = None;
        let mut autonomy_kpis = AutonomyKpiCollector::default();
        let artifacts = Mutex::new(SharedSupervisorArtifacts {
            writer: &mut writer,
            journal: &mut journal,
            autonomy_kpis: &mut autonomy_kpis,
            checkpoint: None,
        });
        let initial = grok_worker_selection_event();
        let mut recorded = record_child_attempt_outcome(
            &artifacts,
            &run_id,
            "assignment-1",
            1,
            AgentRole::Worker,
            &[],
            std::slice::from_ref(&initial),
            "grok",
            Some("grok-code-fast-1"),
            Some("high"),
            true,
            false,
            SupervisorExecutionRuntime::Verified,
            Some(&external_run),
            &BTreeMap::new(),
            None,
        )?;
        let mut binding = ParentWorkerAttemptReviewCostBinding::bind(
            "assignment-1",
            1,
            ParentDispatchedReviewCycleSlot::FirstCycle,
        );
        binding.begin_stacked_parent_review_lenses(1);
        binding.observe_parent_auditor_external_run(
            &parent_auditor_run_with_trusted_acp_on(&temp, &repo, 17, 1_700_000),
            &BTreeMap::new(),
        );
        persist_worker_attempt_review_cost(&artifacts, &binding, &mut recorded)?;
        let stored: AttemptOutcomeEvidence = serde_json::from_slice(&std::fs::read(
            repo.join(RunArtifactFamily::Supervise.run_root())
                .join(run_id.as_str())
                .join("selection-attempts/assignment-1.attempt-1.json"),
        )?)?;
        assert_eq!(stored.costs.review_cost_microunits, Some(17));
        assert_eq!(stored.costs.rereview_cost_microunits, Some(0));
        assert_eq!(stored.costs.execution_cost_microunits, Some(200));
        assert_eq!(stored.observed_candidate, recorded.observed_candidate);
        Ok(())
    }

    #[test]
    fn parent_auditor_retry_preserves_parent_acp_observation() -> Result<()> {
        let (temp, repo) = super::super::tests::injected_repository();
        let run_id = RunId::new("parent-acp-auditor-retry-record")?;
        let external_run = parent_run_with_trusted_acp(
            &temp,
            &repo,
            "grok-code-fast-1",
            GrokAcpNativeCostEquivalent::Known {
                cost_usd_ticks: 20_000_000,
                microunits: 200,
            },
        );
        let mut writer = ArtifactRunWriter::reserve(
            &repo,
            RunArtifactFamily::Supervise,
            run_id.clone(),
            "mars-supervise",
        )?;
        let mut journal = None;
        let mut autonomy_kpis = AutonomyKpiCollector::default();
        let artifacts = Mutex::new(SharedSupervisorArtifacts {
            writer: &mut writer,
            journal: &mut journal,
            autonomy_kpis: &mut autonomy_kpis,
            checkpoint: None,
        });
        let initial = grok_worker_selection_event();
        let mut recorded = record_child_attempt_outcome(
            &artifacts,
            &run_id,
            "assignment-1",
            1,
            AgentRole::Worker,
            &[],
            std::slice::from_ref(&initial),
            "grok",
            Some("grok-code-fast-1"),
            Some("high"),
            true,
            false,
            SupervisorExecutionRuntime::Verified,
            Some(&external_run),
            &BTreeMap::new(),
            None,
        )?;
        let mut review_binding = ParentWorkerAttemptReviewCostBinding::bind(
            "assignment-1",
            1,
            ParentDispatchedReviewCycleSlot::FirstCycle,
        );
        review_binding.begin_stacked_parent_review_lenses(1);
        review_binding.observe_parent_auditor_external_run(
            &parent_auditor_run_with_trusted_acp_on(&temp, &repo, 9, 900_000),
            &BTreeMap::new(),
        );
        persist_worker_attempt_review_cost(&artifacts, &review_binding, &mut recorded)?;
        record_parent_auditor_retry(&artifacts, &recorded, Some(FailureClass::Unknown))?;
        let stored: AttemptOutcomeEvidence = serde_json::from_slice(&std::fs::read(
            repo.join(RunArtifactFamily::Supervise.run_root())
                .join(run_id.as_str())
                .join("selection-attempts/assignment-1.attempt-1.json"),
        )?)?;
        assert_eq!(stored.observed_candidate, recorded.observed_candidate);
        assert_eq!(
            stored.costs.execution_cost_microunits,
            recorded.costs.execution_cost_microunits
        );
        assert_eq!(stored.costs.review_cost_microunits, Some(9));
        assert_eq!(stored.parent_result, Some(OutcomeResult::Rejected));
        assert_eq!(stored.failure_class, Some(FailureClass::Unknown));
        assert_eq!(
            stored.parent_cause.as_deref(),
            Some("parent_auditor_authorized_retry")
        );
        Ok(())
    }

    #[test]
    fn subsequent_review_cycle_persists_rereview_not_review() -> Result<()> {
        let (temp, repo) = super::super::tests::injected_repository();
        let run_id = RunId::new("rereview-phase-slot")?;
        let mut writer = ArtifactRunWriter::reserve(
            &repo,
            RunArtifactFamily::Supervise,
            run_id.clone(),
            "mars-supervise",
        )?;
        let mut journal = None;
        let mut autonomy_kpis = AutonomyKpiCollector::default();
        let artifacts = Mutex::new(SharedSupervisorArtifacts {
            writer: &mut writer,
            journal: &mut journal,
            autonomy_kpis: &mut autonomy_kpis,
            checkpoint: None,
        });
        let initial = grok_worker_selection_event();
        let mut recorded = record_child_attempt_outcome(
            &artifacts,
            &run_id,
            "assignment-1",
            2,
            AgentRole::Worker,
            &[],
            std::slice::from_ref(&initial),
            "grok",
            Some("grok-code-fast-1"),
            Some("high"),
            true,
            false,
            SupervisorExecutionRuntime::Verified,
            None,
            &BTreeMap::new(),
            Some(attempt_parent_phase_continuation_from_count(Some(1))),
        )?;
        let mut binding = ParentWorkerAttemptReviewCostBinding::bind(
            "assignment-1",
            2,
            ParentDispatchedReviewCycleSlot::SubsequentCycle,
        );
        binding.begin_stacked_parent_review_lenses(1);
        binding.observe_parent_auditor_external_run(
            &parent_auditor_run_with_trusted_acp_on(&temp, &repo, 31, 3_100_000),
            &BTreeMap::new(),
        );
        persist_worker_attempt_review_cost(&artifacts, &binding, &mut recorded)?;
        assert_eq!(recorded.costs.review_cost_microunits, Some(0));
        assert_eq!(recorded.costs.rereview_cost_microunits, Some(31));
        Ok(())
    }

    #[test]
    fn unknown_review_cycle_slot_withholds_review_phase_costs() -> Result<()> {
        let (temp, repo) = super::super::tests::injected_repository();
        let run_id = RunId::new("unknown-review-cycle")?;
        let mut writer = ArtifactRunWriter::reserve(
            &repo,
            RunArtifactFamily::Supervise,
            run_id.clone(),
            "mars-supervise",
        )?;
        let mut journal = None;
        let mut autonomy_kpis = AutonomyKpiCollector::default();
        let artifacts = Mutex::new(SharedSupervisorArtifacts {
            writer: &mut writer,
            journal: &mut journal,
            autonomy_kpis: &mut autonomy_kpis,
            checkpoint: None,
        });
        let initial = grok_worker_selection_event();
        let mut recorded = record_child_attempt_outcome(
            &artifacts,
            &run_id,
            "assignment-1",
            2,
            AgentRole::Worker,
            &[],
            std::slice::from_ref(&initial),
            "grok",
            Some("grok-code-fast-1"),
            Some("high"),
            true,
            false,
            SupervisorExecutionRuntime::Verified,
            None,
            &BTreeMap::new(),
            None,
        )?;
        let mut binding = ParentWorkerAttemptReviewCostBinding::bind(
            "assignment-1",
            2,
            review_cycle_slot_from_continuation(recorded.parent_phase_continuation.as_ref()),
        );
        binding.begin_stacked_parent_review_lenses(1);
        binding.observe_parent_auditor_external_run(
            &parent_auditor_run_with_trusted_acp_on(&temp, &repo, 9, 900_000),
            &BTreeMap::new(),
        );
        persist_worker_attempt_review_cost(&artifacts, &binding, &mut recorded)?;
        assert!(recorded.costs.review_cost_microunits.is_none());
        assert!(recorded.costs.rereview_cost_microunits.is_none());
        Ok(())
    }

    #[test]
    fn proven_no_review_cycle_records_zero_review_and_rereview() -> Result<()> {
        let run_id = RunId::new("no-review-phase")?;
        let (_temp, repo) = super::super::tests::injected_repository();
        let mut writer = ArtifactRunWriter::reserve(
            &repo,
            RunArtifactFamily::Supervise,
            run_id.clone(),
            "mars-supervise",
        )?;
        let mut journal = None;
        let mut autonomy_kpis = AutonomyKpiCollector::default();
        let artifacts = Mutex::new(SharedSupervisorArtifacts {
            writer: &mut writer,
            journal: &mut journal,
            autonomy_kpis: &mut autonomy_kpis,
            checkpoint: None,
        });
        let mut recorded = fixture();
        recorded.run_id = run_id.as_str().to_string();
        recorded.costs.environment_cost_microunits = None;
        persist_proven_no_parent_review_cycle_costs(&artifacts, &mut recorded)?;
        assert_eq!(recorded.costs.review_cost_microunits, Some(0));
        assert_eq!(recorded.costs.rereview_cost_microunits, Some(0));
        assert!(recorded.costs.environment_cost_microunits.is_none());
        Ok(())
    }

    fn minimal_external_run_for_proven_environment_helper() -> ExternalAgentRun {
        use crate::external_agent::{CapturedOutput, ExternalProgramTrust};
        ExternalAgentRun {
            command: vec!["test".into()],
            cwd: std::path::PathBuf::from("/"),
            timeout_seconds: 1,
            exit_code: Some(0),
            duration_ms: 1,
            timed_out: false,
            process_tree: None,
            side_effects: None,
            publishable: false,
            program_trust: ExternalProgramTrust::ExplicitCustom,
            codex_permissions: None,
            stdout: CapturedOutput::default(),
            stderr: CapturedOutput::default(),
            error: None,
            output_last_message: None,
            grok_stream_usage_evidence: None,
            grok_acp_parent_evidence: None,
            cursor_managed_parent_evidence: None,
            codex_parent_evidence: None,
        }
    }

    #[test]
    fn worker_attempt_proven_no_environment_native_spend() {
        assert!(super::worker_attempt_proven_no_environment_native_spend(
            SupervisorExecutionRuntime::NonpublishableSimulation,
            "fake",
            None,
            None,
        ));

        assert!(!super::worker_attempt_proven_no_environment_native_spend(
            SupervisorExecutionRuntime::Verified,
            "codex",
            None,
            None,
        ));

        assert!(!super::worker_attempt_proven_no_environment_native_spend(
            SupervisorExecutionRuntime::NonpublishableSimulation,
            "fake",
            None,
            Some(0),
        ));

        let mut grok_parent_run = minimal_external_run_for_proven_environment_helper();
        grok_parent_run.grok_acp_parent_evidence = Some(trusted_grok_acp_parent_evidence(
            "grok-code-fast-1",
            "high",
            GrokAcpNativeCostEquivalent::Known {
                cost_usd_ticks: 1,
                microunits: 1,
            },
        ));
        assert!(!super::worker_attempt_proven_no_environment_native_spend(
            SupervisorExecutionRuntime::NonpublishableSimulation,
            "fake",
            Some(&grok_parent_run),
            None,
        ));

        let mut codex_parent_run = minimal_external_run_for_proven_environment_helper();
        codex_parent_run.codex_parent_evidence = Some(trusted_codex_parent_evidence(
            TrustedCodexParentEvidenceInput {
                requested_model: Some("gpt-5.6-sol"),
                requested_effort: Some("high"),
                rollout_model: "gpt-5.6-sol",
                rollout_effort: "high",
                observed_model: "gpt-5.6-sol",
                observed_effort: "high",
                server_rerouted: None,
                usage: known_codex_usage(1_000_000, 1_000_000),
                resolution_status: "complete",
            },
        ));
        assert!(!super::worker_attempt_proven_no_environment_native_spend(
            SupervisorExecutionRuntime::NonpublishableSimulation,
            "fake",
            Some(&codex_parent_run),
            None,
        ));
    }

    #[test]
    fn persist_proven_no_environment_attributable_cost_stamps_zero_when_unset() -> Result<()> {
        let run_id = RunId::new("proven-no-environment")?;
        let (_temp, repo) = super::super::tests::injected_repository();
        let mut writer = ArtifactRunWriter::reserve(
            &repo,
            RunArtifactFamily::Supervise,
            run_id.clone(),
            "mars-supervise",
        )?;
        let mut journal = None;
        let mut autonomy_kpis = AutonomyKpiCollector::default();
        let artifacts = Mutex::new(SharedSupervisorArtifacts {
            writer: &mut writer,
            journal: &mut journal,
            autonomy_kpis: &mut autonomy_kpis,
            checkpoint: None,
        });
        let mut recorded = fixture();
        recorded.run_id = run_id.as_str().to_string();
        recorded.costs.environment_cost_microunits = None;
        persist_proven_no_environment_attributable_cost(&artifacts, &mut recorded)?;
        assert_eq!(recorded.costs.environment_cost_microunits, Some(0));
        Ok(())
    }

    #[test]
    fn record_child_attempt_outcome_stamps_environment_zero_for_fake_nonpublishable_simulation(
    ) -> Result<()> {
        let (temp, repo) = super::super::tests::injected_repository();
        let command = injected_parent_command(&temp, &repo);
        let fake_run = super::super::reporting::deterministic_fake_run(
            &command,
            br#"{"accepted":true}"#.to_vec(),
        );
        assert!(fake_run.process_tree.is_none());
        let run_id = RunId::new("fake-nonpublishable-environment")?;
        let mut writer = ArtifactRunWriter::reserve(
            &repo,
            RunArtifactFamily::Supervise,
            run_id.clone(),
            "mars-supervise",
        )?;
        let mut journal = None;
        let mut autonomy_kpis = AutonomyKpiCollector::default();
        let artifacts = Mutex::new(SharedSupervisorArtifacts {
            writer: &mut writer,
            journal: &mut journal,
            autonomy_kpis: &mut autonomy_kpis,
            checkpoint: None,
        });
        let recorded = record_child_attempt_outcome(
            &artifacts,
            &run_id,
            "assignment-1",
            1,
            AgentRole::Worker,
            &[],
            &[],
            "fake",
            None,
            None,
            false,
            false,
            SupervisorExecutionRuntime::NonpublishableSimulation,
            Some(&fake_run),
            &BTreeMap::new(),
            None,
        )?;
        assert_eq!(recorded.costs.environment_cost_microunits, Some(0));
        Ok(())
    }

    fn record_verified_attempt_with_account_observe(
        run_name: &str,
        account_observe: Option<(AccountObserveOutcomeKind, Option<u64>)>,
    ) -> Result<AttemptOutcomeEvidence> {
        let (_temp, repo) = super::super::tests::injected_repository();
        let run_id = RunId::new(run_name)?;
        let mut writer = ArtifactRunWriter::reserve(
            &repo,
            RunArtifactFamily::Supervise,
            run_id.clone(),
            "mars-supervise",
        )?;
        let mut journal = None;
        let mut autonomy_kpis = AutonomyKpiCollector::default();
        let artifacts = Mutex::new(SharedSupervisorArtifacts {
            writer: &mut writer,
            journal: &mut journal,
            autonomy_kpis: &mut autonomy_kpis,
            checkpoint: None,
        });
        record_child_attempt_outcome_with_account_observe(
            &artifacts,
            &run_id,
            "assignment-1",
            1,
            AgentRole::Worker,
            &[],
            &[],
            "grok",
            Some("grok-code-fast-1"),
            Some("high"),
            true,
            false,
            SupervisorExecutionRuntime::Verified,
            None,
            &BTreeMap::new(),
            None,
            account_observe,
            None,
        )
    }

    #[test]
    fn failed_or_unknown_account_observe_cannot_become_environment_zero() -> Result<()> {
        for (run_name, kind, number) in [
            (
                "failed-observe-supplied-zero",
                AccountObserveOutcomeKind::Failed,
                Some(0),
            ),
            (
                "unknown-observe-supplied-zero",
                AccountObserveOutcomeKind::Unknown,
                Some(0),
            ),
        ] {
            let recorded =
                record_verified_attempt_with_account_observe(run_name, Some((kind, number)))?;
            assert!(
                recorded.costs.environment_cost_microunits.is_none(),
                "{kind:?} with {number:?} must stay None"
            );
        }
        Ok(())
    }

    #[test]
    fn observed_account_observe_without_a_number_stays_none() -> Result<()> {
        let recorded = record_verified_attempt_with_account_observe(
            "observed-observe-missing-number",
            Some((AccountObserveOutcomeKind::Observed, None)),
        )?;
        assert!(recorded.costs.environment_cost_microunits.is_none());
        Ok(())
    }

    #[test]
    fn record_child_attempt_outcome_leaves_environment_none_for_trusted_grok_parent_run(
    ) -> Result<()> {
        let (temp, repo) = super::super::tests::injected_repository();
        let external_run = parent_run_with_trusted_acp(
            &temp,
            &repo,
            "grok-code-fast-1",
            GrokAcpNativeCostEquivalent::Known {
                cost_usd_ticks: 1,
                microunits: 1,
            },
        );
        let (recorded, ..) =
            record_attempt_with_parent_run(Some(external_run), "trusted-grok-environment-none")?;
        assert!(recorded.costs.environment_cost_microunits.is_none());
        Ok(())
    }

    #[test]
    fn rejected_and_accepted_attempt_rows_sum_without_double_counting() -> Result<()> {
        let (temp, repo) = super::super::tests::injected_repository();
        let first_run = parent_run_with_trusted_acp(
            &temp,
            &repo,
            "grok-code-fast-1",
            GrokAcpNativeCostEquivalent::Known {
                cost_usd_ticks: 1,
                microunits: 10,
            },
        );
        let second_run = parent_run_with_trusted_acp(
            &temp,
            &repo,
            "grok-code-fast-1",
            GrokAcpNativeCostEquivalent::Known {
                cost_usd_ticks: 1,
                microunits: 20,
            },
        );
        let run_id = RunId::new("sum-phase-rows")?;
        let mut writer = ArtifactRunWriter::reserve(
            &repo,
            RunArtifactFamily::Supervise,
            run_id.clone(),
            "mars-supervise",
        )?;
        let mut journal = None;
        let mut autonomy_kpis = AutonomyKpiCollector::default();
        let artifacts = Mutex::new(SharedSupervisorArtifacts {
            writer: &mut writer,
            journal: &mut journal,
            autonomy_kpis: &mut autonomy_kpis,
            checkpoint: None,
        });
        let initial = grok_worker_selection_event();
        let rejected = record_child_attempt_outcome(
            &artifacts,
            &run_id,
            "assignment-1",
            1,
            AgentRole::Worker,
            &[],
            std::slice::from_ref(&initial),
            "grok",
            Some("grok-code-fast-1"),
            Some("high"),
            true,
            true,
            SupervisorExecutionRuntime::Verified,
            Some(&first_run),
            &BTreeMap::new(),
            Some(attempt_parent_phase_continuation_from_count(Some(0))),
        )?;
        let accepted = record_child_attempt_outcome(
            &artifacts,
            &run_id,
            "assignment-1",
            2,
            AgentRole::Worker,
            &[],
            std::slice::from_ref(&initial),
            "grok",
            Some("grok-code-fast-1"),
            Some("high"),
            true,
            false,
            SupervisorExecutionRuntime::Verified,
            Some(&second_run),
            &BTreeMap::new(),
            Some(attempt_parent_phase_continuation_from_count(Some(1))),
        )?;
        let execution_total = rejected.costs.execution_cost_microunits.unwrap()
            + accepted.costs.execution_cost_microunits.unwrap();
        let rework_total = rejected.costs.rework_cost_microunits.unwrap()
            + accepted.costs.rework_cost_microunits.unwrap();
        assert_eq!(execution_total + rework_total, 30);
        assert_eq!(execution_total, 10);
        assert_eq!(rework_total, 20);
        assert_eq!(accepted.costs.rework_cost_microunits, Some(20));
        Ok(())
    }

    #[test]
    fn authenticated_reaudit_source_without_attempt_evidence_yields_unknown_history() -> Result<()>
    {
        let (_temp, repo) = super::super::tests::injected_repository();
        let run_id = RunId::new("reaudit-source-missing-proof")?;
        let mut writer = ArtifactRunWriter::reserve(
            &repo,
            RunArtifactFamily::Supervise,
            run_id.clone(),
            "mars-supervise",
        )?;
        let final_relative = RunArtifactFamily::Supervise.final_report_relative_path();
        writer.write_json(
            &final_relative,
            &super::super::tests::artifact_test_final_report(&run_id),
            ArtifactFileDisposition::Publishable,
        )?;
        writer.finalize(&final_relative, false)?;
        let proof =
            authenticated_prior_dispatched_review_cycle_proof(&repo, &run_id, "assignment-1")?;
        assert_eq!(proof, ParentPriorDispatchedReviewCycleProof::Unknown);
        assert_eq!(
            review_cycle_slot_for_completed_dispatched_cycles(prior_dispatched_review_cycle_count(
                &proof
            ),),
            ParentDispatchedReviewCycleSlot::Unknown
        );
        Ok(())
    }

    #[test]
    fn child_retry_bypass_persists_proven_no_review_zeros() -> Result<()> {
        let run_id = RunId::new("child-retry-no-review")?;
        let (_temp, repo) = super::super::tests::injected_repository();
        let mut writer = ArtifactRunWriter::reserve(
            &repo,
            RunArtifactFamily::Supervise,
            run_id.clone(),
            "mars-supervise",
        )?;
        let mut journal = None;
        let mut autonomy_kpis = AutonomyKpiCollector::default();
        let artifacts = Mutex::new(SharedSupervisorArtifacts {
            writer: &mut writer,
            journal: &mut journal,
            autonomy_kpis: &mut autonomy_kpis,
            checkpoint: None,
        });
        let mut recorded = fixture();
        recorded.run_id = run_id.as_str().to_string();
        recorded.costs.environment_cost_microunits = None;
        recorded.costs.review_cost_microunits = None;
        recorded.costs.rereview_cost_microunits = None;
        persist_proven_worker_attempt_bypassed_parent_review(&artifacts, &mut recorded)?;
        assert_eq!(recorded.costs.review_cost_microunits, Some(0));
        assert_eq!(recorded.costs.rereview_cost_microunits, Some(0));
        assert!(recorded.costs.environment_cost_microunits.is_none());
        Ok(())
    }

    #[test]
    fn attempt_journal_exports_requested_and_provider_reported_identity_basis() -> Result<()> {
        for reported in [false, true] {
            let (temp, repo) = super::super::tests::injected_repository();
            let mut evidence = trusted_codex_parent_evidence(TrustedCodexParentEvidenceInput {
                requested_model: Some("gpt-5.6-sol"),
                requested_effort: Some("high"),
                rollout_model: "gpt-5.6-sol",
                rollout_effort: "high",
                observed_model: "gpt-5.6-sol",
                observed_effort: "high",
                server_rerouted: None,
                usage: known_codex_usage(10, 4),
                resolution_status: "complete",
            });
            if !reported {
                evidence.observed_model = CodexParentResolvedField::Unknown;
                evidence.observed_effort = CodexParentResolvedField::Unknown;
            }
            let run = parent_run_with_codex_evidence(&temp, &repo, evidence);
            let restored: ExternalAgentRun = serde_json::from_slice(&serde_json::to_vec(&run)?)?;
            let recorded = record_codex_attempt(
                run,
                "attempt-identity-basis",
                1,
                "gpt-5.6-sol",
                &BTreeMap::new(),
                None,
            )?;
            assert!(recorded.observed_candidate.is_some());
            let expected = if reported {
                IdentityBasis::ProviderReported
            } else {
                IdentityBasis::Requested
            };
            assert_eq!(recorded.model_basis, Some(expected));
            assert_eq!(recorded.effort_basis, Some(expected));
            let wire = serde_json::to_value(&recorded)?;
            assert_eq!(wire["effort_basis"], serde_json::to_value(expected)?);
            assert_eq!(
                parent_attempt_identity_basis(
                    Some(&restored),
                    Some("gpt-5.6-sol"),
                    Some("high"),
                    recorded.observed_candidate.as_ref()
                ),
                (None, None)
            );
        }
        Ok(())
    }

    #[test]
    fn model_attribution_codex_multiple_turns_price_execution_rework_review_and_rereview(
    ) -> Result<()> {
        let (temp, repo) = super::super::tests::injected_repository();
        let mut external_run = parent_run_with_codex_evidence(
            &temp,
            &repo,
            trusted_codex_parent_evidence(TrustedCodexParentEvidenceInput {
                requested_model: Some("gpt-5.6-sol"),
                requested_effort: Some("high"),
                rollout_model: "gpt-5.6-sol",
                rollout_effort: "high",
                observed_model: "gpt-5.6-sol",
                observed_effort: "high",
                server_rerouted: None,
                usage: CodexParentTurnUsage::Known {
                    input_tokens: 25,
                    output_tokens: 7,
                    cached_input_tokens: 5,
                    reasoning_output_tokens: 2,
                },
                resolution_status: "complete",
            }),
        );
        external_run.retain_cli_parent_evidence_for_test(b"{\"type\":\"turn.completed\",\"usage\":{\"input_tokens\":10,\"output_tokens\":4,\"cached_input_tokens\":3,\"reasoning_output_tokens\":1}}\n{\"type\":\"turn.completed\",\"usage\":{\"input_tokens\":25,\"output_tokens\":7,\"cached_input_tokens\":5,\"reasoning_output_tokens\":2}}\n");
        let pricing = BTreeMap::from([(
            "gpt-5.6-sol".to_string(),
            ModelPricing {
                input_usd_per_million_tokens: 7.0,
                output_usd_per_million_tokens: 7.0,
            },
        )]);
        let usage = external_run.authenticated_codex_usage().unwrap();
        assert_eq!(usage.total_tokens, 46);
        assert_eq!(pricing["gpt-5.6-sol"].cost_usd(usage), 0.000322);
        // The existing economics format stores 100,000 units/USD and rounds.
        let expected = Some(32);
        assert_eq!(
            attributable_codex_execution_cost_microunits(&external_run, &pricing),
            expected
        );
        for attempt in [1, 2] {
            let recorded = record_codex_attempt(
                external_run.clone(),
                "multi-turn-codex-attempt",
                attempt,
                "gpt-5.6-sol",
                &pricing,
                None,
            )?;
            if attempt == 1 {
                assert_eq!(recorded.costs.execution_cost_microunits, expected);
            } else {
                assert_eq!(recorded.costs.rework_cost_microunits, expected);
            }
        }
        for slot in [
            ParentDispatchedReviewCycleSlot::FirstCycle,
            ParentDispatchedReviewCycleSlot::SubsequentCycle,
        ] {
            let recorded = persist_parent_auditor_review_cost(
                "multi-turn-codex-review",
                1,
                slot,
                &external_run,
                &pricing,
                None,
            )?;
            if slot == ParentDispatchedReviewCycleSlot::FirstCycle {
                assert_eq!(recorded.costs.review_cost_microunits, expected);
            } else {
                assert_eq!(recorded.costs.rereview_cost_microunits, expected);
            }
        }
        let max = usize::MAX;
        let turn = format!(
            r#"{{"type":"turn.completed","usage":{{"input_tokens":{max},"output_tokens":0}}}}"#
        );
        external_run.retain_cli_parent_evidence_for_test(format!("{turn}\n{turn}\n").as_bytes());
        assert!(attributable_codex_execution_cost_microunits(&external_run, &pricing).is_none());
        assert!(attributable_parent_auditor_cost_microunits(&external_run, &pricing).is_none());
        Ok(())
    }

    #[test]
    fn record_child_attempt_outcome_retains_parent_codex_identity_and_execution_cost() -> Result<()>
    {
        let (temp, repo) = super::super::tests::injected_repository();
        let external_run = parent_run_with_codex_evidence(
            &temp,
            &repo,
            trusted_codex_parent_evidence(TrustedCodexParentEvidenceInput {
                requested_model: Some("gpt-5.6-sol"),
                requested_effort: Some("high"),
                rollout_model: "gpt-5.6-sol",
                rollout_effort: "high",
                observed_model: "gpt-5.6-sol",
                observed_effort: "high",
                server_rerouted: None,
                usage: known_codex_usage(1_000_000, 1_000_000),
                resolution_status: "complete",
            }),
        );
        let recorded = record_codex_attempt(
            external_run,
            "parent-codex-outcome-record",
            1,
            "gpt-5.6-sol",
            &dated_codex_plan_pricing(),
            None,
        )?;
        let observed = recorded
            .observed_candidate
            .as_ref()
            .expect("mapped observed Codex candidate");
        assert_eq!(observed.runtime, "codex");
        assert_eq!(observed.model, "gpt-5.6-sol");
        assert_eq!(observed.effort, ReasoningEffort::High);
        assert_eq!(recorded.costs.execution_cost_microunits, Some(5_000_000));
        assert_eq!(recorded.costs.rework_cost_microunits, Some(0));
        assert!(recorded.costs.environment_cost_microunits.is_none());
        assert!(project_numeric_row(&recorded).is_none());
        Ok(())
    }

    #[test]
    fn incomplete_parent_codex_rollout_missing_cannot_promote_identity_or_cost() -> Result<()> {
        let (temp, repo) = super::super::tests::injected_repository();
        let external_run = parent_run_with_codex_evidence(
            &temp,
            &repo,
            trusted_codex_parent_evidence(TrustedCodexParentEvidenceInput {
                requested_model: Some("gpt-5.6-sol"),
                requested_effort: Some("high"),
                rollout_model: "gpt-5.6-sol",
                rollout_effort: "high",
                observed_model: "gpt-5.6-sol",
                observed_effort: "high",
                server_rerouted: None,
                usage: known_codex_usage(1_000_000, 1_000_000),
                resolution_status: "rollout_missing",
            }),
        );
        let recorded = record_codex_attempt(
            external_run,
            "parent-codex-rollout-missing-record",
            1,
            "gpt-5.6-sol",
            &dated_codex_plan_pricing(),
            None,
        )?;
        assert!(recorded.observed_candidate.is_none());
        assert!(recorded.costs.execution_cost_microunits.is_none());
        Ok(())
    }

    #[test]
    fn observed_requested_codex_mismatch_is_recorded_but_not_numeric_eligible() -> Result<()> {
        let (temp, repo) = super::super::tests::injected_repository();
        let external_run = parent_run_with_codex_evidence(
            &temp,
            &repo,
            trusted_codex_parent_evidence(TrustedCodexParentEvidenceInput {
                requested_model: Some("gpt-5.6-sol"),
                requested_effort: Some("high"),
                rollout_model: "gpt-5.6-luna",
                rollout_effort: "high",
                observed_model: "gpt-5.6-luna",
                observed_effort: "high",
                server_rerouted: None,
                usage: known_codex_usage(1_000_000, 1_000_000),
                resolution_status: "complete",
            }),
        );
        let recorded = record_codex_attempt(
            external_run,
            "parent-codex-mismatch-record",
            1,
            "gpt-5.6-sol",
            &dated_codex_plan_pricing(),
            None,
        )?;
        assert_eq!(
            recorded
                .observed_candidate
                .as_ref()
                .map(|key| key.model.as_str()),
            Some("gpt-5.6-luna")
        );
        assert_eq!(recorded.costs.execution_cost_microunits, Some(1_000_000));
        assert!(project_numeric_row(&recorded).is_none());
        Ok(())
    }

    #[test]
    fn parent_codex_reroute_keeps_whole_turn_cost_unallocated() -> Result<()> {
        let (temp, repo) = super::super::tests::injected_repository();
        let external_run = parent_run_with_codex_evidence(
            &temp,
            &repo,
            trusted_codex_parent_evidence(TrustedCodexParentEvidenceInput {
                requested_model: Some("gpt-5.6-sol"),
                requested_effort: Some("high"),
                rollout_model: "gpt-5-codex",
                rollout_effort: "high",
                observed_model: "gpt-5.6-luna",
                observed_effort: "high",
                server_rerouted: Some(CodexServerRerouteEvidence {
                    from: "gpt-5.6-sol".to_string(),
                    to: "gpt-5.6-luna".to_string(),
                }),
                usage: known_codex_usage(1_000_000, 1_000_000),
                resolution_status: "complete",
            }),
        );
        let recorded = record_codex_attempt(
            external_run,
            "parent-codex-reroute-record",
            1,
            "gpt-5.6-sol",
            &dated_codex_plan_pricing(),
            None,
        )?;
        assert!(recorded.observed_candidate.is_none());
        assert!(recorded.costs.execution_cost_microunits.is_none());
        assert!(project_numeric_row(&recorded).is_none());
        Ok(())
    }

    #[test]
    fn unpriced_parent_codex_model_leaves_execution_cost_none() -> Result<()> {
        let (temp, repo) = super::super::tests::injected_repository();
        let external_run = parent_run_with_codex_evidence(
            &temp,
            &repo,
            trusted_codex_parent_evidence(TrustedCodexParentEvidenceInput {
                requested_model: Some("gpt-5.6-sol"),
                requested_effort: Some("high"),
                rollout_model: "gpt-5.6-sol",
                rollout_effort: "high",
                observed_model: "gpt-5.6-sol",
                observed_effort: "high",
                server_rerouted: None,
                usage: known_codex_usage(1_000_000, 1_000_000),
                resolution_status: "complete",
            }),
        );
        let luna_only = BTreeMap::from([(
            "gpt-5.6-luna".to_string(),
            ModelPricing {
                input_usd_per_million_tokens: 2.0,
                output_usd_per_million_tokens: 8.0,
            },
        )]);
        let mut initial = codex_worker_selection_event();
        for prior in &mut initial.provenance.normalized_input.priors.models {
            if prior.runtime == "codex" && prior.model == "gpt-5.6-sol" {
                prior.api_pricing = None;
            }
        }
        let (_record_temp, record_repo) = super::super::tests::injected_repository();
        let run_id = RunId::new("parent-codex-unpriced-record")?;
        let mut writer = ArtifactRunWriter::reserve(
            &record_repo,
            RunArtifactFamily::Supervise,
            run_id.clone(),
            "mars-supervise",
        )?;
        let mut journal = None;
        let mut autonomy_kpis = AutonomyKpiCollector::default();
        let artifacts = Mutex::new(SharedSupervisorArtifacts {
            writer: &mut writer,
            journal: &mut journal,
            autonomy_kpis: &mut autonomy_kpis,
            checkpoint: None,
        });
        let recorded = record_child_attempt_outcome(
            &artifacts,
            &run_id,
            "assignment-1",
            1,
            AgentRole::Worker,
            &[],
            std::slice::from_ref(&initial),
            "codex",
            Some("gpt-5.6-sol"),
            Some("high"),
            true,
            false,
            SupervisorExecutionRuntime::Verified,
            Some(&external_run),
            &luna_only,
            None,
        )?;
        assert_eq!(
            recorded
                .observed_candidate
                .as_ref()
                .map(|key| key.model.as_str()),
            Some("gpt-5.6-sol")
        );
        assert!(recorded.costs.execution_cost_microunits.is_none());
        Ok(())
    }

    #[test]
    fn zero_zero_codex_usage_is_unknown_not_zero_cost() -> Result<()> {
        let (temp, repo) = super::super::tests::injected_repository();
        let external_run = parent_run_with_codex_evidence(
            &temp,
            &repo,
            trusted_codex_parent_evidence(TrustedCodexParentEvidenceInput {
                requested_model: Some("gpt-5.6-sol"),
                requested_effort: Some("high"),
                rollout_model: "gpt-5.6-sol",
                rollout_effort: "high",
                observed_model: "gpt-5.6-sol",
                observed_effort: "high",
                server_rerouted: None,
                usage: CodexParentTurnUsage::Unknown {
                    reason: "turn.completed usage was 0/0".to_string(),
                },
                resolution_status: "complete",
            }),
        );
        let recorded = record_codex_attempt(
            external_run,
            "parent-codex-zero-zero-usage-record",
            1,
            "gpt-5.6-sol",
            &dated_codex_plan_pricing(),
            None,
        )?;
        assert!(recorded.observed_candidate.is_some());
        assert!(recorded.costs.execution_cost_microunits.is_none());
        assert_ne!(recorded.costs.execution_cost_microunits, Some(0));
        Ok(())
    }

    #[test]
    fn record_child_attempt_outcome_leaves_environment_none_for_trusted_codex_parent_run(
    ) -> Result<()> {
        let (temp, repo) = super::super::tests::injected_repository();
        let external_run = parent_run_with_codex_evidence(
            &temp,
            &repo,
            trusted_codex_parent_evidence(TrustedCodexParentEvidenceInput {
                requested_model: Some("gpt-5.6-sol"),
                requested_effort: Some("high"),
                rollout_model: "gpt-5.6-sol",
                rollout_effort: "high",
                observed_model: "gpt-5.6-sol",
                observed_effort: "high",
                server_rerouted: None,
                usage: known_codex_usage(1_000_000, 1_000_000),
                resolution_status: "complete",
            }),
        );
        let recorded = record_codex_attempt(
            external_run,
            "trusted-codex-environment-none",
            1,
            "gpt-5.6-sol",
            &dated_codex_plan_pricing(),
            None,
        )?;
        assert_eq!(recorded.costs.execution_cost_microunits, Some(5_000_000));
        assert!(recorded.costs.environment_cost_microunits.is_none());
        Ok(())
    }

    #[test]
    fn worker_retry_codex_observed_spend_attributes_to_rework_not_execution() -> Result<()> {
        let (temp, repo) = super::super::tests::injected_repository();
        let external_run = parent_run_with_codex_evidence(
            &temp,
            &repo,
            trusted_codex_parent_evidence(TrustedCodexParentEvidenceInput {
                requested_model: Some("gpt-5.6-sol"),
                requested_effort: Some("high"),
                rollout_model: "gpt-5.6-sol",
                rollout_effort: "high",
                observed_model: "gpt-5.6-sol",
                observed_effort: "high",
                server_rerouted: None,
                usage: known_codex_usage(1_000_000, 1_000_000),
                resolution_status: "complete",
            }),
        );
        let recorded = record_codex_attempt(
            external_run,
            "worker-codex-rework-phase",
            2,
            "gpt-5.6-sol",
            &dated_codex_plan_pricing(),
            Some(attempt_parent_phase_continuation_from_count(Some(0))),
        )?;
        assert_eq!(recorded.costs.execution_cost_microunits, Some(0));
        assert_eq!(recorded.costs.rework_cost_microunits, Some(5_000_000));
        assert!(recorded.costs.environment_cost_microunits.is_none());
        Ok(())
    }

    #[test]
    fn complete_codex_parent_auditor_plan_price_records_review() -> Result<()> {
        let (temp, repo) = super::super::tests::injected_repository();
        let external_run = parent_run_with_codex_evidence(
            &temp,
            &repo,
            trusted_codex_parent_evidence(TrustedCodexParentEvidenceInput {
                requested_model: Some("gpt-5.6-sol"),
                requested_effort: Some("high"),
                rollout_model: "gpt-5.6-sol",
                rollout_effort: "high",
                observed_model: "gpt-5.6-sol",
                observed_effort: "high",
                server_rerouted: None,
                usage: known_codex_usage(1_000_000, 1_000_000),
                resolution_status: "complete",
            }),
        );
        let recorded = persist_parent_auditor_review_cost(
            "codex-parent-auditor-review-complete",
            1,
            ParentDispatchedReviewCycleSlot::FirstCycle,
            &external_run,
            &dated_codex_plan_pricing(),
            None,
        )?;
        assert_eq!(recorded.costs.review_cost_microunits, Some(5_000_000));
        assert_eq!(recorded.costs.rereview_cost_microunits, Some(0));
        assert!(recorded.costs.environment_cost_microunits.is_none());
        Ok(())
    }

    #[test]
    fn incomplete_or_missing_codex_parent_auditor_usage_cannot_promote_review() -> Result<()> {
        let (temp, repo) = super::super::tests::injected_repository();
        let incomplete = parent_run_with_codex_evidence(
            &temp,
            &repo,
            trusted_codex_parent_evidence(TrustedCodexParentEvidenceInput {
                requested_model: Some("gpt-5.6-sol"),
                requested_effort: Some("high"),
                rollout_model: "gpt-5.6-sol",
                rollout_effort: "high",
                observed_model: "gpt-5.6-sol",
                observed_effort: "high",
                server_rerouted: None,
                usage: known_codex_usage(1_000_000, 1_000_000),
                resolution_status: "rollout_missing",
            }),
        );
        let incomplete_recorded = persist_parent_auditor_review_cost(
            "codex-parent-auditor-review-incomplete",
            1,
            ParentDispatchedReviewCycleSlot::FirstCycle,
            &incomplete,
            &dated_codex_plan_pricing(),
            None,
        )?;
        assert!(incomplete_recorded.costs.review_cost_microunits.is_none());
        assert!(incomplete_recorded.costs.rereview_cost_microunits.is_none());
        assert!(incomplete_recorded
            .costs
            .environment_cost_microunits
            .is_none());

        let missing_usage = parent_run_with_codex_evidence(
            &temp,
            &repo,
            trusted_codex_parent_evidence(TrustedCodexParentEvidenceInput {
                requested_model: Some("gpt-5.6-sol"),
                requested_effort: Some("high"),
                rollout_model: "gpt-5.6-sol",
                rollout_effort: "high",
                observed_model: "gpt-5.6-sol",
                observed_effort: "high",
                server_rerouted: None,
                usage: CodexParentTurnUsage::Unknown {
                    reason: "turn.completed usage was absent".to_string(),
                },
                resolution_status: "complete",
            }),
        );
        let missing_recorded = persist_parent_auditor_review_cost(
            "codex-parent-auditor-review-missing-usage",
            1,
            ParentDispatchedReviewCycleSlot::FirstCycle,
            &missing_usage,
            &dated_codex_plan_pricing(),
            None,
        )?;
        assert!(missing_recorded.costs.review_cost_microunits.is_none());
        assert!(missing_recorded.costs.rereview_cost_microunits.is_none());
        assert!(missing_recorded.costs.environment_cost_microunits.is_none());
        Ok(())
    }

    #[test]
    fn observed_requested_codex_parent_auditor_mismatch_is_not_priced_from_requested() -> Result<()>
    {
        let (temp, repo) = super::super::tests::injected_repository();
        let external_run = parent_run_with_codex_evidence(
            &temp,
            &repo,
            trusted_codex_parent_evidence(TrustedCodexParentEvidenceInput {
                requested_model: Some("gpt-5.6-sol"),
                requested_effort: Some("high"),
                rollout_model: "gpt-5.6-luna",
                rollout_effort: "high",
                observed_model: "gpt-5.6-luna",
                observed_effort: "high",
                server_rerouted: None,
                usage: known_codex_usage(1_000_000, 1_000_000),
                resolution_status: "complete",
            }),
        );
        let recorded = persist_parent_auditor_review_cost(
            "codex-parent-auditor-review-mismatch",
            1,
            ParentDispatchedReviewCycleSlot::FirstCycle,
            &external_run,
            &dated_codex_plan_pricing(),
            None,
        )?;
        assert_eq!(recorded.costs.review_cost_microunits, Some(1_000_000));
        assert_ne!(recorded.costs.review_cost_microunits, Some(5_000_000));
        assert_eq!(recorded.costs.rereview_cost_microunits, Some(0));
        assert!(recorded.costs.environment_cost_microunits.is_none());
        Ok(())
    }

    #[test]
    fn codex_parent_auditor_reroute_keeps_review_cost_unallocated() -> Result<()> {
        let (temp, repo) = super::super::tests::injected_repository();
        let external_run = parent_run_with_codex_evidence(
            &temp,
            &repo,
            trusted_codex_parent_evidence(TrustedCodexParentEvidenceInput {
                requested_model: Some("gpt-5.6-sol"),
                requested_effort: Some("high"),
                rollout_model: "gpt-5-codex",
                rollout_effort: "high",
                observed_model: "gpt-5.6-luna",
                observed_effort: "high",
                server_rerouted: Some(CodexServerRerouteEvidence {
                    from: "gpt-5.6-sol".to_string(),
                    to: "gpt-5.6-luna".to_string(),
                }),
                usage: known_codex_usage(1_000_000, 1_000_000),
                resolution_status: "complete",
            }),
        );
        let recorded = persist_parent_auditor_review_cost(
            "codex-parent-auditor-review-reroute",
            1,
            ParentDispatchedReviewCycleSlot::FirstCycle,
            &external_run,
            &dated_codex_plan_pricing(),
            None,
        )?;
        assert!(recorded.costs.review_cost_microunits.is_none());
        assert!(recorded.costs.environment_cost_microunits.is_none());
        Ok(())
    }

    #[test]
    fn unpriced_codex_parent_auditor_model_leaves_review_none() -> Result<()> {
        let (temp, repo) = super::super::tests::injected_repository();
        let external_run = parent_run_with_codex_evidence(
            &temp,
            &repo,
            trusted_codex_parent_evidence(TrustedCodexParentEvidenceInput {
                requested_model: Some("gpt-5.6-sol"),
                requested_effort: Some("high"),
                rollout_model: "gpt-5.6-sol",
                rollout_effort: "high",
                observed_model: "gpt-5.6-sol",
                observed_effort: "high",
                server_rerouted: None,
                usage: known_codex_usage(1_000_000, 1_000_000),
                resolution_status: "complete",
            }),
        );
        let luna_only = BTreeMap::from([(
            "gpt-5.6-luna".to_string(),
            ModelPricing {
                input_usd_per_million_tokens: 2.0,
                output_usd_per_million_tokens: 8.0,
            },
        )]);
        let recorded = persist_parent_auditor_review_cost(
            "codex-parent-auditor-review-unpriced",
            1,
            ParentDispatchedReviewCycleSlot::FirstCycle,
            &external_run,
            &luna_only,
            None,
        )?;
        assert!(recorded.costs.review_cost_microunits.is_none());
        assert!(recorded.costs.rereview_cost_microunits.is_none());
        assert!(recorded.costs.environment_cost_microunits.is_none());
        Ok(())
    }

    #[test]
    fn zero_zero_codex_parent_auditor_usage_is_unknown_not_zero_review() -> Result<()> {
        let (temp, repo) = super::super::tests::injected_repository();
        let external_run = parent_run_with_codex_evidence(
            &temp,
            &repo,
            trusted_codex_parent_evidence(TrustedCodexParentEvidenceInput {
                requested_model: Some("gpt-5.6-sol"),
                requested_effort: Some("high"),
                rollout_model: "gpt-5.6-sol",
                rollout_effort: "high",
                observed_model: "gpt-5.6-sol",
                observed_effort: "high",
                server_rerouted: None,
                usage: CodexParentTurnUsage::Unknown {
                    reason: "turn.completed usage was 0/0".to_string(),
                },
                resolution_status: "complete",
            }),
        );
        let recorded = persist_parent_auditor_review_cost(
            "codex-parent-auditor-review-zero-zero",
            1,
            ParentDispatchedReviewCycleSlot::FirstCycle,
            &external_run,
            &dated_codex_plan_pricing(),
            None,
        )?;
        assert!(recorded.costs.review_cost_microunits.is_none());
        assert_ne!(recorded.costs.review_cost_microunits, Some(0));
        assert!(recorded.costs.rereview_cost_microunits.is_none());
        assert!(recorded.costs.environment_cost_microunits.is_none());
        Ok(())
    }

    #[test]
    fn both_grok_and_codex_parent_auditor_evidence_leaves_review_none() -> Result<()> {
        let (temp, repo) = super::super::tests::injected_repository();
        let mut external_run = parent_run_with_codex_evidence(
            &temp,
            &repo,
            trusted_codex_parent_evidence(TrustedCodexParentEvidenceInput {
                requested_model: Some("gpt-5.6-sol"),
                requested_effort: Some("high"),
                rollout_model: "gpt-5.6-sol",
                rollout_effort: "high",
                observed_model: "gpt-5.6-sol",
                observed_effort: "high",
                server_rerouted: None,
                usage: known_codex_usage(1_000_000, 1_000_000),
                resolution_status: "complete",
            }),
        );
        external_run.grok_acp_parent_evidence = Some(trusted_grok_acp_parent_evidence(
            "grok-code-fast-1",
            "high",
            GrokAcpNativeCostEquivalent::Known {
                cost_usd_ticks: 1_700_000,
                microunits: 17,
            },
        ));
        let recorded = persist_parent_auditor_review_cost(
            "codex-parent-auditor-review-both-evidence",
            1,
            ParentDispatchedReviewCycleSlot::FirstCycle,
            &external_run,
            &dated_codex_plan_pricing(),
            None,
        )?;
        assert!(recorded.costs.review_cost_microunits.is_none());
        assert_ne!(recorded.costs.review_cost_microunits, Some(17));
        assert_ne!(recorded.costs.review_cost_microunits, Some(5_000_000));
        assert!(recorded.costs.environment_cost_microunits.is_none());
        Ok(())
    }

    #[test]
    fn later_codex_parent_auditor_cycle_persists_rereview_not_review() -> Result<()> {
        let (temp, repo) = super::super::tests::injected_repository();
        let external_run = parent_run_with_codex_evidence(
            &temp,
            &repo,
            trusted_codex_parent_evidence(TrustedCodexParentEvidenceInput {
                requested_model: Some("gpt-5.6-sol"),
                requested_effort: Some("high"),
                rollout_model: "gpt-5.6-sol",
                rollout_effort: "high",
                observed_model: "gpt-5.6-sol",
                observed_effort: "high",
                server_rerouted: None,
                usage: known_codex_usage(1_000_000, 1_000_000),
                resolution_status: "complete",
            }),
        );
        let recorded = persist_parent_auditor_review_cost(
            "codex-parent-auditor-rereview-cycle",
            2,
            ParentDispatchedReviewCycleSlot::SubsequentCycle,
            &external_run,
            &dated_codex_plan_pricing(),
            Some(attempt_parent_phase_continuation_from_count(Some(1))),
        )?;
        assert_eq!(recorded.costs.review_cost_microunits, Some(0));
        assert_eq!(recorded.costs.rereview_cost_microunits, Some(5_000_000));
        assert!(recorded.costs.environment_cost_microunits.is_none());
        Ok(())
    }

    #[test]
    fn api_token_pricing_computes_attributable_cost_and_fails_closed_when_zero() -> Result<()> {
        let pricing = ApiTokenPricing {
            input_microusd_per_mtok: 2_000_000,
            cached_input_microusd_per_mtok: 500_000,
            output_microusd_per_mtok: 8_000_000,
        };
        // 1M uncached input ($2) + 1M output ($8) = $10 -> 1_000_000 microunits (100_000 / USD)
        let cost = api_token_pricing_cost_microunits(pricing, 1_000_000, 0, 1_000_000);
        assert_eq!(cost, Some(1_000_000));

        let zero_pricing = ApiTokenPricing {
            input_microusd_per_mtok: 0,
            cached_input_microusd_per_mtok: 0,
            output_microusd_per_mtok: 0,
        };
        assert_eq!(
            api_token_pricing_cost_microunits(zero_pricing, 1_000_000, 0, 1_000_000),
            None
        );

        // Verify catalog/prior ApiTokenPricing fallback works in parent_attempt_observation_with_priors
        // when dated_plan_pricing does not list the model.
        let (temp, repo) = super::super::tests::injected_repository();
        let external_run = parent_run_with_codex_evidence(
            &temp,
            &repo,
            trusted_codex_parent_evidence(TrustedCodexParentEvidenceInput {
                requested_model: Some("gpt-5.6-sol"),
                requested_effort: Some("high"),
                rollout_model: "gpt-5.6-sol",
                rollout_effort: "high",
                observed_model: "gpt-5.6-sol",
                observed_effort: "high",
                server_rerouted: None,
                usage: known_codex_usage(500_000, 250_000),
                resolution_status: "complete",
            }),
        );
        let mut priors = crate::selection::built_in_prior_dataset()?.models;
        for prior in &mut priors {
            if prior.runtime == "codex" && prior.model == "gpt-5.6-sol" {
                prior.api_pricing = Some(pricing);
            }
        }
        let empty_plan_pricing = BTreeMap::new();
        let (_, observed_cost) = parent_attempt_observation_with_priors(
            Some(&external_run),
            AgentRole::Worker,
            "codex",
            Some("gpt-5.6-sol"),
            Some("high"),
            None,
            Some(&priors),
            &empty_plan_pricing,
        );
        // 0.5M * $2 ($1) + 0.25M * $8 ($2) = $3 -> 300_000 microunits
        assert_eq!(observed_cost, Some(300_000));
        Ok(())
    }

    #[test]
    fn amplification_telemetry_round_trips_through_this_run_loader_and_fails_closed() -> Result<()>
    {
        let (_temp, repo) = super::super::tests::injected_repository();
        let run_id = RunId::new("amp-roundtrip-run")?;
        let mut writer = ArtifactRunWriter::reserve(
            &repo,
            RunArtifactFamily::Supervise,
            run_id.clone(),
            "mars-supervise",
        )?;
        let run_dir = writer.run_dir().to_path_buf();
        let mut journal = None;
        let mut kpis = AutonomyKpiCollector::default();
        let artifacts = Mutex::new(SharedSupervisorArtifacts {
            writer: &mut writer,
            journal: &mut journal,
            autonomy_kpis: &mut kpis,
            checkpoint: None,
        });

        let mut row = fixture();
        row.run_id = run_id.as_str().to_string();
        row.parent_result = None;
        row.parent_cause = None;
        write_attempt_evidence(&artifacts, &row)?;

        let telemetry =
            PlannerAmplificationTelemetry::from_observed(1_000, 4_500, 75_000, 1, 1, 1, None)
                .expect("valid telemetry");
        record_attempt_amplification_telemetry(
            &artifacts,
            &run_id,
            &row.assignment_id,
            row.attempt,
            telemetry,
        )?;

        // Terminal parent stamp propagates parent_review_outcome onto the amplification file.
        let stamped = record_parent_terminal_assignment_result(
            &artifacts,
            &row,
            OutcomeResult::Accepted,
            None,
            None,
        )?;
        assert_eq!(stamped.parent_result, Some(OutcomeResult::Accepted));

        let loaded = load_this_run_outcome_records(&run_dir)?;
        assert_eq!(loaded.records.len(), 1);
        let amp = loaded.records[0]
            .amplification
            .as_ref()
            .expect("projected amplification telemetry");
        assert_eq!(amp.amplification_ratio_bp, 45_000);
        assert_eq!(amp.downstream_worker_cost_microunits, 75_000);
        assert_eq!(amp.conflict_count, 1);
        assert_eq!(amp.parent_review_outcome, Some(OutcomeResult::Accepted));

        // Corrupt amplification ratio must be excluded fail-closed without poisoning valid rows.
        std::fs::write(
            run_dir.join("selection-attempts/other.amplification-1.json"),
            r#"{"version":1,"run_id":"amp-roundtrip-run","assignment_id":"other","attempt":1,"telemetry":{"planner_tokens":100,"downstream_worker_tokens":500,"downstream_worker_cost_microunits":10,"retry_count":0,"churn_count":0,"conflict_count":0,"amplification_ratio_bp":999}}"#,
        )?;
        let loaded_with_bad = load_this_run_outcome_records(&run_dir)?;
        assert!(loaded_with_bad
            .exclusions
            .iter()
            .any(|e| e.contains("invalid_amplification_binding")));
        Ok(())
    }

    #[test]
    fn linked_planner_amplification_aggregates_children_runtime_neutrally_and_omits_unlinked_leaves(
    ) {
        let make_row = |assignment: &str,
                        attempt: usize,
                        role: AgentRole,
                        runtime: &str,
                        model: &str,
                        exec: u64,
                        rework: u64,
                        result: OutcomeResult| {
            let mut row = fixture();
            let candidate = CandidateKey {
                account_id: None,
                runtime: runtime.to_string(),
                model: model.to_string(),
                effort: ReasoningEffort::High,
            };
            row.run_id = "run-amp-linked".to_string();
            row.assignment_id = assignment.to_string();
            row.attempt = attempt;
            row.requested_runtime = runtime.to_string();
            row.requested_model = Some(model.to_string());
            row.observed_candidate = Some(candidate.clone());
            let binding = row.selection.as_mut().unwrap();
            binding.role = role;
            binding.requested_candidate = candidate;
            row.parent_result = Some(result);
            row.costs = AttemptAttributableCosts {
                execution_cost_microunits: Some(exec),
                review_cost_microunits: Some(1_000),
                rework_cost_microunits: Some(rework),
                rereview_cost_microunits: Some(0),
                environment_cost_microunits: Some(0),
            };
            row
        };

        // Planner runs on claude-code (proving runtime neutrality, not Codex-only).
        let planner = make_row(
            "planner-1",
            1,
            AgentRole::ChildOrchestrator,
            "claude-code",
            "claude-sonnet-5-6",
            10_000,
            0,
            OutcomeResult::Accepted,
        );
        // Child worker 1 retries once (attempt 1 rejected, attempt 2 accepted) with 1 conflict.
        let worker_1_a1 = make_row(
            "worker-1",
            1,
            AgentRole::Worker,
            "codex",
            "gpt-5.6-sol",
            15_000,
            0,
            OutcomeResult::Rejected,
        );
        let worker_1_a2 = make_row(
            "worker-1",
            2,
            AgentRole::Worker,
            "codex",
            "gpt-5.6-sol",
            0,
            20_000,
            OutcomeResult::Accepted,
        );
        // Child worker 2 runs on grok with 2 observed conflicts.
        let worker_2_a1 = make_row(
            "worker-2",
            1,
            AgentRole::Worker,
            "grok",
            "grok-code-fast-1",
            25_000,
            0,
            OutcomeResult::Accepted,
        );
        // Unlinked solo leaf worker and unlinked childless planner must both emit None.
        let solo_leaf = make_row(
            "solo-leaf",
            1,
            AgentRole::Worker,
            "codex",
            "gpt-5.6-sol",
            8_000,
            0,
            OutcomeResult::Accepted,
        );
        let childless_planner = make_row(
            "planner-empty",
            1,
            AgentRole::ChildOrchestrator,
            "claude-code",
            "claude-sonnet-5-6",
            9_000,
            0,
            OutcomeResult::Accepted,
        );

        let attempts = vec![
            planner,
            worker_1_a1,
            worker_1_a2,
            worker_2_a1,
            solo_leaf,
            childless_planner,
        ];
        let mut lineage = BTreeMap::new();
        let insert_lineage = |map: &mut BTreeMap<_, _>,
                              assignment: &str,
                              attempt: usize,
                              parent: Option<&str>,
                              tokens: u64,
                              conflicts: Option<u32>| {
            map.insert(
                (
                    "run-amp-linked".to_string(),
                    assignment.to_string(),
                    attempt,
                ),
                AttemptLineageEvidence {
                    version: ATTEMPT_LINEAGE_VERSION,
                    run_id: "run-amp-linked".to_string(),
                    assignment_id: assignment.to_string(),
                    attempt,
                    parent_assignment_id: parent.map(str::to_string),
                    observed_tokens: Some(tokens),
                    observed_conflicts: conflicts,
                },
            );
        };
        insert_lineage(&mut lineage, "planner-1", 1, None, 2_000, None);
        insert_lineage(
            &mut lineage,
            "worker-1",
            1,
            Some("planner-1"),
            3_000,
            Some(1),
        );
        insert_lineage(
            &mut lineage,
            "worker-1",
            2,
            Some("planner-1"),
            4_000,
            Some(0),
        );
        insert_lineage(
            &mut lineage,
            "worker-2",
            1,
            Some("planner-1"),
            5_000,
            Some(2),
        );
        insert_lineage(&mut lineage, "solo-leaf", 1, None, 1_500, None);
        insert_lineage(&mut lineage, "planner-empty", 1, None, 1_000, None);

        let computed = compute_linked_planner_amplification_from_attempts(
            &attempts,
            &lineage,
            &BTreeMap::new(),
            &BTreeMap::new(),
        );

        // Only planner-1 has linked downstream children.
        assert_eq!(computed.len(), 1);
        let planner_amp = computed
            .get(&("run-amp-linked".to_string(), "planner-1".to_string(), 1))
            .expect("linked planner amplification telemetry");
        assert_eq!(planner_amp.planner_tokens, 2_000);
        // Strictly children's tokens: 3000 + 4000 + 5000 = 12000 (planner's 2000 NOT counted).
        assert_eq!(planner_amp.downstream_worker_tokens, 12_000);
        // Ratio: 12000 / 2000 = 6.0x -> 60_000 bp.
        assert_eq!(planner_amp.amplification_ratio_bp, 60_000);
        // Strictly children's total costs: (15000+1000) + (20000+1000) + (25000+1000) = 63_000.
        // Planner's own 11_000 is NOT double-counted!
        assert_eq!(planner_amp.downstream_worker_cost_microunits, 63_000);
        assert_eq!(planner_amp.retry_count, 1);
        assert_eq!(planner_amp.churn_count, 1);
        assert_eq!(planner_amp.conflict_count, 3);
        assert_eq!(
            planner_amp.parent_review_outcome,
            Some(OutcomeResult::Accepted)
        );

        // Unlinked leaf workers and childless planners emit None (no self-counting).
        assert!(!computed.contains_key(&(
            "run-amp-linked".to_string(),
            "solo-leaf".to_string(),
            1
        )));
        assert!(!computed.contains_key(&("run-amp-linked".to_string(), "worker-1".to_string(), 1)));
        assert!(!computed.contains_key(&("run-amp-linked".to_string(), "worker-2".to_string(), 1)));
        assert!(!computed.contains_key(&(
            "run-amp-linked".to_string(),
            "planner-empty".to_string(),
            1
        )));
    }

    #[test]
    fn linked_planner_amplification_recomputes_report_conflicts_and_drops_stale_partial_totals(
    ) -> Result<()> {
        let run_id = RunId::new("amp-loader-regression")?;
        let make_attempt = |assignment_id: &str, role: AgentRole, exec_cost: u64| {
            let mut row = fixture();
            row.run_id = run_id.as_str().to_string();
            row.assignment_id = assignment_id.to_string();
            row.attempt = 1;
            row.verified_execution = true;
            row.parent_result = Some(OutcomeResult::Accepted);
            row.parent_cause = Some(FINAL_PARENT_ASSIGNMENT_REVIEW_CAUSE.to_string());
            if let Some(binding) = row.selection.as_mut() {
                binding.role = role;
            }
            row.costs = AttemptAttributableCosts {
                execution_cost_microunits: Some(exec_cost),
                review_cost_microunits: Some(0),
                rework_cost_microunits: Some(0),
                rereview_cost_microunits: Some(0),
                environment_cost_microunits: Some(0),
            };
            row
        };
        let make_lineage = |assignment_id: &str,
                            parent_assignment_id: Option<&str>,
                            observed_tokens: Option<u64>| {
            AttemptLineageEvidence {
                version: ATTEMPT_LINEAGE_VERSION,
                run_id: run_id.as_str().to_string(),
                assignment_id: assignment_id.to_string(),
                attempt: 1,
                parent_assignment_id: parent_assignment_id.map(str::to_string),
                observed_tokens,
                observed_conflicts: None,
            }
        };

        let root_row = make_attempt("root-1", AgentRole::Supervisor, 10_000);
        let coord_row = make_attempt("coord-1", AgentRole::ChildOrchestrator, 20_000);
        let worker1_row = make_attempt("worker-1", AgentRole::Worker, 40_000);
        let worker2_row = make_attempt("worker-2", AgentRole::Worker, 15_000);

        let root_lineage = make_lineage("root-1", None, Some(1_000));
        let coord_lineage = make_lineage("coord-1", Some("root-1"), Some(2_000));
        let worker1_lineage = make_lineage("worker-1", Some("coord-1"), Some(4_000));
        let worker2_missing_tokens_lineage = make_lineage("worker-2", Some("coord-1"), None);

        // Build final report carrying a ClaimConflict denial on worker-1.
        let mut worker1_report: OrchestratorReviewReport =
            serde_json::from_str(&super::super::tests::sample_child_report_json("worker-1"))?;
        worker1_report.role = AgentRole::Worker;
        worker1_report.accepted = true;
        worker1_report.rejected = false;
        worker1_report.status = ReviewStatus::Succeeded;
        worker1_report
            .gate_denials
            .push(crate::gate_denial::GateDenial::from_claim_conflict(
                "corr-claim-1",
                "worker-1",
                ["src/lib.rs"],
            )?);
        let mut report = super::super::tests::artifact_test_final_report(&run_id);
        report.orchestrator_reports = vec![worker1_report];
        let conflict_counts = observed_conflict_counts_from_final_report(&report);
        assert_eq!(conflict_counts.get("worker-1").copied(), Some(1));

        // Case 1: complete linked hierarchy (root-1 -> coord-1 -> worker-1) with report-derived
        // ClaimConflict must recompute conflict_count=1 for BOTH root-1 and coord-1 even if stale
        // interim amplification records with conflict_count=0 are present.
        let mut lineage_complete = BTreeMap::new();
        for item in [&root_lineage, &coord_lineage, &worker1_lineage] {
            lineage_complete.insert(
                (
                    item.run_id.clone(),
                    item.assignment_id.clone(),
                    item.attempt,
                ),
                item.clone(),
            );
        }
        let linked = compute_linked_planner_amplification_with_parents(
            &[root_row.clone(), coord_row.clone(), worker1_row.clone()],
            &lineage_complete,
            &BTreeMap::new(),
            &conflict_counts,
        );
        for (parent_id, expected_planner_tokens, expected_ratio_bp) in [
            ("root-1", 1_000u64, 40_000u32),
            ("coord-1", 2_000u64, 20_000u32),
        ] {
            let key = (run_id.as_str().to_string(), parent_id.to_string(), 1usize);
            assert!(linked.linked_parents.contains(&key));
            let telemetry = linked
                .telemetry
                .get(&key)
                .expect("fresh recomputed amplification telemetry");
            assert_eq!(telemetry.planner_tokens, expected_planner_tokens);
            assert_eq!(telemetry.downstream_worker_tokens, 4_000);
            assert_eq!(telemetry.downstream_worker_cost_microunits, 40_000);
            assert_eq!(telemetry.amplification_ratio_bp, expected_ratio_bp);
            assert_eq!(
                telemetry.conflict_count, 1,
                "{parent_id} must preserve report-derived ClaimConflict count"
            );
        }

        // Case 2: on-disk this-run loader with stale partial interim amplification files written
        // when only worker-1 had completed, followed by worker-2 lacking observed tokens, MUST
        // drop the stale partial totals and emit None for BOTH root-1 and coord-1.
        let temp = tempfile::tempdir()?;
        let attempts_dir = temp.path().join(ATTEMPT_EVIDENCE_DIR);
        std::fs::create_dir_all(&attempts_dir)?;
        for row in [&root_row, &coord_row, &worker1_row, &worker2_row] {
            std::fs::write(
                attempts_dir.join(format!("{}.attempt-1.json", row.assignment_id)),
                serde_json::to_vec_pretty(row)?,
            )?;
        }
        for lineage in [
            &root_lineage,
            &coord_lineage,
            &worker1_lineage,
            &worker2_missing_tokens_lineage,
        ] {
            std::fs::write(
                attempts_dir.join(format!(
                    "{}{ATTEMPT_LINEAGE_INFIX}1.json",
                    lineage.assignment_id
                )),
                serde_json::to_vec_pretty(lineage)?,
            )?;
        }
        // Write stale interim amplification records (from worker-1 alone, with conflict_count=0).
        for (parent_id, planner_tokens) in [("root-1", 1_000u64), ("coord-1", 2_000u64)] {
            let stale_amp = AttemptAmplificationEvidence {
                version: ATTEMPT_AMPLIFICATION_VERSION,
                run_id: run_id.as_str().to_string(),
                assignment_id: parent_id.to_string(),
                attempt: 1,
                telemetry: PlannerAmplificationTelemetry::from_observed(
                    planner_tokens,
                    4_000,
                    40_000,
                    0,
                    0,
                    0,
                    Some(OutcomeResult::Accepted),
                )
                .expect("valid stale interim telemetry"),
            };
            std::fs::write(
                attempts_dir.join(format!("{parent_id}{ATTEMPT_AMPLIFICATION_INFIX}1.json")),
                serde_json::to_vec_pretty(&stale_amp)?,
            )?;
        }

        let loaded = load_this_run_outcome_records(temp.path())?;
        for parent_id in [
            format!("{}:root-1:1", run_id.as_str()),
            format!("{}:coord-1:1", run_id.as_str()),
        ] {
            let record = loaded
                .records
                .iter()
                .find(|row| row.attempt_id == parent_id)
                .expect("parent outcome record loaded");
            assert!(
                record.amplification.is_none(),
                "this-run loader must emit None for {parent_id} instead of falling back to stale partial interim record"
            );
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linked_planner_amplification_prefers_recomputed_conflicts_and_drops_stale_partial_totals(
    ) -> Result<()> {
        let pricing = dated_codex_plan_pricing();
        let make_event = |assignment_id: &str, parent_id: Option<&str>, role: AgentRole| {
            let mut event = codex_worker_selection_event();
            event.assignment_id = Some(assignment_id.to_string());
            event.parent_assignment_id = parent_id.map(str::to_string);
            event.attempt = 1;
            event.role = role;
            event
        };
        let make_run = |temp: &tempfile::TempDir, repo: &Path, usage: CodexParentTurnUsage| {
            let resolution_status = match &usage {
                CodexParentTurnUsage::Known { .. } => "complete",
                CodexParentTurnUsage::Unknown { .. } => "partial",
            };
            parent_run_with_codex_evidence(
                temp,
                repo,
                trusted_codex_parent_evidence(TrustedCodexParentEvidenceInput {
                    requested_model: Some("gpt-5.6-sol"),
                    requested_effort: Some("high"),
                    rollout_model: "gpt-5.6-sol",
                    rollout_effort: "high",
                    observed_model: "gpt-5.6-sol",
                    observed_effort: "high",
                    server_rerouted: None,
                    usage,
                    resolution_status,
                }),
            )
        };
        let complete_and_accept = |artifacts: &Mutex<SharedSupervisorArtifacts<'_>>,
                                   mut row: AttemptOutcomeEvidence|
         -> Result<AttemptOutcomeEvidence> {
            row.costs.review_cost_microunits = Some(0);
            row.costs.rework_cost_microunits = Some(0);
            row.costs.rereview_cost_microunits = Some(0);
            row.costs.environment_cost_microunits = Some(0);
            record_parent_terminal_assignment_result(
                artifacts,
                &row,
                OutcomeResult::Accepted,
                None,
                None,
            )
        };

        // Case 1: real record + finalize + load_frozen_outcome_history with a ClaimConflict
        // denial on worker-1 must preserve conflict_count=1 rather than the stale interim 0.
        {
            let (temp, repo) = super::super::tests::injected_repository();
            let run_id = RunId::new("amp-conflict-run")?;
            let mut writer = ArtifactRunWriter::reserve(
                &repo,
                RunArtifactFamily::Supervise,
                run_id.clone(),
                "mars-supervise",
            )?;
            let run_dir = writer.run_dir().to_path_buf();
            let events = vec![
                make_event("root-1", None, AgentRole::Supervisor),
                make_event("coord-1", Some("root-1"), AgentRole::ChildOrchestrator),
                make_event("worker-1", Some("coord-1"), AgentRole::Worker),
            ];
            let root_run = make_run(&temp, &repo, known_codex_usage(1_000_000, 0));
            let coord_run = make_run(&temp, &repo, known_codex_usage(2_000_000, 0));
            let worker1_run = make_run(&temp, &repo, known_codex_usage(4_000_000, 0));
            {
                let mut journal = None;
                let mut autonomy_kpis = AutonomyKpiCollector::default();
                let artifacts = Mutex::new(SharedSupervisorArtifacts {
                    writer: &mut writer,
                    journal: &mut journal,
                    autonomy_kpis: &mut autonomy_kpis,
                    checkpoint: None,
                });
                let root_row = record_child_attempt_outcome(
                    &artifacts,
                    &run_id,
                    "root-1",
                    1,
                    AgentRole::Supervisor,
                    &events,
                    &[],
                    "codex",
                    Some("gpt-5.6-sol"),
                    Some("high"),
                    true,
                    false,
                    SupervisorExecutionRuntime::Verified,
                    Some(&root_run),
                    &pricing,
                    None,
                )?;
                let coord_row = record_child_attempt_outcome(
                    &artifacts,
                    &run_id,
                    "coord-1",
                    1,
                    AgentRole::ChildOrchestrator,
                    &events,
                    &[],
                    "codex",
                    Some("gpt-5.6-sol"),
                    Some("high"),
                    true,
                    false,
                    SupervisorExecutionRuntime::Verified,
                    Some(&coord_run),
                    &pricing,
                    None,
                )?;
                let worker1_row = record_child_attempt_outcome(
                    &artifacts,
                    &run_id,
                    "worker-1",
                    1,
                    AgentRole::Worker,
                    &events,
                    &[],
                    "codex",
                    Some("gpt-5.6-sol"),
                    Some("high"),
                    true,
                    false,
                    SupervisorExecutionRuntime::Verified,
                    Some(&worker1_run),
                    &pricing,
                    None,
                )?;

                // Confirm interim amplification records were actually written with conflict_count=0.
                for parent_id in ["root-1", "coord-1"] {
                    let interim: AttemptAmplificationEvidence =
                        serde_json::from_slice(&std::fs::read(
                            run_dir
                                .join("selection-attempts")
                                .join(format!("{parent_id}.amplification-1.json")),
                        )?)?;
                    assert_eq!(interim.telemetry.conflict_count, 0);
                }

                complete_and_accept(&artifacts, root_row)?;
                complete_and_accept(&artifacts, coord_row)?;
                complete_and_accept(&artifacts, worker1_row)?;
            }

            let mut profile: RoleEconomicsProfile = serde_json::from_str(include_str!(
                "../../tests/fixtures/supervise/supervisor-final-economics-v4.json"
            ))?;
            profile
                .execution
                .as_mut()
                .context("fixture execution")?
                .selection_decisions = events;
            let mut root_report: OrchestratorReviewReport =
                serde_json::from_str(&super::super::tests::sample_child_report_json("root-1"))?;
            root_report.role = AgentRole::Supervisor;
            root_report.accepted = true;
            root_report.rejected = false;
            root_report.status = ReviewStatus::Succeeded;
            let mut coord_report: OrchestratorReviewReport =
                serde_json::from_str(&super::super::tests::sample_child_report_json("coord-1"))?;
            coord_report.role = AgentRole::ChildOrchestrator;
            coord_report.accepted = true;
            coord_report.rejected = false;
            coord_report.status = ReviewStatus::Succeeded;
            let mut worker1_report: OrchestratorReviewReport =
                serde_json::from_str(&super::super::tests::sample_child_report_json("worker-1"))?;
            worker1_report.role = AgentRole::Worker;
            worker1_report.accepted = true;
            worker1_report.rejected = false;
            worker1_report.status = ReviewStatus::Succeeded;
            worker1_report
                .gate_denials
                .push(crate::gate_denial::GateDenial::from_claim_conflict(
                    "corr-claim-1",
                    "worker-1",
                    ["src/lib.rs"],
                )?);

            let mut report = super::super::tests::artifact_test_final_report(&run_id);
            report.runtime = SupervisorRuntime::Codex;
            report.publishable = true;
            report.success = true;
            report.accepted = true;
            report.rejected = false;
            report.status = ReviewStatus::Succeeded;
            report.role_economics_profile = Some(profile);
            report.orchestrator_reports = vec![root_report, coord_report, worker1_report];
            let final_relative = RunArtifactFamily::Supervise.final_report_relative_path();
            writer.write_json(
                &final_relative,
                &report,
                ArtifactFileDisposition::Publishable,
            )?;
            writer.finalize(&final_relative, false)?;

            let frozen = load_frozen_outcome_history(&repo, &RunId::new("next-run")?)?;
            let root_amp = frozen
                .rows
                .iter()
                .find(|row| row.attempt_id == "amp-conflict-run:root-1:1")
                .and_then(|row| row.amplification.as_ref())
                .expect("root-1 amplification telemetry");
            assert_eq!(root_amp.planner_tokens, 1_000_000);
            assert_eq!(root_amp.downstream_worker_tokens, 4_000_000);
            assert_eq!(root_amp.amplification_ratio_bp, 40_000);
            assert_eq!(
                root_amp.conflict_count, 1,
                "root-1 must preserve final-report ClaimConflict count instead of stale interim 0"
            );
            assert_eq!(
                root_amp.parent_review_outcome,
                Some(OutcomeResult::Accepted)
            );

            let coord_amp = frozen
                .rows
                .iter()
                .find(|row| row.attempt_id == "amp-conflict-run:coord-1:1")
                .and_then(|row| row.amplification.as_ref())
                .expect("coord-1 amplification telemetry");
            assert_eq!(coord_amp.planner_tokens, 2_000_000);
            assert_eq!(coord_amp.downstream_worker_tokens, 4_000_000);
            assert_eq!(coord_amp.amplification_ratio_bp, 20_000);
            assert_eq!(
                coord_amp.conflict_count, 1,
                "coord-1 must preserve final-report ClaimConflict count instead of stale interim 0"
            );
            assert_eq!(
                coord_amp.parent_review_outcome,
                Some(OutcomeResult::Accepted)
            );
        }

        // Case 2: a later child with missing tokens must cause BOTH this-run and frozen loaders
        // to emit None rather than falling back to the stale partial interim record from worker-1.
        {
            let (temp, repo) = super::super::tests::injected_repository();
            let run_id = RunId::new("amp-partial-run")?;
            let mut writer = ArtifactRunWriter::reserve(
                &repo,
                RunArtifactFamily::Supervise,
                run_id.clone(),
                "mars-supervise",
            )?;
            let run_dir = writer.run_dir().to_path_buf();
            let events = vec![
                make_event("root-1", None, AgentRole::Supervisor),
                make_event("coord-1", Some("root-1"), AgentRole::ChildOrchestrator),
                make_event("worker-1", Some("coord-1"), AgentRole::Worker),
                make_event("worker-2", Some("coord-1"), AgentRole::Worker),
            ];
            let root_run = make_run(&temp, &repo, known_codex_usage(1_000_000, 0));
            let coord_run = make_run(&temp, &repo, known_codex_usage(2_000_000, 0));
            let worker1_run = make_run(&temp, &repo, known_codex_usage(4_000_000, 0));
            let worker2_missing_tokens_run = make_run(
                &temp,
                &repo,
                CodexParentTurnUsage::Unknown {
                    reason: "provider omitted token counts".to_string(),
                },
            );
            {
                let mut journal = None;
                let mut autonomy_kpis = AutonomyKpiCollector::default();
                let artifacts = Mutex::new(SharedSupervisorArtifacts {
                    writer: &mut writer,
                    journal: &mut journal,
                    autonomy_kpis: &mut autonomy_kpis,
                    checkpoint: None,
                });
                let root_row = record_child_attempt_outcome(
                    &artifacts,
                    &run_id,
                    "root-1",
                    1,
                    AgentRole::Supervisor,
                    &events,
                    &[],
                    "codex",
                    Some("gpt-5.6-sol"),
                    Some("high"),
                    true,
                    false,
                    SupervisorExecutionRuntime::Verified,
                    Some(&root_run),
                    &pricing,
                    None,
                )?;
                let coord_row = record_child_attempt_outcome(
                    &artifacts,
                    &run_id,
                    "coord-1",
                    1,
                    AgentRole::ChildOrchestrator,
                    &events,
                    &[],
                    "codex",
                    Some("gpt-5.6-sol"),
                    Some("high"),
                    true,
                    false,
                    SupervisorExecutionRuntime::Verified,
                    Some(&coord_run),
                    &pricing,
                    None,
                )?;
                let worker1_row = record_child_attempt_outcome(
                    &artifacts,
                    &run_id,
                    "worker-1",
                    1,
                    AgentRole::Worker,
                    &events,
                    &[],
                    "codex",
                    Some("gpt-5.6-sol"),
                    Some("high"),
                    true,
                    false,
                    SupervisorExecutionRuntime::Verified,
                    Some(&worker1_run),
                    &pricing,
                    None,
                )?;

                // Partial interim files now exist for root-1 and coord-1 from worker-1 alone.
                assert!(run_dir
                    .join("selection-attempts/root-1.amplification-1.json")
                    .exists());
                assert!(run_dir
                    .join("selection-attempts/coord-1.amplification-1.json")
                    .exists());

                // Later child worker-2 completes without observed tokens.
                let _worker2_row = record_child_attempt_outcome(
                    &artifacts,
                    &run_id,
                    "worker-2",
                    1,
                    AgentRole::Worker,
                    &events,
                    &[],
                    "codex",
                    Some("gpt-5.6-sol"),
                    Some("high"),
                    true,
                    false,
                    SupervisorExecutionRuntime::Verified,
                    Some(&worker2_missing_tokens_run),
                    &pricing,
                    None,
                )?;

                complete_and_accept(&artifacts, root_row)?;
                complete_and_accept(&artifacts, coord_row)?;
                complete_and_accept(&artifacts, worker1_row)?;
            }

            // This-run loader must drop stale partial totals and emit None for both parents.
            let this_run = load_this_run_outcome_records(&run_dir)?;
            for parent_id in ["amp-partial-run:root-1:1", "amp-partial-run:coord-1:1"] {
                let row = this_run
                    .records
                    .iter()
                    .find(|record| record.attempt_id == parent_id)
                    .expect("parent outcome record in this-run loader");
                assert!(
                    row.amplification.is_none(),
                    "this-run loader must emit None for {parent_id} when a linked child lacks tokens"
                );
            }

            let mut profile: RoleEconomicsProfile = serde_json::from_str(include_str!(
                "../../tests/fixtures/supervise/supervisor-final-economics-v4.json"
            ))?;
            profile
                .execution
                .as_mut()
                .context("fixture execution")?
                .selection_decisions = events;
            let make_child_report =
                |id: &str, role: AgentRole| -> Result<OrchestratorReviewReport> {
                    let mut item: OrchestratorReviewReport =
                        serde_json::from_str(&super::super::tests::sample_child_report_json(id))?;
                    item.role = role;
                    item.accepted = true;
                    item.rejected = false;
                    item.status = ReviewStatus::Succeeded;
                    Ok(item)
                };
            let mut report = super::super::tests::artifact_test_final_report(&run_id);
            report.runtime = SupervisorRuntime::Codex;
            report.publishable = true;
            report.success = true;
            report.accepted = true;
            report.rejected = false;
            report.status = ReviewStatus::Succeeded;
            report.role_economics_profile = Some(profile);
            report.orchestrator_reports = vec![
                make_child_report("root-1", AgentRole::Supervisor)?,
                make_child_report("coord-1", AgentRole::ChildOrchestrator)?,
                make_child_report("worker-1", AgentRole::Worker)?,
                make_child_report("worker-2", AgentRole::Worker)?,
            ];
            let final_relative = RunArtifactFamily::Supervise.final_report_relative_path();
            writer.write_json(
                &final_relative,
                &report,
                ArtifactFileDisposition::Publishable,
            )?;
            writer.finalize(&final_relative, false)?;

            // Frozen loader must also drop stale partial totals and emit None for both parents.
            let frozen = load_frozen_outcome_history(&repo, &RunId::new("next-run")?)?;
            for parent_id in ["amp-partial-run:root-1:1", "amp-partial-run:coord-1:1"] {
                let row = frozen
                    .rows
                    .iter()
                    .find(|record| record.attempt_id == parent_id)
                    .expect("parent outcome record in frozen loader");
                assert!(
                    row.amplification.is_none(),
                    "frozen loader must emit None for {parent_id} when a linked child lacks tokens"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn transition_calibration_fits_at_threshold_detects_oscillation_and_falls_back_below() {
        let make_attempt = |assignment: &str,
                            attempt: usize,
                            runtime: &str,
                            model: &str,
                            exec: u64,
                            rework: u64| {
            let mut row = fixture();
            let candidate = CandidateKey {
                account_id: None,
                runtime: runtime.to_string(),
                model: model.to_string(),
                effort: ReasoningEffort::High,
            };
            row.assignment_id = assignment.to_string();
            row.attempt = attempt;
            row.requested_runtime = runtime.to_string();
            row.requested_model = Some(model.to_string());
            row.observed_candidate = Some(candidate.clone());
            row.selection.as_mut().unwrap().requested_candidate = candidate;
            row.costs = AttemptAttributableCosts {
                execution_cost_microunits: Some(exec),
                review_cost_microunits: Some(1_000),
                rework_cost_microunits: Some(rework),
                rereview_cost_microunits: Some(0),
                environment_cost_microunits: Some(0),
            };
            row
        };

        // (i) Unrelated assignments with different models MUST NOT produce transition samples.
        let unrelated = vec![
            make_attempt("a-1", 1, "codex", "model-a", 10_000, 0),
            make_attempt("a-2", 1, "codex", "model-b", 12_000, 3_000),
            make_attempt("a-3", 1, "codex", "model-a", 12_000, 4_000),
            make_attempt("a-4", 1, "codex", "model-b", 12_000, 5_000),
        ];
        let cal_unrelated = fit_transition_calibration_from_attempts(&unrelated);
        assert_eq!(cal_unrelated.telemetry.transition_count, 0);
        assert_eq!(cal_unrelated.telemetry.switch_count, 0);
        assert_eq!(cal_unrelated.telemetry.model_change_samples, 0);
        assert!(cal_unrelated.samples.is_empty());
        assert!(cal_unrelated
            .telemetry
            .fitted_model_change_microunits
            .is_none());

        // (ii) Newly seen destination models with no independent baseline MUST be skipped
        // rather than producing delta=0 and replacing the 10_000/25_000 fallback with 0.
        let single_seen = vec![
            make_attempt("s-1", 1, "codex", "model-a", 10_000, 0),
            make_attempt("s-1", 2, "codex", "model-new-1", 10_000, 0),
            make_attempt("s-2", 1, "codex", "model-a", 10_000, 0),
            make_attempt("s-2", 2, "codex", "model-new-2", 10_000, 0),
            make_attempt("s-3", 1, "codex", "model-a", 10_000, 0),
            make_attempt("s-3", 2, "codex", "model-new-3", 10_000, 0),
        ];
        let cal_single = fit_transition_calibration_from_attempts(&single_seen);
        assert_eq!(cal_single.telemetry.switch_count, 3);
        assert_eq!(cal_single.telemetry.model_change_samples, 0);
        assert!(cal_single.samples.is_empty());
        assert!(cal_single
            .telemetry
            .fitted_model_change_microunits
            .is_none());

        // (iii) Genuine same-assignment consecutive switches (attempt 1 -> 2 -> 3 -> 4)
        // with independent non-switch baselines for both model-a and model-b.
        // Independent non-switch baselines:
        // - model-a: task-x attempt 1 -> total 11_000
        // - model-b: base-b attempt 1 -> total 12_000
        let below = vec![
            make_attempt("base-b", 1, "codex", "model-b", 11_000, 0),
            make_attempt("task-x", 1, "codex", "model-a", 10_000, 0),
            make_attempt("task-x", 2, "codex", "model-b", 12_000, 3_000),
            make_attempt("task-x", 3, "codex", "model-a", 12_000, 4_000),
        ];
        let cal_below = fit_transition_calibration_from_attempts(&below);
        assert_eq!(cal_below.telemetry.model_change_samples, 2);
        assert_eq!(cal_below.telemetry.oscillation_count, 1);
        assert!(cal_below.telemetry.fitted_model_change_microunits.is_none());

        // 3rd same-assignment consecutive switch reaches threshold (>= 3) -> fitted cost emitted.
        let mut calibrated = below;
        calibrated.push(make_attempt("task-x", 4, "codex", "model-b", 12_000, 5_000));
        let cal = fit_transition_calibration_from_attempts(&calibrated);
        assert_eq!(cal.telemetry.model_change_samples, 3);
        assert_eq!(cal.telemetry.switch_count, 3);
        assert_eq!(cal.telemetry.oscillation_count, 2);
        // Observed switch costs against independent non-switch baselines:
        // - attempt 1 -> 2 (model-b, baseline 12_000, total 16_000, rework 3_000): max(3_000, 4_000) = 4_000
        // - attempt 2 -> 3 (model-a, baseline 11_000, total 17_000, rework 4_000): max(4_000, 6_000) = 6_000
        // - attempt 3 -> 4 (model-b, baseline 12_000, total 18_000, rework 5_000): max(5_000, 6_000) = 6_000
        // Rounded mean: (4_000 + 6_000 + 6_000) / 3 = 5_333.
        assert_eq!(cal.telemetry.fitted_model_change_microunits, Some(5_333));
        assert!(cal.telemetry.fitted_runtime_change_microunits.is_none());

        // Unverified or incomplete-cost attempts are ignored fail-closed.
        let mut unverified = make_attempt("task-x", 5, "grok", "grok-1", 10_000, 9_000);
        unverified.verified_execution = false;
        let mut with_unverified = calibrated;
        with_unverified.push(unverified);
        let cal_clean = fit_transition_calibration_from_attempts(&with_unverified);
        assert_eq!(cal_clean.telemetry.runtime_change_samples, 0);
    }

    #[test]
    fn frozen_loader_preserves_excluded_child_amplification_and_refuses_stale_all_excluded_fallback(
    ) -> Result<()> {
        let make_selection_event =
            |assignment_id: &str, parent_id: Option<&str>, attempt: usize, role: AgentRole| {
                let mut event = codex_worker_selection_event();
                event.assignment_id = Some(assignment_id.to_string());
                event.parent_assignment_id = parent_id.map(str::to_string);
                event.attempt = attempt;
                event.role = role;
                event
            };
        let make_bound_row = |run_id: &RunId,
                              assignment_id: &str,
                              attempt: usize,
                              role: AgentRole,
                              events: &[SupervisorSelectionEvent],
                              exec_cost: u64,
                              rework_cost: u64,
                              parent_result: Option<OutcomeResult>|
         -> Result<AttemptOutcomeEvidence> {
            let binding = selection_binding_for_attempt(role, assignment_id, attempt, events, &[])
                .context("expected selection binding for test row")?;
            let candidate = binding.requested_candidate.clone();
            Ok(AttemptOutcomeEvidence {
                pricing: Vec::new(),
                version: ATTEMPT_EVIDENCE_VERSION,
                run_id: run_id.as_str().to_string(),
                assignment_id: assignment_id.to_string(),
                attempt,
                verified_execution: true,
                selection: Some(binding),
                requested_runtime: candidate.runtime.clone(),
                requested_model: Some(candidate.model.clone()),
                requested_effort: Some(selector_effort_as_str(candidate.effort).to_string()),
                observed_candidate: Some(candidate),
                model_basis: None,
                effort_basis: None,
                parent_result,
                parent_cause: parent_result
                    .map(|_| FINAL_PARENT_ASSIGNMENT_REVIEW_CAUSE.to_string()),
                failure_class: None,
                quality_failure_mode: None,
                costs: AttemptAttributableCosts {
                    execution_cost_microunits: Some(exec_cost),
                    review_cost_microunits: Some(0),
                    rework_cost_microunits: Some(rework_cost),
                    rereview_cost_microunits: Some(0),
                    environment_cost_microunits: Some(0),
                },
                parent_phase_continuation: None,
            })
        };
        let make_child_report = |id: &str, role: AgentRole| -> Result<OrchestratorReviewReport> {
            let mut item: OrchestratorReviewReport =
                serde_json::from_str(&super::super::tests::sample_child_report_json(id))?;
            item.role = role;
            item.accepted = true;
            item.rejected = false;
            item.status = ReviewStatus::Succeeded;
            Ok(item)
        };
        let stale_amplification =
            |run_id: &RunId, assignment_id: &str| -> Result<AttemptAmplificationEvidence> {
                let telemetry = PlannerAmplificationTelemetry::from_observed(
                    1_000,
                    2_000,
                    20_000,
                    0,
                    0,
                    0,
                    Some(OutcomeResult::Accepted),
                )
                .context("valid stale amplification fixture")?;
                Ok(AttemptAmplificationEvidence {
                    version: ATTEMPT_AMPLIFICATION_VERSION,
                    run_id: run_id.as_str().to_string(),
                    assignment_id: assignment_id.to_string(),
                    attempt: 1,
                    telemetry,
                })
            };

        // Case 1: worker-1 attempt 1 is excluded as `superseded_attempt` (parent_result=None while
        // attempt 2 succeeded). Frozen reload must still include attempt 1's tokens, cost, and
        // conflicts in coord-1's amplification totals rather than silently omitting attempt 1.
        {
            let (_temp, repo) = super::super::tests::injected_repository();
            let run_id = RunId::new("frozen-superseded-child-amp")?;
            let events = vec![
                make_selection_event("coord-1", None, 1, AgentRole::ChildOrchestrator),
                make_selection_event("worker-1", Some("coord-1"), 1, AgentRole::Worker),
                make_selection_event("worker-1", Some("coord-1"), 2, AgentRole::Worker),
            ];
            let coord_row = make_bound_row(
                &run_id,
                "coord-1",
                1,
                AgentRole::ChildOrchestrator,
                &events,
                10_000,
                0,
                Some(OutcomeResult::Accepted),
            )?;
            let worker_a1 = make_bound_row(
                &run_id,
                "worker-1",
                1,
                AgentRole::Worker,
                &events,
                15_000,
                0,
                None,
            )?;
            let worker_a2 = make_bound_row(
                &run_id,
                "worker-1",
                2,
                AgentRole::Worker,
                &events,
                0,
                25_000,
                None,
            )?;

            let mut writer = ArtifactRunWriter::reserve(
                &repo,
                RunArtifactFamily::Supervise,
                run_id.clone(),
                "mars-supervise",
            )?;
            for row in [&coord_row, &worker_a1, &worker_a2] {
                writer.write_json(
                    Path::new(&format!(
                        "selection-attempts/{}.attempt-{}.json",
                        row.assignment_id, row.attempt
                    )),
                    row,
                    ArtifactFileDisposition::PrivateEvidence,
                )?;
            }
            for (assignment_id, attempt, parent_id, tokens, conflicts) in [
                ("coord-1", 1usize, None, 1_000u64, None),
                ("worker-1", 1usize, Some("coord-1"), 3_000u64, Some(1u32)),
                ("worker-1", 2usize, Some("coord-1"), 5_000u64, Some(0u32)),
            ] {
                writer.write_json(
                    attempt_lineage_relative_path(assignment_id, attempt),
                    &AttemptLineageEvidence {
                        version: ATTEMPT_LINEAGE_VERSION,
                        run_id: run_id.as_str().to_string(),
                        assignment_id: assignment_id.to_string(),
                        attempt,
                        parent_assignment_id: parent_id.map(str::to_string),
                        observed_tokens: Some(tokens),
                        observed_conflicts: conflicts,
                    },
                    ArtifactFileDisposition::PrivateEvidence,
                )?;
            }
            writer.write_json(
                attempt_amplification_relative_path("coord-1", 1),
                &stale_amplification(&run_id, "coord-1")?,
                ArtifactFileDisposition::PrivateEvidence,
            )?;

            let mut profile: RoleEconomicsProfile = serde_json::from_str(include_str!(
                "../../tests/fixtures/supervise/supervisor-final-economics-v4.json"
            ))?;
            profile
                .execution
                .as_mut()
                .context("fixture execution")?
                .selection_decisions = events;
            let mut report = super::super::tests::artifact_test_final_report(&run_id);
            report.runtime = SupervisorRuntime::Codex;
            report.publishable = true;
            report.success = true;
            report.accepted = true;
            report.rejected = false;
            report.status = ReviewStatus::Succeeded;
            report.role_economics_profile = Some(profile);
            report.orchestrator_reports = vec![
                make_child_report("coord-1", AgentRole::ChildOrchestrator)?,
                make_child_report("worker-1", AgentRole::Worker)?,
            ];
            let final_relative = RunArtifactFamily::Supervise.final_report_relative_path();
            writer.write_json(
                &final_relative,
                &report,
                ArtifactFileDisposition::Publishable,
            )?;
            writer.finalize(&final_relative, false)?;

            let frozen = load_frozen_outcome_history(&repo, &RunId::new("next-run")?)?;
            assert!(
                frozen
                    .provenance
                    .exclusions
                    .iter()
                    .any(|entry| entry.contains("worker-1.attempt-1.json")
                        && entry.ends_with(":superseded_attempt")),
                "expected worker-1 attempt 1 to be excluded as superseded_attempt, got {:?}",
                frozen.provenance.exclusions
            );
            assert!(frozen
                .rows
                .iter()
                .all(|row| row.attempt_id != "frozen-superseded-child-amp:worker-1:1"));

            let coord_record = frozen
                .rows
                .iter()
                .find(|row| row.attempt_id == "frozen-superseded-child-amp:coord-1:1")
                .context("coord-1 projected outcome record")?;
            let coord_amp = coord_record
                .amplification
                .as_ref()
                .context("coord-1 recomputed amplification telemetry")?;
            assert_eq!(coord_amp.planner_tokens, 1_000);
            assert_eq!(coord_amp.downstream_worker_tokens, 8_000);
            assert_eq!(coord_amp.downstream_worker_cost_microunits, 40_000);
            assert_eq!(coord_amp.amplification_ratio_bp, 80_000);
            assert_eq!(coord_amp.retry_count, 1);
            assert_eq!(coord_amp.conflict_count, 1);
            assert_eq!(
                coord_amp.parent_review_outcome,
                Some(OutcomeResult::Accepted)
            );
        }

        // Case 2: an all-excluded child set (e.g. synthetic/unverified child attempt or superseded
        // attempt + missing-tokens excluded retry) must NEVER fall back to a stale saved
        // amplification record on disk.
        for (run_name, use_synthetic_single_child) in [
            ("frozen-all-excluded-synthetic", true),
            ("frozen-all-excluded-incomplete", false),
        ] {
            let (_temp, repo) = super::super::tests::injected_repository();
            let run_id = RunId::new(run_name)?;
            let events = vec![
                make_selection_event("coord-1", None, 1, AgentRole::ChildOrchestrator),
                make_selection_event("worker-1", Some("coord-1"), 1, AgentRole::Worker),
            ];
            let coord_row = make_bound_row(
                &run_id,
                "coord-1",
                1,
                AgentRole::ChildOrchestrator,
                &events,
                10_000,
                0,
                Some(OutcomeResult::Accepted),
            )?;
            let mut writer = ArtifactRunWriter::reserve(
                &repo,
                RunArtifactFamily::Supervise,
                run_id.clone(),
                "mars-supervise",
            )?;
            writer.write_json(
                Path::new("selection-attempts/coord-1.attempt-1.json"),
                &coord_row,
                ArtifactFileDisposition::PrivateEvidence,
            )?;
            writer.write_json(
                attempt_lineage_relative_path("coord-1", 1),
                &AttemptLineageEvidence {
                    version: ATTEMPT_LINEAGE_VERSION,
                    run_id: run_id.as_str().to_string(),
                    assignment_id: "coord-1".to_string(),
                    attempt: 1,
                    parent_assignment_id: None,
                    observed_tokens: Some(1_000),
                    observed_conflicts: None,
                },
                ArtifactFileDisposition::PrivateEvidence,
            )?;

            if use_synthetic_single_child {
                let mut synthetic_child = make_bound_row(
                    &run_id,
                    "worker-1",
                    1,
                    AgentRole::Worker,
                    &events,
                    15_000,
                    0,
                    Some(OutcomeResult::Accepted),
                )?;
                synthetic_child.verified_execution = false;
                writer.write_json(
                    Path::new("selection-attempts/worker-1.attempt-1.json"),
                    &synthetic_child,
                    ArtifactFileDisposition::PrivateEvidence,
                )?;
                writer.write_json(
                    attempt_lineage_relative_path("worker-1", 1),
                    &AttemptLineageEvidence {
                        version: ATTEMPT_LINEAGE_VERSION,
                        run_id: run_id.as_str().to_string(),
                        assignment_id: "worker-1".to_string(),
                        attempt: 1,
                        parent_assignment_id: Some("coord-1".to_string()),
                        observed_tokens: Some(4_000),
                        observed_conflicts: None,
                    },
                    ArtifactFileDisposition::PrivateEvidence,
                )?;
            } else {
                let superseded_a1 = make_bound_row(
                    &run_id,
                    "worker-1",
                    1,
                    AgentRole::Worker,
                    &events,
                    15_000,
                    0,
                    None,
                )?;
                let mut missing_sel_a2 = make_bound_row(
                    &run_id,
                    "worker-1",
                    1,
                    AgentRole::Worker,
                    &events,
                    0,
                    20_000,
                    Some(OutcomeResult::Accepted),
                )?;
                missing_sel_a2.attempt = 2;
                missing_sel_a2.selection = None;
                writer.write_json(
                    Path::new("selection-attempts/worker-1.attempt-1.json"),
                    &superseded_a1,
                    ArtifactFileDisposition::PrivateEvidence,
                )?;
                writer.write_json(
                    Path::new("selection-attempts/worker-1.attempt-2.json"),
                    &missing_sel_a2,
                    ArtifactFileDisposition::PrivateEvidence,
                )?;
                writer.write_json(
                    attempt_lineage_relative_path("worker-1", 1),
                    &AttemptLineageEvidence {
                        version: ATTEMPT_LINEAGE_VERSION,
                        run_id: run_id.as_str().to_string(),
                        assignment_id: "worker-1".to_string(),
                        attempt: 1,
                        parent_assignment_id: Some("coord-1".to_string()),
                        observed_tokens: Some(3_000),
                        observed_conflicts: None,
                    },
                    ArtifactFileDisposition::PrivateEvidence,
                )?;
                writer.write_json(
                    attempt_lineage_relative_path("worker-1", 2),
                    &AttemptLineageEvidence {
                        version: ATTEMPT_LINEAGE_VERSION,
                        run_id: run_id.as_str().to_string(),
                        assignment_id: "worker-1".to_string(),
                        attempt: 2,
                        parent_assignment_id: Some("coord-1".to_string()),
                        observed_tokens: None,
                        observed_conflicts: None,
                    },
                    ArtifactFileDisposition::PrivateEvidence,
                )?;
            }

            // Persist a valid-looking stale interim amplification record for coord-1.
            writer.write_json(
                attempt_amplification_relative_path("coord-1", 1),
                &stale_amplification(&run_id, "coord-1")?,
                ArtifactFileDisposition::PrivateEvidence,
            )?;

            let mut profile: RoleEconomicsProfile = serde_json::from_str(include_str!(
                "../../tests/fixtures/supervise/supervisor-final-economics-v4.json"
            ))?;
            profile
                .execution
                .as_mut()
                .context("fixture execution")?
                .selection_decisions = events;
            let mut report = super::super::tests::artifact_test_final_report(&run_id);
            report.runtime = SupervisorRuntime::Codex;
            report.publishable = true;
            report.success = true;
            report.accepted = true;
            report.rejected = false;
            report.status = ReviewStatus::Succeeded;
            report.role_economics_profile = Some(profile);
            report.orchestrator_reports = vec![
                make_child_report("coord-1", AgentRole::ChildOrchestrator)?,
                make_child_report("worker-1", AgentRole::Worker)?,
            ];
            let final_relative = RunArtifactFamily::Supervise.final_report_relative_path();
            writer.write_json(
                &final_relative,
                &report,
                ArtifactFileDisposition::Publishable,
            )?;
            writer.finalize(&final_relative, false)?;

            let frozen = load_frozen_outcome_history(&repo, &RunId::new("next-run")?)?;
            assert_eq!(frozen.rows.len(), 1);
            assert_eq!(frozen.rows[0].attempt_id, format!("{run_name}:coord-1:1"));
            assert!(
                frozen.rows[0].amplification.is_none(),
                "all-excluded child set in {run_name} must not fall back to stale saved amplification"
            );
        }

        // Case 3: an all-excluded child set where the verified child was excluded only from
        // selector projection (`missing_selection`) recomputes fresh amplification totals and
        // final-report conflict counts rather than falling back to the stale saved record.
        {
            let (_temp, repo) = super::super::tests::injected_repository();
            let run_id = RunId::new("frozen-all-excluded-recomputed")?;
            let events = vec![make_selection_event(
                "coord-1",
                None,
                1,
                AgentRole::ChildOrchestrator,
            )];
            let coord_row = make_bound_row(
                &run_id,
                "coord-1",
                1,
                AgentRole::ChildOrchestrator,
                &events,
                10_000,
                0,
                Some(OutcomeResult::Accepted),
            )?;
            let mut missing_sel_worker = coord_row.clone();
            missing_sel_worker.assignment_id = "worker-1".to_string();
            missing_sel_worker.selection = None;
            missing_sel_worker.costs.execution_cost_microunits = Some(60_000);

            let mut writer = ArtifactRunWriter::reserve(
                &repo,
                RunArtifactFamily::Supervise,
                run_id.clone(),
                "mars-supervise",
            )?;
            writer.write_json(
                Path::new("selection-attempts/coord-1.attempt-1.json"),
                &coord_row,
                ArtifactFileDisposition::PrivateEvidence,
            )?;
            writer.write_json(
                Path::new("selection-attempts/worker-1.attempt-1.json"),
                &missing_sel_worker,
                ArtifactFileDisposition::PrivateEvidence,
            )?;
            writer.write_json(
                attempt_lineage_relative_path("coord-1", 1),
                &AttemptLineageEvidence {
                    version: ATTEMPT_LINEAGE_VERSION,
                    run_id: run_id.as_str().to_string(),
                    assignment_id: "coord-1".to_string(),
                    attempt: 1,
                    parent_assignment_id: None,
                    observed_tokens: Some(1_000),
                    observed_conflicts: None,
                },
                ArtifactFileDisposition::PrivateEvidence,
            )?;
            writer.write_json(
                attempt_lineage_relative_path("worker-1", 1),
                &AttemptLineageEvidence {
                    version: ATTEMPT_LINEAGE_VERSION,
                    run_id: run_id.as_str().to_string(),
                    assignment_id: "worker-1".to_string(),
                    attempt: 1,
                    parent_assignment_id: Some("coord-1".to_string()),
                    observed_tokens: Some(6_000),
                    observed_conflicts: None,
                },
                ArtifactFileDisposition::PrivateEvidence,
            )?;
            writer.write_json(
                attempt_amplification_relative_path("coord-1", 1),
                &stale_amplification(&run_id, "coord-1")?,
                ArtifactFileDisposition::PrivateEvidence,
            )?;

            let mut profile: RoleEconomicsProfile = serde_json::from_str(include_str!(
                "../../tests/fixtures/supervise/supervisor-final-economics-v4.json"
            ))?;
            profile
                .execution
                .as_mut()
                .context("fixture execution")?
                .selection_decisions = events;
            let mut worker_report = make_child_report("worker-1", AgentRole::Worker)?;
            worker_report
                .gate_denials
                .push(crate::gate_denial::GateDenial::from_claim_conflict(
                    "corr-claim-missing-sel",
                    "worker-1",
                    ["src/lib.rs"],
                )?);
            let mut report = super::super::tests::artifact_test_final_report(&run_id);
            report.runtime = SupervisorRuntime::Codex;
            report.publishable = true;
            report.success = true;
            report.accepted = true;
            report.rejected = false;
            report.status = ReviewStatus::Succeeded;
            report.role_economics_profile = Some(profile);
            report.orchestrator_reports = vec![
                make_child_report("coord-1", AgentRole::ChildOrchestrator)?,
                worker_report,
            ];
            let final_relative = RunArtifactFamily::Supervise.final_report_relative_path();
            writer.write_json(
                &final_relative,
                &report,
                ArtifactFileDisposition::Publishable,
            )?;
            writer.finalize(&final_relative, false)?;

            let frozen = load_frozen_outcome_history(&repo, &RunId::new("next-run")?)?;
            assert_eq!(frozen.rows.len(), 1);
            assert!(frozen
                .provenance
                .exclusions
                .iter()
                .any(|entry| entry.contains("worker-1.attempt-1.json")
                    && entry.ends_with(":missing_selection")));
            let coord_amp = frozen.rows[0]
                .amplification
                .as_ref()
                .context("coord-1 recomputed amplification from excluded verified child")?;
            assert_eq!(coord_amp.downstream_worker_tokens, 6_000);
            assert_eq!(coord_amp.downstream_worker_cost_microunits, 60_000);
            assert_eq!(coord_amp.amplification_ratio_bp, 60_000);
            assert_eq!(coord_amp.conflict_count, 1);
        }

        // Case 4: a nested worker present only in `orchestrator.worker_reports` whose attempt row
        // fails `selection_binding_mismatch` with an unauthenticated non-worker `binding.role`
        // must have `row.selection` cleared so it is still accounted as a worker child rather than
        // silently omitted or falling back to a stale saved amplification record.
        {
            let (_temp, repo) = super::super::tests::injected_repository();
            let run_id = RunId::new("frozen-nested-mismatch-worker")?;
            let events = vec![make_selection_event(
                "coord-1",
                None,
                1,
                AgentRole::ChildOrchestrator,
            )];
            let coord_row = make_bound_row(
                &run_id,
                "coord-1",
                1,
                AgentRole::ChildOrchestrator,
                &events,
                10_000,
                0,
                Some(OutcomeResult::Accepted),
            )?;
            let mut nested_worker = coord_row.clone();
            nested_worker.assignment_id = "nested-worker-1".to_string();
            nested_worker.costs.execution_cost_microunits = Some(70_000);
            if let Some(binding) = nested_worker.selection.as_mut() {
                binding.role = AgentRole::ChildOrchestrator;
                binding.event_assignment_id = Some("nested-worker-1".to_string());
                binding.event_attempt = 1;
            }

            let mut writer = ArtifactRunWriter::reserve(
                &repo,
                RunArtifactFamily::Supervise,
                run_id.clone(),
                "mars-supervise",
            )?;
            writer.write_json(
                Path::new("selection-attempts/coord-1.attempt-1.json"),
                &coord_row,
                ArtifactFileDisposition::PrivateEvidence,
            )?;
            writer.write_json(
                Path::new("selection-attempts/nested-worker-1.attempt-1.json"),
                &nested_worker,
                ArtifactFileDisposition::PrivateEvidence,
            )?;
            writer.write_json(
                attempt_lineage_relative_path("coord-1", 1),
                &AttemptLineageEvidence {
                    version: ATTEMPT_LINEAGE_VERSION,
                    run_id: run_id.as_str().to_string(),
                    assignment_id: "coord-1".to_string(),
                    attempt: 1,
                    parent_assignment_id: None,
                    observed_tokens: Some(1_000),
                    observed_conflicts: None,
                },
                ArtifactFileDisposition::PrivateEvidence,
            )?;
            writer.write_json(
                attempt_lineage_relative_path("nested-worker-1", 1),
                &AttemptLineageEvidence {
                    version: ATTEMPT_LINEAGE_VERSION,
                    run_id: run_id.as_str().to_string(),
                    assignment_id: "nested-worker-1".to_string(),
                    attempt: 1,
                    parent_assignment_id: Some("coord-1".to_string()),
                    observed_tokens: Some(7_000),
                    observed_conflicts: None,
                },
                ArtifactFileDisposition::PrivateEvidence,
            )?;
            writer.write_json(
                attempt_amplification_relative_path("coord-1", 1),
                &stale_amplification(&run_id, "coord-1")?,
                ArtifactFileDisposition::PrivateEvidence,
            )?;

            let mut profile: RoleEconomicsProfile = serde_json::from_str(include_str!(
                "../../tests/fixtures/supervise/supervisor-final-economics-v4.json"
            ))?;
            profile
                .execution
                .as_mut()
                .context("fixture execution")?
                .selection_decisions = events;
            let mut coord_report = make_child_report("coord-1", AgentRole::ChildOrchestrator)?;
            let nested_worker_report: WorkerReport = serde_json::from_value(json!({
                "id": "nested-worker-1",
                "role": "worker",
                "assignment_kind": "ordinary",
                "target_path": null,
                "assigned_paths": ["src/lib.rs"],
                "semantic_symbols": [],
                "semantic_modules": [],
                "commands_run": [],
                "environment_failures": [],
                "files_changed": ["src/lib.rs"],
                "validation_results": [],
                "findings": [],
                "field_guide_entries": [],
                "bloated_file_flags": [],
                "decomposition_completion": null,
                "no_further_delegation": true,
                "accepted": true,
                "rejected": false,
                "status": "succeeded",
                "remaining_risk": "none",
                "next_safe_action": "none"
            }))?;
            coord_report.worker_reports = vec![nested_worker_report];

            let mut report = super::super::tests::artifact_test_final_report(&run_id);
            report.runtime = SupervisorRuntime::Codex;
            report.publishable = true;
            report.success = true;
            report.accepted = true;
            report.rejected = false;
            report.status = ReviewStatus::Succeeded;
            report.role_economics_profile = Some(profile);
            report.orchestrator_reports = vec![coord_report];
            let final_relative = RunArtifactFamily::Supervise.final_report_relative_path();
            writer.write_json(
                &final_relative,
                &report,
                ArtifactFileDisposition::Publishable,
            )?;
            writer.finalize(&final_relative, false)?;

            let frozen = load_frozen_outcome_history(&repo, &RunId::new("next-run")?)?;
            assert_eq!(frozen.rows.len(), 1);
            assert!(frozen
                .provenance
                .exclusions
                .iter()
                .any(|entry| entry.contains("nested-worker-1.attempt-1.json")
                    && entry.ends_with(":selection_binding_mismatch")));
            let coord_amp = frozen.rows[0]
                .amplification
                .as_ref()
                .context("coord-1 recomputed amplification from nested mismatched worker")?;
            assert_eq!(coord_amp.downstream_worker_tokens, 7_000);
            assert_eq!(coord_amp.downstream_worker_cost_microunits, 70_000);
            assert_eq!(coord_amp.amplification_ratio_bp, 70_000);
        }

        // Case 5: a malformed lineage file whose filename stem differs from its raw JSON
        // `assignment_id` and fails `AttemptLineageEvidence` deserialization must taint both IDs
        // and link both to `parent_assignment_id` so the parent drops stale amplification.
        {
            let (_temp, repo) = super::super::tests::injected_repository();
            let run_id = RunId::new("frozen-malformed-mismatched-lineage")?;
            let events = vec![make_selection_event(
                "coord-1",
                None,
                1,
                AgentRole::ChildOrchestrator,
            )];
            let coord_row = make_bound_row(
                &run_id,
                "coord-1",
                1,
                AgentRole::ChildOrchestrator,
                &events,
                10_000,
                0,
                Some(OutcomeResult::Accepted),
            )?;
            let mut writer = ArtifactRunWriter::reserve(
                &repo,
                RunArtifactFamily::Supervise,
                run_id.clone(),
                "mars-supervise",
            )?;
            writer.write_json(
                Path::new("selection-attempts/coord-1.attempt-1.json"),
                &coord_row,
                ArtifactFileDisposition::PrivateEvidence,
            )?;
            writer.write_json(
                attempt_lineage_relative_path("coord-1", 1),
                &AttemptLineageEvidence {
                    version: ATTEMPT_LINEAGE_VERSION,
                    run_id: run_id.as_str().to_string(),
                    assignment_id: "coord-1".to_string(),
                    attempt: 1,
                    parent_assignment_id: None,
                    observed_tokens: Some(1_000),
                    observed_conflicts: None,
                },
                ArtifactFileDisposition::PrivateEvidence,
            )?;
            writer.write_json(
                attempt_lineage_relative_path("stem-worker", 1),
                &json!({
                    "version": ATTEMPT_LINEAGE_VERSION,
                    "run_id": run_id.as_str(),
                    "assignment_id": "raw-worker",
                    "attempt": 1,
                    "parent_assignment_id": "coord-1",
                    "observed_tokens": 5_000,
                    "unexpected_field": true
                }),
                ArtifactFileDisposition::PrivateEvidence,
            )?;
            writer.write_json(
                attempt_amplification_relative_path("coord-1", 1),
                &stale_amplification(&run_id, "coord-1")?,
                ArtifactFileDisposition::PrivateEvidence,
            )?;

            let mut profile: RoleEconomicsProfile = serde_json::from_str(include_str!(
                "../../tests/fixtures/supervise/supervisor-final-economics-v4.json"
            ))?;
            profile
                .execution
                .as_mut()
                .context("fixture execution")?
                .selection_decisions = events;
            let mut report = super::super::tests::artifact_test_final_report(&run_id);
            report.runtime = SupervisorRuntime::Codex;
            report.publishable = true;
            report.success = true;
            report.accepted = true;
            report.rejected = false;
            report.status = ReviewStatus::Succeeded;
            report.role_economics_profile = Some(profile);
            report.orchestrator_reports =
                vec![make_child_report("coord-1", AgentRole::ChildOrchestrator)?];
            let final_relative = RunArtifactFamily::Supervise.final_report_relative_path();
            writer.write_json(
                &final_relative,
                &report,
                ArtifactFileDisposition::Publishable,
            )?;
            writer.finalize(&final_relative, false)?;

            let frozen = load_frozen_outcome_history(&repo, &RunId::new("next-run")?)?;
            assert_eq!(frozen.rows.len(), 1);
            assert!(
                frozen.rows[0].amplification.is_none(),
                "malformed mismatched lineage must taint parent amplification rather than falling back to stale saved record"
            );
        }
        Ok(())
    }

    #[test]
    fn frozen_loader_preserves_worker_amplification_with_auditor_and_secondary_selection_events(
    ) -> Result<()> {
        let make_selection_event =
            |assignment_id: &str, parent_id: Option<&str>, attempt: usize, role: AgentRole| {
                let mut event = codex_worker_selection_event();
                event.assignment_id = Some(assignment_id.to_string());
                event.parent_assignment_id = parent_id.map(str::to_string);
                event.attempt = attempt;
                event.role = role;
                event
            };
        let make_bound_row = |run_id: &RunId,
                              assignment_id: &str,
                              attempt: usize,
                              role: AgentRole,
                              events: &[SupervisorSelectionEvent],
                              exec_cost: u64,
                              rework_cost: u64,
                              parent_result: Option<OutcomeResult>|
         -> Result<AttemptOutcomeEvidence> {
            let binding = selection_binding_for_attempt(role, assignment_id, attempt, events, &[])
                .context("expected selection binding for test row")?;
            let candidate = binding.requested_candidate.clone();
            Ok(AttemptOutcomeEvidence {
                pricing: Vec::new(),
                version: ATTEMPT_EVIDENCE_VERSION,
                run_id: run_id.as_str().to_string(),
                assignment_id: assignment_id.to_string(),
                attempt,
                verified_execution: true,
                selection: Some(binding),
                requested_runtime: candidate.runtime.clone(),
                requested_model: Some(candidate.model.clone()),
                requested_effort: Some(selector_effort_as_str(candidate.effort).to_string()),
                observed_candidate: Some(candidate),
                model_basis: None,
                effort_basis: None,
                parent_result,
                parent_cause: parent_result
                    .map(|_| FINAL_PARENT_ASSIGNMENT_REVIEW_CAUSE.to_string()),
                failure_class: None,
                quality_failure_mode: None,
                costs: AttemptAttributableCosts {
                    execution_cost_microunits: Some(exec_cost),
                    review_cost_microunits: Some(0),
                    rework_cost_microunits: Some(rework_cost),
                    rereview_cost_microunits: Some(0),
                    environment_cost_microunits: Some(0),
                },
                parent_phase_continuation: None,
            })
        };
        let make_child_report = |id: &str, role: AgentRole| -> Result<OrchestratorReviewReport> {
            let mut item: OrchestratorReviewReport =
                serde_json::from_str(&super::super::tests::sample_child_report_json(id))?;
            item.role = role;
            item.accepted = true;
            item.rejected = false;
            item.status = ReviewStatus::Succeeded;
            Ok(item)
        };
        let stale_amplification =
            |run_id: &RunId, assignment_id: &str| -> Result<AttemptAmplificationEvidence> {
                let telemetry = PlannerAmplificationTelemetry::from_observed(
                    1_000,
                    2_000,
                    20_000,
                    0,
                    0,
                    0,
                    Some(OutcomeResult::Accepted),
                )
                .context("valid stale amplification fixture")?;
                Ok(AttemptAmplificationEvidence {
                    version: ATTEMPT_AMPLIFICATION_VERSION,
                    run_id: run_id.as_str().to_string(),
                    assignment_id: assignment_id.to_string(),
                    attempt: 1,
                    telemetry,
                })
            };

        // Case A: authenticated Worker attempts (including a superseded attempt 1 and accepted
        // attempt 2) that share `assignment_id` with `Auditor` and `GateClassifier` selection
        // decisions must not be dropped from `linked_children` or fall back to stale amplification.
        {
            let (_temp, repo) = super::super::tests::injected_repository();
            let run_id = RunId::new("frozen-worker-auditor-events")?;
            let events = vec![
                make_selection_event("coord-1", None, 1, AgentRole::ChildOrchestrator),
                make_selection_event("worker-1", Some("coord-1"), 1, AgentRole::Worker),
                make_selection_event("worker-1", Some("coord-1"), 1, AgentRole::Auditor),
                make_selection_event("worker-1", Some("coord-1"), 1, AgentRole::GateClassifier),
                make_selection_event("worker-1", Some("coord-1"), 2, AgentRole::Worker),
                make_selection_event("worker-1", Some("coord-1"), 2, AgentRole::Auditor),
            ];
            let coord_row = make_bound_row(
                &run_id,
                "coord-1",
                1,
                AgentRole::ChildOrchestrator,
                &events,
                10_000,
                0,
                Some(OutcomeResult::Accepted),
            )?;
            let worker_a1 = make_bound_row(
                &run_id,
                "worker-1",
                1,
                AgentRole::Worker,
                &events,
                15_000,
                0,
                None,
            )?;
            let worker_a2 = make_bound_row(
                &run_id,
                "worker-1",
                2,
                AgentRole::Worker,
                &events,
                0,
                25_000,
                None,
            )?;

            let mut writer = ArtifactRunWriter::reserve(
                &repo,
                RunArtifactFamily::Supervise,
                run_id.clone(),
                "mars-supervise",
            )?;
            for row in [&coord_row, &worker_a1, &worker_a2] {
                writer.write_json(
                    Path::new(&format!(
                        "selection-attempts/{}.attempt-{}.json",
                        row.assignment_id, row.attempt
                    )),
                    row,
                    ArtifactFileDisposition::PrivateEvidence,
                )?;
            }
            for (assignment_id, attempt, parent_id, tokens, conflicts) in [
                ("coord-1", 1usize, None, 1_000u64, None),
                ("worker-1", 1usize, Some("coord-1"), 3_000u64, Some(1u32)),
                ("worker-1", 2usize, Some("coord-1"), 5_000u64, Some(0u32)),
            ] {
                writer.write_json(
                    attempt_lineage_relative_path(assignment_id, attempt),
                    &AttemptLineageEvidence {
                        version: ATTEMPT_LINEAGE_VERSION,
                        run_id: run_id.as_str().to_string(),
                        assignment_id: assignment_id.to_string(),
                        attempt,
                        parent_assignment_id: parent_id.map(str::to_string),
                        observed_tokens: Some(tokens),
                        observed_conflicts: conflicts,
                    },
                    ArtifactFileDisposition::PrivateEvidence,
                )?;
            }
            writer.write_json(
                attempt_amplification_relative_path("coord-1", 1),
                &stale_amplification(&run_id, "coord-1")?,
                ArtifactFileDisposition::PrivateEvidence,
            )?;

            let mut profile: RoleEconomicsProfile = serde_json::from_str(include_str!(
                "../../tests/fixtures/supervise/supervisor-final-economics-v4.json"
            ))?;
            profile
                .execution
                .as_mut()
                .context("fixture execution")?
                .selection_decisions = events;
            let mut report = super::super::tests::artifact_test_final_report(&run_id);
            report.runtime = SupervisorRuntime::Codex;
            report.publishable = true;
            report.success = true;
            report.accepted = true;
            report.rejected = false;
            report.status = ReviewStatus::Succeeded;
            report.role_economics_profile = Some(profile);
            report.orchestrator_reports = vec![
                make_child_report("coord-1", AgentRole::ChildOrchestrator)?,
                make_child_report("worker-1", AgentRole::Worker)?,
            ];
            let final_relative = RunArtifactFamily::Supervise.final_report_relative_path();
            writer.write_json(
                &final_relative,
                &report,
                ArtifactFileDisposition::Publishable,
            )?;
            writer.finalize(&final_relative, false)?;

            let frozen = load_frozen_outcome_history(&repo, &RunId::new("next-run")?)?;
            assert!(frozen
                .rows
                .iter()
                .any(|row| row.attempt_id == "frozen-worker-auditor-events:worker-1:2"));
            let coord_record = frozen
                .rows
                .iter()
                .find(|row| row.attempt_id == "frozen-worker-auditor-events:coord-1:1")
                .context("coord-1 projected outcome record")?;
            let coord_amp = coord_record
                .amplification
                .as_ref()
                .context("coord-1 recomputed amplification with auditor selection events")?;
            assert_eq!(coord_amp.downstream_worker_tokens, 8_000);
            assert_eq!(coord_amp.downstream_worker_cost_microunits, 40_000);
            assert_eq!(coord_amp.amplification_ratio_bp, 80_000);
            assert_eq!(coord_amp.retry_count, 1);
            assert_eq!(coord_amp.conflict_count, 1);
        }

        // Case B: selection-less excluded Worker attempts (`missing_selection` and
        // `selection_binding_mismatch`) that also have Auditor / GateClassifier / secondary
        // selection events (or trusted Worker report/selection evidence alongside a non-worker
        // selection event) must still be accounted as linked Worker children, and incomplete
        // selection-less Worker children with Auditor events must refuse stale saved amplification.
        {
            // B1: missing_selection Worker with only Auditor + GateClassifier events for worker-1.
            let (_temp, repo) = super::super::tests::injected_repository();
            let run_id = RunId::new("frozen-selectionless-auditor")?;
            let events = vec![
                make_selection_event("coord-1", None, 1, AgentRole::ChildOrchestrator),
                make_selection_event("worker-1", Some("coord-1"), 1, AgentRole::Auditor),
                make_selection_event("worker-1", Some("coord-1"), 1, AgentRole::GateClassifier),
            ];
            let coord_row = make_bound_row(
                &run_id,
                "coord-1",
                1,
                AgentRole::ChildOrchestrator,
                &events,
                10_000,
                0,
                Some(OutcomeResult::Accepted),
            )?;
            let mut missing_sel_worker = coord_row.clone();
            missing_sel_worker.assignment_id = "worker-1".to_string();
            missing_sel_worker.selection = None;
            missing_sel_worker.costs.execution_cost_microunits = Some(60_000);

            let mut writer = ArtifactRunWriter::reserve(
                &repo,
                RunArtifactFamily::Supervise,
                run_id.clone(),
                "mars-supervise",
            )?;
            writer.write_json(
                Path::new("selection-attempts/coord-1.attempt-1.json"),
                &coord_row,
                ArtifactFileDisposition::PrivateEvidence,
            )?;
            writer.write_json(
                Path::new("selection-attempts/worker-1.attempt-1.json"),
                &missing_sel_worker,
                ArtifactFileDisposition::PrivateEvidence,
            )?;
            writer.write_json(
                attempt_lineage_relative_path("coord-1", 1),
                &AttemptLineageEvidence {
                    version: ATTEMPT_LINEAGE_VERSION,
                    run_id: run_id.as_str().to_string(),
                    assignment_id: "coord-1".to_string(),
                    attempt: 1,
                    parent_assignment_id: None,
                    observed_tokens: Some(1_000),
                    observed_conflicts: None,
                },
                ArtifactFileDisposition::PrivateEvidence,
            )?;
            writer.write_json(
                attempt_lineage_relative_path("worker-1", 1),
                &AttemptLineageEvidence {
                    version: ATTEMPT_LINEAGE_VERSION,
                    run_id: run_id.as_str().to_string(),
                    assignment_id: "worker-1".to_string(),
                    attempt: 1,
                    parent_assignment_id: Some("coord-1".to_string()),
                    observed_tokens: Some(6_000),
                    observed_conflicts: None,
                },
                ArtifactFileDisposition::PrivateEvidence,
            )?;
            writer.write_json(
                attempt_amplification_relative_path("coord-1", 1),
                &stale_amplification(&run_id, "coord-1")?,
                ArtifactFileDisposition::PrivateEvidence,
            )?;

            let mut profile: RoleEconomicsProfile = serde_json::from_str(include_str!(
                "../../tests/fixtures/supervise/supervisor-final-economics-v4.json"
            ))?;
            profile
                .execution
                .as_mut()
                .context("fixture execution")?
                .selection_decisions = events;
            let mut report = super::super::tests::artifact_test_final_report(&run_id);
            report.runtime = SupervisorRuntime::Codex;
            report.publishable = true;
            report.success = true;
            report.accepted = true;
            report.rejected = false;
            report.status = ReviewStatus::Succeeded;
            report.role_economics_profile = Some(profile);
            report.orchestrator_reports =
                vec![make_child_report("coord-1", AgentRole::ChildOrchestrator)?];
            let final_relative = RunArtifactFamily::Supervise.final_report_relative_path();
            writer.write_json(
                &final_relative,
                &report,
                ArtifactFileDisposition::Publishable,
            )?;
            writer.finalize(&final_relative, false)?;

            let frozen = load_frozen_outcome_history(&repo, &RunId::new("next-run")?)?;
            assert_eq!(frozen.rows.len(), 1);
            let coord_amp = frozen.rows[0]
                .amplification
                .as_ref()
                .context("coord-1 recomputed amplification with auditor-only selection events")?;
            assert_eq!(coord_amp.downstream_worker_tokens, 6_000);
            assert_eq!(coord_amp.downstream_worker_cost_microunits, 60_000);
        }

        {
            // B2: nested Worker identified by trusted `orchestrator.worker_reports` (and/or Worker
            // selection decision) whose attempt had `selection_binding_mismatch` and also shares
            // its assignment_id with non-worker selection decisions must not be marked non-worker.
            let (_temp, repo) = super::super::tests::injected_repository();
            let run_id = RunId::new("frozen-trusted-worker-override")?;
            let events = vec![
                make_selection_event("coord-1", None, 1, AgentRole::ChildOrchestrator),
                make_selection_event("nested-worker-1", Some("coord-1"), 1, AgentRole::Auditor),
                make_selection_event("nested-worker-1", Some("coord-1"), 1, AgentRole::Researcher),
            ];
            let coord_row = make_bound_row(
                &run_id,
                "coord-1",
                1,
                AgentRole::ChildOrchestrator,
                &events,
                10_000,
                0,
                Some(OutcomeResult::Accepted),
            )?;
            let mut nested_worker = coord_row.clone();
            nested_worker.assignment_id = "nested-worker-1".to_string();
            nested_worker.costs.execution_cost_microunits = Some(75_000);
            if let Some(binding) = nested_worker.selection.as_mut() {
                binding.role = AgentRole::Worker;
                binding.event_assignment_id = Some("nested-worker-1".to_string());
                binding.event_attempt = 1;
            }

            let mut writer = ArtifactRunWriter::reserve(
                &repo,
                RunArtifactFamily::Supervise,
                run_id.clone(),
                "mars-supervise",
            )?;
            writer.write_json(
                Path::new("selection-attempts/coord-1.attempt-1.json"),
                &coord_row,
                ArtifactFileDisposition::PrivateEvidence,
            )?;
            writer.write_json(
                Path::new("selection-attempts/nested-worker-1.attempt-1.json"),
                &nested_worker,
                ArtifactFileDisposition::PrivateEvidence,
            )?;
            writer.write_json(
                attempt_lineage_relative_path("coord-1", 1),
                &AttemptLineageEvidence {
                    version: ATTEMPT_LINEAGE_VERSION,
                    run_id: run_id.as_str().to_string(),
                    assignment_id: "coord-1".to_string(),
                    attempt: 1,
                    parent_assignment_id: None,
                    observed_tokens: Some(1_000),
                    observed_conflicts: None,
                },
                ArtifactFileDisposition::PrivateEvidence,
            )?;
            writer.write_json(
                attempt_lineage_relative_path("nested-worker-1", 1),
                &AttemptLineageEvidence {
                    version: ATTEMPT_LINEAGE_VERSION,
                    run_id: run_id.as_str().to_string(),
                    assignment_id: "nested-worker-1".to_string(),
                    attempt: 1,
                    parent_assignment_id: Some("coord-1".to_string()),
                    observed_tokens: Some(7_500),
                    observed_conflicts: None,
                },
                ArtifactFileDisposition::PrivateEvidence,
            )?;
            writer.write_json(
                attempt_amplification_relative_path("coord-1", 1),
                &stale_amplification(&run_id, "coord-1")?,
                ArtifactFileDisposition::PrivateEvidence,
            )?;

            let mut profile: RoleEconomicsProfile = serde_json::from_str(include_str!(
                "../../tests/fixtures/supervise/supervisor-final-economics-v4.json"
            ))?;
            profile
                .execution
                .as_mut()
                .context("fixture execution")?
                .selection_decisions = events;
            let mut coord_report = make_child_report("coord-1", AgentRole::ChildOrchestrator)?;
            let nested_worker_report: WorkerReport = serde_json::from_value(json!({
                "id": "nested-worker-1",
                "role": "worker",
                "assignment_kind": "ordinary",
                "target_path": null,
                "assigned_paths": ["src/lib.rs"],
                "semantic_symbols": [],
                "semantic_modules": [],
                "commands_run": [],
                "environment_failures": [],
                "files_changed": ["src/lib.rs"],
                "validation_results": [],
                "findings": [],
                "field_guide_entries": [],
                "bloated_file_flags": [],
                "decomposition_completion": null,
                "no_further_delegation": true,
                "accepted": true,
                "rejected": false,
                "status": "succeeded",
                "remaining_risk": "none",
                "next_safe_action": "none"
            }))?;
            coord_report.worker_reports = vec![nested_worker_report];

            let mut report = super::super::tests::artifact_test_final_report(&run_id);
            report.runtime = SupervisorRuntime::Codex;
            report.publishable = true;
            report.success = true;
            report.accepted = true;
            report.rejected = false;
            report.status = ReviewStatus::Succeeded;
            report.role_economics_profile = Some(profile);
            report.orchestrator_reports = vec![coord_report];
            let final_relative = RunArtifactFamily::Supervise.final_report_relative_path();
            writer.write_json(
                &final_relative,
                &report,
                ArtifactFileDisposition::Publishable,
            )?;
            writer.finalize(&final_relative, false)?;

            let frozen = load_frozen_outcome_history(&repo, &RunId::new("next-run")?)?;
            assert_eq!(frozen.rows.len(), 1);
            let coord_amp = frozen.rows[0]
                .amplification
                .as_ref()
                .context("coord-1 recomputed amplification from trusted nested worker")?;
            assert_eq!(coord_amp.downstream_worker_tokens, 7_500);
            assert_eq!(coord_amp.downstream_worker_cost_microunits, 75_000);
        }

        {
            // B3: incomplete selection-less Worker child with an Auditor selection event must keep
            // coord-1 in `linked_parents` and return `None` rather than falling back to stale saved
            // amplification.
            let (_temp, repo) = super::super::tests::injected_repository();
            let run_id = RunId::new("frozen-auditor-incomplete-child")?;
            let events = vec![
                make_selection_event("coord-1", None, 1, AgentRole::ChildOrchestrator),
                make_selection_event("worker-1", Some("coord-1"), 1, AgentRole::Auditor),
            ];
            let coord_row = make_bound_row(
                &run_id,
                "coord-1",
                1,
                AgentRole::ChildOrchestrator,
                &events,
                10_000,
                0,
                Some(OutcomeResult::Accepted),
            )?;
            let mut incomplete_worker = coord_row.clone();
            incomplete_worker.assignment_id = "worker-1".to_string();
            incomplete_worker.selection = None;

            let mut writer = ArtifactRunWriter::reserve(
                &repo,
                RunArtifactFamily::Supervise,
                run_id.clone(),
                "mars-supervise",
            )?;
            writer.write_json(
                Path::new("selection-attempts/coord-1.attempt-1.json"),
                &coord_row,
                ArtifactFileDisposition::PrivateEvidence,
            )?;
            writer.write_json(
                Path::new("selection-attempts/worker-1.attempt-1.json"),
                &incomplete_worker,
                ArtifactFileDisposition::PrivateEvidence,
            )?;
            writer.write_json(
                attempt_lineage_relative_path("coord-1", 1),
                &AttemptLineageEvidence {
                    version: ATTEMPT_LINEAGE_VERSION,
                    run_id: run_id.as_str().to_string(),
                    assignment_id: "coord-1".to_string(),
                    attempt: 1,
                    parent_assignment_id: None,
                    observed_tokens: Some(1_000),
                    observed_conflicts: None,
                },
                ArtifactFileDisposition::PrivateEvidence,
            )?;
            writer.write_json(
                attempt_lineage_relative_path("worker-1", 1),
                &AttemptLineageEvidence {
                    version: ATTEMPT_LINEAGE_VERSION,
                    run_id: run_id.as_str().to_string(),
                    assignment_id: "worker-1".to_string(),
                    attempt: 1,
                    parent_assignment_id: Some("coord-1".to_string()),
                    observed_tokens: None,
                    observed_conflicts: None,
                },
                ArtifactFileDisposition::PrivateEvidence,
            )?;
            writer.write_json(
                attempt_amplification_relative_path("coord-1", 1),
                &stale_amplification(&run_id, "coord-1")?,
                ArtifactFileDisposition::PrivateEvidence,
            )?;

            let mut profile: RoleEconomicsProfile = serde_json::from_str(include_str!(
                "../../tests/fixtures/supervise/supervisor-final-economics-v4.json"
            ))?;
            profile
                .execution
                .as_mut()
                .context("fixture execution")?
                .selection_decisions = events;
            let mut report = super::super::tests::artifact_test_final_report(&run_id);
            report.runtime = SupervisorRuntime::Codex;
            report.publishable = true;
            report.success = true;
            report.accepted = true;
            report.rejected = false;
            report.status = ReviewStatus::Succeeded;
            report.role_economics_profile = Some(profile);
            report.orchestrator_reports = vec![
                make_child_report("coord-1", AgentRole::ChildOrchestrator)?,
                make_child_report("worker-1", AgentRole::Worker)?,
            ];
            let final_relative = RunArtifactFamily::Supervise.final_report_relative_path();
            writer.write_json(
                &final_relative,
                &report,
                ArtifactFileDisposition::Publishable,
            )?;
            writer.finalize(&final_relative, false)?;

            let frozen = load_frozen_outcome_history(&repo, &RunId::new("next-run")?)?;
            assert_eq!(frozen.rows.len(), 1);
            assert!(
                frozen.rows[0].amplification.is_none(),
                "incomplete worker with auditor selection event must not fall back to stale saved amplification"
            );
        }

        // Case C: a genuine selection-less non-worker descendant (`Researcher`) remains excluded
        // from `linked_children`, while the sibling Worker (with an Auditor event) is counted.
        {
            let (_temp, repo) = super::super::tests::injected_repository();
            let run_id = RunId::new("frozen-nonworker-still-excluded")?;
            let events = vec![
                make_selection_event("coord-1", None, 1, AgentRole::ChildOrchestrator),
                make_selection_event("researcher-1", Some("coord-1"), 1, AgentRole::Researcher),
                make_selection_event("worker-1", Some("coord-1"), 1, AgentRole::Worker),
                make_selection_event("worker-1", Some("coord-1"), 1, AgentRole::Auditor),
            ];
            let coord_row = make_bound_row(
                &run_id,
                "coord-1",
                1,
                AgentRole::ChildOrchestrator,
                &events,
                10_000,
                0,
                Some(OutcomeResult::Accepted),
            )?;
            let mut selectionless_researcher = coord_row.clone();
            selectionless_researcher.assignment_id = "researcher-1".to_string();
            selectionless_researcher.selection = None;
            selectionless_researcher.costs.execution_cost_microunits = Some(40_000);
            let worker_row = make_bound_row(
                &run_id,
                "worker-1",
                1,
                AgentRole::Worker,
                &events,
                50_000,
                0,
                Some(OutcomeResult::Accepted),
            )?;

            let mut writer = ArtifactRunWriter::reserve(
                &repo,
                RunArtifactFamily::Supervise,
                run_id.clone(),
                "mars-supervise",
            )?;
            for row in [&coord_row, &selectionless_researcher, &worker_row] {
                writer.write_json(
                    Path::new(&format!(
                        "selection-attempts/{}.attempt-{}.json",
                        row.assignment_id, row.attempt
                    )),
                    row,
                    ArtifactFileDisposition::PrivateEvidence,
                )?;
            }
            for (assignment_id, parent_id, tokens) in [
                ("coord-1", None, 1_000u64),
                ("researcher-1", Some("coord-1"), 4_000u64),
                ("worker-1", Some("coord-1"), 5_000u64),
            ] {
                writer.write_json(
                    attempt_lineage_relative_path(assignment_id, 1),
                    &AttemptLineageEvidence {
                        version: ATTEMPT_LINEAGE_VERSION,
                        run_id: run_id.as_str().to_string(),
                        assignment_id: assignment_id.to_string(),
                        attempt: 1,
                        parent_assignment_id: parent_id.map(str::to_string),
                        observed_tokens: Some(tokens),
                        observed_conflicts: None,
                    },
                    ArtifactFileDisposition::PrivateEvidence,
                )?;
            }

            let mut profile: RoleEconomicsProfile = serde_json::from_str(include_str!(
                "../../tests/fixtures/supervise/supervisor-final-economics-v4.json"
            ))?;
            profile
                .execution
                .as_mut()
                .context("fixture execution")?
                .selection_decisions = events;
            let mut report = super::super::tests::artifact_test_final_report(&run_id);
            report.runtime = SupervisorRuntime::Codex;
            report.publishable = true;
            report.success = true;
            report.accepted = true;
            report.rejected = false;
            report.status = ReviewStatus::Succeeded;
            report.role_economics_profile = Some(profile);
            report.orchestrator_reports = vec![
                make_child_report("coord-1", AgentRole::ChildOrchestrator)?,
                make_child_report("researcher-1", AgentRole::Researcher)?,
                make_child_report("worker-1", AgentRole::Worker)?,
            ];
            let final_relative = RunArtifactFamily::Supervise.final_report_relative_path();
            writer.write_json(
                &final_relative,
                &report,
                ArtifactFileDisposition::Publishable,
            )?;
            writer.finalize(&final_relative, false)?;

            let frozen = load_frozen_outcome_history(&repo, &RunId::new("next-run")?)?;
            let coord_record = frozen
                .rows
                .iter()
                .find(|row| row.attempt_id == "frozen-nonworker-still-excluded:coord-1:1")
                .context("coord-1 projected outcome record")?;
            let coord_amp = coord_record
                .amplification
                .as_ref()
                .context("coord-1 amplification excluding selection-less researcher")?;
            assert_eq!(coord_amp.downstream_worker_tokens, 5_000);
            assert_eq!(coord_amp.downstream_worker_cost_microunits, 50_000);
            assert_eq!(coord_amp.amplification_ratio_bp, 50_000);
        }
        Ok(())
    }
}
