use std::collections::BTreeSet;

use crate::objective_profile::{ResolvedObjectiveProfile, TradeoffWeights};
use serde::{Deserialize, Serialize};

pub use crate::objective_profile::ContextSwitchCosts;
use crate::optimizer::quota_pools::{
    ConsumptionSource, ExhaustionBehavior, PoolKind, PoolReference,
};
pub use crate::optimizer::switch_cost::{SwitchCostEstimate, TransitionClass};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    Low,
    Medium,
    High,
    Critical,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Boundedness {
    TightlyBounded,
    Bounded,
    CrossCutting,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ContextSize {
    Small,
    Medium,
    Large,
    Long,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskHorizon {
    Short,
    Medium,
    Long,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthorityRole {
    TerminalLeaf,
    Delegating,
    AcceptanceGate,
    ReviewAuditor,
    Audit,
    ConflictResolution,
    FailureClassification,
    GitPublication,
    UnknownJudgment,
}

impl AuthorityRole {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TerminalLeaf => "terminal_leaf",
            Self::Delegating => "delegating",
            Self::AcceptanceGate => "acceptance_gate",
            Self::ReviewAuditor => "review_auditor",
            Self::Audit => "audit",
            Self::ConflictResolution => "conflict_resolution",
            Self::FailureClassification => "failure_classification",
            Self::GitPublication => "git_publication",
            Self::UnknownJudgment => "unknown_judgment",
        }
    }

    pub(crate) fn requires_exact_judgment_evidence(self) -> bool {
        !matches!(self, Self::TerminalLeaf)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReasoningEffort {
    None,
    Minimal,
    Low,
    Medium,
    High,
    Xhigh,
    Max,
    Ultra,
}

impl ReasoningEffort {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Minimal => "minimal",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Xhigh => "xhigh",
            Self::Max => "max",
            Self::Ultra => "ultra",
        }
    }

    pub(crate) fn rank(self) -> u64 {
        match self {
            Self::None => 0,
            Self::Minimal => 1,
            Self::Low => 2,
            Self::Medium => 3,
            Self::High => 4,
            Self::Xhigh => 5,
            Self::Max => 6,
            Self::Ultra => 7,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TaskProfile {
    pub task_class: String,
    pub risk: RiskLevel,
    pub boundedness: Boundedness,
    pub context: ContextSize,
    pub horizon: TaskHorizon,
    pub authority_role: AuthorityRole,
}

/// Identity reserved for a parent-validated assignment shape, including its
/// exact task, paths and frozen policy. A missing key is unproven, never a
/// match for another missing key. A profile or role alone cannot supply it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(try_from = "AssignmentShapeIdentityWire")]
pub struct AssignmentShapeIdentity {
    version: u32,
    sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AssignmentShapeIdentityWire {
    version: u32,
    sha256: String,
}

impl AssignmentShapeIdentity {
    /// Checks the key encoding only; the parent must validate its bound inputs.
    pub fn v1(sha256: String) -> Result<Self, &'static str> {
        Self::try_from(AssignmentShapeIdentityWire { version: 1, sha256 })
    }

    pub fn sha256(&self) -> &str {
        &self.sha256
    }
}

impl TryFrom<AssignmentShapeIdentityWire> for AssignmentShapeIdentity {
    type Error = &'static str;

    fn try_from(wire: AssignmentShapeIdentityWire) -> Result<Self, Self::Error> {
        if wire.version != 1
            || wire.sha256.len() != 64
            || !wire
                .sha256
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err("unsupported or malformed assignment shape identity");
        }
        Ok(Self {
            version: wire.version,
            sha256: wire.sha256,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CandidateKey {
    pub runtime: String,
    /// Account inside a multi-account runtime. `None` is the legacy
    /// single-account candidate and is omitted from the wire form.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_id: Option<String>,
    pub model: String,
    pub effort: ReasoningEffort,
}

/// Associates the optimizer's canonical switch-cost evidence with one
/// selector candidate without copying or flattening its evidence fields.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CandidateSwitchCostEvidence {
    pub candidate: CandidateKey,
    pub estimate: SwitchCostEstimate,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CandidateCapabilities {
    pub task_classes: BTreeSet<String>,
    pub authority_roles: BTreeSet<AuthorityRole>,
    pub boundedness: BTreeSet<Boundedness>,
    pub maximum_risk: RiskLevel,
    pub maximum_context: ContextSize,
    pub maximum_horizon: TaskHorizon,
    pub long_context: bool,
}

// Keep the Linux observation type identity; other platforms only consume catalog wire data.
#[cfg(target_os = "linux")]
pub use coding_agent_manager_lib::account_authority::ModelAccessOutcome;

#[cfg(not(target_os = "linux"))]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ModelAccessOutcome {
    #[default]
    UnknownAccess,
    Available,
    Unavailable,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogModel {
    pub model: String,
    /// Compatibility eligibility flag; never confirms account access.
    pub available: bool,
    /// Optional observed access data, not private account or launch authority.
    /// Legacy, advertised, and prior-only catalogs omit this unconfirmed field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access: Option<ModelAccessOutcome>,
    pub supported_efforts: Vec<ReasoningEffort>,
    pub capabilities: CandidateCapabilities,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeCatalog {
    pub runtime: String,
    pub revision: String,
    pub advertised_at: String,
    pub models: Vec<CatalogModel>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimePoolState {
    pub runtime: String,
    /// Account identity for runtimes with several pools. `None` is the legacy
    /// single-account pool and is omitted from the wire form.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_id: Option<String>,
    /// Optional model-family quota group within a runtime (e.g. `"gemini"` vs `"third_party"` for Antigravity).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota_group: Option<String>,
    pub admission_open: bool,
    /// Exact configured pool identity. `None` is the legacy/no-quota-config path.
    #[serde(default)]
    pub pool_reference: Option<PoolReference>,
    /// Contract kind for a configured pool. `None` is legacy admission data.
    #[serde(default)]
    pub pool_kind: Option<PoolKind>,
    /// Whether capacity and remaining units are meaningful bounded values.
    #[serde(default = "default_true")]
    pub entitlement_bounded: bool,
    pub entitlement_capacity_units: u64,
    pub entitlement_remaining_units: u64,
    pub pool_pressure_basis_points: u16,
    /// Fraction of the current reset window remaining in basis points (0 = imminent reset,
    /// 10_000 = full window remaining). `None` preserves unadjusted scarcity scoring.
    #[serde(default)]
    pub reset_remaining_basis_points: Option<u16>,
    /// Forecast fraction of total quota to be consumed before reset, in basis points.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_burn_before_reset_basis_points: Option<u16>,
    pub observed_consumption_units: u64,
    pub marginal_cost_microunits: u64,
    /// Explicit exhaustion observation. Unbounded metered pools remain false.
    #[serde(default)]
    pub exhausted: bool,
    /// Operator-declared behavior for a configured pool.
    #[serde(default)]
    pub exhaustion_behavior: Option<ExhaustionBehavior>,
    /// Exact configured alternatives; an empty set authorizes no degradation.
    #[serde(default)]
    pub authorized_alternatives: Vec<PoolReference>,
    pub observation_revision: String,
    /// Typed local observation source. `None` is legacy caller provenance.
    #[serde(default)]
    pub observation_source: Option<ConsumptionSource>,
    pub admission_provenance: String,
    /// Admission is closed by an operator hard threshold or reserve floor (not
    /// by entitlement exhaustion). A limit-closed configured source pool is
    /// unavailable for routing exactly like an exhausted one: it may only fall
    /// back to its own authorized alternatives and never lets ordinary
    /// selection move spend to an unauthorized pool. Omitted when false.
    #[serde(default, skip_serializing_if = "is_false")]
    pub limit_closed: bool,
    /// The pool crossed its operator soft threshold but remains open: among
    /// otherwise equal pools it ranks below one that is still within limits.
    /// Omitted when false.
    #[serde(default, skip_serializing_if = "is_false")]
    pub soft_reached: bool,
    pub failover_provenance: Option<String>,
}

impl RuntimePoolState {
    /// The configured source can no longer take new work, either because its
    /// entitlement is exhausted or because an operator limit closed it.
    pub fn source_unavailable(&self) -> bool {
        self.exhausted || self.limit_closed
    }
}

const fn is_false(value: &bool) -> bool {
    !*value
}

const fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorConstraints {
    pub allowed_runtimes: BTreeSet<String>,
    pub allowed_models: BTreeSet<String>,
    pub forbidden_runtimes: BTreeSet<String>,
    pub forbidden_models: BTreeSet<String>,
    pub forbidden_candidates: BTreeSet<CandidateKey>,
    pub allow_debug_override: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SelectorCalibrationRef {
    pub name: String,
    pub version: u32,
    pub expected_digest: Option<String>,
}

/// Source-compatible name for the legacy selector input field.
///
/// This reference selects dated calibration/evidence thresholds. The only
/// preference-bearing objective is [`ResolvedObjectiveProfile`].
pub type ObjectiveProfileRef = SelectorCalibrationRef;

fn is_zero_u16(value: &u16) -> bool {
    *value == 0
}

fn is_zero_u32(value: &u32) -> bool {
    *value == 0
}

fn is_zero_u64(value: &u64) -> bool {
    *value == 0
}

/// Minimum authenticated measured transition samples required before fitted
/// switch costs replace the conservative objective-profile fallback constants.
pub const MIN_MEASURED_SWITCH_CALIBRATION_SAMPLES: u32 = 3;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SelectorCalibration {
    pub name: String,
    pub version: u32,
    pub effective_date: String,
    pub minimum_quality_basis_points: u16,
    pub minimum_class_fit_samples: u32,
    pub minimum_authority_samples: u32,
    pub pool_pressure_full_cost_microunits: u64,
    pub observed_consumption_unit_cost_microunits: u64,
    pub entitlement_scarcity_full_cost_microunits: u64,
    pub retry_penalty_microunits: u64,
    pub degrade_effort_rank_penalty_microunits: u64,
    /// Cost penalty at 100% omission risk (10,000 bp) on high-risk tasks.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub omission_risk_full_cost_microunits: u64,
    /// Cost penalty at 100% reward-hacking risk (10,000 bp) on high-risk tasks.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub reward_hack_risk_full_cost_microunits: u64,
    /// Bounded cost discount granted when an independent auditor/reviewer belongs
    /// to a different runtime family than `DynamicSignals::review_author_runtime`.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub cross_family_audit_discount_microunits: u64,
}

/// Factual API token pricing in micro-USD per million tokens (1 USD = 1_000_000).
///
/// Allows the selector to compute task API-equivalent cost from estimated task tokens
/// and shared-subscription pool opportunity cost across sibling models, instead of
/// relying on hand-coded per-task-class prior costs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ApiTokenPricing {
    pub input_microusd_per_mtok: u64,
    #[serde(default)]
    pub cached_input_microusd_per_mtok: u64,
    pub output_microusd_per_mtok: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ClassFitPrior {
    pub task_class: String,
    pub effort: ReasoningEffort,
    pub quality_basis_points: u16,
    pub sample_size: u32,
    #[serde(default)]
    pub execution_cost_microunits: u64,
    #[serde(default)]
    pub review_cost_microunits: u64,
    #[serde(default)]
    pub rework_cost_microunits: u64,
    #[serde(default)]
    pub rereview_cost_microunits: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorityEvidencePrior {
    pub task_class: String,
    pub role: AuthorityRole,
    pub effort: ReasoningEffort,
    pub quality_basis_points: u16,
    pub sample_size: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OneShotEnvironmentFallback {
    pub rejection_code: String,
    pub target_runtime: String,
    pub target_model: String,
    pub target_effort: ReasoningEffort,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ModelPrior {
    pub runtime: String,
    pub model: String,
    pub observed_on: String,
    pub source_id: String,
    pub prior_scope: String,
    pub limitations: Vec<String>,
    pub prohibited: bool,
    pub prohibition_reason: Option<String>,
    pub prohibited_authority_roles: BTreeSet<AuthorityRole>,
    pub long_context_eligible: bool,
    /// Optional qualified task bounds, serialized as null when absent.
    /// Legacy omission cannot widen bundled bounds.
    #[serde(default)]
    pub task_shape_ceiling: Option<TaskShapeCeiling>,
    pub strong_gate_fallback_efforts: BTreeSet<ReasoningEffort>,
    pub strength_rank: u16,
    /// Prior omission / incomplete-diff risk in basis points (0..=10_000).
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub omission_risk_bp: u16,
    /// Prior reward-hacking / specification-gaming risk in basis points (0..=10_000).
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub reward_hack_risk_bp: u16,
    /// Factual API token pricing (micro-USD per 1M tokens) used to derive task cost
    /// and shared-subscription pool opportunity cost.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_pricing: Option<ApiTokenPricing>,
    pub class_fit: Vec<ClassFitPrior>,
    pub authority_evidence: Vec<AuthorityEvidencePrior>,
    pub one_shot_environment_fallbacks: Vec<OneShotEnvironmentFallback>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TaskShapeCeiling {
    pub boundedness: BTreeSet<Boundedness>,
    pub maximum_risk: RiskLevel,
    pub maximum_context: ContextSize,
    pub maximum_horizon: TaskHorizon,
}

impl TaskShapeCeiling {
    pub fn bounded_terminal() -> Self {
        Self {
            boundedness: [Boundedness::TightlyBounded, Boundedness::Bounded]
                .into_iter()
                .collect(),
            maximum_risk: RiskLevel::Medium,
            maximum_context: ContextSize::Medium,
            maximum_horizon: TaskHorizon::Medium,
        }
    }

    pub fn intersect(&self, other: &Self) -> Self {
        Self {
            boundedness: self
                .boundedness
                .intersection(&other.boundedness)
                .copied()
                .collect(),
            maximum_risk: self.maximum_risk.min(other.maximum_risk),
            maximum_context: self.maximum_context.min(other.maximum_context),
            maximum_horizon: self.maximum_horizon.min(other.maximum_horizon),
        }
    }

    pub fn constrain(&self, capabilities: &mut CandidateCapabilities) {
        capabilities.boundedness = capabilities
            .boundedness
            .intersection(&self.boundedness)
            .copied()
            .collect();
        capabilities.maximum_risk = capabilities.maximum_risk.min(self.maximum_risk);
        capabilities.maximum_context = capabilities.maximum_context.min(self.maximum_context);
        capabilities.maximum_horizon = capabilities.maximum_horizon.min(self.maximum_horizon);
        capabilities.long_context &= self.maximum_context == ContextSize::Long;
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PriorDataset {
    pub schema_version: u32,
    pub dataset_id: String,
    pub revision: String,
    pub published_on: String,
    /// Dated selector quality gates and cost calibration, not an objective.
    pub objective_profiles: Vec<SelectorCalibration>,
    pub models: Vec<ModelPrior>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub public_benchmarks: Vec<super::PublicBenchmarkSnapshot>,
    /// Frozen UTC read date supplied by the production reader; replay retains it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_benchmarks_evaluated_on: Option<String>,
}

/// Dated catalog/evidence eligibility for a model/authority pair.
///
/// A static capability tier may be used only as fallback when no dated prior
/// exists. It must not authorize a slug that measured evidence marks ineligible.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MeasuredAuthorityEligibility {
    Eligible,
    Ineligible { reason: String },
    NoDatedEvidence,
}

impl ModelPrior {
    fn denial_for_authority(&self, authority: AuthorityRole) -> Option<String> {
        if self.prohibited {
            return Some(self.prohibition_reason.clone().unwrap_or_else(|| {
                format!("dated prior '{}' prohibits the model", self.source_id)
            }));
        }
        if self.prohibited_authority_roles.contains(&authority) {
            return Some(format!(
                "dated prior '{}' prohibits authority '{}'",
                self.source_id,
                authority.as_str()
            ));
        }
        if authority.requires_exact_judgment_evidence() {
            let has_exact = self
                .authority_evidence
                .iter()
                .any(|evidence| evidence.role == authority);
            let has_fallback = !self.strong_gate_fallback_efforts.is_empty();
            if !has_exact && !has_fallback {
                return Some(format!(
                    "dated prior '{}' does not establish judgment eligibility for authority '{}'",
                    self.source_id,
                    authority.as_str()
                ));
            }
        }
        None
    }
}

impl PriorDataset {
    /// Consult dated priors only. Unknown slugs are `NoDatedEvidence` so a
    /// static tier table can still act as fallback.
    pub fn measured_authority_eligibility(
        &self,
        model: &str,
        authority: AuthorityRole,
    ) -> MeasuredAuthorityEligibility {
        let matches = self
            .models
            .iter()
            .filter(|prior| prior.model == model)
            .collect::<Vec<_>>();
        if matches.is_empty() {
            return MeasuredAuthorityEligibility::NoDatedEvidence;
        }
        let deny_reasons = matches
            .iter()
            .filter_map(|prior| prior.denial_for_authority(authority))
            .collect::<Vec<_>>();
        if deny_reasons.is_empty() {
            MeasuredAuthorityEligibility::Eligible
        } else {
            MeasuredAuthorityEligibility::Ineligible {
                reason: deny_reasons.join("; "),
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OutcomeResult {
    Accepted,
    Rejected,
    Blocked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureClass {
    ModelQuality,
    Environment,
    Operator,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum QualityFailureMode {
    Omission,
    RewardHack,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EnvironmentFailure {
    pub code: String,
    pub evidence_id: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FixedCauseRelaunchEvidence {
    pub proven_failure_cause: String,
    pub exact_corrective_change: String,
    pub same_cause_fix_verification: String,
}

/// Observed downstream amplification telemetry bound to an authenticated attempt.
///
/// Captures how much downstream worker token spend, cost, retry/churn, and conflict
/// overhead followed a planner or worker attempt, paired with the parent review outcome.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PlannerAmplificationTelemetry {
    pub planner_tokens: u64,
    pub downstream_worker_tokens: u64,
    pub downstream_worker_cost_microunits: u64,
    pub retry_count: u32,
    pub churn_count: u32,
    pub conflict_count: u32,
    /// Downstream worker tokens per planner token in basis points (`10_000` = 1.0x).
    pub amplification_ratio_bp: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_review_outcome: Option<OutcomeResult>,
}

impl PlannerAmplificationTelemetry {
    /// Construct validated amplification telemetry from observed counters.
    ///
    /// Returns `None` when downstream worker tokens are nonzero without nonzero
    /// planner tokens, or if ratio calculation overflows.
    pub fn from_observed(
        planner_tokens: u64,
        downstream_worker_tokens: u64,
        downstream_worker_cost_microunits: u64,
        retry_count: u32,
        churn_count: u32,
        conflict_count: u32,
        parent_review_outcome: Option<OutcomeResult>,
    ) -> Option<Self> {
        let amplification_ratio_bp =
            Self::compute_ratio_bp(planner_tokens, downstream_worker_tokens)?;
        Some(Self {
            planner_tokens,
            downstream_worker_tokens,
            downstream_worker_cost_microunits,
            retry_count,
            churn_count,
            conflict_count,
            amplification_ratio_bp,
            parent_review_outcome,
        })
    }

    pub fn compute_ratio_bp(planner_tokens: u64, downstream_worker_tokens: u64) -> Option<u32> {
        if planner_tokens == 0 {
            return (downstream_worker_tokens == 0).then_some(0);
        }
        let scaled = u128::from(downstream_worker_tokens).checked_mul(10_000)?;
        let rounded = scaled
            .checked_add(u128::from(planner_tokens) / 2)?
            .checked_div(u128::from(planner_tokens))?;
        u32::try_from(rounded.min(u128::from(u32::MAX))).ok()
    }

    pub fn validate(&self) -> Result<(), &'static str> {
        let expected =
            Self::compute_ratio_bp(self.planner_tokens, self.downstream_worker_tokens).ok_or(
                "amplification telemetry requires nonzero planner_tokens when downstream_worker_tokens is nonzero",
            )?;
        if self.amplification_ratio_bp != expected {
            return Err(
                "amplification_ratio_bp does not match planner_tokens and downstream_worker_tokens",
            );
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OutcomeRecord {
    /// Settlement provenance for each attributable dispatch; empty on legacy rows.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pricing: Vec<crate::supervise::OutcomeChargePricing>,
    pub attempt_id: String,
    pub task: TaskProfile,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assignment_shape_identity: Option<AssignmentShapeIdentity>,
    pub candidate: CandidateKey,
    pub result: OutcomeResult,
    pub failure_class: Option<FailureClass>,
    /// Optional observed defect mode for a `ModelQuality` rejection, used by
    /// the selector's Bayesian posterior behavioral-risk estimator.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quality_failure_mode: Option<QualityFailureMode>,
    pub execution_cost_microunits: u64,
    pub review_cost_microunits: u64,
    pub rework_cost_microunits: u64,
    pub rereview_cost_microunits: u64,
    pub environment_cost_microunits: u64,
    pub environment_failures: Vec<EnvironmentFailure>,
    pub fixed_cause_relaunch: Option<FixedCauseRelaunchEvidence>,
    /// Optional authenticated downstream amplification telemetry bound to this attempt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amplification: Option<PlannerAmplificationTelemetry>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BudgetSignal {
    #[default]
    Continue,
    Degrade,
    OwnerEscalation,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DebugOverride {
    pub candidate: CandidateKey,
    pub requested_by: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EnvironmentRejectionState {
    pub candidate: CandidateKey,
    pub rejection_code: String,
    pub evidence_id: String,
    pub fallback_transition_used: bool,
}

/// Exact attribution for a complete accepted-task cost cohort.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AcceptedTaskCostLane {
    pub role: crate::supervise::AgentRole,
    pub task: TaskProfile,
    pub assignment_shape_identity: AssignmentShapeIdentity,
    pub candidate: CandidateKey,
}

/// Parent-validated target of an in-process cost feedback decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptedTaskCostContext {
    pub role: crate::supervise::AgentRole,
    pub assignment_shape_identity: AssignmentShapeIdentity,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptedTaskCostObservation {
    pub lane: AcceptedTaskCostLane,
    pub cost_per_accepted_task_microunits: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DynamicSignals {
    pub retry_count: u32,
    pub budget_signal: BudgetSignal,
    pub previous_choice: Option<CandidateKey>,
    /// Earlier candidates that already failed during the current retry chain
    /// (in addition to `previous_choice`), so sequential retries escalate
    /// monotonically rather than ping-ponging back to a cheaper failed effort.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prior_failed_choices: Vec<CandidateKey>,
    pub previous_catalog_digest: Option<String>,
    pub environment_rejections: Vec<EnvironmentRejectionState>,
    /// Runtime family that authored the diff under review/audit, enabling
    /// cross-family mutual audit preference when set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review_author_runtime: Option<String>,
    /// A missing target shape never matches an observation. Absent on the wire.
    #[serde(skip)]
    pub accepted_task_cost_context: Option<AcceptedTaskCostContext>,
    /// In-process complete cohorts, each bound to its exact selection lane.
    #[serde(skip)]
    pub accepted_task_cost_observations: Vec<AcceptedTaskCostObservation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SelectionInput {
    pub task: TaskProfile,
    /// Exact parent-validated assignment; absent for legacy and role-only inputs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assignment_shape_identity: Option<AssignmentShapeIdentity>,
    pub catalogs: Vec<RuntimeCatalog>,
    pub pools: Vec<RuntimePoolState>,
    /// Exact primary pool whose exhaustion policy governs this decision.
    ///
    /// `None` preserves the pre-quota selector behavior. Configured live quota
    /// selection must name a source rather than inferring one from catalog order.
    #[serde(default)]
    pub quota_source: Option<PoolReference>,
    pub constraints: OperatorConstraints,
    pub priors: PriorDataset,
    /// Legacy wire/source field name for dated selector calibration.
    /// Preference-bearing weights live only in `resolved_objective_profile`.
    pub objective_profile: SelectorCalibrationRef,
    pub resolved_objective_profile: ResolvedObjectiveProfile,
    pub outcomes: Vec<OutcomeRecord>,
    pub signals: DynamicSignals,
    pub debug_override: Option<DebugOverride>,
    /// Typed quota/latency/retry-rate/review-load observations from the live
    /// path. Absent means the profile axes that require them must fail closed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operational_observations: Option<LiveOperationalObservations>,
}

/// Measured operational axes consumed by preference-bearing objective weights.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LiveOperationalObservations {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota: Option<TypedAxisObservation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency: Option<TypedAxisObservation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_rate: Option<TypedAxisObservation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review_load: Option<TypedAxisObservation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TypedAxisObservation {
    pub kind: TypedObservationKind,
    pub unit: String,
    /// Normalized `[0, 10000]` basis points. Lower is better for operational axes.
    pub value_basis_points: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TypedObservationKind {
    Measured,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DigestRecord {
    pub algorithm: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct InputDigests {
    pub normalized_input: DigestRecord,
    pub switch_cost_evidence: DigestRecord,
    pub task: DigestRecord,
    pub catalogs: DigestRecord,
    pub pools: DigestRecord,
    pub constraints: DigestRecord,
    pub priors: DigestRecord,
    pub resolved_objective_profile: DigestRecord,
    pub outcomes: DigestRecord,
    pub signals: DigestRecord,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SelectorCalibrationProvenance {
    pub dataset_id: String,
    pub dataset_revision: String,
    pub dataset_published_on: String,
    pub profile_name: String,
    pub profile_version: u32,
    pub profile_effective_date: String,
    pub profile_digest: DigestRecord,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LedgerSummary {
    pub matching_attempts: u32,
    pub accepted: u32,
    pub rejected: u32,
    pub blocked: u32,
    pub quality_attempts: u32,
    pub environment_failure_count: u32,
    pub execution_cost_microunits: u64,
    pub review_cost_microunits: u64,
    pub rework_cost_microunits: u64,
    pub rereview_cost_microunits: u64,
    pub environment_cost_microunits: u64,
    pub total_cycle_cost_microunits: u64,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub amplification_samples: u32,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub downstream_worker_cost_microunits: u64,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub downstream_retry_count: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub downstream_churn_count: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub downstream_conflict_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mean_amplification_ratio_bp: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IneligibilityCode {
    CatalogUnavailable,
    OperatorConstraint,
    RuntimeAdmissionClosed,
    EntitlementExhausted,
    QuotaFailClosed,
    QuotaAlternativeNotAuthorized,
    TaskClassNotAdvertised,
    TaskShapeNotAdvertised,
    AuthorityNotAdvertised,
    PolicyProhibited,
    LongContextProhibited,
    MissingDatedPrior,
    MissingClassFitEvidence,
    ClassFitEvidenceInsufficient,
    QualityBarNotMet,
    MissingAuthorityEvidence,
    AuthorityEvidenceInsufficient,
    AuthorityQualityBarNotMet,
    UnknownJudgmentAuthority,
    EnvironmentRejected,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IneligibilityReason {
    pub code: IneligibilityCode,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ScoreBreakdown {
    pub posterior_quality_basis_points: u16,
    pub authority_quality_basis_points: Option<u16>,
    pub expected_total_cost_per_accepted_task_microunits: u64,
    pub pool_pressure_cost_microunits: u64,
    pub entitlement_scarcity_cost_microunits: u64,
    pub observed_consumption_cost_microunits: u64,
    /// Shared-subscription opportunity cost normalized per accepted task: reflects
    /// the forgone flagship capacity when spending an entitlement-bounded pool that
    /// also carries stronger/higher-value sibling models, discounted as reset nears.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub pool_opportunity_cost_microunits: u64,
    pub marginal_cost_microunits: u64,
    pub retry_cost_microunits: u64,
    pub degrade_cost_microunits: u64,
    /// Risk-scaled behavioral trait penalty (omission + reward-hacking risk)
    /// normalized per accepted task.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub trait_risk_cost_microunits: u64,
    /// Downstream planner-to-worker amplification cost and retry/churn/conflict
    /// overhead observed in authenticated historical attempts, normalized per
    /// accepted task.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub downstream_amplification_cost_microunits: u64,
    /// Discount applied when a reviewer/auditor belongs to a different runtime
    /// family than the author of the diff under review.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub cross_family_audit_discount_microunits: u64,
    /// Multiplicative cost discount granted when an unexhausted windowed
    /// subscription pool has surplus remaining quota about to evaporate at reset.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub expiring_quota_burndown_discount_microunits: u64,
    /// Source-compatible scalar mirror of `switch_cost_estimate.class`.
    pub switch_transition: TransitionClass,
    pub switch_cost_origin: SwitchCostEvidenceOrigin,
    pub switch_cost_estimate: SwitchCostEstimate,
    /// Conservative estimate from the resolved objective profile.
    ///
    /// Switching arms charge at least this amount; measured or inferred
    /// optimizer evidence can raise the charged term.
    pub configured_switch_cost_microunits: u64,
    pub configured_switch_cost_origin: ConfiguredSwitchCostOrigin,
    /// Raw cost licensed for this comparison before quality normalization.
    pub applied_switch_cost_microunits: u64,
    /// Applied cost normalized per accepted task and added to the score.
    pub switch_cost_microunits: u64,
    pub routing_score_semantics: RoutingScoreSemantics,
    pub routing_tradeoff_weights: TradeoffWeights,
    pub legacy_baseline_score_microunits: u64,
    pub retry_rework_cost_proxy_microunits: u64,
    pub human_review_cost_proxy_microunits: u64,
    pub retry_rework_adjustment_microunits: u64,
    pub human_review_adjustment_microunits: u64,
    pub total_adjustment_microunits: u64,
    pub total_score_microunits: u64,
}

/// Versioned interpretation of selector objective weights.
///
/// The legacy baseline already contains complete cycle and operational score
/// components. Supported non-monetary weights intentionally add cost-proxy
/// penalties relative to that baseline; they are not a non-overlapping cost
/// decomposition, rate, load, or independent observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RoutingScoreSemantics {
    LegacyBaselinePlusCostProxyAdjustmentsV1,
    LoadedPolicyEvidencePenaltyV1,
    LoadedPolicyEvidencePenaltyV2,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LoadedCandidateEvidence {
    pub quality_basis_points: Option<u16>,
    pub expected_accepted_cycle_cost_microunits: Option<u64>,
    pub samples: u32,
    pub uncertainty_penalty: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CandidateEvaluation {
    pub candidate: CandidateKey,
    pub prior_source_id: Option<String>,
    pub prior_observed_on: Option<String>,
    pub prior_scope: Option<String>,
    pub prior_limitations: Vec<String>,
    pub strong_gate_fallback: bool,
    pub eligible: bool,
    pub ineligibility_reasons: Vec<IneligibilityReason>,
    #[serde(default)]
    pub quota: QuotaCandidateProvenance,
    pub ledger: LedgerSummary,
    pub score: Option<ScoreBreakdown>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loaded_policy_evidence: Option<LoadedCandidateEvidence>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RankedScore {
    pub rank: u32,
    pub candidate: CandidateKey,
    pub switch_transition: TransitionClass,
    pub switch_cost_origin: SwitchCostEvidenceOrigin,
    pub switch_cost_estimate: SwitchCostEstimate,
    pub configured_switch_cost_microunits: u64,
    pub configured_switch_cost_origin: ConfiguredSwitchCostOrigin,
    pub applied_switch_cost_microunits: u64,
    pub switch_cost_microunits: u64,
    pub total_score_microunits: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SwitchCostEvidenceOrigin {
    OptimizerEstimate,
    OptimizerColdStartPrior,
    ContinueZero,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfiguredSwitchCostOrigin {
    NotApplicable,
    ResolvedProfileInferredPrior,
}

/// Source compatibility for callers that referred to the selector-local name.
/// The semantic type is now the optimizer's canonical [`TransitionClass`].
pub type ContextSwitchTransition = TransitionClass;

impl TransitionClass {
    #[allow(non_upper_case_globals)]
    pub const Initial: Self = Self::Continue;
    #[allow(non_upper_case_globals)]
    pub const Stay: Self = Self::Continue;
    #[allow(non_upper_case_globals)]
    pub const EffortChangeSameRuntimeModel: Self = Self::Continue;
    #[allow(non_upper_case_globals)]
    pub const RuntimeChange: Self = Self::RuntimeAdapterChange;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SelectionTrigger {
    Initial,
    Retry,
    BudgetDegrade,
    CatalogChange,
    EnvironmentFallback,
    DebugOverride,
    QuotaExhaustion,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ChoiceReason {
    LoadedRoutingPolicy,
    LowestExpectedTotalCostPerAcceptedTask,
    LowestLegacyBaselinePlusCostProxyAdjustments,
    StrongestNoEvidenceJudgmentFallback,
    DebugOverride,
    OneShotEnvironmentFallback,
    AuthorizedQuotaDegrade,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum QuotaCandidateDisposition {
    #[default]
    LegacyUnconfigured,
    SourceAvailable,
    SourceExhausted,
    AuthorizedAlternative,
    RejectedUnauthorizedAlternative,
    FailClosed,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct QuotaCandidateProvenance {
    pub source_pool: Option<PoolReference>,
    pub target_pool: Option<PoolReference>,
    pub source_exhausted: bool,
    pub configured_behavior: Option<ExhaustionBehavior>,
    pub authorized_alternative: bool,
    pub disposition: QuotaCandidateDisposition,
    pub source_observation_revision: Option<String>,
    pub source_observation: Option<ConsumptionSource>,
    pub target_marginal_cost_microunits: Option<u64>,
    pub reason: String,
}

impl Default for QuotaCandidateProvenance {
    fn default() -> Self {
        Self {
            source_pool: None,
            target_pool: None,
            source_exhausted: false,
            configured_behavior: None,
            authorized_alternative: false,
            disposition: QuotaCandidateDisposition::LegacyUnconfigured,
            source_observation_revision: None,
            source_observation: None,
            target_marginal_cost_microunits: None,
            reason: "legacy schema-v1 selector event did not carry typed quota provenance"
                .to_string(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum QuotaDecisionDisposition {
    SourceAvailable,
    FailClosed,
    Degraded,
    RefusedByExplicitOverride,
    RefusedNoEligibleAlternative,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RejectedQuotaAlternative {
    pub candidate: CandidateKey,
    pub reasons: Vec<IneligibilityReason>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct QuotaDecisionProvenance {
    pub source_pool: PoolReference,
    pub configured_behavior: ExhaustionBehavior,
    pub source_exhausted: bool,
    pub local_observation_revision: String,
    pub observation_source: ConsumptionSource,
    pub marginal_cost_assumption_microunits: u64,
    pub authorized_alternatives: Vec<PoolReference>,
    pub eligible_alternatives: Vec<CandidateKey>,
    pub rejected_alternatives: Vec<RejectedQuotaAlternative>,
    pub selected_alternative: Option<CandidateKey>,
    pub disposition: QuotaDecisionDisposition,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SelectedChoice {
    pub candidate: CandidateKey,
    pub switch_transition: TransitionClass,
    pub switch_cost_origin: SwitchCostEvidenceOrigin,
    pub switch_cost_estimate: SwitchCostEstimate,
    pub configured_switch_cost_microunits: u64,
    pub configured_switch_cost_origin: ConfiguredSwitchCostOrigin,
    pub applied_switch_cost_microunits: u64,
    pub switch_cost_microunits: u64,
    pub total_score_microunits: u64,
    pub reason: ChoiceReason,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DebugOverrideDisposition {
    Applied,
    Rejected,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DebugOverrideProvenance {
    pub request: DebugOverride,
    pub disposition: DebugOverrideDisposition,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EnvironmentFallbackTransition {
    pub source: CandidateKey,
    pub target: CandidateKey,
    pub rejection_code: String,
    pub evidence_id: String,
    pub transition_ordinal: u8,
    pub maximum_transitions: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogRevisionProvenance {
    pub runtime: String,
    pub revision: String,
    pub advertised_at: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionStatus {
    Selected,
    FailClosed,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SelectionProvenance {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routing_policy: Option<super::routing_policy::RoutingPolicyReceipt>,
    pub schema_version: u32,
    pub status: DecisionStatus,
    pub normalized_input: SelectionInput,
    pub normalized_task: TaskProfile,
    pub input_digests: InputDigests,
    pub provided_switch_cost_evidence: Vec<CandidateSwitchCostEvidence>,
    /// Legacy wire field name retained for selection-artifact compatibility.
    pub objective_profile: SelectorCalibrationProvenance,
    pub resolved_objective_profile: ResolvedObjectiveProfile,
    pub catalog_revisions: Vec<CatalogRevisionProvenance>,
    pub runtime_operations: Vec<RuntimePoolState>,
    pub triggers: Vec<SelectionTrigger>,
    pub candidate_set: Vec<CandidateEvaluation>,
    pub choice: Option<SelectedChoice>,
    pub runner_up_scores: Vec<RankedScore>,
    pub decision_reason: String,
    pub debug_override: Option<DebugOverrideProvenance>,
    pub environment_fallback: Option<EnvironmentFallbackTransition>,
    #[serde(default)]
    pub quota: Option<QuotaDecisionProvenance>,
    /// Frozen authenticated supervisor-run sources consulted for this decision.
    /// Older selector artifacts omit this additive field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome_history: Option<AuthenticatedOutcomeHistoryProvenance>,
    /// Exact operator-owned source and effective policy frozen before dispatch.
    /// Absent on legacy and built-in-only selector artifacts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator_prior_data: Option<OperatorPriorDataProvenance>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorPriorDataProvenance {
    pub relative_path: String,
    pub raw_sha256: String,
    pub effective_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AuthenticatedOutcomeHistoryProvenance {
    pub snapshot_sha256: String,
    pub source_digests: Vec<String>,
    pub exclusions: Vec<String>,
    pub projected_attempt_count: usize,
}
