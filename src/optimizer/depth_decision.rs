//! Providerless coordination-depth decisions.
//!
//! Depth `d` means `d - 1` delegating coordinator levels above one level of
//! terminal Workers. Depth 1 is a single terminal Worker with no coordinator.
//! With plan-visible authored Workers, decision depth `d` lowers to supervisor
//! plan `max_depth` `d + 1` (a direct Worker plan is depth 1 with `max_depth`
//! 2, one coordinated Execution parent is depth 2 with `max_depth` 3). A child
//! orchestrator that launches its Workers outside the plan has plan
//! `max_depth` `d`. Every coordinator carries one independent read-only
//! auditor.
//!
//! Candidate quality and cost come from an uncalibrated prior
//! ([`DepthCostModel`]) that every record carries, so later calibration can
//! replace it. Selection is the #157 evaluation function: quality is a hard
//! floor, then minimum cost. `split_budget` turns a selected decision into
//! per-level token shares, including auditors at every coordinator level.

use serde::{Deserialize, Serialize};

use super::action::CanonicalEffort;
use super::evaluation_fn::{EvaluatedPolicy, EvaluationFunction, EvaluationOutcome};
use super::ids::PolicyId;

/// Schema tag for serialized depth decision records.
pub const DEPTH_DECISION_SCHEMA: &str = "mars.depth_decision.v1";

/// Emergency backstop that mirrors `MAX_SUPERVISOR_DEPTH` in src/supervise.rs.
pub const ABSOLUTE_DEPTH_CAP: u8 = 32;

/// Deepest generated goal/spec topology with a supported execution route.
pub(crate) const MAX_GOAL_SPEC_COORDINATION_DEPTH: u8 = 3;

/// Operator inputs for one depth decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DepthDecisionInput {
    /// Disjoint executable work units from decomposition.
    pub work_units: u32,
    /// Tokens to execute the whole task at the leaves.
    pub estimated_work_tokens: u64,
    /// Fan-out bound per coordinator, or per Execution coordinator for
    /// fixed-workstream plans.
    pub max_child_assignments: u32,
    /// Operator ceiling the decision never exceeds.
    pub depth_ceiling: u8,
}

/// Uncalibrated prior for depth candidate quality and cost.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DepthCostModel {
    /// Tokens one terminal Worker can execute.
    pub worker_capacity_tokens: u64,
    /// Overhead tokens per terminal Worker.
    pub per_worker_overhead_tokens: u64,
    /// Overhead tokens per coordinator.
    pub per_coordinator_overhead_tokens: u64,
    /// Overhead tokens per read-only auditor.
    pub per_auditor_overhead_tokens: u64,
    /// Quality at depth 1, in basis points.
    pub base_quality_bp: u16,
    /// Quality lost per extra coordination level, in basis points.
    pub per_level_quality_loss_bp: u16,
}

impl DepthCostModel {
    /// The uncalibrated prior carried by every record until calibration lands.
    pub fn uncalibrated_prior() -> Self {
        Self {
            worker_capacity_tokens: 400_000,
            per_worker_overhead_tokens: 60_000,
            per_coordinator_overhead_tokens: 120_000,
            per_auditor_overhead_tokens: 80_000,
            base_quality_bp: 9_500,
            per_level_quality_loss_bp: 200,
        }
    }
}

/// One coordination-depth candidate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepthCandidate {
    /// The candidate depth `d`.
    pub depth: u8,
    /// `depth-{d}` policy identity.
    pub policy_id: PolicyId,
    /// Terminal Workers at this depth.
    pub workers: u64,
    /// Delegating coordinators at this depth.
    pub coordinators: u64,
    /// Read-only auditors, one per coordinator.
    pub auditors: u64,
    /// Tokens each terminal Worker must execute.
    pub per_worker_load_tokens: u64,
    /// Lower confidence bound on quality, in basis points.
    pub quality_lower_confidence_bp: u16,
    /// Total estimated cost in tokens.
    pub cost_tokens: u64,
}

/// The chosen depth, or a refusal when no depth satisfies the quality floor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DepthDecision {
    /// The selected coordination depth.
    Selected {
        /// The selected depth.
        depth: u8,
        /// Terminal Workers at the selected depth.
        workers: u64,
        /// Coordinators at the selected depth.
        coordinators: u64,
        /// Total cost in tokens at the selected depth.
        cost_tokens: u64,
    },
    /// No candidate depth satisfied the quality contract.
    Refused {
        /// Why the decision was refused.
        reason: String,
    },
}

/// A complete, deterministic depth decision record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepthDecisionRecord {
    /// Always [`DEPTH_DECISION_SCHEMA`].
    pub schema: String,
    /// The operator inputs the decision was made from.
    pub input: DepthDecisionInput,
    /// The uncalibrated prior used to build the candidates.
    pub model: DepthCostModel,
    /// Whether this decision uses the goal/spec topology: one Worker per
    /// packed workstream and at most one read-only Planning root.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub fixed_workstreams: bool,
    /// The quality floor applied by the evaluation function.
    pub quality_threshold_bp: u16,
    /// One candidate per depth, in increasing depth order.
    pub candidates: Vec<DepthCandidate>,
    /// The #157 evaluation outcome over the candidates, unchanged.
    pub evaluation: EvaluationOutcome,
    /// The resulting depth decision.
    pub decision: DepthDecision,
    /// One human-readable reason per candidate, in depth order.
    pub reasons: Vec<String>,
}

/// Errors for invalid depth decision inputs.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DepthDecisionError {
    /// No executable work units were given.
    #[error("depth decision needs at least one work unit")]
    ZeroWorkUnits,
    /// The fan-out bound was zero.
    #[error("max_child_assignments must be at least 1")]
    ZeroFanOut,
    /// The depth ceiling was zero.
    #[error("depth ceiling must be at least 1")]
    ZeroCeiling,
    /// The depth ceiling exceeded the absolute cap.
    #[error("depth ceiling {ceiling} exceeds the absolute cap 32")]
    CeilingAboveAbsoluteCap {
        /// The offending ceiling.
        ceiling: u8,
    },
    /// The worker capacity was zero.
    #[error("worker capacity must be at least 1 token")]
    ZeroWorkerCapacity,
    /// The base quality exceeded 10000 bp.
    #[error("base quality {observed_bp} bp exceeds 10000 bp")]
    InvalidBaseQuality {
        /// The offending base quality.
        observed_bp: u16,
    },
    /// The candidate policy identity could not be constructed.
    #[error(transparent)]
    PolicyId(#[from] super::error::OptimizerError),
}

/// Decide the coordination depth for one task.
///
/// Builds one candidate per depth up to the ceiling, presents all of them to
/// the #157 evaluation function, and records the outcome unchanged.
pub fn decide_depth(
    input: &DepthDecisionInput,
    model: &DepthCostModel,
    evaluation: &EvaluationFunction,
) -> Result<DepthDecisionRecord, DepthDecisionError> {
    evaluate_depths(input, model, evaluation, false)
}

/// Evaluate only the topologies that can preserve the already packed Worker
/// scopes. The Worker bound applies to Execution coordinators. A read-only
/// Planning root gates those coordinators without owning any Workers itself.
pub(crate) fn decide_goal_spec_depth(
    input: &DepthDecisionInput,
    model: &DepthCostModel,
    evaluation: &EvaluationFunction,
) -> Result<DepthDecisionRecord, DepthDecisionError> {
    evaluate_depths(input, model, evaluation, true)
}

fn evaluate_depths(
    input: &DepthDecisionInput,
    model: &DepthCostModel,
    evaluation: &EvaluationFunction,
    fixed_workstreams: bool,
) -> Result<DepthDecisionRecord, DepthDecisionError> {
    if input.work_units == 0 {
        return Err(DepthDecisionError::ZeroWorkUnits);
    }
    if input.max_child_assignments == 0 {
        return Err(DepthDecisionError::ZeroFanOut);
    }
    if input.depth_ceiling == 0 {
        return Err(DepthDecisionError::ZeroCeiling);
    }
    if input.depth_ceiling > ABSOLUTE_DEPTH_CAP {
        return Err(DepthDecisionError::CeilingAboveAbsoluteCap {
            ceiling: input.depth_ceiling,
        });
    }
    if model.worker_capacity_tokens == 0 {
        return Err(DepthDecisionError::ZeroWorkerCapacity);
    }
    if model.base_quality_bp > 10_000 {
        return Err(DepthDecisionError::InvalidBaseQuality {
            observed_bp: model.base_quality_bp,
        });
    }

    let fan_out = input.max_child_assignments as u64;
    let needed = 1_u64.max(
        input
            .estimated_work_tokens
            .div_ceil(model.worker_capacity_tokens),
    );

    let mut candidates = Vec::new();
    let mut evaluated = Vec::new();
    let mut topology_refusals = Vec::new();
    for depth in 1..=input.depth_ceiling {
        let work_units = u64::from(input.work_units);
        let workers = if fixed_workstreams {
            match depth {
                1 => 1,
                2 => work_units.min(fan_out),
                _ => work_units,
            }
        } else {
            needed
                .min(work_units)
                .min(fan_out.saturating_pow(u32::from(depth - 1)))
                .max(1)
        };
        let topology_refusal = if fixed_workstreams {
            goal_spec_topology_refusal(depth, work_units, fan_out)
        } else {
            None
        };
        let candidate = build_candidate(depth, input, model, workers, fixed_workstreams)?;
        evaluated.push(EvaluatedPolicy {
            policy_id: candidate.policy_id.clone(),
            certified_quality: true,
            quality_lower_confidence_bp: candidate.quality_lower_confidence_bp,
            cost_to_certification_micros: i64::try_from(candidate.cost_tokens).unwrap_or(i64::MAX),
            resource_constraints_satisfied: topology_refusal.is_none(),
            effort: CanonicalEffort::ProviderNative("coordination-depth".to_string()),
        });
        candidates.push(candidate);
        topology_refusals.push(topology_refusal);
    }

    let outcome = evaluation.evaluate(&evaluated);

    let decision = match &outcome {
        EvaluationOutcome::Selected { policy_id, .. } => {
            match candidates
                .iter()
                .find(|candidate| &candidate.policy_id == policy_id)
            {
                Some(candidate) => DepthDecision::Selected {
                    depth: candidate.depth,
                    workers: candidate.workers,
                    coordinators: candidate.coordinators,
                    cost_tokens: candidate.cost_tokens,
                },
                None => DepthDecision::Refused {
                    reason: format!(
                        "no candidate depth up to the ceiling {} satisfies the quality contract",
                        input.depth_ceiling
                    ),
                },
            }
        }
        EvaluationOutcome::Infeasible { .. } => DepthDecision::Refused {
            reason: format!(
                "no candidate depth up to the ceiling {} satisfies the quality contract",
                input.depth_ceiling
            ),
        },
    };

    let reasons = candidates
        .iter()
        .zip(topology_refusals)
        .map(|(candidate, refusal)| match refusal {
            Some(reason) => format!("depth {}: rejected ({reason})", candidate.depth),
            None => reason_for(candidate, &outcome),
        })
        .collect();

    Ok(DepthDecisionRecord {
        schema: DEPTH_DECISION_SCHEMA.to_string(),
        input: input.clone(),
        model: model.clone(),
        fixed_workstreams,
        quality_threshold_bp: evaluation.quality_threshold_bp(),
        candidates,
        evaluation: outcome,
        decision,
        reasons,
    })
}

fn goal_spec_topology_refusal(depth: u8, workers: u64, fan_out: u64) -> Option<&'static str> {
    match depth {
        1 if workers == 1 => None,
        1 => Some("one Worker cannot own all the packed workstreams"),
        2 if (2..=fan_out).contains(&workers) => None,
        2 => Some("the Execution coordinator needs two or more Workers within its Worker bound"),
        3 if workers <= fan_out => Some("one Execution coordinator can hold all Workers"),
        3 if workers / workers.div_ceil(fan_out) < 2 => {
            Some("a nested Execution coordinator needs at least two Workers")
        }
        3 => None,
        _ => Some("no generated goal/spec topology at this depth"),
    }
}

fn coordinator_counts(depth: u8, workers: u64, fan_out: u64, fixed_workstreams: bool) -> Vec<u64> {
    if fixed_workstreams {
        return match depth {
            2 => vec![1],
            3 => vec![1, workers.div_ceil(fan_out)],
            _ => Vec::new(),
        };
    }
    let mut nodes = workers;
    let mut counts = Vec::new();
    for _ in 1..depth {
        nodes = nodes.div_ceil(fan_out);
        counts.push(nodes);
    }
    counts.reverse();
    counts
}

fn build_candidate(
    depth: u8,
    input: &DepthDecisionInput,
    model: &DepthCostModel,
    workers: u64,
    fixed_workstreams: bool,
) -> Result<DepthCandidate, DepthDecisionError> {
    let per_worker_load_tokens = input.estimated_work_tokens.div_ceil(workers);
    let coordinators = coordinator_counts(
        depth,
        workers,
        u64::from(input.max_child_assignments),
        fixed_workstreams,
    )
    .into_iter()
    .fold(0_u64, u64::saturating_add);
    let auditors = coordinators;

    let level_loss = (depth as u64 - 1).saturating_mul(model.per_level_quality_loss_bp as u64);
    let level_quality = (model.base_quality_bp as u64).saturating_sub(level_loss) as u16;
    let quality_lower_confidence_bp = if per_worker_load_tokens <= model.worker_capacity_tokens {
        level_quality
    } else {
        ((level_quality as u128 * model.worker_capacity_tokens as u128)
            / per_worker_load_tokens as u128) as u16
    };

    let cost_tokens = input
        .estimated_work_tokens
        .saturating_add(workers.saturating_mul(model.per_worker_overhead_tokens))
        .saturating_add(
            coordinators.saturating_mul(
                model
                    .per_coordinator_overhead_tokens
                    .saturating_add(model.per_auditor_overhead_tokens),
            ),
        );

    Ok(DepthCandidate {
        depth,
        policy_id: PolicyId::new(format!("depth-{depth}"))?,
        workers,
        coordinators,
        auditors,
        per_worker_load_tokens,
        quality_lower_confidence_bp,
        cost_tokens,
    })
}

fn reason_for(candidate: &DepthCandidate, outcome: &EvaluationOutcome) -> String {
    let rejected = match outcome {
        EvaluationOutcome::Selected { rejected, .. } => rejected,
        EvaluationOutcome::Infeasible { rejected, .. } => rejected,
    };
    if let Some(rejection) = rejected
        .iter()
        .find(|rejection| rejection.policy_id == candidate.policy_id)
    {
        return format!(
            "depth {}: rejected ({:?})",
            candidate.depth, rejection.reason
        );
    }
    if let EvaluationOutcome::Selected { policy_id, .. } = outcome {
        if policy_id == &candidate.policy_id {
            return format!(
                "depth {}: selected (cost {} tokens)",
                candidate.depth, candidate.cost_tokens
            );
        }
    }
    format!(
        "depth {}: feasible, not selected (cost {} tokens)",
        candidate.depth, candidate.cost_tokens
    )
}

/// Role of one level in a depth budget split.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DepthLevelRole {
    /// A delegating coordinator level.
    Coordinator,
    /// The terminal Worker level.
    Worker,
}

/// Token budget for one level of the selected depth.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DepthLevelBudget {
    /// 1-based level index, counted top-down.
    pub level: u8,
    /// Whether this level coordinates or executes.
    pub role: DepthLevelRole,
    /// Nodes at this level.
    pub nodes: u64,
    /// Auditors at this level, one per coordinator.
    pub auditors: u64,
    /// Tokens per node at this level.
    pub tokens_per_node: u64,
    /// Tokens per auditor at this level.
    pub tokens_per_auditor: u64,
    /// Total tokens for this level.
    pub level_tokens: u64,
}

/// A parent token budget split across the levels of a selected depth.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DepthBudgetSplit {
    /// The selected depth.
    pub depth: u8,
    /// The parent budget that was split.
    pub parent_budget_tokens: u64,
    /// Tokens the selected depth requires.
    pub required_tokens: u64,
    /// One entry per level, counted top-down.
    pub levels: Vec<DepthLevelBudget>,
    /// Rounding remainder after allocating proportional overhead and work.
    pub reserve_tokens: u64,
}

/// Errors for splitting a parent budget across depth levels.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DepthBudgetError {
    /// The persisted record does not match its deterministic inputs.
    #[error("depth decision record is inconsistent with its inputs")]
    InvalidRecord,
    /// The exact allocation cannot be represented in tokens.
    #[error("depth budget token arithmetic overflowed")]
    TokenOverflow,
    /// The depth decision was refused.
    #[error("depth decision was refused; no budget split is possible")]
    DecisionRefused,
    /// The selected depth has no matching candidate.
    #[error("selected depth {depth} has no matching candidate")]
    MissingCandidate {
        /// The selected depth.
        depth: u8,
    },
    /// The parent budget is below the required tokens.
    #[error("parent budget {available} tokens is below the required {required} tokens")]
    InsufficientBudget {
        /// Tokens the selected depth requires.
        required: u64,
        /// Tokens the parent budget provides.
        available: u64,
    },
}

/// Split a parent token budget across the levels of a selected depth.
///
/// Each node and auditor receives its prior requirement and a proportional
/// share of the surplus. The remainder is kept as the reserve. Every
/// coordinator level keeps one auditor per coordinator.
pub fn split_budget(
    record: &DepthDecisionRecord,
    parent_budget_tokens: u64,
) -> Result<DepthBudgetSplit, DepthBudgetError> {
    let depth = match &record.decision {
        DepthDecision::Selected { depth, .. } => *depth,
        DepthDecision::Refused { .. } => return Err(DepthBudgetError::DecisionRefused),
    };
    let candidate = record
        .candidates
        .iter()
        .find(|candidate| candidate.depth == depth)
        .ok_or(DepthBudgetError::MissingCandidate { depth })?;
    let expected = evaluate_depths(
        &record.input,
        &record.model,
        &EvaluationFunction::new(record.quality_threshold_bp),
        record.fixed_workstreams,
    )
    .map_err(|_| DepthBudgetError::InvalidRecord)?;
    if &expected != record {
        return Err(DepthBudgetError::InvalidRecord);
    }
    let fan_out = (record.input.max_child_assignments as u64).max(1);
    let workers = candidate.workers;
    let model = &record.model;
    let worker_tokens = candidate
        .per_worker_load_tokens
        .checked_add(model.per_worker_overhead_tokens)
        .ok_or(DepthBudgetError::TokenOverflow)?;
    let coordinator_tokens = model
        .per_coordinator_overhead_tokens
        .checked_add(model.per_auditor_overhead_tokens)
        .ok_or(DepthBudgetError::TokenOverflow)?;
    let required_tokens = workers
        .checked_mul(worker_tokens)
        .and_then(|leaves| {
            candidate
                .coordinators
                .checked_mul(coordinator_tokens)
                .and_then(|overhead| leaves.checked_add(overhead))
        })
        .ok_or(DepthBudgetError::TokenOverflow)?;
    if parent_budget_tokens < required_tokens {
        return Err(DepthBudgetError::InsufficientBudget {
            required: required_tokens,
            available: parent_budget_tokens,
        });
    }

    let allocate = |minimum| {
        let tokens = (u128::from(minimum) * u128::from(parent_budget_tokens))
            .checked_div(u128::from(required_tokens))
            .ok_or(DepthBudgetError::InvalidRecord)?;
        u64::try_from(tokens).map_err(|_| DepthBudgetError::TokenOverflow)
    };

    let mut levels = Vec::new();
    for (index, nodes) in coordinator_counts(depth, workers, fan_out, record.fixed_workstreams)
        .into_iter()
        .enumerate()
    {
        let tokens_per_node = allocate(model.per_coordinator_overhead_tokens)?;
        let tokens_per_auditor = allocate(model.per_auditor_overhead_tokens)?;
        let level_tokens = tokens_per_node
            .checked_add(tokens_per_auditor)
            .and_then(|tokens_per_pair| nodes.checked_mul(tokens_per_pair))
            .ok_or(DepthBudgetError::TokenOverflow)?;
        levels.push(DepthLevelBudget {
            level: index as u8 + 1,
            role: DepthLevelRole::Coordinator,
            nodes,
            auditors: nodes,
            tokens_per_node,
            tokens_per_auditor,
            level_tokens,
        });
    }
    let worker_per_node = allocate(worker_tokens)?;
    levels.push(DepthLevelBudget {
        level: depth,
        role: DepthLevelRole::Worker,
        nodes: workers,
        auditors: 0,
        tokens_per_node: worker_per_node,
        tokens_per_auditor: 0,
        level_tokens: workers
            .checked_mul(worker_per_node)
            .ok_or(DepthBudgetError::TokenOverflow)?,
    });

    let reserve_tokens = levels
        .iter()
        .try_fold(parent_budget_tokens, |left, level| {
            left.checked_sub(level.level_tokens)
                .ok_or(DepthBudgetError::InvalidRecord)
        })?;
    Ok(DepthBudgetSplit {
        depth,
        parent_budget_tokens,
        required_tokens,
        levels,
        reserve_tokens,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input(
        work_units: u32,
        estimated_work_tokens: u64,
        max_child_assignments: u32,
        depth_ceiling: u8,
    ) -> DepthDecisionInput {
        DepthDecisionInput {
            work_units,
            estimated_work_tokens,
            max_child_assignments,
            depth_ceiling,
        }
    }

    fn goal_spec_record(work_units: u32, fan_out: u32) -> DepthDecisionRecord {
        let model = DepthCostModel::uncalibrated_prior();
        decide_goal_spec_depth(
            &input(
                work_units,
                u64::from(work_units) * model.worker_capacity_tokens,
                fan_out,
                3,
            ),
            &model,
            &EvaluationFunction::shipped_default(),
        )
        .expect("valid goal/spec inputs")
    }

    #[test]
    fn depth_budget_split_rejects_unknown_fields_at_each_level() {
        let split = split_budget(&goal_spec_record(1, 2), 460_000).expect("valid split");
        let encoded = serde_json::to_value(&split).expect("serialize split");
        for pointer in ["", "/levels/0"] {
            let mut malformed = encoded.clone();
            malformed
                .pointer_mut(pointer)
                .and_then(serde_json::Value::as_object_mut)
                .expect("split object")
                .insert("unknown".to_owned(), serde_json::Value::Null);
            assert!(serde_json::from_value::<DepthBudgetSplit>(malformed).is_err());
        }
    }

    #[test]
    fn goal_spec_topology_enforces_worker_and_coordinator_bounds() {
        for (depth, workers, fan_out, refusal) in [
            (1, 1, 2, None),
            (
                1,
                2,
                2,
                Some("one Worker cannot own all the packed workstreams"),
            ),
            (
                2,
                1,
                2,
                Some("the Execution coordinator needs two or more Workers within its Worker bound"),
            ),
            (2, 2, 2, None),
            (
                2,
                3,
                2,
                Some("the Execution coordinator needs two or more Workers within its Worker bound"),
            ),
            (
                3,
                2,
                2,
                Some("one Execution coordinator can hold all Workers"),
            ),
            (
                3,
                3,
                2,
                Some("a nested Execution coordinator needs at least two Workers"),
            ),
            (3, 4, 2, None),
            (
                4,
                4,
                2,
                Some("no generated goal/spec topology at this depth"),
            ),
        ] {
            assert_eq!(
                goal_spec_topology_refusal(depth, workers, fan_out),
                refusal,
                "depth {depth}, Workers {workers}, bound {fan_out}"
            );
        }
    }

    #[test]
    fn goal_spec_depth_one_rejects_multiple_workstreams() {
        let record = goal_spec_record(2, 2);
        assert!(matches!(
            record.decision,
            DepthDecision::Selected {
                depth: 2,
                workers: 2,
                ..
            }
        ));
        assert_eq!(
            record.reasons[0],
            "depth 1: rejected (one Worker cannot own all the packed workstreams)"
        );
    }

    #[test]
    fn goal_spec_depth_two_rejects_workstreams_above_the_bound() {
        let record = goal_spec_record(4, 2);
        assert!(matches!(
            record.decision,
            DepthDecision::Selected {
                depth: 3,
                workers: 4,
                coordinators: 3,
                ..
            }
        ));
        assert_eq!(record.reasons[1], "depth 2: rejected (the Execution coordinator needs two or more Workers within its Worker bound)");
    }

    #[test]
    fn goal_spec_depth_three_rejects_workers_that_fit_one_coordinator() {
        let record = goal_spec_record(2, 2);
        assert!(matches!(
            record.decision,
            DepthDecision::Selected { depth: 2, .. }
        ));
        assert_eq!(
            record.reasons[2],
            "depth 3: rejected (one Execution coordinator can hold all Workers)"
        );
    }

    #[test]
    fn goal_spec_refuses_a_nested_coordinator_with_only_one_worker() {
        let record = goal_spec_record(3, 2);
        assert!(matches!(record.decision, DepthDecision::Refused { .. }));
        assert!(matches!(
            record.evaluation,
            EvaluationOutcome::Infeasible { .. }
        ));
        assert_eq!(
            record.reasons[2],
            "depth 3: rejected (a nested Execution coordinator needs at least two Workers)"
        );
    }

    #[test]
    fn goal_spec_record_marks_fixed_workstreams_including_refusals() {
        for work_units in [1, 2, 3, 4] {
            let record = goal_spec_record(work_units, 2);
            assert!(record.fixed_workstreams);
            assert_eq!(
                serde_json::to_value(record).expect("serialize record")["fixed_workstreams"],
                true
            );
        }
        let record = decide_depth(
            &input(1, 100_000, 2, 3),
            &DepthCostModel::uncalibrated_prior(),
            &EvaluationFunction::shipped_default(),
        )
        .expect("generic decision");
        assert!(!record.fixed_workstreams);
    }

    #[test]
    fn small_task_selects_depth_one() {
        let record = decide_depth(
            &input(3, 100_000, 4, 4),
            &DepthCostModel::uncalibrated_prior(),
            &EvaluationFunction::shipped_default(),
        )
        .expect("decision succeeds");
        assert_eq!(
            record.decision,
            DepthDecision::Selected {
                depth: 1,
                workers: 1,
                coordinators: 0,
                cost_tokens: 160_000,
            }
        );
        assert_eq!(record.candidates.len(), 4);
        let costs: Vec<u64> = record
            .candidates
            .iter()
            .map(|candidate| candidate.cost_tokens)
            .collect();
        assert_eq!(costs, vec![160_000, 360_000, 560_000, 760_000]);
        let qualities: Vec<u16> = record
            .candidates
            .iter()
            .map(|candidate| candidate.quality_lower_confidence_bp)
            .collect();
        assert_eq!(qualities, vec![9_500, 9_300, 9_100, 8_900]);
    }

    #[test]
    fn medium_task_selects_depth_two() {
        let record = decide_depth(
            &input(4, 1_200_000, 4, 4),
            &DepthCostModel::uncalibrated_prior(),
            &EvaluationFunction::shipped_default(),
        )
        .expect("decision succeeds");
        assert_eq!(
            record.decision,
            DepthDecision::Selected {
                depth: 2,
                workers: 3,
                coordinators: 1,
                cost_tokens: 1_580_000,
            }
        );
        assert_eq!(record.candidates[0].workers, 1);
        assert_eq!(record.candidates[0].per_worker_load_tokens, 1_200_000);
        assert_eq!(record.candidates[0].quality_lower_confidence_bp, 3_166);
        assert_eq!(
            record.reasons,
            vec![
                "depth 1: rejected (QualityConfidenceBelowThreshold { observed_bp: 3166, threshold_bp: 8000 })".to_string(),
                "depth 2: selected (cost 1580000 tokens)".to_string(),
                "depth 3: feasible, not selected (cost 1780000 tokens)".to_string(),
                "depth 4: feasible, not selected (cost 1980000 tokens)".to_string(),
            ]
        );
    }

    #[test]
    fn large_task_selects_depth_three() {
        let record = decide_depth(
            &input(12, 4_000_000, 4, 4),
            &DepthCostModel::uncalibrated_prior(),
            &EvaluationFunction::shipped_default(),
        )
        .expect("decision succeeds");
        assert_eq!(
            record.decision,
            DepthDecision::Selected {
                depth: 3,
                workers: 10,
                coordinators: 4,
                cost_tokens: 5_400_000,
            }
        );
        let qualities: Vec<u16> = record
            .candidates
            .iter()
            .map(|candidate| candidate.quality_lower_confidence_bp)
            .collect();
        assert_eq!(qualities, vec![950, 3_720, 9_100, 8_900]);
        let coordinators: Vec<u64> = record
            .candidates
            .iter()
            .map(|candidate| candidate.coordinators)
            .collect();
        assert_eq!(coordinators, vec![0, 1, 4, 5]);
        assert!(record
            .candidates
            .iter()
            .all(|candidate| candidate.auditors == candidate.coordinators));
    }

    #[test]
    fn ceiling_below_required_depth_refuses() {
        let record = decide_depth(
            &input(12, 4_000_000, 4, 2),
            &DepthCostModel::uncalibrated_prior(),
            &EvaluationFunction::shipped_default(),
        )
        .expect("decision succeeds");
        assert_eq!(record.candidates.len(), 2);
        assert!(matches!(
            record.evaluation,
            EvaluationOutcome::Infeasible { .. }
        ));
        assert_eq!(
            record.decision,
            DepthDecision::Refused {
                reason: "no candidate depth up to the ceiling 2 satisfies the quality contract"
                    .to_string(),
            }
        );
        assert!(record
            .reasons
            .iter()
            .all(|reason| reason.starts_with("depth ") && reason.contains(": rejected (")));
    }

    #[test]
    fn too_few_work_units_refuses_every_depth() {
        let record = decide_depth(
            &input(2, 4_000_000, 4, 4),
            &DepthCostModel::uncalibrated_prior(),
            &EvaluationFunction::shipped_default(),
        )
        .expect("decision succeeds");
        for candidate in &record.candidates[1..] {
            assert_eq!(candidate.workers, 2);
            assert_eq!(candidate.per_worker_load_tokens, 2_000_000);
        }
        assert!(matches!(record.decision, DepthDecision::Refused { .. }));
    }

    #[test]
    fn invalid_inputs_are_refused() {
        let prior = DepthCostModel::uncalibrated_prior();
        let evaluation = EvaluationFunction::shipped_default();

        let err = decide_depth(&input(0, 100_000, 4, 4), &prior, &evaluation)
            .expect_err("zero work units");
        assert_eq!(err, DepthDecisionError::ZeroWorkUnits);

        let err =
            decide_depth(&input(3, 100_000, 0, 4), &prior, &evaluation).expect_err("zero fan-out");
        assert_eq!(err, DepthDecisionError::ZeroFanOut);

        let err =
            decide_depth(&input(3, 100_000, 4, 0), &prior, &evaluation).expect_err("zero ceiling");
        assert_eq!(err, DepthDecisionError::ZeroCeiling);

        let err = decide_depth(&input(3, 100_000, 4, 33), &prior, &evaluation)
            .expect_err("ceiling above cap");
        assert_eq!(
            err,
            DepthDecisionError::CeilingAboveAbsoluteCap { ceiling: 33 }
        );
        assert_eq!(
            DepthDecisionError::CeilingAboveAbsoluteCap { ceiling: 33 }.to_string(),
            "depth ceiling 33 exceeds the absolute cap 32"
        );

        let mut zero_capacity = prior.clone();
        zero_capacity.worker_capacity_tokens = 0;
        let err = decide_depth(&input(3, 100_000, 4, 4), &zero_capacity, &evaluation)
            .expect_err("zero worker capacity");
        assert_eq!(err, DepthDecisionError::ZeroWorkerCapacity);

        let mut bad_quality = prior.clone();
        bad_quality.base_quality_bp = 10_001;
        let err = decide_depth(&input(3, 100_000, 4, 4), &bad_quality, &evaluation)
            .expect_err("invalid base quality");
        assert_eq!(
            err,
            DepthDecisionError::InvalidBaseQuality {
                observed_bp: 10_001,
            }
        );
    }

    #[test]
    fn extreme_inputs_saturate_without_panic() {
        let record = decide_depth(
            &input(u32::MAX, u64::MAX, u32::MAX, 32),
            &DepthCostModel::uncalibrated_prior(),
            &EvaluationFunction::shipped_default(),
        )
        .expect("decision succeeds");
        assert_eq!(record.candidates.len(), 32);
        assert_eq!(record.candidates.last().expect("nonempty").depth, 32);
        assert!(matches!(record.decision, DepthDecision::Refused { .. }));
    }

    #[test]
    fn record_round_trips_through_json() {
        let record = decide_depth(
            &input(4, 1_200_000, 4, 4),
            &DepthCostModel::uncalibrated_prior(),
            &EvaluationFunction::shipped_default(),
        )
        .expect("decision succeeds");
        let value = serde_json::to_value(&record).expect("serializes");
        assert_eq!(value["schema"], "mars.depth_decision.v1");
        assert_eq!(value["decision"]["kind"], "selected");
        let round_tripped: DepthDecisionRecord =
            serde_json::from_value(value).expect("deserializes");
        assert_eq!(round_tripped, record);
    }

    #[test]
    fn split_depth_one_gives_the_budget_to_one_worker() {
        let record = decide_depth(
            &input(3, 100_000, 4, 4),
            &DepthCostModel::uncalibrated_prior(),
            &EvaluationFunction::shipped_default(),
        )
        .expect("decision succeeds");
        let split = split_budget(&record, 200_000).expect("split succeeds");
        assert_eq!(split.depth, 1);
        assert_eq!(split.required_tokens, 160_000);
        assert_eq!(split.reserve_tokens, 0);
        assert_eq!(
            split.levels,
            vec![DepthLevelBudget {
                level: 1,
                role: DepthLevelRole::Worker,
                nodes: 1,
                auditors: 0,
                tokens_per_node: 200_000,
                tokens_per_auditor: 0,
                level_tokens: 200_000,
            }]
        );
    }

    #[test]
    fn split_depth_two_spreads_the_surplus_over_coordinators_auditors_and_workers() {
        let record = decide_depth(
            &input(4, 1_200_000, 4, 4),
            &DepthCostModel::uncalibrated_prior(),
            &EvaluationFunction::shipped_default(),
        )
        .expect("decision succeeds");
        let split = split_budget(&record, 2_000_000).expect("split succeeds");
        assert_eq!(split.depth, 2);
        assert_eq!(split.required_tokens, 1_580_000);
        assert_eq!(split.reserve_tokens, 3);
        assert_eq!(
            split.levels,
            vec![
                DepthLevelBudget {
                    level: 1,
                    role: DepthLevelRole::Coordinator,
                    nodes: 1,
                    auditors: 1,
                    tokens_per_node: 151_898,
                    tokens_per_auditor: 101_265,
                    level_tokens: 253_163,
                },
                DepthLevelBudget {
                    level: 2,
                    role: DepthLevelRole::Worker,
                    nodes: 3,
                    auditors: 0,
                    tokens_per_node: 582_278,
                    tokens_per_auditor: 0,
                    level_tokens: 1_746_834,
                },
            ]
        );
    }

    #[test]
    fn split_depth_three_keeps_one_auditor_per_coordinator() {
        let record = decide_depth(
            &input(12, 4_000_000, 4, 4),
            &DepthCostModel::uncalibrated_prior(),
            &EvaluationFunction::shipped_default(),
        )
        .expect("decision succeeds");
        let split = split_budget(&record, 5_400_025).expect("split succeeds");
        assert_eq!(split.depth, 3);
        assert_eq!(split.required_tokens, 5_400_000);
        assert_eq!(split.reserve_tokens, 5);
        assert_eq!(
            split.levels,
            vec![
                DepthLevelBudget {
                    level: 1,
                    role: DepthLevelRole::Coordinator,
                    nodes: 1,
                    auditors: 1,
                    tokens_per_node: 120_000,
                    tokens_per_auditor: 80_000,
                    level_tokens: 200_000,
                },
                DepthLevelBudget {
                    level: 2,
                    role: DepthLevelRole::Coordinator,
                    nodes: 3,
                    auditors: 3,
                    tokens_per_node: 120_000,
                    tokens_per_auditor: 80_000,
                    level_tokens: 600_000,
                },
                DepthLevelBudget {
                    level: 3,
                    role: DepthLevelRole::Worker,
                    nodes: 10,
                    auditors: 0,
                    tokens_per_node: 460_002,
                    tokens_per_auditor: 0,
                    level_tokens: 4_600_020,
                },
            ]
        );
        for level in &split.levels {
            if level.role == DepthLevelRole::Coordinator {
                assert_eq!(level.auditors, level.nodes);
                assert!(level.nodes >= 1);
            }
        }
        let total: u64 = split
            .levels
            .iter()
            .map(|level| level.level_tokens)
            .sum::<u64>()
            + split.reserve_tokens;
        assert_eq!(total, 5_400_025);
    }

    #[test]
    fn split_refuses_an_insufficient_budget() {
        let record = decide_depth(
            &input(12, 4_000_000, 4, 4),
            &DepthCostModel::uncalibrated_prior(),
            &EvaluationFunction::shipped_default(),
        )
        .expect("decision succeeds");
        let err = split_budget(&record, 5_399_999).expect_err("insufficient budget");
        assert_eq!(
            err,
            DepthBudgetError::InsufficientBudget {
                required: 5_400_000,
                available: 5_399_999,
            }
        );
        assert_eq!(
            err.to_string(),
            "parent budget 5399999 tokens is below the required 5400000 tokens"
        );
    }

    #[test]
    fn split_refuses_a_refused_decision() {
        let record = decide_depth(
            &input(12, 4_000_000, 4, 2),
            &DepthCostModel::uncalibrated_prior(),
            &EvaluationFunction::shipped_default(),
        )
        .expect("decision succeeds");
        assert_eq!(
            split_budget(&record, 1_000_000),
            Err(DepthBudgetError::DecisionRefused)
        );
    }

    #[test]
    fn split_reports_a_missing_candidate() {
        let mut record = decide_depth(
            &input(4, 1_200_000, 4, 4),
            &DepthCostModel::uncalibrated_prior(),
            &EvaluationFunction::shipped_default(),
        )
        .expect("decision succeeds");
        record.candidates.clear();
        assert_eq!(
            split_budget(&record, 2_000_000),
            Err(DepthBudgetError::MissingCandidate { depth: 2 })
        );
    }

    #[test]
    fn split_rejects_inconsistent_selected_costs_and_token_overflow() {
        let mut record = goal_spec_record(2, 2);
        record.candidates[1].coordinators = 0;
        assert_eq!(
            split_budget(&record, u64::MAX),
            Err(DepthBudgetError::InvalidRecord)
        );
        let record = decide_goal_spec_depth(
            &input(1, u64::MAX, 1, 1),
            &DepthCostModel {
                worker_capacity_tokens: u64::MAX,
                per_worker_overhead_tokens: 1,
                ..DepthCostModel::uncalibrated_prior()
            },
            &EvaluationFunction::shipped_default(),
        )
        .expect("valid inputs");
        assert_eq!(
            split_budget(&record, u64::MAX),
            Err(DepthBudgetError::TokenOverflow)
        );
    }

    #[test]
    fn budget_split_round_trips_through_json() {
        let record = decide_depth(
            &input(12, 4_000_000, 4, 4),
            &DepthCostModel::uncalibrated_prior(),
            &EvaluationFunction::shipped_default(),
        )
        .expect("decision succeeds");
        let split = split_budget(&record, 5_400_025).expect("split succeeds");
        let value = serde_json::to_value(&split).expect("serializes");
        assert_eq!(value["levels"][0]["role"], "coordinator");
        assert_eq!(value["levels"][2]["role"], "worker");
        let round_tripped: DepthBudgetSplit = serde_json::from_value(value).expect("deserializes");
        assert_eq!(round_tripped, split);
    }
}
