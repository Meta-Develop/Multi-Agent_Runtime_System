#![cfg_attr(not(test), allow(dead_code))]

use super::*;
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

const MAX_BASIS_POINTS: u16 = 10_000;

/// Deterministic policy governing decomposition conflict analysis and
/// over-fragmentation overhead checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct DecompositionPolicy {
    /// Fixed per-assignment overhead (worktree setup, validation, and
    /// independent review) in cost microunits.
    pub fixed_overhead_cost_microunits: u64,
    /// Estimated marginal execution cost per effective assigned path unit.
    pub estimated_marginal_path_cost_microunits: u64,
    /// Maximum tolerated ratio `fixed_overhead / (fixed_overhead + work_cost)`
    /// expressed in basis points (`0..=10_000`). Strictly exceeding this
    /// threshold flags a compatible sibling group as over-fragmented.
    pub max_overhead_ratio_basis_points: u16,
}

impl Default for DecompositionPolicy {
    fn default() -> Self {
        Self {
            fixed_overhead_cost_microunits: 150_000,
            estimated_marginal_path_cost_microunits: 100_000,
            max_overhead_ratio_basis_points: 6_000,
        }
    }
}

impl DecompositionPolicy {
    pub(crate) fn validate(&self) -> Result<()> {
        if self.max_overhead_ratio_basis_points > MAX_BASIS_POINTS {
            bail!(
                "decomposition policy max_overhead_ratio_basis_points ({}) exceeds {}",
                self.max_overhead_ratio_basis_points,
                MAX_BASIS_POINTS
            );
        }
        Ok(())
    }
}

/// Recommended resolution for a detected write-scope conflict between two
/// independent execution assignments.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ConflictResolution {
    SerializeExecution,
    CoalesceAssignments,
}

/// Pairwise write-scope conflict across paths, semantic modules, or symbols.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PathConflict {
    pub left_assignment_id: String,
    pub right_assignment_id: String,
    pub overlapping_paths: Vec<PathBuf>,
    pub overlapping_modules: Vec<String>,
    pub overlapping_symbols: Vec<String>,
    pub recommended_action: ConflictResolution,
}

/// Over-fragmentation warning for a compatible sibling group whose fixed
/// overhead ratio strictly exceeds `policy.max_overhead_ratio_basis_points`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct GranularityWarning {
    pub assignment_ids: Vec<String>,
    pub estimated_fixed_overhead_microunits: u64,
    pub estimated_work_cost_microunits: u64,
    pub overhead_ratio_basis_points: u16,
    pub reason: String,
}

/// Advisory decomposition analysis produced from a `SupervisorPlan` and
/// optional validated schedule.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct DecompositionAnalysis {
    pub conflicts: Vec<PathConflict>,
    pub over_fragmented_groups: Vec<GranularityWarning>,
    pub recommended_serial_edges: Vec<(String, String)>,
    pub recommended_coalesce_groups: Vec<Vec<String>>,
}

#[derive(Debug, Clone)]
struct EffectiveWriteScope {
    paths: Vec<PathBuf>,
    modules: BTreeSet<String>,
    symbols: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct CoalesceKey {
    parent_assignment_id: Option<String>,
    role: AgentRole,
    runtime: Option<String>,
    role_category: Option<RoleCategory>,
}

fn is_writable_execution_assignment(assignment: &OrchestratorAssignment) -> bool {
    assignment.phase == AssignmentPhase::Execution && assignment.role != AgentRole::Researcher
}

/// Single unified eligibility & grouping predicate for coalescing sibling
/// execution assignments. Returns `None` when an assignment is ineligible.
fn coalesce_key(
    assignment: &OrchestratorAssignment,
    parent_assignment_id: Option<&str>,
) -> Option<CoalesceKey> {
    if !is_writable_execution_assignment(assignment)
        || assignment.licensed_breakage.is_some()
        || !assignment.worker_assignments.is_empty()
    {
        return None;
    }
    Some(CoalesceKey {
        parent_assignment_id: parent_assignment_id.map(str::to_string),
        role: assignment.role,
        runtime: assignment.runtime.map(|r| format!("{r:?}")),
        role_category: assignment.role_category,
    })
}

fn can_coalesce(
    left: &OrchestratorAssignment,
    right: &OrchestratorAssignment,
    left_parent: Option<&str>,
    right_parent: Option<&str>,
) -> bool {
    matches!(
        (
            coalesce_key(left, left_parent),
            coalesce_key(right, right_parent),
        ),
        (Some(lk), Some(rk)) if lk == rk
    )
}

fn effective_write_scope(assignment: &OrchestratorAssignment) -> Result<EffectiveWriteScope> {
    let mut normalized_paths = BTreeSet::new();
    for path in &assignment.assigned_paths {
        normalized_paths.insert(normalize_repo_relative_path(path)?);
    }
    let mut modules = BTreeSet::new();
    for module in &assignment.semantic_modules {
        let trimmed = module.trim();
        if !trimmed.is_empty() {
            modules.insert(trimmed.to_string());
        }
    }
    let mut symbols = BTreeSet::new();
    for symbol in &assignment.semantic_symbols {
        let trimmed = symbol.trim();
        if !trimmed.is_empty() {
            symbols.insert(trimmed.to_string());
        }
    }
    for worker in &assignment.worker_assignments {
        for path in &worker.assigned_paths {
            normalized_paths.insert(normalize_repo_relative_path(path)?);
        }
        for module in &worker.semantic_modules {
            let trimmed = module.trim();
            if !trimmed.is_empty() {
                modules.insert(trimmed.to_string());
            }
        }
        for symbol in &worker.semantic_symbols {
            let trimmed = symbol.trim();
            if !trimmed.is_empty() {
                symbols.insert(trimmed.to_string());
            }
        }
    }
    Ok(EffectiveWriteScope {
        paths: normalized_paths.into_iter().collect(),
        modules,
        symbols,
    })
}

fn modules_overlap(left: &str, right: &str) -> bool {
    left == right
        || left
            .strip_prefix(right)
            .is_some_and(|rest| rest.starts_with("::"))
        || right
            .strip_prefix(left)
            .is_some_and(|rest| rest.starts_with("::"))
}

fn module_contains_symbol(module: &str, symbol: &str) -> bool {
    symbol == module
        || symbol
            .strip_prefix(module)
            .is_some_and(|rest| rest.starts_with("::"))
}

fn shares_strict_lineage<'a>(
    parent_by_id: &BTreeMap<&'a str, Option<&'a str>>,
    left_id: &'a str,
    right_id: &'a str,
) -> bool {
    fn is_ancestor<'a>(
        parent_by_id: &BTreeMap<&'a str, Option<&'a str>>,
        candidate_ancestor: &str,
        mut cursor: &'a str,
    ) -> bool {
        let mut hops = 0usize;
        let max_hops = parent_by_id.len().saturating_add(1);
        while let Some(Some(parent)) = parent_by_id.get(cursor) {
            if *parent == candidate_ancestor {
                return true;
            }
            hops += 1;
            if hops > max_hops {
                break;
            }
            cursor = parent;
        }
        false
    }
    is_ancestor(parent_by_id, left_id, right_id) || is_ancestor(parent_by_id, right_id, left_id)
}

/// Analyze a `SupervisorPlan` for pairwise write-scope conflicts and
/// over-fragmented sibling execution assignments.
pub(crate) fn analyze_plan_decomposition(
    plan: &SupervisorPlan,
    schedule: Option<&[AssignmentScheduleEntry]>,
    policy: &DecompositionPolicy,
) -> Result<DecompositionAnalysis> {
    policy.validate()?;

    let assignments_by_id: BTreeMap<&str, &OrchestratorAssignment> = plan
        .assignments
        .iter()
        .map(|assignment| (assignment.id.as_str(), assignment))
        .collect();

    let fallback_schedule;
    let effective_schedule: &[AssignmentScheduleEntry] = match schedule {
        Some(entries) if !entries.is_empty() => entries,
        _ => {
            fallback_schedule = plan
                .assignments
                .iter()
                .enumerate()
                .map(|(flattened_index, assignment)| AssignmentScheduleEntry {
                    assignment_id: assignment.id.clone(),
                    parent_assignment_id: None,
                    depth: MIN_SUPERVISOR_DEPTH,
                    flattened_index,
                })
                .collect::<Vec<_>>();
            &fallback_schedule
        }
    };

    let mut ordered_entries: Vec<&AssignmentScheduleEntry> = effective_schedule
        .iter()
        .filter(|entry| assignments_by_id.contains_key(entry.assignment_id.as_str()))
        .collect();
    ordered_entries.sort_by(|left, right| {
        left.flattened_index
            .cmp(&right.flattened_index)
            .then_with(|| left.assignment_id.cmp(&right.assignment_id))
    });

    let parent_by_id: BTreeMap<&str, Option<&str>> = ordered_entries
        .iter()
        .map(|entry| {
            (
                entry.assignment_id.as_str(),
                entry.parent_assignment_id.as_deref(),
            )
        })
        .collect();

    let mut scopes_by_id: BTreeMap<&str, EffectiveWriteScope> = BTreeMap::new();
    for entry in &ordered_entries {
        let assignment = assignments_by_id[entry.assignment_id.as_str()];
        if is_writable_execution_assignment(assignment) {
            scopes_by_id.insert(
                entry.assignment_id.as_str(),
                effective_write_scope(assignment)?,
            );
        }
    }

    let mut conflicts = Vec::new();
    let mut serial_edges_set: BTreeSet<(usize, usize, String, String)> = BTreeSet::new();
    let mut conflict_coalesce_pairs: Vec<(String, String)> = Vec::new();

    for left_pos in 0..ordered_entries.len() {
        let left_entry = ordered_entries[left_pos];
        let left_id = left_entry.assignment_id.as_str();
        let left_assignment = assignments_by_id[left_id];
        let Some(left_scope) = scopes_by_id.get(left_id) else {
            continue;
        };

        for right_entry in ordered_entries.iter().skip(left_pos + 1) {
            let right_id = right_entry.assignment_id.as_str();
            let right_assignment = assignments_by_id[right_id];
            let Some(right_scope) = scopes_by_id.get(right_id) else {
                continue;
            };

            if shares_strict_lineage(&parent_by_id, left_id, right_id) {
                continue;
            }

            let mut overlapping_paths = BTreeSet::new();
            for lp in &left_scope.paths {
                for rp in &right_scope.paths {
                    if paths_overlap(lp, rp) {
                        overlapping_paths.insert(lp.clone());
                        overlapping_paths.insert(rp.clone());
                    }
                }
            }

            let mut overlapping_modules = BTreeSet::new();
            for lm in &left_scope.modules {
                for rm in &right_scope.modules {
                    if modules_overlap(lm, rm) {
                        overlapping_modules.insert(lm.clone());
                        overlapping_modules.insert(rm.clone());
                    }
                }
            }

            let mut overlapping_symbols = BTreeSet::new();
            for ls in &left_scope.symbols {
                if right_scope.symbols.contains(ls) {
                    overlapping_symbols.insert(ls.clone());
                }
            }
            for lm in &left_scope.modules {
                for rs in &right_scope.symbols {
                    if module_contains_symbol(lm, rs) {
                        overlapping_modules.insert(lm.clone());
                        overlapping_symbols.insert(rs.clone());
                    }
                }
            }
            for rm in &right_scope.modules {
                for ls in &left_scope.symbols {
                    if module_contains_symbol(rm, ls) {
                        overlapping_modules.insert(rm.clone());
                        overlapping_symbols.insert(ls.clone());
                    }
                }
            }

            if overlapping_paths.is_empty()
                && overlapping_modules.is_empty()
                && overlapping_symbols.is_empty()
            {
                continue;
            }

            let recommended_action = if can_coalesce(
                left_assignment,
                right_assignment,
                left_entry.parent_assignment_id.as_deref(),
                right_entry.parent_assignment_id.as_deref(),
            ) {
                conflict_coalesce_pairs.push((left_id.to_string(), right_id.to_string()));
                ConflictResolution::CoalesceAssignments
            } else {
                serial_edges_set.insert((
                    left_entry.flattened_index,
                    right_entry.flattened_index,
                    left_id.to_string(),
                    right_id.to_string(),
                ));
                ConflictResolution::SerializeExecution
            };

            conflicts.push(PathConflict {
                left_assignment_id: left_id.to_string(),
                right_assignment_id: right_id.to_string(),
                overlapping_paths: overlapping_paths.into_iter().collect(),
                overlapping_modules: overlapping_modules.into_iter().collect(),
                overlapping_symbols: overlapping_symbols.into_iter().collect(),
                recommended_action,
            });
        }
    }

    // Group compatible sibling assignments using the unified coalescing predicate.
    let mut sibling_groups: BTreeMap<CoalesceKey, Vec<&AssignmentScheduleEntry>> = BTreeMap::new();
    for entry in &ordered_entries {
        let assignment = assignments_by_id[entry.assignment_id.as_str()];
        let Some(key) = coalesce_key(assignment, entry.parent_assignment_id.as_deref()) else {
            continue;
        };
        sibling_groups.entry(key).or_default().push(entry);
    }

    let mut over_fragmented_groups = Vec::new();
    let mut coalesce_group_set: BTreeSet<Vec<String>> = BTreeSet::new();

    for (left_id, right_id) in conflict_coalesce_pairs {
        coalesce_group_set.insert(vec![left_id, right_id]);
    }

    for entries in sibling_groups.values() {
        if entries.len() < 2 {
            continue;
        }
        let n = entries.len() as u128;
        let total_fixed_u128 = n
            .checked_mul(u128::from(policy.fixed_overhead_cost_microunits))
            .ok_or_else(|| anyhow::anyhow!("fixed overhead cost overflow"))?;

        let mut total_path_units_u128: u128 = 0;
        let mut assignment_ids = Vec::with_capacity(entries.len());
        for entry in entries {
            let scope = &scopes_by_id[entry.assignment_id.as_str()];
            let path_units = scope.paths.len().max(1) as u128;
            total_path_units_u128 = total_path_units_u128
                .checked_add(path_units)
                .ok_or_else(|| anyhow::anyhow!("marginal path unit count overflow"))?;
            assignment_ids.push(entry.assignment_id.clone());
        }

        let total_work_u128 = total_path_units_u128
            .checked_mul(u128::from(policy.estimated_marginal_path_cost_microunits))
            .ok_or_else(|| anyhow::anyhow!("marginal work cost overflow"))?;
        let total_cost_u128 = total_fixed_u128
            .checked_add(total_work_u128)
            .ok_or_else(|| anyhow::anyhow!("total decomposition cost overflow"))?;

        let fixed_u64 = u64::try_from(total_fixed_u128)
            .map_err(|_| anyhow::anyhow!("fixed overhead cost exceeds u64::MAX"))?;
        let work_u64 = u64::try_from(total_work_u128)
            .map_err(|_| anyhow::anyhow!("marginal work cost exceeds u64::MAX"))?;

        if total_cost_u128 == 0 {
            continue;
        }

        let lhs = total_fixed_u128
            .checked_mul(u128::from(MAX_BASIS_POINTS))
            .ok_or_else(|| anyhow::anyhow!("overhead ratio numerator overflow"))?;
        let rhs = total_cost_u128
            .checked_mul(u128::from(policy.max_overhead_ratio_basis_points))
            .ok_or_else(|| anyhow::anyhow!("overhead ratio threshold overflow"))?;

        if lhs > rhs {
            let ratio_bp = u16::try_from(lhs.div_ceil(total_cost_u128)).unwrap_or(MAX_BASIS_POINTS);
            coalesce_group_set.insert(assignment_ids.clone());
            over_fragmented_groups.push(GranularityWarning {
                assignment_ids,
                estimated_fixed_overhead_microunits: fixed_u64,
                estimated_work_cost_microunits: work_u64,
                overhead_ratio_basis_points: ratio_bp,
                reason: format!(
                    "compatible sibling group of {} execution assignments has fixed overhead ratio {} bp (> {} bp threshold)",
                    entries.len(),
                    ratio_bp,
                    policy.max_overhead_ratio_basis_points
                ),
            });
        }
    }

    let recommended_serial_edges = serial_edges_set
        .into_iter()
        .map(|(_, _, earlier, later)| (earlier, later))
        .collect();
    let recommended_coalesce_groups = coalesce_group_set.into_iter().collect();

    Ok(DecompositionAnalysis {
        conflicts,
        over_fragmented_groups,
        recommended_serial_edges,
        recommended_coalesce_groups,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn execution_assignment(
        id: &str,
        paths: &[&str],
        modules: &[&str],
        symbols: &[&str],
    ) -> OrchestratorAssignment {
        OrchestratorAssignment {
            id: id.to_string(),
            assignment_shape: None,
            phase: AssignmentPhase::Execution,
            runtime: Some(RuntimeId::Codex),
            role: AgentRole::Worker,
            role_category: Some(RoleCategory::NonDelegatingTerminalWorker),
            selection_source: None,
            assigned_paths: paths.iter().map(PathBuf::from).collect(),
            semantic_symbols: symbols.iter().map(|s| (*s).to_string()).collect(),
            semantic_modules: modules.iter().map(|s| (*s).to_string()).collect(),
            task: None,
            worker_assignments: Vec::new(),
            environment_requirements: Vec::new(),
            licensed_breakage: None,
            decision_refs: Vec::new(),
            notes: None,
        }
    }

    fn plan_with(assignments: Vec<OrchestratorAssignment>) -> SupervisorPlan {
        SupervisorPlan {
            version: 1,
            task: "test decomposition".to_string(),
            task_file: None,
            max_depth: 3,
            max_child_assignments: 8,
            max_child_retries: 1,
            max_gate_corrections: 1,
            child_timeout_seconds: 60,
            semantic_coordination: SemanticCoordinationMode::default(),
            role_models: BTreeMap::new(),
            model_pricing: BTreeMap::new(),
            review_lenses: default_supervisor_review_lenses(),
            review_lens_correlation: ReviewLensCorrelation::default(),
            review_aggregation_policy: ReviewAggregationPolicy::default(),
            assignments,
        }
    }

    #[test]
    fn detects_exact_and_ancestor_path_overlap_without_sibling_prefix_false_positive() {
        let plan = plan_with(vec![
            execution_assignment("a", &["src/foo"], &[], &[]),
            execution_assignment("b", &["src/foo/bar.rs"], &[], &[]),
            execution_assignment("c", &["src/foobar/baz.rs"], &[], &[]),
        ]);
        let policy = DecompositionPolicy {
            max_overhead_ratio_basis_points: 10_000,
            ..Default::default()
        };
        let analysis = analyze_plan_decomposition(&plan, None, &policy).unwrap();
        assert_eq!(analysis.conflicts.len(), 1);
        assert_eq!(analysis.conflicts[0].left_assignment_id, "a");
        assert_eq!(analysis.conflicts[0].right_assignment_id, "b");
        assert_eq!(
            analysis.conflicts[0].recommended_action,
            ConflictResolution::CoalesceAssignments
        );
        assert_eq!(
            analysis.recommended_coalesce_groups,
            vec![vec!["a".to_string(), "b".to_string()]]
        );
    }

    #[test]
    fn detects_hierarchical_module_and_bidirectional_module_symbol_and_identical_symbol_conflicts()
    {
        let mut left = execution_assignment(
            "left",
            &["src/left.rs"],
            &["crate::alpha", "crate::gamma::item"],
            &["crate::shared::run", "crate::beta::exec"],
        );
        left.runtime = Some(RuntimeId::Codex);
        let mut right = execution_assignment(
            "right",
            &["src/right.rs"],
            &["crate::alpha::sub", "crate::beta"],
            &["crate::shared::run", "crate::gamma::item"],
        );
        right.runtime = Some(RuntimeId::ClaudeCode);

        let plan = plan_with(vec![left, right]);
        let analysis = analyze_plan_decomposition(&plan, None, &DecompositionPolicy::default())
            .expect("analysis should succeed");
        assert_eq!(analysis.conflicts.len(), 1);
        let conflict = &analysis.conflicts[0];
        assert_eq!(
            conflict.recommended_action,
            ConflictResolution::SerializeExecution
        );
        assert!(conflict
            .overlapping_modules
            .contains(&"crate::alpha".to_string()));
        assert!(conflict
            .overlapping_modules
            .contains(&"crate::alpha::sub".to_string()));
        assert!(conflict
            .overlapping_modules
            .contains(&"crate::beta".to_string()));
        assert!(conflict
            .overlapping_modules
            .contains(&"crate::gamma::item".to_string()));
        assert!(conflict
            .overlapping_symbols
            .contains(&"crate::shared::run".to_string()));
        assert!(conflict
            .overlapping_symbols
            .contains(&"crate::beta::exec".to_string()));
        assert!(conflict
            .overlapping_symbols
            .contains(&"crate::gamma::item".to_string()));
        assert_eq!(
            analysis.recommended_serial_edges,
            vec![("left".to_string(), "right".to_string())]
        );
    }

    #[test]
    fn nested_worker_scope_triggers_conflict_and_excludes_coalescing() {
        let mut parent = execution_assignment("parent", &["src/top.rs"], &[], &[]);
        parent.worker_assignments.push(WorkerAssignment {
            id: "w1".to_string(),
            role: AgentRole::Worker,
            role_category: Some(RoleCategory::NonDelegatingTerminalWorker),
            selection_source: None,
            assigned_paths: vec![PathBuf::from("src/shared.rs")],
            semantic_symbols: Vec::new(),
            semantic_modules: Vec::new(),
            task: None,
            environment_requirements: Vec::new(),
            report_path: None,
        });
        let sibling = execution_assignment("sibling", &["src/shared.rs"], &[], &[]);
        let plan = plan_with(vec![parent, sibling]);

        let analysis = analyze_plan_decomposition(&plan, None, &DecompositionPolicy::default())
            .expect("analysis should succeed");
        assert_eq!(analysis.conflicts.len(), 1);
        assert_eq!(
            analysis.conflicts[0].recommended_action,
            ConflictResolution::SerializeExecution
        );
        assert!(analysis.recommended_coalesce_groups.is_empty());
        assert_eq!(
            analysis.recommended_serial_edges,
            vec![("parent".to_string(), "sibling".to_string())]
        );
    }

    #[test]
    fn skips_strict_lineage_pairs_and_keeps_non_siblings_out_of_coalesce_groups() {
        let parent = execution_assignment("root", &["src/lib.rs"], &[], &[]);
        let child_a = execution_assignment("child-a", &["src/lib.rs"], &[], &[]);
        let child_b = execution_assignment("child-b", &["src/other.rs"], &[], &[]);
        let plan = plan_with(vec![parent, child_a, child_b]);
        let schedule = vec![
            AssignmentScheduleEntry {
                assignment_id: "root".to_string(),
                parent_assignment_id: None,
                depth: 1,
                flattened_index: 0,
            },
            AssignmentScheduleEntry {
                assignment_id: "child-a".to_string(),
                parent_assignment_id: Some("root".to_string()),
                depth: 2,
                flattened_index: 1,
            },
            AssignmentScheduleEntry {
                assignment_id: "child-b".to_string(),
                parent_assignment_id: Some("other-root".to_string()),
                depth: 2,
                flattened_index: 2,
            },
        ];

        let analysis =
            analyze_plan_decomposition(&plan, Some(&schedule), &DecompositionPolicy::default())
                .expect("analysis should succeed");
        // root <-> child-a share strict lineage, so no redundant/cyclic edge
        assert!(analysis.conflicts.is_empty());
        assert!(analysis.recommended_serial_edges.is_empty());
        // child-a and child-b have different parents, so each is a singleton group
        assert!(analysis.over_fragmented_groups.is_empty());
    }

    #[test]
    fn excludes_planning_phase_and_readonly_researcher_assignments() {
        let mut planning = execution_assignment("plan-1", &["src/lib.rs"], &[], &[]);
        planning.phase = AssignmentPhase::Planning;
        let mut researcher = execution_assignment("res-1", &["src/lib.rs"], &[], &[]);
        researcher.role = AgentRole::Researcher;
        let writer = execution_assignment("write-1", &["src/lib.rs"], &[], &[]);

        let plan = plan_with(vec![planning, researcher, writer]);
        let analysis = analyze_plan_decomposition(&plan, None, &DecompositionPolicy::default())
            .expect("analysis should succeed");
        assert!(analysis.conflicts.is_empty());
        assert!(analysis.over_fragmented_groups.is_empty());
    }

    #[test]
    fn enforces_exact_threshold_equality_singleton_zero_cost_and_overflow_bounds() {
        // 2 siblings, 1 path each: fixed = 2 * 150 = 300, work = 2 * 100 = 200, total = 500 -> 6000 bp
        let two_siblings = plan_with(vec![
            execution_assignment("a", &["src/a.rs"], &[], &[]),
            execution_assignment("b", &["src/b.rs"], &[], &[]),
        ]);

        // Exact equality (6000 bp == 6000 bp) must NOT trigger warning
        let exact_policy = DecompositionPolicy {
            fixed_overhead_cost_microunits: 150,
            estimated_marginal_path_cost_microunits: 100,
            max_overhead_ratio_basis_points: 6_000,
        };
        let exact = analyze_plan_decomposition(&two_siblings, None, &exact_policy).unwrap();
        assert!(exact.over_fragmented_groups.is_empty());

        // Strictly above threshold (6000 bp > 5999 bp) MUST trigger warning
        let strict_policy = DecompositionPolicy {
            max_overhead_ratio_basis_points: 5_999,
            ..exact_policy
        };
        let warned = analyze_plan_decomposition(&two_siblings, None, &strict_policy).unwrap();
        assert_eq!(warned.over_fragmented_groups.len(), 1);
        assert_eq!(
            warned.over_fragmented_groups[0].overhead_ratio_basis_points,
            6_000
        );
        assert_eq!(
            warned.over_fragmented_groups[0].assignment_ids,
            vec!["a".to_string(), "b".to_string()]
        );

        // Fractional ratio strictly above threshold (e.g. 6000.5 bp vs 6000 bp) must
        // round up in reported basis points so warning text never contradicts the threshold.
        let fractional_policy = DecompositionPolicy {
            fixed_overhead_cost_microunits: 12_001,
            estimated_marginal_path_cost_microunits: 7_999,
            max_overhead_ratio_basis_points: 6_000,
        };
        let fractional =
            analyze_plan_decomposition(&two_siblings, None, &fractional_policy).unwrap();
        assert_eq!(fractional.over_fragmented_groups.len(), 1);
        assert_eq!(
            fractional.over_fragmented_groups[0].overhead_ratio_basis_points,
            6_001
        );
        assert!(fractional.over_fragmented_groups[0]
            .reason
            .contains("6001 bp (> 6000 bp threshold)"));

        // Zero costs must not divide by zero or warn
        let zero_policy = DecompositionPolicy {
            fixed_overhead_cost_microunits: 0,
            estimated_marginal_path_cost_microunits: 0,
            max_overhead_ratio_basis_points: 0,
        };
        let zero = analyze_plan_decomposition(&two_siblings, None, &zero_policy).unwrap();
        assert!(zero.over_fragmented_groups.is_empty());

        // Singleton group must never warn
        let single = plan_with(vec![execution_assignment("only", &["src/a.rs"], &[], &[])]);
        let single_res = analyze_plan_decomposition(&single, None, &strict_policy).unwrap();
        assert!(single_res.over_fragmented_groups.is_empty());

        // u64 overflow must fail closed
        let overflow_policy = DecompositionPolicy {
            fixed_overhead_cost_microunits: u64::MAX,
            estimated_marginal_path_cost_microunits: 1,
            max_overhead_ratio_basis_points: 5_000,
        };
        assert!(analyze_plan_decomposition(&two_siblings, None, &overflow_policy).is_err());

        // Invalid basis points (> 10_000) must fail closed
        let invalid_policy = DecompositionPolicy {
            max_overhead_ratio_basis_points: 10_001,
            ..Default::default()
        };
        assert!(analyze_plan_decomposition(&two_siblings, None, &invalid_policy).is_err());
    }
}
