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
/// execution assignments. Returns `None` when an assignment is ineligible
/// (including when it has scheduled descendants).
fn coalesce_key(
    assignment: &OrchestratorAssignment,
    parent_assignment_id: Option<&str>,
    scheduled_parents: &BTreeSet<&str>,
) -> Option<CoalesceKey> {
    if !is_writable_execution_assignment(assignment)
        || assignment.licensed_breakage.is_some()
        || !assignment.worker_assignments.is_empty()
        || scheduled_parents.contains(assignment.id.as_str())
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
    scheduled_parents: &BTreeSet<&str>,
) -> bool {
    matches!(
        (
            coalesce_key(left, left_parent, scheduled_parents),
            coalesce_key(right, right_parent, scheduled_parents),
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

    let scheduled_parents: BTreeSet<&str> = ordered_entries
        .iter()
        .filter_map(|entry| entry.parent_assignment_id.as_deref())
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
                &scheduled_parents,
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
        let Some(key) = coalesce_key(
            assignment,
            entry.parent_assignment_id.as_deref(),
            &scheduled_parents,
        ) else {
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

/// Materialized result of applying deterministic decomposition optimization
/// (coalescing compatible over-fragmented or colliding sibling assignments).
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct OptimizedPlanDecomposition {
    pub plan: SupervisorPlan,
    pub schedule: Vec<AssignmentScheduleEntry>,
    pub analysis: DecompositionAnalysis,
    pub coalesced_groups: Vec<Vec<String>>,
    pub original_assignment_count: usize,
    pub optimized_assignment_count: usize,
}

fn validate_schedule_for_optimization(
    plan: &SupervisorPlan,
    schedule: Option<&[AssignmentScheduleEntry]>,
) -> Result<Vec<AssignmentScheduleEntry>> {
    let plan_ids: BTreeSet<&str> = plan.assignments.iter().map(|a| a.id.as_str()).collect();
    if plan_ids.len() != plan.assignments.len() {
        bail!("supervisor plan contains duplicate assignment IDs");
    }
    let mut entries = match schedule {
        Some(entries) => entries.to_vec(),
        None => plan
            .assignments
            .iter()
            .enumerate()
            .map(|(flattened_index, assignment)| AssignmentScheduleEntry {
                assignment_id: assignment.id.clone(),
                parent_assignment_id: None,
                depth: MIN_SUPERVISOR_DEPTH,
                flattened_index,
            })
            .collect(),
    };
    let mut seen_ids = BTreeSet::new();
    for entry in &entries {
        if !plan_ids.contains(entry.assignment_id.as_str()) {
            bail!(
                "schedule references unknown assignment '{}'",
                entry.assignment_id
            );
        }
        if !seen_ids.insert(entry.assignment_id.as_str()) {
            bail!(
                "schedule contains duplicate entry for assignment '{}'",
                entry.assignment_id
            );
        }
    }
    if seen_ids.len() != plan_ids.len() {
        bail!(
            "schedule covers {} of {} plan assignments",
            seen_ids.len(),
            plan_ids.len()
        );
    }
    entries.sort_by(|left, right| {
        left.flattened_index
            .cmp(&right.flattened_index)
            .then_with(|| left.assignment_id.cmp(&right.assignment_id))
    });
    Ok(entries)
}

fn connected_coalesce_components(groups: &[Vec<String>]) -> Vec<Vec<String>> {
    let mut adjacency: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for group in groups {
        if group.len() < 2 {
            continue;
        }
        for id in group {
            let entry = adjacency.entry(id.clone()).or_default();
            for other in group {
                if other != id {
                    entry.insert(other.clone());
                }
            }
        }
    }
    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut components = Vec::new();
    for node in adjacency.keys() {
        if !visited.insert(node.clone()) {
            continue;
        }
        let mut stack = vec![node.clone()];
        let mut component = BTreeSet::new();
        while let Some(current) = stack.pop() {
            component.insert(current.clone());
            if let Some(neighbors) = adjacency.get(&current) {
                for next in neighbors {
                    if visited.insert(next.clone()) {
                        stack.push(next.clone());
                    }
                }
            }
        }
        if component.len() >= 2 {
            components.push(component.into_iter().collect());
        }
    }
    components
}

/// Apply deterministic sibling coalescing to a `SupervisorPlan` and schedule,
/// preserving lineage integrity and invalidating stale per-assignment shape
/// declarations on merged entries.
pub(crate) fn optimize_plan_decomposition(
    plan: &SupervisorPlan,
    schedule: Option<&[AssignmentScheduleEntry]>,
    policy: &DecompositionPolicy,
) -> Result<OptimizedPlanDecomposition> {
    let original_assignment_count = plan.assignments.len();
    let ordered_schedule = validate_schedule_for_optimization(plan, schedule)?;
    let initial_analysis = analyze_plan_decomposition(plan, Some(&ordered_schedule), policy)?;

    let index_by_id: BTreeMap<&str, usize> = ordered_schedule
        .iter()
        .enumerate()
        .map(|(idx, entry)| (entry.assignment_id.as_str(), idx))
        .collect();
    let parent_by_id: BTreeMap<&str, Option<&str>> = ordered_schedule
        .iter()
        .map(|entry| {
            (
                entry.assignment_id.as_str(),
                entry.parent_assignment_id.as_deref(),
            )
        })
        .collect();
    let scheduled_parents: BTreeSet<&str> = ordered_schedule
        .iter()
        .filter_map(|entry| entry.parent_assignment_id.as_deref())
        .collect();
    let assignments_by_id: BTreeMap<&str, &OrchestratorAssignment> = plan
        .assignments
        .iter()
        .map(|a| (a.id.as_str(), a))
        .collect();

    let raw_components =
        connected_coalesce_components(&initial_analysis.recommended_coalesce_groups);
    let mut coalesced_groups: Vec<Vec<String>> = Vec::new();
    let mut merged_into_keeper: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut removed_ids: BTreeSet<String> = BTreeSet::new();

    for mut component in raw_components {
        component.sort_by_key(|id| index_by_id.get(id.as_str()).copied().unwrap_or(usize::MAX));
        // Fail-closed: verify every pair in the component satisfies can_coalesce.
        let mut all_compatible = component.len() >= 2;
        for i in 0..component.len() {
            for j in (i + 1)..component.len() {
                let left = assignments_by_id[component[i].as_str()];
                let right = assignments_by_id[component[j].as_str()];
                if !can_coalesce(
                    left,
                    right,
                    parent_by_id[component[i].as_str()],
                    parent_by_id[component[j].as_str()],
                    &scheduled_parents,
                ) {
                    all_compatible = false;
                }
            }
        }
        if !all_compatible {
            continue;
        }
        let keeper = component[0].clone();
        for absorbed in component.iter().skip(1) {
            removed_ids.insert(absorbed.clone());
        }
        coalesced_groups.push(component.clone());
        merged_into_keeper.insert(keeper, component);
    }

    let mut optimized_assignments = Vec::new();
    let mut optimized_schedule = Vec::new();

    for entry in &ordered_schedule {
        if removed_ids.contains(entry.assignment_id.as_str()) {
            continue;
        }
        let mut assignment = assignments_by_id[entry.assignment_id.as_str()].clone();
        if let Some(group_ids) = merged_into_keeper.get(&entry.assignment_id) {
            let members: Vec<&OrchestratorAssignment> = group_ids
                .iter()
                .map(|id| assignments_by_id[id.as_str()])
                .collect();

            let mut paths = BTreeSet::new();
            let mut modules = BTreeSet::new();
            let mut symbols = BTreeSet::new();
            let mut env_reqs = Vec::new();
            let mut decision_refs = Vec::new();
            let mut task_sections = Vec::new();
            let mut note_sections = Vec::new();
            let first_selection_source = members[0].selection_source;
            let mut same_selection_source = true;

            for member in &members {
                for p in &member.assigned_paths {
                    paths.insert(normalize_repo_relative_path(p)?);
                }
                for m in &member.semantic_modules {
                    let trimmed = m.trim();
                    if !trimmed.is_empty() {
                        modules.insert(trimmed.to_string());
                    }
                }
                for s in &member.semantic_symbols {
                    let trimmed = s.trim();
                    if !trimmed.is_empty() {
                        symbols.insert(trimmed.to_string());
                    }
                }
                for req in &member.environment_requirements {
                    if !env_reqs.contains(req) {
                        env_reqs.push(req.clone());
                    }
                }
                for dref in &member.decision_refs {
                    if !decision_refs.contains(dref) {
                        decision_refs.push(dref.clone());
                    }
                }
                if let Some(task) = member
                    .task
                    .as_deref()
                    .map(str::trim)
                    .filter(|t| !t.is_empty())
                {
                    task_sections.push(format!("[{}] {}", member.id, task));
                }
                if let Some(note) = member
                    .notes
                    .as_deref()
                    .map(str::trim)
                    .filter(|n| !n.is_empty())
                {
                    note_sections.push(note.to_string());
                }
                if member.selection_source != first_selection_source {
                    same_selection_source = false;
                }
            }

            // Invalidate stale assignment_shape since merged inputs changed.
            assignment.assignment_shape = None;
            assignment.selection_source = if same_selection_source {
                first_selection_source
            } else {
                None
            };
            assignment.assigned_paths = paths.into_iter().collect();
            assignment.semantic_modules = modules.into_iter().collect();
            assignment.semantic_symbols = symbols.into_iter().collect();
            assignment.environment_requirements = env_reqs;
            assignment.decision_refs = decision_refs;
            assignment.task = if task_sections.is_empty() {
                None
            } else {
                Some(task_sections.join("\n\n"))
            };
            assignment.notes = if note_sections.is_empty() {
                None
            } else {
                Some(note_sections.join("\n"))
            };
        }

        let new_index = optimized_assignments.len();
        optimized_assignments.push(assignment);
        optimized_schedule.push(AssignmentScheduleEntry {
            assignment_id: entry.assignment_id.clone(),
            parent_assignment_id: entry.parent_assignment_id.clone(),
            depth: entry.depth,
            flattened_index: new_index,
        });
    }

    let mut optimized_plan = plan.clone();
    optimized_plan.assignments = optimized_assignments;
    let optimized_assignment_count = optimized_plan.assignments.len();
    let post_analysis =
        analyze_plan_decomposition(&optimized_plan, Some(&optimized_schedule), policy)?;

    Ok(OptimizedPlanDecomposition {
        plan: optimized_plan,
        schedule: optimized_schedule,
        analysis: post_analysis,
        coalesced_groups,
        original_assignment_count,
        optimized_assignment_count,
    })
}

/// Adapt `DecompositionPolicy` from historical accept/reject counts using
/// overflow-safe integer arithmetic and monotonic bounds.
pub(crate) fn adapt_policy_for_outcome_history(
    base: &DecompositionPolicy,
    prior_rejections: u32,
    prior_accepts: u32,
) -> Result<DecompositionPolicy> {
    base.validate()?;
    let total = u128::from(prior_rejections) + u128::from(prior_accepts);
    if total == 0 {
        return Ok(base.clone());
    }
    let rejection_bp = (u128::from(prior_rejections) * u128::from(MAX_BASIS_POINTS)) / total;
    let mut adapted = base.clone();
    if rejection_bp >= 3_000 {
        adapted.max_overhead_ratio_basis_points = base
            .max_overhead_ratio_basis_points
            .saturating_add(1_500)
            .min(MAX_BASIS_POINTS);
    } else if rejection_bp <= 1_000 && total >= 4 {
        adapted.max_overhead_ratio_basis_points = if base.max_overhead_ratio_basis_points <= 2_000 {
            base.max_overhead_ratio_basis_points
        } else {
            base.max_overhead_ratio_basis_points
                .saturating_sub(1_000)
                .max(2_000)
        };
    }
    Ok(adapted)
}

fn is_path_token_char(ch: char) -> bool {
    ch.is_alphanumeric() || matches!(ch, '/' | '\\' | '.' | '_' | '-')
}

fn contains_exact_path_token(text: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    let mut search_from = 0;
    while let Some(rel_idx) = text[search_from..].find(needle) {
        let start = search_from + rel_idx;
        let end = start + needle.len();
        let before_ok = text[..start]
            .chars()
            .next_back()
            .is_none_or(|c| !is_path_token_char(c));
        let mut after_chars = text[end..].chars();
        let after_ok = match after_chars.next() {
            None => true,
            Some('.') => after_chars.next().is_none_or(|c| !is_path_token_char(c)),
            Some(c) => !is_path_token_char(c),
        };
        if before_ok && after_ok {
            return true;
        }
        search_from = start + 1;
        while search_from < text.len() && !text.is_char_boundary(search_from) {
            search_from += 1;
        }
    }
    false
}

/// Narrow a repo-wide candidate path list to paths explicitly referenced in
/// `goal_text` (boundary-checked). Falls back to `candidate_paths` unchanged
/// when no explicit candidate paths appear in the goal text.
pub(crate) fn narrow_goal_paths(goal_text: &str, candidate_paths: &[PathBuf]) -> Vec<PathBuf> {
    let mut matched = BTreeSet::new();
    for candidate in candidate_paths {
        let normalized = match normalize_repo_relative_path(candidate) {
            Ok(path) => path,
            Err(_) => continue,
        };
        let as_str = normalized.to_string_lossy().replace('\\', "/");
        let file_name_matched = normalized
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| contains_exact_path_token(goal_text, name));
        if contains_exact_path_token(goal_text, &as_str) || file_name_matched {
            matched.insert(normalized);
        }
    }
    if matched.is_empty() {
        candidate_paths.to_vec()
    } else {
        matched.into_iter().collect()
    }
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

    #[test]
    fn optimizes_over_fragmented_and_connected_component_siblings_and_invalidates_stale_shape() {
        let mut a = execution_assignment("a", &["src/a.rs"], &["crate::a"], &["crate::a::f"]);
        a.task = Some("implement a".to_string());
        a.notes = Some("note-a".to_string());
        a.selection_source = Some(AssignmentSelectionSource::Automatic);
        let mut b = execution_assignment("b", &["src/a.rs", "src/b.rs"], &["crate::b"], &[]);
        b.task = Some("implement b".to_string());
        b.notes = Some("note-b".to_string());
        b.selection_source = Some(AssignmentSelectionSource::Automatic);
        let mut c = execution_assignment("c", &["src/b.rs", "src/c.rs"], &[], &["crate::c::g"]);
        c.task = Some("implement c".to_string());
        c.selection_source = Some(AssignmentSelectionSource::OperatorOverride);

        let plan = plan_with(vec![a, b, c]);
        let policy = DecompositionPolicy {
            fixed_overhead_cost_microunits: 150_000,
            estimated_marginal_path_cost_microunits: 100_000,
            max_overhead_ratio_basis_points: 10_000,
        };
        let optimized = optimize_plan_decomposition(&plan, None, &policy).unwrap();
        assert_eq!(optimized.original_assignment_count, 3);
        assert_eq!(optimized.optimized_assignment_count, 1);
        assert_eq!(
            optimized.coalesced_groups,
            vec![vec!["a".to_string(), "b".to_string(), "c".to_string()]]
        );
        let merged = &optimized.plan.assignments[0];
        assert_eq!(merged.id, "a");
        assert_eq!(merged.assignment_shape, None);
        // Divergent selection_source across members clears to None.
        assert_eq!(merged.selection_source, None);
        assert_eq!(
            merged.assigned_paths,
            vec![
                PathBuf::from("src/a.rs"),
                PathBuf::from("src/b.rs"),
                PathBuf::from("src/c.rs"),
            ]
        );
        assert!(merged.task.as_deref().unwrap().contains("[a] implement a"));
        assert!(merged.task.as_deref().unwrap().contains("[c] implement c"));
        assert_eq!(merged.notes.as_deref(), Some("note-a\nnote-b"));
        assert_eq!(optimized.schedule.len(), 1);
        assert_eq!(optimized.schedule[0].flattened_index, 0);
        assert!(optimized.analysis.conflicts.is_empty());
        assert!(optimized.analysis.over_fragmented_groups.is_empty());
    }

    #[test]
    fn excludes_scheduled_parents_from_coalescing_to_preserve_lineage() {
        let p1 = execution_assignment("p1", &["src/shared.rs"], &[], &[]);
        let p2 = execution_assignment("p2", &["src/shared.rs"], &[], &[]);
        let child = execution_assignment("child", &["src/child.rs"], &[], &[]);
        let plan = plan_with(vec![p1, p2, child]);
        let schedule = vec![
            AssignmentScheduleEntry {
                assignment_id: "p1".to_string(),
                parent_assignment_id: None,
                depth: 1,
                flattened_index: 0,
            },
            AssignmentScheduleEntry {
                assignment_id: "p2".to_string(),
                parent_assignment_id: None,
                depth: 1,
                flattened_index: 1,
            },
            AssignmentScheduleEntry {
                assignment_id: "child".to_string(),
                parent_assignment_id: Some("p1".to_string()),
                depth: 2,
                flattened_index: 2,
            },
        ];

        let optimized =
            optimize_plan_decomposition(&plan, Some(&schedule), &DecompositionPolicy::default())
                .unwrap();
        // p1 has scheduled child, so p1 and p2 must NOT coalesce (serialized instead).
        assert_eq!(optimized.optimized_assignment_count, 3);
        assert!(optimized.coalesced_groups.is_empty());
        assert_eq!(
            optimized.analysis.recommended_serial_edges,
            vec![("p1".to_string(), "p2".to_string())]
        );
        // Explicit empty schedule on a non-empty plan must fail closed (never synthesize flat schedule).
        assert!(
            optimize_plan_decomposition(&plan, Some(&[]), &DecompositionPolicy::default()).is_err()
        );
    }

    #[test]
    fn adapts_policy_monotonically_and_handles_u32_max_counts() {
        let base = DecompositionPolicy {
            max_overhead_ratio_basis_points: 6_000,
            ..Default::default()
        };
        // Zero samples -> no-op
        assert_eq!(adapt_policy_for_outcome_history(&base, 0, 0).unwrap(), base);
        // High rejection (50%) -> relax by +1500 bp
        let relaxed = adapt_policy_for_outcome_history(&base, 5, 5).unwrap();
        assert_eq!(relaxed.max_overhead_ratio_basis_points, 7_500);
        // High acceptance (0% rejection, >=4 samples) -> tighten by -1000 bp
        let tightened = adapt_policy_for_outcome_history(&base, 0, 10).unwrap();
        assert_eq!(tightened.max_overhead_ratio_basis_points, 5_000);
        // Base already <= 2000 bp must NEVER increase on high acceptance
        let low_base = DecompositionPolicy {
            max_overhead_ratio_basis_points: 1_200,
            ..Default::default()
        };
        let monotonic = adapt_policy_for_outcome_history(&low_base, 0, 20).unwrap();
        assert_eq!(monotonic.max_overhead_ratio_basis_points, 1_200);
        // u32::MAX counts must not overflow
        let huge = adapt_policy_for_outcome_history(&base, u32::MAX, u32::MAX).unwrap();
        assert_eq!(huge.max_overhead_ratio_basis_points, 7_500);
    }

    #[test]
    fn narrows_goal_paths_with_exact_token_boundaries_and_safe_fallback() {
        let candidates = vec![
            PathBuf::from("src/foo.rs"),
            PathBuf::from("src/foo.rs.bak"),
            PathBuf::from("other/src/foo.rs"),
            PathBuf::from("src/bar.rs"),
        ];
        let goal = "Update `src/foo.rs` and add tests; do not touch anything else.";
        assert_eq!(
            narrow_goal_paths(goal, &candidates),
            vec![PathBuf::from("src/foo.rs")]
        );
        // Unicode letters adjacent to a filename must not act as token delimiters
        let unicode_candidates = vec![PathBuf::from("foo.rs"), PathBuf::from("bar.rs")];
        assert_eq!(
            narrow_goal_paths("更新foo.rs を確認", &unicode_candidates),
            unicode_candidates
        );
        // When goal mentions no explicit candidate paths, return candidates unchanged
        assert_eq!(
            narrow_goal_paths("Refactor overall architecture cleanly.", &candidates),
            candidates
        );
    }
}
