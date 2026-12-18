//! Single-O2 dynamic O1 expansion (re-planning) controller.
//!
//! Enforces Pillar 1 of the Run-scoped orchestration architecture:
//! - Exactly one top-level O2 (`AgentRole::Supervisor`) owns expansion
//!   authority per Run. Lower roles (O1, Worker, Researcher, Auditor) can
//!   never spawn peer O2s or sibling O1s on their own.
//! - Hierarchy depth stays strictly fixed at 3 tiers (`O2 (0) -> O1 (1) ->
//!   Terminal (2)`).
//! - Dynamically added O1 departments share the Run's existing
//!   `max_child_assignments` and `run_budget`, bounded by `max_replan_rounds`.
//! - Any claim-scope overlap (`assigned_paths`) between existing assignments
//!   and newly admitted O1 departments is serialized via explicit `depends_on`
//!   edges recorded in an append-only [`PlanRevision`] ledger.

use super::escalation::{EscalationDispositionState, EscalationProposalKind, RunEscalationLedger};
use super::{AgentRole, OrchestratorAssignment};
use crate::sync::{normalize_repo_relative_path, paths_overlap};
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

/// Default maximum number of dynamic O1 re-plan rounds per Run.
pub const DEFAULT_MAX_REPLAN_ROUNDS: u32 = 3;

/// Fixed maximum hierarchy depth (`O2 (0) -> O1 (1) -> Terminal (2)`).
pub const MAX_RUN_SCOPED_HIERARCHY_DEPTH: u8 = 2;

fn default_max_replan_rounds() -> u32 {
    DEFAULT_MAX_REPLAN_ROUNDS
}

/// Configuration for O2-exclusive dynamic O1 expansion within a Run.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DynamicO1ExpansionPolicy {
    #[serde(default = "default_max_replan_rounds")]
    pub max_replan_rounds: u32,
    #[serde(default)]
    pub autonomous_within_budget: bool,
}

impl Default for DynamicO1ExpansionPolicy {
    fn default() -> Self {
        Self {
            max_replan_rounds: DEFAULT_MAX_REPLAN_ROUNDS,
            autonomous_within_budget: false,
        }
    }
}

/// Append-only audit record for one O2-authorized dynamic O1 plan revision.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PlanRevision {
    pub revision: u32,
    pub trigger_proposal_ids: Vec<String>,
    pub added_o1_assignment_ids: Vec<String>,
    /// Explicit `(dependent_assignment_id, prerequisite_assignment_id)` edges
    /// injected to serialize overlapping claim scopes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub added_dependency_edges: Vec<(String, String)>,
    pub rationale: String,
}

/// Outcome of an O2 dynamic O1 expansion admission check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DynamicO1AdmissionOutcome {
    /// Expansion admitted under a new [`PlanRevision`]; caller schedules
    /// `admitted_assignments` (which include any injected `depends_on` edges).
    Admitted {
        revision: PlanRevision,
        admitted_assignments: Vec<OrchestratorAssignment>,
    },
    /// Expansion exceeded autonomous authority (round ceiling, child capacity,
    /// or budget) and transitioned trigger proposals to `AwaitingHuman` or
    /// failed closed.
    RequiresHumanApproval { reason: String },
}

#[derive(Debug, Clone)]
struct TrackedAssignmentScope {
    assigned_paths: Vec<PathBuf>,
}

/// Single-O2 controller governing dynamic O1 department expansion during a Run.
#[derive(Debug, Clone)]
pub struct DynamicO1ExpansionController {
    policy: DynamicO1ExpansionPolicy,
    max_child_assignments: usize,
    max_depth: u8,
    tracked_assignments: BTreeMap<String, TrackedAssignmentScope>,
    revisions: Vec<PlanRevision>,
    completed_assignments: BTreeSet<String>,
}

impl DynamicO1ExpansionController {
    pub fn new(
        policy: DynamicO1ExpansionPolicy,
        max_child_assignments: usize,
        max_depth: u8,
        initial_assignments: &[OrchestratorAssignment],
    ) -> Result<Self> {
        if max_depth > MAX_RUN_SCOPED_HIERARCHY_DEPTH {
            bail!(
                "run-scoped orchestration enforces fixed 3-tier hierarchy (max_depth <= {MAX_RUN_SCOPED_HIERARCHY_DEPTH}, got {max_depth})"
            );
        }
        let mut tracked_assignments = BTreeMap::new();
        for assignment in initial_assignments {
            if tracked_assignments.contains_key(&assignment.id) {
                bail!(
                    "duplicate initial assignment ID '{}' in dynamic O1 controller",
                    assignment.id
                );
            }
            let normalized_paths = normalize_assignment_scope(assignment)?;
            tracked_assignments.insert(
                assignment.id.clone(),
                TrackedAssignmentScope {
                    assigned_paths: normalized_paths,
                },
            );
        }
        Ok(Self {
            policy,
            max_child_assignments,
            max_depth,
            tracked_assignments,
            revisions: Vec::new(),
            completed_assignments: BTreeSet::new(),
        })
    }

    pub fn revisions(&self) -> &[PlanRevision] {
        &self.revisions
    }

    pub fn replan_rounds_used(&self) -> u32 {
        self.revisions.len() as u32
    }

    /// Admits one or more dynamically planned O1 departments under strict
    /// Single-O2 authority, depth, budget, round-ceiling, autonomy/human-gate,
    /// atomic staging, and normalized disjoint-claim serialization guards.
    #[allow(clippy::too_many_arguments)]
    pub fn admit_o1_expansion(
        &mut self,
        caller_role: AgentRole,
        trigger_proposal_ids: Vec<String>,
        new_assignments: Vec<OrchestratorAssignment>,
        rationale: String,
        ledger: &mut RunEscalationLedger,
        remaining_budget_ok: bool,
        human_approval_evidence: Option<&str>,
    ) -> Result<DynamicO1AdmissionOutcome> {
        // 1. Single O2 Authority Guard: only top-level O2 (`Supervisor`) may expand O1s.
        if caller_role != AgentRole::Supervisor {
            bail!(
                "single-O2 invariant violation: role {:?} is not permitted to spawn dynamic O1 departments (only AgentRole::Supervisor may expand the plan)",
                caller_role
            );
        }
        if trigger_proposal_ids.is_empty() {
            bail!("dynamic O1 expansion requires at least one trigger escalation proposal ID");
        }
        if new_assignments.is_empty() {
            bail!("dynamic O1 expansion requires at least one new O1 assignment");
        }
        if rationale.trim().is_empty() {
            bail!("dynamic O1 expansion requires a non-empty rationale");
        }
        let mut unique_triggers = BTreeSet::new();
        let mut requires_human_gate = !self.policy.autonomous_within_budget;
        for proposal_id in &trigger_proposal_ids {
            if !unique_triggers.insert(proposal_id.as_str()) {
                bail!(
                    "duplicate trigger escalation proposal ID '{proposal_id}' in admission request"
                );
            }
            let Some(record) = ledger.get(proposal_id) else {
                bail!("dynamic O1 expansion references unknown proposal '{proposal_id}'");
            };
            match &record.state {
                EscalationDispositionState::Pending => {
                    if record.proposal.kind == EscalationProposalKind::HumanDecisionRequired {
                        requires_human_gate = true;
                    }
                }
                EscalationDispositionState::AwaitingHuman { .. } => {
                    requires_human_gate = true;
                }
                other => bail!(
                    "dynamic O1 expansion cannot use proposal '{proposal_id}' in state {other:?}"
                ),
            }
        }

        // 2. Fixed 3-tier hierarchy guard (`O2 -> O1 -> Terminal`): require
        //    `ChildOrchestrator` at O1 tier and terminal roles only for nested
        //    workers, with normalized non-empty unique IDs and scopes.
        if self.max_depth > MAX_RUN_SCOPED_HIERARCHY_DEPTH {
            bail!(
                "hierarchy depth {} exceeds fixed 3-tier ceiling {MAX_RUN_SCOPED_HIERARCHY_DEPTH}",
                self.max_depth
            );
        }
        let mut seen_new_ids = BTreeSet::new();
        let mut normalized_new_scopes = Vec::with_capacity(new_assignments.len());
        for assignment in &new_assignments {
            if assignment.role != AgentRole::ChildOrchestrator {
                bail!(
                    "single-O2 invariant violation: dynamic expansion assignment '{}' must have role ChildOrchestrator (got {:?})",
                    assignment.id,
                    assignment.role
                );
            }
            if assignment.id.trim().is_empty() {
                bail!("dynamic O1 assignment ID must not be empty");
            }
            if self.tracked_assignments.contains_key(&assignment.id) {
                bail!(
                    "dynamic O1 assignment ID '{}' collides with an existing assignment in this run",
                    assignment.id
                );
            }
            if !seen_new_ids.insert(assignment.id.clone()) {
                bail!(
                    "duplicate dynamic O1 assignment ID '{}' within the same plan revision",
                    assignment.id
                );
            }
            for worker in &assignment.worker_assignments {
                if worker.id.trim().is_empty() {
                    bail!(
                        "dynamic O1 assignment '{}' contains a worker with an empty ID",
                        assignment.id
                    );
                }
                if matches!(
                    worker.role,
                    AgentRole::Supervisor | AgentRole::ChildOrchestrator
                ) {
                    bail!(
                        "fixed 3-tier hierarchy violation: nested worker '{}' under O1 '{}' cannot have role {:?}",
                        worker.id,
                        assignment.id,
                        worker.role
                    );
                }
            }
            normalized_new_scopes.push(normalize_assignment_scope(assignment)?);
        }

        // 3. Autonomy policy, human-decision gate, replan round ceiling, shared
        //    `max_child_assignments`, and budget guards.
        let has_human_approval = human_approval_evidence.is_some_and(|ev| !ev.trim().is_empty());
        if requires_human_gate && !has_human_approval {
            let reason = if !self.policy.autonomous_within_budget {
                "dynamic O1 expansion requires explicit human approval under current policy"
                    .to_string()
            } else {
                "trigger escalation requires explicit human approval evidence before O1 expansion"
                    .to_string()
            };
            for proposal_id in &trigger_proposal_ids {
                if matches!(
                    ledger.get(proposal_id).map(|r| &r.state),
                    Some(EscalationDispositionState::Pending)
                ) {
                    ledger.request_human_decision(proposal_id, reason.clone())?;
                }
            }
            return Ok(DynamicO1AdmissionOutcome::RequiresHumanApproval { reason });
        }

        let next_revision = self
            .revisions
            .len()
            .checked_add(1)
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| anyhow::anyhow!("plan revision counter overflowed"))?;
        if self.replan_rounds_used() >= self.policy.max_replan_rounds {
            let reason = format!(
                "dynamic O1 expansion round {next_revision} exceeds max_replan_rounds ({})",
                self.policy.max_replan_rounds
            );
            for proposal_id in &trigger_proposal_ids {
                if matches!(
                    ledger.get(proposal_id).map(|r| &r.state),
                    Some(EscalationDispositionState::Pending)
                ) {
                    ledger.request_human_decision(proposal_id, reason.clone())?;
                }
            }
            return Ok(DynamicO1AdmissionOutcome::RequiresHumanApproval { reason });
        }
        let projected_total = self
            .tracked_assignments
            .len()
            .checked_add(new_assignments.len())
            .ok_or_else(|| anyhow::anyhow!("assignment count overflowed"))?;
        if projected_total > self.max_child_assignments {
            let reason = format!(
                "dynamic O1 expansion would reach {projected_total} assignments, exceeding shared max_child_assignments ({})",
                self.max_child_assignments
            );
            for proposal_id in &trigger_proposal_ids {
                if matches!(
                    ledger.get(proposal_id).map(|r| &r.state),
                    Some(EscalationDispositionState::Pending)
                ) {
                    ledger.request_human_decision(proposal_id, reason.clone())?;
                }
            }
            return Ok(DynamicO1AdmissionOutcome::RequiresHumanApproval { reason });
        }
        if !remaining_budget_ok {
            let reason = "remaining run_budget is insufficient for autonomous dynamic O1 expansion"
                .to_string();
            for proposal_id in &trigger_proposal_ids {
                if matches!(
                    ledger.get(proposal_id).map(|r| &r.state),
                    Some(EscalationDispositionState::Pending)
                ) {
                    ledger.request_human_decision(proposal_id, reason.clone())?;
                }
            }
            return Ok(DynamicO1AdmissionOutcome::RequiresHumanApproval { reason });
        }

        // 4. Atomic staging: compute normalized overlap dependency edges and
        //    stage ledger approvals on clones so a failed admission never
        //    partially mutates controller or ledger state.
        let mut staged_tracked = self.tracked_assignments.clone();
        let mut added_dependency_edges = Vec::new();
        for (assignment, normalized_paths) in new_assignments
            .iter()
            .zip(normalized_new_scopes.into_iter())
        {
            for (existing_id, existing_scope) in &staged_tracked {
                if scopes_overlap(&normalized_paths, &existing_scope.assigned_paths) {
                    added_dependency_edges.push((assignment.id.clone(), existing_id.clone()));
                }
            }
            staged_tracked.insert(
                assignment.id.clone(),
                TrackedAssignmentScope {
                    assigned_paths: normalized_paths,
                },
            );
        }

        let added_o1_assignment_ids: Vec<String> = new_assignments
            .iter()
            .map(|assignment| assignment.id.clone())
            .collect();
        let mut staged_ledger = ledger.clone();
        for proposal_id in &trigger_proposal_ids {
            staged_ledger.approve_replan(
                proposal_id,
                next_revision,
                added_o1_assignment_ids.clone(),
                human_approval_evidence,
            )?;
        }

        let revision = PlanRevision {
            revision: next_revision,
            trigger_proposal_ids,
            added_o1_assignment_ids,
            added_dependency_edges,
            rationale,
        };
        // Commit all staged state atomically after every fallible check passed.
        self.tracked_assignments = staged_tracked;
        self.revisions.push(revision.clone());
        *ledger = staged_ledger;
        Ok(DynamicO1AdmissionOutcome::Admitted {
            revision,
            admitted_assignments: new_assignments,
        })
    }

    /// Records verified completion of a known tracked assignment and
    /// automatically resolves any `ApprovedReplan` escalation proposals whose
    /// spawned O1 assignments have all succeeded.
    pub fn record_assignment_completion(
        &mut self,
        assignment_id: &str,
        succeeded: bool,
        ledger: &mut RunEscalationLedger,
    ) -> Result<Vec<String>> {
        if !self.tracked_assignments.contains_key(assignment_id) {
            bail!(
                "cannot record completion for unknown assignment '{assignment_id}' not tracked by this run"
            );
        }
        if !succeeded {
            return Ok(Vec::new());
        }
        self.completed_assignments.insert(assignment_id.to_string());
        let mut newly_resolved = Vec::new();
        let candidates: Vec<(String, Vec<String>)> = ledger
            .records()
            .into_iter()
            .filter_map(|record| match record.state {
                EscalationDispositionState::ApprovedReplan {
                    spawned_assignment_ids,
                    ..
                } => Some((record.proposal.proposal_id, spawned_assignment_ids)),
                _ => None,
            })
            .collect();
        for (proposal_id, spawned_ids) in candidates {
            if spawned_ids
                .iter()
                .all(|id| self.completed_assignments.contains(id))
            {
                let summary = format!(
                    "all dynamically spawned O1 assignments ({}) completed and verified",
                    spawned_ids.join(", ")
                );
                ledger.mark_resolved(&proposal_id, summary, spawned_ids)?;
                newly_resolved.push(proposal_id);
            }
        }
        Ok(newly_resolved)
    }
}

fn normalize_assignment_scope(assignment: &OrchestratorAssignment) -> Result<Vec<PathBuf>> {
    let mut normalized = BTreeSet::new();
    for path in &assignment.assigned_paths {
        normalized.insert(normalize_repo_relative_path(path)?);
    }
    for worker in &assignment.worker_assignments {
        for path in &worker.assigned_paths {
            normalized.insert(normalize_repo_relative_path(path)?);
        }
    }
    Ok(normalized.into_iter().collect())
}

fn scopes_overlap(left: &[PathBuf], right: &[PathBuf]) -> bool {
    left.iter()
        .any(|l| right.iter().any(|r| paths_overlap(l, r)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::supervise::escalation::{EscalationProposal, EscalationProposalKind};

    fn make_assignment(id: &str, paths: &[&str]) -> OrchestratorAssignment {
        serde_json::from_value(serde_json::json!({
            "id": id,
            "phase": "execution",
            "task": format!("Execute {id}"),
            "assigned_paths": paths,
        }))
        .expect("valid minimal OrchestratorAssignment")
    }

    fn make_proposal(id: &str) -> EscalationProposal {
        EscalationProposal {
            proposal_id: id.to_string(),
            origin_assignment_id: "o1-core".to_string(),
            origin_role: AgentRole::Worker,
            kind: EscalationProposalKind::NewDomainNeeded,
            summary: "Need dedicated security audit department".to_string(),
            evidence: vec!["src/auth/mod.rs".to_string()],
            suggested_paths: vec![PathBuf::from("src/auth")],
            blocking: true,
        }
    }

    #[test]
    fn single_o2_guard_rejects_lower_roles_and_serializes_overlapping_claims() -> Result<()> {
        let initial = vec![make_assignment("o1-core", &["src/auth/token.rs"])];
        let mut controller = DynamicO1ExpansionController::new(
            DynamicO1ExpansionPolicy {
                max_replan_rounds: 2,
                autonomous_within_budget: true,
            },
            4,
            2,
            &initial,
        )?;
        let mut ledger = RunEscalationLedger::new();
        ledger.submit(make_proposal("esc-auth"))?;

        // Lower role (O1 ChildOrchestrator or Worker) MUST NOT spawn sibling O1s.
        let err = controller
            .admit_o1_expansion(
                AgentRole::ChildOrchestrator,
                vec!["esc-auth".to_string()],
                vec![make_assignment("o1-security", &["src/auth"])],
                "Spawn security department".to_string(),
                &mut ledger,
                true,
                None,
            )
            .expect_err("O1 must not spawn sibling O1");
        assert!(format!("{err:#}").contains("single-O2 invariant violation"));

        // Duplicate trigger IDs must fail atomically without mutating controller or ledger.
        let before_revisions = controller.revisions().to_vec();
        let before_ledger = ledger.clone();
        assert!(controller
            .admit_o1_expansion(
                AgentRole::Supervisor,
                vec!["esc-auth".to_string(), "esc-auth".to_string()],
                vec![make_assignment("o1-security", &["src/auth"])],
                "Duplicate trigger".to_string(),
                &mut ledger,
                true,
                None,
            )
            .is_err());
        assert_eq!(controller.revisions(), before_revisions.as_slice());
        assert_eq!(ledger, before_ledger);

        // Unknown completion ID must be rejected.
        assert!(controller
            .record_assignment_completion("o1-security", true, &mut ledger)
            .is_err());

        // Top-level O2 (`Supervisor`) admits the overlapping O1 and serializes it via dependency edges.
        let outcome = controller.admit_o1_expansion(
            AgentRole::Supervisor,
            vec!["esc-auth".to_string()],
            vec![make_assignment("o1-security", &["src/../src/auth"])],
            "Add security O1 department for auth subsystem".to_string(),
            &mut ledger,
            true,
            None,
        )?;
        match outcome {
            DynamicO1AdmissionOutcome::Admitted {
                revision,
                admitted_assignments,
            } => {
                assert_eq!(revision.revision, 1);
                assert_eq!(
                    revision.added_dependency_edges,
                    vec![("o1-security".to_string(), "o1-core".to_string())]
                );
                assert_eq!(admitted_assignments.len(), 1);
                assert_eq!(admitted_assignments[0].id, "o1-security");
            }
            other => bail!("expected Admitted, got {other:?}"),
        }
        assert!(ledger.has_unresolved());

        // Completing the spawned O1 resolves the escalation automatically.
        let resolved = controller.record_assignment_completion("o1-security", true, &mut ledger)?;
        assert_eq!(resolved, vec!["esc-auth"]);
        assert!(!ledger.has_unresolved());
        Ok(())
    }

    #[test]
    fn replan_round_ceiling_and_budget_pause_in_awaiting_human() -> Result<()> {
        let initial = vec![make_assignment("o1-a", &["src/a.rs"])];
        let mut controller = DynamicO1ExpansionController::new(
            DynamicO1ExpansionPolicy {
                max_replan_rounds: 1,
                autonomous_within_budget: true,
            },
            4,
            2,
            &initial,
        )?;
        let mut ledger = RunEscalationLedger::new();
        ledger.submit(make_proposal("esc-1"))?;
        ledger.submit(make_proposal("esc-2"))?;

        // Round 1 succeeds.
        let first = controller.admit_o1_expansion(
            AgentRole::Supervisor,
            vec!["esc-1".to_string()],
            vec![make_assignment("o1-b", &["src/b.rs"])],
            "Round 1".to_string(),
            &mut ledger,
            true,
            None,
        )?;
        assert!(matches!(first, DynamicO1AdmissionOutcome::Admitted { .. }));

        // Round 2 hits `max_replan_rounds = 1` and transitions esc-2 to AwaitingHuman.
        let second = controller.admit_o1_expansion(
            AgentRole::Supervisor,
            vec!["esc-2".to_string()],
            vec![make_assignment("o1-c", &["src/c.rs"])],
            "Round 2".to_string(),
            &mut ledger,
            true,
            None,
        )?;
        assert!(matches!(
            second,
            DynamicO1AdmissionOutcome::RequiresHumanApproval { .. }
        ));
        assert!(ledger.has_awaiting_human());
        assert!(ledger.has_unresolved());
        Ok(())
    }
}
