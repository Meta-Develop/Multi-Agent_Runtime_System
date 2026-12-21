//! Run-scoped structured escalation proposals and O2 disposition state machine.
//!
//! Lower-level agents (Terminal Workers, Researchers, Auditors, and O1
//! Orchestrators) emit typed [`EscalationProposal`] records inside their report
//! contracts when they uncover an out-of-scope architectural defect, missing
//! prerequisite, new domain requirement, or human policy decision.
//!
//! Proposals stay strictly Run-scoped (no external Issue tracker dependency).
//! Every proposal must reach a terminal disposition (`Rejected` or `Resolved`)
//! inside the same Run; any Run with a `Pending`, `ApprovedReplan`, or
//! `AwaitingHuman` proposal fails closed and cannot finalize as `success`.

use super::{serialize_paths, AgentRole, OrchestratorReviewReport};
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

/// Maximum number of escalation proposals tracked within a single Run.
pub const MAX_RUN_ESCALATION_PROPOSALS: usize = 128;

fn default_true() -> bool {
    true
}

/// Classification of an upward Run-scoped escalation proposal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EscalationProposalKind {
    /// A distinct domain or subsystem outside the current plan requires a new O1 department.
    NewDomainNeeded,
    /// The assigned scope needs expansion beyond the current claimed paths/symbols.
    ScopeExpansion,
    /// An architectural conflict or invariant mismatch blocks safe local completion.
    ArchitectureConflict,
    /// A policy, product, or irreversible decision requires explicit operator input.
    HumanDecisionRequired,
}

/// Typed, Run-scoped escalation proposal emitted by a lower-tier role.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EscalationProposal {
    pub proposal_id: String,
    pub origin_assignment_id: String,
    pub origin_role: AgentRole,
    pub kind: EscalationProposalKind,
    pub summary: String,
    #[serde(default)]
    pub evidence: Vec<String>,
    #[serde(default, serialize_with = "serialize_paths")]
    pub suggested_paths: Vec<PathBuf>,
    #[serde(default = "default_true")]
    pub blocking: bool,
}

impl EscalationProposal {
    pub fn validate(&self) -> Result<()> {
        if self.proposal_id.trim().is_empty() {
            bail!("escalation proposal_id must not be empty");
        }
        if self.origin_assignment_id.trim().is_empty() {
            bail!(
                "escalation proposal '{}' origin_assignment_id must not be empty",
                self.proposal_id
            );
        }
        if self.summary.trim().is_empty() {
            bail!(
                "escalation proposal '{}' summary must not be empty",
                self.proposal_id
            );
        }
        Ok(())
    }
}

/// Mandatory O2 lifecycle state for a Run-scoped escalation proposal.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum EscalationDispositionState {
    /// Submitted by a lower role; not yet decided by O2.
    Pending,
    /// O2 approved dynamic O1 expansion or follow-up work; awaiting completion.
    ApprovedReplan {
        replan_round: u32,
        spawned_assignment_ids: Vec<String>,
    },
    /// O2 paused the Run for operator input to resolve this proposal inside the same Run.
    AwaitingHuman { question: String },
    /// Terminal: O2 explicitly rejected the proposal with recorded rationale.
    Rejected { rationale: String },
    /// Terminal: the approved replan completed and verified resolution.
    Resolved {
        resolution_summary: String,
        #[serde(default)]
        resolved_by_assignment_ids: Vec<String>,
    },
}

impl EscalationDispositionState {
    pub fn is_terminal(&self) -> bool {
        matches!(self, Self::Rejected { .. } | Self::Resolved { .. })
    }

    pub fn is_awaiting_human(&self) -> bool {
        matches!(self, Self::AwaitingHuman { .. })
    }
}

/// Durable O2 ledger entry pairing a proposal with its current disposition.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EscalationRecord {
    pub proposal: EscalationProposal,
    pub state: EscalationDispositionState,
}

impl EscalationRecord {
    pub fn is_resolved_or_rejected(&self) -> bool {
        self.state.is_terminal()
    }
}

/// Returns `true` if any escalation record remains in a non-terminal state
/// (`Pending`, `ApprovedReplan`, or `AwaitingHuman`).
pub fn has_unresolved_escalations(records: &[EscalationRecord]) -> bool {
    records.iter().any(|record| !record.state.is_terminal())
}

/// Returns the sorted IDs of all non-terminal escalation proposals.
pub fn unresolved_escalation_ids(records: &[EscalationRecord]) -> Vec<String> {
    records
        .iter()
        .filter(|record| !record.state.is_terminal())
        .map(|record| record.proposal.proposal_id.clone())
        .collect()
}

/// O2-owned Run-scoped escalation disposition ledger.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct RunEscalationLedger {
    records: BTreeMap<String, EscalationRecord>,
}

impl RunEscalationLedger {
    pub fn new() -> Self {
        Self::default()
    }

    /// Submits a new escalation proposal in `Pending` state.
    pub fn submit(&mut self, proposal: EscalationProposal) -> Result<()> {
        proposal.validate()?;
        if self.records.len() >= MAX_RUN_ESCALATION_PROPOSALS {
            bail!(
                "run escalation ledger reached maximum capacity ({MAX_RUN_ESCALATION_PROPOSALS})"
            );
        }
        if self.records.contains_key(&proposal.proposal_id) {
            bail!(
                "duplicate escalation proposal_id '{}' within the same run",
                proposal.proposal_id
            );
        }
        let id = proposal.proposal_id.clone();
        self.records.insert(
            id,
            EscalationRecord {
                proposal,
                state: EscalationDispositionState::Pending,
            },
        );
        Ok(())
    }

    /// Idempotently ingests an escalation proposal observed during run
    /// execution or retries: an identical replay of an already-ingested
    /// proposal preserves its existing O2 disposition, while an invalid
    /// proposal or conflicting payload with the same `proposal_id` fails closed.
    pub fn ingest_idempotent(&mut self, proposal: EscalationProposal) -> Result<()> {
        proposal.validate()?;
        if let Some(existing) = self.records.get(&proposal.proposal_id) {
            if existing.proposal == proposal {
                return Ok(());
            }
            bail!(
                "conflicting escalation proposal payload for duplicate proposal_id '{}'",
                proposal.proposal_id
            );
        }
        self.submit(proposal)
    }

    /// Transitions `Pending -> ApprovedReplan` (autonomous) or
    /// `AwaitingHuman -> ApprovedReplan` (only when explicit non-empty
    /// `human_approval_evidence` is supplied).
    pub fn approve_replan(
        &mut self,
        proposal_id: &str,
        replan_round: u32,
        spawned_assignment_ids: Vec<String>,
        human_approval_evidence: Option<&str>,
    ) -> Result<()> {
        if replan_round == 0 {
            bail!("replan_round must be >= 1");
        }
        if spawned_assignment_ids.is_empty()
            || spawned_assignment_ids.iter().any(|id| id.trim().is_empty())
        {
            bail!(
                "approving replan for proposal '{proposal_id}' requires at least one non-empty spawned assignment ID"
            );
        }
        let record = self
            .records
            .get_mut(proposal_id)
            .ok_or_else(|| anyhow::anyhow!("unknown escalation proposal '{proposal_id}'"))?;
        match &record.state {
            EscalationDispositionState::Pending => {
                if record.proposal.kind == EscalationProposalKind::HumanDecisionRequired
                    && human_approval_evidence.is_none_or(|ev| ev.trim().is_empty())
                {
                    bail!(
                        "proposal '{proposal_id}' requires explicit human approval evidence before replan"
                    );
                }
                record.state = EscalationDispositionState::ApprovedReplan {
                    replan_round,
                    spawned_assignment_ids,
                };
                Ok(())
            }
            EscalationDispositionState::AwaitingHuman { .. } => {
                if human_approval_evidence.is_none_or(|ev| ev.trim().is_empty()) {
                    bail!(
                        "proposal '{proposal_id}' is AwaitingHuman and cannot transition to ApprovedReplan without explicit human approval evidence"
                    );
                }
                record.state = EscalationDispositionState::ApprovedReplan {
                    replan_round,
                    spawned_assignment_ids,
                };
                Ok(())
            }
            other => {
                bail!("cannot approve replan for proposal '{proposal_id}' from state {other:?}")
            }
        }
    }

    /// Transitions `Pending -> AwaitingHuman`.
    pub fn request_human_decision(&mut self, proposal_id: &str, question: String) -> Result<()> {
        if question.trim().is_empty() {
            bail!("awaiting-human question for proposal '{proposal_id}' must not be empty");
        }
        let record = self
            .records
            .get_mut(proposal_id)
            .ok_or_else(|| anyhow::anyhow!("unknown escalation proposal '{proposal_id}'"))?;
        match &record.state {
            EscalationDispositionState::Pending => {
                record.state = EscalationDispositionState::AwaitingHuman { question };
                Ok(())
            }
            other => bail!(
                "cannot request human decision for proposal '{proposal_id}' from state {other:?}"
            ),
        }
    }

    /// Transitions `Pending | AwaitingHuman -> Rejected` (terminal).
    pub fn reject(&mut self, proposal_id: &str, rationale: String) -> Result<()> {
        if rationale.trim().is_empty() {
            bail!("rejection rationale for proposal '{proposal_id}' must not be empty");
        }
        let record = self
            .records
            .get_mut(proposal_id)
            .ok_or_else(|| anyhow::anyhow!("unknown escalation proposal '{proposal_id}'"))?;
        match &record.state {
            EscalationDispositionState::Pending
            | EscalationDispositionState::AwaitingHuman { .. } => {
                record.state = EscalationDispositionState::Rejected { rationale };
                Ok(())
            }
            other => bail!("cannot reject proposal '{proposal_id}' from state {other:?}"),
        }
    }

    /// Transitions `ApprovedReplan -> Resolved` (terminal).
    pub fn mark_resolved(
        &mut self,
        proposal_id: &str,
        resolution_summary: String,
        resolved_by_assignment_ids: Vec<String>,
    ) -> Result<()> {
        if resolution_summary.trim().is_empty() {
            bail!("resolution summary for proposal '{proposal_id}' must not be empty");
        }
        let record = self
            .records
            .get_mut(proposal_id)
            .ok_or_else(|| anyhow::anyhow!("unknown escalation proposal '{proposal_id}'"))?;
        match &record.state {
            EscalationDispositionState::ApprovedReplan {
                spawned_assignment_ids,
                ..
            } => {
                let expected: BTreeSet<&str> =
                    spawned_assignment_ids.iter().map(String::as_str).collect();
                let observed: BTreeSet<&str> = resolved_by_assignment_ids
                    .iter()
                    .map(String::as_str)
                    .collect();
                if !expected.is_subset(&observed) {
                    bail!(
                        "cannot mark proposal '{proposal_id}' resolved until all spawned assignments {expected:?} are verified (observed {observed:?})"
                    );
                }
                record.state = EscalationDispositionState::Resolved {
                    resolution_summary,
                    resolved_by_assignment_ids,
                };
                Ok(())
            }
            other => bail!("cannot mark proposal '{proposal_id}' resolved from state {other:?}"),
        }
    }

    pub fn get(&self, proposal_id: &str) -> Option<&EscalationRecord> {
        self.records.get(proposal_id)
    }

    pub fn has_unresolved(&self) -> bool {
        self.records
            .values()
            .any(|record| !record.state.is_terminal())
    }

    pub fn has_awaiting_human(&self) -> bool {
        self.records
            .values()
            .any(|record| record.state.is_awaiting_human())
    }

    pub fn unresolved_proposal_ids(&self) -> Vec<String> {
        self.records
            .values()
            .filter(|record| !record.state.is_terminal())
            .map(|record| record.proposal.proposal_id.clone())
            .collect()
    }

    pub fn records(&self) -> Vec<EscalationRecord> {
        self.records.values().cloned().collect()
    }
}

/// Collects all escalation proposals emitted across O1 orchestrator reports and
/// their nested worker and auditor reports, merging them with any existing
/// O2 ledger dispositions (unhandled proposals default to `Pending` so the Run
/// fails closed).
pub(super) fn collect_escalation_records_from_orchestrator_reports(
    orchestrator_reports: &[OrchestratorReviewReport],
    existing_ledger: Option<&RunEscalationLedger>,
) -> Vec<EscalationRecord> {
    let mut records: BTreeMap<String, EscalationRecord> = existing_ledger
        .map(|ledger| ledger.records.clone())
        .unwrap_or_default();
    for orch in orchestrator_reports {
        let all_proposals = orch
            .escalation_proposals
            .iter()
            .chain(
                orch.worker_reports
                    .iter()
                    .flat_map(|worker| worker.escalation_proposals.iter()),
            )
            .chain(
                orch.audit_reports
                    .iter()
                    .flat_map(|audit| audit.escalation_proposals.iter()),
            );
        for proposal in all_proposals {
            // Invalid proposals (e.g., empty proposal_id or summary from strict
            // model decoding where minLength is dropped) are already rejected
            // fail-closed by `RunEscalationLedger::ingest_idempotent` during
            // outcome collection; skip them here so `escalation_records` never
            // violates the published final-report JSON schema (`minLength: 1`).
            if proposal.validate().is_err() {
                continue;
            }
            records
                .entry(proposal.proposal_id.clone())
                .or_insert_with(|| EscalationRecord {
                    proposal: proposal.clone(),
                    state: EscalationDispositionState::Pending,
                });
        }
    }
    records.into_values().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_proposal(id: &str, kind: EscalationProposalKind) -> EscalationProposal {
        EscalationProposal {
            proposal_id: id.to_string(),
            origin_assignment_id: "o1-backend".to_string(),
            origin_role: AgentRole::Worker,
            kind,
            summary: "Discovered missing schema migration domain".to_string(),
            evidence: vec!["src/db/schema.rs:42".to_string()],
            suggested_paths: vec![PathBuf::from("src/db")],
            blocking: true,
        }
    }

    #[test]
    fn ledger_enforces_valid_transitions_and_completion_invariant() -> Result<()> {
        let mut ledger = RunEscalationLedger::new();
        ledger.submit(sample_proposal(
            "esc-1",
            EscalationProposalKind::NewDomainNeeded,
        ))?;
        assert!(ledger.has_unresolved());
        assert_eq!(ledger.unresolved_proposal_ids(), vec!["esc-1"]);

        // Cannot resolve directly from Pending.
        assert!(ledger
            .mark_resolved("esc-1", "done".to_string(), vec!["o1-db".to_string()])
            .is_err());

        // Pending -> ApprovedReplan -> Resolved.
        ledger.approve_replan("esc-1", 1, vec!["o1-db".to_string()], None)?;
        assert!(ledger.has_unresolved());

        // Cannot mark resolved without verifying spawned assignment IDs.
        assert!(ledger
            .mark_resolved("esc-1", "done".to_string(), vec!["other".to_string()])
            .is_err());

        ledger.mark_resolved(
            "esc-1",
            "Dynamic O1 o1-db completed schema migration".to_string(),
            vec!["o1-db".to_string()],
        )?;
        assert!(!ledger.has_unresolved());
        Ok(())
    }

    #[test]
    fn ledger_supports_awaiting_human_to_rejected_or_approved() -> Result<()> {
        let mut ledger = RunEscalationLedger::new();
        ledger.submit(sample_proposal(
            "esc-human",
            EscalationProposalKind::HumanDecisionRequired,
        ))?;
        ledger.request_human_decision(
            "esc-human",
            "Should we drop legacy v1 protocol support?".to_string(),
        )?;
        assert!(ledger.has_awaiting_human());
        assert!(ledger.has_unresolved());

        ledger.reject(
            "esc-human",
            "Operator opted to retain v1 compatibility for this release".to_string(),
        )?;
        assert!(!ledger.has_awaiting_human());
        assert!(!ledger.has_unresolved());
        Ok(())
    }

    #[test]
    fn ledger_rejects_duplicate_or_empty_proposals() -> Result<()> {
        let mut ledger = RunEscalationLedger::new();
        ledger.submit(sample_proposal(
            "esc-dup",
            EscalationProposalKind::ScopeExpansion,
        ))?;
        assert!(ledger
            .submit(sample_proposal(
                "esc-dup",
                EscalationProposalKind::ScopeExpansion,
            ))
            .is_err());

        let mut empty = sample_proposal("", EscalationProposalKind::ArchitectureConflict);
        assert!(ledger.submit(empty.clone()).is_err());
        empty.proposal_id = "esc-empty-summary".to_string();
        empty.summary = "   ".to_string();
        assert!(ledger.submit(empty).is_err());
        Ok(())
    }

    #[test]
    fn report_collection_skips_schema_invalid_proposals_while_preserving_valid_ones() {
        let valid = sample_proposal("esc-valid", EscalationProposalKind::NewDomainNeeded);
        let mut invalid_id = sample_proposal("", EscalationProposalKind::ScopeExpansion);
        invalid_id.summary = "valid summary".to_string();
        let mut invalid_summary =
            sample_proposal("esc-blank-summary", EscalationProposalKind::ScopeExpansion);
        invalid_summary.summary = "   ".to_string();
        let orch = OrchestratorReviewReport {
            id: "o1-test".to_string(),
            role: AgentRole::ChildOrchestrator,
            assigned_paths: Vec::new(),
            semantic_symbols: Vec::new(),
            semantic_modules: Vec::new(),
            claim_token: None,
            semantic_intent_token: None,
            commands_run: Vec::new(),
            environment_failures: Vec::new(),
            files_changed: Vec::new(),
            validation_results: Vec::new(),
            findings: Vec::new(),
            escalation_proposals: vec![valid.clone(), invalid_id, invalid_summary],
            field_guide_entries: Vec::new(),
            worker_reports: Vec::new(),
            audit_reports: Vec::new(),
            review_lens_aggregate: None,
            decomposition_completions: Vec::new(),
            licensed_breakage_review: None,
            generated_follow_up_tasks: Vec::new(),
            gate_denials: Vec::new(),
            gate_correction_outcomes: Vec::new(),
            accepted: true,
            rejected: false,
            status: super::super::ReviewStatus::Succeeded,
            remaining_risk: String::new(),
            next_safe_action: String::new(),
        };
        let records = collect_escalation_records_from_orchestrator_reports(&[orch], None);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].proposal, valid);
        assert_eq!(records[0].state, EscalationDispositionState::Pending);
    }
}
