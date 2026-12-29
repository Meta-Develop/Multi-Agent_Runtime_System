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
use crate::{decision_ref::DecisionInvalidationReport, sync::normalize_repo_relative_path};
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

/// Maximum number of escalation proposals tracked within a single Run.
pub const MAX_RUN_ESCALATION_PROPOSALS: usize = 128;
/// Maximum decision-invalidation escalation proposals emitted per reconciliation.
pub const MAX_DECISION_ESCALATION_PROPOSALS: usize = 16;
/// Maximum suggested repo-relative paths attached to one decision-invalidation proposal.
pub const MAX_DECISION_ESCALATION_PATHS_PER_PROPOSAL: usize = 16;
/// Maximum evidence lines attached to one decision-invalidation proposal.
pub const MAX_DECISION_ESCALATION_EVIDENCE_ITEMS: usize = 32;

/// Schema version for authenticated operator decisions resolving `AwaitingHuman`
/// Run-scoped escalations inside the same Run.
pub const OPERATOR_ESCALATION_DECISION_SCHEMA_VERSION: u32 = 1;

const MAX_OPERATOR_DECIDED_BY_CHARS: usize = 128;
const MAX_OPERATOR_NOTE_CHARS: usize = 512;
const MAX_OPERATOR_GUIDANCE_CHARS: usize = 512;
const MAX_OPERATOR_OVERRIDE_PATHS: usize = 64;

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

    /// Computes a deterministic SHA-256 digest over the canonical sorted-key
    /// JSON representation of this proposal so operator decisions stay
    /// cryptographically bound to the exact proposal payload.
    pub fn canonical_sha256(&self) -> Result<String> {
        self.validate()?;
        let value = serde_json::to_value(self)?;
        let canonical = canonical_json_bytes(&value)?;
        Ok(crate::artifacts::state_auth::sha256_hex(&canonical))
    }
}

fn canonical_json_bytes(value: &serde_json::Value) -> Result<Vec<u8>> {
    fn write_canonical(value: &serde_json::Value, out: &mut Vec<u8>) -> Result<()> {
        match value {
            serde_json::Value::Null
            | serde_json::Value::Bool(_)
            | serde_json::Value::Number(_)
            | serde_json::Value::String(_) => {
                serde_json::to_writer(&mut *out, value)?;
            }
            serde_json::Value::Array(items) => {
                out.push(b'[');
                for (index, item) in items.iter().enumerate() {
                    if index > 0 {
                        out.push(b',');
                    }
                    write_canonical(item, out)?;
                }
                out.push(b']');
            }
            serde_json::Value::Object(map) => {
                out.push(b'{');
                let mut keys: Vec<&String> = map.keys().collect();
                keys.sort();
                for (index, key) in keys.into_iter().enumerate() {
                    if index > 0 {
                        out.push(b',');
                    }
                    serde_json::to_writer(&mut *out, key)?;
                    out.push(b':');
                    write_canonical(&map[key], out)?;
                }
                out.push(b'}');
            }
        }
        Ok(())
    }
    let mut out = Vec::new();
    write_canonical(value, &mut out)?;
    Ok(out)
}

/// Operator action resolving an `AwaitingHuman` escalation inside the same Run.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum OperatorEscalationAction {
    /// Authorize O2 to synthesize and admit a dynamic O1 department in this Run.
    ApproveReplan {
        /// Optional operator-specified repo-relative scope overriding `proposal.suggested_paths`.
        #[serde(default, serialize_with = "serialize_paths")]
        override_paths: Vec<PathBuf>,
        /// Optional bounded operator guidance appended to the synthesized O1 task.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        additional_guidance: Option<String>,
    },
    /// Reject the escalation proposal with recorded operator rationale (terminal).
    Reject { rationale: String },
}

/// Durable, Run-scoped operator decision bound to one exact `AwaitingHuman`
/// escalation proposal via `(run_id, proposal_id, proposal_sha256)`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorEscalationDecision {
    pub schema_version: u32,
    pub run_id: String,
    pub proposal_id: String,
    pub proposal_sha256: String,
    pub decided_by: String,
    pub approval_note: String,
    pub action: OperatorEscalationAction,
}

impl OperatorEscalationDecision {
    /// Returns the effective repo-relative scope paths for an `ApproveReplan`
    /// decision (`override_paths` if non-empty, otherwise `proposal.suggested_paths`).
    pub fn effective_replan_paths(&self, proposal: &EscalationProposal) -> Option<Vec<PathBuf>> {
        match &self.action {
            OperatorEscalationAction::ApproveReplan { override_paths, .. } => {
                if override_paths.is_empty() {
                    Some(proposal.suggested_paths.clone())
                } else {
                    Some(override_paths.clone())
                }
            }
            OperatorEscalationAction::Reject { .. } => None,
        }
    }

    /// Validates this operator decision strictly against the target Run ID and
    /// paused `EscalationRecord`, failing closed on schema mismatch, wrong Run,
    /// wrong proposal digest, non-`AwaitingHuman` state, empty evidence, or
    /// protected/invalid replan scope paths.
    pub fn validate_for(&self, expected_run_id: &str, record: &EscalationRecord) -> Result<()> {
        if self.schema_version != OPERATOR_ESCALATION_DECISION_SCHEMA_VERSION {
            bail!(
                "unsupported operator escalation decision schema_version {} (expected {OPERATOR_ESCALATION_DECISION_SCHEMA_VERSION})",
                self.schema_version
            );
        }
        if self.run_id != expected_run_id {
            bail!(
                "operator escalation decision run_id '{}' does not match target run '{}'",
                self.run_id,
                expected_run_id
            );
        }
        if self.proposal_id != record.proposal.proposal_id {
            bail!(
                "operator escalation decision proposal_id '{}' does not match record '{}'",
                self.proposal_id,
                record.proposal.proposal_id
            );
        }
        if !matches!(
            record.state,
            EscalationDispositionState::AwaitingHuman { .. }
        ) {
            bail!(
                "escalation proposal '{}' is not in AwaitingHuman state (observed {:?})",
                record.proposal.proposal_id,
                record.state
            );
        }
        let expected_sha = record.proposal.canonical_sha256()?;
        if self.proposal_sha256 != expected_sha {
            bail!(
                "operator escalation decision proposal_sha256 '{}' does not match authenticated proposal digest '{}'",
                self.proposal_sha256,
                expected_sha
            );
        }
        let decided_by = self.decided_by.trim();
        if decided_by.is_empty() || decided_by.chars().count() > MAX_OPERATOR_DECIDED_BY_CHARS {
            bail!(
                "operator escalation decision decided_by must be 1..={MAX_OPERATOR_DECIDED_BY_CHARS} non-whitespace characters"
            );
        }
        let note = self.approval_note.trim();
        if note.is_empty() || note.chars().count() > MAX_OPERATOR_NOTE_CHARS {
            bail!(
                "operator escalation decision approval_note must be 1..={MAX_OPERATOR_NOTE_CHARS} non-whitespace characters"
            );
        }
        match &self.action {
            OperatorEscalationAction::ApproveReplan {
                override_paths,
                additional_guidance,
            } => {
                if override_paths.len() > MAX_OPERATOR_OVERRIDE_PATHS {
                    bail!(
                        "operator escalation override_paths exceeds maximum count ({MAX_OPERATOR_OVERRIDE_PATHS})"
                    );
                }
                if let Some(guidance) = additional_guidance {
                    if guidance.trim().is_empty()
                        || guidance.chars().count() > MAX_OPERATOR_GUIDANCE_CHARS
                    {
                        bail!(
                            "operator escalation additional_guidance must be 1..={MAX_OPERATOR_GUIDANCE_CHARS} characters when provided"
                        );
                    }
                }
                let effective = if override_paths.is_empty() {
                    &record.proposal.suggested_paths
                } else {
                    override_paths
                };
                if effective.is_empty() {
                    bail!(
                        "approving replan for escalation '{}' requires at least one repo-relative path (via suggested_paths or override_paths)",
                        record.proposal.proposal_id
                    );
                }
                for path in effective {
                    let normalized = normalize_repo_relative_path(path)?;
                    super::dynamic_replan::ensure_dynamic_o1_path_allowed(&normalized)?;
                }
            }
            OperatorEscalationAction::Reject { rationale } => {
                let rationale = rationale.trim();
                if rationale.is_empty() || rationale.chars().count() > MAX_OPERATOR_NOTE_CHARS {
                    bail!(
                        "operator escalation rejection rationale must be 1..={MAX_OPERATOR_NOTE_CHARS} non-whitespace characters"
                    );
                }
            }
        }
        Ok(())
    }

    /// Returns a sanitized non-empty human approval provenance string bound to
    /// the operator identity, proposal ID, and proposal digest.
    pub fn approval_evidence_token(&self) -> String {
        let actor = super::dynamic_replan::sanitize_untrusted_escalation_text(
            &self.decided_by,
            MAX_OPERATOR_DECIDED_BY_CHARS,
        );
        let prefix: String = self.proposal_sha256.chars().take(16).collect();
        format!(
            "human_approval:by={actor}:proposal={}:sha256={prefix}",
            self.proposal_id
        )
    }

    pub fn action_kind(&self) -> &'static str {
        match self.action {
            OperatorEscalationAction::ApproveReplan { .. } => "approve_replan",
            OperatorEscalationAction::Reject { .. } => "reject",
        }
    }
}

/// Receipt returned after durably recording an operator escalation decision in
/// the Run's authenticated checkpoint journal.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct EscalationDecisionReceipt {
    pub run_id: String,
    pub proposal_id: String,
    pub proposal_sha256: String,
    pub action: String,
    pub decided_by: String,
    pub already_recorded: bool,
    pub remaining_awaiting_human_ids: Vec<String>,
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

/// Returns `true` if any escalation record is currently paused in `AwaitingHuman`.
pub fn has_awaiting_human(records: &[EscalationRecord]) -> bool {
    records
        .iter()
        .any(|record| record.state.is_awaiting_human())
}

/// Returns the sorted IDs of all escalation records currently in `AwaitingHuman`.
pub fn awaiting_human_proposal_ids(records: &[EscalationRecord]) -> Vec<String> {
    records
        .iter()
        .filter(|record| record.state.is_awaiting_human())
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

    /// Hydrates a [`RunEscalationLedger`] from authenticated persisted records,
    /// validating every proposal and rejecting duplicate IDs or over-capacity sets.
    pub fn from_records(records: Vec<EscalationRecord>) -> Result<Self> {
        if records.len() > MAX_RUN_ESCALATION_PROPOSALS {
            bail!(
                "persisted escalation ledger exceeds maximum capacity ({MAX_RUN_ESCALATION_PROPOSALS})"
            );
        }
        let mut map = BTreeMap::new();
        for record in records {
            record.proposal.validate()?;
            let id = record.proposal.proposal_id.clone();
            if map.insert(id.clone(), record).is_some() {
                bail!("duplicate escalation proposal_id '{id}' in persisted escalation ledger");
            }
        }
        Ok(Self { records: map })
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

    /// Converts a [`DecisionInvalidationReport`] into bounded escalation
    /// proposals and idempotently ingests them into this Run-scoped ledger.
    pub fn ingest_decision_invalidation(
        &mut self,
        report: &DecisionInvalidationReport,
        origin_role: AgentRole,
    ) -> Result<Vec<String>> {
        let proposals = decision_invalidation_escalation_proposals(report, origin_role)?;
        let mut ids = Vec::with_capacity(proposals.len());
        for proposal in proposals {
            let id = proposal.proposal_id.clone();
            self.ingest_idempotent(proposal)?;
            ids.push(id);
        }
        Ok(ids)
    }
}

/// Converts a [`DecisionInvalidationReport`] into bounded, deterministic
/// [`EscalationProposal`] inputs targeting the affected repository-relative paths.
pub fn decision_invalidation_escalation_proposals(
    report: &DecisionInvalidationReport,
    origin_role: AgentRole,
) -> Result<Vec<EscalationProposal>> {
    Ok(decision_invalidation_escalation_proposals_with_truncation(report, origin_role)?.0)
}

/// Converts a [`DecisionInvalidationReport`] into bounded, deterministic
/// [`EscalationProposal`] inputs together with a `truncated` flag that is
/// `true` whenever input truncation, the [`MAX_DECISION_ESCALATION_PROPOSALS`]
/// cap, or the per-proposal evidence cap drops items.
pub fn decision_invalidation_escalation_proposals_with_truncation(
    report: &DecisionInvalidationReport,
    origin_role: AgentRole,
) -> Result<(Vec<EscalationProposal>, bool)> {
    if report.targets.is_empty() {
        return Ok((Vec::new(), report.truncated));
    }
    if report.question_key.trim().is_empty() {
        bail!("decision invalidation report question_key must not be empty");
    }
    if report.deciding_assignment.trim().is_empty() {
        bail!("decision invalidation report deciding_assignment must not be empty");
    }

    let mut sites_by_path: BTreeMap<&str, Vec<(usize, &str)>> = BTreeMap::new();
    for site in &report.stale_sites {
        sites_by_path
            .entry(site.path.as_str())
            .or_default()
            .push((site.line, site.cited_resolution.as_str()));
    }

    let mut grouped_paths: BTreeMap<String, Vec<PathBuf>> = BTreeMap::new();
    for target in &report.targets {
        let normalized = normalize_repo_relative_path(Path::new(&target.path))?;
        let group_key = decision_escalation_group_key(&normalized);
        grouped_paths.entry(group_key).or_default().push(normalized);
    }

    let mut proposals = Vec::new();
    let mut truncated = report.truncated;
    for (_group, mut paths) in grouped_paths {
        paths.sort();
        paths.dedup();
        for chunk in paths.chunks(MAX_DECISION_ESCALATION_PATHS_PER_PROPOSAL) {
            if proposals.len() >= MAX_DECISION_ESCALATION_PROPOSALS {
                truncated = true;
                break;
            }
            let path_strings: Vec<String> = chunk
                .iter()
                .map(|path| {
                    path.components()
                        .filter_map(|component| match component {
                            Component::Normal(part) => Some(part.to_string_lossy().into_owned()),
                            _ => None,
                        })
                        .collect::<Vec<_>>()
                        .join("/")
                })
                .collect();

            let mut payload = Vec::new();
            payload.extend_from_slice(b"MACO\0decision-invalidation-escalation\0v1\0");
            payload.extend_from_slice(report.question_key.as_bytes());
            payload.push(0);
            payload.extend_from_slice(
                report
                    .new_resolution
                    .as_deref()
                    .unwrap_or("<superseded>")
                    .as_bytes(),
            );
            payload.push(0);
            payload.extend_from_slice(report.deciding_assignment.as_bytes());
            for path_str in &path_strings {
                payload.push(0);
                payload.extend_from_slice(path_str.as_bytes());
            }
            let digest = crate::artifacts::state_auth::sha256_hex(&payload);
            let short_digest: String = digest.chars().take(16).collect();
            let proposal_id = format!("decision-invalidation-{short_digest}");

            let mut evidence = Vec::new();
            for path_str in &path_strings {
                if let Some(sites) = sites_by_path.get(path_str.as_str()) {
                    for (line, cited) in sites {
                        if evidence.len() >= MAX_DECISION_ESCALATION_EVIDENCE_ITEMS {
                            truncated = true;
                            break;
                        }
                        evidence.push(format!(
                            "{path_str}:{line} cites {}={cited}",
                            report.question_key
                        ));
                    }
                }
            }

            let summary = match (&report.previous_resolution, &report.new_resolution) {
                (Some(prev), Some(next)) => format!(
                    "Decision '{}' reconciled from '{}' to '{}'; {} citing file(s) require update",
                    report.question_key,
                    prev,
                    next,
                    chunk.len()
                ),
                (None, Some(next)) => format!(
                    "Decision '{}' resolved to '{}'; {} citing file(s) carry stale citations",
                    report.question_key,
                    next,
                    chunk.len()
                ),
                (Some(prev), None) => format!(
                    "Decision '{}' superseded from '{}' without replacement; {} citing file(s) require reconciliation",
                    report.question_key,
                    prev,
                    chunk.len()
                ),
                (None, None) => format!(
                    "Decision '{}' superseded; {} citing file(s) require reconciliation",
                    report.question_key,
                    chunk.len()
                ),
            };

            let proposal = EscalationProposal {
                proposal_id,
                origin_assignment_id: report.deciding_assignment.clone(),
                origin_role,
                kind: EscalationProposalKind::ArchitectureConflict,
                summary,
                evidence,
                suggested_paths: chunk.to_vec(),
                blocking: true,
            };
            proposal.validate()?;
            proposals.push(proposal);
        }
    }

    Ok((proposals, truncated))
}

fn decision_escalation_group_key(path: &Path) -> String {
    let parts: Vec<String> = path
        .components()
        .filter_map(|component| match component {
            Component::Normal(part) => Some(part.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();
    match parts.as_slice() {
        [first, second, _, ..] => format!("{first}/{second}"),
        [first, _] => first.clone(),
        _ => ".".to_string(),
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

impl EscalationProposal {
    pub(super) fn requests_contract_revision(
        &self,
        contract: &super::contract_first::ContractFirst,
    ) -> bool {
        self.blocking
            && self.origin_role == AgentRole::Worker
            && contract
                .parallel_impl_wave
                .contains_key(&self.origin_assignment_id)
            && matches!(
                self.kind,
                EscalationProposalKind::ArchitectureConflict
                    | EscalationProposalKind::ScopeExpansion
            )
            && super::dynamic_replan::validate_contract_revision_scope(
                &self.suggested_paths,
                &contract.frozen_contract_paths,
            )
            .is_ok()
    }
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

    #[test]
    fn operator_escalation_decision_validates_run_digest_state_and_protected_paths() -> Result<()> {
        let proposal = sample_proposal("esc-auth", EscalationProposalKind::HumanDecisionRequired);
        let sha = proposal.canonical_sha256()?;
        assert_eq!(sha.len(), 64);
        assert_eq!(sha, proposal.canonical_sha256()?);

        let awaiting_record = EscalationRecord {
            proposal: proposal.clone(),
            state: EscalationDispositionState::AwaitingHuman {
                question: "Approve auth domain?".to_string(),
            },
        };
        let approve = OperatorEscalationDecision {
            schema_version: OPERATOR_ESCALATION_DECISION_SCHEMA_VERSION,
            run_id: "run-1".to_string(),
            proposal_id: "esc-auth".to_string(),
            proposal_sha256: sha.clone(),
            decided_by: "owner".to_string(),
            approval_note: "Approved auth migration".to_string(),
            action: OperatorEscalationAction::ApproveReplan {
                override_paths: vec![PathBuf::from("src/auth.rs")],
                additional_guidance: Some("Keep schema backwards-compatible".to_string()),
            },
        };
        approve.validate_for("run-1", &awaiting_record)?;
        assert!(approve.approval_evidence_token().contains("by=owner"));

        // Wrong run_id -> fail closed.
        assert!(approve.validate_for("run-other", &awaiting_record).is_err());

        // Mismatched proposal_sha256 -> fail closed.
        let mut wrong_sha = approve.clone();
        wrong_sha.proposal_sha256 = "0".repeat(64);
        assert!(wrong_sha.validate_for("run-1", &awaiting_record).is_err());

        // Non-AwaitingHuman state -> fail closed.
        let pending_record = EscalationRecord {
            proposal: proposal.clone(),
            state: EscalationDispositionState::Pending,
        };
        assert!(approve.validate_for("run-1", &pending_record).is_err());

        // Protected override path -> fail closed even under explicit human approval.
        let mut protected_override = approve.clone();
        protected_override.action = OperatorEscalationAction::ApproveReplan {
            override_paths: vec![PathBuf::from(".git/config")],
            additional_guidance: None,
        };
        assert!(protected_override
            .validate_for("run-1", &awaiting_record)
            .is_err());

        // Valid rejection and empty-rationale refusal.
        let reject = OperatorEscalationDecision {
            action: OperatorEscalationAction::Reject {
                rationale: "Out of scope for this milestone".to_string(),
            },
            ..approve.clone()
        };
        reject.validate_for("run-1", &awaiting_record)?;
        let bad_reject = OperatorEscalationDecision {
            action: OperatorEscalationAction::Reject {
                rationale: "   ".to_string(),
            },
            ..approve
        };
        assert!(bad_reject.validate_for("run-1", &awaiting_record).is_err());
        Ok(())
    }

    #[test]
    fn decision_invalidation_converts_to_idempotent_blocking_escalation_proposals() -> Result<()> {
        use crate::decision_ref::{build_decision_invalidation_report, SourceDecisionCitation};

        let citations = vec![
            SourceDecisionCitation {
                path: "src/api/client.rs".to_string(),
                line: 14,
                column: 4,
                question_key: "api.transport".to_string(),
                resolution: "http_v1".to_string(),
            },
            SourceDecisionCitation {
                path: "src/api/server.rs".to_string(),
                line: 29,
                column: 4,
                question_key: "api.transport".to_string(),
                resolution: "http_v1".to_string(),
            },
            SourceDecisionCitation {
                path: "src/worker/runner.rs".to_string(),
                line: 7,
                column: 4,
                question_key: "api.transport".to_string(),
                resolution: "http_v1".to_string(),
            },
        ];
        let report = build_decision_invalidation_report(
            "api.transport",
            Some("http_v1"),
            Some("http_v2"),
            "o1-reconcile",
            &citations,
        );

        let proposals =
            decision_invalidation_escalation_proposals(&report, AgentRole::ChildOrchestrator)?;
        assert_eq!(proposals.len(), 2);
        assert!(proposals.iter().all(|proposal| {
            proposal.kind == EscalationProposalKind::ArchitectureConflict && proposal.blocking
        }));
        assert_eq!(
            proposals[0].suggested_paths,
            vec![
                PathBuf::from("src/api/client.rs"),
                PathBuf::from("src/api/server.rs"),
            ]
        );
        assert_eq!(
            proposals[0].evidence,
            vec![
                "src/api/client.rs:14 cites api.transport=http_v1".to_string(),
                "src/api/server.rs:29 cites api.transport=http_v1".to_string(),
            ]
        );

        let mut ledger = RunEscalationLedger::new();
        let ids_first =
            ledger.ingest_decision_invalidation(&report, AgentRole::ChildOrchestrator)?;
        let ids_second =
            ledger.ingest_decision_invalidation(&report, AgentRole::ChildOrchestrator)?;
        assert_eq!(ids_first, ids_second);
        assert_eq!(ledger.records().len(), 2);
        assert!(ledger.has_unresolved());

        // Truncation above MAX_DECISION_ESCALATION_PROPOSALS (16) is explicitly signaled.
        let many: Vec<SourceDecisionCitation> = (0..32)
            .map(|idx| SourceDecisionCitation {
                path: format!("src/mod_{idx:02}/file.rs"),
                line: 1,
                column: 1,
                question_key: "api.transport".to_string(),
                resolution: "http_v1".to_string(),
            })
            .collect();
        let big_report = build_decision_invalidation_report(
            "api.transport",
            Some("http_v1"),
            Some("http_v2"),
            "o1-reconcile",
            &many,
        );
        let (bounded, truncated) = decision_invalidation_escalation_proposals_with_truncation(
            &big_report,
            AgentRole::ChildOrchestrator,
        )?;
        assert_eq!(bounded.len(), MAX_DECISION_ESCALATION_PROPOSALS);
        assert!(truncated, "truncation above 16 proposals must be signaled");
        assert!(
            !decision_invalidation_escalation_proposals_with_truncation(
                &report,
                AgentRole::ChildOrchestrator
            )?
            .1
        );
        Ok(())
    }

    #[test]
    fn decision_invalidation_escalation_rejects_non_repo_relative_path() {
        let mut report = crate::decision_ref::build_decision_invalidation_report(
            "api.transport",
            Some("http_v1"),
            Some("http_v2"),
            "o1-reconcile",
            &[],
        );
        report
            .targets
            .push(crate::decision_ref::DecisionInvalidationTarget {
                path: "/etc/passwd".to_string(),
                lines: vec![1],
                cited_resolutions: vec!["http_v1".to_string()],
            });
        assert!(
            decision_invalidation_escalation_proposals(&report, AgentRole::ChildOrchestrator)
                .is_err()
        );
    }
}
