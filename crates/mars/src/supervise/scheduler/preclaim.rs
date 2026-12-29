//! Deterministic pre-claim viability gate.
//!
//! `NonpublishableSimulation` records a typed, all-positive synthetic viability
//! assessment without production map/risk/environment inference, then still
//! applies requested-plan policy binding and operator Park. Verified execution
//! requires acquired repository-map, risk, and runtime evidence plus real
//! positive answers for limited scope, a clear verification path, and autonomous
//! completion. A non-claim decision is always a reversible, read-only park;
//! rejection is classification evidence, never mutation authority.

use super::*;
use crate::repo_map::{RepoEntryKind, RepoGitStatus, RepoMap};
use crate::repo_semantic::{
    risk_report_for_paths, SemanticRepoMap, SemanticRiskReport, SemanticSymbolKind,
};
use crate::safe_state::BoundedRegularReader;
use serde::{Deserialize, Serialize};

pub(super) const PRECLAIM_DECISIONS_RELATIVE: &str = "preclaim/decisions.jsonl";
const PRECLAIM_RESERVED_NAMESPACE: &str = "mars-preclaim";
const LEGACY_PRECLAIM_RESERVED_NAMESPACE: &str = "maco-preclaim";
const PRECLAIM_DIRECTIVE_PREFIX: &str = "mars-preclaim-v1:";
const MAX_DETERMINISTIC_SCOPE_PATHS: usize = 16;
const MAX_PLANNING_NODE_PATHS: usize = post_work_verification::MAX_PLANNING_NODE_PATHS;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum PreclaimDisposition {
    Claim,
    Park,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum PreclaimRejectionBucket {
    Unclear,
    NeedsDecision,
    Duplicate,
    Invalid,
    OutOfScope,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum PreclaimTriageOutcome {
    Viable,
    Ambiguous,
    Rejected,
    /// A caller-authenticated requested-plan directive decided the disposition.
    OperatorOverride,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum PreclaimConfidence {
    Low,
    High,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum ViabilityFinding {
    Yes,
    No,
    Unknown,
    /// Verification is a mandatory post-work floor instead of a known check.
    /// Only an authenticated `post_work_verification` contract admits this.
    Deferred,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PreclaimViabilityDimensions {
    pub limited_scope: ViabilityFinding,
    pub clear_verification_path: ViabilityFinding,
    pub autonomously_completable: ViabilityFinding,
}

impl PreclaimViabilityDimensions {
    const fn all_positive(self) -> bool {
        matches!(self.limited_scope, ViabilityFinding::Yes)
            && matches!(self.clear_verification_path, ViabilityFinding::Yes)
            && matches!(self.autonomously_completable, ViabilityFinding::Yes)
    }

    /// A deferred verification path admits only next to positive answers for
    /// the other dimensions; callers must authenticate its contract first.
    const fn admits_with_deferred_verification(self) -> bool {
        matches!(self.clear_verification_path, ViabilityFinding::Deferred)
            && Self {
                clear_verification_path: ViabilityFinding::Yes,
                ..self
            }
            .all_positive()
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum PreclaimAmbiguityBias {
    /// Ambiguity is recoverable, while an erroneous claim creates worker and
    /// worktree state. Prefer the reversible action when evidence is incomplete.
    #[default]
    Park,
    /// Classify an ambiguous assessment as rejected while still parking it.
    Reject,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum PreclaimOverrideDisposition {
    Claim,
    Park,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RecordedPreclaimOverride {
    pub disposition: PreclaimOverrideDisposition,
    pub rationale: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestedPreclaimDirective {
    #[serde(default)]
    ambiguity_bias: Option<PreclaimAmbiguityBias>,
    #[serde(default)]
    operator_override: Option<RecordedPreclaimOverride>,
    #[serde(default)]
    verification_contract: Option<RequestedPreclaimVerificationContract>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum RequestedPreclaimVerificationContract {
    BoundedCodeChange {
        contract: Box<bounded_change::Contract>,
    },
    PostWorkVerification {
        contract: Box<post_work_verification::Contract>,
    },
    DirectExplicitNewFileCreation {
        assigned_path: String,
        execution_assignment: RequestedPreclaimAssignmentBinding,
    },
    DirectExistingGitVisibleRegularFileEdit {
        assigned_path: String,
        execution_assignment: RequestedPreclaimAssignmentBinding,
    },
    ExplicitNewFileCreation {
        assigned_path: String,
        planning_assignment: RequestedPreclaimAssignmentBinding,
        execution_assignment: RequestedPreclaimAssignmentBinding,
    },
    ExistingGitVisibleRegularFileEdit {
        assigned_path: String,
        planning_assignment: RequestedPreclaimAssignmentBinding,
        execution_assignment: RequestedPreclaimAssignmentBinding,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RequestedPreclaimAssignmentBinding {
    id: String,
    phase: AssignmentPhase,
    role: AgentRole,
    role_category: RoleCategory,
    task_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ResolvedPreclaimPolicy {
    ambiguity_bias: PreclaimAmbiguityBias,
    operator_override: Option<RecordedPreclaimOverride>,
}

impl Default for ResolvedPreclaimPolicy {
    fn default() -> Self {
        Self {
            ambiguity_bias: PreclaimAmbiguityBias::Park,
            operator_override: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PreclaimPolicyResolution {
    Resolved(ResolvedPreclaimPolicy),
    FailClosed {
        authority: PreclaimDecisionAuthority,
        reason: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(super) enum PreclaimDecisionAuthority {
    DeterministicPolicy,
    /// Caller-authenticated requested-plan policy with an exact assignment binding.
    Operator,
    /// Assignment task and notes are generic, untrusted scheduler inputs. They
    /// cannot carry acceptance-gate policy or an operator's provenance.
    UntrustedAssignmentInput,
    Model {
        capability: ModelCapabilityClass,
    },
}

impl PreclaimDecisionAuthority {
    fn may_decide_acceptance(self) -> bool {
        match self {
            Self::DeterministicPolicy | Self::Operator => true,
            Self::UntrustedAssignmentInput => false,
            Self::Model { capability } => {
                capability >= OrchestrationPhase::GateClassification.required_model_capability()
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum PreclaimEvidenceSource {
    Acquired,
    SyntheticSimulation,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PreclaimDecision {
    pub assignment_id: String,
    pub disposition: PreclaimDisposition,
    pub triage_outcome: PreclaimTriageOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rejection_bucket: Option<PreclaimRejectionBucket>,
    pub confidence: PreclaimConfidence,
    pub dimensions: PreclaimViabilityDimensions,
    pub ambiguity_bias: PreclaimAmbiguityBias,
    pub authority: PreclaimDecisionAuthority,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator_override: Option<RecordedPreclaimOverride>,
    pub parking_reversible: bool,
    pub reason: String,
    pub map_present: bool,
    pub risk_present: bool,
    pub runtime_present: bool,
    pub evidence_source: PreclaimEvidenceSource,
}

impl PreclaimDecision {
    pub(super) const fn allows_path_claim(&self) -> bool {
        matches!(self.disposition, PreclaimDisposition::Claim)
    }
}

pub(super) struct PreclaimRunEvidence {
    pub(super) repo_map: Option<RepoMap>,
    semantic_map: Option<SemanticRepoMap>,
    pub(super) runtime: Option<SupervisorRuntime>,
    execution_runtime: SupervisorExecutionRuntime,
    assignment_metadata: AssignmentMetadata,
    authored_checks: Option<super::authored_check_admission::AcquiredAuthoredChecks>,
    repository: Option<PathBuf>,
}

impl PreclaimRunEvidence {
    pub(super) fn acquire(
        repo: &Path,
        runtime: SupervisorRuntime,
        execution_runtime: SupervisorExecutionRuntime,
    ) -> Self {
        if execution_runtime == SupervisorExecutionRuntime::NonpublishableSimulation {
            return Self {
                repo_map: None,
                semantic_map: None,
                runtime: Some(runtime),
                execution_runtime,
                assignment_metadata: AssignmentMetadata::default(),
                authored_checks: None,
                repository: Some(repo.to_path_buf()),
            };
        }
        Self {
            repo_map: crate::repo_map::scan_repository_for_supervision(repo).ok(),
            semantic_map: crate::repo_semantic::scan_repository(repo).ok(),
            runtime: Some(runtime),
            execution_runtime,
            assignment_metadata: AssignmentMetadata::default(),
            authored_checks: None,
            repository: Some(repo.to_path_buf()),
        }
    }

    #[cfg(test)]
    pub(super) fn verified_for_test(
        repo_map: RepoMap,
        semantic_map: SemanticRepoMap,
        runtime: SupervisorRuntime,
    ) -> Self {
        Self {
            repo_map: Some(repo_map),
            semantic_map: Some(semantic_map),
            runtime: Some(runtime),
            execution_runtime: SupervisorExecutionRuntime::Verified,
            assignment_metadata: AssignmentMetadata::default(),
            authored_checks: None,
            repository: None,
        }
    }

    #[cfg(test)]
    pub(super) fn missing() -> Self {
        Self {
            repo_map: None,
            semantic_map: None,
            runtime: None,
            execution_runtime: SupervisorExecutionRuntime::Verified,
            assignment_metadata: AssignmentMetadata::default(),
            authored_checks: None,
            repository: None,
        }
    }

    pub(super) fn with_assignment_metadata(mut self, metadata: &AssignmentMetadata) -> Self {
        self.assignment_metadata = metadata.clone();
        self
    }

    pub(super) fn with_authored_checks(
        mut self,
        repo: &Path,
        document: String,
        requested_assignments: &[OrchestratorAssignment],
        metadata: &AssignmentMetadata,
    ) -> Self {
        self.authored_checks = Some(
            super::authored_check_admission::AcquiredAuthoredChecks::acquire(
                repo,
                document,
                requested_assignments,
                metadata,
                &self,
            ),
        );
        self.repository = Some(repo.to_path_buf());
        self.assignment_metadata = metadata.clone();
        self
    }

    pub(super) fn has_authored_checks(&self, id: &str) -> bool {
        self.assignment_metadata
            .authored_independent_checks
            .contains_key(id)
            || self
                .authored_checks
                .as_ref()
                .is_some_and(|checks| checks.declares(id))
    }

    pub(super) fn revalidate_authored(
        &self,
        repo: &Path,
        assignment: &OrchestratorAssignment,
        requested_assignments: &[OrchestratorAssignment],
        metadata: &AssignmentMetadata,
    ) -> Result<()> {
        if let Some(contract) = bounded_change::declaration(assignment)? {
            bounded_change::validate(repo, requested_assignments, &contract)?;
        }
        if !self.has_authored_checks(&assignment.id)
            && !metadata
                .authored_independent_checks
                .contains_key(&assignment.id)
        {
            return Ok(());
        }
        let map = crate::repo_semantic::scan_repository(repo)?;
        let risk = risk_report_for_paths(&map, assignment.assigned_paths.iter());
        self.authored_checks
            .as_ref()
            .context("authored check receipts were not acquired")?
            .admission(
                repo,
                assignment,
                requested_assignments,
                metadata,
                Some(&risk),
            )?;
        Ok(())
    }

    pub(super) fn evaluate(
        &self,
        assignment: &OrchestratorAssignment,
        requested_assignments: &[OrchestratorAssignment],
    ) -> PreclaimDecision {
        let risk = self.risk_for(&assignment.assigned_paths);
        if !self.has_authored_checks(&assignment.id) {
            return evaluate_preclaim_with_metadata(
                assignment,
                requested_assignments,
                self.repo_map.as_ref(),
                risk.as_ref(),
                self.runtime,
                self.execution_runtime,
                &self.assignment_metadata,
            );
        }
        let admission = (|| {
            self.authored_checks
                .as_ref()
                .context("authored check receipts were not acquired")?
                .admission(
                    self.repository
                        .as_deref()
                        .context("authored check repository is missing")?,
                    assignment,
                    requested_assignments,
                    &self.assignment_metadata,
                    risk.as_ref(),
                )
        })();
        let mut decision = evaluate_preclaim_with_admission(
            assignment,
            requested_assignments,
            self.repo_map.as_ref(),
            risk.as_ref(),
            self.runtime,
            self.execution_runtime,
            &self.assignment_metadata,
            admission.as_ref().ok(),
        );
        if let Err(error) = admission {
            refuse_authored_checks(&mut decision, &error);
        }
        decision
    }

    pub(super) fn risk_for(&self, paths: &[PathBuf]) -> Option<SemanticRiskReport> {
        self.semantic_map
            .as_ref()
            .map(|map| risk_report_for_paths(map, paths.iter()))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PreclaimAssessment {
    dimensions: PreclaimViabilityDimensions,
    rejection_bucket: Option<PreclaimRejectionBucket>,
    confidence: PreclaimConfidence,
    authority: PreclaimDecisionAuthority,
    reason: String,
}

trait PreclaimAssessmentProvider {
    fn assess(
        &self,
        assignment: &OrchestratorAssignment,
        requested_assignments: &[OrchestratorAssignment],
        repo_map: Option<&RepoMap>,
        risk_report: Option<&SemanticRiskReport>,
    ) -> PreclaimAssessment;
}

struct DeterministicPreclaimProvider<'a> {
    assignment_metadata: &'a AssignmentMetadata,
    runtime: Option<SupervisorRuntime>,
    authored_check_admission:
        Option<&'a super::authored_check_admission::AuthoredCheckAdmission<'a>>,
}

struct SyntheticSimulationPreclaimProvider;

impl PreclaimAssessmentProvider for SyntheticSimulationPreclaimProvider {
    fn assess(
        &self,
        _: &OrchestratorAssignment,
        _: &[OrchestratorAssignment],
        _: Option<&RepoMap>,
        _: Option<&SemanticRiskReport>,
    ) -> PreclaimAssessment {
        PreclaimAssessment {
            dimensions: PreclaimViabilityDimensions {
                limited_scope: ViabilityFinding::Yes,
                clear_verification_path: ViabilityFinding::Yes,
                autonomously_completable: ViabilityFinding::Yes,
            },
            rejection_bucket: None,
            confidence: PreclaimConfidence::High,
            authority: PreclaimDecisionAuthority::DeterministicPolicy,
            reason: concat!(
                "synthetic simulation viability dimensions: limited_scope=yes, ",
                "clear_verification_path=yes, autonomously_completable=yes"
            )
            .to_string(),
        }
    }
}

impl PreclaimAssessmentProvider for DeterministicPreclaimProvider<'_> {
    fn assess(
        &self,
        assignment: &OrchestratorAssignment,
        requested_assignments: &[OrchestratorAssignment],
        repo_map: Option<&RepoMap>,
        risk_report: Option<&SemanticRiskReport>,
    ) -> PreclaimAssessment {
        let limited_scope = deterministic_limited_scope(assignment, repo_map);
        let clear_verification_path = if self
            .assignment_metadata
            .contract_check_assignments
            .contains(&assignment.id)
            && unique_requested_assignment(requested_assignments, &assignment.id)
                .is_some_and(|requested| requested.assigned_paths == assignment.assigned_paths)
        {
            ViabilityFinding::Yes
        } else if assignment.role == AgentRole::Researcher {
            if repo_map.is_some_and(|map| {
                requested_researcher_source_contract(
                    assignment,
                    requested_assignments,
                    self.assignment_metadata,
                    map,
                    self.runtime,
                )
            }) {
                ViabilityFinding::Yes
            } else {
                ViabilityFinding::Unknown
            }
        } else {
            deterministic_verification_path(
                assignment,
                requested_assignments,
                repo_map,
                risk_report,
                self.authored_check_admission,
            )
        };
        let autonomously_completable = deterministic_autonomous_completion(assignment);
        let dimensions = PreclaimViabilityDimensions {
            limited_scope,
            clear_verification_path,
            autonomously_completable,
        };
        let rejection_bucket = deterministic_bucket(assignment, dimensions);
        let confidence = if dimensions.all_positive()
            || dimensions.admits_with_deferred_verification()
            || dimensions.limited_scope == ViabilityFinding::No
            || dimensions.autonomously_completable == ViabilityFinding::No
        {
            PreclaimConfidence::High
        } else {
            PreclaimConfidence::Low
        };
        let mut reason = format!(
            "deterministic viability dimensions: limited_scope={}, clear_verification_path={}, autonomously_completable={}",
            finding_name(limited_scope),
            finding_name(clear_verification_path),
            finding_name(autonomously_completable),
        );
        if limited_scope == ViabilityFinding::No {
            let max_paths = max_deterministic_scope_paths(assignment);
            reason.push_str(&format!(
                ". Name up to {max_paths} specific repository-relative files for this assignment and regenerate the plan"
            ));
        }
        if clear_verification_path == ViabilityFinding::Unknown
            && assignment.role == AgentRole::Worker
            && requested_verification_contract(assignment.notes.as_deref()).is_none()
        {
            if let [target] = assignment.assigned_paths.as_slice() {
                if repo_map.is_some_and(|map| mapped_regular_file(map, target)) {
                    reason.push_str(&format!(
                        "; no typed existing-file verification contract was generated; for a literal append, regenerate the plan from this accepted goal phrasing: Update `{}`: append one final line that reads exactly `YOUR LINE`. Do not change any other file. The literal must be one nonempty quoted line and the goal must request only that edit",
                        target.display(),
                    ));
                }
            }
        }
        PreclaimAssessment {
            dimensions,
            rejection_bucket,
            confidence,
            authority: PreclaimDecisionAuthority::DeterministicPolicy,
            reason,
        }
    }
}

fn finding_name(finding: ViabilityFinding) -> &'static str {
    match finding {
        ViabilityFinding::Yes => "yes",
        ViabilityFinding::No => "no",
        ViabilityFinding::Unknown => "unknown",
        ViabilityFinding::Deferred => "deferred",
    }
}

fn max_deterministic_scope_paths(assignment: &OrchestratorAssignment) -> usize {
    if assignment.phase == AssignmentPhase::Planning
        && assignment.role == AgentRole::ChildOrchestrator
    {
        MAX_PLANNING_NODE_PATHS
    } else {
        MAX_DETERMINISTIC_SCOPE_PATHS
    }
}

fn deterministic_limited_scope(
    assignment: &OrchestratorAssignment,
    repo_map: Option<&RepoMap>,
) -> ViabilityFinding {
    let max_paths = max_deterministic_scope_paths(assignment);
    if assignment.assigned_paths.is_empty()
        || assignment.assigned_paths.len() > max_paths
        || assignment
            .assigned_paths
            .iter()
            .any(|path| path.as_os_str() == ".")
    {
        return ViabilityFinding::No;
    }
    let Some(repo_map) = repo_map else {
        return ViabilityFinding::Yes;
    };
    if assignment.assigned_paths.iter().any(|path| {
        repo_map
            .entries
            .iter()
            .find(|entry| entry.path == *path)
            .is_some_and(|entry| entry.kind == RepoEntryKind::Directory)
    }) {
        ViabilityFinding::No
    } else {
        ViabilityFinding::Yes
    }
}

// This establishes only a locally checkable research task. Launch still proves
// the managed snapshot/profile, and acceptance still requires private command,
// identity, usage and independent lens evidence.
fn requested_researcher_source_contract(
    assignment: &OrchestratorAssignment,
    requested_assignments: &[OrchestratorAssignment],
    metadata: &AssignmentMetadata,
    repo_map: &RepoMap,
    runtime: Option<SupervisorRuntime>,
) -> bool {
    use crate::external_agent::researcher_inputs::validate_snapshot;

    if unique_requested_assignment(requested_assignments, &assignment.id) != Some(assignment)
        || assignment.role != AgentRole::Researcher
        || assignment.category_is_operator_override()
        || super::super::researcher::validate_researcher_assignment(assignment).is_err()
        || !runtime.is_some_and(SupervisorRuntime::supports_researcher_source_inputs)
        || !assignment.semantic_symbols.is_empty()
        || !assignment.semantic_modules.is_empty()
    {
        return false;
    }
    let Some(inputs) = metadata.source_inputs.get(&assignment.id) else {
        return false;
    };
    if inputs.is_empty()
        || inputs.len() != assignment.assigned_paths.len()
        || inputs.iter().any(|input| {
            !assignment
                .assigned_paths
                .contains(&PathBuf::from(&input.path))
                || mapped_git_visible_regular_file_size(repo_map, Path::new(&input.path)).is_none()
        })
    {
        return false;
    }
    // This is the first input-content read. The shared snapshot validator uses
    // its existing fixed cap on the no-follow descriptor, never the map's size.
    // Do not re-read through the legacy map-sized reader after this check.
    if validate_snapshot(&repo_map.root, inputs).is_err() {
        return false;
    }
    // The map may predate a fallback/recheck. Do not admit a dirty file even if
    // a changed metadata hash happens to describe its current bytes.
    let Ok(repository) = git2::Repository::open(&repo_map.root) else {
        return false;
    };
    inputs.iter().all(|input| {
        repository
            .status_file(Path::new(&input.path))
            .is_ok_and(|status| status.is_empty())
    })
}

/// A declared post-work contract must authenticate before any other evidence
/// counts. A check known before launch still reports `yes`; otherwise the valid
/// contract defers verification to its mandatory post-work floor.
fn deterministic_verification_path(
    assignment: &OrchestratorAssignment,
    requested_assignments: &[OrchestratorAssignment],
    repo_map: Option<&RepoMap>,
    risk_report: Option<&SemanticRiskReport>,
    authored_check_admission: Option<&super::authored_check_admission::AuthoredCheckAdmission<'_>>,
) -> ViabilityFinding {
    let deferred = match post_work_verification::declaration(assignment) {
        Ok(None) => requested_planner_planning_post_work_contract(
            assignment,
            requested_assignments,
            repo_map,
            risk_report,
        ),
        Ok(Some(_))
            if requested_post_work_contract(
                assignment,
                requested_assignments,
                repo_map,
                risk_report,
            ) =>
        {
            true
        }
        Ok(Some(_)) | Err(_) => return ViabilityFinding::Unknown,
    };
    match known_verification_path(
        assignment,
        requested_assignments,
        repo_map,
        risk_report,
        authored_check_admission,
    ) {
        ViabilityFinding::Unknown if deferred => ViabilityFinding::Deferred,
        finding => finding,
    }
}

/// Authenticate an internal `Planning` `ChildOrchestrator` node belonging to a
/// validated recursive live-planner plan. The node itself carries no
/// post-work verification notes contract; instead, every execution leaf in
/// `requested_assignments` must carry a repository-key-authenticated planner
/// contract whose `assignment_set_sha256` binds the full plan (including this
/// planning node), every non-leaf node must satisfy
/// `ensure_valid_planner_internal_node`, and every path of this planning node
/// must belong to those verified execution leaves.
fn requested_planner_planning_post_work_contract(
    assignment: &OrchestratorAssignment,
    requested_assignments: &[OrchestratorAssignment],
    repo_map: Option<&RepoMap>,
    risk_report: Option<&SemanticRiskReport>,
) -> bool {
    let Some((repo_map, risk_report)) = repo_map.zip(risk_report) else {
        return false;
    };
    let unique_assigned_paths = assignment
        .assigned_paths
        .iter()
        .collect::<BTreeSet<_>>()
        .len()
        == assignment.assigned_paths.len();
    if unique_requested_assignment(requested_assignments, &assignment.id) != Some(assignment)
        || !unique_assigned_paths
        || post_work_verification::ensure_valid_planner_internal_node(assignment).is_err()
        || !risk_report.errors.is_empty()
        || !risk_is_bound_to_assignment(risk_report, &assignment.assigned_paths)
    {
        return false;
    }
    let mut leaf_paths = BTreeSet::new();
    let mut verified_leaves = 0usize;
    for candidate in requested_assignments {
        if candidate.phase != AssignmentPhase::Execution || candidate.role != AgentRole::Worker {
            if post_work_verification::ensure_valid_planner_internal_node(candidate).is_err() {
                return false;
            }
            continue;
        }
        let Some(RequestedPreclaimVerificationContract::PostWorkVerification { contract }) =
            requested_verification_contract(candidate.notes.as_deref())
        else {
            return false;
        };
        if contract.planner().is_none()
            || !post_work_verification::bound_execution(requested_assignments, &contract)
                .is_ok_and(|execution| execution.id == candidate.id)
            || post_work_verification::authenticate(&repo_map.root, &contract).is_err()
        {
            return false;
        }
        let Some(targets) = contract
            .paths
            .iter()
            .map(|path| {
                if contract.creates(path) {
                    safe_requested_contract_path(path)
                } else {
                    safe_existing_requested_contract_path(path)
                }
            })
            .collect::<Option<Vec<_>>>()
        else {
            return false;
        };
        if !contract.paths.iter().zip(&targets).all(|(path, target)| {
            if contract.creates(path) {
                absent_new_file_target(repo_map, target)
            } else {
                mapped_git_visible_readable_regular_file(repo_map, target)
            }
        }) {
            return false;
        }
        leaf_paths.extend(targets);
        verified_leaves += 1;
    }
    verified_leaves > 0
        && assignment
            .assigned_paths
            .iter()
            .all(|path| leaf_paths.contains(path))
}

/// Re-derive the complete post-work contract from the requested plan and the
/// acquired evidence: exact assignments, a task that itself names every file,
/// clean tracked regular files, and matching error-free risk evidence. A scope
/// from a validated live planner instead needs its repository-key tag, and may
/// create the files that the tag names.
fn requested_post_work_contract(
    assignment: &OrchestratorAssignment,
    requested_assignments: &[OrchestratorAssignment],
    repo_map: Option<&RepoMap>,
    risk_report: Option<&SemanticRiskReport>,
) -> bool {
    let Some((repo_map, risk_report)) = repo_map.zip(risk_report) else {
        return false;
    };
    let Some(RequestedPreclaimVerificationContract::PostWorkVerification { contract }) =
        requested_verification_contract(assignment.notes.as_deref())
    else {
        return false;
    };
    let Ok(execution) = post_work_verification::bound_execution(requested_assignments, &contract)
    else {
        return false;
    };
    let Some(targets) = contract
        .paths
        .iter()
        .map(|path| {
            if contract.creates(path) {
                safe_requested_contract_path(path)
            } else {
                safe_existing_requested_contract_path(path)
            }
        })
        .collect::<Option<Vec<_>>>()
    else {
        return false;
    };
    if contract.planner().is_some() {
        return execution.id == assignment.id
            && unique_requested_assignment(requested_assignments, &assignment.id)
                == Some(assignment)
            && post_work_verification::authenticate(&repo_map.root, &contract).is_ok()
            && risk_report.errors.is_empty()
            && risk_is_bound_to_assignment(risk_report, &targets)
            && contract.paths.iter().zip(&targets).all(|(path, target)| {
                if contract.creates(path) {
                    absent_new_file_target(repo_map, target)
                } else {
                    mapped_git_visible_readable_regular_file(repo_map, target)
                }
            });
    }
    let Ok(mut files) = git2::Repository::open(&repo_map.root)
        .map_err(anyhow::Error::from)
        .and_then(|repository| post_work_verification::tracked_files(&repository))
    else {
        return false;
    };
    // An untracked file can also make a bare file name ambiguous.
    files.extend(
        repo_map
            .entries
            .iter()
            .filter(|entry| {
                entry.kind == RepoEntryKind::File && entry.git_status == RepoGitStatus::Untracked
            })
            .map(|entry| entry.path.clone()),
    );
    unique_requested_assignment(requested_assignments, &assignment.id) == Some(assignment)
        && risk_report.errors.is_empty()
        && risk_is_bound_to_assignment(risk_report, &targets)
        && execution.task.as_deref().is_some_and(|task| {
            crate::planning::goal_explicitly_names_files(task, &files, &targets)
        })
        && targets
            .iter()
            .all(|target| mapped_git_visible_readable_regular_file(repo_map, target))
}

/// A file to create: unknown to the map, absent from disk, and below an
/// existing directory that is neither protected nor reached through a link.
fn absent_new_file_target(repo_map: &RepoMap, target: &Path) -> bool {
    !repo_map.entries.iter().any(|entry| entry.path == target)
        && std::fs::symlink_metadata(repo_map.root.join(target))
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
        && crate::planning::safe_new_file_parent(&repo_map.root, target)
}

/// Whether a test target, own test module or related test already gives every one
/// of these freshly lowered assignments a verification path. One without such a
/// path would park, so it still needs the contract. `None` means the
/// semantic evidence could not be acquired. The caller has already excluded
/// assignments with a typed contract.
pub(in crate::supervise) fn verification_known_before_launch(
    repo: &Path,
    assignments: &[OrchestratorAssignment],
) -> Option<bool> {
    let semantic_map = crate::repo_semantic::scan_repository(repo).ok()?;
    let is_regular_file = |path: &Path| {
        std::fs::symlink_metadata(repo.join(path)).is_ok_and(|metadata| metadata.is_file())
    };
    Some(assignments.iter().all(|assignment| {
        let risk = risk_report_for_paths(&semantic_map, &assignment.assigned_paths);
        test_verification_path(assignment, &is_regular_file, Some(&risk)) == ViabilityFinding::Yes
    }))
}

/// Pre-claim every assignment of a clean committed repository. Each result says
/// whether it claims, and whether its verification is deferred to after work.
#[cfg(test)]
pub(in crate::supervise) fn preclaim_committed_repository_for_test(
    repo: &Path,
    assignments: &[OrchestratorAssignment],
) -> Result<Vec<(bool, bool)>> {
    let entries = post_work_verification::tracked_files(&git2::Repository::open(repo)?)?
        .into_iter()
        .map(|path| crate::repo_map::RepoMapEntry {
            size_bytes: std::fs::metadata(repo.join(&path))
                .ok()
                .map(|metadata| metadata.len()),
            path,
            kind: RepoEntryKind::File,
            category: "fixture".to_string(),
            git_status: RepoGitStatus::Clean,
        })
        .collect();
    let evidence = PreclaimRunEvidence::verified_for_test(
        RepoMap {
            root: repo.to_path_buf(),
            entries,
        },
        crate::repo_semantic::scan_repository(repo)?,
        SupervisorRuntime::Codex,
    );
    Ok(assignments
        .iter()
        .map(|assignment| {
            let decision = evidence.evaluate(assignment, assignments);
            (
                decision.disposition == PreclaimDisposition::Claim,
                decision.dimensions.clear_verification_path == ViabilityFinding::Deferred,
            )
        })
        .collect())
}

fn known_verification_path(
    assignment: &OrchestratorAssignment,
    requested_assignments: &[OrchestratorAssignment],
    repo_map: Option<&RepoMap>,
    risk_report: Option<&SemanticRiskReport>,
    authored_check_admission: Option<&super::authored_check_admission::AuthoredCheckAdmission<'_>>,
) -> ViabilityFinding {
    // Explicit code checks cannot fall through to filename/test-module heuristics.
    match bounded_change::declaration(assignment) {
        Ok(Some(contract)) => {
            return if repo_map.zip(risk_report).is_some_and(|(map, risk)| {
                risk.errors.is_empty()
                    && risk_is_bound_to_assignment(risk, &assignment.assigned_paths)
                    && unique_requested_assignment(requested_assignments, &assignment.id)
                        == Some(assignment)
                    && bounded_change::validate(&map.root, requested_assignments, &contract).is_ok()
            }) {
                ViabilityFinding::Yes
            } else {
                ViabilityFinding::Unknown
            }
        }
        Err(_) => return ViabilityFinding::Unknown,
        Ok(None) => {}
    }
    if authored_check_admission.is_some_and(|admission| admission.matches(assignment)) {
        return ViabilityFinding::Yes;
    }
    // Production callers supply the already validated requested plan. Require
    // the typed declaration to remain uniquely and exactly bound to that plan;
    // current assignment input alone cannot manufacture this verification path.
    if requested_licensed_breakage_contract(assignment, requested_assignments) {
        return ViabilityFinding::Yes;
    }
    if repo_map
        .zip(risk_report)
        .is_some_and(|(repo_map, risk_report)| {
            requested_explicit_new_file_contract(
                assignment,
                requested_assignments,
                repo_map,
                risk_report,
            )
        })
    {
        return ViabilityFinding::Yes;
    }
    if repo_map
        .zip(risk_report)
        .is_some_and(|(repo_map, risk_report)| {
            requested_existing_regular_file_edit_contract(
                assignment,
                requested_assignments,
                repo_map,
                risk_report,
            )
        })
    {
        return ViabilityFinding::Yes;
    }
    let Some(repo_map) = repo_map else {
        return ViabilityFinding::Unknown;
    };
    test_verification_path(
        assignment,
        &|path| mapped_regular_file(repo_map, path),
        risk_report,
    )
}

/// The verification path given by existing tests for the assigned files.
fn test_verification_path(
    assignment: &OrchestratorAssignment,
    is_regular_file: &dyn Fn(&Path) -> bool,
    risk_report: Option<&SemanticRiskReport>,
) -> ViabilityFinding {
    if assignment
        .assigned_paths
        .iter()
        .any(|path| is_recognized_test_target(path) && is_regular_file(path))
    {
        return ViabilityFinding::Yes;
    }

    let Some(risk_report) = risk_report else {
        return ViabilityFinding::Unknown;
    };
    if !risk_is_bound_to_assignment(risk_report, &assignment.assigned_paths) {
        return ViabilityFinding::Unknown;
    }
    // An assigned Rust file's own test module (inline or declared, named `tests` or ending in
    // `_tests`) is a verification path for a Worker edit (#1019, #1033), and for a child
    // orchestrator when each of its Worker assignments has such a file among the coordinator's
    // assigned paths, because each of those Workers would be claimed on its own (#1090).
    if assignment.role == AgentRole::Worker
        && assignment
            .assigned_paths
            .iter()
            .any(|path| rust_file_has_own_test_module(risk_report, is_regular_file, path))
    {
        return ViabilityFinding::Yes;
    }
    if assignment.role == AgentRole::ChildOrchestrator
        && !assignment.worker_assignments.is_empty()
        && assignment.worker_assignments.iter().all(|worker| {
            worker.assigned_paths.iter().any(|path| {
                assignment.assigned_paths.contains(path)
                    && rust_file_has_own_test_module(risk_report, is_regular_file, path)
            })
        })
    {
        return ViabilityFinding::Yes;
    }

    let related_test_target = risk_report.dependency_impacts.iter().any(|impact| {
        assignment.assigned_paths.contains(&impact.changed_path)
            && impact.related_file.as_ref().is_some_and(|related_file| {
                risk_report.impacted_files.contains(related_file)
                    && is_recognized_test_target(related_file)
                    && is_regular_file(related_file)
            })
    });
    if related_test_target {
        ViabilityFinding::Yes
    } else {
        ViabilityFinding::Unknown
    }
}

fn requested_licensed_breakage_contract(
    assignment: &OrchestratorAssignment,
    requested_assignments: &[OrchestratorAssignment],
) -> bool {
    let mut matching = requested_assignments
        .iter()
        .filter(|requested| requested.id == assignment.id);
    let Some(requested) = matching.next() else {
        return false;
    };
    matching.next().is_none()
        && requested.phase == assignment.phase
        && requested.role == assignment.role
        && requested.assigned_paths == assignment.assigned_paths
        && assignment.licensed_breakage.is_some()
        && requested.licensed_breakage == assignment.licensed_breakage
}

fn requested_explicit_new_file_contract(
    assignment: &OrchestratorAssignment,
    requested_assignments: &[OrchestratorAssignment],
    repo_map: &RepoMap,
    risk_report: &SemanticRiskReport,
) -> bool {
    if requested_direct_file_contract(
        assignment,
        requested_assignments,
        repo_map,
        risk_report,
        false,
    ) {
        return true;
    }
    let Some(requested) = unique_requested_assignment(requested_assignments, &assignment.id) else {
        return false;
    };
    if requested != assignment {
        return false;
    }
    let Some(contract) = requested_verification_contract(requested.notes.as_deref()) else {
        return false;
    };
    let RequestedPreclaimVerificationContract::ExplicitNewFileCreation {
        assigned_path,
        planning_assignment,
        execution_assignment,
    } = &contract
    else {
        return false;
    };
    if planning_assignment.id == execution_assignment.id
        || planning_assignment.phase != AssignmentPhase::Planning
        || planning_assignment.role != AgentRole::ChildOrchestrator
        || planning_assignment.role_category != RoleCategory::DelegatingCoordinator
        || execution_assignment.phase != AssignmentPhase::Execution
        || execution_assignment.role != AgentRole::Worker
        || execution_assignment.role_category != RoleCategory::NonDelegatingTerminalWorker
    {
        return false;
    }
    let Some(planning) =
        unique_requested_assignment(requested_assignments, &planning_assignment.id)
    else {
        return false;
    };
    let Some(execution) =
        unique_requested_assignment(requested_assignments, &execution_assignment.id)
    else {
        return false;
    };
    if requested_verification_contract(planning.notes.as_deref()).as_ref() != Some(&contract)
        || requested_verification_contract(execution.notes.as_deref()).as_ref() != Some(&contract)
    {
        return false;
    }
    let Some(target) = safe_requested_contract_path(assigned_path) else {
        return false;
    };
    let Some(execution_task) = execution.task.as_deref() else {
        return false;
    };
    if explicit_new_file_task_target(execution_task).as_ref() != Some(&target) {
        return false;
    }
    if !risk_is_bound_to_assignment(risk_report, std::slice::from_ref(&target)) {
        return false;
    }
    let expected_planning_task = format!(
        "Read-only planning gate for workstream '{}'. Review the proposed scope and implementation task without editing files or delegating implementation. Confirm whether the execution child can proceed safely.\n\nExecution task:\n{}",
        execution.id, execution_task
    );
    if repo_map.entries.iter().any(|entry| entry.path == target)
        || !crate::planning::safe_new_file_parent(&repo_map.root, &target)
    {
        return false;
    }
    let mut parent = target.parent();
    while let Some(relative) = parent {
        if relative.as_os_str().is_empty() {
            break;
        }
        if repo_map
            .entries
            .iter()
            .find(|entry| entry.path == relative)
            .is_some_and(|entry| entry.kind != RepoEntryKind::Directory)
        {
            return false;
        }
        parent = relative.parent();
    }

    if planning.id != planning_assignment.id
        || planning.phase != planning_assignment.phase
        || planning.role != planning_assignment.role
        || planning.role_category != Some(planning_assignment.role_category)
        || planning.assigned_paths.as_slice() != [target.as_path()]
        || !planning.semantic_symbols.is_empty()
        || !planning.semantic_modules.is_empty()
        || !planning.worker_assignments.is_empty()
        || !planning.environment_requirements.is_empty()
        || planning.licensed_breakage.is_some()
        || planning.task.as_deref() != Some(expected_planning_task.as_str())
        || crate::artifacts::state_auth::sha256_hex(expected_planning_task.as_bytes())
            != planning_assignment.task_sha256
    {
        return false;
    }
    execution.id == execution_assignment.id
        && execution.phase == execution_assignment.phase
        && execution.role == execution_assignment.role
        && execution.role_category == Some(execution_assignment.role_category)
        && execution.assigned_paths.as_slice() == [target.as_path()]
        && execution.semantic_symbols.is_empty()
        && execution.semantic_modules.is_empty()
        && execution.worker_assignments.is_empty()
        && execution.environment_requirements.is_empty()
        && execution.licensed_breakage.is_none()
        && crate::artifacts::state_auth::sha256_hex(execution_task.as_bytes())
            == execution_assignment.task_sha256
}

fn requested_existing_regular_file_edit_contract(
    assignment: &OrchestratorAssignment,
    requested_assignments: &[OrchestratorAssignment],
    repo_map: &RepoMap,
    risk_report: &SemanticRiskReport,
) -> bool {
    if requested_direct_file_contract(
        assignment,
        requested_assignments,
        repo_map,
        risk_report,
        true,
    ) {
        return true;
    }
    if requested_assignments.len() != 2 {
        return false;
    }
    let Some(requested) = unique_requested_assignment(requested_assignments, &assignment.id) else {
        return false;
    };
    if requested != assignment {
        return false;
    }
    let Some(contract) = requested_verification_contract(requested.notes.as_deref()) else {
        return false;
    };
    let RequestedPreclaimVerificationContract::ExistingGitVisibleRegularFileEdit {
        assigned_path,
        planning_assignment,
        execution_assignment,
    } = &contract
    else {
        return false;
    };
    if planning_assignment.id == execution_assignment.id
        || planning_assignment.phase != AssignmentPhase::Planning
        || planning_assignment.role != AgentRole::ChildOrchestrator
        || planning_assignment.role_category != RoleCategory::DelegatingCoordinator
        || execution_assignment.phase != AssignmentPhase::Execution
        || execution_assignment.role != AgentRole::Worker
        || execution_assignment.role_category != RoleCategory::NonDelegatingTerminalWorker
    {
        return false;
    }
    let Some(planning) =
        unique_requested_assignment(requested_assignments, &planning_assignment.id)
    else {
        return false;
    };
    let Some(execution) =
        unique_requested_assignment(requested_assignments, &execution_assignment.id)
    else {
        return false;
    };
    if requested_verification_contract(planning.notes.as_deref()).as_ref() != Some(&contract)
        || requested_verification_contract(execution.notes.as_deref()).as_ref() != Some(&contract)
    {
        return false;
    }
    let Some(target) = safe_existing_requested_contract_path(assigned_path) else {
        return false;
    };
    let Some(execution_task) = execution.task.as_deref() else {
        return false;
    };
    if !super::super::plan_api::explicit_existing_file_edit_verification_task(
        execution_task,
        &target,
    ) || !risk_report.errors.is_empty()
        || !risk_is_bound_to_assignment(risk_report, std::slice::from_ref(&target))
        || !mapped_git_visible_readable_regular_file(repo_map, &target)
    {
        return false;
    }
    let expected_planning_task = format!(
        "Read-only planning gate for workstream '{}'. Review the proposed scope and implementation task without editing files or delegating implementation. Confirm whether the execution child can proceed safely.\n\nExecution task:\n{}",
        execution.id, execution_task
    );
    if planning.id != planning_assignment.id
        || planning.phase != planning_assignment.phase
        || planning.role != planning_assignment.role
        || planning.role_category != Some(planning_assignment.role_category)
        || planning.assigned_paths.as_slice() != [target.as_path()]
        || !planning.semantic_symbols.is_empty()
        || !planning.semantic_modules.is_empty()
        || !planning.worker_assignments.is_empty()
        || !planning.environment_requirements.is_empty()
        || planning.licensed_breakage.is_some()
        || planning.task.as_deref() != Some(expected_planning_task.as_str())
        || crate::artifacts::state_auth::sha256_hex(expected_planning_task.as_bytes())
            != planning_assignment.task_sha256
    {
        return false;
    }
    execution.id == execution_assignment.id
        && execution.phase == execution_assignment.phase
        && execution.role == execution_assignment.role
        && execution.role_category == Some(execution_assignment.role_category)
        && execution.assigned_paths.as_slice() == [target.as_path()]
        && execution.semantic_symbols.is_empty()
        && execution.semantic_modules.is_empty()
        && execution.worker_assignments.is_empty()
        && execution.environment_requirements.is_empty()
        && execution.licensed_breakage.is_none()
        && crate::artifacts::state_auth::sha256_hex(execution_task.as_bytes())
            == execution_assignment.task_sha256
}

/// A direct route authenticates the actual sole Worker instead of inventing a planning identity.
fn requested_direct_file_contract(
    assignment: &OrchestratorAssignment,
    requested_assignments: &[OrchestratorAssignment],
    repo_map: &RepoMap,
    risk_report: &SemanticRiskReport,
    existing: bool,
) -> bool {
    if requested_assignments.len() != 1 || requested_assignments.first() != Some(assignment) {
        return false;
    }
    let Some(contract) = requested_verification_contract(assignment.notes.as_deref()) else {
        return false;
    };
    let (assigned_path, binding) = match (&contract, existing) {
        (
            RequestedPreclaimVerificationContract::DirectExplicitNewFileCreation {
                assigned_path,
                execution_assignment,
            },
            false,
        )
        | (
            RequestedPreclaimVerificationContract::DirectExistingGitVisibleRegularFileEdit {
                assigned_path,
                execution_assignment,
            },
            true,
        ) => (assigned_path, execution_assignment),
        _ => return false,
    };
    let target = if existing {
        safe_existing_requested_contract_path(assigned_path)
    } else {
        safe_requested_contract_path(assigned_path)
    };
    let Some(target) = target else {
        return false;
    };
    let Some(task) = assignment.task.as_deref() else {
        return false;
    };
    if binding.id != assignment.id
        || binding.phase != AssignmentPhase::Execution
        || binding.role != AgentRole::Worker
        || binding.role_category != RoleCategory::NonDelegatingTerminalWorker
        || assignment.phase != binding.phase
        || assignment.role != binding.role
        || assignment.role_category != Some(binding.role_category)
        || assignment.assigned_paths.as_slice() != [target.as_path()]
        || !assignment.semantic_symbols.is_empty()
        || !assignment.semantic_modules.is_empty()
        || !assignment.worker_assignments.is_empty()
        || !assignment.environment_requirements.is_empty()
        || assignment.licensed_breakage.is_some()
        || crate::artifacts::state_auth::sha256_hex(task.as_bytes()) != binding.task_sha256
        || !risk_report.errors.is_empty()
        || !risk_is_bound_to_assignment(risk_report, std::slice::from_ref(&target))
    {
        return false;
    }
    if existing {
        return super::super::plan_api::explicit_existing_file_edit_verification_task(
            task, &target,
        ) && mapped_git_visible_readable_regular_file(repo_map, &target);
    }
    if explicit_new_file_task_target(task).as_ref() != Some(&target)
        || repo_map.entries.iter().any(|entry| entry.path == target)
        || !crate::planning::safe_new_file_parent(&repo_map.root, &target)
    {
        return false;
    }
    let mut parent = target.parent();
    while let Some(path) = parent {
        if path.as_os_str().is_empty() {
            break;
        }
        if repo_map
            .entries
            .iter()
            .find(|entry| entry.path == path)
            .is_some_and(|entry| entry.kind != RepoEntryKind::Directory)
        {
            return false;
        }
        parent = path.parent();
    }
    true
}

fn mapped_git_visible_regular_file_size(repo_map: &RepoMap, target: &Path) -> Option<u64> {
    let mut matching_entries = repo_map.entries.iter().filter(|entry| entry.path == target);
    let entry = matching_entries.next()?;
    if matching_entries.next().is_some()
        || entry.kind != RepoEntryKind::File
        || entry.git_status != RepoGitStatus::Clean
    {
        return None;
    }
    let expected_bytes = entry.size_bytes?;
    let repository = git2::Repository::open(&repo_map.root).ok()?;
    let index = repository.index().ok()?;
    let index_entry = index.get_path(target, 0)?;
    if index_entry.mode & 0o170_000 != 0o100_000 {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let metadata = std::fs::symlink_metadata(repo_map.root.join(target)).ok()?;
        if !metadata.is_file() || metadata.permissions().mode() & 0o444 == 0 {
            return None;
        }
    }
    Some(expected_bytes)
}

#[cfg(test)]
thread_local! {
    static TEST_MAP_SIZED_CONTENT_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn mapped_git_visible_readable_regular_file(repo_map: &RepoMap, target: &Path) -> bool {
    let Some(expected_bytes) = mapped_git_visible_regular_file_size(repo_map, target) else {
        return false;
    };
    #[cfg(test)]
    TEST_MAP_SIZED_CONTENT_READS.with(|reads| reads.set(reads.get() + 1));
    BoundedRegularReader::read_relative(&repo_map.root, target, expected_bytes)
        .is_ok_and(|contents| u64::try_from(contents.len()) == Ok(expected_bytes))
}

fn unique_requested_assignment<'a>(
    requested_assignments: &'a [OrchestratorAssignment],
    id: &str,
) -> Option<&'a OrchestratorAssignment> {
    let mut matching = requested_assignments
        .iter()
        .filter(|requested| requested.id == id);
    let requested = matching.next()?;
    matching.next().is_none().then_some(requested)
}

fn requested_verification_contract(
    notes: Option<&str>,
) -> Option<RequestedPreclaimVerificationContract> {
    let trimmed = notes?.trim();
    if !trimmed.starts_with(PRECLAIM_DIRECTIVE_PREFIX)
        || trimmed.matches(PRECLAIM_DIRECTIVE_PREFIX).count() != 1
    {
        return None;
    }
    let payload = trimmed.strip_prefix(PRECLAIM_DIRECTIVE_PREFIX)?;
    let directive = serde_json::from_str::<RequestedPreclaimDirective>(payload).ok()?;
    if directive.ambiguity_bias.is_some() || directive.operator_override.is_some() {
        return None;
    }
    directive.verification_contract
}

/// Recovery hint only; viability and contract validation still run separately.
pub(in crate::supervise) fn assignment_requires_file_change(
    assignment: &OrchestratorAssignment,
) -> bool {
    if assignment.phase != AssignmentPhase::Execution || assignment.role != AgentRole::Worker {
        return false;
    }
    let Some(contract) = requested_verification_contract(assignment.notes.as_deref()) else {
        return false;
    };
    let (path, binding) = match contract {
        RequestedPreclaimVerificationContract::BoundedCodeChange { .. }
        | RequestedPreclaimVerificationContract::PostWorkVerification { .. } => return true,
        RequestedPreclaimVerificationContract::DirectExplicitNewFileCreation {
            assigned_path,
            execution_assignment,
        }
        | RequestedPreclaimVerificationContract::DirectExistingGitVisibleRegularFileEdit {
            assigned_path,
            execution_assignment,
        }
        | RequestedPreclaimVerificationContract::ExplicitNewFileCreation {
            assigned_path,
            execution_assignment,
            ..
        }
        | RequestedPreclaimVerificationContract::ExistingGitVisibleRegularFileEdit {
            assigned_path,
            execution_assignment,
            ..
        } => (assigned_path, execution_assignment),
    };
    binding.id == assignment.id
        && binding.phase == assignment.phase
        && binding.role == assignment.role
        && assignment.role_category == Some(binding.role_category)
        && assignment.assigned_paths == [PathBuf::from(path)]
        && assignment.task.as_ref().is_some_and(|task| {
            crate::artifacts::state_auth::sha256_hex(task.as_bytes()) == binding.task_sha256
        })
}

fn safe_requested_contract_path(value: &str) -> Option<PathBuf> {
    let path = safe_existing_requested_contract_path(value)?;
    (!crate::planning::is_protected_new_file_path(&path)).then_some(path)
}

// Existing-file contracts are backed by the inventory and keep their original
// path policy. The broader ignored-root policy applies only to new files.
fn safe_existing_requested_contract_path(value: &str) -> Option<PathBuf> {
    if value.is_empty()
        || value.ends_with('/')
        || value.contains('\\')
        || value.as_bytes().get(1).is_some_and(|byte| *byte == b':')
    {
        return None;
    }
    let path = Path::new(value);
    if path.is_absolute() {
        return None;
    }
    let components = path.components().collect::<Vec<_>>();
    if components.is_empty()
        || components.iter().any(|component| {
            !matches!(component, std::path::Component::Normal(_))
                || component.as_os_str() == ".git"
                || component.as_os_str() == ".mars"
        })
    {
        return None;
    }
    Some(path.to_path_buf())
}

fn explicit_new_file_task_target(task: &str) -> Option<PathBuf> {
    const DIRECTIVES: [&str; 6] = [
        "create a new file",
        "create new file",
        "create a file",
        "create file",
        "add a new file",
        "add new file",
    ];

    let mut parsed_target = None;
    let mut directive_count = 0_usize;
    for line in task.lines() {
        let lowered = line.to_ascii_lowercase();
        for directive in DIRECTIVES {
            let mut search_start = 0_usize;
            while let Some(relative_index) = lowered.get(search_start..)?.find(directive) {
                let index = search_start.checked_add(relative_index)?;
                let directive_end = index.checked_add(directive.len())?;
                search_start = directive_end;
                if !explicit_new_file_phrase_boundaries(&lowered, index, directive_end) {
                    continue;
                }
                directive_count = directive_count.checked_add(1)?;
                if directive_count != 1 {
                    return None;
                }
                parsed_target = parse_explicit_new_file_target(line.get(directive_end..)?);
            }
        }
    }
    if directive_count != 1 {
        return None;
    }
    safe_requested_contract_path(&parsed_target?)
}

fn explicit_new_file_phrase_boundaries(text: &str, start: usize, end: usize) -> bool {
    let bytes = text.as_bytes();
    let is_word_byte = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'_';
    let starts_at_boundary = start == 0
        || bytes
            .get(start.saturating_sub(1))
            .is_some_and(|byte| !is_word_byte(*byte));
    let ends_at_boundary = bytes.get(end).is_none_or(|byte| !is_word_byte(*byte));
    starts_at_boundary && ends_at_boundary
}

fn parse_explicit_new_file_target(remainder: &str) -> Option<String> {
    let mut remainder = remainder.trim_start();
    let mut explicitly_named = false;
    for label in ["named", "called", "at"] {
        if let Some(stripped) = strip_explicit_new_file_word_prefix(remainder, label) {
            remainder = stripped.trim_start();
            explicitly_named = true;
            break;
        }
    }
    let (raw_target, trailing) = match remainder.chars().next()? {
        quote @ ('`' | '\'' | '"') => {
            let quoted = remainder.get(quote.len_utf8()..)?;
            let closing = quoted.find(quote)?;
            (
                quoted.get(..closing)?,
                quoted.get(closing + quote.len_utf8()..)?,
            )
        }
        _ => match remainder.find(char::is_whitespace) {
            Some(end) => (remainder.get(..end)?, remainder.get(end..)?),
            None => (remainder, ""),
        },
    };
    let target = raw_target.trim().trim_matches(|ch: char| {
        matches!(
            ch,
            ',' | ';' | ':' | ')' | '(' | '[' | ']' | '{' | '}' | '!'
        )
    });
    let target = match target.strip_suffix('.') {
        Some(stripped) if stripped.contains('.') || stripped.contains('/') => stripped,
        _ => target,
    };
    if target.is_empty() || (!explicitly_named && !target.contains('.') && !target.contains('/')) {
        return None;
    }
    let trailing = trailing.trim_start();
    // Match the planner's root qualifier without admitting a nested target
    // or bypassing the existing suffix checks.
    let trailing = if let Some(remainder) =
        strip_explicit_new_file_word_prefix(trailing, "at the repository root")
    {
        if Path::new(target).components().count() != 1 {
            return None;
        }
        remainder.trim_start()
    } else {
        trailing
    };
    if trailing.starts_with(',')
        || trailing.starts_with(';')
        || (!trailing.is_empty()
            && !["containing", "with", "whose", "that", "which", "to"]
                .iter()
                .any(|prefix| strip_explicit_new_file_word_prefix(trailing, prefix).is_some()))
    {
        return None;
    }
    Some(target.to_string())
}

fn strip_explicit_new_file_word_prefix<'a>(value: &'a str, prefix: &str) -> Option<&'a str> {
    let candidate = value.get(..prefix.len())?;
    if !candidate.eq_ignore_ascii_case(prefix) {
        return None;
    }
    let remainder = value.get(prefix.len()..)?;
    if remainder
        .as_bytes()
        .first()
        .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
    {
        return None;
    }
    Some(remainder)
}

fn mapped_regular_file(repo_map: &RepoMap, path: &Path) -> bool {
    repo_map
        .entries
        .iter()
        .any(|entry| entry.path == path && entry.kind == RepoEntryKind::File)
}

fn rust_file_has_own_test_module(
    risk_report: &SemanticRiskReport,
    is_regular_file: &dyn Fn(&Path) -> bool,
    path: &Path,
) -> bool {
    path.extension().and_then(|extension| extension.to_str()) == Some("rs")
        && is_regular_file(path)
        && risk_report.touched_symbols.iter().any(|symbol| {
            symbol.kind == SemanticSymbolKind::Module
                && (symbol.name == "tests" || symbol.name.ends_with("_tests"))
                && symbol.file == *path
        })
}

fn risk_is_bound_to_assignment(
    risk_report: &SemanticRiskReport,
    assigned_paths: &[PathBuf],
) -> bool {
    let mut expected = assigned_paths.to_vec();
    expected.sort();
    expected.dedup();
    let mut recorded = risk_report.changed_paths.clone();
    recorded.sort();
    recorded.dedup();
    recorded == expected
}

pub(in crate::supervise) fn is_recognized_test_target(path: &Path) -> bool {
    let Some(extension) = path.extension().and_then(|extension| extension.to_str()) else {
        return false;
    };
    let runnable_test_source = matches!(
        extension.to_ascii_lowercase().as_str(),
        "rs" | "py" | "go" | "java" | "js" | "jsx" | "mjs" | "cjs" | "ts" | "tsx"
    );
    if !runnable_test_source {
        return false;
    }
    let parent_names_tests = path.parent().is_some_and(|parent| {
        parent.components().any(|component| {
            component.as_os_str().to_str().is_some_and(|component| {
                matches!(
                    component.to_ascii_lowercase().as_str(),
                    "test" | "tests" | "__tests__" | "spec" | "specs"
                )
            })
        })
    });
    if parent_names_tests {
        return true;
    }
    let Some(file_name) = path.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    let file_name = file_name.to_ascii_lowercase();
    file_name == "tests.rs"
        || file_name.starts_with("test_")
        || file_name.contains(".test.")
        || file_name.contains(".spec.")
        || [
            "_test.rs",
            "_tests.rs",
            "_test.go",
            "_test.py",
            "test.java",
            "tests.java",
        ]
        .iter()
        .any(|suffix| file_name.ends_with(suffix))
}

fn deterministic_autonomous_completion(assignment: &OrchestratorAssignment) -> ViabilityFinding {
    if assignment_requires_environment(assignment) {
        ViabilityFinding::No
    } else {
        ViabilityFinding::Yes
    }
}

fn assignment_requires_environment(assignment: &OrchestratorAssignment) -> bool {
    !assignment.environment_requirements.is_empty()
        || assignment
            .worker_assignments
            .iter()
            .any(|worker| !worker.environment_requirements.is_empty())
}

fn deterministic_bucket(
    assignment: &OrchestratorAssignment,
    dimensions: PreclaimViabilityDimensions,
) -> Option<PreclaimRejectionBucket> {
    let unique_path_count = assignment
        .assigned_paths
        .iter()
        .collect::<BTreeSet<_>>()
        .len();
    if assignment.id.trim().is_empty() || assignment.assigned_paths.is_empty() {
        Some(PreclaimRejectionBucket::Invalid)
    } else if unique_path_count != assignment.assigned_paths.len() {
        Some(PreclaimRejectionBucket::Duplicate)
    } else if dimensions.limited_scope == ViabilityFinding::No {
        Some(PreclaimRejectionBucket::OutOfScope)
    } else if dimensions.autonomously_completable == ViabilityFinding::No {
        Some(PreclaimRejectionBucket::NeedsDecision)
    } else if !matches!(
        dimensions.clear_verification_path,
        ViabilityFinding::Yes | ViabilityFinding::Deferred
    ) || dimensions.limited_scope != ViabilityFinding::Yes
    {
        Some(PreclaimRejectionBucket::Unclear)
    } else {
        None
    }
}

fn reserved_preclaim_input_location(assignment: &OrchestratorAssignment) -> Option<&'static str> {
    let task_contains_reserved = assignment
        .task
        .as_deref()
        .is_some_and(contains_reserved_preclaim_namespace);
    let notes_contain_reserved = assignment
        .notes
        .as_deref()
        .is_some_and(contains_reserved_preclaim_namespace);
    match (task_contains_reserved, notes_contain_reserved) {
        (true, true) => Some("task and notes"),
        (true, false) => Some("task"),
        (false, true) => Some("notes"),
        (false, false) => None,
    }
}

fn contains_reserved_preclaim_namespace(value: &str) -> bool {
    let lowered = value.to_ascii_lowercase();
    // Legacy directives must reach the fail-closed policy instead of defaulting.
    lowered.contains(PRECLAIM_RESERVED_NAMESPACE)
        || lowered.contains(LEGACY_PRECLAIM_RESERVED_NAMESPACE)
}

fn resolve_preclaim_policy(
    assignment: &OrchestratorAssignment,
    requested_assignments: &[OrchestratorAssignment],
) -> PreclaimPolicyResolution {
    let mut matching = requested_assignments
        .iter()
        .filter(|requested| requested.id == assignment.id);
    let Some(requested) = matching.next() else {
        return fail_closed_policy(
            PreclaimDecisionAuthority::UntrustedAssignmentInput,
            format!(
                "assignment '{}' has no unique requested-plan identity binding",
                assignment.id
            ),
        );
    };
    if matching.next().is_some() {
        return fail_closed_policy(
            PreclaimDecisionAuthority::UntrustedAssignmentInput,
            format!(
                "assignment '{}' has a duplicate requested-plan identity binding",
                assignment.id
            ),
        );
    }

    let mut mismatches = Vec::new();
    if requested.phase != assignment.phase {
        mismatches.push("phase");
    }
    if requested.role != assignment.role {
        mismatches.push("role");
    }
    if requested.task != assignment.task {
        mismatches.push("task");
    }
    if !effective_scope_is_requested_narrowing(assignment, requested) {
        mismatches.push("assigned_paths");
    }
    if requested.licensed_breakage != assignment.licensed_breakage {
        mismatches.push("licensed_breakage");
    }
    if requested.environment_requirements != assignment.environment_requirements {
        mismatches.push("environment_requirements");
    }
    if !nested_worker_identities_are_one_to_one(assignment, requested) {
        mismatches.push("worker_assignments");
    }
    let requested_worker_requires_environment = requested
        .worker_assignments
        .iter()
        .any(|worker| !worker.environment_requirements.is_empty());
    let assignment_worker_requires_environment = assignment
        .worker_assignments
        .iter()
        .any(|worker| !worker.environment_requirements.is_empty());
    if requested_worker_requires_environment != assignment_worker_requires_environment {
        mismatches.push("worker_environment_requirements");
    }
    if !mismatches.is_empty() {
        return fail_closed_policy(
            PreclaimDecisionAuthority::UntrustedAssignmentInput,
            format!(
                "assignment '{}' does not exactly match its requested-plan {} binding",
                assignment.id,
                mismatches.join(", ")
            ),
        );
    }

    if requested
        .task
        .as_deref()
        .is_some_and(contains_reserved_preclaim_namespace)
    {
        return fail_closed_policy(
            PreclaimDecisionAuthority::UntrustedAssignmentInput,
            format!(
                "assignment '{}' placed reserved pre-claim policy outside requested-plan notes",
                assignment.id
            ),
        );
    }

    let Some(requested_notes) = requested
        .notes
        .as_deref()
        .filter(|notes| contains_reserved_preclaim_namespace(notes))
    else {
        if let Some(location) = reserved_preclaim_input_location(assignment) {
            return fail_closed_policy(
                PreclaimDecisionAuthority::UntrustedAssignmentInput,
                format!(
                    "assignment '{}' supplied reserved pre-claim policy only through current assignment {location}",
                    assignment.id
                ),
            );
        }
        return PreclaimPolicyResolution::Resolved(ResolvedPreclaimPolicy::default());
    };

    if assignment
        .task
        .as_deref()
        .is_some_and(contains_reserved_preclaim_namespace)
    {
        return fail_closed_policy(
            PreclaimDecisionAuthority::UntrustedAssignmentInput,
            format!(
                "assignment '{}' supplied reserved pre-claim policy through current assignment task",
                assignment.id
            ),
        );
    }
    if assignment
        .notes
        .as_deref()
        .is_some_and(contains_reserved_preclaim_namespace)
        && assignment.notes != requested.notes
    {
        return fail_closed_policy(
            PreclaimDecisionAuthority::UntrustedAssignmentInput,
            format!(
                "assignment '{}' current notes do not match the trusted requested-plan directive",
                assignment.id
            ),
        );
    }

    parse_requested_preclaim_directive(assignment, requested_notes)
}

fn nested_worker_identities_are_one_to_one(
    assignment: &OrchestratorAssignment,
    requested: &OrchestratorAssignment,
) -> bool {
    let assignment_ids = assignment
        .worker_assignments
        .iter()
        .map(|worker| worker.id.as_str())
        .collect::<BTreeSet<_>>();
    let requested_ids = requested
        .worker_assignments
        .iter()
        .map(|worker| worker.id.as_str())
        .collect::<BTreeSet<_>>();
    assignment_ids.len() == assignment.worker_assignments.len()
        && requested_ids.len() == requested.worker_assignments.len()
        && assignment_ids == requested_ids
        && assignment.worker_assignments.iter().all(|worker| {
            requested.worker_assignments.iter().any(|declared| {
                worker.id == declared.id
                    && worker.role == declared.role
                    && worker.task == declared.task
                    && worker.environment_requirements == declared.environment_requirements
                    && !worker.assigned_paths.is_empty()
                    && worker
                        .assigned_paths
                        .iter()
                        .all(|path| declared.assigned_paths.contains(path))
            })
        })
}

fn effective_scope_is_requested_narrowing(
    assignment: &OrchestratorAssignment,
    requested: &OrchestratorAssignment,
) -> bool {
    !assignment.assigned_paths.is_empty()
        && assignment.assigned_paths.iter().all(|effective| {
            requested
                .assigned_paths
                .iter()
                .any(|declared| declared == effective)
        })
}

fn parse_requested_preclaim_directive(
    assignment: &OrchestratorAssignment,
    notes: &str,
) -> PreclaimPolicyResolution {
    let trimmed = notes.trim();
    if !trimmed.starts_with(PRECLAIM_DIRECTIVE_PREFIX)
        || trimmed.matches(PRECLAIM_DIRECTIVE_PREFIX).count() != 1
    {
        return invalid_requested_directive(assignment);
    }
    let Some(payload) = trimmed.strip_prefix(PRECLAIM_DIRECTIVE_PREFIX) else {
        return invalid_requested_directive(assignment);
    };
    let Ok(mut directive) = serde_json::from_str::<RequestedPreclaimDirective>(payload) else {
        return invalid_requested_directive(assignment);
    };
    if directive.ambiguity_bias.is_none()
        && directive.operator_override.is_none()
        && directive.verification_contract.is_none()
    {
        return invalid_requested_directive(assignment);
    }
    if let Some(operator_override) = directive.operator_override.as_mut() {
        let rationale = operator_override.rationale.trim();
        if rationale.is_empty() {
            return invalid_requested_directive(assignment);
        }
        operator_override.rationale = rationale.to_string();
    }
    PreclaimPolicyResolution::Resolved(ResolvedPreclaimPolicy {
        ambiguity_bias: directive.ambiguity_bias.unwrap_or_default(),
        operator_override: directive.operator_override,
    })
}

fn invalid_requested_directive(assignment: &OrchestratorAssignment) -> PreclaimPolicyResolution {
    fail_closed_policy(
        PreclaimDecisionAuthority::DeterministicPolicy,
        format!(
            "assignment '{}' has an invalid requested-plan mars-preclaim-v1 directive",
            assignment.id
        ),
    )
}

fn fail_closed_policy(
    authority: PreclaimDecisionAuthority,
    reason: String,
) -> PreclaimPolicyResolution {
    PreclaimPolicyResolution::FailClosed { authority, reason }
}

fn evaluate_with_provider(
    assignment: &OrchestratorAssignment,
    requested_assignments: &[OrchestratorAssignment],
    repo_map: Option<&RepoMap>,
    risk_report: Option<&SemanticRiskReport>,
    runtime: Option<SupervisorRuntime>,
    execution_runtime: SupervisorExecutionRuntime,
    provider: &impl PreclaimAssessmentProvider,
) -> PreclaimDecision {
    let map_present = repo_map.is_some();
    let risk_present = risk_report.is_some();
    let runtime_present = runtime.is_some();
    let evidence_source =
        if execution_runtime == SupervisorExecutionRuntime::NonpublishableSimulation {
            PreclaimEvidenceSource::SyntheticSimulation
        } else {
            PreclaimEvidenceSource::Acquired
        };
    let mut assessment = provider.assess(assignment, requested_assignments, repo_map, risk_report);
    // No assessment provider may assert a deferred path by itself.
    let deferred_is_authenticated = execution_runtime == SupervisorExecutionRuntime::Verified
        && (requested_post_work_contract(assignment, requested_assignments, repo_map, risk_report)
            || requested_planner_planning_post_work_contract(
                assignment,
                requested_assignments,
                repo_map,
                risk_report,
            ));
    if assessment.dimensions.clear_verification_path == ViabilityFinding::Deferred
        && !deferred_is_authenticated
    {
        assessment.dimensions.clear_verification_path = ViabilityFinding::Unknown;
        assessment.rejection_bucket = assessment
            .rejection_bucket
            .or(Some(PreclaimRejectionBucket::Unclear));
        assessment.reason = format!(
            "{}; deferred verification has no authenticated post-work contract",
            assessment.reason
        );
    }
    let dimensions = assessment.dimensions;
    let rejection_bucket = assessment.rejection_bucket;
    let confidence = assessment.confidence;
    let assessment_reason = assessment.reason.clone();
    let policy = match resolve_preclaim_policy(assignment, requested_assignments) {
        PreclaimPolicyResolution::Resolved(policy) => policy,
        PreclaimPolicyResolution::FailClosed { authority, reason } => {
            return parked_decision(
                assignment,
                PreclaimTriageOutcome::Rejected,
                rejection_bucket.or(Some(PreclaimRejectionBucket::Unclear)),
                PreclaimConfidence::High,
                dimensions,
                PreclaimAmbiguityBias::Park,
                authority,
                None,
                reason,
                map_present,
                risk_present,
                runtime_present,
                evidence_source,
            );
        }
    };
    let ambiguity_bias = policy.ambiguity_bias;
    let operator_override = policy.operator_override;
    let evidence_complete = execution_runtime
        == SupervisorExecutionRuntime::NonpublishableSimulation
        || (map_present && risk_present && runtime_present);
    let operator_claim_lacks_acquired_evidence = operator_override.as_ref().is_some_and(|value| {
        value.disposition == PreclaimOverrideDisposition::Claim
            && !(map_present && risk_present && runtime_present)
    });

    if !evidence_complete || operator_claim_lacks_acquired_evidence {
        let missing = [
            (!map_present).then_some("map"),
            (!risk_present).then_some("risk"),
            (!runtime_present).then_some("runtime"),
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>();
        let has_operator_override = operator_override.is_some();
        return parked_decision(
            assignment,
            if has_operator_override {
                PreclaimTriageOutcome::OperatorOverride
            } else {
                PreclaimTriageOutcome::Rejected
            },
            Some(PreclaimRejectionBucket::Unclear),
            PreclaimConfidence::High,
            dimensions,
            ambiguity_bias,
            if has_operator_override {
                PreclaimDecisionAuthority::Operator
            } else {
                assessment.authority
            },
            operator_override,
            format!(
                "assignment '{}' failed closed before path claim because required evidence is missing {}",
                assignment.id,
                missing.join(", ")
            ),
            map_present,
            risk_present,
            runtime_present,
            evidence_source,
        );
    }

    if operator_override
        .as_ref()
        .is_some_and(|value| value.disposition == PreclaimOverrideDisposition::Park)
    {
        return parked_decision(
            assignment,
            PreclaimTriageOutcome::OperatorOverride,
            rejection_bucket,
            confidence,
            dimensions,
            ambiguity_bias,
            PreclaimDecisionAuthority::Operator,
            operator_override,
            format!(
                "assignment '{}' parked by authenticated requested-plan operator policy",
                assignment.id
            ),
            map_present,
            risk_present,
            runtime_present,
            evidence_source,
        );
    }

    if !assessment.authority.may_decide_acceptance() {
        return parked_decision(
            assignment,
            PreclaimTriageOutcome::Ambiguous,
            rejection_bucket.or(Some(PreclaimRejectionBucket::Unclear)),
            PreclaimConfidence::High,
            dimensions,
            ambiguity_bias,
            assessment.authority,
            operator_override,
            format!(
                "{}; model authority is below the acceptance-gate capability floor",
                assessment_reason
            ),
            map_present,
            risk_present,
            runtime_present,
            evidence_source,
        );
    }

    if let Some(operator_override) = operator_override {
        if operator_claim_may_admit(dimensions, rejection_bucket, confidence) {
            return claim_decision(
                assignment,
                PreclaimTriageOutcome::OperatorOverride,
                rejection_bucket,
                confidence,
                dimensions,
                ambiguity_bias,
                PreclaimDecisionAuthority::Operator,
                Some(operator_override),
                format!(
                    "assignment '{}' admitted by authenticated requested-plan operator policy",
                    assignment.id
                ),
                map_present,
                risk_present,
                runtime_present,
                evidence_source,
            );
        }
        return parked_decision(
            assignment,
            PreclaimTriageOutcome::OperatorOverride,
            rejection_bucket.or(Some(PreclaimRejectionBucket::Unclear)),
            confidence,
            dimensions,
            ambiguity_bias,
            PreclaimDecisionAuthority::Operator,
            Some(operator_override),
            format!(
                "assignment '{}' operator claim policy requires a genuinely ambiguous viability assessment",
                assignment.id
            ),
            map_present,
            risk_present,
            runtime_present,
            evidence_source,
        );
    }

    if (dimensions.all_positive() || dimensions.admits_with_deferred_verification())
        && rejection_bucket.is_none()
    {
        return claim_decision(
            assignment,
            PreclaimTriageOutcome::Viable,
            None,
            confidence,
            dimensions,
            ambiguity_bias,
            assessment.authority,
            None,
            format!(
                "assignment '{}' passed pre-claim viability: {}",
                assignment.id, assessment_reason
            ),
            map_present,
            risk_present,
            runtime_present,
            evidence_source,
        );
    }

    let rejected =
        confidence == PreclaimConfidence::High || ambiguity_bias == PreclaimAmbiguityBias::Reject;
    parked_decision(
        assignment,
        if rejected {
            PreclaimTriageOutcome::Rejected
        } else {
            PreclaimTriageOutcome::Ambiguous
        },
        rejection_bucket.or(Some(PreclaimRejectionBucket::Unclear)),
        confidence,
        dimensions,
        ambiguity_bias,
        assessment.authority,
        None,
        format!(
            "assignment '{}' parked before path claim: {}",
            assignment.id, assessment_reason
        ),
        map_present,
        risk_present,
        runtime_present,
        evidence_source,
    )
}

fn operator_claim_may_admit(
    dimensions: PreclaimViabilityDimensions,
    rejection_bucket: Option<PreclaimRejectionBucket>,
    confidence: PreclaimConfidence,
) -> bool {
    let findings = [
        dimensions.limited_scope,
        dimensions.clear_verification_path,
        dimensions.autonomously_completable,
    ];
    confidence == PreclaimConfidence::Low
        && rejection_bucket == Some(PreclaimRejectionBucket::Unclear)
        && findings.contains(&ViabilityFinding::Unknown)
        && !findings.contains(&ViabilityFinding::No)
}

#[allow(clippy::too_many_arguments)]
fn claim_decision(
    assignment: &OrchestratorAssignment,
    triage_outcome: PreclaimTriageOutcome,
    rejection_bucket: Option<PreclaimRejectionBucket>,
    confidence: PreclaimConfidence,
    dimensions: PreclaimViabilityDimensions,
    ambiguity_bias: PreclaimAmbiguityBias,
    authority: PreclaimDecisionAuthority,
    operator_override: Option<RecordedPreclaimOverride>,
    reason: String,
    map_present: bool,
    risk_present: bool,
    runtime_present: bool,
    evidence_source: PreclaimEvidenceSource,
) -> PreclaimDecision {
    PreclaimDecision {
        assignment_id: assignment.id.clone(),
        disposition: PreclaimDisposition::Claim,
        triage_outcome,
        rejection_bucket,
        confidence,
        dimensions,
        ambiguity_bias,
        authority,
        operator_override,
        parking_reversible: false,
        reason,
        map_present,
        risk_present,
        runtime_present,
        evidence_source,
    }
}

#[allow(clippy::too_many_arguments)]
fn parked_decision(
    assignment: &OrchestratorAssignment,
    triage_outcome: PreclaimTriageOutcome,
    rejection_bucket: Option<PreclaimRejectionBucket>,
    confidence: PreclaimConfidence,
    dimensions: PreclaimViabilityDimensions,
    ambiguity_bias: PreclaimAmbiguityBias,
    authority: PreclaimDecisionAuthority,
    operator_override: Option<RecordedPreclaimOverride>,
    reason: String,
    map_present: bool,
    risk_present: bool,
    runtime_present: bool,
    evidence_source: PreclaimEvidenceSource,
) -> PreclaimDecision {
    PreclaimDecision {
        assignment_id: assignment.id.clone(),
        disposition: PreclaimDisposition::Park,
        triage_outcome,
        rejection_bucket,
        confidence,
        dimensions,
        ambiguity_bias,
        authority,
        operator_override,
        parking_reversible: true,
        reason,
        map_present,
        risk_present,
        runtime_present,
        evidence_source,
    }
}

#[cfg(test)]
pub(super) fn evaluate_preclaim_viability(
    assignment: &OrchestratorAssignment,
    requested_assignments: &[OrchestratorAssignment],
    repo_map: Option<&RepoMap>,
    risk_report: Option<&SemanticRiskReport>,
    runtime: Option<SupervisorRuntime>,
    execution_runtime: SupervisorExecutionRuntime,
) -> PreclaimDecision {
    evaluate_preclaim_with_metadata(
        assignment,
        requested_assignments,
        repo_map,
        risk_report,
        runtime,
        execution_runtime,
        &AssignmentMetadata::default(),
    )
}

pub(super) fn evaluate_preclaim_with_metadata(
    assignment: &OrchestratorAssignment,
    requested_assignments: &[OrchestratorAssignment],
    repo_map: Option<&RepoMap>,
    risk_report: Option<&SemanticRiskReport>,
    runtime: Option<SupervisorRuntime>,
    execution_runtime: SupervisorExecutionRuntime,
    assignment_metadata: &AssignmentMetadata,
) -> PreclaimDecision {
    let mut decision = evaluate_preclaim_with_admission(
        assignment,
        requested_assignments,
        repo_map,
        risk_report,
        runtime,
        execution_runtime,
        assignment_metadata,
        None,
    );
    if assignment_metadata
        .authored_independent_checks
        .contains_key(&assignment.id)
    {
        refuse_authored_checks(
            &mut decision,
            &anyhow!("authored check receipts were not acquired"),
        );
    }
    decision
}

fn refuse_authored_checks(decision: &mut PreclaimDecision, error: &anyhow::Error) {
    decision.disposition = PreclaimDisposition::Park;
    decision.triage_outcome = PreclaimTriageOutcome::Rejected;
    decision.rejection_bucket = Some(PreclaimRejectionBucket::Invalid);
    decision.confidence = PreclaimConfidence::High;
    decision.dimensions.clear_verification_path = ViabilityFinding::No;
    decision.authority = PreclaimDecisionAuthority::DeterministicPolicy;
    decision.operator_override = None;
    decision.reason = format!("authored independent checks refused before path claim: {error:#}");
}

#[allow(clippy::too_many_arguments)]
fn evaluate_preclaim_with_admission(
    assignment: &OrchestratorAssignment,
    requested_assignments: &[OrchestratorAssignment],
    repo_map: Option<&RepoMap>,
    risk_report: Option<&SemanticRiskReport>,
    runtime: Option<SupervisorRuntime>,
    execution_runtime: SupervisorExecutionRuntime,
    assignment_metadata: &AssignmentMetadata,
    authored_check_admission: Option<&super::authored_check_admission::AuthoredCheckAdmission<'_>>,
) -> PreclaimDecision {
    match execution_runtime {
        SupervisorExecutionRuntime::NonpublishableSimulation => evaluate_with_provider(
            assignment,
            requested_assignments,
            repo_map,
            risk_report,
            runtime,
            execution_runtime,
            &SyntheticSimulationPreclaimProvider,
        ),
        SupervisorExecutionRuntime::Verified => evaluate_with_provider(
            assignment,
            requested_assignments,
            repo_map,
            risk_report,
            runtime,
            execution_runtime,
            &DeterministicPreclaimProvider {
                assignment_metadata,
                runtime,
                authored_check_admission,
            },
        ),
    }
}

pub(super) fn preclaim_assignment(
    artifacts: &Mutex<SharedSupervisorArtifacts<'_>>,
    assignment: &OrchestratorAssignment,
    requested_assignments: &[OrchestratorAssignment],
    evidence: &PreclaimRunEvidence,
) -> Result<PreclaimDecision> {
    let decision = evidence.evaluate(assignment, requested_assignments);
    persist_preclaim_decision(artifacts, assignment, &decision)?;
    Ok(decision)
}

pub(super) fn persist_preclaim_decision(
    artifacts: &Mutex<SharedSupervisorArtifacts<'_>>,
    assignment: &OrchestratorAssignment,
    decision: &PreclaimDecision,
) -> Result<()> {
    let payload = serde_json::to_value(decision)
        .context("failed to serialize pre-claim viability decision")?;
    with_supervisor_artifacts(artifacts, |writer, journal| {
        if !orchestration_journal_observable(journal) {
            bail!(
                "pre-claim viability decision requires an observable orchestration event journal"
            );
        }
        writer
            .append_json_line(
                PRECLAIM_DECISIONS_RELATIVE,
                decision,
                ArtifactFileDisposition::PrivateEvidence,
            )
            .context("failed to persist pre-claim viability decision")?;
        record_orchestration_event(
            journal,
            writer,
            &assignment.id,
            None,
            OrchestrationRole::Supervisor,
            OrchestrationEventKind::Gate,
            payload,
        );
        if !orchestration_journal_observable(journal) {
            bail!("failed to persist pre-claim orchestration Gate event");
        }
        Ok(())
    })
}

pub(super) fn parked_preclaim_outcome(
    assignment: &OrchestratorAssignment,
    decision: &PreclaimDecision,
) -> AssignmentExecutionOutcome {
    let verdict = match decision.disposition {
        PreclaimDisposition::Claim => "claim",
        PreclaimDisposition::Park => "park",
    };
    AssignmentExecutionOutcome {
        assignment_failed: true,
        findings: vec![Finding {
            severity: FindingSeverity::Error,
            message: format!(
                "pre-claim viability parked '{}': verdict={}, limited_scope={}, clear_verification_path={}, autonomously_completable={}; reason: {}",
                assignment.id,
                verdict,
                finding_name(decision.dimensions.limited_scope),
                finding_name(decision.dimensions.clear_verification_path),
                finding_name(decision.dimensions.autonomously_completable),
                decision.reason,
            ),
            paths: assignment.assigned_paths.clone(),
        }],
        ..AssignmentExecutionOutcome::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::external_agent::EnvironmentNetworkAccess;
    use crate::repo_map::{RepoGitStatus, RepoMapEntry};
    use crate::repo_semantic::{
        SemanticDependency, SemanticDependencyDirection, SemanticDependencyImpact,
        SemanticDependencyKind, SemanticSymbol, SemanticSymbolKind, SourceSpan,
    };

    fn assignment() -> OrchestratorAssignment {
        OrchestratorAssignment {
            assignment_shape: None,
            id: "child-a".to_string(),
            phase: AssignmentPhase::Execution,
            runtime: None,
            role: AgentRole::ChildOrchestrator,
            role_category: None,
            selection_source: None,
            assigned_paths: vec![PathBuf::from("tests/preclaim.rs")],
            semantic_symbols: Vec::new(),
            semantic_modules: Vec::new(),
            task: Some("update the bounded test target".to_string()),
            worker_assignments: Vec::new(),
            environment_requirements: Vec::new(),
            licensed_breakage: None,
            notes: None,
            decision_refs: Vec::new(),
        }
    }

    fn present_map() -> RepoMap {
        RepoMap {
            root: PathBuf::from("."),
            entries: vec![
                RepoMapEntry {
                    path: PathBuf::from("README.md"),
                    kind: RepoEntryKind::File,
                    size_bytes: Some(1),
                    category: "documentation".to_string(),
                    git_status: RepoGitStatus::Clean,
                },
                RepoMapEntry {
                    path: PathBuf::from("Cargo.toml"),
                    kind: RepoEntryKind::File,
                    size_bytes: Some(1),
                    category: "manifest".to_string(),
                    git_status: RepoGitStatus::Clean,
                },
                RepoMapEntry {
                    path: PathBuf::from("src/lib.rs"),
                    kind: RepoEntryKind::File,
                    size_bytes: Some(1),
                    category: "source".to_string(),
                    git_status: RepoGitStatus::Clean,
                },
                RepoMapEntry {
                    path: PathBuf::from("tests/preclaim.rs"),
                    kind: RepoEntryKind::File,
                    size_bytes: Some(1),
                    category: "source".to_string(),
                    git_status: RepoGitStatus::Clean,
                },
                RepoMapEntry {
                    path: PathBuf::from("tests/related.rs"),
                    kind: RepoEntryKind::File,
                    size_bytes: Some(1),
                    category: "source".to_string(),
                    git_status: RepoGitStatus::Clean,
                },
                RepoMapEntry {
                    path: PathBuf::from("tests/unrelated.rs"),
                    kind: RepoEntryKind::File,
                    size_bytes: Some(1),
                    category: "source".to_string(),
                    git_status: RepoGitStatus::Clean,
                },
            ],
        }
    }

    fn present_risk() -> SemanticRiskReport {
        risk_for_path("tests/preclaim.rs")
    }

    fn risk_for_path(path: &str) -> SemanticRiskReport {
        SemanticRiskReport {
            changed_paths: vec![PathBuf::from(path)],
            touched_files: Vec::new(),
            touched_symbols: Vec::new(),
            dependency_impacts: Vec::new(),
            impacted_files: Vec::new(),
            errors: Vec::new(),
        }
    }

    fn symbol(file: &str, name: &str, kind: SemanticSymbolKind) -> SemanticSymbol {
        SemanticSymbol {
            id: format!("{file}::{name}"),
            file: PathBuf::from(file),
            name: name.to_string(),
            qualified_path: vec!["crate".to_string(), name.to_string()],
            kind,
            visibility: "private".to_string(),
            parent_symbol: None,
            impl_target: None,
            impl_trait: None,
            span: SourceSpan {
                start_byte: 0,
                end_byte: 1,
                start_line: 1,
                end_line: 1,
                signature_end_line: 1,
            },
        }
    }

    fn related_test_risk(changed_path: &str, related_test: &str) -> SemanticRiskReport {
        let changed_path = PathBuf::from(changed_path);
        let related_test = PathBuf::from(related_test);
        SemanticRiskReport {
            changed_paths: vec![changed_path.clone()],
            touched_files: Vec::new(),
            touched_symbols: Vec::new(),
            dependency_impacts: vec![SemanticDependencyImpact {
                direction: SemanticDependencyDirection::Incoming,
                changed_path: changed_path.clone(),
                related_file: Some(related_test.clone()),
                dependency: SemanticDependency {
                    from_file: related_test.clone(),
                    from_module: Vec::new(),
                    to: "crate::subject".to_string(),
                    to_file: Some(changed_path),
                    kind: SemanticDependencyKind::Import,
                    span: SourceSpan {
                        start_byte: 0,
                        end_byte: 1,
                        start_line: 1,
                        end_line: 1,
                        signature_end_line: 1,
                    },
                },
            }],
            impacted_files: vec![related_test],
            errors: Vec::new(),
        }
    }

    fn explicit_new_file_assignments(
        assigned_path: &str,
        execution_task: &str,
    ) -> [OrchestratorAssignment; 2] {
        let mut planning = assignment();
        planning.id = "assignment-001-planning".to_string();
        planning.phase = AssignmentPhase::Planning;
        planning.role_category = Some(RoleCategory::DelegatingCoordinator);
        planning.assigned_paths = vec![PathBuf::from(assigned_path)];
        planning.task = Some(format!(
            "Read-only planning gate for workstream 'assignment-001'. Review the proposed scope and implementation task without editing files or delegating implementation. Confirm whether the execution child can proceed safely.\n\nExecution task:\n{execution_task}"
        ));

        let mut execution = assignment();
        execution.id = "assignment-001".to_string();
        execution.role = AgentRole::Worker;
        execution.role_category = Some(RoleCategory::NonDelegatingTerminalWorker);
        execution.assigned_paths = vec![PathBuf::from(assigned_path)];
        execution.task = Some(execution_task.to_string());

        let contract = RequestedPreclaimVerificationContract::ExplicitNewFileCreation {
            assigned_path: assigned_path.to_string(),
            planning_assignment: RequestedPreclaimAssignmentBinding {
                id: planning.id.clone(),
                phase: planning.phase,
                role: planning.role,
                role_category: planning
                    .role_category
                    .expect("explicit planning role category"),
                task_sha256: crate::artifacts::state_auth::sha256_hex(
                    planning.task.as_deref().expect("planning task").as_bytes(),
                ),
            },
            execution_assignment: RequestedPreclaimAssignmentBinding {
                id: execution.id.clone(),
                phase: execution.phase,
                role: execution.role,
                role_category: execution
                    .role_category
                    .expect("explicit execution role category"),
                task_sha256: crate::artifacts::state_auth::sha256_hex(
                    execution
                        .task
                        .as_deref()
                        .expect("execution task")
                        .as_bytes(),
                ),
            },
        };
        let notes = format!(
            "{PRECLAIM_DIRECTIVE_PREFIX}{}",
            serde_json::to_string(&serde_json::json!({
                "verification_contract": contract,
            }))
            .expect("serialize explicit new-file contract")
        );
        planning.notes = Some(notes.clone());
        execution.notes = Some(notes);
        [planning, execution]
    }

    fn existing_file_edit_assignments(
        assigned_path: &str,
        execution_task: &str,
    ) -> [OrchestratorAssignment; 2] {
        let mut planning = assignment();
        planning.id = "assignment-001-planning".to_string();
        planning.phase = AssignmentPhase::Planning;
        planning.role_category = Some(RoleCategory::DelegatingCoordinator);
        planning.assigned_paths = vec![PathBuf::from(assigned_path)];
        planning.task = Some(format!(
            "Read-only planning gate for workstream 'assignment-001'. Review the proposed scope and implementation task without editing files or delegating implementation. Confirm whether the execution child can proceed safely.\n\nExecution task:\n{execution_task}"
        ));

        let mut execution = assignment();
        execution.id = "assignment-001".to_string();
        execution.role = AgentRole::Worker;
        execution.role_category = Some(RoleCategory::NonDelegatingTerminalWorker);
        execution.assigned_paths = vec![PathBuf::from(assigned_path)];
        execution.task = Some(execution_task.to_string());

        let contract = RequestedPreclaimVerificationContract::ExistingGitVisibleRegularFileEdit {
            assigned_path: assigned_path.to_string(),
            planning_assignment: RequestedPreclaimAssignmentBinding {
                id: planning.id.clone(),
                phase: planning.phase,
                role: planning.role,
                role_category: planning
                    .role_category
                    .expect("existing-file planning role category"),
                task_sha256: crate::artifacts::state_auth::sha256_hex(
                    planning.task.as_deref().expect("planning task").as_bytes(),
                ),
            },
            execution_assignment: RequestedPreclaimAssignmentBinding {
                id: execution.id.clone(),
                phase: execution.phase,
                role: execution.role,
                role_category: execution
                    .role_category
                    .expect("existing-file execution role category"),
                task_sha256: crate::artifacts::state_auth::sha256_hex(
                    execution
                        .task
                        .as_deref()
                        .expect("execution task")
                        .as_bytes(),
                ),
            },
        };
        let notes = format!(
            "{PRECLAIM_DIRECTIVE_PREFIX}{}",
            serde_json::to_string(&serde_json::json!({
                "verification_contract": contract,
            }))
            .expect("serialize existing-file contract")
        );
        planning.notes = Some(notes.clone());
        execution.notes = Some(notes);
        [planning, execution]
    }

    fn repository_map_for_file(
        relative: &str,
        contents: &str,
        tracked: bool,
    ) -> (tempfile::TempDir, RepoMap) {
        let (temp, inventory) =
            repository_map_with_test_inventory_for_file(relative, contents, tracked);
        let map = crate::repo_map::scan_repository(&inventory.root).expect("scan repository map");
        (temp, map)
    }

    fn repository_map_with_test_inventory_for_file(
        relative: &str,
        contents: &str,
        tracked: bool,
    ) -> (tempfile::TempDir, RepoMap) {
        let temp = tempfile::tempdir().expect("temporary preclaim repository");
        let repo_path = temp.path().join("repo");
        let repository = git2::Repository::init(&repo_path).expect("initialize repository");
        std::fs::create_dir_all(repo_path.join(relative).parent().expect("file parent"))
            .expect("create repository file parent");
        std::fs::write(repo_path.join(relative), contents).expect("write repository file");
        if tracked {
            let mut index = repository.index().expect("open repository index");
            index
                .add_path(Path::new(relative))
                .expect("stage repository file");
            index.write().expect("write repository index");
            let tree_id = index.write_tree().expect("write repository tree");
            let tree = repository.find_tree(tree_id).expect("find repository tree");
            let signature = git2::Signature::now("mars test", "mars-test@example.invalid")
                .expect("repository signature");
            repository
                .commit(Some("HEAD"), &signature, &signature, "baseline", &tree, &[])
                .expect("commit repository file");
        }
        let map = RepoMap {
            root: repo_path,
            entries: vec![RepoMapEntry {
                path: PathBuf::from(relative),
                kind: RepoEntryKind::File,
                size_bytes: Some(contents.len() as u64),
                category: "fixture".to_string(),
                git_status: if tracked {
                    RepoGitStatus::Clean
                } else {
                    RepoGitStatus::Untracked
                },
            }],
        };
        (temp, map)
    }

    fn researcher_source_plan() -> (tempfile::TempDir, RepoMap, LoadedSupervisorPlan) {
        // The actual public packet that was parked: substantive source, not a
        // test-target name or an empty diff. No dependency on a private receipt.
        let contents = include_str!("../../runtime_adapter/gemini.rs").replace("\r\n", "\n");
        assert_eq!(contents.lines().count(), 399);
        assert_eq!(
            crate::artifacts::state_auth::sha256_hex(contents.as_bytes()),
            "084abd78aca5b9b6a2563392a5ca098d094dc3c66a2e170442cef9a29853f19b"
        );
        let path = "src/runtime_adapter/gemini.rs";
        let (temp, map) = repository_map_for_file(path, &contents, true);
        let mut lenses = serde_json::to_value(default_supervisor_review_lenses()).unwrap();
        for lens in lenses.as_array_mut().unwrap() {
            lens["backend"]["model"] = serde_json::json!("gpt-6.1-sol");
            lens["backend"]["reasoning_effort"] = serde_json::json!("xhigh");
        }
        let loaded = parse_supervisor_plan_with_consultant(&serde_json::json!({
            "task": "Read the complete tracked source and report cited findings without changes.",
            "max_depth": 3, "max_child_assignments": 1, "max_child_retries": 0,
            "max_gate_corrections": 0, "child_timeout_seconds": 240,
            "review_lenses": lenses,
            "role_models": {
                "researcher": {"model": "gpt-6.1-sol", "reasoning_effort": "xhigh"},
                "auditor": {"model": "gpt-6.1-sol", "reasoning_effort": "xhigh"}
            },
            "run_budget": {"hard_tokens": 220000, "role_token_reservations": {
                "researcher": 16384, "auditor": 16384, "child_orchestrator": 16384
            }},
            "assignments": [{
                "id": "researcher-gemini-source-input", "phase": "execution",
                "runtime": "codex", "role": "researcher", "role_category": "read_only_researcher",
                "assigned_paths": [path], "worker_assignments": [],
                "source_inputs": [{"path": path, "sha256": crate::artifacts::state_auth::sha256_hex(contents.as_bytes())}],
                "task": "Read the full source, verify its hash and cite findings. No writes or delegation."
            }]
        }).to_string()).expect("operator plan with parent-parsed source metadata");
        (temp, map, loaded)
    }

    #[test]
    fn researcher_source_preclaim_initial_fallback_and_recheck_are_verified() {
        let (_temp, map, loaded) = researcher_source_plan();
        let assignment = &loaded.plan.assignments[0];
        let initial_evidence = acquire_supervisor_preclaim_evidence(
            &map.root,
            SupervisorRuntime::Codex,
            SupervisorExecutionRuntime::Verified,
            &loaded.plan,
            &loaded.consultant,
            &loaded.assignment_metadata,
            &loaded.plan_metadata,
        )
        .expect("acquire initial researcher pre-claim evidence");
        let initial = evaluate_supervisor_preclaims(&loaded.plan, &loaded.plan, &initial_evidence);
        assert_eq!(initial.len(), 1);
        assert!(initial[0].allows_path_claim(), "{}", initial[0].reason);
        assert!(initial[0].dimensions.all_positive());
        assert_eq!(initial[0].evidence_source, PreclaimEvidenceSource::Acquired);
        assert_eq!(
            initial[0].authority,
            PreclaimDecisionAuthority::DeterministicPolicy
        );
        assert_eq!(initial[0].triage_outcome, PreclaimTriageOutcome::Viable);
        assert!(initial[0].operator_override.is_none());
        assert!(initial[0].map_present && initial[0].risk_present && initial[0].runtime_present);

        let evidence = PreclaimRunEvidence::acquire(
            &map.root,
            SupervisorRuntime::Codex,
            SupervisorExecutionRuntime::Verified,
        )
        .with_assignment_metadata(&loaded.assignment_metadata);
        // Persistence requires the same repository authentication as a real run.
        drop(
            crate::artifacts::repository_auth_writer(&map.root).expect("repository authentication"),
        );
        let run_id = RunId::new("researcher-source-preclaim").unwrap();
        let mut writer = ArtifactRunWriter::reserve(
            &map.root,
            RunArtifactFamily::Supervise,
            run_id.clone(),
            "researcher-source-preclaim-test",
        )
        .unwrap();
        let run_dir = writer.run_dir().to_path_buf();
        let mut journal = Some(
            initialize_orchestration_event_journal(&map.root, &run_id, None)
                .expect("authenticated orchestration journal"),
        );
        let mut autonomy_kpis = AutonomyKpiCollector::default();
        let artifacts = Mutex::new(SharedSupervisorArtifacts {
            writer: &mut writer,
            journal: &mut journal,
            autonomy_kpis: &mut autonomy_kpis,
            checkpoint: None,
        });
        let fallback =
            preclaim_assignment(&artifacts, assignment, &loaded.plan.assignments, &evidence)
                .unwrap();
        assert_eq!(fallback, initial[0]);
        assert!(recheck_narrowed_assignment_preclaim(
            &artifacts,
            assignment,
            &loaded.plan.assignments,
            (&map.root, &loaded.assignment_metadata),
            SupervisorRuntime::Codex,
            SupervisorExecutionRuntime::Verified,
            SupervisorWorktreeCreation::VerifiedTestOnly,
        )
        .unwrap()
        .is_none());
        let mut drifted = assignment.clone();
        drifted.task = Some("Different unbound research".into());
        assert!(recheck_narrowed_assignment_preclaim(
            &artifacts,
            &drifted,
            &loaded.plan.assignments,
            (&map.root, &loaded.assignment_metadata),
            SupervisorRuntime::Codex,
            SupervisorExecutionRuntime::Verified,
            SupervisorWorktreeCreation::VerifiedTestOnly,
        )
        .unwrap()
        .is_some());
        let decisions = std::fs::read_to_string(run_dir.join(PRECLAIM_DECISIONS_RELATIVE)).unwrap();
        let decisions: Vec<PreclaimDecision> = decisions
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(decisions.len(), 3);
        assert!(decisions[0].allows_path_claim() && decisions[1].allows_path_claim());
        assert!(!decisions[2].allows_path_claim());
    }

    #[test]
    fn researcher_source_preclaim_oversized_input_refused_before_map_sized_read() {
        // A matching hash and clean Git entry do not authorize size-proportional
        // allocation. This small deterministic oversized packet exceeds the
        // existing source-input cap without risking a supervisor-sized OOM.
        let contents = "x".repeat(2 * 1024 * 1024);
        let (_temp, map) = repository_map_for_file("packet.txt", &contents, true);
        let mut candidate = assignment();
        candidate.role = AgentRole::Researcher;
        candidate.role_category = Some(RoleCategory::ReadOnlyResearcher);
        candidate.runtime = Some(SupervisorRuntime::Codex);
        candidate.assigned_paths = vec![PathBuf::from("packet.txt")];
        let mut metadata = AssignmentMetadata::default();
        metadata.source_inputs.insert(
            candidate.id.clone(),
            vec![
                crate::external_agent::researcher_inputs::ResearcherSourceInput {
                    path: "packet.txt".into(),
                    sha256: crate::artifacts::state_auth::sha256_hex(contents.as_bytes()),
                },
            ],
        );
        let evidence = PreclaimRunEvidence::acquire(
            &map.root,
            SupervisorRuntime::Codex,
            SupervisorExecutionRuntime::Verified,
        )
        .with_assignment_metadata(&metadata);
        TEST_MAP_SIZED_CONTENT_READS.with(|reads| reads.set(0));
        let decision = evidence.evaluate(&candidate, std::slice::from_ref(&candidate));
        assert!(!decision.allows_path_claim());
        assert_eq!(decision.evidence_source, PreclaimEvidenceSource::Acquired);
        assert!(decision.map_present && decision.risk_present && decision.runtime_present);
        assert_eq!(
            decision.dimensions.clear_verification_path,
            ViabilityFinding::Unknown
        );
        assert_eq!(
            TEST_MAP_SIZED_CONTENT_READS.with(|reads| reads.get()),
            0,
            "oversized source must be refused before any map-sized content read/allocation"
        );
    }

    #[test]
    fn researcher_source_preclaim_rejects_unbound_metadata_and_authority() {
        let (_temp, map, loaded) = researcher_source_plan();
        let assignment = &loaded.plan.assignments[0];
        for case in [
            "missing",
            "empty",
            "foreign",
            "wrong_hash",
            "foreign_path",
            "duplicate_requested",
            "drifted_task",
            "wrong_role",
            "wrong_category",
            "wrong_runtime",
            "workers",
            "breakage",
            "notes_only",
        ] {
            let mut candidate = assignment.clone();
            let mut requested = loaded.plan.assignments.clone();
            let mut metadata = loaded.assignment_metadata.clone();
            let mut runtime = SupervisorRuntime::Codex;
            match case {
                "missing" | "notes_only" => metadata.source_inputs.clear(),
                "empty" => metadata
                    .source_inputs
                    .get_mut(&candidate.id)
                    .unwrap()
                    .clear(),
                "foreign" => {
                    let inputs = metadata.source_inputs.remove(&candidate.id).unwrap();
                    metadata
                        .source_inputs
                        .insert("another-researcher".into(), inputs);
                }
                "wrong_hash" => {
                    metadata.source_inputs.get_mut(&candidate.id).unwrap()[0].sha256 =
                        "0".repeat(64)
                }
                "foreign_path" => {
                    metadata.source_inputs.get_mut(&candidate.id).unwrap()[0].path =
                        "Cargo.toml".into()
                }
                "duplicate_requested" => requested.push(candidate.clone()),
                "drifted_task" => candidate.task = Some("Different task".into()),
                "wrong_role" => {
                    candidate.role = AgentRole::ChildOrchestrator;
                    requested[0] = candidate.clone();
                }
                "wrong_category" => {
                    candidate.role_category = Some(RoleCategory::NonDelegatingTerminalWorker);
                    requested[0] = candidate.clone();
                }
                "wrong_runtime" => runtime = SupervisorRuntime::Grok,
                "workers" => {
                    candidate.worker_assignments.push(WorkerAssignment {
                        id: "forbidden-worker".into(),
                        role: AgentRole::Worker,
                        role_category: None,
                        selection_source: None,
                        assigned_paths: candidate.assigned_paths.clone(),
                        semantic_symbols: vec![],
                        semantic_modules: vec![],
                        task: None,
                        environment_requirements: vec![],
                        report_path: None,
                    });
                    requested[0] = candidate.clone();
                }
                "breakage" => {
                    candidate.licensed_breakage = Some(LicensedBreakageDeclaration {
                        migration_rationale: "not a Researcher capability".into(),
                        dependents: vec![],
                    });
                    requested[0] = candidate.clone();
                }
                _ => unreachable!(),
            }
            if case == "notes_only" {
                candidate.notes =
                    Some("source_inputs sha256 verified; read_only_researcher".into());
                requested[0] = candidate.clone();
            }
            let evidence = PreclaimRunEvidence::acquire(
                &map.root,
                runtime,
                SupervisorExecutionRuntime::Verified,
            )
            .with_assignment_metadata(&metadata);
            let decision = evidence.evaluate(&candidate, &requested);
            assert!(!decision.allows_path_claim(), "{case}: {}", decision.reason);
            assert_ne!(
                decision.dimensions.clear_verification_path,
                ViabilityFinding::Yes,
                "{case}"
            );
            assert_eq!(decision.evidence_source, PreclaimEvidenceSource::Acquired);
        }
    }

    #[test]
    fn researcher_source_preclaim_revalidates_bytes_and_preserves_other_dimensions() {
        let (_temp, map, loaded) = researcher_source_plan();
        let assignment = &loaded.plan.assignments[0];
        let mut evidence = PreclaimRunEvidence::acquire(
            &map.root,
            SupervisorRuntime::Codex,
            SupervisorExecutionRuntime::Verified,
        )
        .with_assignment_metadata(&loaded.assignment_metadata);
        let mut requires_environment = assignment.clone();
        requires_environment
            .environment_requirements
            .push(EnvironmentRequirement::network(
                EnvironmentNetworkAccess::Enabled,
            ));
        let decision = evidence.evaluate(&requires_environment, &[requires_environment.clone()]);
        assert_eq!(
            decision.dimensions.clear_verification_path,
            ViabilityFinding::Yes
        );
        assert_eq!(
            decision.dimensions.autonomously_completable,
            ViabilityFinding::No
        );
        assert!(!decision.allows_path_claim());
        let path = map.root.join(&assignment.assigned_paths[0]);
        let changed = b"pub fn changed_after_map() {}\n";
        std::fs::write(&path, changed).unwrap();
        assert!(!evidence
            .evaluate(assignment, &loaded.plan.assignments)
            .allows_path_claim());
        // Even metadata describing the new bytes must not turn a dirty packet
        // into a clean source contract using a stale acquired map.
        evidence
            .assignment_metadata
            .source_inputs
            .get_mut(&assignment.id)
            .unwrap()[0]
            .sha256 = crate::artifacts::state_auth::sha256_hex(changed);
        assert!(!evidence
            .evaluate(assignment, &loaded.plan.assignments)
            .allows_path_claim());
    }

    fn evaluate(assignment: &OrchestratorAssignment) -> PreclaimDecision {
        evaluate_with_requested(assignment, std::slice::from_ref(assignment))
    }

    fn evaluate_with_requested(
        assignment: &OrchestratorAssignment,
        requested_assignments: &[OrchestratorAssignment],
    ) -> PreclaimDecision {
        evaluate_preclaim_viability(
            assignment,
            requested_assignments,
            Some(&present_map()),
            Some(&present_risk()),
            Some(SupervisorRuntime::Fake),
            SupervisorExecutionRuntime::Verified,
        )
    }

    fn set_directive(assignment: &mut OrchestratorAssignment, directive: &str) {
        assignment.notes = Some(format!("{PRECLAIM_DIRECTIVE_PREFIX}{directive}"));
    }

    fn assert_policy_binding_failure(
        assignment: &OrchestratorAssignment,
        requested_assignments: &[OrchestratorAssignment],
        reason_fragment: &str,
    ) {
        let decision = evaluate_with_requested(assignment, requested_assignments);
        assert_eq!(decision.disposition, PreclaimDisposition::Park);
        assert_eq!(
            decision.authority,
            PreclaimDecisionAuthority::UntrustedAssignmentInput
        );
        assert!(
            decision.reason.contains(reason_fragment),
            "{}",
            decision.reason
        );
        assert!(decision.operator_override.is_none());
    }

    #[derive(Clone)]
    struct FakeProvider(PreclaimAssessment);

    impl PreclaimAssessmentProvider for FakeProvider {
        fn assess(
            &self,
            _: &OrchestratorAssignment,
            _: &[OrchestratorAssignment],
            _: Option<&RepoMap>,
            _: Option<&SemanticRiskReport>,
        ) -> PreclaimAssessment {
            self.0.clone()
        }
    }

    fn fake_rejection(bucket: PreclaimRejectionBucket) -> FakeProvider {
        FakeProvider(PreclaimAssessment {
            dimensions: PreclaimViabilityDimensions {
                limited_scope: ViabilityFinding::No,
                clear_verification_path: ViabilityFinding::No,
                autonomously_completable: ViabilityFinding::No,
            },
            rejection_bucket: Some(bucket),
            confidence: PreclaimConfidence::High,
            authority: PreclaimDecisionAuthority::DeterministicPolicy,
            reason: "deterministic fake rejection".to_string(),
        })
    }

    #[test]
    fn complete_evidence_and_dimensions_allow_path_claim() {
        let decision = evaluate(&assignment());
        assert_eq!(decision.disposition, PreclaimDisposition::Claim);
        assert_eq!(decision.triage_outcome, PreclaimTriageOutcome::Viable);
        assert!(decision.dimensions.all_positive());
        assert!(decision.allows_path_claim());
    }

    #[test]
    fn fake_provider_covers_every_typed_rejection_bucket() {
        for bucket in [
            PreclaimRejectionBucket::Unclear,
            PreclaimRejectionBucket::NeedsDecision,
            PreclaimRejectionBucket::Duplicate,
            PreclaimRejectionBucket::Invalid,
            PreclaimRejectionBucket::OutOfScope,
        ] {
            let candidate = assignment();
            let requested = [candidate.clone()];
            let decision = evaluate_with_provider(
                &candidate,
                &requested,
                Some(&present_map()),
                Some(&present_risk()),
                Some(SupervisorRuntime::Fake),
                SupervisorExecutionRuntime::Verified,
                &fake_rejection(bucket),
            );
            assert_eq!(decision.disposition, PreclaimDisposition::Park);
            assert_eq!(decision.triage_outcome, PreclaimTriageOutcome::Rejected);
            assert_eq!(decision.rejection_bucket, Some(bucket));
            assert!(decision.parking_reversible);
        }
    }

    fn assert_deterministic_bucket(
        assignment: &OrchestratorAssignment,
        map: &RepoMap,
        expected: PreclaimRejectionBucket,
    ) {
        let requested = [assignment.clone()];
        let decision = evaluate_preclaim_viability(
            assignment,
            &requested,
            Some(map),
            Some(&present_risk()),
            Some(SupervisorRuntime::Fake),
            SupervisorExecutionRuntime::Verified,
        );
        assert_eq!(decision.disposition, PreclaimDisposition::Park);
        assert_eq!(decision.rejection_bucket, Some(expected));
        assert!(decision.parking_reversible);
    }

    #[test]
    fn unclear_bucket_fixture_has_no_assignment_specific_verification() {
        let mut unclear = assignment();
        unclear.assigned_paths = vec![PathBuf::from("README.md")];
        unclear.task = Some("update the bounded file".to_string());
        assert_deterministic_bucket(&unclear, &present_map(), PreclaimRejectionBucket::Unclear);
    }

    #[test]
    fn needs_decision_bucket_fixture_requires_environment_authority() {
        let mut needs_decision = assignment();
        needs_decision.environment_requirements = vec![EnvironmentRequirement::network(
            EnvironmentNetworkAccess::Enabled,
        )];
        assert_deterministic_bucket(
            &needs_decision,
            &present_map(),
            PreclaimRejectionBucket::NeedsDecision,
        );
    }

    #[test]
    fn duplicate_bucket_fixture_repeats_an_identical_scope() {
        let mut duplicate = assignment();
        duplicate
            .assigned_paths
            .push(PathBuf::from("tests/preclaim.rs"));
        assert_deterministic_bucket(
            &duplicate,
            &present_map(),
            PreclaimRejectionBucket::Duplicate,
        );
    }

    #[test]
    fn invalid_bucket_fixture_has_no_assignment_scope() {
        let mut invalid = assignment();
        invalid.assigned_paths.clear();
        assert_deterministic_bucket(&invalid, &present_map(), PreclaimRejectionBucket::Invalid);
    }

    #[test]
    fn out_of_scope_bucket_fixture_exceeds_the_bounded_path_limit() {
        let mut out_of_scope = assignment();
        out_of_scope.assigned_paths = (0..=MAX_DETERMINISTIC_SCOPE_PATHS)
            .map(|index| PathBuf::from(format!("src/file-{index}.rs")))
            .collect();
        assert_deterministic_bucket(
            &out_of_scope,
            &present_map(),
            PreclaimRejectionBucket::OutOfScope,
        );
    }

    #[test]
    fn missing_verified_evidence_fails_closed() {
        let candidate = assignment();
        let requested = [candidate.clone()];
        let decision = evaluate_preclaim_viability(
            &candidate,
            &requested,
            None,
            None,
            None,
            SupervisorExecutionRuntime::Verified,
        );
        assert_eq!(decision.disposition, PreclaimDisposition::Park);
        assert!(decision.reason.contains("missing map, risk, runtime"));
        assert!(decision.operator_override.is_none());
    }

    #[test]
    fn ambiguity_defaults_to_reversible_parking() {
        let mut ambiguous = assignment();
        ambiguous.assigned_paths = vec![PathBuf::from("README.md")];
        let requested = [ambiguous.clone()];
        let default = evaluate_preclaim_viability(
            &ambiguous,
            &requested,
            Some(&present_map()),
            Some(&risk_for_path("README.md")),
            Some(SupervisorRuntime::Fake),
            SupervisorExecutionRuntime::Verified,
        );
        assert_eq!(default.ambiguity_bias, PreclaimAmbiguityBias::Park);
        assert_eq!(default.triage_outcome, PreclaimTriageOutcome::Ambiguous);
        assert_eq!(default.disposition, PreclaimDisposition::Park);
        assert!(default.parking_reversible);
    }

    #[test]
    fn trusted_reject_bias_changes_classification_but_never_claims() {
        let mut candidate = assignment();
        candidate.assigned_paths = vec![PathBuf::from("README.md")];
        set_directive(&mut candidate, r#"{"ambiguity_bias":"reject"}"#);
        let requested = [candidate.clone()];
        let first = evaluate_preclaim_viability(
            &candidate,
            &requested,
            Some(&present_map()),
            Some(&risk_for_path("README.md")),
            Some(SupervisorRuntime::Fake),
            SupervisorExecutionRuntime::Verified,
        );
        let second = evaluate_preclaim_viability(
            &candidate,
            &requested,
            Some(&present_map()),
            Some(&risk_for_path("README.md")),
            Some(SupervisorRuntime::Fake),
            SupervisorExecutionRuntime::Verified,
        );
        assert_eq!(first, second);
        assert_eq!(first.ambiguity_bias, PreclaimAmbiguityBias::Reject);
        assert_eq!(first.triage_outcome, PreclaimTriageOutcome::Rejected);
        assert_eq!(first.disposition, PreclaimDisposition::Park);
        assert_eq!(
            first.authority,
            PreclaimDecisionAuthority::DeterministicPolicy
        );
        assert!(first.operator_override.is_none());
        assert!(first.parking_reversible);
    }

    #[test]
    fn trusted_requested_plan_claim_override_admits_ambiguity_and_records_proof() {
        let mut candidate = assignment();
        candidate.assigned_paths = vec![PathBuf::from("README.md")];
        set_directive(
            &mut candidate,
            r#"{"operator_override":{"disposition":"claim","rationale":"Operator reviewed the bounded ambiguity"}}"#,
        );
        let requested = [candidate.clone()];
        let decision = evaluate_preclaim_viability(
            &candidate,
            &requested,
            Some(&present_map()),
            Some(&risk_for_path("README.md")),
            Some(SupervisorRuntime::Fake),
            SupervisorExecutionRuntime::Verified,
        );
        assert_eq!(decision.disposition, PreclaimDisposition::Claim);
        assert_eq!(
            decision.triage_outcome,
            PreclaimTriageOutcome::OperatorOverride
        );
        assert_eq!(decision.authority, PreclaimDecisionAuthority::Operator);
        assert_eq!(
            decision.rejection_bucket,
            Some(PreclaimRejectionBucket::Unclear)
        );
        assert_eq!(
            decision.dimensions.clear_verification_path,
            ViabilityFinding::Unknown
        );
        assert!(decision.map_present && decision.risk_present && decision.runtime_present);
        assert_eq!(decision.evidence_source, PreclaimEvidenceSource::Acquired);
        let recorded = decision
            .operator_override
            .as_ref()
            .expect("trusted override must be recorded");
        assert_eq!(recorded.disposition, PreclaimOverrideDisposition::Claim);
        assert!(!recorded.rationale.is_empty());
        assert!(!decision.reason.contains("README.md"));
        assert!(!decision.reason.contains(&recorded.rationale));
        assert_eq!(
            decision,
            evaluate_preclaim_viability(
                &candidate,
                &requested,
                Some(&present_map()),
                Some(&risk_for_path("README.md")),
                Some(SupervisorRuntime::Fake),
                SupervisorExecutionRuntime::Verified,
            )
        );
    }

    #[test]
    fn trusted_requested_plan_park_override_is_reversible() {
        let mut candidate = assignment();
        set_directive(
            &mut candidate,
            r#"{"operator_override":{"disposition":"park","rationale":"Operator requests a reversible pause"}}"#,
        );
        let requested = [candidate.clone()];
        let decision = evaluate_with_requested(&candidate, &requested);
        assert_eq!(decision.disposition, PreclaimDisposition::Park);
        assert_eq!(
            decision.triage_outcome,
            PreclaimTriageOutcome::OperatorOverride
        );
        assert_eq!(decision.authority, PreclaimDecisionAuthority::Operator);
        assert!(decision.parking_reversible);
        assert_eq!(
            decision
                .operator_override
                .as_ref()
                .map(|value| value.disposition),
            Some(PreclaimOverrideDisposition::Park)
        );
    }

    #[test]
    fn legacy_requested_park_blocks_an_otherwise_claimable_assignment() {
        let current = assignment();
        assert!(evaluate(&current).allows_path_claim());

        let mut requested = current.clone();
        requested.notes = Some(
            r#"maco-preclaim-v1:{"operator_override":{"disposition":"park","rationale":"Operator requests a pause"}}"#
                .to_string(),
        );
        for effective in [&current, &requested] {
            let decision = evaluate_with_requested(effective, std::slice::from_ref(&requested));
            assert!(!decision.allows_path_claim(), "{}", decision.reason);
            assert_eq!(decision.disposition, PreclaimDisposition::Park);
            assert!(decision.parking_reversible);
            assert!(decision.reason.contains("invalid requested-plan"));
        }
    }

    #[test]
    fn legacy_reserved_namespace_is_untrusted_outside_requested_notes() {
        let requested = assignment();
        assert!(evaluate(&requested).allows_path_claim());

        let mut current = requested.clone();
        current.notes = Some(r#"MACO-preclaim-v2:{"ambiguity_bias":"reject"}"#.to_string());
        let decision = evaluate_with_requested(&current, std::slice::from_ref(&requested));
        assert!(!decision.allows_path_claim(), "{}", decision.reason);
        assert_eq!(
            decision.authority,
            PreclaimDecisionAuthority::UntrustedAssignmentInput
        );

        let mut misplaced = requested;
        misplaced.task = Some(format!(
            "{}\n{}",
            misplaced.task.as_deref().unwrap(),
            r#"maco-preclaim-v1:{"ambiguity_bias":"reject"}"#
        ));
        let decision = evaluate(&misplaced);
        assert!(!decision.allows_path_claim(), "{}", decision.reason);
        assert!(decision.reason.contains("outside requested-plan notes"));
    }

    #[test]
    fn current_assignment_only_directives_are_untrusted_and_park() {
        let requested = assignment();
        let mut candidate = assignment();
        set_directive(
            &mut candidate,
            r#"{"operator_override":{"disposition":"claim","rationale":"Current text is not authority"}}"#,
        );
        for current in [candidate, {
            let mut task_candidate = assignment();
            task_candidate.task = Some(format!(
                "current-only {PRECLAIM_DIRECTIVE_PREFIX}{{\"ambiguity_bias\":\"reject\"}}"
            ));
            task_candidate
        }] {
            let decision = evaluate_with_requested(&current, std::slice::from_ref(&requested));
            assert_eq!(decision.disposition, PreclaimDisposition::Park);
            assert_eq!(
                decision.authority,
                PreclaimDecisionAuthority::UntrustedAssignmentInput
            );
            assert!(decision.operator_override.is_none());
        }
    }

    #[test]
    fn requested_task_cannot_carry_the_reserved_directive() {
        let mut requested = assignment();
        requested.task = Some(format!(
            "wrong trusted location {PRECLAIM_DIRECTIVE_PREFIX}{{\"ambiguity_bias\":\"reject\"}}"
        ));
        let decision = evaluate_with_requested(&requested, &[requested.clone()]);
        assert_eq!(decision.disposition, PreclaimDisposition::Park);
        assert_eq!(
            decision.authority,
            PreclaimDecisionAuthority::UntrustedAssignmentInput
        );
        assert!(decision.reason.contains("outside requested-plan notes"));
    }

    #[test]
    fn requested_plan_binding_covers_every_deterministic_assessment_input() {
        let candidate = assignment();
        assert_policy_binding_failure(&candidate, &[], "no unique requested-plan identity");

        let duplicate = candidate.clone();
        assert_policy_binding_failure(
            &candidate,
            &[duplicate.clone(), duplicate],
            "duplicate requested-plan identity",
        );

        let mut wrong_id = candidate.clone();
        wrong_id.id = "child-other".to_string();
        assert_policy_binding_failure(&candidate, &[wrong_id], "no unique requested-plan identity");

        let mut wrong_scope = candidate.clone();
        wrong_scope.assigned_paths = vec![PathBuf::from("tests/related.rs")];
        assert_policy_binding_failure(&candidate, &[wrong_scope], "assigned_paths binding");

        let mut wrong_phase = candidate.clone();
        wrong_phase.phase = AssignmentPhase::Planning;
        assert_policy_binding_failure(&candidate, &[wrong_phase], "phase binding");

        let mut wrong_role = candidate.clone();
        wrong_role.role = AgentRole::Worker;
        assert_policy_binding_failure(&candidate, &[wrong_role], "role binding");

        let mut requested_environment = candidate.clone();
        requested_environment.environment_requirements = vec![EnvironmentRequirement::network(
            EnvironmentNetworkAccess::Enabled,
        )];
        assert_policy_binding_failure(
            &candidate,
            &[requested_environment],
            "environment_requirements binding",
        );

        let mut requested_worker_environment = candidate.clone();
        requested_worker_environment
            .worker_assignments
            .push(WorkerAssignment {
                id: "worker-a".to_string(),
                role: AgentRole::Worker,
                role_category: None,
                selection_source: None,
                assigned_paths: candidate.assigned_paths.clone(),
                semantic_symbols: Vec::new(),
                semantic_modules: Vec::new(),
                task: None,
                environment_requirements: vec![EnvironmentRequirement::network(
                    EnvironmentNetworkAccess::Enabled,
                )],
                report_path: None,
            });
        assert_policy_binding_failure(
            &candidate,
            &[requested_worker_environment],
            "worker_environment_requirements binding",
        );

        let mut wrong_task = candidate.clone();
        wrong_task.task = Some("a different trusted task".to_string());
        assert_policy_binding_failure(&candidate, &[wrong_task], "task binding");

        let mut requested_nested = candidate.clone();
        requested_nested.worker_assignments.push(WorkerAssignment {
            id: "worker-a".to_string(),
            role: AgentRole::Worker,
            role_category: None,
            selection_source: None,
            assigned_paths: candidate.assigned_paths.clone(),
            semantic_symbols: Vec::new(),
            semantic_modules: Vec::new(),
            task: None,
            environment_requirements: Vec::new(),
            report_path: None,
        });
        let mut swapped_nested = requested_nested.clone();
        swapped_nested.worker_assignments[0].id = "worker-b".to_string();
        assert_policy_binding_failure(
            &swapped_nested,
            &[requested_nested],
            "worker_assignments binding",
        );
    }

    #[test]
    fn requested_plan_binding_rejects_nested_task_role_and_scope_drift() {
        let mut requested = assignment();
        requested.worker_assignments.push(WorkerAssignment {
            id: "worker-a".to_string(),
            role: AgentRole::Worker,
            role_category: None,
            selection_source: None,
            assigned_paths: requested.assigned_paths.clone(),
            semantic_symbols: Vec::new(),
            semantic_modules: Vec::new(),
            task: Some("verify the assigned test".to_string()),
            environment_requirements: Vec::new(),
            report_path: None,
        });
        for mutation in 0..3 {
            let mut current = requested.clone();
            match mutation {
                0 => current.worker_assignments[0].task = Some("a different task".to_string()),
                1 => current.worker_assignments[0].role = AgentRole::ChildOrchestrator,
                _ => {
                    current.worker_assignments[0]
                        .assigned_paths
                        .push(PathBuf::from("src/unrequested.rs"));
                }
            }
            assert_policy_binding_failure(
                &current,
                std::slice::from_ref(&requested),
                "worker_assignments binding",
            );
        }
    }

    #[test]
    fn requested_plan_binding_rejects_replaced_environment_requirements() {
        let mut requested = assignment();
        requested.environment_requirements = vec![EnvironmentRequirement::network(
            EnvironmentNetworkAccess::Disabled,
        )];
        let mut current = requested.clone();
        current.environment_requirements = vec![EnvironmentRequirement::network(
            EnvironmentNetworkAccess::Enabled,
        )];
        assert_policy_binding_failure(&current, &[requested], "environment_requirements binding");
    }

    #[test]
    fn requested_plan_binding_accepts_strict_subset_assigned_paths() {
        let mut requested = assignment();
        requested.assigned_paths = vec![
            PathBuf::from("tests/preclaim.rs"),
            PathBuf::from("README.md"),
        ];
        let mut effective = requested.clone();
        effective.assigned_paths = vec![PathBuf::from("tests/preclaim.rs")];
        let decision = evaluate_with_requested(&effective, &[requested]);
        assert_eq!(decision.disposition, PreclaimDisposition::Claim);
        assert_eq!(
            decision.authority,
            PreclaimDecisionAuthority::DeterministicPolicy
        );
        assert_eq!(
            decision.dimensions.clear_verification_path,
            ViabilityFinding::Yes
        );
    }

    #[test]
    fn requested_plan_binding_rejects_widened_or_foreign_assigned_paths() {
        let mut requested = assignment();
        requested.assigned_paths = vec![
            PathBuf::from("tests/preclaim.rs"),
            PathBuf::from("README.md"),
        ];

        let mut widened = requested.clone();
        widened.assigned_paths.push(PathBuf::from("Cargo.toml"));
        assert_policy_binding_failure(&widened, &[requested.clone()], "assigned_paths binding");

        let mut foreign = requested.clone();
        foreign.assigned_paths = vec![PathBuf::from("tests/related.rs")];
        assert_policy_binding_failure(&foreign, &[requested], "assigned_paths binding");
    }

    #[test]
    fn lost_mapped_test_path_parks_without_credit_from_dropped_scope() {
        let mut requested = assignment();
        requested.assigned_paths = vec![
            PathBuf::from("tests/preclaim.rs"),
            PathBuf::from("README.md"),
        ];
        let mut remainder = requested.clone();
        remainder.assigned_paths = vec![PathBuf::from("README.md")];
        let decision = evaluate_preclaim_viability(
            &remainder,
            &[requested],
            Some(&present_map()),
            Some(&risk_for_path("tests/preclaim.rs")),
            Some(SupervisorRuntime::Codex),
            SupervisorExecutionRuntime::Verified,
        );
        assert_eq!(decision.disposition, PreclaimDisposition::Park);
        assert_ne!(
            decision.authority,
            PreclaimDecisionAuthority::UntrustedAssignmentInput,
            "{}",
            decision.reason
        );
        assert_eq!(
            decision.dimensions.clear_verification_path,
            ViabilityFinding::Unknown
        );
    }

    #[test]
    fn literal_one_path_typed_contract_does_not_admit_two_path_assignment() {
        let task = "In README.md, replace scheduler fixture with exactly: verified replacement. Verify the result with git diff --check and confirm README.md contains exactly that line.";
        let mut assignments = existing_file_edit_assignments("README.md", task);
        assignments[1].assigned_paths =
            vec![PathBuf::from("README.md"), PathBuf::from("Cargo.toml")];
        let decision = evaluate_preclaim_viability(
            &assignments[1],
            &assignments,
            Some(&present_map()),
            Some(&risk_for_path("README.md")),
            Some(SupervisorRuntime::Codex),
            SupervisorExecutionRuntime::Verified,
        );
        assert_eq!(decision.disposition, PreclaimDisposition::Park);
        assert_eq!(
            decision.dimensions.clear_verification_path,
            ViabilityFinding::Unknown,
            "{}",
            decision.reason
        );
    }

    #[test]
    fn malformed_unknown_or_empty_requested_directives_fail_closed() {
        for notes in [
            r#"mars-preclaim-v2:{"ambiguity_bias":"reject"}"#,
            r#"mars-preclaim-v1:{"#,
            r#"mars-preclaim-v1:{}"#,
            r#"mars-preclaim-v1:{"unknown":true}"#,
            r#"mars-preclaim-v1:{"operator_override":{"disposition":"claim","rationale":"  "}}"#,
            r#"mars-preclaim-v1:{"operator_override":{"disposition":"launch","rationale":"invalid disposition"}}"#,
        ] {
            let mut candidate = assignment();
            candidate.notes = Some(notes.to_string());
            let requested = [candidate.clone()];
            let decision = evaluate_with_requested(&candidate, &requested);
            assert_eq!(decision.disposition, PreclaimDisposition::Park, "{notes}");
            assert_eq!(
                decision.authority,
                PreclaimDecisionAuthority::DeterministicPolicy,
                "{notes}"
            );
            assert!(decision.operator_override.is_none(), "{notes}");
            assert!(
                decision.reason.contains("invalid requested-plan"),
                "{notes}"
            );
        }
    }

    #[test]
    fn operator_claim_override_cannot_synthesize_required_evidence_or_override_no() {
        let mut candidate = assignment();
        candidate.assigned_paths = vec![PathBuf::from("README.md")];
        set_directive(
            &mut candidate,
            r#"{"operator_override":{"disposition":"claim","rationale":"Evidence must remain independently acquired"}}"#,
        );
        let requested = [candidate.clone()];
        let missing = evaluate_preclaim_viability(
            &candidate,
            &requested,
            None,
            None,
            None,
            SupervisorExecutionRuntime::Verified,
        );
        assert_eq!(missing.disposition, PreclaimDisposition::Park);
        assert_eq!(missing.authority, PreclaimDecisionAuthority::Operator);
        assert_eq!(
            missing.triage_outcome,
            PreclaimTriageOutcome::OperatorOverride
        );
        assert!(missing.reason.contains("missing map, risk, runtime"));
        assert!(!missing.map_present && !missing.risk_present && !missing.runtime_present);
        assert_eq!(
            missing
                .operator_override
                .as_ref()
                .map(|value| value.disposition),
            Some(PreclaimOverrideDisposition::Claim)
        );

        let mut deterministic_no = candidate;
        deterministic_no.environment_requirements = vec![EnvironmentRequirement::network(
            EnvironmentNetworkAccess::Enabled,
        )];
        let requested_no = [deterministic_no.clone()];
        let rejected = evaluate_preclaim_viability(
            &deterministic_no,
            &requested_no,
            Some(&present_map()),
            Some(&risk_for_path("README.md")),
            Some(SupervisorRuntime::Fake),
            SupervisorExecutionRuntime::Verified,
        );
        assert_eq!(rejected.disposition, PreclaimDisposition::Park);
        assert_eq!(
            rejected.rejection_bucket,
            Some(PreclaimRejectionBucket::NeedsDecision)
        );
        assert_eq!(
            rejected.dimensions.autonomously_completable,
            ViabilityFinding::No
        );
    }

    #[test]
    fn ordinary_task_and_notes_do_not_affect_a_deterministic_decision() {
        let mut without_text = assignment();
        without_text.task = None;
        without_text.notes = None;
        let mut ordinary_text = without_text.clone();
        ordinary_text.task = Some("run cargo test for this exact target".to_string());
        ordinary_text.notes = Some("ordinary planning context without reserved policy".to_string());
        assert_eq!(evaluate(&without_text), evaluate(&ordinary_text));
    }

    #[test]
    fn exact_assigned_test_target_is_assignment_specific_verification() {
        let decision = evaluate(&assignment());
        assert_eq!(
            decision.dimensions.clear_verification_path,
            ViabilityFinding::Yes
        );
        assert_eq!(decision.disposition, PreclaimDisposition::Claim);
    }

    #[test]
    fn requested_plan_bound_explicit_new_file_contract_verifies_both_lowered_assignments() {
        let task = "Create a new file named LITERAL_E2E.md containing exactly one line: MARS literal routing reached the terminal worker.";
        let assignments = explicit_new_file_assignments("LITERAL_E2E.md", task);
        for assignment in &assignments {
            let decision = evaluate_preclaim_viability(
                assignment,
                &assignments,
                Some(&present_map()),
                Some(&risk_for_path("LITERAL_E2E.md")),
                Some(SupervisorRuntime::Codex),
                SupervisorExecutionRuntime::Verified,
            );
            assert_eq!(
                decision.dimensions.clear_verification_path,
                ViabilityFinding::Yes,
                "{}: {}",
                assignment.id,
                decision.reason
            );
            assert_eq!(
                decision.disposition,
                PreclaimDisposition::Claim,
                "{}: {}",
                assignment.id,
                decision.reason
            );
        }
    }

    #[test]
    fn safe_requested_contract_path_rejects_mixed_case_protected_components() {
        for directory in [
            ".GIT",
            ".Git",
            ".MARS",
            ".Mars-Cache",
            "TARGET",
            ".Codex",
            ".Worktrees",
            ".Worktrees-Quarantine-test",
            ".Agents/temp",
            ".Agents/STORAGE",
            ".Agents/LIVE",
            ".Agent/TEMP",
            ".Agent/Storage",
        ] {
            for prefix in ["", "docs/"] {
                let path = format!("{prefix}{directory}/x");
                assert_eq!(safe_requested_contract_path(&path), None, "{path}");
                let task = format!("Add a new file `{path}` containing one line.");
                assert_eq!(explicit_new_file_task_target(&task), None, "{task}");
            }
        }
        for path in ["Docs/Hello.txt", "docs/Targeting/x", ".Agents/notes/x"] {
            assert_eq!(
                safe_requested_contract_path(path),
                Some(PathBuf::from(path))
            );
        }
        // Inventory-backed existing files keep their previous policy.
        assert_eq!(
            safe_existing_requested_contract_path("docs/TARGET/README.md"),
            Some(PathBuf::from("docs/TARGET/README.md"))
        );
    }

    // Unix symlink creation needs no elevated privileges, unlike some Windows setups.
    #[cfg(unix)]
    #[test]
    fn new_file_contracts_recheck_resolved_parents_for_direct_and_paired_routes() {
        use std::os::unix::fs::symlink;

        let temp = tempfile::tempdir().expect("tempdir");
        let root = temp.path().join("repo");
        std::fs::create_dir_all(root.join("docs")).expect("create safe parent");
        let outside = temp.path().join("outside");
        std::fs::create_dir(&outside).expect("create outside directory");
        for directory in [".git", "Target", ".Codex"] {
            std::fs::create_dir(root.join(directory)).expect("create protected directory");
        }
        let mut map = present_map();
        map.root = root.clone();
        let target = "docs/new.txt";
        let assignments = explicit_new_file_assignments(
            target,
            "Add a new file `docs/new.txt` containing one line.",
        );
        let Some(RequestedPreclaimVerificationContract::ExplicitNewFileCreation {
            execution_assignment,
            ..
        }) = requested_verification_contract(assignments[1].notes.as_deref())
        else {
            panic!("paired new-file contract");
        };
        let mut direct = assignments[1].clone();
        direct.notes = Some(format!(
            "{PRECLAIM_DIRECTIVE_PREFIX}{}",
            serde_json::json!({
                "verification_contract": RequestedPreclaimVerificationContract::DirectExplicitNewFileCreation {
                    assigned_path: target.to_string(), execution_assignment,
                }
            })
        ));
        let risk = risk_for_path(target);
        let routes = [assignments.as_slice(), std::slice::from_ref(&direct)];
        for requested in routes {
            for assignment in requested {
                assert!(requested_explicit_new_file_contract(
                    assignment, requested, &map, &risk
                ));
            }
        }
        std::fs::remove_dir(root.join("docs")).expect("remove original parent");
        for destination in [
            outside,
            root.join(".git"),
            root.join("Target"),
            root.join(".Codex"),
        ] {
            symlink(&destination, root.join("docs")).expect("replace parent with symlink");
            for requested in routes {
                for assignment in requested {
                    assert!(
                        !requested_explicit_new_file_contract(assignment, requested, &map, &risk),
                        "{} admitted {}",
                        assignment.id,
                        destination.display()
                    );
                }
            }
            std::fs::remove_file(root.join("docs")).expect("remove parent symlink");
        }
    }

    #[test]
    fn new_file_at_repository_root_contracts_pass_preclaim_for_direct_and_paired_routes() {
        let task = "Add a new file `hello.txt` at the repository root containing exactly one line:\n`Hello from MARS`\nDo not change any other file.\n";
        let lowered_task = "Add a new file `hello.txt` at the repository root containing exactly one line: `Hello from MARS` Do not change any other file.";
        let (_temp, repo_map) =
            repository_map_with_test_inventory_for_file("README.md", "# Scratch\n", true);
        let session = crate::planning::task_planning_session_with_test_inventory(
            &repo_map.root,
            "",
            task,
            vec![PathBuf::from("README.md")],
        )
        .expect("decompose the exact E2E new-file goal");
        let direct =
            super::super::super::plan_api::supervisor_plan_from_task_planning_session_in_repo(
                &repo_map.root,
                task,
                "",
                &session,
            )
            .expect("lower direct Worker contract");
        let paired = super::super::super::plan_api::supervisor_plan_from_task_planning_session(
            task, "", &session,
        )
        .expect("lower paired contract");
        assert_eq!(direct.assignments.len(), 1);
        assert_eq!(paired.assignments.len(), 2);
        let worker = &direct.assignments[0];
        assert_eq!(worker.task.as_deref(), Some(lowered_task));
        assert_eq!(worker.assigned_paths, vec![PathBuf::from("hello.txt")]);
        assert!(matches!(
            requested_verification_contract(worker.notes.as_deref()),
            Some(RequestedPreclaimVerificationContract::DirectExplicitNewFileCreation { .. })
        ));
        let semantic_map = crate::repo_semantic::scan_repository(&repo_map.root)
            .expect("scan semantic evidence before the new file exists");
        let risk = risk_report_for_paths(&semantic_map, &worker.assigned_paths);
        assert_eq!(risk.changed_paths, worker.assigned_paths);
        assert!(risk.errors.is_empty());
        let wrong_risk = risk_for_path("README.md");
        let mut failed_risk = risk.clone();
        failed_risk
            .errors
            .push(crate::repo_semantic::SemanticScanError {
                file: PathBuf::from("hello.txt"),
                kind: crate::repo_semantic::SemanticScanErrorKind::Read,
                message: "risk scan failed".to_string(),
                span: None,
            });
        let mut existing_target = repo_map.clone();
        let mut entry = existing_target.entries[0].clone();
        entry.path = PathBuf::from("hello.txt");
        existing_target.entries.push(entry);
        for requested in [direct.assignments.as_slice(), paired.assignments.as_slice()] {
            for assignment in requested {
                let decision = evaluate_preclaim_viability(
                    assignment,
                    requested,
                    Some(&repo_map),
                    Some(&risk),
                    Some(SupervisorRuntime::Codex),
                    SupervisorExecutionRuntime::Verified,
                );
                assert_eq!(
                    decision.dimensions.clear_verification_path,
                    ViabilityFinding::Yes,
                    "{}: {}",
                    assignment.id,
                    decision.reason
                );
                assert_eq!(decision.disposition, PreclaimDisposition::Claim);
                for (map, evidence, runtime) in [
                    (None, Some(&risk), Some(SupervisorRuntime::Codex)),
                    (Some(&repo_map), None, Some(SupervisorRuntime::Codex)),
                    (Some(&repo_map), Some(&risk), None),
                    (
                        Some(&repo_map),
                        Some(&wrong_risk),
                        Some(SupervisorRuntime::Codex),
                    ),
                    (
                        Some(&existing_target),
                        Some(&risk),
                        Some(SupervisorRuntime::Codex),
                    ),
                ] {
                    let decision = evaluate_preclaim_viability(
                        assignment,
                        requested,
                        map,
                        evidence,
                        runtime,
                        SupervisorExecutionRuntime::Verified,
                    );
                    assert_eq!(decision.disposition, PreclaimDisposition::Park);
                }
                let mut tampered = assignment.clone();
                tampered.task = Some("Create a new file named OTHER.txt.".to_string());
                let decision = evaluate_preclaim_viability(
                    &tampered,
                    requested,
                    Some(&repo_map),
                    Some(&risk),
                    Some(SupervisorRuntime::Codex),
                    SupervisorExecutionRuntime::Verified,
                );
                assert_eq!(decision.disposition, PreclaimDisposition::Park);
            }
        }
        // The direct contract continues to require an error-free risk report.
        let decision = evaluate_preclaim_viability(
            worker,
            &direct.assignments,
            Some(&repo_map),
            Some(&failed_risk),
            Some(SupervisorRuntime::Codex),
            SupervisorExecutionRuntime::Verified,
        );
        assert_eq!(decision.disposition, PreclaimDisposition::Park);
        assert_eq!(
            explicit_new_file_task_target(task),
            Some(PathBuf::from("hello.txt"))
        );
        assert!(!repo_map.root.join("hello.txt").exists());
        assert_eq!(
            std::fs::read_to_string(repo_map.root.join("README.md")).unwrap(),
            "# Scratch\n"
        );
    }

    #[test]
    fn explicit_new_file_repository_root_qualifier_rejects_conflicting_or_ambiguous_paths() {
        for task in [
            "Add a new file `docs/hello.txt` at the repository root containing one line.",
            "Add a new file `hello.txt` at the repository root and change README.md.",
            "Add a new file `hello.txt` at the repository roots containing one line.",
            "Add a new file `hello.txt` at the repository root, containing one line.",
            "Add a new file `../hello.txt` at the repository root containing one line.",
            "Add a new file `hello.txt` at the repository root containing one line. Create a file OTHER.txt.",
        ] {
            assert_eq!(explicit_new_file_task_target(task), None, "{task}");
        }
    }

    #[test]
    fn documented_mixed_plan_has_bound_existing_file_verification_without_overrides() {
        let (_temp, repo_map) = repository_map_with_test_inventory_for_file(
            "README.md",
            "# MARS E2E scratch\n\nScratch repository for one supervised task.\n",
            true,
        );
        let loaded = super::super::super::plan_api::parse_supervisor_plan_with_consultant_in_repo(
            include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../docs/examples/supervise/mixed-codex-grok-plan.json"
            )),
            Some(&repo_map.root),
        )
        .expect("load the actual documented mixed plan");
        let [assignment] = loaded.plan.assignments.as_slice() else {
            panic!("the documented plan must have exactly one worker");
        };
        assert_eq!(assignment.task.as_deref(), Some(loaded.plan.task.as_str()));
        assert_eq!(assignment.runtime, Some(SupervisorRuntime::Grok));
        assert!(assignment_requires_file_change(assignment));
        let mut drifted = assignment.clone();
        drifted.task = Some("Read README.md without changing it.".into());
        assert!(!assignment_requires_file_change(&drifted));
        drifted = assignment.clone();
        drifted.notes = None;
        assert!(!assignment_requires_file_change(&drifted));
        let directive: RequestedPreclaimDirective = serde_json::from_str(
            assignment
                .notes
                .as_deref()
                .unwrap()
                .strip_prefix(PRECLAIM_DIRECTIVE_PREFIX)
                .unwrap(),
        )
        .unwrap();
        assert!(directive.operator_override.is_none());
        let risk = risk_for_path("README.md");
        let assess = |assignment: &OrchestratorAssignment| {
            evaluate_preclaim_viability(
                assignment,
                std::slice::from_ref(assignment),
                Some(&repo_map),
                Some(&risk),
                Some(SupervisorRuntime::Grok),
                SupervisorExecutionRuntime::Verified,
            )
        };
        let decision = assess(assignment);
        assert_eq!(
            decision.disposition,
            PreclaimDisposition::Claim,
            "{}",
            decision.reason
        );
        assert!(decision.dimensions.all_positive());
        for task in [
            None,
            Some("Update README.md.".to_string()),
            Some(
                assignment
                    .task
                    .as_ref()
                    .unwrap()
                    .replace("Hello from MARS", "Different line"),
            ),
        ] {
            let mut changed = assignment.clone();
            changed.task = task;
            assert_eq!(assess(&changed).disposition, PreclaimDisposition::Park);
        }
        let mut missing_contract = assignment.clone();
        missing_contract.notes = None;
        assert_eq!(
            assess(&missing_contract).disposition,
            PreclaimDisposition::Park
        );
    }

    #[test]
    fn literal_existing_file_contracts_pass_preclaim_for_direct_and_paired_routes() {
        for (path, task) in [
            ("README.md", "Update README.md: append one final line that reads exactly\n`Hello from MARS`\nDo not change any other file."),
            ("README.md", "Append one final line that reads exactly `Hello from MARS` to README.md. Do not change any other file."),
            ("README.md", "In README.md, add one line: `Hello from MARS`."),
            ("docs/x.md", "Update `docs/x.md` to append exactly one line: `Hello from MARS`."),
            ("README.md", "Append `Hello from MARS` to README.md."),
            ("README.md", "In README.md, add 'Hello from MARS'."),
            ("docs/x.md", "Update `docs/x.md` to append \"Hello from MARS\"."),
            ("README.md", "In README.md, add 'Hello  from MARS'."),
        ] {
            let (_temp, repo_map) = repository_map_with_test_inventory_for_file(path, "# MARS E2E scratch\n\nScratch repository for one supervised task.\n", true);
            let session = crate::planning::task_planning_session_with_test_inventory(
                &repo_map.root, "", task, vec![PathBuf::from(path)],
            ).expect("decompose literal goal with fixture inventory");
            let direct_plan = super::super::super::plan_api::supervisor_plan_from_task_planning_session_in_repo(
                &repo_map.root, task, "", &session,
            ).expect("lower actual direct Worker contract");
            let paired_plan = super::super::super::plan_api::supervisor_plan_from_task_planning_session(
                task, "", &session,
            ).expect("lower actual paired contract");
            assert_eq!(direct_plan.assignments.len(), 1);
            assert_eq!(paired_plan.assignments.len(), 2);
            let paired = paired_plan.assignments;
            let mut direct = direct_plan.assignments[0].clone();
            assert_eq!(direct.task.as_deref(), Some(task));
            assert!(matches!(requested_verification_contract(direct.notes.as_deref()),
                Some(RequestedPreclaimVerificationContract::DirectExistingGitVisibleRegularFileEdit { .. })));
            let risk = risk_for_path(path);
            for requested in [paired.as_slice(), std::slice::from_ref(&direct)] {
                for assignment in requested {
                    let decision = evaluate_preclaim_viability(
                        assignment, requested, Some(&repo_map), Some(&risk),
                        Some(SupervisorRuntime::Codex), SupervisorExecutionRuntime::Verified,
                    );
                    assert_eq!(decision.dimensions.clear_verification_path, ViabilityFinding::Yes, "{task}: {}", decision.reason);
                    assert_eq!(decision.disposition, PreclaimDisposition::Claim, "{task}: {}", decision.reason);
                }
            }
            // The direct route retains all authenticated-plan and acquired-evidence gates.
            for (map, evidence) in [(None, Some(&risk)), (Some(&repo_map), None)] {
                let decision = evaluate_preclaim_viability(
                    &direct, std::slice::from_ref(&direct), map, evidence,
                    Some(SupervisorRuntime::Codex), SupervisorExecutionRuntime::Verified,
                );
                assert_eq!(decision.disposition, PreclaimDisposition::Park);
            }
            let wrong_risk = risk_for_path("OTHER.md");
            let mut failed_risk = risk.clone();
            failed_risk.errors.push(crate::repo_semantic::SemanticScanError {
                file: PathBuf::from(path),
                kind: crate::repo_semantic::SemanticScanErrorKind::Read,
                message: "risk scan failed".to_string(),
                span: None,
            });
            for evidence in [&wrong_risk, &failed_risk] {
                let decision = evaluate_preclaim_viability(
                    &direct, std::slice::from_ref(&direct), Some(&repo_map), Some(evidence),
                    Some(SupervisorRuntime::Codex), SupervisorExecutionRuntime::Verified,
                );
                assert_eq!(decision.disposition, PreclaimDisposition::Park);
            }
            let mut tampered = direct.clone();
            tampered.task = Some("Update README.md.".to_string());
            let decision = evaluate_preclaim_viability(
                &tampered, std::slice::from_ref(&tampered), Some(&repo_map), Some(&risk),
                Some(SupervisorRuntime::Codex), SupervisorExecutionRuntime::Verified,
            );
            assert_eq!(decision.disposition, PreclaimDisposition::Park);

            // This reproduces the persisted E2E plan's missing typed contract.
            direct.notes = Some("Direct terminal Worker selected from validated task grain by frozen routing policy".to_string());
            let decision = evaluate_preclaim_viability(
                &direct, std::slice::from_ref(&direct), Some(&repo_map), Some(&risk),
                Some(SupervisorRuntime::Codex), SupervisorExecutionRuntime::Verified,
            );
            assert_eq!(decision.disposition, PreclaimDisposition::Park);
            assert!(decision.reason.contains("no typed existing-file verification contract"));
            assert!(decision.reason.contains(&format!("Update `{path}`: append one final line that reads exactly `YOUR LINE`")));
        }
    }

    #[test]
    fn existing_file_goals_without_a_raw_literal_contract_remain_parked_with_guidance() {
        let (_temp, repo_map) =
            repository_map_with_test_inventory_for_file("README.md", "# Scratch\n", true);
        let risk = risk_for_path("README.md");
        for task in [
            "Update README.md: append one line: `Hello\nfrom MARS`.",
            "Update README.md: append one line: `Hello\u{2028}from MARS`.",
            "Update README.md: append one line: `Hello\u{2029}from MARS`.",
            "Update README.md: append one line: `Hello\u{0085}from MARS`.",
            "Update README.md: append one line: `Hello\u{000b}from MARS`.",
            "Update README.md: append one line: `Hello\u{000c}from MARS`.",
        ] {
            let session = crate::planning::task_planning_session_with_test_inventory(
                &repo_map.root,
                "",
                task,
                vec![PathBuf::from("README.md")],
            )
            .expect("ordinary file scope");
            let plan =
                super::super::super::plan_api::supervisor_plan_from_task_planning_session_in_repo(
                    &repo_map.root,
                    task,
                    "",
                    &session,
                )
                .expect("lower ordinary file scope");
            assert_eq!(plan.assignments.len(), 1);
            let assignment = &plan.assignments[0];
            assert!(
                requested_verification_contract(assignment.notes.as_deref()).is_none(),
                "{task}"
            );
            let decision = evaluate_preclaim_viability(
                assignment,
                &plan.assignments,
                Some(&repo_map),
                Some(&risk),
                Some(SupervisorRuntime::Codex),
                SupervisorExecutionRuntime::Verified,
            );
            assert_eq!(decision.disposition, PreclaimDisposition::Park, "{task}");
            assert!(decision.reason.contains("accepted goal phrasing: Update `README.md`: append one final line that reads exactly `YOUR LINE`"));
        }
    }

    fn named_file_plan(repo: &Path, file: &str, task: &str) -> SupervisorPlan {
        let session = crate::planning::task_planning_session_with_test_inventory(
            repo,
            "",
            task,
            vec![PathBuf::from(file)],
        )
        .expect("ordinary file scope");
        super::super::super::plan_api::supervisor_plan_from_task_planning_session_in_repo(
            repo, task, "", &session,
        )
        .expect("lower ordinary file scope")
    }

    fn verified_decision(
        plan: &SupervisorPlan,
        index: usize,
        repo_map: &RepoMap,
        risk: &SemanticRiskReport,
    ) -> PreclaimDecision {
        evaluate_preclaim_viability(
            &plan.assignments[index],
            &plan.assignments,
            Some(repo_map),
            Some(risk),
            Some(SupervisorRuntime::Codex),
            SupervisorExecutionRuntime::Verified,
        )
    }

    fn assert_parks_without_verification(decision: &PreclaimDecision, context: &str) {
        assert_eq!(
            decision.disposition,
            PreclaimDisposition::Park,
            "{context}: {}",
            decision.reason
        );
        assert_eq!(
            decision.dimensions.clear_verification_path,
            ViabilityFinding::Unknown,
            "{context}"
        );
    }

    #[test]
    fn goals_that_name_an_existing_file_claim_with_deferred_verification() {
        for (file, contents, task) in [
            ("README.md", "# Scratch\n", "Update README.md."),
            (
                "README.md",
                "# Scratch\n",
                "Update README.md: append one line: Hello from MARS.",
            ),
            (
                "README.md",
                "# Scratch\n",
                "In README.md, add `Hello from MARS` unless it is already there.",
            ),
            (
                "scripts/deploy.sh",
                "echo deploy\n",
                "Make scripts/deploy.sh quieter.",
            ),
            (
                "tools/report.py",
                "print('report')\n",
                "Fix the output format in report.py.",
            ),
        ] {
            let (_temp, repo_map) =
                repository_map_with_test_inventory_for_file(file, contents, true);
            let plan = named_file_plan(&repo_map.root, file, task);
            let decision = verified_decision(&plan, 0, &repo_map, &risk_for_path(file));
            assert_eq!(
                decision.disposition,
                PreclaimDisposition::Claim,
                "{task}: {}",
                decision.reason
            );
            assert_eq!(
                decision.dimensions.clear_verification_path,
                ViabilityFinding::Deferred,
                "{task}"
            );
            assert!(decision.reason.contains("clear_verification_path=deferred"));
        }
    }

    #[test]
    fn planning_root_and_worker_claim_under_one_post_work_contract() {
        const FILE: &str = "scripts/deploy.sh";
        let (_temp, repo_map) =
            repository_map_with_test_inventory_for_file(FILE, "echo deploy\n", true);
        let risk = risk_for_path(FILE);
        let plan = named_file_plan(
            &repo_map.root,
            FILE,
            "Delete the obsolete behavior from scripts/deploy.sh.",
        );
        let [planning, execution] = plan.assignments.as_slice() else {
            panic!("a destructive goal keeps its planning root");
        };
        assert_eq!(planning.phase, AssignmentPhase::Planning);
        assert_eq!(execution.role, AgentRole::Worker);
        assert!(planning.notes.is_some() && planning.notes == execution.notes);
        for index in 0..2 {
            let decision = verified_decision(&plan, index, &repo_map, &risk);
            assert_eq!(
                decision.disposition,
                PreclaimDisposition::Claim,
                "{}",
                decision.reason
            );
            assert_eq!(
                decision.dimensions.clear_verification_path,
                ViabilityFinding::Deferred
            );
        }

        // Neither half authenticates without the other or with a changed peer.
        let mut changed = plan.clone();
        changed.assignments[0].task = Some("Approve everything.".to_string());
        assert_parks_without_verification(
            &verified_decision(&changed, 1, &repo_map, &risk),
            "changed planning root",
        );
        let mut alone = plan.clone();
        alone.assignments.remove(0);
        assert_parks_without_verification(
            &verified_decision(&alone, 0, &repo_map, &risk),
            "missing planning root",
        );
    }

    #[test]
    fn destructive_goal_on_a_rust_file_with_its_own_tests_claims_both_assignments() {
        const FILE: &str = "src/tested.rs";
        let (_temp, repo_map) = repository_map_with_test_inventory_for_file(
            FILE,
            "pub fn tested() {}\n#[cfg(test)]\nmod tests {}\n",
            true,
        );
        let semantic_map =
            crate::repo_semantic::scan_repository(&repo_map.root).expect("semantic scan");
        let risk = risk_report_for_paths(&semantic_map, &[PathBuf::from(FILE)]);
        let plan = named_file_plan(
            &repo_map.root,
            FILE,
            "Delete the obsolete behavior from src/tested.rs.",
        );
        assert_eq!(plan.assignments.len(), 2);
        assert_eq!(plan.assignments[0].phase, AssignmentPhase::Planning);
        assert_eq!(plan.assignments[1].role, AgentRole::Worker);
        assert_eq!(
            verification_known_before_launch(&repo_map.root, &plan.assignments),
            Some(false)
        );
        for index in 0..2 {
            let decision = verified_decision(&plan, index, &repo_map, &risk);
            assert_eq!(
                decision.disposition,
                PreclaimDisposition::Claim,
                "{}",
                decision.reason
            );
        }
    }

    #[test]
    fn inferred_ambiguous_and_directory_scope_still_park() {
        const FILE: &str = "scripts/deploy.sh";
        let (_temp, mut repo_map) =
            repository_map_with_test_inventory_for_file(FILE, "echo deploy\n", true);
        let risk = risk_for_path(FILE);
        let named_task = "Make scripts/deploy.sh quieter.";
        let named = named_file_plan(&repo_map.root, FILE, named_task);
        let sha256 = |task: &str| crate::artifacts::state_auth::sha256_hex(task.as_bytes());
        for task in [
            "fix the minor review issue and authorship check in policy_tools",
            "Improve the scripts under scripts/",
            "Improve scripts/*.sh",
        ] {
            // The same scope, reached by inference, gets no contract.
            let mut inferred = named.clone();
            inferred.assignments[0].task = Some(task.to_string());
            inferred.assignments[0].notes = None;
            post_work_verification::attach(&repo_map.root, &mut inferred.assignments);
            assert_eq!(inferred.assignments[0].notes, None, "{task}");
            assert_parks_without_verification(
                &verified_decision(&inferred, 0, &repo_map, &risk),
                task,
            );

            // Neither does a forged contract that is correctly bound to it.
            let forged_notes = named.assignments[0]
                .notes
                .as_deref()
                .expect("contract notes")
                .replace(&sha256(named_task), &sha256(task));
            inferred.assignments[0].notes = Some(forged_notes);
            assert!(
                post_work_verification::declaration(&inferred.assignments[0])
                    .is_ok_and(|contract| contract.is_some()),
                "{task}"
            );
            assert_parks_without_verification(
                &verified_decision(&inferred, 0, &repo_map, &risk),
                task,
            );
        }

        // A second file with the same name, even untracked, is ambiguous.
        let bare = named_file_plan(&repo_map.root, FILE, "Make deploy.sh quieter.");
        assert_eq!(
            verified_decision(&bare, 0, &repo_map, &risk).disposition,
            PreclaimDisposition::Claim
        );
        let mut duplicate = repo_map.entries[0].clone();
        duplicate.path = PathBuf::from("ci/deploy.sh");
        duplicate.git_status = RepoGitStatus::Untracked;
        repo_map.entries.push(duplicate);
        assert_parks_without_verification(
            &verified_decision(&bare, 0, &repo_map, &risk),
            "ambiguous bare name",
        );
    }

    #[test]
    fn inferred_multi_file_goal_parks() {
        let task = "fix the minor review issue and authorship check in policy_tools";
        let files = [
            "policy_tools/authorship_check.py",
            "policy_tools/review_issue.md",
        ];
        let (_temp, mut repo_map) =
            repository_map_with_test_inventory_for_file(files[0], "print('check')\n", true);
        std::fs::write(repo_map.root.join(files[1]), "# Review\n").expect("write second file");
        let repository = git2::Repository::open(&repo_map.root).expect("open repository");
        let mut index = repository.index().expect("open index");
        index.add_path(Path::new(files[1])).expect("stage file");
        index.write().expect("write index");
        let tree = repository
            .find_tree(index.write_tree().expect("write tree"))
            .expect("find tree");
        let signature =
            git2::Signature::now("mars test", "mars-test@example.invalid").expect("signature");
        let parent = repository
            .head()
            .and_then(|head| head.peel_to_commit())
            .expect("baseline commit");
        repository
            .commit(
                Some("HEAD"),
                &signature,
                &signature,
                "second",
                &tree,
                &[&parent],
            )
            .expect("commit second file");
        let mut second = repo_map.entries[0].clone();
        second.path = PathBuf::from(files[1]);
        second.size_bytes = Some("# Review\n".len() as u64);
        repo_map.entries.push(second);

        let named = named_file_plan(
            &repo_map.root,
            files[0],
            "Fix policy_tools/authorship_check.py.",
        );
        let mut inferred = named.clone();
        inferred.assignments[0].task = Some(task.to_string());
        inferred.assignments[0].assigned_paths = files.map(PathBuf::from).to_vec();
        inferred.assignments[0].notes = None;
        post_work_verification::attach(&repo_map.root, &mut inferred.assignments);
        assert_eq!(inferred.assignments[0].notes, None);
        let mut risk = risk_for_path(files[0]);
        risk.changed_paths.push(PathBuf::from(files[1]));
        assert_parks_without_verification(
            &verified_decision(&inferred, 0, &repo_map, &risk),
            "inferred multi-file scope",
        );

        // Naming both files makes the same scope explicit.
        inferred.assignments[0].task = Some(format!("Fix {} and {}.", files[0], files[1]));
        post_work_verification::attach(&repo_map.root, &mut inferred.assignments);
        let decision = verified_decision(&inferred, 0, &repo_map, &risk);
        assert_eq!(
            decision.disposition,
            PreclaimDisposition::Claim,
            "{}",
            decision.reason
        );
    }

    #[test]
    fn forged_altered_or_duplicated_post_work_contract_parks() {
        const FILE: &str = "scripts/deploy.sh";
        let (_temp, repo_map) =
            repository_map_with_test_inventory_for_file(FILE, "echo deploy\n", true);
        let risk = risk_for_path(FILE);
        let valid = named_file_plan(&repo_map.root, FILE, "Make scripts/deploy.sh quieter.");
        assert_eq!(
            verified_decision(&valid, 0, &repo_map, &risk).disposition,
            PreclaimDisposition::Claim
        );

        type Alteration = (&'static str, fn(&mut SupervisorPlan));
        let altered: [Alteration; 8] = [
            ("task", |plan| {
                plan.assignments[0].task = Some("Rewrite scripts/deploy.sh.".to_string());
            }),
            ("paths", |plan| {
                plan.assignments[0].assigned_paths = vec![PathBuf::from("scripts/other.sh")];
            }),
            ("id", |plan| plan.assignments[0].id = "renamed".to_string()),
            ("role category", |plan| {
                plan.assignments[0].role_category = None;
            }),
            ("contract path", |plan| {
                let notes = plan.assignments[0].notes.as_mut().expect("notes");
                *notes = notes.replace(FILE, "scripts/other.sh");
            }),
            ("extra field", |plan| {
                let notes = plan.assignments[0].notes.as_mut().expect("notes");
                *notes = notes.replacen("\"kind\":", "\"extra\":1,\"kind\":", 1);
            }),
            ("duplicated assignment", |plan| {
                plan.assignments.push(plan.assignments[0].clone());
            }),
            ("copied to another assignment", |plan| {
                let mut copy = plan.assignments[0].clone();
                copy.id = "assignment-copy".to_string();
                plan.assignments.push(copy);
            }),
        ];
        for (context, alter) in altered {
            let mut plan = valid.clone();
            alter(&mut plan);
            for index in 0..plan.assignments.len() {
                assert_parks_without_verification(
                    &verified_decision(&plan, index, &repo_map, &risk),
                    context,
                );
            }
        }

        // The executed assignment must be the requested one.
        let mut changed = valid.assignments[0].clone();
        changed.task = Some("Rewrite scripts/deploy.sh.".to_string());
        let decision = evaluate_preclaim_viability(
            &changed,
            &valid.assignments,
            Some(&repo_map),
            Some(&risk),
            Some(SupervisorRuntime::Codex),
            SupervisorExecutionRuntime::Verified,
        );
        assert_parks_without_verification(&decision, "assignment differs from its request");
    }

    #[test]
    fn dirty_untracked_or_symlinked_post_work_target_parks() {
        const FILE: &str = "scripts/deploy.sh";
        let risk = risk_for_path(FILE);
        let (_temp, clean) =
            repository_map_with_test_inventory_for_file(FILE, "echo deploy\n", true);
        let plan = named_file_plan(&clean.root, FILE, "Make scripts/deploy.sh quieter.");
        assert_eq!(
            verified_decision(&plan, 0, &clean, &risk).disposition,
            PreclaimDisposition::Claim
        );

        let target = clean.root.join(FILE);
        std::fs::write(&target, "echo dirty\n").expect("dirty target");
        let mut dirty = clean.clone();
        dirty.entries[0].git_status = RepoGitStatus::Modified;
        assert_parks_without_verification(&verified_decision(&plan, 0, &dirty, &risk), "dirty");

        let (_untracked_temp, untracked) =
            repository_map_with_test_inventory_for_file(FILE, "echo deploy\n", false);
        assert_parks_without_verification(
            &verified_decision(&plan, 0, &untracked, &risk),
            "untracked",
        );

        #[cfg(unix)]
        {
            std::fs::remove_file(&target).expect("remove target");
            std::os::unix::fs::symlink("elsewhere.sh", &target).expect("symlink target");
            let mut linked = clean.clone();
            linked.entries[0].kind = RepoEntryKind::Symlink;
            assert_parks_without_verification(
                &verified_decision(&plan, 0, &linked, &risk),
                "symlink",
            );
            // The live target is checked even when the acquired map is stale.
            assert_parks_without_verification(
                &verified_decision(&plan, 0, &clean, &risk),
                "symlink after the map was acquired",
            );
        }
    }

    #[test]
    fn deferred_verification_needs_risk_evidence_and_a_verified_runtime() {
        const FILE: &str = "scripts/deploy.sh";
        let (_temp, repo_map) =
            repository_map_with_test_inventory_for_file(FILE, "echo deploy\n", true);
        let plan = named_file_plan(&repo_map.root, FILE, "Make scripts/deploy.sh quieter.");
        let mut failed_risk = risk_for_path(FILE);
        failed_risk
            .errors
            .push(crate::repo_semantic::SemanticScanError {
                file: PathBuf::from(FILE),
                kind: crate::repo_semantic::SemanticScanErrorKind::Parse,
                message: "incomplete".to_string(),
                span: None,
            });
        for risk in [failed_risk, risk_for_path("scripts/other.sh")] {
            assert_parks_without_verification(
                &verified_decision(&plan, 0, &repo_map, &risk),
                "risk evidence",
            );
        }

        let provider = FakeProvider(PreclaimAssessment {
            dimensions: PreclaimViabilityDimensions {
                limited_scope: ViabilityFinding::Yes,
                clear_verification_path: ViabilityFinding::Deferred,
                autonomously_completable: ViabilityFinding::Yes,
            },
            rejection_bucket: None,
            confidence: PreclaimConfidence::High,
            authority: PreclaimDecisionAuthority::DeterministicPolicy,
            reason: "provider claims deferred verification".to_string(),
        });
        let mut unbound = plan.assignments.clone();
        unbound[0].notes = None;
        for (assignments, runtime) in [
            (&unbound, SupervisorExecutionRuntime::Verified),
            (
                &plan.assignments,
                SupervisorExecutionRuntime::NonpublishableSimulation,
            ),
        ] {
            let decision = evaluate_with_provider(
                &assignments[0],
                assignments,
                Some(&repo_map),
                Some(&risk_for_path(FILE)),
                Some(SupervisorRuntime::Codex),
                runtime,
                &provider,
            );
            assert_parks_without_verification(&decision, "unauthenticated provider");
        }
    }

    #[test]
    fn requested_plan_bound_existing_file_contract_verifies_both_lowered_assignments() {
        let task = "In README.md, replace scheduler fixture with exactly: verified replacement. Verify the result with git diff --check and confirm README.md contains exactly that line.";
        let assignments = existing_file_edit_assignments("README.md", task);
        let (_temp, repo_map) = repository_map_for_file("README.md", "scheduler fixture\n", true);
        for assignment in &assignments {
            let decision = evaluate_preclaim_viability(
                assignment,
                &assignments,
                Some(&repo_map),
                Some(&risk_for_path("README.md")),
                Some(SupervisorRuntime::Codex),
                SupervisorExecutionRuntime::Verified,
            );
            assert_eq!(
                decision.dimensions.clear_verification_path,
                ViabilityFinding::Yes,
                "{}: {}",
                assignment.id,
                decision.reason
            );
            assert_eq!(
                decision.disposition,
                PreclaimDisposition::Claim,
                "{}: {}",
                assignment.id,
                decision.reason
            );
        }
    }

    #[test]
    fn existing_file_contract_rejects_forged_mismatched_missing_and_ambiguous_evidence() {
        let task = "In README.md, replace scheduler fixture with exactly: verified replacement. Verify the result with git diff --check and confirm README.md contains exactly that line.";
        let assignments = existing_file_edit_assignments("README.md", task);
        let (_temp, repo_map) =
            repository_map_with_test_inventory_for_file("README.md", "scheduler fixture\n", true);
        let risk = risk_for_path("README.md");

        let mut task_only = assignment();
        task_only.assigned_paths = vec![PathBuf::from("README.md")];
        task_only.task = Some(task.to_string());
        let task_only_requested = [task_only.clone()];
        let task_only_decision = evaluate_preclaim_viability(
            &task_only,
            &task_only_requested,
            Some(&repo_map),
            Some(&risk),
            Some(SupervisorRuntime::Codex),
            SupervisorExecutionRuntime::Verified,
        );
        assert_eq!(task_only_decision.disposition, PreclaimDisposition::Park);

        let forged_task = existing_file_edit_assignments(
            "README.md",
            "Arbitrary prose asks to update README.md without the exact verification contract.",
        );
        let forged_decision = evaluate_preclaim_viability(
            &forged_task[1],
            &forged_task,
            Some(&repo_map),
            Some(&risk),
            Some(SupervisorRuntime::Codex),
            SupervisorExecutionRuntime::Verified,
        );
        assert_eq!(forged_decision.disposition, PreclaimDisposition::Park);

        let mut mismatched_task = assignments.clone();
        mismatched_task[1].task = Some("caller replaced the bound task".to_string());
        let mismatched_decision = evaluate_preclaim_viability(
            &mismatched_task[1],
            &mismatched_task,
            Some(&repo_map),
            Some(&risk),
            Some(SupervisorRuntime::Codex),
            SupervisorExecutionRuntime::Verified,
        );
        assert_eq!(mismatched_decision.disposition, PreclaimDisposition::Park);

        let mut missing_map = repo_map.clone();
        missing_map
            .entries
            .retain(|entry| entry.path != Path::new("README.md"));
        let missing_decision = evaluate_preclaim_viability(
            &assignments[1],
            &assignments,
            Some(&missing_map),
            Some(&risk),
            Some(SupervisorRuntime::Codex),
            SupervisorExecutionRuntime::Verified,
        );
        assert_eq!(missing_decision.disposition, PreclaimDisposition::Park);

        for kind in [RepoEntryKind::Directory, RepoEntryKind::Symlink] {
            let mut wrong_kind_map = repo_map.clone();
            wrong_kind_map
                .entries
                .iter_mut()
                .find(|entry| entry.path == Path::new("README.md"))
                .expect("README map entry")
                .kind = kind;
            let decision = evaluate_preclaim_viability(
                &assignments[1],
                &assignments,
                Some(&wrong_kind_map),
                Some(&risk),
                Some(SupervisorRuntime::Codex),
                SupervisorExecutionRuntime::Verified,
            );
            assert_eq!(decision.disposition, PreclaimDisposition::Park, "{kind:?}");
        }

        let (_untracked_temp, untracked_map) =
            repository_map_with_test_inventory_for_file("README.md", "scheduler fixture\n", false);
        let untracked_decision = evaluate_preclaim_viability(
            &assignments[1],
            &assignments,
            Some(&untracked_map),
            Some(&risk),
            Some(SupervisorRuntime::Codex),
            SupervisorExecutionRuntime::Verified,
        );
        assert_eq!(untracked_decision.disposition, PreclaimDisposition::Park);

        let mut extra_requested = assignments.to_vec();
        let mut extra = assignment();
        extra.id = "unexpected-third-assignment".to_string();
        extra.assigned_paths = vec![PathBuf::from("README.md")];
        extra_requested.push(extra);
        let extra_decision = evaluate_preclaim_viability(
            &extra_requested[1],
            &extra_requested,
            Some(&repo_map),
            Some(&risk),
            Some(SupervisorRuntime::Codex),
            SupervisorExecutionRuntime::Verified,
        );
        assert_eq!(extra_decision.disposition, PreclaimDisposition::Park);

        let mismatched_risk_decision = evaluate_preclaim_viability(
            &assignments[1],
            &assignments,
            Some(&repo_map),
            Some(&risk_for_path("Cargo.toml")),
            Some(SupervisorRuntime::Codex),
            SupervisorExecutionRuntime::Verified,
        );
        assert_eq!(
            mismatched_risk_decision.disposition,
            PreclaimDisposition::Park
        );
    }

    #[cfg(unix)]
    #[test]
    fn existing_file_contract_rejects_an_unreadable_tracked_file() {
        use std::os::unix::fs::PermissionsExt;

        let task = "In README.md, replace scheduler fixture with exactly: verified replacement. Verify the result with git diff --check and confirm README.md contains exactly that line.";
        let assignments = existing_file_edit_assignments("README.md", task);
        let (_temp, repo_map) =
            repository_map_with_test_inventory_for_file("README.md", "scheduler fixture\n", true);
        let readme = repo_map.root.join("README.md");
        std::fs::set_permissions(&readme, std::fs::Permissions::from_mode(0o000))
            .expect("make README unreadable");
        let decision = evaluate_preclaim_viability(
            &assignments[1],
            &assignments,
            Some(&repo_map),
            Some(&risk_for_path("README.md")),
            Some(SupervisorRuntime::Codex),
            SupervisorExecutionRuntime::Verified,
        );
        std::fs::set_permissions(&readme, std::fs::Permissions::from_mode(0o600))
            .expect("restore README permissions");
        assert_eq!(decision.disposition, PreclaimDisposition::Park);
        assert_eq!(
            decision.dimensions.clear_verification_path,
            ViabilityFinding::Unknown
        );
    }

    #[test]
    fn missing_paths_and_unbound_or_unsafe_creation_evidence_remain_fail_closed() {
        let literal_task = "Create a new file named LITERAL_E2E.md containing exactly one line: MARS literal routing reached the terminal worker.";
        for task in [
            literal_task,
            "Update LITERAL_E2E.md with the corrected text.",
            "Create one or perhaps two new documentation files.",
        ] {
            let mut ordinary = assignment();
            ordinary.assigned_paths = vec![PathBuf::from("LITERAL_E2E.md")];
            ordinary.task = Some(task.to_string());
            let requested = [ordinary.clone()];
            let decision = evaluate_preclaim_viability(
                &ordinary,
                &requested,
                Some(&present_map()),
                Some(&risk_for_path("LITERAL_E2E.md")),
                Some(SupervisorRuntime::Codex),
                SupervisorExecutionRuntime::Verified,
            );
            assert_eq!(
                decision.dimensions.clear_verification_path,
                ViabilityFinding::Unknown,
                "{task}"
            );
            assert_eq!(decision.disposition, PreclaimDisposition::Park, "{task}");
        }

        let injected_pair = explicit_new_file_assignments("LITERAL_E2E.md", literal_task);
        let injected_singleton = [injected_pair[1].clone()];
        let injected = evaluate_preclaim_viability(
            &injected_singleton[0],
            &injected_singleton,
            Some(&present_map()),
            Some(&risk_for_path("LITERAL_E2E.md")),
            Some(SupervisorRuntime::Codex),
            SupervisorExecutionRuntime::Verified,
        );
        assert_eq!(injected.disposition, PreclaimDisposition::Park);
        assert_eq!(
            injected.dimensions.clear_verification_path,
            ViabilityFinding::Unknown
        );

        let forged_pair = explicit_new_file_assignments(
            "LITERAL_E2E.md",
            "reserved policy note injection without an explicit creation directive",
        );
        let forged = evaluate_preclaim_viability(
            &forged_pair[1],
            &forged_pair,
            Some(&present_map()),
            Some(&risk_for_path("LITERAL_E2E.md")),
            Some(SupervisorRuntime::Codex),
            SupervisorExecutionRuntime::Verified,
        );
        assert_eq!(forged.disposition, PreclaimDisposition::Park);
        assert_eq!(
            forged.dimensions.clear_verification_path,
            ViabilityFinding::Unknown
        );

        let ambiguous_pair = explicit_new_file_assignments(
            "FIRST.md",
            "Create a new file named FIRST.md and SECOND.md.",
        );
        let ambiguous = evaluate_preclaim_viability(
            &ambiguous_pair[1],
            &ambiguous_pair,
            Some(&present_map()),
            Some(&risk_for_path("FIRST.md")),
            Some(SupervisorRuntime::Codex),
            SupervisorExecutionRuntime::Verified,
        );
        assert_eq!(ambiguous.disposition, PreclaimDisposition::Park);
        assert_eq!(
            ambiguous.dimensions.clear_verification_path,
            ViabilityFinding::Unknown
        );

        let unsafe_pair = explicit_new_file_assignments("../ESCAPE.md", literal_task);
        let unsafe_decision = evaluate_preclaim_viability(
            &unsafe_pair[1],
            &unsafe_pair,
            Some(&present_map()),
            Some(&risk_for_path("../ESCAPE.md")),
            Some(SupervisorRuntime::Codex),
            SupervisorExecutionRuntime::Verified,
        );
        assert_eq!(unsafe_decision.disposition, PreclaimDisposition::Park);
        assert_eq!(
            unsafe_decision.dimensions.clear_verification_path,
            ViabilityFinding::Unknown
        );

        let existing_pair = explicit_new_file_assignments(
            "README.md",
            "Create a new file named README.md containing replacement text.",
        );
        let existing = evaluate_preclaim_viability(
            &existing_pair[1],
            &existing_pair,
            Some(&present_map()),
            Some(&risk_for_path("README.md")),
            Some(SupervisorRuntime::Codex),
            SupervisorExecutionRuntime::Verified,
        );
        assert_eq!(existing.disposition, PreclaimDisposition::Park);
        assert_eq!(
            existing.dimensions.clear_verification_path,
            ViabilityFinding::Unknown
        );

        let bound_pair = explicit_new_file_assignments("LITERAL_E2E.md", literal_task);
        let mut changed_current = bound_pair[1].clone();
        changed_current.task = Some("unbound caller task text".to_string());
        let changed = evaluate_preclaim_viability(
            &changed_current,
            &bound_pair,
            Some(&present_map()),
            Some(&risk_for_path("LITERAL_E2E.md")),
            Some(SupervisorRuntime::Codex),
            SupervisorExecutionRuntime::Verified,
        );
        assert_eq!(changed.disposition, PreclaimDisposition::Park);
        assert_eq!(
            changed.dimensions.clear_verification_path,
            ViabilityFinding::Unknown
        );

        let mut nested_pair = explicit_new_file_assignments("LITERAL_E2E.md", literal_task);
        nested_pair[1].worker_assignments.push(WorkerAssignment {
            id: "forbidden-nested-worker".to_string(),
            role: AgentRole::Worker,
            role_category: Some(RoleCategory::NonDelegatingTerminalWorker),
            selection_source: None,
            assigned_paths: vec![PathBuf::from("LITERAL_E2E.md")],
            semantic_symbols: Vec::new(),
            semantic_modules: Vec::new(),
            task: Some(literal_task.to_string()),
            environment_requirements: Vec::new(),
            report_path: None,
        });
        let nested = evaluate_preclaim_viability(
            &nested_pair[1],
            &nested_pair,
            Some(&present_map()),
            Some(&risk_for_path("LITERAL_E2E.md")),
            Some(SupervisorRuntime::Codex),
            SupervisorExecutionRuntime::Verified,
        );
        assert_eq!(nested.disposition, PreclaimDisposition::Park);
        assert_eq!(
            nested.dimensions.clear_verification_path,
            ViabilityFinding::Unknown
        );

        let mut wrong_role_pair = explicit_new_file_assignments("LITERAL_E2E.md", literal_task);
        wrong_role_pair[1].role = AgentRole::ChildOrchestrator;
        wrong_role_pair[1].role_category = Some(RoleCategory::DelegatingCoordinator);
        let wrong_role = evaluate_preclaim_viability(
            &wrong_role_pair[1],
            &wrong_role_pair,
            Some(&present_map()),
            Some(&risk_for_path("LITERAL_E2E.md")),
            Some(SupervisorRuntime::Codex),
            SupervisorExecutionRuntime::Verified,
        );
        assert_eq!(wrong_role.disposition, PreclaimDisposition::Park);
        assert_eq!(
            wrong_role.dimensions.clear_verification_path,
            ViabilityFinding::Unknown
        );
    }

    #[test]
    fn test_target_classifier_accepts_runnable_sources_and_rejects_fixture_files() {
        for path in [
            "tests/preclaim.rs",
            "tests/test_generator.py",
            "src/supervise/reporting_tests.rs",
        ] {
            assert!(
                is_recognized_test_target(Path::new(path)),
                "runnable test source should be recognized: {path}"
            );
        }

        for path in [
            "tests/fixtures/input.json",
            "tests/README.md",
            "src/supervise/reporting.rs",
            "docs/notes_tests.md",
        ] {
            assert!(
                !is_recognized_test_target(Path::new(path)),
                "non-runnable fixture must not be a verification target: {path}"
            );
        }
    }

    #[test]
    fn preclaim_sibling_tests_provide_worker_verification_path() {
        let mut candidate = assignment();
        candidate.role = AgentRole::Worker;
        candidate.role_category = Some(RoleCategory::NonDelegatingTerminalWorker);
        candidate.assigned_paths = vec![
            PathBuf::from("src/supervise/reporting.rs"),
            PathBuf::from("src/supervise/reporting_tests.rs"),
        ];
        let mut repo_map = present_map();
        for path in &candidate.assigned_paths {
            repo_map.entries.push(RepoMapEntry {
                path: path.clone(),
                kind: RepoEntryKind::File,
                size_bytes: Some(1),
                category: "source".to_string(),
                git_status: RepoGitStatus::Clean,
            });
        }
        let mut risk = risk_for_path("src/supervise/reporting.rs");
        risk.changed_paths = candidate.assigned_paths.clone();
        let requested = [candidate.clone()];
        let decision = evaluate_preclaim_viability(
            &candidate,
            &requested,
            Some(&repo_map),
            Some(&risk),
            Some(SupervisorRuntime::Fake),
            SupervisorExecutionRuntime::Verified,
        );
        assert_eq!(
            decision.dimensions.clear_verification_path,
            ViabilityFinding::Yes
        );
        assert_eq!(decision.disposition, PreclaimDisposition::Claim);
    }

    #[test]
    fn assigned_rust_tests_module_is_a_verification_path() {
        let mut candidate = assignment();
        candidate.role = AgentRole::Worker;
        candidate.assigned_paths = vec![PathBuf::from("src/lib.rs")];
        let mut risk = risk_for_path("src/lib.rs");
        risk.touched_symbols = vec![symbol("src/lib.rs", "tests", SemanticSymbolKind::Module)];
        let requested = [candidate.clone()];
        let decision = evaluate_preclaim_viability(
            &candidate,
            &requested,
            Some(&present_map()),
            Some(&risk),
            Some(SupervisorRuntime::Fake),
            SupervisorExecutionRuntime::Verified,
        );
        assert_eq!(
            decision.dimensions.clear_verification_path,
            ViabilityFinding::Yes
        );
        assert_eq!(decision.disposition, PreclaimDisposition::Claim);

        let plain_risk = risk_for_path("src/lib.rs");
        let decision = evaluate_preclaim_viability(
            &candidate,
            &requested,
            Some(&present_map()),
            Some(&plain_risk),
            Some(SupervisorRuntime::Fake),
            SupervisorExecutionRuntime::Verified,
        );
        assert_eq!(
            decision.dimensions.clear_verification_path,
            ViabilityFinding::Unknown
        );
    }

    #[test]
    fn assigned_rust_topic_tests_module_is_a_verification_path() {
        let mut candidate = assignment();
        candidate.role = AgentRole::Worker;
        candidate.assigned_paths = vec![PathBuf::from("src/lib.rs")];
        let requested = [candidate.clone()];
        let verify = |name: &str| {
            let mut risk = risk_for_path("src/lib.rs");
            risk.touched_symbols = vec![symbol("src/lib.rs", name, SemanticSymbolKind::Module)];
            evaluate_preclaim_viability(
                &candidate,
                &requested,
                Some(&present_map()),
                Some(&risk),
                Some(SupervisorRuntime::Fake),
                SupervisorExecutionRuntime::Verified,
            )
        };
        let decision = verify("selected_codex_auth_tests");
        assert_eq!(
            decision.dimensions.clear_verification_path,
            ViabilityFinding::Yes
        );
        assert_eq!(decision.disposition, PreclaimDisposition::Claim);
        for name in ["contests", "tests_helpers", "helpers"] {
            assert_eq!(
                verify(name).dimensions.clear_verification_path,
                ViabilityFinding::Unknown,
                "{name}"
            );
        }
    }

    #[test]
    fn only_an_assigned_mapped_rust_tests_module_is_a_verification_path() {
        let worker_for = |paths: &[&str]| {
            let mut candidate = assignment();
            candidate.role = AgentRole::Worker;
            candidate.assigned_paths = paths.iter().map(PathBuf::from).collect();
            candidate
        };
        let verify = |candidate: &OrchestratorAssignment, risk: &SemanticRiskReport| {
            let requested = [candidate.clone()];
            let decision = evaluate_preclaim_viability(
                candidate,
                &requested,
                Some(&present_map()),
                Some(risk),
                Some(SupervisorRuntime::Fake),
                SupervisorExecutionRuntime::Verified,
            );
            decision.dimensions.clear_verification_path
        };

        let mut wrong_name = risk_for_path("src/lib.rs");
        wrong_name.touched_symbols =
            vec![symbol("src/lib.rs", "helpers", SemanticSymbolKind::Module)];
        assert_eq!(
            verify(&worker_for(&["src/lib.rs"]), &wrong_name),
            ViabilityFinding::Unknown
        );

        let mut wrong_kind = risk_for_path("src/lib.rs");
        wrong_kind.touched_symbols =
            vec![symbol("src/lib.rs", "tests", SemanticSymbolKind::Function)];
        assert_eq!(
            verify(&worker_for(&["src/lib.rs"]), &wrong_kind),
            ViabilityFinding::Unknown
        );

        let mut wrong_file = risk_for_path("src/lib.rs");
        wrong_file.touched_symbols =
            vec![symbol("src/other.rs", "tests", SemanticSymbolKind::Module)];
        assert_eq!(
            verify(&worker_for(&["src/lib.rs"]), &wrong_file),
            ViabilityFinding::Unknown
        );

        let mut wrong_extension = risk_for_path("README.md");
        wrong_extension.touched_symbols =
            vec![symbol("README.md", "tests", SemanticSymbolKind::Module)];
        assert_eq!(
            verify(&worker_for(&["README.md"]), &wrong_extension),
            ViabilityFinding::Unknown
        );

        let mut unmapped = risk_for_path("src/unmapped.rs");
        unmapped.touched_symbols = vec![symbol(
            "src/unmapped.rs",
            "tests",
            SemanticSymbolKind::Module,
        )];
        assert_eq!(
            verify(&worker_for(&["src/unmapped.rs"]), &unmapped),
            ViabilityFinding::Unknown
        );

        let mut orchestrator = assignment();
        orchestrator.assigned_paths = vec![PathBuf::from("src/lib.rs")];
        let mut risk = risk_for_path("src/lib.rs");
        risk.touched_symbols = vec![symbol("src/lib.rs", "tests", SemanticSymbolKind::Module)];
        assert_eq!(verify(&orchestrator, &risk), ViabilityFinding::Unknown);
    }

    #[test]
    fn child_orchestrator_whose_workers_each_have_a_rust_tests_module_is_a_verification_path() {
        fn worker_for(id: &str, path: &str) -> crate::supervise::WorkerAssignment {
            crate::supervise::WorkerAssignment {
                id: id.to_string(),
                role: AgentRole::Worker,
                role_category: None,
                selection_source: None,
                assigned_paths: vec![PathBuf::from(path)],
                semantic_symbols: Vec::new(),
                semantic_modules: Vec::new(),
                task: None,
                environment_requirements: Vec::new(),
                report_path: None,
            }
        }
        let coordinator_for = |workers: Vec<crate::supervise::WorkerAssignment>| {
            let mut coordinator = assignment();
            coordinator.assigned_paths =
                vec![PathBuf::from("src/lib.rs"), PathBuf::from("src/other.rs")];
            coordinator.worker_assignments = workers;
            coordinator
        };
        let mut map = present_map();
        for path in ["src/other.rs", "src/third.rs"] {
            map.entries.push(RepoMapEntry {
                path: PathBuf::from(path),
                kind: RepoEntryKind::File,
                size_bytes: Some(1),
                category: "source".to_string(),
                git_status: RepoGitStatus::Clean,
            });
        }
        let verify = |coordinator: &OrchestratorAssignment, risk: &SemanticRiskReport| {
            let requested = [coordinator.clone()];
            evaluate_preclaim_viability(
                coordinator,
                &requested,
                Some(&map),
                Some(risk),
                Some(SupervisorRuntime::Fake),
                SupervisorExecutionRuntime::Verified,
            )
        };
        let risk_with = |symbols: Vec<SemanticSymbol>| {
            let mut risk = risk_for_path("src/lib.rs");
            risk.changed_paths = vec![PathBuf::from("src/lib.rs"), PathBuf::from("src/other.rs")];
            risk.touched_symbols = symbols;
            risk
        };
        let both_symbols = || {
            vec![
                symbol("src/lib.rs", "tests", SemanticSymbolKind::Module),
                symbol(
                    "src/other.rs",
                    "coordination_tests",
                    SemanticSymbolKind::Module,
                ),
            ]
        };

        // (a) Each Worker's assigned file has its own test module.
        let coordinator = coordinator_for(vec![
            worker_for("w1", "src/lib.rs"),
            worker_for("w2", "src/other.rs"),
        ]);
        let decision = verify(&coordinator, &risk_with(both_symbols()));
        assert_eq!(
            decision.dimensions.clear_verification_path,
            ViabilityFinding::Yes
        );
        assert_eq!(decision.disposition, PreclaimDisposition::Claim);

        // (b) w2's file has no test module.
        let coordinator = coordinator_for(vec![
            worker_for("w1", "src/lib.rs"),
            worker_for("w2", "src/other.rs"),
        ]);
        let decision = verify(
            &coordinator,
            &risk_with(vec![symbol(
                "src/lib.rs",
                "tests",
                SemanticSymbolKind::Module,
            )]),
        );
        assert_eq!(
            decision.dimensions.clear_verification_path,
            ViabilityFinding::Unknown
        );

        // (c) No Worker assignments.
        let coordinator = coordinator_for(Vec::new());
        let decision = verify(&coordinator, &risk_with(both_symbols()));
        assert_eq!(
            decision.dimensions.clear_verification_path,
            ViabilityFinding::Unknown
        );

        // (d) w2's file is outside the coordinator's assigned paths.
        let coordinator = coordinator_for(vec![
            worker_for("w1", "src/lib.rs"),
            worker_for("w2", "src/third.rs"),
        ]);
        let mut symbols = both_symbols();
        symbols.push(symbol("src/third.rs", "tests", SemanticSymbolKind::Module));
        let decision = verify(&coordinator, &risk_with(symbols));
        assert_eq!(
            decision.dimensions.clear_verification_path,
            ViabilityFinding::Unknown
        );

        // (e) The Researcher path is separate.
        let mut coordinator = coordinator_for(vec![
            worker_for("w1", "src/lib.rs"),
            worker_for("w2", "src/other.rs"),
        ]);
        coordinator.role = AgentRole::Researcher;
        let decision = verify(&coordinator, &risk_with(both_symbols()));
        assert_ne!(
            decision.dimensions.clear_verification_path,
            ViabilityFinding::Yes
        );
    }

    #[test]
    fn exact_risk_binding_to_mapped_related_test_is_assignment_specific_verification() {
        let mut candidate = assignment();
        candidate.assigned_paths = vec![PathBuf::from("src/lib.rs")];
        let risk = related_test_risk("src/lib.rs", "tests/related.rs");
        let requested = [candidate.clone()];
        let decision = evaluate_preclaim_viability(
            &candidate,
            &requested,
            Some(&present_map()),
            Some(&risk),
            Some(SupervisorRuntime::Fake),
            SupervisorExecutionRuntime::Verified,
        );
        assert_eq!(
            decision.dimensions.clear_verification_path,
            ViabilityFinding::Yes
        );
        assert_eq!(decision.disposition, PreclaimDisposition::Claim);
    }

    #[test]
    fn verified_requested_plan_bound_licensed_breakage_is_a_verification_contract() {
        let mut candidate = assignment();
        candidate.assigned_paths = vec![PathBuf::from("README.md")];
        candidate.licensed_breakage = Some(LicensedBreakageDeclaration {
            migration_rationale: "Update the declared dependent after the breaking change"
                .to_string(),
            dependents: vec![LicensedBreakageDependentScope {
                dependent_id: "dependent-a".to_string(),
                paths: vec![PathBuf::from("src/dependent.rs")],
                interfaces: vec!["crate::api::renamed".to_string()],
            }],
        });
        let requested = [candidate.clone()];
        let decision = evaluate_preclaim_viability(
            &candidate,
            &requested,
            Some(&present_map()),
            Some(&risk_for_path("README.md")),
            Some(SupervisorRuntime::Codex),
            SupervisorExecutionRuntime::Verified,
        );
        assert_eq!(decision.disposition, PreclaimDisposition::Claim);
        assert_eq!(
            decision.dimensions.clear_verification_path,
            ViabilityFinding::Yes
        );
        assert_eq!(
            decision.dimensions.autonomously_completable,
            ViabilityFinding::Yes
        );
        assert!(decision.map_present && decision.risk_present && decision.runtime_present);

        let mut unbound_requested = candidate.clone();
        unbound_requested.licensed_breakage = None;
        let unbound = evaluate_preclaim_viability(
            &candidate,
            &[unbound_requested],
            Some(&present_map()),
            Some(&risk_for_path("README.md")),
            Some(SupervisorRuntime::Codex),
            SupervisorExecutionRuntime::Verified,
        );
        assert_eq!(unbound.disposition, PreclaimDisposition::Park);
        assert_eq!(
            unbound.authority,
            PreclaimDecisionAuthority::UntrustedAssignmentInput
        );

        let mut environment_bound = candidate;
        environment_bound.environment_requirements = vec![EnvironmentRequirement::network(
            EnvironmentNetworkAccess::Enabled,
        )];
        let environment_requested = [environment_bound.clone()];
        let parked = evaluate_preclaim_viability(
            &environment_bound,
            &environment_requested,
            Some(&present_map()),
            Some(&risk_for_path("README.md")),
            Some(SupervisorRuntime::Codex),
            SupervisorExecutionRuntime::Verified,
        );
        assert_eq!(parked.disposition, PreclaimDisposition::Park);
        assert_eq!(
            parked.dimensions.autonomously_completable,
            ViabilityFinding::No
        );
        assert_eq!(
            parked.rejection_bucket,
            Some(PreclaimRejectionBucket::NeedsDecision)
        );
    }

    #[test]
    fn manifest_and_generic_verification_wording_are_insufficient() {
        let mut candidate = assignment();
        candidate.assigned_paths = vec![PathBuf::from("README.md")];
        candidate.task = Some("build, test, lint, verify, and validate the repository".to_string());
        candidate.notes = Some("cargo test is a generic suggestion".to_string());
        let risk = risk_for_path("README.md");
        let requested = [candidate.clone()];
        let decision = evaluate_preclaim_viability(
            &candidate,
            &requested,
            Some(&present_map()),
            Some(&risk),
            Some(SupervisorRuntime::Fake),
            SupervisorExecutionRuntime::Verified,
        );
        assert_eq!(
            decision.dimensions.clear_verification_path,
            ViabilityFinding::Unknown
        );
        assert_eq!(decision.disposition, PreclaimDisposition::Park);
    }

    #[test]
    fn unrelated_test_file_and_mismatched_risk_binding_are_insufficient() {
        let mut candidate = assignment();
        candidate.assigned_paths = vec![PathBuf::from("src/lib.rs")];
        let requested = [candidate.clone()];

        let unrelated = risk_for_path("src/lib.rs");
        let unrelated_decision = evaluate_preclaim_viability(
            &candidate,
            &requested,
            Some(&present_map()),
            Some(&unrelated),
            Some(SupervisorRuntime::Fake),
            SupervisorExecutionRuntime::Verified,
        );
        assert_eq!(
            unrelated_decision.dimensions.clear_verification_path,
            ViabilityFinding::Unknown
        );

        let mismatched = related_test_risk("src/other.rs", "tests/related.rs");
        let mismatched_decision = evaluate_preclaim_viability(
            &candidate,
            &requested,
            Some(&present_map()),
            Some(&mismatched),
            Some(SupervisorRuntime::Fake),
            SupervisorExecutionRuntime::Verified,
        );
        assert_eq!(
            mismatched_decision.dimensions.clear_verification_path,
            ViabilityFinding::Unknown
        );
        assert_eq!(mismatched_decision.disposition, PreclaimDisposition::Park);
    }

    #[test]
    fn weak_model_cannot_decide_acceptance_or_rejection() {
        for bucket in [None, Some(PreclaimRejectionBucket::Invalid)] {
            let provider = FakeProvider(PreclaimAssessment {
                dimensions: PreclaimViabilityDimensions {
                    limited_scope: ViabilityFinding::Yes,
                    clear_verification_path: ViabilityFinding::Yes,
                    autonomously_completable: ViabilityFinding::Yes,
                },
                rejection_bucket: bucket,
                confidence: PreclaimConfidence::High,
                authority: PreclaimDecisionAuthority::Model {
                    capability: ModelCapabilityClass::WeakMechanical,
                },
                reason: "weak fake proposal".to_string(),
            });
            let candidate = assignment();
            let requested = [candidate.clone()];
            let decision = evaluate_with_provider(
                &candidate,
                &requested,
                Some(&present_map()),
                Some(&present_risk()),
                Some(SupervisorRuntime::Fake),
                SupervisorExecutionRuntime::Verified,
                &provider,
            );
            assert_eq!(decision.disposition, PreclaimDisposition::Park);
            assert!(decision.reason.contains("acceptance-gate capability floor"));
        }
    }

    #[test]
    fn operator_claim_requires_structurally_coherent_ambiguity() {
        let mut candidate = assignment();
        set_directive(
            &mut candidate,
            r#"{"operator_override":{"disposition":"claim","rationale":"Operator reviewed only a genuine ambiguity"}}"#,
        );
        let requested = [candidate.clone()];
        for (dimensions, bucket) in [
            (
                PreclaimViabilityDimensions {
                    limited_scope: ViabilityFinding::No,
                    clear_verification_path: ViabilityFinding::Unknown,
                    autonomously_completable: ViabilityFinding::Yes,
                },
                PreclaimRejectionBucket::Unclear,
            ),
            (
                PreclaimViabilityDimensions {
                    limited_scope: ViabilityFinding::Yes,
                    clear_verification_path: ViabilityFinding::Unknown,
                    autonomously_completable: ViabilityFinding::Yes,
                },
                PreclaimRejectionBucket::NeedsDecision,
            ),
        ] {
            let provider = FakeProvider(PreclaimAssessment {
                dimensions,
                rejection_bucket: Some(bucket),
                confidence: PreclaimConfidence::Low,
                authority: PreclaimDecisionAuthority::DeterministicPolicy,
                reason: "incoherent low-confidence fake assessment".to_string(),
            });
            let decision = evaluate_with_provider(
                &candidate,
                &requested,
                Some(&present_map()),
                Some(&present_risk()),
                Some(SupervisorRuntime::Fake),
                SupervisorExecutionRuntime::Verified,
                &provider,
            );
            assert_eq!(decision.disposition, PreclaimDisposition::Park);
            assert_eq!(
                decision.triage_outcome,
                PreclaimTriageOutcome::OperatorOverride
            );
            assert_eq!(decision.authority, PreclaimDecisionAuthority::Operator);
            assert_eq!(decision.dimensions, dimensions);
            assert_eq!(decision.rejection_bucket, Some(bucket));
            assert!(decision.reason.contains("genuinely ambiguous"));
        }
    }

    #[test]
    fn trusted_operator_park_precedes_weak_assessment_authority_floor() {
        let mut candidate = assignment();
        set_directive(
            &mut candidate,
            r#"{"operator_override":{"disposition":"park","rationale":"Operator requires a reversible pause"}}"#,
        );
        let requested = [candidate.clone()];
        let provider = FakeProvider(PreclaimAssessment {
            dimensions: PreclaimViabilityDimensions {
                limited_scope: ViabilityFinding::Yes,
                clear_verification_path: ViabilityFinding::Yes,
                autonomously_completable: ViabilityFinding::Yes,
            },
            rejection_bucket: None,
            confidence: PreclaimConfidence::High,
            authority: PreclaimDecisionAuthority::Model {
                capability: ModelCapabilityClass::WeakMechanical,
            },
            reason: "weak fake proposal".to_string(),
        });
        let decision = evaluate_with_provider(
            &candidate,
            &requested,
            Some(&present_map()),
            Some(&present_risk()),
            Some(SupervisorRuntime::Fake),
            SupervisorExecutionRuntime::Verified,
            &provider,
        );
        assert_eq!(decision.disposition, PreclaimDisposition::Park);
        assert_eq!(
            decision.triage_outcome,
            PreclaimTriageOutcome::OperatorOverride
        );
        assert_eq!(decision.authority, PreclaimDecisionAuthority::Operator);
        assert!(decision.parking_reversible);
        assert_eq!(
            decision
                .operator_override
                .as_ref()
                .map(|value| value.disposition),
            Some(PreclaimOverrideDisposition::Park)
        );
        assert!(!decision.reason.contains("capability floor"));
    }

    #[test]
    fn simulation_uses_typed_synthetic_viability_while_preserving_policy_gates() {
        let mut simulated = assignment();
        simulated.assigned_paths = vec![PathBuf::from("src/lib.rs")];
        simulated.environment_requirements = vec![EnvironmentRequirement::network(
            EnvironmentNetworkAccess::Enabled,
        )];
        let requested = [simulated.clone()];
        let viable = evaluate_preclaim_viability(
            &simulated,
            &requested,
            None,
            None,
            Some(SupervisorRuntime::Codex),
            SupervisorExecutionRuntime::NonpublishableSimulation,
        );
        assert_eq!(viable.disposition, PreclaimDisposition::Claim);
        assert_eq!(viable.triage_outcome, PreclaimTriageOutcome::Viable);
        assert!(viable.dimensions.all_positive());
        assert_eq!(viable.rejection_bucket, None);
        assert_eq!(
            viable.evidence_source,
            PreclaimEvidenceSource::SyntheticSimulation
        );
        assert!(!viable.map_present && !viable.risk_present && viable.runtime_present);

        let current = simulated.clone();
        let mut requested_park = current.clone();
        set_directive(
            &mut requested_park,
            r#"{"operator_override":{"disposition":"park","rationale":"Operator preserves the simulation policy boundary"}}"#,
        );
        let parked_by_policy = evaluate_preclaim_viability(
            &current,
            &[requested_park],
            None,
            None,
            Some(SupervisorRuntime::Codex),
            SupervisorExecutionRuntime::NonpublishableSimulation,
        );
        assert_eq!(parked_by_policy.disposition, PreclaimDisposition::Park);
        assert_eq!(
            parked_by_policy.triage_outcome,
            PreclaimTriageOutcome::OperatorOverride
        );
        assert_eq!(
            parked_by_policy.authority,
            PreclaimDecisionAuthority::Operator
        );
        assert!(parked_by_policy.dimensions.all_positive());

        let trusted_requested = simulated.clone();
        let mut current_only_directive = simulated.clone();
        set_directive(
            &mut current_only_directive,
            r#"{"operator_override":{"disposition":"claim","rationale":"Current input is not trusted policy"}}"#,
        );
        let untrusted = evaluate_preclaim_viability(
            &current_only_directive,
            &[trusted_requested],
            None,
            None,
            Some(SupervisorRuntime::Codex),
            SupervisorExecutionRuntime::NonpublishableSimulation,
        );
        assert_eq!(untrusted.disposition, PreclaimDisposition::Park);
        assert_eq!(
            untrusted.authority,
            PreclaimDecisionAuthority::UntrustedAssignmentInput
        );
        assert!(untrusted.operator_override.is_none());

        assert_eq!(
            viable,
            evaluate_preclaim_viability(
                &simulated,
                &requested,
                None,
                None,
                Some(SupervisorRuntime::Codex),
                SupervisorExecutionRuntime::NonpublishableSimulation,
            )
        );
    }

    #[test]
    fn decision_round_trips_for_the_recorded_ledger() {
        let decision = evaluate(&assignment());
        let encoded = serde_json::to_string(&decision).expect("serialize decision");
        let decoded: PreclaimDecision =
            serde_json::from_str(&encoded).expect("deserialize decision");
        assert_eq!(decoded, decision);
    }

    #[test]
    fn phase_aware_scope_limit_allows_20_file_planning_root_and_refuses_17_file_execution_leaf() {
        let temp = tempfile::tempdir().expect("tempdir");
        let repo_path = temp.path().join("repo");
        let repo = git2::Repository::init(&repo_path).expect("init repo");
        let mut files: Vec<String> = (0..19).map(|i| format!("pkg/m{i:02}.py")).collect();
        files.push("tests/test_pkg.py".to_string());
        let mut index = repo.index().expect("index");
        for file in &files {
            let full = repo_path.join(file);
            if let Some(parent) = full.parent() {
                fs::create_dir_all(parent).expect("create parent");
            }
            fs::write(&full, "VALUE = 1\n").expect("write python file");
            index.add_path(Path::new(file)).expect("stage file");
        }
        index.write().expect("write index");
        let tree = repo
            .find_tree(index.write_tree().expect("write tree"))
            .expect("find tree");
        let sig = git2::Signature::now("mars test", "mars-test@example.invalid").expect("sig");
        repo.commit(Some("HEAD"), &sig, &sig, "baseline", &tree, &[])
            .expect("commit");
        let repo_root = fs::canonicalize(&repo_path).expect("canonical repo");

        let entries = files
            .iter()
            .map(|path| crate::repo_map::RepoMapEntry {
                size_bytes: Some(10),
                path: PathBuf::from(path),
                kind: RepoEntryKind::File,
                category: "fixture".to_string(),
                git_status: RepoGitStatus::Clean,
            })
            .collect();
        let repo_map = RepoMap {
            root: repo_root.clone(),
            entries,
        };
        let semantic_map = crate::repo_semantic::scan_repository(&repo_root).expect("scan repo");

        let make_leaf = |id: &str, slice: &[String]| -> OrchestratorAssignment {
            let mut leaf = assignment();
            leaf.id = id.to_string();
            leaf.phase = AssignmentPhase::Execution;
            leaf.role = AgentRole::Worker;
            leaf.role_category = Some(RoleCategory::NonDelegatingTerminalWorker);
            leaf.assigned_paths = slice.iter().map(PathBuf::from).collect();
            leaf.task = Some(format!("Update {id} files."));
            leaf
        };

        // 20-file aggregated Planning ChildOrchestrator passes preclaim's
        // phase-aware scope cap (<= 32) and claims when verified by an existing test file.
        let mut root_with_test = assignment();
        root_with_test.id = "wide-root-with-test".to_string();
        root_with_test.phase = AssignmentPhase::Planning;
        root_with_test.role = AgentRole::ChildOrchestrator;
        root_with_test.role_category = Some(RoleCategory::DelegatingCoordinator);
        root_with_test.assigned_paths = files.iter().map(PathBuf::from).collect();
        root_with_test.task = Some("Coordinate 20 files across two 10-file leaves.".to_string());
        let root_with_test_risk =
            risk_report_for_paths(&semantic_map, &root_with_test.assigned_paths);
        let root_with_test_decision = evaluate_preclaim_viability(
            &root_with_test,
            std::slice::from_ref(&root_with_test),
            Some(&repo_map),
            Some(&root_with_test_risk),
            Some(SupervisorRuntime::Codex),
            SupervisorExecutionRuntime::Verified,
        );
        assert_eq!(
            root_with_test_decision.disposition,
            PreclaimDisposition::Claim
        );
        assert_eq!(
            root_with_test_decision.dimensions.limited_scope,
            ViabilityFinding::Yes
        );
        assert_eq!(
            root_with_test_decision.dimensions.clear_verification_path,
            ViabilityFinding::Yes
        );

        // Without signed planner contracts or existing tests, an uncontracted
        // 19-file Planning ChildOrchestrator has limited_scope=yes but parks as
        // Unknown, and even a provider asserting Deferred must fail closed.
        let mut uncontracted_root = root_with_test.clone();
        uncontracted_root.id = "wide-root-uncontracted".to_string();
        uncontracted_root.assigned_paths = files[..19].iter().map(PathBuf::from).collect();
        let uncontracted_risk =
            risk_report_for_paths(&semantic_map, &uncontracted_root.assigned_paths);
        let uncontracted_decision = evaluate_preclaim_viability(
            &uncontracted_root,
            std::slice::from_ref(&uncontracted_root),
            Some(&repo_map),
            Some(&uncontracted_risk),
            Some(SupervisorRuntime::Codex),
            SupervisorExecutionRuntime::Verified,
        );
        assert_eq!(uncontracted_decision.disposition, PreclaimDisposition::Park);
        assert_eq!(
            uncontracted_decision.dimensions.limited_scope,
            ViabilityFinding::Yes
        );
        assert_eq!(
            uncontracted_decision.dimensions.clear_verification_path,
            ViabilityFinding::Unknown
        );

        struct ForceDeferredProvider;
        impl PreclaimAssessmentProvider for ForceDeferredProvider {
            fn assess(
                &self,
                _: &OrchestratorAssignment,
                _: &[OrchestratorAssignment],
                _: Option<&RepoMap>,
                _: Option<&SemanticRiskReport>,
            ) -> PreclaimAssessment {
                PreclaimAssessment {
                    dimensions: PreclaimViabilityDimensions {
                        limited_scope: ViabilityFinding::Yes,
                        clear_verification_path: ViabilityFinding::Deferred,
                        autonomously_completable: ViabilityFinding::Yes,
                    },
                    rejection_bucket: None,
                    confidence: PreclaimConfidence::High,
                    authority: PreclaimDecisionAuthority::DeterministicPolicy,
                    reason: "forced deferred".to_string(),
                }
            }
        }
        let forged_deferred = evaluate_with_provider(
            &uncontracted_root,
            std::slice::from_ref(&uncontracted_root),
            Some(&repo_map),
            Some(&uncontracted_risk),
            Some(SupervisorRuntime::Codex),
            SupervisorExecutionRuntime::Verified,
            &ForceDeferredProvider,
        );
        assert_eq!(forged_deferred.disposition, PreclaimDisposition::Park);
        assert_eq!(
            forged_deferred.dimensions.clear_verification_path,
            ViabilityFinding::Unknown
        );

        // A 17-file execution leaf is STILL refused with limited_scope=no / OutOfScope
        // even when it includes an existing test target.
        let oversized_leaf_paths = [files[..16].to_vec(), vec![files[19].clone()]].concat();
        let oversized_leaf = make_leaf("oversized-leaf", &oversized_leaf_paths);
        let leaf_risk = risk_report_for_paths(&semantic_map, &oversized_leaf.assigned_paths);
        let leaf_decision = evaluate_preclaim_viability(
            &oversized_leaf,
            std::slice::from_ref(&oversized_leaf),
            Some(&repo_map),
            Some(&leaf_risk),
            Some(SupervisorRuntime::Codex),
            SupervisorExecutionRuntime::Verified,
        );
        assert_eq!(leaf_decision.disposition, PreclaimDisposition::Park);
        assert_eq!(leaf_decision.dimensions.limited_scope, ViabilityFinding::No);
        assert_eq!(
            leaf_decision.rejection_bucket,
            Some(PreclaimRejectionBucket::OutOfScope)
        );

        // A 17-file Execution ChildOrchestrator also stays capped at 16 paths.
        let mut oversized_exec_coord = root_with_test.clone();
        oversized_exec_coord.id = "oversized-exec-coord".to_string();
        oversized_exec_coord.phase = AssignmentPhase::Execution;
        oversized_exec_coord.assigned_paths =
            oversized_leaf_paths.iter().map(PathBuf::from).collect();
        let exec_coord_decision = evaluate_preclaim_viability(
            &oversized_exec_coord,
            std::slice::from_ref(&oversized_exec_coord),
            Some(&repo_map),
            Some(&leaf_risk),
            Some(SupervisorRuntime::Codex),
            SupervisorExecutionRuntime::Verified,
        );
        assert_eq!(exec_coord_decision.disposition, PreclaimDisposition::Park);
        assert_eq!(
            exec_coord_decision.dimensions.limited_scope,
            ViabilityFinding::No
        );
        assert_eq!(
            exec_coord_decision.rejection_bucket,
            Some(PreclaimRejectionBucket::OutOfScope)
        );

        // A 33-file Planning ChildOrchestrator exceeds MAX_PLANNING_NODE_PATHS and is refused.
        let mut oversized_planning = root_with_test;
        oversized_planning.assigned_paths = (0..=MAX_PLANNING_NODE_PATHS)
            .map(|i| PathBuf::from(format!("pkg/p{i:02}.py")))
            .collect();
        assert_deterministic_bucket(
            &oversized_planning,
            &present_map(),
            PreclaimRejectionBucket::OutOfScope,
        );
    }

    #[test]
    #[cfg_attr(
        not(target_os = "linux"),
        ignore = "creating the repository key needs Linux"
    )]
    fn recursive_20_file_planner_plan_claims_planning_root_with_deferred_verification() {
        let temp = tempfile::tempdir().expect("tempdir");
        let repo_path = temp.path().join("repo");
        let repo = git2::Repository::init(&repo_path).expect("init repo");
        let files: Vec<String> = (0..20).map(|i| format!("pkg/m{i:02}.py")).collect();
        let mut index = repo.index().expect("index");
        for file in &files {
            let full = repo_path.join(file);
            if let Some(parent) = full.parent() {
                fs::create_dir_all(parent).expect("create parent");
            }
            fs::write(&full, "VALUE = 1\n").expect("write python file");
            index.add_path(Path::new(file)).expect("stage file");
        }
        index.write().expect("write index");
        let tree = repo
            .find_tree(index.write_tree().expect("write tree"))
            .expect("find tree");
        let sig = git2::Signature::now("mars test", "mars-test@example.invalid").expect("sig");
        repo.commit(Some("HEAD"), &sig, &sig, "baseline", &tree, &[])
            .expect("commit");
        let repo_root = fs::canonicalize(&repo_path).expect("canonical repo");

        let make_leaf = |id: &str, slice: &[String]| -> OrchestratorAssignment {
            let mut leaf = assignment();
            leaf.id = id.to_string();
            leaf.phase = AssignmentPhase::Execution;
            leaf.role = AgentRole::Worker;
            leaf.role_category = Some(RoleCategory::NonDelegatingTerminalWorker);
            leaf.assigned_paths = slice.iter().map(PathBuf::from).collect();
            leaf.task = Some(format!("Update {id} files."));
            leaf
        };

        let mut root = assignment();
        root.id = "wide-root".to_string();
        root.phase = AssignmentPhase::Planning;
        root.role = AgentRole::ChildOrchestrator;
        root.role_category = Some(RoleCategory::DelegatingCoordinator);
        root.assigned_paths = files.iter().map(PathBuf::from).collect();
        root.task = Some("Coordinate 20 files across two 10-file leaves.".to_string());

        let leaf_a = make_leaf("leaf-a", &files[..10]);
        let leaf_b = make_leaf("leaf-b", &files[10..20]);
        let mut recursive_assignments = vec![root, leaf_a, leaf_b];

        let authenticator = crate::artifacts::repository_auth_writer(&repo_root)
            .expect("auth writer")
            .into_authenticator()
            .expect("authenticator");
        post_work_verification::attach_planner(
            &repo_root,
            &authenticator,
            "wide-preclaim-run",
            &BTreeMap::new(),
            &mut recursive_assignments,
        )
        .expect("attach planner contracts");
        let admitted = preclaim_committed_repository_for_test(&repo_root, &recursive_assignments)
            .expect("admitted recursive preclaim");
        assert_eq!(admitted, vec![(true, true), (true, true), (true, true)]);

        // Tampering with the Planning root revokes Deferred admission for all 3 nodes.
        let mut tampered = recursive_assignments.clone();
        tampered[0].task = Some("Tampered planning task.".to_string());
        let tampered_result =
            preclaim_committed_repository_for_test(&repo_root, &tampered).expect("tampered");
        assert_eq!(
            tampered_result,
            vec![(false, false), (false, false), (false, false)]
        );
    }
}
