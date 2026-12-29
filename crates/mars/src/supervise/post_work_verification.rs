//! Post-work verification for goals that explicitly name their target files.
//!
//! The contract replaces a check known before launch with a mandatory floor
//! after the work: preclaim records the verification path as `deferred`, and the
//! parent rejects the candidate before review unless the Worker's bound journal
//! proves that a reported check succeeded on the exact candidate content. The
//! floor proves that a check ran. Independent review still judges its adequacy.
use super::bounded_change::AssignmentBinding;
use super::*;
use crate::artifacts::state_auth::{
    sha256_hex, AuthenticationDomain, AuthenticationTag, RepositoryAuthenticator,
};
use anyhow::ensure;

pub(super) const PREFIX: &str = "mars-preclaim-v1:";
const KIND: &str = "post_work_verification";
/// Same bound as the deterministic preclaim scope limit.
const MAX_PATHS: usize = 16;
/// Path ceiling for aggregated internal `Planning` `ChildOrchestrator` nodes
/// whose paths cover their descendant execution leaves.
pub(super) const MAX_PLANNING_NODE_PATHS: usize = 32;
const MAX_COMMAND_NESTING: usize = 4;

/// Worker instructions, rendered only for an assignment under this contract.
pub(super) const WORKER_GUIDANCE: &str = r#"
Post-work verification (mandatory; MARS rejects the candidate before review otherwise):
- After the final edit, run at least one check through the bound journal. It must exit 0 and leave the worktree unchanged. Any later edit invalidates it; run it again.
- Report that check in validation_results with command as a JSON array copied byte-for-byte from its journal record.
- For anything except prose documentation the check must be a recognized test, lint, type-check, build or syntax-check command, for example `cargo test`, `pytest`, `python3 -m py_compile <file>`, `bash -n <file>`, `shellcheck <file>`, `node --check <file>`, `npm test`, `go vet`, `make test`, or a repository test script such as `scripts/tests/<name>`. Other programs, inline code (`-c`, `-e`) and unrecognized options do not count, so use only common options. Version, help, list, dry-run, fix and configuration-override options are never recognized.
- Name tools without a directory, for example `pytest` and not `.venv/bin/pytest`. Run them from the worktree root on files inside it: `cd`, `-C <dir>` and paths outside the worktree do not count. `make <target>` does not count if a file or directory named `<target>` exists.
- Run the check directly or as a simple `&&` chain. Next to it only `echo`, `cat`, `ls`, `pwd` and read-only `git diff`, `status`, `log`, `show` or `rev-parse` are allowed. Do not use pipes, `||`, heredocs, variables, command substitution or output redirection except to `/dev/null`, and do not follow it with `; <another command>`.
"#;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Contract {
    pub paths: Vec<String>,
    execution_assignment: AssignmentBinding,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    planning_assignment: Option<AssignmentBinding>,
    /// Present only for a scope that a validated live planner proposed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    planner: Option<PlannerBinding>,
}

/// Replaces the requirement that the goal itself names every file. The tag is
/// made with the repository key, so assignment text cannot supply the binding.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PlannerBinding {
    pub run_id: String,
    /// The subset of `paths` that the Worker creates.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub new_files: Vec<String>,
    /// Validated prerequisite assignment IDs (`depends_on`) that must precede
    /// this assignment in DAG wave order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub depends_on: Vec<String>,
    /// Complete validated DAG dependency map across all nodes in the planner's
    /// plan (including internal `Planning` `ChildOrchestrator` stages as well
    /// as `Execution` `Worker` leaves), authenticated by `tag`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub plan_depends_on: BTreeMap<String, Vec<String>>,
    /// Binds every assignment of the planner's complete plan.
    assignment_set_sha256: String,
    tag: String,
}

impl Contract {
    pub(super) fn planner(&self) -> Option<&PlannerBinding> {
        self.planner.as_ref()
    }

    pub(super) fn creates(&self, path: &str) -> bool {
        self.planner
            .as_ref()
            .is_some_and(|planner| planner.new_files.iter().any(|new_file| new_file == path))
    }

    /// The signed bytes: the complete contract with an empty tag.
    fn planner_payload(&self) -> Result<Vec<u8>> {
        let mut unsigned = self.clone();
        unsigned
            .planner
            .as_mut()
            .context("post-work verification has no planner binding")?
            .tag
            .clear();
        Ok(serde_json::to_vec(&unsigned)?)
    }
}

const PLANNER_TAG_DOMAIN: AuthenticationDomain =
    AuthenticationDomain::new(b"MACO\0live-planner-scope\0v1\0");

/// The contract declared by an assignment's requested-plan notes. A directive
/// that names this kind but is malformed, or carries anything else, is an error.
pub(super) fn declaration(assignment: &OrchestratorAssignment) -> Result<Option<Contract>> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Directive {
        verification_contract: Verification,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Verification {
        kind: String,
        contract: Contract,
    }
    let Some(notes) = assignment.notes.as_deref().map(str::trim) else {
        return Ok(None);
    };
    if !notes.contains(PREFIX) || !notes.contains(KIND) {
        return Ok(None);
    }
    let json = notes
        .strip_prefix(PREFIX)
        .context("post-work verification directive is not the complete assignment notes")?;
    let value: Value =
        serde_json::from_str(json).context("invalid post-work verification directive")?;
    // Another contract, or an operator directive that only mentions this kind.
    if value.get("verification_contract").is_none_or(|contract| {
        contract
            .get("kind")
            .and_then(Value::as_str)
            .is_some_and(|kind| kind != KIND)
    }) {
        return Ok(None);
    }
    // Parse the original text again: `Value` silently collapses duplicate keys.
    let directive: Directive =
        serde_json::from_str(json).context("invalid post-work verification contract")?;
    ensure!(
        directive.verification_contract.kind == KIND,
        "invalid post-work verification kind"
    );
    Ok(Some(directive.verification_contract.contract))
}

/// Authenticate the contract against the complete requested plan and return its
/// execution Worker. Any extra, missing, altered or duplicated assignment fails.
pub(super) fn bound_execution<'a>(
    assignments: &'a [OrchestratorAssignment],
    contract: &Contract,
) -> Result<&'a OrchestratorAssignment> {
    if let Some(planner) = &contract.planner {
        return planner_execution(assignments, contract, planner);
    }
    let paths = contract.paths.iter().map(PathBuf::from).collect::<Vec<_>>();
    ensure!(
        !paths.is_empty()
            && paths.len() <= MAX_PATHS
            && paths.iter().collect::<BTreeSet<_>>().len() == paths.len(),
        "post-work verification requires 1 to {MAX_PATHS} distinct files"
    );
    let find = |binding: &AssignmentBinding| -> Result<&'a OrchestratorAssignment> {
        let mut matching = assignments.iter().filter(|assignment| {
            AssignmentBinding::from_assignment(assignment).is_ok_and(|actual| actual == *binding)
        });
        let found = matching
            .next()
            .context("post-work verification assignment identity, role or task differs")?;
        ensure!(
            matching.next().is_none(),
            "post-work verification assignment identity is duplicated"
        );
        Ok(found)
    };
    let execution = find(&contract.execution_assignment)?;
    ensure!(
        execution.phase == AssignmentPhase::Execution
            && execution.role == AgentRole::Worker
            && execution.role_category == Some(RoleCategory::NonDelegatingTerminalWorker),
        "post-work verification requires a terminal execution Worker"
    );
    let mut expected = 1;
    if let Some(binding) = &contract.planning_assignment {
        let planning = find(binding)?;
        expected += 1;
        ensure!(
            planning.id != execution.id
                && planning.phase == AssignmentPhase::Planning
                && planning.role == AgentRole::ChildOrchestrator
                && planning.role_category == Some(RoleCategory::DelegatingCoordinator)
                && planning.semantic_symbols == execution.semantic_symbols
                && planning.semantic_modules == execution.semantic_modules
                && planning.task.as_deref() == Some(planning_task(execution).as_str()),
            "post-work verification planning root differs from its execution Worker"
        );
    }
    ensure!(
        assignments.len() == expected,
        "post-work verification assignment set differs"
    );
    for assignment in assignments {
        ensure!(
            assignment.assigned_paths == paths
                && assignment.worker_assignments.is_empty()
                && assignment.environment_requirements.is_empty()
                && assignment.licensed_breakage.is_none()
                && declaration(assignment)?.as_ref() == Some(contract),
            "post-work verification scope or declaration differs"
        );
    }
    Ok(execution)
}

/// Verify a non-worker node in a planner-backed plan is an uncontracted
/// internal `Planning` `ChildOrchestrator`.
pub(super) fn ensure_valid_planner_internal_node(
    assignment: &OrchestratorAssignment,
) -> Result<()> {
    ensure!(
        assignment.phase == AssignmentPhase::Planning
            && assignment.role == AgentRole::ChildOrchestrator
            && assignment.role_category == Some(RoleCategory::DelegatingCoordinator)
            && !assignment.assigned_paths.is_empty()
            && assignment.assigned_paths.len() <= MAX_PLANNING_NODE_PATHS
            && assignment.worker_assignments.is_empty()
            && assignment.environment_requirements.is_empty()
            && assignment.licensed_breakage.is_none()
            && assignment
                .notes
                .as_deref()
                .is_none_or(|notes| !notes.trim().starts_with(PREFIX))
            && declaration(assignment)?.is_none(),
        "post-work verification scope or declaration differs"
    );
    Ok(())
}

/// Match one Worker of a planner's plan against the complete requested plan.
/// This proves consistency only; `authenticate` proves where the plan is from.
fn planner_execution<'a>(
    assignments: &'a [OrchestratorAssignment],
    contract: &Contract,
    planner: &PlannerBinding,
) -> Result<&'a OrchestratorAssignment> {
    let paths = contract.paths.iter().map(PathBuf::from).collect::<Vec<_>>();
    let distinct = |values: &[String]| values.iter().collect::<BTreeSet<_>>().len() == values.len();
    ensure!(
        !paths.is_empty() && paths.len() <= MAX_PATHS && distinct(&contract.paths),
        "post-work verification requires 1 to {MAX_PATHS} distinct files"
    );
    ensure!(
        distinct(&planner.new_files)
            && planner
                .new_files
                .iter()
                .all(|new_file| contract.paths.contains(new_file)),
        "post-work verification new files differ from its scope"
    );
    ensure!(
        contract.planning_assignment.is_none()
            && planner.assignment_set_sha256 == assignment_set_sha256(assignments)?,
        "post-work verification assignment set differs"
    );
    let mut owned = BTreeSet::new();
    let mut execution = None;
    let mut declared_deps: BTreeMap<String, Vec<String>> = planner
        .plan_depends_on
        .iter()
        .filter(|(_, deps)| !deps.is_empty())
        .map(|(id, deps)| (id.clone(), deps.clone()))
        .collect();
    for assignment in assignments {
        if assignment.phase != AssignmentPhase::Execution || assignment.role != AgentRole::Worker {
            ensure_valid_planner_internal_node(assignment)?;
            continue;
        }
        let declared = declaration(assignment)?
            .context("a planner assignment has no post-work verification contract")?;
        ensure!(
            assignment.role_category == Some(RoleCategory::NonDelegatingTerminalWorker)
                && assignment.worker_assignments.is_empty()
                && assignment.environment_requirements.is_empty()
                && assignment.licensed_breakage.is_none()
                && declared.planning_assignment.is_none()
                && !declared.paths.is_empty()
                && declared.paths.len() <= MAX_PATHS
                && distinct(&declared.paths)
                && AssignmentBinding::from_assignment(assignment)? == declared.execution_assignment
                && assignment.assigned_paths
                    == declared.paths.iter().map(PathBuf::from).collect::<Vec<_>>()
                && declared.planner.as_ref().is_some_and(|other| {
                    other.run_id == planner.run_id
                        && other.assignment_set_sha256 == planner.assignment_set_sha256
                        && other.plan_depends_on == planner.plan_depends_on
                }),
            "post-work verification scope or declaration differs"
        );
        if let Some(other_planner) = declared.planner.as_ref() {
            if !other_planner.plan_depends_on.is_empty() {
                let expected_self_deps = other_planner
                    .plan_depends_on
                    .get(&assignment.id)
                    .cloned()
                    .unwrap_or_default();
                ensure!(
                    other_planner.depends_on == expected_self_deps,
                    "post-work verification planner depends_on differs from plan_depends_on"
                );
            }
            if !other_planner.depends_on.is_empty() {
                if let Some(existing) = declared_deps.get(&assignment.id) {
                    ensure!(
                        existing == &other_planner.depends_on,
                        "post-work verification planner depends_on differs from plan_depends_on"
                    );
                } else {
                    declared_deps.insert(assignment.id.clone(), other_planner.depends_on.clone());
                }
            }
        }
        ensure!(
            assignment
                .assigned_paths
                .iter()
                .all(|path| owned.insert(path)),
            "planner assignments share a file"
        );
        if declared == *contract {
            ensure!(
                execution.replace(assignment).is_none(),
                "post-work verification assignment identity is duplicated"
            );
        }
    }
    if !declared_deps.is_empty() {
        let ordered_ids = assignments
            .iter()
            .map(|assignment| assignment.id.clone())
            .collect::<Vec<_>>();
        planning::validate_dependency_dag(
            &ordered_ids,
            &BTreeMap::new(),
            &declared_deps,
            true,
            "post-work verification planner binding",
        )?;
    }
    execution.context("post-work verification assignment identity, role or task differs")
}

/// Every field of the planner's assignments that decides what a Worker may do.
fn assignment_set_sha256(assignments: &[OrchestratorAssignment]) -> Result<String> {
    let set = assignments
        .iter()
        .map(|assignment| {
            Ok(json!({
                "binding": AssignmentBinding::from_assignment(assignment)?,
                "assigned_paths": assignment.assigned_paths,
                "semantic_symbols": assignment.semantic_symbols,
                "semantic_modules": assignment.semantic_modules,
            }))
        })
        .collect::<Result<Vec<_>>>()?;
    ensure!(
        assignments
            .iter()
            .map(|assignment| &assignment.id)
            .collect::<BTreeSet<_>>()
            .len()
            == assignments.len(),
        "planner assignment identities are duplicated"
    );
    Ok(sha256_hex(&serde_json::to_vec(&set)?))
}

/// Prove with the repository key that a planner contract was issued by MARS.
/// Contracts without a planner binding are re-derived from the goal instead.
pub(super) fn authenticate(repo: &Path, contract: &Contract) -> Result<()> {
    let Some(planner) = &contract.planner else {
        return Ok(());
    };
    crate::artifacts::repository_authenticator_key_only(repo)?
        .verify_tag(
            PLANNER_TAG_DOMAIN,
            &contract.planner_payload()?,
            &AuthenticationTag::parse(planner.tag.clone())?,
        )
        .context("post-work verification planner binding is not authentic")
}

/// Bind a validated planner scope (flat or recursive). `new_files` maps an
/// assignment id to the files it creates; every other assigned path must be a
/// clean tracked file. `assignment_set_sha256` binds every node in the full plan
/// (both internal `Planning` nodes and `Execution` `Worker` leaves), while
/// contracts are attached only to `Execution` `Worker` leaves.
#[cfg(test)]
pub(super) fn attach_planner(
    repo: &Path,
    authenticator: &RepositoryAuthenticator,
    run_id: &str,
    new_files: &BTreeMap<String, Vec<PathBuf>>,
    assignments: &mut [OrchestratorAssignment],
) -> Result<()> {
    attach_planner_with_dependencies(
        repo,
        authenticator,
        run_id,
        new_files,
        &BTreeMap::new(),
        assignments,
    )
}

/// Bind a validated planner scope (flat or recursive) including authenticated
/// DAG-ordered `depends_on` edges across both internal `Planning`
/// `ChildOrchestrator` nodes and `Execution` `Worker` leaves.
pub(super) fn attach_planner_with_dependencies(
    repo: &Path,
    authenticator: &RepositoryAuthenticator,
    run_id: &str,
    new_files: &BTreeMap<String, Vec<PathBuf>>,
    dependencies: &BTreeMap<String, Vec<String>>,
    assignments: &mut [OrchestratorAssignment],
) -> Result<()> {
    let repository = Repository::open(repo)?;
    let normalized_dependencies: BTreeMap<String, Vec<String>> = dependencies
        .iter()
        .filter(|(_, deps)| !deps.is_empty())
        .map(|(id, deps)| {
            (
                id.trim().to_string(),
                deps.iter().map(|dep| dep.trim().to_string()).collect(),
            )
        })
        .collect();
    if !normalized_dependencies.is_empty() {
        let ordered_ids = assignments
            .iter()
            .map(|assignment| assignment.id.clone())
            .collect::<Vec<_>>();
        planning::validate_dependency_dag(
            &ordered_ids,
            &BTreeMap::new(),
            &normalized_dependencies,
            true,
            "planner attachment",
        )?;
    }
    let assignment_set_sha256 = assignment_set_sha256(assignments)?;
    let all_created = new_files
        .values()
        .flatten()
        .cloned()
        .collect::<BTreeSet<_>>();
    let utf8 = |path: &PathBuf| {
        path.to_str()
            .map(str::to_string)
            .context("planner scope path is not UTF-8")
    };
    let mut contracts = Vec::with_capacity(assignments.len());
    for assignment in assignments.iter_mut() {
        if assignment.phase != AssignmentPhase::Execution || assignment.role != AgentRole::Worker {
            ensure_valid_planner_internal_node(assignment)?;
            if let Some(path) = assignment.assigned_paths.iter().find(|path| {
                !all_created.contains(*path) && !clean_tracked_regular_file(&repository, repo, path)
            }) {
                bail!(
                    "planner scope file '{}' is not a clean tracked regular file",
                    path.display()
                );
            }
            // Internal Planning ChildOrchestrator nodes remain uncontracted in `notes`;
            // their validated `depends_on` edges are preserved and authenticated in
            // `plan_depends_on` on every leaf `PlannerBinding`.
            continue;
        }
        let created = new_files
            .get(&assignment.id)
            .map(Vec::as_slice)
            .unwrap_or_default();
        if let Some(path) = assignment.assigned_paths.iter().find(|path| {
            !created.contains(path) && !clean_tracked_regular_file(&repository, repo, path)
        }) {
            bail!(
                "planner scope file '{}' is not a clean tracked regular file",
                path.display()
            );
        }
        let depends_on = normalized_dependencies
            .get(&assignment.id)
            .cloned()
            .unwrap_or_default();
        let mut contract = Contract {
            paths: assignment
                .assigned_paths
                .iter()
                .map(utf8)
                .collect::<Result<_>>()?,
            execution_assignment: AssignmentBinding::from_assignment(assignment)?,
            planning_assignment: None,
            planner: Some(PlannerBinding {
                run_id: run_id.to_string(),
                new_files: created.iter().map(utf8).collect::<Result<_>>()?,
                depends_on,
                plan_depends_on: normalized_dependencies.clone(),
                assignment_set_sha256: assignment_set_sha256.clone(),
                tag: String::new(),
            }),
        };
        let tag = authenticator.sign(PLANNER_TAG_DOMAIN, &contract.planner_payload()?)?;
        if let Some(planner) = &mut contract.planner {
            planner.tag = tag.as_str().to_string();
        }
        assignment.notes = Some(format!(
            "{PREFIX}{}",
            json!({"verification_contract": {"kind": KIND, "contract": contract}})
        ));
        contracts.push(contract);
    }
    ensure!(
        !contracts.is_empty(),
        "planner plan has no terminal execution Worker"
    );
    for contract in &contracts {
        bound_execution(assignments, contract)?;
    }
    Ok(())
}

fn planning_task(execution: &OrchestratorAssignment) -> String {
    format!(
        "Read-only planning gate for workstream '{}'. Review the proposed scope and implementation task without editing files or delegating implementation. Confirm whether the execution child can proceed safely.\n\nExecution task:\n{}",
        execution.id,
        execution.task.as_deref().unwrap_or_default()
    )
}

/// Every path tracked in the Git index, for exact and bare file-name matching.
pub(super) fn tracked_files(repository: &Repository) -> Result<BTreeSet<PathBuf>> {
    Ok(repository
        .index()?
        .iter()
        .filter_map(|entry| String::from_utf8(entry.path).ok().map(PathBuf::from))
        .collect())
}

/// Attach the contract to one freshly lowered goal/spec workstream. Every
/// unmet condition leaves the plan unchanged, so preclaim stays strict.
pub(super) fn attach(repo: &Path, assignments: &mut [OrchestratorAssignment]) {
    if let Some(notes) = contract_notes(repo, assignments) {
        for assignment in assignments {
            assignment.notes = Some(notes.clone());
        }
    }
}

fn contract_notes(repo: &Path, assignments: &[OrchestratorAssignment]) -> Option<String> {
    // Stricter generated contracts always take precedence.
    if assignments
        .iter()
        .filter_map(|assignment| assignment.notes.as_deref())
        .any(|notes| notes.contains(PREFIX))
    {
        return None;
    }
    let (planning, execution) = match assignments {
        [execution] => (None, execution),
        [planning, execution] => (Some(planning), execution),
        _ => return None,
    };
    let task = execution.task.as_deref()?;
    // A flattened literal edit that lost its stricter contract is not an
    // ordinary goal: the raw request differs from this normalized task.
    if planning::explicit_existing_file_line_edit_target(task).is_some() {
        return None;
    }
    let paths = &execution.assigned_paths;
    let repository = Repository::open(repo).ok()?;
    if !planning::goal_explicitly_names_files(task, &tracked_files(&repository).ok()?, paths)
        || !paths
            .iter()
            .all(|path| clean_tracked_regular_file(&repository, repo, path))
    {
        return None;
    }
    let contract = Contract {
        paths: paths
            .iter()
            .map(|path| path.to_str().map(str::to_string))
            .collect::<Option<_>>()?,
        execution_assignment: AssignmentBinding::from_assignment(execution).ok()?,
        planning_assignment: planning
            .map(AssignmentBinding::from_assignment)
            .transpose()
            .ok()?,
        planner: None,
    };
    let notes = format!(
        "{PREFIX}{}",
        json!({"verification_contract": {"kind": KIND, "contract": contract}})
    );
    let mut bound = assignments.to_vec();
    for assignment in &mut bound {
        assignment.notes = Some(notes.clone());
    }
    bound_execution(&bound, &contract).ok()?;
    // A goal that already has a check known before launch keeps that route. This
    // scans the repository, so it runs only after every other condition holds.
    if scheduler::verification_known_before_launch(repo, assignments) != Some(false) {
        return None;
    }
    Some(notes)
}

fn clean_tracked_regular_file(repository: &Repository, repo: &Path, path: &Path) -> bool {
    let tracked = repository.index().ok().is_some_and(|index| {
        index
            .get_path(path, 0)
            .is_some_and(|entry| entry.mode & 0o170_000 == 0o100_000)
    });
    tracked
        && fs::symlink_metadata(repo.join(path)).is_ok_and(|metadata| metadata.is_file())
        && repository
            .status_file(path)
            .is_ok_and(|status| status.is_empty())
}

/// The floor is evidence for review, never a replacement for it.
pub(super) fn validate_plan(plan: &SupervisorPlan) -> Result<()> {
    let declared = plan
        .assignments
        .iter()
        .any(|assignment| matches!(declaration(assignment), Ok(Some(_))));
    ensure!(
        !declared
            || plan
                .review_lenses
                .iter()
                .any(|lens| matches!(lens.backend, ReviewLensBackendConfig::Model { .. })),
        "post-work verification requires independent parent review"
    );
    Ok(())
}

/// Enforce the floor on the parent-captured candidate before review. Returns
/// `false` after rejecting the report, which makes the assignment terminal.
pub(super) fn check_candidate(
    context: &AssignmentExecutionContext<'_, '_>,
    preflight: &AssignmentExecutionPreflight<'_>,
    candidate: Option<&SupervisorCandidateInspection>,
    journals: &WorkerExecutionJournalEvidenceSet,
    report: &mut OrchestratorReviewReport,
) -> bool {
    let assignment = &preflight.assignment;
    // A simulation cannot execute or publish. A failed report is already
    // rejected and keeps its own evidence and review handling.
    if context.execution_runtime == SupervisorExecutionRuntime::NonpublishableSimulation
        || report_failed(report)
    {
        return true;
    }
    let worktree = match (&preflight.worktree_write_lease, context.execution_target) {
        (Some(lease), _) => Some(lease.path()),
        (None, Some(_)) => Some(context.repo),
        (None, None) => None,
    };
    let contract = match declaration(assignment) {
        Ok(None) => {
            return check_candidate_without_contract(worktree, context.repo, candidate, report);
        }
        Ok(Some(contract)) => Ok(contract),
        Err(error) => Err(error),
    };
    let result = contract.and_then(|contract| {
        let candidate = candidate.context("candidate evidence is missing")?;
        authenticate(context.repo, &contract)?;
        let worktree = worktree.context("candidate has no bound worktree")?;
        verify_candidate_with_store_repo(
            &contract,
            &context.requested_plan.assignments,
            assignment,
            worktree,
            context.repo,
            &candidate.changed_paths,
            journals.get(&assignment.id),
            &report.validation_results,
        )
    });
    enforce(result, &assignment.assigned_paths, report)
}

fn check_candidate_without_contract(
    worktree: Option<&Path>,
    store_repo: &Path,
    candidate: Option<&SupervisorCandidateInspection>,
    report: &mut OrchestratorReviewReport,
) -> bool {
    let Some(candidate) = candidate else {
        return true;
    };
    if candidate.changed_paths.is_empty() {
        return true;
    }
    let Some(worktree) = worktree else {
        return true;
    };
    let result =
        verify_candidate_decision_citations(worktree, store_repo, &candidate.changed_paths);
    enforce(result, &candidate.changed_paths, report)
}

#[cfg_attr(not(test), allow(dead_code))]
fn verify_candidate(
    contract: &Contract,
    requested_assignments: &[OrchestratorAssignment],
    assignment: &OrchestratorAssignment,
    worktree: &Path,
    changed: &[PathBuf],
    journal: Option<&WorkerExecutionJournalEvidence>,
    validations: &[ValidationResult],
) -> Result<()> {
    verify_candidate_with_store_repo(
        contract,
        requested_assignments,
        assignment,
        worktree,
        worktree,
        changed,
        journal,
        validations,
    )
}

#[allow(clippy::too_many_arguments)]
fn verify_candidate_with_store_repo(
    contract: &Contract,
    requested_assignments: &[OrchestratorAssignment],
    assignment: &OrchestratorAssignment,
    worktree: &Path,
    store_repo: &Path,
    changed: &[PathBuf],
    journal: Option<&WorkerExecutionJournalEvidence>,
    validations: &[ValidationResult],
) -> Result<()> {
    bound_execution(requested_assignments, contract)?;
    ensure!(
        AssignmentBinding::from_assignment(assignment)? == contract.execution_assignment,
        "executed assignment differs from its post-work verification contract"
    );
    let binding = crate::safe_state::DirectoryBindingGuard::bind(worktree)?;
    if let Some(planner) = &contract.planner {
        verify_new_files(&planner.new_files, worktree, changed)?;
    }
    verify_floor(
        &contract.paths,
        worktree,
        changed,
        validations,
        journal,
        |path| Ok(observed_path_digest(&binding, path)?.0),
    )?;
    verify_candidate_decision_citations(worktree, store_repo, changed)
}

/// Verifies source-code decision citations across `changed` candidate files
/// inside `worktree` against `store_repo`'s authenticated [`DecisionStore`].
pub(super) fn verify_candidate_decision_citations(
    worktree: &Path,
    store_repo: &Path,
    changed: &[PathBuf],
) -> Result<()> {
    if changed.is_empty() {
        return Ok(());
    }
    let report = crate::decision_ref::verify_source_decision_citations_in_worktree(
        worktree,
        store_repo,
        Some(changed),
        crate::decision_ref::ScanFilterPolicy::AllowDeleted,
    )
    .context("candidate source decision citation verification failed")?;
    if report.verified {
        return Ok(());
    }
    const MAX_RENDERED_FAILURES: usize = 5;
    let rendered = report
        .failures
        .iter()
        .take(MAX_RENDERED_FAILURES)
        .map(|failure| failure.message.as_str())
        .collect::<Vec<_>>()
        .join("; ");
    let remaining = report.failures.len().saturating_sub(MAX_RENDERED_FAILURES);
    if remaining > 0 {
        bail!(
            "candidate introduced or retained invalid/stale decision citations: {rendered} (+{remaining} more)"
        );
    }
    bail!("candidate introduced or retained invalid/stale decision citations: {rendered}");
}

/// A Worker must create every file that its planner scope adds. The floor below
/// also reads each changed path without following links in its parents.
fn verify_new_files(new_files: &[String], worktree: &Path, changed: &[PathBuf]) -> Result<()> {
    for new_file in new_files {
        ensure!(
            changed.iter().any(|path| path == Path::new(new_file)),
            "the candidate does not create the planned new file '{new_file}'"
        );
        ensure!(
            fs::symlink_metadata(worktree.join(new_file)).is_ok_and(|metadata| metadata.is_file()),
            "the planned new file '{new_file}' is not a regular file in the candidate"
        );
    }
    Ok(())
}

fn enforce(result: Result<()>, paths: &[PathBuf], report: &mut OrchestratorReviewReport) -> bool {
    let Err(error) = result else {
        return true;
    };
    report.status = ReviewStatus::Failed;
    report.accepted = false;
    report.rejected = true;
    report.findings.push(Finding {
        severity: FindingSeverity::Error,
        message: format!("post-work verification rejected the candidate before review: {error:#}"),
        paths: paths.to_vec(),
    });
    report.remaining_risk =
        "the candidate has no proven post-work check on its final content".to_string();
    report.next_safe_action =
        "rerun the goal and journal a successful check after the final edit".to_string();
    false
}

fn verify_floor(
    allowed: &[String],
    worktree: &Path,
    changed: &[PathBuf],
    validations: &[ValidationResult],
    journal: Option<&WorkerExecutionJournalEvidence>,
    current_digest: impl Fn(&Path) -> Result<String>,
) -> Result<()> {
    ensure!(!changed.is_empty(), "the candidate diff is empty");
    ensure!(
        changed
            .iter()
            .all(|path| allowed.iter().any(|allowed| Path::new(allowed) == path)),
        "the candidate changes files outside the assigned paths"
    );
    ensure!(!validations.is_empty(), "no validation was reported");
    ensure!(
        !validations.iter().any(validation_failed),
        "a reported validation did not succeed"
    );
    let Some(WorkerExecutionJournalStatus::Loaded(entries)) =
        journal.map(|journal| &journal.status)
    else {
        bail!("the Worker execution journal is missing or invalid");
    };
    validate_worker_journal_observations(entries)?;
    let last = entries
        .last()
        .and_then(|entry| entry.observation.as_ref())
        .context("the Worker execution journal has no observed records")?;
    ensure!(
        last.after.keys().collect::<BTreeSet<_>>() == changed.iter().collect::<BTreeSet<_>>(),
        "the journaled final state does not cover exactly the candidate paths"
    );
    for (path, digest) in &last.after {
        ensure!(
            current_digest(path)? == *digest,
            "candidate content changed after the last journal record: {}",
            path.display()
        );
    }
    let mut supported = validations
        .iter()
        .filter(|validation| succeeded_on_final_content(&validation.command, entries, last))
        .peekable();
    ensure!(
        supported.peek().is_some(),
        "no reported validation command exactly matches a successful journal record on the final content"
    );
    ensure!(
        changed.iter().all(|path| is_prose_document(path))
            || supported.any(|validation| is_real_check(&validation.command, worktree, 0)),
        "code changes need a check that is a recognized test, lint, type-check, build or syntax-check command, run directly or as a simple `&&` chain"
    );
    Ok(())
}

/// The latest finished run of this exact argv exited 0, changed nothing, and
/// observed the final candidate content.
fn succeeded_on_final_content(
    command: &[String],
    entries: &[WorkerExecutionJournalEntry],
    last: &WorkerJournalObservation,
) -> bool {
    !command.is_empty()
        && entries
            .iter()
            .rev()
            .filter(|entry| entry.command == command)
            .find_map(|entry| {
                entry.observation.as_ref().filter(|observation| {
                    observation.phase == WorkerJournalObservationPhase::Completed
                })
            })
            .is_some_and(|observation| {
                observation.exit_code == Some(0)
                    && observation.before == observation.after
                    && observation.after == last.after
            })
}

/// Prose only. Unknown and extensionless files count as code, as do the
/// well-known `.txt` files that tools execute or resolve.
fn is_prose_document(path: &Path) -> bool {
    let lower = |value: Option<&std::ffi::OsStr>| {
        value
            .and_then(std::ffi::OsStr::to_str)
            .map(str::to_ascii_lowercase)
            .unwrap_or_default()
    };
    let name = lower(path.file_name());
    match lower(path.extension()).as_str() {
        "md" | "markdown" | "rst" | "adoc" => true,
        "txt" => {
            name != "cmakelists.txt"
                && !name.contains("requirements")
                && !name.contains("constraints")
        }
        _ => false,
    }
}

/// Harmless commands that may stand next to a check in a shell script. They are
/// never credited, and any other unrecognized program voids the whole script.
/// None of them can change a file or the directory that the check runs in.
const NEUTRAL_PROGRAMS: &[&str] = &[":", "cat", "echo", "ls", "printf", "pwd", "true"];

/// Variables that can replace a tool or turn its check into a no-op.
const BEHAVIOR_VARIABLES: &[&str] = &[
    "BASHOPTS",
    "BASH_ENV",
    "ENV",
    "GNUMAKEFLAGS",
    "GOFLAGS",
    "IFS",
    "MAKEFILES",
    "MAKEFLAGS",
    "MFLAGS",
    "NODE_OPTIONS",
    "PATH",
    "PERL5OPT",
    "PYTEST_ADDOPTS",
    "PYTHONOPTIMIZE",
    "PYTHONSTARTUP",
    "RUBYOPT",
    "RUSTC",
    "RUSTC_WORKSPACE_WRAPPER",
    "RUSTC_WRAPPER",
    "SHELL",
    "SHELLOPTS",
    "ZDOTDIR",
];
const BEHAVIOR_VARIABLE_PREFIXES: &[&str] = &[
    "CARGO_ALIAS_",
    "CARGO_BUILD_",
    "CARGO_TARGET_",
    "DYLD_",
    "LD_",
    "NPM_CONFIG_",
];

/// Whether a successful exit proves that a recognized test, lint, type-check,
/// build or syntax-check command ran and passed. Anything unrecognized fails
/// closed. Review still judges whether the check is adequate. The journal runs
/// every command in `worktree`, the root of the candidate.
fn is_real_check(command: &[String], worktree: &Path, depth: usize) -> bool {
    let Some((program, args)) = strip_environment(command).and_then(<[String]>::split_first) else {
        return false;
    };
    if depth > MAX_COMMAND_NESTING {
        return false;
    }
    // A program with a path is a tool only in a standard directory; any other
    // path must be a repository test script.
    let name = match program.rsplit_once('/') {
        None => program.as_str(),
        Some((directory, name)) if is_standard_bin(directory) => name,
        Some(_) => return is_check_script(program) && script_arguments(args, worktree),
    };
    let nested = |inner: &[String]| is_real_check(inner, worktree, depth + 1);
    match name {
        "bash" | "sh" | "dash" | "zsh" | "ksh" => shell_runs_check(args, worktree, depth),
        "command" | "env" | "nice" | "nohup" | "time" | "timeout" => {
            wrapped_command(name, args).is_some_and(nested)
        }
        "nix" => nix_inner_command(args).is_some_and(nested),
        "uv" | "poetry" | "pipenv" | "pdm" => {
            matches!(args.split_first(), Some((run, inner)) if run == "run" && nested(inner))
        }
        "npx" | "bunx" => nested(args),
        "npm" | "pnpm" | "yarn" | "bun"
            if matches!(args.first().map(String::as_str), Some("exec" | "x")) =>
        {
            nested(&args[1..])
        }
        _ => tool_runs_check(name, args, worktree),
    }
}

/// Standard system and toolchain directories. Any other directory can hold a
/// program that only shares its name with a check tool.
fn is_standard_bin(directory: &str) -> bool {
    matches!(
        directory,
        "/bin" | "/usr/bin" | "/usr/local/bin" | "/opt/homebrew/bin" | "/run/current-system/sw/bin"
    ) || directory
        .strip_prefix("/nix/store/")
        .and_then(|rest| rest.strip_suffix("/bin"))
        .and_then(|entry| entry.split_once('-'))
        .is_some_and(|(hash, name)| {
            hash.len() == 32
                && hash.bytes().all(|byte| byte.is_ascii_alphanumeric())
                && !name.is_empty()
                && !name.contains('/')
        })
}

/// Drop leading assignments, or `None` if one can change what the tools do.
fn strip_environment(command: &[String]) -> Option<&[String]> {
    let count = command
        .iter()
        .take_while(|word| is_environment_assignment(word))
        .count();
    let (assignments, rest) = command.split_at(count);
    let safe = assignments
        .iter()
        .filter_map(|word| word.split_once('='))
        .all(|(name, _)| {
            let name = name.to_ascii_uppercase();
            // `CARGO_TARGET_DIR` only moves build output.
            name == "CARGO_TARGET_DIR"
                || (!BEHAVIOR_VARIABLES.contains(&name.as_str())
                    && !BEHAVIOR_VARIABLE_PREFIXES
                        .iter()
                        .any(|prefix| name.starts_with(prefix)))
        });
    safe.then_some(rest)
}

fn is_environment_assignment(word: &str) -> bool {
    word.split_once('=').is_some_and(|(name, _)| {
        !name.is_empty()
            && !name.starts_with(|c: char| c.is_ascii_digit())
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    })
}

/// The command run by a simple wrapper, or `None` when its options are unclear.
fn wrapped_command<'a>(wrapper: &str, args: &'a [String]) -> Option<&'a [String]> {
    let mut index = 0;
    while let Some(option) = args.get(index).filter(|arg| arg.starts_with('-')) {
        index += match (wrapper, option.as_str()) {
            ("env", "-u") | ("timeout", "-s" | "-k") | ("nice", "-n") => 2,
            ("env", "-i") | ("time", "-p") => 1,
            _ => return None,
        };
    }
    if wrapper == "timeout" {
        index += 1;
    }
    args.get(index..)
}

/// The command of `nix develop [<installable>] -c ...` or `nix shell ... -c ...`.
fn nix_inner_command(args: &[String]) -> Option<&[String]> {
    let mut operands = Vec::new();
    let mut index = 0;
    loop {
        match args.get(index)?.as_str() {
            "-c" | "--command" => break,
            "--extra-experimental-features" | "--experimental-features" => index += 1,
            "-i"
            | "-L"
            | "--accept-flake-config"
            | "--ignore-environment"
            | "--impure"
            | "--no-update-lock-file"
            | "--no-write-lock-file"
            | "--offline"
            | "--print-build-logs"
            | "--quiet" => {}
            option if option.starts_with('-') => return None,
            operand => operands.push(operand),
        }
        index += 1;
    }
    let valid = match operands.as_slice() {
        ["develop"] | ["develop", _] => true,
        ["shell", installables @ ..] => !installables.is_empty(),
        _ => false,
    };
    if valid {
        args.get(index + 1..)
    } else {
        None
    }
}

/// The options that a check tool may be given. Every other option fails closed:
/// it could list, print, fix, always succeed or check something else.
struct ToolOptions {
    /// Letters of short options without a value, which may be bundled.
    letters: &'static str,
    /// Complete options without a separate value.
    switches: &'static [&'static str],
    /// Options with a value, as the next word or after `=`.
    valued: &'static [&'static str],
}

impl ToolOptions {
    /// The operands, or `None` if an option is not listed or a path leaves the
    /// worktree.
    fn operands<'a>(&self, args: &'a [String], worktree: &Path) -> Option<Vec<&'a str>> {
        let mut operands = Vec::new();
        let mut words = args.iter().map(String::as_str);
        while let Some(word) = words.next() {
            if !word.starts_with('-') {
                if !stays_inside(word, worktree) {
                    return None;
                }
                operands.push(word);
                continue;
            }
            let bundled = word.strip_prefix('-').is_some_and(|flags| {
                !flags.is_empty() && flags.chars().all(|flag| self.letters.contains(flag))
            });
            if bundled || self.switches.contains(&word) {
                continue;
            }
            let (option, value) = if self.valued.contains(&word) {
                (word, words.next()?)
            } else if let Some((option, value)) = word.split_once('=') {
                (option, value)
            } else {
                // `-j4`; other attached values could spell a different option.
                let (option, value) = word.split_at_checked(2)?;
                if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
                    return None;
                }
                (option, value)
            };
            if !self.valued.contains(&option) || !is_plain_value(option, value, worktree) {
                return None;
            }
        }
        Some(operands)
    }
}

/// Whether an option value is a real value that keeps the check in the worktree.
fn is_plain_value(option: &str, value: &str, worktree: &Path) -> bool {
    if value.is_empty() || value.starts_with('-') {
        return false;
    }
    match option {
        // These only say where output goes.
        "--target-dir" | "--cache-dir" | "-o" => true,
        // A configuration file, never inline settings.
        "--config" | "--config-file" | "--rcfile" | "-c" => {
            !value.contains(['=', '{']) && stays_inside(value, worktree)
        }
        _ => stays_inside(value, worktree),
    }
}

/// Whether a word cannot name content outside the worktree, standard input or a
/// file of further arguments.
fn stays_inside(word: &str, worktree: &Path) -> bool {
    let path = Path::new(word);
    word != "-"
        && !word.starts_with(['@', '~'])
        && !path
            .components()
            .any(|part| matches!(part, std::path::Component::ParentDir))
        && (!path.is_absolute() || path.starts_with(worktree))
}

const CARGO: ToolOptions = ToolOptions {
    letters: "qrv",
    switches: &[
        "--all",
        "--all-features",
        "--all-targets",
        "--benches",
        "--bins",
        "--examples",
        "--frozen",
        "--keep-going",
        "--lib",
        "--locked",
        "--no-default-features",
        "--offline",
        "--quiet",
        "--release",
        "--tests",
        "--verbose",
        "--workspace",
    ],
    valued: &[
        "--bench",
        "--bin",
        "--color",
        "--example",
        "--exclude",
        "--features",
        "--jobs",
        "--manifest-path",
        "--message-format",
        "--package",
        "--profile",
        "--target",
        "--target-dir",
        "--test",
        "-F",
        "-j",
        "-p",
    ],
};
const CARGO_FMT: ToolOptions = ToolOptions {
    letters: "qv",
    switches: &["--all", "--check", "--quiet", "--verbose"],
    valued: &["--manifest-path", "--package", "-p"],
};
const RUSTFMT: ToolOptions = ToolOptions {
    letters: "",
    switches: &["--check"],
    valued: &["--color", "--edition"],
};
const CLIPPY_LINTS: ToolOptions = ToolOptions {
    letters: "",
    switches: &["-Dwarnings"],
    valued: &[
        "--allow", "--deny", "--forbid", "--warn", "-A", "-D", "-F", "-W",
    ],
};
/// Options of the test binary, after `--`.
const LIBTEST: ToolOptions = ToolOptions {
    letters: "q",
    switches: &[
        "--exact",
        "--include-ignored",
        "--no-capture",
        "--nocapture",
        "--quiet",
        "--show-output",
    ],
    valued: &["--color", "--test-threads"],
};
const RUFF_CHECK: ToolOptions = ToolOptions {
    letters: "qv",
    // `--diff` succeeds while violations without an automatic fix remain.
    switches: &[
        "--isolated",
        "--no-cache",
        "--no-fix",
        "--preview",
        "--quiet",
        "--respect-gitignore",
        "--show-source",
        "--statistics",
        "--verbose",
    ],
    valued: &[
        "--cache-dir",
        "--config",
        "--extend-ignore",
        "--extend-select",
        "--ignore",
        "--line-length",
        "--output-format",
        "--select",
        "--target-version",
    ],
};
const RUFF_FORMAT: ToolOptions = ToolOptions {
    letters: "qv",
    switches: &[
        "--check",
        "--diff",
        "--isolated",
        "--no-cache",
        "--preview",
        "--quiet",
        "--respect-gitignore",
        "--verbose",
    ],
    valued: &[
        "--cache-dir",
        "--config",
        "--line-length",
        "--target-version",
    ],
};
const PYTEST: ToolOptions = ToolOptions {
    letters: "lqsvx",
    switches: &[
        "--disable-warnings",
        "--exitfirst",
        "--no-header",
        "--no-summary",
        "--quiet",
        "--showlocals",
        "--strict-config",
        "--strict-markers",
        "--verbose",
        "-rA",
        "-ra",
    ],
    valued: &[
        "--capture",
        "--color",
        "--durations",
        "--import-mode",
        "--maxfail",
        "--tb",
        "-W",
        "-k",
        "-m",
        "-n",
    ],
};
const UNITTEST: ToolOptions = ToolOptions {
    letters: "bcfqv",
    switches: &["--buffer", "--catch", "--failfast", "--quiet", "--verbose"],
    valued: &[
        "--pattern",
        "--start-directory",
        "--top-level-directory",
        "-k",
        "-p",
        "-s",
        "-t",
    ],
};
const PY_COMPILE: ToolOptions = ToolOptions {
    letters: "q",
    switches: &["--quiet"],
    valued: &[],
};
const COMPILEALL: ToolOptions = ToolOptions {
    letters: "fq",
    switches: &[],
    valued: &["-j"],
};
const MYPY: ToolOptions = ToolOptions {
    letters: "v",
    switches: &[
        "--check-untyped-defs",
        "--explicit-package-bases",
        "--ignore-missing-imports",
        "--namespace-packages",
        "--no-color-output",
        "--no-error-summary",
        "--no-incremental",
        "--pretty",
        "--show-error-codes",
        "--strict",
        "--verbose",
        "--warn-unused-ignores",
    ],
    valued: &[
        "--cache-dir",
        "--config-file",
        "--follow-imports",
        "--module",
        "--package",
        "--platform",
        "--python-version",
        "-m",
        "-p",
    ],
};
const PYRIGHT: ToolOptions = ToolOptions {
    letters: "",
    switches: &["--outputjson", "--stats", "--verbose", "--warnings"],
    valued: &[
        "--project",
        "--pythonplatform",
        "--pythonversion",
        "--threads",
        "-p",
    ],
};
const FLAKE8: ToolOptions = ToolOptions {
    letters: "qv",
    switches: &[
        "--count",
        "--quiet",
        "--show-source",
        "--statistics",
        "--verbose",
    ],
    valued: &[
        "--config",
        "--exclude",
        "--extend-ignore",
        "--extend-select",
        "--format",
        "--ignore",
        "--jobs",
        "--max-complexity",
        "--max-line-length",
        "--select",
        "-j",
    ],
};
const PYLINT: ToolOptions = ToolOptions {
    letters: "E",
    switches: &["--errors-only"],
    valued: &[
        "--enable",
        "--jobs",
        "--output-format",
        "--rcfile",
        "--recursive",
        "--score",
        "-f",
        "-j",
    ],
};
const YAMLLINT: ToolOptions = ToolOptions {
    letters: "s",
    switches: &["--strict"],
    valued: &["--config-file", "--format", "-c", "-f"],
};
const BLACK: ToolOptions = ToolOptions {
    letters: "Sqv",
    switches: &[
        "--check",
        "--color",
        "--diff",
        "--no-color",
        "--preview",
        "--quiet",
        "--skip-string-normalization",
        "--verbose",
    ],
    valued: &[
        "--config",
        "--line-length",
        "--target-version",
        "--workers",
        "-W",
        "-l",
        "-t",
    ],
};
const SHELLCHECK: ToolOptions = ToolOptions {
    letters: "ax",
    switches: &["--check-sourced", "--external-sources", "--norc"],
    valued: &[
        "--color",
        "--enable",
        "--exclude",
        "--format",
        "--severity",
        "--shell",
        "--source-path",
        "-P",
        "-S",
        "-e",
        "-f",
        "-o",
        "-s",
    ],
};
const SHFMT: ToolOptions = ToolOptions {
    letters: "",
    switches: &[
        "--diff",
        "--simplify",
        "-bn",
        "-ci",
        "-d",
        "-fn",
        "-kp",
        "-s",
        "-sr",
    ],
    valued: &["--indent", "--language-dialect", "-i", "-ln"],
};
const PRETTIER: ToolOptions = ToolOptions {
    letters: "c",
    switches: &["--check", "--no-color"],
    valued: &["--config", "--log-level", "--parser"],
};
const TSC: ToolOptions = ToolOptions {
    letters: "",
    // A following `true` or `false` is read as an operand.
    switches: &[
        "--composite",
        "--incremental",
        "--noEmit",
        "--pretty",
        "--skipLibCheck",
        "--strict",
    ],
    valued: &["--project", "-p"],
};
const ESLINT: ToolOptions = ToolOptions {
    letters: "",
    switches: &[
        "--cache",
        "--color",
        "--no-color",
        "--no-inline-config",
        "--quiet",
        "--report-unused-disable-directives",
    ],
    valued: &[
        "--config",
        "--ext",
        "--format",
        "--max-warnings",
        "-c",
        "-f",
    ],
};
const BATS: ToolOptions = ToolOptions {
    letters: "Tprtx",
    switches: &[
        "--pretty",
        "--print-output-on-failure",
        "--recursive",
        "--tap",
        "--timing",
        "--trace",
        "--verbose-run",
    ],
    valued: &["--formatter", "--jobs", "-F", "-j"],
};
const JEST: ToolOptions = ToolOptions {
    letters: "bi",
    switches: &[
        "--bail",
        "--ci",
        "--colors",
        "--coverage",
        "--no-cache",
        "--runInBand",
        "--silent",
        "--verbose",
        "--watch=false",
        "--watchAll=false",
    ],
    valued: &[
        "--config",
        "--maxWorkers",
        "--testNamePattern",
        "--testPathPattern",
        "--testTimeout",
        "-c",
        "-t",
        "-w",
    ],
};
const VITEST: ToolOptions = ToolOptions {
    letters: "",
    switches: &["--coverage", "--globals", "--run", "--silent"],
    valued: &[
        "--config",
        "--environment",
        "--maxWorkers",
        "--pool",
        "--project",
        "--reporter",
        "--testNamePattern",
        "--testTimeout",
        "-c",
        "-t",
    ],
};
const CTEST: ToolOptions = ToolOptions {
    letters: "QV",
    switches: &[
        "--extra-verbose",
        "--output-on-failure",
        "--progress",
        "--quiet",
        "--stop-on-failure",
        "--verbose",
    ],
    valued: &[
        "--build-config",
        "--label-regex",
        "--parallel",
        "--test-dir",
        "--tests-regex",
        "--timeout",
        "-C",
        "-L",
        "-R",
        "-j",
    ],
};
const GO_BUILD: ToolOptions = ToolOptions {
    letters: "av",
    switches: &["-asan", "-msan", "-race", "-trimpath"],
    valued: &["-mod", "-o", "-p", "-tags"],
};
/// `go vet -json` succeeds even with findings.
const GO_VET: ToolOptions = ToolOptions {
    letters: "v",
    switches: &["-race"],
    valued: &["-mod", "-p", "-tags"],
};
const GO_TEST: ToolOptions = ToolOptions {
    letters: "av",
    switches: &[
        "-asan",
        "-cover",
        "-failfast",
        "-json",
        "-msan",
        "-race",
        "-short",
        "-trimpath",
    ],
    valued: &[
        "-count",
        "-covermode",
        "-coverpkg",
        "-coverprofile",
        "-cpu",
        "-mod",
        "-p",
        "-parallel",
        "-run",
        "-shuffle",
        "-tags",
        "-timeout",
        "-vet",
    ],
};
const NODE_TEST: ToolOptions = ToolOptions {
    letters: "",
    switches: &[],
    valued: &[
        "--test-concurrency",
        "--test-name-pattern",
        "--test-reporter",
        "--test-timeout",
    ],
};
/// Options for a package script, which hands them on to an unknown test runner.
const PACKAGE_SCRIPT: ToolOptions = ToolOptions {
    letters: "",
    switches: &[
        "--ci",
        "--coverage",
        "--run",
        "--runInBand",
        "--silent",
        "--verbose",
        "--watch=false",
        "--watchAll=false",
    ],
    valued: &["--workspace", "-w"],
};
const REPOSITORY_SCRIPT: ToolOptions = ToolOptions {
    letters: "qv",
    switches: &["--quiet", "--verbose"],
    valued: &[],
};
const MARS_DECISION_VERIFY: ToolOptions = ToolOptions {
    letters: "",
    switches: &["--json"],
    valued: &["--repo", "--paths", "--path"],
};
const NO_OPTIONS: ToolOptions = ToolOptions {
    letters: "",
    switches: &[],
    valued: &[],
};
/// Read-only `git` that may stand next to a check.
const NEUTRAL_GIT: ToolOptions = ToolOptions {
    letters: "bpqsuz",
    switches: &[
        "--abbrev-ref",
        "--branch",
        "--cached",
        "--check",
        "--exit-code",
        "--name-only",
        "--name-status",
        "--no-color",
        "--no-ext-diff",
        "--no-patch",
        "--numstat",
        "--oneline",
        "--porcelain",
        "--porcelain=v1",
        "--porcelain=v2",
        "--quiet",
        "--short",
        "--shortstat",
        "--show-toplevel",
        "--staged",
        "--stat",
        "--summary",
        "--verify",
        "-1",
    ],
    valued: &["--max-count", "-n"],
};

/// The allowlist of check tools and their options.
fn tool_runs_check(name: &str, args: &[String], worktree: &Path) -> bool {
    let has = |options: &[&str]| args.iter().any(|arg| options.contains(&arg.as_str()));
    let known = |options: &ToolOptions| options.operands(args, worktree).is_some();
    let on_files = |options: &ToolOptions| {
        options
            .operands(args, worktree)
            .is_some_and(|operands| !operands.is_empty())
    };
    match name {
        "cargo" => cargo_runs_check(args, worktree),
        "mars" => mars_runs_check(args, worktree),
        "go" => go_runs_check(args, worktree),
        "make" | "gmake" => make_runs_check(args, worktree),
        "npm" | "pnpm" | "yarn" | "bun" => package_script_runs_check(name, args, worktree),
        "node" => node_runs_check(args, worktree),
        "perl" | "ruby" => syntax_or_script_check(args, worktree),
        "jq" => {
            matches!(args.split_first(), Some((filter, files)) if filter == "empty"
                && NO_OPTIONS
                    .operands(files, worktree)
                    .is_some_and(|files| !files.is_empty()))
        }
        "ruff" => match args.split_first() {
            Some((sub, rest)) if sub == "check" => RUFF_CHECK.operands(rest, worktree).is_some(),
            Some((sub, rest)) if sub == "format" => {
                has(&["--check", "--diff"]) && RUFF_FORMAT.operands(rest, worktree).is_some()
            }
            _ => false,
        },
        "pytest" | "py.test" => known(&PYTEST),
        "pyright" => known(&PYRIGHT),
        "flake8" => known(&FLAKE8),
        "mypy" => known(&MYPY),
        "pylint" => on_files(&PYLINT),
        "shellcheck" => on_files(&SHELLCHECK),
        "yamllint" => on_files(&YAMLLINT),
        "black" => has(&["--check"]) && on_files(&BLACK),
        "prettier" => has(&["--check", "-c"]) && on_files(&PRETTIER),
        "shfmt" => has(&["-d", "--diff"]) && on_files(&SHFMT),
        "eslint" => on_files(&ESLINT),
        "bats" => on_files(&BATS),
        "tsc" => known(&TSC),
        "jest" => known(&JEST),
        // The first operand can be a subcommand such as `list` or `init`.
        "vitest" => VITEST.operands(args, worktree).is_some_and(|operands| {
            operands
                .first()
                .is_none_or(|first| *first == "run" || first.contains(['.', '/']))
        }),
        "ctest" => known(&CTEST),
        name if is_python(name) => python_runs_check(args, worktree),
        _ => false,
    }
}

fn is_python(name: &str) -> bool {
    name.strip_prefix("python").is_some_and(|version| {
        version
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b'.')
    })
}

fn mars_runs_check(args: &[String], worktree: &Path) -> bool {
    match args {
        [group, subcommand, rest @ ..] if group == "decision" && subcommand == "verify" => {
            let Some(operands) = MARS_DECISION_VERIFY.operands(rest, worktree) else {
                return false;
            };
            let mut explicit_paths: Vec<&str> = Vec::new();
            let mut idx = 0usize;
            while let Some(arg) = rest.get(idx) {
                if arg == "--paths" || arg == "--path" {
                    let Some(value) = rest.get(idx + 1) else {
                        return false;
                    };
                    explicit_paths.push(value.as_str());
                    idx += 2;
                    continue;
                }
                if let Some(value) = arg
                    .strip_prefix("--paths=")
                    .or_else(|| arg.strip_prefix("--path="))
                {
                    explicit_paths.push(value);
                    idx += 1;
                    continue;
                }
                idx += 1;
            }
            for operand in &operands {
                explicit_paths.push(operand);
            }
            for raw_path in explicit_paths {
                let rel = Path::new(raw_path);
                if rel.is_absolute()
                    || rel
                        .components()
                        .any(|part| matches!(part, std::path::Component::ParentDir))
                {
                    return false;
                }
                let mut current = worktree.to_path_buf();
                for component in rel.components() {
                    if let std::path::Component::Normal(part) = component {
                        current.push(part);
                        let Ok(meta) = fs::symlink_metadata(&current) else {
                            return false;
                        };
                        if meta.file_type().is_symlink() {
                            return false;
                        }
                    }
                }
            }
            true
        }
        _ => false,
    }
}

fn cargo_runs_check(args: &[String], worktree: &Path) -> bool {
    let args = match args.split_first() {
        Some((toolchain, rest)) if toolchain.starts_with('+') => rest,
        _ => args,
    };
    let Some((subcommand, rest)) = args.split_first() else {
        return false;
    };
    let mut parts = rest.splitn(2, |arg| arg == "--");
    let own = parts.next().unwrap_or_default();
    let passed_on = parts.next();
    // Test names are the only operands.
    let plain = |options: &ToolOptions, args: &[String]| {
        options
            .operands(args, worktree)
            .is_some_and(|operands| operands.is_empty())
    };
    let tests = |own: &[String]| {
        // `--doc` and `--no-fail-fast` exist only for test runs.
        let own = own
            .iter()
            .filter(|arg| !matches!(arg.as_str(), "--doc" | "--no-fail-fast"))
            .cloned()
            .collect::<Vec<_>>();
        CARGO.operands(&own, worktree).is_some()
            && LIBTEST
                .operands(passed_on.unwrap_or_default(), worktree)
                .is_some()
    };
    match subcommand.as_str() {
        "test" => tests(own),
        "nextest" => matches!(own.split_first(), Some((run, own)) if run == "run" && tests(own)),
        "check" | "build" => passed_on.is_none() && plain(&CARGO, own),
        "clippy" => {
            let own = own
                .iter()
                .filter(|arg| *arg != "--no-deps")
                .cloned()
                .collect::<Vec<_>>();
            plain(&CARGO, &own) && plain(&CLIPPY_LINTS, passed_on.unwrap_or_default())
        }
        "fmt" => {
            rest.iter().any(|arg| arg == "--check")
                && plain(&CARGO_FMT, own)
                && plain(&RUSTFMT, passed_on.unwrap_or_default())
        }
        _ => false,
    }
}

fn go_runs_check(args: &[String], worktree: &Path) -> bool {
    let Some((subcommand, rest)) = args.split_first() else {
        return false;
    };
    // `-count=0` runs no test.
    let runs_none = rest
        .iter()
        .zip(rest.iter().skip(1).map(Some).chain([None]))
        .any(|(arg, next)| {
            let count = match arg.strip_prefix("-count") {
                Some("") => next.map(String::as_str),
                Some(value) => value.strip_prefix('='),
                None => None,
            };
            count.is_some_and(|count| count.parse::<u32>().map_or(true, |count| count == 0))
        });
    let options = match subcommand.as_str() {
        "test" if !runs_none => &GO_TEST,
        "vet" => &GO_VET,
        "build" => &GO_BUILD,
        _ => return false,
    };
    options.operands(rest, worktree).is_some()
}

/// Only options that keep every recipe running and its failure visible. A target
/// that already exists can be up to date, and then no recipe runs at all.
fn make_runs_check(args: &[String], worktree: &Path) -> bool {
    let mut found = false;
    for arg in args {
        match arg.as_str() {
            "-B" | "-k" | "-s" => {}
            jobs if jobs
                .strip_prefix("-j")
                .is_some_and(|count| count.bytes().all(|byte| byte.is_ascii_digit())) => {}
            other if other.starts_with('-') || other.contains('=') => return false,
            target if is_check_task(target) => {
                let absent = fs::symlink_metadata(worktree.join(target))
                    .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound);
                if !absent {
                    return false;
                }
                found = true;
            }
            _ => {}
        }
    }
    found
}

fn package_script_runs_check(tool: &str, args: &[String], worktree: &Path) -> bool {
    let builds = |task: &str| task == "build" || is_check_task(task);
    let rest = match args {
        [run, task, rest @ ..] if matches!(run.as_str(), "run" | "run-script") => {
            if !builds(task) {
                return false;
            }
            rest
        }
        [test, rest @ ..] if matches!(test.as_str(), "test" | "t") => rest,
        // These also run a package script by its bare name.
        [task, rest @ ..]
            if (tool == "pnpm" || (tool == "yarn" && task != "check")) && builds(task) =>
        {
            rest
        }
        _ => return false,
    };
    let rest = rest
        .iter()
        .filter(|arg| *arg != "--")
        .cloned()
        .collect::<Vec<_>>();
    PACKAGE_SCRIPT
        .operands(&rest, worktree)
        .is_some_and(|operands| operands.into_iter().all(names_a_test))
}

/// Whether the arguments of a repository test script are only verbosity options
/// and test names. Its other options and subcommands are unknown.
fn script_arguments(args: &[String], worktree: &Path) -> bool {
    REPOSITORY_SCRIPT
        .operands(args, worktree)
        .is_some_and(|operands| operands.into_iter().all(names_a_test))
}

/// A path or qualified test name, not a bare subcommand such as `list`.
fn names_a_test(operand: &str) -> bool {
    operand.contains(['.', '/', ':', '_'])
}

/// A make target or package script whose name says that it checks something.
fn is_check_task(task: &str) -> bool {
    !task.starts_with('-')
        && task.split(['-', '_', ':', '.', '/']).any(|part| {
            matches!(
                part,
                "test" | "tests" | "check" | "checks" | "lint" | "typecheck" | "verify"
            )
        })
}

fn node_runs_check(args: &[String], worktree: &Path) -> bool {
    let Some((first, rest)) = args.split_first() else {
        return false;
    };
    match first.as_str() {
        "--test" => NODE_TEST.operands(rest, worktree).is_some(),
        "--check" | "-c" => NO_OPTIONS
            .operands(rest, worktree)
            .is_some_and(|files| !files.is_empty()),
        script => is_check_script(script) && script_arguments(rest, worktree),
    }
}

/// `ruby -c <file>`, `perl -wc <file>`, or a test script.
fn syntax_or_script_check(args: &[String], worktree: &Path) -> bool {
    let options = args.iter().take_while(|arg| arg.starts_with('-')).count();
    let (options, operands) = args.split_at(options);
    let Some((operand, rest)) = operands.split_first() else {
        return false;
    };
    let mut syntax = false;
    for option in options {
        let flags = option.trim_start_matches('-');
        let include_path = flags.len() > 1 && flags.starts_with('I');
        let known = !flags.is_empty() && flags.bytes().all(|flag| b"cw".contains(&flag));
        if option.starts_with("--") || !(include_path || known) {
            return false;
        }
        syntax |= known && flags.contains('c');
    }
    if syntax {
        stays_inside(operand, worktree)
    } else {
        is_check_script(operand) && script_arguments(rest, worktree)
    }
}

fn python_runs_check(args: &[String], worktree: &Path) -> bool {
    let mut index = 0;
    while let Some(arg) = args.get(index) {
        match arg.as_str() {
            "-m" => {
                let Some((module, rest)) = args.get(index + 1..).and_then(<[String]>::split_first)
                else {
                    return false;
                };
                let on_files = |options: &ToolOptions| {
                    options
                        .operands(rest, worktree)
                        .is_some_and(|operands| !operands.is_empty())
                };
                return match module.as_str() {
                    "unittest" => UNITTEST.operands(rest, worktree).is_some(),
                    "py_compile" => on_files(&PY_COMPILE),
                    "compileall" => on_files(&COMPILEALL),
                    "pytest" | "mypy" | "ruff" | "flake8" | "pylint" | "black" | "yamllint" => {
                        tool_runs_check(module, rest, worktree)
                    }
                    _ => false,
                };
            }
            "-W" | "-X" => index += 2,
            // Switches without a value. Inline code (`-c`, `-Bc`) is not one, and
            // `-O` would remove the assertions that a test makes.
            flags
                if flags.len() > 1
                    && flags.starts_with('-')
                    && flags[1..]
                        .bytes()
                        .all(|flag| b"BEIPSbdqsuv".contains(&flag)) =>
            {
                index += 1;
            }
            script => {
                return is_check_script(script)
                    && args
                        .get(index + 1..)
                        .is_some_and(|rest| script_arguments(rest, worktree));
            }
        }
    }
    false
}

/// A repository-relative script whose name or directory says that it is a test
/// or check. Absolute paths would also admit system programs such as `test`.
fn is_check_script(script: &str) -> bool {
    let path = Path::new(script);
    if script.starts_with(['-', '/', '~'])
        || script.contains(['*', '?', '[', ']', '{', '}', '$'])
        || path
            .components()
            .any(|part| matches!(part, std::path::Component::ParentDir))
    {
        return false;
    }
    let is_check_word = |word: &str| {
        matches!(
            word,
            "test" | "tests" | "check" | "checks" | "lint" | "verify" | "spec" | "specs"
        )
    };
    let in_test_directory = path.parent().is_some_and(|parent| {
        parent.components().any(|part| {
            part.as_os_str()
                .to_str()
                .is_some_and(|part| matches!(part, "test" | "tests" | "__tests__" | "spec"))
        })
    });
    let Some(name) = path.file_name().and_then(std::ffi::OsStr::to_str) else {
        return false;
    };
    in_test_directory || name.split(['-', '_', '.']).any(is_check_word)
}

/// Options shared by the shell command line and the `set` builtin.
#[derive(Default)]
struct ShellOptions {
    inline: bool,
    errexit: bool,
    noexec: bool,
}

/// Parse leading short options and return them with the first operand's index.
/// Unknown options and `-o` names fail, so nothing is silently misread.
fn shell_options(args: &[String], allowed: &[u8]) -> Option<(ShellOptions, usize)> {
    let mut options = ShellOptions::default();
    let mut index = 0;
    while let Some(arg) = args.get(index).filter(|arg| arg.starts_with(['-', '+'])) {
        let flags = arg.strip_prefix('-').filter(|flags| !flags.is_empty())?;
        if !flags.bytes().all(|flag| allowed.contains(&flag)) {
            return None;
        }
        options.inline |= flags.contains('c');
        options.errexit |= flags.contains('e');
        options.noexec |= flags.contains('n');
        index += 1;
        // `-o` takes its name from the next word, so only one may be bundled.
        match flags.matches('o').count() {
            0 => {}
            1 => {
                match args.get(index)?.as_str() {
                    "errexit" => options.errexit = true,
                    "nounset" | "pipefail" | "xtrace" => {}
                    _ => return None,
                }
                index += 1;
            }
            _ => return None,
        }
    }
    Some((options, index))
}

fn shell_runs_check(args: &[String], worktree: &Path, depth: usize) -> bool {
    let Some((options, index)) = shell_options(args, b"celnoux") else {
        return false;
    };
    let Some(operand) = args.get(index) else {
        return false;
    };
    match (options.inline, options.noexec) {
        (true, true) => false,
        (true, false) => script_runs_check(operand, options.errexit, worktree, depth),
        (false, true) => stays_inside(operand, worktree),
        (false, false) => {
            is_check_script(operand)
                && args
                    .get(index + 1..)
                    .is_some_and(|rest| script_arguments(rest, worktree))
        }
    }
}

/// Whether the exit status of an inline script proves that its checks passed.
///
/// Only two positions decide that status: every member of the final `&&` list,
/// and an earlier stand-alone command under errexit. A check anywhere else can
/// fail unnoticed, so it voids the script, as does any unrecognized command.
fn script_runs_check(script: &str, mut errexit: bool, worktree: &Path, depth: usize) -> bool {
    let Some(mut lists) = shell_command_lists(script) else {
        return false;
    };
    // `set` counts only as the unconditional first command.
    let sets_options = |segment: &[String]| segment.first().is_some_and(|word| word == "set");
    if let [segment] = lists[0].as_slice() {
        if sets_options(segment) {
            match shell_options(&segment[1..], b"euox") {
                Some((options, end)) if end > 0 && end + 1 == segment.len() => {
                    errexit |= options.errexit;
                }
                _ => return false,
            }
            lists.remove(0);
        }
    }
    let last = lists.len().saturating_sub(1);
    let mut found = false;
    for (position, list) in lists.iter().enumerate() {
        let decides_status = position == last || (errexit && list.len() == 1);
        for segment in list {
            if is_real_check(segment, worktree, depth + 1) {
                if !decides_status {
                    return false;
                }
                found = true;
            } else if !is_neutral(segment, worktree) {
                return false;
            }
        }
    }
    found
}

fn is_neutral(segment: &[String], worktree: &Path) -> bool {
    match segment.split_first() {
        Some((program, assignments)) if program == "export" => {
            !assignments.is_empty()
                && assignments
                    .iter()
                    .all(|word| is_environment_assignment(word))
                && strip_environment(assignments).is_some()
        }
        // Any other subcommand could check other content in or put it back.
        Some((program, args)) if program == "git" => {
            let Some((subcommand, rest)) = args.split_first() else {
                return false;
            };
            let options = rest.split(|arg| arg == "--").next().unwrap_or_default();
            matches!(
                subcommand.as_str(),
                "diff" | "status" | "log" | "show" | "rev-parse"
            ) && NEUTRAL_GIT.operands(options, worktree).is_some()
        }
        Some((program, _)) => NEUTRAL_PROGRAMS.contains(&program.as_str()),
        None => false,
    }
}

/// Split a script into `;`/newline separated lists of `&&`-joined commands,
/// without redirections, which may write only to `/dev/null` or a descriptor:
/// a file written before a check could be put back after it. Never empty. Returns `None` for syntax
/// that can hide or replace an exit status or that expands to other words.
fn shell_command_lists(script: &str) -> Option<Vec<Vec<Vec<String>>>> {
    let mut lists: Vec<Vec<Vec<String>>> = Vec::new();
    let mut list: Vec<Vec<String>> = Vec::new();
    let mut words = SegmentWords::default();
    let mut quote: Option<char> = None;
    let mut joined = false;
    let mut chars = script.chars().peekable();
    while let Some(c) = chars.next() {
        if let Some(open) = quote {
            match c {
                c if c == open => quote = None,
                '`' | '$' if open == '"' => return None,
                '\\' if open == '"' => match chars.next()? {
                    '\n' => {}
                    escaped @ ('"' | '\\' | '$' | '`') => words.push(escaped),
                    other => {
                        words.push('\\');
                        words.push(other);
                    }
                },
                c => words.push(c),
            }
            continue;
        }
        match c {
            '\'' | '"' => {
                quote = Some(c);
                words.open();
            }
            '\\' => match chars.next()? {
                '\n' => {}
                escaped => words.push(escaped),
            },
            '`' | '$' | '|' | '(' | ')' | '{' | '}' => return None,
            '#' if words.current.is_none() => return None,
            '<' | '>' => {
                let mut target = if c == '<' {
                    Redirection::Input
                } else {
                    Redirection::Output
                };
                match chars.peek() {
                    Some('<') => return None,
                    Some('>') if c == '<' => return None,
                    Some('>') => {
                        chars.next();
                    }
                    Some('&') => {
                        chars.next();
                        target = Redirection::Descriptor;
                    }
                    _ => {}
                }
                words.start_redirection(target)?;
            }
            ' ' | '\t' => words.end_word()?,
            '&' => {
                if chars.next() != Some('&') {
                    return None;
                }
                let segment = words.finish()?;
                if segment.is_empty() {
                    return None;
                }
                list.push(segment);
                joined = true;
            }
            ';' | '\n' => {
                let segment = words.finish()?;
                if segment.is_empty() {
                    if c == ';' {
                        return None;
                    }
                    // Blank line, or a line break directly after `&&`.
                    continue;
                }
                list.push(segment);
                lists.push(std::mem::take(&mut list));
                joined = false;
            }
            c if c.is_whitespace() || c.is_control() => return None,
            c => words.push(c),
        }
    }
    let segment = words.finish()?;
    if quote.is_some() || (joined && segment.is_empty()) {
        return None;
    }
    if !segment.is_empty() {
        list.push(segment);
        lists.push(list);
    }
    (!lists.is_empty()).then_some(lists)
}

/// What the word after a redirection operator may be.
#[derive(Clone, Copy)]
enum Redirection {
    Input,
    Output,
    Descriptor,
}

impl Redirection {
    fn allows(self, target: &str) -> bool {
        match self {
            Self::Input => true,
            Self::Output => target == "/dev/null",
            // `>&file` writes to the file.
            Self::Descriptor => {
                !target.is_empty() && target.bytes().all(|byte| byte.is_ascii_digit())
            }
        }
    }
}

/// The words of one simple command while it is read; redirections are dropped.
#[derive(Default)]
struct SegmentWords {
    words: Vec<String>,
    current: Option<String>,
    redirecting: Option<Redirection>,
    redirected: bool,
}

impl SegmentWords {
    fn open(&mut self) {
        self.current.get_or_insert_with(String::new);
    }

    fn push(&mut self, c: char) {
        self.current.get_or_insert_with(String::new).push(c);
    }

    /// `None` if the finished word is a redirection target that is not allowed.
    fn end_word(&mut self) -> Option<()> {
        if let Some(word) = self.current.take() {
            // A redirection target is not an argument.
            match self.redirecting.take() {
                Some(redirection) => return redirection.allows(&word).then_some(()),
                None => self.words.push(word),
            }
        }
        Some(())
    }

    /// A number directly before the operator is a file descriptor.
    fn start_redirection(&mut self, redirection: Redirection) -> Option<()> {
        let descriptor = self
            .current
            .as_deref()
            .is_some_and(|word| !word.is_empty() && word.bytes().all(|b| b.is_ascii_digit()));
        if descriptor && self.redirecting.is_none() {
            self.current = None;
        }
        self.end_word()?;
        // `> >file` has no target for the first operator.
        if self.redirecting.is_some() {
            return None;
        }
        self.redirecting = Some(redirection);
        self.redirected = true;
        Some(())
    }

    /// The finished command, or `None` if a redirection has no target or no
    /// command. A bare `>file` succeeds and would hide the status before it.
    fn finish(&mut self) -> Option<Vec<String>> {
        self.end_word()?;
        let redirected = std::mem::take(&mut self.redirected);
        let words = std::mem::take(&mut self.words);
        if self.redirecting.is_some() || (redirected && words.is_empty()) {
            return None;
        }
        Some(words)
    }
}

pub(super) fn check_frozen_paths(
    wave: Option<&contract_first::WaveExecution<'_>>,
    assignment_id: &str,
    changed: &[PathBuf],
) -> Result<()> {
    if let Some(wave) = wave {
        contract_first::enforce_read_only(changed, wave.frozen_paths(assignment_id))?;
    }
    Ok(())
}

pub(super) fn check_contract_commands(
    context: &AssignmentExecutionContext<'_, '_>,
    preflight: &AssignmentExecutionPreflight<'_>,
    candidate: Option<&SupervisorCandidateInspection>,
    report: &mut OrchestratorReviewReport,
) -> bool {
    let Some(wave) = context.worktree_creation.contract_wave() else {
        return true;
    };
    if report_failed(report) {
        return true;
    }
    let result = (|| -> Result<()> {
        let candidate = candidate.context("contract check requires a verified candidate")?;
        let lease = preflight
            .worktree_write_lease
            .as_ref()
            .context("contract check requires an isolated worktree lease")?;
        let commands = wave.commands(&preflight.assignment.id)?;
        let timeout = context.plan.child_timeout_seconds.min(
            context
                .budget_ledger
                .report()?
                .remaining
                .max_duration_seconds
                .unwrap_or(u64::MAX),
        );
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(timeout.min(600));
        let cancellation = preflight.managed_process_cancellation().cancellation();
        let mut passed = true;
        for (index, command) in commands.iter().enumerate() {
            let frozen = wave.frozen_paths(&preflight.assignment.id);
            if !frozen.is_empty() {
                contract_first::validate_implementation_check(
                    command,
                    frozen,
                    &preflight.assignment.assigned_paths,
                    Some(&lease.record().path),
                )?;
            }
            let observation = crate::merge::held_out::run_workspace_contract_check(
                &lease.record().path,
                command,
                deadline,
                cancellation,
            );
            let success =
                observation.status == crate::merge::held_out::CommandObservationStatus::Passed;
            passed &= success;
            report.validation_results.push(ValidationResult {
                name: format!("contract check {}", index + 1),
                status: if success {
                    ReviewStatus::Succeeded
                } else {
                    ReviewStatus::Failed
                },
                command: command.clone(),
                message: observation.message,
            });
        }
        ensure!(
            passed,
            "one or more contract checks failed or could not be verified"
        );
        ensure!(
            inspect_assignment_candidate(context, preflight)? == *candidate,
            "candidate changed across contract checks"
        );
        Ok(())
    })();
    let passed = enforce(result, &preflight.assignment.assigned_paths, report);
    if !passed {
        report.next_safe_action =
            "inspect the failed contract checks or request an approved contract revision".into();
    }
    passed
}

#[cfg(test)]
mod tests;
