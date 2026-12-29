//! Opt-in contract freeze and isolated implementation waves.
use super::*;
use anyhow::ensure;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ContractFirst {
    pub contract_wave: String,
    pub parallel_impl_wave: BTreeMap<String, Vec<Vec<String>>>,
    #[serde(serialize_with = "serialize_paths")]
    pub frozen_contract_paths: Vec<PathBuf>,
    pub contract_checks: Vec<Vec<String>>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub discover_semantic_contracts: bool,
}

#[derive(Debug)]
pub(super) struct WaveExecution<'a> {
    pub base: Oid,
    pub primary_head: Oid,
    pub plan: &'a ContractFirst,
    pub mode: WaveMode<'a>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WaveMode<'a> {
    Freeze,
    Implementation,
    Revision(&'a str),
}

impl WaveExecution<'_> {
    pub fn mode_for(&self, assignment_id: &str) -> WaveMode<'_> {
        match self.mode {
            WaveMode::Revision(approved) if approved != assignment_id => WaveMode::Implementation,
            mode => mode,
        }
    }

    pub fn frozen_paths(&self, assignment_id: &str) -> &[PathBuf] {
        if self.mode_for(assignment_id) == WaveMode::Implementation {
            &self.plan.frozen_contract_paths
        } else {
            &[]
        }
    }

    pub fn commands(&self, assignment_id: &str) -> Result<&[Vec<String>]> {
        if self.mode_for(assignment_id) == WaveMode::Implementation {
            self.plan
                .parallel_impl_wave
                .get(assignment_id)
                .map(Vec::as_slice)
                .context("implementation assignment has no bound contract checks")
        } else {
            ensure!(
                matches!(self.mode, WaveMode::Revision(_))
                    || assignment_id == self.plan.contract_wave,
                "unexpected contract wave assignment"
            );
            Ok(&self.plan.contract_checks)
        }
    }
}

pub(crate) fn enforce_read_only(paths: &[PathBuf], frozen: &[PathBuf]) -> Result<()> {
    for path in paths {
        if let Some(contract) = frozen
            .iter()
            .find(|contract| scopes_overlap(path, contract))
        {
            bail!(
                "path '{}' overlaps frozen contract path '{}'; use an architecture_conflict or scope_expansion escalation to request revision",
                path.display(),
                contract.display()
            );
        }
    }
    Ok(())
}

fn scopes_overlap(left: &Path, right: &Path) -> bool {
    crate::sync::paths_overlap(&fold_path_case(left), &fold_path_case(right))
}

fn fold_path_case(path: &Path) -> PathBuf {
    // Managed worktrees may be on a case-insensitive filesystem.
    path.to_string_lossy().to_lowercase().into()
}

pub(super) fn path_is_within(path: &Path, scopes: &[PathBuf]) -> bool {
    let path = fold_path_case(path);
    scopes
        .iter()
        .any(|scope| path.starts_with(fold_path_case(scope)))
}

pub(super) fn validate(plan: &SupervisorPlan, metadata: &mut SupervisorPlanMetadata) -> Result<()> {
    let Some(contract) = metadata.contract_first.as_mut() else {
        return Ok(());
    };
    ensure!(
        metadata.execution_target.is_none()
            && metadata.evidence_only_reaudit.is_none()
            && metadata.generated_follow_up.is_none()
            && metadata.bounded_code_change.is_none(),
        "contract_first requires a fresh, managed worktree plan"
    );
    contract.frozen_contract_paths =
        normalize_paths(std::mem::take(&mut contract.frozen_contract_paths))?;
    ensure!(
        !contract.frozen_contract_paths.is_empty(),
        "contract_first needs frozen_contract_paths"
    );
    ensure!(
        contract.parallel_impl_wave.len() >= 2,
        "parallel_impl_wave requires at least two lanes"
    );
    ensure!(
        plan.assignments.len() == contract.parallel_impl_wave.len() + 1
            && metadata
                .assignment_schedule
                .iter()
                .all(|entry| entry.parent_assignment_id.is_none()),
        "contract_first requires one contract assignment and flat implementation lanes"
    );
    if metadata.dynamic_o1_expansion.is_none() {
        metadata.dynamic_o1_expansion = Some(DynamicO1ExpansionPolicy::default());
    }
    ensure!(
        plan.max_depth <= dynamic_replan::MAX_RUN_SCOPED_HIERARCHY_DEPTH,
        "contract_first requires max_depth at most 2"
    );
    validate_commands(&contract.contract_checks)?;
    ensure!(
        plan.assignments
            .first()
            .is_some_and(|assignment| assignment.id == contract.contract_wave),
        "contract_wave assignment must appear first in the plan"
    );
    let mut implementation_paths = Vec::<&Path>::new();
    for assignment in &plan.assignments {
        ensure!(
            assignment.phase == AssignmentPhase::Execution
                && assignment.role == AgentRole::Worker
                && assignment.worker_assignments.is_empty()
                && !assignment.assigned_paths.is_empty(),
            "contract_first assignment '{}' must be a writable terminal Worker",
            assignment.id
        );
        if assignment.id == contract.contract_wave {
            ensure!(
                !contract.parallel_impl_wave.contains_key(&assignment.id),
                "contract assignment also appears in parallel_impl_wave"
            );
            ensure!(
                contract.frozen_contract_paths == assignment.assigned_paths,
                "contract_wave assigned_paths must equal frozen_contract_paths"
            );
        } else {
            enforce_read_only(&assignment.assigned_paths, &contract.frozen_contract_paths)?;
            let commands = contract
                .parallel_impl_wave
                .get(&assignment.id)
                .with_context(|| format!("parallel_impl_wave omits '{}'", assignment.id))?;
            validate_commands(commands)?;
            for command in commands {
                validate_implementation_check(
                    command,
                    &contract.frozen_contract_paths,
                    &assignment.assigned_paths,
                    None,
                )
                .with_context(|| format!("invalid contract check for '{}'", assignment.id))?;
            }
            ensure!(
                !assignment.assigned_paths.iter().any(|path| {
                    implementation_paths
                        .iter()
                        .any(|other| scopes_overlap(path, other))
                }),
                "contract-first implementation scopes must be disjoint"
            );
            implementation_paths.extend(assignment.assigned_paths.iter().map(PathBuf::as_path));
        }
    }
    Ok(())
}

fn validate_commands(commands: &[Vec<String>]) -> Result<()> {
    ensure!(
        (1..=16).contains(&commands.len()),
        "each contract wave assignment requires 1 to 16 executable checks"
    );
    for command in commands {
        ensure!(
            (1..=64).contains(&command.len())
                && !command[0].trim().is_empty()
                && command
                    .iter()
                    .all(|arg| arg.len() <= 4096 && !arg.contains('\0')),
            "contract checks must be nonempty bounded argv arrays"
        );
    }
    Ok(())
}

/// Implementation checks may run a frozen executable or a trusted tool.
/// Interpreters must take a frozen script as their first operand.
pub(super) fn validate_implementation_check(
    command: &[String],
    frozen: &[PathBuf],
    writable: &[PathBuf],
    workspace: Option<&Path>,
) -> Result<()> {
    let (program, args) = command
        .split_first()
        .context("contract check argv is empty")?;
    let has_separator =
        program.contains(std::path::MAIN_SEPARATOR) || (cfg!(windows) && program.contains('/'));
    let program = Path::new(program);
    let path = if !program.has_root() && has_separator {
        program
    } else {
        let tool = program.file_name().and_then(|name| name.to_str());
        if program.has_root() {
            ensure!(
                program
                    .parent()
                    .is_some_and(|root| root == Path::new("/bin") || root == Path::new("/usr/bin")),
                "absolute implementation check executables must come from /bin or /usr/bin"
            );
            if workspace.is_some() {
                let resolved = fs::canonicalize(program)?;
                ensure!(
                    crate::merge::held_out::public_program_path(&resolved) && resolved.is_file(),
                    "implementation check tool must resolve to a public system executable"
                );
            }
        } else {
            ensure!(
                program.file_name() == Some(program.as_os_str()),
                "invalid implementation check executable"
            );
        }
        match tool {
            Some("sh" | "bash" | "python3") => {
                let script = args
                    .first()
                    .filter(|arg| !arg.starts_with('-'))
                    .context("implementation check interpreter requires a frozen script operand")?;
                Path::new(script)
            }
            Some("true" | "false" | "test" | "cmp" | "grep" | "cat" | "wc") => return Ok(()),
            _ => bail!(
                "implementation check executable must be a frozen path or an allowlisted tool"
            ),
        }
    };
    let check_scope = |path: &Path| {
        ensure!(
            !writable.iter().any(|scope| scopes_overlap(path, scope)),
            "implementation check executable or script overlaps a lane writable path"
        );
        ensure!(
            frozen.iter().any(|scope| path.starts_with(scope)),
            "implementation check executable or script must be under frozen_contract_paths"
        );
        Ok(())
    };
    check_scope(&normalize_repo_relative_path(path)?)?;
    if let Some(workspace) = workspace {
        let workspace = fs::canonicalize(workspace)?;
        let resolved = fs::canonicalize(workspace.join(path))
            .context("implementation check executable or script could not be resolved")?;
        check_scope(resolved.strip_prefix(&workspace).context(
            "implementation check executable or script resolves outside the workspace",
        )?)?;
        ensure!(
            resolved.is_file(),
            "implementation check must resolve to a file"
        );
    }
    Ok(())
}

#[derive(Deserialize)]
struct ReviewedCandidate {
    candidate_tree: String,
    candidate_binding: CandidateValidationBinding,
    base_commit: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct FreezeReceipt {
    version: u32,
    assignment_id: String,
    primary_head: String,
    source_base: String,
    frozen_base: String,
    candidate_tree: String,
    candidate_binding: CandidateValidationBinding,
    #[serde(serialize_with = "serialize_paths")]
    frozen_contract_paths: Vec<PathBuf>,
}

pub(super) fn freeze(
    artifacts: &Mutex<SharedSupervisorArtifacts<'_>>,
    repo: &Path,
    wave: &WaveExecution<'_>,
    assignment_id: &str,
    receipt_path: &str,
    outcome: &AssignmentExecutionOutcome,
) -> Result<Oid> {
    let inspection = outcome
        .candidate_inspection
        .as_ref()
        .context("accepted contract wave omitted candidate evidence")?;
    with_supervisor_artifacts(artifacts, |writer, _| {
        let path = Path::new("reports").join(format!("{assignment_id}.candidate.json"));
        let manifest: ReviewedCandidate = serde_json::from_slice(
            &writer.read_authenticated(&path, MAX_SUPERVISOR_REPORT_BYTES)?,
        )?;
        ensure!(
            manifest.candidate_binding == inspection.binding
                && manifest.base_commit == wave.base.to_string()
                && inspection.binding.primary_head.as_deref()
                    == Some(wave.primary_head.to_string().as_str())
                && inspection.binding.agent_id == assignment_id,
            "accepted contract wave candidate differs from the retained freeze evidence"
        );
        let tree = Oid::from_str(&manifest.candidate_tree)?;
        let patch = writer
            .read_authenticated(&path.with_extension("patch"), MAX_SUPERVISOR_REPORT_BYTES)?;
        ensure!(
            Oid::hash_object(ObjectType::Blob, &patch)?.to_string() == inspection.binding.diff_oid,
            "contract freeze patch differs from the accepted candidate"
        );
        let base = materialize_contract_base(repo, wave.primary_head, wave.base, tree, &patch)?;
        writer.write_json(
            receipt_path,
            &FreezeReceipt {
                version: 1,
                assignment_id: assignment_id.into(),
                primary_head: wave.primary_head.to_string(),
                source_base: manifest.base_commit,
                frozen_base: base.to_string(),
                candidate_tree: manifest.candidate_tree,
                candidate_binding: manifest.candidate_binding,
                frozen_contract_paths: wave.plan.frozen_contract_paths.clone(),
            },
            ArtifactFileDisposition::PrivateEvidence,
        )?;
        Ok(base)
    })
}

pub(super) fn resume_revision<'a>(
    writer: &ArtifactRunWriter,
    repo: &Path,
    contract: &'a ContractFirst,
    approved_assignment_id: &'a str,
) -> Result<WaveExecution<'a>> {
    let receipt: FreezeReceipt = serde_json::from_slice(&writer.read_authenticated(
        Path::new("reports/contract-freeze.json"),
        MAX_SUPERVISOR_REPORT_BYTES,
    )?)?;
    let primary_head = current_head_oid(repo)?;
    ensure!(
        receipt.version == 1
            && receipt.assignment_id == contract.contract_wave
            && receipt.primary_head == primary_head.to_string()
            && receipt.source_base == receipt.primary_head
            && receipt.frozen_contract_paths == contract.frozen_contract_paths,
        "paused contract freeze no longer matches its authenticated plan and primary HEAD"
    );
    let base = Oid::from_str(&receipt.frozen_base)?;
    let repository = crate::git_repository::open(repo)?;
    let commit = repository.find_commit(base)?;
    ensure!(
        commit.parent_count() == 1
            && commit.parent_id(0)? == primary_head
            && commit.tree_id().to_string() == receipt.candidate_tree,
        "paused contract freeze has changed"
    );
    Ok(WaveExecution {
        base,
        primary_head,
        plan: contract,
        mode: WaveMode::Revision(approved_assignment_id),
    })
}

#[cfg(test)]
mod tests;
