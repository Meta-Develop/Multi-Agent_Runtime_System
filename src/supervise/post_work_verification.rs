//! Post-work verification for goals that explicitly name their target files.
//!
//! The contract replaces a check known before launch with a mandatory floor
//! after the work: preclaim records the verification path as `deferred`, and the
//! parent rejects the candidate before review unless the Worker's bound journal
//! proves that a reported check succeeded on the exact candidate content. The
//! floor proves that a check ran. Independent review still judges its adequacy.
use super::bounded_change::AssignmentBinding;
use super::*;
use anyhow::ensure;

const PREFIX: &str = "mars-preclaim-v1:";
const KIND: &str = "post_work_verification";
/// Same bound as the deterministic preclaim scope limit.
const MAX_PATHS: usize = 16;
const MAX_COMMAND_NESTING: usize = 4;

/// Worker instructions, rendered only for an assignment under this contract.
pub(super) const WORKER_GUIDANCE: &str = r#"
Post-work verification (mandatory; MARS rejects the candidate before review otherwise):
- After the final edit, run at least one check through the bound journal. It must exit 0 and leave the worktree unchanged. Any later edit invalidates it; run it again.
- Report that check in validation_results with command as a JSON array copied byte-for-byte from its journal record.
- For anything except prose documentation the check must be a recognized test, lint, type-check, build or syntax-check command, for example `cargo test`, `pytest`, `python3 -m py_compile <file>`, `bash -n <file>`, `shellcheck <file>`, `node --check <file>`, `npm test`, `go vet`, `make test`, or a repository test script such as `scripts/tests/<name>`. Other programs, inline code (`-c`, `-e`) and version, help, list or dry-run options do not count.
- Run the check directly or as a simple `&&` chain. Do not use pipes, `||`, heredocs, variables or command substitution, and do not follow it with `; <another command>`.
"#;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Contract {
    pub paths: Vec<String>,
    execution_assignment: AssignmentBinding,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    planning_assignment: Option<AssignmentBinding>,
}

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
    let contract = match declaration(assignment) {
        Ok(None) => return true,
        Ok(Some(contract)) => Ok(contract),
        Err(error) => Err(error),
    };
    // A simulation cannot execute or publish. A failed report is already
    // rejected and keeps its own evidence and review handling.
    if context.execution_runtime == SupervisorExecutionRuntime::NonpublishableSimulation
        || report_failed(report)
    {
        return true;
    }
    let result = contract.and_then(|contract| {
        let candidate = candidate.context("candidate evidence is missing")?;
        let worktree = match (&preflight.worktree_write_lease, context.execution_target) {
            (Some(lease), _) => lease.path(),
            (None, Some(_)) => context.repo,
            (None, None) => bail!("candidate has no bound worktree"),
        };
        verify_candidate(
            &contract,
            &context.requested_plan.assignments,
            assignment,
            worktree,
            &candidate.changed_paths,
            journals.get(&assignment.id),
            &report.validation_results,
        )
    });
    enforce(result, &assignment.assigned_paths, report)
}

fn verify_candidate(
    contract: &Contract,
    requested_assignments: &[OrchestratorAssignment],
    assignment: &OrchestratorAssignment,
    worktree: &Path,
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
    verify_floor(&contract.paths, changed, validations, journal, |path| {
        Ok(observed_path_digest(&binding, path)?.0)
    })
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
            || supported.any(|validation| is_real_check(&validation.command, 0)),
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
const NEUTRAL_PROGRAMS: &[&str] = &[
    ":", "cat", "cd", "echo", "git", "ls", "mkdir", "printf", "pwd", "true",
];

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
/// closed. Review still judges whether the check is adequate.
fn is_real_check(command: &[String], depth: usize) -> bool {
    let Some((program, args)) = strip_environment(command).and_then(<[String]>::split_first) else {
        return false;
    };
    if depth > MAX_COMMAND_NESTING {
        return false;
    }
    // A program with a path is a tool only inside a `bin` directory; any other
    // path must be a repository test script.
    let name = match program.rsplit_once('/') {
        None => program.as_str(),
        Some((parent, name)) if matches!(parent.rsplit('/').next(), Some("bin" | ".bin")) => name,
        Some(_) => return is_check_script(program) && !has_inert_option(program, args),
    };
    let nested = |inner: &[String]| is_real_check(inner, depth + 1);
    match name {
        "bash" | "sh" | "dash" | "zsh" | "ksh" => shell_runs_check(args, depth),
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
        _ => !has_inert_option(name, args) && tool_runs_check(name, args),
    }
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

/// Options that make a tool print, list, plan, read standard input or always
/// succeed instead of checking anything.
fn has_inert_option(tool: &str, args: &[String]) -> bool {
    args.iter().any(|arg| {
        let option = arg.split_once('=').map_or(arg.as_str(), |(name, _)| name);
        if arg == "-" || arg.starts_with("/dev/") {
            return true;
        }
        if ["--help", "--version", "--list", "--generate-"]
            .iter()
            .any(|prefix| option.starts_with(prefix))
        {
            return true;
        }
        // `-h`, `-V` and bundles such as `-qV`; `ctest -V` only means verbose.
        if let Some(flags) = option.strip_prefix('-') {
            if flags.bytes().all(|flag| b"hqsvxV".contains(&flag))
                && (flags.contains('h') || (flags.contains('V') && tool != "ctest"))
            {
                return true;
            }
        }
        matches!(
            option,
            "-help"
                | "-version"
                | "--clean"
                | "--co"
                | "--collect-only"
                | "--dry"
                | "--dry-run"
                | "--env-info"
                | "--exit-zero"
                | "--fixtures"
                | "--fixtures-per-test"
                | "--if-present"
                | "--init"
                | "--just-print"
                | "--markers"
                | "--print-config"
                | "--print-labels"
                | "--recon"
                | "--setup-only"
                | "--setup-plan"
                | "--show-files"
                | "--show-only"
                | "--show-settings"
                | "--showConfig"
                | "--stdin"
        )
    })
}

/// The allowlist of check tools. `has_inert_option` has already been applied.
fn tool_runs_check(name: &str, args: &[String]) -> bool {
    let has = |options: &[&str]| args.iter().any(|arg| options.contains(&arg.as_str()));
    let first = args.first().map(String::as_str);
    let has_operand = args.iter().any(|arg| !arg.starts_with('-'));
    match name {
        "cargo" => cargo_runs_check(args),
        "go" => go_runs_check(args),
        "make" | "gmake" => make_runs_check(args),
        "npm" | "pnpm" | "yarn" | "bun" => package_script_runs_check(name, args),
        "node" => node_runs_check(args),
        "perl" | "ruby" => syntax_or_script_check(args),
        "jq" => {
            matches!(args.split_first(), Some((filter, files)) if filter == "empty"
                && !files.is_empty()
                && files.iter().all(|file| !file.starts_with('-')))
        }
        "pytest" | "py.test" | "pyright" | "flake8" => true,
        "pylint" | "shellcheck" | "yamllint" => has_operand && !has(&["-v"]),
        "mypy" => !has(&["-c", "--command"]),
        "ruff" => {
            first == Some("check") || (first == Some("format") && has(&["--check", "--diff"]))
        }
        "black" => has(&["--check"]) && !has(&["-c", "--code"]),
        "prettier" => has(&["--check", "-c"]) && has_operand && !has(&["-v"]),
        "shfmt" => has(&["-d", "--diff"]) && has_operand,
        // `-v` prints the version of these tools.
        "tsc" => !has(&["-v", "-d"]),
        "eslint" | "bats" => has_operand && !has(&["-v"]),
        "jest" => !has(&["-v"]),
        "vitest" => !has(&["-v"]) && !matches!(first, Some("list" | "init" | "bench")),
        "ctest" => !has(&["-N"]),
        name if is_python(name) => python_runs_check(args),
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

fn cargo_runs_check(args: &[String]) -> bool {
    let args = match args.split_first() {
        Some((toolchain, rest)) if toolchain.starts_with('+') => rest,
        _ => args,
    };
    let checks_only = args.iter().any(|arg| arg == "--check");
    match args.first().map(String::as_str) {
        Some("test" | "check" | "clippy" | "build") => true,
        Some("nextest") => args.get(1).is_some_and(|sub| sub == "run"),
        Some("fmt") => checks_only,
        _ => false,
    }
}

fn go_runs_check(args: &[String]) -> bool {
    matches!(
        args.first().map(String::as_str),
        Some("test" | "vet" | "build")
    ) && !args.iter().skip(1).any(|arg| {
        let option = arg.split_once('=').map_or(arg.as_str(), |(name, _)| name);
        option.starts_with('-')
            && matches!(
                option.trim_start_matches('-'),
                "n" | "list" | "exec" | "toolexec" | "vettool" | "h" | "help"
            )
    })
}

/// Only options that keep every recipe running and its failure visible.
fn make_runs_check(args: &[String]) -> bool {
    let mut found = false;
    let mut index = 0;
    while let Some(arg) = args.get(index) {
        match arg.as_str() {
            "-C" | "-f" => index += 1,
            "-B" | "-k" | "-s" => {}
            jobs if jobs
                .strip_prefix("-j")
                .is_some_and(|count| count.bytes().all(|byte| byte.is_ascii_digit())) => {}
            other if other.starts_with('-') || other.contains('=') => return false,
            target => found |= is_check_task(target),
        }
        index += 1;
    }
    found
}

fn package_script_runs_check(tool: &str, args: &[String]) -> bool {
    // `-v` prints the version of the package manager.
    if args.iter().any(|arg| arg == "-v") {
        return false;
    }
    let builds = |task: &str| task == "build" || is_check_task(task);
    match (args.first().map(String::as_str), args.get(1)) {
        (Some("test" | "t"), _) => true,
        (Some("run" | "run-script"), Some(task)) => builds(task),
        // These also run a package script by its bare name.
        (Some("check"), _) if tool == "yarn" => false,
        (Some(task), _) if matches!(tool, "pnpm" | "yarn") => builds(task),
        _ => false,
    }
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

fn node_runs_check(args: &[String]) -> bool {
    let Some((first, rest)) = args.split_first() else {
        return false;
    };
    let plain_operands = |args: &[String]| args.iter().all(|arg| !arg.starts_with('-'));
    match first.as_str() {
        "--test" => rest
            .iter()
            .all(|arg| !arg.starts_with('-') || arg.starts_with("--test-")),
        "--check" | "-c" => !rest.is_empty() && plain_operands(rest),
        script => is_check_script(script),
    }
}

/// `ruby -c <file>`, `perl -wc <file>`, or a test script.
fn syntax_or_script_check(args: &[String]) -> bool {
    let options = args.iter().take_while(|arg| arg.starts_with('-')).count();
    let (options, operands) = args.split_at(options);
    let Some(operand) = operands.first() else {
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
    syntax || is_check_script(operand)
}

fn python_runs_check(args: &[String]) -> bool {
    let mut index = 0;
    while let Some(arg) = args.get(index) {
        match arg.as_str() {
            "-m" => {
                let Some((module, rest)) = args.get(index + 1..).and_then(<[String]>::split_first)
                else {
                    return false;
                };
                let has_operand = rest.iter().any(|arg| !arg.starts_with('-'));
                return match module.as_str() {
                    "unittest" => true,
                    "py_compile" | "compileall" => has_operand,
                    "pytest" | "mypy" | "ruff" | "flake8" | "pylint" | "black" | "yamllint" => {
                        tool_runs_check(module, rest)
                    }
                    _ => false,
                };
            }
            "-W" | "-X" => index += 2,
            // Switches without a value. Inline code (`-c`, `-Bc`) is not one.
            flags
                if flags.len() > 1
                    && flags.starts_with('-')
                    && flags[1..]
                        .bytes()
                        .all(|flag| b"BEIOPSbdqsuv".contains(&flag)) =>
            {
                index += 1;
            }
            script => return is_check_script(script),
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

fn shell_runs_check(args: &[String], depth: usize) -> bool {
    let Some((options, index)) = shell_options(args, b"celnoux") else {
        return false;
    };
    let Some(operand) = args.get(index) else {
        return false;
    };
    match (options.inline, options.noexec) {
        (true, true) => false,
        (true, false) => script_runs_check(operand, options.errexit, depth),
        (false, true) => !operand.starts_with("/dev/"),
        (false, false) => is_check_script(operand) && !has_inert_option("sh", &args[index + 1..]),
    }
}

/// Whether the exit status of an inline script proves that its checks passed.
///
/// Only two positions decide that status: every member of the final `&&` list,
/// and an earlier stand-alone command under errexit. A check anywhere else can
/// fail unnoticed, so it voids the script, as does any unrecognized command.
fn script_runs_check(script: &str, mut errexit: bool, depth: usize) -> bool {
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
            if is_real_check(segment, depth + 1) {
                if !decides_status {
                    return false;
                }
                found = true;
            } else if !is_neutral(segment) {
                return false;
            }
        }
    }
    found
}

fn is_neutral(segment: &[String]) -> bool {
    match segment.split_first() {
        Some((program, assignments)) if program == "export" => {
            !assignments.is_empty()
                && assignments
                    .iter()
                    .all(|word| is_environment_assignment(word))
                && strip_environment(assignments).is_some()
        }
        Some((program, _)) => NEUTRAL_PROGRAMS.contains(&program.as_str()),
        None => false,
    }
}

/// Split a script into `;`/newline separated lists of `&&`-joined commands,
/// without redirections. The result is never empty. Returns `None` for syntax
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
                words.start_redirection()?;
                match chars.peek() {
                    Some('<') => return None,
                    Some('>') if c == '<' => return None,
                    Some('>' | '&') => {
                        chars.next();
                    }
                    _ => {}
                }
            }
            ' ' | '\t' => words.end_word(),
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

/// The words of one simple command while it is read; redirections are dropped.
#[derive(Default)]
struct SegmentWords {
    words: Vec<String>,
    current: Option<String>,
    redirecting: bool,
    redirected: bool,
}

impl SegmentWords {
    fn open(&mut self) {
        self.current.get_or_insert_with(String::new);
    }

    fn push(&mut self, c: char) {
        self.current.get_or_insert_with(String::new).push(c);
    }

    fn end_word(&mut self) {
        if let Some(word) = self.current.take() {
            // A redirection target is not an argument.
            if !std::mem::take(&mut self.redirecting) {
                self.words.push(word);
            }
        }
    }

    /// A number directly before the operator is a file descriptor.
    fn start_redirection(&mut self) -> Option<()> {
        let descriptor = self
            .current
            .as_deref()
            .is_some_and(|word| !word.is_empty() && word.bytes().all(|b| b.is_ascii_digit()));
        if descriptor && !self.redirecting {
            self.current = None;
        }
        self.end_word();
        // `> >file` has no target for the first operator.
        if self.redirecting {
            return None;
        }
        self.redirecting = true;
        self.redirected = true;
        Some(())
    }

    /// The finished command, or `None` if a redirection has no target or no
    /// command. A bare `>file` succeeds and would hide the status before it.
    fn finish(&mut self) -> Option<Vec<String>> {
        self.end_word();
        let redirected = std::mem::take(&mut self.redirected);
        let words = std::mem::take(&mut self.words);
        if self.redirecting || (redirected && words.is_empty()) {
            return None;
        }
        Some(words)
    }
}

#[cfg(test)]
mod tests;
