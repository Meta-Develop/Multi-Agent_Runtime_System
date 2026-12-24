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
- For anything except prose documentation the check must exercise the change: tests, a syntax or type check, a linter, or running the program. git, echo, true, cat and grep commands are not enough.
- Run the check directly or as a simple `&&` chain. Do not use pipes, `||`, heredocs or command substitution, and do not follow it with `; <another command>`.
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
            || supported.any(|validation| exercises_code(&validation.command, changed, 0)),
        "code changes need a check beyond git, output and text-inspection commands, run directly or as a simple `&&` chain"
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

/// Programs whose success says nothing about changed code.
const INERT_PROGRAMS: &[&str] = &[
    ":",
    ".",
    "[",
    "awk",
    "basename",
    "cat",
    "cd",
    "cmp",
    "cut",
    "date",
    "diff",
    "dirname",
    "du",
    "echo",
    "egrep",
    "export",
    "false",
    "fgrep",
    "file",
    "find",
    "git",
    "grep",
    "head",
    "hash",
    "id",
    "less",
    "ls",
    "mkdir",
    "more",
    "od",
    "popd",
    "printenv",
    "printf",
    "ps",
    "pushd",
    "pwd",
    "readlink",
    "realpath",
    "rg",
    "sed",
    "set",
    "sha256sum",
    "sleep",
    "sort",
    "source",
    "stat",
    "tail",
    "test",
    "touch",
    "tr",
    "tree",
    "true",
    "type",
    "ulimit",
    "umask",
    "uname",
    "uniq",
    "unset",
    "wc",
    "which",
    "whoami",
    "xargs",
    "yes",
];

/// Shell words that change control flow, so exit status alone proves nothing.
const CONTROL_WORDS: &[&str] = &[
    "!", "[[", "alias", "break", "builtin", "case", "continue", "coproc", "do", "done", "elif",
    "else", "enable", "esac", "eval", "exec", "exit", "fi", "for", "function", "if", "return",
    "select", "shopt", "then", "trap", "until", "while", "{", "}",
];

/// Whether a successful exit proves that some check beyond an inert command
/// ran. Unsupported syntax is not credited; review judges the check's adequacy.
fn exercises_code(command: &[String], changed: &[PathBuf], depth: usize) -> bool {
    let words = command
        .iter()
        .skip_while(|word| is_environment_assignment(word))
        .cloned()
        .collect::<Vec<_>>();
    let Some((program, args)) = words.split_first() else {
        return false;
    };
    if depth > MAX_COMMAND_NESTING || program.contains('$') {
        return false;
    }
    let name = program.rsplit('/').next().unwrap_or_default();
    if name.is_empty() || INERT_PROGRAMS.contains(&name) || CONTROL_WORDS.contains(&name) {
        return false;
    }
    if let [only] = args {
        if matches!(
            only.as_str(),
            "--version" | "-V" | "-v" | "version" | "--help" | "-h" | "help"
        ) && !mentions_changed_file(&words, changed)
        {
            return false;
        }
    }
    if args.iter().any(|arg| arg == "--collect-only") {
        return false;
    }
    match name {
        "bash" | "sh" | "dash" | "zsh" | "ksh" => shell_exercises_code(args, changed, depth),
        "command" | "env" | "nice" | "nohup" | "time" | "timeout" => wrapped_command(name, args)
            .is_some_and(|inner| exercises_code(inner, changed, depth + 1)),
        "nix" => match args
            .iter()
            .position(|arg| arg == "-c" || arg == "--command")
        {
            Some(index) => exercises_code(&args[index + 1..], changed, depth + 1),
            None => matches!(args.first().map(String::as_str), Some("build" | "flake")),
        },
        "uv" | "poetry" | "pipenv" | "pdm" => match args.split_first() {
            Some((run, inner)) if run == "run" => exercises_code(inner, changed, depth + 1),
            _ => false,
        },
        "node" | "perl" | "ruby" => interpreter_exercises_code(args, "-e", changed),
        name if name.starts_with("python") => interpreter_exercises_code(args, "-c", changed),
        _ => true,
    }
}

fn is_environment_assignment(word: &str) -> bool {
    word.split_once('=').is_some_and(|(name, _)| {
        !name.is_empty()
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

/// Inline interpreter code must at least refer to a changed file or module.
fn interpreter_exercises_code(args: &[String], inline: &str, changed: &[PathBuf]) -> bool {
    match args.iter().position(|arg| arg == inline) {
        Some(index) => mentions_changed_file(&args[index + 1..], changed),
        None => args.iter().any(|arg| !arg.starts_with('-')),
    }
}

fn mentions_changed_file(words: &[String], changed: &[PathBuf]) -> bool {
    changed.iter().any(|path| {
        let name = path.file_name().and_then(std::ffi::OsStr::to_str);
        let stem = path.file_stem().and_then(std::ffi::OsStr::to_str);
        words.iter().any(|word| {
            name.is_some_and(|name| word.contains(name))
                || stem.is_some_and(|stem| {
                    word.split(|c: char| !c.is_alphanumeric() && !matches!(c, '_' | '-'))
                        .any(|part| part == stem)
                })
        })
    })
}

fn shell_exercises_code(args: &[String], changed: &[PathBuf], depth: usize) -> bool {
    let mut inline = false;
    let mut errexit = false;
    let mut noexec = false;
    let mut index = 0;
    while let Some(option) = args.get(index).filter(|arg| arg.starts_with('-')) {
        let Some(flags) = option.strip_prefix('-').filter(|flags| {
            !flags.is_empty() && flags.bytes().all(|flag| b"celnoux".contains(&flag))
        }) else {
            return false;
        };
        inline |= flags.contains('c');
        errexit |= flags.contains('e');
        noexec |= flags.contains('n');
        index += 1 + usize::from(flags.contains('o'));
    }
    let Some(operand) = args.get(index) else {
        return false;
    };
    if !inline {
        // Running a script, or `bash -n <script>` as a syntax check.
        return true;
    }
    if noexec {
        return false;
    }
    let Some(lists) = shell_command_lists(operand) else {
        return false;
    };
    let last = lists.len().saturating_sub(1);
    for (position, list) in lists.iter().enumerate() {
        for segment in list {
            let program = segment
                .iter()
                .find(|word| !is_environment_assignment(word))
                .map(String::as_str)
                .unwrap_or_default();
            if CONTROL_WORDS.contains(&program) {
                return false;
            }
            if program == "set" {
                if position != 0 || !plain_set_options(&segment[1..]) {
                    return false;
                }
                errexit |= segment[1..]
                    .iter()
                    .any(|word| word == "errexit" || (word.starts_with('-') && word.contains('e')));
            }
        }
    }
    // Only these commands decide the script's exit status: every member of the
    // final `&&` list, and earlier stand-alone commands under errexit.
    lists.iter().enumerate().any(|(position, list)| {
        (position == last || (errexit && list.len() == 1))
            && list
                .iter()
                .any(|segment| exercises_code(segment, changed, depth + 1))
    })
}

fn plain_set_options(options: &[String]) -> bool {
    !options.is_empty()
        && options.iter().all(|word| {
            matches!(word.as_str(), "errexit" | "nounset" | "pipefail" | "xtrace")
                || word.strip_prefix('-').is_some_and(|flags| {
                    !flags.is_empty() && flags.bytes().all(|flag| b"euox".contains(&flag))
                })
        })
}

/// Split a script into `;`/newline separated lists of `&&`-joined commands.
/// Returns `None` for syntax that can hide or replace an exit status.
fn shell_command_lists(script: &str) -> Option<Vec<Vec<Vec<String>>>> {
    let mut lists: Vec<Vec<Vec<String>>> = Vec::new();
    let mut list: Vec<Vec<String>> = Vec::new();
    let mut words: Vec<String> = Vec::new();
    let mut word: Option<String> = None;
    let mut quote: Option<char> = None;
    let mut joined = false;
    let mut chars = script.chars().peekable();
    while let Some(c) = chars.next() {
        if let Some(open) = quote {
            let current = word.get_or_insert_with(String::new);
            match c {
                c if c == open => quote = None,
                '\\' if open == '"' => current.extend(chars.next()),
                '`' if open == '"' => return None,
                '$' if open == '"' && chars.peek() == Some(&'(') => return None,
                c => current.push(c),
            }
            continue;
        }
        match c {
            '\'' | '"' => {
                quote = Some(c);
                word.get_or_insert_with(String::new);
            }
            '\\' => match chars.next()? {
                '\n' => {}
                escaped => word.get_or_insert_with(String::new).push(escaped),
            },
            '`' | '|' | '(' | ')' => return None,
            '$' if chars.peek() == Some(&'(') => return None,
            '#' if word.is_none() => return None,
            '<' | '>' => {
                words.extend(word.take());
                match chars.peek() {
                    Some('<') => return None,
                    Some('>' | '&') => {
                        chars.next();
                    }
                    _ => {}
                }
            }
            ' ' | '\t' => words.extend(word.take()),
            '&' => {
                if chars.next() != Some('&') {
                    return None;
                }
                words.extend(word.take());
                if words.is_empty() {
                    return None;
                }
                list.push(std::mem::take(&mut words));
                joined = true;
            }
            ';' | '\n' => {
                words.extend(word.take());
                if words.is_empty() {
                    if c == ';' {
                        return None;
                    }
                    // Blank line, or a line break directly after `&&`.
                    continue;
                }
                list.push(std::mem::take(&mut words));
                lists.push(std::mem::take(&mut list));
                joined = false;
            }
            c if c.is_whitespace() || c.is_control() => return None,
            c => word.get_or_insert_with(String::new).push(c),
        }
    }
    words.extend(word);
    if quote.is_some() || (joined && words.is_empty()) {
        return None;
    }
    if !words.is_empty() {
        list.push(words);
        lists.push(list);
    }
    (!lists.is_empty()).then_some(lists)
}

#[cfg(test)]
mod tests;
