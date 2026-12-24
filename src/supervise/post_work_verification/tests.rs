use super::super::tests::injected_child_report;
use super::*;

const SCRIPT: &str = "scripts/deploy.sh";

struct Fixture {
    _temp: tempfile::TempDir,
    repo: PathBuf,
}

/// A committed repository holding one shell script, one Python file and prose.
fn fixture() -> Fixture {
    let temp = tempfile::tempdir().expect("temporary repository");
    let repo = temp.path().join("repo");
    let repository = Repository::init(&repo).expect("initialize repository");
    let mut index = repository.index().expect("open index");
    for (path, contents) in [
        (SCRIPT, "echo deploy\n"),
        ("tools/report.py", "print('report')\n"),
        ("docs/guide.md", "# Guide\n"),
        ("README.md", "# Fixture\n"),
        ("docs/README.md", "# Docs\n"),
    ] {
        let target = repo.join(path);
        fs::create_dir_all(target.parent().expect("parent")).expect("create parent");
        fs::write(target, contents).expect("write file");
        index.add_path(Path::new(path)).expect("stage file");
    }
    index.write().expect("write index");
    let tree = repository
        .find_tree(index.write_tree().expect("write tree"))
        .expect("find tree");
    let signature =
        git2::Signature::now("mars test", "mars-test@example.invalid").expect("signature");
    repository
        .commit(Some("HEAD"), &signature, &signature, "baseline", &tree, &[])
        .expect("commit baseline");
    let repo = fs::canonicalize(repo).expect("canonical repository");
    Fixture { _temp: temp, repo }
}

fn lower(repo: &Path, file: &str, task: &str) -> SupervisorPlan {
    let session = planning::task_planning_session_with_test_inventory(
        repo,
        "",
        task,
        vec![PathBuf::from(file)],
    )
    .expect("plan goal");
    supervisor_plan_from_task_planning_session_in_repo(repo, task, "", &session)
        .expect("lower goal")
}

fn declared(repo: &Path, file: &str, task: &str) -> Option<Contract> {
    declaration(&lower(repo, file, task).assignments[0]).expect("generated notes are valid")
}

fn words(command: &[&str]) -> Vec<String> {
    command.iter().map(|word| word.to_string()).collect()
}

fn digest(repo: &Path, path: &Path) -> Result<String> {
    let binding = crate::safe_state::DirectoryBindingGuard::bind(repo)?;
    Ok(observed_path_digest(&binding, path)?.0)
}

/// Builds the same observed record chain as the bound journal wrapper.
struct Journal {
    repo: PathBuf,
    state: BTreeMap<PathBuf, String>,
    entries: Vec<WorkerExecutionJournalEntry>,
}

impl Journal {
    fn new(repo: &Path) -> Self {
        Self {
            repo: repo.to_path_buf(),
            state: BTreeMap::new(),
            entries: Vec::new(),
        }
    }

    fn push(
        &mut self,
        phase: WorkerJournalObservationPhase,
        command: &[&str],
        after: BTreeMap<PathBuf, String>,
        exit_code: Option<i32>,
    ) {
        let changed_paths = self
            .state
            .keys()
            .chain(after.keys())
            .filter(|path| self.state.get(*path) != after.get(*path))
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let before = std::mem::replace(&mut self.state, after.clone());
        self.entries.push(WorkerExecutionJournalEntry {
            command: words(command),
            cwd: self.repo.clone(),
            start_timestamp: "2026-01-01T00:00:00Z".to_string(),
            end_timestamp: "2026-01-01T00:00:01Z".to_string(),
            changed_paths,
            observation: Some(WorkerJournalObservation {
                worktree: self.repo.clone(),
                worktree_identity: crate::safe_state::FileIdentity { device: 1, file: 1 },
                head_oid: Some("1".repeat(40)),
                phase,
                before,
                after,
                declared_paths: Vec::new(),
                failure: None,
                exit_code,
            }),
        });
    }

    fn edit(&mut self, path: &str, contents: &str) {
        fs::write(self.repo.join(path), contents).expect("edit file");
        let mut after = self.state.clone();
        after.insert(
            PathBuf::from(path),
            digest(&self.repo, Path::new(path)).expect("digest edited file"),
        );
        self.push(
            WorkerJournalObservationPhase::NativeEdit,
            &["edit"],
            after,
            None,
        );
    }

    fn run(&mut self, command: &[&str], exit_code: i32) {
        self.push(
            WorkerJournalObservationPhase::Started,
            command,
            self.state.clone(),
            None,
        );
        self.push(
            WorkerJournalObservationPhase::Completed,
            command,
            self.state.clone(),
            Some(exit_code),
        );
    }

    fn evidence(&self) -> WorkerExecutionJournalEvidence {
        WorkerExecutionJournalEvidence {
            incoming_relative_path: PathBuf::from("worker-journals/worker.jsonl"),
            evidence_relative_path: PathBuf::from("evidence/worker.jsonl"),
            command_binding: None,
            status: WorkerExecutionJournalStatus::Loaded(self.entries.clone()),
        }
    }
}

fn validation(command: &[&str], status: ReviewStatus) -> ValidationResult {
    ValidationResult {
        name: "check".to_string(),
        status,
        command: words(command),
        message: None,
    }
}

fn passed(command: &[&str]) -> Vec<ValidationResult> {
    vec![validation(command, ReviewStatus::Succeeded)]
}

fn paths(paths: &[&str]) -> Vec<PathBuf> {
    paths.iter().map(PathBuf::from).collect()
}

fn floor(
    journal: &Journal,
    allowed: &[&str],
    changed: &[&str],
    validations: &[ValidationResult],
) -> Result<()> {
    verify_floor(
        &words(allowed),
        &paths(changed),
        validations,
        Some(&journal.evidence()),
        |path| digest(&journal.repo, path),
    )
}

fn error(result: Result<()>) -> String {
    format!("{:#}", result.expect_err("the floor must reject"))
}

#[test]
fn valid_check_on_the_final_code_passes() {
    let fixture = fixture();
    let mut journal = Journal::new(&fixture.repo);
    journal.edit(SCRIPT, "echo changed\n");
    let check = ["bash", "-n", SCRIPT];
    journal.run(&check, 0);
    floor(&journal, &[SCRIPT], &[SCRIPT], &passed(&check)).expect("valid check");
}

#[test]
fn empty_and_out_of_scope_diffs_are_rejected() {
    let fixture = fixture();
    let mut journal = Journal::new(&fixture.repo);
    let check = ["bash", "-n", SCRIPT];
    journal.run(&check, 0);
    assert!(error(floor(&journal, &[SCRIPT], &[], &passed(&check))).contains("diff is empty"));

    journal.edit(SCRIPT, "echo changed\n");
    journal.edit("tools/report.py", "print('other')\n");
    journal.run(&check, 0);
    assert!(error(floor(
        &journal,
        &[SCRIPT],
        &[SCRIPT, "tools/report.py"],
        &passed(&check),
    ))
    .contains("outside the assigned paths"));
    // A candidate that hides one journaled change is not the observed state.
    assert!(
        error(floor(&journal, &[SCRIPT], &[SCRIPT], &passed(&check)))
            .contains("does not cover exactly")
    );
}

#[test]
fn empty_unjournaled_and_failed_validation_are_rejected() {
    let fixture = fixture();
    let mut journal = Journal::new(&fixture.repo);
    journal.edit(SCRIPT, "echo changed\n");
    let check = ["bash", "-n", SCRIPT];
    journal.run(&check, 0);
    let reject = |validations: &[ValidationResult]| {
        error(floor(&journal, &[SCRIPT], &[SCRIPT], validations))
    };
    assert!(reject(&[]).contains("no validation was reported"));
    for unjournaled in [&["shellcheck", SCRIPT][..], &["bash", "-n"], &[]] {
        assert!(reject(&passed(unjournaled)).contains("exactly matches a successful journal"));
    }
    for status in [
        ReviewStatus::Failed,
        ReviewStatus::Rejected,
        ReviewStatus::Missing,
    ] {
        // One failed validation rejects even next to a valid one.
        let mut validations = passed(&check);
        validations.push(validation(&["shellcheck", SCRIPT], status));
        assert!(reject(&validations).contains("did not succeed"));
    }

    let evidence = |status| WorkerExecutionJournalEvidence {
        status,
        ..journal.evidence()
    };
    for journal_evidence in [
        None,
        Some(evidence(WorkerExecutionJournalStatus::Missing)),
        Some(evidence(WorkerExecutionJournalStatus::Invalid(
            "bad".to_string(),
        ))),
        Some(evidence(WorkerExecutionJournalStatus::Loaded(Vec::new()))),
    ] {
        assert!(verify_floor(
            &words(&[SCRIPT]),
            &paths(&[SCRIPT]),
            &passed(&check),
            journal_evidence.as_ref(),
            |path| digest(&journal.repo, path),
        )
        .is_err());
    }
}

#[test]
fn only_the_latest_successful_run_on_the_final_content_counts() {
    let fixture = fixture();
    let check = ["bash", "-n", SCRIPT];

    let mut nonzero = Journal::new(&fixture.repo);
    nonzero.edit(SCRIPT, "echo one\n");
    nonzero.run(&check, 0);
    nonzero.run(&check, 2);
    assert!(floor(&nonzero, &[SCRIPT], &[SCRIPT], &passed(&check)).is_err());

    let mut stale = Journal::new(&fixture.repo);
    stale.edit(SCRIPT, "echo one\n");
    stale.run(&check, 0);
    stale.edit(SCRIPT, "echo two\n");
    assert!(floor(&stale, &[SCRIPT], &[SCRIPT], &passed(&check)).is_err());
    stale.run(&check, 0);
    floor(&stale, &[SCRIPT], &[SCRIPT], &passed(&check)).expect("rerun after the last edit");

    // An edit outside the journal changes the content that was checked.
    fs::write(fixture.repo.join(SCRIPT), "echo unobserved\n").expect("unobserved edit");
    assert!(error(floor(&stale, &[SCRIPT], &[SCRIPT], &passed(&check)))
        .contains("changed after the last journal record"));
}

#[test]
fn code_validated_only_by_git_or_inert_commands_is_rejected() {
    let fixture = fixture();
    for check in [
        &["git", "diff", "--check"][..],
        &["git", "status"],
        &["true"],
        &["cat", SCRIPT],
        &["grep", "changed", SCRIPT],
        &["bash", "-c", "git diff --check"],
        &["bash", "-lc", "git diff --check && git status --short"],
        &["env", "LC_ALL=C", "git", "diff", "--check"],
        &["timeout", "60", "git", "diff", "--check"],
        &["nix", "develop", ".", "-c", "git", "diff", "--check"],
        &["sh", "-c", "bash -n scripts/deploy.sh || true"],
        &["sh", "-c", "bash -n scripts/deploy.sh; true"],
        &["sh", "-c", "bash -n scripts/deploy.sh | cat"],
        &["bash", "--version"],
        &["python3", "-c", "print('ok')"],
        &["pytest", "--collect-only"],
    ] {
        let mut journal = Journal::new(&fixture.repo);
        journal.edit(SCRIPT, "echo changed\n");
        journal.run(check, 0);
        assert!(
            error(floor(&journal, &[SCRIPT], &[SCRIPT], &passed(check)))
                .contains("code changes need a check"),
            "{check:?}"
        );
    }
}

#[test]
fn checks_that_exercise_code_are_accepted() {
    let changed = paths(&["tools/report.py"]);
    for check in [
        &["python3", "-m", "py_compile", "tools/report.py"][..],
        &["python3", "-c", "import report"],
        &["bash", "-lc", "python3 -m pytest -q && git diff --check"],
        &[
            "bash",
            "-c",
            "set -euo pipefail; ruff check .; git diff --check",
        ],
        &["nix", "develop", ".", "-c", "cargo", "test", "--locked"],
        &["env", "CI=1", "make", "check"],
        &["timeout", "60", "pytest"],
        &["uv", "run", "pytest"],
        &["./scripts/test.sh"],
    ] {
        assert!(exercises_code(&words(check), &changed, 0), "{check:?}");
    }
}

#[test]
fn prose_accepts_git_diff_check_but_mixed_and_executable_text_do_not() {
    let fixture = fixture();
    let check = ["git", "diff", "--check"];
    let mut journal = Journal::new(&fixture.repo);
    journal.edit("docs/guide.md", "# Changed\n");
    journal.run(&check, 0);
    floor(
        &journal,
        &["docs/guide.md"],
        &["docs/guide.md"],
        &passed(&check),
    )
    .expect("prose with a whitespace check");

    journal.edit(SCRIPT, "echo changed\n");
    journal.run(&check, 0);
    let both = ["docs/guide.md", SCRIPT];
    assert!(floor(&journal, &both, &both, &passed(&check)).is_err());

    for (path, prose) in [
        ("notes.txt", true),
        ("docs/index.RST", true),
        ("CMakeLists.txt", false),
        ("requirements-dev.txt", false),
        ("Makefile", false),
        ("config.toml", false),
        ("page.mdx", false),
    ] {
        assert_eq!(is_prose_document(Path::new(path)), prose, "{path}");
    }
}

/// The complete decision for one candidate, as made at the review boundary.
fn decide(plan: &SupervisorPlan, journal: &Journal, report: &mut OrchestratorReviewReport) -> bool {
    let execution = plan.assignments.last().expect("execution Worker");
    let contract = declaration(execution)
        .expect("valid declaration")
        .expect("declared contract");
    let result = verify_candidate(
        &contract,
        &plan.assignments,
        execution,
        &journal.repo,
        &paths(&[SCRIPT]),
        Some(&journal.evidence()),
        &report.validation_results,
    );
    enforce(result, &execution.assigned_paths, report)
}

fn review_would_dispatch(
    assignment: &OrchestratorAssignment,
    report: &OrchestratorReviewReport,
    floor_passed: bool,
) -> bool {
    let candidate = SupervisorCandidateInspection {
        binding: CandidateValidationBinding {
            version: 1,
            agent_id: assignment.id.clone(),
            primary_head: None,
            agent_head: None,
            merge_base: None,
            diff_oid: "1".repeat(40),
        },
        changed_paths: paths(&[SCRIPT]),
    };
    should_dispatch_parent_review(assignment, report, Some(&candidate), true, !floor_passed)
}

#[test]
fn successful_report_without_proven_validation_is_rejected_before_review() {
    let fixture = fixture();
    let plan = lower(&fixture.repo, SCRIPT, "Make scripts/deploy.sh quieter.");
    let execution = plan.assignments.last().expect("execution Worker");
    let mut journal = Journal::new(&fixture.repo);
    journal.edit(SCRIPT, "echo changed\n");
    journal.run(&["bash", "-n", SCRIPT], 0);
    journal.run(&["git", "diff", "--check"], 0);
    journal.run(&["shellcheck", SCRIPT], 1);
    for validations in [
        Vec::new(),
        passed(&["bats", "tests"]),
        passed(&["shellcheck", SCRIPT]),
        passed(&["git", "diff", "--check"]),
    ] {
        let mut report = injected_child_report(execution);
        report.validation_results = validations;
        assert!(!report_failed(&report));
        let floor_passed = decide(&plan, &journal, &mut report);
        assert!(!floor_passed);
        assert!(report.rejected && !report.accepted && report_failed(&report));
        assert_eq!(report.findings.len(), 1);
        assert!(!review_would_dispatch(execution, &report, floor_passed));
    }
}

#[test]
fn reviewer_rejection_still_blocks_a_candidate_that_passed_the_floor() {
    let fixture = fixture();
    let plan = lower(&fixture.repo, SCRIPT, "Make scripts/deploy.sh quieter.");
    let execution = plan.assignments.last().expect("execution Worker");
    let check = ["bash", "-n", SCRIPT];
    let mut journal = Journal::new(&fixture.repo);
    journal.edit(SCRIPT, "echo changed\n");
    journal.run(&check, 0);
    let mut report = injected_child_report(execution);
    report.validation_results = passed(&check);
    let untouched = report.clone();
    let floor_passed = decide(&plan, &journal, &mut report);
    assert!(floor_passed);
    assert_eq!(report, untouched, "the floor adds no acceptance of its own");
    assert!(review_would_dispatch(execution, &report, floor_passed));

    let output_report = serde_json::to_string(&report).expect("serialize report");
    let sources = ReviewLensRequestSources {
        child_transcript: "transcript",
        diff: "diff",
        output_report: &output_report,
    };
    let coverage = supervisor_review_coverage_requirement(execution, &report);
    let requests = plan
        .review_lenses
        .iter()
        .map(|lens| build_review_lens_request(lens, sources).expect("lens request"))
        .collect::<Vec<_>>();
    let verdicts = plan
        .review_lenses
        .iter()
        .zip(&requests)
        .enumerate()
        .map(|(index, (lens, request))| {
            ReviewLensVerdict::for_lens(
                lens,
                request.request_binding.clone(),
                if index == 0 {
                    ReviewLensVerdictStatus::Reject
                } else {
                    ReviewLensVerdictStatus::Accept
                },
                ReviewLensCoverage {
                    worker_ids: coverage.worker_ids.clone(),
                    paths: coverage.paths.clone(),
                },
                vec![(ReviewLensEvidenceKind::ModelReview, "review".to_string())],
            )
            .expect("lens verdict")
        })
        .collect();
    let aggregate = aggregate_review_lenses_against_requests(
        &plan.review_lenses,
        &requests,
        plan.review_aggregation_policy,
        coverage,
        verdicts,
    )
    .expect("aggregate verdicts");
    apply_parent_review_aggregate(execution, &mut report, aggregate);
    assert!(report.rejected && !report.accepted && report_failed(&report));
}

#[test]
fn lowering_attaches_only_to_clean_tracked_files_named_by_the_goal() {
    let fixture = fixture();
    let repo = &fixture.repo;
    for (task, expected) in [
        ("Make scripts/deploy.sh quieter.", SCRIPT),
        ("Fix the output format in report.py.", "tools/report.py"),
        ("Clarify docs/guide.md.", "docs/guide.md"),
    ] {
        let contract = declared(repo, expected, task).expect(task);
        assert_eq!(contract.paths, [expected], "{task}");
    }
    // One of two tracked files with this bare name.
    assert_eq!(
        declared(repo, "README.md", "Clarify the README.md wording"),
        None
    );

    let task = "Make scripts/deploy.sh quieter.";
    fs::write(repo.join(SCRIPT), "echo dirty\n").expect("dirty file");
    assert_eq!(declared(repo, SCRIPT, task), None, "dirty target");
    fs::write(repo.join(SCRIPT), "echo deploy\n").expect("restore file");
    assert!(declared(repo, SCRIPT, task).is_some());
}

#[test]
fn untracked_and_symlinked_targets_are_never_eligible() {
    let fixture = fixture();
    let repository = Repository::open(&fixture.repo).expect("open repository");
    let eligible =
        |path: &str| clean_tracked_regular_file(&repository, &fixture.repo, path.as_ref());
    assert!(eligible(SCRIPT));
    fs::write(fixture.repo.join("scripts/new.sh"), "echo new\n").expect("untracked file");
    assert!(!eligible("scripts/new.sh"));
    assert!(!eligible("scripts"));
    #[cfg(unix)]
    {
        fs::remove_file(fixture.repo.join(SCRIPT)).expect("remove file");
        std::os::unix::fs::symlink("../tools/report.py", fixture.repo.join(SCRIPT))
            .expect("symlink file");
        assert!(!eligible(SCRIPT));
    }
}

#[test]
fn malformed_and_duplicated_declarations_are_errors() {
    let fixture = fixture();
    let plan = lower(&fixture.repo, SCRIPT, "Make scripts/deploy.sh quieter.");
    let mut assignment = plan.assignments[0].clone();
    let notes = assignment.notes.clone().expect("contract notes");
    for altered in [
        format!("operator text {notes}"),
        format!("{notes} trailing"),
        notes.replacen("\"kind\":", "\"extra\":true,\"kind\":", 1),
        notes.replacen(
            "\"kind\":\"post_work_verification\"",
            "\"kind\":\"other\",\"kind\":\"post_work_verification\"",
            1,
        ),
    ] {
        assert_ne!(altered, notes);
        assignment.notes = Some(altered.clone());
        assert!(declaration(&assignment).is_err(), "{altered}");
    }
    assignment.notes = Some("mentions post_work_verification only".to_string());
    assert_eq!(declaration(&assignment).expect("plain notes"), None);
}

#[test]
fn authored_plan_cannot_drop_independent_review() {
    let fixture = fixture();
    let mut plan = lower(&fixture.repo, SCRIPT, "Make scripts/deploy.sh quieter.");
    validate_plan(&plan).expect("default review lenses");
    plan.review_lenses.clear();
    assert!(validate_plan(&plan).is_err());
}
