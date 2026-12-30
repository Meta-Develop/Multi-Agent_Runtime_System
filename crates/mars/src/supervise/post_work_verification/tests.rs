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
        &journal.repo,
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
            &journal.repo,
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

/// The nonexistent worktree of commands that are judged without running them.
const WORKTREE: &str = "/work/tree";

fn is_check(command: &[&str]) -> bool {
    is_real_check(&words(command), Path::new(WORKTREE), 0)
}

#[test]
fn recognized_checks_are_accepted() {
    for check in [
        &["cargo", "test", "--lib", "foo"][..],
        &["cargo", "test", "--locked", "--lib", "foo"],
        &[
            "cargo",
            "test",
            "-p",
            "core",
            "--",
            "--nocapture",
            "--exact",
            "a::b",
        ],
        &["cargo", "test", "--", "--test-threads=1"],
        &["cargo", "test", "--target-dir", "/tmp/target"],
        &[
            "cargo",
            "clippy",
            "--locked",
            "--no-deps",
            "-j4",
            "--",
            "-Dwarnings",
        ],
        &["cargo", "+stable", "nextest", "run"],
        &["cargo", "clippy", "--all-targets", "--", "-D", "warnings"],
        &["cargo", "fmt", "--all", "--", "--check"],
        &["cargo", "build"],
        &["nix", "develop", ".", "-c", "cargo", "test", "--locked"],
        &["nix", "develop", "-c", "bash", "-lc", "cargo check"],
        &["pytest", "tests/test_a.py"],
        &["pytest", "-qv", "tests"],
        &["pytest", "/work/tree/tests/test_a.py"],
        &["pytest", "-x", "-k", "foo", "--tb=short", "--maxfail", "1"],
        &["/usr/bin/python3", "-m", "pytest"],
        &["/bin/bash", "-n", SCRIPT],
        &["/usr/local/bin/pytest"],
        &["/opt/homebrew/bin/shellcheck", SCRIPT],
        &["/run/current-system/sw/bin/pytest"],
        &[
            "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-ruff-0.6/bin/ruff",
            "check",
        ],
        &["python3", "-m", "pytest", "-q"],
        &["python3", "-m", "py_compile", "tools/report.py"],
        &[
            "python3",
            "-B",
            "-m",
            "unittest",
            "discover",
            "-s",
            "scripts/tests",
        ],
        &["python3.12", "scripts/tests/test_report.py"],
        &["mypy", "tools"],
        &["ruff", "check", "."],
        &["ruff", "format", "--check", "."],
        &["shellcheck", SCRIPT],
        &["shfmt", "-d", SCRIPT],
        &["bash", "-n", SCRIPT],
        &["sh", "-n", "scripts/a.sh"],
        &["go", "test", "-v", "./..."],
        &["go", "vet", "./..."],
        &["go", "test", "-race", "-count=1", "-run", "TestA", "./..."],
        &["go", "build", "-o", "/dev/null", "./..."],
        &["npm", "test"],
        &["npm", "run", "lint"],
        &["pnpm", "typecheck"],
        &["npm", "test", "--", "--run", "src/a.test.ts"],
        &["npx", "tsc", "--noEmit"],
        &["tsc", "-p", "web", "--incremental", "false"],
        &["jest", "--ci", "src/a.test.js"],
        &["vitest", "run", "src"],
        &["vitest", "--run"],
        &["flake8", "--max-line-length=100", "tools"],
        &["black", "--check", "."],
        &["prettier", "--check", "web"],
        &["node", "--test"],
        &["node", "--check", "web/app.js"],
        &["make", "test"],
        &["make", "-j4", "check"],
        &["ctest", "-V"],
        &["ruby", "-c", "lib/a.rb"],
        &["perl", "-wc", "lib/a.pl"],
        &["jq", "empty", "config.json"],
        &["env", "CI=1", "make", "check"],
        &["timeout", "60", "pytest"],
        &["uv", "run", "pytest"],
        &["./scripts/test.sh"],
        &["bash", "scripts/tests/deploy.sh"],
        &["bash", "-lc", "python3 -m pytest -q && git diff --check"],
        &[
            "bash",
            "-c",
            "git status --short && FOO=bar pytest >/dev/null 2>&1",
        ],
        &[
            "bash",
            "-c",
            "git log --oneline -n 1; git show --stat HEAD; pytest",
        ],
        &[
            "bash",
            "-c",
            "git rev-parse HEAD && git diff --check -- tools && pytest",
        ],
        &[
            "bash",
            "-c",
            "set -euo pipefail; ruff check .; git diff --check",
        ],
        &["bash", "-c", "set -o errexit\npytest\necho ok"],
        &["bash", "-ec", "pytest; echo ok"],
    ] {
        assert!(is_check(check), "{check:?}");
    }
}

#[test]
fn a_check_whose_failure_can_be_hidden_is_rejected() {
    for script in [
        "set errexit; shellcheck scripts/deploy.sh; true",
        "set -o nounset; pytest; true",
        "false && set -e; pytest; true",
        "true && set -e; pytest; true",
        "true; set -e; pytest; true",
        "set +e; pytest; true",
        "set -e; set +e; pytest; true",
        "set -e -- x; pytest; true",
        "pytest; true",
        "pytest; :",
        "pytest\ntrue",
        "pytest; ruff check .",
        "set -e; pytest && true; true",
        "pytest; >/tmp/out",
        "pytest; X=1",
        "pytest || true",
        "pytest | cat",
        "pytest &",
        "! pytest",
        "if pytest; then true; fi",
        "(set -e); pytest; true",
        "trap 'exit 0' EXIT; pytest",
        "exit 0; pytest",
        "source env.sh && pytest",
        "eval pytest",
        "PATH=/tmp/fake pytest",
        "export PATH=/tmp/fake; pytest",
        "pytest $ARGS",
        "pytest \"$ARGS\"",
        "pytest {--version,}",
    ] {
        assert!(!is_check(&["bash", "-c", script]), "{script}");
    }
    assert!(!is_check(&["bash", "-o", "noexec", "-c", "pytest"]));
    assert!(!is_check(&["bash", "-nc", "pytest"]));
}

#[test]
fn a_script_that_can_check_other_content_is_rejected() {
    for script in [
        "git stash -q && bash -n scripts/deploy.sh && git stash pop -q",
        "set -e; git stash; pytest; git stash pop",
        "git checkout HEAD~1 && pytest && git checkout -",
        "git switch other && pytest && git switch -",
        "git restore . && pytest",
        "git reset --hard && pytest",
        "git clean -fdx && pytest",
        "git apply -R /tmp/p && pytest && git apply /tmp/p",
        "git am x && pytest",
        "git merge x && pytest",
        "git rebase x && pytest",
        "git cherry-pick x && pytest",
        "git worktree add ../x && pytest",
        "git -C /other/checkout diff && pytest",
        "git -c alias.diff=stash diff && pytest",
        "git diff --output=scripts/deploy.sh && pytest",
        "git && pytest",
        "cd /other/checkout && cargo test",
        "cd tools && pytest",
        "cd tools; pytest",
        "pushd /other && pytest && popd",
        "popd && pytest",
        "env -C /other pytest",
        "make -C /other test",
        "mkdir test && make test",
        "cp a b && pytest && cp c b",
        "cat /tmp/good >scripts/deploy.sh && bash -n scripts/deploy.sh",
        "echo ok >> scripts/deploy.sh && pytest",
        "echo ok >&scripts/deploy.sh && pytest",
        "echo ok 1>scripts/deploy.sh && pytest",
    ] {
        assert!(!is_check(&["bash", "-c", script]), "{script}");
    }
    for command in [
        &["pytest", "/other/checkout/tests"][..],
        &["pytest", "../other/tests"],
        &["pytest", "~/other/tests"],
        &["pytest", "@args.txt"],
        &["bash", "-n", "/other/deploy.sh"],
        &["cargo", "test", "--manifest-path", "/other/Cargo.toml"],
        &["cargo", "test", "--manifest-path=../other/Cargo.toml"],
        &["cargo", "-C", "/other", "test"],
        &["go", "test", "-C", "/other", "./..."],
        &["go", "test", "-overlay=x.json", "./..."],
        &["go", "test", "-o", "x", "-count=0"],
        &["npm", "--prefix", "/other", "test"],
        &["make", "-C", "sub", "test"],
        &["make", "-f", "other.mk", "test"],
        &["env", "-C", "/other", "pytest"],
        &["ruby", "-c", "/other/a.rb"],
        &["jq", "empty", "/other/config.json"],
    ] {
        assert!(!is_check(command), "{command:?}");
    }
}

#[test]
fn only_tools_from_standard_directories_are_trusted() {
    for program in [
        "/tmp/bin/pytest",
        "/repo/.venv/bin/pytest",
        ".venv/bin/pytest",
        "bin/pytest",
        "./pytest",
        "/usr/bin/../../tmp/bin/pytest",
        "/nix/store/bin/pytest",
        "/nix/store/x/bin/pytest",
        "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-a/b/bin/pytest",
        "/nix/store/../../tmp/bin/pytest",
    ] {
        assert!(!is_check(&[program]), "{program}");
    }
}

#[test]
fn make_counts_only_when_its_target_does_not_exist() {
    let fixture = fixture();
    let makes = |target: &str| is_real_check(&words(&["make", target]), &fixture.repo, 0);
    for target in ["test", "tests", "check", "lint"] {
        assert!(makes(target), "{target}");
    }
    fs::create_dir(fixture.repo.join("test")).expect("test directory");
    fs::create_dir(fixture.repo.join("tests")).expect("tests directory");
    fs::write(fixture.repo.join("lint"), "").expect("lint file");
    for (target, expected) in [
        ("test", false),
        ("tests", false),
        ("lint", false),
        ("check", true),
    ] {
        assert_eq!(makes(target), expected, "{target}");
    }
    let nested = words(&["bash", "-c", "make check test"]);
    assert!(!is_real_check(&nested, &fixture.repo, 0));

    // The floor looks at the real candidate worktree.
    let mut journal = Journal::new(&fixture.repo);
    journal.edit(SCRIPT, "echo changed\n");
    journal.run(&["make", "test"], 0);
    journal.run(&["make", "check"], 0);
    let judge = |command: &[&str]| floor(&journal, &[SCRIPT], &[SCRIPT], &passed(command));
    assert!(error(judge(&["make", "test"])).contains("code changes need a check"));
    judge(&["make", "check"]).expect("target without a file");
}

#[test]
fn unlisted_tool_options_are_rejected() {
    for command in [
        &["cargo", "clippy", "--explain", "clippy::all"][..],
        &["cargo", "clippy", "--fix"],
        &["cargo", "clippy", "-V"],
        &["cargo", "test", "--no-run"],
        &["cargo", "test", "--", "--ignored"],
        &["cargo", "test", "--config", "target.x.runner='true'"],
        &["cargo", "build", "--print", "cfg"],
        &[
            "cargo",
            "fmt",
            "--check",
            "--",
            "--config",
            "disable_all_formatting=true",
        ],
        &["cargo", "nextest", "list"],
        &["ruff", "check", "-e", "."],
        &["ruff", "check", "--fix", "."],
        &["ruff", "check", "--diff", "."],
        &["ruff", "check", "--add-noqa", "."],
        &["ruff", "check", "--show-settings", "."],
        &["ruff", "check", "--config", "exclude=['*']", "."],
        &["ruff", "format", "--check", "-e", "."],
        &["ruff", "format", "--check", "--exit-zero", "."],
        &["pytest", "--collectonly"],
        &["pytest", "--collect"],
        &["pytest", "--funcargs"],
        &["pytest", "--fixtures"],
        &["pytest", "--markers"],
        &["pytest", "--cache-show"],
        &["pytest", "--setup-plan"],
        &["pytest", "--setup-only"],
        &["pytest", "--setup-show"],
        &["pytest", "--trace-config"],
        &["pytest", "--override-ini", "addopts=--co"],
        &["pytest", "-o", "addopts=--co"],
        &["pytest", "-c", "other.ini"],
        &["pytest", "-p", "no:python"],
        &["pytest", "-k", "--co"],
        &["pytest", "-k"],
        &["python3", "-m", "pytest", "--collectonly"],
        &["python3", "-O", "-m", "pytest"],
        &["env", "PYTHONOPTIMIZE=1", "pytest"],
        &["python3", "-m", "unittest", "--help"],
        &["tsc", "--all"],
        &["tsc", "--noEmit", "--noCheck"],
        &["tsc", "--showConfig"],
        &["tsc", "--listFilesOnly"],
        &["tsc", "--init"],
        &["tsc", "--build", "--clean"],
        &["jest", "--clearCache"],
        &["jest", "--showConfig"],
        &["jest", "--listTests"],
        &["jest", "--init"],
        &["jest", "-u"],
        &["jest", "--updateSnapshot"],
        &["jest", "--passWithNoTests"],
        &["jest", "--config", "{\"passWithNoTests\":true}"],
        &["vitest", "--passWithNoTests"],
        &["vitest", "list"],
        &["vitest", "--run", "list"],
        &["flake8", "--bug-report"],
        &["flake8", "--exit-zero"],
        &["go", "vet", "-flags"],
        &["go", "vet", "-json", "./..."],
        &["go", "vet", "-n", "./..."],
        &["go", "test", "-count", "0", "./..."],
        &["go", "test", "-h"],
        &["go", "version"],
        &["go", "list", "./..."],
        &["make", "-q", "test"],
        &["make", "--question", "test"],
        &["make", "-p", "test"],
        &["make", "--print-data-base", "test"],
        &["black", "--check"],
        &["prettier", "--check", "--ignore-unknown", SCRIPT],
        &["npm", "test", "--ignore-scripts"],
        &["npm", "test", "--script-shell=/usr/bin/true"],
        &["npm", "test", "--", "--listTests"],
        &["npm", "test", "list"],
        &["./scripts/test.sh", "--dry-run"],
        &["./scripts/test.sh", "list"],
        &["python3", "tests/test_a.py", "--help"],
    ] {
        assert!(!is_check(command), "{command:?}");
    }
}

#[test]
fn a_run_that_checks_nothing_never_passes_the_floor() {
    let fixture = fixture();
    for check in [
        &["ruff", "check", "-e", "."][..],
        &["pytest", "--collectonly"],
        &["cargo", "clippy", "--explain", "clippy::all"],
        &[
            "bash",
            "-c",
            "git stash -q && bash -n scripts/deploy.sh && git stash pop -q",
        ],
        &["/tmp/bin/pytest"],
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
fn inline_code_and_unrecognized_or_inert_commands_are_rejected() {
    for command in [
        // Inline code, including combined and long options.
        &["python3", "-c", "import report"][..],
        &["python3", "-Bc", "pass"],
        &["python3", "-Ic", "print(1)"],
        &["python3", "-c", "'deploy.sh'"],
        &["node", "-e", "0"],
        &["node", "-p", "1"],
        &["node", "-pe", "1"],
        &["node", "--eval", "0"],
        &["node", "--eval=0"],
        &["node", "--print", "0"],
        &["node", "--test", "--eval=0"],
        &["perl", "-e", "1"],
        &["perl", "-we", "1"],
        &["perl", "-ce", "1"],
        &["ruby", "-e", "1"],
        &["mypy", "-c", "x = 1"],
        // Shell parsing.
        &["sh", "-c", ">/dev/null git diff --check"],
        &["sh", "-c", "2>&1 true"],
        &["sh", "-c", "1>/dev/null </dev/null true"],
        &["sh", "-c", "FOO=bar git diff --check"],
        &["sh", "-c", "/bin/tru?"],
        &["sh", "-c", "/bin/tes[t] -f x"],
        &["sh", "-c", "tests/*"],
        &["bash", "-c", "+x", "true"],
        &["bash", "+x", "-c", "true"],
        &["bash", "/dev/null"],
        &["bash", "-n", "/dev/null"],
        &["bash"],
        &["bash", SCRIPT],
        // Programs that check nothing or are not recognized.
        &["md5sum", SCRIPT],
        &["sha1sum", SCRIPT],
        &["cksum", SCRIPT],
        &["nl", SCRIPT],
        &["gawk", "1", SCRIPT],
        &["hexdump", SCRIPT],
        &["strings", SCRIPT],
        &["cp", SCRIPT, "/tmp/x"],
        &["sync"],
        &["busybox", "true"],
        &["stdbuf", "-oL", "git", "diff", "--check"],
        &["setsid", "git", "diff", "--check"],
        &["/usr/bin/test", "-f", SCRIPT],
        &["test", "-f", SCRIPT],
        &["jq", ".", "config.json"],
        &["jq", "empty"],
        &["/dev/null"],
        &[],
        // Version, help, listing, dry-run and always-successful modes.
        &["cargo", "--version", "--verbose"],
        &["cargo", "test", "--help"],
        &["cargo", "test", "--", "--list"],
        &["cargo", "--list"],
        &["cargo", "fmt"],
        &["cargo", "clean"],
        &["python3", "-V", "x"],
        &["python3", "-m", "pytest", "--version"],
        &["python3", "-m", "py_compile"],
        &["python3", "-m", "http.server"],
        &["pytest", "-h"],
        &["pytest", "-qV"],
        &["pytest", "--co"],
        &["ruff", "check", "--exit-zero", "."],
        &["ruff", "format", "."],
        &["make", "-n"],
        &["make", "-n", "test"],
        &["make", "-sn", "test"],
        &["make", "--dry-run", "test"],
        &["make", "--just-print", "test"],
        &["make", "-i", "test"],
        &["make", "clean"],
        &["make", "test", "SHELL=/bin/true"],
        &["go", "test", "-list", "."],
        &["go", "test", "-exec=true", "./..."],
        &["npm", "run"],
        &["npm", "run", "test", "--if-present"],
        &["npm", "run", "start"],
        &["tsc", "-v"],
        &["ctest", "-N"],
        &["command", "-v", "pytest"],
        &["env", "PYTEST_ADDOPTS=--co", "pytest"],
        &["nix", "develop", "."],
        &["nix", "develop", ".", "-c", "true"],
        &["nix", "develop", ".", "--help", "-c", "pytest"],
    ] {
        assert!(!is_check(command), "{command:?}");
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
    should_dispatch_parent_review(
        assignment,
        report,
        Some(&candidate),
        true,
        !floor_passed,
        None,
    )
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
        ("Polish docs/guide.md.", "docs/guide.md"),
        ("Fix the bug in tools/report.py.", "tools/report.py"),
        ("Update scripts/deploy.sh to quote paths.", SCRIPT),
        ("Update docs/guide.md with the new flag.", "docs/guide.md"),
    ] {
        let contract = declared(repo, expected, task).expect(task);
        assert_eq!(contract.paths, [expected], "{task}");
    }
    // One of two tracked files with this bare name.
    assert_eq!(declared(repo, "README.md", "Polish README.md"), None);

    let task = "Make scripts/deploy.sh quieter.";
    fs::write(repo.join(SCRIPT), "echo dirty\n").expect("dirty file");
    assert_eq!(declared(repo, SCRIPT, task), None, "dirty target");
    fs::write(repo.join(SCRIPT), "echo deploy\n").expect("restore file");
    assert!(declared(repo, SCRIPT, task).is_some());
}

#[test]
fn lowering_never_covers_a_file_the_goal_excludes() {
    let fixture = fixture();
    let repo = &fixture.repo;
    let inventory = ["docs/guide.md", SCRIPT, "tools/report.py"].map(PathBuf::from);
    let mut lowered_with_excluded_file = 0;
    for task in [
        "Update tools/report.py. Make no changes to scripts/deploy.sh.",
        "Update tools/report.py with no edits to scripts/deploy.sh.",
        "Update tools/report.py. You shouldn't change scripts/deploy.sh.",
        "Update tools/report.py. Keep scripts/deploy.sh as is.",
        "Update tools/report.py. scripts/deploy.sh is out of scope.",
        "Update tools/report.py instead of scripts/deploy.sh.",
        "Make no changes to scripts/deploy.sh.",
        "Make the report quieter, for example like \"scripts/deploy.sh\".",
        "Explain what scripts/deploy.sh does.",
        "Fix tools/report.py and scripts/deploy.sh will follow in another PR.",
        "Update tools/report.py, scripts/deploy.sh belongs to another team.",
        "Update me on the failures in scripts/deploy.sh.",
        "Update tools/report.py and scripts/deploy.sh. Hold off on the second one.",
        "Update tools/report.py and scripts/deploy.sh. Do not change scripts/deploy.sh any other file.",
    ] {
        let Ok(plan) =
            planning::task_planning_session_with_test_inventory(repo, "", task, inventory.to_vec())
                .and_then(|session| {
                    supervisor_plan_from_task_planning_session_in_repo(repo, task, "", &session)
                })
        else {
            continue;
        };
        for assignment in &plan.assignments {
            lowered_with_excluded_file +=
                usize::from(assignment.assigned_paths.contains(&PathBuf::from(SCRIPT)));
            assert_eq!(
                declaration(assignment).expect("valid notes"),
                None,
                "{task}"
            );
        }
    }
    assert!(
        lowered_with_excluded_file > 0,
        "the scope reaches the contract gate"
    );
}

/// Commit more files into the fixture so that the repository scan sees them.
fn commit_files(repo: &Path, files: &[(&str, &str)]) {
    let repository = Repository::open(repo).expect("open repository");
    let mut index = repository.index().expect("open index");
    for (path, contents) in files {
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
    let parent = repository
        .head()
        .and_then(|head| head.peel_to_commit())
        .expect("baseline commit");
    repository
        .commit(
            Some("HEAD"),
            &signature,
            &signature,
            "more files",
            &tree,
            &[&parent],
        )
        .expect("commit files");
}

#[test]
fn goals_with_a_check_known_before_launch_keep_their_route() {
    let fixture = fixture();
    let repo = &fixture.repo;
    commit_files(
        repo,
        &[
            ("src/plain.rs", "pub fn plain() {}\n"),
            (
                "src/tested.rs",
                "pub fn tested() {}\n#[cfg(test)]\nmod tests {}\n",
            ),
            ("tests/test_report.py", "def test_report():\n    pass\n"),
            ("tools/covered.py", "def covered():\n    pass\n"),
            (
                "tests/test_covered.py",
                "import tools.covered\n\ndef test_covered():\n    pass\n",
            ),
        ],
    );
    for (file, deferred) in [
        ("src/plain.rs", true),
        ("tools/report.py", true),
        ("src/tested.rs", false),
        ("tests/test_report.py", false),
        ("tools/covered.py", false),
    ] {
        let task = format!("Fix the output in {file}.");
        assert_eq!(declared(repo, file, &task).is_some(), deferred, "{file}");
    }
    // A planning root needs the contract unless it has a known check itself. A
    // Rust file's own test module gives one only to the Worker.
    for (file, deferred) in [
        ("src/plain.rs", true),
        ("src/tested.rs", true),
        ("tests/test_report.py", false),
        ("tools/covered.py", false),
    ] {
        let task = format!("Delete the obsolete behavior from {file}.");
        let plan = lower(repo, file, &task);
        assert_eq!(plan.assignments.len(), 2, "{file}");
        for assignment in &plan.assignments {
            let contract = declaration(assignment).expect("valid notes");
            assert_eq!(contract.is_some(), deferred, "{file}");
        }
    }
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

/// A planner scope passes the same floor when the Worker edits one file and
/// creates another, and no weaker one.
#[test]
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "creating the repository key needs Linux"
)]
fn a_planned_new_test_file_passes_only_the_full_floor() {
    const SOURCE: &str = "tools/report.py";
    const NEW_TEST: &str = "tools/test_report.py";
    let fixture = fixture();
    let run_id = RunId::new("planned-floor").expect("run id");
    let mut provider = crate::llm::FakeProvider::new("scripted", "configured-default");
    provider
        .push_json_response(
            "planned-floor-planner-proposal",
            &json!({"assignments": [{
                "id": "fix",
                "task": "Fix the report and add its regression test.",
                "fragment_ids": ["fragment-001"],
                "assigned_paths": [SOURCE],
                "new_files": [NEW_TEST],
                "semantic_symbols": [],
                "semantic_modules": [],
            }]}),
        )
        .expect("script reply");
    let ledger = RunBudgetLedger::new_composed(
        RunBudgetLimits::default(),
        RunBudgetLimits::default(),
        None,
        None,
    )
    .expect("ledger");
    let goal = "fix the report and add a regression test";
    let policy = crate::selection::routing_policy::load_routing_policy(&fixture.repo)
        .expect("routing policy");
    let _guard = planning::with_index_inventory_for_test(|| {
        live_planner::bind_with_provider(
            &fixture.repo,
            &run_id,
            "",
            goal,
            &policy,
            &mut provider,
            &ledger,
        )
    })
    .expect("valid plan");
    let plan = supervisor_plan_from_goal_spec(&fixture.repo, "", goal).expect("bound plan");
    let execution = &plan.assignments[0];
    let contract = declaration(execution)
        .expect("valid declaration")
        .expect("declared contract");
    authenticate(&fixture.repo, &contract).expect("authentic contract");
    let check = |journal: &Journal, changed: &[&str], validations: &[ValidationResult]| {
        verify_candidate(
            &contract,
            &plan.assignments,
            execution,
            &journal.repo,
            &paths(changed),
            Some(&journal.evidence()),
            validations,
        )
    };

    let pytest = ["pytest", NEW_TEST];
    let mut journal = Journal::new(&fixture.repo);
    journal.edit(SOURCE, "print('fixed')\n");
    journal.edit(NEW_TEST, "def test_report():\n    pass\n");
    let both = [SOURCE, NEW_TEST];
    assert!(check(&journal, &both, &[]).is_err());
    assert!(check(&journal, &both, &passed(&pytest)).is_err());
    let git = ["git", "diff", "--check"];
    journal.run(&git, 0);
    assert!(check(&journal, &both, &passed(&git)).is_err());
    journal.run(&pytest, 0);
    check(&journal, &both, &passed(&pytest)).expect("journaled test on the final files");

    assert!(check(&journal, &[], &passed(&pytest)).is_err());
    assert!(check(&journal, &[SOURCE], &passed(&pytest)).is_err());
    journal.edit("tools/other.py", "print('other')\n");
    journal.run(&pytest, 0);
    let outside = [SOURCE, NEW_TEST, "tools/other.py"];
    assert!(check(&journal, &outside, &passed(&pytest)).is_err());

    // A contract with an altered new-file list is not authentic.
    let mut forged = contract.clone();
    if let Some(planner) = &mut forged.planner {
        planner.new_files.clear();
    }
    assert!(authenticate(&fixture.repo, &forged).is_err());
}

/// One planner Worker that edits `tools/report.py` and creates a test. The tag
/// is empty because the floor does not authenticate; `check_candidate` does.
fn planned_scope(repo: &Path) -> (Vec<OrchestratorAssignment>, Contract) {
    let plan = lower(repo, "tools/report.py", "Fix tools/report.py.");
    let mut execution = plan
        .assignments
        .into_iter()
        .find(|assignment| assignment.phase == AssignmentPhase::Execution)
        .expect("execution Worker");
    execution.assigned_paths = paths(&["tools/report.py", "tools/test_report.py"]);
    execution.notes = None;
    let contract = Contract {
        paths: words(&["tools/report.py", "tools/test_report.py"]),
        execution_assignment: AssignmentBinding::from_assignment(&execution).expect("binding"),
        planning_assignment: None,
        planner: Some(PlannerBinding {
            run_id: "planned-floor".to_string(),
            new_files: words(&["tools/test_report.py"]),
            depends_on: Vec::new(),
            plan_depends_on: BTreeMap::new(),
            assignment_set_sha256: assignment_set_sha256(std::slice::from_ref(&execution))
                .expect("assignment set"),
            tag: String::new(),
        }),
    };
    execution.notes = Some(format!(
        "{PREFIX}{}",
        json!({"verification_contract": {"kind": KIND, "contract": contract}})
    ));
    (vec![execution], contract)
}

#[test]
fn a_planned_new_file_must_exist_as_a_regular_file() {
    const SOURCE: &str = "tools/report.py";
    const NEW_TEST: &str = "tools/test_report.py";
    const COMPILE: [&str; 4] = ["python3", "-m", "py_compile", SOURCE];
    let check = |journal: &Journal, changed: &[&str]| {
        let (assignments, contract) = planned_scope(&journal.repo);
        verify_candidate(
            &contract,
            &assignments,
            &assignments[0],
            &journal.repo,
            &paths(changed),
            Some(&journal.evidence()),
            &passed(&COMPILE),
        )
    };
    let edited = |repo: &Path| {
        let mut journal = Journal::new(repo);
        journal.edit(SOURCE, "print('fixed')\n");
        journal
    };

    // The journal never mentions the missing file, and every other rule holds.
    let missing = fixture();
    let mut journal = edited(&missing.repo);
    journal.run(&COMPILE, 0);
    floor(&journal, &[SOURCE, NEW_TEST], &[SOURCE], &passed(&COMPILE))
        .expect("only the planned new file is missing");
    let message = error(check(&journal, &[SOURCE]));
    assert!(
        message.contains("does not create the planned new file 'tools/test_report.py'"),
        "{message}"
    );
    // A path reported as changed but absent from the candidate is not created.
    let message = error(check(&journal, &[SOURCE, NEW_TEST]));
    assert!(
        message.contains("'tools/test_report.py' is not a regular file"),
        "{message}"
    );

    // Neither a directory nor a link replaces the file after its journal record.
    let mut journal = edited(&missing.repo);
    journal.edit(NEW_TEST, "def test_report():\n    pass\n");
    journal.run(&COMPILE, 0);
    let created = missing.repo.join(NEW_TEST);
    check(&journal, &[SOURCE, NEW_TEST]).expect("edited source and created test");
    fs::remove_file(&created).expect("remove test");
    fs::create_dir(&created).expect("directory in place of the test");
    let message = error(check(&journal, &[SOURCE, NEW_TEST]));
    assert!(
        message.contains("'tools/test_report.py' is not a regular file"),
        "{message}"
    );
    #[cfg(unix)]
    {
        fs::remove_dir(&created).expect("remove directory");
        std::os::unix::fs::symlink("report.py", &created).expect("link in place of the test");
        let message = error(check(&journal, &[SOURCE, NEW_TEST]));
        assert!(
            message.contains("'tools/test_report.py' is not a regular file"),
            "{message}"
        );
    }
}

/// Build an unsigned recursive planner plan (one internal `Planning`
/// `ChildOrchestrator` root + two `Execution` `Worker` leaves) whose
/// `assignment_set_sha256` binds all three nodes.
fn recursive_planned_scope(repo: &Path) -> (SupervisorPlan, Contract, Contract) {
    let mut plan = lower(repo, "tools/report.py", "Fix tools/report.py.");
    let template = plan
        .assignments
        .into_iter()
        .find(|assignment| assignment.phase == AssignmentPhase::Execution)
        .expect("execution Worker");

    let mut root = template.clone();
    root.id = "root-plan".to_string();
    root.phase = AssignmentPhase::Planning;
    root.role = AgentRole::ChildOrchestrator;
    root.role_category = Some(RoleCategory::DelegatingCoordinator);
    root.assigned_paths = paths(&["tools/report.py", "tools/test_report.py", SCRIPT]);
    root.task = Some("Coordinate report and deploy fixes.".to_string());
    root.notes = None;

    let mut leaf_report = template.clone();
    leaf_report.id = "leaf-report".to_string();
    leaf_report.assigned_paths = paths(&["tools/report.py", "tools/test_report.py"]);
    leaf_report.task = Some("Fix tools/report.py and add its test.".to_string());
    leaf_report.notes = None;

    let mut leaf_deploy = template;
    leaf_deploy.id = "leaf-deploy".to_string();
    leaf_deploy.assigned_paths = paths(&[SCRIPT]);
    leaf_deploy.task = Some("Fix scripts/deploy.sh.".to_string());
    leaf_deploy.notes = None;

    let mut assignments = vec![root, leaf_report, leaf_deploy];
    let set_sha = assignment_set_sha256(&assignments).expect("full assignment set sha256");

    let make_contract = |assignment: &OrchestratorAssignment, new_files: &[&str]| Contract {
        paths: assignment
            .assigned_paths
            .iter()
            .map(|p| p.to_str().expect("utf-8").to_string())
            .collect(),
        execution_assignment: AssignmentBinding::from_assignment(assignment).expect("binding"),
        planning_assignment: None,
        planner: Some(PlannerBinding {
            run_id: "recursive-floor".to_string(),
            new_files: words(new_files),
            depends_on: Vec::new(),
            plan_depends_on: BTreeMap::new(),
            assignment_set_sha256: set_sha.clone(),
            tag: String::new(),
        }),
    };

    let report_contract = make_contract(&assignments[1], &["tools/test_report.py"]);
    let deploy_contract = make_contract(&assignments[2], &[]);
    assignments[1].notes = Some(format!(
        "{PREFIX}{}",
        json!({"verification_contract": {"kind": KIND, "contract": report_contract}})
    ));
    assignments[2].notes = Some(format!(
        "{PREFIX}{}",
        json!({"verification_contract": {"kind": KIND, "contract": deploy_contract}})
    ));

    plan.assignments = assignments;
    (plan, report_contract, deploy_contract)
}

#[test]
fn recursive_planner_plan_binds_planning_nodes_and_fails_closed_on_invalid_non_workers() {
    let fixture = fixture();
    let (plan, report_contract, deploy_contract) = recursive_planned_scope(&fixture.repo);

    validate_plan(&plan).expect("recursive plan validates");
    assert_eq!(
        bound_execution(&plan.assignments, &report_contract)
            .expect("leaf-report bound")
            .id,
        "leaf-report"
    );
    assert_eq!(
        bound_execution(&plan.assignments, &deploy_contract)
            .expect("leaf-deploy bound")
            .id,
        "leaf-deploy"
    );

    // Tampering with the internal Planning node changes assignment_set_sha256 and fails closed.
    let mut tampered_task = plan.assignments.clone();
    tampered_task[0].task = Some("Altered planning task.".to_string());
    assert!(bound_execution(&tampered_task, &report_contract).is_err());

    let mut tampered_paths = plan.assignments.clone();
    tampered_paths[0]
        .assigned_paths
        .push(PathBuf::from("README.md"));
    assert!(bound_execution(&tampered_paths, &report_contract).is_err());

    // Any non-worker node violating the Planning ChildOrchestrator invariants must fail closed,
    // even if assignment_set_sha256 is recomputed over the malformed plan.
    let rebind_and_check = |mutate: fn(&mut OrchestratorAssignment)| -> Result<()> {
        let mut mutated = plan.assignments.clone();
        mutate(&mut mutated[0]);
        let new_sha = assignment_set_sha256(&mutated)?;
        let mut updated_contracts = Vec::new();
        for assignment in &mut mutated[1..] {
            let mut contract = declaration(assignment)?.expect("leaf contract");
            if let Some(planner) = &mut contract.planner {
                planner.assignment_set_sha256 = new_sha.clone();
            }
            assignment.notes = Some(format!(
                "{PREFIX}{}",
                json!({"verification_contract": {"kind": KIND, "contract": contract}})
            ));
            updated_contracts.push(contract);
        }
        bound_execution(&mutated, &updated_contracts[0]).map(|_| ())
    };

    type NodeMutation = (&'static str, fn(&mut OrchestratorAssignment));
    let cases: [NodeMutation; 7] = [
        ("execution child orchestrator", |node| {
            node.phase = AssignmentPhase::Execution;
        }),
        ("planning worker", |node| {
            node.role = AgentRole::Worker;
            node.role_category = Some(RoleCategory::NonDelegatingTerminalWorker);
        }),
        ("wrong role category", |node| {
            node.role_category = Some(RoleCategory::NonDelegatingTerminalWorker);
        }),
        ("non-empty worker_assignments", |node| {
            node.worker_assignments.push(WorkerAssignment {
                id: "w1".to_string(),
                role: AgentRole::Worker,
                role_category: Some(RoleCategory::NonDelegatingTerminalWorker),
                selection_source: None,
                assigned_paths: paths(&[SCRIPT]),
                semantic_symbols: Vec::new(),
                semantic_modules: Vec::new(),
                task: Some("nested".to_string()),
                environment_requirements: Vec::new(),
                report_path: None,
            });
        }),
        ("non-empty environment_requirements", |node| {
            node.environment_requirements.push(
                serde_json::from_value(json!({
                    "kind": "network",
                    "access": "disabled"
                }))
                .expect("environment requirement"),
            );
        }),
        ("licensed_breakage present", |node| {
            node.licensed_breakage = Some(LicensedBreakageDeclaration {
                migration_rationale: "temporary".to_string(),
                dependents: vec![LicensedBreakageDependentScope {
                    dependent_id: "consumer".to_string(),
                    paths: paths(&[SCRIPT]),
                    interfaces: vec!["deploy".to_string()],
                }],
            });
        }),
        ("notes starting with PREFIX", |node| {
            node.notes = Some(format!("{PREFIX}{{\"operator_override\":{{\"disposition\":\"claim\",\"rationale\":\"x\"}}}}"));
        }),
    ];
    for (label, mutate) in cases {
        assert!(
            rebind_and_check(mutate).is_err(),
            "non-worker node mutation '{label}' must fail closed"
        );
    }
}

#[test]
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "creating the repository key needs Linux"
)]
fn recursive_planner_plan_passes_attach_validate_bound_execution_and_preclaim() {
    let fixture = fixture();
    let (mut plan, _, _) = recursive_planned_scope(&fixture.repo);
    for assignment in &mut plan.assignments {
        assignment.notes = None;
    }
    let authenticator = crate::artifacts::repository_auth_writer(&fixture.repo)
        .expect("auth writer")
        .into_authenticator()
        .expect("authenticator");
    let new_files = BTreeMap::from([
        (
            "root-plan".to_string(),
            vec![PathBuf::from("tools/test_report.py")],
        ),
        (
            "leaf-report".to_string(),
            vec![PathBuf::from("tools/test_report.py")],
        ),
    ]);
    attach_planner(
        &fixture.repo,
        &authenticator,
        "recursive-floor",
        &new_files,
        &mut plan.assignments,
    )
    .expect("attach planner contracts to full recursive plan");
    validate_plan(&plan).expect("validate recursive plan");

    assert!(declaration(&plan.assignments[0])
        .expect("planning notes")
        .is_none());
    for leaf in &plan.assignments[1..] {
        let contract = declaration(leaf)
            .expect("leaf declaration")
            .expect("leaf has contract");
        authenticate(&fixture.repo, &contract).expect("authentic leaf contract");
        assert_eq!(
            bound_execution(&plan.assignments, &contract)
                .expect("leaf bound in full plan")
                .id,
            leaf.id
        );
    }
    let preclaim =
        scheduler::preclaim_committed_repository_for_test(&fixture.repo, &plan.assignments)
            .expect("preclaim recursive plan");
    assert_eq!(preclaim[0], (true, true));
    assert_eq!(preclaim[1], (true, true));
    assert_eq!(preclaim[2], (true, true));
}

#[test]
fn recursive_planner_preserves_internal_stage_depends_on_in_plan_depends_on() {
    let fixture = fixture();
    let (mut plan, _, _) = recursive_planned_scope(&fixture.repo);

    // Add a second Planning stage `stage-work` depending on `root-plan`? No, build
    // sibling stages: `stage-schema` -> `leaf-report`, `stage-work` (depends_on `stage-schema`) -> `leaf-deploy`.
    let template_stage = plan.assignments[0].clone();
    let mut stage_schema = template_stage.clone();
    stage_schema.id = "stage-schema".to_string();
    stage_schema.assigned_paths = paths(&["tools/report.py", "tools/test_report.py"]);

    let mut stage_work = template_stage;
    stage_work.id = "stage-work".to_string();
    stage_work.assigned_paths = paths(&[SCRIPT]);

    let mut leaf_report = plan.assignments[1].clone();
    leaf_report.notes = None;
    let mut leaf_deploy = plan.assignments[2].clone();
    leaf_deploy.notes = None;

    let mut assignments = vec![stage_schema, leaf_report, stage_work, leaf_deploy];
    let set_sha = assignment_set_sha256(&assignments).expect("full assignment set sha256");
    let expected_plan_deps =
        BTreeMap::from([("stage-work".to_string(), vec!["stage-schema".to_string()])]);

    let make_contract = |assignment: &OrchestratorAssignment, new_files: &[&str]| Contract {
        paths: assignment
            .assigned_paths
            .iter()
            .map(|p| p.to_str().expect("utf-8").to_string())
            .collect(),
        execution_assignment: AssignmentBinding::from_assignment(assignment).expect("binding"),
        planning_assignment: None,
        planner: Some(PlannerBinding {
            run_id: "recursive-stage-deps".to_string(),
            new_files: words(new_files),
            depends_on: Vec::new(),
            plan_depends_on: expected_plan_deps.clone(),
            assignment_set_sha256: set_sha.clone(),
            tag: String::new(),
        }),
    };
    let report_contract = make_contract(&assignments[1], &["tools/test_report.py"]);
    let deploy_contract = make_contract(&assignments[3], &[]);
    assignments[1].notes = Some(format!(
        "{PREFIX}{}",
        json!({"verification_contract": {"kind": KIND, "contract": report_contract}})
    ));
    assignments[3].notes = Some(format!(
        "{PREFIX}{}",
        json!({"verification_contract": {"kind": KIND, "contract": deploy_contract}})
    ));

    assert_eq!(
        bound_execution(&assignments, &report_contract)
            .expect("leaf-report bound with internal stage depends_on")
            .id,
        "leaf-report"
    );
    assert_eq!(
        bound_execution(&assignments, &deploy_contract)
            .expect("leaf-deploy bound with internal stage depends_on")
            .id,
        "leaf-deploy"
    );
    let extracted =
        plan_validation::plan_dependency_map(&assignments).expect("extract plan dependency map");
    assert_eq!(extracted, expected_plan_deps);

    // Mismatched plan_depends_on across leaves fails closed.
    let mut mismatched = assignments.clone();
    let mut altered_contract = deploy_contract.clone();
    if let Some(planner) = altered_contract.planner.as_mut() {
        planner.plan_depends_on.clear();
    }
    mismatched[3].notes = Some(format!(
        "{PREFIX}{}",
        json!({"verification_contract": {"kind": KIND, "contract": altered_contract}})
    ));
    assert!(bound_execution(&mismatched, &report_contract).is_err());

    // Tampering with JSON depends_on on internal stage `stage-work` (e.g. clearing to `[]`) fails closed.
    let schedule = vec![
        AssignmentScheduleEntry {
            assignment_id: "stage-schema".to_string(),
            parent_assignment_id: None,
            depth: 1,
            flattened_index: 0,
        },
        AssignmentScheduleEntry {
            assignment_id: "leaf-report".to_string(),
            parent_assignment_id: Some("stage-schema".to_string()),
            depth: 2,
            flattened_index: 1,
        },
        AssignmentScheduleEntry {
            assignment_id: "stage-work".to_string(),
            parent_assignment_id: None,
            depth: 1,
            flattened_index: 2,
        },
        AssignmentScheduleEntry {
            assignment_id: "leaf-deploy".to_string(),
            parent_assignment_id: Some("stage-work".to_string()),
            depth: 2,
            flattened_index: 3,
        },
    ];
    let tampered_empty = BTreeMap::from([("stage-work".to_string(), Vec::new())]);
    assert!(
        plan_validation::validate_plan_dependency_dag(
            &assignments,
            &schedule,
            Some(&tampered_empty),
        )
        .is_err(),
        "clearing explicit depends_on on a planner-bound internal stage must fail closed"
    );

    plan.assignments = assignments;
    validate_plan(&plan).expect("plan validates with internal stage depends_on");
}

#[test]
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "creating the repository key needs Linux"
)]
fn attach_planner_with_dependencies_binds_and_authenticates_internal_stage_depends_on() {
    let fixture = fixture();
    let (plan, _, _) = recursive_planned_scope(&fixture.repo);
    let template_stage = plan.assignments[0].clone();
    let mut stage_schema = template_stage.clone();
    stage_schema.id = "stage-schema".to_string();
    stage_schema.assigned_paths = paths(&["tools/report.py", "tools/test_report.py"]);

    let mut stage_work = template_stage;
    stage_work.id = "stage-work".to_string();
    stage_work.assigned_paths = paths(&[SCRIPT]);

    let mut leaf_report = plan.assignments[1].clone();
    leaf_report.notes = None;
    let mut leaf_deploy = plan.assignments[2].clone();
    leaf_deploy.notes = None;

    let mut assignments = vec![stage_schema, leaf_report, stage_work, leaf_deploy];
    let authenticator = crate::artifacts::repository_auth_writer(&fixture.repo)
        .expect("auth writer")
        .into_authenticator()
        .expect("authenticator");
    let new_files = BTreeMap::from([
        (
            "stage-schema".to_string(),
            vec![PathBuf::from("tools/test_report.py")],
        ),
        (
            "leaf-report".to_string(),
            vec![PathBuf::from("tools/test_report.py")],
        ),
    ]);
    let dependencies =
        BTreeMap::from([("stage-work".to_string(), vec!["stage-schema".to_string()])]);

    attach_planner_with_dependencies(
        &fixture.repo,
        &authenticator,
        "recursive-stage-auth",
        &new_files,
        &dependencies,
        &mut assignments,
    )
    .expect("attach planner with internal stage depends_on");

    assert!(declaration(&assignments[0])
        .expect("stage-schema notes")
        .is_none());
    assert!(declaration(&assignments[2])
        .expect("stage-work notes")
        .is_none());
    for leaf_idx in [1, 3] {
        let contract = declaration(&assignments[leaf_idx])
            .expect("leaf declaration")
            .expect("leaf contract");
        authenticate(&fixture.repo, &contract).expect("authentic leaf contract");
        assert_eq!(
            contract.planner().expect("planner binding").plan_depends_on,
            dependencies
        );
        assert_eq!(
            bound_execution(&assignments, &contract)
                .expect("leaf bound in full plan")
                .id,
            assignments[leaf_idx].id
        );
    }
    assert_eq!(
        plan_validation::plan_dependency_map(&assignments).expect("extracted deps"),
        dependencies
    );
}

#[test]
fn mars_decision_verify_is_recognized_as_a_deterministic_check() {
    let fixture = fixture();
    assert!(is_real_check(
        &words(&["mars", "decision", "verify", "--repo", "."]),
        &fixture.repo,
        0
    ));
    assert!(is_real_check(
        &words(&[
            "mars",
            "decision",
            "verify",
            "--repo",
            ".",
            "--json",
            "--paths",
            "tools/report.py",
            SCRIPT,
        ]),
        &fixture.repo,
        0
    ));
    assert!(!is_real_check(
        &words(&["mars", "decision", "verify", "--repo", "../outside"]),
        &fixture.repo,
        0
    ));
    assert!(!is_real_check(
        &words(&["mars", "decision", "status", "--repo", "."]),
        &fixture.repo,
        0
    ));
    assert!(!is_real_check(
        &words(&["mars", "decision", "verify", "--unknown-flag"]),
        &fixture.repo,
        0
    ));
    assert!(
        !is_real_check(
            &words(&[
                "mars",
                "decision",
                "verify",
                "--repo",
                ".",
                "--paths",
                "nonexistent"
            ]),
            &fixture.repo,
            0
        ),
        "mars decision verify --paths nonexistent must not pass as a vacuous check"
    );
    assert!(
        !is_real_check(
            &words(&[
                "mars",
                "decision",
                "verify",
                "--repo",
                ".",
                "--paths=nonexistent"
            ]),
            &fixture.repo,
            0
        ),
        "mars decision verify --paths=nonexistent must not pass as a vacuous check"
    );
}

#[test]
fn no_contract_candidate_check_enforces_decision_citations_and_allows_deleted_files() {
    let fixture = fixture();
    let plan = lower(&fixture.repo, SCRIPT, "Make scripts/deploy.sh quieter.");
    let mut execution = plan.assignments.last().expect("execution Worker").clone();
    execution.notes = None;
    assert_eq!(declaration(&execution).expect("valid notes"), None);

    let candidate_for = |changed: &[&str]| SupervisorCandidateInspection {
        binding: CandidateValidationBinding {
            version: 1,
            agent_id: execution.id.clone(),
            primary_head: None,
            agent_head: None,
            merge_base: None,
            diff_oid: "2".repeat(40),
        },
        changed_paths: paths(changed),
    };

    // 1. Clean candidate without citations passes the no-contract branch.
    let mut clean_report = injected_child_report(&execution);
    let clean_candidate = candidate_for(&["tools/report.py"]);
    assert!(check_candidate_without_contract(
        Some(&fixture.repo),
        &fixture.repo,
        Some(&clean_candidate),
        &mut clean_report,
    ));
    assert!(!clean_report.rejected);

    // 2. Deleted file in candidate diff passes cleanly under AllowDeleted policy.
    let mut deleted_report = injected_child_report(&execution);
    let deleted_candidate = candidate_for(&["tools/removed_in_diff.py"]);
    assert!(check_candidate_without_contract(
        Some(&fixture.repo),
        &fixture.repo,
        Some(&deleted_candidate),
        &mut deleted_report,
    ));
    assert!(!deleted_report.rejected);

    // 3. Malformed citation rejects the candidate and records a blocking finding.
    fs::write(
        fixture.repo.join("tools/report.py"),
        "# MARS_DECISION_REF(api.transport)\nprint('report')\n",
    )
    .expect("write malformed citation");
    let mut rejected_report = injected_child_report(&execution);
    let bad_candidate = candidate_for(&["tools/report.py"]);
    assert!(!check_candidate_without_contract(
        Some(&fixture.repo),
        &fixture.repo,
        Some(&bad_candidate),
        &mut rejected_report,
    ));
    assert!(rejected_report.rejected && !rejected_report.accepted);
    assert!(rejected_report
        .findings
        .iter()
        .any(|finding| finding.message.contains("tools/report.py:1")));
}

#[test]
fn candidate_decision_citation_verification_rejects_malformed_and_missing_store_citations() {
    use crate::decision_store::DecisionStore;

    let fixture = fixture();

    // 1. Clean edit without citations passes and creates no store.
    assert!(verify_candidate_decision_citations(
        &fixture.repo,
        &fixture.repo,
        &paths(&["tools/report.py"]),
    )
    .is_ok());
    assert!(DecisionStore::open_existing(&fixture.repo)
        .expect("query store")
        .is_none());

    // 2. Malformed citation fails closed even without a store.
    fs::write(
        fixture.repo.join("tools/report.py"),
        "# MARS_DECISION_REF(api.transport)\nprint('report')\n",
    )
    .expect("write malformed");
    let malformed_err = error(verify_candidate_decision_citations(
        &fixture.repo,
        &fixture.repo,
        &paths(&["tools/report.py"]),
    ));
    assert!(
        malformed_err.contains("tools/report.py:1") && malformed_err.contains("malformed"),
        "expected malformed citation error, got: {malformed_err}"
    );
    assert!(
        !malformed_err.contains(&fixture.repo.display().to_string()),
        "error must not leak absolute host path: {malformed_err}"
    );

    // 3. Well-formed citation without an authenticated DecisionStore fails closed.
    fs::write(
        fixture.repo.join("tools/report.py"),
        "print('header')\n# MARS_DECISION_REF(api.transport=http_v2)\n",
    )
    .expect("write citation");
    let missing_store_err = error(verify_candidate_decision_citations(
        &fixture.repo,
        &fixture.repo,
        &paths(&["tools/report.py"]),
    ));
    assert!(
        missing_store_err.contains("tools/report.py:2")
            && missing_store_err.contains("api.transport")
            && missing_store_err.contains("DecisionStore"),
        "expected missing store error, got: {missing_store_err}"
    );
}

#[test]
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "creating the repository key needs Linux"
)]
fn candidate_decision_citation_verification_rejects_stale_and_malformed_citations() {
    use crate::decision_claim::DecisionScope;
    use crate::decision_store::DecisionStore;

    let fixture = fixture();

    // 1. Clean edit without citations passes and creates no store.
    assert!(verify_candidate_decision_citations(
        &fixture.repo,
        &fixture.repo,
        &paths(&["tools/report.py"]),
    )
    .is_ok());
    assert!(DecisionStore::open_existing(&fixture.repo)
        .expect("query store")
        .is_none());

    // 2. Malformed citation fails closed even without a store.
    fs::write(
        fixture.repo.join("tools/report.py"),
        "# MARS_DECISION_REF(api.transport)\nprint('report')\n",
    )
    .expect("write malformed");
    let malformed_err = error(verify_candidate_decision_citations(
        &fixture.repo,
        &fixture.repo,
        &paths(&["tools/report.py"]),
    ));
    assert!(
        malformed_err.contains("tools/report.py:1") && malformed_err.contains("malformed"),
        "expected malformed citation error, got: {malformed_err}"
    );
    assert!(
        !malformed_err.contains(&fixture.repo.display().to_string()),
        "error must not leak absolute host path: {malformed_err}"
    );

    // 3. Valid citation with resolved DecisionStore passes.
    let store = DecisionStore::open(&fixture.repo).expect("open decision store");
    store
        .claim_open("api.transport", "Which transport?", "planner-a")
        .expect("claim open");
    let scope = DecisionScope::new(
        ["api".to_string()],
        Vec::<String>::new(),
        Vec::<String>::new(),
    )
    .expect("scope");
    store
        .resolve_claim("api.transport", "planner-a", "http_v2", scope)
        .expect("resolve");

    fs::write(
        fixture.repo.join("tools/report.py"),
        "# MARS_DECISION_REF(api.transport=http_v2)\nprint('report')\n",
    )
    .expect("write matching citation");
    verify_candidate_decision_citations(&fixture.repo, &fixture.repo, &paths(&["tools/report.py"]))
        .expect("matching citation must pass");

    // 4. Stale resolution fails closed with exact repo-relative file, line, and store resolution.
    fs::write(
        fixture.repo.join("tools/report.py"),
        "print('header')\n# MARS_DECISION_REF(api.transport=http_v1)\n",
    )
    .expect("write stale citation");
    let stale_err = error(verify_candidate_decision_citations(
        &fixture.repo,
        &fixture.repo,
        &paths(&["tools/report.py"]),
    ));
    assert!(
        stale_err.contains("tools/report.py:2")
            && stale_err.contains("api.transport")
            && stale_err.contains("http_v1")
            && stale_err.contains("http_v2"),
        "expected stale citation diagnostic, got: {stale_err}"
    );
}
