use super::*;
use crate::llm::FakeProvider;
use crate::planning::with_index_inventory_for_test;
use crate::selection::routing_policy::{captured_selected_authorizations, current_routing_policy};

const RUN: &str = "planned-run";
const REQUEST: &str = "planned-run-planner-proposal";
const BUG_GOAL: &str = "fix the bug in foo.py and add a regression test";
const REVIEW_GOAL: &str = "fix the minor review issue and authorship check in policy_tools";

struct Fixture {
    _temp: tempfile::TempDir,
    repo: PathBuf,
}

fn fixture(extra: &[(&str, &str)]) -> Fixture {
    let temp = tempfile::tempdir().expect("temporary repository");
    let repo = temp.path().join("repo");
    let repository = Repository::init(&repo).expect("initialize repository");
    let mut index = repository.index().expect("open index");
    let files = [
        ("foo.py", "def foo():\n    return 1\n"),
        ("bar.py", "def bar():\n    return 2\n"),
        ("tests/helper.py", "HELPER = 1\n"),
    ];
    for (path, contents) in files.iter().chain(extra) {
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

fn run_id() -> RunId {
    RunId::new(RUN).expect("run id")
}

fn ledger() -> RunBudgetLedger {
    RunBudgetLedger::new_composed(
        RunBudgetLimits::default(),
        RunBudgetLimits::default(),
        None,
        None,
    )
    .expect("ledger")
}

fn policy(repo: &Path) -> FrozenRoutingPolicy {
    load_routing_policy(repo).expect("routing policy")
}

fn node(id: &str, paths: &[&str], new_files: &[&str], fragments: &[&str]) -> Value {
    json!({
        "id": id,
        "task": "Fix the reported defect.",
        "fragment_ids": fragments,
        "assigned_paths": paths,
        "new_files": new_files,
        "semantic_symbols": [],
        "semantic_modules": [],
    })
}

fn reply(paths: &[&str], new_files: &[&str]) -> Value {
    json!({"assignments": [node("fix", paths, new_files, &["fragment-001"])]})
}

fn scripted(reply: &Value) -> FakeProvider {
    let mut provider = FakeProvider::new("scripted", CONFIGURED_MODEL);
    provider
        .push_json_response(REQUEST, reply)
        .expect("script reply");
    provider
}

fn bind(repo: &Path, goal: &str, provider: &mut FakeProvider) -> Result<LivePlannerGuard> {
    with_index_inventory_for_test(|| {
        bind_with_provider(
            repo,
            &run_id(),
            "",
            goal,
            &policy(repo),
            provider,
            &ledger(),
        )
    })
}

/// A refused plan leaves no binding and no run, so nothing can start a Worker.
fn assert_refused(repo: &Path, goal: &str, mut provider: FakeProvider, context: &str) -> String {
    let Err(error) = bind(repo, goal, &mut provider) else {
        panic!("{context}: the plan must be refused");
    };
    assert_eq!(provider.calls().len(), 1, "{context}");
    assert!(bound().is_none(), "{context}");
    assert!(
        !crate::artifacts::run_dir(repo, RunArtifactFamily::Supervise, &run_id()).exists(),
        "{context}"
    );
    refusal(&error, context)
}

/// The error text of a refusal by validation, not by a missing platform feature.
fn refusal(error: &anyhow::Error, context: &str) -> String {
    let text = format!("{error:#}");
    assert!(!text.contains("unsupported"), "{context}: {text}");
    text
}

fn lower(repo: &Path, goal: &str) -> Result<LoadedSupervisorPlan> {
    with_index_inventory_for_test(|| {
        plan_api::supervisor_plan_and_consultant_from_goal_spec(repo, "", goal, None)
    })
}

fn preclaim(repo: &Path, plan: &SupervisorPlan) -> Vec<(bool, bool)> {
    scheduler::preclaim_committed_repository_for_test(repo, &plan.assignments)
        .expect("pre-claim evidence")
}

fn paths(paths: &[&str]) -> Vec<PathBuf> {
    paths.iter().map(PathBuf::from).collect()
}

/// Archive the bound plan as run preparation does.
fn archive_bound(repo: &Path, loaded: &LoadedSupervisorPlan) -> PathBuf {
    let record = record_for_run(repo, &run_id(), loaded)
        .expect("record")
        .expect("planner run has a record");
    let mut writer = ArtifactRunWriter::reserve(
        repo,
        RunArtifactFamily::Supervise,
        run_id(),
        "live-planner-test",
    )
    .expect("reserve run");
    archive(&mut writer, Some(&record)).expect("archive");
    writer.run_dir().join(ARTIFACT)
}

#[test]
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "creating the repository key needs Linux"
)]
fn bug_fix_with_a_new_regression_test_claims_with_deferred_verification() {
    let fixture = fixture(&[]);
    let need = with_index_inventory_for_test(|| planning_need(&fixture.repo, "", BUG_GOAL));
    assert!(need.is_some());

    let mut provider = scripted(&reply(&["foo.py"], &["tests/test_foo.py"]));
    let _guard = bind(&fixture.repo, BUG_GOAL, &mut provider).expect("valid plan");
    let plan = lower(&fixture.repo, BUG_GOAL).expect("bound plan").plan;
    let [assignment] = plan.assignments.as_slice() else {
        panic!("one Worker expected");
    };
    assert_eq!(
        assignment.assigned_paths,
        paths(&["foo.py", "tests/test_foo.py"])
    );
    assert!(assignment
        .task
        .as_deref()
        .is_some_and(|task| task.contains("Create these new files:\n- tests/test_foo.py")));
    assert_eq!(preclaim(&fixture.repo, &plan), [(true, true)]);
    // The file to create must still be absent when the Worker is admitted.
    fs::write(fixture.repo.join("tests/test_foo.py"), "").expect("write file");
    assert_eq!(preclaim(&fixture.repo, &plan), [(false, false)]);
}

#[test]
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "creating the repository key needs Linux"
)]
fn only_the_planner_scope_admits_an_inferred_goal() {
    let mut extra = vec![
        ("policy_tools/review.py", "print('review')\n"),
        ("policy_tools/authorship.py", "print('authorship')\n"),
    ];
    let configs = (0..6)
        .map(|index| format!("pkg{index}/policy_tools.config"))
        .collect::<Vec<_>>();
    extra.extend(configs.iter().map(|path| (path.as_str(), "[agent]\n")));
    let fixture = fixture(&extra);
    let real = ["policy_tools/authorship.py", "policy_tools/review.py"];

    // Without a planner result the inferred scope has no contract and parks.
    assert!(
        with_index_inventory_for_test(|| planning_need(&fixture.repo, "", REVIEW_GOAL)).is_some()
    );
    if let Ok(inferred) = lower(&fixture.repo, REVIEW_GOAL) {
        assert!(preclaim(&fixture.repo, &inferred.plan)
            .iter()
            .all(|(claims, _)| !claims));
    }

    let mut provider = scripted(&reply(&real, &[]));
    let _guard = bind(&fixture.repo, REVIEW_GOAL, &mut provider).expect("valid plan");
    let plan = lower(&fixture.repo, REVIEW_GOAL).expect("bound plan").plan;
    assert_eq!(plan.assignments[0].assigned_paths, paths(&real));
    assert_eq!(preclaim(&fixture.repo, &plan), [(true, true)]);

    let mut inferred = plan.clone();
    inferred.assignments[0].notes = None;
    assert_eq!(preclaim(&fixture.repo, &inferred), [(false, false)]);
}

#[test]
fn a_goal_the_deterministic_plan_covers_needs_no_planner() {
    let fixture = fixture(&[("tests/test_bar.py", "def test_bar():\n    pass\n")]);
    for goal in ["Fix the return value in bar.py.", "Fix tests/test_bar.py."] {
        assert_eq!(
            with_index_inventory_for_test(|| planning_need(&fixture.repo, "", goal)),
            None,
            "{goal}"
        );
    }
}

#[test]
fn invalid_scopes_are_refused() {
    let fixture = fixture(&[]);
    for directory in [".agents", "nested/.agents"] {
        fs::create_dir_all(fixture.repo.join(directory)).expect("protected directory");
    }
    let refuse = |paths: &[&str], new_files: &[&str]| {
        let context = format!("{paths:?} {new_files:?}");
        assert_refused(
            &fixture.repo,
            BUG_GOAL,
            scripted(&reply(paths, new_files)),
            &context,
        )
    };
    for path in ["missing.py", "../foo.py", "tests"] {
        refuse(&[path], &[]);
    }
    for new_file in [
        "bar.py",
        "tests",
        ".git/hooks/pre-commit",
        ".mars/plan.py",
        ".maco/plan.py",
        ".agents/rule.md",
        "../outside.py",
        "tests/../new.py",
        "./new.py",
        "tests\\new.py",
        "tests/*.py",
        "tests/[ab]?.py",
        "tests/ new.py ",
        "tests/HELPER.py",
        "tests/.agents",
        "tests/.AGENTS",
        "tests/.agent",
        "tests/.git",
        "tests/.mars",
        "tests/.maco",
        "nested/.agents/rule.md",
        "/tmp/new.py",
        "missing/new.py",
        "foo.py/new.py",
        "",
    ] {
        refuse(&["foo.py"], &[new_file]);
    }
    refuse(&["foo.py"], &["tests/new.py", "tests/new.py"]);
    refuse(&["foo.py"], &["tests/new.py", "tests/NEW.py"]);
    let error = refuse(&["foo.py"], &["tests/\u{e9}.py", "tests/e\u{301}.py"]);
    assert!(error.contains("repeats new file"), "{error}");
    refuse(&[], &[]);

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink("nowhere", fixture.repo.join("dangling.py")).expect("link");
        symlink("tests", fixture.repo.join("linked")).expect("link");
        refuse(&["foo.py"], &["dangling.py"]);
        refuse(&["foo.py"], &["linked/new.py"]);
        refuse(&["dangling.py"], &[]);
    }
}

#[test]
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "creating the repository key needs Linux"
)]
fn overlapping_deep_and_oversized_plans_are_refused() {
    const TWO_PARTS: &str = "- Fix foo.py.\n- Fix bar.py.";
    let protocol_max_workers = crate::selection::routing_policy::DEFAULT_PROTOCOL_MAX_WORKERS;
    let many_count = MAX_ASSIGNMENT_PATHS.max(protocol_max_workers);
    let many = (0..=many_count)
        .map(|index| format!("many/file{index}.py"))
        .collect::<Vec<_>>();
    let extra = many
        .iter()
        .map(|path| (path.as_str(), "X = 1\n"))
        .collect::<Vec<_>>();
    let fixture = fixture(&extra);
    let refuse = |goal: &str, reply: Value, context: &str| {
        assert_refused(&fixture.repo, goal, scripted(&reply), context)
    };
    let two = |left: Value, right: Value| json!({"assignments": [left, right]});
    refuse(
        TWO_PARTS,
        two(
            node("a", &["foo.py"], &[], &["fragment-001"]),
            node("b", &["foo.py"], &[], &["fragment-002"]),
        ),
        "shared existing file",
    );
    refuse(
        TWO_PARTS,
        two(
            node("a", &["foo.py"], &["tests/new.py"], &["fragment-001"]),
            node("b", &["bar.py"], &["tests/new.py"], &["fragment-002"]),
        ),
        "shared new file",
    );
    let exceeded_depth = planner_max_depth(&policy(&fixture.repo)) + 1;
    let mut deep = node("leaf", &["foo.py"], &[], &["fragment-001"]);
    for level in (1..exceeded_depth).rev() {
        let mut ancestor = node(
            &format!("level-{level}"),
            &["foo.py"],
            &[],
            &["fragment-001"],
        );
        ancestor["child_assignments"] = json!([deep]);
        deep = ancestor;
    }
    let depth_error = refuse(BUG_GOAL, json!({"assignments": [deep]}), "too deep");
    assert!(depth_error.contains("max_depth"), "{depth_error}");
    let children = (0..=protocol_max_workers)
        .map(|index| {
            node(
                &format!("n{index}"),
                &[many[index].as_str()],
                &[],
                &["fragment-001"],
            )
        })
        .collect::<Vec<_>>();
    refuse(
        BUG_GOAL,
        json!({"assignments": children}),
        "too many Workers",
    );
    let all = many[..=MAX_ASSIGNMENT_PATHS]
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>();
    let error = refuse(BUG_GOAL, reply(&all, &[]), "too many files");
    assert!(error.contains("more than 16 files"), "{error}");

    // The same two parts with separate files are valid.
    let mut provider = scripted(&two(
        node("a", &["foo.py"], &["tests/test_foo.py"], &["fragment-001"]),
        node("b", &["bar.py"], &["tests/test_bar.py"], &["fragment-002"]),
    ));
    let _guard = bind(&fixture.repo, TWO_PARTS, &mut provider).expect("disjoint plan");
    let plan = lower(&fixture.repo, TWO_PARTS).expect("bound plan").plan;
    assert_eq!(preclaim(&fixture.repo, &plan), [(true, true); 2]);
}

#[test]
fn malformed_replies_and_provider_errors_are_refused() {
    let fixture = fixture(&[]);
    let mut flat = reply(&["foo.py"], &["tests/new.py"]);
    flat["assignments"][0]["unknown"] = json!(true);
    for (summary, context) in [
        ("not json".to_string(), "prose"),
        ("{\"assignments\":".to_string(), "truncated"),
        ("{\"assignments\":[]}".to_string(), "empty"),
        (flat.to_string(), "unknown field"),
    ] {
        let mut provider = FakeProvider::new("scripted", CONFIGURED_MODEL);
        provider.push_response(REQUEST, WorkProposal::summary(summary));
        assert_refused(&fixture.repo, BUG_GOAL, provider, context);
    }
    let mut provider = FakeProvider::new("scripted", CONFIGURED_MODEL);
    provider.push_failure(REQUEST, "timed out");
    let error = assert_refused(&fixture.repo, BUG_GOAL, provider, "provider error");
    assert!(error.contains("timed out"), "{error}");
}

#[test]
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "creating the repository key needs Linux"
)]
fn a_huge_inventory_stays_out_of_the_prompt() {
    let long = "d".repeat(200);
    let many = (0..1_300)
        .map(|index| format!("big/{long}/module_{index:04}.py"))
        .collect::<Vec<_>>();
    assert!(many.iter().map(String::len).sum::<usize>() > 260 * 1024);
    let extra = many
        .iter()
        .map(|path| (path.as_str(), "X = 1\n"))
        .collect::<Vec<_>>();
    let fixture = fixture(&extra);
    let mut provider = scripted(&reply(
        &["foo.py", many[7].as_str()],
        &["tests/test_foo.py"],
    ));
    let _guard = bind(&fixture.repo, BUG_GOAL, &mut provider).expect("real paths validate");
    let prompt = provider.calls()[0].prompt.render();
    assert!(prompt.len() < 16 * 1024, "prompt is {} bytes", prompt.len());
    assert!(!prompt.contains("module_0007"));
    assert!(prompt.contains("big/"));

    // The size of the inventory does not relax validation.
    let mut unknown = scripted(&reply(&["big/unknown.py"], &[]));
    assert!(bind(&fixture.repo, BUG_GOAL, &mut unknown).is_err());
}

#[test]
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "creating the repository key needs Linux"
)]
fn an_unrelated_broken_or_unsupported_file_does_not_block_a_planned_scope() {
    let fixture = fixture(&[
        ("src/broken.rs", "pub fn broken( {\n"),
        ("legacy/report.cob", "IDENTIFICATION DIVISION.\n"),
    ]);
    let mut provider = scripted(&reply(&["foo.py"], &["tests/test_foo.py"]));
    let _guard = bind(&fixture.repo, BUG_GOAL, &mut provider).expect("valid plan");
    let loaded = lower(&fixture.repo, BUG_GOAL).expect("bound plan");
    assert_eq!(preclaim(&fixture.repo, &loaded.plan), [(true, true)]);
}

#[test]
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "creating the repository key needs Linux"
)]
fn both_launch_routes_and_resume_reuse_one_plan() {
    let fixture = fixture(&[]);
    let mut provider = scripted(&reply(&["foo.py"], &["tests/test_foo.py"]));
    let guard = bind(&fixture.repo, BUG_GOAL, &mut provider).expect("valid plan");
    let text = |loaded: &LoadedSupervisorPlan| plan_text(loaded).expect("plan text");
    let explicit = lower(&fixture.repo, BUG_GOAL).expect("explicit runtime route");
    let intake = with_index_inventory_for_test(|| {
        plan_api::supervisor_plan_document_from_goal_spec(&fixture.repo, "", BUG_GOAL)
    })
    .expect("automatic intake route");
    let intake = load_plan(&fixture.repo, RUN, &intake.to_string()).expect("intake plan");
    assert_eq!(text(&explicit), text(&intake));
    let archived = archive_bound(&fixture.repo, &explicit);
    drop(guard);
    assert!(bound().is_none());

    let resume = |goal: &str| archived_plan(&fixture.repo, &run_id(), "", goal);
    let resumed = resume(BUG_GOAL).expect("resume").expect("archived plan");
    assert_eq!(text(&resumed), text(&explicit));
    assert_eq!(provider.calls().len(), 1);

    assert!(resume("another goal").is_err());
    let record = fs::read(&archived).expect("read record");
    for (from, to) in [("foo.py", "bar.py"), ("\"tag\": \"", "\"tag\": \"0")] {
        let altered = String::from_utf8(record.clone())
            .expect("UTF-8 record")
            .replace(from, to);
        assert_ne!(altered.as_bytes(), record);
        fs::write(&archived, altered).expect("alter record");
        assert!(resume(BUG_GOAL).is_err(), "{from}");
    }
    // The record of one run does not serve another run.
    fs::write(&archived, &record).expect("restore record");
    let other = RunId::new("other-run").expect("run id");
    let other_dir = crate::artifacts::run_dir(&fixture.repo, RunArtifactFamily::Supervise, &other);
    fs::create_dir_all(other_dir.join("planner")).expect("other run");
    fs::copy(&archived, other_dir.join(ARTIFACT)).expect("copy record");
    assert!(archived_plan(&fixture.repo, &other, "", BUG_GOAL).is_err());
}

/// Resume must not fall back to another plan when the archived one is gone or
/// is reached through a link, even a link to the authentic bytes.
#[test]
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "creating the repository key needs Linux"
)]
fn a_missing_or_linked_archived_plan_fails_closed() {
    let fixture = fixture(&[]);
    let mut provider = scripted(&reply(&["foo.py"], &["tests/test_foo.py"]));
    let guard = bind(&fixture.repo, BUG_GOAL, &mut provider).expect("valid plan");
    let loaded = lower(&fixture.repo, BUG_GOAL).expect("bound plan");
    let archived = archive_bound(&fixture.repo, &loaded);
    drop(guard);
    let run_dir = crate::artifacts::run_dir(&fixture.repo, RunArtifactFamily::Supervise, &run_id());
    // Run preparation also stores the requested plan, which names the contract.
    fs::create_dir_all(run_dir.join("assignments")).expect("assignments directory");
    fs::write(
        run_dir.join("assignments/supervisor-plan.json"),
        serde_json::to_vec(&loaded.plan).expect("encode plan"),
    )
    .expect("write requested plan");
    let resume = || archived_plan(&fixture.repo, &run_id(), "", BUG_GOAL);
    let refused = |context: &str| match resume() {
        Ok(_) => panic!("{context}: resume must be refused"),
        Err(error) => refusal(&error, context),
    };
    assert!(resume().expect("intact record").is_some());

    let moved = archived.with_file_name("moved.json");
    fs::rename(&archived, &moved).expect("move record");
    let error = refused("missing");
    assert!(
        error.contains("archived live planner plan of run 'planned-run' is missing"),
        "{error}"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        for target in ["moved.json", "nowhere.json"] {
            symlink(target, &archived).expect("link record");
            refused(target);
            fs::remove_file(&archived).expect("remove link");
        }
    }
    fs::rename(&moved, &archived).expect("restore record");
    assert!(resume().expect("restored record").is_some());
    assert_eq!(provider.calls().len(), 1);
}

#[test]
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "creating the repository key needs Linux"
)]
fn altered_planner_contracts_park_and_foreign_ones_do_not_start() {
    let fixture = fixture(&[]);
    let mut provider = scripted(&reply(&["foo.py"], &["tests/test_foo.py"]));
    let guard = bind(&fixture.repo, BUG_GOAL, &mut provider).expect("valid plan");
    let valid = lower(&fixture.repo, BUG_GOAL).expect("bound plan");
    type Alteration = (&'static str, fn(&mut SupervisorPlan));
    let alterations: [Alteration; 6] = [
        ("task", |plan| {
            plan.assignments[0].task = Some("Do anything.".to_string());
        }),
        ("scope", |plan| {
            plan.assignments[0].assigned_paths.push("bar.py".into());
        }),
        ("consistent scope", |plan| {
            plan.assignments[0].assigned_paths[0] = "bar.py".into();
            let notes = plan.assignments[0].notes.as_mut().expect("notes");
            *notes = notes.replace("foo.py\"", "bar.py\"");
        }),
        ("run", |plan| {
            let notes = plan.assignments[0].notes.as_mut().expect("notes");
            *notes = notes.replace(RUN, "another-run");
        }),
        ("copy", |plan| {
            let mut copy = plan.assignments[0].clone();
            copy.id = "copy".to_string();
            plan.assignments.push(copy);
        }),
        ("duplicate", |plan| {
            plan.assignments.push(plan.assignments[0].clone());
        }),
    ];
    for (context, alter) in alterations {
        let mut plan = valid.plan.clone();
        alter(&mut plan);
        assert!(
            preclaim(&fixture.repo, &plan)
                .iter()
                .all(|(claims, _)| !claims),
            "{context}"
        );
    }

    assert!(record_for_run(&fixture.repo, &run_id(), &valid).is_ok());
    let other = RunId::new("other-run").expect("run id");
    assert!(record_for_run(&fixture.repo, &other, &valid).is_err());
    drop(guard);
    assert!(record_for_run(&fixture.repo, &run_id(), &valid).is_err());
}

fn launch_with(
    repo: &Path,
    limits: RunBudgetLimits,
    runner: &dyn Fn(&ExternalAgentCommand) -> ExternalAgentRun,
) -> (Result<LivePlannerGuard>, RunBudgetReport) {
    launch_goal(repo, &run_id(), BUG_GOAL, limits, runner)
}

/// Run the Codex provider with `runner` in place of the contained process.
pub(in crate::supervise) fn launch_goal(
    repo: &Path,
    run_id: &RunId,
    goal: &str,
    limits: RunBudgetLimits,
    runner: &dyn Fn(&ExternalAgentCommand) -> ExternalAgentRun,
) -> (Result<LivePlannerGuard>, RunBudgetReport) {
    launch_selected(repo, run_id, goal, limits, &fixed_model, runner)
}

const MODEL: &str = "gpt-6.3-astra";

/// The production selection against a catalog that offers only `model`.
fn offered(model: &str, policy: &FrozenRoutingPolicy) -> Result<ExecutableResearcherSelection> {
    let mut catalog = CodexRuntimeModelCatalog::from_slugs([model])?;
    catalog.client_version = Some("0.179.0".to_string());
    select_executable_researcher_codex(&catalog, policy)
}

fn fixed_model(
    _: &LivePlannerLaunch<'_>,
    policy: &FrozenRoutingPolicy,
) -> Result<ExecutableResearcherSelection> {
    offered(MODEL, policy)
}

fn launch_selected(
    repo: &Path,
    run_id: &RunId,
    goal: &str,
    limits: RunBudgetLimits,
    model_selector: &ModelSelector<'_>,
    runner: &dyn Fn(&ExternalAgentCommand) -> ExternalAgentRun,
) -> (Result<LivePlannerGuard>, RunBudgetReport) {
    with_planner(
        repo,
        run_id,
        goal,
        limits,
        model_selector,
        runner,
        |provider, ledger| {
            with_index_inventory_for_test(|| {
                bind_with_provider(repo, run_id, "", goal, &policy(repo), provider, ledger)
            })
        },
    )
}

/// Use the Codex provider once. No launch may leave a policy or a sealed
/// selection behind.
fn with_planner<T>(
    repo: &Path,
    run_id: &RunId,
    goal: &str,
    limits: RunBudgetLimits,
    model_selector: &ModelSelector<'_>,
    runner: &dyn Fn(&ExternalAgentCommand) -> ExternalAgentRun,
    use_planner: impl FnOnce(&mut RuntimeLivePlanner<'_>, &RunBudgetLedger) -> T,
) -> (T, RunBudgetReport) {
    let launch = LivePlannerLaunch {
        repo,
        run_id,
        goal,
        runtime: Some(SupervisorRuntime::Codex),
        codex_bin: Path::new("codex"),
        runtime_bin: None,
        budget_overrides: limits,
        budget_max_duration_seconds: None,
        rolling_quota: None,
        machine_global_retention: MachineGlobalRetentionBinding {
            config: repo.join("unused-machine-global.json"),
            root_id: "runtime".to_string(),
            owner: "mars-supervise-test".to_string(),
            correction_correlation_id: run_id.as_str().to_string(),
        },
        max_refinement_rounds: DEFAULT_MAX_REFINEMENT_ROUNDS,
    };
    let ledger = RunBudgetLedger::new_composed(RunBudgetLimits::default(), limits, None, None)
        .expect("ledger");
    let policy = policy(repo);
    let mut provider = RuntimeLivePlanner::new(
        SupervisorRuntime::Codex,
        &launch,
        &policy,
        &ledger,
        model_selector,
        runner,
    );
    let result = use_planner(&mut provider, &ledger);
    assert!(current_routing_policy().is_none());
    assert!(captured_selected_authorizations().is_empty());
    (result, ledger.report().expect("budget report"))
}

pub(in crate::supervise) fn completed(
    command: &ExternalAgentCommand,
    message: &str,
) -> ExternalAgentRun {
    fs::write(&command.output_last_message, message).expect("write reply");
    super::super::tests::injected_verified_run(command)
}

#[test]
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "creating the repository key needs Linux"
)]
fn the_codex_turn_is_read_only_and_charged_to_the_run() {
    let fixture = fixture(&[]);
    let message = reply(&["foo.py"], &["tests/test_foo.py"]).to_string();
    let (result, budget) = launch_with(&fixture.repo, RunBudgetLimits::default(), &|command| {
        assert_eq!(command.workspace_access, WorkspaceAccess::ReadOnly);
        assert!(command.timeout <= MAX_PLANNING_DURATION);
        completed(command, &message)
    });
    let _guard = result.expect("valid turn");
    assert!(budget.new_dispatch_allowed);
    assert!(budget.consumed.tokens > 0, "{budget:?}");
    assert!(bound_budget(&fixture.repo, &run_id()).is_some());
}

#[test]
fn the_launch_binds_the_selected_model_and_passes_lifecycle_authorization() {
    let fixture = fixture(&[]);
    let message = owner_question().to_string();
    for model in [MODEL, "gpt-5.6-sol"] {
        let turns = std::cell::Cell::new(0);
        let effort = RefCell::new(String::new());
        let select = |_: &LivePlannerLaunch<'_>, policy: &FrozenRoutingPolicy| {
            let selection = offered(model, policy)?;
            effort.replace(selection.effort.clone());
            Ok(selection)
        };
        let (planned, budget) = launch_selected(
            &fixture.repo,
            &run_id(),
            AMBIGUOUS_GOAL,
            RunBudgetLimits::default(),
            &select,
            &|command| {
                turns.set(turns.get() + 1);
                let effort = effort.borrow();
                assert_eq!(command.model.as_deref(), Some(model));
                assert_eq!(command.reasoning_effort.as_deref(), Some(effort.as_str()));
                // The runner sees the policy and only this sealed selection.
                assert_eq!(current_routing_policy(), Some(policy(&fixture.repo)));
                let sealed = captured_selected_authorizations();
                assert_eq!(sealed.keys().collect::<Vec<_>>(), ["researcher"]);
                validate_selected_launch("researcher", "codex", model, &effort)
                    .expect("sealed launch");
                let identity = command.agent_lifecycle.as_ref().expect("lifecycle");
                assert_eq!(identity.role, "researcher");
                let metadata = crate::agent_lifecycle::AgentLaunchMetadata::new(
                    &fixture.repo,
                    identity.role.as_str(),
                    identity.run_id.as_str(),
                    identity.task_id.as_str(),
                )
                .expect("lifecycle metadata");
                let authorize = |command: &ExternalAgentCommand| {
                    let argv = std::iter::once("codex".to_string())
                        .chain(
                            crate::external_agent::app_server_command_argv(command)
                                .into_iter()
                                .map(|argument| argument.to_string_lossy().into_owned()),
                        )
                        .collect::<Vec<_>>();
                    let authorized = crate::agent_lifecycle::authorize_process_launch_before_spawn(
                        &metadata,
                        &argv,
                        &command.cwd,
                        None,
                    );
                    (argv, authorized)
                };
                let (argv, authorized) = authorize(command);
                assert_eq!(argv[1], "app-server");
                assert!(argv.contains(&format!("model=\"{model}\"")), "{argv:?}");
                assert!(
                    argv.contains(&format!("model_reasoning_effort=\"{effort}\"")),
                    "{argv:?}"
                );
                authorized.expect("the selected model authorizes the launch");
                // Without the binding the same launch is refused before spawn.
                let unbound = command.clone().with_model_selection(None, None);
                let error = authorize(&unbound).1.expect_err("no model identity");
                assert!(
                    error
                        .to_string()
                        .contains("authoritative trusted model identity"),
                    "{error:#}"
                );
                // Another model has trusted capability, but it was not selected.
                let other = command
                    .clone()
                    .with_model_selection(Some("gpt-6.2-sol".to_string()), Some(effort.clone()));
                let error = authorize(&other).1.expect_err("unselected model");
                assert!(
                    error
                        .to_string()
                        .contains("selector-authorized loaded-policy binding"),
                    "{error:#}"
                );
                completed(command, &message)
            },
        );
        assert_eq!(turns.get(), 1);
        assert!(matches!(
            planner_outcome(planned),
            Ok(LivePlannerOutcome::NeedsOwner(_))
        ));
        // A bound model needs no price while no cost ceiling is configured.
        assert!(budget.new_dispatch_allowed, "{budget:?}");
        assert!(budget.consumed.tokens > 0, "{budget:?}");
        assert_eq!(budget.reserved.tokens, 0, "{budget:?}");
    }
}

#[test]
fn the_response_reports_the_selected_model() {
    let fixture = fixture(&[]);
    let message = owner_question().to_string();
    let request = LlmRequest::new(
        REQUEST,
        CONFIGURED_MODEL,
        crate::llm::PromptContext::new("plan", "supervisor-planner")
            .assemble_prompt(&crate::llm::Redactor::new()),
    );
    for model in [MODEL, "gpt-5.6-sol"] {
        let (response, _) = with_planner(
            &fixture.repo,
            &run_id(),
            AMBIGUOUS_GOAL,
            RunBudgetLimits::default(),
            &|_, policy| offered(model, policy),
            &|command| completed(command, &message),
            |provider, _| provider.complete(request.clone()),
        );
        assert_eq!(response.expect("verified reply").model, model);
    }
}

/// Nothing satisfies explicit evidence requirements before launch, so the
/// planner must be refused before it reserves budget.
#[test]
fn required_execution_evidence_refuses_the_launch_without_a_charge() {
    for role in ["researcher", "default_role"] {
        let fixture = fixture(&[]);
        let mut document = serde_json::to_value(policy(&fixture.repo).policy).expect("policy");
        let mut preference = document["default_role"].clone();
        preference["execution_evidence_requirements"] = json!({
            "model": "native_observed",
            "effort": "native_observed",
            "permissions": "native_observed",
        });
        if role == "researcher" {
            document["role_preferences"][role] = preference;
        } else {
            document["role_preferences"]
                .as_object_mut()
                .expect("role preferences")
                .remove("researcher");
            document[role] = preference;
        }
        fs::write(
            fixture.repo.join("mars-routing-policy.json"),
            document.to_string(),
        )
        .expect("write routing policy");

        let selections = std::cell::Cell::new(0);
        let (result, budget) = launch_selected(
            &fixture.repo,
            &run_id(),
            BUG_GOAL,
            RunBudgetLimits::default(),
            &|launch, policy| {
                selections.set(selections.get() + 1);
                fixed_model(launch, policy)
            },
            &|_| panic!("{role}: required evidence must refuse the launch"),
        );
        let error = format!("{:#}", result.err().expect("evidence refusal"));
        assert!(
            error.contains("required role execution evidence"),
            "{role}: {error}"
        );
        assert_eq!(selections.get(), 1, "{role}");
        assert_eq!(budget.consumed.tokens, 0, "{role}: {budget:?}");
        assert_eq!(budget.reserved.tokens, 0, "{role}: {budget:?}");
        assert_nothing_started(&fixture.repo);
    }
}

#[test]
fn an_unsealed_selection_is_refused_without_a_charge() {
    let fixture = fixture(&[]);
    let (result, budget) = launch_selected(
        &fixture.repo,
        &run_id(),
        BUG_GOAL,
        RunBudgetLimits::default(),
        &|_, _| {
            Ok(ExecutableResearcherSelection {
                model: MODEL.to_string(),
                effort: "low".to_string(),
            })
        },
        &|_| panic!("an unsealed selection must not launch the planner"),
    );
    let error = format!("{:#}", result.err().expect("authorization refusal"));
    assert!(error.contains("current selector authorization"), "{error}");
    assert_eq!(budget.consumed.tokens, 0, "{budget:?}");
    assert_eq!(budget.reserved.tokens, 0, "{budget:?}");
}

/// The plan uses the policy of the launch, not a second read of the file.
#[test]
fn the_frozen_policy_limits_the_plan() {
    let fixture = fixture(&[]);
    let mut frozen = policy(&fixture.repo);
    assert!(frozen.policy.tree.effective_max_workers() > 1);
    frozen.policy.tree.max_workers = Some(1);
    frozen.policy.tree.max_workers_per_coordinator = None;
    frozen.sha256 = sha256_hex(&serde_json::to_vec(&frozen.policy).expect("encode policy"));
    let two = json!({"assignments": [
        node("a", &["foo.py"], &[], &["fragment-001"]),
        node("b", &["bar.py"], &[], &["fragment-002"]),
    ]});
    let goal = "- Fix foo.py.\n- Fix bar.py.";
    let result = with_index_inventory_for_test(|| {
        bind_with_provider(
            &fixture.repo,
            &run_id(),
            "",
            goal,
            &frozen,
            &mut scripted(&two),
            &ledger(),
        )
    });
    let error = refusal(&result.err().expect("too many Workers"), "frozen policy");
    assert!(error.contains("at most 1 are allowed"), "{error}");
}

#[test]
fn a_failed_model_selection_starts_and_charges_nothing() {
    let fixture = fixture(&[]);
    let (result, budget) = launch_selected(
        &fixture.repo,
        &run_id(),
        BUG_GOAL,
        RunBudgetLimits::default(),
        &|_, _| bail!("no eligible model"),
        &|_| panic!("a failed model selection must not launch the planner"),
    );
    let error = format!("{:#}", result.err().expect("selection failure"));
    assert!(error.contains("no eligible model"), "{error}");
    assert_eq!(budget.consumed.tokens, 0, "{budget:?}");
    assert_eq!(budget.reserved.tokens, 0, "{budget:?}");
    assert_nothing_started(&fixture.repo);
}

#[test]
fn a_cost_ceiling_refuses_the_unpriced_selected_model_before_launch() {
    let fixture = fixture(&[]);
    let limits = RunBudgetLimits {
        hard_cost_usd: Some(10.0),
        ..RunBudgetLimits::default()
    };
    let (result, budget) = launch_with(&fixture.repo, limits, &|_| {
        panic!("an unpriced model must not launch under a cost ceiling")
    });
    let error = format!("{:#}", result.err().expect("cost refusal"));
    assert!(error.contains("MissingCostEstimate"), "{error}");
    assert_eq!(budget.consumed.tokens, 0, "{budget:?}");
    assert_eq!(budget.reserved.tokens, 0, "{budget:?}");
}

#[test]
fn the_planner_scratch_uses_disjoint_private_prompt_capture_and_incoming_dirs() {
    let fixture = fixture(&[]);
    let message = reply(&["foo.py"], &["tests/test_foo.py"]).to_string();
    let (_result, _) = launch_with(&fixture.repo, RunBudgetLimits::default(), &|command| {
        let prompt_parent = command.prompt.parent().expect("prompt parent");
        let log_parent = command.json_log.parent().expect("log parent");
        let incoming_parent = command
            .output_last_message
            .parent()
            .expect("incoming parent");
        assert_eq!(
            prompt_parent.file_name().and_then(|name| name.to_str()),
            Some("prompt")
        );
        assert_eq!(
            log_parent.file_name().and_then(|name| name.to_str()),
            Some("capture")
        );
        assert_eq!(
            incoming_parent.file_name().and_then(|name| name.to_str()),
            Some("incoming")
        );
        let roots = [prompt_parent, log_parent, incoming_parent];
        for (index, root) in roots.iter().enumerate() {
            for other in &roots[index + 1..] {
                assert_ne!(root, other, "scratch subdirectories must be disjoint");
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = fs::metadata(root)
                    .expect("scratch dir")
                    .permissions()
                    .mode()
                    & 0o777;
                assert_eq!(mode, 0o700, "scratch subdirectory must be 0700");
            }
        }
        assert_eq!(command.workspace_access, WorkspaceAccess::ReadOnly);
        // The fixture repo is a clean Git repository without `.mars`,
        // `.mars-cache`, `.codex` or `.agents`; the launch must pass preflight.
        crate::external_agent::protected_worktree_controls_for_test(command)
            .expect("read-only preflight must pass on a clean Git repo");
        completed(command, &message)
    });
    #[cfg(target_os = "linux")]
    assert!(
        _result.is_ok(),
        "the planner turn must bind on Linux: {:?}",
        _result.err()
    );
}

#[test]
fn failed_turns_and_an_exhausted_budget_leave_no_plan() {
    let fixture = fixture(&[]);
    let message = reply(&["foo.py"], &["tests/test_foo.py"]).to_string();
    let fenced = format!("```json\n{message}\n```");
    type Runner<'a> = Box<dyn Fn(&ExternalAgentCommand) -> ExternalAgentRun + 'a>;
    let runners: [(&str, Runner<'_>); 5] = [
        (
            "timeout",
            Box::new(|command| {
                let mut run = completed(command, &message);
                run.timed_out = true;
                run
            }),
        ),
        (
            "failure",
            Box::new(|command| {
                let mut run = completed(command, &message);
                run.exit_code = Some(1);
                run
            }),
        ),
        (
            "unverified containment",
            Box::new(|command| {
                let mut run = completed(command, &message);
                run.side_effects = None;
                run
            }),
        ),
        (
            "fenced reply",
            Box::new(|command| completed(command, &fenced)),
        ),
        ("no reply", Box::new(|command| completed(command, ""))),
    ];
    for (context, runner) in &runners {
        let (result, _) = launch_with(&fixture.repo, RunBudgetLimits::default(), runner);
        let Err(error) = result else {
            panic!("{context}: the turn must be refused");
        };
        refusal(&error, context);
        assert!(bound().is_none(), "{context}");
    }

    let limits = RunBudgetLimits {
        hard_tokens: Some(RESERVATION_TOKENS / 2),
        ..RunBudgetLimits::default()
    };
    let (result, _) = launch_with(&fixture.repo, limits, &|_| {
        panic!("an exhausted budget must not launch the planner")
    });
    assert!(result.is_err());
    assert!(
        !crate::artifacts::run_dir(&fixture.repo, RunArtifactFamily::Supervise, &run_id()).exists()
    );
}

const AMBIGUOUS_GOAL: &str = "Make the frobnicator output better.";

fn owner_question() -> Value {
    json!({"needs_owner": {
        "question": "Which output should become better?",
        "reason": "Two modules print output, and they need opposite changes.",
        "options": ["The report of foo.py", "The log of bar.py"],
    }})
}

/// No run, no worktree and no path claim exists for a question.
fn assert_nothing_started(repo: &Path) {
    assert!(bound().is_none());
    assert!(!repo.join(".mars").exists());
    let repository = Repository::open(repo).expect("open repository");
    assert_eq!(repository.worktrees().expect("list worktrees").len(), 0);
    assert_eq!(
        repository
            .branches(None)
            .expect("list branches")
            .filter_map(Result::ok)
            .count(),
        1
    );
}

#[test]
fn an_ambiguous_goal_asks_the_owner_and_starts_nothing() {
    let fixture = fixture(&[]);
    let message = owner_question().to_string();
    let turns = std::cell::Cell::new(0);
    let (planned, budget) = launch_goal(
        &fixture.repo,
        &run_id(),
        AMBIGUOUS_GOAL,
        RunBudgetLimits::default(),
        &|command| {
            turns.set(turns.get() + 1);
            completed(command, &message)
        },
    );
    // The turn is settled: its use is charged and nothing stays reserved.
    assert_eq!(turns.get(), 1);
    assert!(budget.consumed.tokens > 0, "{budget:?}");
    assert_eq!(budget.reserved.tokens, 0, "{budget:?}");
    assert_nothing_started(&fixture.repo);

    let Ok(LivePlannerOutcome::NeedsOwner(question)) = planner_outcome(planned) else {
        panic!("a valid question must be a typed outcome");
    };
    assert_eq!(
        serde_json::to_value(NeedsOwnerReport::new(&run_id(), &question)).expect("report"),
        json!({
            "schema_version": 1,
            "status": "needs_owner",
            "run_id": RUN,
            "question": "Which output should become better?",
            "reason": "Two modules print output, and they need opposite changes.",
            "options": ["The report of foo.py", "The log of bar.py"],
            "workers_launched": 0,
        })
    );
    assert_eq!(
        needs_owner_message(&question),
        "the goal needs an owner decision; no Worker was started\n\
         Question: Which output should become better?\n\
         Reason: Two modules print output, and they need opposite changes.\n\
         Options:\n  1. The report of foo.py\n  2. The log of bar.py\n\
         State the answer in the goal and run it again."
    );
}

#[test]
fn a_question_at_the_limits_is_valid_and_its_details_are_optional() {
    let fixture = fixture(&[]);
    let options = (0..5)
        .map(|index| format!("{index}{}", "o".repeat(255)))
        .collect::<Vec<_>>();
    for needs_owner in [
        json!({"question": "q".repeat(512), "reason": "r".repeat(512), "options": options}),
        json!({"question": "Which one?"}),
        json!({"question": "Which one?", "reason": null, "options": []}),
    ] {
        for reply in [
            json!({"needs_owner": needs_owner}),
            json!({"needs_owner": needs_owner, "assignments": []}),
        ] {
            let planned = bind(&fixture.repo, AMBIGUOUS_GOAL, &mut scripted(&reply));
            assert!(
                matches!(
                    planner_outcome(planned),
                    Ok(LivePlannerOutcome::NeedsOwner(_))
                ),
                "{reply}"
            );
        }
    }
    assert_nothing_started(&fixture.repo);
}

#[test]
fn malformed_questions_are_refused_as_planner_failures() {
    let fixture = fixture(&[]);
    let ask = |needs_owner: Value| json!({"needs_owner": needs_owner});
    let mut both = reply(&["foo.py"], &["tests/new.py"]);
    both["needs_owner"] = owner_question()["needs_owner"].clone();
    let mut unknown_beside = owner_question();
    unknown_beside["note"] = json!("extra");
    let six = (0..6).map(|index| index.to_string()).collect::<Vec<_>>();
    let cases = [
        ("no question", ask(json!({"reason": "Unclear."}))),
        ("empty question", ask(json!({"question": ""}))),
        ("blank question", ask(json!({"question": "   "}))),
        ("newline", ask(json!({"question": "Which\none?"}))),
        ("trailing newline", ask(json!({"question": "Which one?\n"}))),
        ("carriage return", ask(json!({"question": "Which\rone?"}))),
        ("tab", ask(json!({"question": "Which\tone?"}))),
        ("NUL", ask(json!({"question": "Which\u{0}one?"}))),
        ("escape", ask(json!({"question": "Which\u{1b}[2Jone?"}))),
        ("long question", ask(json!({"question": "q".repeat(513)}))),
        (
            "blank reason",
            ask(json!({"question": "Which?", "reason": " "})),
        ),
        (
            "long reason",
            ask(json!({"question": "Which?", "reason": "r".repeat(513)})),
        ),
        (
            "control character in reason",
            ask(json!({"question": "Which?", "reason": "a\nb"})),
        ),
        (
            "six options",
            ask(json!({"question": "Which?", "options": six})),
        ),
        (
            "duplicate options",
            ask(json!({"question": "Which?", "options": ["a", " a"]})),
        ),
        (
            "blank option",
            ask(json!({"question": "Which?", "options": ["a", ""]})),
        ),
        (
            "long option",
            ask(json!({"question": "Which?", "options": ["o".repeat(257)]})),
        ),
        (
            "control character in option",
            ask(json!({"question": "Which?", "options": ["a\tb"]})),
        ),
        (
            "unknown field",
            ask(json!({"question": "Which?", "severity": "high"})),
        ),
        ("unknown field beside the question", unknown_beside),
        ("question with assignments", both),
        ("not an object", ask(json!("Which one?"))),
        ("null without assignments", ask(Value::Null)),
    ];
    for (context, reply) in cases {
        assert_refused(&fixture.repo, AMBIGUOUS_GOAL, scripted(&reply), context);
        let planned = bind(&fixture.repo, AMBIGUOUS_GOAL, &mut scripted(&reply));
        assert!(planner_outcome(planned).is_err(), "{context}");
    }
    // JSON permits a repeated key, but a reply must be unambiguous.
    let repeated = r#"{"needs_owner":{"question":"A?"},"needs_owner":null,"assignments":[]}"#;
    let mut provider = FakeProvider::new("scripted", CONFIGURED_MODEL);
    provider.push_response(REQUEST, WorkProposal::summary(repeated));
    assert_refused(&fixture.repo, AMBIGUOUS_GOAL, provider, "repeated key");
    assert_nothing_started(&fixture.repo);
}

#[test]
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "creating the repository key needs Linux"
)]
fn a_null_question_does_not_change_a_plan() {
    let fixture = fixture(&[]);
    let mut planned = reply(&["foo.py"], &["tests/test_foo.py"]);
    planned["needs_owner"] = Value::Null;
    let _guard = bind(&fixture.repo, BUG_GOAL, &mut scripted(&planned)).expect("valid plan");
    let plan = lower(&fixture.repo, BUG_GOAL).expect("bound plan").plan;
    assert_eq!(
        plan.assignments[0].assigned_paths,
        paths(&["foo.py", "tests/test_foo.py"])
    );
}

#[test]
fn another_runtime_cannot_use_the_planner() {
    assert!(require_available(Some(SupervisorRuntime::Grok)).is_err());
    #[cfg(not(target_os = "linux"))]
    assert!(require_available(None).is_err());
}
