use super::*;
use serde_json::json;
use tempfile::TempDir;

struct Fixture {
    _temp: TempDir,
    repo: RepositoryTarget,
    run: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let temp = TempDir::new().unwrap();
        let root = fs::canonicalize(temp.path()).unwrap();
        let run = root.join(".mars/o2/runs/run-fixture");
        fs::create_dir_all(&run).unwrap();
        Self {
            _temp: temp,
            repo: RepositoryTarget {
                id: "fixture".into(),
                path: root,
            },
            run,
        }
    }

    fn snapshot(&self, projection: Projection, cap: Option<usize>) -> Value {
        serde_json::to_value(
            topology(&self.repo, None, "run-fixture", projection, cap)
                .unwrap()
                .unwrap(),
        )
        .unwrap()
    }

    fn write(&self, relative: &str, value: &Value) {
        self.raw(relative, value.to_string());
    }

    fn raw(&self, relative: &str, value: impl AsRef<[u8]>) {
        let path = self.run.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, value).unwrap();
    }
}

fn node<'a>(snapshot: &'a Value, id: &str) -> &'a Value {
    array(&snapshot["nodes"])
        .iter()
        .find(|node| node["id"] == id)
        .unwrap()
}

fn journal(records: &[Value]) -> String {
    records.iter().map(|record| format!("{record}\n")).collect()
}

fn event(node: &str, parent: Option<&str>, role: &str, kind: &str, payload: Value) -> Value {
    json!({"repo":"fixture","run":"run-fixture","ts":"2026-12-29T00:00:00Z",
        "node": node, "parent": parent, "role": role, "kind": kind, "payload": payload})
}

fn selection_decision(id: &str, role: &str, attempt: u64, model: &str) -> Value {
    json!({
        "assignment_id": id, "role": role, "attempt": attempt,
        "primary_cause": if attempt > 1 { "retry" } else { "initial" },
        "provenance": {"status":"selected", "choice": {"candidate": {
            "runtime":"codex", "model":model, "effort":"high", "account_id":"team-a"
        }}}
    })
}

fn write_selection(f: &Fixture, path: &str, decisions: &[Value]) {
    f.write(
        path,
        &json!({"schema":"mars.launch_selection_receipt.v1","decisions":decisions}),
    );
}

#[test]
fn initial_scheduler_selection_overrides_configured_defaults() {
    let f = Fixture::new();
    f.write(
        "assignments/supervisor-plan.json",
        &json!({"assignments":[{"id":"worker","role":"worker"}], "role_models": {
            "worker":{"runtime":"claude-code","model":"configured","reasoning_effort":"low"}
        }}),
    );
    write_selection(
        &f,
        "selection-decisions/assignments/worker/initial.json",
        &[selection_decision("worker", "worker", 0, "picked")],
    );

    let snapshot = f.snapshot(Projection::Local, None);
    let worker = node(&snapshot, "worker");
    assert_eq!(worker["attempt"], 1);
    let selection = &worker["selection"];
    assert_eq!(selection["runtime"], "codex");
    assert_eq!(selection["model"], "picked");
    assert_eq!(selection["reasoning_effort"], "high");
    assert_eq!(selection["account_id"], "team-a");
    for key in ["runtime", "model", "reasoning_effort"] {
        assert_eq!(selection["provenance"][key], "selected");
    }
}

#[test]
fn scheduler_receipt_applies_only_the_target_role() {
    let f = Fixture::new();
    f.write(
        "assignments/supervisor-plan.json",
        &json!({"assignments":[
            {"id":"lead","role":"child_orchestrator","worker_assignments":[{"id":"worker","role":"worker"}]},
            {"id":"audit","role":"auditor"}
        ]}),
    );
    write_selection(
        &f,
        "selection-decisions/assignments/lead/initial.json",
        &[
            selection_decision("lead", "child_orchestrator", 0, "lead-model"),
            selection_decision("lead", "worker", 0, "other-worker-model"),
            selection_decision("lead", "auditor", 0, "other-audit-model"),
        ],
    );
    let mut worker = selection_decision("worker", "worker", 1, "worker-model");
    worker["parent_assignment_id"] = json!("lead");
    write_selection(
        &f,
        "selection-decisions/nested/lead/worker/attempt-1.json",
        &[worker],
    );
    write_selection(
        &f,
        "selection-decisions/assignments/audit/initial.json",
        &[selection_decision("audit", "auditor", 0, "audit-model")],
    );

    let snapshot = f.snapshot(Projection::Local, None);
    for (id, role, model) in [
        ("lead", "o1", "lead-model"),
        ("worker", "worker", "worker-model"),
        ("audit", "auditor", "audit-model"),
    ] {
        let assignment = node(&snapshot, id);
        assert_eq!(assignment["role"], role);
        assert_eq!(assignment["selection"]["model"], model);
    }
}

#[test]
fn nested_retry_selection_supersedes_the_zero_based_initial_selection() {
    let f = Fixture::new();
    f.write(
        "assignments/supervisor-plan.json",
        &json!({"assignments":[{"id":"lead","role":"child_orchestrator",
            "worker_assignments":[{"id":"worker","role":"worker"}]}]}),
    );
    write_selection(
        &f,
        "selection-decisions/assignments/worker/initial.json",
        &[selection_decision("worker", "worker", 0, "initial-model")],
    );
    let initial = f.snapshot(Projection::Local, None);
    assert_eq!(
        node(&initial, "worker")["selection"]["model"],
        "initial-model"
    );

    for (attempt, model) in [(1, "nested-initial-model"), (2, "retry-model")] {
        let mut decision = selection_decision("worker", "worker", attempt, model);
        decision["parent_assignment_id"] = json!("lead");
        write_selection(
            &f,
            &format!("selection-decisions/nested/lead/worker/attempt-{attempt}.json"),
            &[decision],
        );
        let snapshot = f.snapshot(Projection::Local, None);
        let worker = node(&snapshot, "worker");
        assert_eq!(worker["attempt"], attempt);
        assert_eq!(worker["selection"]["model"], model);
        assert_eq!(worker["selection"]["provenance"]["model"], "selected");
    }
}

#[test]
fn legacy_queue_retains_parent_links_and_statuses() {
    let f = Fixture::new();
    f.raw(
        "queue.tsv",
        concat!(
            "task_id\tdepth\tscope_key\ttask_file\treason\tstatus\tnote\tparent_task_id\torigin\n",
            "lead\t0\troot\tlead.md\tinitial\tcompleted\t\t\t\n",
            "worker\t1\tleaf\tworker.md\tfollow-up\tfailed\t\tlead\t\n",
        ),
    );
    f.raw(
        "STATE.tsv",
        "key\tvalue\nupdated_at\t2026-12-29T00:00:00Z\ncurrent_phase\tcompleted\n",
    );

    let snapshot = f.snapshot(Projection::Local, None);
    assert_eq!(snapshot["lifecycle"], "succeeded");
    assert_eq!(node(&snapshot, "lead")["status"], "succeeded");
    let worker = node(&snapshot, "worker");
    assert_eq!(worker["parent_id"], "lead");
    assert_eq!(worker["depth"], 1);
    assert_eq!(worker["status"], "failed");

    f.raw("events/orchestration.jsonl", "");
    assert_eq!(
        array(&f.snapshot(Projection::Local, None)["nodes"]).len(),
        1
    );
}

#[test]
fn external_run_lifecycle_comes_from_its_explicit_root() {
    let mut f = Fixture::new();
    f.run = f.repo.path.join(".mars/o2-autopilot/runs/driver-session");
    let mut events = [
        event(
            "driver-root",
            None,
            "root",
            "spawn",
            json!({"runtime":"claude-code","status":"running"}),
        ),
        event(
            "direct-worker",
            Some("driver-root"),
            "worker",
            "status",
            json!({"runtime":"codex","status":"completed"}),
        ),
        event(
            "driver-root",
            None,
            "root",
            "status",
            json!({"runtime":"claude-code","status":"completed"}),
        ),
    ];
    for record in &mut events {
        record["run"] = json!("driver-session");
    }
    f.raw("events/orchestration.jsonl", journal(&events));

    let snapshot = topology(&f.repo, None, "driver-session", Projection::Local, None)
        .unwrap()
        .unwrap();
    let snapshot = serde_json::to_value(snapshot).unwrap();
    assert_eq!(snapshot["lifecycle"], "succeeded");
    assert_eq!(array(&snapshot["nodes"]).len(), 2);
    let root = node(&snapshot, "driver-root");
    assert_eq!(root["status"], "succeeded");
    assert!(root["parent_id"].is_null());
    assert!(root["assignment_id"].is_null());
    let worker = node(&snapshot, "direct-worker");
    assert_eq!(worker["parent_id"], "driver-root");
    assert_eq!(worker["status"], "succeeded");
}

#[test]
fn joins_plan_explicit_hierarchy_selection_heartbeat_and_review() {
    let f = Fixture::new();
    f.write("assignments/supervisor-plan.json", &json!({
        "task": "  Private root\r\n   task  ",
        "assignments": [
            {"id":"old-parent","role":"child_orchestrator"},
            {"id":"lead","role":"child_orchestrator"},
            {"id":"research","role":"researcher","task":"Private research",
             "assigned_paths":["src/lib.rs","../../outside","/home/private","C:/escape","win\\path"]},
            {"id":"parked","role":"worker","assigned_paths":[]}
        ],
        "assignment_schedule": [{"assignment_id":"research","parent_assignment_id":"old-parent"}],
        "role_models": {"researcher":{"model":"configured-model","reasoning_effort":"low"}}
    }));
    f.write("selection-decisions/assignments/research/initial.json", &json!({
        "decisions":[{"assignment_id":"research","role":"researcher","attempt":1,"provenance":{
            "status":"selected","choice":{"candidate":{"runtime":"codex","model":"picked","effort":"high","account_id":"team-a"}}}}]
    }));
    f.raw(
        "preclaim/decisions.jsonl",
        journal(&[
            json!({"assignment_id":"parked","disposition":"park","reason":"private reviewer text"}),
        ]),
    );
    f.raw("events/orchestration.jsonl", journal(&[
        event("run-fixture", None, "supervisor", "spawn", json!({})),
        event("lead", Some("run-fixture"), "orchestrator", "spawn", json!({})),
        event("research", Some("old-parent"), "worker", "spawn", json!({
            "supervision_edge":{"child_agent_id":"research","parent_agent_id":"lead","role_category":"read_only_researcher"}
        })),
        event("lead", None, "orchestrator", "journal", json!({
            "gate_ownership":{"task_id":"lead","owner_agent_id":"lead"}
        })),
    ]));
    f.raw("liveness/heartbeat.jsonl", journal(&[
        json!({"timestamp":"1798502401","phase":"status","assignment_id":"research","status":"running"}),
    ]));
    f.write(
        "reports/audit.json",
        &json!({
            "id":"audit","role":"auditor","status":"succeeded","accepted":true,
            "reviewed_worker_ids":["research"],"task":"private review prose",
            "authenticated":true
        }),
    );
    let snapshot = f.snapshot(Projection::Local, None);
    assert_eq!(snapshot["lifecycle"], "running");
    assert_eq!(snapshot["root_task_summary"], "Private root task");
    assert_eq!(snapshot["observed_coordination_depth"], 2);
    let research = node(&snapshot, "research");
    assert_eq!(research["parent_id"], "lead");
    assert_eq!(research["role"], "researcher");
    assert_eq!(research["depth"], 2);
    assert_eq!(research["assigned_paths"], json!(["src/lib.rs"]));
    assert_eq!(research["selection"]["model"], "picked");
    assert_eq!(research["selection"]["account_id"], "team-a");
    assert_eq!(
        research["selection"]["provenance"]["reasoning_effort"],
        "selected"
    );
    assert_eq!(node(&snapshot, "parked")["status"], "parked");
    assert_eq!(node(&snapshot, "parked")["assigned_paths"], json!([]));
    assert!(array(&snapshot["nodes"])
        .iter()
        .any(|node| node["role"] == "gate" && node["parent_id"] == "lead"));
    assert_eq!(
        snapshot["reviews"][0],
        json!({"reviewer_node_id":"audit","subject_node_id":"research",
        "execution_status":"succeeded","outcome":"approve","evidence":"observed"})
    );

    let redacted = f.snapshot(Projection::Workbench, None);
    assert!(redacted["root_task_summary"].is_null());
    assert!(node(&redacted, "research")["task_summary"].is_null());
    assert_eq!(
        node(&redacted, "parked")["error_summary"],
        "preclaim_parked"
    );
    assert_eq!(
        node(&redacted, "research")["assigned_paths"],
        json!(["src/lib.rs"])
    );
    assert!(!redacted.to_string().contains("private review"));
    let capped = f.snapshot(Projection::Workbench, Some(2));
    assert_eq!(array(&capped["nodes"]).len(), 2);
    let retained: BTreeSet<_> = array(&capped["nodes"])
        .iter()
        .filter_map(|node| node["id"].as_str())
        .collect();
    assert!(array(&capped["nodes"])
        .iter()
        .filter_map(|node| node["parent_id"].as_str())
        .all(|id| retained.contains(id)));
    assert!(array(&capped["waves"][0]["node_ids"])
        .iter()
        .all(|id| retained.contains(id.as_str().unwrap())));
    assert_eq!(
        capped["coverage"]["omitted_nodes"],
        array(&redacted["nodes"]).len() - 2
    );
    assert_eq!(capped["coverage"]["omitted_reviews"], 1);
    assert_eq!(capped["coverage"]["truncated"], true);
}

#[test]
fn sidecar_changes_update_revision_while_partial_journal_and_clock_do_not() {
    let f = Fixture::new();
    let started = event("o2", None, "supervisor", "spawn", json!({}));
    let orchestration = "events/orchestration.jsonl";
    let complete = journal(&[started]);
    f.raw(orchestration, &complete);
    let before = f.snapshot(Projection::Workbench, None);
    f.raw(orchestration, format!("{complete}{{\"kind\":\"status\""));
    let partial = f.snapshot(Projection::Workbench, None);
    assert_eq!(before["revision"], partial["revision"]);
    f.write(
        "assignments/supervisor-plan.json",
        &json!({"task":"secret","assignments":[{"id":"x"}]}),
    );
    let sidecar = f.snapshot(Projection::Workbench, None);
    assert_ne!(before["revision"], sidecar["revision"]);
    assert_eq!(node(&sidecar, "x")["status"], "planned");
    f.write(
        "assignments/supervisor-plan.json",
        &json!({"task":"changed prose","assignments":[{"id":"x"}]}),
    );
    assert_eq!(
        f.snapshot(Projection::Workbench, None)["revision"],
        sidecar["revision"]
    );
    let graph = observe_run(&f.repo, "o2", "run-fixture", &f.run, Projection::Local);
    assert_eq!(graph.event_count, 1);
    assert_eq!(graph.finish(&f.repo, None).unwrap().revision.len(), 64);
}

#[test]
fn node_cap_also_bounds_waves_and_reviews() {
    let f = Fixture::new();
    let workers: Vec<_> = (0..63).map(|i| format!("worker-{i:02}")).collect();
    let assignments: Vec<_> = workers.iter().map(|id| json!({"id":id})).collect();
    f.write(
        "assignments/supervisor-plan.json",
        &json!({"assignments":assignments}),
    );
    for revision in 1..70 {
        f.write(
            &format!("assignments/plan-revision-{revision}.json"),
            &json!({"revision":revision}),
        );
    }
    for reviewer in ["audit-a", "audit-b"] {
        f.write(
            &format!("reports/{reviewer}.json"),
            &json!({"id":reviewer,"role":"auditor","reviewed_worker_ids":workers}),
        );
    }

    let uncapped = f.snapshot(Projection::Workbench, None);
    assert_eq!(array(&uncapped["nodes"]).len(), 66);
    assert_eq!(array(&uncapped["waves"]).len(), 70);
    assert_eq!(array(&uncapped["reviews"]).len(), 126);
    assert_eq!(uncapped["coverage"]["truncated"], false);

    let capped = f.snapshot(Projection::Workbench, Some(64));
    assert_eq!(array(&capped["nodes"]).len(), 64);
    assert_eq!(array(&capped["waves"]).len(), 64);
    for (revision, wave) in array(&capped["waves"]).iter().enumerate() {
        assert_eq!(wave["revision"], revision);
    }
    let retained: BTreeSet<_> = array(&capped["nodes"])
        .iter()
        .map(|node| node["id"].as_str().unwrap())
        .collect();
    let reviews = array(&capped["reviews"]);
    assert_eq!(reviews.len(), 64);
    assert!(reviews.iter().all(|review| {
        ["reviewer_node_id", "subject_node_id"]
            .iter()
            .all(|key| retained.contains(review[key].as_str().unwrap()))
    }));
    assert_eq!(capped["coverage"]["omitted_nodes"], 2);
    assert_eq!(capped["coverage"]["omitted_waves"], 6);
    assert_eq!(capped["coverage"]["omitted_reviews"], 62);
    assert_eq!(capped["coverage"]["truncated"], true);
}

#[test]
fn bounded_projections_limit_wave_details_after_filtering_edges() {
    let f = Fixture::new();
    let ids: Vec<_> = (0..20).map(|i| format!("worker-{i:02}")).collect();
    let proposals: Vec<_> = (0..130).map(|i| format!("proposal-{i:03}")).collect();
    let mut edges = vec![json!({"from":"missing","to":ids[0]})];
    for from in &ids {
        for to in ids.iter().filter(|to| *to != from) {
            edges.push(json!({"from":from,"to":to}));
        }
    }
    f.write(
        "assignments/plan-revision-1.json",
        &json!({"revision":1,"node_ids":ids,"trigger_proposal_ids":proposals,"dependency_edges":edges}),
    );
    let local = f.snapshot(Projection::Local, None);
    assert_eq!(array(&local["waves"][1]["trigger_proposal_ids"]).len(), 130);
    assert_eq!(array(&local["waves"][1]["dependency_edges"]).len(), 380);
    for (projection, cap) in [(Projection::Workbench, None), (Projection::Local, Some(64))] {
        let snapshot = f.snapshot(projection, cap);
        let wave = &snapshot["waves"][1];
        assert_eq!(wave["trigger_proposal_ids"], json!(proposals[..128]));
        let edges = array(&wave["dependency_edges"]);
        assert_eq!(edges.len(), 256);
        assert!(edges.iter().all(|edge| {
            ["from", "to"]
                .iter()
                .all(|key| ids.iter().any(|id| edge[key] == *id))
        }));
        assert_eq!(snapshot["coverage"]["omitted_waves"], 0);
        assert_eq!(snapshot["coverage"]["truncated"], true);
    }
}

#[test]
fn workbench_filters_invalid_selection_labels_and_format_characters_in_paths() {
    let f = Fixture::new();
    let paths = [
        "src/lib.rs",
        "src/日本.rs",
        "src/zero\u{200b}width.rs",
        "src/bidi\u{202e}.rs",
        "src/word\u{2060}joiner.rs",
        "src/bom\u{feff}.rs",
        "src/soft\u{00ad}hyphen.rs",
        "src/tag\u{e0020}.rs",
    ];
    f.write(
        "assignments/supervisor-plan.json",
        &json!({"assignments":[{"id":"worker","assigned_paths":paths}]}),
    );
    f.raw(
        "events/orchestration.jsonl",
        journal(&[event(
            "worker",
            Some("run-fixture"),
            "worker",
            "spawn",
            json!({"runtime":" codex","model":"provider//model","reasoning_effort":"high\n",
                "service_tier":"fast\u{200b}","account_id":"tenant/."}),
        )]),
    );

    let local = f.snapshot(Projection::Local, None);
    assert_eq!(
        node(&local, "worker")["selection"]["model"],
        "provider//model"
    );
    assert_eq!(
        array(&node(&local, "worker")["assigned_paths"]).len(),
        paths.len()
    );
    let workbench = f.snapshot(Projection::Workbench, None);
    let worker = node(&workbench, "worker");
    for key in [
        "runtime",
        "model",
        "reasoning_effort",
        "service_tier",
        "account_id",
    ] {
        assert!(worker["selection"][key].is_null(), "{key}");
    }
    assert_eq!(worker["selection"]["provenance"]["model"], "unknown");
    assert_eq!(
        worker["assigned_paths"],
        json!(["src/lib.rs", "src/日本.rs"])
    );
}

#[test]
fn retry_status_is_visible_before_the_next_spawn() {
    let f = Fixture::new();
    f.raw(
        "events/orchestration.jsonl",
        journal(&[
            event(
                "worker",
                Some("o2"),
                "worker",
                "spawn",
                json!({"attempt":1}),
            ),
            event(
                "worker",
                Some("o2"),
                "worker",
                "reject",
                json!({"attempt":1,"scope":"attempt"}),
            ),
            event(
                "worker",
                Some("o2"),
                "worker",
                "status",
                json!({"attempt":1,"status":"retrying"}),
            ),
        ]),
    );
    let snapshot = f.snapshot(Projection::Workbench, None);
    assert_eq!(node(&snapshot, "worker")["status"], "retrying");
    assert_eq!(node(&snapshot, "worker")["attempt"], 1);
}

#[test]
fn retries_stay_on_one_node_and_usage_is_deduplicated() {
    let f = Fixture::new();
    f.raw(
        "events/orchestration.jsonl",
        journal(&[
            event(
                "worker",
                Some("o2"),
                "worker",
                "spawn",
                json!({"attempt":1}),
            ),
            event(
                "worker",
                Some("o2"),
                "worker",
                "reject",
                json!({"attempt":1}),
            ),
            event(
                "worker",
                Some("o2"),
                "worker",
                "spawn",
                json!({"attempt":2}),
            ),
            event(
                "worker",
                Some("o2"),
                "worker",
                "accept",
                json!({"attempt":2}),
            ),
        ]),
    );
    let charges = json!([
        {"reservation_id":1,"tokens":13,"cost_usd":0.1,"usage_complete":true},
        {"reservation_id":2,"tokens":17,"cost_usd":0.3,"usage_complete":true}
    ]);
    for (reservation, attempt) in [(1, 1), (2, 2)] {
        let invocation = json!({"run_id":"run-fixture","assignment_id":"worker","attempt":attempt,"runtime":"codex"});
        for suffix in ["admitted", "settled"] {
            f.write(
                &format!("budget/dispatch-{reservation}.{suffix}.json"),
                &json!({
                    "binding":{"reservation_id":reservation,"invocation":invocation,"state":suffix},
                    "budget":{"charges":charges}
                }),
            );
        }
    }
    let first = json!({"invocation_id":"run-fixture:worker:1:worker","requested_model":"first",
        "input_tokens":8,"output_tokens":5,"api_cost_micros":100000});
    let retry = json!({"invocation_id":"run-fixture:worker:2:worker","requested_model":"retry",
        "requested_effort":"high","started_at":1798502400000_u64,"finished_at":1798502400123_u64,
        "input_tokens":10,"output_tokens":7,"cached_input_tokens":3,"api_cost_micros":300000});
    f.raw(
        "switch-cost/invocation-telemetry.jsonl",
        journal(&[retry.clone(), first.clone(), first, retry]),
    );
    let snapshot = f.snapshot(Projection::Local, None);
    let worker = node(&snapshot, "worker");
    assert_eq!(
        array(&snapshot["nodes"])
            .iter()
            .filter(|node| node["id"] == "worker")
            .count(),
        1
    );
    assert_eq!(worker["attempt"], 2);
    assert_eq!(worker["status"], "succeeded");
    assert_eq!(worker["selection"]["model"], "retry");
    assert_eq!(worker["selection"]["reasoning_effort"], "high");
    assert_eq!(worker["elapsed_ms"], 123);
    assert_eq!(
        worker["usage"],
        json!({"input_tokens":18,"output_tokens":12,"cached_input_tokens":3,
        "charged_tokens":30,"cost_usd":0.4,"completeness":"complete"})
    );
}

#[test]
fn wave_admission_and_pause_follow_the_current_revision() {
    let f = Fixture::new();
    f.write(
        "assignments/supervisor-plan.json",
        &json!({"assignments":[{"id":"lead","role":"o1"}]}),
    );
    f.write("assignments/plan-revision-1.json", &json!({
        "revision":{"revision":1,"added_o1_assignment_ids":["new"],"trigger_proposal_ids":["proposal"],
            "added_dependency_edges":[["new","lead"]],"rationale":"private rationale"},
        "admitted_assignments":[{"id":"new","role":"o1","worker_assignments":[{"id":"nested"}]}]
    }));
    f.write(
        "pause/awaiting-human-state-r0.json",
        &json!({"run_id":"run-fixture"}),
    );
    let paused = f.snapshot(Projection::Local, None);
    assert_eq!(paused["waves"][1]["status"], "provisional");
    assert_eq!(paused["lifecycle"], "awaiting_human");
    assert_eq!(
        paused["waves"][1]["dependency_edges"],
        json!([{"from":"lead","to":"new"}])
    );
    assert_eq!(node(&paused, "nested")["status"], "planned");

    let admitted = event(
        "supervisor",
        None,
        "supervisor",
        "status",
        json!({
            "status":"plan_revision_admitted","revision":1,"added_o1_assignment_ids":["new"]
        }),
    );
    let resume = event(
        "supervisor",
        None,
        "supervisor",
        "status",
        json!({
            "status":"awaiting_human_resumed","revision":1
        }),
    );
    f.raw(
        "events/orchestration.jsonl",
        journal(&[resume, admitted.clone()]),
    );
    let running = f.snapshot(Projection::Local, None);
    assert_eq!(running["lifecycle"], "running");
    assert_eq!(running["waves"][1]["status"], "admitted");
    assert_eq!(node(&running, "nested")["status"], "admitted");

    f.write(
        "pause/awaiting-human-state-r1.json",
        &json!({"run_id":"other-run","revision":1}),
    );
    assert_eq!(f.snapshot(Projection::Local, None)["lifecycle"], "running");
    f.write(
        "pause/awaiting-human-state-r1.json",
        &json!({"run_id":"run-fixture","revision":1}),
    );
    f.raw("events/orchestration.jsonl", journal(&[admitted]));
    assert_eq!(
        f.snapshot(Projection::Local, None)["lifecycle"],
        "awaiting_human"
    );
    f.write(
        "reports/supervisor-final.json",
        &json!({"run_id":"run-fixture","status":"succeeded"}),
    );
    let finalized = f.snapshot(Projection::Local, None);
    assert_eq!(finalized["lifecycle"], "succeeded");
    assert_eq!(finalized["waves"][1]["status"], "finalized");
}

#[test]
fn breaks_cycles_and_marks_unresolved_parents() {
    let f = Fixture::new();
    f.raw(
        "events/orchestration.jsonl",
        journal(&[
            event("a", Some("b"), "orchestrator", "spawn", json!({})),
            event("b", Some("a"), "orchestrator", "spawn", json!({})),
            event("c", Some("missing"), "worker", "spawn", json!({})),
        ]),
    );
    let snapshot = f.snapshot(Projection::Local, None);
    for id in ["a", "b", "c"] {
        assert!(node(&snapshot, id)["parent_id"].is_null());
        assert_eq!(node(&snapshot, id)["orphan"], true);
    }
}

#[cfg(unix)]
#[test]
fn refuses_symlinked_run_and_sidecar_paths() {
    use std::os::unix::fs::symlink;

    let f = Fixture::new();
    let outside = TempDir::new().unwrap();
    fs::write(
        outside.path().join("supervisor-plan.json"),
        r#"{"task":"outside","assignments":[{"id":"foreign"}]}"#,
    )
    .unwrap();
    symlink(outside.path(), f.run.join("assignments")).unwrap();
    let snapshot = f.snapshot(Projection::Local, None);
    assert_eq!(array(&snapshot["nodes"]).len(), 1);
    assert!(array(&snapshot["coverage"]["unavailable_sources"]).contains(&json!("supervisor_plan")));
    assert!(snapshot["root_task_summary"].is_null());
    symlink(outside.path(), f.run.with_file_name("link")).unwrap();
    assert!(topology(&f.repo, None, "link", Projection::Local, None)
        .unwrap()
        .is_none());
    assert!(topology(&f.repo, None, "../outside", Projection::Local, None).is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn registry_binds_exact_coordinates_and_process_incarnation() {
    let f = Fixture::new();
    let (pid, incarnation) = crate::run_ops::current_process_identity().unwrap();
    let registry = f.repo.path.join(".mars/agents/registry.json");
    fs::create_dir_all(registry.parent().unwrap()).unwrap();
    let launch_ms = millis(SystemTime::now());
    let record = |repo: &Path, run: &str, task: &str, role: &str, launch: u64| {
        json!({"repo":repo,"run_id":run,"task_id":task,"role":role,
            "pid":pid,"process_start_time":incarnation,"launch_timestamp_ms":launch})
    };
    fs::write(
        &registry,
        json!({"version":1,"processes":[
            record(&f.repo.path, "run-fixture", "supervise", "supervise", launch_ms),
            record(&f.repo.path.join("subdir"), "run-fixture", "wrong-repo", "worker", launch_ms+1),
            record(&f.repo.path, "other-run", "wrong-run", "worker", launch_ms+2),
        record(&f.repo.path, "run-fixture", "wrong-task", "worker", launch_ms+3)
        ]})
        .to_string(),
    )
    .unwrap();
    let snapshot = f.snapshot(Projection::Workbench, None);
    assert_eq!(snapshot["lifecycle"], "running");
    assert_eq!(node(&snapshot, "o2")["pid_alive"], true);
    assert_eq!(array(&snapshot["nodes"]).len(), 1);
}

// Finalization uses Linux-only safe-state temp scavenging.
#[cfg(target_os = "linux")]
#[test]
fn verifies_review_evidence_against_the_finalized_artifact_manifest() {
    use crate::artifacts::{ArtifactFileDisposition, ArtifactRunWriter, RunArtifactFamily};
    use crate::orchestrator::RunId;

    let temp = TempDir::new().unwrap();
    let root = fs::canonicalize(temp.path()).unwrap();
    git2::Repository::init(&root).unwrap();
    let repo = RepositoryTarget {
        id: "fixture".into(),
        path: root,
    };
    let run = RunId::new("authenticated-report").unwrap();
    let mut writer =
        ArtifactRunWriter::reserve(&repo.path, RunArtifactFamily::Supervise, run, "scope-test")
            .unwrap();
    let report_path = "reports/supervisor-final.json";
    writer.write_bytes(report_path, &serde_json::to_vec(&json!({
        "run_id":"authenticated-report","status":"succeeded","orchestrator_reports":[
            {"id":"lead","role":"child_orchestrator","worker_reports":[{"id":"worker","role":"worker","status":"succeeded"}],
             "audit_reports":[{"id":"auditor","role":"auditor","status":"succeeded","accepted":true,"reviewed_worker_ids":["worker"]}]}
        ]
    })).unwrap(), ArtifactFileDisposition::PrivateEvidence).unwrap();
    writer.finalize(report_path, false).unwrap();

    let run = |projection| {
        serde_json::to_value(
            topology(&repo, Some("o2"), "authenticated-report", projection, None)
                .unwrap()
                .unwrap(),
        )
        .unwrap()
    };
    assert_eq!(
        run(Projection::Workbench)["reviews"][0]["evidence"],
        "authenticated"
    );
}

#[test]
fn grant_changes_role_but_refusal_leaves_latest_role_intact() {
    let f = Fixture::new();
    f.raw("events/orchestration.jsonl", journal(&[
        event("research", Some("o2"), "worker", "spawn", json!({})),
        event("o2", None, "supervisor", "journal", json!({
            "role_transition":{"agent_id":"research","to_category":"read_only_researcher","decision":"granted"}
        })),
        event("o2", None, "supervisor", "journal", json!({
            "role_transition":{"agent_id":"research","to_category":"delegating_coordinator","decision":"refused"}
        })),
        event("research", None, "worker", "status", json!({"status":"running"})),
    ]));
    assert_eq!(
        node(&f.snapshot(Projection::Local, None), "research")["role"],
        "researcher"
    );
}
