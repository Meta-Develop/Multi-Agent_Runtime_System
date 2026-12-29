"""Exercise the Workbench v1 topology wire contract with private state and CLI stubs."""
import copy
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scripts.tests.test_workbench_session import Host, SESSION


def snapshot(native_id):
    stamp = "2026-12-29T00:00:00Z"
    node = {
        "id": "o2", "assignment_id": None, "parent_id": None, "role": "o2", "depth": 0,
        "wave": 0, "attempt": 1, "status": "running", "task_summary": None, "assigned_paths": [],
        "selection": {"runtime": "codex", "model": "provider/model", "reasoning_effort": "medium",
                      "service_tier": None, "account_id": None,
                      "provenance": {"runtime": "selected", "model": "selected",
                                     "reasoning_effort": "selected", "service_tier": "unknown"}},
        "started_at": stamp, "finished_at": None, "last_seen_at": stamp, "elapsed_ms": 12,
        "pid_alive": True, "review_verdict": None, "preclaim_disposition": None, "error_summary": None,
        "usage": {"input_tokens": 12, "output_tokens": None, "cached_input_tokens": None,
                  "charged_tokens": None, "cost_usd": 0.042, "completeness": "partial"},
        "orphan": False,
    }
    worker = dict(node, id="worker-1", role="worker", depth=1, assignment_id="scan", parent_id="o2",
                  task_summary="worker", assigned_paths=["src/lib.rs"], status="parked",
                  preclaim_disposition="parked", error_summary="preclaim_parked")
    reviewer = dict(node, id="auditor-1", role="auditor", depth=1, parent_id="o2",
                    status="succeeded", review_verdict="approve")
    return {
        "schema_version": 1, "projection": "workbench", "key": {"repo": "repo", "family": "o2", "run": native_id},
        "revision": "f" * 64, "observed_at": stamp, "lifecycle": "running",
        "observed_coordination_depth": 1, "root_task_summary": None, "nodes": [node, worker, reviewer],
        "waves": [{"revision": 0, "status": "admitted", "node_ids": ["o2", "worker-1", "auditor-1"],
                   "trigger_proposal_ids": [], "dependency_edges": [{"from": "worker-1", "to": "auditor-1"}],
                   "rationale_summary": None}],
        "reviews": [{"reviewer_node_id": "auditor-1", "subject_node_id": "worker-1",
                     "execution_status": "succeeded", "outcome": "approve", "evidence": "authenticated"}],
        "coverage": {"truncated": False, "omitted_nodes": 0, "omitted_waves": 0, "omitted_reviews": 0,
                     "unavailable_sources": ["heartbeat"]},
    }


@unittest.skipIf(os.getuid() == 0, "non-root operator fixture")
class TopologyTests(unittest.TestCase):
    def setUp(self):
        with_temp = tempfile.TemporaryDirectory()
        self.addCleanup(with_temp.cleanup)
        root = Path(with_temp.name).resolve()
        self.repo, self.mars, self.state = (root / name for name in ("repo", "mars", "state"))
        gitdir = self.repo / ".git"
        gitdir.mkdir(parents=True)
        self.mars.write_text("fixture never executed")
        self.mars.chmod(0o700)
        config = root / "config.json"
        config.write_text("{}")
        config.chmod(0o600)
        boot_id = root / "boot-id"
        boot_id.write_text("00000000-0000-0000-0000-000000000001\n")
        path_override = patch.object(SESSION, "Path", lambda value:
                                     boot_id if value == "/proc/sys/kernel/random/boot_id" else Path(value))
        path_override.start()
        self.addCleanup(path_override.stop)
        self.argv = ["--repo", str(self.repo), "--github-repo", "Example/Project", "--mars", str(self.mars),
                     "--state-dir", str(self.state), "--machine-global-config", str(config),
                     "--machine-global-runtime-root-id", "runtime"]
        self.host = Host(self.repo, gitdir, self.mars)
        self.top_help = "Commands:\n  supervise runs\n  scope Observe\n"
        self.scope_help = "Commands:\n  runs List runs\n  topology Show topology\n"
        self.native_calls = []
        self.output = None
        self.on_topology = lambda: None
        invoker = patch.object(SESSION, "invoke", self.invoke)
        invoker.start()
        self.addCleanup(invoker.stop)

    def invoke(self, argv, timeout=30):
        if argv[0] != str(self.mars):
            return self.host.invoke(argv, timeout=timeout)
        self.native_calls.append((argv[1:], timeout))
        if argv[1:] == ["--help"]:
            return 0, self.top_help
        if argv[1:] == ["scope", "--help"]:
            return 0, self.scope_help
        if argv[1:3] == ["scope", "topology"]:
            self.on_topology()
            return 0, self.output
        return self.host.invoke(argv, timeout=timeout)

    def request(self, command, **fields):
        output = io.StringIO()
        # All private-state reads, locks, and writes are real.
        with patch.object(SESSION.sys, "platform", "linux"):
            code = SESSION.main(self.argv, io.StringIO(json.dumps(
                dict(version=1, command=command, **fields))), output)
        wire = output.getvalue()
        self.assertNotIn("SECRET", wire)
        return code, json.loads(wire)

    def start(self):
        code, response = self.request("start", request_id="start-topology", task="Fix parser")
        self.assertEqual(code, 0, response)
        self.run_id = response["result"]["run_id"]
        self.service_id = response["service_id"]
        self.output = json.dumps(snapshot(self.run_id))
        self.native_calls.clear()

    def topology(self, **overrides):
        fields = {"run_id": self.run_id, "attempt": 1, "expected_service_id": self.service_id}
        return self.request("topology", **(fields | overrides))

    def assert_refusal(self, reply, error):
        code, body = reply
        self.assertEqual(code, 1, body)
        self.assertEqual(body["error"]["code"], error)

    def test_exact_owned_attempt_and_fresh_status_generation_are_preserved(self):
        self.start()
        code, status = self.request("status", run_id=self.run_id)
        self.assertEqual(code, 0, status)
        self.assertEqual(status["capabilities"]["topology"], "run_topology_v1_redacted")
        generation = status["result"]["correction_target"]["snapshot_generation"]
        before = {path.name: path.read_bytes() for path in self.state.iterdir()}
        self.native_calls.clear()
        code, response = self.topology()
        self.assertEqual(code, 0, response)
        self.assertEqual(response["result"], {
            "run_id": self.run_id, "native_run_id": self.run_id, "attempt": 1, "topology": snapshot(self.run_id)})
        self.assertEqual(response["service_id"], self.service_id)
        self.assertEqual(self.native_calls, [
            (["--help"], 2), (["scope", "--help"], 2),
            (["scope", "topology", "--repo", str(self.repo), "--family", "o2", f"--run={self.run_id}",
              "--projection", "workbench", "--max-nodes", "64", "--json"], 8)])
        self.assertEqual({path.name: path.read_bytes() for path in self.state.iterdir()}, before)
        code, listing = self.request("list")
        self.assertEqual(code, 0, listing)
        self.assertEqual(listing["capabilities"]["topology"], "run_topology_v1_redacted")
        self.assertEqual(listing["result"]["runs"][0]["correction_target"]["snapshot_generation"], generation)

    def test_missing_registry_and_service_identity_are_never_initialized(self):
        self.state.mkdir(mode=0o700)
        self.assert_refusal(self.request("topology", run_id="wb-" + "a" * 32, attempt=1), "unknown_run")
        self.assertEqual(list(self.state.iterdir()), [])
        code, listing = self.request("list")
        self.assertEqual(code, 0, listing)
        self.assertFalse((self.state / "registry.json").exists())
        self.assert_refusal(self.request("topology", run_id="wb-" + "a" * 32, attempt=1,
                                        expected_service_id=listing["service_id"]), "unknown_run")
        self.assertFalse((self.state / "registry.json").exists())
        self.assertEqual(self.native_calls, [])

    def test_unsupported_discovery_never_invokes_an_unknown_command(self):
        self.start()
        self.top_help = "Commands:\n  supervise Runs\n"
        self.assert_refusal(self.topology(), "unsupported_topology")
        self.assertEqual(self.native_calls, [(["--help"], 2)])
        self.native_calls.clear()
        self.top_help = "Commands:\n  scope Observe\n"
        self.scope_help = "Commands:\n  serve Dashboard\n"
        self.assert_refusal(self.topology(), "unsupported_topology")
        self.assertEqual(self.native_calls, [(["--help"], 2), (["scope", "--help"], 2)])

    def test_refuses_wrong_service_wrong_attempt_and_invalid_attempts_before_cli(self):
        self.start()
        self.assert_refusal(self.topology(expected_service_id="s-" + "0" * 64), "service_mismatch")
        self.assert_refusal(self.topology(attempt=2), "stale_attempt")
        self.assert_refusal(self.topology(run_id="wb-" + "0" * 32), "unknown_run")
        for attempt in (0, -1, True, 1.5, "1", None):
            with self.subTest(attempt=attempt):
                self.assert_refusal(self.topology(attempt=attempt), "invalid_request")
        self.assertEqual(self.native_calls, [])

    def test_rechecks_the_attempt_after_releasing_both_locks(self):
        self.start()
        native_id = "wb-" + "e" * 32

        def switch_attempt():
            store = SESSION.Store(str(self.state))
            try:
                with store.lock(self.run_id + ".lock"), store.lock():
                    current = store.read(self.run_id + ".attempt-1.json")
                    current["number"] = 2
                    current["attempt"]["native_run_id"] = native_id
                    store.write(self.run_id + ".attempt-2.json", current)
                    store.write(self.run_id + ".head.json", {"attempt": 2})
            finally:
                store.close()

        self.on_topology = switch_attempt
        self.output = "invalid native JSON from the superseded attempt"
        self.assert_refusal(self.topology(), "stale_attempt")
        self.on_topology = lambda: None
        self.output = json.dumps(snapshot(native_id))
        code, response = self.topology(attempt=2)
        self.assertEqual(code, 0, response)
        self.assertEqual(response["result"]["native_run_id"], native_id)

    def test_accepts_preclaim_rejected_node(self):
        self.start()
        data = snapshot(self.run_id)
        data["nodes"][1].update(status="rejected", preclaim_disposition="rejected",
                                error_summary="preclaim_rejected")
        self.output = json.dumps(data)
        code, response = self.topology()
        self.assertEqual(code, 0, response)
        self.assertEqual(response["result"]["topology"], data)

    def test_redaction_closed_shapes_and_row_bounds(self):
        self.start()
        good = snapshot(self.run_id)
        for name, location, field, bad in (
            ("local", [], "projection", "local"),
            ("other run", ["key"], "run", "wb-" + "0" * 32),
            ("root prose", [], "root_task_summary", "SECRET"),
            ("task prose", ["nodes", 0], "task_summary", "SECRET"),
            ("review prose", ["reviews", 0], "summary", "SECRET"),
            ("wave prose", ["waves", 0], "rationale_summary", "SECRET"),
            ("raw errors", ["nodes", 0], "error_summary", "SECRET"),
            ("absolute path", ["nodes", 0], "assigned_paths", ["/private/source"]),
            ("traversal path", ["nodes", 0], "assigned_paths", ["src/../private"]),
            ("foreign key", ["nodes", 0, "usage"], "unexpected", "SECRET"),
            ("boolean count", ["coverage"], "omitted_nodes", False),
            ("node count", [], "nodes", good["nodes"] * 22),
            ("wave count", [], "waves", good["waves"] * 65),
            ("review count", [], "reviews", good["reviews"] * 65),
        ):
            with self.subTest(name=name):
                unsafe = copy.deepcopy(good)
                cursor = unsafe
                for part in location:
                    cursor = cursor[part]
                cursor[field] = bad
                self.output = json.dumps(unsafe)
                self.assert_refusal(self.topology(), "invalid_topology")

        self.output = self.output.replace('{"schema_version": 1', '{"schema_version": 1, "schema_version": 1')
        self.assert_refusal(self.topology(), "invalid_topology")

    def test_envelope_cap_counts_ascii_escaping(self):
        self.start()
        data = snapshot(self.run_id)
        path = "src/" + "\U0001f680" * 900
        for node in data["nodes"]:
            node["assigned_paths"] = [path] * 28
        data["nodes"][0]["assigned_paths"].append(path)
        data["nodes"][1]["assigned_paths"].extend([path] * 14)
        self.output = json.dumps(data, ensure_ascii=False)
        self.assertLess(len(self.output.encode()), SESSION.MAX_BYTES)
        self.assert_refusal(self.topology(), "output_limit")


if __name__ == "__main__":
    unittest.main()
