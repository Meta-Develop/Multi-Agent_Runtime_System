"""Unit and saved-snapshot persistence tests for workbench-session telemetry projection."""
import contextlib
import json
import math
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from scripts.tests import test_workbench_session as sessions

S = sessions.SESSION


def sample_final_report(**overrides):
    report = {
        "run_id": "wb-" + "a" * 32,
        "runtime": "codex",
        "success": True,
        "total_cost_usd": 0.42,
        "total_usage": {
            "input_tokens": 1000,
            "output_tokens": 250,
            "total_tokens": 1250,
        },
        "usage_complete": True,
        "role_usage": {
            "supervisor": {
                "observation": "supervisor_aggregate",
                "models": ["gpt-6.3-astra", "gpt-5.4-mini"],
                "cost_usd": 0.42,
                "usage": {"input_tokens": 1000, "output_tokens": 250, "total_tokens": 1250},
            },
            "worker": {
                "observation": "process_observed",
                "models": ["gpt-6.3-astra", "gpt-5.4-mini"],
                "cost_usd": 0.30,
                "usage": {"input_tokens": 700, "output_tokens": 200, "total_tokens": 900},
            },
            "auditor": {
                "observation": "process_observed",
                "models": ["gpt-6.3-astra"],
                "cost_usd": 0.12,
                "usage": {"input_tokens": 300, "output_tokens": 50, "total_tokens": 350},
            },
            "gate_classifier": {
                "observation": "not_process_observable",
                "models": ["should-be-ignored"],
                "cost_usd": 0.99,
            },
            "child_orchestrator": {
                "observation": "synthetic_fake",
                "models": ["fake-model"],
                "cost_usd": 9.99,
            },
        },
    }
    report.update(overrides)
    return report


class TelemetryProjectionTests(unittest.TestCase):
    def test_projects_only_process_observed_roles_and_excludes_supervisor_aggregate(self):
        projected = S.run_telemetry(sample_final_report(), "codex")
        self.assertEqual(
            projected,
            {
                "models": ["gpt-5.4-mini", "gpt-6.3-astra"],
                "roles": {
                    "worker": {
                        "models": ["gpt-5.4-mini", "gpt-6.3-astra"],
                        "cost_usd": 0.30,
                        "total_tokens": 900,
                    },
                    "auditor": {
                        "models": ["gpt-6.3-astra"],
                        "cost_usd": 0.12,
                        "total_tokens": 350,
                    },
                },
                "total_cost_usd": 0.42,
                "total_tokens": 1250,
                "input_tokens": 1000,
                "output_tokens": 250,
                "usage_complete": True,
            },
        )
        # supervisor_aggregate, not_process_observable, and synthetic_fake must never enter roles
        self.assertNotIn("supervisor", projected["roles"])
        self.assertNotIn("gate_classifier", projected["roles"])
        self.assertNotIn("child_orchestrator", projected["roles"])

    def test_withheld_aggregate_cost_is_never_reconstructed_from_roles(self):
        report = sample_final_report(total_cost_usd=None, usage_complete=False)
        projected = S.run_telemetry(report, "codex")
        self.assertIsNone(projected["total_cost_usd"])
        self.assertIs(projected["usage_complete"], False)
        self.assertEqual(projected["total_tokens"], 1250)
        self.assertEqual(projected["roles"]["worker"]["cost_usd"], 0.30)

    def test_returns_none_for_fake_runtime_missing_runtime_or_empty_report(self):
        self.assertIsNone(S.run_telemetry(sample_final_report(), "fake"))
        self.assertIsNone(S.run_telemetry(sample_final_report(), None))
        self.assertIsNone(S.run_telemetry(None, "codex"))
        self.assertIsNone(S.run_telemetry({"run_id": "wb-" + "a" * 32, "runtime": "codex"}, "codex"))

    def test_rejects_malformed_costs_tokens_booleans_and_model_slugs(self):
        for bad_cost in (-0.01, math.nan, math.inf, True, "0.5", 10**309):
            with self.assertRaises(S.Refusal):
                S.run_telemetry(sample_final_report(total_cost_usd=bad_cost), "codex")
        for bad_tokens in (-1, True, 1.5, "100", 2**64):
            with self.assertRaises(S.Refusal):
                S.run_telemetry(
                    sample_final_report(
                        total_usage={"input_tokens": 0, "output_tokens": 0, "total_tokens": bad_tokens}
                    ),
                    "codex",
                )
        max_u64 = (1 << 64) - 1
        projected_max = S.run_telemetry(
            sample_final_report(
                total_usage={"input_tokens": max_u64, "output_tokens": 0, "total_tokens": max_u64}
            ),
            "codex",
        )
        self.assertEqual(projected_max["total_tokens"], max_u64)
        with self.assertRaises(S.Refusal):
            S.run_telemetry(sample_final_report(usage_complete="yes"), "codex")
        bad_role = sample_final_report()
        bad_role["role_usage"]["worker"]["models"] = ["bad model\nwith newline"]
        with self.assertRaises(S.Refusal):
            S.run_telemetry(bad_role, "codex")
        slug_256 = "m" + "a" * 255
        ok_256 = sample_final_report()
        ok_256["role_usage"]["worker"]["models"] = [slug_256]
        self.assertIn(slug_256, S.run_telemetry(ok_256, "codex")["models"])
        over_257 = sample_final_report()
        over_257["role_usage"]["worker"]["models"] = ["m" + "a" * 256]
        with self.assertRaises(S.Refusal):
            S.run_telemetry(over_257, "codex")

    def test_mars_status_attaches_telemetry_and_persists_through_saved_snapshot_list(self):
        run_id = "wb-" + "b" * 32
        final = sample_final_report(run_id=run_id)
        native_payload = json.dumps({
            "run_id": run_id,
            "lifecycle": "finalized",
            "final_report_exists": True,
            "final_report": final,
        })

        service = object.__new__(S.Service)
        service.args = SimpleNamespace(mars="/usr/local/bin/mars", repo="/tmp/repo")
        service.mars_argv = lambda argv: list(argv)

        with patch.object(S, "invoke", return_value=(0, native_payload)):
            mars = service.mars_status(run_id)
        self.assertTrue(mars["available"])
        self.assertIn("telemetry", mars)
        self.assertEqual(mars["telemetry"]["models"], ["gpt-5.4-mini", "gpt-6.3-astra"])
        self.assertEqual(mars["telemetry"]["total_cost_usd"], 0.42)

        # Saved snapshot persisted by enrich() is returned verbatim by listing()
        snapshot = {
            "run_id": run_id,
            "kind": "task",
            "attempt": 1,
            "state": "exited",
            "terminal": True,
            "mars": mars,
        }
        service.store = SimpleNamespace(lock=lambda *args, **kwargs: contextlib.nullcontext())
        service.read_registry = lambda snapshots=False: {
            "runs": {run_id: {"run_id": run_id, "snapshot": snapshot}}
        }
        service.read_run = lambda row: (row, True)
        listed = service.listing({"limit": 50})
        self.assertEqual(len(listed["runs"]), 1)
        self.assertEqual(listed["runs"][0]["mars"]["telemetry"], mars["telemetry"])

    def test_invalid_or_oversized_telemetry_is_dropped_without_invalidating_finalized_status(self):
        run_id = "wb-" + "c" * 32
        service = object.__new__(S.Service)
        service.args = SimpleNamespace(mars="/usr/local/bin/mars", repo="/tmp/repo")
        service.mars_argv = lambda argv: list(argv)

        # 32 distinct models: accepted and projected
        ok_final = sample_final_report(run_id=run_id)
        ok_final["role_usage"]["worker"]["models"] = [f"model-{i}" for i in range(31)]
        ok_final["role_usage"]["auditor"]["models"] = ["model-31"]
        ok_payload = json.dumps({
            "run_id": run_id,
            "lifecycle": "finalized",
            "final_report_exists": True,
            "final_report": ok_final,
        })
        with patch.object(S, "invoke", return_value=(0, ok_payload)):
            ok_mars = service.mars_status(run_id)
        self.assertTrue(ok_mars["available"])
        self.assertEqual(ok_mars["lifecycle"], "finalized")
        self.assertEqual(len(ok_mars["telemetry"]["models"]), 32)

        # 33 distinct models: telemetry is rejected/omitted, but finalized status & success remain intact
        over_final = sample_final_report(run_id=run_id)
        over_final["role_usage"]["worker"]["models"] = [f"model-{i}" for i in range(32)]
        over_final["role_usage"]["auditor"]["models"] = ["model-32"]
        over_payload = json.dumps({
            "run_id": run_id,
            "lifecycle": "finalized",
            "final_report_exists": True,
            "final_report": over_final,
        })
        with patch.object(S, "invoke", return_value=(0, over_payload)):
            over_mars = service.mars_status(run_id)
        self.assertTrue(over_mars["available"])
        self.assertEqual(over_mars["lifecycle"], "finalized")
        self.assertIs(over_mars["source_report_success"], True)
        self.assertEqual(over_mars["runtime"], "codex")
        self.assertNotIn("telemetry", over_mars)

        # Oversized token count (> u64::MAX) and overflowing integer cost drop telemetry
        # without invalidating finalized status.
        for label, bad_final in (
            (
                "u64_overflow",
                sample_final_report(
                    run_id=run_id,
                    total_usage={"input_tokens": 0, "output_tokens": 0, "total_tokens": 2**64},
                ),
            ),
            (
                "float_overflow",
                sample_final_report(run_id=run_id, total_cost_usd=10**309),
            ),
        ):
            payload = json.dumps({
                "run_id": run_id,
                "lifecycle": "finalized",
                "final_report_exists": True,
                "final_report": bad_final,
            })
            with patch.object(S, "invoke", return_value=(0, payload)):
                mars = service.mars_status(run_id)
            self.assertTrue(mars["available"], label)
            self.assertEqual(mars["lifecycle"], "finalized", label)
            self.assertIs(mars["source_report_success"], True, label)
            self.assertEqual(mars["runtime"], "codex", label)
            self.assertNotIn("telemetry", mars, label)


if __name__ == "__main__":
    unittest.main()
