import assert from "node:assert/strict";
import { test } from "node:test";
import { fetchRunTopology, streamUrl } from "../src/api.mjs";
import { displayRole } from "../src/lifecycle.mjs";
import { admittedWaves, formatModelBadge, formatSelection, formatUsage, normalizeTopology, waveLabels } from "../src/topology.mjs";

const key = { repo: "my repo", family: "o2", run: "run / 1" };
const selection = {
  runtime: "codex", model: "gpt-6.2-sol", reasoning_effort: "medium", service_tier: null,
  provenance: { runtime: "selected", model: "observed", reasoning_effort: "launch_requested" },
};
const usage = { input_tokens: 0, output_tokens: null, cost_usd: 0.042, completeness: "partial" };
const node = (id, extra = {}) => ({
  id, parent_id: null, role: "worker", status: "planned", wave: 0, selection, usage, assigned_paths: [], ...extra,
});
function fixture(nodes, waves = [], reviews = []) {
  return { schema_version: 1, projection: "local", revision: "rev", key, nodes, waves, reviews, coverage: {} };
}

test("topology HTTP and SSE requests scope all three keys and retain legacy fallback", async () => {
  const calls = [];
  const response = await fetchRunTopology(key.repo, key.family, key.run, async (url, options) => {
    calls.push([url, options]);
    return { status: 404, ok: false };
  });
  assert.equal(response, null);
  assert.deepEqual(calls, [["/api/runs/my%20repo/o2/run%20%2F%201/topology", { cache: "no-store" }]]);
  assert.equal(streamUrl(key, "live"), "/api/stream?repo=my+repo&family=o2&run=run+%2F+1&topology=1");
  assert.equal(streamUrl(key, "archive"), "/api/stream?repo=my+repo&family=o2&run=run+%2F+1&since=0");
  assert.equal(streamUrl({ repo: key.repo, run: key.run }, "live"), "/api/stream?repo=my+repo&run=run+%2F+1");
});

test("indexes hierarchy, orphans, waves, and both directions of review coverage", () => {
  const task = '<img src="x" onerror="window.unexpected=true">';
  const nodes = [
    node("research", { parent_id: "o1", role: "researcher", task_summary: task, wave: 1 }),
    node("orphan", { parent_id: "missing", assigned_paths: null }),
    node("o1", { parent_id: "root", role: "o1" }),
    node("audit", { parent_id: "root", role: "auditor" }),
    node("root", { role: "root" }),
  ];
  const reviews = [{ reviewer_node_id: "audit", subject_node_id: "research", outcome: "approve", evidence: "observed" }];
  const waves = [{ revision: 1, status: "provisional", node_ids: ["research", "research"] }];
  const topology = normalizeTopology(fixture(nodes, waves, reviews), key);
  assert.equal(normalizeTopology(fixture(nodes), { ...key, run: "other" }), null);
  assert.deepEqual(topology.roots.map(({ id }) => id), ["root"]);
  assert.deepEqual(topology.children.get("root").map(({ id }) => id), ["audit", "o1"]);
  assert.equal(topology.byDepth.get("research"), 2);
  assert.equal(topology.byId.get("research").task_summary, task);
  assert.equal(topology.byId.get("research").role, "researcher");
  assert.equal(displayRole({ role: "researcher" }), "researcher");
  assert.equal(topology.orphans[0].assigned_paths, null);
  assert.deepEqual(topology.wavesByNode.get("research"), [1]);
  assert.deepEqual(waveLabels(topology, topology.byId.get("research")), ["Wave 1 · provisional"]);
  assert.deepEqual(topology.reviewsByNode.get("research")[0], { direction: "Reviewer", id: "audit", review: reviews[0] });
  assert.equal(topology.reviewsByNode.get("audit")[0].direction, "Subject");
  const admitted = normalizeTopology(fixture(nodes, [{ ...waves[0], status: "admitted" }]));
  const finalized = normalizeTopology(fixture(nodes, [{ ...waves[0], status: "finalized" }]));
  assert.deepEqual(admittedWaves(topology, admitted), [1]);
  assert.deepEqual(admittedWaves(admitted, finalized), []);
});

test("keeps cyclic records reachable in the orphan list", () => {
  const topology = normalizeTopology(fixture([
    node("a", { parent_id: "b" }), node("b", { parent_id: "a" }),
  ]));
  assert.deepEqual(topology.orphans.map(({ id }) => id), ["a"]);
  assert.equal(topology.byDepth.get("b"), 1);
  assert.equal(topology.parentById.has("a"), false);
});

test("indexes a 5,000-node parent chain without exhausting the call stack", () => {
  const nodes = Array.from({ length: 5000 }, (_, index) =>
    node(String(index), { parent_id: index === 0 ? null : String(index - 1) }));
  const topology = normalizeTopology(fixture(nodes), key);
  assert.equal(topology.byDepth.size, nodes.length);
  assert.equal(topology.byDepth.get("4999"), 4999);
  assert.equal(topology.parentById.get("4999"), "4998");
  assert.deepEqual(topology.orphans, []);
});

test("formats model selection, field provenance and measured zero distinct from missing usage", () => {
  assert.equal(formatModelBadge(selection), "codex · gpt-6.2-sol (medium)");
  assert.deepEqual(formatSelection(selection), [
    ["Runtime", "codex", "selected"], ["Model", "gpt-6.2-sol", "observed"],
    ["Reasoning effort", "medium", "launch_requested"], ["Service tier", "Unknown", "unknown"],
  ]);
  assert.deepEqual(formatUsage(usage), [
    ["Input tokens", "0"], ["Output tokens", "Unknown"], ["Cached input tokens", "Unknown"],
    ["Charged tokens", "Unknown"], ["Cost USD", "$0.042"], ["Usage completeness", "partial"],
  ]);
});
