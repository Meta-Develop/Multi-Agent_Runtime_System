// Project the v1 wire snapshot into lookup tables for the live observer.
const roles = new Set(["root", "o2", "o1", "worker", "researcher", "auditor", "gate", "unknown"]);
const statuses = new Set([
  "unknown", "planned", "admitted", "running", "retrying", "parked", "awaiting_human",
  "succeeded", "failed", "rejected", "cancelled", "stale",
]);

export const selectionFields = {
  runtime: "Runtime",
  model: "Model",
  reasoning_effort: "Reasoning effort",
  service_tier: "Service tier",
};

export function normalizeTopology(snapshot, expectedKey) {
  if (!snapshot || snapshot.schema_version !== 1 || typeof snapshot.revision !== "string" ||
      !["local", "workbench"].includes(snapshot.projection) || !snapshot.key ||
      !["repo", "family", "run"].every((key) => typeof snapshot.key[key] === "string" &&
        (!expectedKey || snapshot.key[key] === expectedKey[key])) ||
      !Array.isArray(snapshot.nodes) || !Array.isArray(snapshot.waves) ||
      !Array.isArray(snapshot.reviews) || !snapshot.coverage) return null;

  const byId = new Map();
  for (const node of snapshot.nodes) {
    if (!node || typeof node.id !== "string" || !node.id || !node.selection || !node.usage) continue;
    byId.set(node.id, {
      ...node,
      role: roles.has(node.role) ? node.role : "unknown",
      status: statuses.has(node.status) ? node.status : "unknown",
      wave: Number.isSafeInteger(node.wave) && node.wave >= 0 ? node.wave : 0,
      assigned_paths: Array.isArray(node.assigned_paths)
        ? node.assigned_paths.filter((path) => typeof path === "string")
        : null,
      task_summary: typeof node.task_summary === "string" ? node.task_summary : null,
    });
  }

  const nodes = [...byId.values()].sort((a, b) => a.wave - b.wave || a.id.localeCompare(b.id));
  const roots = [];
  const orphans = [];
  const children = new Map();
  const parentById = new Map();
  for (const node of nodes) {
    if (node.orphan || (node.parent_id != null && !byId.has(node.parent_id))) {
      orphans.push(node);
    } else if (node.parent_id != null) {
      add(children, node.parent_id, node);
      parentById.set(node.id, node.parent_id);
    } else {
      roots.push(node);
    }
  }
  const byDepth = new Map();
  function visit(root) {
    const stack = [{ node: root, depth: 0 }];
    while (stack.length) {
      const { node, depth } = stack.pop();
      byDepth.set(node.id, depth);
      const descendants = (children.get(node.id) || []).filter((child) => {
        if (!byDepth.has(child.id)) return true;
        parentById.delete(child.id);
        return false;
      });
      children.set(node.id, descendants);
      for (let index = descendants.length - 1; index >= 0; index--) {
        stack.push({ node: descendants[index], depth: depth + 1 });
      }
    }
  }
  for (const node of [...roots, ...orphans]) visit(node);
  // Keep records from a malformed cyclic parent chain visible.
  for (const node of nodes) {
    if (byDepth.has(node.id)) continue;
    orphans.push(node);
    visit(node);
  }

  const waves = new Map();
  for (const wave of snapshot.waves) {
    if (wave && Number.isSafeInteger(wave.revision) && Array.isArray(wave.node_ids)) {
      waves.set(wave.revision, wave);
    }
  }
  const wavesByNode = new Map();
  for (const [revision, wave] of waves) {
    for (const id of new Set(wave.node_ids)) {
      if (byId.has(id)) add(wavesByNode, id, revision);
    }
  }
  const reviews = snapshot.reviews.filter((review) =>
    review && typeof review.reviewer_node_id === "string" && typeof review.subject_node_id === "string");
  const reviewsByNode = new Map();
  for (const review of reviews) {
    add(reviewsByNode, review.reviewer_node_id, { direction: "Subject", id: review.subject_node_id, review });
    if (review.subject_node_id !== review.reviewer_node_id) {
      add(reviewsByNode, review.subject_node_id, { direction: "Reviewer", id: review.reviewer_node_id, review });
    }
  }

  return { snapshot, nodes, byId, roots, orphans, children, parentById, byDepth, waves, wavesByNode, reviews, reviewsByNode };
}

function add(map, key, value) {
  if (!map.has(key)) map.set(key, []);
  map.get(key).push(value);
}

export function formatModelBadge(selection) {
  const model = [selection.runtime, selection.model ?? "Model unknown"].filter(Boolean).join(" · ");
  return model + (selection.reasoning_effort ? " (" + selection.reasoning_effort + ")" : "");
}

export function formatSelection(selection) {
  return Object.entries(selectionFields).map(([field, label]) =>
    [label, selection[field] ?? "Unknown", selection.provenance?.[field] ?? "unknown"]);
}

export function formatUsage(usage) {
  const count = (value) => Number.isFinite(value) ? value.toLocaleString() : "Unknown";
  return [
    ["Input tokens", count(usage.input_tokens)],
    ["Output tokens", count(usage.output_tokens)],
    ["Cached input tokens", count(usage.cached_input_tokens)],
    ["Charged tokens", count(usage.charged_tokens)],
    ["Cost USD", Number.isFinite(usage.cost_usd)
      ? "$" + usage.cost_usd.toLocaleString("en-US", { maximumSignificantDigits: 8 }) : "Unknown"],
    ["Usage completeness", usage.completeness ?? "unknown"],
  ];
}

export function waveLabels(topology, node) {
  const revisions = [...new Set([node.wave, ...(topology.wavesByNode.get(node.id) || [])])].sort((a, b) => a - b);
  return revisions.map((revision) => {
    const status = topology.waves.get(revision)?.status;
    return "Wave " + revision + (status ? " · " + status : "");
  });
}

export function admittedWaves(previous, next) {
  if (!previous) return [];
  return [...next.waves.values()]
    .filter((wave) => wave.revision > 0 && ["admitted", "finalized"].includes(wave.status) &&
      !["admitted", "finalized"].includes(previous.waves.get(wave.revision)?.status))
    .map((wave) => wave.revision)
    .sort((a, b) => a - b);
}
