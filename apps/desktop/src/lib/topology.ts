import { invoke } from '@tauri-apps/api/core'
import {
  sameSessionBinding,
  sessionRequest,
  type SessionBinding,
} from '@/lib/sessions'

export type TopologyRole =
  | 'root'
  | 'o2'
  | 'o1'
  | 'worker'
  | 'researcher'
  | 'auditor'
  | 'gate'
  | 'unknown'
export type TopologyStatus =
  | 'unknown'
  | 'planned'
  | 'admitted'
  | 'running'
  | 'retrying'
  | 'parked'
  | 'awaiting_human'
  | 'succeeded'
  | 'failed'
  | 'rejected'
  | 'cancelled'
  | 'stale'
export type TopologyProvenance =
  'configured' | 'selected' | 'launch_requested' | 'observed' | 'unknown'
export type SelectionField =
  'runtime' | 'model' | 'reasoning_effort' | 'service_tier'

export interface TopologySelection extends Record<
  SelectionField,
  string | null
> {
  account_id: string | null
  provenance: Record<SelectionField, TopologyProvenance>
}

export interface TopologyUsage {
  input_tokens: number | null
  output_tokens: number | null
  cached_input_tokens: number | null
  charged_tokens: number | null
  cost_usd: number | null
  completeness: 'unknown' | 'partial' | 'complete'
}

export interface TopologyNode {
  id: string
  assignment_id: string | null
  parent_id: string | null
  role: TopologyRole
  depth: number
  wave: number
  attempt: number
  status: TopologyStatus
  task_summary: string | null
  assigned_paths: string[] | null
  selection: TopologySelection
  started_at: string | null
  finished_at: string | null
  last_seen_at: string | null
  elapsed_ms: number | null
  pid_alive: boolean | null
  usage: TopologyUsage
  review_verdict: string | null
  preclaim_disposition: string | null
  error_summary: string | null
  orphan: boolean
}

export interface TopologyWave {
  revision: number
  status: 'provisional' | 'admitted' | 'finalized'
  node_ids: string[]
  trigger_proposal_ids: string[]
  dependency_edges: { from: string; to: string }[]
  rationale_summary: string | null
}

export interface TopologyReview {
  reviewer_node_id: string
  subject_node_id: string
  execution_status: TopologyStatus
  outcome:
    'approve' | 'request_changes' | 'reject' | 'inconclusive' | 'blocked' | null
  evidence: 'observed' | 'authenticated'
}

export type TopologySource =
  | 'orchestration_journal'
  | 'supervisor_plan'
  | 'plan_revisions'
  | 'selection_decisions'
  | 'preclaim_decisions'
  | 'budget_dispatches'
  | 'invocation_telemetry'
  | 'reports'
  | 'heartbeat'
  | 'pause_state'
  | 'agent_registry'

export interface RunTopologyKey {
  repo: string
  family: string
  run: string
}

export interface RunTopologySnapshot {
  schema_version: 1
  projection: 'local' | 'workbench'
  key: RunTopologyKey
  revision: string
  observed_at: string
  lifecycle: TopologyStatus
  observed_coordination_depth: number
  root_task_summary: string | null
  nodes: TopologyNode[]
  waves: TopologyWave[]
  reviews: TopologyReview[]
  coverage: {
    truncated: boolean
    omitted_nodes: number
    omitted_waves: number
    omitted_reviews: number
    unavailable_sources: TopologySource[]
  }
}

export type ScopeSourceInput =
  | { kind: 'local_repo'; repo_path: string; mars_bin?: string }
  | {
      kind: 'lima_guest'
      instance: string
      guest_repo_path: string
      guest_mars_bin?: string
    }
  | { kind: 'scope_http'; base_url: string }

export type ScopeSourceKind = ScopeSourceInput['kind']

export interface ScopeSourceHandle {
  source_id: string
  kind: ScopeSourceKind
  label: string
}

export interface ScopeRunSummary extends RunTopologyKey {
  lifecycle: string
  final_report_exists: boolean
  modified_unix_seconds: number
  event_count: number
  observed_coordination_depth: number
}

export interface ScopeRunsResponse {
  source_id: string
  runs: ScopeRunSummary[]
}

export interface WatchedProject {
  path: string
  name: string
}

export interface DiscoveredProject {
  project_id: string
  name: string
  location_label: string
  source_kind: ScopeSourceKind
  path: string
  watched: boolean
  run_count: number
  active_count: number
}

export interface DiscoveredRun extends ScopeRunSummary {
  source_id: string
  source_kind: ScopeSourceKind
  source_label: string
  project_id: string
  project_name: string
}

export interface DiscoveredRunsResponse {
  projects: DiscoveredProject[]
  runs: DiscoveredRun[]
  warnings: string[]
}

export interface WorkbenchTopologyResult {
  run_id: string
  native_run_id: string
  attempt: number
  topology: RunTopologySnapshot
}

export function discoverScopeRuns() {
  return invoke<DiscoveredRunsResponse>('scope_discover_runs')
}

export function listWatchedProjects() {
  return invoke<WatchedProject[]>('scope_list_projects')
}

export function addWatchedProject(repoPath: string) {
  return invoke<WatchedProject>('scope_add_project', { repoPath })
}

export function removeWatchedProject(repoPath: string) {
  return invoke<WatchedProject[]>('scope_remove_project', { repoPath })
}

export function openScopeSource(source: ScopeSourceInput) {
  return invoke<ScopeSourceHandle>('scope_open_source', { source })
}

export function listScopeRuns(sourceId: string) {
  return invoke<ScopeRunsResponse>('scope_list_runs', { sourceId })
}

function validateTopologySnapshot(
  snapshot: RunTopologySnapshot | null | undefined,
  source: 'Scope' | 'Workbench',
) {
  if (
    !snapshot ||
    !Array.isArray(snapshot.nodes) ||
    !Array.isArray(snapshot.waves) ||
    !Array.isArray(snapshot.reviews) ||
    !snapshot.coverage ||
    typeof snapshot.coverage !== 'object' ||
    Array.isArray(snapshot.coverage)
  ) {
    throw new Error(
      `${source} returned a malformed topology snapshot. Expected nodes, waves, and reviews arrays and a coverage object.`,
    )
  }
  return snapshot
}

export async function getScopeTopology(
  sourceId: string,
  { repo, family, run }: RunTopologyKey,
) {
  const snapshot = validateTopologySnapshot(
    await invoke<RunTopologySnapshot>('scope_get_topology', {
      sourceId,
      repo,
      family,
      run,
    }),
    'Scope',
  )
  if (
    snapshot.schema_version !== 1 ||
    snapshot.key?.repo !== repo ||
    snapshot.key.family !== family ||
    snapshot.key.run !== run
  ) {
    throw new Error('Scope returned an unexpected topology observation.')
  }
  return snapshot
}

export async function requestWorkbenchTopology(
  routeId: string,
  runId: string,
  attempt: number,
  binding?: SessionBinding | null,
  nativeRunId?: string | null,
) {
  const { topology: result, binding: observedBinding } = await sessionRequest(
    { command: 'topology', run_id: runId, attempt },
    { handle: routeId },
    binding,
  )
  if (
    (binding && !sameSessionBinding(binding, observedBinding ?? null)) ||
    !result ||
    result.run_id !== runId ||
    result.attempt !== attempt ||
    typeof result.native_run_id !== 'string' ||
    (nativeRunId && result.native_run_id !== nativeRunId)
  ) {
    throw new Error('Workbench returned an unexpected topology observation.')
  }
  const snapshot = validateTopologySnapshot(result.topology, 'Workbench')
  if (
    snapshot.key?.run !== result.native_run_id ||
    snapshot.schema_version !== 1 ||
    snapshot.projection !== 'workbench'
  ) {
    throw new Error('Workbench returned an unexpected topology observation.')
  }
  return result
}

export interface TopologyBranch {
  node: TopologyNode
  depth: number
  children: TopologyBranch[]
}

export function buildTopologyTree(snapshot: RunTopologySnapshot) {
  const order = [...snapshot.nodes].sort(
    (a, b) => a.wave - b.wave || a.id.localeCompare(b.id),
  )
  const branches = new Map(
    order.map((node) => [
      node.id,
      { node, depth: 0, children: [] } as TopologyBranch,
    ]),
  )
  const roots: TopologyBranch[] = []
  const orphans: TopologyBranch[] = []
  for (const branch of branches.values()) {
    const { node } = branch
    const parent =
      node.parent_id === null ? undefined : branches.get(node.parent_id)
    if (node.orphan || (node.parent_id !== null && !parent))
      orphans.push(branch)
    else if (parent) parent.children.push(branch)
    else roots.push(branch)
  }

  const visited = new Set<string>()
  function visit(root: TopologyBranch) {
    const stack = [root]
    while (stack.length) {
      const branch = stack.pop()!
      visited.add(branch.node.id)
      branch.children = branch.children.filter(
        (child) => !visited.has(child.node.id),
      )
      for (const child of branch.children) {
        child.depth = branch.depth + 1
        stack.push(child)
      }
    }
  }
  for (const root of [...roots, ...orphans]) visit(root)
  // Keep malformed cyclic records visible in the orphan group.
  for (const branch of branches.values()) {
    if (visited.has(branch.node.id)) continue
    orphans.push(branch)
    visit(branch)
  }
  return { roots, orphans }
}

export interface TopologyRow {
  node: TopologyNode
  depth: number
  hasChildren: boolean
  isExpanded: boolean
  isOrphan: boolean
}

export function flattenVisibleTopologyRows(
  tree: ReturnType<typeof buildTopologyTree>,
  members: ReadonlySet<string> | null,
  isExpanded: (id: string) => boolean,
): TopologyRow[] {
  const included = members === null ? null : new Set(members)
  if (included) {
    // Find matching nodes' ancestors in reverse order, before checking expansion.
    const branches = [...tree.roots, ...tree.orphans]
    for (const branch of branches) {
      for (const child of branch.children) branches.push(child)
    }
    for (const branch of branches.reverse()) {
      if (branch.children.some((child) => included.has(child.node.id)))
        included.add(branch.node.id)
    }
  }

  const rows: TopologyRow[] = []
  for (const [roots, isOrphan] of [
    [tree.roots, false],
    [tree.orphans, true],
  ] as const) {
    const stack = [...roots].reverse()
    while (stack.length) {
      const { node, depth, children } = stack.pop()!
      if (included && !included.has(node.id)) continue
      const hasChildren = included
        ? children.some((child) => included.has(child.node.id))
        : children.length > 0
      const open = hasChildren && isExpanded(node.id)
      rows.push({ node, depth, hasChildren, isExpanded: open, isOrphan })
      if (open) {
        for (let index = children.length - 1; index >= 0; index--)
          stack.push(children[index]!)
      }
    }
  }
  return rows
}

export function isTopologyTerminal(
  snapshot: Pick<RunTopologySnapshot, 'lifecycle'>,
) {
  return ['succeeded', 'failed', 'rejected', 'cancelled'].includes(
    snapshot.lifecycle,
  )
}

export function isActiveStatus(status: string) {
  return status === 'running' || status === 'retrying'
}

export function topologyLabel(value: string) {
  return value.replaceAll('_', ' ')
}

export function formatModelBadge(selection: TopologySelection) {
  const { runtime, model, reasoning_effort } = selection
  const label = [runtime, model ?? 'Model unknown'].filter(Boolean).join(' · ')
  return label + (reasoning_effort ? ` (${reasoning_effort})` : '')
}

export function formatElapsed(ms: number | null) {
  if (ms === null || !Number.isFinite(ms)) return 'Unknown'
  const seconds = Math.max(0, Math.floor(ms / 1000))
  const hours = Math.floor(seconds / 3600)
  const minutes = Math.floor(seconds / 60) % 60
  return [
    hours && `${hours}h`,
    (hours || minutes) && `${minutes}m`,
    `${seconds % 60}s`,
  ]
    .filter(Boolean)
    .join(' ')
}

export function nodeElapsed(
  node: TopologyNode,
  snapshot: RunTopologySnapshot,
  now: number | null,
) {
  const observed = Date.parse(snapshot.observed_at)
  const base = node.elapsed_ms
  if (
    base === null ||
    now === null ||
    !Number.isFinite(observed) ||
    !isActiveStatus(node.status) ||
    node.finished_at ||
    isTopologyTerminal(snapshot)
  )
    return base
  return base + Math.max(0, now - observed)
}

export function formatUsageSummary(usage: TopologyUsage) {
  const tokens = (value: number | null) => value?.toLocaleString() ?? 'Unknown'
  return {
    'Input tokens': tokens(usage.input_tokens),
    'Output tokens': tokens(usage.output_tokens),
    'Cached input tokens': tokens(usage.cached_input_tokens),
    'Charged tokens': tokens(usage.charged_tokens),
    'Cost USD':
      usage.cost_usd === null
        ? 'Unknown'
        : `$${usage.cost_usd.toLocaleString('en-US', { maximumSignificantDigits: 8 })}`,
  }
}
