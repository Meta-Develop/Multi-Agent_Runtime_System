import { useId, useMemo, useState } from 'react'
import {
  buildTopologyTree,
  formatElapsed,
  formatModelBadge,
  isActiveStatus,
  nodeElapsed,
  topologyLabel,
  type RunTopologySnapshot,
  type TopologyBranch,
  type TopologyRole,
} from '@/lib/topology'

const roleLabels: Record<TopologyRole, string> = {
  root: 'Root',
  o2: 'O2',
  o1: 'O1',
  worker: 'Worker',
  researcher: 'Researcher',
  auditor: 'Auditor',
  gate: 'Gate',
  unknown: 'Unknown',
}

const waveStatusLabels = {
  provisional: 'Provisional',
  admitted: 'Admitted',
  finalized: 'Finalized',
}

const roleColors: Record<TopologyRole, string> = {
  root: 'bg-ink/10 text-ink',
  o2: 'bg-accent/10 text-accent',
  o1: 'bg-provider-claude-code/10 text-provider-claude-code',
  worker: 'bg-ok/10 text-ok',
  researcher: 'bg-provider-cursor/10 text-provider-cursor',
  auditor: 'bg-provider-gemini-cli/10 text-provider-gemini-cli',
  gate: 'bg-warn/10 text-warn',
  unknown: 'bg-surface-sunken text-ink-muted',
}

export const topologyButton =
  'rounded-md border border-border-subtle px-2.5 py-1.5 text-xs font-medium hover:bg-surface-sunken disabled:opacity-50'

export function TopologyRoleBadge({ role }: { role: TopologyRole }) {
  return (
    <span
      className={`rounded-sm px-1.5 py-0.5 text-xs font-semibold ${roleColors[role]}`}
    >
      {roleLabels[role]}
    </span>
  )
}

const statusColors: Partial<Record<string, string>> = {
  running: 'text-accent',
  retrying: 'bg-accent/10 text-accent',
  awaiting_human: 'bg-warn/10 text-warn',
  succeeded: 'bg-ok/10 text-ok',
  failed: 'bg-danger/10 text-danger',
  rejected: 'border border-danger/35 text-danger',
  cancelled: 'text-danger',
  admitted: 'text-accent',
  planned: 'border border-border-subtle text-ink-muted',
  parked: 'text-warn',
  stale: 'text-warn',
}

export function TopologyStatusBadge({
  status,
  live,
}: {
  status: string
  live: boolean
}) {
  const active = isActiveStatus(status)
  const tone = statusColors[status] ?? 'text-ink-muted'
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-sm px-1.5 py-0.5 text-xs font-medium ${tone}`}
    >
      <span
        aria-hidden="true"
        className={`size-1.5 rounded-full bg-current ${active && live ? 'motion-safe:animate-pulse' : ''}`}
      />
      {topologyLabel(status)}
    </span>
  )
}

function filterBranches(
  branches: TopologyBranch[],
  members: Set<string>,
): TopologyBranch[] {
  return branches.flatMap((branch) => {
    const children = filterBranches(branch.children, members)
    return children.length || members.has(branch.node.id)
      ? [{ ...branch, children }]
      : []
  })
}

type Props = {
  snapshot: RunTopologySnapshot
  selectedId: string | null
  onSelect: (id: string) => void
  now: number | null
  reveal: { id: string; sequence: number } | null
}

export default function OrganizationTree({
  snapshot,
  selectedId,
  onSelect,
  now,
  reveal: jump,
}: Props) {
  const titleId = useId()
  const tree = useMemo(() => buildTopologyTree(snapshot), [snapshot])
  const [wave, setWave] = useState<number | null>(null)
  const [expansion, setExpansion] = useState({
    defaultOpen: true,
    overrides: new Map<string, boolean>(),
    revealSequence: jump?.sequence,
  })
  const waves = new Map(snapshot.waves.map((entry) => [entry.revision, entry]))
  const waveNumbers = [
    ...new Set([...waves.keys(), ...snapshot.nodes.map((node) => node.wave)]),
  ].sort((a, b) => a - b)
  const activeWave = wave !== null && waveNumbers.includes(wave) ? wave : null
  const reveal = expansion.revealSequence !== jump?.sequence
  const members = new Set(
    activeWave === null
      ? []
      : [
          ...(waves.get(activeWave)?.node_ids ?? []),
          ...snapshot.nodes
            .filter((node) => node.wave === activeWave)
            .map((node) => node.id),
        ],
  )
  const byId = new Map(snapshot.nodes.map((node) => [node.id, node]))
  const revealPath = new Set<string>()
  for (
    let id = jump?.id ?? null;
    reveal && id && !revealPath.has(id);
    id = byId.get(id)?.parent_id ?? null
  ) {
    revealPath.add(id)
  }
  const shownTree =
    activeWave === null || reveal
      ? tree
      : {
          roots: filterBranches(tree.roots, members),
          orphans: filterBranches(tree.orphans, members),
        }
  const models = new Map<string, number>()
  const reviews = new Map<string, number>()
  for (const node of snapshot.nodes) {
    const model = node.selection.model
    if (model) models.set(model, (models.get(model) ?? 0) + 1)
  }
  for (const review of snapshot.reviews) {
    for (const id of new Set([
      review.reviewer_node_id,
      review.subject_node_id,
    ])) {
      reviews.set(id, (reviews.get(id) ?? 0) + 1)
    }
  }
  const { coverage } = snapshot

  function renderBranches(branches: TopologyBranch[], nested = false) {
    return (
      <ul
        className={
          nested
            ? 'ml-3 space-y-2 border-l border-border-subtle pl-3 sm:ml-5'
            : 'space-y-2'
        }
      >
        {branches.map(({ node, children }) => {
          const isOpen =
            revealPath.has(node.id) ||
            (expansion.overrides.get(node.id) ?? expansion.defaultOpen)
          const count = reviews.get(node.id) ?? 0
          return (
            <li key={node.id} className="relative pt-1">
              {nested && (
                <span
                  aria-hidden="true"
                  className="absolute top-7 -left-3 w-3 border-t border-border-subtle"
                />
              )}
              <div
                className={`flex min-w-0 items-start gap-1 rounded-md border p-1 ${selectedId === node.id ? 'border-accent bg-accent/5' : 'border-border-subtle bg-surface-raised'}`}
              >
                {children.length > 0 && (
                  <button
                    type="button"
                    className={topologyButton}
                    aria-label={`${isOpen ? 'Collapse' : 'Expand'} ${node.id}`}
                    aria-expanded={isOpen}
                    onClick={() => {
                      const overrides = new Map([
                        ...expansion.overrides,
                        ...[...revealPath].map((id) => [id, true] as const),
                      ])
                      overrides.set(node.id, !isOpen)
                      if (reveal) setWave(null)
                      setExpansion({
                        ...expansion,
                        revealSequence: jump?.sequence,
                        overrides,
                      })
                    }}
                  >
                    {isOpen ? '−' : '+'}
                  </button>
                )}
                <button
                  type="button"
                  aria-pressed={selectedId === node.id}
                  onClick={() => onSelect(node.id)}
                  className="min-w-0 flex-1 rounded px-2 py-1 text-left hover:bg-ink/5"
                >
                  <span className="flex flex-wrap items-center gap-x-2 gap-y-1">
                    <TopologyRoleBadge role={node.role} />{' '}
                    <strong className="min-w-0 text-sm break-all">
                      {node.id}
                    </strong>{' '}
                    <TopologyStatusBadge
                      status={node.status}
                      live={now !== null}
                    />
                  </span>
                  <span
                    className="my-1.5 block truncate text-sm text-ink-muted"
                    title={node.task_summary ?? undefined}
                  >
                    {node.task_summary ??
                      (snapshot.projection === 'workbench'
                        ? 'Task summary withheld'
                        : 'Task summary unavailable')}
                  </span>
                  <span className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-ink-muted">
                    <span className="rounded bg-surface-sunken px-1.5 py-0.5 font-medium break-all">
                      {formatModelBadge(node.selection)}
                    </span>
                    <span className="rounded bg-surface-sunken px-1.5 py-0.5">
                      Wave {node.wave} · Attempt {node.attempt}
                    </span>
                    <span className="tabular-nums">
                      {formatElapsed(nodeElapsed(node, snapshot, now))}
                    </span>
                    {(count > 0 || node.review_verdict) && (
                      <span className="rounded bg-surface-sunken px-1.5 py-0.5">
                        {count > 0 &&
                          `${count} ${count === 1 ? 'review' : 'reviews'}`}
                        {count > 0 && node.review_verdict && ' · '}
                        {node.review_verdict &&
                          topologyLabel(node.review_verdict)}
                      </span>
                    )}
                  </span>
                </button>
              </div>
              {isOpen && children.length > 0 && renderBranches(children, true)}
            </li>
          )
        })}
      </ul>
    )
  }

  return (
    <section aria-labelledby={titleId} className="min-w-0 space-y-3">
      <h3 id={titleId} className="text-sm font-semibold">
        Organization structure
      </h3>
      <p className="flex flex-wrap gap-x-3 gap-y-1 rounded-md bg-surface-sunken px-3 py-2 text-xs text-ink-muted">
        <span>{snapshot.nodes.length} nodes</span>
        <span>
          {snapshot.nodes.filter((node) => isActiveStatus(node.status)).length}{' '}
          active
        </span>
        <span>Coordination depth {snapshot.observed_coordination_depth}</span>
        <span>{waveNumbers.length} waves</span>
        {[...models]
          .sort(([a], [b]) => a.localeCompare(b))
          .map(([model, count]) => (
            <span key={model}>
              {model} × {count}
            </span>
          ))}
      </p>
      {(coverage.truncated || coverage.unavailable_sources.length > 0) && (
        <p className="notice notice-warn text-xs">
          Partial topology coverage.
          {coverage.truncated &&
            ` Omitted ${coverage.omitted_nodes} nodes, ${coverage.omitted_waves} waves, and ${coverage.omitted_reviews} reviews.`}
          {coverage.unavailable_sources.length > 0 &&
            ` Unavailable sources: ${coverage.unavailable_sources.map(topologyLabel).join(', ')}.`}
        </p>
      )}
      <div className="flex flex-wrap gap-2">
        <button
          type="button"
          className={topologyButton}
          onClick={() =>
            setExpansion({
              defaultOpen: true,
              overrides: new Map(),
              revealSequence: jump?.sequence,
            })
          }
        >
          Expand all
        </button>
        <button
          type="button"
          className={topologyButton}
          onClick={() =>
            setExpansion({
              defaultOpen: false,
              overrides: new Map(),
              revealSequence: jump?.sequence,
            })
          }
        >
          Collapse all
        </button>
      </div>
      <div className="flex flex-wrap gap-2" role="group" aria-label="Waves">
        {[null, ...waveNumbers].map((revision) => {
          const status =
            revision === null ? undefined : waves.get(revision)?.status
          return (
            <button
              key={revision ?? 'all'}
              type="button"
              aria-pressed={(reveal ? null : activeWave) === revision}
              className={`${topologyButton} rounded-full aria-pressed:border-accent aria-pressed:bg-accent/10 aria-pressed:text-accent`}
              onClick={() => {
                setWave(revision)
                setExpansion({ ...expansion, revealSequence: jump?.sequence })
              }}
            >
              {revision === null
                ? 'All Waves'
                : `Wave ${revision}${status ? ` · ${waveStatusLabels[status]}` : ''}`}
            </button>
          )
        })}
      </div>
      {shownTree.roots.length === 0 && shownTree.orphans.length === 0 && (
        <p className="text-sm text-ink-muted">No nodes observed.</p>
      )}
      {renderBranches(shownTree.roots)}
      {shownTree.orphans.length > 0 && (
        <div className="space-y-1 rounded-md border border-dashed border-border-subtle p-2">
          <h4 className="text-xs font-semibold text-ink-muted">
            Orphaned nodes
          </h4>
          {renderBranches(shownTree.orphans)}
        </div>
      )}
    </section>
  )
}
