import {
  ChevronDown,
  ChevronRight,
  TriangleAlert,
  Workflow,
} from 'lucide-react'
import { useId, useMemo, useState } from 'react'
import { Alert, AlertDescription, Badge, Button, Card } from '@/components/ui'
import {
  buildTopologyTree,
  flattenVisibleTopologyRows,
  formatElapsed,
  formatModelBadge,
  isActiveStatus,
  nodeElapsed,
  topologyLabel,
  type RunTopologySnapshot,
  type TopologyRow,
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

export function TopologyRoleBadge({ role }: { role: TopologyRole }) {
  return (
    <Badge variant={role === 'root' ? 'default' : 'secondary'}>
      {roleLabels[role]}
    </Badge>
  )
}

const statusVariants: Partial<
  Record<string, 'default' | 'ok' | 'warn' | 'danger'>
> = {
  running: 'default',
  retrying: 'default',
  awaiting_human: 'warn',
  succeeded: 'ok',
  failed: 'danger',
  rejected: 'danger',
  cancelled: 'danger',
  admitted: 'default',
  parked: 'warn',
  stale: 'warn',
}

export function TopologyStatusBadge({
  status,
  live,
}: {
  status: string
  live: boolean
}) {
  const active = isActiveStatus(status)
  return (
    <Badge variant={statusVariants[status] ?? 'secondary'}>
      <span
        aria-hidden="true"
        className={`size-1.5 rounded-full bg-current ${active && live ? 'motion-safe:animate-pulse' : ''}`}
      />
      {topologyLabel(status)}
    </Badge>
  )
}

const maxIndentDepth = 6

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
  const rows = flattenVisibleTopologyRows(
    tree,
    activeWave === null || reveal ? null : members,
    (id) =>
      revealPath.has(id) ||
      (expansion.overrides.get(id) ?? expansion.defaultOpen),
  )
  const rootRows = rows.filter((row) => !row.isOrphan)
  const orphanRows = rows.filter((row) => row.isOrphan)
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

  function renderRow({
    node,
    depth,
    hasChildren,
    isExpanded: isOpen,
  }: TopologyRow) {
    const count = reviews.get(node.id) ?? 0
    return (
      <li
        key={node.id}
        className="relative pt-1"
        style={{
          marginInlineStart: `${Math.min(depth, maxIndentDepth) * 0.75}rem`,
        }}
      >
        {depth > 0 && (
          <span
            aria-hidden="true"
            className="absolute top-7 -start-3 w-3 border-t border-border-subtle"
          />
        )}
        <div
          className={`surface-well-item flex min-w-0 items-start gap-1 p-1 ${selectedId === node.id ? 'ring-1 ring-ink-subtle ring-inset' : ''}`}
        >
          {hasChildren && (
            <Button
              variant="ghost"
              size="icon"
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
              {isOpen ? (
                <ChevronDown aria-hidden="true" />
              ) : (
                <ChevronRight aria-hidden="true" />
              )}
            </Button>
          )}
          <button
            type="button"
            aria-pressed={selectedId === node.id}
            onClick={() => onSelect(node.id)}
            className="min-w-0 flex-1 rounded-control px-2 py-1 text-left hover:bg-ink/5"
          >
            <span className="flex flex-wrap items-center gap-x-2 gap-y-1">
              <TopologyRoleBadge role={node.role} />{' '}
              <strong className="min-w-0 text-[13px] break-all">
                {node.id}
              </strong>{' '}
              {depth > maxIndentDepth && <Badge>Depth {depth}</Badge>}
              <TopologyStatusBadge status={node.status} live={now !== null} />
            </span>
            <span
              className="my-1.5 block truncate text-[13px] text-ink-muted"
              title={node.task_summary ?? undefined}
            >
              {node.task_summary ??
                (snapshot.projection === 'workbench'
                  ? 'Task summary withheld'
                  : 'Task summary unavailable')}
            </span>
            <span className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-ink-muted">
              <Badge className="max-w-full break-all whitespace-normal">
                {formatModelBadge(node.selection)}
              </Badge>
              <Badge>
                Wave {node.wave} · Attempt {node.attempt}
              </Badge>
              <span className="tabular-nums">
                {formatElapsed(nodeElapsed(node, snapshot, now))}
              </span>
              {(count > 0 || node.review_verdict) && (
                <Badge>
                  {count > 0 &&
                    `${count} ${count === 1 ? 'review' : 'reviews'}`}
                  {count > 0 && node.review_verdict && ' · '}
                  {node.review_verdict && topologyLabel(node.review_verdict)}
                </Badge>
              )}
            </span>
          </button>
        </div>
      </li>
    )
  }

  return (
    <Card role="region" aria-labelledby={titleId}>
      <h3
        id={titleId}
        className="flex items-center gap-2 text-[13px] font-semibold"
      >
        <Workflow aria-hidden="true" className="size-4 text-ink-muted" />
        Organization structure
      </h3>
      <p className="surface-well flex flex-wrap gap-x-3 gap-y-1 px-3 py-2 text-xs text-ink-muted tabular-nums">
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
        <Alert variant="warn">
          <TriangleAlert aria-hidden="true" />
          <AlertDescription>
            <p>
              Partial topology coverage.
              {coverage.truncated &&
                ` Omitted ${coverage.omitted_nodes} nodes, ${coverage.omitted_waves} waves, and ${coverage.omitted_reviews} reviews.`}
              {coverage.unavailable_sources.length > 0 &&
                ` Unavailable sources: ${coverage.unavailable_sources.map(topologyLabel).join(', ')}.`}
            </p>
          </AlertDescription>
        </Alert>
      )}
      <div className="flex flex-wrap gap-2">
        <Button
          variant="secondary"
          size="xs"
          onClick={() =>
            setExpansion({
              defaultOpen: true,
              overrides: new Map(),
              revealSequence: jump?.sequence,
            })
          }
        >
          Expand all
        </Button>
        <Button
          variant="secondary"
          size="xs"
          onClick={() =>
            setExpansion({
              defaultOpen: false,
              overrides: new Map(),
              revealSequence: jump?.sequence,
            })
          }
        >
          Collapse all
        </Button>
      </div>
      <div className="flex flex-wrap gap-2" role="group" aria-label="Waves">
        {[null, ...waveNumbers].map((revision) => {
          const status =
            revision === null ? undefined : waves.get(revision)?.status
          return (
            <Button
              key={revision ?? 'all'}
              variant="ghost"
              size="xs"
              aria-pressed={(reveal ? null : activeWave) === revision}
              className="rounded-full aria-pressed:bg-ink/10 aria-pressed:text-ink"
              onClick={() => {
                setWave(revision)
                setExpansion({ ...expansion, revealSequence: jump?.sequence })
              }}
            >
              {revision === null
                ? 'All Waves'
                : `Wave ${revision}${status ? ` · ${waveStatusLabels[status]}` : ''}`}
            </Button>
          )
        })}
      </div>
      {rows.length === 0 && (
        <p className="text-[13px] text-ink-muted">No nodes observed.</p>
      )}
      {rootRows.length > 0 && (
        <ul className="surface-well space-y-1 p-2">
          {rootRows.map(renderRow)}
        </ul>
      )}
      {orphanRows.length > 0 && (
        <div className="surface-well space-y-1 p-2">
          <h4 className="text-xs font-semibold text-ink-muted">
            Orphaned nodes
          </h4>
          <ul className="space-y-1">{orphanRows.map(renderRow)}</ul>
        </div>
      )}
    </Card>
  )
}
