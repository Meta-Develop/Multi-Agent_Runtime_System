import { useId, type ReactNode } from 'react'
import {
  formatElapsed,
  formatUsageSummary,
  nodeElapsed,
  topologyLabel,
  type RunTopologySnapshot,
  type SelectionField,
  type TopologyNode,
} from '@/lib/topology'
import { TopologyRoleBadge, TopologyStatusBadge } from './OrganizationTree'

const executionFields: Record<SelectionField, string> = {
  runtime: 'Runtime',
  model: 'Model',
  reasoning_effort: 'Reasoning effort',
  service_tier: 'Service tier',
}

function Facts({ rows }: { rows: Record<string, ReactNode> }) {
  return (
    <dl className="grid grid-cols-[minmax(0,1fr)_minmax(0,1.25fr)] gap-x-3 gap-y-1.5 text-xs">
      {Object.entries(rows).map(([label, value]) => (
        <div key={label} className="contents">
          <dt className="text-ink-muted">{label}</dt>
          <dd className="min-w-0 break-words">{value ?? 'Unknown'}</dd>
        </div>
      ))}
    </dl>
  )
}

function time(value: string | null) {
  return value ? <time dateTime={value}>{value}</time> : null
}

export default function TopologyInspector({
  node,
  snapshot,
  now,
  onSelect,
}: {
  node: TopologyNode | undefined
  snapshot: RunTopologySnapshot
  now: number | null
  onSelect: (id: string) => void
}) {
  const titleId = useId()
  const covered = node
    ? snapshot.reviews.flatMap((review) => {
        if (review.subject_node_id === node.id)
          return [
            { review, id: review.reviewer_node_id, direction: 'Reviewer' },
          ]
        if (review.reviewer_node_id === node.id)
          return [{ review, id: review.subject_node_id, direction: 'Subject' }]
        return []
      })
    : []
  return (
    <aside
      aria-labelledby={titleId}
      className="min-w-0 space-y-4 self-start rounded-md border border-border-subtle bg-surface-raised p-3"
    >
      <h3 id={titleId} className="text-sm font-semibold">
        Node inspector
      </h3>
      {!node ? (
        <p className="text-sm text-ink-muted">
          Select a node to inspect its details.
        </p>
      ) : (
        <>
          <Facts
            rows={{
              'Node ID': node.id,
              'Assignment ID': node.assignment_id,
              Role: <TopologyRoleBadge role={node.role} />,
              Status: (
                <TopologyStatusBadge status={node.status} live={now !== null} />
              ),
              Wave: node.wave,
              Attempt: node.attempt,
              'PID liveness':
                node.pid_alive === null
                  ? 'Unknown'
                  : node.pid_alive
                    ? 'Alive'
                    : 'Not alive',
            }}
          />
          <div className="space-y-1">
            <h4 className="text-xs font-semibold">Task summary</h4>
            <p className="text-sm break-words">
              {node.task_summary ?? 'Unavailable'}
            </p>
            {snapshot.projection === 'workbench' && (
              <p className="text-xs text-ink-muted">
                Task prose is redacted in the Workbench projection.
              </p>
            )}
          </div>
          <div className="space-y-1">
            <h4 className="text-xs font-semibold">Assigned paths</h4>
            {node.assigned_paths?.length ? (
              <ul className="space-y-1 text-xs">
                {node.assigned_paths.map((path) => (
                  <li key={path} className="fs-path">
                    {path}
                  </li>
                ))}
              </ul>
            ) : (
              <p className="text-xs text-ink-muted">
                {node.assigned_paths === null ? 'Unknown or withheld' : 'None'}
              </p>
            )}
          </div>
          <div className="space-y-2 border-t border-border-subtle pt-3">
            <h4 className="text-xs font-semibold">Model &amp; execution</h4>
            <Facts
              rows={{
                ...Object.fromEntries(
                  (Object.keys(executionFields) as SelectionField[]).map(
                    (key) => [
                      executionFields[key],
                      <>
                        {node.selection[key] ?? 'Unknown'}{' '}
                        <span className="rounded bg-surface-sunken px-1 py-0.5 text-ink-muted">
                          {topologyLabel(node.selection.provenance[key])}
                        </span>
                      </>,
                    ],
                  ),
                ),
                'Account ID': node.selection.account_id,
              }}
            />
          </div>
          <div className="space-y-2 border-t border-border-subtle pt-3">
            <h4 className="text-xs font-semibold">Timing &amp; economics</h4>
            <Facts
              rows={{
                Started: time(node.started_at),
                Finished: time(node.finished_at),
                'Last seen': time(node.last_seen_at),
                Elapsed: formatElapsed(nodeElapsed(node, snapshot, now)),
                ...formatUsageSummary(node.usage),
                'Usage completeness': (
                  <span className="rounded bg-surface-sunken px-1.5 py-0.5">
                    {node.usage.completeness}
                  </span>
                ),
              }}
            />
          </div>
          {(node.preclaim_disposition || node.error_summary) && (
            <Facts
              rows={{
                ...(node.preclaim_disposition
                  ? { Preclaim: node.preclaim_disposition }
                  : {}),
                ...(node.error_summary ? { Error: node.error_summary } : {}),
              }}
            />
          )}
          <div className="space-y-2 border-t border-border-subtle pt-3">
            <h4 className="text-xs font-semibold">Review coverage</h4>
            {node.review_verdict && (
              <p className="text-xs">
                Verdict · {topologyLabel(node.review_verdict)}
              </p>
            )}
            {covered.length ? (
              <ul className="space-y-2 text-xs">
                {covered.map(({ review, id, direction }, index) => (
                  <li
                    key={`${direction}-${id}-${index}`}
                    className="break-words"
                  >
                    {direction}{' '}
                    {snapshot.nodes.some((candidate) => candidate.id === id) ? (
                      <button
                        type="button"
                        onClick={() => onSelect(id)}
                        className="font-medium break-all text-accent underline"
                      >
                        {id}
                      </button>
                    ) : (
                      <span>{id} (unavailable)</span>
                    )}
                    {' · '}
                    {topologyLabel(review.execution_status)}
                    {' · '}
                    {review.outcome
                      ? topologyLabel(review.outcome)
                      : 'Outcome unknown'}
                    {' · '}
                    {review.evidence}
                  </li>
                ))}
              </ul>
            ) : (
              <p className="text-xs text-ink-muted">
                No review links observed.
              </p>
            )}
          </div>
        </>
      )}
    </aside>
  )
}
