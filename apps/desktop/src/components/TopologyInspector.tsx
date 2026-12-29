import { ScanSearch } from 'lucide-react'
import { useId, type ReactNode } from 'react'
import { Badge, Button, Card } from '@/components/ui'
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
    <aside aria-labelledby={titleId} className="min-w-0 self-start">
      <Card>
        <h3
          id={titleId}
          className="flex items-center gap-2 text-[13px] font-semibold"
        >
          <ScanSearch aria-hidden="true" className="size-4 text-ink-muted" />
          Node inspector
        </h3>
        {!node ? (
          <p className="text-[13px] text-ink-muted">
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
                  <TopologyStatusBadge
                    status={node.status}
                    live={now !== null}
                  />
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
              <p className="text-[13px] break-words">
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
                  {node.assigned_paths === null
                    ? 'Unknown or withheld'
                    : 'None'}
                </p>
              )}
            </div>
            <div className="surface-well space-y-2 p-3">
              <h4 className="text-xs font-semibold">Model &amp; execution</h4>
              <Facts
                rows={{
                  ...Object.fromEntries(
                    (Object.keys(executionFields) as SelectionField[]).map(
                      (key) => [
                        executionFields[key],
                        <>
                          {node.selection[key] ?? 'Unknown'}{' '}
                          <Badge>
                            {topologyLabel(node.selection.provenance[key])}
                          </Badge>
                        </>,
                      ],
                    ),
                  ),
                  'Account ID': node.selection.account_id,
                }}
              />
            </div>
            <div className="surface-well space-y-2 p-3">
              <h4 className="text-xs font-semibold">Timing &amp; economics</h4>
              <Facts
                rows={{
                  Started: time(node.started_at),
                  Finished: time(node.finished_at),
                  'Last seen': time(node.last_seen_at),
                  Elapsed: formatElapsed(nodeElapsed(node, snapshot, now)),
                  ...formatUsageSummary(node.usage),
                  'Usage completeness': (
                    <Badge>{node.usage.completeness}</Badge>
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
            <div className="surface-well space-y-2 p-3">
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
                      {snapshot.nodes.some(
                        (candidate) => candidate.id === id,
                      ) ? (
                        <Button
                          variant="ghost"
                          size="xs"
                          onClick={() => onSelect(id)}
                          className="h-auto p-0 break-all whitespace-normal underline underline-offset-2"
                        >
                          {id}
                        </Button>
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
      </Card>
    </aside>
  )
}
