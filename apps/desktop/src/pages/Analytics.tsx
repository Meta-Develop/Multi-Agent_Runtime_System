import { BarChart3, TriangleAlert } from 'lucide-react'
import { useContext, useEffect, useState } from 'react'
import { Link, useInRouterContext } from 'react-router-dom'
import { OverviewContext } from '@/App'
import PageHeader from '@/components/PageHeader'
import {
  Alert,
  AlertDescription,
  EmptyState,
  buttonVariants,
} from '@/components/ui'
import {
  computeCostAndTokenSummary,
  computeDonutSegments,
  computeModelSelectionShare,
  computeRunAndReviewOutcomes,
  computeRuntimeSelectionShare,
} from '@/lib/analytics'
import {
  discoverSessionRoutes,
  sessionRequest,
  type SessionRun,
} from '@/lib/sessions'

const DONUT_COLORS = [
  'text-accent',
  'text-ok',
  'text-warn',
  'text-ink-muted',
  'text-danger',
] as const

const BAR_COLORS = [
  'bg-accent',
  'bg-ok',
  'bg-warn',
  'bg-ink-muted',
  'bg-danger',
] as const

function formatUsd(value: number): string {
  if (!Number.isFinite(value)) return 'Overflow'
  if (value === 0) return '$0.00'
  if (value > 0 && value < 0.0001) return '<$0.0001'
  if (value < 0.01) return `$${value.toFixed(4)}`
  return `$${value.toFixed(2)}`
}

type RunSource =
  | { kind: 'session-list'; routeLabel: string; hasMore: boolean }
  | { kind: 'overview-single'; routeLabel: string }
  | { kind: 'unavailable'; reason: string }

export default function Analytics() {
  const { session: overviewSession } = useContext(OverviewContext)
  const inRouter = useInRouterContext()
  const [runs, setRuns] = useState<SessionRun[]>([])
  const [runSource, setRunSource] = useState<RunSource>({
    kind: 'unavailable',
    reason: 'Loading session observations…',
  })
  const [runsLoading, setRunsLoading] = useState(true)
  const [runsError, setRunsError] = useState<string | null>(null)

  useEffect(() => {
    let cancelled = false
    setRunsLoading(true)
    setRunsError(null)

    Promise.resolve()
      .then(discoverSessionRoutes)
      .then(async (discovery) => {
        if (cancelled) return
        const selected = discovery.selected
        if (selected) {
          const routeMeta = discovery.routes.find(
            (r) => r.route.handle === selected.handle,
          )
          const response = await sessionRequest(
            { command: 'list', limit: 50 },
            selected,
          )
          if (cancelled) return
          setRuns(response.runs)
          setRunSource({
            kind: 'session-list',
            routeLabel: routeMeta?.label ?? selected.handle,
            hasMore: Boolean(response.next_after),
          })
          return
        }
        if (overviewSession) {
          setRuns([overviewSession.run])
          setRunSource({
            kind: 'overview-single',
            routeLabel: overviewSession.route,
          })
          return
        }
        setRuns([])
        setRunSource({
          kind: 'unavailable',
          reason:
            'No active session route is selected. Open Sessions to connect a local or remote MARS route.',
        })
      })
      .catch((err: unknown) => {
        if (cancelled) return
        if (overviewSession) {
          setRuns([overviewSession.run])
          setRunSource({
            kind: 'overview-single',
            routeLabel: overviewSession.route,
          })
        } else {
          setRuns([])
          const detail =
            err instanceof Error && err.message
              ? err.message
              : 'Session route discovery is unavailable in this window.'
          setRunsError(detail)
          setRunSource({
            kind: 'unavailable',
            reason: 'Session route discovery is unavailable in this window.',
          })
        }
      })
      .finally(() => {
        if (!cancelled) setRunsLoading(false)
      })

    return () => {
      cancelled = true
    }
  }, [overviewSession])

  const runtimeShare = computeRuntimeSelectionShare(runs)
  const donutSegments = computeDonutSegments(runtimeShare.slices, 40)
  const modelShare = computeModelSelectionShare(runs)
  const modelDonutSegments = computeDonutSegments(modelShare.slices, 40)
  const costSummary = computeCostAndTokenSummary(runs)
  const { runs: runOutcomes, reviews: reviewOutcomes } =
    computeRunAndReviewOutcomes(runs)

  return (
    <div className="space-y-4">
      <PageHeader
        title="Analytics"
        description="Observed runtime and model selection share, run and independent-review outcomes, and API-equivalent cost and token usage."
      />

      {runsError && (
        <Alert variant="danger" role="alert">
          <TriangleAlert aria-hidden="true" />
          <AlertDescription>
            Failed to load session observations: {runsError}
          </AlertDescription>
        </Alert>
      )}

      {runsLoading ? (
        <section
          aria-label="Observation scope"
          className="panel px-3.5 py-2.5 text-xs text-ink-muted"
        >
          <span role="status">Loading session observations…</span>
        </section>
      ) : runSource.kind === 'unavailable' ? (
        <EmptyState
          icon={BarChart3}
          title="No observed session runs"
          description={runSource.reason}
          action={
            inRouter ? (
              <Link
                to="/sessions"
                className={buttonVariants({ variant: 'primary', size: 'sm' })}
              >
                Open Sessions
              </Link>
            ) : (
              <a
                href="#/sessions"
                className={buttonVariants({ variant: 'primary', size: 'sm' })}
              >
                Open Sessions
              </a>
            )
          }
        />
      ) : (
        <>
          {/* Observation source & sample-size disclosure */}
          <section
            aria-label="Observation scope"
            className="panel px-3.5 py-2.5 text-xs text-ink-muted"
          >
            {runSource.kind === 'session-list' ? (
              <span>
                Observed <strong className="text-ink">{runs.length}</strong>{' '}
                {runs.length === 1 ? 'run' : 'runs'} on the first page from{' '}
                <strong className="text-ink">{runSource.routeLabel}</strong>
                {runSource.hasMore
                  ? '; additional runs beyond this page are excluded.'
                  : '.'}
              </span>
            ) : (
              <span>
                Single in-window observation from{' '}
                <strong className="text-ink">{runSource.routeLabel}</strong>{' '}
                (not a full run history).
              </span>
            )}
          </section>

          <div className="grid gap-4 lg:grid-cols-2">
            {/* Runtime Selection Share Donut */}
            <section
              aria-labelledby="analytics-runtime-heading"
              className="panel p-4"
            >
              <div className="flex items-start justify-between gap-2 border-b border-border-subtle bg-surface-well px-4 py-3 -mx-4 -mt-4 mb-3 rounded-t-[12px]">
                <div>
                  <h2
                    id="analytics-runtime-heading"
                    className="text-[13px] font-semibold text-ink"
                  >
                    Runtime Selection Share
                  </h2>
                  <p className="mt-0.5 text-xs text-ink-muted">
                    Observed execution runtimes across the sampled runs.
                  </p>
                </div>
                <span className="rounded-full bg-ink/[0.06] px-2 py-px text-xs text-ink-muted tabular-nums">
                  {runtimeShare.totalRuns} runs
                </span>
              </div>

              {runtimeShare.totalRuns === 0 ? (
                <p className="mt-5 text-[13px] text-ink-muted">
                  No observed runs yet. Start a MARS run to populate runtime
                  selection share.
                </p>
              ) : (
                <div className="mt-5 flex flex-col items-center gap-6 sm:flex-row">
                  <svg
                    role="img"
                    aria-label="Runtime selection share donut chart"
                    viewBox="0 0 100 100"
                    className="h-36 w-36 shrink-0 -rotate-90"
                  >
                    <circle
                      cx="50"
                      cy="50"
                      r="40"
                      fill="none"
                      stroke="currentColor"
                      strokeWidth="14"
                      className="text-surface-sunken"
                    />
                    {donutSegments.map((seg, idx) => (
                      <circle
                        key={seg.id}
                        cx="50"
                        cy="50"
                        r="40"
                        fill="none"
                        stroke="currentColor"
                        strokeWidth="14"
                        strokeDasharray={seg.dashArray}
                        strokeDashoffset={seg.dashOffset}
                        className={DONUT_COLORS[idx % DONUT_COLORS.length]}
                      />
                    ))}
                  </svg>
                  <ul className="w-full space-y-1.5 text-[13px]">
                    {runtimeShare.slices.map((slice, idx) => (
                      <li
                        key={slice.id}
                        className="flex items-center justify-between gap-2"
                      >
                        <span className="flex items-center gap-2 text-ink">
                          <span
                            aria-hidden="true"
                            className={`inline-block h-2.5 w-2.5 rounded-full ${BAR_COLORS[idx % BAR_COLORS.length]}`}
                          />
                          {slice.label}
                        </span>
                        <span className="font-mono text-xs text-ink-muted">
                          {slice.count} ({slice.percent}%)
                        </span>
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </section>

            {/* Run & Independent Review Outcomes */}
            <section
              aria-labelledby="analytics-outcomes-heading"
              className="panel p-4"
            >
              <div className="border-b border-border-subtle bg-surface-well px-4 py-3 -mx-4 -mt-4 mb-3 rounded-t-[12px]">
                <h2
                  id="analytics-outcomes-heading"
                  className="text-[13px] font-semibold text-ink"
                >
                  Run &amp; Independent Review Outcomes
                </h2>
                <p className="mt-0.5 text-xs text-ink-muted">
                  Confirmed report success is separated from unconfirmed exits
                  and unqualified or procedural reviews.
                </p>
              </div>

              <div className="mt-4 space-y-4">
                <div>
                  <p className="mb-1.5 text-xs font-medium text-ink">
                    Runs ({runOutcomes.totalRuns})
                  </p>
                  <dl className="grid grid-cols-2 gap-2 text-xs sm:grid-cols-3">
                    <MetricTile
                      label="Confirmed succeeded"
                      value={runOutcomes.confirmedSucceeded}
                    />
                    <MetricTile label="Failed" value={runOutcomes.failed} />
                    <MetricTile
                      label="Exited (unconfirmed)"
                      value={runOutcomes.exitedUnconfirmed}
                    />
                    <MetricTile label="Running" value={runOutcomes.running} />
                    <MetricTile
                      label="Other (stopped/unknown)"
                      value={runOutcomes.other}
                    />
                  </dl>
                </div>

                <div className="border-t border-border-subtle pt-4">
                  {runOutcomes.totalRuns > 0 &&
                  reviewOutcomes.observedEvidenceRuns === 0 ? (
                    <p className="text-xs text-ink-muted">
                      Independent-review evidence is unavailable for all{' '}
                      {reviewOutcomes.unobservedEvidenceRuns} observed run(s).
                    </p>
                  ) : (
                    <>
                      <p className="mb-1.5 text-xs font-medium text-ink">
                        Independent Reviews ({reviewOutcomes.totalReviews})
                      </p>
                      <dl className="grid grid-cols-2 gap-2 text-xs sm:grid-cols-3">
                        <MetricTile
                          label="Qualified accept"
                          value={reviewOutcomes.qualifiedAccept}
                        />
                        <MetricTile
                          label="Qualified reject"
                          value={reviewOutcomes.qualifiedReject}
                        />
                        <MetricTile
                          label="Procedural / unqualified"
                          value={reviewOutcomes.proceduralOrUnqualified}
                        />
                      </dl>
                      {reviewOutcomes.unobservedEvidenceRuns > 0 && (
                        <p className="mt-2 text-xs text-ink-muted">
                          {reviewOutcomes.unobservedEvidenceRuns} of{' '}
                          {runOutcomes.totalRuns} run(s) had no observable
                          operator evidence; review totals reflect observed
                          evidence only.
                        </p>
                      )}
                      {reviewOutcomes.truncatedEvidenceRuns > 0 && (
                        <p className="mt-2 text-xs text-warn">
                          {reviewOutcomes.truncatedEvidenceRuns} run(s) had
                          truncated operator evidence; review totals may be
                          incomplete.
                        </p>
                      )}
                    </>
                  )}
                </div>
              </div>
            </section>
          </div>

          {/* Model Selection Share & API-Equivalent Cost/Token Usage */}
          <div className="grid gap-4 lg:grid-cols-2">
            <section
              aria-labelledby="analytics-model-heading"
              className="panel p-4"
            >
              <div className="flex items-start justify-between gap-2 border-b border-border-subtle bg-surface-well px-4 py-3 -mx-4 -mt-4 mb-3 rounded-t-[12px]">
                <div>
                  <h2
                    id="analytics-model-heading"
                    className="text-[13px] font-semibold text-ink"
                  >
                    Model Selection Share
                  </h2>
                  <p className="mt-0.5 text-xs text-ink-muted">
                    Distinct (run, role, model) occurrences across finalized
                    process-observed roles; per-call frequencies are
                    deduplicated by role.
                  </p>
                </div>
                {modelShare.observedRuns > 0 && (
                  <span className="rounded-full bg-ink/[0.06] px-2 py-px text-xs text-ink-muted tabular-nums">
                    {modelShare.totalOccurrences} role-model{' '}
                    {modelShare.totalOccurrences === 1
                      ? 'occurrence'
                      : 'occurrences'}
                  </span>
                )}
              </div>

              {modelShare.observedRuns === 0 ? (
                <p className="mt-5 text-[13px] text-ink-muted">
                  Model selection telemetry is unavailable for the observed
                  runs.
                </p>
              ) : (
                <div className="mt-5 space-y-3">
                  <div className="flex flex-col items-center gap-6 sm:flex-row">
                    <svg
                      role="img"
                      aria-label="Model selection share donut chart"
                      viewBox="0 0 100 100"
                      className="h-36 w-36 shrink-0 -rotate-90"
                    >
                      <circle
                        cx="50"
                        cy="50"
                        r="40"
                        fill="none"
                        stroke="currentColor"
                        strokeWidth="14"
                        className="text-surface-sunken"
                      />
                      {modelDonutSegments.map((seg, idx) => (
                        <circle
                          key={seg.id}
                          cx="50"
                          cy="50"
                          r="40"
                          fill="none"
                          stroke="currentColor"
                          strokeWidth="14"
                          strokeDasharray={seg.dashArray}
                          strokeDashoffset={seg.dashOffset}
                          className={DONUT_COLORS[idx % DONUT_COLORS.length]}
                        />
                      ))}
                    </svg>
                    <ul className="w-full min-w-0 space-y-2 text-sm">
                      {modelShare.slices.map((slice, idx) => (
                        <li
                          key={slice.id}
                          className="flex min-w-0 items-center justify-between gap-2"
                        >
                          <span className="flex min-w-0 items-center gap-2 font-mono text-xs text-ink">
                            <span
                              aria-hidden="true"
                              className={`inline-block h-2.5 w-2.5 shrink-0 rounded-full ${BAR_COLORS[idx % BAR_COLORS.length]}`}
                            />
                            <span className="truncate" title={slice.label}>
                              {slice.label}
                            </span>
                          </span>
                          <span className="shrink-0 font-mono text-xs text-ink-muted">
                            {slice.count} ({slice.percent}%)
                          </span>
                        </li>
                      ))}
                    </ul>
                  </div>
                  {modelShare.unobservedRuns > 0 && (
                    <p className="text-xs text-ink-muted">
                      {modelShare.unobservedRuns} of {modelShare.totalRuns}{' '}
                      run(s) had no observed model telemetry; chart reflects
                      observed finalized runs only.
                    </p>
                  )}
                </div>
              )}
            </section>

            <section
              aria-labelledby="analytics-cost-heading"
              className="panel p-4"
            >
              <div className="border-b border-border-subtle bg-surface-well px-4 py-3 -mx-4 -mt-4 mb-3 rounded-t-[12px]">
                <h2
                  id="analytics-cost-heading"
                  className="text-[13px] font-semibold text-ink"
                >
                  API-Equivalent Cost &amp; Token Usage
                </h2>
                <p className="mt-0.5 text-xs text-ink-muted">
                  Run-level totals reflect reported finalized figures only;
                  withheld aggregate costs are never reconstructed from role
                  rows.
                </p>
              </div>

              {costSummary.observedCostRuns === 0 &&
              costSummary.observedTokenRuns === 0 &&
              costSummary.roleBreakdown.length === 0 &&
              costSummary.completeUsageRuns === 0 &&
              costSummary.incompleteUsageRuns === 0 ? (
                <p className="mt-4 text-[13px] text-ink-muted">
                  Cost and token telemetry are unavailable for the observed
                  runs.
                </p>
              ) : (
                <div className="mt-4 space-y-4">
                  <dl className="grid gap-2 text-xs sm:grid-cols-2">
                    <div className="min-w-0 rounded-inner bg-surface-well px-3 py-2 ring-1 ring-border-subtle ring-inset">
                      <dt className="text-ink-muted">Observed Cost (USD)</dt>
                      <dd className="mt-0.5 break-all font-mono text-lg font-semibold tracking-[-0.02em] text-ink tabular-nums">
                        {costSummary.totalCostUsd !== null
                          ? formatUsd(costSummary.totalCostUsd)
                          : 'Unavailable'}
                      </dd>
                      <p className="mt-0.5 text-[11px] text-ink-muted">
                        {costSummary.observedCostRuns} of{' '}
                        {costSummary.totalRuns} run(s) observed
                      </p>
                    </div>
                    <div className="min-w-0 rounded-inner bg-surface-well px-3 py-2 ring-1 ring-border-subtle ring-inset">
                      <dt className="text-ink-muted">Observed Tokens</dt>
                      <dd className="mt-0.5 break-all font-mono text-lg font-semibold tracking-[-0.02em] text-ink tabular-nums">
                        {costSummary.totalTokens !== null
                          ? costSummary.totalTokens.toLocaleString('en-US')
                          : 'Unavailable'}
                      </dd>
                      <p className="mt-0.5 text-[11px] text-ink-muted">
                        {costSummary.observedTokenRuns} of{' '}
                        {costSummary.totalRuns} run(s) observed
                      </p>
                    </div>
                  </dl>

                  <p className="text-xs text-ink-muted">
                    Usage completeness: {costSummary.completeUsageRuns}{' '}
                    complete, {costSummary.incompleteUsageRuns} incomplete,{' '}
                    {costSummary.unknownCompletenessRuns} unknown.
                  </p>

                  {costSummary.roleBreakdown.length > 0 && (
                    <div className="border-t border-border-subtle pt-3">
                      <p className="mb-2 text-xs font-medium text-ink">
                        Process-Observed Role Breakdown
                      </p>
                      <ul className="space-y-2 text-xs">
                        {costSummary.roleBreakdown.map((role) => (
                          <li
                            key={role.role}
                            className="flex min-w-0 flex-wrap items-center justify-between gap-2 rounded-inner bg-surface-well px-2.5 py-1.5"
                          >
                            <span className="font-mono font-medium text-ink">
                              {role.role}
                            </span>
                            <span className="min-w-0 break-all font-mono text-ink-muted">
                              {role.totalCostUsd !== null
                                ? formatUsd(role.totalCostUsd)
                                : 'cost n/a'}{' '}
                              ·{' '}
                              {role.totalTokens !== null
                                ? `${role.totalTokens.toLocaleString('en-US')} tok`
                                : 'tokens n/a'}
                            </span>
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}
                </div>
              )}
            </section>
          </div>
        </>
      )}

      {/* Pointer to live provider quotas on Accounts -> Usage */}
      <section
        aria-label="Provider quotas"
        className="panel flex flex-wrap items-center justify-between gap-2 px-4 py-3 text-xs text-ink-muted"
      >
        <span>
          Live provider quotas &amp; auto-selection live on Accounts → Usage.
        </span>
        {inRouter ? (
          <Link
            to="/accounts?tab=usage"
            className="font-medium text-ink underline decoration-border-strong underline-offset-4 hover:decoration-ink"
          >
            Open Accounts → Usage
          </Link>
        ) : (
          <a
            href="#/accounts?tab=usage"
            className="font-medium text-ink underline decoration-border-strong underline-offset-4 hover:decoration-ink"
          >
            Open Accounts → Usage
          </a>
        )}
      </section>
    </div>
  )
}

function MetricTile({ label, value }: { label: string; value: number }) {
  return (
    <div className="rounded-inner bg-surface-well px-3 py-2 ring-1 ring-border-subtle ring-inset">
      <dt className="text-ink-muted">{label}</dt>
      <dd className="mt-0.5 font-mono text-lg font-semibold tracking-[-0.02em] text-ink tabular-nums">
        {value}
      </dd>
    </div>
  )
}
