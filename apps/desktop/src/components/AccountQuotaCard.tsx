import {
  AlertTriangle,
  CheckCircle2,
  CircleDashed,
  Loader2,
  ShieldAlert,
  type LucideIcon,
} from 'lucide-react'
import { Link } from 'react-router-dom'
import InitialMark from '@/components/InitialMark'
import { usageBadge } from '@/components/ProviderUsagePanel'
import { Badge } from '@/components/ui'
import { useFreshSnapshots } from '@/lib/quotaExpiry'
import { groupQuotaSnapshots } from '@/lib/quotaGrouping'
import { cn } from '@/lib/utils'
import type {
  ProviderDescriptor,
  ProviderQuotaList,
  QuotaSnapshot,
  RankedAccountUsage,
} from '@/types'

export type QuotaView = 'list' | 'grid'

/**
 * One account's identity, sourced remaining quota, and reset time on a
 * single surface. A percentage and bar appear only from a finite 0..1
 * utilization (`FR-5`, `NFR-8`).
 */
export default function AccountQuotaCard({
  provider,
  accountId,
  displayName,
  isSelectedForLaunch,
  isActive = false,
  planLabel,
  snapshots,
  result,
  requestError,
  authorityFailureGrouped = false,
  loading,
  view,
  usage,
}: {
  provider: ProviderDescriptor
  accountId: string
  displayName: string
  isSelectedForLaunch: boolean
  isActive?: boolean
  planLabel: string | null
  snapshots: QuotaSnapshot[]
  result: ProviderQuotaList | undefined
  requestError: string | null
  authorityFailureGrouped?: boolean
  loading: boolean
  view: QuotaView
  /** Multi-account rank and eligibility for this account, when known. */
  usage?: RankedAccountUsage | undefined
}) {
  const plan = planLabel?.trim() ?? ''
  const freshSnapshots = useFreshSnapshots(snapshots)
  const nextReset = earliestFutureResetTimestamp(freshSnapshots)
  const status = cardStatus({
    snapshots: freshSnapshots,
    result,
    requestError,
    authorityFailureGrouped,
    loading,
  })

  return (
    <article
      data-provider={provider.id}
      data-account={accountId}
      className={cn(
        'panel provider-block h-full p-4',
        view === 'list' &&
          'lg:grid lg:grid-cols-[minmax(12rem,1.1fr)_minmax(12rem,1.4fr)_minmax(8rem,0.9fr)] lg:items-start lg:gap-6',
      )}
      aria-label={`${displayName} quota`}
    >
      <header className="flex items-start gap-3">
        <InitialMark name={displayName} />
        <div className="min-w-0 break-words">
          <div className="flex flex-wrap items-center gap-2">
            <h3 className="text-[13px] font-semibold break-all">
              {displayName}
            </h3>
            <span className="provider-chip">{provider.displayName}</span>
            {plan !== '' && <span className="chip chip-muted">{plan}</span>}
            {usage !== undefined && (
              <>
                <span className="chip chip-muted">Rank #{usage.rank}</span>
                <span className="chip">
                  {usageBadge(usage, freshSnapshots.length > 0)}
                </span>
                {usage.isAutoSelected && (
                  <span className="chip chip-accent">Auto-selected</span>
                )}
                {usage.isPinned && (
                  <span className="chip chip-accent">Pinned</span>
                )}
              </>
            )}
            {isSelectedForLaunch && (
              <span className="chip chip-accent">Selected for app launch</span>
            )}
            {isActive && <span className="chip">Tool reports active</span>}
          </div>
          <Link
            className="mt-0.5 inline-block rounded-sm text-xs text-ink-muted underline decoration-border-strong underline-offset-4 hover:text-ink hover:decoration-ink"
            to={`/accounts?provider=${encodeURIComponent(provider.id)}`}
          >
            Manage {provider.displayName} accounts
          </Link>
        </div>
        <status.Icon
          aria-hidden="true"
          className={cn(
            'ml-auto size-4 shrink-0',
            status.tone,
            status.spin && 'animate-spin',
          )}
        />
      </header>
      <div className={view === 'list' ? 'mt-3 lg:mt-0' : 'mt-3'}>
        <QuotaUsage
          snapshots={freshSnapshots}
          result={result}
          requestError={requestError}
          authorityFailureGrouped={authorityFailureGrouped}
          loading={loading}
        />
      </div>
      <p
        className={cn(
          'text-[13px] tabular-nums',
          view === 'list' ? 'mt-3 lg:mt-0' : 'mt-3',
        )}
      >
        <span className="text-ink-muted">Next reset </span>
        {loading ? (
          <span className="text-ink-muted">…</span>
        ) : nextReset === null ? (
          <>—</>
        ) : (
          <Badge variant="secondary" className="max-w-full whitespace-normal">
            <Timestamp value={nextReset} />
          </Badge>
        )}
      </p>
    </article>
  )
}

type CardStatus = { Icon: LucideIcon; tone: string; spin?: boolean }

/** Decorative status glyph; never replaces the textual state below. */
function cardStatus({
  snapshots,
  result,
  requestError,
  authorityFailureGrouped,
  loading,
}: {
  snapshots: QuotaSnapshot[]
  result: ProviderQuotaList | undefined
  requestError: string | null
  authorityFailureGrouped: boolean
  loading: boolean
}): CardStatus {
  if (loading) return { Icon: Loader2, tone: 'text-ink-subtle', spin: true }
  if (authorityFailureGrouped) return { Icon: ShieldAlert, tone: 'text-warn' }
  if (
    requestError !== null ||
    result === undefined ||
    result.outcome.kind === 'failed'
  ) {
    return { Icon: AlertTriangle, tone: 'text-danger' }
  }
  if (result.outcome.kind === 'no-signal' || snapshots.length === 0) {
    return { Icon: CircleDashed, tone: 'text-ink-subtle' }
  }
  const lowest = snapshots
    .map((snapshot) => remainingPercent(snapshot.utilization))
    .filter((value): value is number => value !== null)
    .reduce<number>((min, value) => Math.min(min, value), 100)
  if (lowest < 20) return { Icon: AlertTriangle, tone: 'text-danger' }
  if (lowest < 50) return { Icon: AlertTriangle, tone: 'text-warn' }
  return { Icon: CheckCircle2, tone: 'text-ok' }
}

function QuotaUsage({
  snapshots,
  result,
  requestError,
  authorityFailureGrouped,
  loading,
}: {
  snapshots: QuotaSnapshot[]
  result: ProviderQuotaList | undefined
  requestError: string | null
  authorityFailureGrouped: boolean
  loading: boolean
}) {
  if (loading) {
    return <p className="text-[13px] text-ink-muted">Checking quota signal…</p>
  }
  if (authorityFailureGrouped) {
    return (
      <p className="text-[13px] text-ink-muted">
        Quota unverified.{' '}
        <a
          className="rounded-sm font-medium text-ink underline underline-offset-2"
          href="#account-authority-heading"
        >
          See account authority
        </a>
        .
      </p>
    )
  }
  if (requestError !== null) {
    return <QuotaFailure message={`Quota collection failed: ${requestError}`} />
  }
  if (result === undefined) {
    return <QuotaFailure message="Quota result missing for this provider." />
  }
  if (result.outcome.kind === 'failed') {
    return (
      <QuotaFailure
        message={`Quota collection failed: ${result.outcome.error.message}`}
      />
    )
  }
  if (result.outcome.kind === 'no-signal' || snapshots.length === 0) {
    return (
      <p className="text-[13px] text-ink-muted">No quota signal available</p>
    )
  }

  const distinctModels = new Set(
    snapshots
      .map((snapshot) => snapshot.model?.trim() ?? '')
      .filter((model) => model !== ''),
  )

  if (distinctModels.size >= 2) {
    const groups = groupQuotaSnapshots(snapshots)
    return (
      <div className="space-y-4" aria-label="Sourced quota snapshot groups">
        {groups.map((group) => (
          <section
            key={group.model || '__default'}
            aria-label={
              group.model !== '' ? `${group.model} quota` : 'General quota'
            }
            className="space-y-2.5 rounded-md border border-border-subtle p-3"
          >
            {group.model !== '' && (
              <h4 className="text-xs font-semibold tracking-tight text-ink">
                {group.model}
              </h4>
            )}
            <ul
              className="space-y-3"
              aria-label={
                group.model !== ''
                  ? `${group.model} quota snapshots`
                  : 'Sourced quota snapshots'
              }
            >
              {group.snapshots.map((snapshot, index) => (
                <li
                  key={`${snapshot.accountId}-${group.model || 'all'}-${snapshot.windowLabel ?? 'default'}-${snapshot.capturedAt}-${index}`}
                >
                  <SnapshotUsage
                    snapshot={snapshot}
                    hideModel={group.model !== ''}
                  />
                </li>
              ))}
            </ul>
          </section>
        ))}
      </div>
    )
  }

  return (
    <ul className="space-y-3" aria-label="Sourced quota snapshots">
      {snapshots.map((snapshot, index) => (
        <li
          key={`${snapshot.accountId}-${snapshot.model ?? 'all'}-${snapshot.capturedAt}-${index}`}
        >
          <SnapshotUsage snapshot={snapshot} />
        </li>
      ))}
    </ul>
  )
}

function SnapshotUsage({
  snapshot,
  hideModel = false,
}: {
  snapshot: QuotaSnapshot
  hideModel?: boolean
}) {
  const remaining = remainingPercent(snapshot.utilization)
  if (remaining === null) {
    return <QuotaFailure message="Invalid utilization in quota snapshot." />
  }

  const windowLabel = snapshot.windowLabel?.trim() ?? ''
  const barLabel = hideModel
    ? [snapshot.model?.trim(), windowLabel, 'remaining quota']
        .filter(Boolean)
        .join(' ')
    : 'Remaining quota'

  return (
    <div className="text-[13px] tabular-nums">
      <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1">
        <p className="text-2xl leading-8 font-semibold tracking-[-0.03em] tabular-nums">
          {formatPercentage(remaining)} remaining
        </p>
        <p className="rounded-full bg-ink/[0.06] px-2 py-0.5 text-xs text-ink-muted">
          {snapshot.resetsAt !== null && snapshot.resetsAt !== '' ? (
            <>
              Resets <Timestamp value={snapshot.resetsAt} />
            </>
          ) : (
            'Reset unknown'
          )}
        </p>
      </div>
      <RemainingBar remaining={remaining} label={barLabel} />
      {windowLabel !== '' && (
        <p className="mt-1.5 text-ink-muted">{windowLabel}</p>
      )}
      {!hideModel && snapshot.model && (
        <p className="mt-1 font-mono text-xs break-words text-ink-muted">
          Model: {snapshot.model}
        </p>
      )}
      <p className="mt-2 text-xs text-ink-muted">
        Observed <Timestamp value={snapshot.capturedAt} /> · Source:{' '}
        {snapshot.source}
      </p>
      <p className="mt-1 text-xs text-ink-muted">
        Snapshot only; current remaining quota is unverified.
      </p>
    </div>
  )
}

function RemainingBar({
  remaining,
  label = 'Remaining quota',
}: {
  remaining: number
  label?: string
}) {
  const width = Math.min(100, Math.max(0, remaining))
  return (
    <div
      className="mt-2 h-2 overflow-hidden rounded-full bg-surface-well ring-1 ring-border-subtle ring-inset"
      role="progressbar"
      aria-label={label}
      aria-valuemin={0}
      aria-valuemax={100}
      aria-valuenow={Math.round(width)}
    >
      <div
        className={cn(
          'h-full rounded-full shadow-[inset_0_1px_0_oklch(1_0_0/0.25)] transition-[width] duration-300 ease-out',
          barTone(remaining),
        )}
        style={{ width: `${width}%` }}
      />
    </div>
  )
}

function QuotaFailure({ message }: { message: string }) {
  return (
    <p className="notice notice-danger flex items-start gap-2" role="alert">
      <AlertTriangle
        aria-hidden="true"
        className="mt-0.5 size-4 shrink-0 text-danger"
      />
      <span>{message}</span>
    </p>
  )
}

function Timestamp({ value }: { value: string }) {
  const timestamp = Date.parse(value)
  if (!Number.isFinite(timestamp)) {
    return <span>Invalid timestamp ({value})</span>
  }
  return (
    <time dateTime={value} title={value}>
      {new Date(timestamp).toLocaleString()}
    </time>
  )
}

function earliestFutureResetTimestamp(
  snapshots: readonly QuotaSnapshot[],
): string | null {
  const nowMs = Date.now()
  let bestValue: string | null = null
  let bestMs = Number.POSITIVE_INFINITY
  for (const snapshot of snapshots) {
    if (snapshot.resetsAt === null || snapshot.resetsAt === '') {
      continue
    }
    const parsedMs = Date.parse(snapshot.resetsAt)
    if (Number.isFinite(parsedMs) && parsedMs > nowMs && parsedMs < bestMs) {
      bestMs = parsedMs
      bestValue = snapshot.resetsAt
    }
  }
  return bestValue
}

function remainingPercent(utilization: number): number | null {
  if (!Number.isFinite(utilization) || utilization < 0 || utilization > 1) {
    return null
  }
  return (1 - utilization) * 100
}

function formatPercentage(value: number): string {
  return `${new Intl.NumberFormat('en-US', { maximumFractionDigits: 2 }).format(value)}%`
}

function barTone(remaining: number): string {
  if (remaining >= 50) return 'bg-ok'
  if (remaining >= 20) return 'bg-warn'
  return 'bg-danger'
}
