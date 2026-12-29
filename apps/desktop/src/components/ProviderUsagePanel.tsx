import { useCallback, useEffect, useId, useRef, useState } from 'react'
import InitialMark from '@/components/InitialMark'
import ManualResetControl from '@/components/ManualResetControl'
import SelectionPolicyControl from '@/components/SelectionPolicyControl'
import { partitionFreshSnapshots } from '@/lib/quotaExpiry'
import {
  clearResetOverride,
  listAccountUsage,
  refreshAccountUsage,
  setSelectionPolicy,
} from '@/lib/tauri'
import type {
  AccountSelectionMode,
  ManualResetOverride,
  ProviderAccountUsage,
  QuotaSnapshot,
  RankedAccountUsage,
} from '@/types'

export type UsageBadge =
  'Eligible' | 'Near limit' | 'Exhausted' | 'Throttled' | 'No signal'

const CLOCK_TICK_MS = 30_000
const LIVE_POLL_MS = 60_000
const RESET_GRACE_MS = 1_000
const MAX_TIMEOUT_MS = 2_147_483_647

/** Verified snapshots that are still fresh at `nowMs`. */
function freshQuota(
  account: RankedAccountUsage,
  nowMs: number,
): QuotaSnapshot[] {
  return partitionFreshSnapshots(account.quota, nowMs).fresh
}

/** Governing window: the verified snapshot closest to its limit. */
export function governingSnapshot(
  snapshots: readonly QuotaSnapshot[],
): QuotaSnapshot | null {
  let best: QuotaSnapshot | null = null
  for (const snapshot of snapshots) {
    if (
      !Number.isFinite(snapshot.utilization) ||
      snapshot.utilization < 0 ||
      (best !== null && snapshot.utilization <= best.utilization)
    ) {
      continue
    }
    best = snapshot
  }
  return best
}

/**
 * Closed eligibility label. `No signal` is shown only for an otherwise
 * eligible account that has no fresh verified quota; nothing is inferred.
 */
export function usageBadge(
  account: RankedAccountUsage,
  hasSignal: boolean,
): UsageBadge {
  if (account.eligibility === 'throttled') return 'Throttled'
  if (account.eligibility === 'exhausted') return 'Exhausted'
  if (account.nearExhaustion) return 'Near limit'
  return hasSignal ? 'Eligible' : 'No signal'
}

function badgeClass(badge: UsageBadge): string {
  switch (badge) {
    case 'Eligible':
      return 'chip chip-ok'
    case 'Near limit':
    case 'Throttled':
      return 'chip chip-warn'
    case 'Exhausted':
      return 'chip chip-warn'
    case 'No signal':
      return 'chip chip-muted'
  }
}

/** Human countdown such as `2h 14m`; `null` when the time is not in the future. */
export function formatCountdown(
  targetMs: number,
  nowMs: number,
): string | null {
  const delta = targetMs - nowMs
  if (!Number.isFinite(delta) || delta <= 0) return null
  const minutes = Math.floor(delta / 60_000)
  if (minutes < 1) return 'under 1m'
  const days = Math.floor(minutes / 1440)
  const hours = Math.floor((minutes % 1440) / 60)
  const mins = minutes % 60
  if (days > 0) return `${days}d ${hours}h`
  if (hours > 0) return `${hours}h ${mins}m`
  return `${mins}m`
}

function activeOverrides(usage: ProviderAccountUsage): ManualResetOverride[] {
  if (usage.resetOverrides) return usage.resetOverrides
  const byScope = new Map<string | null, ManualResetOverride>()
  const entries = [
    usage.providerResetOverride,
    ...usage.accounts.map((account) => account.manualResetOverride),
  ]
  for (const entry of entries) {
    if (entry) byScope.set(entry.accountId, entry)
  }
  return [...byScope.values()]
}

function resetBoundaries(usage: ProviderAccountUsage): Set<number> {
  const dates = [
    ...activeOverrides(usage).map((entry) => entry.resetsAt),
    ...usage.accounts.flatMap((account) =>
      account.quota.map((snapshot) => snapshot.resetsAt),
    ),
  ]
  return new Set(
    dates.flatMap((date) => {
      const time = Date.parse(date ?? '')
      return Number.isFinite(time) ? [time] : []
    }),
  )
}

type RefreshRequest = { started: boolean; completion: Promise<void> }

function useLiveUsage(
  usage: ProviderAccountUsage,
  onRefresh?: (providerId: string) => RefreshRequest,
) {
  const lastRefresh = useRef(Date.now())
  const pending = useRef(new Set<number>())
  const handled = useRef(new Set<number>())

  useEffect(() => {
    if (!onRefresh) return
    const now = Date.now()
    const reported = resetBoundaries(usage)
    for (const boundary of reported) {
      if (boundary >= now && !handled.current.has(boundary)) {
        pending.current.add(boundary)
      }
    }
    for (const boundary of pending.current) {
      // Drop future announcements that were cleared or superseded.
      if (boundary > now && !reported.has(boundary))
        pending.current.delete(boundary)
    }
    for (const boundary of handled.current) {
      if (!reported.has(boundary)) handled.current.delete(boundary)
    }
    let timer: number | undefined
    let stopped = false
    let waiting = false
    function schedule() {
      window.clearTimeout(timer)
      if (stopped || waiting) return
      const visible = document.visibilityState !== 'hidden'
      const now = Date.now()
      const due = [...pending.current].filter(
        (boundary) => boundary + RESET_GRACE_MS <= now,
      )
      if (
        due.length > 0 ||
        (visible && now - lastRefresh.current >= LIVE_POLL_MS)
      ) {
        const request = onRefresh?.(usage.providerId)
        if (!request) return
        if (request.started) {
          lastRefresh.current = now
          for (const boundary of due) {
            pending.current.delete(boundary)
            handled.current.add(boundary)
          }
        }
        waiting = true
        void request.completion.then(() => {
          waiting = false
          schedule()
        })
        return
      }

      let next = visible ? lastRefresh.current + LIVE_POLL_MS : Infinity
      for (const boundary of pending.current) {
        next = Math.min(next, boundary + RESET_GRACE_MS)
      }
      if (Number.isFinite(next)) {
        timer = window.setTimeout(
          schedule,
          Math.min(MAX_TIMEOUT_MS, next - now),
        )
      }
    }

    schedule()
    document.addEventListener('visibilitychange', schedule)
    return () => {
      stopped = true
      window.clearTimeout(timer)
      document.removeEventListener('visibilitychange', schedule)
    }
  }, [onRefresh, usage])
}

function isAuthorityUnavailable(cause: unknown): boolean {
  return (
    typeof cause === 'object' &&
    cause !== null &&
    'code' in cause &&
    cause.code === 'account-authority-unavailable'
  )
}

function useNow(): number {
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), CLOCK_TICK_MS)
    return () => window.clearInterval(timer)
  }, [])
  return Math.max(now, Date.now())
}

function percent(value: number): string {
  return `${new Intl.NumberFormat('en-US', { maximumFractionDigits: 1 }).format(value * 100)}%`
}

function UsageBar({ utilization }: { utilization: number }) {
  const width = Math.min(100, Math.max(0, utilization * 100))
  const tone = width >= 90 ? 'bg-danger' : width >= 70 ? 'bg-warn' : 'bg-ok'
  return (
    <div
      className="mt-1 h-1.5 overflow-hidden rounded-full bg-surface-sunken"
      role="progressbar"
      aria-label="Utilization"
      aria-valuemin={0}
      aria-valuemax={100}
      aria-valuenow={Math.round(width)}
    >
      <div className={`h-full ${tone}`} style={{ width: `${width}%` }} />
    </div>
  )
}

function AccountUsageRow({
  account,
  nowMs,
  mode,
}: {
  account: RankedAccountUsage
  nowMs: number
  mode: AccountSelectionMode
}) {
  const fresh = freshQuota(account, nowMs)
  const governing = governingSnapshot(fresh)
  const badge = usageBadge(account, governing !== null)
  const observedAt = governing?.resetsAt
  const manualAt = account.manualResetOverride?.resetsAt
  const resetAt = [account.effectiveResetsAt, manualAt, observedAt]
    .filter((date): date is string => !!date && Date.parse(date) > nowMs)
    .reduce<string | undefined>(
      (earliest, date) =>
        earliest === undefined || Date.parse(date) < Date.parse(earliest)
          ? date
          : earliest,
      undefined,
    )
  const manualGoverns =
    resetAt !== undefined && Date.parse(resetAt) === Date.parse(manualAt ?? '')
  const resetIn = formatCountdown(Date.parse(resetAt ?? ''), nowMs)
  const burnRate = account.learnedBurnRatePerHour
  const throttledMs = account.throttledUntil
    ? Date.parse(account.throttledUntil)
    : Number.NaN
  const throttledIn = formatCountdown(throttledMs, nowMs)
  const name = account.label.trim() === '' ? account.accountId : account.label

  return (
    <li
      data-account={account.accountId}
      className="grid gap-2 py-3 md:grid-cols-[minmax(10rem,1.2fr)_minmax(10rem,1.6fr)_minmax(8rem,1fr)] md:items-start md:gap-4"
    >
      <div className="min-w-0">
        <div className="flex flex-wrap items-center gap-2">
          <span
            className="text-xs font-semibold text-ink-muted"
            aria-label={`Rank ${account.rank}`}
          >
            #{account.rank}
          </span>
          <span className="break-all font-medium">{name}</span>
          <span className={badgeClass(badge)}>{badge}</span>
          {account.isAutoSelected && (
            <span className="chip chip-accent">Auto-selected</span>
          )}
          {account.isPinned && <span className="chip chip-accent">Pinned</span>}
          {account.isSelected && (
            <span className="chip chip-muted">Selected for app launch</span>
          )}
        </div>
        {mode === 'auto' && account.rank > 1 && badge !== 'Throttled' && (
          <p className="mt-1 text-xs text-ink-muted">
            Used when higher-ranked accounts are exhausted, throttled or rate
            limited.
          </p>
        )}
      </div>
      <div className="min-w-0 text-sm">
        {governing === null ? (
          <p className="text-ink-muted">No verified usage signal.</p>
        ) : (
          <>
            <p>
              <span className="font-semibold">
                {percent(governing.utilization)}
              </span>{' '}
              used
              {governing.windowLabel ? (
                <span className="text-ink-muted">
                  {' '}
                  · {governing.windowLabel}
                </span>
              ) : null}
            </p>
            <UsageBar utilization={governing.utilization} />
            <p className="mt-1 text-xs text-ink-muted">
              Observed{' '}
              <time dateTime={governing.capturedAt}>
                {new Date(governing.capturedAt).toLocaleString()}
              </time>{' '}
              · {governing.source}
            </p>
          </>
        )}
        {burnRate != null && (account.burnRateSamples ?? 0) > 0 && (
          <p className="mt-1 text-xs text-ink-muted">
            Learned burn rate ~{percent(burnRate)}/h
          </p>
        )}
        {(account.burnDownBoost ?? 0) > 0.05 && (
          <span className="chip chip-accent mt-1">Burn-down priority</span>
        )}
        {account.refreshFailed && (
          <p className="mt-1 text-xs text-warn" role="status">
            Last refresh failed for this account.
          </p>
        )}
      </div>
      <div className="text-sm">
        {throttledIn !== null ? (
          <p>
            <span className="text-ink-muted">Cooldown ends in </span>
            {throttledIn}
          </p>
        ) : null}
        {resetIn !== null ? (
          <p>
            <span className="text-ink-muted">
              {manualGoverns ? 'Manual reset in ' : 'Resets in '}
            </span>
            <time dateTime={resetAt}>{resetIn}</time>
          </p>
        ) : governing === null ? null : (
          <p className="text-ink-muted">Reset unknown</p>
        )}
      </div>
    </li>
  )
}

/**
 * Every registered account of one provider side by side: rank, verified
 * utilization, reset countdown, eligibility, and the aggregate provider
 * summary, plus the Auto / Pin policy control. Numbers come only from
 * verified observations; unknown stays "No signal".
 */
export default function ProviderUsagePanel({
  usage,
  providerName,
  busy,
  onPolicyChange,
  onResetChange,
  onRefresh,
}: {
  usage: ProviderAccountUsage
  providerName: string
  busy: boolean
  onResetChange?: (change: () => Promise<unknown>) => Promise<void>
  onRefresh?: (providerId: string) => RefreshRequest
  onPolicyChange: (
    mode: AccountSelectionMode,
    pinnedAccountId?: string,
  ) => void | Promise<void>
}) {
  const nowMs = useNow()
  useLiveUsage(usage, onRefresh)
  const [resetOpen, setResetOpen] = useState(false)
  const headingId = `usage-heading-${usage.providerId}`
  const resetFormId = `manual-reset-${usage.providerId}`
  const eligible = usage.accounts.filter(
    (account) => account.eligibility === 'eligible',
  ).length
  const nextReset = Math.min(
    ...[...resetBoundaries(usage)].filter((time) => time > nowMs),
  )
  const nextResetIn = formatCountdown(nextReset, nowMs)
  const active = activeOverrides(usage).filter(
    (entry) => Date.parse(entry.resetsAt) > nowMs,
  )
  const autoSelected = usage.accounts.find((account) => account.isAutoSelected)

  return (
    <section
      aria-labelledby={headingId}
      data-provider-usage={usage.providerId}
      className="panel p-4"
    >
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex items-start gap-3">
          <InitialMark name={providerName} />
          <div>
            <h3 id={headingId} className="font-semibold tracking-tight">
              {providerName}
            </h3>
            <p className="mt-0.5 text-xs text-ink-muted" data-summary>
              {eligible} of {usage.accounts.length}{' '}
              {usage.accounts.length === 1 ? 'account' : 'accounts'} eligible
              {nextResetIn !== null ? ` · next reset in ${nextResetIn}` : ''}
              {usage.selectionMode === 'auto' && autoSelected
                ? ` · auto-selected: ${autoSelected.label || autoSelected.accountId}`
                : ''}
            </p>
            {onRefresh && (
              <p className="mt-0.5 text-xs text-ink-muted">Live monitoring</p>
            )}
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <SelectionPolicyControl
            usage={usage}
            providerName={providerName}
            disabled={busy}
            onChange={onPolicyChange}
          />
          {onResetChange && (
            <button
              type="button"
              className="btn"
              aria-expanded={resetOpen}
              aria-controls={resetFormId}
              onClick={() => setResetOpen((open) => !open)}
            >
              {resetOpen ? 'Hide reset' : 'Adjust reset…'}
            </button>
          )}
        </div>
      </header>
      {active.length > 0 && (
        <ul
          aria-label="Active manual resets"
          className="mt-3 flex flex-wrap gap-2"
        >
          {active.map((entry) => {
            const account = usage.accounts.find(
              (row) => row.accountId === entry.accountId,
            )
            const scope = account?.label || entry.accountId || 'All accounts'
            return (
              <li
                key={entry.accountId ?? ''}
                className="flex flex-wrap items-center gap-2"
              >
                <span className="chip chip-accent">Manual reset</span>
                <span className="text-xs">
                  {scope} ·{' '}
                  <time dateTime={entry.resetsAt}>
                    {formatCountdown(Date.parse(entry.resetsAt), nowMs)}
                  </time>
                  {entry.note ? ` · ${entry.note}` : ''}
                </span>
                {onResetChange && (
                  <button
                    type="button"
                    className="btn"
                    disabled={busy}
                    aria-label={`Clear manual reset for ${scope}`}
                    onClick={() =>
                      void onResetChange(() =>
                        clearResetOverride(usage.providerId, entry.accountId),
                      )
                    }
                  >
                    Clear
                  </button>
                )}
              </li>
            )
          })}
        </ul>
      )}
      {onResetChange && resetOpen && (
        <ManualResetControl
          id={resetFormId}
          usage={usage}
          busy={busy}
          active={active}
          onChange={onResetChange}
        />
      )}
      <ul
        className="mt-3 divide-y divide-border-subtle"
        aria-label={`${providerName} accounts by rank`}
      >
        {usage.accounts.map((account) => (
          <AccountUsageRow
            key={account.accountId}
            account={account}
            nowMs={nowMs}
            mode={usage.selectionMode}
          />
        ))}
      </ul>
    </section>
  )
}

/**
 * Loads multi-account usage, owns refresh and policy changes. Use
 * `providerId` to scope it to one provider; providers without registered
 * accounts are not shown.
 */
export function MultiAccountUsage({
  providerId,
  providerNames,
  heading,
  description,
  emptyMessage,
  hideWhenEmpty = false,
  onUsageChange,
}: {
  providerId?: string
  providerNames?: Record<string, string>
  heading?: string
  description?: string
  emptyMessage?: string
  /** Render nothing while no registered account exists (per-provider embeds). */
  hideWhenEmpty?: boolean
  /** Called with every successfully loaded usage set (for cards that show rank). */
  onUsageChange?: (usages: ProviderAccountUsage[]) => void
}) {
  const headingId = useId()
  const onUsageChangeRef = useRef(onUsageChange)
  onUsageChangeRef.current = onUsageChange
  const [usages, setUsages] = useState<ProviderAccountUsage[]>([])
  const [loading, setLoading] = useState(true)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [authorityUnavailable, setAuthorityUnavailable] = useState(false)
  const generation = useRef(0)
  const inFlight = useRef<Promise<void> | null>(null)
  const usagesRef = useRef<ProviderAccountUsage[]>([])

  const load = useCallback(
    (
      run: () => Promise<ProviderAccountUsage[]>,
      scopedId?: string,
    ): Promise<void> => {
      const mine = ++generation.current
      setBusy(true)
      setError(null)
      setAuthorityUnavailable(false)
      const request = Promise.resolve()
        .then(run)
        .then((next) => {
          if (generation.current !== mine) return
          const rows = Array.isArray(next) ? next : []
          const scoped = rows.find((usage) => usage.providerId === scopedId)
          const combined =
            scopedId === undefined
              ? rows
              : usagesRef.current.flatMap((usage) =>
                  usage.providerId === scopedId
                    ? scoped
                      ? [scoped]
                      : []
                    : [usage],
                )
          usagesRef.current = combined
          setUsages(combined)
          onUsageChangeRef.current?.(combined)
        })
        .catch((cause: unknown) => {
          if (generation.current !== mine) return
          if (isAuthorityUnavailable(cause)) {
            // The account authority notice reports this condition.
            setAuthorityUnavailable(true)
            usagesRef.current = []
            setUsages([])
            return
          }
          setError(cause instanceof Error ? cause.message : String(cause))
        })
        .finally(() => {
          if (inFlight.current === request) inFlight.current = null
          if (generation.current === mine) {
            setBusy(false)
            setLoading(false)
          }
        })
      inFlight.current = request
      return request
    },
    [],
  )

  useEffect(() => {
    void load(() => listAccountUsage(providerId))
    return () => {
      generation.current += 1
    }
  }, [load, providerId])

  const refreshUsage = useCallback(
    (id?: string): RefreshRequest => {
      if (inFlight.current)
        return { started: false, completion: inFlight.current }
      return {
        started: true,
        completion: load(() => refreshAccountUsage(id), id),
      }
    },
    [load],
  )

  async function changeUsage(change: () => Promise<unknown>) {
    if (inFlight.current) return
    await load(async () => {
      await change()
      return listAccountUsage(providerId)
    })
  }

  const visible = usages.filter((usage) => usage.accounts.length > 0)
  const nameOf = (id: string) => providerNames?.[id] ?? id

  if (
    hideWhenEmpty &&
    !loading &&
    error === null &&
    !authorityUnavailable &&
    visible.length === 0
  ) {
    return null
  }

  return (
    <section
      className="mt-2 space-y-3"
      aria-labelledby={headingId}
      aria-busy={busy}
    >
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 id={headingId} className="text-lg font-semibold tracking-tight">
            {heading ?? 'Account usage & selection'}
          </h2>
          <p className="mt-1 text-sm text-ink-muted">
            {description ??
              'Every registered account is ranked by verified usage and reset timing. Auto is the default; pin one account to opt out.'}
          </p>
        </div>
        <button
          type="button"
          className="btn"
          disabled={busy}
          onClick={() => {
            refreshUsage(providerId)
          }}
        >
          Refresh usage
        </button>
      </div>
      {error !== null && (
        <p className="notice notice-danger" role="alert">
          Account usage failed: {error}
        </p>
      )}
      {authorityUnavailable && (
        <p className="text-sm text-ink-muted">
          Account usage is unavailable until the local credential store is
          reachable.
        </p>
      )}
      {loading && (
        <p className="text-sm text-ink-muted" role="status">
          Loading account usage…
        </p>
      )}
      {!loading &&
        error === null &&
        !authorityUnavailable &&
        visible.length === 0 &&
        emptyMessage && (
          <p className="text-sm text-ink-muted">{emptyMessage}</p>
        )}
      <div className="space-y-4">
        {visible.map((usage) => (
          <ProviderUsagePanel
            key={usage.providerId}
            usage={usage}
            providerName={nameOf(usage.providerId)}
            busy={busy}
            onPolicyChange={(mode, pinned) =>
              changeUsage(() =>
                setSelectionPolicy(usage.providerId, mode, pinned),
              )
            }
            onResetChange={changeUsage}
            onRefresh={refreshUsage}
          />
        ))}
      </div>
    </section>
  )
}
