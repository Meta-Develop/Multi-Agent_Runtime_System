import { useCallback, useEffect, useId, useMemo, useRef, useState } from 'react'
import InitialMark from '@/components/InitialMark'
import {
  AccountUsageDetailView,
  hasAccountDetail,
  UnitTotalsView,
} from '@/components/AccountUsageDetail'
import ManualResetControl from '@/components/ManualResetControl'
import SelectionPolicyControl from '@/components/SelectionPolicyControl'
import { isRetiredProvider, sortProviderUsages } from '@/lib/providerOrdering'
import { partitionFreshSnapshots } from '@/lib/quotaExpiry'
import { groupQuotaSnapshots } from '@/lib/quotaGrouping'
import {
  clearResetOverride,
  listAccountUsage,
  refreshAccountUsage,
  setSelectionPolicy,
} from '@/lib/tauri'
import type {
  AccountSelectionMode,
  AccountUsageDetail,
  ExhaustionWarning,
  ManualResetOverride,
  ProviderAccountUsage,
  QuotaSnapshot,
  RankedAccountUsage,
} from '@/types'

export type UsageBadge =
  | 'Eligible'
  | 'Near limit'
  | 'Exhausted'
  | 'Limit reached'
  | 'Limit unverifiable'
  | 'Throttled'
  | 'No signal'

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
  nowMs?: number | undefined,
): UsageBadge {
  // The backend verdict was computed before the dashboard clock moved on. A
  // cooldown that ended, or verified windows that all reset, no longer back it.
  const throttleEnded =
    nowMs !== undefined &&
    account.throttledUntil !== null &&
    Date.parse(account.throttledUntil) <= nowMs
  const windowsReset =
    nowMs !== undefined &&
    account.quota.length > 0 &&
    partitionFreshSnapshots(account.quota, nowMs).fresh.length === 0
  if (account.eligibility === 'throttled' && !throttleEnded) return 'Throttled'
  // A hard ceiling or reserve floor with no unexpired verified signal fails
  // closed, exactly like the selector.
  const gated = hasConfiguredCeiling(account)
  if (windowsReset) return gated ? 'Limit unverifiable' : 'No signal'
  // The throttled verdict said nothing about utilization: once the cooldown
  // ended, the windows that are still fresh decide against the ceilings.
  const cooldownEnded = throttleEnded && account.eligibility === 'throttled'
  if (cooldownEnded && account.quota.length === 0 && gated) {
    return 'Limit unverifiable'
  }
  const recomputed =
    nowMs === undefined
      ? null
      : verdictAfterResets(account, nowMs, cooldownEnded)
  if (recomputed !== null) return recomputed
  if (account.eligibility === 'exhausted') return 'Exhausted'
  if (account.eligibility === 'limit-reached') return 'Limit reached'
  if (account.eligibility === 'limit-unverifiable') return 'Limit unverifiable'
  if (account.nearExhaustion) return 'Near limit'
  return hasSignal ? 'Eligible' : 'No signal'
}

/** Whether the operator configured a hard ceiling or a reserve floor. */
function hasConfiguredCeiling(account: RankedAccountUsage): boolean {
  const limits = account.detail?.limits
  return (
    limits !== undefined &&
    limits !== null &&
    ((limits.hardThreshold ?? null) !== null ||
      (limits.reserveFloor ?? null) !== null)
  )
}

/** Utilization at which the backend ranks an account as near exhaustion. */
const NEAR_EXHAUSTION_UTILIZATION = 0.9

/** Active hold of `snapshot`'s window as a fraction of the window capacity. */
function heldFraction(
  account: RankedAccountUsage,
  snapshot: QuotaSnapshot,
  nowMs: number,
): number {
  const basisPoints = (account.detail?.reservations ?? [])
    .filter(
      (hold) =>
        hold.unit === 'basis_points' &&
        hold.windowLabel === snapshot.windowLabel &&
        Date.parse(hold.expiresAt) > nowMs &&
        !(hold.resetsAt !== null && Date.parse(hold.resetsAt) <= nowMs),
    )
    .reduce((sum, hold) => sum + hold.amount, 0)
  return basisPoints / 10_000
}

/**
 * The fresh window closest to its limit once its active holds are added
 * (`consumed + holds`), judged per window before any is chosen.
 */
function governingEffectiveWindow(
  account: RankedAccountUsage,
  fresh: readonly QuotaSnapshot[],
  nowMs: number,
): { snapshot: QuotaSnapshot; utilization: number } | null {
  let best: { snapshot: QuotaSnapshot; utilization: number } | null = null
  for (const snapshot of fresh) {
    if (!Number.isFinite(snapshot.utilization) || snapshot.utilization < 0) {
      continue
    }
    const utilization =
      snapshot.utilization + heldFraction(account, snapshot, nowMs)
    if (best === null || utilization > best.utilization) {
      best = { snapshot, utilization }
    }
  }
  return best
}

/**
 * The backend judged the account against its governing window. When that
 * window has reset while another, lower-utilization window is still fresh, the
 * verdict is derived again from the fresh windows alone, exactly like the
 * selector: a blocked or near-limit label must not outlive the window that
 * caused it. `null` when the backend verdict still stands.
 */
function verdictAfterResets(
  account: RankedAccountUsage,
  nowMs: number,
  cooldownEnded: boolean,
): UsageBadge | null {
  const backendBlocked =
    account.eligibility === 'limit-reached' ||
    account.eligibility === 'exhausted' ||
    account.nearExhaustion
  const { fresh } = partitionFreshSnapshots(account.quota, nowMs)
  if (fresh.length === 0) return null
  // An ended cooldown always re-evaluates the fresh windows, and so does any
  // hold in the payload, active or since expired: the backend verdict was
  // computed with holds that may have lapsed (a `Limit reached` caused by a
  // hold must fall back once it expires), and an unadjusted backend `Eligible`
  // must never override a hold-adjusted limit check. Otherwise only a blocked
  // backend verdict whose window partly reset is derived again.
  const hasHolds = (account.detail?.reservations ?? []).length > 0
  if (
    !cooldownEnded &&
    !hasHolds &&
    (!backendBlocked || fresh.length === account.quota.length)
  ) {
    return null
  }
  // Holds count against EACH fresh window before the governing one is picked:
  // a lower-consumption window with a large hold can be the binding one.
  const governing = governingEffectiveWindow(account, fresh, nowMs)
  if (governing === null) return null
  const utilization = governing.utilization
  if (
    (account.eligibility === 'exhausted' || cooldownEnded) &&
    utilization >= 1
  )
    return 'Exhausted'
  const limits = account.detail?.limits
  const ceilings: number[] = []
  if (limits?.hardThreshold !== undefined) ceilings.push(limits.hardThreshold)
  if (limits?.reserveFloor !== undefined) ceilings.push(1 - limits.reserveFloor)
  if (ceilings.length > 0 && utilization >= Math.min(...ceilings)) {
    return 'Limit reached'
  }
  const nearThreshold = Math.min(
    limits?.softThreshold ?? NEAR_EXHAUSTION_UTILIZATION,
    NEAR_EXHAUSTION_UTILIZATION,
  )
  return utilization >= nearThreshold ? 'Near limit' : 'Eligible'
}

/** Whether a utilization-based warning still holds at `utilization`. */
function warningStillApplies(
  level: ExhaustionWarning['level'],
  utilization: number,
  limits: AccountUsageDetail['limits'],
): boolean {
  switch (level) {
    case 'exhausted':
      return utilization >= 1
    case 'hard':
    case 'reserve_floor': {
      const ceilings: number[] = []
      if (limits?.hardThreshold !== undefined)
        ceilings.push(limits.hardThreshold)
      if (limits?.reserveFloor !== undefined)
        ceilings.push(1 - limits.reserveFloor)
      return ceilings.length > 0 && utilization >= Math.min(...ceilings)
    }
    case 'soft':
      return (
        limits?.softThreshold !== undefined &&
        utilization >= limits.softThreshold
      )
    default:
      return true
  }
}

/**
 * The detail's exhaustion warnings that still hold at `nowMs`. A threshold
 * warning was derived by the backend from a window plus the holds active then;
 * once that hold expires the window may sit below the ceiling again, so the
 * warning is re-evaluated against the still-fresh window and the still-active
 * holds (exactly like the badge) and dropped when it no longer applies.
 * A `rate limited` warning ends with its cooldown deadline, and a threshold
 * warning whose every verified snapshot has expired (reset passed, or older
 * than the freshness window without a reset time) is dropped as well: the
 * badge then reads `Eligible` or `Limit unverifiable`, never a stale limit.
 * Warnings without any matching window (unverifiable, local-only windows) are
 * kept as reported.
 */
export function liveWarnings(
  account: RankedAccountUsage,
  nowMs: number,
): ExhaustionWarning[] {
  const detail = account.detail
  if (detail === undefined) return []
  const fresh = freshQuota(account, nowMs)
  return detail.warnings.filter((warning) => {
    if (warning.level === 'throttled') {
      return (
        account.throttledUntil === null ||
        Date.parse(account.throttledUntil) > nowMs
      )
    }
    if (warning.level === 'unverifiable') return true
    // An unlabeled warning is backed only by unlabeled windows; a labeled
    // fresh window never keeps it alive.
    const unlabeled = (label: string | null | undefined) =>
      label === null || label === undefined || label === ''
    const ofWindow = (snapshot: QuotaSnapshot) =>
      unlabeled(warning.windowLabel)
        ? unlabeled(snapshot.windowLabel)
        : snapshot.windowLabel === warning.windowLabel
    const verified = account.quota.filter(ofWindow)
    const windows = fresh.filter(
      (snapshot) =>
        ofWindow(snapshot) &&
        Number.isFinite(snapshot.utilization) &&
        snapshot.utilization >= 0,
    )
    // Verified snapshots exist for the warned window but none is fresh any
    // more: the limit can no longer be verified, so its warning is stale.
    if (verified.length > 0 && windows.length === 0) return false
    if (windows.length === 0) return true
    const utilization = Math.max(
      ...windows.map(
        (snapshot) =>
          snapshot.utilization + heldFraction(account, snapshot, nowMs),
      ),
    )
    return warningStillApplies(warning.level, utilization, detail.limits)
  })
}

function badgeClass(badge: UsageBadge): string {
  switch (badge) {
    case 'Eligible':
      return 'chip chip-ok'
    case 'Near limit':
    case 'Throttled':
      return 'chip chip-warn'
    case 'Exhausted':
    case 'Limit reached':
    case 'Limit unverifiable':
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

function UsageBar({
  utilization,
  label = 'Utilization',
}: {
  utilization: number
  label?: string
}) {
  const width = Math.min(100, Math.max(0, utilization * 100))
  const tone = width >= 90 ? 'bg-danger' : width >= 70 ? 'bg-warn' : 'bg-ok'
  return (
    <div
      className="mt-1 h-1.5 overflow-hidden rounded-full bg-surface-sunken"
      role="progressbar"
      aria-label={label}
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
  busy,
  onPolicyChange,
}: {
  account: RankedAccountUsage
  nowMs: number
  mode: AccountSelectionMode
  busy: boolean
  onPolicyChange: (
    mode: AccountSelectionMode,
    pinnedAccountId?: string,
  ) => void | Promise<void>
}) {
  const fresh = freshQuota(account, nowMs)
  const validFresh = fresh.filter(
    (snapshot) =>
      Number.isFinite(snapshot.utilization) && snapshot.utilization >= 0,
  )
  const groups = groupQuotaSnapshots(validFresh)
  const totalSnapshots = groups.reduce(
    (sum, group) => sum + group.snapshots.length,
    0,
  )
  const governing = governingSnapshot(fresh)
  const badge = usageBadge(account, governing !== null, nowMs)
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
  const liveDetail =
    account.detail === undefined
      ? undefined
      : { ...account.detail, warnings: liveWarnings(account, nowMs) }
  const singleSnapshot = totalSnapshots === 1 ? groups[0]!.snapshots[0]! : null
  const singleDetail =
    singleSnapshot !== null
      ? [singleSnapshot.model?.trim(), singleSnapshot.windowLabel?.trim()]
          .filter(Boolean)
          .join(' · ')
      : ''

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
          {mode === 'auto' ? (
            account.isAutoSelected ? (
              <button
                type="button"
                className="chip chip-accent cursor-pointer hover:opacity-90"
                disabled={busy}
                aria-pressed={false}
                title="Using automatic selection. Click to pin this account."
                onClick={() => void onPolicyChange('pinned', account.accountId)}
              >
                Auto-selected
              </button>
            ) : (
              <button
                type="button"
                className="chip chip-muted cursor-pointer hover:border-border-strong hover:text-ink"
                disabled={busy}
                aria-pressed={false}
                aria-label={`Pin ${name}`}
                onClick={() => void onPolicyChange('pinned', account.accountId)}
              >
                Pin
              </button>
            )
          ) : account.isPinned ? (
            <button
              type="button"
              className="chip chip-accent cursor-pointer hover:opacity-90"
              disabled={busy}
              aria-pressed={true}
              title="Pinned. Click to switch back to Auto."
              onClick={() => void onPolicyChange('auto')}
            >
              Pinned
            </button>
          ) : (
            <button
              type="button"
              className="chip chip-muted cursor-pointer hover:border-border-strong hover:text-ink"
              disabled={busy}
              aria-pressed={false}
              aria-label={`Pin ${name}`}
              onClick={() => void onPolicyChange('pinned', account.accountId)}
            >
              Pin
            </button>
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
        {governing === null || totalSnapshots === 0 ? (
          <p className="text-ink-muted">No verified usage signal.</p>
        ) : singleSnapshot !== null ? (
          <>
            <p>
              <span className="font-semibold">
                {percent(singleSnapshot.utilization)}
              </span>{' '}
              used
              {singleDetail !== '' ? (
                <span className="text-ink-muted"> · {singleDetail}</span>
              ) : null}
            </p>
            <UsageBar utilization={singleSnapshot.utilization} />
            <p className="mt-1 text-xs text-ink-muted">
              Observed{' '}
              <time dateTime={singleSnapshot.capturedAt}>
                {new Date(singleSnapshot.capturedAt).toLocaleString()}
              </time>{' '}
              · {singleSnapshot.source}
            </p>
          </>
        ) : (
          <>
            <div className="space-y-2.5">
              {groups.map((group) => (
                <div
                  key={group.model || '__default'}
                  className="space-y-1.5"
                  role={group.model !== '' ? 'group' : undefined}
                  aria-label={group.model !== '' ? group.model : undefined}
                >
                  {group.model !== '' && (
                    <p className="text-xs font-semibold text-ink">
                      {group.model}
                    </p>
                  )}
                  <div className="space-y-1.5">
                    {group.snapshots.map((snapshot) => {
                      const windowText = snapshot.windowLabel?.trim() || 'Quota'
                      const bucketResetIn =
                        snapshot.resetsAt !== null && snapshot.resetsAt !== ''
                          ? formatCountdown(
                              Date.parse(snapshot.resetsAt),
                              nowMs,
                            )
                          : null
                      const barLabel = [
                        group.model,
                        snapshot.windowLabel?.trim(),
                        'utilization',
                      ]
                        .filter(Boolean)
                        .join(' ')
                      return (
                        <div
                          key={`${group.model}-${snapshot.windowLabel ?? 'default'}`}
                          className="text-xs"
                        >
                          <div className="flex flex-wrap items-baseline justify-between gap-x-2 gap-y-0.5">
                            <span>
                              <span className="font-semibold tabular-nums">
                                {percent(snapshot.utilization)}
                              </span>{' '}
                              used
                              <span className="text-ink-muted">
                                {' '}
                                · {windowText}
                              </span>
                            </span>
                            {bucketResetIn !== null && (
                              <span className="text-ink-muted tabular-nums">
                                Resets in{' '}
                                <time dateTime={snapshot.resetsAt!}>
                                  {bucketResetIn}
                                </time>
                              </span>
                            )}
                          </div>
                          <UsageBar
                            utilization={snapshot.utilization}
                            label={barLabel}
                          />
                        </div>
                      )
                    })}
                  </div>
                </div>
              ))}
            </div>
            <p className="mt-1.5 text-xs text-ink-muted">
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
      {liveDetail !== undefined && hasAccountDetail(liveDetail, nowMs) && (
        <div className="md:col-span-3">
          <AccountUsageDetailView detail={liveDetail} nowMs={nowMs} />
        </div>
      )}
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
  const eligible = usage.accounts.filter((account) => {
    const badge = usageBadge(
      account,
      freshQuota(account, nowMs).length > 0,
      nowMs,
    )
    return (
      badge === 'Eligible' || badge === 'Near limit' || badge === 'No signal'
    )
  }).length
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
            busy={busy}
            onPolicyChange={onPolicyChange}
          />
        ))}
      </ul>
      <UnitTotalsView
        totals={usage.totalsByUnit ?? []}
        accounts={usage.accounts}
        nowMs={nowMs}
      />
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
          const rawRows = Array.isArray(next) ? next : []
          const rows =
            providerId === undefined
              ? rawRows.filter((usage) => !isRetiredProvider(usage.providerId))
              : rawRows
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
    [providerId],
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

  const visible = useMemo(
    () =>
      sortProviderUsages(
        usages.filter(
          (usage) =>
            usage.accounts.length > 0 &&
            (providerId !== undefined || !isRetiredProvider(usage.providerId)),
        ),
      ),
    [usages, providerId],
  )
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
