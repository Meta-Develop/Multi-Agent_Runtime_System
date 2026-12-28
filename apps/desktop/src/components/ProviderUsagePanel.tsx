import { useCallback, useEffect, useId, useRef, useState } from 'react'
import InitialMark from '@/components/InitialMark'
import SelectionPolicyControl from '@/components/SelectionPolicyControl'
import { partitionFreshSnapshots } from '@/lib/quotaExpiry'
import {
  listAccountUsage,
  refreshAccountUsage,
  setSelectionPolicy,
} from '@/lib/tauri'
import type {
  AccountSelectionMode,
  ProviderAccountUsage,
  QuotaSnapshot,
  RankedAccountUsage,
} from '@/types'

export type UsageBadge =
  'Eligible' | 'Near limit' | 'Exhausted' | 'Throttled' | 'No signal'

const CLOCK_TICK_MS = 30_000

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

function earliestReset(
  accounts: readonly RankedAccountUsage[],
  nowMs: number,
): number | null {
  let best: number | null = null
  for (const account of accounts) {
    for (const snapshot of freshQuota(account, nowMs)) {
      if (snapshot.resetsAt === null || snapshot.resetsAt === '') continue
      const parsed = Date.parse(snapshot.resetsAt)
      if (
        Number.isFinite(parsed) &&
        parsed > nowMs &&
        (best === null || parsed < best)
      ) {
        best = parsed
      }
    }
  }
  return best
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
  return now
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
  const resetMs =
    governing?.resetsAt != null && governing.resetsAt !== ''
      ? Date.parse(governing.resetsAt)
      : Number.NaN
  const resetIn = formatCountdown(resetMs, nowMs)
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
            <span className="text-ink-muted">Resets in </span>
            <time dateTime={governing?.resetsAt ?? undefined}>{resetIn}</time>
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
}: {
  usage: ProviderAccountUsage
  providerName: string
  busy: boolean
  onPolicyChange: (
    mode: AccountSelectionMode,
    pinnedAccountId?: string,
  ) => void | Promise<void>
}) {
  const nowMs = useNow()
  const headingId = `usage-heading-${usage.providerId}`
  const eligible = usage.accounts.filter(
    (account) => account.eligibility === 'eligible',
  ).length
  const nextReset = earliestReset(usage.accounts, nowMs)
  const nextResetIn =
    nextReset === null ? null : formatCountdown(nextReset, nowMs)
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
          </div>
        </div>
        <SelectionPolicyControl
          usage={usage}
          providerName={providerName}
          disabled={busy}
          onChange={onPolicyChange}
        />
      </header>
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

  const load = useCallback((run: () => Promise<ProviderAccountUsage[]>) => {
    const mine = ++generation.current
    setBusy(true)
    setError(null)
    setAuthorityUnavailable(false)
    return Promise.resolve()
      .then(run)
      .then((next) => {
        if (generation.current === mine) {
          const rows = Array.isArray(next) ? next : []
          setUsages(rows)
          onUsageChangeRef.current?.(rows)
        }
      })
      .catch((cause: unknown) => {
        if (generation.current !== mine) return
        if (isAuthorityUnavailable(cause)) {
          // Reported once by the account authority notice, not repeated here.
          setAuthorityUnavailable(true)
          setUsages([])
          return
        }
        setError(cause instanceof Error ? cause.message : String(cause))
      })
      .finally(() => {
        if (generation.current === mine) {
          setBusy(false)
          setLoading(false)
        }
      })
  }, [])

  useEffect(() => {
    void load(() => listAccountUsage(providerId))
    return () => {
      generation.current += 1
    }
  }, [load, providerId])

  async function changePolicy(
    id: string,
    mode: AccountSelectionMode,
    pinnedAccountId?: string,
  ) {
    setBusy(true)
    setError(null)
    try {
      await setSelectionPolicy(id, mode, pinnedAccountId)
    } catch (cause: unknown) {
      setError(cause instanceof Error ? cause.message : String(cause))
      setBusy(false)
      return
    }
    await load(() => listAccountUsage(providerId))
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
            void load(() => refreshAccountUsage(providerId))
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
          Account usage is unavailable until the account authority is ready.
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
              changePolicy(usage.providerId, mode, pinned)
            }
          />
        ))}
      </div>
    </section>
  )
}
