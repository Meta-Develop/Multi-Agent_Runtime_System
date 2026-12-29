import type {
  AccountUsageDetail,
  ExhaustionWarning,
  RankedAccountUsage,
  ReservationView,
  UnitTotal,
  UsageProvenance,
  UsageUnit,
  WindowUsage,
} from '@/types'
import { MAX_SNAPSHOT_AGE_WITHOUT_RESET_MS } from '@/lib/quotaExpiry'

const UNIT_LABEL: Record<UsageUnit, string> = {
  tokens: 'tokens',
  allowance_units: 'allowance units',
  basis_points: 'basis points',
  usd: 'USD',
  unknown: 'no signal',
}

const PROVENANCE_LABEL: Record<UsageProvenance, string> = {
  local_observed: 'local',
  local_estimated: 'local estimate',
  provider_probe: 'provider probe',
  relay_header: 'relay header',
  unknown: 'no signal',
  stale: 'stale',
}

function amount(value: number): string {
  return new Intl.NumberFormat('en-US', { maximumFractionDigits: 2 }).format(
    value,
  )
}

function fraction(value: number | undefined): string {
  return value === undefined
    ? '-'
    : `${new Intl.NumberFormat('en-US', { maximumFractionDigits: 1 }).format(value * 100)}%`
}

/** `true` when `iso` is a valid instant at or before `nowMs`; no clock, no verdict. */
function isPast(iso: string | null | undefined, nowMs: number | undefined) {
  if (nowMs === undefined || iso === null || iso === undefined) return false
  const parsed = Date.parse(iso)
  return Number.isFinite(parsed) && parsed <= nowMs
}

/**
 * A hold stops counting once its own deadline passed or its window reset. An
 * unparsable deadline keeps counting (the conservative reading for a hold).
 */
function holdIsActive(hold: ReservationView, nowMs: number | undefined) {
  return !isPast(hold.expiresAt, nowMs) && !isPast(hold.resetsAt, nowMs)
}

function sameWindow(hold: ReservationView, window: WindowUsage) {
  return (
    hold.windowLabel === window.windowLabel &&
    hold.unit === window.unit &&
    hold.resetsAt === window.resetsAt
  )
}

/** Reserved amount of one window at `nowMs`, ignoring expired holds. */
function reservedAt(
  detail: AccountUsageDetail,
  window: WindowUsage,
  nowMs: number | undefined,
): number {
  if (detail.reservations.length === 0) {
    return isPast(window.resetsAt, nowMs) ? 0 : window.reserved
  }
  return detail.reservations
    .filter((hold) => sameWindow(hold, window) && holdIsActive(hold, nowMs))
    .reduce((sum, hold) => sum + hold.amount, 0)
}

/** Warnings whose window has not reset yet; a reset window's warning is stale. */
function activeWarnings(
  warnings: readonly ExhaustionWarning[],
  nowMs: number | undefined,
): ExhaustionWarning[] {
  return warnings.filter((warning) => !isPast(warning.resetsAt, nowMs))
}

/** Windows already shown from verified probe/relay snapshots are not repeated. */
function localWindows(detail: AccountUsageDetail): WindowUsage[] {
  return detail.windows.filter(
    (window) =>
      window.provenance === 'local_observed' ||
      window.provenance === 'local_estimated' ||
      window.provenance === 'stale' ||
      window.reserved > 0 ||
      window.consumed === null,
  )
}

export function hasAccountDetail(
  detail: AccountUsageDetail | undefined,
  nowMs?: number | undefined,
) {
  return (
    detail !== undefined &&
    (localWindows(detail).length > 0 ||
      detail.limits !== null ||
      activeWarnings(detail.warnings, nowMs).length > 0)
  )
}

export function WarningList({
  warnings,
  nowMs,
}: {
  warnings: readonly ExhaustionWarning[]
  nowMs?: number | undefined
}) {
  const active = activeWarnings(warnings, nowMs)
  if (active.length === 0) return null
  return (
    <ul
      className="space-y-1 text-xs text-warn"
      aria-label="Exhaustion warnings"
    >
      {active.map((warning) => (
        <li
          key={`${warning.accountId}-${warning.level}-${warning.windowLabel ?? ''}`}
          data-warning={warning.level}
        >
          {warning.message}
        </li>
      ))}
    </ul>
  )
}

/**
 * Local consumption, reservations and limits of one account (additive block).
 * Deadlines are judged against the dashboard clock `nowMs`, so a hold that
 * expired or a window that reset disappears without a reload.
 */
export function AccountUsageDetailView({
  detail,
  nowMs,
}: {
  detail: AccountUsageDetail
  nowMs?: number | undefined
}) {
  const windows = localWindows(detail)
  return (
    <div className="space-y-1 text-xs" data-account-detail>
      {windows.map((window) => {
        const reset = isPast(window.resetsAt, nowMs)
        const reserved = reservedAt(detail, window, nowMs)
        return (
          <p
            key={`${window.windowLabel}-${window.quotaScope ?? ''}-${window.unit}-${window.provenance}-${window.resetsAt ?? ''}`}
            className="text-ink-muted"
            data-window-reset={reset ? 'true' : undefined}
          >
            {window.windowLabel}
            {window.quotaScope ? ` (${window.quotaScope})` : ''}:{' '}
            {reset
              ? 'window reset · refresh for current usage'
              : window.consumed === null
                ? 'no usage signal'
                : `${amount(window.consumed)} ${UNIT_LABEL[window.unit]}`}
            {reserved > 0 ? ` · ${amount(reserved)} reserved` : ''} ·{' '}
            {PROVENANCE_LABEL[window.provenance]}
          </p>
        )
      })}
      {detail.limits !== null && (
        <p className="text-ink-muted">
          Limits: soft {fraction(detail.limits.softThreshold)} · hard{' '}
          {fraction(detail.limits.hardThreshold)} · reserve{' '}
          {fraction(detail.limits.reserveFloor)}
        </p>
      )}
      <WarningList warnings={detail.warnings} nowMs={nowMs} />
    </div>
  )
}

function sameBucket(
  total: UnitTotal,
  row: { unit: UsageUnit; windowLabel: string; quotaScope?: string | null },
) {
  return (
    total.windowLabel !== undefined &&
    total.windowLabel !== null &&
    row.unit === total.unit &&
    row.windowLabel === total.windowLabel &&
    (row.quotaScope ?? null) === (total.quotaScope ?? null)
  )
}

function isLocalProvenance(provenance: UsageProvenance) {
  return provenance === 'local_observed' || provenance === 'local_estimated'
}

/** A reset-less reading older than the freshness window no longer counts. */
function isAgedOut(window: WindowUsage, nowMs: number | undefined) {
  if (nowMs === undefined || window.resetsAt !== null) return false
  if (window.observedAt === null) return false
  const observed = Date.parse(window.observedAt)
  return (
    !Number.isFinite(observed) ||
    observed + MAX_SNAPSHOT_AGE_WITHOUT_RESET_MS <= nowMs
  )
}

/**
 * One account's consumed amount in one bucket at `nowMs`: every expired or
 * stale window is dropped individually, local rows (distinct sources across
 * reset boundaries) add up, and provider readings of the same window take the
 * largest value, exactly like the backend totals.
 */
function accountConsumedAt(
  detail: AccountUsageDetail,
  total: UnitTotal,
  nowMs: number | undefined,
): number | null {
  let local: number | null = null
  let external: number | null = null
  for (const window of detail.windows) {
    if (
      !sameBucket(total, window) ||
      window.provenance === 'stale' ||
      window.consumed === null ||
      isPast(window.resetsAt, nowMs) ||
      (!isLocalProvenance(window.provenance) && isAgedOut(window, nowMs))
    ) {
      continue
    }
    if (isLocalProvenance(window.provenance)) {
      local = (local ?? 0) + window.consumed
    } else {
      external = Math.max(external ?? window.consumed, window.consumed)
    }
  }
  if (local === null) return external
  if (external === null) return local
  return Math.max(local, external)
}

/** Totals re-judged against the dashboard clock. */
function totalAt(
  total: UnitTotal,
  accounts: readonly RankedAccountUsage[],
  nowMs: number | undefined,
) {
  const details = accounts.flatMap((account) =>
    account.detail === undefined ? [] : [account.detail],
  )
  const windows = details
    .flatMap((detail) => detail.windows)
    .filter((window) => sameBucket(total, window))
  const resetWindows = windows.filter((window) =>
    isPast(window.resetsAt, nowMs),
  ).length
  const staleHolds = details
    .flatMap((detail) => detail.reservations)
    .filter((hold) => sameBucket(total, hold) && !holdIsActive(hold, nowMs))
    .reduce((sum, hold) => sum + hold.amount, 0)
  const perAccount = details.map((detail) =>
    accountConsumedAt(detail, total, nowMs),
  )
  const counted = perAccount.filter((value): value is number => value !== null)
  return {
    allReset: windows.length > 0 && resetWindows === windows.length,
    resetWindows,
    // Re-summed from the windows that are still live; without any window
    // detail the backend total stands.
    consumed:
      windows.length === 0
        ? total.consumed
        : counted.length === 0
          ? null
          : counted.reduce((sum, value) => sum + value, 0),
    reserved:
      total.reserved === null ? null : Math.max(0, total.reserved - staleHolds),
  }
}

/**
 * Cross-account totals, one line per compatible (unit, window, scope) bucket;
 * units and windows are never summed together.
 */
export function UnitTotalsView({
  totals,
  accounts = [],
  nowMs,
}: {
  totals: readonly UnitTotal[]
  accounts?: readonly RankedAccountUsage[]
  nowMs?: number | undefined
}) {
  if (totals.length === 0) return null
  return (
    <div className="mt-3 text-xs text-ink-muted" data-unit-totals>
      <p className="font-semibold">Totals by unit</p>
      <ul>
        {totals.map((total) => {
          const now = totalAt(total, accounts, nowMs)
          return (
            <li
              key={`${total.unit}-${total.windowLabel ?? ''}-${total.quotaScope ?? ''}`}
              data-unit={total.unit}
            >
              {UNIT_LABEL[total.unit]}
              {total.windowLabel ? ` (${total.windowLabel}` : ''}
              {total.windowLabel && total.quotaScope
                ? `, ${total.quotaScope}`
                : ''}
              {total.windowLabel ? ')' : ''}:{' '}
              {total.consumed === null
                ? `${total.accounts} without a number`
                : now.allReset
                  ? 'window reset · refresh for current usage'
                  : now.consumed === null
                    ? 'no live window · refresh for current usage'
                    : `${amount(now.consumed)} used`}
              {now.reserved !== null && now.reserved > 0
                ? ` · ${amount(now.reserved)} reserved`
                : ''}{' '}
              · {total.accounts} {total.accounts === 1 ? 'account' : 'accounts'}
              {total.excludedStale > 0
                ? ` · ${total.excludedStale} stale excluded`
                : ''}
              {!now.allReset && now.resetWindows > 0
                ? ` · ${now.resetWindows} reset ${now.resetWindows === 1 ? 'window' : 'windows'} not yet refreshed`
                : ''}
            </li>
          )
        })}
      </ul>
    </div>
  )
}
