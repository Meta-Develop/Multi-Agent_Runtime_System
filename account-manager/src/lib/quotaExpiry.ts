import { useEffect, useState } from 'react'
import type { ProviderQuotaList, QuotaSnapshot } from '@/types'

export const MAX_SNAPSHOT_AGE_WITHOUT_RESET_MS = 15 * 60 * 1000
const MAX_TIMEOUT_MS = 2_147_483_647

/**
 * Normalize an account incarnation token for quota attribution.
 *
 * Unregistered `legacy:...` slot tokens represent filesystem identity rather
 * than a registered authority incarnation, so they normalize to `null` just
 * like ambient/unregistered rows.
 */
export function normalizeRegisteredIncarnation(
  value?: string | null,
): string | null {
  if (!value) return null
  const trimmed = value.trim()
  if (trimmed === '' || trimmed.startsWith('legacy:')) return null
  return trimmed
}

/**
 * Return `true` only when `snapshot` belongs to `(accountId, accountIncarnation)`.
 *
 * Prevents predecessor observations from displaying on a recreated account with
 * the same ID after independent `listAccounts` / `listQuota` loads.
 */
export function snapshotMatchesAccount(
  snapshot: QuotaSnapshot,
  accountId: string,
  accountIncarnation?: string | null,
): boolean {
  if (snapshot.accountId !== accountId) return false
  return (
    normalizeRegisteredIncarnation(snapshot.accountIncarnation) ===
    normalizeRegisteredIncarnation(accountIncarnation)
  )
}

/**
 * Return `result.planLabel` only when it is verified to belong to this account.
 */
export function planLabelForAccount(
  result: ProviderQuotaList | undefined,
  account: {
    accountId: string
    accountIncarnation?: string | null | undefined
    isSelectedForLaunch: boolean
    isActive: boolean
  },
  providerHasSelected: boolean,
): string | null {
  if (!result?.planLabel) return null
  if (result.planAccountId !== undefined && result.planAccountId !== null) {
    if (result.planAccountId !== account.accountId) return null
    return normalizeRegisteredIncarnation(result.planAccountIncarnation) ===
      normalizeRegisteredIncarnation(account.accountIncarnation)
      ? result.planLabel
      : null
  }
  const fallbackOwner = providerHasSelected
    ? account.isSelectedForLaunch
    : account.isActive
  return fallbackOwner ? result.planLabel : null
}

/**
 * Timestamp (epoch ms) at which a quota snapshot expires.
 *
 * Explicit `resetsAt` wins; snapshots without a reset timestamp expire after
 * the 15-minute freshness window from `capturedAt`. Invalid timestamps yield
 * `NaN`, which fails closed as expired.
 */
export function snapshotExpiryMs(snapshot: QuotaSnapshot): number {
  if (snapshot.resetsAt !== null && snapshot.resetsAt !== '') {
    return Date.parse(snapshot.resetsAt)
  }
  const capturedMs = Date.parse(snapshot.capturedAt)
  return Number.isFinite(capturedMs)
    ? capturedMs + MAX_SNAPSHOT_AGE_WITHOUT_RESET_MS
    : Number.NaN
}

/**
 * Filter `snapshots` to those that are still fresh at `nowMs` and compute the
 * soonest upcoming expiration timestamp (`Infinity` when none are active).
 */
export function partitionFreshSnapshots(
  snapshots: readonly QuotaSnapshot[],
  nowMs: number,
): { fresh: QuotaSnapshot[]; nextExpiryMs: number } {
  const fresh: QuotaSnapshot[] = []
  let nextExpiryMs = Number.POSITIVE_INFINITY
  for (const snapshot of snapshots) {
    const expiryMs = snapshotExpiryMs(snapshot)
    if (!Number.isFinite(expiryMs) || expiryMs <= nowMs) {
      continue
    }
    fresh.push(snapshot)
    if (expiryMs < nextExpiryMs) {
      nextExpiryMs = expiryMs
    }
  }
  return { fresh, nextExpiryMs }
}

/**
 * Return only snapshots that remain fresh at the current clock time, and
 * automatically re-render as soon as the soonest active snapshot expires
 * (safely re-arming across browser 32-bit `setTimeout` caps of ~24.85 days).
 */
export function useFreshSnapshots(
  snapshots: readonly QuotaSnapshot[],
): QuotaSnapshot[] {
  const [clockMs, setClockMs] = useState(() => Date.now())
  const nowMs = Math.max(clockMs, Date.now())
  const { fresh, nextExpiryMs } = partitionFreshSnapshots(snapshots, nowMs)

  useEffect(() => {
    if (!Number.isFinite(nextExpiryMs)) return
    const delay = Math.min(
      MAX_TIMEOUT_MS,
      Math.max(1, nextExpiryMs - Date.now() + 25),
    )
    const timer = window.setTimeout(() => {
      setClockMs(Date.now())
    }, delay)
    return () => window.clearTimeout(timer)
  }, [nextExpiryMs, clockMs])

  return fresh
}

/**
 * Track live `nowMs` across all provider quota lists, scheduling an automatic
 * re-render whenever the soonest fresh snapshot expires (re-arming safely
 * across >24.85-day timers).
 */
export function useQuotaListsExpiryClock(
  quotaLists: readonly ProviderQuotaList[],
): number {
  const [clockMs, setClockMs] = useState(() => Date.now())
  const nowMs = Math.max(clockMs, Date.now())

  let nextExpiryMs = Number.POSITIVE_INFINITY
  for (const provider of quotaLists) {
    if (provider.outcome.kind !== 'available') continue
    for (const snapshot of provider.snapshots) {
      const expiryMs = snapshotExpiryMs(snapshot)
      if (!Number.isFinite(expiryMs) || expiryMs <= nowMs) continue
      if (expiryMs < nextExpiryMs) nextExpiryMs = expiryMs
    }
  }

  useEffect(() => {
    if (!Number.isFinite(nextExpiryMs)) return
    const delay = Math.min(
      MAX_TIMEOUT_MS,
      Math.max(1, nextExpiryMs - Date.now() + 25),
    )
    const timer = window.setTimeout(() => {
      setClockMs(Date.now())
    }, delay)
    return () => window.clearTimeout(timer)
  }, [nextExpiryMs, clockMs])

  return nowMs
}
