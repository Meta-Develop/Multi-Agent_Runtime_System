import { useEffect, useState } from 'react'
import type { QuotaSnapshot } from '@/types'

export const MAX_SNAPSHOT_AGE_WITHOUT_RESET_MS = 15 * 60 * 1000
const MAX_TIMEOUT_MS = 2_147_483_647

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
