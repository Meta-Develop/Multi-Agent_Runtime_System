import { useEffect, useState } from 'react'
import type { ProviderQuotaList, QuotaSnapshot } from '@/types'

const MAX_SNAPSHOT_AGE_WITHOUT_RESET_MS = 15 * 60 * 1000
const MAX_TIMEOUT_MS = 2_147_483_647

function snapshotExpiryMs(snapshot: QuotaSnapshot): number {
  if (snapshot.resetsAt !== null && snapshot.resetsAt !== '') {
    return Date.parse(snapshot.resetsAt)
  }
  const capturedMs = Date.parse(snapshot.capturedAt)
  return Number.isFinite(capturedMs)
    ? capturedMs + MAX_SNAPSHOT_AGE_WITHOUT_RESET_MS
    : Number.NaN
}

/** A compact gauge for the most consumed reported window of this account. */
export default function AccountWindow({
  accountId,
  result,
  state,
}: {
  accountId: string
  result: ProviderQuotaList | undefined
  state: 'loading' | 'ready' | 'failed'
}) {
  const [clockMs, setClockMs] = useState(() => Date.now())
  const nowMs = Math.max(clockMs, Date.now())

  let nextExpiryMs = Number.POSITIVE_INFINITY
  let tightest: QuotaSnapshot | undefined
  if (state === 'ready' && result?.outcome.kind === 'available') {
    for (const snapshot of result.snapshots) {
      if (
        snapshot.accountId !== accountId ||
        !Number.isFinite(snapshot.utilization) ||
        snapshot.utilization < 0 ||
        snapshot.utilization > 1
      )
        continue
      const expiryMs = snapshotExpiryMs(snapshot)
      if (!Number.isFinite(expiryMs) || expiryMs <= nowMs) continue
      if (expiryMs < nextExpiryMs) nextExpiryMs = expiryMs
      if (!tightest || snapshot.utilization > tightest.utilization)
        tightest = snapshot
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

  if (state === 'loading') return <>Loading…</>
  if (state === 'failed' || result?.outcome.kind === 'failed')
    return <>Unavailable</>
  if (result?.outcome.kind !== 'available') return <>Unknown</>
  if (!tightest) return <>Unknown</>

  // Orca rounds usage before complementing so the meter and label agree.
  const remaining = 100 - Math.round(tightest.utilization * 100)
  const label = [tightest.model, tightest.windowLabel]
    .filter(Boolean)
    .join(' · ')
  return (
    <div className="min-w-20 text-xs">
      <div className="flex items-center gap-2">
        <meter
          className="w-12"
          aria-label="Remaining quota"
          min={0}
          max={100}
          value={remaining}
        />
        <span className="font-medium tabular-nums">{remaining}%</span>
      </div>
      {label && <span className="text-ink-muted">{label}</span>}
    </div>
  )
}
