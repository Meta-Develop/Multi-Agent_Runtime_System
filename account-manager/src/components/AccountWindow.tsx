import type { ProviderQuotaList, QuotaSnapshot } from '@/types'

const MAX_SNAPSHOT_AGE_WITHOUT_RESET_MS = 15 * 60 * 1000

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
  if (state === 'loading') return <>Loading…</>
  if (state === 'failed' || result?.outcome.kind === 'failed')
    return <>Unavailable</>
  if (result?.outcome.kind !== 'available') return <>Unknown</>

  const nowMs = Date.now()
  let tightest: QuotaSnapshot | undefined
  for (const snapshot of result.snapshots) {
    if (
      snapshot.accountId !== accountId ||
      !Number.isFinite(snapshot.utilization) ||
      snapshot.utilization < 0 ||
      snapshot.utilization > 1
    )
      continue
    if (snapshot.resetsAt !== null && snapshot.resetsAt !== '') {
      const resetMs = Date.parse(snapshot.resetsAt)
      if (!Number.isFinite(resetMs) || resetMs <= nowMs) continue
    } else {
      const capturedMs = Date.parse(snapshot.capturedAt)
      if (
        !Number.isFinite(capturedMs) ||
        nowMs - capturedMs > MAX_SNAPSHOT_AGE_WITHOUT_RESET_MS
      )
        continue
    }
    if (!tightest || snapshot.utilization > tightest.utilization)
      tightest = snapshot
  }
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
