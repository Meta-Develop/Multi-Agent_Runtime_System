import { snapshotMatchesAccount, useFreshSnapshots } from '@/lib/quotaExpiry'
import type { ProviderQuotaList, QuotaSnapshot } from '@/types'

/** Peak quota utilization reported for this account, shown as used share. */
export default function AccountWindow({
  accountId,
  accountIncarnation,
  result,
  state,
}: {
  accountId: string
  accountIncarnation?: string | null | undefined
  result: ProviderQuotaList | undefined
  state: 'loading' | 'ready' | 'failed'
}) {
  const candidates =
    state === 'ready' && result?.outcome.kind === 'available'
      ? result.snapshots.filter(
          (snapshot) =>
            snapshotMatchesAccount(snapshot, accountId, accountIncarnation) &&
            Number.isFinite(snapshot.utilization) &&
            snapshot.utilization >= 0 &&
            snapshot.utilization <= 1,
        )
      : []
  const fresh = useFreshSnapshots(candidates)

  // Peak utilization across the fresh snapshots of this account.
  let peak: QuotaSnapshot | undefined
  for (const snapshot of fresh) {
    if (!peak || snapshot.utilization > peak.utilization) peak = snapshot
  }

  if (state === 'loading') return <>Loading…</>
  if (state === 'failed' || result?.outcome.kind === 'failed')
    return <>Unavailable</>
  if (result?.outcome.kind !== 'available') return <>Unknown</>
  if (!peak) return <>Unknown</>

  const usedPercent = Math.round(peak.utilization * 100)
  const detail = [peak.model, peak.windowLabel].filter(Boolean).join(' · ')
  return (
    <div className="min-w-24 text-xs">
      <span className="font-medium tabular-nums">{usedPercent}% used</span>
      <div
        className="mt-1 h-1.5 w-full overflow-hidden rounded-full bg-surface-sunken"
        role="progressbar"
        aria-label="Quota usage"
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={usedPercent}
      >
        <div
          className="h-full bg-accent"
          style={{ width: `${usedPercent}%` }}
        />
      </div>
      {detail !== '' && <span className="text-ink-muted">{detail}</span>}
    </div>
  )
}
