import { snapshotMatchesAccount, useFreshSnapshots } from '@/lib/quotaExpiry'
import type { ProviderQuotaList, QuotaSnapshot } from '@/types'

/** A compact gauge for the most consumed reported window of this account. */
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

  let tightest: QuotaSnapshot | undefined
  for (const snapshot of fresh) {
    if (!tightest || snapshot.utilization > tightest.utilization) {
      tightest = snapshot
    }
  }

  if (state === 'loading') return <>Loading…</>
  if (state === 'failed' || result?.outcome.kind === 'failed')
    return <>Unavailable</>
  if (result?.outcome.kind !== 'available') return <>Unknown</>
  if (!tightest) return <>Unknown</>

  // Round the used share first, then derive the remainder, so the meter and
  // the percentage label always add up to exactly 100.
  const usedPercent = Math.round(tightest.utilization * 100)
  const remaining = 100 - usedPercent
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
