import { snapshotMatchesAccount, useFreshSnapshots } from '@/lib/quotaExpiry'
import { groupQuotaSnapshots } from '@/lib/quotaGrouping'
import type { ProviderQuotaList } from '@/types'

/** Verified quota utilization reported for this account, grouped by model and window. */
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
  const groups = groupQuotaSnapshots(fresh)
  const totalSnapshots = groups.reduce(
    (sum, group) => sum + group.snapshots.length,
    0,
  )

  if (state === 'loading') return <>Loading…</>
  if (state === 'failed' || result?.outcome.kind === 'failed')
    return <>Unavailable</>
  if (result?.outcome.kind !== 'available') return <>Unknown</>
  if (totalSnapshots === 0) return <>Unknown</>

  if (totalSnapshots === 1) {
    const only = groups[0]!.snapshots[0]!
    const usedPercent = Math.round(only.utilization * 100)
    const detail = [only.model?.trim(), only.windowLabel?.trim()]
      .filter(Boolean)
      .join(' · ')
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

  return (
    <div className="min-w-44 space-y-2 text-xs">
      {groups.map((group) => (
        <div
          key={group.model || '__default'}
          className="space-y-1"
          role={group.model !== '' ? 'group' : undefined}
          aria-label={group.model !== '' ? group.model : undefined}
        >
          {group.model !== '' && (
            <div className="font-medium text-ink">{group.model}</div>
          )}
          {group.snapshots.map((snapshot) => {
            const usedPercent = Math.round(snapshot.utilization * 100)
            const windowText = snapshot.windowLabel?.trim() || 'Quota'
            const ariaLabel = [
              group.model,
              snapshot.windowLabel?.trim(),
              'quota usage',
            ]
              .filter(Boolean)
              .join(' ')
            return (
              <div key={`${group.model}-${snapshot.windowLabel ?? 'default'}`}>
                <div className="flex items-baseline justify-between gap-2">
                  <span className="text-ink-muted">{windowText}</span>
                  <span className="font-medium tabular-nums">
                    {usedPercent}% used
                  </span>
                </div>
                <div
                  className="mt-0.5 h-1.5 w-full overflow-hidden rounded-full bg-surface-sunken"
                  role="progressbar"
                  aria-label={ariaLabel}
                  aria-valuemin={0}
                  aria-valuemax={100}
                  aria-valuenow={usedPercent}
                >
                  <div
                    className="h-full bg-accent"
                    style={{ width: `${usedPercent}%` }}
                  />
                </div>
              </div>
            )
          })}
        </div>
      ))}
    </div>
  )
}
