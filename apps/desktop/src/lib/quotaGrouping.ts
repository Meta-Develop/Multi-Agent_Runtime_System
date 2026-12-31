import type { QuotaSnapshot } from '@/types'

export interface QuotaSnapshotGroup {
  /** Trimmed model/group name, or empty string when unlabeled. */
  model: string
  /** Deterministically ordered, deduplicated snapshots for this group. */
  snapshots: QuotaSnapshot[]
}

const KNOWN_MODEL_ORDER: Record<string, number> = {
  'gemini models': 0,
  'claude and gpt models': 1,
}

function modelGroupRank(model: string): number {
  const normalized = model.trim().toLowerCase()
  const known = KNOWN_MODEL_ORDER[normalized]
  return known !== undefined ? known : 2
}

/**
 * Deterministic ordering rank for common rate-limit window labels so shorter
 * windows (`5h`, `hourly`, `daily`) appear before longer windows (`weekly`,
 * `7d`, `monthly`), while unknown labels preserve their relative order.
 */
function windowLabelRank(windowLabel: string | null | undefined): number {
  const raw = (windowLabel ?? '').trim().toLowerCase()
  if (raw === '') return 90

  // Strip optional provider/model prefix such as `codex:5h` or `codex:7d`.
  const suffix = raw.includes(':')
    ? raw.slice(raw.lastIndexOf(':') + 1).trim()
    : raw

  if (
    suffix === 'minute' ||
    suffix === 'rpm' ||
    suffix === 'tpm' ||
    /^\d+\s*m(in(ute)?s?)?$/.test(suffix)
  ) {
    return 10
  }
  if (
    suffix === 'hourly' ||
    suffix === 'hour' ||
    suffix === '1h' ||
    suffix === '1 hour'
  ) {
    return 20
  }
  if (
    suffix === '5h' ||
    suffix === '5 hours' ||
    suffix === '5-hour' ||
    suffix === 'five hour' ||
    suffix === 'five hour limit'
  ) {
    return 30
  }
  const hourMatch = /^(\d+)\s*h(ours?)?$/.exec(suffix)
  if (hourMatch) {
    const hours = Number.parseInt(hourMatch[1]!, 10)
    if (hours === 24) return 40
    return 31 + Math.min(hours, 8)
  }
  if (
    suffix === 'daily' ||
    suffix === 'day' ||
    suffix === '1d' ||
    suffix === '1 day'
  ) {
    return 40
  }
  if (
    suffix === 'weekly' ||
    suffix === 'weekly limit' ||
    suffix === 'week' ||
    suffix === '7d' ||
    suffix === '7 days'
  ) {
    return 50
  }
  if (
    suffix === 'monthly' ||
    suffix === 'month' ||
    suffix === '30d' ||
    suffix === '30 days'
  ) {
    return 60
  }
  const dayMatch = /^(\d+)\s*d(ays?)?$/.exec(suffix)
  if (dayMatch) {
    const days = Number.parseInt(dayMatch[1]!, 10)
    if (days <= 1) return 40
    if (days <= 7) return 50
    return 60
  }
  return 80
}

function preferSnapshot(
  candidate: QuotaSnapshot,
  existing: QuotaSnapshot,
): boolean {
  const candidateFinite = Number.isFinite(candidate.utilization)
  const existingFinite = Number.isFinite(existing.utilization)
  if (candidateFinite && !existingFinite) return true
  if (!candidateFinite && existingFinite) return false
  if (
    candidateFinite &&
    existingFinite &&
    candidate.utilization !== existing.utilization
  ) {
    return candidate.utilization > existing.utilization
  }
  const candidateCaptured = Date.parse(candidate.capturedAt)
  const existingCaptured = Date.parse(existing.capturedAt)
  if (Number.isFinite(candidateCaptured) && Number.isFinite(existingCaptured)) {
    return candidateCaptured >= existingCaptured
  }
  return false
}

/**
 * Group quota snapshots by `model` (trimmed, or `''` when unlabeled),
 * deduplicating only truly identical `(model, windowLabel)` entries while
 * preserving every distinct model group and every distinct window label.
 */
export function groupQuotaSnapshots(
  snapshots: readonly QuotaSnapshot[],
): QuotaSnapshotGroup[] {
  const groupsByModel = new Map<
    string,
    {
      model: string
      firstIndex: number
      windows: Map<string, { snapshot: QuotaSnapshot; firstIndex: number }>
    }
  >()

  snapshots.forEach((snapshot, index) => {
    const model = snapshot.model?.trim() ?? ''
    const windowKey = snapshot.windowLabel?.trim() ?? ''
    let entry = groupsByModel.get(model)
    if (!entry) {
      entry = { model, firstIndex: index, windows: new Map() }
      groupsByModel.set(model, entry)
    }
    const existing = entry.windows.get(windowKey)
    if (!existing) {
      entry.windows.set(windowKey, { snapshot, firstIndex: index })
    } else if (preferSnapshot(snapshot, existing.snapshot)) {
      entry.windows.set(windowKey, {
        snapshot,
        firstIndex: existing.firstIndex,
      })
    }
  })

  return [...groupsByModel.values()]
    .sort((a, b) => {
      const rankDiff = modelGroupRank(a.model) - modelGroupRank(b.model)
      return rankDiff !== 0 ? rankDiff : a.firstIndex - b.firstIndex
    })
    .map((group) => ({
      model: group.model,
      snapshots: [...group.windows.values()]
        .sort((a, b) => {
          const rankDiff =
            windowLabelRank(a.snapshot.windowLabel) -
            windowLabelRank(b.snapshot.windowLabel)
          return rankDiff !== 0 ? rankDiff : a.firstIndex - b.firstIndex
        })
        .map((item) => item.snapshot),
    }))
}
