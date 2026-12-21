import {
  normalizeRegisteredIncarnation,
  snapshotExpiryMs,
} from '@/lib/quotaExpiry'
import type { SessionRun } from '@/lib/sessions'
import type { ProviderId, ProviderQuotaList } from '@/types'

export interface RuntimeShareSlice {
  id: string
  label: string
  count: number
  percent: number
}

export interface RuntimeSelectionSummary {
  totalRuns: number
  slices: RuntimeShareSlice[]
}

export interface ModelSelectionSummary {
  totalRuns: number
  observedRuns: number
  unobservedRuns: number
  /** Count of distinct (run, role, model) occurrences across process-observed roles. */
  totalOccurrences: number
  slices: RuntimeShareSlice[]
}

export interface RoleCostEntry {
  role: string
  observedCostRuns: number
  totalCostUsd: number | null
  observedTokenRuns: number
  totalTokens: bigint | null
  models: string[]
}

export interface CostAndTokenSummary {
  totalRuns: number
  observedCostRuns: number
  unobservedCostRuns: number
  observedTokenRuns: number
  unobservedTokenRuns: number
  completeUsageRuns: number
  incompleteUsageRuns: number
  unknownCompletenessRuns: number
  totalCostUsd: number | null
  totalTokens: bigint | null
  roleBreakdown: RoleCostEntry[]
}

export interface RunOutcomeBreakdown {
  totalRuns: number
  confirmedSucceeded: number
  failed: number
  exitedUnconfirmed: number
  running: number
  other: number
}

export interface ReviewOutcomeBreakdown {
  totalReviews: number
  qualifiedAccept: number
  qualifiedReject: number
  proceduralOrUnqualified: number
  truncatedEvidenceRuns: number
  observedEvidenceRuns: number
  unobservedEvidenceRuns: number
}

export interface QuotaUtilizationEntry {
  key: string
  providerId: ProviderId
  accountId: string
  accountIncarnation: string | null
  incarnationTag: string | null
  planLabel: string | null
  model: string | null
  windowLabel: string | null
  usedPercent: number
  remainingPercent: number
  resetsAt: string | null
  source: 'local-file' | 'api' | 'header'
}

export interface ProviderQuotaIssue {
  providerId: ProviderId
  kind: 'no-signal' | 'failed'
  message: string
}

export interface QuotaUtilizationSummary {
  entries: QuotaUtilizationEntry[]
  issues: ProviderQuotaIssue[]
}

export interface DonutSegment {
  id: string
  label: string
  count: number
  percent: number
  dashArray: string
  dashOffset: number
}

/**
 * Aggregate observed runtimes across runs without fabricating unobserved values.
 * Null or blank runtimes are grouped under `"unobserved"`.
 */
export function computeRuntimeSelectionShare(
  runs: readonly SessionRun[],
): RuntimeSelectionSummary {
  const counts = new Map<string, number>()
  for (const run of runs) {
    const raw = run.mars?.runtime?.trim()
    const key = raw ? raw : 'unobserved'
    counts.set(key, (counts.get(key) ?? 0) + 1)
  }
  const totalRuns = runs.length
  const slices: RuntimeShareSlice[] = Array.from(counts.entries())
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .map(([id, count]) => ({
      id,
      label: id === 'unobserved' ? 'Unobserved runtime' : id,
      count,
      percent: totalRuns > 0 ? Math.round((count / totalRuns) * 1000) / 10 : 0,
    }))
  return {
    totalRuns,
    slices,
  }
}

/**
 * Aggregate concrete model participation across finalized runs with
 * process-observed role telemetry. Each distinct `(run, role, model)` tuple
 * is counted once because the producer deduplicates per-role models.
 */
export function computeModelSelectionShare(
  runs: readonly SessionRun[],
): ModelSelectionSummary {
  const counts = new Map<string, number>()
  let observedRuns = 0
  let totalOccurrences = 0

  for (const run of runs) {
    const roles = run.mars?.telemetry?.roles
    if (!roles) continue
    let runObserved = false
    for (const entry of Object.values(roles)) {
      const uniqueModels = new Set(
        entry.models.map((m) => m.trim()).filter((m) => m.length > 0),
      )
      for (const model of uniqueModels) {
        counts.set(model, (counts.get(model) ?? 0) + 1)
        totalOccurrences += 1
        runObserved = true
      }
    }
    if (runObserved) {
      observedRuns += 1
    }
  }

  const slices: RuntimeShareSlice[] = Array.from(counts.entries())
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .map(([id, count]) => ({
      id,
      label: id,
      count,
      percent:
        totalOccurrences > 0
          ? Math.round((count / totalOccurrences) * 1000) / 10
          : 0,
    }))

  return {
    totalRuns: runs.length,
    observedRuns,
    unobservedRuns: runs.length - observedRuns,
    totalOccurrences,
    slices,
  }
}

const DECIMAL_TOKEN_COUNT = /^(0|[1-9][0-9]*)$/

function parseNonNegTokenCount(
  value: string | null | undefined,
): bigint | null {
  if (typeof value !== 'string' || !DECIMAL_TOKEN_COUNT.test(value)) {
    return null
  }
  return BigInt(value)
}

/**
 * Aggregate observed run-level API-equivalent cost, token usage, and
 * completeness independently. Withheld run-level costs are never reconstructed
 * from per-role costs, and unobserved totals stay `null` rather than `0`.
 */
export function computeCostAndTokenSummary(
  runs: readonly SessionRun[],
): CostAndTokenSummary {
  let observedCostRuns = 0
  let observedTokenRuns = 0
  let completeUsageRuns = 0
  let incompleteUsageRuns = 0
  let unknownCompletenessRuns = 0
  let costSum = 0
  let tokenSum = 0n

  const roleMap = new Map<
    string,
    {
      observedCostRuns: number
      costSum: number
      observedTokenRuns: number
      tokenSum: bigint
      models: Set<string>
    }
  >()

  for (const run of runs) {
    const tel = run.mars?.telemetry
    if (!tel) {
      unknownCompletenessRuns += 1
      continue
    }

    if (
      typeof tel.total_cost_usd === 'number' &&
      Number.isFinite(tel.total_cost_usd) &&
      tel.total_cost_usd >= 0
    ) {
      observedCostRuns += 1
      costSum += tel.total_cost_usd
    }

    const runTokens = parseNonNegTokenCount(tel.total_tokens)
    if (runTokens !== null) {
      observedTokenRuns += 1
      tokenSum += runTokens
    }

    if (tel.usage_complete === true) {
      completeUsageRuns += 1
    } else if (tel.usage_complete === false) {
      incompleteUsageRuns += 1
    } else {
      unknownCompletenessRuns += 1
    }

    for (const [role, entry] of Object.entries(tel.roles)) {
      let agg = roleMap.get(role)
      if (!agg) {
        agg = {
          observedCostRuns: 0,
          costSum: 0,
          observedTokenRuns: 0,
          tokenSum: 0n,
          models: new Set<string>(),
        }
        roleMap.set(role, agg)
      }
      if (
        typeof entry.cost_usd === 'number' &&
        Number.isFinite(entry.cost_usd) &&
        entry.cost_usd >= 0
      ) {
        agg.observedCostRuns += 1
        agg.costSum += entry.cost_usd
      }
      const roleTokens = parseNonNegTokenCount(entry.total_tokens)
      if (roleTokens !== null) {
        agg.observedTokenRuns += 1
        agg.tokenSum += roleTokens
      }
      for (const m of entry.models) {
        if (m.trim()) agg.models.add(m.trim())
      }
    }
  }

  const roleBreakdown: RoleCostEntry[] = Array.from(roleMap.entries())
    .map(([role, agg]) => ({
      role,
      observedCostRuns: agg.observedCostRuns,
      totalCostUsd: agg.observedCostRuns > 0 ? agg.costSum : null,
      observedTokenRuns: agg.observedTokenRuns,
      totalTokens: agg.observedTokenRuns > 0 ? agg.tokenSum : null,
      models: Array.from(agg.models).sort((a, b) => a.localeCompare(b)),
    }))
    .sort((a, b) => {
      if (a.totalCostUsd !== null && b.totalCostUsd !== null) {
        if (b.totalCostUsd !== a.totalCostUsd) {
          return b.totalCostUsd > a.totalCostUsd ? 1 : -1
        }
      } else if (a.totalCostUsd !== null) {
        return -1
      } else if (b.totalCostUsd !== null) {
        return 1
      }
      if (a.totalTokens !== null && b.totalTokens !== null) {
        if (b.totalTokens !== a.totalTokens) {
          return b.totalTokens > a.totalTokens ? 1 : -1
        }
      } else if (a.totalTokens !== null) {
        return -1
      } else if (b.totalTokens !== null) {
        return 1
      }
      return a.role.localeCompare(b.role)
    })

  return {
    totalRuns: runs.length,
    observedCostRuns,
    unobservedCostRuns: runs.length - observedCostRuns,
    observedTokenRuns,
    unobservedTokenRuns: runs.length - observedTokenRuns,
    completeUsageRuns,
    incompleteUsageRuns,
    unknownCompletenessRuns,
    totalCostUsd: observedCostRuns > 0 ? costSum : null,
    totalTokens: observedTokenRuns > 0 ? tokenSum : null,
    roleBreakdown,
  }
}

/**
 * Compute mutually exclusive run outcome buckets and independent review totals.
 * Truncated evidence runs are counted separately from review totals.
 */
export function computeRunAndReviewOutcomes(runs: readonly SessionRun[]): {
  runs: RunOutcomeBreakdown
  reviews: ReviewOutcomeBreakdown
} {
  let confirmedSucceeded = 0
  let failed = 0
  let exitedUnconfirmed = 0
  let running = 0
  let other = 0

  let totalReviews = 0
  let qualifiedAccept = 0
  let qualifiedReject = 0
  let proceduralOrUnqualified = 0
  let truncatedEvidenceRuns = 0
  let observedEvidenceRuns = 0
  let unobservedEvidenceRuns = 0

  for (const run of runs) {
    // Mutually exclusive classification:
    // 1. Confirmed failure (state === 'failed' or source_report_success === false)
    // 2. Confirmed success (source_report_success === true)
    // 3. Running (state === 'running' and not terminal)
    // 4. Exited without confirmed success (state === 'exited')
    // 5. Other (stopped, unknown, etc.)
    if (run.state === 'failed' || run.mars?.source_report_success === false) {
      failed += 1
    } else if (run.mars?.source_report_success === true) {
      confirmedSucceeded += 1
    } else if (run.state === 'running' && !run.terminal) {
      running += 1
    } else if (run.state === 'exited') {
      exitedUnconfirmed += 1
    } else {
      other += 1
    }

    const evidence = run.mars?.operator_evidence
    if (evidence) {
      observedEvidenceRuns += 1
      if (evidence.truncated) {
        truncatedEvidenceRuns += 1
      }
      for (const review of evidence.independent_review) {
        totalReviews += 1
        if (review.qualified && review.outcome === 'accept') {
          qualifiedAccept += 1
        } else if (review.qualified && review.outcome === 'reject') {
          qualifiedReject += 1
        } else {
          proceduralOrUnqualified += 1
        }
      }
    } else {
      unobservedEvidenceRuns += 1
    }
  }

  return {
    runs: {
      totalRuns: runs.length,
      confirmedSucceeded,
      failed,
      exitedUnconfirmed,
      running,
      other,
    },
    reviews: {
      totalReviews,
      qualifiedAccept,
      qualifiedReject,
      proceduralOrUnqualified,
      truncatedEvidenceRuns,
      observedEvidenceRuns,
      unobservedEvidenceRuns,
    },
  }
}

/**
 * Project provider quota lists into sorted utilization bars plus honest
 * `no-signal` and `failed` provider notices.
 */
/**
 * Summarize provider quota lists into sortable utilization entries and explicit
 * no-signal / failed diagnostics without fabricating zero-usage bars.
 *
 * Excludes expired or out-of-range snapshots (`FR-5`, `NFR-8`), distinguishes
 * entries by `(providerId, accountId, accountIncarnation, model, window)`, and
 * attaches `planLabel` only to its verified owner account.
 */
export function computeQuotaUtilizationSummary(
  quotaLists: readonly ProviderQuotaList[],
  nowMs = Date.now(),
): QuotaUtilizationSummary {
  const entries: QuotaUtilizationEntry[] = []
  const issues: ProviderQuotaIssue[] = []

  for (const provider of quotaLists) {
    if (provider.outcome.kind === 'no-signal') {
      issues.push({
        providerId: provider.providerId,
        kind: 'no-signal',
        message: 'No quota signal observed for this provider.',
      })
      continue
    }
    if (provider.outcome.kind === 'failed') {
      issues.push({
        providerId: provider.providerId,
        kind: 'failed',
        message: provider.outcome.error.message,
      })
      continue
    }
    const freshSnapshots = provider.snapshots.filter((snap) => {
      if (
        !Number.isFinite(snap.utilization) ||
        snap.utilization < 0 ||
        snap.utilization > 1
      ) {
        return false
      }
      const expiryMs = snapshotExpiryMs(snap)
      return Number.isFinite(expiryMs) && expiryMs > nowMs
    })
    const distinctOwners = new Set(
      provider.snapshots.map(
        (snap) =>
          `${snap.accountId}\0${normalizeRegisteredIncarnation(snap.accountIncarnation) ?? ''}`,
      ),
    )
    const planOwnerInc = normalizeRegisteredIncarnation(
      provider.planAccountIncarnation,
    )
    const incarnationsByAccount = new Map<string, Set<string | null>>()
    for (const snap of freshSnapshots) {
      const snapInc = normalizeRegisteredIncarnation(snap.accountIncarnation)
      const set = incarnationsByAccount.get(snap.accountId) ?? new Set()
      set.add(snapInc)
      incarnationsByAccount.set(snap.accountId, set)
    }
    const tagsByAccount = new Map<string, Map<string | null, string>>()
    for (const [accountId, incSet] of incarnationsByAccount.entries()) {
      if (incSet.size > 1) {
        tagsByAccount.set(accountId, buildIncarnationTags(incSet))
      }
    }
    freshSnapshots.forEach((snap, idx) => {
      const snapInc = normalizeRegisteredIncarnation(snap.accountIncarnation)
      const incarnationTag =
        tagsByAccount.get(snap.accountId)?.get(snapInc) ?? null
      const planLabel =
        provider.planLabel === null
          ? null
          : provider.planAccountId !== undefined &&
              provider.planAccountId !== null
            ? snap.accountId === provider.planAccountId &&
              snapInc === planOwnerInc
              ? provider.planLabel
              : null
            : snapInc === null && distinctOwners.size === 1
              ? provider.planLabel
              : null
      const usedPercent = Math.round(snap.utilization * 1000) / 10
      const remainingPercent = Math.round((100 - usedPercent) * 10) / 10
      entries.push({
        key: `${provider.providerId}:${snap.accountId}:${snapInc ?? 'ambient'}:${snap.model ?? 'default'}:${snap.windowLabel ?? idx}:${idx}`,
        providerId: provider.providerId,
        accountId: snap.accountId,
        accountIncarnation: snapInc,
        incarnationTag,
        planLabel,
        model: snap.model,
        windowLabel: snap.windowLabel,
        usedPercent,
        remainingPercent,
        resetsAt: snap.resetsAt,
        source: snap.source,
      })
    })
  }

  // Sort highest utilization first, then soonest known reset (UTC epoch ms), then deterministic key.
  entries.sort((a, b) => {
    if (b.usedPercent !== a.usedPercent) return b.usedPercent - a.usedPercent
    const aMs = a.resetsAt ? Date.parse(a.resetsAt) : Number.NaN
    const bMs = b.resetsAt ? Date.parse(b.resetsAt) : Number.NaN
    const aValid = Number.isFinite(aMs)
    const bValid = Number.isFinite(bMs)
    if (aValid && bValid && aMs !== bMs) {
      return aMs - bMs
    }
    if (aValid && !bValid) return -1
    if (!aValid && bValid) return 1
    if (a.resetsAt && b.resetsAt && a.resetsAt !== b.resetsAt) {
      return a.resetsAt.localeCompare(b.resetsAt)
    }
    if (a.resetsAt && !b.resetsAt) return -1
    if (!a.resetsAt && b.resetsAt) return 1
    return a.key.localeCompare(b.key)
  })

  return { entries, issues }
}

function formatShortIncarnation(incarnation: string | null): string {
  if (incarnation === null) return 'unregistered'
  for (const prefix of ['legacy:', 'ambient:']) {
    if (incarnation.startsWith(prefix)) {
      const rest = incarnation.slice(prefix.length)
      return `${prefix}${rest.slice(0, 8)}`
    }
  }
  return incarnation.length <= 12
    ? `#${incarnation}`
    : `#${incarnation.slice(0, 8)}`
}

function buildIncarnationTags(
  incarnations: ReadonlySet<string | null>,
): Map<string | null, string> {
  const tags = new Map<string | null, string>()
  const counts = new Map<string, number>()
  for (const inc of incarnations) {
    const tag = formatShortIncarnation(inc)
    tags.set(inc, tag)
    counts.set(tag, (counts.get(tag) ?? 0) + 1)
  }
  // Disambiguate any prefix collision with a short non-secret tail slice.
  for (const inc of incarnations) {
    const current = tags.get(inc)
    if (
      inc !== null &&
      current !== undefined &&
      (counts.get(current) ?? 0) > 1
    ) {
      tags.set(inc, `#${inc.slice(0, 6)}…${inc.slice(-4)}`)
    }
  }
  return tags
}

/**
 * Compute deterministic SVG donut stroke-dasharray/dashoffset segments for a
 * circle of radius `radius`.
 */
export function computeDonutSegments(
  slices: readonly RuntimeShareSlice[],
  radius = 40,
): DonutSegment[] {
  const total = slices.reduce((sum, s) => sum + s.count, 0)
  if (total <= 0) return []
  const circumference = 2 * Math.PI * radius
  let consumed = 0
  return slices.map((slice) => {
    const fraction = slice.count / total
    const length = fraction * circumference
    const segment: DonutSegment = {
      id: slice.id,
      label: slice.label,
      count: slice.count,
      percent: slice.percent,
      dashArray: `${length.toFixed(2)} ${(circumference - length).toFixed(2)}`,
      dashOffset: Number((-consumed).toFixed(2)),
    }
    consumed += length
    return segment
  })
}
