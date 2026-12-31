import { partitionFreshSnapshots } from '@/lib/quotaExpiry'
import type {
  ProviderAccountList,
  ProviderAccountUsage,
  ProviderDescriptor,
  QuotaSnapshot,
  RankedAccountUsage,
} from '@/types'

/**
 * Providers retired from all active Desktop UI surfaces:
 * - `gemini-cli`: Google moved to Antigravity (`antigravity-cli`).
 * - `cursor`: acquired by SpaceX and unified into Grok Build (`grok-cli`).
 */
export const RETIRED_PROVIDER_IDS: ReadonlySet<string> = new Set([
  'gemini-cli',
  'cursor',
])

export function isRetiredProvider(providerId: string): boolean {
  return RETIRED_PROVIDER_IDS.has(providerId)
}

/**
 * Canonical tie-breaker priority for well-known providers:
 * daily coding agents first, experimental/less-common providers last.
 * Unknown IDs sort alphabetically after all known IDs.
 */
export const CANONICAL_PROVIDER_ORDER: readonly string[] = [
  'claude-code',
  'codex-cli',
  'antigravity-cli',
  'github-copilot',
  'grok-cli',
  'vibe-cli',
  'deepseek-cli',
  'opencode-cli',
]

const CANONICAL_RANK = new Map<string, number>(
  CANONICAL_PROVIDER_ORDER.map((id, index) => [id, index]),
)

const NEAR_EXHAUSTION_UTILIZATION = 0.9

export function compareProviderIds(a: string, b: string): number {
  const rankA = CANONICAL_RANK.get(a)
  const rankB = CANONICAL_RANK.get(b)
  if (rankA !== undefined && rankB !== undefined) {
    return rankA - rankB
  }
  if (rankA !== undefined) return -1
  if (rankB !== undefined) return 1
  return a < b ? -1 : a > b ? 1 : 0
}

function accountsTier(
  provider: ProviderDescriptor,
  listing: ProviderAccountList | undefined,
): number {
  const hasStoredAccount =
    listing?.accounts.some((account) => account.isStored) ?? false
  if (hasStoredAccount) return 0
  if (provider.installState === 'installed') return 1
  return 2
}

/**
 * Orders providers on the Accounts Credentials tab:
 * 1. Connected providers (>= 1 managed stored account), by canonical priority.
 * 2. Installed-but-unconnected providers, by canonical priority.
 * 3. Not-installed providers, by canonical priority.
 */
export function sortProvidersForAccounts(
  providers: readonly ProviderDescriptor[],
  listings: readonly ProviderAccountList[],
): ProviderDescriptor[] {
  const listingById = new Map<string, ProviderAccountList>(
    listings.map((listing) => [listing.providerId, listing]),
  )
  return [...providers].sort((a, b) => {
    const tierDiff =
      accountsTier(a, listingById.get(a.id)) -
      accountsTier(b, listingById.get(b.id))
    if (tierDiff !== 0) return tierDiff
    return compareProviderIds(a.id, b.id)
  })
}

function heldFraction(
  account: RankedAccountUsage,
  snapshot: QuotaSnapshot,
  nowMs: number,
): number {
  const basisPoints = (account.detail?.reservations ?? [])
    .filter(
      (hold) =>
        hold.unit === 'basis_points' &&
        hold.windowLabel === snapshot.windowLabel &&
        Date.parse(hold.expiresAt) > nowMs &&
        !(hold.resetsAt !== null && Date.parse(hold.resetsAt) <= nowMs),
    )
    .reduce((sum, hold) => sum + hold.amount, 0)
  return basisPoints / 10_000
}

function hasConfiguredCeiling(account: RankedAccountUsage): boolean {
  const limits = account.detail?.limits
  return (
    limits !== undefined &&
    limits !== null &&
    ((limits.hardThreshold ?? null) !== null ||
      (limits.reserveFloor ?? null) !== null)
  )
}

type AccountHeadroomState =
  | { kind: 'eligible-headroom'; peakUtilization: number }
  | { kind: 'no-signal' }
  | { kind: 'constrained' }

function classifyAccountForOrdering(
  account: RankedAccountUsage,
  nowMs: number,
): AccountHeadroomState {
  const throttleEnded =
    account.throttledUntil !== null &&
    Date.parse(account.throttledUntil) <= nowMs
  const { fresh } = partitionFreshSnapshots(account.quota, nowMs)
  const windowsReset = account.quota.length > 0 && fresh.length === 0

  if (account.eligibility === 'throttled' && !throttleEnded) {
    return { kind: 'constrained' }
  }

  const gated = hasConfiguredCeiling(account)
  if (windowsReset) {
    return gated ? { kind: 'constrained' } : { kind: 'no-signal' }
  }

  const cooldownEnded = throttleEnded && account.eligibility === 'throttled'
  if (cooldownEnded && account.quota.length === 0 && gated) {
    return { kind: 'constrained' }
  }

  const validFresh = fresh.filter(
    (snapshot) =>
      Number.isFinite(snapshot.utilization) && snapshot.utilization >= 0,
  )

  if (validFresh.length === 0) {
    if (
      account.eligibility === 'exhausted' ||
      account.eligibility === 'limit-reached' ||
      account.eligibility === 'limit-unverifiable' ||
      account.nearExhaustion
    ) {
      return { kind: 'constrained' }
    }
    return { kind: 'no-signal' }
  }

  let peakUtilization = -1
  for (const snapshot of validFresh) {
    const effective =
      snapshot.utilization + heldFraction(account, snapshot, nowMs)
    if (effective > peakUtilization) {
      peakUtilization = effective
    }
  }

  const backendBlocked =
    account.eligibility === 'limit-reached' ||
    account.eligibility === 'exhausted' ||
    account.nearExhaustion
  const hasHolds = (account.detail?.reservations ?? []).length > 0
  const recompute =
    cooldownEnded ||
    hasHolds ||
    (backendBlocked && fresh.length < account.quota.length)

  if (recompute) {
    if (
      (account.eligibility === 'exhausted' || cooldownEnded) &&
      peakUtilization >= 1
    ) {
      return { kind: 'constrained' }
    }
    const limits = account.detail?.limits
    const ceilings: number[] = []
    if (limits?.hardThreshold !== undefined) ceilings.push(limits.hardThreshold)
    if (limits?.reserveFloor !== undefined)
      ceilings.push(1 - limits.reserveFloor)
    if (ceilings.length > 0 && peakUtilization >= Math.min(...ceilings)) {
      return { kind: 'constrained' }
    }
    const nearThreshold = Math.min(
      limits?.softThreshold ?? NEAR_EXHAUSTION_UTILIZATION,
      NEAR_EXHAUSTION_UTILIZATION,
    )
    if (peakUtilization >= nearThreshold) {
      return { kind: 'constrained' }
    }
    return { kind: 'eligible-headroom', peakUtilization }
  }

  if (
    account.eligibility === 'exhausted' ||
    account.eligibility === 'limit-reached' ||
    account.eligibility === 'limit-unverifiable' ||
    account.nearExhaustion
  ) {
    return { kind: 'constrained' }
  }

  return { kind: 'eligible-headroom', peakUtilization }
}

function providerUsageSortKey(
  usage: ProviderAccountUsage,
  nowMs: number,
): { tier: number; bestPeakUtilization: number } {
  let bestPeakUtilization = Number.POSITIVE_INFINITY
  let hasNoSignal = false

  for (const account of usage.accounts) {
    const state = classifyAccountForOrdering(account, nowMs)
    if (state.kind === 'eligible-headroom') {
      if (state.peakUtilization < bestPeakUtilization) {
        bestPeakUtilization = state.peakUtilization
      }
    } else if (state.kind === 'no-signal') {
      hasNoSignal = true
    }
  }

  if (Number.isFinite(bestPeakUtilization)) {
    return { tier: 0, bestPeakUtilization }
  }
  if (hasNoSignal) {
    return { tier: 1, bestPeakUtilization: Number.POSITIVE_INFINITY }
  }
  return { tier: 2, bestPeakUtilization: Number.POSITIVE_INFINITY }
}

/**
 * Orders providers on usage surfaces:
 * 1. Providers with >= 1 eligible account with verified headroom, ordered by
 *    best available remaining quota descending (lowest best-account peak
 *    utilization first), with canonical priority tie-breaker.
 * 2. Providers with eligible accounts that currently have no verified signal,
 *    by canonical priority.
 * 3. Providers where all accounts are Near limit / Throttled / Limit reached /
 *    Exhausted / Limit unverifiable, by canonical priority.
 */
export function sortProviderUsages(
  usages: readonly ProviderAccountUsage[],
  nowMs: number = Date.now(),
): ProviderAccountUsage[] {
  const keyed = usages.map((usage) => ({
    usage,
    key: providerUsageSortKey(usage, nowMs),
  }))
  keyed.sort((a, b) => {
    if (a.key.tier !== b.key.tier) {
      return a.key.tier - b.key.tier
    }
    if (a.key.tier === 0) {
      const utilDiff = a.key.bestPeakUtilization - b.key.bestPeakUtilization
      if (utilDiff !== 0) return utilDiff
    }
    return compareProviderIds(a.usage.providerId, b.usage.providerId)
  })
  return keyed.map((entry) => entry.usage)
}
