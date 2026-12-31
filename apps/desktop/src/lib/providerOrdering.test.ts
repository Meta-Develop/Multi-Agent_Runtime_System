import { describe, expect, it } from 'vitest'
import {
  CANONICAL_PROVIDER_ORDER,
  RETIRED_PROVIDER_IDS,
  compareProviderIds,
  isRetiredProvider,
  sortProvidersForAccounts,
  sortProviderUsages,
} from '@/lib/providerOrdering'
import type {
  Account,
  ProviderAccountList,
  ProviderAccountUsage,
  ProviderDescriptor,
  QuotaSnapshot,
  RankedAccountUsage,
} from '@/types'

const HOUR = 3_600_000

function provider(
  id: string,
  installState: ProviderDescriptor['installState'] = 'installed',
): ProviderDescriptor {
  return {
    id,
    displayName: id,
    vendor: 'Vendor',
    authKinds: ['oauth'],
    maturity: 'supported',
    installState,
    capabilities: ['add-account'],
  }
}

function account(providerId: string, id: string, isStored = true): Account {
  return {
    id,
    providerId,
    label: id,
    maskedIdentity: null,
    authKind: 'oauth',
    isActive: false,
    isSelectedForLaunch: false,
    isStored,
    isIncomplete: false,
    expiresAt: null,
  }
}

function listing(providerId: string, accounts: Account[]): ProviderAccountList {
  return {
    providerId,
    accounts,
    outcome: { kind: 'listed' },
  }
}

function snapshot(
  accountId: string,
  utilization: number,
  nowMs: number,
  overrides: Partial<QuotaSnapshot> = {},
): QuotaSnapshot {
  return {
    accountId,
    model: null,
    utilization,
    windowLabel: '5h',
    resetsAt: new Date(nowMs + 2 * HOUR).toISOString(),
    capturedAt: new Date(nowMs - 60_000).toISOString(),
    source: 'api',
    ...overrides,
  }
}

function usageRow(
  accountId: string,
  overrides: Partial<RankedAccountUsage> = {},
): RankedAccountUsage {
  return {
    accountId,
    label: accountId,
    rank: 1,
    eligibility: 'eligible',
    nearExhaustion: false,
    isAutoSelected: false,
    isPinned: false,
    isSelected: false,
    throttledUntil: null,
    quota: [],
    refreshFailed: false,
    ...overrides,
  }
}

function providerUsage(
  providerId: string,
  accounts: RankedAccountUsage[],
): ProviderAccountUsage {
  return {
    providerId,
    selectionMode: 'auto',
    pinnedAccountId: null,
    autoSelectedAccountId: null,
    accounts,
  }
}

describe('providerOrdering', () => {
  it('marks gemini-cli and cursor as retired providers and keeps active providers visible', () => {
    expect(RETIRED_PROVIDER_IDS).toEqual(new Set(['gemini-cli', 'cursor']))
    expect(isRetiredProvider('gemini-cli')).toBe(true)
    expect(isRetiredProvider('cursor')).toBe(true)
    expect(isRetiredProvider('grok-cli')).toBe(false)
    expect(isRetiredProvider('opencode-cli')).toBe(false)
    expect(CANONICAL_PROVIDER_ORDER).not.toContain('gemini-cli')
    expect(CANONICAL_PROVIDER_ORDER).not.toContain('cursor')
    expect(CANONICAL_PROVIDER_ORDER).toContain('opencode-cli')
  })

  it('orders canonical provider IDs first and unknown IDs alphabetically after', () => {
    const shuffled = [
      'zeta-cli',
      'opencode-cli',
      'alpha-cli',
      'vibe-cli',
      'deepseek-cli',
      'claude-code',
      'github-copilot',
      'grok-cli',
      'antigravity-cli',
      'codex-cli',
    ]
    expect([...shuffled].sort(compareProviderIds)).toEqual([
      ...CANONICAL_PROVIDER_ORDER,
      'alpha-cli',
      'zeta-cli',
    ])
  })

  it('sorts connected providers before installed-unconnected, and not-installed last', () => {
    const providers = [
      provider('opencode-cli', 'not-installed'),
      provider('grok-cli', 'not-installed'),
      provider('claude-code', 'installed'),
      provider('vibe-cli', 'not-installed'),
      provider('github-copilot', 'installed'),
      provider('antigravity-cli', 'installed'),
      provider('codex-cli', 'installed'),
      provider('deepseek-cli', 'not-installed'),
    ]
    const listings = [
      // Connected via stored accounts
      listing('vibe-cli', [account('vibe-cli', 'v1', true)]),
      listing('github-copilot', [account('github-copilot', 'gh1', true)]),
      listing('antigravity-cli', [account('antigravity-cli', 'agy1', true)]),
      // Only an unmanaged on-disk row (isStored: false) does NOT count as connected
      listing('codex-cli', [account('codex-cli', 'codex-on-disk', false)]),
      listing('claude-code', []),
      listing('grok-cli', []),
      listing('deepseek-cli', []),
      listing('opencode-cli', []),
    ]

    const sorted = sortProvidersForAccounts(providers, listings)
    expect(sorted.map((p) => p.id)).toEqual([
      // Tier 0: connected (canonical order)
      'antigravity-cli',
      'github-copilot',
      'vibe-cli',
      // Tier 1: installed, 0 stored accounts (canonical order)
      'claude-code',
      'codex-cli',
      // Tier 2: not-installed, 0 stored accounts (canonical order)
      'grok-cli',
      'deepseek-cli',
      'opencode-cli',
    ])
  })

  it('sorts provider usages by headroom descending, then no-signal, then constrained', () => {
    const nowMs = Date.parse('2026-12-31T00:00:00Z')
    const usages = [
      // Exhausted (Tier 2)
      providerUsage('claude-code', [
        usageRow('c1', {
          eligibility: 'exhausted',
          quota: [snapshot('c1', 1.0, nowMs)],
        }),
      ]),
      // Near limit (Tier 2)
      providerUsage('codex-cli', [
        usageRow('x1', {
          nearExhaustion: true,
          quota: [snapshot('x1', 0.94, nowMs)],
        }),
      ]),
      // No signal (Tier 1)
      providerUsage('github-copilot', [usageRow('gh1')]),
      // No signal (Tier 1, earlier canonical rank than github-copilot)
      providerUsage('antigravity-cli', [usageRow('agy1')]),
      // Eligible with 60% used -> 40% remaining (Tier 0)
      providerUsage('vibe-cli', [
        usageRow('v1', {
          quota: [snapshot('v1', 0.6, nowMs)],
        }),
      ]),
      // Eligible with 20% used on best account (even though another is exhausted) -> 80% remaining (Tier 0)
      providerUsage('deepseek-cli', [
        usageRow('d1', {
          eligibility: 'exhausted',
          quota: [snapshot('d1', 1.0, nowMs)],
        }),
        usageRow('d2', {
          quota: [snapshot('d2', 0.2, nowMs)],
        }),
      ]),
      // Eligible with 20% used (ties with deepseek-cli, wins on canonical priority) (Tier 0)
      providerUsage('grok-cli', [
        usageRow('g1', {
          quota: [snapshot('g1', 0.2, nowMs)],
        }),
      ]),
      // Throttled (Tier 2)
      providerUsage('opencode-cli', [
        usageRow('oc1', {
          eligibility: 'throttled',
          throttledUntil: new Date(nowMs + HOUR).toISOString(),
        }),
      ]),
    ]

    const sorted = sortProviderUsages(usages, nowMs)
    expect(sorted.map((u) => u.providerId)).toEqual([
      // Tier 0: 0.20 peak utilization (grok-cli beats deepseek-cli on canonical tie-breaker)
      'grok-cli',
      'deepseek-cli',
      // Tier 0: 0.60 peak utilization
      'vibe-cli',
      // Tier 1: No signal (canonical order)
      'antigravity-cli',
      'github-copilot',
      // Tier 2: Constrained (canonical order)
      'claude-code',
      'codex-cli',
      'opencode-cli',
    ])
  })
})
