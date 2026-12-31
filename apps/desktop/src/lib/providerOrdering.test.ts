import { describe, expect, it } from 'vitest'
import {
  RETIRED_PROVIDER_IDS,
  compareProviderIds,
  compareProviderNames,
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
  displayName: string,
  installState: ProviderDescriptor['installState'] = 'installed',
): ProviderDescriptor {
  return {
    id,
    displayName,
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
  })

  it('compares provider IDs deterministically in case-insensitive alphabetical order', () => {
    const shuffled = [
      'zeta-cli',
      'opencode-cli',
      'Alpha-CLI',
      'vibe-cli',
      'deepseek-cli',
      'claude-code',
      'github-copilot',
      'grok-cli',
      'antigravity-cli',
      'codex-cli',
    ]
    expect([...shuffled].sort(compareProviderIds)).toEqual([
      'Alpha-CLI',
      'antigravity-cli',
      'claude-code',
      'codex-cli',
      'deepseek-cli',
      'github-copilot',
      'grok-cli',
      'opencode-cli',
      'vibe-cli',
      'zeta-cli',
    ])
  })

  it('compares provider names case-insensitively and tie-breaks by provider ID', () => {
    const items = [
      { id: 'vibe-cli', displayName: 'Mistral Vibe' },
      { id: 'claude-code', displayName: 'claude code' },
      { id: 'codex-b', displayName: 'Codex CLI' },
      { id: 'codex-a', displayName: 'codex cli' },
      { id: 'antigravity-cli', displayName: 'Antigravity CLI' },
    ]
    const sorted = [...items].sort((a, b) =>
      compareProviderNames(a.displayName, b.displayName, a.id, b.id),
    )
    expect(sorted.map((item) => item.id)).toEqual([
      'antigravity-cli',
      'claude-code',
      'codex-a',
      'codex-b',
      'vibe-cli',
    ])
  })

  it('sorts connected providers before installed-unconnected, and not-installed last, A-Z by displayName within each tier', () => {
    const providers = [
      provider('opencode-cli', 'OpenCode', 'not-installed'),
      provider('grok-cli', 'Grok Build', 'not-installed'),
      provider('codex-cli', 'Codex CLI', 'installed'),
      provider('vibe-cli', 'Mistral Vibe', 'not-installed'),
      provider('github-copilot', 'GitHub Copilot', 'installed'),
      provider('antigravity-cli', 'Antigravity CLI', 'installed'),
      provider('claude-code', 'Claude Code', 'installed'),
      provider('deepseek-cli', 'DeepSeek CLI', 'not-installed'),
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
      // Tier 0: connected (A-Z by displayName: Antigravity CLI, GitHub Copilot, Mistral Vibe)
      'antigravity-cli',
      'github-copilot',
      'vibe-cli',
      // Tier 1: installed, 0 stored accounts (A-Z by displayName: Claude Code, Codex CLI)
      'claude-code',
      'codex-cli',
      // Tier 2: not-installed, 0 stored accounts (A-Z by displayName: DeepSeek CLI, Grok Build, OpenCode)
      'deepseek-cli',
      'grok-cli',
      'opencode-cli',
    ])
  })

  it('sorts provider usages by headroom descending, then no-signal, then constrained, tie-breaking A-Z by displayName', () => {
    const nowMs = Date.parse('2026-12-31T00:00:00Z')
    const displayNames = new Map<string, string>([
      ['claude-code', 'Claude Code'],
      ['codex-cli', 'Codex CLI'],
      ['github-copilot', 'GitHub Copilot'],
      ['antigravity-cli', 'Antigravity CLI'],
      ['vibe-cli', 'Mistral Vibe'],
      ['deepseek-cli', 'DeepSeek CLI'],
      ['grok-cli', 'Grok Build'],
      ['opencode-cli', 'OpenCode'],
    ])
    const usages = [
      // Exhausted (Tier 2)
      providerUsage('opencode-cli', [
        usageRow('oc1', {
          eligibility: 'throttled',
          throttledUntil: new Date(nowMs + HOUR).toISOString(),
        }),
      ]),
      // Near limit (Tier 2)
      providerUsage('codex-cli', [
        usageRow('x1', {
          nearExhaustion: true,
          quota: [snapshot('x1', 0.94, nowMs)],
        }),
      ]),
      // Exhausted (Tier 2)
      providerUsage('claude-code', [
        usageRow('c1', {
          eligibility: 'exhausted',
          quota: [snapshot('c1', 1.0, nowMs)],
        }),
      ]),
      // No signal (Tier 1)
      providerUsage('github-copilot', [usageRow('gh1')]),
      // No signal (Tier 1, alphabetically before GitHub Copilot)
      providerUsage('antigravity-cli', [usageRow('agy1')]),
      // Eligible with 60% used -> 40% remaining (Tier 0)
      providerUsage('vibe-cli', [
        usageRow('v1', {
          quota: [snapshot('v1', 0.6, nowMs)],
        }),
      ]),
      // Eligible with 20% used (ties with deepseek-cli, loses A-Z displayName tie-breaker: DeepSeek CLI < Grok Build) (Tier 0)
      providerUsage('grok-cli', [
        usageRow('g1', {
          quota: [snapshot('g1', 0.2, nowMs)],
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
    ]

    const sorted = sortProviderUsages(usages, nowMs, displayNames)
    expect(sorted.map((u) => u.providerId)).toEqual([
      // Tier 0: 0.20 peak utilization (DeepSeek CLI before Grok Build A-Z)
      'deepseek-cli',
      'grok-cli',
      // Tier 0: 0.60 peak utilization
      'vibe-cli',
      // Tier 1: No signal (Antigravity CLI before GitHub Copilot A-Z)
      'antigravity-cli',
      'github-copilot',
      // Tier 2: Constrained (Claude Code, Codex CLI, OpenCode A-Z)
      'claude-code',
      'codex-cli',
      'opencode-cli',
    ])

    // Without displayNames map, falls back to alphabetical providerId tie-breaking
    // (where vibe-cli sorts after grok-cli, and displayNames can reorder Mistral Vibe vs OpenCode)
    const fallbackUsages = [
      providerUsage('vibe-cli', [usageRow('v1')]),
      providerUsage('opencode-cli', [usageRow('oc1')]),
    ]
    expect(
      sortProviderUsages(fallbackUsages, nowMs).map((u) => u.providerId),
    ).toEqual(['opencode-cli', 'vibe-cli'])
    expect(
      sortProviderUsages(fallbackUsages, nowMs, displayNames).map(
        (u) => u.providerId,
      ),
    ).toEqual(['vibe-cli', 'opencode-cli'])
  })
})
