import { describe, expect, it } from 'vitest'
import {
  computeCostAndTokenSummary,
  computeDonutSegments,
  computeModelSelectionShare,
  computeQuotaUtilizationSummary,
  computeRunAndReviewOutcomes,
  computeRuntimeSelectionShare,
} from '@/lib/analytics'
import type { SessionRun } from '@/lib/sessions'
import type { ProviderQuotaList } from '@/types'

function makeRun(id: string, overrides: Partial<SessionRun> = {}): SessionRun {
  return {
    run_id: id,
    kind: 'task',
    attempt: 1,
    state: 'exited',
    terminal: true,
    mars: {
      available: true,
      runtime: 'codex',
      source_report_success: true,
      operator_evidence: null,
    },
    ...overrides,
  }
}

describe('analytics pure helpers', () => {
  it('computes runtime selection share with honest unobserved grouping', () => {
    const empty = computeRuntimeSelectionShare([])
    expect(empty.totalRuns).toBe(0)
    expect(empty.slices).toEqual([])

    const summary = computeRuntimeSelectionShare([
      makeRun('r1', { mars: { available: true, runtime: 'codex' } }),
      makeRun('r2', { mars: { available: true, runtime: 'codex' } }),
      makeRun('r3', { mars: { available: true, runtime: 'claude-code' } }),
      makeRun('r4', { mars: { available: false, runtime: null } }),
    ])
    expect(summary.totalRuns).toBe(4)
    expect(summary.slices).toEqual([
      { id: 'codex', label: 'codex', count: 2, percent: 50 },
      { id: 'claude-code', label: 'claude-code', count: 1, percent: 25 },
      { id: 'unobserved', label: 'Unobserved runtime', count: 1, percent: 25 },
    ])

    const segments = computeDonutSegments(summary.slices, 40)
    expect(segments).toHaveLength(3)
    expect(segments[0]?.dashOffset).toBe(0)
    expect(segments[1]?.dashOffset).toBeLessThan(0)
  })

  it('classifies run outcomes into mutually exclusive buckets and separates review qualification and truncation', () => {
    const result = computeRunAndReviewOutcomes([
      makeRun('ok', {
        state: 'exited',
        terminal: true,
        mars: {
          available: true,
          runtime: 'codex',
          source_report_success: true,
          operator_evidence: {
            version: 1,
            progress: null,
            truncated: false,
            independent_review: [
              {
                assignment_id: 'a1',
                auditor_id: 'aud-1',
                qualified: true,
                status: 'done',
                rejection_kind: null,
                outcome: 'accept',
              },
              {
                assignment_id: 'a2',
                auditor_id: 'aud-2',
                qualified: false,
                status: 'done',
                rejection_kind: null,
                outcome: 'accept',
              },
            ],
          },
        },
      }),
      makeRun('unconfirmed-exit', {
        state: 'exited',
        terminal: true,
        mars: {
          available: true,
          runtime: 'codex',
          source_report_success: null,
          operator_evidence: {
            version: 1,
            progress: null,
            truncated: true,
            independent_review: [
              {
                assignment_id: 'a3',
                auditor_id: 'aud-3',
                qualified: true,
                status: 'done',
                rejection_kind: 'implementation_defect',
                outcome: 'reject',
              },
              {
                assignment_id: 'a4',
                auditor_id: 'aud-4',
                qualified: true,
                status: 'failed',
                rejection_kind: null,
                outcome: 'procedural_failure',
              },
              {
                assignment_id: 'a5',
                auditor_id: 'aud-5',
                qualified: true,
                status: 'pending',
                rejection_kind: null,
                outcome: null,
              },
            ],
          },
        },
      }),
      makeRun('failed-report', {
        state: 'exited',
        terminal: true,
        mars: {
          available: true,
          runtime: 'codex',
          source_report_success: false,
        },
      }),
      makeRun('active', {
        state: 'running',
        terminal: false,
        mars: {
          available: true,
          runtime: 'codex',
          source_report_success: null,
        },
      }),
      makeRun('stopped', {
        state: 'stopped',
        terminal: true,
        mars: {
          available: true,
          runtime: 'codex',
          source_report_success: null,
        },
      }),
    ])

    expect(result.runs).toEqual({
      totalRuns: 5,
      confirmedSucceeded: 1,
      failed: 1,
      exitedUnconfirmed: 1,
      running: 1,
      other: 1,
    })
    expect(
      result.runs.confirmedSucceeded +
        result.runs.failed +
        result.runs.exitedUnconfirmed +
        result.runs.running +
        result.runs.other,
    ).toBe(result.runs.totalRuns)

    expect(result.reviews).toEqual({
      totalReviews: 5,
      qualifiedAccept: 1,
      qualifiedReject: 1,
      proceduralOrUnqualified: 3,
      truncatedEvidenceRuns: 1,
      observedEvidenceRuns: 2,
      unobservedEvidenceRuns: 3,
    })
  })

  it('orders equal-utilization quota resets by actual UTC instant across timezone offsets', () => {
    const quota: ProviderQuotaList[] = [
      {
        providerId: 'codex',
        planLabel: 'Plus',
        outcome: { kind: 'available' },
        snapshots: [
          {
            accountId: 'acc-1',
            model: 'utc-later',
            utilization: 0.5,
            windowLabel: '5h',
            resetsAt: '2026-12-18T02:00:00Z',
            capturedAt: '2026-12-18T00:00:00Z',
            source: 'api',
          },
          {
            accountId: 'acc-2',
            model: 'jst-sooner',
            utilization: 0.5,
            windowLabel: '5h',
            resetsAt: '2026-12-18T10:00:00+09:00', // 01:00:00Z
            capturedAt: '2026-12-18T00:00:00Z',
            source: 'api',
          },
        ],
      },
    ]

    const summary = computeQuotaUtilizationSummary(
      quota,
      Date.parse('2026-12-18T00:05:00Z'),
    )
    expect(summary.entries.map((entry) => entry.model)).toEqual([
      'jst-sooner',
      'utc-later',
    ])
    // Distinct accounts with identical windows must produce unique keys and
    // must not share an unowned provider-wide plan label.
    expect(new Set(summary.entries.map((entry) => entry.key)).size).toBe(2)
    expect(summary.entries.every((entry) => entry.planLabel === null)).toBe(
      true,
    )
    // Expiring one account's snapshot must not reassign an ownerless plan label
    // to the remaining account.
    const afterOneExpired = computeQuotaUtilizationSummary(
      quota,
      Date.parse('2026-12-18T01:30:00Z'),
    )
    expect(afterOneExpired.entries).toHaveLength(1)
    expect(afterOneExpired.entries[0]?.planLabel).toBeNull()
  })

  it('attributes planLabel only to its explicit owner and drops expired snapshots', () => {
    const quota: ProviderQuotaList[] = [
      {
        providerId: 'codex-cli',
        planLabel: 'Pro',
        planAccountId: 'work',
        planAccountIncarnation: 'inc-work-2',
        outcome: { kind: 'available' },
        snapshots: [
          {
            accountId: 'work',
            accountIncarnation: 'inc-work-2',
            model: 'gpt-5',
            utilization: 0.4,
            windowLabel: '5h',
            resetsAt: '2026-12-20T05:00:00Z',
            capturedAt: '2026-12-20T00:00:00Z',
            source: 'api',
          },
          {
            accountId: 'personal',
            accountIncarnation: 'inc-personal-1',
            model: 'gpt-5',
            utilization: 0.2,
            windowLabel: '5h',
            resetsAt: '2026-12-20T05:00:00Z',
            capturedAt: '2026-12-20T00:00:00Z',
            source: 'api',
          },
          {
            accountId: 'expired',
            accountIncarnation: 'inc-expired-1',
            model: 'gpt-5',
            utilization: 0.9,
            windowLabel: '5h',
            resetsAt: '2026-12-19T23:59:00Z',
            capturedAt: '2026-12-19T19:00:00Z',
            source: 'api',
          },
        ],
      },
    ]

    const summary = computeQuotaUtilizationSummary(
      quota,
      Date.parse('2026-12-20T00:05:00Z'),
    )
    expect(summary.entries).toHaveLength(2)
    expect(summary.entries[0]?.accountId).toBe('work')
    expect(summary.entries[0]?.planLabel).toBe('Pro')
    expect(summary.entries[1]?.accountId).toBe('personal')
    expect(summary.entries[1]?.planLabel).toBeNull()
    expect(summary.entries[0]?.key).not.toBe(summary.entries[1]?.key)
  })

  it('distinguishes colliding same-ID incarnations and requires explicit plan ownership for incarnation-bearing rows', () => {
    const quota: ProviderQuotaList[] = [
      {
        providerId: 'codex-cli',
        planLabel: 'Pro',
        planAccountId: 'work',
        planAccountIncarnation: 'inc-work-2',
        outcome: { kind: 'available' },
        snapshots: [
          {
            accountId: 'work',
            accountIncarnation: 'inc-work-1',
            model: 'gpt-5',
            utilization: 0.7,
            windowLabel: '5h',
            resetsAt: '2026-12-20T05:00:00Z',
            capturedAt: '2026-12-20T00:00:00Z',
            source: 'api',
          },
          {
            accountId: 'work',
            accountIncarnation: 'inc-work-2',
            model: 'gpt-5',
            utilization: 0.3,
            windowLabel: '5h',
            resetsAt: '2026-12-20T05:00:00Z',
            capturedAt: '2026-12-20T00:00:00Z',
            source: 'api',
          },
        ],
      },
      {
        providerId: 'claude-code',
        planLabel: 'Max',
        // Missing explicit planAccountId on an incarnation-bearing observation must fail closed.
        outcome: { kind: 'available' },
        snapshots: [
          {
            accountId: 'solo',
            accountIncarnation: 'ambient:0123456789abcdef',
            model: 'claude-sonnet',
            utilization: 0.2,
            windowLabel: '5h',
            resetsAt: '2026-12-20T05:00:00Z',
            capturedAt: '2026-12-20T00:00:00Z',
            source: 'header',
          },
        ],
      },
    ]

    const summary = computeQuotaUtilizationSummary(
      quota,
      Date.parse('2026-12-20T00:05:00Z'),
    )
    expect(summary.entries).toHaveLength(3)
    const oldWork = summary.entries.find(
      (entry) => entry.accountIncarnation === 'inc-work-1',
    )
    const newWork = summary.entries.find(
      (entry) => entry.accountIncarnation === 'inc-work-2',
    )
    const solo = summary.entries.find((entry) => entry.accountId === 'solo')

    expect(oldWork?.incarnationTag).toBe('#inc-work-1')
    expect(newWork?.incarnationTag).toBe('#inc-work-2')
    expect(oldWork?.planLabel).toBeNull()
    expect(newWork?.planLabel).toBe('Pro')
    expect(solo?.incarnationTag).toBeNull()
    expect(solo?.planLabel).toBeNull()
  })

  it('counts distinct (run, role, model) occurrences across process-observed roles without fabricating unobserved runs', () => {
    const summary = computeModelSelectionShare([
      makeRun('r1', {
        mars: {
          available: true,
          runtime: 'codex',
          telemetry: {
            models: ['gpt-5.4-mini', 'gpt-6.3-astra'],
            roles: {
              worker: {
                models: ['gpt-6.3-astra', 'gpt-5.4-mini', 'gpt-6.3-astra'],
                cost_usd: 0.3,
                total_tokens: '900',
              },
              auditor: {
                models: ['gpt-6.3-astra'],
                cost_usd: 0.1,
                total_tokens: '300',
              },
            },
            total_cost_usd: 0.4,
            total_tokens: '1200',
            input_tokens: '900',
            output_tokens: '300',
            usage_complete: true,
          },
        },
      }),
      makeRun('r2', {
        mars: { available: true, runtime: 'codex' },
      }),
    ])

    // r1 has (worker, gpt-6.3-astra), (worker, gpt-5.4-mini), (auditor, gpt-6.3-astra) = 3 occurrences
    expect(summary.totalRuns).toBe(2)
    expect(summary.observedRuns).toBe(1)
    expect(summary.unobservedRuns).toBe(1)
    expect(summary.totalOccurrences).toBe(3)
    expect(summary.slices).toEqual([
      { id: 'gpt-6.3-astra', label: 'gpt-6.3-astra', count: 2, percent: 66.7 },
      { id: 'gpt-5.4-mini', label: 'gpt-5.4-mini', count: 1, percent: 33.3 },
    ])
  })

  it('tracks cost, token, and completeness coverage independently without reconstructing withheld aggregate cost', () => {
    // Run with observed tokens + withheld aggregate cost + role cost present
    const withheldCost = computeCostAndTokenSummary([
      makeRun('withheld', {
        mars: {
          available: true,
          runtime: 'codex',
          telemetry: {
            models: ['gpt-6.3-astra'],
            roles: {
              worker: {
                models: ['gpt-6.3-astra'],
                cost_usd: 0.25,
                total_tokens: '1000',
              },
            },
            total_cost_usd: null,
            total_tokens: '1000',
            input_tokens: '700',
            output_tokens: '300',
            usage_complete: false,
          },
        },
      }),
      makeRun('unknown-comp', {
        mars: {
          available: true,
          runtime: 'codex',
          telemetry: {
            models: [],
            roles: {},
            total_cost_usd: null,
            total_tokens: null,
            input_tokens: null,
            output_tokens: null,
            usage_complete: null,
          },
        },
      }),
    ])

    expect(withheldCost.observedCostRuns).toBe(0)
    expect(withheldCost.unobservedCostRuns).toBe(2)
    expect(withheldCost.totalCostUsd).toBeNull()
    expect(withheldCost.observedTokenRuns).toBe(1)
    expect(withheldCost.totalTokens).toBe(1000n)
    expect(withheldCost.completeUsageRuns).toBe(0)
    expect(withheldCost.incompleteUsageRuns).toBe(1)
    expect(withheldCost.unknownCompletenessRuns).toBe(1)
    expect(withheldCost.roleBreakdown).toEqual([
      {
        role: 'worker',
        observedCostRuns: 1,
        totalCostUsd: 0.25,
        observedTokenRuns: 1,
        totalTokens: 1000n,
        models: ['gpt-6.3-astra'],
      },
    ])

    // Genuine observed $0.00 cost stays numeric 0, distinct from null
    const zeroCost = computeCostAndTokenSummary([
      makeRun('zero', {
        mars: {
          available: true,
          runtime: 'codex',
          telemetry: {
            models: ['local-model'],
            roles: {},
            total_cost_usd: 0,
            total_tokens: '50',
            input_tokens: '30',
            output_tokens: '20',
            usage_complete: true,
          },
        },
      }),
    ])
    expect(zeroCost.observedCostRuns).toBe(1)
    expect(zeroCost.totalCostUsd).toBe(0)
    expect(zeroCost.totalTokens).toBe(50n)
    expect(zeroCost.completeUsageRuns).toBe(1)

    // Exact BigInt token summation above Number.MAX_SAFE_INTEGER and unrounded positive/large costs
    const precision = computeCostAndTokenSummary([
      makeRun('p1', {
        mars: {
          available: true,
          runtime: 'codex',
          telemetry: {
            models: ['gpt-6.3-astra'],
            roles: {
              worker: {
                models: ['gpt-6.3-astra'],
                cost_usd: 0.0000004,
                total_tokens: '9007199254740991',
              },
            },
            total_cost_usd: 0.0000004,
            total_tokens: '9007199254740991',
            input_tokens: '9007199254740991',
            output_tokens: '0',
            usage_complete: true,
          },
        },
      }),
      makeRun('p2', {
        mars: {
          available: true,
          runtime: 'codex',
          telemetry: {
            models: ['gpt-6.3-astra'],
            roles: {
              worker: {
                models: ['gpt-6.3-astra'],
                cost_usd: 0,
                total_tokens: '2',
              },
            },
            total_cost_usd: 0,
            total_tokens: '2',
            input_tokens: '2',
            output_tokens: '0',
            usage_complete: true,
          },
        },
      }),
    ])
    expect(precision.totalTokens).toBe(9007199254740993n)
    expect(precision.roleBreakdown[0]?.totalTokens).toBe(9007199254740993n)
    expect(precision.totalCostUsd).toBe(0.0000004)
    expect(precision.roleBreakdown[0]?.totalCostUsd).toBe(0.0000004)

    // Large finite costs stay finite rather than overflowing via * 1e6 rounding
    const largeCost = computeCostAndTokenSummary([
      makeRun('large', {
        mars: {
          available: true,
          runtime: 'codex',
          telemetry: {
            models: ['gpt-6.3-astra'],
            roles: {},
            total_cost_usd: 1e303,
            total_tokens: '9007199254740993',
            input_tokens: null,
            output_tokens: null,
            usage_complete: true,
          },
        },
      }),
    ])
    expect(largeCost.totalCostUsd).toBe(1e303)
    expect(largeCost.totalTokens).toBe(9007199254740993n)
  })

  it('sorts quota utilization and preserves honest no-signal and failed outcomes', () => {
    const quota: ProviderQuotaList[] = [
      {
        providerId: 'codex',
        planLabel: 'Plus',
        outcome: { kind: 'available' },
        snapshots: [
          {
            accountId: 'acc-1',
            model: 'gpt-6.3-astra',
            utilization: 0.35,
            windowLabel: '5h',
            resetsAt: '2026-12-18T18:00:00Z',
            capturedAt: '2026-12-18T13:00:00Z',
            source: 'api',
          },
          {
            accountId: 'acc-1',
            model: 'gpt-6.3-astra',
            utilization: 0.82,
            windowLabel: 'weekly',
            resetsAt: '2026-12-20T00:00:00Z',
            capturedAt: '2026-12-18T13:00:00Z',
            source: 'api',
          },
        ],
      },
      {
        providerId: 'claude',
        planLabel: null,
        outcome: { kind: 'no-signal' },
        snapshots: [],
      },
      {
        providerId: 'antigravity-cli',
        planLabel: null,
        outcome: {
          kind: 'failed',
          error: {
            kind: 'config-read',
            path: null,
            message: 'quota cache unreadable',
          },
        },
        snapshots: [],
      },
    ]

    const summary = computeQuotaUtilizationSummary(
      quota,
      Date.parse('2026-12-18T14:00:00Z'),
    )
    expect(summary.entries).toHaveLength(2)
    expect(summary.entries[0]?.usedPercent).toBe(82)
    expect(summary.entries[0]?.remainingPercent).toBe(18)
    expect(summary.entries[1]?.usedPercent).toBe(35)
    expect(summary.issues).toEqual([
      {
        providerId: 'claude',
        kind: 'no-signal',
        message: 'No quota signal observed for this provider.',
      },
      {
        providerId: 'antigravity-cli',
        kind: 'failed',
        message: 'quota cache unreadable',
      },
    ])
  })
})
