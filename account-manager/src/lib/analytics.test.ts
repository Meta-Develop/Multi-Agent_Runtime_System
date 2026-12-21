import { describe, expect, it } from 'vitest'
import {
  computeDonutSegments,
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
  it('computes runtime selection share with honest unobserved grouping and model unavailability', () => {
    const empty = computeRuntimeSelectionShare([])
    expect(empty.totalRuns).toBe(0)
    expect(empty.slices).toEqual([])
    expect(empty.modelSelectionObservable).toBe(false)

    const summary = computeRuntimeSelectionShare([
      makeRun('r1', { mars: { available: true, runtime: 'codex' } }),
      makeRun('r2', { mars: { available: true, runtime: 'codex' } }),
      makeRun('r3', { mars: { available: true, runtime: 'claude-code' } }),
      makeRun('r4', { mars: { available: false, runtime: null } }),
    ])
    expect(summary.totalRuns).toBe(4)
    expect(summary.modelSelectionObservable).toBe(false)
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
        providerId: 'gemini',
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
        providerId: 'gemini',
        kind: 'failed',
        message: 'quota cache unreadable',
      },
    ])
  })
})
