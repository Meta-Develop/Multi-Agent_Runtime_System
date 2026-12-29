import { render, screen, within } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import {
  AccountUsageDetailView,
  UnitTotalsView,
  hasAccountDetail,
} from '@/components/AccountUsageDetail'
import type { AccountUsageDetail, RankedAccountUsage, UnitTotal } from '@/types'

const detail: AccountUsageDetail = {
  windows: [
    {
      windowLabel: 'rolling-5h',
      resetsAt: null,
      unit: 'tokens',
      consumed: 1200,
      requests: 3,
      reserved: 300,
      provenance: 'local_observed',
      observedAt: null,
    },
    {
      windowLabel: 'weekly',
      resetsAt: null,
      unit: 'unknown',
      consumed: null,
      requests: null,
      reserved: 0,
      provenance: 'unknown',
      observedAt: null,
    },
  ],
  reservations: [],
  limits: { softThreshold: 0.8, hardThreshold: 0.95 },
  limitState: 'soft_reached',
  warnings: [
    {
      providerId: 'codex-cli',
      accountId: 'acct-1',
      level: 'soft',
      windowLabel: '5h',
      resetsAt: '2030-01-01T00:00:00Z',
      utilization: 0.82,
      threshold: 0.8,
      message:
        'codex-cli account `acct-1` (5h, resets 2030-01-01T00:00:00Z): soft threshold reached',
    },
  ],
}

describe('AccountUsageDetailView', () => {
  it('shows provenance, reservations, limits and the exact warning', () => {
    render(<AccountUsageDetailView detail={detail} />)
    expect(screen.getByText(/1,200 tokens · 300 reserved · local/)).toBeTruthy()
    expect(screen.getByText(/weekly: no usage signal · no signal/)).toBeTruthy()
    expect(screen.getByText(/soft 80% · hard 95% · reserve -/)).toBeTruthy()
    expect(screen.getByText(/account `acct-1` \(5h, resets 2030/)).toBeTruthy()
  })

  it('reports no detail when nothing local exists', () => {
    expect(hasAccountDetail(undefined)).toBe(false)
    expect(
      hasAccountDetail({
        windows: [],
        reservations: [],
        limits: null,
        limitState: 'unconfigured',
        warnings: [],
      }),
    ).toBe(false)
  })
})

describe('UnitTotalsView', () => {
  it('renders one line per unit and never merges units', () => {
    const totals: UnitTotal[] = [
      {
        unit: 'tokens',
        consumed: 5000,
        reserved: 100,
        accounts: 2,
        provenances: ['local_observed'],
        excludedStale: 0,
      },
      {
        unit: 'basis_points',
        consumed: 12000,
        reserved: 0,
        accounts: 2,
        provenances: ['provider_probe'],
        excludedStale: 1,
      },
    ]
    const { container } = render(<UnitTotalsView totals={totals} />)
    const items = within(container).getAllByRole('listitem')
    expect(items).toHaveLength(2)
    expect(items[0]?.textContent).toContain('5,000 used')
    expect(items[1]?.textContent).toContain('1 stale excluded')
  })
})

describe('clock-reactive deadlines', () => {
  const resetAt = '2030-01-01T05:00:00Z'
  const before = Date.parse('2030-01-01T04:00:00Z')
  const after = Date.parse('2030-01-01T06:00:00Z')
  const held: AccountUsageDetail = {
    windows: [
      {
        windowLabel: 'rolling-5h',
        resetsAt: resetAt,
        unit: 'tokens',
        consumed: 900,
        requests: 2,
        reserved: 400,
        provenance: 'local_estimated',
        observedAt: null,
      },
    ],
    reservations: [
      {
        reservationId: 'res-1',
        windowLabel: 'rolling-5h',
        resetsAt: resetAt,
        unit: 'tokens',
        amount: 400,
        reservedAt: '2030-01-01T03:00:00Z',
        expiresAt: '2030-01-01T04:30:00Z',
      },
    ],
    limits: null,
    limitState: 'unconfigured',
    warnings: [
      {
        providerId: 'codex-cli',
        accountId: 'acct-1',
        level: 'soft',
        windowLabel: 'rolling-5h',
        resetsAt: resetAt,
        utilization: 0.9,
        threshold: 0.8,
        message: 'codex-cli account `acct-1` soft threshold reached',
      },
    ],
  }

  it('counts holds and warns while the window and hold are current', () => {
    render(<AccountUsageDetailView detail={held} nowMs={before} />)
    expect(
      screen.getByText(/900 tokens · 400 reserved · local estimate/),
    ).toBeTruthy()
    expect(screen.getByText(/soft threshold reached/)).toBeTruthy()
  })

  it('drops expired holds, stale warnings and reset numbers as the clock advances', () => {
    const { rerender } = render(
      <AccountUsageDetailView detail={held} nowMs={before} />,
    )
    rerender(<AccountUsageDetailView detail={held} nowMs={after} />)
    expect(screen.queryByText(/soft threshold reached/)).toBeNull()
    expect(screen.queryByText(/400 reserved/)).toBeNull()
    expect(screen.queryByText(/900 tokens/)).toBeNull()
    expect(
      screen.getByText(/window reset · refresh for current usage/),
    ).toBeTruthy()
  })

  it('keeps only the warning of the window that has not reset yet', () => {
    const shortReset = new Date(before + 60 * 60_000).toISOString()
    const weeklyReset = new Date(before + 72 * 60 * 60_000).toISOString()
    const warned: AccountUsageDetail = {
      ...held,
      reservations: [],
      limitState: 'hard_reached',
      warnings: [
        {
          providerId: 'codex-cli',
          accountId: 'acct-1',
          level: 'hard',
          windowLabel: '5h',
          resetsAt: shortReset,
          utilization: 0.95,
          threshold: 0.9,
          message: 'codex-cli account `acct-1` (5h) hard limit reached',
        },
        {
          providerId: 'codex-cli',
          accountId: 'acct-1',
          level: 'soft',
          windowLabel: 'weekly',
          resetsAt: weeklyReset,
          utilization: 0.6,
          threshold: 0.5,
          message: 'codex-cli account `acct-1` (weekly) soft threshold reached',
        },
      ],
    }
    const { rerender } = render(
      <AccountUsageDetailView detail={warned} nowMs={before} />,
    )
    expect(screen.getByText(/hard limit reached/)).toBeTruthy()
    // The 5h window reset: its hard-limit label goes, the weekly one stays.
    rerender(
      <AccountUsageDetailView
        detail={warned}
        nowMs={before + 2 * 60 * 60_000}
      />,
    )
    expect(screen.queryByText(/hard limit reached/)).toBeNull()
    expect(screen.getByText(/weekly\) soft threshold reached/)).toBeTruthy()
  })

  it('stops counting an expired hold in the totals without a reload', () => {
    const total: UnitTotal = {
      unit: 'tokens',
      windowLabel: 'rolling-5h',
      quotaScope: null,
      consumed: 900,
      reserved: 400,
      accounts: 1,
      provenances: ['local_estimated'],
      excludedStale: 0,
    }
    const account = { accountId: 'acct-1', detail: held } as RankedAccountUsage
    const { container, rerender } = render(
      <UnitTotalsView totals={[total]} accounts={[account]} nowMs={before} />,
    )
    expect(container.textContent).toContain('400 reserved')
    rerender(
      <UnitTotalsView totals={[total]} accounts={[account]} nowMs={after} />,
    )
    expect(container.textContent).not.toContain('reserved')
    expect(container.textContent).toContain('window reset')
  })

  it('drops a reset window individually instead of keeping the full total', () => {
    const early = '2030-01-01T05:00:00Z'
    const late = '2030-01-01T08:00:00Z'
    const window = (resetsAt: string, consumed: number) => ({
      windowLabel: 'rolling-5h',
      resetsAt,
      unit: 'tokens' as const,
      consumed,
      requests: 1,
      reserved: 0,
      provenance: 'local_observed' as const,
      observedAt: null,
    })
    const split: AccountUsageDetail = {
      windows: [window(early, 100), window(late, 50)],
      reservations: [],
      limits: null,
      limitState: 'unconfigured',
      warnings: [],
    }
    const total: UnitTotal = {
      unit: 'tokens',
      windowLabel: 'rolling-5h',
      quotaScope: null,
      consumed: 150,
      reserved: 0,
      accounts: 1,
      provenances: ['local_observed'],
      excludedStale: 0,
    }
    const account = { accountId: 'acct-1', detail: split } as RankedAccountUsage
    const { container, rerender } = render(
      <UnitTotalsView totals={[total]} accounts={[account]} nowMs={before} />,
    )
    expect(container.textContent).toContain('150 used')
    rerender(
      <UnitTotalsView totals={[total]} accounts={[account]} nowMs={after} />,
    )
    // Only the window that reset is dropped; the live one still counts.
    expect(container.textContent).toContain('50 used')
    expect(container.textContent).not.toContain('150 used')
    expect(container.textContent).toContain('1 reset window not yet refreshed')
  })

  it('excludes a 16-minute-old reset-less provider reading from totals', () => {
    const observedAt = '2030-01-01T00:00:00Z'
    const aged: AccountUsageDetail = {
      windows: [
        {
          windowLabel: 'weekly',
          resetsAt: null,
          unit: 'basis_points',
          consumed: 9500,
          requests: null,
          reserved: 0,
          provenance: 'provider_probe',
          observedAt,
        },
      ],
      reservations: [],
      limits: null,
      limitState: 'unconfigured',
      warnings: [],
    }
    const total: UnitTotal = {
      unit: 'basis_points',
      windowLabel: 'weekly',
      quotaScope: null,
      consumed: 9500,
      reserved: 0,
      accounts: 1,
      provenances: ['provider_probe'],
      excludedStale: 0,
    }
    const account = { accountId: 'acct-1', detail: aged } as RankedAccountUsage
    const base = Date.parse(observedAt)
    const { container, rerender } = render(
      <UnitTotalsView
        totals={[total]}
        accounts={[account]}
        nowMs={base + 60_000}
      />,
    )
    expect(container.textContent).toContain('9,500 used')
    rerender(
      <UnitTotalsView
        totals={[total]}
        accounts={[account]}
        nowMs={base + 16 * 60_000}
      />,
    )
    expect(container.textContent).not.toContain('9,500 used')
  })
})
