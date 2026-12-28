import { act, render, screen } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import AccountWindow from './AccountWindow'
import type { ProviderQuotaList } from '@/types'

describe('AccountWindow', () => {
  afterEach(() => {
    vi.useRealTimers()
  })

  it('transitions a mounted gauge to Unknown automatically once its reset deadline passes', () => {
    vi.useFakeTimers()
    const base = new Date('2026-12-20T00:00:00Z')
    vi.setSystemTime(base)

    const result: ProviderQuotaList = {
      providerId: 'codex-cli',
      planLabel: null,
      outcome: { kind: 'available' },
      snapshots: [
        {
          accountId: 'work',
          model: null,
          utilization: 0.25,
          windowLabel: '5h',
          resetsAt: '2026-12-20T00:00:10Z',
          capturedAt: '2026-12-20T00:00:00Z',
          source: 'api',
        },
      ],
    }

    render(<AccountWindow accountId="work" result={result} state="ready" />)
    expect(screen.getByText('25% used')).toBeVisible()

    act(() => {
      vi.advanceTimersByTime(10_050)
    })
    expect(screen.getByText('Unknown')).toBeVisible()
  })

  it('transitions a mounted gauge without resetsAt to Unknown after the 15-minute freshness window', () => {
    vi.useFakeTimers()
    const base = new Date('2026-12-20T00:00:00Z')
    vi.setSystemTime(base)

    const result: ProviderQuotaList = {
      providerId: 'codex-cli',
      planLabel: null,
      outcome: { kind: 'available' },
      snapshots: [
        {
          accountId: 'work',
          model: null,
          utilization: 0.25,
          windowLabel: '5h',
          resetsAt: null,
          capturedAt: '2026-12-20T00:00:00Z',
          source: 'api',
        },
      ],
    }

    render(<AccountWindow accountId="work" result={result} state="ready" />)
    expect(screen.getByText('25% used')).toBeVisible()

    act(() => {
      vi.advanceTimersByTime(15 * 60 * 1000 + 50)
    })
    expect(screen.getByText('Unknown')).toBeVisible()
  })

  it('re-arms bounded timers for resets longer than 24.85 days and expires cleanly', () => {
    vi.useFakeTimers()
    const base = new Date('2026-12-20T00:00:00Z')
    vi.setSystemTime(base)

    const result: ProviderQuotaList = {
      providerId: 'codex-cli',
      planLabel: null,
      outcome: { kind: 'available' },
      snapshots: [
        {
          accountId: 'work',
          model: null,
          utilization: 0.25,
          windowLabel: '30d',
          resetsAt: '2027-01-19T00:00:00Z',
          capturedAt: '2026-12-20T00:00:00Z',
          source: 'api',
        },
      ],
    }

    render(<AccountWindow accountId="work" result={result} state="ready" />)
    expect(screen.getByText('25% used')).toBeVisible()

    // First chunk past the 24.85-day 32-bit timer ceiling: still valid at day 25.
    act(() => {
      vi.advanceTimersByTime(25 * 24 * 60 * 60 * 1000)
    })
    expect(screen.getByText('25% used')).toBeVisible()

    // Remaining chunk past day 30: re-armed timer expires the mounted gauge.
    act(() => {
      vi.advanceTimersByTime(6 * 24 * 60 * 60 * 1000)
    })
    expect(screen.getByText('Unknown')).toBeVisible()
  })

  const available = (
    utilization: number,
    extra: Partial<ProviderQuotaList['snapshots'][number]> = {},
  ): ProviderQuotaList => ({
    providerId: 'codex-cli',
    planLabel: null,
    outcome: { kind: 'available' },
    snapshots: [
      {
        accountId: 'work',
        model: null,
        utilization,
        windowLabel: null,
        resetsAt: null,
        capturedAt: new Date().toISOString(),
        source: 'api',
        ...extra,
      },
    ],
  })

  it.each([
    [0, 0],
    [0.005, 1],
    [0.994, 99],
    [1, 100],
  ])('shows utilization %s as %s%% used with a usage progressbar', (u, pct) => {
    render(
      <AccountWindow accountId="work" result={available(u)} state="ready" />,
    )
    expect(screen.getByText(`${pct}% used`)).toBeVisible()
    const bar = screen.getByRole('progressbar', { name: 'Quota usage' })
    expect(bar).toHaveAttribute('aria-valuenow', String(pct))
    expect(screen.queryByRole('meter')).toBeNull()
  })

  it('reports the peak window with its model and window label', () => {
    const result = available(0.2, { model: 'm1', windowLabel: '5h' })
    result.snapshots.push({
      ...result.snapshots[0]!,
      model: 'm2',
      utilization: 0.6,
      windowLabel: '7d',
    })
    render(<AccountWindow accountId="work" result={result} state="ready" />)
    expect(screen.getByText('60% used')).toBeVisible()
    expect(screen.getByText('m2 · 7d')).toBeVisible()
  })

  it('shows Unknown for a stale snapshot and for invalid utilization', () => {
    const stale = available(0.3, { capturedAt: '2020-01-01T00:00:00Z' })
    const { rerender } = render(
      <AccountWindow accountId="work" result={stale} state="ready" />,
    )
    expect(screen.getByText('Unknown')).toBeVisible()
    rerender(
      <AccountWindow accountId="work" result={available(1.5)} state="ready" />,
    )
    expect(screen.getByText('Unknown')).toBeVisible()
  })

  it('shows loading, failed and unavailable states without a gauge', () => {
    const { rerender } = render(
      <AccountWindow accountId="work" result={undefined} state="loading" />,
    )
    expect(screen.getByText('Loading…')).toBeVisible()
    rerender(
      <AccountWindow accountId="work" result={undefined} state="failed" />,
    )
    expect(screen.getByText('Unavailable')).toBeVisible()
    const failed: ProviderQuotaList = {
      providerId: 'codex-cli',
      planLabel: null,
      outcome: { kind: 'failed', error: { message: 'x' } } as never,
      snapshots: [],
    }
    rerender(<AccountWindow accountId="work" result={failed} state="ready" />)
    expect(screen.getByText('Unavailable')).toBeVisible()
    expect(screen.queryByRole('progressbar')).toBeNull()
  })
})
