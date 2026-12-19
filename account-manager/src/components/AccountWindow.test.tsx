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
    expect(screen.getByText('75%')).toBeVisible()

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
    expect(screen.getByText('75%')).toBeVisible()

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
    expect(screen.getByText('75%')).toBeVisible()

    // First chunk past the 24.85-day 32-bit timer ceiling: still valid at day 25.
    act(() => {
      vi.advanceTimersByTime(25 * 24 * 60 * 60 * 1000)
    })
    expect(screen.getByText('75%')).toBeVisible()

    // Remaining chunk past day 30: re-armed timer expires the mounted gauge.
    act(() => {
      vi.advanceTimersByTime(6 * 24 * 60 * 60 * 1000)
    })
    expect(screen.getByText('Unknown')).toBeVisible()
  })
})
