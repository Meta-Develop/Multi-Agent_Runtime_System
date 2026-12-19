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
})
