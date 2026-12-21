import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { act, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { OverviewContext, type OverviewSession } from '@/App'
import Analytics from '@/pages/Analytics'
import * as sessions from '@/lib/sessions'
import * as tauri from '@/lib/tauri'
import type { SessionRun } from '@/lib/sessions'

vi.mock('@/lib/sessions', async () => {
  const actual = await vi.importActual<typeof sessions>('@/lib/sessions')
  return {
    ...actual,
    discoverSessionRoutes: vi.fn(),
    sessionRequest: vi.fn(),
  }
})

vi.mock('@/lib/tauri', async () => {
  const actual = await vi.importActual<typeof tauri>('@/lib/tauri')
  return {
    ...actual,
    listQuota: vi.fn(),
  }
})

function sampleRun(id: string, runtime: string | null): SessionRun {
  return {
    run_id: id,
    kind: 'task',
    attempt: 1,
    state: 'exited',
    terminal: true,
    mars: {
      available: runtime !== null,
      runtime,
      source_report_success: true,
      operator_evidence: {
        version: 1,
        progress: null,
        truncated: true,
        independent_review: [
          {
            assignment_id: 'a1',
            auditor_id: 'aud-1',
            qualified: true,
            status: 'done',
            rejection_kind: null,
            outcome: 'accept',
          },
        ],
      },
    },
  }
}

describe('Analytics page', () => {
  beforeEach(() => {
    vi.clearAllMocks()
  })

  afterEach(() => {
    vi.useRealTimers()
  })

  it('renders runtime share donut, pagination disclosure, truncated notice, and quota issues', async () => {
    vi.mocked(sessions.discoverSessionRoutes).mockResolvedValue({
      routes: [{ route: { handle: 'local-1' }, label: 'Local Linux' }],
      selected: { handle: 'local-1' },
      local: 'available',
      remote: 'not_configured',
    })
    vi.mocked(sessions.sessionRequest).mockResolvedValue({
      runs: [sampleRun('r1', 'codex'), sampleRun('r2', null)],
      capabilities: {
        start: true,
        cancel: true,
        correction: true,
        retry: true,
        review: true,
        publication: false,
      },
      next_after: 'cursor-2',
    })
    vi.mocked(tauri.listQuota).mockResolvedValue([
      {
        providerId: 'codex',
        planLabel: 'Plus',
        outcome: { kind: 'available' },
        snapshots: [
          {
            accountId: 'acc-1',
            model: 'gpt-6.3-astra',
            utilization: 0.65,
            windowLabel: '5h',
            resetsAt: new Date(Date.now() + 5 * 60 * 60_000).toISOString(),
            capturedAt: new Date(Date.now() - 60_000).toISOString(),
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
    ])

    render(
      <MemoryRouter>
        <Analytics />
      </MemoryRouter>,
    )

    await waitFor(() => {
      expect(
        screen.getByRole('img', {
          name: 'Runtime selection share donut chart',
        }),
      ).toBeInTheDocument()
    })
    const scopeRegion = screen.getByLabelText('Observation scope')
    expect(scopeRegion).toHaveTextContent(
      /Observed 2 runs on the first page from Local Linux; additional runs beyond this page are excluded\./i,
    )
    expect(screen.getByText('Unobserved runtime')).toBeInTheDocument()
    expect(
      screen.getByText(/had truncated operator evidence/i),
    ).toBeInTheDocument()
    expect(screen.getByText(/65% used/i)).toBeInTheDocument()
    expect(screen.getByText(/codex · acc-1 · Plus/i)).toBeInTheDocument()
    expect(screen.getByText(/no-signal/i)).toBeInTheDocument()
  })

  it('drops expired quota rows automatically and attributes planLabel only to its owner', async () => {
    vi.useFakeTimers()
    vi.setSystemTime(new Date('2026-12-20T00:00:00Z'))

    vi.mocked(sessions.discoverSessionRoutes).mockResolvedValue({
      routes: [],
      selected: null,
      local: 'not_configured',
      remote: 'not_configured',
    })
    vi.mocked(tauri.listQuota).mockResolvedValue([
      {
        providerId: 'codex-cli',
        planLabel: 'Pro',
        planAccountId: 'work',
        planAccountIncarnation: 'inc-work',
        outcome: { kind: 'available' },
        snapshots: [
          {
            accountId: 'work',
            accountIncarnation: 'inc-work',
            model: 'gpt-5',
            utilization: 0.7,
            windowLabel: '5h',
            resetsAt: '2026-12-20T00:00:10Z',
            capturedAt: '2026-12-20T00:00:00Z',
            source: 'api',
          },
          {
            accountId: 'personal',
            accountIncarnation: 'inc-personal',
            model: 'gpt-5',
            utilization: 0.3,
            windowLabel: '5h',
            resetsAt: '2026-12-20T01:00:00Z',
            capturedAt: '2026-12-20T00:00:00Z',
            source: 'api',
          },
        ],
      },
    ])

    render(
      <MemoryRouter>
        <Analytics />
      </MemoryRouter>,
    )
    await act(async () => {
      await Promise.resolve()
      await Promise.resolve()
      await Promise.resolve()
    })

    expect(screen.getByText(/codex-cli · work · Pro/i)).toBeInTheDocument()
    expect(
      screen.getByText(/codex-cli · personal · gpt-5/i),
    ).toBeInTheDocument()
    expect(screen.queryByText(/personal · Pro/i)).not.toBeInTheDocument()
    expect(screen.getByText(/70% used/i)).toBeInTheDocument()

    await act(async () => {
      await vi.advanceTimersByTimeAsync(11_000)
    })

    expect(screen.queryByText(/70% used/i)).not.toBeInTheDocument()
    expect(screen.getByText(/30% used/i)).toBeInTheDocument()
  })

  it('falls back to OverviewContext single observation when no session route is selected', async () => {
    vi.mocked(sessions.discoverSessionRoutes).mockResolvedValue({
      routes: [],
      selected: null,
      local: 'not_configured',
      remote: 'not_configured',
    })
    vi.mocked(tauri.listQuota).mockResolvedValue([])

    const overviewSession: OverviewSession = {
      run: sampleRun('single-1', 'codex'),
      route: 'Saved Overview Route',
      observedAt: '2026-12-18T13:00:00Z',
      disconnected: false,
    }

    render(
      <OverviewContext.Provider
        value={{
          workspace: null,
          setWorkspace: () => {},
          session: overviewSession,
          setSession: () => {},
          evidence: null,
          setEvidence: () => {},
        }}
      >
        <MemoryRouter>
          <Analytics />
        </MemoryRouter>
      </OverviewContext.Provider>,
    )

    await waitFor(() => {
      expect(
        screen.getByText(/Single in-window observation/i),
      ).toBeInTheDocument()
    })
    expect(screen.getByText('Saved Overview Route')).toBeInTheDocument()
  })

  it('suppresses zero-valued metrics while loading and when session discovery fails without fallback', async () => {
    let rejectDiscovery!: (reason: unknown) => void
    vi.mocked(sessions.discoverSessionRoutes).mockImplementation(
      () =>
        new Promise((_resolve, reject) => {
          rejectDiscovery = reject
        }),
    )
    vi.mocked(tauri.listQuota).mockResolvedValue([])

    render(
      <MemoryRouter>
        <Analytics />
      </MemoryRouter>,
    )

    // During loading, zero-valued outcome tiles and run count badge must not render
    expect(
      screen.getByText(/Loading runtime observations/i),
    ).toBeInTheDocument()
    expect(screen.queryByText(/0 runs/i)).not.toBeInTheDocument()
    expect(screen.queryByText(/Runs \(0\)/i)).not.toBeInTheDocument()
    expect(
      screen.queryByText(/Independent Reviews \(0\)/i),
    ).not.toBeInTheDocument()

    await waitFor(() => {
      expect(sessions.discoverSessionRoutes).toHaveBeenCalled()
    })
    rejectDiscovery(new Error('IPC unavailable'))

    await waitFor(() => {
      expect(
        screen.getByText(/Runtime selection share is unavailable/i),
      ).toBeInTheDocument()
    })
    expect(
      screen.getByText(/Run and independent-review outcomes are unavailable/i),
    ).toBeInTheDocument()
    expect(screen.queryByText(/0 runs/i)).not.toBeInTheDocument()
    expect(screen.queryByText(/Runs \(0\)/i)).not.toBeInTheDocument()
    expect(
      screen.queryByText(/Independent Reviews \(0\)/i),
    ).not.toBeInTheDocument()
  })

  it('renders numeric zeroes only when a session route is successfully observed with zero runs', async () => {
    vi.mocked(sessions.discoverSessionRoutes).mockResolvedValue({
      routes: [{ route: { handle: 'local-1' }, label: 'Local Linux' }],
      selected: { handle: 'local-1' },
      local: 'available',
      remote: 'not_configured',
    })
    vi.mocked(sessions.sessionRequest).mockResolvedValue({
      runs: [],
      capabilities: {
        start: true,
        cancel: true,
        correction: true,
        retry: true,
        review: true,
        publication: false,
      },
      next_after: null,
    })
    vi.mocked(tauri.listQuota).mockResolvedValue([])

    render(
      <MemoryRouter>
        <Analytics />
      </MemoryRouter>,
    )

    await waitFor(() => {
      expect(screen.getByText(/No observed runs yet/i)).toBeInTheDocument()
    })
    expect(screen.getByText('0 runs')).toBeInTheDocument()
    expect(screen.getByText('Runs (0)')).toBeInTheDocument()
    expect(screen.getByText('Independent Reviews (0)')).toBeInTheDocument()
  })

  it('suppresses zero review counts when all observed runs lack operator evidence', async () => {
    const runWithoutEvidence: SessionRun = {
      run_id: 'no-ev-1',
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
    }
    vi.mocked(sessions.discoverSessionRoutes).mockResolvedValue({
      routes: [{ route: { handle: 'local-1' }, label: 'Local Linux' }],
      selected: { handle: 'local-1' },
      local: 'available',
      remote: 'not_configured',
    })
    vi.mocked(sessions.sessionRequest).mockResolvedValue({
      runs: [runWithoutEvidence],
      capabilities: {
        start: true,
        cancel: true,
        correction: true,
        retry: true,
        review: true,
        publication: false,
      },
      next_after: null,
    })
    vi.mocked(tauri.listQuota).mockResolvedValue([])

    render(
      <MemoryRouter>
        <Analytics />
      </MemoryRouter>,
    )

    await waitFor(() => {
      expect(
        screen.getByText(
          /Independent-review evidence is unavailable for all 1 observed run/i,
        ),
      ).toBeInTheDocument()
    })
    expect(
      screen.queryByText(/Independent Reviews \(0\)/i),
    ).not.toBeInTheDocument()
  })

  it('discloses incomplete review evidence coverage in mixed samples', async () => {
    const runWithoutEvidence: SessionRun = {
      run_id: 'no-ev-2',
      kind: 'task',
      attempt: 1,
      state: 'exited',
      terminal: true,
      mars: {
        available: true,
        runtime: 'codex',
        source_report_success: null,
        operator_evidence: null,
      },
    }
    vi.mocked(sessions.discoverSessionRoutes).mockResolvedValue({
      routes: [{ route: { handle: 'local-1' }, label: 'Local Linux' }],
      selected: { handle: 'local-1' },
      local: 'available',
      remote: 'not_configured',
    })
    vi.mocked(sessions.sessionRequest).mockResolvedValue({
      runs: [sampleRun('with-ev-1', 'codex'), runWithoutEvidence],
      capabilities: {
        start: true,
        cancel: true,
        correction: true,
        retry: true,
        review: true,
        publication: false,
      },
      next_after: null,
    })
    vi.mocked(tauri.listQuota).mockResolvedValue([])

    render(
      <MemoryRouter>
        <Analytics />
      </MemoryRouter>,
    )

    await waitFor(() => {
      expect(screen.getByText('Independent Reviews (1)')).toBeInTheDocument()
    })
    expect(
      screen.getByText(
        /1 of 2 run\(s\) had no observable operator evidence; review totals reflect observed evidence only\./i,
      ),
    ).toBeInTheDocument()
  })

  it('renders short discriminators and distinct accessible labels for same-ID colliding incarnations', async () => {
    vi.useFakeTimers()
    vi.setSystemTime(new Date('2026-12-20T00:00:00Z'))

    vi.mocked(sessions.discoverSessionRoutes).mockResolvedValue({
      routes: [],
      selected: null,
      local: 'not_configured',
      remote: 'not_configured',
    })
    vi.mocked(tauri.listQuota).mockResolvedValue([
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
            utilization: 0.75,
            windowLabel: '5h',
            resetsAt: '2026-12-20T05:00:00Z',
            capturedAt: '2026-12-20T00:00:00Z',
            source: 'api',
          },
          {
            accountId: 'work',
            accountIncarnation: 'inc-work-2',
            model: 'gpt-5',
            utilization: 0.25,
            windowLabel: '5h',
            resetsAt: '2026-12-20T05:00:00Z',
            capturedAt: '2026-12-20T00:00:00Z',
            source: 'api',
          },
        ],
      },
      {
        providerId: 'claude-code',
        planLabel: 'UnownedPlan',
        outcome: { kind: 'available' },
        snapshots: [
          {
            accountId: 'solo',
            accountIncarnation: 'ambient:abcdef0123456789',
            model: 'claude-sonnet',
            utilization: 0.1,
            windowLabel: '7d',
            resetsAt: '2026-12-27T00:00:00Z',
            capturedAt: '2026-12-20T00:00:00Z',
            source: 'header',
          },
        ],
      },
    ])

    render(
      <MemoryRouter>
        <Analytics />
      </MemoryRouter>,
    )
    await act(async () => {
      await Promise.resolve()
      await Promise.resolve()
      await Promise.resolve()
    })

    // Colliding same-ID rows must be visually and accessibly distinguishable.
    expect(
      screen.getByText(/codex-cli · work \(#inc-work-1\) · gpt-5 \(5h\)/i),
    ).toBeInTheDocument()
    expect(
      screen.getByText(
        /codex-cli · work \(#inc-work-2\) · Pro · gpt-5 \(5h\)/i,
      ),
    ).toBeInTheDocument()
    expect(
      screen.getByRole('progressbar', {
        name: 'codex-cli · work · #inc-work-1 · gpt-5 · 5h · quota utilization',
      }),
    ).toHaveAttribute('aria-valuenow', '75')
    expect(
      screen.getByRole('progressbar', {
        name: 'codex-cli · work · #inc-work-2 · gpt-5 · 5h · quota utilization',
      }),
    ).toHaveAttribute('aria-valuenow', '25')
    expect(
      screen.getByRole('progressbar', {
        name: 'claude-code · solo · claude-sonnet · 7d · quota utilization',
      }),
    ).toHaveAttribute('aria-valuenow', '10')
    // Incarnation-bearing observation without explicit plan owner must not display unowned plan.
    expect(screen.queryByText(/UnownedPlan/i)).not.toBeInTheDocument()
  })
})
