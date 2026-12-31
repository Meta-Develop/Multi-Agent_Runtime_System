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

  it('renders model selection share donut and cost/token breakdown when telemetry is present', async () => {
    const withTelemetry: SessionRun = {
      ...sampleRun('tel-1', 'codex'),
      mars: {
        ...sampleRun('tel-1', 'codex').mars,
        lifecycle: 'finalized',
        final_report_exists: true,
        telemetry: {
          models: ['gpt-5.4-mini', 'gpt-6.3-astra'],
          roles: {
            worker: {
              models: ['gpt-6.3-astra', 'gpt-5.4-mini'],
              cost_usd: 0.3,
              total_tokens: '900',
            },
            auditor: {
              models: ['gpt-6.3-astra'],
              cost_usd: 0.12,
              total_tokens: '350',
            },
          },
          total_cost_usd: 0.42,
          total_tokens: '1250',
          input_tokens: '1000',
          output_tokens: '250',
          usage_complete: true,
        },
      },
    }
    vi.mocked(sessions.discoverSessionRoutes).mockResolvedValue({
      routes: [{ route: { handle: 'local-1' }, label: 'Local Linux' }],
      selected: { handle: 'local-1' },
      local: 'available',
      remote: 'not_configured',
    })
    vi.mocked(sessions.sessionRequest).mockResolvedValue({
      runs: [withTelemetry, sampleRun('no-tel-2', 'codex')],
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
        screen.getByRole('img', { name: 'Model selection share donut chart' }),
      ).toBeInTheDocument()
    })
    expect(screen.getByText('3 role-model occurrences')).toBeInTheDocument()
    expect(
      screen.getByText(/1 of 2 run\(s\) had no observed model telemetry/i),
    ).toBeInTheDocument()
    expect(screen.getByText('$0.42')).toBeInTheDocument()
    expect(screen.getByText('1,250')).toBeInTheDocument()
    expect(
      screen.getByText(
        /Usage completeness: 1 complete, 0 incomplete, 1 unknown\./i,
      ),
    ).toBeInTheDocument()
    expect(screen.getByText('worker')).toBeInTheDocument()
    expect(screen.getByText('auditor')).toBeInTheDocument()
  })

  it('shows Unavailable instead of $0.00 when tokens are observed but aggregate cost is withheld', async () => {
    const withheld: SessionRun = {
      ...sampleRun('withheld-1', 'codex'),
      mars: {
        ...sampleRun('withheld-1', 'codex').mars,
        lifecycle: 'finalized',
        final_report_exists: true,
        telemetry: {
          models: ['gpt-6.3-astra'],
          roles: {
            worker: {
              models: ['gpt-6.3-astra'],
              cost_usd: 0.25,
              total_tokens: '800',
            },
          },
          total_cost_usd: null,
          total_tokens: '800',
          input_tokens: '500',
          output_tokens: '300',
          usage_complete: false,
        },
      },
    }
    vi.mocked(sessions.discoverSessionRoutes).mockResolvedValue({
      routes: [{ route: { handle: 'local-1' }, label: 'Local Linux' }],
      selected: { handle: 'local-1' },
      local: 'available',
      remote: 'not_configured',
    })
    vi.mocked(sessions.sessionRequest).mockResolvedValue({
      runs: [withheld],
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
      expect(screen.getByText('800')).toBeInTheDocument()
    })
    expect(screen.getByText('Unavailable')).toBeInTheDocument()
    expect(screen.queryByText('$0.00')).not.toBeInTheDocument()
    expect(
      screen.getByText(
        /Usage completeness: 0 complete, 1 incomplete, 0 unknown\./i,
      ),
    ).toBeInTheDocument()
  })

  it('renders completeness-only telemetry instead of hiding known incomplete usage', async () => {
    const completenessOnly: SessionRun = {
      ...sampleRun('comp-only-1', 'codex'),
      mars: {
        ...sampleRun('comp-only-1', 'codex').mars,
        lifecycle: 'finalized',
        final_report_exists: true,
        telemetry: {
          models: [],
          roles: {},
          total_cost_usd: null,
          total_tokens: null,
          input_tokens: null,
          output_tokens: null,
          usage_complete: false,
        },
      },
    }
    vi.mocked(sessions.discoverSessionRoutes).mockResolvedValue({
      routes: [{ route: { handle: 'local-1' }, label: 'Local Linux' }],
      selected: { handle: 'local-1' },
      local: 'available',
      remote: 'not_configured',
    })
    vi.mocked(sessions.sessionRequest).mockResolvedValue({
      runs: [completenessOnly],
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
          /Usage completeness: 0 complete, 1 incomplete, 0 unknown\./i,
        ),
      ).toBeInTheDocument()
    })
    expect(screen.getAllByText('Unavailable')).toHaveLength(2)
    expect(screen.queryByText('$0.00')).not.toBeInTheDocument()
  })

  it('formats sub-precision positive costs, exact large token counts, and overflowing sums safely', async () => {
    const subPrecision: SessionRun = {
      ...sampleRun('tiny-1', 'codex'),
      mars: {
        ...sampleRun('tiny-1', 'codex').mars,
        lifecycle: 'finalized',
        final_report_exists: true,
        telemetry: {
          models: ['gpt-6.3-astra'],
          roles: {
            worker: {
              models: ['gpt-6.3-astra'],
              cost_usd: 0.0000004,
              total_tokens: '9007199254740993',
            },
          },
          total_cost_usd: 0.0000004,
          total_tokens: '9007199254740993',
          input_tokens: '9007199254740993',
          output_tokens: '0',
          usage_complete: true,
        },
      },
    }
    vi.mocked(sessions.discoverSessionRoutes).mockResolvedValue({
      routes: [{ route: { handle: 'local-1' }, label: 'Local Linux' }],
      selected: { handle: 'local-1' },
      local: 'available',
      remote: 'not_configured',
    })
    vi.mocked(sessions.sessionRequest).mockResolvedValue({
      runs: [subPrecision],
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
      expect(screen.getByText('<$0.0001')).toBeInTheDocument()
    })
    expect(screen.getByText('9,007,199,254,740,993')).toBeInTheDocument()
    expect(screen.queryByText('$0.00')).not.toBeInTheDocument()
  })

  it('excludes retired cursor and gemini-cli quota entries and issues from Analytics rendering', async () => {
    vi.mocked(sessions.discoverSessionRoutes).mockResolvedValue({
      routes: [],
      selected: null,
      local: 'not_configured',
      remote: 'not_configured',
    })
    vi.mocked(tauri.listQuota).mockResolvedValue([
      {
        providerId: 'grok-cli',
        planLabel: 'SuperGrok',
        outcome: { kind: 'available' },
        snapshots: [
          {
            accountId: 'main',
            model: 'grok-4',
            utilization: 0.4,
            windowLabel: '5h',
            resetsAt: new Date(Date.now() + 5 * 60 * 60_000).toISOString(),
            capturedAt: new Date(Date.now() - 60_000).toISOString(),
            source: 'api',
          },
        ],
      },
      {
        providerId: 'cursor',
        planLabel: 'Pro',
        outcome: { kind: 'available' },
        snapshots: [
          {
            accountId: 'legacy-cursor',
            model: 'cursor-small',
            utilization: 0.9,
            windowLabel: '5h',
            resetsAt: new Date(Date.now() + 5 * 60 * 60_000).toISOString(),
            capturedAt: new Date(Date.now() - 60_000).toISOString(),
            source: 'api',
          },
        ],
      },
      {
        providerId: 'gemini-cli',
        planLabel: null,
        outcome: {
          kind: 'failed',
          error: {
            kind: 'other',
            path: null,
            message: 'retired provider probe error',
          },
        },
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
        screen.getByText(/grok-cli · main · SuperGrok/i),
      ).toBeInTheDocument()
    })
    expect(screen.getByText(/40% used/i)).toBeInTheDocument()
    expect(screen.queryByText(/cursor/i)).not.toBeInTheDocument()
    expect(screen.queryByText(/gemini-cli/i)).not.toBeInTheDocument()
    expect(
      screen.queryByText(/retired provider probe error/i),
    ).not.toBeInTheDocument()
  })
})
