import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import ProviderUsagePanel, {
  MultiAccountUsage,
  formatCountdown,
  governingSnapshot,
  liveWarnings,
  usageBadge,
} from '@/components/ProviderUsagePanel'
import * as tauri from '@/lib/tauri'
import type {
  AccountUsageDetail,
  ProviderAccountUsage,
  QuotaSnapshot,
  RankedAccountUsage,
} from '@/types'

vi.mock('@/lib/tauri', () => ({
  listAccountUsage: vi.fn(),
  refreshAccountUsage: vi.fn(),
  setSelectionPolicy: vi.fn(),
}))

const HOUR = 3_600_000

function snapshot(
  accountId: string,
  utilization: number,
  overrides: Partial<QuotaSnapshot> = {},
): QuotaSnapshot {
  return {
    accountId,
    model: null,
    utilization,
    windowLabel: '5h',
    resetsAt: new Date(Date.now() + 2 * HOUR + 14 * 60_000).toISOString(),
    capturedAt: new Date(Date.now() - 60_000).toISOString(),
    source: 'api',
    ...overrides,
  }
}

function row(
  accountId: string,
  rank: number,
  overrides: Partial<RankedAccountUsage> = {},
): RankedAccountUsage {
  return {
    accountId,
    label: accountId.toUpperCase(),
    rank,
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

function usage(
  accounts: RankedAccountUsage[],
  overrides: Partial<ProviderAccountUsage> = {},
): ProviderAccountUsage {
  return {
    providerId: 'codex-cli',
    selectionMode: 'auto',
    pinnedAccountId: null,
    autoSelectedAccountId:
      accounts.find((a) => a.isAutoSelected)?.accountId ?? null,
    accounts,
    ...overrides,
  }
}

const MIXED = usage([
  row('best', 1, { isAutoSelected: true, quota: [snapshot('best', 0.2)] }),
  row('unknown', 2),
  row('edge', 3, {
    nearExhaustion: true,
    quota: [
      snapshot('edge', 0.95, {
        resetsAt: new Date(Date.now() + 30 * 60_000).toISOString(),
      }),
    ],
  }),
  row('cooling', 4, {
    eligibility: 'throttled',
    throttledUntil: new Date(Date.now() + 10 * 60_000).toISOString(),
  }),
  row('spent', 5, {
    eligibility: 'exhausted',
    quota: [snapshot('spent', 1)],
  }),
])

describe('usage helpers', () => {
  it('derives the closed eligibility badge without inferring signal', () => {
    expect(usageBadge(row('a', 1), true)).toBe('Eligible')
    expect(usageBadge(row('a', 1), false)).toBe('No signal')
    expect(usageBadge(row('a', 1, { nearExhaustion: true }), true)).toBe(
      'Near limit',
    )
    expect(usageBadge(row('a', 1, { eligibility: 'throttled' }), false)).toBe(
      'Throttled',
    )
    expect(usageBadge(row('a', 1, { eligibility: 'exhausted' }), true)).toBe(
      'Exhausted',
    )
  })

  it('recomputes the badge once the dashboard clock passes a reset boundary', () => {
    const resets = new Date(Date.now() + HOUR).toISOString()
    const later = Date.now() + 3 * HOUR
    const spent = row('spent', 1, {
      eligibility: 'exhausted',
      quota: [snapshot('spent', 1, { resetsAt: resets })],
    })
    expect(usageBadge(spent, true, Date.now())).toBe('Exhausted')
    // Every verified window reset: the verdict no longer has a signal behind it.
    expect(usageBadge(spent, false, later)).toBe('No signal')
    const gated = row('gated', 1, {
      eligibility: 'limit-reached',
      quota: [snapshot('gated', 0.95, { resetsAt: resets })],
      detail: {
        windows: [],
        reservations: [],
        limits: { hardThreshold: 0.9 },
        limitState: 'hard_reached',
        warnings: [],
      },
    })
    // A configured hard ceiling without an unexpired signal fails closed.
    expect(usageBadge(gated, false, later)).toBe('Limit unverifiable')
    const cooled = row('cooled', 1, {
      eligibility: 'throttled',
      throttledUntil: new Date(Date.now() + HOUR).toISOString(),
    })
    expect(usageBadge(cooled, false, Date.now())).toBe('Throttled')
    expect(usageBadge(cooled, false, later)).toBe('No signal')
  })

  it('re-derives Limit reached from the windows that are still fresh', () => {
    const shortReset = new Date(Date.now() + HOUR).toISOString()
    const weeklyReset = new Date(Date.now() + 72 * HOUR).toISOString()
    const gatedDetail: AccountUsageDetail = {
      windows: [],
      reservations: [],
      limits: { hardThreshold: 0.9 },
      limitState: 'hard_reached',
      warnings: [],
    }
    const limited = row('limited', 1, {
      eligibility: 'limit-reached',
      nearExhaustion: true,
      quota: [
        snapshot('limited', 0.95, { windowLabel: '5h', resetsAt: shortReset }),
        snapshot('limited', 0.4, {
          windowLabel: 'weekly',
          resetsAt: weeklyReset,
        }),
      ],
      detail: gatedDetail,
    })
    // While the 5h window that reached the ceiling is live the verdict stands.
    expect(usageBadge(limited, true, Date.now())).toBe('Limit reached')
    // After it resets only the 40% weekly window remains: not limited any more.
    const later = Date.now() + 2 * HOUR
    expect(usageBadge(limited, true, later)).toBe('Eligible')
    // A still-fresh window above the ceiling keeps the label.
    const weeklyHigh = row('weekly-high', 1, {
      eligibility: 'limit-reached',
      nearExhaustion: true,
      quota: [
        snapshot('weekly-high', 0.95, {
          windowLabel: '5h',
          resetsAt: shortReset,
        }),
        snapshot('weekly-high', 0.92, {
          windowLabel: 'weekly',
          resetsAt: weeklyReset,
        }),
      ],
      detail: gatedDetail,
    })
    expect(usageBadge(weeklyHigh, true, later)).toBe('Limit reached')
  })

  it('evaluates fresh usage against the hard ceiling once a cooldown expired', () => {
    const detail: AccountUsageDetail = {
      windows: [],
      reservations: [],
      limits: { hardThreshold: 0.9 },
      limitState: 'hard_reached',
      warnings: [],
    }
    const cooled = (utilization: number, limits = detail) =>
      row('cooled', 1, {
        eligibility: 'throttled',
        throttledUntil: new Date(Date.now() + HOUR).toISOString(),
        quota: [snapshot('cooled', utilization)],
        detail: limits,
      })
    const later = Date.now() + HOUR + 60_000
    // Still cooling down: the cooldown wins whatever the usage.
    expect(usageBadge(cooled(0.95), true, Date.now())).toBe('Throttled')
    // The cooldown expired but the window (resets in 2h14m) is still fresh at
    // 95% over a 90% hard ceiling: Limit reached, never Eligible.
    expect(usageBadge(cooled(0.95), true, later)).toBe('Limit reached')
    // A fully spent fresh window is Exhausted, a comfortable one Eligible.
    expect(usageBadge(cooled(1), true, later)).toBe('Exhausted')
    expect(usageBadge(cooled(0.3), true, later)).toBe('Eligible')
    // The reserve floor lowers the ceiling the same way (1 - 0.2 = 0.8).
    const reserved = { ...detail, limits: { reserveFloor: 0.2 } }
    expect(usageBadge(cooled(0.85, reserved), true, later)).toBe(
      'Limit reached',
    )
    // A ceiling with no fresh signal at all fails closed.
    const unsignalled = row('cooled', 1, {
      eligibility: 'throttled',
      throttledUntil: new Date(Date.now() + HOUR).toISOString(),
      detail,
    })
    expect(usageBadge(unsignalled, false, later)).toBe('Limit unverifiable')
  })

  it('adds holds to each fresh window before choosing the governing one', () => {
    const dailyReset = new Date(Date.now() + 20 * HOUR).toISOString()
    const weeklyReset = new Date(Date.now() + 72 * HOUR).toISOString()
    const detail: AccountUsageDetail = {
      windows: [],
      // A 15-point hold (1,500 basis points) against the weekly window only.
      reservations: [
        {
          reservationId: 'run-1',
          windowLabel: 'weekly',
          resetsAt: weeklyReset,
          unit: 'basis_points',
          amount: 1_500,
          reservedAt: new Date(Date.now() - 60_000).toISOString(),
          expiresAt: new Date(Date.now() + 2 * HOUR).toISOString(),
        },
      ],
      limits: { hardThreshold: 0.9 },
      limitState: 'within',
      warnings: [],
    }
    const cooled = row('cooled', 1, {
      eligibility: 'throttled',
      throttledUntil: new Date(Date.now() + HOUR).toISOString(),
      quota: [
        snapshot('cooled', 0.83, {
          windowLabel: 'daily',
          resetsAt: dailyReset,
        }),
        snapshot('cooled', 0.8, {
          windowLabel: 'weekly',
          resetsAt: weeklyReset,
        }),
      ],
      detail,
    })
    const later = Date.now() + HOUR + 60_000
    // Consumption alone says daily (83%) governs and is under the 90% ceiling,
    // but 80% + the 15-point hold = 95% makes the weekly window the binding one.
    expect(usageBadge(cooled, true, later)).toBe('Limit reached')
    // Without the hold the same account is still comfortably eligible.
    const unheld = {
      ...cooled,
      detail: { ...detail, reservations: [] },
    }
    expect(usageBadge(unheld, true, later)).toBe('Eligible')
  })

  it('shows Limit reached for a hold-adjusted window even when the backend says eligible and no cooldown is active', () => {
    const dailyReset = new Date(Date.now() + 20 * HOUR).toISOString()
    const weeklyReset = new Date(Date.now() + 72 * HOUR).toISOString()
    const detail: AccountUsageDetail = {
      windows: [],
      // A 15-point hold against the weekly window only.
      reservations: [
        {
          reservationId: 'run-1',
          windowLabel: 'weekly',
          resetsAt: weeklyReset,
          unit: 'basis_points',
          amount: 1_500,
          reservedAt: new Date(Date.now() - 60_000).toISOString(),
          expiresAt: new Date(Date.now() + 2 * HOUR).toISOString(),
        },
      ],
      limits: { hardThreshold: 0.9 },
      limitState: 'within',
      warnings: [],
    }
    // 83% daily + 80% weekly, 90% hard ceiling, NO cooldown, and a stale
    // unadjusted backend `eligible` verdict (all windows still fresh).
    const eligible = row('eligible', 1, {
      eligibility: 'eligible',
      throttledUntil: null,
      quota: [
        snapshot('eligible', 0.83, {
          windowLabel: 'daily',
          resetsAt: dailyReset,
        }),
        snapshot('eligible', 0.8, {
          windowLabel: 'weekly',
          resetsAt: weeklyReset,
        }),
      ],
      detail,
    })
    expect(usageBadge(eligible, true, Date.now())).toBe('Limit reached')
    // Without the hold the same account stays Eligible.
    const unheld = { ...eligible, detail: { ...detail, reservations: [] } }
    expect(usageBadge(unheld, true, Date.now())).toBe('Eligible')
    // An expired hold no longer counts.
    const expired = {
      ...eligible,
      detail: {
        ...detail,
        reservations: [
          {
            ...(detail.reservations[0] as (typeof detail.reservations)[number]),
            expiresAt: new Date(Date.now() - 1_000).toISOString(),
          },
        ],
      },
    }
    expect(usageBadge(expired, true, Date.now())).toBe('Eligible')
  })

  it('returns from Limit reached to Eligible once the only hold has expired', () => {
    const dailyReset = new Date(Date.now() + 20 * HOUR).toISOString()
    const weeklyReset = new Date(Date.now() + 72 * HOUR).toISOString()
    const detail: AccountUsageDetail = {
      windows: [],
      // The 15-point weekly hold that pushed 80% to 95% has now expired.
      reservations: [
        {
          reservationId: 'run-1',
          windowLabel: 'weekly',
          resetsAt: weeklyReset,
          unit: 'basis_points',
          amount: 1_500,
          reservedAt: new Date(Date.now() - 2 * HOUR).toISOString(),
          expiresAt: new Date(Date.now() - 1_000).toISOString(),
        },
      ],
      limits: { hardThreshold: 0.9 },
      limitState: 'within',
      // The backend's hard-limit warning was derived at 95% while the hold was
      // active; it must not outlive the hold.
      warnings: [
        {
          providerId: 'codex-cli',
          accountId: 'stale',
          level: 'hard',
          windowLabel: 'weekly',
          resetsAt: weeklyReset,
          utilization: 0.95,
          threshold: 0.9,
          message: 'weekly hard threshold reached at 95%',
        },
      ],
    }
    // The backend verdict was computed while the hold was active; both windows
    // are still fresh (83% daily / 80% weekly, 90% ceiling), no cooldown.
    const stale = row('stale', 1, {
      eligibility: 'limit-reached',
      throttledUntil: null,
      quota: [
        snapshot('stale', 0.83, { windowLabel: 'daily', resetsAt: dailyReset }),
        snapshot('stale', 0.8, {
          windowLabel: 'weekly',
          resetsAt: weeklyReset,
        }),
      ],
      detail,
    })
    expect(usageBadge(stale, true, Date.now())).toBe('Eligible')
    // The hard-limit warning disappears together with the badge change.
    expect(liveWarnings(stale, Date.now())).toEqual([])
    const { unmount } = render(
      <ProviderUsagePanel
        usage={usage([stale])}
        providerName="Codex CLI"
        busy={false}
        onPolicyChange={vi.fn()}
      />,
    )
    expect(
      screen.queryByRole('list', { name: 'Exhaustion warnings' }),
    ).toBeNull()
    expect(screen.queryByText(/hard threshold reached/)).toBeNull()
    unmount()
    // While the hold is still active the badge stays Limit reached.
    const active = {
      ...stale,
      detail: {
        ...detail,
        reservations: [
          {
            ...(detail.reservations[0] as (typeof detail.reservations)[number]),
            expiresAt: new Date(Date.now() + HOUR).toISOString(),
          },
        ],
      },
    }
    expect(usageBadge(active, true, Date.now())).toBe('Limit reached')
    // ...and so does its warning (95% against the 90% ceiling).
    expect(
      liveWarnings(active, Date.now()).map((entry) => entry.level),
    ).toEqual(['hard'])
  })

  it('drops the rate limited warning once its cooldown has expired', () => {
    const throttledUntil = new Date(Date.now() - 1_000).toISOString()
    const detail: AccountUsageDetail = {
      windows: [],
      reservations: [],
      limits: null,
      limitState: 'unconfigured',
      warnings: [
        {
          providerId: 'codex-cli',
          accountId: 'cooled',
          level: 'throttled',
          windowLabel: null,
          resetsAt: null,
          utilization: null,
          threshold: null,
          message: `codex-cli account \`cooled\`: rate limited, retry after ${throttledUntil}`,
        },
      ],
    }
    const cooled = row('cooled', 1, {
      eligibility: 'throttled',
      throttledUntil,
      quota: [snapshot('cooled', 0.2)],
      detail,
    })
    expect(usageBadge(cooled, true, Date.now())).toBe('Eligible')
    expect(liveWarnings(cooled, Date.now())).toEqual([])
    const { unmount } = render(
      <ProviderUsagePanel
        usage={usage([cooled])}
        providerName="Codex CLI"
        busy={false}
        onPolicyChange={vi.fn()}
      />,
    )
    expect(screen.queryByText(/rate limited/)).toBeNull()
    unmount()
    // While the cooldown is still running the warning stays.
    const active = {
      ...cooled,
      throttledUntil: new Date(Date.now() + HOUR).toISOString(),
    }
    expect(usageBadge(active, true, Date.now())).toBe('Throttled')
    expect(
      liveWarnings(active, Date.now()).map((entry) => entry.level),
    ).toEqual(['throttled'])
  })

  it('drops an unlabeled hard warning when only a labeled window is still fresh', () => {
    const detail: AccountUsageDetail = {
      windows: [],
      reservations: [],
      limits: { hardThreshold: 0.9 },
      limitState: 'hard_reached',
      warnings: [
        {
          providerId: 'codex-cli',
          accountId: 'mixed',
          level: 'hard',
          windowLabel: null,
          resetsAt: null,
          utilization: 0.95,
          threshold: 0.9,
          message: 'hard threshold reached at 95%',
        },
      ],
    }
    const mixed = row('mixed', 1, {
      eligibility: 'limit-reached',
      quota: [
        // Expired, unlabeled 95% snapshot.
        snapshot('mixed', 0.95, {
          windowLabel: null,
          resetsAt: null,
          capturedAt: new Date(Date.now() - 20 * 60_000).toISOString(),
        }),
        // Fresh, labeled 20% snapshot far below the 90% ceiling.
        snapshot('mixed', 0.2, { windowLabel: '5h', resetsAt: null }),
      ],
      detail,
    })
    expect(usageBadge(mixed, true, Date.now())).toBe('Eligible')
    expect(liveWarnings(mixed, Date.now())).toEqual([])
  })

  it('drops an unlabeled hard warning when a fresh unlabeled window is below the ceiling', () => {
    const detail: AccountUsageDetail = {
      windows: [],
      reservations: [],
      limits: { hardThreshold: 0.9 },
      limitState: 'hard_reached',
      warnings: [
        {
          providerId: 'codex-cli',
          accountId: 'unlabeled',
          level: 'hard',
          windowLabel: null,
          resetsAt: null,
          utilization: 0.95,
          threshold: 0.9,
          message: 'hard threshold reached at 95%',
        },
      ],
    }
    const unlabeled = row('unlabeled', 1, {
      eligibility: 'limit-reached',
      quota: [
        // Expired, unlabeled 95% snapshot.
        snapshot('unlabeled', 0.95, {
          windowLabel: null,
          resetsAt: null,
          capturedAt: new Date(Date.now() - 20 * 60_000).toISOString(),
        }),
        // Fresh, unlabeled 20% snapshot far below the 90% ceiling.
        snapshot('unlabeled', 0.2, { windowLabel: null, resetsAt: null }),
      ],
      detail,
    })
    expect(usageBadge(unlabeled, true, Date.now())).toBe('Eligible')
    expect(liveWarnings(unlabeled, Date.now())).toEqual([])
  })

  it('drops a hard-limit warning whose reset-less snapshot has expired', () => {
    const detail: AccountUsageDetail = {
      windows: [],
      reservations: [],
      limits: { hardThreshold: 0.9 },
      limitState: 'hard_reached',
      warnings: [
        {
          providerId: 'codex-cli',
          accountId: 'aged',
          level: 'hard',
          windowLabel: '5h',
          resetsAt: null,
          utilization: 0.95,
          threshold: 0.9,
          message: '5h hard threshold reached at 95%',
        },
      ],
    }
    // No reset time and captured 20 minutes ago: past the 15-minute freshness
    // window, so the verified signal has expired.
    const aged = row('aged', 1, {
      eligibility: 'limit-reached',
      quota: [
        snapshot('aged', 0.95, {
          resetsAt: null,
          capturedAt: new Date(Date.now() - 20 * 60_000).toISOString(),
        }),
      ],
      detail,
    })
    expect(usageBadge(aged, true, Date.now())).toBe('Limit unverifiable')
    expect(liveWarnings(aged, Date.now())).toEqual([])
    const { unmount } = render(
      <ProviderUsagePanel
        usage={usage([aged])}
        providerName="Codex CLI"
        busy={false}
        onPolicyChange={vi.fn()}
      />,
    )
    expect(screen.queryByText(/hard threshold reached/)).toBeNull()
    unmount()
    // A still-fresh snapshot keeps the warning.
    const fresh = {
      ...aged,
      quota: [snapshot('aged', 0.95, { resetsAt: null })],
    }
    expect(liveWarnings(fresh, Date.now()).map((entry) => entry.level)).toEqual(
      ['hard'],
    )
  })

  it('picks the verified window closest to its limit and ignores invalid ones', () => {
    expect(governingSnapshot([])).toBeNull()
    const picked = governingSnapshot([
      snapshot('a', 0.3),
      snapshot('a', Number.NaN),
      snapshot('a', 0.8, { windowLabel: '7d' }),
      snapshot('a', -0.5),
    ])
    expect(picked?.windowLabel).toBe('7d')
  })

  it('formats reset countdowns and refuses past targets', () => {
    const now = 1_000_000
    expect(formatCountdown(now + 30_000, now)).toBe('under 1m')
    expect(formatCountdown(now + 14 * 60_000, now)).toBe('14m')
    expect(formatCountdown(now + 2 * HOUR + 14 * 60_000, now)).toBe('2h 14m')
    expect(formatCountdown(now + 49 * HOUR, now)).toBe('2d 1h')
    expect(formatCountdown(now - 1, now)).toBeNull()
    expect(formatCountdown(Number.NaN, now)).toBeNull()
  })
})

describe('ProviderUsagePanel', () => {
  it('shows every account side by side with rank, utilization, reset and eligibility', () => {
    render(
      <ProviderUsagePanel
        usage={MIXED}
        providerName="Codex CLI"
        busy={false}
        onPolicyChange={vi.fn()}
      />,
    )

    const list = screen.getByRole('list', {
      name: 'Codex CLI accounts by rank',
    })
    const items = within(list).getAllByRole('listitem')
    expect(items).toHaveLength(5)
    expect(items.map((item) => item.getAttribute('data-account'))).toEqual([
      'best',
      'unknown',
      'edge',
      'cooling',
      'spent',
    ])

    const best = items[0]!
    expect(within(best).getByLabelText('Rank 1')).toBeVisible()
    expect(within(best).getByText('Eligible')).toBeVisible()
    expect(within(best).getByText('Auto-selected')).toBeVisible()
    expect(within(best).getByText('20%')).toBeVisible()
    expect(within(best).getByRole('progressbar')).toHaveAttribute(
      'aria-valuenow',
      '20',
    )
    expect(within(best).getByText(/2h 1[34]m/)).toBeVisible()

    const unknown = items[1]!
    expect(within(unknown).getByText('No signal')).toBeVisible()
    expect(within(unknown).queryByRole('progressbar')).toBeNull()
    expect(within(unknown).getByText('No verified usage signal.')).toBeVisible()

    expect(within(items[2]!).getByText('Near limit')).toBeVisible()
    expect(within(items[3]!).getByText('Throttled')).toBeVisible()
    expect(within(items[3]!).getByText(/Cooldown ends in/)).toBeVisible()
    expect(within(items[4]!).getByText('Exhausted')).toBeVisible()
    expect(screen.getAllByText('Auto-selected')).toHaveLength(1)
  })

  it('summarizes eligible accounts and the earliest next reset', () => {
    render(
      <ProviderUsagePanel
        usage={MIXED}
        providerName="Codex CLI"
        busy={false}
        onPolicyChange={vi.fn()}
      />,
    )
    const summary = screen.getByText(/of 5 accounts eligible/)
    expect(summary).toHaveTextContent('3 of 5 accounts eligible')
    // The 30 minute reset on the near-limit account is the earliest.
    expect(summary).toHaveTextContent(/next reset in (29|30)m/)
    expect(summary).toHaveTextContent('auto-selected: BEST')
  })

  it('never shows an auto-selected account while pinned and marks the pin', () => {
    const pinned = usage(
      [
        row('best', 1, { quota: [snapshot('best', 0.2)] }),
        row('mine', 2, { isPinned: true }),
      ],
      { selectionMode: 'pinned', pinnedAccountId: 'mine' },
    )
    render(
      <ProviderUsagePanel
        usage={pinned}
        providerName="Codex CLI"
        busy={false}
        onPolicyChange={vi.fn()}
      />,
    )
    expect(screen.queryByText('Auto-selected')).toBeNull()
    expect(screen.getByText('Pinned', { selector: '.chip' })).toBeVisible()
    expect(screen.getByRole('radio', { name: 'Pin account' })).toBeChecked()
  })

  it('flags a failed refresh for one account without hiding the others', () => {
    const failed = usage([
      row('ok', 1, { quota: [snapshot('ok', 0.1)] }),
      row('bad', 2, { refreshFailed: true }),
    ])
    render(
      <ProviderUsagePanel
        usage={failed}
        providerName="Codex CLI"
        busy={false}
        onPolicyChange={vi.fn()}
      />,
    )
    expect(
      screen.getAllByText('Last refresh failed for this account.'),
    ).toHaveLength(1)
    expect(screen.getByText('OK')).toBeVisible()
  })
})

describe('MultiAccountUsage', () => {
  beforeEach(() => {
    vi.resetAllMocks()
  })

  it('loads usage, hides providers without accounts and refreshes on demand', async () => {
    const user = userEvent.setup()
    vi.mocked(tauri.listAccountUsage).mockResolvedValue([
      MIXED,
      usage([], { providerId: 'cursor' }),
    ])
    vi.mocked(tauri.refreshAccountUsage).mockResolvedValue([
      usage([
        row('fresh', 1, {
          isAutoSelected: true,
          quota: [snapshot('fresh', 0.4)],
        }),
      ]),
    ])
    const onUsageChange = vi.fn()
    render(
      <MultiAccountUsage
        providerNames={{ 'codex-cli': 'Codex CLI', cursor: 'Cursor' }}
        onUsageChange={onUsageChange}
      />,
    )

    expect(
      await screen.findByRole('region', { name: 'Codex CLI' }),
    ).toBeVisible()
    expect(screen.queryByRole('region', { name: 'Cursor' })).toBeNull()
    expect(tauri.listAccountUsage).toHaveBeenCalledWith(undefined)

    await user.click(screen.getByRole('button', { name: 'Refresh usage' }))
    expect(await screen.findByText('FRESH')).toBeVisible()
    expect(tauri.refreshAccountUsage).toHaveBeenCalledWith(undefined)
    expect(screen.queryByText('SPENT')).toBeNull()
    expect(onUsageChange).toHaveBeenLastCalledWith([
      expect.objectContaining({ providerId: 'codex-cli' }),
    ])
  })

  it('pins an account and returns to Auto in one click, then reloads usage', async () => {
    const user = userEvent.setup()
    vi.mocked(tauri.listAccountUsage).mockResolvedValueOnce([MIXED])
    vi.mocked(tauri.setSelectionPolicy).mockResolvedValue({
      providerId: 'codex-cli',
      mode: 'pinned',
      pinnedAccountId: 'edge',
    })
    render(<MultiAccountUsage providerNames={{ 'codex-cli': 'Codex CLI' }} />)
    await screen.findByRole('region', { name: 'Codex CLI' })

    vi.mocked(tauri.listAccountUsage).mockResolvedValueOnce([
      usage(MIXED.accounts, {
        selectionMode: 'pinned',
        pinnedAccountId: 'edge',
        autoSelectedAccountId: null,
      }),
    ])
    await user.click(screen.getByRole('radio', { name: 'Pin account' }))
    await user.selectOptions(
      screen.getByRole('combobox', { name: 'Account to pin' }),
      'edge',
    )
    await user.click(
      screen.getByRole('button', { name: 'Pin selected account' }),
    )
    expect(tauri.setSelectionPolicy).toHaveBeenCalledWith(
      'codex-cli',
      'pinned',
      'edge',
    )
    await waitFor(() =>
      expect(screen.getByRole('radio', { name: 'Pin account' })).toBeChecked(),
    )

    vi.mocked(tauri.setSelectionPolicy).mockResolvedValue({
      providerId: 'codex-cli',
      mode: 'auto',
    })
    vi.mocked(tauri.listAccountUsage).mockResolvedValueOnce([MIXED])
    await user.click(
      screen.getByRole('radio', { name: 'Auto (Usage + Reset)' }),
    )
    expect(tauri.setSelectionPolicy).toHaveBeenLastCalledWith(
      'codex-cli',
      'auto',
      undefined,
    )
    await waitFor(() =>
      expect(
        screen.getByRole('radio', { name: 'Auto (Usage + Reset)' }),
      ).toBeChecked(),
    )
  })

  it('reports a failed policy change instead of pretending it applied', async () => {
    const user = userEvent.setup()
    vi.mocked(tauri.listAccountUsage).mockResolvedValue([MIXED])
    vi.mocked(tauri.setSelectionPolicy).mockRejectedValue(
      new Error('pinned account is in use'),
    )
    render(<MultiAccountUsage providerNames={{ 'codex-cli': 'Codex CLI' }} />)
    await screen.findByRole('region', { name: 'Codex CLI' })
    await user.click(screen.getByRole('radio', { name: 'Pin account' }))
    await user.click(
      screen.getByRole('button', { name: 'Pin selected account' }),
    )
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'pinned account is in use',
    )
    expect(
      screen.getByRole('radio', { name: 'Auto (Usage + Reset)' }),
    ).toBeChecked()
  })

  it('stays quiet while the account authority is unavailable', async () => {
    vi.mocked(tauri.listAccountUsage).mockRejectedValue(
      Object.assign(new Error('authority unavailable'), {
        code: 'account-authority-unavailable',
      }),
    )
    render(<MultiAccountUsage emptyMessage="No accounts" />)
    expect(
      await screen.findByText(
        /unavailable until the account authority is ready/,
      ),
    ).toBeVisible()
    expect(screen.queryByRole('alert')).toBeNull()
    expect(screen.queryByText('No accounts')).toBeNull()
  })

  it('renders an alert for ordinary failures and an empty message when nothing is registered', async () => {
    vi.mocked(tauri.listAccountUsage).mockRejectedValueOnce(new Error('boom'))
    const { unmount } = render(<MultiAccountUsage />)
    expect(await screen.findByRole('alert')).toHaveTextContent('boom')
    unmount()

    vi.mocked(tauri.listAccountUsage).mockResolvedValue([])
    render(<MultiAccountUsage emptyMessage="No registered accounts to rank." />)
    expect(
      await screen.findByText('No registered accounts to rank.'),
    ).toBeVisible()
  })

  it('renders nothing for a provider embed without accounts', async () => {
    vi.mocked(tauri.listAccountUsage).mockResolvedValue([usage([])])
    const { container } = render(
      <MultiAccountUsage providerId="codex-cli" hideWhenEmpty />,
    )
    await waitFor(() =>
      expect(tauri.listAccountUsage).toHaveBeenCalledWith('codex-cli'),
    )
    await waitFor(() => expect(container).toBeEmptyDOMElement())
  })
})
