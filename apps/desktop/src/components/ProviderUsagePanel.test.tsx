import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import ProviderUsagePanel, {
  MultiAccountUsage,
  formatCountdown,
  governingSnapshot,
  usageBadge,
} from '@/components/ProviderUsagePanel'
import * as tauri from '@/lib/tauri'
import type {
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
