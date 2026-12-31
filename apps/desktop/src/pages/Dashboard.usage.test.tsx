import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import Dashboard from '@/pages/Dashboard'
import * as tauri from '@/lib/tauri'
import type {
  ProviderAccountList,
  ProviderAccountUsage,
  ProviderDescriptor,
} from '@/types'

vi.mock('@/lib/tauri', () => ({
  accountAuthorityState: vi.fn(),
  listAccounts: vi.fn(),
  listDependencies: vi.fn(async () => []),
  listProviders: vi.fn(),
  listQuota: vi.fn(),
  listAccountUsage: vi.fn(),
  refreshAccountUsage: vi.fn(),
  setSelectionPolicy: vi.fn(),
}))

const PROVIDER: ProviderDescriptor = {
  id: 'vibe-cli',
  displayName: 'Mistral Vibe',
  vendor: 'Mistral AI',
  authKinds: ['oauth', 'api-key'],
  maturity: 'experimental',
  installState: 'installed',
  capabilities: ['add-account', 'switch-account', 'launch-tool'],
}

function account(id: string, isSelectedForLaunch = false) {
  return {
    id,
    providerId: PROVIDER.id,
    label: `Acct ${id}`,
    maskedIdentity: null,
    authKind: 'oauth' as const,
    isActive: false,
    isSelectedForLaunch,
    isStored: true,
    isIncomplete: false,
    expiresAt: null,
    accountIncarnation: `inc-${id}`,
  }
}

const LISTING: ProviderAccountList = {
  providerId: PROVIDER.id,
  accounts: [account('a', true), account('b')],
  outcome: { kind: 'listed' },
}

function usage(autoSelected: 'a' | 'b'): ProviderAccountUsage {
  const base = {
    nearExhaustion: false,
    isPinned: false,
    isSelected: false,
    throttledUntil: null,
    quota: [],
    refreshFailed: false,
  }
  const rows = [
    { accountId: 'a', label: 'Acct a', rank: autoSelected === 'a' ? 1 : 2 },
    { accountId: 'b', label: 'Acct b', rank: autoSelected === 'b' ? 1 : 2 },
  ].map((row) => ({
    ...base,
    ...row,
    eligibility: 'eligible' as const,
    isAutoSelected: row.accountId === autoSelected,
  }))
  return {
    providerId: PROVIDER.id,
    selectionMode: 'auto',
    pinnedAccountId: null,
    autoSelectedAccountId: autoSelected,
    accounts: rows.sort((x, y) => x.rank - y.rank),
  }
}

describe('Dashboard multi-account usage', () => {
  beforeEach(() => {
    vi.resetAllMocks()
    vi.mocked(tauri.accountAuthorityState).mockResolvedValue({
      state: 'ready',
      message: 'Account authority is ready.',
      checkGeneration: 1,
    })
    vi.mocked(tauri.listDependencies).mockResolvedValue([])
    vi.mocked(tauri.listProviders).mockResolvedValue([PROVIDER])
    vi.mocked(tauri.listAccounts).mockResolvedValue([LISTING])
    vi.mocked(tauri.listQuota).mockResolvedValue([
      {
        providerId: PROVIDER.id,
        planLabel: null,
        outcome: { kind: 'no-signal' },
        snapshots: [],
      },
    ])
    vi.mocked(tauri.listAccountUsage).mockResolvedValue([usage('b')])
  })

  it('shows ranked accounts for every provider with its Auto default', async () => {
    const user = userEvent.setup()
    render(<Dashboard />, { wrapper: MemoryRouter })

    const panel = await screen.findByRole('region', { name: 'Mistral Vibe' })
    // Healthy credential store renders nothing on Dashboard
    expect(screen.queryByText(/Account authority is ready/)).toBeNull()
    expect(
      screen.queryByRole('heading', { name: /Local credential store/i }),
    ).toBeNull()
    expect(
      within(panel).getByRole('radio', { name: 'Auto (Usage + Reset)' }),
    ).toBeChecked()
    // Reset override is collapsed by default and available for non-Codex providers
    expect(
      within(panel).queryByRole('combobox', { name: 'Reset scope' }),
    ).toBeNull()
    await user.click(
      within(panel).getByRole('button', { name: 'Adjust reset…' }),
    )
    expect(
      within(panel).getByRole('combobox', { name: 'Reset scope' }),
    ).toBeVisible()
    const rows = within(
      within(panel).getByRole('list', {
        name: 'Mistral Vibe accounts by rank',
      }),
    ).getAllByRole('listitem')
    expect(rows.map((row) => row.getAttribute('data-account'))).toEqual([
      'b',
      'a',
    ])
    expect(within(rows[0]!).getByText('Auto-selected')).toBeVisible()
    expect(tauri.listAccountUsage).toHaveBeenCalledWith(undefined)
  })

  it('annotates each quota card with its rank and eligibility', async () => {
    render(<Dashboard />, { wrapper: MemoryRouter })

    const cardB = await screen.findByRole('article', { name: 'Acct b quota' })
    expect(within(cardB).getByText('Rank #1')).toBeVisible()
    expect(within(cardB).getByText('Auto-selected')).toBeVisible()
    expect(within(cardB).getByText('No signal')).toBeVisible()
    const cardA = screen.getByRole('article', { name: 'Acct a quota' })
    expect(within(cardA).getByText('Rank #2')).toBeVisible()
    expect(within(cardA).queryByText('Auto-selected')).toBeNull()
    expect(within(cardA).queryByText('Selected for app launch')).toBeNull()
  })

  it('refreshes usage from the dashboard and re-ranks the cards', async () => {
    const user = userEvent.setup()
    vi.mocked(tauri.refreshAccountUsage).mockResolvedValue([usage('a')])
    render(<Dashboard />, { wrapper: MemoryRouter })

    await screen.findByRole('article', { name: 'Acct b quota' })
    await user.click(screen.getByRole('button', { name: 'Refresh usage' }))

    expect(tauri.refreshAccountUsage).toHaveBeenCalledWith(undefined)
    const cardA = await screen.findByRole('article', { name: 'Acct a quota' })
    expect(await within(cardA).findByText('Rank #1')).toBeVisible()
    expect(within(cardA).getByText('Auto-selected')).toBeVisible()
  })

  it('reports an empty registry without inventing accounts', async () => {
    vi.mocked(tauri.listAccountUsage).mockResolvedValue([
      { ...usage('a'), accounts: [], autoSelectedAccountId: null },
    ])
    vi.mocked(tauri.listAccounts).mockResolvedValue([
      { ...LISTING, accounts: [] },
    ])
    render(<Dashboard />, { wrapper: MemoryRouter })
    expect(
      await screen.findByText(/No registered accounts to rank yet/),
    ).toBeVisible()
  })

  it('groups Antigravity 4-bucket quota by model on both the quota card and usage panel', async () => {
    const capturedAt = new Date(Date.now() - 60_000).toISOString()
    const fiveHourReset = new Date(Date.now() + 4 * 3_600_000).toISOString()
    const weeklyReset = new Date(Date.now() + 5 * 24 * 3_600_000).toISOString()
    const agyProvider: ProviderDescriptor = {
      id: 'antigravity-cli',
      displayName: 'Antigravity CLI',
      vendor: 'Google',
      authKinds: ['oauth'],
      maturity: 'experimental',
      installState: 'installed',
      capabilities: ['add-account', 'switch-account', 'launch-tool'],
    }
    const snapshots = [
      {
        accountId: 'agy-main',
        accountIncarnation: 'inc-agy',
        model: 'Claude and GPT models',
        utilization: 0.98,
        windowLabel: 'weekly',
        resetsAt: weeklyReset,
        capturedAt,
        source: 'api' as const,
      },
      {
        accountId: 'agy-main',
        accountIncarnation: 'inc-agy',
        model: 'Gemini Models',
        utilization: 0.37,
        windowLabel: 'weekly',
        resetsAt: weeklyReset,
        capturedAt,
        source: 'api' as const,
      },
      {
        accountId: 'agy-main',
        accountIncarnation: 'inc-agy',
        model: 'Claude and GPT models',
        utilization: 0,
        windowLabel: '5h',
        resetsAt: fiveHourReset,
        capturedAt,
        source: 'api' as const,
      },
      {
        accountId: 'agy-main',
        accountIncarnation: 'inc-agy',
        model: 'Gemini Models',
        utilization: 0.07,
        windowLabel: '5h',
        resetsAt: fiveHourReset,
        capturedAt,
        source: 'api' as const,
      },
    ]

    vi.mocked(tauri.listProviders).mockResolvedValue([agyProvider])
    vi.mocked(tauri.listAccounts).mockResolvedValue([
      {
        providerId: agyProvider.id,
        outcome: { kind: 'listed' },
        accounts: [
          {
            id: 'agy-main',
            providerId: agyProvider.id,
            label: 'AGY Main',
            maskedIdentity: null,
            authKind: 'oauth',
            isActive: true,
            isSelectedForLaunch: true,
            isStored: true,
            isIncomplete: false,
            expiresAt: null,
            accountIncarnation: 'inc-agy',
          },
        ],
      },
    ])
    vi.mocked(tauri.listQuota).mockResolvedValue([
      {
        providerId: agyProvider.id,
        planLabel: null,
        outcome: { kind: 'available' },
        snapshots,
      },
    ])
    vi.mocked(tauri.listAccountUsage).mockResolvedValue([
      {
        providerId: agyProvider.id,
        selectionMode: 'auto',
        pinnedAccountId: null,
        autoSelectedAccountId: 'agy-main',
        accounts: [
          {
            accountId: 'agy-main',
            label: 'AGY Main',
            rank: 1,
            eligibility: 'eligible',
            nearExhaustion: false,
            isAutoSelected: true,
            isPinned: false,
            isSelected: true,
            throttledUntil: null,
            quota: snapshots,
            refreshFailed: false,
          },
        ],
      },
    ])

    render(<Dashboard />, { wrapper: MemoryRouter })

    const card = await screen.findByRole('article', { name: 'AGY Main quota' })
    const geminiSection = within(card).getByRole('region', {
      name: 'Gemini Models quota',
    })
    const geminiItems = within(
      within(geminiSection).getByRole('list', {
        name: 'Gemini Models quota snapshots',
      }),
    ).getAllByRole('listitem')
    expect(geminiItems).toHaveLength(2)
    expect(geminiItems[0]).toHaveTextContent('93% remaining')
    expect(geminiItems[0]).toHaveTextContent('5h')
    expect(geminiItems[1]).toHaveTextContent('63% remaining')
    expect(geminiItems[1]).toHaveTextContent('weekly')

    const claudeSection = within(card).getByRole('region', {
      name: 'Claude and GPT models quota',
    })
    const claudeItems = within(
      within(claudeSection).getByRole('list', {
        name: 'Claude and GPT models quota snapshots',
      }),
    ).getAllByRole('listitem')
    expect(claudeItems).toHaveLength(2)
    expect(claudeItems[0]).toHaveTextContent('100% remaining')
    expect(claudeItems[0]).toHaveTextContent('5h')
    expect(claudeItems[1]).toHaveTextContent('2% remaining')
    expect(claudeItems[1]).toHaveTextContent('weekly')

    const panel = screen.getByRole('region', { name: 'Antigravity CLI' })
    const panelGroups = within(panel).getAllByRole('group')
    expect(panelGroups.map((g) => g.getAttribute('aria-label'))).toEqual([
      'Gemini Models',
      'Claude and GPT models',
    ])
    expect(within(panelGroups[0]!).getByText('7%')).toBeVisible()
    expect(within(panelGroups[0]!).getByText('37%')).toBeVisible()
    expect(within(panelGroups[1]!).getByText('0%')).toBeVisible()
    expect(within(panelGroups[1]!).getByText('98%')).toBeVisible()
  })

  it('hides both retired Gemini CLI and Cursor from Dashboard quota cards and usage panels', async () => {
    const retiredGemini: ProviderDescriptor = {
      id: 'gemini-cli',
      displayName: 'Gemini CLI',
      vendor: 'Google',
      authKinds: ['oauth'],
      maturity: 'experimental',
      installState: 'installed',
      capabilities: ['add-account'],
    }
    const retiredCursor: ProviderDescriptor = {
      id: 'cursor',
      displayName: 'Cursor',
      vendor: 'Anysphere',
      authKinds: ['oauth'],
      maturity: 'experimental',
      installState: 'installed',
      capabilities: ['add-account'],
    }
    vi.mocked(tauri.listProviders).mockResolvedValue([
      PROVIDER,
      retiredGemini,
      retiredCursor,
    ])
    vi.mocked(tauri.listAccounts).mockResolvedValue([
      LISTING,
      {
        providerId: 'gemini-cli',
        outcome: { kind: 'listed' },
        accounts: [
          {
            ...account('g1'),
            providerId: 'gemini-cli',
            label: 'Gemini Work',
          },
        ],
      },
      {
        providerId: 'cursor',
        outcome: { kind: 'listed' },
        accounts: [
          {
            ...account('cur1'),
            providerId: 'cursor',
            label: 'Cursor Work',
          },
        ],
      },
    ])
    vi.mocked(tauri.listAccountUsage).mockResolvedValue([
      usage('b'),
      {
        ...usage('a'),
        providerId: 'gemini-cli',
      },
      {
        ...usage('a'),
        providerId: 'cursor',
      },
    ])

    render(<Dashboard />, { wrapper: MemoryRouter })

    expect(
      await screen.findByRole('region', { name: 'Mistral Vibe' }),
    ).toBeVisible()
    expect(screen.queryByRole('region', { name: 'Gemini CLI' })).toBeNull()
    expect(screen.queryByRole('region', { name: 'Cursor' })).toBeNull()
    expect(
      screen.queryByRole('article', { name: 'Gemini Work quota' }),
    ).toBeNull()
    expect(
      screen.queryByRole('article', { name: 'Cursor Work quota' }),
    ).toBeNull()
  })
})
