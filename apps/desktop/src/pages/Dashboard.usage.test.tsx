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
    expect(within(cardA).getByText('Selected for app launch')).toBeVisible()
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
})
