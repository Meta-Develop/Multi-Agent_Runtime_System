import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import RouterRules from './RouterRules'
import * as tauri from '@/lib/tauri'

vi.mock('@/lib/tauri', () => ({
  listProviders: vi.fn(),
  listRouteRules: vi.fn(),
  replaceRouteRules: vi.fn(),
  getSelectionPolicy: vi.fn(),
}))

const mockListProviders = vi.mocked(tauri.listProviders)
const mockListRouteRules = vi.mocked(tauri.listRouteRules)
const mockReplaceRouteRules = vi.mocked(tauri.replaceRouteRules)
const mockGetSelectionPolicy = vi.mocked(tauri.getSelectionPolicy)

describe('RouterRules page FR-9 per-route reasoning override', () => {
  beforeEach(() => {
    vi.resetAllMocks()
    mockListProviders.mockResolvedValue([
      {
        id: 'claude-code',
        displayName: 'Claude Code',
        vendor: 'Anthropic',
        authKinds: ['oauth', 'api-key'],
        maturity: 'experimental',
        installState: 'installed',
        capabilities: [
          'add-account',
          'switch-account',
          'delete-account',
          'launch-tool',
        ],
      },
    ])
    mockListRouteRules.mockResolvedValue([
      {
        matchModel: 'claude-*',
        providerId: 'claude-code',
        targetModel: 'claude-sonnet-4-6',
        maxUtilization: 0.8,
        reasoningBudget: { kind: 'budget-tokens', budgetTokens: 2048 },
      },
    ])
    mockReplaceRouteRules.mockResolvedValue()
    mockGetSelectionPolicy.mockResolvedValue([])
  })

  afterEach(() => {
    cleanup()
  })

  it('loads and saves per-route reasoning overrides', async () => {
    render(<RouterRules />)

    const modeSelect = (await screen.findByLabelText(
      'Reasoning override',
    )) as HTMLSelectElement
    expect(modeSelect.value).toBe('budget-tokens')

    const tokensInput = screen.getByLabelText(
      'Route thinking token budget',
    ) as HTMLInputElement
    expect(tokensInput.value).toBe('2048')

    fireEvent.change(tokensInput, { target: { value: '8192' } })
    fireEvent.click(screen.getByRole('button', { name: 'Save rules' }))

    await waitFor(() => {
      expect(mockReplaceRouteRules).toHaveBeenCalledWith([
        {
          matchModel: 'claude-*',
          providerId: 'claude-code',
          targetModel: 'claude-sonnet-4-6',
          maxUtilization: 0.8,
          reasoningBudget: { kind: 'budget-tokens', budgetTokens: 8192 },
        },
      ])
    })

    const status = await screen.findByRole('status')
    expect(status).toHaveTextContent(/Saved 1 routing rule/i)
    const relayLink = screen.getByRole('link', { name: 'Open Relay' })
    expect(relayLink).toHaveAttribute('href', '#/relay')
  })
  it('shows compact Auto badge by default without the verbose account-routing callout', async () => {
    render(<RouterRules />)

    const badge = await screen.findByText('Auto')
    expect(badge).toBeVisible()
    expect(
      screen.queryByText(/A rule selects a provider, not a single account/),
    ).not.toBeInTheDocument()
  })

  it("shows compact Pinned badge when a provider's account is manually pinned", async () => {
    mockGetSelectionPolicy.mockResolvedValue([
      {
        providerId: 'claude-code',
        mode: 'pinned',
        pinnedAccountId: 'work',
      },
    ])
    render(<RouterRules />)

    expect(await screen.findByText('Pinned: work')).toBeVisible()
  })

  it('keeps editing rules when the policy cannot be read', async () => {
    mockGetSelectionPolicy.mockRejectedValue(new Error('policy unreadable'))
    render(<RouterRules />)

    expect(await screen.findByLabelText('Reasoning override')).toBeVisible()
    expect(await screen.findByText('Auto')).toBeVisible()
  })

  it('filters retired cursor and gemini-cli from selectable providers while preserving legacy rule fallback display', async () => {
    mockListProviders.mockResolvedValue([
      {
        id: 'claude-code',
        displayName: 'Claude Code',
        vendor: 'Anthropic',
        authKinds: ['oauth', 'api-key'],
        maturity: 'experimental',
        installState: 'installed',
        capabilities: ['add-account', 'switch-account', 'delete-account'],
      },
      {
        id: 'cursor',
        displayName: 'Cursor',
        vendor: 'Cursor',
        authKinds: ['oauth'],
        maturity: 'experimental',
        installState: 'installed',
        capabilities: ['add-account'],
      },
      {
        id: 'gemini-cli',
        displayName: 'Gemini CLI',
        vendor: 'Google',
        authKinds: ['oauth'],
        maturity: 'experimental',
        installState: 'installed',
        capabilities: ['add-account'],
      },
    ])
    mockListRouteRules.mockResolvedValue([
      {
        matchModel: 'legacy-cursor-*',
        providerId: 'cursor',
        targetModel: 'cursor-small',
        maxUtilization: null,
      },
      {
        matchModel: 'claude-*',
        providerId: 'claude-code',
        targetModel: 'claude-sonnet-4-6',
        maxUtilization: 0.8,
      },
    ])

    render(<RouterRules />)

    const providerSelects = (await screen.findAllByLabelText(
      'Provider',
    )) as HTMLSelectElement[]
    expect(providerSelects).toHaveLength(2)

    const legacySelect = providerSelects[0]!
    const activeSelect = providerSelects[1]!

    // Legacy rule referencing retired 'cursor' falls back safely to Unavailable provider display.
    expect(legacySelect.value).toBe('cursor')
    expect(
      Array.from(legacySelect.options).map((opt) => ({
        value: opt.value,
        label: opt.textContent,
      })),
    ).toEqual([
      { value: '', label: 'Choose a provider' },
      { value: 'cursor', label: 'Unavailable provider (cursor)' },
      { value: 'claude-code', label: 'Claude Code' },
    ])

    // Active rule dropdown never exposes retired 'cursor' or 'gemini-cli' as selectable options.
    expect(activeSelect.value).toBe('claude-code')
    expect(Array.from(activeSelect.options).map((opt) => opt.value)).toEqual([
      '',
      'claude-code',
    ])
  })
})
