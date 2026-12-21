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
}))

const mockListProviders = vi.mocked(tauri.listProviders)
const mockListRouteRules = vi.mocked(tauri.listRouteRules)
const mockReplaceRouteRules = vi.mocked(tauri.replaceRouteRules)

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
  })
})
