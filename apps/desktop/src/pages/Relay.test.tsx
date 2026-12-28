import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import Relay from './Relay'
import * as tauri from '@/lib/tauri'

vi.mock('@/lib/tauri', () => ({
  relayStatus: vi.fn(),
  startRelay: vi.fn(),
  stopRelay: vi.fn(),
  getRelaySettings: vi.fn(),
  updateRelaySettings: vi.fn(),
}))

const mockRelayStatus = vi.mocked(tauri.relayStatus)
const mockGetRelaySettings = vi.mocked(tauri.getRelaySettings)
const mockUpdateRelaySettings = vi.mocked(tauri.updateRelaySettings)

describe('Relay page FR-9 default reasoning budget', () => {
  beforeEach(() => {
    vi.resetAllMocks()
    mockRelayStatus.mockResolvedValue({
      running: false,
      bindAddress: '127.0.0.1',
      port: 8787,
      prefixes: ['/v1/chat/completions', '/v1/messages'],
    })
    mockGetRelaySettings.mockResolvedValue({
      defaultReasoningBudget: { kind: 'effort', effort: 'low' },
    })
    mockUpdateRelaySettings.mockResolvedValue()
  })

  afterEach(() => {
    cleanup()
  })

  it('loads persisted default reasoning budget and saves updated token budget', async () => {
    render(<Relay />)

    const modeSelect = (await screen.findByLabelText(
      'Default mode',
    )) as HTMLSelectElement
    expect(modeSelect.value).toBe('effort')

    const effortSelect = screen.getByLabelText(
      'Effort level',
    ) as HTMLSelectElement
    expect(effortSelect.value).toBe('low')

    fireEvent.change(modeSelect, { target: { value: 'budget-tokens' } })
    const tokensInput = screen.getByLabelText(
      'Thinking token budget',
    ) as HTMLInputElement
    fireEvent.change(tokensInput, { target: { value: '4096' } })
    fireEvent.click(screen.getByRole('button', { name: 'Save relay settings' }))

    await waitFor(() => {
      expect(mockUpdateRelaySettings).toHaveBeenCalledWith({
        defaultReasoningBudget: { kind: 'budget-tokens', budgetTokens: 4096 },
      })
    })
  })

  it('loads and toggles opt-in managed API-key relay targets cleanly', async () => {
    mockGetRelaySettings.mockResolvedValueOnce({
      defaultReasoningBudget: null,
      allowManagedApiKeyTargets: true,
    })

    render(<Relay />)

    const managedToggle = (await screen.findByLabelText(
      /Allow managed API-key accounts as relay targets/i,
    )) as HTMLInputElement
    expect(managedToggle.checked).toBe(true)

    fireEvent.click(screen.getByRole('button', { name: 'Save relay settings' }))
    await waitFor(() => {
      expect(mockUpdateRelaySettings).toHaveBeenCalledWith({
        allowManagedApiKeyTargets: true,
      })
    })

    fireEvent.click(managedToggle)
    expect(managedToggle.checked).toBe(false)
    fireEvent.click(screen.getByRole('button', { name: 'Save relay settings' }))
    await waitFor(() => {
      expect(mockUpdateRelaySettings).toHaveBeenLastCalledWith({})
    })
  })

  it('surfaces settings load failures and blocks overwriting corrupt defaults', async () => {
    mockGetRelaySettings.mockRejectedValueOnce(new Error('corrupt JSON'))

    render(<Relay />)

    const alert = await screen.findByRole('alert')
    expect(alert.textContent).toContain(
      'Could not load relay reasoning defaults',
    )
    expect(alert.textContent).toContain('corrupt JSON')
    const saveButton = screen.getByRole('button', {
      name: 'Save relay settings',
    }) as HTMLButtonElement
    expect(saveButton.disabled).toBe(true)
  })
  it('explains multi-account ranking, 429 sibling failover and manual pins', async () => {
    render(<Relay />)

    const note = await screen.findByText(
      /ranks every registered account of that provider by verified usage and reset timing/,
    )
    expect(note).toHaveTextContent('fails over to a sibling account')
    expect(note).toHaveTextContent('rate limited (429)')
    expect(note).toHaveTextContent('pinned on the Accounts page')
    expect(
      await screen.findByText(
        /By default \(Auto\) every registered API-key account/,
      ),
    ).toBeVisible()
  })
})
