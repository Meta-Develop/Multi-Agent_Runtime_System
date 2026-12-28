import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it, vi } from 'vitest'
import SelectionPolicyControl from '@/components/SelectionPolicyControl'
import type { ProviderAccountUsage, RankedAccountUsage } from '@/types'

function row(accountId: string, overrides: Partial<RankedAccountUsage> = {}) {
  return {
    accountId,
    label: `Label ${accountId}`,
    rank: 1,
    eligibility: 'eligible',
    nearExhaustion: false,
    isAutoSelected: false,
    isPinned: false,
    isSelected: false,
    throttledUntil: null,
    quota: [],
    refreshFailed: false,
    ...overrides,
  } satisfies RankedAccountUsage
}

function usage(
  overrides: Partial<ProviderAccountUsage> = {},
): ProviderAccountUsage {
  return {
    providerId: 'codex-cli',
    selectionMode: 'auto',
    pinnedAccountId: null,
    autoSelectedAccountId: 'a',
    accounts: [row('a'), row('b')],
    ...overrides,
  }
}

describe('SelectionPolicyControl', () => {
  it('presents Auto (Usage + Reset) as the default mode', () => {
    render(
      <SelectionPolicyControl
        usage={usage()}
        providerName="Codex CLI"
        disabled={false}
        onChange={vi.fn()}
      />,
    )
    const group = screen.getByRole('radiogroup', {
      name: 'Codex CLI account selection',
    })
    expect(group).toBeVisible()
    expect(
      screen.getByRole('radio', { name: 'Auto (Usage + Reset)' }),
    ).toBeChecked()
    expect(screen.getByRole('radio', { name: 'Pin account' })).not.toBeChecked()
    expect(
      screen.getByText(/ranked by verified usage and reset timing/),
    ).toBeVisible()
  })

  it('pins the chosen account only after an explicit confirmation', async () => {
    const user = userEvent.setup()
    const onChange = vi.fn()
    render(
      <SelectionPolicyControl
        usage={usage()}
        providerName="Codex CLI"
        disabled={false}
        onChange={onChange}
      />,
    )
    await user.click(screen.getByRole('radio', { name: 'Pin account' }))
    expect(onChange).not.toHaveBeenCalled()
    await user.selectOptions(
      screen.getByRole('combobox', { name: 'Account to pin' }),
      'b',
    )
    await user.click(
      screen.getByRole('button', { name: 'Pin selected account' }),
    )
    expect(onChange).toHaveBeenCalledWith('pinned', 'b')
    expect(screen.queryByRole('combobox')).toBeNull()
  })

  it('defaults the picker to the first account and can be cancelled', async () => {
    const user = userEvent.setup()
    const onChange = vi.fn()
    render(
      <SelectionPolicyControl
        usage={usage()}
        providerName="Codex CLI"
        disabled={false}
        onChange={onChange}
      />,
    )
    await user.click(screen.getByRole('radio', { name: 'Pin account' }))
    expect(
      screen.getByRole('combobox', { name: 'Account to pin' }),
    ).toHaveValue('a')
    await user.click(screen.getByRole('button', { name: 'Cancel' }))
    expect(screen.queryByRole('combobox')).toBeNull()
    expect(onChange).not.toHaveBeenCalled()
  })

  it('returns from a pin to Auto in one click and ignores Auto when already Auto', async () => {
    const user = userEvent.setup()
    const onChange = vi.fn()
    const { rerender } = render(
      <SelectionPolicyControl
        usage={usage()}
        providerName="Codex CLI"
        disabled={false}
        onChange={onChange}
      />,
    )
    await user.click(
      screen.getByRole('radio', { name: 'Auto (Usage + Reset)' }),
    )
    expect(onChange).not.toHaveBeenCalled()

    rerender(
      <SelectionPolicyControl
        usage={usage({
          selectionMode: 'pinned',
          pinnedAccountId: 'b',
          autoSelectedAccountId: null,
          accounts: [row('a'), row('b', { isPinned: true })],
        })}
        providerName="Codex CLI"
        disabled={false}
        onChange={onChange}
      />,
    )
    expect(screen.getByRole('radio', { name: 'Pin account' })).toBeChecked()
    await user.click(
      screen.getByRole('radio', { name: 'Auto (Usage + Reset)' }),
    )
    expect(onChange).toHaveBeenCalledTimes(1)
    expect(onChange).toHaveBeenCalledWith('auto')
  })

  it('warns when the pinned account is no longer registered', () => {
    render(
      <SelectionPolicyControl
        usage={usage({
          selectionMode: 'pinned',
          pinnedAccountId: 'gone',
          autoSelectedAccountId: null,
        })}
        providerName="Codex CLI"
        disabled={false}
        onChange={vi.fn()}
      />,
    )
    expect(screen.getByRole('alert')).toHaveTextContent(
      'The pinned account is no longer registered.',
    )
  })

  it('disables every control while busy and Pin without accounts', () => {
    const { rerender } = render(
      <SelectionPolicyControl
        usage={usage()}
        providerName="Codex CLI"
        disabled
        onChange={vi.fn()}
      />,
    )
    expect(screen.getByRole('radio', { name: 'Pin account' })).toBeDisabled()
    expect(
      screen.getByRole('radio', { name: 'Auto (Usage + Reset)' }),
    ).toBeDisabled()
    rerender(
      <SelectionPolicyControl
        usage={usage({ accounts: [], autoSelectedAccountId: null })}
        providerName="Codex CLI"
        disabled={false}
        onChange={vi.fn()}
      />,
    )
    expect(screen.getByRole('radio', { name: 'Pin account' })).toBeDisabled()
  })
})
