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
  it('renders nothing when there are 0 or 1 accounts and no missing pin', () => {
    const { container, rerender } = render(
      <SelectionPolicyControl
        usage={usage({ accounts: [], autoSelectedAccountId: null })}
        providerName="Codex CLI"
        disabled={false}
        onChange={vi.fn()}
      />,
    )
    expect(container).toBeEmptyDOMElement()

    rerender(
      <SelectionPolicyControl
        usage={usage({ accounts: [row('a')], autoSelectedAccountId: 'a' })}
        providerName="Codex CLI"
        disabled={false}
        onChange={vi.fn()}
      />,
    )
    expect(container).toBeEmptyDOMElement()
  })

  it('renders a single fixed-width select with Auto as default when >= 2 accounts', () => {
    render(
      <SelectionPolicyControl
        usage={usage()}
        providerName="Codex CLI"
        disabled={false}
        onChange={vi.fn()}
      />,
    )
    const select = screen.getByRole('combobox', {
      name: 'Account selection for Codex CLI',
    })
    expect(select).toBeVisible()
    expect(select).toHaveValue('__auto__')
    expect(screen.queryByRole('radiogroup')).toBeNull()
    expect(screen.queryByRole('button')).toBeNull()
    const options = Array.from(select.querySelectorAll('option')).map((o) => ({
      value: o.value,
      label: o.textContent,
    }))
    expect(options).toEqual([
      { value: '__auto__', label: 'Auto' },
      { value: 'pin:a', label: 'Pin: Label a' },
      { value: 'pin:b', label: 'Pin: Label b' },
    ])
  })

  it('pins an account in one step and switches back to Auto in one step', async () => {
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
    const select = screen.getByRole('combobox', {
      name: 'Account selection for Codex CLI',
    })
    await user.selectOptions(select, 'pin:b')
    expect(onChange).toHaveBeenCalledTimes(1)
    expect(onChange).toHaveBeenLastCalledWith('pinned', 'b')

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
    expect(select).toHaveValue('pin:b')
    await user.selectOptions(select, '__auto__')
    expect(onChange).toHaveBeenCalledTimes(2)
    expect(onChange).toHaveBeenLastCalledWith('auto')
  })

  it('shows recovery alert with 1-click Switch to Auto when pinned account is missing', async () => {
    const user = userEvent.setup()
    const onChange = vi.fn()
    const { rerender } = render(
      <SelectionPolicyControl
        usage={usage({
          selectionMode: 'pinned',
          pinnedAccountId: 'gone',
          autoSelectedAccountId: null,
        })}
        providerName="Codex CLI"
        disabled={false}
        onChange={onChange}
      />,
    )
    expect(screen.getByRole('alert')).toHaveTextContent(
      'The pinned account is no longer registered.',
    )
    expect(
      screen.getByRole('combobox', {
        name: 'Account selection for Codex CLI',
      }),
    ).toHaveValue('__auto__')
    await user.click(screen.getByRole('button', { name: 'Switch to Auto' }))
    expect(onChange).toHaveBeenCalledTimes(1)
    expect(onChange).toHaveBeenCalledWith('auto')

    // With <= 1 account and pinnedMissing, still show recovery alert without the select
    rerender(
      <SelectionPolicyControl
        usage={usage({
          selectionMode: 'pinned',
          pinnedAccountId: 'gone',
          autoSelectedAccountId: null,
          accounts: [row('a')],
        })}
        providerName="Codex CLI"
        disabled={false}
        onChange={onChange}
      />,
    )
    expect(screen.getByRole('alert')).toBeVisible()
    expect(screen.getByRole('button', { name: 'Switch to Auto' })).toBeVisible()
    expect(screen.queryByRole('combobox')).toBeNull()
  })

  it('disables the select and recovery button while busy', () => {
    render(
      <SelectionPolicyControl
        usage={usage({
          selectionMode: 'pinned',
          pinnedAccountId: 'gone',
          autoSelectedAccountId: null,
        })}
        providerName="Codex CLI"
        disabled
        onChange={vi.fn()}
      />,
    )
    expect(
      screen.getByRole('combobox', {
        name: 'Account selection for Codex CLI',
      }),
    ).toBeDisabled()
    expect(
      screen.getByRole('button', { name: 'Switch to Auto' }),
    ).toBeDisabled()
  })
})
