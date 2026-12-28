import { useId, useState } from 'react'
import type { AccountSelectionMode, ProviderAccountUsage } from '@/types'

/** Visible label of the default mode; shared with page copy and tests. */
export const AUTO_MODE_LABEL = 'Auto (Usage + Reset)'
export const PIN_MODE_LABEL = 'Pin account'

/**
 * Per-provider account selection mode: `Auto` ranks every registered account
 * by verified usage and reset timing (the default), `Pin` uses exactly one
 * account. Switching back to Auto is a single click.
 */
export default function SelectionPolicyControl({
  usage,
  providerName,
  disabled,
  onChange,
}: {
  usage: ProviderAccountUsage
  providerName: string
  disabled: boolean
  onChange: (
    mode: AccountSelectionMode,
    pinnedAccountId?: string,
  ) => void | Promise<void>
}) {
  const id = useId()
  const selectId = `${id}-pin-account`
  const pinned = usage.selectionMode === 'pinned'
  const [choosing, setChoosing] = useState(false)
  const [choice, setChoice] = useState('')
  const hasAccounts = usage.accounts.length > 0
  const pinnedMissing =
    pinned &&
    usage.pinnedAccountId !== null &&
    !usage.accounts.some(
      (account) => account.accountId === usage.pinnedAccountId,
    )
  const showPicker = hasAccounts && choosing
  const defaultChoice =
    usage.accounts.find((account) => account.isPinned)?.accountId ??
    usage.accounts[0]?.accountId ??
    ''
  const selectedChoice = usage.accounts.some(
    (account) => account.accountId === choice,
  )
    ? choice
    : defaultChoice

  return (
    <div
      className="space-y-2 text-sm"
      data-testid={`policy-${usage.providerId}`}
    >
      <div
        role="radiogroup"
        aria-label={`${providerName} account selection`}
        className="inline-flex rounded-md border border-border-subtle bg-surface p-0.5 text-xs"
      >
        <button
          type="button"
          role="radio"
          aria-checked={!pinned}
          disabled={disabled}
          className={
            !pinned
              ? 'rounded px-2.5 py-1 font-medium bg-surface-raised text-ink shadow-xs'
              : 'rounded px-2.5 py-1 text-ink-muted hover:text-ink'
          }
          onClick={() => {
            setChoosing(false)
            if (pinned) {
              void onChange('auto')
            }
          }}
        >
          {AUTO_MODE_LABEL}
        </button>
        <button
          type="button"
          role="radio"
          aria-checked={pinned}
          disabled={disabled || !hasAccounts}
          className={
            pinned
              ? 'rounded px-2.5 py-1 font-medium bg-surface-raised text-ink shadow-xs'
              : 'rounded px-2.5 py-1 text-ink-muted hover:text-ink'
          }
          onClick={() => setChoosing(true)}
        >
          {PIN_MODE_LABEL}
        </button>
      </div>
      <p className="text-xs text-ink-muted">
        {pinned
          ? `Pinned: ${providerName} always uses the chosen account. Switch back to Auto to rank by usage and reset timing.`
          : `Auto: every registered ${providerName} account is ranked by verified usage and reset timing; exhausted or throttled accounts are avoided.`}
      </p>
      {pinnedMissing && (
        <p className="notice notice-warn" role="alert">
          The pinned account is no longer registered. Pick another account or
          switch back to Auto.
        </p>
      )}
      {showPicker && (
        <div className="flex flex-wrap items-center gap-2">
          <label htmlFor={selectId} className="text-xs font-medium">
            Account to pin
          </label>
          <select
            id={selectId}
            className="rounded border border-border-subtle bg-surface-raised px-2 py-1 text-xs"
            value={selectedChoice}
            disabled={disabled}
            onChange={(event) => setChoice(event.target.value)}
          >
            {usage.accounts.map((account) => (
              <option key={account.accountId} value={account.accountId}>
                {account.label || account.accountId}
              </option>
            ))}
          </select>
          <button
            type="button"
            className="btn text-xs"
            disabled={disabled || selectedChoice === ''}
            onClick={() => {
              setChoosing(false)
              void onChange('pinned', selectedChoice)
            }}
          >
            Pin selected account
          </button>
          <button
            type="button"
            className="btn text-xs"
            disabled={disabled}
            onClick={() => setChoosing(false)}
          >
            Cancel
          </button>
        </div>
      )}
    </div>
  )
}
