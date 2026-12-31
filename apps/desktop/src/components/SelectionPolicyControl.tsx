import type { AccountSelectionMode, ProviderAccountUsage } from '@/types'

const AUTO_VALUE = '__auto__'
const PIN_PREFIX = 'pin:'

/**
 * Per-provider account selection mode: `Auto` ranks every registered account
 * by verified usage and reset timing (the default), `Pin` uses exactly one
 * account. Rendered as a single fixed-width selector only when there are at
 * least 2 accounts (or a recovery alert when a pinned account was removed).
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
  const pinned = usage.selectionMode === 'pinned'
  const hasPinnedAccount =
    pinned &&
    usage.pinnedAccountId !== null &&
    usage.accounts.some(
      (account) => account.accountId === usage.pinnedAccountId,
    )
  const pinnedMissing =
    pinned && usage.pinnedAccountId !== null && !hasPinnedAccount
  const showSelect = usage.accounts.length >= 2

  if (!showSelect && !pinnedMissing) {
    return null
  }

  const value = hasPinnedAccount
    ? `${PIN_PREFIX}${usage.pinnedAccountId}`
    : AUTO_VALUE

  return (
    <div
      className="flex flex-wrap items-center gap-2 text-sm"
      data-testid={`policy-${usage.providerId}`}
    >
      {pinnedMissing && (
        <div
          className="notice notice-warn flex items-center gap-2 py-1 text-xs"
          role="alert"
        >
          <span>The pinned account is no longer registered.</span>
          <button
            type="button"
            className="btn text-xs"
            disabled={disabled}
            onClick={() => void onChange('auto')}
          >
            Switch to Auto
          </button>
        </div>
      )}
      {showSelect && (
        <select
          aria-label={`Account selection for ${providerName}`}
          className="w-44 truncate rounded-md border border-border-subtle bg-surface-raised px-2.5 py-1 text-xs font-medium text-ink disabled:opacity-50"
          value={value}
          disabled={disabled}
          onChange={(event) => {
            const next = event.target.value
            if (next === AUTO_VALUE) {
              if (pinned) {
                void onChange('auto')
              }
              return
            }
            if (next.startsWith(PIN_PREFIX)) {
              const accountId = next.slice(PIN_PREFIX.length)
              if (accountId !== '') {
                void onChange('pinned', accountId)
              }
            }
          }}
        >
          <option value={AUTO_VALUE}>Auto</option>
          {usage.accounts.map((account) => (
            <option
              key={account.accountId}
              value={`${PIN_PREFIX}${account.accountId}`}
            >
              Pin: {account.label || account.accountId}
            </option>
          ))}
        </select>
      )}
    </div>
  )
}
