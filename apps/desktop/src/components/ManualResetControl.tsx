import { useId, useState } from 'react'
import type { FormEvent } from 'react'
import { clearResetOverride, setResetOverride } from '@/lib/tauri'
import type { ManualResetOverride, ProviderAccountUsage } from '@/types'

const PRESET_HOURS = [1, 3, 12, 24]

function localDateTime(epochMs: number): string {
  const date = new Date(epochMs)
  return new Date(epochMs - date.getTimezoneOffset() * 60_000)
    .toISOString()
    .slice(0, 16)
}

export default function ManualResetControl({
  id: formId,
  usage,
  busy,
  active,
  onChange,
}: {
  id?: string
  usage: ProviderAccountUsage
  busy: boolean
  active: readonly ManualResetOverride[]
  onChange: (change: () => Promise<unknown>) => Promise<void>
}) {
  const id = useId()
  const [scope, setScope] = useState('')
  const [dateTime, setDateTime] = useState('')
  const [note, setNote] = useState('')
  const [error, setError] = useState<string | null>(null)
  const accountId = scope || null
  const scopeAvailable =
    accountId === null ||
    usage.accounts.some((account) => account.accountId === accountId)

  function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!scopeAvailable) return
    const time = Date.parse(dateTime)
    if (!Number.isFinite(time) || time <= Date.now()) {
      setError('Choose a future reset time.')
      return
    }
    setError(null)
    void onChange(() =>
      setResetOverride({
        providerId: usage.providerId,
        accountId,
        resetsAt: new Date(time).toISOString(),
        note: note.trim() || null,
      }),
    )
  }

  return (
    <form
      id={formId}
      onSubmit={save}
      className="mt-3 border-t border-border-subtle pt-3"
    >
      <fieldset disabled={busy} className="flex flex-wrap items-end gap-2">
        <legend className="mb-2 text-xs font-semibold">
          Schedule manual reset
        </legend>
        <label htmlFor={`${id}-scope`} className="grid gap-1 text-xs">
          Reset scope
          <select
            id={`${id}-scope`}
            className="field"
            value={scope}
            onChange={(event) => setScope(event.target.value)}
          >
            <option value="">All accounts</option>
            {!scopeAvailable && (
              <option value={scope} disabled>
                {scope} (unavailable)
              </option>
            )}
            {usage.accounts.map((account) => (
              <option key={account.accountId} value={account.accountId}>
                {account.label || account.accountId}
              </option>
            ))}
          </select>
        </label>
        <div className="grid gap-1">
          <label htmlFor={`${id}-time`} className="text-xs">
            Reset time (local)
          </label>
          <input
            id={`${id}-time`}
            className="field"
            type="datetime-local"
            required
            value={dateTime}
            onChange={(event) => setDateTime(event.target.value)}
          />
        </div>
        <div
          className="flex flex-wrap gap-1"
          role="group"
          aria-label="Reset time presets"
        >
          {PRESET_HOURS.map((hours) => (
            <button
              key={hours}
              type="button"
              className="btn"
              onClick={() => {
                setDateTime(localDateTime(Date.now() + hours * 3_600_000))
                setError(null)
              }}
            >
              +{hours}h
            </button>
          ))}
        </div>
        <label htmlFor={`${id}-note`} className="grid gap-1 text-xs">
          Note (optional)
          <input
            id={`${id}-note`}
            className="field"
            placeholder="e.g. Surprise global reset"
            maxLength={256}
            value={note}
            onChange={(event) => setNote(event.target.value)}
          />
        </label>
        <button className="btn" type="submit" disabled={!scopeAvailable}>
          Set reset
        </button>
        <button
          className="btn"
          type="button"
          disabled={!active.some((entry) => entry.accountId === accountId)}
          onClick={() => {
            setError(null)
            void onChange(() => clearResetOverride(usage.providerId, accountId))
          }}
        >
          Clear
        </button>
      </fieldset>
      {error !== null && (
        <p className="mt-2 text-xs text-warn" role="alert">
          {error}
        </p>
      )}
    </form>
  )
}
