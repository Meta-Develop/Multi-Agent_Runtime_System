import { useEffect, useState, type FormEvent } from 'react'
import PageHeader from '@/components/PageHeader'
import {
  getRelaySettings,
  relayStatus,
  startRelay,
  stopRelay,
  updateRelaySettings,
} from '@/lib/tauri'
import type {
  ReasoningBudgetConfig,
  ReasoningEffort,
  RelaySettings,
  RelayStatus,
} from '@/types'

const primaryButton = 'btn btn-primary'
const dangerButton = 'btn btn-danger'
const fieldClass = 'field mt-1'

type ReasoningMode = 'none' | 'effort' | 'budget-tokens'
const EFFORT_OPTIONS: readonly ReasoningEffort[] = [
  'minimal',
  'low',
  'medium',
  'high',
]
const MAX_BUDGET_TOKENS = 1_000_000

export default function Relay() {
  const [status, setStatus] = useState<RelayStatus | null>(null)
  const [loading, setLoading] = useState(true)
  const [queryEpoch, setQueryEpoch] = useState(0)
  const [pending, setPending] = useState<'start' | 'stop' | null>(null)
  const [error, setError] = useState<string | null>(null)

  const [reasoningMode, setReasoningMode] = useState<ReasoningMode>('none')
  const [reasoningEffort, setReasoningEffort] =
    useState<ReasoningEffort>('medium')
  const [reasoningTokens, setReasoningTokens] = useState('2048')
  const [allowManagedApiKeyTargets, setAllowManagedApiKeyTargets] =
    useState(false)
  const [savingSettings, setSavingSettings] = useState(false)
  const [settingsLoadFailed, setSettingsLoadFailed] = useState(false)
  const [settingsError, setSettingsError] = useState<string | null>(null)
  const [settingsStatus, setSettingsStatus] = useState<string | null>(null)

  useEffect(() => {
    let cancelled = false
    Promise.allSettled([relayStatus(), getRelaySettings()])
      .then(([statusResult, settingsResult]) => {
        if (cancelled) return
        if (statusResult.status === 'fulfilled') {
          setStatus(statusResult.value)
          setError(null)
        } else {
          setError(String(statusResult.reason))
        }
        if (settingsResult.status === 'fulfilled') {
          applySettingsToForm(settingsResult.value)
          setSettingsLoadFailed(false)
          setSettingsError(null)
        } else {
          setSettingsLoadFailed(true)
          setSettingsError(
            `Could not load relay reasoning defaults: ${String(settingsResult.reason)}`,
          )
        }
      })
      .finally(() => {
        if (cancelled) return
        setLoading(false)
      })
    return () => {
      cancelled = true
    }
  }, [queryEpoch])

  function applySettingsToForm(settings: RelaySettings) {
    const budget = settings.defaultReasoningBudget ?? null
    if (budget === null) {
      setReasoningMode('none')
    } else if (budget.kind === 'effort') {
      setReasoningMode('effort')
      setReasoningEffort(budget.effort)
    } else {
      setReasoningMode('budget-tokens')
      setReasoningTokens(String(budget.budgetTokens))
    }
    setAllowManagedApiKeyTargets(settings.allowManagedApiKeyTargets === true)
  }

  async function setRunning(running: boolean) {
    const action = running ? 'start' : 'stop'
    setPending(action)
    setError(null)
    try {
      setStatus(await (running ? startRelay() : stopRelay()))
    } catch (cause: unknown) {
      setError(String(cause))
      try {
        setStatus(await relayStatus())
      } catch {
        setStatus(null)
      }
    } finally {
      setPending(null)
    }
  }

  async function handleSaveDefaults(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setSettingsError(null)
    setSettingsStatus(null)

    let defaultReasoningBudget: ReasoningBudgetConfig | null = null
    if (reasoningMode === 'effort') {
      defaultReasoningBudget = { kind: 'effort', effort: reasoningEffort }
    } else if (reasoningMode === 'budget-tokens') {
      const trimmed = reasoningTokens.trim()
      const parsed = trimmed === '' ? Number.NaN : Number(trimmed)
      if (
        !Number.isInteger(parsed) ||
        parsed < 0 ||
        parsed > MAX_BUDGET_TOKENS
      ) {
        setSettingsError(
          `Token budget must be an integer between 0 and ${MAX_BUDGET_TOKENS}.`,
        )
        return
      }
      defaultReasoningBudget = {
        kind: 'budget-tokens',
        budgetTokens: parsed,
      }
    }

    setSavingSettings(true)
    try {
      const nextSettings: RelaySettings = {}
      if (defaultReasoningBudget !== null) {
        nextSettings.defaultReasoningBudget = defaultReasoningBudget
      }
      if (allowManagedApiKeyTargets) {
        nextSettings.allowManagedApiKeyTargets = true
      }
      await updateRelaySettings(nextSettings)
      setSettingsStatus(
        'Saved relay policy settings. Restart the relay if it is running to apply changes.',
      )
    } catch (cause: unknown) {
      setSettingsError(`Could not save relay settings: ${String(cause)}`)
    } finally {
      setSavingSettings(false)
    }
  }

  return (
    <>
      <PageHeader
        title="Relay"
        description="Local HTTP endpoint that adapts between OpenAI, Anthropic, and Gemini wire formats."
      />
      <p className="mb-4 text-sm text-ink-muted" data-relay-account-routing>
        Routing rules pick a provider; the relay then ranks every registered
        account of that provider by verified usage and reset timing and fails
        over to a sibling account automatically when one is rate limited (429).
        A provider pinned on the Accounts page always uses its pinned account.
        Observed usage and cooldowns persist across restarts.
      </p>
      {loading && (
        <p className="text-sm text-ink-muted" role="status">
          Loading relay state…
        </p>
      )}
      {error !== null && (
        <p className="notice notice-danger mb-4" role="alert">
          Relay operation failed: {error}
        </p>
      )}
      {!loading && status === null && (
        <button
          type="button"
          className={primaryButton}
          onClick={() => {
            setError(null)
            setLoading(true)
            setQueryEpoch((epoch) => epoch + 1)
          }}
        >
          Retry relay status
        </button>
      )}
      {status !== null && (
        <div className="space-y-6">
          <section
            className="panel p-6"
            aria-labelledby="relay-status-heading"
            aria-busy={pending !== null}
          >
            <div className="flex flex-wrap items-center justify-between gap-4">
              <div>
                <h2
                  id="relay-status-heading"
                  className="text-base font-semibold"
                >
                  Listener status
                </h2>
                <p className="mt-2 text-sm" aria-live="polite">
                  {pending === null ? (
                    <span
                      className={
                        status.running ? 'chip chip-ok' : 'chip chip-muted'
                      }
                    >
                      {status.running ? 'Running' : 'Stopped'}
                    </span>
                  ) : (
                    <span className="text-ink-muted">
                      {pending === 'start' ? 'Starting…' : 'Stopping…'}
                    </span>
                  )}
                </p>
              </div>
              <button
                type="button"
                disabled={pending !== null}
                className={status.running ? dangerButton : primaryButton}
                onClick={() => {
                  void setRunning(!status.running)
                }}
              >
                {pending === 'start'
                  ? 'Starting…'
                  : pending === 'stop'
                    ? 'Stopping…'
                    : status.running
                      ? 'Stop relay'
                      : 'Start relay'}
              </button>
            </div>

            <dl className="mt-6 grid gap-4 text-sm sm:grid-cols-2">
              <div>
                <dt className="font-medium">Configured address</dt>
                <dd className="mt-1 text-ink-muted">
                  <code className="font-mono">{relayOrigin(status)}</code>
                </dd>
              </div>
              <div>
                <dt className="font-medium">Network exposure</dt>
                <dd className="mt-1 text-ink-muted">
                  {isLoopback(status.bindAddress)
                    ? 'Loopback only'
                    : 'Non-loopback, authentication required by the relay core'}
                </dd>
              </div>
            </dl>

            <h3 className="mt-6 text-sm font-medium">
              Configured path prefixes
            </h3>
            {status.prefixes.length === 0 ? (
              <p className="mt-2 text-sm text-ink-muted">
                No path prefixes are configured.
              </p>
            ) : (
              <ul className="mt-2 space-y-2">
                {status.prefixes.map((prefix) => (
                  <li key={prefix}>
                    <code className="font-mono text-sm">{prefix}</code>
                  </li>
                ))}
              </ul>
            )}
          </section>

          <section
            className="panel p-6"
            aria-labelledby="relay-reasoning-heading"
          >
            <h2
              id="relay-reasoning-heading"
              className="text-base font-semibold"
            >
              Default reasoning budget
            </h2>
            <p className="mt-1 text-sm text-ink-muted">
              Applied when neither the inbound request nor the matched routing
              rule sets a reasoning budget. Precedence: request field &gt;
              per-route override &gt; default.
            </p>
            <form
              className="mt-4 space-y-4"
              aria-busy={savingSettings}
              onSubmit={(event) => {
                void handleSaveDefaults(event)
              }}
            >
              <div className="grid gap-4 sm:grid-cols-2">
                <div>
                  <label
                    htmlFor="relay-default-reasoning-mode"
                    className="block text-sm font-medium"
                  >
                    Default mode
                  </label>
                  <select
                    id="relay-default-reasoning-mode"
                    className={fieldClass}
                    value={reasoningMode}
                    disabled={savingSettings}
                    onChange={(event) => {
                      setReasoningMode(event.target.value as ReasoningMode)
                      setSettingsError(null)
                      setSettingsStatus(null)
                    }}
                  >
                    <option value="none">None (pass through)</option>
                    <option value="effort">Categorical effort</option>
                    <option value="budget-tokens">Token budget</option>
                  </select>
                </div>

                {reasoningMode === 'effort' && (
                  <div>
                    <label
                      htmlFor="relay-default-reasoning-effort"
                      className="block text-sm font-medium"
                    >
                      Effort level
                    </label>
                    <select
                      id="relay-default-reasoning-effort"
                      className={fieldClass}
                      value={reasoningEffort}
                      disabled={savingSettings}
                      onChange={(event) => {
                        setReasoningEffort(
                          event.target.value as ReasoningEffort,
                        )
                        setSettingsError(null)
                        setSettingsStatus(null)
                      }}
                    >
                      {EFFORT_OPTIONS.map((effort) => (
                        <option key={effort} value={effort}>
                          {effort}
                        </option>
                      ))}
                    </select>
                  </div>
                )}

                {reasoningMode === 'budget-tokens' && (
                  <div>
                    <label
                      htmlFor="relay-default-reasoning-tokens"
                      className="block text-sm font-medium"
                    >
                      Thinking token budget
                    </label>
                    <input
                      id="relay-default-reasoning-tokens"
                      type="number"
                      min="0"
                      max={MAX_BUDGET_TOKENS}
                      step="1"
                      className={fieldClass}
                      value={reasoningTokens}
                      disabled={savingSettings}
                      onChange={(event) => {
                        setReasoningTokens(event.target.value)
                        setSettingsError(null)
                        setSettingsStatus(null)
                      }}
                    />
                  </div>
                )}
              </div>

              <div className="rounded-md border border-border p-4">
                <label
                  htmlFor="relay-allow-managed-api-keys"
                  className="flex items-start gap-3 text-sm"
                >
                  <input
                    id="relay-allow-managed-api-keys"
                    type="checkbox"
                    className="mt-0.5"
                    checked={allowManagedApiKeyTargets}
                    disabled={savingSettings}
                    onChange={(event) => {
                      setAllowManagedApiKeyTargets(event.target.checked)
                      setSettingsError(null)
                      setSettingsStatus(null)
                    }}
                  />
                  <span>
                    <span className="block font-medium">
                      Allow managed API-key accounts as relay targets
                    </span>
                    <span className="mt-1 block text-ink-muted">
                      Off by default (environment variables only). When enabled,
                      starting the desktop relay resolves uncovered routing
                      rules from CredentialStore API-key accounts (Gemini CLI
                      and Claude Code) pinned to each vendor&apos;s official
                      HTTPS host. By default (Auto) every registered API-key
                      account of a rule&apos;s provider is a relay target; a
                      provider pinned on the Accounts page relays only its
                      pinned account. Vendor OAuth homes are never extracted,
                      and headless <code>cam-relay</code> refuses this setting.
                    </span>
                  </span>
                </label>
              </div>

              <button
                type="submit"
                disabled={savingSettings || settingsLoadFailed}
                className={primaryButton}
              >
                {savingSettings ? 'Saving…' : 'Save relay settings'}
              </button>

              {settingsError !== null && (
                <p className="notice notice-danger" role="alert">
                  {settingsError}
                </p>
              )}
              {settingsStatus !== null && (
                <p className="text-sm text-ink-muted" role="status">
                  {settingsStatus}
                </p>
              )}
            </form>
          </section>
        </div>
      )}
    </>
  )
}

function relayOrigin(status: RelayStatus): string {
  const host = status.bindAddress.includes(':')
    ? `[${status.bindAddress}]`
    : status.bindAddress
  return `http://${host}:${status.port}`
}

function isLoopback(address: string): boolean {
  return address === '127.0.0.1' || address === '::1'
}
