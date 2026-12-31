import { ArrowDown, ArrowUp, Plus, Save, Trash2 } from 'lucide-react'
import { useEffect, useState, type FormEvent } from 'react'
import { Link, useInRouterContext } from 'react-router-dom'
import PageHeader from '@/components/PageHeader'
import { Badge, Button, Input, Select } from '@/components/ui'
import { isRetiredProvider } from '@/lib/providerOrdering'
import {
  getSelectionPolicy,
  listProviders,
  listRouteRules,
  replaceRouteRules,
} from '@/lib/tauri'
import type {
  ProviderDescriptor,
  ProviderSelectionPolicy,
  ReasoningBudgetConfig,
  ReasoningEffort,
  RouteRule,
} from '@/types'

const MAX_BUDGET_TOKENS = 1_000_000
const EFFORT_OPTIONS: readonly ReasoningEffort[] = [
  'minimal',
  'low',
  'medium',
  'high',
]

type ReasoningOverrideMode = 'inherit' | 'effort' | 'budget-tokens'

interface DraftRule {
  key: number
  matchModel: string
  providerId: string
  targetModel: string
  maxUtilizationPercent: string
  reasoningMode: ReasoningOverrideMode
  reasoningEffort: ReasoningEffort
  reasoningBudgetTokens: string
}

let nextDraftKey = 0

export default function RouterRules() {
  const inRouter = useInRouterContext()
  const [providers, setProviders] = useState<ProviderDescriptor[]>([])
  const [rules, setRules] = useState<DraftRule[]>([])
  const [loading, setLoading] = useState(true)
  const [loadError, setLoadError] = useState<string | null>(null)
  const [retryEpoch, setRetryEpoch] = useState(0)
  const [saving, setSaving] = useState(false)
  const [saveError, setSaveError] = useState<string | null>(null)
  const [saveStatus, setSaveStatus] = useState<string | null>(null)
  const [policies, setPolicies] = useState<ProviderSelectionPolicy[]>([])

  // Policy is informational here; failing to read it never blocks editing rules.
  useEffect(() => {
    let cancelled = false
    Promise.resolve()
      .then(() => getSelectionPolicy())
      .then((next) => {
        if (!cancelled) setPolicies(Array.isArray(next) ? next : [])
      })
      .catch(() => {
        if (!cancelled) setPolicies([])
      })
    return () => {
      cancelled = true
    }
  }, [retryEpoch])

  useEffect(() => {
    let cancelled = false
    setLoading(true)
    setLoadError(null)

    Promise.all([
      Promise.resolve().then(listProviders),
      Promise.resolve().then(listRouteRules),
    ])
      .then(([nextProviders, nextRules]) => {
        if (cancelled) return
        setProviders(
          nextProviders.filter((provider) => !isRetiredProvider(provider.id)),
        )
        setRules(nextRules.map(toDraftRule))
        setSaveError(null)
        setSaveStatus(null)
      })
      .catch((cause: unknown) => {
        if (cancelled) return
        setLoadError(String(cause))
      })
      .finally(() => {
        if (cancelled) return
        setLoading(false)
      })

    return () => {
      cancelled = true
    }
  }, [retryEpoch])

  function clearSaveMessage() {
    setSaveError(null)
    setSaveStatus(null)
  }

  function updateRule(key: number, update: Partial<DraftRule>) {
    setRules((current) =>
      current.map((rule) => (rule.key === key ? { ...rule, ...update } : rule)),
    )
    clearSaveMessage()
  }

  function moveRule(index: number, offset: -1 | 1) {
    setRules((current) => {
      const target = index + offset
      const moved = current[index]
      if (moved === undefined || target < 0 || target >= current.length) {
        return current
      }
      const reordered = [...current]
      reordered.splice(index, 1)
      reordered.splice(target, 0, moved)
      return reordered
    })
    clearSaveMessage()
  }

  async function saveRules(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const checked = validatedRules(rules, providers)
    if (typeof checked === 'string') {
      setSaveError(checked)
      setSaveStatus(null)
      return
    }

    setSaving(true)
    setSaveError(null)
    setSaveStatus(null)
    try {
      await replaceRouteRules(checked)
      setSaveStatus(
        checked.length === 1
          ? 'Saved 1 routing rule. It will apply when the relay next starts.'
          : `Saved ${checked.length} routing rules. They will apply when the relay next starts.`,
      )
    } catch (cause: unknown) {
      setSaveError(`Could not save routing rules: ${String(cause)}`)
    } finally {
      setSaving(false)
    }
  }

  return (
    <>
      <PageHeader
        title="Router"
        description="Ordered top-to-bottom model mappings that select a provider and upstream model; saved changes apply on the next relay start."
      />

      {loading && (
        <p className="text-[13px] text-ink-muted" role="status">
          Loading routing rules…
        </p>
      )}

      {!loading && loadError !== null && (
        <div className="space-y-3">
          <p className="notice notice-danger" role="alert">
            Could not load routing rules: {loadError}
          </p>
          <Button
            type="button"
            variant="secondary"
            onClick={() => setRetryEpoch((epoch) => epoch + 1)}
          >
            Retry loading routing rules
          </Button>
        </div>
      )}

      {!loading && loadError === null && (
        <form
          aria-busy={saving}
          onSubmit={(event) => {
            void saveRules(event)
          }}
        >
          {rules.length === 0 && (
            <p className="notice notice-warn">
              No routing rules are configured. All requests will error until at
              least one rule is saved.
            </p>
          )}

          <ol className="space-y-3" aria-label="Ordered routing rules">
            {rules.map((rule, index) => {
              const id = `route-rule-${rule.key}`
              return (
                <li key={rule.key}>
                  <fieldset disabled={saving} className="panel p-4">
                    <legend className="px-1 text-xs font-medium tracking-[0.02em] text-ink-muted tabular-nums">
                      Rule {index + 1}
                    </legend>

                    <div className="grid gap-4 md:grid-cols-2">
                      <div>
                        <label
                          htmlFor={`${id}-match-model`}
                          className="block text-[13px] font-medium"
                        >
                          Model pattern
                        </label>
                        <Input
                          id={`${id}-match-model`}
                          type="text"
                          value={rule.matchModel}
                          autoComplete="off"
                          spellCheck={false}
                          aria-describedby={`${id}-match-help`}
                          className="mt-1"
                          onChange={(event) =>
                            updateRule(rule.key, {
                              matchModel: event.target.value,
                            })
                          }
                        />
                        <p
                          id={`${id}-match-help`}
                          className="mt-1 text-xs text-ink-muted"
                        >
                          Use an exact name or one trailing{' '}
                          <code className="font-mono">*</code>. Matching is
                          case-sensitive.
                        </p>
                      </div>

                      <div>
                        <label
                          htmlFor={`${id}-provider`}
                          className="block text-[13px] font-medium"
                        >
                          Provider
                        </label>
                        <Select
                          id={`${id}-provider`}
                          value={rule.providerId}
                          className="mt-1"
                          onChange={(event) =>
                            updateRule(rule.key, {
                              providerId: event.target.value,
                            })
                          }
                        >
                          <option value="">Choose a provider</option>
                          {!providers.some(
                            (provider) => provider.id === rule.providerId,
                          ) &&
                            rule.providerId !== '' && (
                              <option value={rule.providerId}>
                                Unavailable provider ({rule.providerId})
                              </option>
                            )}
                          {providers.map((provider) => (
                            <option key={provider.id} value={provider.id}>
                              {provider.displayName}
                            </option>
                          ))}
                        </Select>
                        {rule.providerId !== '' &&
                          (() => {
                            const selection = accountRoutingBadge(
                              rule.providerId,
                              policies,
                            )
                            return (
                              <div
                                className="mt-1.5"
                                data-account-routing={rule.providerId}
                              >
                                <Badge
                                  variant={
                                    selection.pinned ? 'warn' : 'secondary'
                                  }
                                >
                                  {selection.label}
                                </Badge>
                              </div>
                            )
                          })()}
                      </div>

                      <div>
                        <label
                          htmlFor={`${id}-target-model`}
                          className="block text-[13px] font-medium"
                        >
                          Upstream model
                        </label>
                        <Input
                          id={`${id}-target-model`}
                          type="text"
                          value={rule.targetModel}
                          autoComplete="off"
                          spellCheck={false}
                          className="mt-1"
                          onChange={(event) =>
                            updateRule(rule.key, {
                              targetModel: event.target.value,
                            })
                          }
                        />
                      </div>

                      <div>
                        <label
                          htmlFor={`${id}-max-utilization`}
                          className="block text-[13px] font-medium"
                        >
                          Maximum utilization (%)
                        </label>
                        <Input
                          id={`${id}-max-utilization`}
                          type="number"
                          min="0"
                          max="100"
                          step="any"
                          value={rule.maxUtilizationPercent}
                          aria-describedby={`${id}-quota-help`}
                          className="mt-1"
                          onChange={(event) =>
                            updateRule(rule.key, {
                              maxUtilizationPercent: event.target.value,
                            })
                          }
                        />
                        <p
                          id={`${id}-quota-help`}
                          className="mt-1 text-xs text-ink-muted"
                        >
                          Leave blank to disable the gate. A gated rule is
                          skipped when no numeric quota signal is available.
                        </p>
                      </div>

                      <div>
                        <label
                          htmlFor={`${id}-reasoning-mode`}
                          className="block text-[13px] font-medium"
                        >
                          Reasoning override
                        </label>
                        <Select
                          id={`${id}-reasoning-mode`}
                          value={rule.reasoningMode}
                          className="mt-1"
                          onChange={(event) =>
                            updateRule(rule.key, {
                              reasoningMode: event.target
                                .value as ReasoningOverrideMode,
                            })
                          }
                        >
                          <option value="inherit">Inherit relay default</option>
                          <option value="effort">Categorical effort</option>
                          <option value="budget-tokens">Token budget</option>
                        </Select>
                      </div>

                      {rule.reasoningMode === 'effort' && (
                        <div>
                          <label
                            htmlFor={`${id}-reasoning-effort`}
                            className="block text-[13px] font-medium"
                          >
                            Route reasoning effort
                          </label>
                          <Select
                            id={`${id}-reasoning-effort`}
                            value={rule.reasoningEffort}
                            className="mt-1"
                            onChange={(event) =>
                              updateRule(rule.key, {
                                reasoningEffort: event.target
                                  .value as ReasoningEffort,
                              })
                            }
                          >
                            {EFFORT_OPTIONS.map((effort) => (
                              <option key={effort} value={effort}>
                                {effort}
                              </option>
                            ))}
                          </Select>
                        </div>
                      )}

                      {rule.reasoningMode === 'budget-tokens' && (
                        <div>
                          <label
                            htmlFor={`${id}-reasoning-tokens`}
                            className="block text-[13px] font-medium"
                          >
                            Route thinking token budget
                          </label>
                          <Input
                            id={`${id}-reasoning-tokens`}
                            type="number"
                            min="0"
                            max={MAX_BUDGET_TOKENS}
                            step="1"
                            value={rule.reasoningBudgetTokens}
                            className="mt-1"
                            onChange={(event) =>
                              updateRule(rule.key, {
                                reasoningBudgetTokens: event.target.value,
                              })
                            }
                          />
                        </div>
                      )}
                    </div>

                    <div className="mt-4 flex flex-wrap gap-2">
                      <Button
                        type="button"
                        disabled={index === 0}
                        variant="secondary"
                        aria-label={`Move rule ${index + 1} up`}
                        onClick={() => moveRule(index, -1)}
                      >
                        <ArrowUp aria-hidden="true" />
                        Move up
                      </Button>
                      <Button
                        type="button"
                        disabled={index === rules.length - 1}
                        variant="secondary"
                        aria-label={`Move rule ${index + 1} down`}
                        onClick={() => moveRule(index, 1)}
                      >
                        <ArrowDown aria-hidden="true" />
                        Move down
                      </Button>
                      <Button
                        type="button"
                        variant="destructive"
                        aria-label={`Remove rule ${index + 1}`}
                        onClick={() => {
                          setRules((current) =>
                            current.filter(
                              (candidate) => candidate.key !== rule.key,
                            ),
                          )
                          clearSaveMessage()
                        }}
                      >
                        <Trash2 aria-hidden="true" />
                        Remove
                      </Button>
                    </div>
                  </fieldset>
                </li>
              )
            })}
          </ol>

          <div className="mt-4 flex flex-wrap gap-2">
            <Button
              type="button"
              disabled={saving}
              variant="secondary"
              onClick={() => {
                setRules((current) => [...current, emptyDraftRule()])
                clearSaveMessage()
              }}
            >
              <Plus aria-hidden="true" />
              Add rule
            </Button>
            <Button type="submit" disabled={saving} variant="primary">
              <Save aria-hidden="true" />
              {saving ? 'Saving…' : 'Save rules'}
            </Button>
          </div>

          {saveError !== null && (
            <p className="notice notice-danger mt-4" role="alert">
              {saveError}
            </p>
          )}
          {saveStatus !== null && (
            <p
              className="mt-4 flex flex-wrap items-center gap-2 text-[13px] text-ink-muted"
              role="status"
            >
              <span>{saveStatus}</span>
              {inRouter ? (
                <Link
                  to="/relay"
                  className="font-medium text-ink underline decoration-border-strong underline-offset-4 hover:decoration-ink"
                >
                  Open Relay
                </Link>
              ) : (
                <a
                  href="#/relay"
                  className="font-medium text-ink underline decoration-border-strong underline-offset-4 hover:decoration-ink"
                >
                  Open Relay
                </a>
              )}
            </p>
          )}
        </form>
      )}
    </>
  )
}

function emptyDraftRule(): DraftRule {
  return {
    key: nextDraftKey++,
    matchModel: '',
    providerId: '',
    targetModel: '',
    maxUtilizationPercent: '',
    reasoningMode: 'inherit',
    reasoningEffort: 'medium',
    reasoningBudgetTokens: '2048',
  }
}

function toDraftRule(rule: RouteRule): DraftRule {
  const budget = rule.reasoningBudget ?? null
  return {
    key: nextDraftKey++,
    matchModel: rule.matchModel,
    providerId: rule.providerId,
    targetModel: rule.targetModel,
    maxUtilizationPercent:
      rule.maxUtilization === null ? '' : String(rule.maxUtilization * 100),
    reasoningMode:
      budget === null
        ? 'inherit'
        : budget.kind === 'effort'
          ? 'effort'
          : 'budget-tokens',
    reasoningEffort: budget?.kind === 'effort' ? budget.effort : 'medium',
    reasoningBudgetTokens:
      budget?.kind === 'budget-tokens' ? String(budget.budgetTokens) : '2048',
  }
}

function validatedRules(
  drafts: DraftRule[],
  providers: ProviderDescriptor[],
): RouteRule[] | string {
  const providerIds = new Set(providers.map((provider) => provider.id))
  const rules: RouteRule[] = []

  for (const [index, draft] of drafts.entries()) {
    const position = index + 1
    const matchModel = draft.matchModel.trim()
    const providerId = draft.providerId.trim()
    const targetModel = draft.targetModel.trim()
    const percentText = draft.maxUtilizationPercent.trim()

    if (matchModel === '') return `Rule ${position}: enter a model pattern.`
    const firstStar = matchModel.indexOf('*')
    if (
      firstStar !== -1 &&
      (firstStar !== matchModel.length - 1 ||
        matchModel.lastIndexOf('*') !== firstStar)
    ) {
      return `Rule ${position}: use an exact model name or one trailing *.`
    }
    if (!providerIds.has(providerId)) {
      return `Rule ${position}: choose a registered provider.`
    }
    if (targetModel === '') return `Rule ${position}: enter an upstream model.`

    let maxUtilization: number | null = null
    if (percentText !== '') {
      const percent = Number(percentText)
      if (!Number.isFinite(percent) || percent < 0 || percent > 100) {
        return `Rule ${position}: maximum utilization must be between 0 and 100.`
      }
      maxUtilization = percent / 100
    }

    let reasoningBudget: ReasoningBudgetConfig | undefined
    if (draft.reasoningMode === 'effort') {
      reasoningBudget = { kind: 'effort', effort: draft.reasoningEffort }
    } else if (draft.reasoningMode === 'budget-tokens') {
      const trimmed = draft.reasoningBudgetTokens.trim()
      const tokens = trimmed === '' ? Number.NaN : Number(trimmed)
      if (
        !Number.isInteger(tokens) ||
        tokens < 0 ||
        tokens > MAX_BUDGET_TOKENS
      ) {
        return `Rule ${position}: reasoning token budget must be an integer between 0 and ${MAX_BUDGET_TOKENS}.`
      }
      reasoningBudget = { kind: 'budget-tokens', budgetTokens: tokens }
    }

    rules.push({
      matchModel,
      providerId,
      targetModel,
      maxUtilization,
      ...(reasoningBudget !== undefined ? { reasoningBudget } : {}),
    })
  }

  return rules
}

/** Compact inline badge describing how a rule's provider picks an account. */
function accountRoutingBadge(
  providerId: string,
  policies: ProviderSelectionPolicy[],
): { label: string; pinned: boolean } {
  const policy = policies.find((item) => item.providerId === providerId)
  if (policy?.mode === 'pinned' && policy.pinnedAccountId) {
    return { label: `Pinned: ${policy.pinnedAccountId}`, pinned: true }
  }
  return { label: 'Auto', pinned: false }
}
