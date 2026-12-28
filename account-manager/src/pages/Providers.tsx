import { useCallback, useEffect, useRef, useState } from 'react'
import {
  CircleCheck,
  Download,
  LoaderCircle,
  RefreshCw,
  TriangleAlert,
} from 'lucide-react'
import { Link } from 'react-router-dom'
import InitialMark from '@/components/InitialMark'
import PageHeader from '@/components/PageHeader'
import {
  Alert,
  AlertDescription,
  AlertTitle,
  Badge,
  Button,
} from '@/components/ui'
import {
  CLI_LOGIN_DISCLOSURE,
  HOST_SETUP_GUIDES,
  MANUAL_INSTALL_DISCLOSURE,
  detectHostPlatform,
  findDependency,
  missingAutoInstallable,
  providerOnboardingGuide,
  supportsGuiOAuth,
  type HostPlatform,
} from '@/lib/onboarding'
import {
  installDependency,
  installMissingDependencies,
  listDependencies,
  listProviders,
} from '@/lib/tauri'
import type {
  DependencyStatus,
  InstallItemResult,
  ProviderDescriptor,
} from '@/types'

type CopyFeedback = 'copied' | 'failed' | undefined

function StepPill({ index }: { index: number }) {
  return (
    <span
      aria-hidden="true"
      className="mt-px inline-flex size-5 shrink-0 items-center justify-center rounded-full border border-border-subtle bg-surface-sunken font-mono text-[11px] leading-none text-ink-muted tabular-nums"
    >
      {index}
    </span>
  )
}

/** Recessed monospace command bar with a right-aligned Copy action. */
function CommandBar({
  command,
  feedback,
  onCopy,
}: {
  command: string
  feedback: CopyFeedback
  onCopy: () => void
}) {
  return (
    <div className="space-y-1">
      <div className="flex items-center justify-between gap-3 rounded-control border border-border-subtle bg-surface-sunken px-3 py-2">
        <div className="flex min-w-0 flex-1 items-baseline gap-2">
          <span
            aria-hidden="true"
            className="font-mono text-xs text-ink-subtle select-none"
          >
            $
          </span>
          <code className="min-w-0 font-mono text-xs break-all text-ink">
            {command}
          </code>
        </div>
        <Button size="xs" onClick={onCopy}>
          {feedback === 'copied' ? 'Copied' : 'Copy'}
        </Button>
      </div>
      {feedback === 'failed' && (
        <p className="text-xs text-warn" role="status">
          Clipboard unavailable; copy the command manually.
        </p>
      )}
    </div>
  )
}

const ADDITIONAL_CLI_RUNTIMES: readonly {
  id: string
  label: string
  binary: string
}[] = [
  { id: 'antigravity', label: 'Antigravity CLI', binary: 'agy' },
  { id: 'vibe', label: 'Mistral Vibe', binary: 'vibe' },
]

const PLATFORMS: readonly HostPlatform[] = ['macos', 'windows', 'linux']

/** Which install is running: every missing item, or specific dependency ids. */
type InstallTarget = 'all' | readonly string[]

interface InstallReportState {
  results: InstallItemResult[]
  /** Set when the install call itself failed (no per-item results). */
  failure: string | null
}

function InstallStatusPill({ installed }: { installed: boolean }) {
  return (
    <span className={installed ? 'chip chip-ok' : 'chip chip-muted'}>
      {installed ? 'installed' : 'not-installed'}
    </span>
  )
}

/** Install button with a live spinner while its own target is running. */
function InstallButton({
  name,
  busy,
  disabled,
  command,
  onInstall,
}: {
  name: string
  command?: string | null
  busy: boolean
  disabled: boolean
  onInstall: () => void
}) {
  return (
    <Button
      size="xs"
      variant="primary"
      aria-label={busy ? `Installing ${name}` : `Install ${name}`}
      disabled={disabled}
      title={command ? `Run: ${command}` : undefined}
      onClick={onInstall}
    >
      {busy ? (
        <>
          <LoaderCircle className="size-3 animate-spin" aria-hidden="true" />
          Installing…
        </>
      ) : (
        'Install'
      )}
    </Button>
  )
}

function InstallReport({
  report,
  disabled,
  onRetry,
  onDismiss,
}: {
  report: InstallReportState
  disabled: boolean
  onRetry: (ids: string[]) => void
  onDismiss: () => void
}) {
  const failed = report.results.filter((item) => !item.succeeded)
  const ok = report.failure === null && failed.length === 0
  const title = report.failure
    ? 'Installation failed'
    : report.results.length === 0
      ? 'Nothing to install'
      : ok
        ? `Installed ${report.results.length} of ${report.results.length}`
        : `Installed ${report.results.length - failed.length} of ${report.results.length}`
  return (
    <Alert
      variant={ok ? 'ok' : 'danger'}
      role={ok ? 'status' : 'alert'}
      aria-label="Install result"
    >
      {ok ? (
        <CircleCheck aria-hidden="true" />
      ) : (
        <TriangleAlert aria-hidden="true" />
      )}
      <AlertTitle>{title}</AlertTitle>
      <AlertDescription>
        {report.failure !== null && <p>{report.failure}</p>}
        <ul className="w-full space-y-2">
          {report.results.map((item) => (
            <li key={item.id} className="space-y-1">
              <p className="text-ink">
                <span className="font-medium">{item.displayName}</span>{' '}
                <span className="text-ink-muted">
                  {item.succeeded ? 'installed' : 'failed'}
                </span>
                {item.error !== null && (
                  <span className="text-ink-muted"> — {item.error}</span>
                )}
              </p>
              {!item.succeeded && item.commandDisplay !== '' && (
                <p className="text-xs text-ink-muted">
                  Command:{' '}
                  <code className="font-mono text-ink">
                    {item.commandDisplay}
                  </code>
                </p>
              )}
              {!item.succeeded && item.outputSummary !== '' && (
                <pre
                  tabIndex={0}
                  aria-label={`${item.displayName} installer output`}
                  className="max-h-40 overflow-auto rounded-control border border-border-subtle bg-surface-sunken px-3 py-2 font-mono text-xs leading-relaxed break-words whitespace-pre-wrap text-ink"
                >
                  {item.outputSummary}
                </pre>
              )}
            </li>
          ))}
        </ul>
        <div className="mt-1 flex items-center gap-2">
          {failed.length > 0 && (
            <Button
              size="xs"
              disabled={disabled}
              onClick={() => onRetry(failed.map((item) => item.id))}
            >
              Retry failed
            </Button>
          )}
          <Button size="xs" variant="ghost" onClick={onDismiss}>
            Dismiss
          </Button>
        </div>
      </AlertDescription>
    </Alert>
  )
}

/**
 * Lists managed agent providers, their detection status, OS-specific MARS
 * prerequisite setup commands, and dual GUI-OAuth / CLI sign-in entry points.
 */
export default function Providers() {
  const [providers, setProviders] = useState<ProviderDescriptor[]>([])
  const [dependencies, setDependencies] = useState<DependencyStatus[] | null>(
    null,
  )
  const [refreshing, setRefreshing] = useState(false)
  const [installing, setInstalling] = useState<InstallTarget | null>(null)
  const [runningCommands, setRunningCommands] = useState<string[]>([])
  const [report, setReport] = useState<InstallReportState | null>(null)
  const [error, setError] = useState<string | null>(null)
  const mounted = useRef(true)
  const [platform, setPlatform] = useState<HostPlatform>(() =>
    detectHostPlatform(),
  )
  const [copyFeedback, setCopyFeedback] = useState<
    Record<string, 'copied' | 'failed'>
  >({})

  /** Re-run live detection. Dependency failures degrade silently (non-Tauri preview). */
  const refresh = useCallback(async () => {
    setRefreshing(true)
    const [providerResult, dependencyResult] = await Promise.allSettled([
      listProviders(),
      listDependencies(),
    ])
    if (!mounted.current) return
    if (providerResult.status === 'fulfilled') {
      setProviders(providerResult.value)
      setError(null)
    } else {
      setError(String(providerResult.reason))
    }
    setDependencies(
      dependencyResult.status === 'fulfilled' &&
        Array.isArray(dependencyResult.value)
        ? dependencyResult.value
        : null,
    )
    setRefreshing(false)
  }, [])

  useEffect(() => {
    mounted.current = true
    void refresh()
    return () => {
      mounted.current = false
    }
  }, [refresh])

  async function runInstall(target: InstallTarget, commands: string[]) {
    if (installing !== null) return
    setInstalling(target)
    setRunningCommands(commands)
    setReport(null)
    try {
      let results: InstallItemResult[]
      if (target === 'all') {
        results = await installMissingDependencies()
      } else if (target.length === 1) {
        results = [await installDependency(target[0]!)]
      } else {
        results = await installMissingDependencies([...target])
      }
      if (mounted.current) setReport({ results, failure: null })
    } catch (cause) {
      if (mounted.current) {
        setReport({ results: [], failure: String(cause) })
      }
    }
    await refresh()
    if (mounted.current) {
      setInstalling(null)
      setRunningCommands([])
    }
  }

  function installIds(ids: readonly string[]) {
    const commands = ids.flatMap((id) => {
      const command = findDependency(
        dependencies ?? [],
        id,
      )?.installCommandDisplay
      return command ? [command] : []
    })
    void runInstall(ids, commands)
  }

  async function handleCopy(stepId: string, command: string) {
    try {
      if (typeof navigator === 'undefined' || !navigator.clipboard?.writeText) {
        throw new Error('Clipboard API unavailable')
      }
      await navigator.clipboard.writeText(command)
      setCopyFeedback((prev) => ({ ...prev, [stepId]: 'copied' }))
    } catch {
      setCopyFeedback((prev) => ({ ...prev, [stepId]: 'failed' }))
    }
  }

  const guide = HOST_SETUP_GUIDES[platform]
  const visibleProviders = providers.filter(
    (provider) => provider.id !== 'gemini-cli',
  )
  const installable = missingAutoInstallable(dependencies ?? [])
  const missingCount = (dependencies ?? []).filter(
    (dependency) => !dependency.installed && dependency.id !== 'gemini-cli',
  ).length
  const busy = installing !== null
  const isInstalling = (id: string) =>
    installing !== null && installing !== 'all' && installing.includes(id)
  const hostPrerequisites = (dependencies ?? []).filter(
    (dependency) => dependency.category === 'hostPrerequisite',
  )

  return (
    <div className="space-y-5">
      <PageHeader
        title="Providers"
        description="Agent tools this application knows how to manage, whether each was detected on this machine, and OS-specific setup and sign-in guidance."
        actions={
          <>
            {dependencies !== null && (
              <Badge variant={missingCount === 0 ? 'ok' : 'secondary'}>
                {missingCount === 0
                  ? 'All installed'
                  : `${missingCount} missing`}
              </Badge>
            )}
            <Button
              size="sm"
              variant="default"
              disabled={busy || refreshing}
              onClick={() => void refresh()}
            >
              <RefreshCw
                className={refreshing ? 'animate-spin' : undefined}
                aria-hidden="true"
              />
              Refresh
            </Button>
            {(installable.length > 0 || installing === 'all') && (
              <Button
                size="sm"
                variant="primary"
                disabled={busy}
                onClick={() =>
                  void runInstall(
                    'all',
                    installable.flatMap((item) =>
                      item.installCommandDisplay
                        ? [item.installCommandDisplay]
                        : [],
                    ),
                  )
                }
              >
                {installing === 'all' ? (
                  <LoaderCircle className="animate-spin" aria-hidden="true" />
                ) : (
                  <Download aria-hidden="true" />
                )}
                {installing === 'all'
                  ? 'Installing…'
                  : `Install all missing (${installable.length})`}
              </Button>
            )}
          </>
        }
      />
      {error !== null && (
        <p className="notice notice-danger mb-4">
          Failed to load providers: {error}
        </p>
      )}
      {busy && runningCommands.length > 0 && (
        <p role="status" className="text-xs text-ink-muted">
          Running, in order:{' '}
          {runningCommands.map((command, index) => (
            <span key={command}>
              {index > 0 && ' → '}
              <code className="font-mono text-ink">{command}</code>
            </span>
          ))}
        </p>
      )}
      {report !== null && (
        <InstallReport
          report={report}
          disabled={busy}
          onRetry={installIds}
          onDismiss={() => setReport(null)}
        />
      )}
      <div className="table-frame">
        <table className="data-table">
          <thead>
            <tr>
              <th>Provider</th>
              <th>Vendor</th>
              <th>Auth</th>
              <th>Adapter</th>
              <th>Detected</th>
              <th>Sign-in &amp; Install</th>
            </tr>
          </thead>
          <tbody>
            {visibleProviders.map((provider) => {
              const onboarding = providerOnboardingGuide(provider.id)
              const canGuiOAuth = supportsGuiOAuth(provider)
              const needsInstall = provider.installState !== 'installed'
              const dependency = findDependency(dependencies ?? [], provider.id)
              const showInstallButton =
                needsInstall &&
                dependency !== undefined &&
                !dependency.installed &&
                dependency.canAutoInstall
              return (
                <tr
                  key={provider.id}
                  data-provider={provider.id}
                  className="provider-row"
                >
                  <td className="font-medium">
                    <span className="inline-flex items-center gap-2.5">
                      <InitialMark name={provider.displayName} />
                      {provider.displayName}
                      <span className="provider-chip">{provider.vendor}</span>
                    </span>
                  </td>
                  <td className="text-ink-muted">{provider.vendor}</td>
                  <td className="text-ink-muted">
                    {provider.authKinds.join(', ')}
                  </td>
                  <td className="text-ink-muted">{provider.maturity}</td>
                  <td>
                    <span className="inline-flex items-center gap-2">
                      <span
                        className={
                          provider.installState === 'installed'
                            ? 'chip chip-ok'
                            : provider.installState === 'unknown'
                              ? 'chip chip-warn'
                              : 'chip chip-muted'
                        }
                      >
                        {provider.installState}
                      </span>
                      {showInstallButton && (
                        <InstallButton
                          name={provider.displayName}
                          command={dependency?.installCommandDisplay}
                          busy={isInstalling(provider.id)}
                          disabled={busy}
                          onInstall={() => installIds([provider.id])}
                        />
                      )}
                    </span>
                  </td>
                  <td className="space-y-1 py-2.5 text-xs">
                    {canGuiOAuth && (
                      <div>
                        <Link
                          to={`/accounts?provider=${encodeURIComponent(provider.id)}`}
                          className="font-medium text-ink underline decoration-border-strong underline-offset-4 hover:decoration-ink"
                        >
                          Sign in (GUI OAuth)
                        </Link>
                      </div>
                    )}
                    {needsInstall && onboarding?.cliInstallCommand && (
                      <div className="text-ink-muted">
                        Install:{' '}
                        <code className="font-mono text-ink">
                          {onboarding.cliInstallCommand}
                        </code>
                      </div>
                    )}
                    {onboarding?.cliLoginCommand && (
                      <div className="text-ink-muted">
                        CLI sign-in:{' '}
                        <code className="font-mono text-ink">
                          {onboarding.cliLoginCommand}
                        </code>
                      </div>
                    )}
                    {onboarding?.note && (
                      <div className="text-ink-muted">{onboarding.note}</div>
                    )}
                    {!canGuiOAuth && !onboarding && (
                      <span className="text-ink-muted">
                        No automated setup instructions for this provider.
                      </span>
                    )}
                  </td>
                </tr>
              )
            })}
          </tbody>
        </table>
      </div>

      <p className="text-xs text-ink-muted">
        {CLI_LOGIN_DISCLOSURE} For Orca-managed OAuth accounts, open{' '}
        <Link
          to="/accounts"
          className="font-medium text-ink underline decoration-border-strong underline-offset-4 hover:decoration-ink"
        >
          Accounts
        </Link>
        .
      </p>

      {hostPrerequisites.length > 0 && (
        <section
          aria-labelledby="host-prerequisites-heading"
          className="panel p-4 text-xs"
        >
          <h2
            id="host-prerequisites-heading"
            className="text-[13px] font-semibold text-ink"
          >
            Host Prerequisites
          </h2>
          <ul className="mt-3 divide-y divide-border-subtle">
            {hostPrerequisites.map((item) => (
              <li
                key={item.id}
                data-dependency={item.id}
                className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2 py-2.5 first:pt-0 last:pb-0"
              >
                <div className="min-w-0 space-y-1">
                  <p className="inline-flex items-center gap-2 text-[13px] font-medium text-ink">
                    {item.displayName}
                    <InstallStatusPill installed={item.installed} />
                  </p>
                  {!item.installed && item.canAutoInstall && (
                    <p className="text-ink-muted">
                      Runs{' '}
                      <code className="font-mono text-ink">
                        {item.installCommandDisplay}
                      </code>
                    </p>
                  )}
                  {!item.installed && !item.canAutoInstall && (
                    <p className="text-ink-muted">{item.manualNote}</p>
                  )}
                  {item.installed && item.resolvedPath !== null && (
                    <p className="font-mono break-all text-ink-subtle">
                      {item.resolvedPath}
                    </p>
                  )}
                </div>
                {!item.installed && item.canAutoInstall && (
                  <InstallButton
                    name={item.displayName}
                    command={item.installCommandDisplay}
                    busy={isInstalling(item.id)}
                    disabled={busy}
                    onInstall={() => installIds([item.id])}
                  />
                )}
              </li>
            ))}
          </ul>
        </section>
      )}

      <section
        aria-labelledby="additional-cli-runtimes-heading"
        className="panel p-4 text-xs"
      >
        <h2
          id="additional-cli-runtimes-heading"
          className="text-[13px] font-semibold text-ink"
        >
          Additional Supported CLI Runtimes
        </h2>
        <div className="mt-3 divide-y divide-border-subtle text-ink-muted">
          {ADDITIONAL_CLI_RUNTIMES.map((runtime) => {
            const guide = providerOnboardingGuide(runtime.id)
            if (!guide) return null
            const dependency = findDependency(dependencies ?? [], runtime.id)
            return (
              <div
                key={runtime.id}
                className="space-y-3 py-3 first:pt-0 last:pb-0"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <p className="inline-flex items-center gap-2 font-medium text-ink">
                    <span>
                      {runtime.label} (
                      <code className="rounded-[4px] border border-border-subtle bg-surface-sunken px-1 py-px font-mono">
                        {runtime.binary}
                      </code>
                      )
                    </span>
                    {dependency !== undefined && (
                      <InstallStatusPill installed={dependency.installed} />
                    )}
                  </p>
                  {dependency !== undefined &&
                    !dependency.installed &&
                    dependency.canAutoInstall && (
                      <InstallButton
                        name={dependency.displayName}
                        command={dependency.installCommandDisplay}
                        busy={isInstalling(runtime.id)}
                        disabled={busy}
                        onInstall={() => installIds([runtime.id])}
                      />
                    )}
                </div>
                <ol className="space-y-3">
                  {guide.cliInstallCommand && (
                    <li className="flex items-start gap-3">
                      <StepPill index={1} />
                      <div className="min-w-0 flex-1 space-y-1.5">
                        <p className="font-medium text-ink">Install</p>
                        <CommandBar
                          command={guide.cliInstallCommand}
                          feedback={copyFeedback[`${runtime.binary}-install`]}
                          onCopy={() => {
                            void handleCopy(
                              `${runtime.binary}-install`,
                              guide.cliInstallCommand!,
                            )
                          }}
                        />
                      </div>
                    </li>
                  )}
                  {guide.cliLoginCommand && (
                    <li className="flex items-start gap-3">
                      <StepPill index={guide.cliInstallCommand ? 2 : 1} />
                      <div className="min-w-0 flex-1 space-y-1.5">
                        <p className="font-medium text-ink">CLI sign-in</p>
                        <CommandBar
                          command={guide.cliLoginCommand}
                          feedback={copyFeedback[`${runtime.binary}-login`]}
                          onCopy={() => {
                            void handleCopy(
                              `${runtime.binary}-login`,
                              guide.cliLoginCommand!,
                            )
                          }}
                        />
                      </div>
                    </li>
                  )}
                </ol>
                {guide.note && <p className="leading-relaxed">{guide.note}</p>}
              </div>
            )
          })}
        </div>
      </section>

      <section
        aria-labelledby="environment-setup-heading"
        className="panel p-4"
      >
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h2
              id="environment-setup-heading"
              className="text-[13px] font-semibold text-ink"
            >
              Environment Setup &amp; Prerequisites
            </h2>
            <p className="mt-1 text-xs text-ink-muted">
              {MANUAL_INSTALL_DISCLOSURE}
            </p>
          </div>
          <div
            role="tablist"
            aria-label="Target operating system"
            className="inline-flex rounded-control border border-border-subtle bg-surface-sunken p-px text-xs"
          >
            {PLATFORMS.map((item) => {
              const selected = platform === item
              return (
                <button
                  key={item}
                  type="button"
                  role="tab"
                  aria-selected={selected}
                  aria-controls={`setup-panel-${item}`}
                  id={`setup-tab-${item}`}
                  onClick={() => setPlatform(item)}
                  className={
                    selected
                      ? 'rounded-[calc(var(--radius-control)-1px)] border border-border-subtle bg-surface-card px-2.5 py-1 font-medium text-ink shadow-xs'
                      : 'rounded-[calc(var(--radius-control)-1px)] border border-transparent px-2.5 py-1 text-ink-muted hover:text-ink'
                  }
                >
                  {HOST_SETUP_GUIDES[item].label}
                </button>
              )
            })}
          </div>
        </div>

        <div
          role="tabpanel"
          id={`setup-panel-${guide.platform}`}
          aria-labelledby={`setup-tab-${guide.platform}`}
          className="mt-4 space-y-3"
        >
          <p className="text-xs text-ink-muted">{guide.summary}</p>
          <ol className="space-y-4 text-[13px]">
            {guide.steps.map((step, index) => (
              <li key={step.id} className="flex items-start gap-3">
                <StepPill index={index + 1} />
                <div className="min-w-0 flex-1 space-y-1.5">
                  <p className="font-medium text-ink">{step.title}</p>
                  {step.command !== null && (
                    <CommandBar
                      command={step.command}
                      feedback={copyFeedback[step.id]}
                      onCopy={() => {
                        void handleCopy(step.id, step.command!)
                      }}
                    />
                  )}
                  <p className="text-xs leading-relaxed text-ink-muted">
                    {step.detail}
                  </p>
                </div>
              </li>
            ))}
          </ol>
        </div>
      </section>
    </div>
  )
}
