import { useCallback, useEffect, useRef, useState } from 'react'
import { LoaderCircle, RefreshCw, TriangleAlert } from 'lucide-react'
import { Link } from 'react-router-dom'
import InitialMark from '@/components/InitialMark'
import PageHeader from '@/components/PageHeader'
import RequiredEnvironmentBanner, {
  InstallReport,
  type InstallReportState,
  type InstallRequest,
} from '@/components/RequiredEnvironmentBanner'
import {
  Alert,
  AlertDescription,
  AlertTitle,
  Badge,
  Button,
  Card,
  CardTitle,
  EmptyState,
} from '@/components/ui'
import {
  CLI_LOGIN_DISCLOSURE,
  HOST_SETUP_GUIDES,
  MANUAL_INSTALL_DISCLOSURE,
  detectHostPlatform,
  findDependency,
  missingHostPrerequisites,
  providerOnboardingGuide,
  supportsGuiOAuth,
  type HostPlatform,
} from '@/lib/onboarding'
import { isRetiredProvider } from '@/lib/providerOrdering'
import { installDependency, listDependencies, listProviders } from '@/lib/tauri'
import type { DependencyStatus, ProviderDescriptor } from '@/types'

type CopyFeedback = 'copied' | 'failed' | undefined

function StepPill({ index }: { index: number }) {
  return (
    <span
      aria-hidden="true"
      className="mt-px inline-flex size-5 shrink-0 items-center justify-center rounded-full bg-ink/[0.07] font-mono text-[11px] leading-none text-ink-muted tabular-nums"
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
      <div className="flex items-center justify-between gap-3 rounded-inner bg-surface-well px-3 py-2 ring-1 ring-border-subtle ring-inset">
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

const PLATFORMS: readonly HostPlatform[] = ['macos', 'windows', 'linux']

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

/**
 * Lists managed agent providers, their detection status, OS-specific MARS
 * prerequisite setup commands, and dual GUI-OAuth / CLI sign-in entry points.
 */
export default function Providers() {
  const [providers, setProviders] = useState<ProviderDescriptor[]>([])
  const [dependencies, setDependencies] = useState<DependencyStatus[] | null>(
    null,
  )
  const [refreshing, setRefreshing] = useState(true)
  const [installing, setInstalling] = useState<InstallRequest | null>(null)
  const [bannerBusy, setBannerBusy] = useState(false)
  const [report, setReport] = useState<InstallReportState | null>(null)
  const [error, setError] = useState<string | null>(null)
  const mounted = useRef(true)
  const detection = useRef(0)
  const [platform, setPlatform] = useState<HostPlatform>(() =>
    detectHostPlatform(),
  )
  const [copyFeedback, setCopyFeedback] = useState<
    Record<string, 'copied' | 'failed'>
  >({})

  /** Re-run live detection. Dependency failures degrade silently (non-Tauri preview). */
  const refresh = useCallback(async () => {
    const generation = ++detection.current
    setRefreshing(true)
    const [providerResult, dependencyResult] = await Promise.allSettled([
      listProviders(),
      listDependencies(),
    ])
    if (!mounted.current || generation !== detection.current) return
    if (providerResult.status === 'fulfilled') {
      setProviders(
        providerResult.value.filter(
          (provider) => !isRetiredProvider(provider.id),
        ),
      )
      setError(null)
    } else {
      setError(String(providerResult.reason))
    }
    setDependencies(
      dependencyResult.status === 'fulfilled' &&
        Array.isArray(dependencyResult.value)
        ? dependencyResult.value.filter((dep) => !isRetiredProvider(dep.id))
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

  async function runSingleInstall(item: DependencyStatus) {
    if (installing !== null || bannerBusy || refreshing) return
    const request: InstallRequest = { mode: 'single', items: [item] }
    setInstalling(request)
    setReport(null)
    try {
      const results = [await installDependency(item.id)]
      if (mounted.current) setReport({ results, failure: null, request })
    } catch (cause) {
      if (mounted.current) {
        setReport({ results: [], failure: String(cause), request })
      }
    }
    if (!mounted.current) return
    await refresh()
    if (mounted.current) setInstalling(null)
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
  const busy = installing !== null || bannerBusy
  const controlsDisabled = busy || refreshing
  const isInstalling = (id: string) =>
    installing?.mode === 'single' &&
    installing.items.some((item) => item.id === id)
  const hostPrerequisites = (dependencies ?? []).filter(
    (dependency) => dependency.category === 'hostPrerequisite',
  )
  const missingPrereqs = missingHostPrerequisites(dependencies ?? [])
  const optionalIntegrations = (dependencies ?? []).filter(
    (dependency) => dependency.category === 'optionalIntegration',
  )
  const antigravityFallback =
    !refreshing &&
    !error &&
    !providers.some((provider) => provider.id === 'antigravity-cli')
      ? providerOnboardingGuide('antigravity-cli')
      : null

  return (
    <div className="space-y-5">
      <PageHeader
        title="Providers"
        description="Agent tools this application knows how to manage, whether each was detected on this machine, and OS-specific setup and sign-in guidance."
        badge={
          dependencies !== null &&
          hostPrerequisites.length > 0 && (
            <Badge variant={missingPrereqs.length === 0 ? 'ok' : 'warn'}>
              {missingPrereqs.length === 0
                ? 'Environment ready'
                : `${missingPrereqs.length} required missing`}
            </Badge>
          )
        }
        actions={
          <Button
            size="sm"
            disabled={controlsDisabled}
            onClick={() => void refresh()}
          >
            <RefreshCw
              className={refreshing ? 'animate-spin' : undefined}
              aria-hidden="true"
            />
            Refresh
          </Button>
        }
      />
      {error !== null && (
        <Alert variant="danger" role="alert">
          <TriangleAlert aria-hidden="true" />
          <AlertDescription>Failed to load providers: {error}</AlertDescription>
        </Alert>
      )}
      <RequiredEnvironmentBanner
        dependencies={dependencies}
        disabled={installing !== null || refreshing}
        onRefresh={refresh}
        onBusyChange={setBannerBusy}
      />
      {installing !== null && (
        <Alert role="status" aria-label="Installation progress">
          <LoaderCircle className="animate-spin" aria-hidden="true" />
          <AlertTitle>
            {refreshing ? 'Refreshing detection…' : 'Installing…'}
          </AlertTitle>
          <AlertDescription>
            {installing.items.map((item) => (
              <code key={item.id} className="font-mono break-all text-ink">
                {item.installCommandDisplay}
              </code>
            ))}
          </AlertDescription>
        </Alert>
      )}
      {report !== null && (
        <InstallReport
          report={report}
          disabled={controlsDisabled}
          onRetry={(request) => {
            const first = request.items[0]
            if (first !== undefined) void runSingleInstall(first)
          }}
          onDismiss={() => setReport(null)}
        />
      )}
      {providers.length === 0 && !refreshing && !error && (
        <EmptyState title="No providers detected" />
      )}
      {providers.length > 0 && (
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
              {providers.map((provider) => {
                const onboarding = providerOnboardingGuide(provider.id)
                const canGuiOAuth = supportsGuiOAuth(provider)
                const dependency = findDependency(
                  dependencies ?? [],
                  provider.id,
                )
                const needsInstall = dependency
                  ? !dependency.installed
                  : provider.installState !== 'installed'
                const manualNote = dependency?.manualNote
                const command =
                  dependency?.installCommandDisplay ??
                  (manualNote ? null : onboarding?.cliInstallCommand)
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
                      </span>
                    </td>
                    <td className="text-ink-muted">{provider.vendor}</td>
                    <td className="text-ink-muted">
                      {provider.authKinds.join(', ')}
                    </td>
                    <td className="text-ink-muted">{provider.maturity}</td>
                    <td>
                      <span className="inline-flex items-center gap-2">
                        <Badge
                          variant={
                            provider.installState === 'installed'
                              ? 'ok'
                              : provider.installState === 'unknown'
                                ? 'warn'
                                : 'secondary'
                          }
                        >
                          {provider.installState}
                        </Badge>
                        {needsInstall && dependency?.canAutoInstall && (
                          <InstallButton
                            name={provider.displayName}
                            command={dependency.installCommandDisplay}
                            busy={isInstalling(provider.id)}
                            disabled={controlsDisabled}
                            onInstall={() => void runSingleInstall(dependency)}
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
                      {needsInstall ? (
                        <>
                          {command && (
                            <div className="text-ink-muted">
                              Install{' '}
                              <code className="font-mono text-ink">
                                {command}
                              </code>
                            </div>
                          )}
                          {manualNote && (
                            <div className="text-ink-muted">{manualNote}</div>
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
                            <div className="text-ink-muted">
                              {onboarding.note}
                            </div>
                          )}
                        </>
                      ) : (
                        (onboarding?.cliLoginCommand || onboarding?.note) && (
                          <details className="text-ink-muted">
                            <summary className="cursor-pointer font-medium text-ink-muted hover:text-ink select-none">
                              Setup &amp; CLI commands
                            </summary>
                            <div className="mt-1 space-y-1 pl-3">
                              {onboarding?.cliLoginCommand && (
                                <div>
                                  CLI sign-in:{' '}
                                  <code className="font-mono text-ink">
                                    {onboarding.cliLoginCommand}
                                  </code>
                                </div>
                              )}
                              {onboarding?.note && <div>{onboarding.note}</div>}
                            </div>
                          </details>
                        )
                      )}
                      {!canGuiOAuth &&
                        !onboarding &&
                        !command &&
                        !manualNote && (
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
      )}

      <p className="text-xs text-ink-muted">
        {CLI_LOGIN_DISCLOSURE} For MARS-managed accounts, open{' '}
        <Link
          to="/accounts"
          className="font-medium text-ink underline decoration-border-strong underline-offset-4 hover:decoration-ink"
        >
          Accounts
        </Link>
        .
      </p>

      {optionalIntegrations.length > 0 && (
        <Card
          role="region"
          aria-labelledby="optional-git-services-heading"
          className="text-xs"
        >
          <div className="space-y-1">
            <CardTitle id="optional-git-services-heading">
              Optional Git Services
            </CardTitle>
            <p className="text-ink-muted">
              MARS runs completely on local Git. Connect GitHub or GitLab
              optionally as a remote backup, PR, or issue sync target.
            </p>
          </div>
          <ul className="surface-well space-y-1.5">
            {optionalIntegrations.map((item) => (
              <li
                key={item.id}
                data-dependency={item.id}
                className="surface-well-item flex flex-wrap items-center justify-between gap-x-4 gap-y-2 px-3 py-2.5"
              >
                <div className="min-w-0 space-y-1">
                  <p className="inline-flex flex-wrap items-center gap-2 text-[13px] font-medium text-ink">
                    {item.displayName}
                    <Badge variant={item.installed ? 'ok' : 'secondary'}>
                      {item.installed ? 'Installed' : 'Not installed'}
                    </Badge>
                    {item.installed &&
                      item.connectionStatus === 'connected' && (
                        <Badge variant="ok">Connected</Badge>
                      )}
                    {item.installed &&
                      item.connectionStatus === 'not-signed-in' && (
                        <Badge variant="warn">Not signed in</Badge>
                      )}
                    {item.installed &&
                      item.connectionStatus === 'unavailable' && (
                        <Badge variant="secondary">Unavailable</Badge>
                      )}
                  </p>
                  {item.installed && item.connectionDetail && (
                    <p className="text-ink-muted">{item.connectionDetail}</p>
                  )}
                  {item.installed && item.resolvedPath !== null && (
                    <p className="font-mono break-all text-ink-subtle">
                      {item.resolvedPath}
                    </p>
                  )}
                  {!item.installed && item.canAutoInstall && (
                    <p className="text-ink-muted">
                      Runs{' '}
                      <code className="font-mono text-ink">
                        {item.installCommandDisplay}
                      </code>
                    </p>
                  )}
                  {!item.installed &&
                    !item.canAutoInstall &&
                    item.manualNote && (
                      <p className="text-ink-muted">{item.manualNote}</p>
                    )}
                </div>
                {!item.installed && item.canAutoInstall && (
                  <InstallButton
                    name={item.displayName}
                    command={item.installCommandDisplay}
                    busy={isInstalling(item.id)}
                    disabled={controlsDisabled}
                    onInstall={() => void runSingleInstall(item)}
                  />
                )}
              </li>
            ))}
          </ul>
        </Card>
      )}

      {antigravityFallback !== null && (
        <Card
          role="region"
          aria-labelledby="additional-cli-runtimes-heading"
          className="text-xs"
        >
          <CardTitle id="additional-cli-runtimes-heading">
            Additional Supported CLI Runtimes
          </CardTitle>
          <div className="space-y-1 text-ink-muted">
            <p className="font-medium text-ink">
              Antigravity CLI (<code>agy</code>)
            </p>
            <p>
              Install <code>{antigravityFallback.cliInstallCommand}</code>
            </p>
            <p>
              CLI sign-in <code>{antigravityFallback.cliLoginCommand}</code>
            </p>
          </div>
        </Card>
      )}

      <details className="rounded-panel bg-surface-card p-4 text-ink shadow-card">
        <summary className="flex cursor-pointer list-none items-center justify-between gap-3 text-[13px] leading-6 font-semibold select-none">
          <span>Environment details &amp; OS setup guide</span>
          {dependencies !== null && hostPrerequisites.length > 0 && (
            <Badge variant={missingPrereqs.length === 0 ? 'ok' : 'warn'}>
              {missingPrereqs.length === 0
                ? 'Ready'
                : `${missingPrereqs.length} required missing`}
            </Badge>
          )}
        </summary>
        <div className="mt-4 space-y-5">
          {hostPrerequisites.length > 0 && (
            <section
              aria-labelledby="host-prerequisites-heading"
              className="space-y-2 text-xs"
            >
              <h3
                id="host-prerequisites-heading"
                className="text-[13px] leading-6 font-semibold text-ink"
              >
                Host Prerequisites
              </h3>
              <ul className="surface-well space-y-1.5">
                {hostPrerequisites.map((item) => (
                  <li
                    key={item.id}
                    data-dependency={item.id}
                    className="surface-well-item space-y-1 px-3 py-2.5"
                  >
                    <p className="inline-flex items-center gap-2 text-[13px] font-medium text-ink">
                      {item.displayName}
                      <Badge variant={item.installed ? 'ok' : 'secondary'}>
                        {item.installed ? 'installed' : 'not-installed'}
                      </Badge>
                    </p>
                    {item.resolvedPath !== null && (
                      <p className="font-mono break-all text-ink-subtle">
                        {item.resolvedPath}
                      </p>
                    )}
                    {!item.installed && item.manualNote && (
                      <p className="text-ink-muted">{item.manualNote}</p>
                    )}
                  </li>
                ))}
              </ul>
            </section>
          )}

          <section aria-labelledby="environment-setup-heading">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div>
                <h3
                  id="environment-setup-heading"
                  className="text-[13px] leading-6 font-semibold text-ink"
                >
                  Environment Setup &amp; Prerequisites
                </h3>
                <p className="mt-1 text-xs text-ink-muted">
                  {MANUAL_INSTALL_DISCLOSURE}
                </p>
              </div>
              <div
                role="tablist"
                aria-label="Target operating system"
                className="inline-flex rounded-control bg-ink/[0.05] p-0.5 text-xs"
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
                          ? 'rounded-[5px] bg-surface-card px-2.5 py-1 font-medium text-ink shadow-card'
                          : 'rounded-[5px] px-2.5 py-1 text-ink-muted hover:text-ink'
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
      </details>
    </div>
  )
}
