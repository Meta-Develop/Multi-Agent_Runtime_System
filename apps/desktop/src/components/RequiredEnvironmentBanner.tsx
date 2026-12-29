import { useEffect, useRef, useState } from 'react'
import {
  CircleCheck,
  Download,
  LoaderCircle,
  TriangleAlert,
} from 'lucide-react'
import { Link } from 'react-router-dom'
import {
  Alert,
  AlertDescription,
  AlertTitle,
  Button,
  buttonVariants,
  Card,
  CardTitle,
} from '@/components/ui'
import {
  missingAutoInstallable,
  missingHostPrerequisites,
} from '@/lib/onboarding'
import {
  installBundledCliToPath,
  installMissingDependencies,
} from '@/lib/tauri'
import { cn } from '@/lib/utils'
import type { DependencyStatus, InstallItemResult } from '@/types'

export interface InstallRequest {
  mode: 'single' | 'bulk'
  items: readonly DependencyStatus[]
}

export interface InstallReportState {
  results: InstallItemResult[]
  failure: string | null
  request: InstallRequest
}

export function InstallReport({
  report,
  disabled,
  onRetry,
  onDismiss,
}: {
  report: InstallReportState
  disabled: boolean
  onRetry: (request: InstallRequest) => void
  onDismiss: () => void
}) {
  const failed = report.results.filter((item) => !item.succeeded)
  const retryItems =
    report.failure === null
      ? report.request.items.filter((item) =>
          failed.some((result) => result.id === item.id),
        )
      : report.request.items
  const ok = report.failure === null && failed.length === 0
  const title =
    report.failure !== null
      ? 'Installation failed'
      : report.results.length === 0
        ? 'Nothing to install'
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
                  className="max-h-40 overflow-auto rounded-inner bg-surface-well px-3 py-2 font-mono text-xs leading-relaxed break-words whitespace-pre-wrap text-ink ring-1 ring-border-subtle ring-inset"
                >
                  {item.outputSummary}
                </pre>
              )}
            </li>
          ))}
        </ul>
        <div className="mt-1 flex items-center gap-2">
          {retryItems.length > 0 && (
            <Button
              size="xs"
              disabled={disabled}
              onClick={() =>
                onRetry({
                  mode:
                    report.failure !== null
                      ? report.request.mode
                      : retryItems.length === 1
                        ? 'single'
                        : 'bulk',
                  items: retryItems,
                })
              }
            >
              {report.failure === null ? 'Retry failed' : 'Retry installation'}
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

export interface RequiredEnvironmentBannerProps {
  dependencies: readonly DependencyStatus[] | null
  disabled?: boolean
  showProvidersLink?: boolean
  onRefresh: () => Promise<void> | void
  onBusyChange?: (busy: boolean) => void
  className?: string
}

/**
 * Shared 1-click setup banner for missing required host prerequisites.
 * Renders nothing once all required host prerequisites are installed and no
 * setup report is open.
 */
export default function RequiredEnvironmentBanner({
  dependencies,
  disabled = false,
  showProvidersLink = false,
  onRefresh,
  onBusyChange,
  className,
}: RequiredEnvironmentBannerProps) {
  const [installing, setInstalling] = useState<InstallRequest | null>(null)
  const [refreshingAfterInstall, setRefreshingAfterInstall] = useState(false)
  const [confirmingMarsReplace, setConfirmingMarsReplace] = useState(false)
  const [replacingMars, setReplacingMars] = useState(false)
  const [marsReplaceError, setMarsReplaceError] = useState<string | null>(null)
  const [report, setReport] = useState<InstallReportState | null>(null)
  const mounted = useRef(true)

  useEffect(() => {
    mounted.current = true
    return () => {
      mounted.current = false
    }
  }, [])

  const busy = installing !== null || replacingMars

  useEffect(() => {
    onBusyChange?.(busy)
  }, [busy, onBusyChange])

  const missing = missingHostPrerequisites(dependencies ?? [])
  const autoInstallable = missingAutoInstallable(dependencies ?? [])
  const controlsDisabled = disabled || busy

  if (missing.length === 0 && installing === null && report === null) {
    return null
  }

  async function runBulkInstall(items: readonly DependencyStatus[]) {
    if (controlsDisabled || items.length === 0) return
    const request: InstallRequest = { mode: 'bulk', items }
    setInstalling(request)
    setRefreshingAfterInstall(false)
    setReport(null)
    try {
      const results = await installMissingDependencies(
        items.map((item) => item.id),
      )
      if (mounted.current) {
        setReport({ results, failure: null, request })
      }
    } catch (cause) {
      if (mounted.current) {
        setReport({ results: [], failure: String(cause), request })
      }
    }
    if (!mounted.current) return
    setRefreshingAfterInstall(true)
    await onRefresh()
    if (mounted.current) {
      setRefreshingAfterInstall(false)
      setInstalling(null)
    }
  }

  async function runMarsReplace(item: DependencyStatus) {
    if (controlsDisabled) return
    setReplacingMars(true)
    setMarsReplaceError(null)
    setReport(null)
    try {
      const cliStatus = await installBundledCliToPath(true)
      if (!mounted.current) return
      setConfirmingMarsReplace(false)
      setReport({
        results: [
          {
            id: item.id,
            displayName: item.displayName,
            commandDisplay: 'Link bundled mars CLI to user PATH',
            succeeded: cliStatus.installedViaBundle,
            installedAfter: cliStatus.onPath,
            exitCode: 0,
            outputSummary: cliStatus.detail,
            error: cliStatus.installedViaBundle ? null : cliStatus.detail,
          },
        ],
        failure: null,
        request: { mode: 'single', items: [item] },
      })
      await onRefresh()
    } catch (cause) {
      if (mounted.current) {
        setMarsReplaceError(
          cause instanceof Error && cause.message !== ''
            ? cause.message
            : String(cause),
        )
      }
    } finally {
      if (mounted.current) setReplacingMars(false)
    }
  }

  return (
    <div className={cn('space-y-3', className)}>
      {installing !== null && (
        <Alert role="status" aria-label="Installation progress">
          <LoaderCircle className="animate-spin" aria-hidden="true" />
          <AlertTitle>
            {refreshingAfterInstall ? 'Refreshing detection…' : 'Installing…'}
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
          onRetry={(request) => void runBulkInstall(request.items)}
          onDismiss={() => setReport(null)}
        />
      )}
      {missing.length > 0 && (
        <Card role="region" aria-labelledby="required-env-setup-heading">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="space-y-0.5">
              <CardTitle id="required-env-setup-heading">
                Required environment setup
              </CardTitle>
              <p className="text-xs text-ink-muted">
                Install missing required host tools in one step before running
                MARS tasks.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {showProvidersLink && (
                <Link
                  to="/providers"
                  className={buttonVariants({ variant: 'ghost', size: 'sm' })}
                >
                  Open Providers
                </Link>
              )}
              {autoInstallable.length > 0 && (
                <Button
                  size="sm"
                  variant="primary"
                  disabled={controlsDisabled}
                  onClick={() => void runBulkInstall(autoInstallable)}
                >
                  <Download aria-hidden="true" />
                  Set up environment ({autoInstallable.length})
                </Button>
              )}
            </div>
          </div>
          <ul className="space-y-2 text-xs">
            {missing.map((item) => {
              const needsMarsReplace =
                item.id === 'mars' && item.requiresReplaceConfirmation === true
              return (
                <li
                  key={item.id}
                  data-dependency={item.id}
                  className="space-y-2"
                >
                  <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1">
                    <div className="flex min-w-0 flex-wrap items-baseline gap-x-2 gap-y-1">
                      <span className="font-medium text-ink">
                        {item.displayName}
                      </span>
                      {item.canAutoInstall && item.installCommandDisplay && (
                        <code className="font-mono break-all text-ink-muted">
                          {item.installCommandDisplay}
                        </code>
                      )}
                      {!item.canAutoInstall && item.manualNote && (
                        <span className="text-ink-muted">
                          {item.manualNote}
                        </span>
                      )}
                    </div>
                    {needsMarsReplace && !confirmingMarsReplace && (
                      <Button
                        size="xs"
                        variant="primary"
                        disabled={controlsDisabled}
                        onClick={() => {
                          setMarsReplaceError(null)
                          setConfirmingMarsReplace(true)
                        }}
                      >
                        Replace existing mars CLI
                      </Button>
                    )}
                  </div>
                  {needsMarsReplace && confirmingMarsReplace && (
                    <Alert
                      variant="warn"
                      role="alertdialog"
                      aria-label="Confirm MARS CLI replacement"
                    >
                      <div className="col-start-2 grid gap-2 text-xs leading-5">
                        <p>
                          A different <code className="font-mono">mars</code>{' '}
                          binary already exists
                          {item.resolvedPath !== null && (
                            <>
                              {' '}
                              at{' '}
                              <code className="font-mono break-all">
                                {item.resolvedPath}
                              </code>
                            </>
                          )}
                          . Replace it with the bundled MARS CLI?
                        </p>
                        <div className="flex flex-wrap gap-2">
                          <Button
                            size="xs"
                            variant="destructive"
                            disabled={controlsDisabled}
                            onClick={() => void runMarsReplace(item)}
                          >
                            {replacingMars ? (
                              <>
                                <LoaderCircle
                                  className="size-3 animate-spin"
                                  aria-hidden="true"
                                />
                                Replacing…
                              </>
                            ) : (
                              'Confirm replacement'
                            )}
                          </Button>
                          <Button
                            size="xs"
                            disabled={controlsDisabled}
                            onClick={() => {
                              setConfirmingMarsReplace(false)
                              setMarsReplaceError(null)
                            }}
                          >
                            Cancel
                          </Button>
                        </div>
                      </div>
                    </Alert>
                  )}
                  {needsMarsReplace && marsReplaceError !== null && (
                    <Alert variant="danger" role="alert">
                      <TriangleAlert aria-hidden="true" />
                      <AlertDescription>{marsReplaceError}</AlertDescription>
                    </Alert>
                  )}
                </li>
              )
            })}
          </ul>
        </Card>
      )}
    </div>
  )
}
