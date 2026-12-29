/// <reference types="vite/client" />
import { useEffect, useState } from 'react'
import AccountAuthorityNotice, {
  CREDENTIAL_STORE_STATUS_LABEL,
} from '@/components/AccountAuthorityNotice'
import PageHeader from '@/components/PageHeader'
import NotImplemented from '@/components/NotImplemented'
import {
  Alert,
  Badge,
  Button,
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
  ThemeToggle,
} from '@/components/ui'
import {
  accountAuthorityState,
  cliInstallStatus,
  installBundledCliToPath,
  type AccountAuthorityState,
  type CliInstallStatus,
} from '@/lib/tauri'
import { useThemePreference, type ThemePreference } from '@/lib/theme'
import thirdPartyNotice from '../../NOTICE?raw'

const THEME_DESCRIPTION: Record<ThemePreference, string> = {
  system: 'Following your operating system appearance.',
  light: 'Light theme is always used.',
  dark: 'Dark theme is always used.',
}

function errorMessage(error: unknown): string {
  if (typeof error === 'string' && error !== '') return error
  if (error instanceof Error && error.message !== '') return error.message
  return 'The request failed.'
}

function MarsCliSection() {
  const [status, setStatus] = useState<CliInstallStatus | null>(null)
  const [loading, setLoading] = useState(true)
  const [busy, setBusy] = useState(false)
  const [confirming, setConfirming] = useState(false)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    let active = true
    Promise.resolve()
      .then(cliInstallStatus)
      .then(
        (value) => {
          if (!active) return
          setStatus(value ?? null)
          setLoading(false)
        },
        (cause: unknown) => {
          if (!active) return
          setError(errorMessage(cause))
          setLoading(false)
        },
      )
    return () => {
      active = false
    }
  }, [])

  async function install(replaceExisting: boolean) {
    setBusy(true)
    setError(null)
    try {
      setStatus(await installBundledCliToPath(replaceExisting))
      setConfirming(false)
    } catch (cause) {
      setError(errorMessage(cause))
    } finally {
      setBusy(false)
    }
  }

  const replacing = status?.existingNonBundleBinary === true
  const canInstall =
    status !== null && status.bundledAvailable && !status.installedViaBundle

  return (
    <Card
      role="region"
      aria-labelledby="mars-cli-heading"
      data-testid="mars-cli-section"
    >
      <CardHeader>
        <CardTitle id="mars-cli-heading">
          MARS CLI (<code className="font-mono">mars</code>)
        </CardTitle>
        <CardDescription>
          Command-line interface bundled with this application.
        </CardDescription>
      </CardHeader>
      <CardContent className="grid gap-3">
        {loading && (
          <p className="text-[13px] leading-5 text-ink-muted" role="status">
            Checking the bundled mars CLI…
          </p>
        )}
        {status !== null && (
          <>
            <p className="text-[13px] leading-5 text-ink-muted">
              {status.detail}
            </p>
            <dl className="grid grid-cols-[max-content_1fr] items-center gap-x-4 gap-y-1.5 rounded-inner bg-surface-well px-3 py-2.5 text-[13px] leading-5 ring-1 ring-border-subtle ring-inset">
              <dt className="text-ink-muted">Bundled CLI</dt>
              <dd>
                <Badge variant={status.bundledAvailable ? 'ok' : 'warn'}>
                  {status.bundledAvailable ? 'Present' : 'Not found'}
                </Badge>
              </dd>
              <dt className="text-ink-muted">Installed from this app</dt>
              <dd>
                <Badge variant={status.installedViaBundle ? 'ok' : 'secondary'}>
                  {status.installedViaBundle ? 'Yes' : 'No'}
                </Badge>
              </dd>
              <dt className="text-ink-muted">On PATH</dt>
              <dd>
                <Badge variant={status.onPath ? 'ok' : 'secondary'}>
                  {status.onPath ? 'Yes' : 'No'}
                </Badge>
              </dd>
              {status.installTargetPath !== null && (
                <>
                  <dt className="text-ink-muted">Install location</dt>
                  <dd className="font-mono text-xs break-all">
                    {status.installTargetPath}
                  </dd>
                </>
              )}
            </dl>
            {status.needsShellPathHint && status.shellPathSnippet !== null && (
              <div className="text-[13px] leading-5">
                <p>
                  <code className="font-mono">~/.local/bin</code> is not on your
                  PATH yet. Add this line to your shell profile, then open a new
                  terminal:
                </p>
                <pre
                  aria-label="Shell PATH snippet"
                  className="mt-2 overflow-x-auto rounded-inner bg-surface-well p-2 font-mono ring-1 ring-border-subtle ring-inset text-xs"
                >
                  {status.shellPathSnippet}
                </pre>
              </div>
            )}
            {canInstall && !confirming && (
              <div>
                <Button
                  variant="primary"
                  disabled={busy}
                  onClick={() =>
                    replacing ? setConfirming(true) : install(false)
                  }
                >
                  {replacing
                    ? 'Replace existing mars CLI'
                    : 'Install mars CLI to PATH'}
                </Button>
              </div>
            )}
            {canInstall && confirming && (
              <Alert
                variant="warn"
                role="alertdialog"
                aria-label="Confirm replacement"
              >
                <div className="col-start-2 grid gap-2.5 text-[13px] leading-5">
                  <p>
                    A different <code className="font-mono">mars</code> already
                    exists
                    {status.installTargetPath !== null && (
                      <>
                        {' '}
                        at{' '}
                        <code className="font-mono break-all">
                          {status.installTargetPath}
                        </code>
                      </>
                    )}
                    . Replace it with the bundled mars CLI?
                  </p>
                  <div className="flex gap-2">
                    <Button
                      variant="destructive"
                      disabled={busy}
                      onClick={() => install(true)}
                    >
                      Confirm replacement
                    </Button>
                    <Button
                      disabled={busy}
                      onClick={() => setConfirming(false)}
                    >
                      Cancel
                    </Button>
                  </div>
                </div>
              </Alert>
            )}
          </>
        )}
        {error !== null && (
          <Alert variant="danger" role="alert">
            <p className="col-start-2 text-[13px] leading-5">{error}</p>
          </Alert>
        )}
      </CardContent>
    </Card>
  )
}

function LocalCredentialStoreSection() {
  const [state, setState] = useState<AccountAuthorityState | null>(null)
  const [loading, setLoading] = useState(true)
  const [failed, setFailed] = useState(false)

  useEffect(() => {
    let active = true
    Promise.resolve()
      .then(accountAuthorityState)
      .then(
        (value) => {
          if (active) setState(value)
        },
        () => {
          if (active) setFailed(true)
        },
      )
      .finally(() => {
        if (active) setLoading(false)
      })
    return () => {
      active = false
    }
  }, [])

  async function checkConnection() {
    setLoading(true)
    setFailed(false)
    try {
      setState(await accountAuthorityState())
    } catch {
      setFailed(true)
    } finally {
      setLoading(false)
    }
  }

  const isHealthy = !failed && state?.state === 'ready'

  return (
    <>
      <AccountAuthorityNotice
        state={state}
        loading={loading}
        failed={failed}
        onRetry={() => void checkConnection()}
      />
      {isHealthy && (
        <Card
          role="region"
          aria-labelledby="local-credential-store-row-heading"
        >
          <CardContent className="flex flex-wrap items-center justify-between gap-x-6 gap-y-3">
            <div className="min-w-0">
              <h2
                id="local-credential-store-row-heading"
                className="text-[13px] leading-5 font-semibold"
              >
                Local credential store
              </h2>
              <p className="text-xs leading-5 text-ink-muted" role="status">
                {loading
                  ? 'Checking connection…'
                  : `${CREDENTIAL_STORE_STATUS_LABEL[state.state]} · Last check #${state.checkGeneration}`}
              </p>
            </div>
            <Button
              size="sm"
              disabled={loading}
              onClick={() => void checkConnection()}
            >
              Check connection
            </Button>
          </CardContent>
        </Card>
      )}
    </>
  )
}

export default function Settings() {
  const theme = useThemePreference()
  return (
    <>
      <PageHeader
        title="Settings"
        description="Credential storage backend, backup retention, relay binding, and diagnostics."
      />
      <div className="grid max-w-[880px] gap-4">
        <Card role="region" aria-labelledby="appearance-heading">
          <CardContent className="flex flex-wrap items-center justify-between gap-x-6 gap-y-3">
            <div className="min-w-0">
              <h2
                id="appearance-heading"
                className="text-[13px] leading-5 font-semibold"
              >
                Appearance
              </h2>
              <p className="text-xs leading-5 text-ink-muted" role="status">
                {THEME_DESCRIPTION[theme]}
              </p>
            </div>
            <ThemeToggle showLabels />
          </CardContent>
        </Card>

        <div className="grid gap-4">
          <LocalCredentialStoreSection />
          <Card role="region" aria-labelledby="storage-heading">
            <CardHeader>
              <CardTitle id="storage-heading">
                Storage &amp; diagnostics
              </CardTitle>
              <CardDescription>
                Credential storage backend and backup behavior.
              </CardDescription>
            </CardHeader>
            <CardContent>
              <NotImplemented requirement="FR-3">
                Storage backend selection appears once the keychain and
                encrypted-file stores are implemented.
              </NotImplemented>
            </CardContent>
          </Card>
        </div>

        <MarsCliSection />

        <Card role="region" aria-labelledby="third-party-notices-heading">
          <CardHeader>
            <CardTitle id="third-party-notices-heading">
              Third-party notices
            </CardTitle>
            <CardDescription>
              Open-source licenses bundled with this application.
            </CardDescription>
          </CardHeader>
          <CardContent>
            <pre className="max-h-96 overflow-auto rounded-inner bg-surface-well p-3 font-mono ring-1 ring-border-subtle ring-inset text-xs leading-5 break-words whitespace-pre-wrap text-ink-muted">
              {thirdPartyNotice}
            </pre>
          </CardContent>
        </Card>
      </div>
    </>
  )
}
