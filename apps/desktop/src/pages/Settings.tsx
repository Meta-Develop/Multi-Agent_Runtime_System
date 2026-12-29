/// <reference types="vite/client" />
import { useEffect, useState } from 'react'
import { Link, useInRouterContext } from 'react-router-dom'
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
  const inRouter = useInRouterContext()
  const [status, setStatus] = useState<CliInstallStatus | null>(null)
  const [loading, setLoading] = useState(true)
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

  const statusBadge =
    status === null
      ? null
      : status.onPath
        ? { label: 'On PATH', variant: 'ok' as const }
        : status.installedViaBundle
          ? { label: 'Linked (not on PATH)', variant: 'warn' as const }
          : status.existingNonBundleBinary
            ? { label: 'Existing binary found', variant: 'warn' as const }
            : status.bundledAvailable
              ? { label: 'Not linked', variant: 'secondary' as const }
              : { label: 'Not found', variant: 'secondary' as const }

  return (
    <Card
      role="region"
      aria-labelledby="mars-cli-heading"
      data-testid="mars-cli-section"
    >
      <CardContent className="grid gap-3">
        <div className="flex flex-wrap items-center justify-between gap-x-6 gap-y-2">
          <div className="min-w-0 space-y-1">
            <h2
              id="mars-cli-heading"
              className="inline-flex flex-wrap items-center gap-2 text-[13px] leading-5 font-semibold"
            >
              MARS CLI (<code className="font-mono">mars</code>)
              {statusBadge !== null && (
                <Badge variant={statusBadge.variant}>{statusBadge.label}</Badge>
              )}
            </h2>
            {loading && (
              <p className="text-xs leading-5 text-ink-muted" role="status">
                Checking the bundled mars CLI…
              </p>
            )}
            {status !== null && (
              <>
                <p className="text-xs leading-5 text-ink-muted">
                  {status.detail}
                </p>
                {status.installTargetPath !== null && (
                  <p className="font-mono text-xs break-all text-ink-subtle">
                    {status.installTargetPath}
                  </p>
                )}
              </>
            )}
          </div>
          {inRouter ? (
            <Link
              to="/providers"
              className="text-xs font-medium text-ink underline decoration-border-strong underline-offset-4 hover:decoration-ink"
            >
              Manage prerequisites in Providers
            </Link>
          ) : (
            <a
              href="#/providers"
              className="text-xs font-medium text-ink underline decoration-border-strong underline-offset-4 hover:decoration-ink"
            >
              Manage prerequisites in Providers
            </a>
          )}
        </div>
        {status !== null &&
          status.needsShellPathHint &&
          status.shellPathSnippet !== null && (
            <div className="text-xs leading-5 text-ink-muted">
              <p>
                <code className="font-mono">~/.local/bin</code> is not on your
                PATH yet. Add this line to your shell profile, then open a new
                terminal:
              </p>
              <pre
                aria-label="Shell PATH snippet"
                className="mt-1.5 overflow-x-auto rounded-inner bg-surface-well p-2 font-mono text-xs text-ink ring-1 ring-border-subtle ring-inset"
              >
                {status.shellPathSnippet}
              </pre>
            </div>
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
