/// <reference types="vite/client" />
import { useEffect, useState } from 'react'
import AccountAuthorityNotice from '@/components/AccountAuthorityNotice'
import PageHeader from '@/components/PageHeader'
import NotImplemented from '@/components/NotImplemented'
import {
  cliInstallStatus,
  installBundledCliToPath,
  type CliInstallStatus,
} from '@/lib/tauri'
import thirdPartyNotice from '../../NOTICE?raw'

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
    <section
      aria-labelledby="mars-cli-heading"
      className="panel mt-6 p-4"
      data-testid="mars-cli-section"
    >
      <h2 id="mars-cli-heading" className="text-base font-semibold">
        MARS CLI (<code>mars</code>)
      </h2>
      {loading && (
        <p className="mt-3 text-sm text-ink-muted" role="status">
          Checking the bundled mars CLI…
        </p>
      )}
      {status !== null && (
        <>
          <p className="mt-3 text-sm text-ink-muted">{status.detail}</p>
          <dl className="mt-3 grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1 text-sm">
            <dt className="text-ink-muted">Bundled CLI</dt>
            <dd>{status.bundledAvailable ? 'Present' : 'Not found'}</dd>
            <dt className="text-ink-muted">Installed from this app</dt>
            <dd>{status.installedViaBundle ? 'Yes' : 'No'}</dd>
            <dt className="text-ink-muted">On PATH</dt>
            <dd>{status.onPath ? 'Yes' : 'No'}</dd>
            {status.installTargetPath !== null && (
              <>
                <dt className="text-ink-muted">Install location</dt>
                <dd className="break-all font-mono text-xs">
                  {status.installTargetPath}
                </dd>
              </>
            )}
          </dl>
          {status.needsShellPathHint && status.shellPathSnippet !== null && (
            <div className="mt-3 text-sm">
              <p>
                <code>~/.local/bin</code> is not on your PATH yet. Add this line
                to your shell profile, then open a new terminal:
              </p>
              <pre
                aria-label="Shell PATH snippet"
                className="mt-2 overflow-x-auto rounded bg-surface-sunken p-2 font-mono text-xs"
              >
                {status.shellPathSnippet}
              </pre>
            </div>
          )}
          {canInstall && !confirming && (
            <button
              type="button"
              className="btn btn-primary mt-4"
              disabled={busy}
              onClick={() => (replacing ? setConfirming(true) : install(false))}
            >
              {replacing
                ? 'Replace existing mars CLI'
                : 'Install mars CLI to PATH'}
            </button>
          )}
          {canInstall && confirming && (
            <div
              role="alertdialog"
              aria-label="Confirm replacement"
              className="mt-4"
            >
              <p className="text-sm">
                A different <code>mars</code> already exists
                {status.installTargetPath !== null && (
                  <>
                    {' '}
                    at{' '}
                    <code className="break-all">
                      {status.installTargetPath}
                    </code>
                  </>
                )}
                . Replace it with the bundled mars CLI?
              </p>
              <div className="mt-2 flex gap-2">
                <button
                  type="button"
                  className="btn btn-danger"
                  disabled={busy}
                  onClick={() => install(true)}
                >
                  Confirm replacement
                </button>
                <button
                  type="button"
                  className="btn"
                  disabled={busy}
                  onClick={() => setConfirming(false)}
                >
                  Cancel
                </button>
              </div>
            </div>
          )}
        </>
      )}
      {error !== null && (
        <p className="mt-3 text-sm text-danger" role="alert">
          {error}
        </p>
      )}
    </section>
  )
}

export default function Settings() {
  return (
    <>
      <PageHeader
        title="Settings"
        description="Credential storage backend, backup retention, relay binding, and diagnostics."
      />
      <AccountAuthorityNotice />
      <NotImplemented requirement="FR-3">
        Storage backend selection appears once the keychain and encrypted-file
        stores are implemented.
      </NotImplemented>
      <MarsCliSection />
      <section
        aria-labelledby="third-party-notices-heading"
        className="panel mt-6 p-4"
      >
        <h2
          id="third-party-notices-heading"
          className="text-base font-semibold"
        >
          Third-party notices
        </h2>
        <pre className="mt-3 whitespace-pre-wrap break-words font-mono text-xs text-ink-muted">
          {thirdPartyNotice}
        </pre>
      </section>
    </>
  )
}
