import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import InitialMark from '@/components/InitialMark'
import PageHeader from '@/components/PageHeader'
import {
  CLI_LOGIN_DISCLOSURE,
  HOST_SETUP_GUIDES,
  MANUAL_INSTALL_DISCLOSURE,
  detectHostPlatform,
  providerOnboardingGuide,
  supportsGuiOAuth,
  type HostPlatform,
} from '@/lib/onboarding'
import { listProviders } from '@/lib/tauri'
import type { ProviderDescriptor } from '@/types'

const PLATFORMS: readonly HostPlatform[] = ['macos', 'windows', 'linux']

/**
 * Lists managed agent providers, their detection status, OS-specific MARS
 * prerequisite setup commands, and dual GUI-OAuth / CLI sign-in entry points.
 */
export default function Providers() {
  const [providers, setProviders] = useState<ProviderDescriptor[]>([])
  const [error, setError] = useState<string | null>(null)
  const [platform, setPlatform] = useState<HostPlatform>(() =>
    detectHostPlatform(),
  )
  const [copyFeedback, setCopyFeedback] = useState<
    Record<string, 'copied' | 'failed'>
  >({})

  useEffect(() => {
    listProviders()
      .then(setProviders)
      .catch((cause: unknown) => setError(String(cause)))
  }, [])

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

  return (
    <div className="space-y-6">
      <PageHeader
        title="Providers"
        description="Agent tools this application knows how to manage, whether each was detected on this machine, and OS-specific setup and sign-in guidance."
      />
      {error !== null && (
        <p className="notice notice-danger mb-4">
          Failed to load providers: {error}
        </p>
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
            {providers.map((provider) => {
              const onboarding = providerOnboardingGuide(provider.id)
              const canGuiOAuth = supportsGuiOAuth(provider)
              const needsInstall = provider.installState !== 'installed'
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
                  </td>
                  <td className="space-y-1.5 text-xs">
                    {canGuiOAuth && (
                      <div>
                        <Link
                          to={`/accounts?provider=${encodeURIComponent(provider.id)}`}
                          className="font-medium text-accent underline underline-offset-2 hover:opacity-80"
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
          className="font-medium text-accent underline underline-offset-2 hover:opacity-80"
        >
          Accounts
        </Link>
        .
      </p>

      {(() => {
        // Once the `antigravity-cli` adapter is registered it has its own row above.
        if (providers.some((provider) => provider.id === 'antigravity-cli')) {
          return null
        }
        const antigravity = providerOnboardingGuide('antigravity')
        if (!antigravity) return null
        return (
          <section
            aria-labelledby="additional-cli-runtimes-heading"
            className="rounded-lg border border-border-subtle bg-surface-raised p-4 text-xs"
          >
            <h2
              id="additional-cli-runtimes-heading"
              className="text-sm font-semibold text-ink"
            >
              Additional Supported CLI Runtimes
            </h2>
            <div className="mt-2 space-y-1 text-ink-muted">
              <p className="font-medium text-ink">
                Antigravity CLI (<code className="font-mono">agy</code>)
              </p>
              {antigravity.cliInstallCommand && (
                <p>
                  Install:{' '}
                  <code className="font-mono text-ink">
                    {antigravity.cliInstallCommand}
                  </code>
                </p>
              )}
              {antigravity.cliLoginCommand && (
                <p>
                  CLI sign-in:{' '}
                  <code className="font-mono text-ink">
                    {antigravity.cliLoginCommand}
                  </code>
                </p>
              )}
              {antigravity.note && <p>{antigravity.note}</p>}
            </div>
          </section>
        )
      })()}

      <section
        aria-labelledby="environment-setup-heading"
        className="rounded-lg border border-border-subtle bg-surface-raised p-5"
      >
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h2
              id="environment-setup-heading"
              className="text-sm font-semibold text-ink"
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
            className="inline-flex rounded-md border border-border-subtle bg-surface p-0.5 text-xs"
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
                      ? 'rounded px-2.5 py-1 font-medium bg-surface-raised text-ink shadow-xs'
                      : 'rounded px-2.5 py-1 text-ink-muted hover:text-ink'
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
          <ol className="list-decimal space-y-3 pl-5 text-sm">
            {guide.steps.map((step) => {
              const feedback = copyFeedback[step.id]
              return (
                <li key={step.id} className="space-y-1">
                  <p className="font-medium text-ink">{step.title}</p>
                  {step.command !== null && (
                    <div className="flex flex-wrap items-center gap-2">
                      <code className="rounded bg-surface px-2 py-1 font-mono text-xs text-ink">
                        {step.command}
                      </code>
                      <button
                        type="button"
                        className="btn text-xs"
                        onClick={() => {
                          void handleCopy(step.id, step.command!)
                        }}
                      >
                        {feedback === 'copied' ? 'Copied' : 'Copy'}
                      </button>
                      {feedback === 'failed' && (
                        <span className="text-xs text-warn" role="status">
                          Clipboard unavailable; copy the command manually.
                        </span>
                      )}
                    </div>
                  )}
                  <p className="text-xs text-ink-muted">{step.detail}</p>
                </li>
              )
            })}
          </ol>
        </div>
      </section>
    </div>
  )
}
