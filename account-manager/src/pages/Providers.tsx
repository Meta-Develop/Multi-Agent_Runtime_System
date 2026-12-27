import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import InitialMark from '@/components/InitialMark'
import PageHeader from '@/components/PageHeader'
import { Button } from '@/components/ui'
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
    <div className="space-y-5">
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

      {(() => {
        const antigravity = providerOnboardingGuide('antigravity')
        if (!antigravity) return null
        return (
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
            <div className="mt-3 space-y-3 text-ink-muted">
              <p className="font-medium text-ink">
                Antigravity CLI (
                <code className="rounded-[4px] border border-border-subtle bg-surface-sunken px-1 py-px font-mono">
                  agy
                </code>
                )
              </p>
              <ol className="space-y-3">
                {antigravity.cliInstallCommand && (
                  <li className="flex items-start gap-3">
                    <StepPill index={1} />
                    <div className="min-w-0 flex-1 space-y-1.5">
                      <p className="font-medium text-ink">Install</p>
                      <CommandBar
                        command={antigravity.cliInstallCommand}
                        feedback={copyFeedback['agy-install']}
                        onCopy={() => {
                          void handleCopy(
                            'agy-install',
                            antigravity.cliInstallCommand!,
                          )
                        }}
                      />
                    </div>
                  </li>
                )}
                {antigravity.cliLoginCommand && (
                  <li className="flex items-start gap-3">
                    <StepPill index={antigravity.cliInstallCommand ? 2 : 1} />
                    <div className="min-w-0 flex-1 space-y-1.5">
                      <p className="font-medium text-ink">CLI sign-in</p>
                      <CommandBar
                        command={antigravity.cliLoginCommand}
                        feedback={copyFeedback['agy-login']}
                        onCopy={() => {
                          void handleCopy(
                            'agy-login',
                            antigravity.cliLoginCommand!,
                          )
                        }}
                      />
                    </div>
                  </li>
                )}
              </ol>
              {antigravity.note && (
                <p className="leading-relaxed">{antigravity.note}</p>
              )}
            </div>
          </section>
        )
      })()}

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
