import {
  Fragment,
  useId,
  useState,
  type FormEvent,
  type ReactNode,
} from 'react'
import { Button, Input } from '@/components/ui'
import {
  CLI_LOGIN_DISCLOSURE,
  macosGuestCliCommand,
  providerOnboardingGuide,
} from '@/lib/onboarding'
import type { AuthKind, ProviderDescriptor } from '@/types'

const CODEX_PROVIDER_ID = 'codex-cli'
const COPILOT_PROVIDER_ID = 'github-copilot'
const ACCOUNT_ID_PATTERN = /^[A-Za-z0-9_-]{1,128}$/
const ACCOUNT_ID_MAX_LENGTH = 128

/** Providers that can import an API key from a native parent-process variable. */
const PARENT_API_KEY_ENV: Readonly<Record<string, string>> = {
  'vibe-cli': 'MISTRAL_API_KEY',
}

/** The GitHub token variables the native process imports, in precedence order. */
const COPILOT_TOKEN_ENV = ['COPILOT_GITHUB_TOKEN', 'GH_TOKEN', 'GITHUB_TOKEN']

/**
 * Adds a stored account for one adapter. The nickname is the account id.
 * OAuth adapters use the core login lifecycle (including GitHub Copilot's
 * OAuth device flow). Mistral Vibe can also import MISTRAL_API_KEY and
 * GitHub Copilot can import a GitHub token from the native parent process.
 * Every added account joins the provider's multi-account usage ranking. This
 * webview never accepts a secret.
 */
export default function AddAccountForm({
  provider,
  disabled,
  onAdd,
}: {
  provider: ProviderDescriptor
  disabled: boolean
  onAdd: (
    accountId: string,
    authKind?: AuthKind,
    options?: { deviceAuth?: boolean },
  ) => Promise<boolean>
}) {
  const id = useId()
  const nameId = `${id}-name`
  const rulesId = `${id}-rules`
  const explanationId = `${id}-explanation`
  const importExplanationId = `${id}-import-explanation`
  const errorId = `${id}-error`
  const [name, setName] = useState('')
  const [validation, setValidation] = useState<string | null>(null)
  const flow = addFlow(provider)
  const apiKeyEnv = Object.hasOwn(PARENT_API_KEY_ENV, provider.id)
    ? (PARENT_API_KEY_ENV[provider.id] ?? null)
    : null
  const cliLoginCommand =
    providerOnboardingGuide(provider.id)?.cliLoginCommand ?? null

  async function add(authKind?: AuthKind, options?: { deviceAuth?: boolean }) {
    const accountId = name.trim()
    const problem = accountIdProblem(accountId, provider.id)
    if (problem !== null) {
      setValidation(problem)
      return
    }
    const added =
      options === undefined
        ? await onAdd(accountId, authKind)
        : await onAdd(accountId, authKind, options)
    if (added) {
      setName('')
      setValidation(null)
    }
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    await add(provider.authKinds.includes('oauth') ? 'oauth' : undefined)
  }

  const describedBy = [
    rulesId,
    explanationId,
    validation !== null ? errorId : null,
  ]
    .filter((value): value is string => value !== null)
    .join(' ')

  return (
    <form
      className="surface-well mt-5 p-4"
      onSubmit={(event) => {
        void handleSubmit(event)
      }}
    >
      <h3 className="text-[13px] font-semibold">{flow.heading}</h3>
      <ol className="mt-3 list-decimal space-y-4 pl-5 text-[13px]">
        <li>
          <label htmlFor={nameId} className="block font-medium">
            Nickname
          </label>
          <Input
            id={nameId}
            type="text"
            name="accountName"
            value={name}
            maxLength={ACCOUNT_ID_MAX_LENGTH}
            autoComplete="off"
            spellCheck={false}
            disabled={disabled}
            aria-invalid={validation !== null}
            aria-describedby={describedBy}
            onChange={(event) => {
              setName(event.target.value)
              if (validation !== null) {
                setValidation(null)
              }
            }}
            className="mt-1 max-w-md"
          />
          <p id={rulesId} className="mt-1.5 text-ink-muted">
            The nickname becomes the account&apos;s id. Use letters, digits,{' '}
            <code className="font-mono">-</code> and{' '}
            <code className="font-mono">_</code>, at most{' '}
            {ACCOUNT_ID_MAX_LENGTH} characters.
          </p>
        </li>
        {flow.steps.map((step, index) => (
          <li key={index} className="text-ink-muted">
            {step}
          </li>
        ))}
        <li>
          <div className="flex flex-wrap items-center gap-2">
            <Button type="submit" disabled={disabled} variant="primary">
              {flow.submitLabel}
            </Button>
            {provider.id === CODEX_PROVIDER_ID && (
              <Button
                type="button"
                disabled={disabled}
                variant="secondary"
                onClick={() => {
                  void add('oauth', { deviceAuth: true })
                }}
              >
                Sign in with device code
              </Button>
            )}
          </div>
          <p id={explanationId} className="mt-1.5 text-ink-muted">
            {flow.submitHint}
          </p>
          {provider.id === CODEX_PROVIDER_ID && (
            <p className="mt-1.5 text-ink-muted">
              Can&apos;t complete browser callback? Sign in with a one-time
              device code at{' '}
              <code className="font-mono">auth.openai.com/codex/device</code>{' '}
              instead.
            </p>
          )}
        </li>
      </ol>
      {apiKeyEnv !== null && (
        <div className="mt-6">
          <h3 className="text-[13px] font-semibold">Import API key</h3>
          <ol
            className="mt-3 list-decimal space-y-4 pl-5 text-[13px]"
            start={flow.steps.length + 2}
          >
            <li className="text-ink-muted">
              Start or restart this application with{' '}
              <code className="font-mono">{apiKeyEnv}</code> set in the native
              parent process. Restart again with a different source key before
              importing another account.
            </li>
            <li>
              <Button
                disabled={disabled}
                variant="secondary"
                onClick={() => {
                  void add('api-key')
                }}
              >
                Import API key for {provider.displayName}
              </Button>
              <p id={importExplanationId} className="mt-1.5 text-ink-muted">
                This copies the parent-process key into CredentialStore. The key
                is never typed into or returned to this webview.
              </p>
            </li>
          </ol>
        </div>
      )}
      {provider.id === COPILOT_PROVIDER_ID && (
        <div className="mt-6">
          <h3 className="text-[13px] font-semibold">Import GitHub token</h3>
          <ol
            className="mt-3 list-decimal space-y-4 pl-5 text-[13px]"
            start={flow.steps.length + 2}
          >
            <li className="text-ink-muted">
              Start or restart this application with{' '}
              {COPILOT_TOKEN_ENV.map((envName, index) => (
                <Fragment key={envName}>
                  {index > 0 &&
                    (index === COPILOT_TOKEN_ENV.length - 1 ? ' or ' : ', ')}
                  <code className="font-mono">{envName}</code>
                </Fragment>
              ))}{' '}
              set to that account&apos;s GitHub token in the native parent
              process (the first one set is used). Restart again with a
              different token before importing another account.
            </li>
            <li>
              <Button
                disabled={disabled}
                variant="secondary"
                onClick={() => {
                  void add('api-key')
                }}
              >
                Import GitHub token for {provider.displayName}
              </Button>
              <p id={importExplanationId} className="mt-1.5 text-ink-muted">
                The token is copied into CredentialStore and used only for this
                account&apos;s launches and live Copilot quota. It is never
                typed into or returned to this window.
              </p>
            </li>
          </ol>
        </div>
      )}
      {validation !== null && (
        <p id={errorId} className="mt-3 text-[13px] text-danger" role="alert">
          {validation}
        </p>
      )}
      {cliLoginCommand !== null && (
        <div className="surface-well-item mt-5 px-3 py-2.5 text-xs text-ink-muted">
          <p className="font-medium text-ink">Prefer CLI sign-in?</p>
          <p className="mt-1">
            Run <code className="font-mono text-ink">{cliLoginCommand}</code> in
            your terminal (or{' '}
            <code className="font-mono text-ink">
              {macosGuestCliCommand(cliLoginCommand)}
            </code>{' '}
            from your macOS host to authenticate inside the Lima guest VM).{' '}
            {CLI_LOGIN_DISCLOSURE}
          </p>
        </div>
      )}
    </form>
  )
}

function addFlow(provider: ProviderDescriptor): {
  heading: string
  steps: ReactNode[]
  submitLabel: string
  submitHint: ReactNode
} {
  if (provider.id === 'antigravity-cli') {
    return {
      heading: `Sign in to ${provider.displayName}`,
      steps: [
        <>
          Your browser opens automatically to complete{' '}
          <code className="font-mono">agy login</code>. Each nickname gets its
          own isolated Antigravity home, so you can register several Google
          accounts.
        </>,
      ],
      submitLabel: `Sign in to ${provider.displayName}`,
      submitHint:
        'Registered accounts are ranked by verified usage and reset timing. This window never takes a password or token.',
    }
  }
  if (provider.id === COPILOT_PROVIDER_ID) {
    return {
      heading: `Sign in to ${provider.displayName}`,
      steps: [
        <>
          Clicking Sign in opens{' '}
          <code className="font-mono">github.com/login/device</code> in your
          browser and displays a one-time verification code right here. Enter
          that code in GitHub to finish signing in.
        </>,
      ],
      submitLabel: `Sign in to ${provider.displayName}`,
      submitHint:
        'Registered accounts are ranked by live Copilot quota and reset timing. This window never takes a password or token.',
    }
  }
  if (provider.id === 'vibe-cli') {
    return {
      heading: `Sign in to ${provider.displayName}`,
      steps: [
        <>
          Finish <code className="font-mono">vibe --setup</code> in the browser
          or terminal that opens. Each nickname gets its own isolated Vibe home,
          so you can register several Mistral accounts.
        </>,
      ],
      submitLabel: `Sign in to ${provider.displayName}`,
      submitHint:
        'Registered accounts are ranked by verified usage and reset timing. This window never takes a password or token.',
    }
  }

  return {
    heading: `Sign in to ${provider.displayName}`,
    steps: [],
    submitLabel: `Sign in to ${provider.displayName}`,
    submitHint:
      'Opens your browser automatically to complete sign-in with the provider. This window tracks progress and never takes a password or token.',
  }
}

/** Matches `account_id_is_safe` plus live on-disk slot reservations. */
const CODEX_LIVE_SLOT_ID = 'codex-cli-on-disk'
const CLAUDE_LIVE_SLOT_ID = 'claude-code-on-disk'

function accountIdProblem(
  accountId: string,
  providerId: string,
): string | null {
  if (accountId === '') {
    return 'Enter an account name.'
  }
  if (!ACCOUNT_ID_PATTERN.test(accountId)) {
    return 'Use only letters, digits, `-` and `_`, at most 128 characters.'
  }
  if (providerId === 'codex-cli' && accountId === CODEX_LIVE_SLOT_ID) {
    return `\`${accountId}\` is reserved for the live on-disk Codex identity; choose a different name.`
  }
  if (providerId === 'claude-code' && accountId === CLAUDE_LIVE_SLOT_ID) {
    return `\`${accountId}\` is reserved for the live on-disk Claude Code identity; choose a different name.`
  }
  return null
}
