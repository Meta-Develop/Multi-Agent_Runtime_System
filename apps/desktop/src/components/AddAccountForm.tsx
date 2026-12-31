import {
  Fragment,
  useId,
  useState,
  type FormEvent,
  type ReactNode,
} from 'react'
import { Button, Input } from '@/components/ui'
import type { OAuthLoginOptions } from '@/lib/accountMutation'
import {
  CLI_LOGIN_DISCLOSURE,
  macosGuestCliCommand,
  providerOnboardingGuide,
} from '@/lib/onboarding'
import type { AuthKind, ProviderDescriptor } from '@/types'

const CODEX_PROVIDER_ID = 'codex-cli'
const COPILOT_PROVIDER_ID = 'github-copilot'
const DEEPSEEK_PROVIDER_ID = 'deepseek-cli'
const OPENCODE_PROVIDER_ID = 'opencode-cli'
const ACCOUNT_ID_PATTERN = /^[A-Za-z0-9_-]{1,128}$/
const ACCOUNT_ID_MAX_LENGTH = 128

/** Providers that can import an API key from a native parent-process variable. */
const PARENT_API_KEY_ENV: Readonly<Record<string, string>> = {
  'vibe-cli': 'MISTRAL_API_KEY',
  'deepseek-cli': 'DEEPSEEK_API_KEY',
  'opencode-cli': 'OPENCODE_API_KEY',
}

/** The GitHub token variables the native process imports, in precedence order. */
const COPILOT_TOKEN_ENV = ['COPILOT_GITHUB_TOKEN', 'GH_TOKEN', 'GITHUB_TOKEN']

/**
 * Step 1 form for adding or re-authenticating an account. The nickname is the
 * account id. OAuth adapters use the core login lifecycle; advanced fallbacks
 * (parent-process key/token import, CLI commands) live in a collapsed
 * disclosure so the primary sign-in flow stays uncluttered. This webview never
 * accepts a secret.
 */
export default function AddAccountForm({
  provider,
  disabled,
  mode = 'add',
  initialAccountId = '',
  isIncomplete = false,
  onAdd,
}: {
  provider: ProviderDescriptor
  disabled: boolean
  mode?: 'add' | 'reauthenticate'
  initialAccountId?: string
  isIncomplete?: boolean
  onAdd: (
    accountId: string,
    authKind?: AuthKind,
    options?: OAuthLoginOptions,
  ) => Promise<boolean>
}) {
  const id = useId()
  const nameId = `${id}-name`
  const rulesId = `${id}-rules`
  const errorId = `${id}-error`
  const isReauth = mode === 'reauthenticate'
  const [name, setName] = useState(initialAccountId)
  const [validation, setValidation] = useState<string | null>(null)
  const flow = addFlow(provider)
  const hasOAuth = provider.authKinds.includes('oauth')
  const apiKeyEnv =
    !isReauth && Object.hasOwn(PARENT_API_KEY_ENV, provider.id)
      ? (PARENT_API_KEY_ENV[provider.id] ?? null)
      : null
  const secondaryApiKeyEnv = hasOAuth ? apiKeyEnv : null
  const showCopilotTokenImport =
    !isReauth && provider.id === COPILOT_PROVIDER_ID
  const cliLoginCommand = !isReauth
    ? (providerOnboardingGuide(provider.id)?.cliLoginCommand ?? null)
    : null
  const hasOtherOptions =
    secondaryApiKeyEnv !== null ||
    showCopilotTokenImport ||
    cliLoginCommand !== null

  async function add(authKind?: AuthKind, options?: OAuthLoginOptions) {
    const accountId = isReauth ? initialAccountId.trim() : name.trim()
    const problem = accountIdProblem(accountId, provider.id)
    if (problem !== null) {
      setValidation(problem)
      return
    }
    const mergedOptions: OAuthLoginOptions | undefined = isReauth
      ? { ...options, reauthenticate: true }
      : options
    const added =
      mergedOptions === undefined
        ? await onAdd(accountId, authKind)
        : await onAdd(accountId, authKind, mergedOptions)
    if (added && !isReauth) {
      setName('')
      setValidation(null)
    }
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    await add(
      hasOAuth
        ? 'oauth'
        : provider.authKinds.includes('api-key')
          ? 'api-key'
          : undefined,
    )
  }

  const describedBy = [rulesId, validation !== null ? errorId : null]
    .filter((value): value is string => value !== null)
    .join(' ')

  return (
    <form
      className="mt-4 space-y-4"
      onSubmit={(event) => {
        void handleSubmit(event)
      }}
    >
      {isReauth ? (
        <div className="surface-well-item flex items-center justify-between gap-3 px-3.5 py-2.5 text-[13px]">
          <span className="text-ink-muted">Account</span>
          <span className="font-mono font-semibold text-ink">
            {initialAccountId}
          </span>
        </div>
      ) : (
        <div>
          <label htmlFor={nameId} className="block text-[13px] font-medium">
            Nickname
          </label>
          <Input
            id={nameId}
            type="text"
            name="accountName"
            placeholder="e.g. work or personal"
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
            className="mt-1.5"
          />
          <p id={rulesId} className="mt-1.5 text-xs text-ink-muted">
            Letters, digits, <code className="font-mono">-</code> and{' '}
            <code className="font-mono">_</code> (max {ACCOUNT_ID_MAX_LENGTH}).
            Used as the account ID.
          </p>
        </div>
      )}

      {validation !== null && (
        <p id={errorId} className="text-[13px] text-danger" role="alert">
          {validation}
        </p>
      )}

      <p className="text-[13px] text-ink-muted">
        {isReauth
          ? isIncomplete
            ? `Finish signing in to activate this ${provider.displayName} account. Your nickname stays the same.`
            : `Start a fresh ${provider.displayName} sign-in to refresh credentials. Cancelling leaves your current session intact.`
          : flow.summary}
      </p>

      <div className="flex flex-wrap items-center gap-2 pt-1">
        <Button type="submit" disabled={disabled} variant="primary">
          {isReauth
            ? hasOAuth
              ? 'Sign in in browser'
              : `Import API key for ${provider.displayName}`
            : flow.submitLabel}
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

      {provider.id === CODEX_PROVIDER_ID && (
        <p className="text-xs text-ink-muted">
          Can&apos;t complete the browser callback? Use a one-time device code
          at <code className="font-mono">auth.openai.com/codex/device</code>.
        </p>
      )}

      {hasOtherOptions && (
        <details className="surface-well-item px-3.5 py-2.5 text-[13px]">
          <summary className="cursor-pointer font-medium text-ink select-none">
            Other sign-in options
          </summary>
          <div className="mt-3 space-y-4 border-t border-border-subtle pt-3">
            {secondaryApiKeyEnv !== null && (
              <div className="space-y-2">
                <h3 className="text-[13px] font-semibold">Import API key</h3>
                <p className="text-xs text-ink-muted">
                  Start or restart this application with{' '}
                  <code className="font-mono">{secondaryApiKeyEnv}</code> set in
                  the native parent process. Restart again with a different
                  source key before importing another account.
                </p>
                <Button
                  type="button"
                  size="sm"
                  disabled={disabled}
                  variant="secondary"
                  onClick={() => {
                    void add('api-key')
                  }}
                >
                  Import API key for {provider.displayName}
                </Button>
                <p className="text-xs text-ink-muted">
                  Copies the parent-process key into CredentialStore. The key is
                  never typed into or returned to this webview.
                </p>
              </div>
            )}
            {showCopilotTokenImport && (
              <div className="space-y-2">
                <h3 className="text-[13px] font-semibold">
                  Import GitHub token
                </h3>
                <p className="text-xs text-ink-muted">
                  Start or restart this application with{' '}
                  {COPILOT_TOKEN_ENV.map((envName, index) => (
                    <Fragment key={envName}>
                      {index > 0 &&
                        (index === COPILOT_TOKEN_ENV.length - 1
                          ? ' or '
                          : ', ')}
                      <code className="font-mono">{envName}</code>
                    </Fragment>
                  ))}{' '}
                  set in the native parent process (first set wins).
                </p>
                <Button
                  type="button"
                  size="sm"
                  disabled={disabled}
                  variant="secondary"
                  onClick={() => {
                    void add('api-key')
                  }}
                >
                  Import GitHub token for {provider.displayName}
                </Button>
                <p className="text-xs text-ink-muted">
                  Copied into CredentialStore for this account&apos;s launches
                  and live Copilot quota. Never typed into or returned to this
                  window.
                </p>
              </div>
            )}
            {cliLoginCommand !== null && (
              <div className="space-y-1 text-xs text-ink-muted">
                <p className="font-medium text-ink">Prefer CLI sign-in?</p>
                <p>
                  Run{' '}
                  <code className="font-mono text-ink">{cliLoginCommand}</code>{' '}
                  in your terminal (or{' '}
                  <code className="font-mono text-ink">
                    {macosGuestCliCommand(cliLoginCommand)}
                  </code>{' '}
                  from your macOS host to authenticate inside the Lima guest
                  VM). {CLI_LOGIN_DISCLOSURE}
                </p>
              </div>
            )}
          </div>
        </details>
      )}
    </form>
  )
}

function addFlow(provider: ProviderDescriptor): {
  summary: ReactNode
  submitLabel: string
} {
  if (provider.id === 'antigravity-cli') {
    return {
      summary: (
        <>
          Opens your browser for <code className="font-mono">agy login</code> in
          an isolated Antigravity home so you can register multiple Google
          accounts.
        </>
      ),
      submitLabel: `Sign in to ${provider.displayName}`,
    }
  }
  if (provider.id === COPILOT_PROVIDER_ID) {
    return {
      summary: (
        <>
          Opens <code className="font-mono">github.com/login/device</code> in
          your browser and shows a one-time verification code here.
        </>
      ),
      submitLabel: `Sign in to ${provider.displayName}`,
    }
  }
  if (provider.id === 'vibe-cli') {
    return {
      summary:
        'Opens your browser to sign in with Mistral in an isolated Vibe home so you can register multiple Mistral accounts.',
      submitLabel: `Sign in to ${provider.displayName}`,
    }
  }
  if (
    provider.id === DEEPSEEK_PROVIDER_ID ||
    provider.id === OPENCODE_PROVIDER_ID
  ) {
    const envVar = PARENT_API_KEY_ENV[provider.id]
    return {
      summary: (
        <>
          Start or restart this application with{' '}
          <code className="font-mono">{envVar}</code> set in the native parent
          process. Copies the key into an isolated{' '}
          <code className="font-mono">0600</code> file (never stored in Keychain
          or returned to this window).
        </>
      ),
      submitLabel: `Import API key for ${provider.displayName}`,
    }
  }

  return {
    summary:
      'Opens your browser to sign in with the provider. This window tracks progress and never takes a password or token.',
    submitLabel: `Sign in to ${provider.displayName}`,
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
