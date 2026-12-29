import {
  AlertTriangle,
  Loader2,
  RefreshCw,
  ShieldAlert,
  Wrench,
  type LucideIcon,
} from 'lucide-react'
import { useEffect, useState } from 'react'
import { alertVariants, Button } from '@/components/ui'
import { accountAuthorityState, type AccountAuthorityState } from '@/lib/tauri'
import { cn } from '@/lib/utils'

export const CREDENTIAL_STORE_STATUS_LABEL: Record<
  AccountAuthorityState['state'],
  string
> = {
  ready: 'Connected',
  'setup-required': 'Not set up',
  'invalid-configuration': 'Needs repair',
  unavailable: 'Not reachable',
}

export const CREDENTIAL_STORE_UNAVAILABLE_EXPLANATION =
  'MARS cannot reach the local credential store that holds your provider sign-ins. Provider logins and quota checks are paused; Live Org, Sessions, and other pages still work.'

function presentation(
  loading: boolean,
  failed: boolean,
  state: AccountAuthorityState | null,
): { Icon: LucideIcon; variant: 'default' | 'warn' | 'danger' } {
  if (failed) return { Icon: ShieldAlert, variant: 'danger' }
  switch (state?.state) {
    case 'setup-required':
      return { Icon: Wrench, variant: 'warn' }
    case 'invalid-configuration':
      return { Icon: AlertTriangle, variant: 'warn' }
    case 'unavailable':
      return { Icon: ShieldAlert, variant: 'danger' }
    default:
      return { Icon: loading ? Loader2 : AlertTriangle, variant: 'default' }
  }
}

export default function AccountAuthorityNotice({
  state: controlledState,
  loading: controlledLoading,
  failed: controlledFailed,
  onRetry,
}: {
  state?: AccountAuthorityState | null
  loading?: boolean
  failed?: boolean
  onRetry?: () => void
}) {
  const controlled = controlledState !== undefined
  const [internalState, setInternalState] =
    useState<AccountAuthorityState | null>(null)
  const [internalLoading, setInternalLoading] = useState(!controlled)
  const [internalFailed, setInternalFailed] = useState(false)

  useEffect(() => {
    if (controlled) return
    let active = true
    accountAuthorityState()
      .then(
        (value) => {
          if (active) setInternalState(value)
        },
        () => {
          if (active) setInternalFailed(true)
        },
      )
      .finally(() => {
        if (active) setInternalLoading(false)
      })
    return () => {
      active = false
    }
  }, [controlled])

  const state = controlled ? controlledState : internalState
  const loading = controlled ? (controlledLoading ?? false) : internalLoading
  const failed = controlled ? (controlledFailed ?? false) : internalFailed

  async function retry() {
    if (controlled) {
      onRetry?.()
      return
    }
    setInternalLoading(true)
    setInternalFailed(false)
    try {
      setInternalState(await accountAuthorityState())
    } catch {
      setInternalFailed(true)
    } finally {
      setInternalLoading(false)
      onRetry?.()
    }
  }

  // Render nothing when healthy or before the first check completes cleanly.
  if (!failed && (state === null || state.state === 'ready')) {
    return null
  }

  const { Icon, variant } = presentation(loading, failed, state)
  const statusLabel = failed
    ? 'Not reachable'
    : state !== null
      ? CREDENTIAL_STORE_STATUS_LABEL[state.state]
      : 'Not reachable'

  return (
    <section
      className={cn(alertVariants({ variant }), 'mb-4 p-3.5')}
      aria-labelledby="local-credential-store-heading"
    >
      <Icon
        aria-hidden="true"
        className={cn(loading && state === null && 'animate-spin')}
      />
      <h2
        id="local-credential-store-heading"
        className="col-start-2 flex flex-wrap items-center gap-2 text-[13px] leading-5 font-semibold"
      >
        <span>Local credential store</span>
        <span className="chip chip-warn">{statusLabel}</span>
      </h2>
      <div className="col-start-2 grid justify-items-start gap-1.5 text-[13px] leading-5">
        <p role="status">
          {loading
            ? 'Checking local credential store…'
            : failed
              ? 'Could not check the local credential store. Check your configuration and try again.'
              : CREDENTIAL_STORE_UNAVAILABLE_EXPLANATION}
        </p>
        {state && (
          <details className="group text-xs text-ink-muted">
            <summary className="cursor-pointer rounded-sm font-medium select-none hover:text-ink">
              Technical details
            </summary>
            <div className="mt-2 space-y-2">
              {state.message && <p>{state.message}</p>}
              <p className="tabular-nums">
                {`Last completed check ${state.checkGeneration}: ${
                  CREDENTIAL_STORE_STATUS_LABEL[state.state]
                }.`}
              </p>
              <p>
                Windows requires the installed private{' '}
                <code className="font-mono">authority-connection.json</code>.
              </p>
              <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 font-mono tabular-nums">
                <dt>state</dt>
                <dd>{state.state}</dd>
                <dt>generation</dt>
                <dd>{state.checkGeneration}</dd>
              </dl>
            </div>
          </details>
        )}
        <Button
          variant="default"
          size="sm"
          className="mt-1.5"
          disabled={loading}
          onClick={() => void retry()}
        >
          {loading ? (
            <Loader2 aria-hidden="true" className="animate-spin" />
          ) : (
            <RefreshCw aria-hidden="true" />
          )}
          {loading ? 'Checking local credential store…' : 'Retry connection'}
        </Button>
      </div>
    </section>
  )
}
