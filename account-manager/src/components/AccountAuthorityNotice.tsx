import {
  AlertTriangle,
  CheckCircle2,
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

const STATE_LABEL: Record<AccountAuthorityState['state'], string> = {
  ready: 'Ready',
  'setup-required': 'Setup required',
  'invalid-configuration': 'Invalid configuration',
  unavailable: 'Unavailable',
}

function presentation(
  loading: boolean,
  failed: boolean,
  state: AccountAuthorityState | null,
): { Icon: LucideIcon; variant: 'default' | 'ok' | 'warn' | 'danger' } {
  if (loading && state === null) return { Icon: Loader2, variant: 'default' }
  if (failed) return { Icon: ShieldAlert, variant: 'danger' }
  switch (state?.state) {
    case 'ready':
      return { Icon: CheckCircle2, variant: 'ok' }
    case 'setup-required':
      return { Icon: Wrench, variant: 'warn' }
    case 'invalid-configuration':
      return { Icon: AlertTriangle, variant: 'warn' }
    case 'unavailable':
      return { Icon: ShieldAlert, variant: 'danger' }
    default:
      return { Icon: Loader2, variant: 'default' }
  }
}

export default function AccountAuthorityNotice({
  onRetry,
}: {
  onRetry?: () => void
}) {
  const [state, setState] = useState<AccountAuthorityState | null>(null)
  const [loading, setLoading] = useState(true)
  const [failed, setFailed] = useState(false)

  useEffect(() => {
    let active = true
    accountAuthorityState()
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

  async function retry() {
    setLoading(true)
    setFailed(false)
    try {
      setState(await accountAuthorityState())
    } catch {
      setFailed(true)
    } finally {
      setLoading(false)
      onRetry?.()
    }
  }

  const { Icon, variant } = presentation(loading, failed, state)

  return (
    <section
      className={cn(alertVariants({ variant }), 'mb-4 p-4')}
      aria-labelledby="account-authority-heading"
    >
      <Icon
        aria-hidden="true"
        className={cn(loading && state === null && 'animate-spin')}
      />
      <h2
        id="account-authority-heading"
        className="col-start-2 text-sm leading-5 font-semibold tracking-tight"
      >
        Account authority
      </h2>
      <div className="col-start-2 grid justify-items-start gap-1.5 text-sm leading-5">
        <p role="status">
          {loading
            ? 'Checking account authority…'
            : failed
              ? 'Account authority state could not be checked. Configure the genuine managed authority, then retry.'
              : state?.message}
        </p>
        {state && (
          <p
            className="text-xs text-ink-muted tabular-nums"
            role="status"
            aria-atomic="true"
          >
            {`Last completed check ${state.checkGeneration}: ${
              STATE_LABEL[state.state]
            }.`}
          </p>
        )}
        {state?.state !== 'ready' && (
          <p className="text-ink-muted">
            Overview, Workbench, Settings and independent pages remain
            available. Ask the operator to configure or restore the genuine
            authority connection. Windows requires the installed private
            authority-connection.json. Account operations remain unavailable
            until it is reachable and validated.
          </p>
        )}
        {state && (
          <details className="group text-xs text-ink-muted">
            <summary className="cursor-pointer rounded-sm font-medium select-none hover:text-ink">
              Account authority technical details
            </summary>
            <dl className="mt-2 grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 font-mono tabular-nums">
              <dt>state</dt>
              <dd>{state.state}</dd>
              <dt>generation</dt>
              <dd>{state.checkGeneration}</dd>
            </dl>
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
          {loading ? 'Checking account authority…' : 'Retry account authority'}
        </Button>
      </div>
    </section>
  )
}
