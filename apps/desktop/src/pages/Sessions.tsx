import {
  useCallback,
  useContext,
  useEffect,
  useRef,
  useState,
  type FormEvent,
} from 'react'
import { Link, useInRouterContext, useLocation } from 'react-router-dom'
import {
  ChevronRight,
  CircleAlert,
  Loader2,
  RefreshCw,
  TriangleAlert,
} from 'lucide-react'
import { OverviewContext } from '@/App'
import PageHeader from '@/components/PageHeader'
import { Alert, AlertDescription, Badge, Button } from '@/components/ui'
import type { BadgeProps } from '@/components/ui/badge'
import { cn } from '@/lib/utils'
import {
  BROKERED_PROVIDER,
  checkVmCamReadiness,
  hostBrokerSelection,
  type VmCamReadiness,
  vmReadinessSummary,
} from '@/lib/vmCamReadiness'
import SessionsActions from './SessionsActions'
import SessionsEvidence from './SessionsEvidence'
import { WorkbenchOrganization } from './LiveOrganization'
import SessionsSetup from './SessionsSetup'
import {
  taskTemplate,
  taskTemplates,
  templatePreference,
  rememberTemplate,
  templateTask,
} from '@/lib/taskTemplates'
import {
  acknowledgeStart,
  discoverSessionRoutes,
  readPending,
  pendingBinding,
  validSessionBinding,
  sameSessionBinding,
  readAction,
  sameIssueSnapshot,
  rememberedRun,
  rememberedAttempt,
  rememberAttempt,
  rememberRun,
  runOutcome,
  savePending,
  sessionError,
  sessionRequest,
  validIssue,
  validAnswer,
  validTask,
  RUN_ID,
  type Capabilities,
  type RouteDiscovery,
  type SessionError,
  type SessionResponse,
  type SessionRun,
  type StartRequest,
  type SessionBinding,
} from '@/lib/sessions'

const stateVariant: Record<SessionRun['state'], BadgeProps['variant']> = {
  running: 'accent',
  exited: 'ok',
  failed: 'danger',
  stopped: 'secondary',
  unknown: 'warn',
}

function restore() {
  try {
    return {
      pending: readPending(),
      binding: pendingBinding(),
      selected: rememberedRun(),
      attempt: rememberedAttempt(),
      error: null,
    }
  } catch {
    return {
      attempt: null,
      pending: null,
      binding: null,
      selected: null,
      error:
        'Saved session recovery data is unavailable. Restore access to app storage before starting; do not discard an uncertain request.',
    }
  }
}

export default function Sessions() {
  return useInRouterContext() ? <RoutedSessions /> : <SessionsPage />
}

function RoutedSessions() {
  const location = useLocation()
  return (
    <SessionsPage
      key={location.search}
      offeredRun={new URLSearchParams(location.search).get('run')}
      offeredTemplate={new URLSearchParams(location.search).get('template')}
    />
  )
}

function SessionsPage({
  offeredRun,
  offeredTemplate,
}: {
  offeredRun?: string | null
  offeredTemplate?: string | null
}) {
  const { setSession, setEvidence } = useContext(OverviewContext)
  const [routes, setRoutes] = useState<RouteDiscovery | null>(null)
  const [route, setRoute] = useState('')
  const inRouter = useInRouterContext()
  const [topologyConnection, setTopologyConnection] = useState<{
    route: string
    binding: SessionBinding | null
  }>()
  const [connected, setConnected] = useState(false)
  const [saved] = useState(() => {
    const restored = restore()
    const offered = offeredRun
    return {
      ...restored,
      selected: offered && RUN_ID.test(offered) ? offered : restored.selected,
    }
  })
  const [pending, setPending] = useState(saved.pending)
  const [pendingRoute, setPendingRoute] = useState(saved.binding)
  const verifiedBinding = useRef<SessionBinding | null>(null)
  const [selected, setSelected] = useState(saved.selected ?? '')
  const selectedRef = useRef(saved.selected ?? '')
  const [storageError, setStorageError] = useState(saved.error)
  const [runs, setRuns] = useState<SessionRun[]>([])
  const [capabilities, setCapabilities] = useState<Capabilities | null>(null)
  const [busy, setBusy] = useState(false)
  const locked = useRef(false)
  const alive = useRef(true)
  const generation = useRef(0)
  const attemptPin = useRef(saved.attempt)
  const [error, setError] = useState<SessionError | null>(null)
  const [nextAfter, setNextAfter] = useState<string | null>(null)
  const [loadedPages, setLoadedPages] = useState(0)
  const [preferenceWarning, setPreferenceWarning] = useState(false)
  const [observedAt, setObservedAt] = useState<string | null>(null)
  const [initialTemplate] = useState(() => {
    try {
      const remembered = templatePreference()
      return {
        id:
          taskTemplate(offeredTemplate)?.id ?? (offeredRun ? null : remembered),
        remembered: Boolean(remembered),
        error: null,
      }
    } catch {
      return {
        id: null,
        remembered: false,
        error:
          'Saved template preference is unavailable. Choose a template or forget the preference.',
      }
    }
  })
  const [templateId, setTemplateId] = useState(initialTemplate.id ?? '')
  const [hasRememberedTemplate, setHasRememberedTemplate] = useState(
    initialTemplate.remembered,
  )
  const [setupOpen, setSetupOpen] = useState(false)
  const template = taskTemplate(templateId)
  const [templateNotice, setTemplateNotice] = useState(initialTemplate.error)
  const [mode, setMode] = useState<'task' | 'issue'>(
    taskTemplate(initialTemplate.id)?.source ?? 'task',
  )
  const [task, setTask] = useState('')
  const [owner, setOwner] = useState('')
  const [repo, setRepo] = useState('')
  const [number, setNumber] = useState('')
  const [scopedIssue, setScopedIssue] = useState(false)
  const [scopePaths, setScopePaths] = useState('')
  const [verificationTarget, setVerificationTarget] = useState('')
  const [scopeTask, setScopeTask] = useState('')
  const [scopeConfirmed, setScopeConfirmed] = useState(false)
  const [brokered, setBrokered] = useState(false)
  const [brokerReadiness, setBrokerReadiness] = useState<VmCamReadiness | null>(
    null,
  )
  const [brokerChecking, setBrokerChecking] = useState(false)
  const [brokerFailed, setBrokerFailed] = useState(false)
  const issueScope = {
    confirmed: true as const,
    paths: scopePaths
      .split('\n')
      .map((p) => p.trim())
      .filter(Boolean),
    verification_target: verificationTarget,
    task: scopeTask,
  }
  const [reconnectId, setReconnectId] = useState('')
  const [confirmCancel, setConfirmCancel] = useState<{
    run: SessionRun
    route: string
    generation: number
  } | null>(null)
  const cancelButton = useRef<HTMLButtonElement>(null)
  const keepButton = useRef<HTMLButtonElement>(null)
  const errorFocus = useRef<HTMLDivElement>(null)
  useEffect(() => {
    if (confirmCancel) keepButton.current?.focus()
  }, [confirmCancel])
  useEffect(() => {
    if (error) {
      setSetupOpen(true)
      errorFocus.current?.focus()
    }
  }, [error])

  const accept = useCallback(
    (response: SessionResponse, replace = false) => {
      setConfirmCancel(null)
      setPreferenceWarning(response.route_preference_saved === false)
      setConnected(true)
      setCapabilities(response.capabilities)
      setTopologyConnection((previous) => {
        if (!response.capabilities.topology) return undefined
        const binding = validSessionBinding(response.binding)
          ? response.binding
          : null
        if (
          previous?.route === route &&
          ((!previous.binding && !binding) ||
            sameSessionBinding(previous.binding, binding))
        )
          return previous
        return { route, binding }
      })
      setRuns((old) => {
        const incoming = response.runs
          .map((next) => {
            const prior = old.find((r) => r.run_id === next.run_id)
            const pin = attemptPin.current
            if (
              (prior &&
                (prior.attempt > next.attempt ||
                  (prior.attempt === next.attempt &&
                    prior.native_run_id &&
                    next.native_run_id &&
                    prior.native_run_id !== next.native_run_id) ||
                  (prior.attempt === next.attempt &&
                    (prior.observed_at ?? -1) > (next.observed_at ?? -1)))) ||
              (pin?.run_id === next.run_id &&
                pin.issue &&
                !sameIssueSnapshot(pin.issue, next.issue)) ||
              (pin?.run_id === next.run_id &&
                (pin.attempt > next.attempt ||
                  (pin.attempt === next.attempt &&
                    next.native_run_id &&
                    pin.native_run_id !== next.native_run_id)))
            )
              return prior
            return next
          })
          .filter((r): r is SessionRun => !!r)
        return [
          ...incoming,
          ...old.filter(
            (r) =>
              !incoming.some((n) => n.run_id === r.run_id) &&
              (!replace || r.run_id === selectedRef.current),
          ),
        ]
      })
      setObservedAt(new Date().toISOString())
    },
    [route],
  )

  // Discovery only lists registered choices. Even a remembered WSL route must
  // be explicitly connected; mounting never executes in a distribution.
  useEffect(() => {
    alive.current = true
    generation.current += 1
    let cancelled = false
    void discoverSessionRoutes()
      .then((result) => {
        if (!cancelled) {
          setRoutes(result)
          setRoute(
            result.routes.some(
              (choice) => choice.route.handle === result.selected?.handle,
            )
              ? result.selected!.handle
              : '',
          )
        }
      })
      .catch((cause: unknown) => {
        if (!cancelled) setError(sessionError(cause))
      })
    return () => {
      cancelled = true
      alive.current = false
      generation.current += 1
    }
  }, [])

  async function send(
    request: Parameters<typeof sessionRequest>[0],
    expected?: SessionBinding,
  ) {
    if (
      !route ||
      !routes?.routes.some((choice) => choice.route.handle === route)
    )
      throw {
        code: 'route_unavailable',
        message: 'Choose an available session route.',
        ambiguous: false,
      }
    setConfirmCancel(null)
    const current = generation.current
    const binding = expected ?? verifiedBinding.current
    const response = await sessionRequest(request, { handle: route }, binding)
    if (!alive.current || generation.current !== current)
      throw {
        code: 'stale_response',
        message: 'A superseded connection response was discarded.',
        ambiguous: true,
      }
    if (binding && !sameSessionBinding(binding, response.binding ?? null))
      throw {
        code: 'service_mismatch',
        message:
          'The verified service changed. Preserve the original request and reconnect its original installation.',
        ambiguous: true,
      }
    verifiedBinding.current = validSessionBinding(response.binding)
      ? response.binding
      : null
    if (['status', 'cancel', 'retry', 'answer'].includes(request.command)) {
      const run = response.runs[0]
      const pin = attemptPin.current
      if (
        run &&
        pin?.run_id === run.run_id &&
        (run.attempt < pin.attempt ||
          (run.attempt === pin.attempt &&
            pin.native_run_id !== run.native_run_id))
      )
        throw {
          code: 'stale_response',
          message:
            'The service returned a superseded native attempt. Refresh status; no action was replayed.',
          ambiguous: true,
        }
      if (
        run &&
        pin?.run_id === run.run_id &&
        pin.issue &&
        !sameIssueSnapshot(pin.issue, run.issue)
      )
        throw {
          code: 'stale_response',
          message:
            'The verified issue snapshot changed for this pinned run. Preserve its original identity and investigate with operator tools.',
          ambiguous: true,
        }
      if (run?.native_run_id) {
        try {
          rememberAttempt(run)
        } catch {
          setStorageError(
            'The native attempt could not be saved. Restore app storage before submitting another action.',
          )
        }
        attemptPin.current = run
      }
    }
    return response
  }
  async function connect() {
    await perform(async () => {
      setConfirmCancel(null)
      verifiedBinding.current = null
      setConnected(false)
      setCapabilities(null)
      const response = await send({ command: 'list', limit: 100 })
      if (!alive.current) return
      accept(response, true)
      setNextAfter(response.next_after ?? null)
      setLoadedPages(1)
      if (selected) {
        accept(await send({ command: 'status', run_id: selected }))
        if (offeredRun === selected) select(selected)
      }
    })
  }

  async function perform(action: () => Promise<void>) {
    if (locked.current) return
    const current = generation.current
    locked.current = true
    setBusy(true)
    setError(null)
    setConfirmCancel(null)
    try {
      await action()
    } catch (cause) {
      if (alive.current && generation.current === current) {
        const failure = sessionError(cause)
        setError(failure)
        // A refused operation (for example a run ID in another state domain)
        // does not erase an already verified connection.
        if (
          [
            'stale_route',
            'service_mismatch',
            'unbound_request',
            'route_unavailable',
            'invalid_response',
            'transport_unavailable',
            'ssh_unavailable',
            'ssh_failed',
            'workbench_unavailable',
            'transport_io',
            'timeout',
            'transport_failed',
          ].includes(failure.code)
        ) {
          setConnected(false)
          setCapabilities(null)
        }
      }
    } finally {
      if (alive.current && generation.current === current) {
        locked.current = false
        setBusy(false)
      }
    }
  }
  function select(id: string) {
    selectedRef.current = id
    setSelected(id)
    setConfirmCancel(null)
    try {
      rememberRun(id)
    } catch {
      setStorageError(
        'The selected run could not be saved. Restore app storage before starting another session.',
      )
    }
  }
  async function submit(
    request: StartRequest,
    binding: SessionBinding | null,
    recovering = false,
  ) {
    if (!binding || !sameSessionBinding(binding, verifiedBinding.current))
      throw {
        code: 'route_mismatch',
        message:
          'Reconnect the original verified route and service before recovering this request.',
        ambiguous: false,
      }
    // Keep the exact payload/key unless the producer definitively refused input
    // before launch_new reserved a run. In particular, persistence_failed can
    // carry a reservation/run ID even though the native client marks it definite.
    let response: SessionResponse
    try {
      response = await send(request, binding)
    } catch (cause) {
      const failure = sessionError(cause)
      // A failed admission can already have a real logical run. Pin that run
      // while retaining the exact pending request; never substitute a recipe.
      if (alive.current && failure.run_id && RUN_ID.test(failure.run_id))
        select(failure.run_id)
      if (
        !failure.ambiguous &&
        !failure.run_id &&
        !failure.persistence &&
        // repository() also uses repository_mismatch before looking up old
        // reservations. It cannot release a previously uncertain request.
        ((!recovering && failure.code === 'repository_mismatch') ||
          [
            'invalid_task',
            'invalid_issue',
            'issue_content_unavailable',
            'issue_lookup_timeout',
            'issue_too_large',
            'issue_identity_mismatch',
            'issue_is_pull_request',
            'issue_redirect_refused',
            'invalid_issue_response',
          ].includes(failure.code))
      ) {
        try {
          // Remove only this request after its definitive pre-reservation refusal.
          // A failed storage update must continue to block replacement work.
          if (
            readPending()?.request_id !== request.request_id ||
            !sameSessionBinding(pendingBinding(), binding)
          )
            throw new Error('pending request changed')
          localStorage.removeItem('mars.sessions.v1.pending')
          if (alive.current) {
            setPending(null)
            setPendingRoute(null)
          }
        } catch {
          setStorageError(
            'The refused request could not be released from recovery storage. Restore app storage before starting.',
          )
        }
      }
      throw cause
    }
    if (!alive.current) return
    accept(response)
    const run = response.runs[0]
    if (!run) throw new Error('missing run')
    select(run.run_id)
    try {
      rememberAttempt(run)
      attemptPin.current = run.native_run_id ? run : null
      acknowledgeStart(run.run_id)
      setPending(null)
      setPendingRoute(null)
      setTask('')
    } catch {
      setStorageError(
        'The start was acknowledged, but recovery data could not be updated. Keep the existing request ID and restore app storage.',
      )
    }
  }
  function start(event: FormEvent) {
    event.preventDefault()
    if (
      pending ||
      storageError ||
      unresolvedAction ||
      !connected ||
      !capabilities?.start ||
      !verifiedBinding.current ||
      !inputValid
    )
      return
    const broker = brokered ? hostBrokerSelection(brokerReadiness) : null
    if (brokered && (broker === null || scopedIssue || !limaRoute)) return
    void perform(async () => {
      const hostBroker = broker ? { host_broker: broker } : {}
      const request: StartRequest =
        mode === 'task'
          ? {
              command: 'start',
              request_id: crypto.randomUUID(),
              task: templateTask(template, task),
              ...hostBroker,
            }
          : {
              command: 'start',
              request_id: crypto.randomUUID(),
              issue: { owner, repo, number: Number(number) },
              ...(scopedIssue ? { scope: issueScope } : {}),
              ...hostBroker,
            }
      try {
        if (!verifiedBinding.current) throw new Error('unverified service')
        savePending(request, verifiedBinding.current)
      } catch {
        setStorageError(
          'The request could not be saved. Restore app storage before starting.',
        )
        return
      }
      const binding = verifiedBinding.current
      setPending(request)
      setPendingRoute(binding)
      await submit(request, binding)
    })
  }
  const limaRoute =
    routes?.routes.find((choice) => choice.route.handle === route)
      ?.route_kind === 'lima'
  async function checkBroker() {
    if (!route || brokerChecking) return
    setBrokerChecking(true)
    setBrokerFailed(false)
    setBrokerReadiness(null)
    try {
      const readiness = await checkVmCamReadiness(BROKERED_PROVIDER, {
        handle: route,
      })
      if (alive.current) setBrokerReadiness(readiness)
    } catch {
      if (alive.current) setBrokerFailed(true)
    } finally {
      if (alive.current) setBrokerChecking(false)
    }
  }
  const brokerReady =
    !brokered ||
    (limaRoute && !scopedIssue && hostBrokerSelection(brokerReadiness) !== null)
  const chosen = runs.find((run) => run.run_id === selected)
  const routeLabel = routes?.routes.find(
    (choice) => choice.route.handle === route,
  )?.label
  useEffect(() => {
    if (chosen && observedAt && routeLabel) {
      setSession({
        run: chosen,
        route: routeLabel,
        observedAt,
        disconnected: !connected || !!error,
      })
      setEvidence(null)
    }
  }, [
    chosen,
    observedAt,
    routeLabel,
    connected,
    error,
    setSession,
    setEvidence,
  ])
  const unresolvedAction = (() => {
    try {
      return readAction()?.resolved === false
    } catch {
      return true
    }
  })()
  const inputValid = (() => {
    if (mode === 'issue')
      return (
        validIssue({ owner, repo, number: Number(number) }) &&
        (!scopedIssue || (scopeConfirmed && validAnswer(issueScope)))
      )
    try {
      return validTask(templateTask(template, task))
    } catch {
      return false
    }
  })()

  return (
    <>
      <PageHeader
        title="Sessions"
        description="Start and observe persistent MARS work on the operator workbench. Reconnect after closing this window; remote runs continue independently."
      />
      <section
        className="panel mb-4 space-y-3 p-4"
        aria-label="Session connection"
      >
        <div className="flex flex-wrap items-end gap-2">
          <label className="min-w-0 flex-1 basis-60 text-xs font-medium text-ink-muted">
            Session route
            <select
              className="field mt-1 h-9"
              value={route}
              disabled={busy}
              onChange={(event) => {
                generation.current += 1
                verifiedBinding.current = null
                setRoute(event.target.value)
                setConnected(false)
                setCapabilities(null)
                setRuns([])
                setObservedAt(null)
                setNextAfter(null)
                setLoadedPages(0)
                setConfirmCancel(null)
                setError(null)
                setSetupOpen(false)
              }}
            >
              <option value="">Choose a route</option>
              {routes?.routes.map((choice) => (
                <option key={choice.route.handle} value={choice.route.handle}>
                  {choice.label}
                </option>
              ))}
            </select>
          </label>
          <div className="flex gap-2">
            <Button
              variant="primary"
              disabled={busy || !route}
              onClick={() => void connect()}
            >
              Connect route
            </Button>
            <Button
              disabled={busy}
              onClick={() =>
                void perform(async () => {
                  verifiedBinding.current = null
                  setConnected(false)
                  setCapabilities(null)
                  setRuns([])
                  setObservedAt(null)
                  setRoute('')
                  const result = await discoverSessionRoutes()
                  if (alive.current) {
                    setRoutes(result)
                    setRoute(
                      result.routes.some(
                        (choice) =>
                          choice.route.handle === result.selected?.handle,
                      )
                        ? result.selected!.handle
                        : '',
                    )
                  }
                })
              }
            >
              Discover routes
            </Button>
          </div>
        </div>
        {(() => {
          const selectedChoice = routes?.routes.find(
            (choice) => choice.route.handle === route,
          )
          if (!selectedChoice?.setup_available) return null
          return (
            <details
              className="group border-t border-border-subtle pt-3"
              open={setupOpen}
              onToggle={(event) => setSetupOpen(event.currentTarget.open)}
            >
              <summary className="flex cursor-pointer list-none items-center gap-1.5 text-xs font-medium text-ink-muted select-none hover:text-ink">
                <ChevronRight
                  aria-hidden="true"
                  className="size-3.5 transition-transform group-open:rotate-90"
                />
                Project setup…
              </summary>
              <SessionsSetup
                key={route}
                route={{ handle: route }}
                label={routeLabel ?? ''}
                {...(selectedChoice.route_kind !== undefined && {
                  routeKind: selectedChoice.route_kind,
                })}
                disabled={
                  busy || !!pending || !!storageError || unresolvedAction
                }
                perform={perform}
                onPrepared={async (result) => {
                  if (!validSessionBinding(result.binding))
                    throw new Error('missing setup binding')
                  const response = await send(
                    { command: 'list', limit: 100 },
                    result.binding,
                  )
                  accept(response, true)
                  setNextAfter(response.next_after ?? null)
                  setLoadedPages(1)
                }}
              />
            </details>
          )
        })()}
        <p
          className={cn(
            'flex items-center gap-2 border-t border-border-subtle pt-3 text-sm font-medium before:size-1.5 before:shrink-0 before:rounded-full before:bg-current',
            connected ? 'text-ok' : error ? 'text-danger' : 'text-ink-muted',
          )}
          role="status"
        >
          {connected
            ? 'Connected'
            : error
              ? 'Unavailable or not configured — check setup and reconnect.'
              : 'Not connected — choose a route and connect.'}
        </p>
        <details className="group border-t border-border-subtle pt-2.5 text-xs text-ink-muted">
          <summary className="flex cursor-pointer list-none items-center gap-1 font-medium text-ink-subtle select-none hover:text-ink">
            <ChevronRight
              aria-hidden="true"
              className="size-3.5 transition-transform group-open:rotate-90"
            />
            Setup &amp; recovery notes
          </summary>
          <div className="mt-2 space-y-2 leading-5">
            {routes && (
              <p className="tnum">
                {routes.routes.some((choice) => choice.route_kind === 'lima')
                  ? 'Local Lima'
                  : 'Local WSL'}
                : {routes.local.replace('_', ' ')}. Remote SSH:{' '}
                {routes.remote.replace('_', ' ')}. Availability does not verify
                a workbench installation.
              </p>
            )}
            <p>
              {(() => {
                const selectedKind = routes?.routes.find(
                  (choice) => choice.route.handle === route,
                )?.route_kind
                if (selectedKind === 'lima') {
                  return 'Connecting uses the verified running Lima VM.'
                }
                if (selectedKind === 'ssh') {
                  return 'Connecting uses the configured Remote SSH workbench alias.'
                }
                return 'Connecting may start the selected WSL distribution.'
              })()}{' '}
              The operator must already have a compatible MARS installation and
              Linux prerequisites. Use project setup above to preview and
              confirm an existing project. For recovery through the original
              route, connect its verified operator installation, repository, and
              state directory. Pending starts cannot be replayed through another
              route.
            </p>
            <p>
              Setup:{' '}
              <a
                className="text-ink underline underline-offset-2"
                href="https://github.com/Meta-Develop/Multi-Agent_Runtime_System/blob/main/apps/desktop/docs/SESSIONS.md"
                target="_blank"
                rel="noreferrer"
              >
                Sessions setup
              </a>
              ,{' '}
              <a
                className="text-ink underline underline-offset-2"
                href="https://github.com/Meta-Develop/Multi-Agent_Runtime_System/blob/main/docs/PACKAGING.md"
                target="_blank"
                rel="noreferrer"
              >
                installation
              </a>{' '}
              and{' '}
              <a
                className="text-ink underline underline-offset-2"
                href="https://github.com/Meta-Develop/Multi-Agent_Runtime_System/blob/main/docs/OPERATOR_QUICKSTART.md"
                target="_blank"
                rel="noreferrer"
              >
                Linux operator prerequisites
              </a>
              .
            </p>
          </div>
        </details>
      </section>
      {preferenceWarning && (
        <Alert variant="warn" className="mb-4" role="status">
          <TriangleAlert />
          <AlertDescription>
            The exchange completed, but the route preference could not be saved.
          </AlertDescription>
        </Alert>
      )}
      {unresolvedAction && (
        <Alert variant="warn" className="mb-4" role="status">
          <TriangleAlert />
          <AlertDescription>
            An action result or its recovery storage is uncertain. New
            submissions are disabled. Reconnect the original run and investigate
            with authenticated operator tools; no action is replayed.
          </AlertDescription>
        </Alert>
      )}
      {storageError && (
        <Alert variant="danger" className="mb-4" role="alert">
          <CircleAlert />
          <AlertDescription>{storageError}</AlertDescription>
        </Alert>
      )}
      {error && (
        <Alert
          ref={errorFocus}
          tabIndex={-1}
          variant="danger"
          className="mb-4 focus:outline-none focus-visible:outline-none"
          role="alert"
        >
          <CircleAlert />
          <AlertDescription>
            <p className="font-medium text-ink">
              {error.code}: {error.message}
            </p>
            {error.persistence && (
              <p>
                Service persistence incomplete at {error.persistence.stage}:{' '}
                {error.persistence.error}. Execution saved:{' '}
                {error.persistence.execution_saved === true
                  ? 'Yes'
                  : 'Unconfirmed'}
                .
              </p>
            )}
            {error.ambiguous && (
              <p>
                Keep the original request ID. Refresh or reconnect; an error
                does not prove the run stopped.
              </p>
            )}
            {error.run_id && (
              <Button
                size="sm"
                className="mt-2"
                disabled={busy}
                onClick={() => {
                  const id = error.run_id
                  if (id) {
                    select(id)
                    void perform(async () =>
                      accept(await send({ command: 'status', run_id: id })),
                    )
                  }
                }}
              >
                Check run {error.run_id}
              </Button>
            )}
          </AlertDescription>
        </Alert>
      )}
      {busy && (
        <p
          className="mb-4 flex items-center gap-2 text-sm text-ink-muted"
          role="status"
        >
          <Loader2 className="size-4 animate-spin" aria-hidden />
          Contacting workbench…
        </p>
      )}
      {pending && (
        <section
          className="mb-4 space-y-1.5 rounded-control border border-warn/40 bg-warn/8 px-4 py-3"
          aria-label="Pending start"
        >
          <h2 className="flex items-center gap-2 text-sm font-semibold">
            <TriangleAlert className="size-4 text-warn" aria-hidden />
            Start acknowledgement pending
          </h2>
          <p className="tnum break-all font-mono text-xs">
            Request ID: {pending.request_id}
          </p>
          {'scope' in pending && pending.scope && (
            <p className="whitespace-pre-wrap break-words text-sm leading-5">
              Scoped issue task: {pending.scope.task}
              <br />
              Paths: {pending.scope.paths.join(', ')}
              <br />
              Verification target: {pending.scope.verification_target}
            </p>
          )}
          {pendingRoute && (
            <p className="text-sm">
              Original route:{' '}
              {pendingRoute.route.kind === 'ssh'
                ? 'Remote SSH · mars-workbench'
                : pendingRoute.route.kind === 'lima'
                  ? `Local Lima · ${pendingRoute.route.instance}`
                  : `Local WSL · ${pendingRoute.route.distribution}`}
              . Reconnect this route to its original verified workbench.
            </p>
          )}
          {connected &&
            !sameSessionBinding(pendingRoute, verifiedBinding.current) && (
              <p className="text-sm">
                This connection does not match the pending request. Restore its
                original route and workbench setup before recovery.
              </p>
            )}
          <p className="text-sm">
            The remote run may already exist. Recover this exact request before
            starting other work.
          </p>
          <Button
            size="sm"
            className="mt-3"
            disabled={
              busy ||
              !connected ||
              !!storageError ||
              !sameSessionBinding(pendingRoute, verifiedBinding.current)
            }
            onClick={() =>
              void perform(() => submit(pending, pendingRoute, true))
            }
          >
            Reconnect pending start
          </Button>
        </section>
      )}
      <div className="grid items-start gap-6 xl:grid-cols-[minmax(18rem,1fr)_minmax(20rem,1.4fr)]">
        <div className="space-y-6">
          <section
            className="panel space-y-4 p-4"
            aria-labelledby="start-session"
          >
            <h2
              id="start-session"
              className="text-[15px] leading-6 font-semibold tracking-[-0.01em]"
            >
              Start a session
            </h2>
            <div
              className="space-y-2 border-b border-border-subtle pb-4"
              role="group"
              aria-label="Reusable task template"
            >
              <div className="flex flex-wrap items-end gap-2">
                <label className="min-w-0 flex-1 text-xs font-medium text-ink-muted">
                  Reusable template
                  <select
                    className="field mt-1"
                    value={templateId}
                    disabled={busy || !!pending || unresolvedAction}
                    onChange={(event) => {
                      const next = taskTemplate(event.target.value)
                      setTemplateId(next?.id ?? '')
                      if (next) setMode(next.source)
                      setTemplateNotice(null)
                    }}
                  >
                    <option value="">Custom task / issue</option>
                    {taskTemplates.map((entry) => (
                      <option key={entry.id} value={entry.id}>
                        {entry.name}
                      </option>
                    ))}
                  </select>
                </label>
                {(template ||
                  hasRememberedTemplate ||
                  initialTemplate.error) && (
                  <div className="flex flex-wrap gap-2">
                    {template && (
                      <Button
                        size="sm"
                        disabled={busy}
                        onClick={() => {
                          try {
                            rememberTemplate(template.id)
                            setHasRememberedTemplate(true)
                            setTemplateNotice(
                              'Template choice remembered. No run was started.',
                            )
                          } catch {
                            setTemplateNotice(
                              'Template preference could not be saved.',
                            )
                          }
                        }}
                      >
                        Remember template choice
                      </Button>
                    )}
                    {(hasRememberedTemplate || initialTemplate.error) && (
                      <Button
                        size="sm"
                        disabled={busy}
                        onClick={() => {
                          try {
                            rememberTemplate(null)
                            setHasRememberedTemplate(false)
                            setTemplateNotice(
                              'Template preference forgotten. Existing runs and pending starts are retained.',
                            )
                          } catch {
                            setTemplateNotice(
                              'Template preference could not be removed.',
                            )
                          }
                        }}
                      >
                        Forget template preference
                      </Button>
                    )}
                  </div>
                )}
              </div>
              {template?.guidance && (
                <p
                  className="text-[13px] leading-relaxed text-ink-muted"
                  aria-label="Template instructions"
                >
                  {template.guidance}
                </p>
              )}
              {templateNotice && (
                <p role="status" className="text-xs text-ink-muted">
                  {templateNotice}
                </p>
              )}
            </div>
            <form className="space-y-4" onSubmit={start}>
              <fieldset
                disabled={
                  busy ||
                  !connected ||
                  !verifiedBinding.current ||
                  !!pending ||
                  !!storageError ||
                  unresolvedAction
                }
                className="space-y-4"
              >
                <label className="block text-xs font-medium text-ink-muted">
                  Work source
                  <select
                    className="field mt-1"
                    value={mode}
                    onChange={(e) => {
                      const source = e.target.value as 'task' | 'issue'
                      setMode(source)
                      setScopeConfirmed(false)
                      if (template?.source !== source) setTemplateId('')
                    }}
                  >
                    <option value="task">Operator task</option>
                    <option value="issue">Scoped GitHub issue</option>
                  </select>
                </label>
                {mode === 'task' ? (
                  <label className="block text-xs font-medium text-ink-muted">
                    Task
                    <textarea
                      className="field mt-1 min-h-32"
                      value={task}
                      onChange={(e) => setTask(e.target.value)}
                      maxLength={65536}
                      required
                    />
                    <span className="text-xs text-ink-muted">
                      Up to 65536 UTF-8 bytes. Pending goal text is saved
                      locally for recovery; omit secrets.
                    </span>
                  </label>
                ) : (
                  <>
                    <label className="block text-xs font-medium text-ink-muted">
                      GitHub owner
                      <input
                        className="field mt-1"
                        value={owner}
                        onChange={(e) => {
                          setOwner(e.target.value)
                          setScopeConfirmed(false)
                        }}
                        maxLength={39}
                        required
                      />
                    </label>
                    <label className="block text-xs font-medium text-ink-muted">
                      Repository
                      <input
                        className="field mt-1"
                        value={repo}
                        onChange={(e) => {
                          setRepo(e.target.value)
                          setScopeConfirmed(false)
                        }}
                        maxLength={100}
                        required
                      />
                    </label>
                    <label className="block text-xs font-medium text-ink-muted">
                      Issue number
                      <input
                        className="field mt-1"
                        type="number"
                        min="1"
                        max="2147483647"
                        step="1"
                        value={number}
                        onChange={(e) => {
                          setNumber(e.target.value)
                          setScopeConfirmed(false)
                        }}
                        required
                      />
                    </label>
                    <label className="flex items-start gap-2 text-sm leading-5">
                      <input
                        type="checkbox"
                        checked={scopedIssue}
                        onChange={(e) => {
                          setScopedIssue(e.target.checked)
                          setScopeConfirmed(false)
                        }}
                      />
                      Provide explicit scope and task for this issue
                    </label>
                    {scopedIssue && (
                      <div className="space-y-3">
                        <label className="block text-xs font-medium text-ink-muted">
                          Issue implementation task
                          <textarea
                            className="field mt-1"
                            value={scopeTask}
                            onChange={(e) => {
                              setScopeTask(e.target.value)
                              setScopeConfirmed(false)
                            }}
                          />
                        </label>
                        <label className="block text-xs font-medium text-ink-muted">
                          Issue tracked paths (one per line, 1–16)
                          <textarea
                            className="field mt-1"
                            value={scopePaths}
                            onChange={(e) => {
                              setScopePaths(e.target.value)
                              setScopeConfirmed(false)
                            }}
                          />
                        </label>
                        <label className="block text-xs font-medium text-ink-muted">
                          Issue verification target
                          <input
                            className="field mt-1"
                            value={verificationTarget}
                            onChange={(e) => {
                              setVerificationTarget(e.target.value)
                              setScopeConfirmed(false)
                            }}
                          />
                        </label>
                        <p className="text-xs">
                          Confirm existing tracked files and a verification
                          target among them. The service authors a native plan
                          from the exact task (up to 4096 UTF-8 bytes), checks
                          the clean repository and verification contracts, and
                          uses normal admission and independent review.
                          Unsupported servers may refuse. Scope and task are
                          saved locally with the original request for recovery;
                          omit secrets.
                        </p>
                        <label className="flex items-start gap-2 text-sm leading-5">
                          <input
                            type="checkbox"
                            checked={scopeConfirmed}
                            onChange={(e) =>
                              setScopeConfirmed(e.target.checked)
                            }
                          />
                          Confirm this issue task, paths and verification target
                          for normal native admission.
                        </label>
                      </div>
                    )}
                    <p className="text-xs text-ink-muted">
                      Must match the operator-configured repository. The service
                      fetches a bounded public GitHub snapshot and pins its
                      fingerprint to the run. Private issues are unavailable.
                    </p>
                  </>
                )}
                {limaRoute && (
                  <div className="space-y-2" data-testid="host-broker">
                    <label className="flex items-start gap-2 text-sm leading-5">
                      <input
                        type="checkbox"
                        checked={brokered}
                        onChange={(e) => {
                          setBrokered(e.target.checked)
                          setBrokerReadiness(null)
                          setBrokerFailed(false)
                        }}
                      />
                      Run with the Claude Code account selected in this MARS
                      Desktop (host broker)
                    </label>
                    {brokered && (
                      <>
                        <Button
                          type="button"
                          size="sm"
                          disabled={brokerChecking}
                          onClick={() => {
                            void checkBroker()
                          }}
                        >
                          Check host broker readiness
                        </Button>
                        <p className="text-xs" role="note">
                          {brokerChecking
                            ? 'Checking host account, catalog and Lima route…'
                            : brokerFailed
                              ? 'Host broker readiness could not be checked. Nothing was started.'
                              : brokerReadiness
                                ? vmReadinessSummary(brokerReadiness)
                                : 'Check readiness before starting. Credentials stay on this Mac; the VM receives only an expiring relay capability for this run.'}
                        </p>
                        {scopedIssue && (
                          <p className="text-xs">
                            Host-brokered runs need a fresh task or issue goal;
                            turn off explicit scope.
                          </p>
                        )}
                      </>
                    )}
                  </div>
                )}
                <Button
                  variant="primary"
                  size="sm"
                  disabled={
                    !connected ||
                    !inputValid ||
                    !capabilities?.start ||
                    !brokerReady
                  }
                  type="submit"
                >
                  Start session
                </Button>
              </fieldset>
            </form>
          </section>
          {!capabilities ? (
            <details className="panel group px-4 py-3">
              <summary className="flex cursor-pointer list-none items-center justify-between gap-2 text-xs font-medium text-ink-muted select-none hover:text-ink">
                <span className="flex items-center gap-1.5">
                  <ChevronRight
                    aria-hidden="true"
                    className="size-3.5 transition-transform group-open:rotate-90"
                  />
                  Workbench capabilities
                </span>
                <span className="text-ink-subtle">
                  Unavailable until connected
                </span>
              </summary>
              <p className="mt-2 text-xs text-ink-muted">
                Connect a session route to inspect supported workbench actions.
              </p>
            </details>
          ) : (
            <section
              className="panel space-y-4 p-4"
              aria-labelledby="capabilities"
            >
              <h2
                id="capabilities"
                className="text-sm font-semibold tracking-tight"
              >
                Workbench capabilities
              </h2>
              <dl className="mt-3 divide-y divide-border-subtle rounded-control border border-border-subtle text-sm">
                <div className="grid grid-cols-[minmax(6rem,9rem)_minmax(0,1fr)] gap-x-3 px-3 py-1.5">
                  <dt className="text-xs font-medium text-ink-muted">
                    Start:{' '}
                  </dt>
                  <dd className="min-w-0 break-words">
                    {capabilities.start
                      ? 'Operator task or scoped issue'
                      : 'Unavailable'}
                  </dd>
                </div>
                <div className="grid grid-cols-[minmax(6rem,9rem)_minmax(0,1fr)] gap-x-3 px-3 py-1.5">
                  <dt className="text-xs font-medium text-ink-muted">
                    Cancel:{' '}
                  </dt>
                  <dd className="min-w-0 break-words">
                    {capabilities.cancel
                      ? 'Verified run unit and its cgroup only'
                      : 'Unavailable'}
                  </dd>
                </div>
                <div className="grid grid-cols-[minmax(6rem,9rem)_minmax(0,1fr)] gap-x-3 px-3 py-1.5">
                  <dt className="text-xs font-medium text-ink-muted">
                    Live correction:{' '}
                  </dt>
                  <dd className="min-w-0 break-words">
                    {capabilities.correction
                      ? 'Native support; refreshed eligible process evidence required'
                      : 'Unavailable'}
                  </dd>
                </div>
                <div className="grid grid-cols-[minmax(6rem,9rem)_minmax(0,1fr)] gap-x-3 px-3 py-1.5">
                  <dt className="text-xs font-medium text-ink-muted">
                    Retry:{' '}
                  </dt>
                  <dd className="min-w-0 break-words">
                    {capabilities.retry
                      ? 'Safe finalization only; requires authenticated checkpoint'
                      : 'Unavailable'}
                  </dd>
                </div>
                <div className="grid grid-cols-[minmax(6rem,9rem)_minmax(0,1fr)] gap-x-3 px-3 py-1.5">
                  <dt className="text-xs font-medium text-ink-muted">
                    Review:{' '}
                  </dt>
                  <dd className="min-w-0 break-words">
                    {capabilities.review
                      ? 'Evidence-only re-audit; never apply authorization'
                      : 'Unavailable'}
                  </dd>
                </div>
                <div className="grid grid-cols-[minmax(6rem,9rem)_minmax(0,1fr)] gap-x-3 px-3 py-1.5">
                  <dt className="text-xs font-medium text-ink-muted">
                    Publication:{' '}
                  </dt>
                  <dd className="min-w-0 break-words">Unavailable</dd>
                </div>
              </dl>
            </section>
          )}
        </div>
        <section
          className="panel space-y-4 p-4"
          aria-labelledby="remote-sessions"
        >
          <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-2">
            <h2
              id="remote-sessions"
              className="text-[15px] leading-6 font-semibold tracking-[-0.01em]"
            >
              Workbench sessions
            </h2>
            <Button
              size="sm"
              disabled={busy || !route}
              onClick={() => void connect()}
            >
              <RefreshCw />
              Refresh sessions
            </Button>
            {nextAfter && (
              <Button
                size="sm"
                disabled={busy || !connected || loadedPages >= 10}
                onClick={() =>
                  void perform(async () => {
                    const response = await send({
                      command: 'list',
                      after: nextAfter,
                      limit: 100,
                    })
                    accept(response)
                    setNextAfter(response.next_after ?? null)
                    setLoadedPages((pages) => pages + 1)
                  })
                }
              >
                Load more sessions
              </Button>
            )}
            {nextAfter && loadedPages >= 10 && (
              <p className="text-sm">
                Session page limit reached. Reconnect a specific run by its ID.
              </p>
            )}
          </div>
          <p className="text-xs leading-relaxed text-ink-subtle">
            Run instances · Select the real run to inspect its attempts and
            acceptance. A failed attempt stays attached to that run.
          </p>
          {observedAt && (
            <p className="text-xs leading-relaxed text-ink-subtle">
              Last observed locally:{' '}
              <time dateTime={observedAt}>
                {new Date(observedAt).toLocaleString()}
              </time>
              {error ? ' (refresh failed; data may be stale)' : ''}
            </p>
          )}
          <form
            className="flex items-end gap-2"
            onSubmit={(e) => {
              e.preventDefault()
              if (connected && RUN_ID.test(reconnectId)) {
                const id = reconnectId
                void perform(async () => {
                  const response = await send({
                    command: 'status',
                    run_id: id,
                  })
                  if (alive.current) {
                    accept(response)
                    select(id)
                  }
                })
              }
            }}
          >
            <label className="min-w-0 flex-1 text-xs font-medium text-ink-muted">
              Run ID
              <input
                className="field mt-1"
                placeholder="wb-…"
                value={reconnectId}
                onChange={(e) => setReconnectId(e.target.value)}
              />
            </label>
            <Button
              size="sm"
              disabled={busy || !connected || !RUN_ID.test(reconnectId)}
              type="submit"
            >
              Reconnect run
            </Button>
          </form>
          {runs.length === 0 && !busy && (
            <p className="rounded-control border border-dashed border-border-strong px-4 py-6 text-center text-sm text-ink-muted">
              {error
                ? 'Sessions could not be loaded.'
                : !connected
                  ? 'Connect a prepared workbench to load sessions.'
                  : 'No sessions in this configured state domain.'}
            </p>
          )}
          {selected && !chosen && (
            <p className="mt-3 break-all text-sm">
              Pinned logical run: {selected}. Current observations unavailable;
              reconnect this run to inspect its native attempt.
            </p>
          )}
          <ul className="space-y-2" aria-label="Sessions">
            {runs.map((run) => (
              <li key={run.run_id}>
                <Button
                  variant="outline"
                  size="sm"
                  className="h-auto w-full flex-wrap justify-between gap-2 py-1.5 text-left whitespace-normal aria-pressed:border-ink aria-pressed:bg-surface-raised"
                  aria-pressed={run.run_id === selected}
                  disabled={busy || !connected}
                  onClick={() => {
                    select(run.run_id)
                    void perform(async () =>
                      accept(
                        await send({
                          command: 'status',
                          run_id: run.run_id,
                        }),
                      ),
                    )
                  }}
                >
                  <span className="break-all font-mono text-xs">
                    {run.run_id}
                  </span>
                  <Badge variant={stateVariant[run.state]}>{run.state}</Badge>
                </Button>
              </li>
            ))}
          </ul>
          {chosen && (
            <article
              className="mt-5 space-y-3 border-t border-border-subtle pt-4"
              aria-label="Session details"
            >
              <div className="flex flex-wrap items-center gap-2">
                <h3 className="break-all font-mono text-sm font-semibold">
                  {chosen.run_id}
                </h3>
                <Badge variant={stateVariant[chosen.state]}>
                  {chosen.state}
                </Badge>
              </div>
              <p className="mt-2 text-sm font-medium">{runOutcome(chosen)}</p>
              <p className="tnum mt-2 break-all text-xs leading-5 text-ink-muted">
                Native attempt:{' '}
                {chosen.native_run_id ?? 'Not provided by service'} ·
                observation: {chosen.freshness ?? 'freshness not provided'}
                {error || !connected
                  ? ' · stale or disconnected; refresh before acting'
                  : ''}
                .
              </p>
              {chosen.observed_at != null && (
                <p className="mt-2 text-xs">
                  Execution observed by service:{' '}
                  <time
                    dateTime={new Date(chosen.observed_at * 1000).toISOString()}
                  >
                    {new Date(chosen.observed_at * 1000).toLocaleString()}
                  </time>
                  {chosen.mars_observed_at != null && (
                    <>
                      {' '}
                      · MARS observed:{' '}
                      <time
                        dateTime={new Date(
                          chosen.mars_observed_at * 1000,
                        ).toISOString()}
                      >
                        {new Date(
                          chosen.mars_observed_at * 1000,
                        ).toLocaleString()}
                      </time>
                    </>
                  )}
                </p>
              )}
              {chosen.enrichment_discarded === 'observation_changed' && (
                <Alert variant="warn" className="mt-2">
                  <TriangleAlert />
                  <AlertDescription>
                    Native enrichment was superseded by another observation.
                    Refresh current status before acting.
                  </AlertDescription>
                </Alert>
              )}
              <SessionsEvidence run={chosen} />
              {topologyConnection?.route === route ? (
                <div className="mt-4">
                  <WorkbenchOrganization
                    run={chosen}
                    route={route}
                    binding={topologyConnection.binding}
                    connected={connected}
                  />
                </div>
              ) : (
                <section className="surface-well mt-4 p-3">
                  <h2 className="text-[13px] font-semibold">
                    Live Organization
                  </h2>
                  <p className="mt-1 text-sm text-ink-muted">
                    This Workbench service does not advertise live topology.{' '}
                    {inRouter ? (
                      <Link
                        className="text-accent underline"
                        to="/organization"
                      >
                        Open the organization monitor
                      </Link>
                    ) : (
                      <a
                        className="text-accent underline"
                        href="#/organization"
                      >
                        Open the organization monitor
                      </a>
                    )}{' '}
                    to inspect a Local Repository, Lima Guest, or Scope HTTP
                    source.
                  </p>
                </section>
              )}
              {chosen.issue && (
                <p className="mt-2 break-all text-sm">
                  Verified public GitHub snapshot:{' '}
                  <a
                    className="underline"
                    href={chosen.issue.url}
                    target="_blank"
                    rel="noreferrer"
                  >
                    {chosen.issue.repository}#{chosen.issue.number}
                  </a>{' '}
                  · GitHub ID {chosen.issue.id} · updated{' '}
                  {chosen.issue.updated_at} · SHA-256 {chosen.issue.sha256}.
                  Issue text is not exposed by the service; this is the
                  immutable intake snapshot, not a fresh fetch.
                </p>
              )}
              {chosen.persistence && !chosen.persistence.saved && (
                <Alert variant="warn" className="mt-2">
                  <TriangleAlert />
                  <AlertDescription>
                    Service persistence incomplete at {chosen.persistence.stage}
                    : {chosen.persistence.error}. Execution saved:{' '}
                    {chosen.persistence.execution_saved === true
                      ? 'yes'
                      : 'unconfirmed'}
                    . Preserve this run and investigate before another
                    submission.
                  </AlertDescription>
                </Alert>
              )}
              {chosen.terminal &&
                chosen.mars.final_report_exists !== true &&
                !chosen.mars.resume_gate_denial && (
                  <Alert variant="warn" className="mt-2">
                    <TriangleAlert />
                    <AlertDescription>
                      Service ended without an authenticated final report.
                      Checkpoint denial reason is unavailable in this service
                      projection. Investigate authenticated native status with
                      operator tools; never resume an unverifiable checkpoint.
                    </AlertDescription>
                  </Alert>
                )}
              <dl className="mt-3 divide-y divide-border-subtle rounded-control border border-border-subtle text-sm">
                <div className="grid grid-cols-[minmax(6rem,9rem)_minmax(0,1fr)] gap-x-3 px-3 py-1.5">
                  <dt className="text-xs font-medium text-ink-muted">Work: </dt>
                  <dd className="min-w-0 break-words">
                    {chosen.kind} · attempt {chosen.attempt}
                  </dd>
                </div>
                <div className="grid grid-cols-[minmax(6rem,9rem)_minmax(0,1fr)] gap-x-3 px-3 py-1.5">
                  <dt className="text-xs font-medium text-ink-muted">
                    Service:{' '}
                  </dt>
                  <dd className="min-w-0 break-words">
                    {chosen.active_state ?? 'unavailable'} /{' '}
                    {chosen.sub_state ?? 'unavailable'} · result{' '}
                    {chosen.service_result ?? 'unavailable'}
                  </dd>
                </div>
                <div className="grid grid-cols-[minmax(6rem,9rem)_minmax(0,1fr)] gap-x-3 px-3 py-1.5">
                  <dt className="text-xs font-medium text-ink-muted">
                    Exit facts:{' '}
                  </dt>
                  <dd className="min-w-0 break-words">
                    wait code {chosen.exec_main_code ?? 'unavailable'}, status{' '}
                    {chosen.exec_main_status ?? 'unavailable'}
                  </dd>
                </div>
                <div className="grid grid-cols-[minmax(6rem,9rem)_minmax(0,1fr)] gap-x-3 px-3 py-1.5">
                  <dt className="text-xs font-medium text-ink-muted">
                    Submission exit:{' '}
                  </dt>
                  <dd className="min-w-0 break-words">
                    {chosen.submission_exit_code ?? 'unavailable'} (submission
                    is not task completion)
                  </dd>
                </div>
                <div className="grid grid-cols-[minmax(6rem,9rem)_minmax(0,1fr)] gap-x-3 px-3 py-1.5">
                  <dt className="text-xs font-medium text-ink-muted">
                    MARS status:{' '}
                  </dt>
                  <dd className="min-w-0 break-words">
                    {chosen.mars.available
                      ? (chosen.mars.lifecycle ?? 'available')
                      : `unavailable${chosen.mars.command_exit_code != null ? ` (query exit ${chosen.mars.command_exit_code})` : ''}`}
                  </dd>
                </div>
                <div className="grid grid-cols-[minmax(6rem,9rem)_minmax(0,1fr)] gap-x-3 px-3 py-1.5">
                  <dt className="text-xs font-medium text-ink-muted">
                    Source final report:{' '}
                  </dt>
                  <dd className="min-w-0 break-words">
                    {chosen.mars.runtime === 'fake'
                      ? 'Simulated — task success unavailable'
                      : chosen.mars.source_report_success === true
                        ? 'Success'
                        : chosen.mars.source_report_success === false
                          ? 'Failed'
                          : 'Unavailable'}{' '}
                    — source report only; follow-up cascade may differ.
                  </dd>
                </div>
                {(['created_at', 'started_at', 'finished_at'] as const).map(
                  (field, i) => (
                    <div
                      key={field}
                      className="grid grid-cols-[minmax(6rem,9rem)_minmax(0,1fr)] gap-x-3 px-3 py-1.5"
                    >
                      <dt className="text-xs font-medium text-ink-muted">
                        {['Created', 'Started', 'Finished'][i]}:{' '}
                      </dt>
                      <dd className="min-w-0 break-words">
                        {chosen[field] ? (
                          <time dateTime={chosen[field]}>
                            {new Date(chosen[field]).toLocaleString()}
                          </time>
                        ) : (
                          'Not provided by service'
                        )}
                      </dd>
                    </div>
                  ),
                )}
              </dl>
              {confirmCancel?.run === chosen &&
              confirmCancel.route === route &&
              confirmCancel.generation === generation.current &&
              connected &&
              !error &&
              capabilities?.cancel &&
              !chosen.terminal &&
              chosen.state === 'running' ? (
                <div
                  role="alertdialog"
                  aria-label="Confirm session cancellation"
                  onKeyDown={(event) => {
                    if (event.key === 'Escape') {
                      setConfirmCancel(null)
                      requestAnimationFrame(() => cancelButton.current?.focus())
                    }
                    if (event.key === 'Tab') {
                      const buttons =
                        event.currentTarget.querySelectorAll('button')
                      const next = event.shiftKey
                        ? buttons[buttons.length - 1]
                        : buttons[0]
                      const edge = event.shiftKey
                        ? buttons[0]
                        : buttons[buttons.length - 1]
                      if (document.activeElement === edge) {
                        event.preventDefault()
                        next?.focus()
                      }
                    }
                  }}
                  aria-describedby="cancel-effect"
                  className="notice notice-warn mt-4"
                >
                  <p id="cancel-effect">
                    Stop {chosen.run_id} and its cgroup? Artifacts remain.
                    Cancellation does not undo side effects.
                  </p>
                  <div className="mt-3 flex gap-2">
                    <Button
                      variant="destructive"
                      size="sm"
                      disabled={
                        busy ||
                        !connected ||
                        !!error ||
                        !capabilities?.cancel ||
                        chosen.terminal ||
                        chosen.state !== 'running'
                      }
                      onClick={() => {
                        if (
                          !confirmCancel ||
                          confirmCancel.run !== chosen ||
                          confirmCancel.route !== route ||
                          confirmCancel.generation !== generation.current ||
                          !connected ||
                          !!error ||
                          !capabilities?.cancel ||
                          chosen.terminal ||
                          chosen.state !== 'running'
                        )
                          return
                        const id = chosen.run_id
                        setConfirmCancel(null)
                        void perform(async () =>
                          accept(
                            await send({
                              command: 'cancel',
                              run_id: id,
                            }),
                          ),
                        )
                      }}
                    >
                      Confirm cancellation
                    </Button>
                    <Button
                      size="sm"
                      disabled={busy}
                      ref={keepButton}
                      onClick={() => {
                        setConfirmCancel(null)
                        requestAnimationFrame(() =>
                          cancelButton.current?.focus(),
                        )
                      }}
                    >
                      Keep running
                    </Button>
                  </div>
                </div>
              ) : (
                <Button
                  ref={cancelButton}
                  variant="destructive"
                  size="sm"
                  className="mt-4"
                  disabled={
                    busy ||
                    !connected ||
                    !!error ||
                    chosen.terminal ||
                    !capabilities?.cancel ||
                    chosen.state !== 'running'
                  }
                  onClick={() =>
                    setConfirmCancel({
                      run: chosen,
                      route,
                      generation: generation.current,
                    })
                  }
                >
                  Cancel session
                </Button>
              )}
              {capabilities && (
                <SessionsActions
                  key={`${route}:${chosen.run_id}`}
                  run={chosen}
                  capabilities={capabilities}
                  error={error}
                  binding={verifiedBinding.current}
                  disabled={
                    busy ||
                    !connected ||
                    !!storageError ||
                    !!pending ||
                    chosen.enrichment_discarded === 'observation_changed' ||
                    (!!chosen.persistence && !chosen.persistence.saved)
                  }
                  observation={observedAt}
                  send={send}
                  perform={perform}
                  accept={accept}
                />
              )}
              {chosen.state === 'unknown' && (
                <Alert variant="warn" className="mt-3">
                  <TriangleAlert />
                  <AlertDescription>
                    The service cannot verify dispatch or the unit result.
                    Investigate with operator tools; this screen will not
                    relaunch it.
                  </AlertDescription>
                </Alert>
              )}
            </article>
          )}
        </section>
      </div>
    </>
  )
}
