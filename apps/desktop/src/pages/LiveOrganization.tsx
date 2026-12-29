import { Network, Pause, Play, RefreshCw, TriangleAlert } from 'lucide-react'
import {
  useCallback,
  useEffect,
  useId,
  useRef,
  useState,
  type FormEvent,
} from 'react'
import OrganizationTree, {
  TopologyStatusBadge,
} from '@/components/OrganizationTree'
import PageHeader from '@/components/PageHeader'
import TopologyInspector from '@/components/TopologyInspector'
import {
  Alert,
  AlertDescription,
  Badge,
  Button,
  Card,
  Input,
  Select,
} from '@/components/ui'
import {
  discoverSessionRoutes,
  sameSessionBinding,
  sessionError,
  sessionRequest,
  validSessionBinding,
  type RouteDiscovery,
  type SessionBinding,
  type SessionRun,
} from '@/lib/sessions'
import {
  getScopeTopology,
  isActiveStatus,
  isTopologyTerminal,
  listScopeRuns,
  openScopeSource,
  requestWorkbenchTopology,
  type RunTopologySnapshot,
  type ScopeRunSummary,
  type ScopeSourceHandle,
  type ScopeSourceInput,
} from '@/lib/topology'

interface Observation {
  identity: string
  snapshot?: RunTopologySnapshot | undefined
  error?: string
}

function useTopologyPolling({
  identity,
  read,
  interval,
  connected,
  live,
  terminal,
}: {
  identity: string
  read: () => Promise<RunTopologySnapshot>
  interval: number
  connected: boolean
  live: boolean
  terminal: boolean
}) {
  const [observation, setObservation] = useState<Observation>()
  const last = useRef<Observation>(undefined)
  const inFlight = useRef<Promise<RunTopologySnapshot> | null>(null)
  const finalRead = useRef<{
    identity: string
    request?: Promise<RunTopologySnapshot>
    applied?: boolean
  }>(undefined)
  const refresh = useRef<() => void>(() => {})
  useEffect(() => {
    if (finalRead.current?.identity !== identity)
      finalRead.current = { identity }
    const final = finalRead.current
    let disposed = false
    let waiting = false
    let timer: number | undefined
    function autoPoll() {
      if (!connected || document.hidden) return false
      const snapshot =
        last.current?.identity === identity && last.current.snapshot
      if (snapshot && isTopologyTerminal(snapshot)) return false
      return terminal ? !final.applied : live
    }

    function schedule(delay: number) {
      window.clearTimeout(timer)
      if (!disposed && autoPoll())
        timer = window.setTimeout(() => void load(), delay)
    }

    async function load(manual = false) {
      if (disposed || !connected || waiting || (!manual && !autoPoll())) return
      window.clearTimeout(timer)
      waiting = true
      // Finish the superseded IPC before asking the backend for another run.
      if (inFlight.current) {
        try {
          await inFlight.current
        } catch {
          /* The initiating poll owns the error. */
        }
      }
      if (disposed || (!manual && !autoPoll())) {
        waiting = false
        return
      }
      // Retain a terminal read across effect restarts for the same attempt.
      const isFinal = terminal && !final.applied
      const request =
        (isFinal ? final.request : undefined) ?? Promise.resolve().then(read)
      if (isFinal) final.request = request
      inFlight.current = request
      let next: Observation
      try {
        next = { identity, snapshot: await request }
      } catch (cause) {
        next = {
          identity,
          snapshot:
            last.current?.identity === identity
              ? last.current.snapshot
              : undefined,
          error:
            sessionError(cause).code === 'unsupported_topology'
              ? 'This Workbench route needs a MARS binary with scope topology support.'
              : 'The topology source did not return an observation.',
        }
      } finally {
        if (inFlight.current === request) inFlight.current = null
        waiting = false
      }
      if (disposed) return
      if (isFinal) {
        final.applied = true
        delete final.request
      }
      last.current = next
      setObservation(next)
      schedule(interval)
    }

    refresh.current = () => void load(true)
    schedule(0)
    const handleVisibility = () => schedule(0)
    document.addEventListener('visibilitychange', handleVisibility)
    return () => {
      disposed = true
      window.clearTimeout(timer)
      document.removeEventListener('visibilitychange', handleVisibility)
    }
  }, [connected, identity, interval, live, read, terminal])

  return {
    observation: observation?.identity === identity ? observation : undefined,
    refresh,
  }
}

function TopologyBody({
  snapshot,
  ticking,
}: {
  snapshot: RunTopologySnapshot
  ticking: boolean
}) {
  const [selected, setSelected] = useState<string | null>(null)
  const [jump, setJump] = useState<{ id: string; sequence: number } | null>(
    null,
  )
  const [now, setNow] = useState<number>(() => Date.now())
  useEffect(() => {
    if (!ticking) return
    const timer = window.setInterval(() => {
      if (!document.hidden) setNow(Date.now())
    }, 1000)
    return () => window.clearInterval(timer)
  }, [ticking])
  const node =
    snapshot.nodes.find(({ id }) => id === selected) ??
    snapshot.nodes.find(({ role }) => role === 'root') ??
    snapshot.nodes.find(
      ({ parent_id, orphan }) => parent_id === null && !orphan,
    ) ??
    snapshot.nodes[0]
  return (
    <div className="grid min-w-0 gap-3 xl:grid-cols-[minmax(0,3fr)_minmax(16rem,2fr)]">
      <OrganizationTree
        snapshot={snapshot}
        selectedId={node?.id ?? null}
        onSelect={setSelected}
        now={ticking ? now : null}
        reveal={jump}
      />
      <TopologyInspector
        snapshot={snapshot}
        node={node}
        now={ticking ? now : null}
        onSelect={(id) => {
          setSelected(id)
          setJump((previous) => ({
            id,
            sequence: (previous?.sequence ?? 0) + 1,
          }))
        }}
      />
    </div>
  )
}

function TopologyMonitor({
  identity,
  read,
  interval,
  connected = true,
  terminal = false,
}: {
  identity: string
  read: () => Promise<RunTopologySnapshot>
  interval: number
  connected?: boolean
  terminal?: boolean
}) {
  const heading = useId()
  const [live, setLive] = useState(true)
  const { observation, refresh } = useTopologyPolling({
    identity,
    read,
    interval,
    connected,
    live,
    terminal,
  })
  const snapshot = observation?.snapshot
  const stale = !connected || !!observation?.error
  const complete = terminal || (!!snapshot && isTopologyTerminal(snapshot))
  const label = stale
    ? snapshot
      ? 'Stale · showing the last observation'
      : 'Topology unavailable'
    : complete
      ? 'Run finished'
      : live
        ? 'Live'
        : 'Paused'
  const lifecycle = snapshot && (
    <>
      {' · '}
      <TopologyStatusBadge
        status={snapshot.lifecycle}
        live={live && !stale && !complete}
      />
    </>
  )
  return (
    <section
      className="surface-well min-w-0 space-y-3 p-3"
      aria-labelledby={heading}
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2
          id={heading}
          className="flex items-center gap-2 text-[13px] font-semibold"
        >
          <Network aria-hidden="true" className="size-4 text-ink-muted" />
          Live Organization
        </h2>
        <div className="flex flex-wrap gap-2">
          <Button
            variant="secondary"
            size="sm"
            onClick={() => setLive(!live)}
            disabled={complete}
          >
            {live ? <Pause aria-hidden="true" /> : <Play aria-hidden="true" />}
            {live ? 'Pause live updates' : 'Resume live updates'}
          </Button>
          <Button
            variant="secondary"
            size="sm"
            onClick={() => refresh.current()}
            disabled={!connected}
          >
            <RefreshCw aria-hidden="true" />
            Refresh topology
          </Button>
        </div>
      </div>
      <div role="status">
        {stale ? (
          <Alert variant="warn">
            <TriangleAlert aria-hidden="true" />
            <AlertDescription>
              <p>
                {label}
                {lifecycle}
                {!connected
                  ? ' · Disconnected'
                  : observation?.error && ` · ${observation.error}`}
              </p>
            </AlertDescription>
          </Alert>
        ) : (
          <p className="flex flex-wrap items-center gap-1 text-xs text-ink-muted">
            <Badge variant={live && !complete ? 'default' : 'secondary'}>
              {label}
            </Badge>
            {lifecycle}
          </p>
        )}
      </div>
      {snapshot ? (
        <TopologyBody
          key={identity}
          snapshot={snapshot}
          ticking={live && !stale && !complete}
        />
      ) : (
        !stale && (
          <p className="text-sm text-ink-muted">
            {live ? 'Waiting for topology…' : 'Topology updates paused.'}
          </p>
        )
      )}
    </section>
  )
}

export function WorkbenchOrganization({
  route,
  run,
  binding,
  connected,
}: {
  route: string
  run: SessionRun
  binding: SessionBinding | null
  connected: boolean
}) {
  const { run_id: runId, attempt, native_run_id: nativeRunId } = run
  const read = useCallback(
    async () =>
      (
        await requestWorkbenchTopology(
          route,
          runId,
          attempt,
          binding,
          nativeRunId,
        )
      ).topology,
    [route, runId, attempt, binding, nativeRunId],
  )
  return (
    <TopologyMonitor
      identity={JSON.stringify([
        route,
        runId,
        attempt,
        nativeRunId,
        binding?.service_id,
      ])}
      read={read}
      interval={2000}
      connected={connected}
      terminal={run.terminal}
    />
  )
}

function DirectOrganization({
  source,
  run,
}: {
  source: ScopeSourceHandle
  run: ScopeRunSummary
}) {
  const { source_id: sourceId } = source
  const { repo, family, run: runId } = run
  const read = useCallback(
    () => getScopeTopology(sourceId, { repo, family, run: runId }),
    [sourceId, repo, family, runId],
  )
  return (
    <TopologyMonitor
      identity={JSON.stringify([sourceId, repo, family, runId])}
      read={read}
      interval={1500}
    />
  )
}

type SourceKind = ScopeSourceInput['kind'] | 'workbench'
type WorkbenchInventory = {
  kind: 'workbench'
  route: string
  binding: SessionBinding | null
  supported: boolean
  runs: SessionRun[]
  nextAfter: string | null
}
type Inventory =
  | { kind: 'direct'; source: ScopeSourceHandle; runs: ScopeRunSummary[] }
  | WorkbenchInventory

function parseSource(
  kind: ScopeSourceInput['kind'],
  data: FormData,
): ScopeSourceInput {
  const value = (key: string) => String(data.get(key) ?? '').trim()
  const binary = value('mars')
  if (kind === 'local_repo')
    return {
      kind,
      repo_path: value('repo'),
      ...(binary && { mars_bin: binary }),
    }
  if (kind === 'lima_guest')
    return {
      kind,
      instance: value('instance'),
      guest_repo_path: value('repo'),
      ...(binary && { guest_mars_bin: binary }),
    }
  const baseUrl = value('url').replace(/\/$/, '')
  const port = Number(
    /^http:\/\/(?:127\.0\.0\.1|\[::1\]):([0-9]{1,5})$/.exec(baseUrl)?.[1],
  )
  if (!(port > 0 && port <= 65535)) {
    throw new Error('Enter a numeric loopback Scope URL with a port.')
  }
  return { kind, base_url: baseUrl }
}

function directKey(run: ScopeRunSummary) {
  return JSON.stringify([run.repo, run.family, run.run])
}

async function directInventory(source: ScopeSourceHandle): Promise<Inventory> {
  const { source_id: sourceId, runs } = await listScopeRuns(source.source_id)
  if (sourceId !== source.source_id)
    throw new Error('Scope returned a different source.')
  return {
    kind: 'direct',
    source,
    runs: [...runs].sort(
      (a, b) =>
        Number(isActiveStatus(b.lifecycle)) -
          Number(isActiveStatus(a.lifecycle)) ||
        b.modified_unix_seconds - a.modified_unix_seconds ||
        directKey(a).localeCompare(directKey(b)),
    ),
  }
}

async function workbenchInventory(
  route: string,
  binding?: SessionBinding | null,
  after?: string,
): Promise<WorkbenchInventory> {
  const result = await sessionRequest(
    { command: 'list', ...(after !== undefined && { after }) },
    { handle: route },
    binding,
  )
  const observedBinding = validSessionBinding(result.binding)
    ? result.binding
    : null
  if (binding && !sameSessionBinding(observedBinding, binding)) {
    throw new Error('The Workbench service changed.')
  }
  return {
    kind: 'workbench',
    route,
    binding: binding ?? observedBinding,
    supported: !!result.capabilities.topology,
    nextAfter: result.next_after ?? null,
    runs: [...result.runs].sort(
      (a, b) =>
        Number(b.state === 'running' && !b.terminal) -
          Number(a.state === 'running' && !a.terminal) ||
        Number(a.terminal) - Number(b.terminal),
    ),
  }
}

export default function LiveOrganization() {
  const [kind, setKind] = useState<SourceKind>('local_repo')
  const [routes, setRoutes] = useState<RouteDiscovery>()
  const [route, setRoute] = useState('')
  const [inventory, setInventory] = useState<Inventory>()
  const [selected, setSelected] = useState('')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const operation = useRef(0)

  async function chooseSource(value: SourceKind) {
    const current = ++operation.current
    setKind(value)
    setError('')
    setLoading(false)
    if (value !== 'workbench' || routes) return
    setLoading(true)
    try {
      const result = await discoverSessionRoutes()
      if (current !== operation.current) return
      setRoutes(result)
      setRoute(result.selected?.handle ?? result.routes[0]?.route.handle ?? '')
    } catch {
      if (current === operation.current)
        setError('Workbench routes unavailable.')
    } finally {
      if (current === operation.current) setLoading(false)
    }
  }

  async function updateInventory(
    load: () => Promise<Inventory>,
    action: 'connect' | 'refresh' | 'append',
  ) {
    const current = ++operation.current
    setLoading(true)
    setError('')
    try {
      const next = await load()
      if (current !== operation.current) return
      setInventory(next)
      setSelected((old) => {
        const keys =
          next.kind === 'direct'
            ? next.runs.map(directKey)
            : next.runs.map((run) => run.run_id)
        return action !== 'connect' && keys.includes(old)
          ? old
          : (keys[0] ?? '')
      })
    } catch {
      if (current !== operation.current) return
      const message = {
        connect:
          'Could not connect to the requested source. Check its settings and try again.',
        refresh:
          'Could not refresh the run inventory. The displayed run list may be stale.',
        append: 'Could not load more runs. Try again.',
      }[action]
      setError(message)
    } finally {
      if (current === operation.current) setLoading(false)
    }
  }

  function connect(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (kind === 'workbench') {
      void updateInventory(() => workbenchInventory(route), 'connect')
      return
    }
    try {
      const input = parseSource(kind, new FormData(event.currentTarget))
      void updateInventory(
        async () => directInventory(await openScopeSource(input)),
        'connect',
      )
    } catch {
      setError('Enter a numeric loopback Scope URL with a valid port.')
    }
  }

  function loadMoreRuns(inventory: WorkbenchInventory) {
    const { route, binding, nextAfter } = inventory
    if (nextAfter === null) return
    void updateInventory(async () => {
      const page = await workbenchInventory(route, binding, nextAfter)
      const runs = new Map(inventory.runs.map((run) => [run.run_id, run]))
      for (const run of page.runs) runs.set(run.run_id, run)
      return { ...page, runs: [...runs.values()] }
    }, 'append')
  }

  const options =
    inventory?.kind === 'direct'
      ? inventory.runs.map((run) => ({
          key: directKey(run),
          label: `${run.repo} / ${run.family} / ${run.run} · ${run.lifecycle}`,
        }))
      : inventory?.runs.map((run) => ({
          key: run.run_id,
          label: `${run.run_id} · ${run.state} · Attempt ${run.attempt}`,
        }))
  const directRun =
    inventory?.kind === 'direct'
      ? inventory.runs.find((run) => directKey(run) === selected)
      : undefined
  const workbenchRun =
    inventory?.kind === 'workbench'
      ? inventory.runs.find((run) => run.run_id === selected)
      : undefined

  return (
    <div className="space-y-4">
      <PageHeader
        title="Organization monitor"
        description="Observe the teams, models and review coverage of a MARS run."
        compact
      />
      <Card role="region" aria-label="Observation source">
        <form
          className="surface-well flex flex-wrap items-end gap-3 p-3"
          onSubmit={connect}
        >
          <label className="grid gap-1 text-xs font-medium text-ink-muted">
            Source type
            <Select
              value={kind}
              onChange={(event) =>
                void chooseSource(event.target.value as SourceKind)
              }
            >
              <option value="local_repo">Local Repository</option>
              <option value="lima_guest">Lima Guest</option>
              <option value="scope_http">Scope HTTP</option>
              <option value="workbench">Workbench route</option>
            </Select>
          </label>
          {kind === 'workbench' ? (
            <label className="grid gap-1 text-xs font-medium text-ink-muted">
              Workbench route
              <Select
                value={route}
                onChange={(event) => setRoute(event.target.value)}
                required
              >
                {!routes?.routes.length && (
                  <option value="">No routes available</option>
                )}
                {routes?.routes.map((item) => (
                  <option key={item.route.handle} value={item.route.handle}>
                    {item.label}
                  </option>
                ))}
              </Select>
            </label>
          ) : kind === 'scope_http' ? (
            <label className="grid min-w-52 flex-1 gap-1 text-xs font-medium text-ink-muted">
              Numeric loopback URL
              <Input name="url" defaultValue="http://127.0.0.1:7878" required />
            </label>
          ) : (
            <div key={kind} className="flex flex-1 flex-wrap items-end gap-3">
              {kind === 'lima_guest' && (
                <label className="grid gap-1 text-xs font-medium text-ink-muted">
                  Lima instance
                  <Input name="instance" defaultValue="mars-linux" required />
                </label>
              )}
              <label className="grid min-w-48 flex-1 gap-1 text-xs font-medium text-ink-muted">
                {kind === 'lima_guest'
                  ? 'Guest repository path'
                  : 'Repository path'}
                <Input name="repo" required />
              </label>
              <label className="grid flex-1 gap-1 text-xs font-medium text-ink-muted">
                {kind === 'lima_guest' ? 'Guest MARS binary' : 'MARS binary'}{' '}
                (optional)
                <Input name="mars" />
              </label>
            </div>
          )}
          <Button
            type="submit"
            variant="primary"
            disabled={loading || (kind === 'workbench' && !route)}
          >
            {loading ? 'Loading…' : 'Connect'}
          </Button>
        </form>
        {error && (
          <Alert role="alert" variant="warn">
            <TriangleAlert aria-hidden="true" />
            <AlertDescription>{error}</AlertDescription>
          </Alert>
        )}
        {inventory && (
          <div className="flex flex-wrap items-end gap-3">
            <label className="grid min-w-52 flex-1 gap-1 text-xs font-medium text-ink-muted">
              Observed run
              <Select
                value={selected}
                onChange={(event) => setSelected(event.target.value)}
              >
                {!options?.length && (
                  <option value="">No runs discovered</option>
                )}
                {options?.map(({ key, label }) => (
                  <option value={key} key={key}>
                    {label}
                  </option>
                ))}
              </Select>
            </label>
            <Button
              variant="secondary"
              disabled={loading}
              onClick={() =>
                void updateInventory(
                  () =>
                    inventory.kind === 'direct'
                      ? directInventory(inventory.source)
                      : workbenchInventory(inventory.route, inventory.binding),
                  'refresh',
                )
              }
            >
              <RefreshCw aria-hidden="true" />
              Refresh runs
            </Button>
            {inventory.kind === 'workbench' && inventory.nextAfter !== null && (
              <Button
                variant="ghost"
                disabled={loading}
                onClick={() => loadMoreRuns(inventory)}
              >
                Load more runs
              </Button>
            )}
          </div>
        )}
        {inventory?.kind === 'direct' && (
          <p className="text-xs text-ink-muted break-all">
            {inventory.source.label}
          </p>
        )}
        {inventory?.kind === 'workbench' && !inventory.supported && (
          <Alert variant="warn">
            <TriangleAlert aria-hidden="true" />
            <AlertDescription>
              This Workbench service does not advertise topology. Connect
              through Local Repository, Lima Guest, or Scope HTTP to inspect the
              run directly.
            </AlertDescription>
          </Alert>
        )}
        {inventory?.kind === 'direct' && directRun && (
          <DirectOrganization source={inventory.source} run={directRun} />
        )}
        {inventory?.kind === 'workbench' &&
          inventory.supported &&
          workbenchRun && (
            <WorkbenchOrganization
              route={inventory.route}
              binding={inventory.binding}
              run={workbenchRun}
              connected
            />
          )}
      </Card>
    </div>
  )
}
