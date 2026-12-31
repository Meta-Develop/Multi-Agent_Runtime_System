import {
  ChevronRight,
  FolderPlus,
  Network,
  Pause,
  Play,
  RefreshCw,
  Trash2,
  TriangleAlert,
} from 'lucide-react'
import {
  useCallback,
  useEffect,
  useId,
  useMemo,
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
  EmptyState,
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
  addWatchedProject,
  discoverScopeRuns,
  getScopeTopology,
  isActiveStatus,
  isTopologyTerminal,
  listScopeRuns,
  listWatchedProjects,
  openScopeSource,
  removeWatchedProject,
  requestWorkbenchTopology,
  type DiscoveredProject,
  type DiscoveredRun,
  type RunTopologySnapshot,
  type ScopeRunSummary,
  type ScopeSourceHandle,
  type ScopeSourceKind,
  type WatchedProject,
} from '@/lib/topology'
import { cn } from '@/lib/utils'

const DISCOVERY_POLL_INTERVAL_MS = 15000

const NON_TERMINAL_LIFECYCLES = new Set([
  'running',
  'retrying',
  'admitted',
  'awaiting_human',
  'planned',
  'parked',
])

function isNonTerminalLifecycle(lifecycle: string) {
  return NON_TERMINAL_LIFECYCLES.has(lifecycle)
}

function environmentChipLabel(kind: ScopeSourceKind | 'workbench') {
  switch (kind) {
    case 'local_repo':
      return 'Local'
    case 'lima_guest':
      return 'Lima'
    case 'scope_http':
      return 'Scope'
    case 'workbench':
      return 'Workbench'
  }
}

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
  live: controlledLive,
  onLiveChange,
}: {
  identity: string
  read: () => Promise<RunTopologySnapshot>
  interval: number
  connected?: boolean
  terminal?: boolean
  live?: boolean | undefined
  onLiveChange?: ((next: boolean) => void) | undefined
}) {
  const heading = useId()
  const [uncontrolledLive, setUncontrolledLive] = useState(true)
  const live = controlledLive ?? uncontrolledLive
  const setLive = onLiveChange ?? setUncontrolledLive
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
          {controlledLive === undefined && (
            <Button
              variant="secondary"
              size="sm"
              onClick={() => setLive(!live)}
              disabled={complete}
            >
              {live ? (
                <Pause aria-hidden="true" />
              ) : (
                <Play aria-hidden="true" />
              )}
              {live ? 'Pause live updates' : 'Resume live updates'}
            </Button>
          )}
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
  live,
  onLiveChange,
}: {
  route: string
  run: SessionRun
  binding: SessionBinding | null
  connected: boolean
  live?: boolean | undefined
  onLiveChange?: ((next: boolean) => void) | undefined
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
      live={live}
      onLiveChange={onLiveChange}
    />
  )
}

function DirectOrganization({
  identity,
  sourceId,
  repo,
  family,
  runId,
  live,
  onLiveChange,
}: {
  identity: string
  sourceId: string
  repo: string
  family: string
  runId: string
  live?: boolean | undefined
  onLiveChange?: ((next: boolean) => void) | undefined
}) {
  const read = useCallback(
    () => getScopeTopology(sourceId, { repo, family, run: runId }),
    [sourceId, repo, family, runId],
  )
  return (
    <TopologyMonitor
      identity={identity}
      read={read}
      interval={1500}
      live={live}
      onLiveChange={onLiveChange}
    />
  )
}

interface WorkbenchInventory {
  route: string
  routeLabel: string
  binding: SessionBinding | null
  supported: boolean
  runs: SessionRun[]
  nextAfter: string | null
}

interface ManualScopeInventory {
  source: ScopeSourceHandle
  runs: ScopeRunSummary[]
}

type UnifiedRun =
  | {
      kind: 'scope'
      id: string
      sourceId: string
      sourceKind: ScopeSourceKind
      sourceLabel: string
      projectId: string
      projectName: string
      repo: string
      family: string
      run: string
      lifecycle: string
      modifiedUnixSeconds: number
      eventCount: number
      coordinationDepth: number
      isActive: boolean
    }
  | {
      kind: 'workbench'
      id: string
      route: string
      routeLabel: string
      binding: SessionBinding | null
      supported: boolean
      projectId: string
      projectName: string
      run: SessionRun
      lifecycle: string
      modifiedUnixSeconds: number
      isActive: boolean
    }

interface ProjectFilterOption {
  projectId: string
  name: string
  activeCount: number
  runCount: number
}

function scopeRunKey(
  sourceKind: ScopeSourceKind,
  projectId: string,
  repo: string,
  family: string,
  run: string,
) {
  return JSON.stringify(['scope', sourceKind, projectId, repo, family, run])
}

function workbenchRunKey(route: string, run: SessionRun) {
  return JSON.stringify(['workbench', route, run.run_id, run.attempt])
}

function toUnifiedScopeRun(run: DiscoveredRun): UnifiedRun {
  return {
    kind: 'scope',
    id: scopeRunKey(
      run.source_kind,
      run.project_id,
      run.repo,
      run.family,
      run.run,
    ),
    sourceId: run.source_id,
    sourceKind: run.source_kind,
    sourceLabel: run.source_label,
    projectId: run.project_id,
    projectName: run.project_name || run.repo,
    repo: run.repo,
    family: run.family,
    run: run.run,
    lifecycle: run.lifecycle,
    modifiedUnixSeconds: run.modified_unix_seconds,
    eventCount: run.event_count,
    coordinationDepth: run.observed_coordination_depth,
    isActive: isNonTerminalLifecycle(run.lifecycle),
  }
}

function toUnifiedManualScopeRuns(manual: ManualScopeInventory): UnifiedRun[] {
  const projectId = `manual:${manual.source.source_id}`
  return manual.runs.map((run) => ({
    kind: 'scope',
    id: scopeRunKey(
      manual.source.kind,
      projectId,
      run.repo,
      run.family,
      run.run,
    ),
    sourceId: manual.source.source_id,
    sourceKind: manual.source.kind,
    sourceLabel: manual.source.label,
    projectId,
    projectName: run.repo || manual.source.label,
    repo: run.repo,
    family: run.family,
    run: run.run,
    lifecycle: run.lifecycle,
    modifiedUnixSeconds: run.modified_unix_seconds,
    eventCount: run.event_count,
    coordinationDepth: run.observed_coordination_depth,
    isActive: isNonTerminalLifecycle(run.lifecycle),
  }))
}

function toUnifiedWorkbenchRuns(inventory: WorkbenchInventory): UnifiedRun[] {
  const projectId = `workbench:${inventory.route}`
  return inventory.runs.map((run) => {
    const active = !run.terminal && run.state === 'running'
    return {
      kind: 'workbench',
      id: workbenchRunKey(inventory.route, run),
      route: inventory.route,
      routeLabel: inventory.routeLabel,
      binding: inventory.binding,
      supported: inventory.supported,
      projectId,
      projectName: inventory.routeLabel || 'Workbench',
      run,
      lifecycle: run.state,
      modifiedUnixSeconds: 0,
      isActive: active || !run.terminal,
    }
  })
}

function sortUnifiedRuns(runs: UnifiedRun[]) {
  return [...runs].sort((a, b) => {
    const aRunning = Number(isActiveStatus(a.lifecycle) && a.isActive)
    const bRunning = Number(isActiveStatus(b.lifecycle) && b.isActive)
    if (aRunning !== bRunning) return bRunning - aRunning
    if (a.isActive !== b.isActive)
      return Number(b.isActive) - Number(a.isActive)
    if (a.modifiedUnixSeconds !== b.modifiedUnixSeconds)
      return b.modifiedUnixSeconds - a.modifiedUnixSeconds
    return a.id.localeCompare(b.id)
  })
}

function parseScopeHttpUrl(raw: string): string {
  const baseUrl = raw.trim().replace(/\/$/, '')
  const port = Number(
    /^http:\/\/(?:127\.0\.0\.1|\[::1\]):([0-9]{1,5})$/.exec(baseUrl)?.[1],
  )
  if (!(port > 0 && port <= 65535)) {
    throw new Error('Enter a numeric loopback Scope URL with a valid port.')
  }
  return baseUrl
}

async function fetchWorkbenchInventory(
  route: string,
  routeLabel: string,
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
    route,
    routeLabel,
    binding: binding ?? observedBinding,
    supported: !!result.capabilities.topology,
    nextAfter: result.next_after ?? null,
    runs: [...result.runs],
  }
}

export default function LiveOrganization() {
  const [discoveredProjects, setDiscoveredProjects] = useState<
    DiscoveredProject[]
  >([])
  const [discoveredRuns, setDiscoveredRuns] = useState<DiscoveredRun[]>([])
  const [discoveryWarnings, setDiscoveryWarnings] = useState<string[]>([])
  const [watchedProjects, setWatchedProjects] = useState<WatchedProject[]>([])
  const [workbench, setWorkbench] = useState<WorkbenchInventory | null>(null)
  const [manualScope, setManualScope] = useState<ManualScopeInventory | null>(
    null,
  )
  const [routes, setRoutes] = useState<RouteDiscovery | null>(null)
  const [advancedRoute, setAdvancedRoute] = useState('')
  const [selectedProject, setSelectedProject] = useState<string>('all')
  const [selectedRunId, setSelectedRunId] = useState<string>('')
  const [live, setLive] = useState(true)
  const [discovering, setDiscovering] = useState(false)
  const [initialLoaded, setInitialLoaded] = useState(false)
  const [discoveryError, setDiscoveryError] = useState('')
  const [showAddProject, setShowAddProject] = useState(false)
  const [projectPathInput, setProjectPathInput] = useState('')
  const [projectActionBusy, setProjectActionBusy] = useState(false)
  const [projectActionError, setProjectActionError] = useState('')
  const [advancedError, setAdvancedError] = useState('')
  const [advancedBusy, setAdvancedBusy] = useState(false)

  const discoveryInFlight = useRef(false)
  const pendingDiscoveryRef = useRef<{ includeWorkbench: boolean } | null>(null)
  const disposedRef = useRef(false)
  const workbenchRef = useRef<WorkbenchInventory | null>(null)
  workbenchRef.current = workbench

  useEffect(() => {
    disposedRef.current = false
    return () => {
      disposedRef.current = true
    }
  }, [])

  const runDiscovery = useCallback(
    async (includeWorkbench = true, queueIfBusy = false) => {
      if (discoveryInFlight.current) {
        if (queueIfBusy) {
          pendingDiscoveryRef.current = {
            includeWorkbench:
              (pendingDiscoveryRef.current?.includeWorkbench ?? false) ||
              includeWorkbench,
          }
        }
        return
      }
      discoveryInFlight.current = true
      setDiscovering(true)
      let nextIncludeWorkbench: boolean | null = includeWorkbench
      try {
        while (nextIncludeWorkbench !== null && !disposedRef.current) {
          const fetchWorkbench = nextIncludeWorkbench
          nextIncludeWorkbench = null
          const [scopeResult, watchedResult, routesResult] =
            await Promise.allSettled([
              discoverScopeRuns(),
              listWatchedProjects(),
              fetchWorkbench ? discoverSessionRoutes() : Promise.resolve(null),
            ])
          if (disposedRef.current) return

          if (scopeResult.status === 'fulfilled' && scopeResult.value) {
            setDiscoveredProjects(scopeResult.value.projects ?? [])
            setDiscoveredRuns(scopeResult.value.runs ?? [])
            setDiscoveryWarnings(scopeResult.value.warnings ?? [])
            setDiscoveryError('')
          } else if (scopeResult.status === 'rejected') {
            setDiscoveryError(
              'Could not auto-discover local or Lima MARS runs. Showing any previously discovered runs.',
            )
          }

          if (
            watchedResult.status === 'fulfilled' &&
            Array.isArray(watchedResult.value)
          ) {
            setWatchedProjects(watchedResult.value)
          }

          if (
            fetchWorkbench &&
            routesResult.status === 'fulfilled' &&
            routesResult.value
          ) {
            const discoveredRoutes = routesResult.value
            setRoutes(discoveredRoutes)
            const targetHandle =
              workbenchRef.current?.route ||
              discoveredRoutes.selected?.handle ||
              discoveredRoutes.routes[0]?.route.handle ||
              ''
            setAdvancedRoute((previous) => previous || targetHandle)
            if (targetHandle) {
              const targetLabel =
                discoveredRoutes.routes.find(
                  (item) => item.route.handle === targetHandle,
                )?.label ?? 'Workbench'
              try {
                const existing =
                  workbenchRef.current?.route === targetHandle
                    ? workbenchRef.current
                    : null
                const wb = await fetchWorkbenchInventory(
                  targetHandle,
                  targetLabel,
                  existing?.binding,
                )
                if (!disposedRef.current) {
                  setWorkbench((previous) => {
                    if (
                      previous &&
                      previous.route === wb.route &&
                      sameSessionBinding(previous.binding, wb.binding)
                    ) {
                      const merged = new Map(
                        previous.runs.map((run) => [run.run_id, run]),
                      )
                      for (const run of wb.runs) merged.set(run.run_id, run)
                      const freshIds = new Set(wb.runs.map((run) => run.run_id))
                      const hasPaginatedRuns = previous.runs.some(
                        (run) => !freshIds.has(run.run_id),
                      )
                      return {
                        ...wb,
                        binding: previous.binding ?? wb.binding,
                        nextAfter: hasPaginatedRuns
                          ? previous.nextAfter
                          : wb.nextAfter,
                        runs: [...merged.values()],
                      }
                    }
                    return wb
                  })
                }
              } catch {
                // Workbench is optional; do not surface an error when auto-discovering.
              }
            }
          }

          const pending = pendingDiscoveryRef.current
          if (pending) {
            pendingDiscoveryRef.current = null
            nextIncludeWorkbench = pending.includeWorkbench
          }
        }
      } finally {
        discoveryInFlight.current = false
        if (!disposedRef.current) {
          setDiscovering(false)
          setInitialLoaded(true)
        }
      }
    },
    [],
  )

  // Auto-discover on mount and poll every 15s while visible & live.
  useEffect(() => {
    let cancelled = false
    let timer: number | undefined

    function schedule(delay: number) {
      window.clearTimeout(timer)
      if (!cancelled && live && !document.hidden) {
        timer = window.setTimeout(() => {
          void runDiscovery(true).finally(() => {
            if (!cancelled) schedule(DISCOVERY_POLL_INTERVAL_MS)
          })
        }, delay)
      }
    }

    if (live) {
      void runDiscovery(true).finally(() => {
        if (!cancelled) schedule(DISCOVERY_POLL_INTERVAL_MS)
      })
    }

    const handleVisibility = () => {
      if (!document.hidden && live && !cancelled) {
        void runDiscovery(true).finally(() => {
          if (!cancelled) schedule(DISCOVERY_POLL_INTERVAL_MS)
        })
      } else {
        window.clearTimeout(timer)
      }
    }
    document.addEventListener('visibilitychange', handleVisibility)

    return () => {
      cancelled = true
      window.clearTimeout(timer)
      document.removeEventListener('visibilitychange', handleVisibility)
    }
  }, [live, runDiscovery])

  const allRuns = useMemo(() => {
    const byId = new Map<string, UnifiedRun>()
    for (const run of discoveredRuns) {
      const unified = toUnifiedScopeRun(run)
      byId.set(unified.id, unified)
    }
    if (manualScope) {
      for (const unified of toUnifiedManualScopeRuns(manualScope)) {
        if (!byId.has(unified.id)) byId.set(unified.id, unified)
      }
    }
    if (workbench) {
      for (const unified of toUnifiedWorkbenchRuns(workbench)) {
        if (!byId.has(unified.id)) byId.set(unified.id, unified)
      }
    }
    return sortUnifiedRuns([...byId.values()])
  }, [discoveredRuns, manualScope, workbench])

  const projectOptions = useMemo<ProjectFilterOption[]>(() => {
    const map = new Map<string, ProjectFilterOption>()
    for (const project of discoveredProjects) {
      map.set(project.project_id, {
        projectId: project.project_id,
        name: project.name,
        activeCount: project.active_count,
        runCount: project.run_count,
      })
    }
    for (const run of allRuns) {
      const existing = map.get(run.projectId)
      if (!existing) {
        map.set(run.projectId, {
          projectId: run.projectId,
          name: run.projectName,
          activeCount: run.isActive ? 1 : 0,
          runCount: 1,
        })
      }
    }
    return [...map.values()].sort(
      (a, b) => b.activeCount - a.activeCount || a.name.localeCompare(b.name),
    )
  }, [allRuns, discoveredProjects])

  const effectiveProject =
    selectedProject === 'all' ||
    projectOptions.some((project) => project.projectId === selectedProject)
      ? selectedProject
      : 'all'

  const filteredRuns = useMemo(
    () =>
      effectiveProject === 'all'
        ? allRuns
        : allRuns.filter((run) => run.projectId === effectiveProject),
    [allRuns, effectiveProject],
  )

  // Auto-select the first active/most-recent run when nothing valid is selected.
  const selectedRun = useMemo(() => {
    if (!filteredRuns.length) return undefined
    return (
      filteredRuns.find((run) => run.id === selectedRunId) ?? filteredRuns[0]
    )
  }, [filteredRuns, selectedRunId])

  useEffect(() => {
    if (selectedRun && selectedRun.id !== selectedRunId) {
      setSelectedRunId(selectedRun.id)
    } else if (!selectedRun && selectedRunId) {
      setSelectedRunId('')
    }
  }, [selectedRun, selectedRunId])

  const totalActiveCount = useMemo(
    () => allRuns.filter((run) => run.isActive).length,
    [allRuns],
  )

  async function handleAddProject(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const trimmed = projectPathInput.trim()
    if (!trimmed) return
    setProjectActionBusy(true)
    setProjectActionError('')
    try {
      const added = await addWatchedProject(trimmed)
      setWatchedProjects((previous) =>
        previous.some((project) => project.path === added.path)
          ? previous
          : [...previous, added],
      )
      setProjectPathInput('')
      await runDiscovery(false, true)
    } catch (cause) {
      setProjectActionError(
        cause instanceof Error && cause.message
          ? cause.message
          : 'Could not add that project folder. Verify the path exists.',
      )
    } finally {
      setProjectActionBusy(false)
    }
  }

  async function handleRemoveProject(repoPath: string) {
    setProjectActionBusy(true)
    setProjectActionError('')
    try {
      const remaining = await removeWatchedProject(repoPath)
      setWatchedProjects(remaining)
      await runDiscovery(false, true)
    } catch (cause) {
      setProjectActionError(
        cause instanceof Error && cause.message
          ? cause.message
          : 'Could not remove watched project.',
      )
    } finally {
      setProjectActionBusy(false)
    }
  }

  async function handleConnectScopeHttp(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setAdvancedError('')
    const data = new FormData(event.currentTarget)
    let baseUrl: string
    try {
      baseUrl = parseScopeHttpUrl(String(data.get('url') ?? ''))
    } catch (cause) {
      setAdvancedError(
        cause instanceof Error
          ? cause.message
          : 'Enter a numeric loopback Scope URL with a valid port.',
      )
      return
    }
    setAdvancedBusy(true)
    try {
      const source = await openScopeSource({
        kind: 'scope_http',
        base_url: baseUrl,
      })
      const { source_id: sourceId, runs } = await listScopeRuns(
        source.source_id,
      )
      if (sourceId !== source.source_id) {
        throw new Error('Scope returned a different source.')
      }
      setManualScope({ source, runs })
      setSelectedProject('all')
      const sorted = sortUnifiedRuns(toUnifiedManualScopeRuns({ source, runs }))
      if (sorted[0]) setSelectedRunId(sorted[0].id)
    } catch {
      setAdvancedError(
        'Could not connect to the Scope HTTP URL. Check the port and try again.',
      )
    } finally {
      setAdvancedBusy(false)
    }
  }

  async function handleConnectWorkbench(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!advancedRoute) return
    setAdvancedError('')
    setAdvancedBusy(true)
    try {
      const label =
        routes?.routes.find((item) => item.route.handle === advancedRoute)
          ?.label ?? 'Workbench'
      const wb = await fetchWorkbenchInventory(advancedRoute, label)
      setWorkbench(wb)
      setSelectedProject('all')
      const sorted = sortUnifiedRuns(toUnifiedWorkbenchRuns(wb))
      if (sorted[0]) setSelectedRunId(sorted[0].id)
    } catch {
      setAdvancedError(
        'Could not connect to the selected Workbench route. Try again.',
      )
    } finally {
      setAdvancedBusy(false)
    }
  }

  async function handleLoadMoreWorkbench() {
    if (!workbench || workbench.nextAfter === null) return
    setAdvancedBusy(true)
    setAdvancedError('')
    try {
      const page = await fetchWorkbenchInventory(
        workbench.route,
        workbench.routeLabel,
        workbench.binding,
        workbench.nextAfter,
      )
      const merged = new Map(workbench.runs.map((run) => [run.run_id, run]))
      for (const run of page.runs) merged.set(run.run_id, run)
      setWorkbench({ ...page, runs: [...merged.values()] })
    } catch {
      setAdvancedError('Could not load more Workbench runs. Try again.')
    } finally {
      setAdvancedBusy(false)
    }
  }

  return (
    <div className="space-y-4">
      <PageHeader
        title="Live Organization"
        description="Real-time MARS organization trees across all discovered projects and environments."
        compact
      />

      <Card
        role="region"
        aria-label="Discovered MARS runs"
        className="space-y-3"
      >
        {/* Top project-centric controls */}
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div
            role="group"
            aria-label="Project filter"
            className="flex flex-wrap items-center gap-1.5"
          >
            <Button
              size="sm"
              variant={effectiveProject === 'all' ? 'primary' : 'secondary'}
              aria-pressed={effectiveProject === 'all'}
              onClick={() => setSelectedProject('all')}
            >
              All projects
              {totalActiveCount > 0 ? (
                <span className="ml-1 inline-flex items-center gap-1 text-[11px] opacity-90">
                  <span
                    aria-hidden="true"
                    className={cn(
                      'size-1.5 rounded-full bg-current',
                      live && 'motion-safe:animate-pulse',
                    )}
                  />
                  {totalActiveCount}
                </span>
              ) : (
                allRuns.length > 0 && (
                  <span className="ml-1 text-[11px] opacity-75">
                    {allRuns.length}
                  </span>
                )
              )}
            </Button>
            {projectOptions.map((project) => {
              const active = effectiveProject === project.projectId
              return (
                <Button
                  key={project.projectId}
                  size="sm"
                  variant={active ? 'primary' : 'secondary'}
                  aria-pressed={active}
                  onClick={() => setSelectedProject(project.projectId)}
                >
                  {project.name}
                  {project.activeCount > 0 ? (
                    <span className="ml-1 inline-flex items-center gap-1 text-[11px] opacity-90">
                      <span
                        aria-hidden="true"
                        className={cn(
                          'size-1.5 rounded-full bg-current',
                          live && 'motion-safe:animate-pulse',
                        )}
                      />
                      {project.activeCount}
                    </span>
                  ) : (
                    project.runCount > 0 && (
                      <span className="ml-1 text-[11px] opacity-75">
                        {project.runCount}
                      </span>
                    )
                  )}
                </Button>
              )
            })}
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            <Button
              size="sm"
              variant={showAddProject ? 'default' : 'secondary'}
              aria-expanded={showAddProject}
              onClick={() => setShowAddProject((open) => !open)}
            >
              <FolderPlus aria-hidden="true" className="size-3.5" />+ Add
              project
            </Button>
            <Button
              size="sm"
              variant="secondary"
              disabled={discovering}
              onClick={() => void runDiscovery(true)}
            >
              <RefreshCw
                aria-hidden="true"
                className={cn('size-3.5', discovering && 'animate-spin')}
              />
              Refresh
            </Button>
            <Button
              size="sm"
              variant={live ? 'secondary' : 'outline'}
              aria-pressed={live}
              onClick={() => setLive((previous) => !previous)}
            >
              {live ? (
                <>
                  <span
                    aria-hidden="true"
                    className="size-1.5 rounded-full bg-ok motion-safe:animate-pulse"
                  />
                  Live
                </>
              ) : (
                <>
                  <Play aria-hidden="true" className="size-3.5" />
                  Paused
                </>
              )}
            </Button>
          </div>
        </div>

        {/* Inline + Add project manager */}
        {showAddProject && (
          <div className="surface-well space-y-2.5 p-3">
            <form
              className="flex flex-wrap items-end gap-2"
              onSubmit={(event) => void handleAddProject(event)}
            >
              <label className="grid min-w-56 flex-1 gap-1 text-xs font-medium text-ink-muted">
                Project folder path
                <Input
                  value={projectPathInput}
                  onChange={(event) => setProjectPathInput(event.target.value)}
                  placeholder="/Users/you/repos/my-project"
                  required
                />
              </label>
              <Button
                type="submit"
                size="sm"
                variant="primary"
                disabled={projectActionBusy || !projectPathInput.trim()}
              >
                {projectActionBusy ? 'Adding…' : 'Add'}
              </Button>
            </form>
            {projectActionError && (
              <Alert role="alert" variant="warn">
                <TriangleAlert aria-hidden="true" />
                <AlertDescription>{projectActionError}</AlertDescription>
              </Alert>
            )}
            {watchedProjects.length > 0 && (
              <div className="space-y-1.5">
                <p className="text-[11px] font-medium tracking-wide text-ink-subtle uppercase">
                  Watched project folders
                </p>
                <ul className="space-y-1">
                  {watchedProjects.map((project) => (
                    <li
                      key={project.path}
                      className="flex items-center justify-between gap-2 rounded-inner border border-border-subtle bg-surface-card px-2.5 py-1.5 text-xs"
                    >
                      <div className="min-w-0">
                        <span className="font-medium text-ink">
                          {project.name}
                        </span>
                        <span className="ml-2 font-mono text-[11px] text-ink-subtle break-all">
                          {project.path}
                        </span>
                      </div>
                      <Button
                        size="xs"
                        variant="ghost"
                        disabled={projectActionBusy}
                        aria-label={`Remove ${project.name}`}
                        onClick={() => void handleRemoveProject(project.path)}
                      >
                        <Trash2 aria-hidden="true" className="size-3.5" />
                        Remove
                      </Button>
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        )}

        {discoveryError && (
          <Alert role="alert" variant="warn">
            <TriangleAlert aria-hidden="true" />
            <AlertDescription>{discoveryError}</AlertDescription>
          </Alert>
        )}

        {discoveryWarnings.length > 0 && (
          <p className="text-xs text-ink-subtle">
            Discovery notes: {discoveryWarnings.join(' · ')}
          </p>
        )}

        {/* Unified runs list */}
        {filteredRuns.length > 0 ? (
          <div className="space-y-2">
            <div
              role="list"
              aria-label="Observed runs"
              className="grid max-h-56 gap-1.5 overflow-y-auto pr-0.5 sm:grid-cols-2 xl:grid-cols-3"
            >
              {filteredRuns.map((item) => {
                const isSelected = selectedRun?.id === item.id
                const runTitle =
                  item.kind === 'scope'
                    ? `${item.family} / ${item.run}`
                    : `${item.run.run_id} · Attempt ${item.run.attempt}`
                const envChip = environmentChipLabel(
                  item.kind === 'scope' ? item.sourceKind : 'workbench',
                )
                return (
                  <div key={item.id} role="listitem">
                    <button
                      type="button"
                      aria-pressed={isSelected}
                      onClick={() => setSelectedRunId(item.id)}
                      className={cn(
                        'flex w-full flex-col gap-1.5 rounded-inner border px-2.5 py-2 text-left transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus',
                        isSelected
                          ? 'border-border-strong bg-surface-elevated shadow-xs'
                          : 'border-border-subtle bg-surface-well hover:border-border-strong hover:bg-surface-raised',
                      )}
                    >
                      <div className="flex items-center justify-between gap-1.5">
                        <div className="flex min-w-0 items-center gap-1.5">
                          {item.isActive && (
                            <span
                              aria-hidden="true"
                              className={cn(
                                'size-2 shrink-0 rounded-full bg-ok',
                                live && 'motion-safe:animate-pulse',
                              )}
                            />
                          )}
                          <Badge variant="outline" className="truncate">
                            {item.projectName}
                          </Badge>
                        </div>
                        <Badge
                          variant="secondary"
                          className="text-[11px] text-ink-subtle"
                        >
                          {envChip}
                        </Badge>
                      </div>
                      <div className="flex items-center justify-between gap-2">
                        <span className="truncate font-mono text-xs font-medium text-ink">
                          {runTitle}
                        </span>
                        <TopologyStatusBadge
                          status={item.lifecycle}
                          live={live && item.isActive}
                        />
                      </div>
                      {item.kind === 'scope' && (
                        <div className="flex items-center gap-2 text-[11px] text-ink-subtle">
                          <span>Depth {item.coordinationDepth}</span>
                          {item.eventCount > 0 && (
                            <span>· {item.eventCount} events</span>
                          )}
                        </div>
                      )}
                    </button>
                  </div>
                )
              })}
            </div>
            {workbench && workbench.nextAfter !== null && (
              <div className="flex justify-end">
                <Button
                  size="xs"
                  variant="ghost"
                  disabled={advancedBusy}
                  onClick={() => void handleLoadMoreWorkbench()}
                >
                  Load more runs
                </Button>
              </div>
            )}
          </div>
        ) : initialLoaded ? (
          <EmptyState
            icon={Network}
            title="No MARS runs discovered yet"
            description="Start a MARS run in any project or add a local project folder above — active organization trees appear here automatically."
          />
        ) : (
          <p className="text-sm text-ink-muted">
            Discovering MARS runs across projects…
          </p>
        )}

        {/* Selected run topology monitor */}
        {selectedRun?.kind === 'scope' && (
          <DirectOrganization
            identity={selectedRun.id}
            sourceId={selectedRun.sourceId}
            repo={selectedRun.repo}
            family={selectedRun.family}
            runId={selectedRun.run}
            live={live}
            onLiveChange={setLive}
          />
        )}
        {selectedRun?.kind === 'workbench' && !selectedRun.supported && (
          <Alert variant="warn">
            <TriangleAlert aria-hidden="true" />
            <AlertDescription>
              This Workbench service does not advertise topology. Start or watch
              the project locally to inspect the run directly.
            </AlertDescription>
          </Alert>
        )}
        {selectedRun?.kind === 'workbench' && selectedRun.supported && (
          <WorkbenchOrganization
            route={selectedRun.route}
            binding={selectedRun.binding}
            run={selectedRun.run}
            connected
            live={live}
            onLiveChange={setLive}
          />
        )}

        {/* Collapsed Advanced disclosure (closed by default) */}
        <details className="group border-t border-border-subtle pt-2.5">
          <summary className="flex cursor-pointer list-none items-center gap-1 text-xs font-medium text-ink-subtle select-none hover:text-ink">
            <ChevronRight
              aria-hidden="true"
              className="size-3.5 transition-transform group-open:rotate-90"
            />
            Advanced connection
          </summary>
          <div className="mt-2.5 space-y-3 rounded-inner border border-border-subtle bg-surface-well p-3">
            <form
              className="flex flex-wrap items-end gap-2"
              onSubmit={(event) => void handleConnectScopeHttp(event)}
            >
              <label className="grid min-w-52 flex-1 gap-1 text-xs font-medium text-ink-muted">
                Numeric loopback URL
                <Input
                  name="url"
                  defaultValue="http://127.0.0.1:7878"
                  required
                />
              </label>
              <Button
                type="submit"
                size="sm"
                variant="secondary"
                disabled={advancedBusy}
              >
                Connect Scope HTTP
              </Button>
            </form>

            {routes && routes.routes.length > 0 && (
              <form
                className="flex flex-wrap items-end gap-2"
                onSubmit={(event) => void handleConnectWorkbench(event)}
              >
                <label className="grid min-w-52 flex-1 gap-1 text-xs font-medium text-ink-muted">
                  Workbench route
                  <Select
                    value={advancedRoute}
                    onChange={(event) => setAdvancedRoute(event.target.value)}
                    required
                  >
                    {routes.routes.map((item) => (
                      <option key={item.route.handle} value={item.route.handle}>
                        {item.label}
                      </option>
                    ))}
                  </Select>
                </label>
                <Button
                  type="submit"
                  size="sm"
                  variant="secondary"
                  disabled={advancedBusy || !advancedRoute}
                >
                  Connect Workbench
                </Button>
              </form>
            )}

            {advancedError && (
              <Alert role="alert" variant="warn">
                <TriangleAlert aria-hidden="true" />
                <AlertDescription>{advancedError}</AlertDescription>
              </Alert>
            )}
          </div>
        </details>
      </Card>
    </div>
  )
}
