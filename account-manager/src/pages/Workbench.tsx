import { useContext, useEffect, useRef, useState } from 'react'
import {
  CircleAlert,
  CircleCheck,
  FolderGit2,
  GitBranch,
  Info,
  Loader2,
  Play,
  RefreshCw,
  TriangleAlert,
} from 'lucide-react'
import { OverviewContext } from '@/App'
import './Workbench.css'
import PageHeader from '@/components/PageHeader'
import {
  Alert,
  AlertDescription,
  Badge,
  Button,
  Card,
  CardAction,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
  Select,
} from '@/components/ui'
import ProjectInbox from '@/components/WorkbenchInbox'
import DailyControls, { handoffs } from '@/components/WorkbenchDaily'
import WorkbenchTemplates from '@/components/WorkbenchTemplates'
import {
  workbenchConnect,
  workbenchDaily,
  workbenchDailyAction,
  workbenchEnter,
  workbenchManagement,
  workbenchProjects,
  workbenchRuntimes,
  workbenchWorktrees,
} from '@/lib/tauri'
import type {
  OrcaRuntime,
  WorkbenchDaily,
  WorkbenchDailyAction,
  WorkbenchDesktopStatus,
  WorkbenchErrorCode,
  WorkbenchProject,
  WorkbenchWorktree,
} from '@/types/workbench'

const errors: Record<WorkbenchErrorCode, string> = {
  invalidResponse: 'Orca returned unsupported metadata. Refresh or reconnect.',
  staleSelection:
    'This selection is no longer current. Refresh and select it again.',
  staleSurface:
    'This surface is no longer current. Activity has been refreshed; choose a surface again.',
  unavailable:
    'The installed native Orca CLI is unavailable. Start Orca and reconnect.',
  timeout:
    'Orca did not finish or CLI cleanup could not be verified. The action may have taken effect and the desktop may remain open; check Orca before retrying.',
  cliFailed:
    'Orca could not complete the request. Check that Orca is running and refresh.',
  disconnected: 'Connect an installed Orca runtime first.',
  invalidRuntime: 'Select an installed local Orca runtime.',
  unsupportedVersion: 'This Workbench requires Orca 1.4.282.',
  desktopBlocked:
    'Orca desktop activation is blocked. Manage the running server in Orca; Workbench will not stop or replace it.',
  desktopUnavailable:
    'No Orca desktop window was verified. Check Orca manually and reconnect before retrying.',
}

function desktopMessage(desktop: WorkbenchDesktopStatus): string {
  if (!desktop.running || !desktop.reachable)
    return 'Orca desktop status is unverified. Check Orca and reconnect.'
  switch (desktop.window) {
    case 'available':
      return 'Orca reports a desktop window available. Continue in Orca.'
    case 'openable':
      return 'Orca is running headlessly with no desktop window. Use Open Orca to request its desktop explicitly.'
    case 'blocked':
      return 'Orca is running headlessly; desktop activation is blocked because the persistent terminal provider is unavailable. Manage the running server in Orca, then reconnect. Workbench will not stop or replace it.'
    case 'initializing':
      return 'Orca desktop activation is initializing. Reconnect to check its status.'
    default:
      return 'Orca desktop availability is unknown. Open Orca manually and reconnect.'
  }
}

function errorMessage(cause: unknown): string {
  if (
    typeof cause === 'object' &&
    cause !== null &&
    'code' in cause &&
    typeof cause.code === 'string' &&
    Object.hasOwn(errors, cause.code)
  ) {
    return errors[cause.code as WorkbenchErrorCode]
  }
  // Never render raw native errors, CLI output, or unexpected payloads.
  return 'Workbench could not complete the request. Reconnect and try again.'
}

export default function Workbench() {
  const { setWorkspace } = useContext(OverviewContext)
  const [runtimes, setRuntimes] = useState<OrcaRuntime[]>([])
  const [runtimeId, setRuntimeId] = useState('')
  const [loading, setLoading] = useState(true)
  const [discovery, setDiscovery] = useState(0)
  const [version, setVersion] = useState<string | null>(null)
  const [desktop, setDesktop] = useState<WorkbenchDesktopStatus | null>(null)
  const [projects, setProjects] = useState<WorkbenchProject[]>([])
  const [projectHandle, setProjectHandle] = useState('')
  const [trees, setTrees] = useState<WorkbenchWorktree[]>([])
  const [treeHandle, setTreeHandle] = useState('')
  const [daily, setDaily] = useState<WorkbenchDaily | null>(null)
  const [pending, setPending] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const inFlight = useRef(false)
  const alive = useRef(true)
  const focusAfter = useRef<HTMLElement | null>(null)
  const activityRefresh = useRef<HTMLButtonElement | null>(null)

  useEffect(() => {
    if (pending !== null) return
    const previous = focusAfter.current
    const target = previous?.isConnected ? previous : activityRefresh.current
    focusAfter.current = null
    if (
      target?.isConnected &&
      (document.activeElement === document.body ||
        document.activeElement === target)
    ) {
      target.focus({ preventScroll: true })
    }
  }, [pending])

  useEffect(() => {
    alive.current = true
    return () => {
      alive.current = false
    }
  }, [])

  useEffect(() => {
    let cancelled = false
    setLoading(true)
    setError(null)
    workbenchRuntimes()
      .then((items) => {
        if (cancelled) return
        setRuntimes(items)
        setRuntimeId(items[0]?.id ?? '')
      })
      .catch((cause: unknown) => {
        if (!cancelled) setError(errorMessage(cause))
      })
      .finally(() => {
        if (!cancelled) setLoading(false)
      })
    return () => {
      cancelled = true
    }
  }, [discovery])

  function clearTrees() {
    setDaily(null)
    setWorkspace(null)
    setTrees([])
    setTreeHandle('')
  }

  async function perform(label: string, action: () => Promise<void>) {
    if (inFlight.current) return
    inFlight.current = true
    focusAfter.current =
      document.activeElement instanceof HTMLElement
        ? document.activeElement
        : null
    setPending(label)
    setError(null)
    setNotice(null)
    try {
      await action()
    } catch (cause: unknown) {
      if (alive.current) setError(errorMessage(cause))
    } finally {
      inFlight.current = false
      if (alive.current) setPending(null)
    }
  }

  async function connect(action?: 'openOrca') {
    setVersion(null)
    setDesktop(null)
    setProjects([])
    setProjectHandle('')
    clearTrees()
    const connection = await workbenchConnect(runtimeId, action)
    if (!alive.current) return
    setVersion(connection.version)
    setDesktop(connection.desktop)
    setProjects(connection.projects)
    setNotice('Connected to local Orca. Select a project to continue.')
  }

  async function refreshProjects() {
    setProjects([])
    setProjectHandle('')
    clearTrees()
    const items = await workbenchProjects()
    if (alive.current) setProjects(items)
  }

  async function selectProject(handle: string) {
    setProjectHandle(handle)
    clearTrees()
    if (!handle) return
    const items = await workbenchWorktrees(handle)
    if (alive.current) setTrees(items)
  }

  async function enter(action?: 'openOrca') {
    const selected = trees.find((tree) => tree.handle === treeHandle)
    if (!selected) return
    try {
      const result = await workbenchEnter(selected.handle, action)
      if (alive.current) {
        setDesktop(result.desktop)
        setNotice(
          result.activated
            ? `Activated ${selected.name} in Orca’s runtime. ${desktopMessage(result.desktop)}`
            : 'Orca did not confirm the worktree activation. Check Orca before retrying.',
        )
      }
    } catch (cause) {
      if (alive.current) clearTrees()
      throw cause
    }
  }

  async function refreshDaily(handle = treeHandle) {
    try {
      const snapshot = await workbenchDaily(handle)
      if (!alive.current) return
      setDaily(snapshot)
      setDesktop(snapshot.desktop)
    } catch (cause) {
      if (!alive.current) return
      setDaily(null)
      if (
        typeof cause === 'object' &&
        cause !== null &&
        'code' in cause &&
        cause.code === 'staleSelection'
      )
        clearTrees()
      throw cause
    }
  }

  async function dailyAction(action: WorkbenchDailyAction, surface?: string) {
    let result
    try {
      result = await workbenchDailyAction(treeHandle, action, surface)
    } catch (cause) {
      if (!alive.current) return
      if (
        typeof cause === 'object' &&
        cause !== null &&
        'code' in cause &&
        cause.code === 'staleSelection'
      )
        clearTrees()
      else if (
        typeof cause === 'object' &&
        cause !== null &&
        'code' in cause &&
        cause.code === 'staleSurface'
      )
        await refreshDaily()
      throw cause
    }
    if (!alive.current) return
    setDesktop(result.desktop)
    const outcomes = {
      terminalTabCreated:
        'Terminal created as an Orca tab; focus was not requested.',
      terminalBackgroundCreated:
        'Background terminal created. No visible tab was confirmed; refresh activity or check Orca.',
      terminalCreated:
        'Terminal created. Its visible surface is unverified; check Orca before retrying.',
      browserRequested:
        'Browser tab request acknowledged. Continue in Orca; foreground visibility is not independently verified.',
      terminalRequested:
        'Terminal switch acknowledged. Continue in Orca; foreground visibility is not independently verified.',
      filesRequested: `${result.opened ?? 0} changed file targets opened; ${result.skipped ?? 0} skipped. Continue in Orca.`,
      navigationSkipped:
        'Orca skipped or superseded the navigation. Check the selected tab in Orca.',
      workspaceHandoff:
        'Workspace handoff acknowledged. Select this chat or linked reference in Orca; no direct CLI tab switch is available.',
    }
    setNotice(`${outcomes[result.outcome]} ${desktopMessage(result.desktop)}`)
    await refreshDaily()
  }

  async function handoff(destination: keyof typeof handoffs) {
    let result
    try {
      result =
        destination === 'bots' ||
        destination === 'automations' ||
        destination === 'notifications'
          ? await workbenchManagement(treeHandle, destination)
          : await workbenchEnter(treeHandle, 'openOrca')
    } catch (cause) {
      if (
        typeof cause === 'object' &&
        cause !== null &&
        'code' in cause &&
        cause.code === 'staleSelection'
      )
        clearTrees()
      throw cause
    }
    if (!alive.current) return
    setDesktop(result.desktop)
    setNotice(
      result.activated && result.desktop.window === 'available'
        ? `Workspace handoff verified. ${handoffs[destination]}`
        : `Workspace activation acknowledged; destination panel is unverified. ${desktopMessage(result.desktop)}`,
    )
  }

  const busy = loading || pending !== null
  const selectedTree = trees.find((tree) => tree.handle === treeHandle)
  const labelClass = 'text-xs font-medium text-ink-muted'
  return (
    <div className="workbench-page">
      <PageHeader
        title="Workbench"
        description="Choose a registered local project and activate its existing worktree in Orca."
        compact
        badge={
          version ? (
            <Badge variant="ok" className="font-mono">
              <span className="size-1.5 rounded-full bg-current" aria-hidden />
              Orca {version}
            </Badge>
          ) : (
            <Badge>Not connected</Badge>
          )
        }
      />
      <p className="mb-5 max-w-[46rem] text-xs leading-5 text-ink-muted">
        Orca provides the terminal, editor/browser, and diff/PR views. MARS
        retains run admission and publication ownership. Opening a worktree does
        not admit a MARS run or authorize publication.
      </p>
      <div className="space-y-4">
        {error && (
          <Alert variant="danger" role="alert">
            <CircleAlert />
            <AlertDescription>{error}</AlertDescription>
          </Alert>
        )}
        {loading && (
          <p
            role="status"
            className="flex items-center gap-2 text-sm text-ink-muted"
          >
            <Loader2 className="size-4 animate-spin" aria-hidden />
            Finding installed Orca…
          </p>
        )}
        {pending && (
          <p
            role="status"
            className="flex items-center gap-2 text-sm text-ink-muted"
          >
            <Loader2 className="size-4 animate-spin" aria-hidden />
            {pending}
          </p>
        )}
        {notice && (
          <p
            role="status"
            className="flex items-start gap-2 rounded-control border border-border-subtle bg-surface-raised px-3 py-2 text-sm leading-5"
          >
            <Info
              className="mt-0.5 size-4 shrink-0 text-ink-muted"
              aria-hidden
            />
            {notice}
          </p>
        )}
        {!loading && runtimes.length === 0 && (
          <Alert variant="warn">
            <TriangleAlert />
            <AlertDescription>
              <p>
                No supported local Orca installation found. This unit supports
                Orca 1.4.282 installed for the current Windows user. Open the
                Windows desktop app with Orca installed and running.
              </p>
              <Button
                size="sm"
                className="mt-2"
                disabled={busy}
                onClick={() => setDiscovery((value) => value + 1)}
              >
                <RefreshCw />
                Check again
              </Button>
            </AlertDescription>
          </Alert>
        )}
        <Card role="region" aria-label="Orca runtime" className="gap-3 p-4">
          <CardHeader>
            <CardTitle>Runtime</CardTitle>
            {version ? (
              <CardDescription className="flex items-center gap-1.5">
                <CircleCheck className="size-4 text-ok" aria-hidden />
                <span>Connected · Orca {version} · local only</span>
              </CardDescription>
            ) : null}
          </CardHeader>
          <CardContent className="space-y-3">
            <div className="grid gap-1.5">
              <label className={labelClass} htmlFor="orca-runtime">
                Local runtime
              </label>
              <div className="flex flex-wrap items-center gap-2">
                <Select
                  id="orca-runtime"
                  className="min-w-0 flex-1 basis-56"
                  disabled={busy || runtimes.length === 0}
                  value={runtimeId}
                  onChange={(event) => {
                    setRuntimeId(event.target.value)
                    setVersion(null)
                    setDesktop(null)
                    setProjects([])
                    setProjectHandle('')
                    clearTrees()
                    setNotice(null)
                  }}
                >
                  {runtimes.length === 0 && (
                    <option value="">No runtime available</option>
                  )}
                  {runtimes.map((runtime) => (
                    <option key={runtime.id} value={runtime.id}>
                      {runtime.label}
                    </option>
                  ))}
                </Select>
                <Button
                  variant="primary"
                  disabled={busy || !runtimeId}
                  onClick={() => void perform('Connecting to Orca…', connect)}
                >
                  {version ? 'Reconnect' : 'Connect'}
                </Button>
                {!version && (
                  <Button
                    disabled={busy || !runtimeId}
                    onClick={() =>
                      void perform(
                        'Launching installed Orca and verifying its window…',
                        () => connect('openOrca'),
                      )
                    }
                  >
                    <Play />
                    Launch Orca and connect
                  </Button>
                )}
              </div>
            </div>
            {!version && (
              <p className="text-xs leading-5 text-ink-muted">
                Launches the installed Orca desktop with its default profile,
                including first startup. Orca manages that desktop; Workbench
                does not stop it on failure or timeout. Connection requires Orca
                to report an available window.
              </p>
            )}
            {desktop && (
              <p className="border-t border-border-subtle pt-3 text-sm leading-5">
                {desktopMessage(desktop)}
              </p>
            )}
          </CardContent>
        </Card>
        <WorkbenchTemplates />
        {version && (
          <section
            className="min-w-0 space-y-4"
            aria-label="Local projects and worktrees"
          >
            <Card className="gap-3 p-4">
              <CardHeader>
                <CardTitle>
                  <FolderGit2 className="size-4 text-ink-muted" aria-hidden />
                  Projects
                </CardTitle>
                <CardAction>
                  <Button
                    size="sm"
                    disabled={busy}
                    onClick={() =>
                      void perform('Refreshing projects…', refreshProjects)
                    }
                  >
                    <RefreshCw />
                    Refresh projects
                  </Button>
                </CardAction>
              </CardHeader>
              <CardContent className="grid gap-1.5">
                {projects.length === 0 && !busy && (
                  <p className="text-sm text-ink-muted">
                    No supported local Git projects registered in Orca. Register
                    a project in Orca, then refresh.
                  </p>
                )}
                <label className={labelClass} htmlFor="orca-project">
                  Project
                </label>
                <Select
                  id="orca-project"
                  className="w-full font-mono text-xs"
                  disabled={busy || projects.length === 0}
                  value={projectHandle}
                  onChange={(event) => {
                    const handle = event.target.value
                    void perform('Loading worktrees…', () =>
                      selectProject(handle),
                    )
                  }}
                >
                  <option value="">Select a project</option>
                  {projects.map((project) => (
                    <option key={project.handle} value={project.handle}>
                      {project.name} · {project.path}
                    </option>
                  ))}
                </Select>
              </CardContent>
            </Card>
            {projectHandle && (
              <ProjectInbox
                key={projectHandle}
                projectHandle={projectHandle}
                disabled={busy}
              />
            )}
            {projectHandle && (
              <>
                <Card className="gap-3 p-4">
                  <CardHeader>
                    <CardTitle>
                      <GitBranch
                        className="size-4 text-ink-muted"
                        aria-hidden
                      />
                      Worktrees
                    </CardTitle>
                    <CardAction>
                      <Button
                        size="sm"
                        disabled={busy}
                        onClick={() =>
                          void perform('Refreshing worktrees…', () =>
                            selectProject(projectHandle),
                          )
                        }
                      >
                        <RefreshCw />
                        Refresh worktrees
                      </Button>
                    </CardAction>
                  </CardHeader>
                  <CardContent className="grid gap-1.5">
                    {trees.length === 0 && !busy && (
                      <p className="text-sm text-ink-muted">
                        No selectable local worktrees loaded. Refresh, or manage
                        worktrees in Orca. Remote and folder workspaces are
                        excluded.
                      </p>
                    )}
                    <label className={labelClass} htmlFor="orca-worktree">
                      Worktree session
                    </label>
                    <Select
                      id="orca-worktree"
                      className="w-full font-mono text-xs"
                      disabled={busy || trees.length === 0}
                      value={treeHandle}
                      onChange={(event) => {
                        const handle = event.target.value
                        setTreeHandle(handle)
                        setDaily(null)
                        const project = projects.find(
                          (item) => item.handle === projectHandle,
                        )
                        const tree = trees.find(
                          (item) => item.handle === handle,
                        )
                        setWorkspace(project && tree ? { project, tree } : null)
                        setNotice(null)
                        if (handle)
                          void perform('Loading activity…', () =>
                            refreshDaily(handle),
                          )
                      }}
                    >
                      <option value="">Select a worktree</option>
                      {trees.map((tree) => (
                        <option key={tree.handle} value={tree.handle}>
                          {tree.name}
                          {tree.branch
                            ? ` · ${tree.branch}`
                            : ' · Detached HEAD'}{' '}
                          · {tree.path}
                        </option>
                      ))}
                    </Select>
                    {selectedTree && (
                      <dl className="mt-1 grid grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-1 rounded-control border border-border-subtle bg-surface-raised px-3 py-2 text-xs">
                        <dt className="text-ink-muted">Branch</dt>
                        <dd className="font-mono">
                          {selectedTree.branch ?? 'Detached HEAD'}
                        </dd>
                        <dt className="text-ink-muted">Path</dt>
                        <dd className="fs-path">{selectedTree.path}</dd>
                      </dl>
                    )}
                    <p className="mt-1 text-xs leading-5 text-ink-muted">
                      Activate selects the worktree in Orca’s runtime. A
                      headless runtime has no desktop window; activation alone
                      does not open an editor. Open Orca launches the installed
                      desktop with its default profile and verifies its window
                      status before activation. Orca manages the desktop; it can
                      remain open after failure or timeout.
                    </p>
                  </CardContent>
                  <div className="flex flex-wrap items-center gap-2 border-t border-border-subtle pt-3">
                    <Button
                      variant="primary"
                      disabled={busy || !treeHandle}
                      onClick={() =>
                        void perform('Activating worktree in Orca…', () =>
                          enter(),
                        )
                      }
                    >
                      Activate worktree
                    </Button>
                    {desktop?.window === 'openable' &&
                      desktop.running &&
                      desktop.reachable && (
                        <Button
                          disabled={busy || !treeHandle}
                          onClick={() =>
                            void perform('Requesting Orca desktop…', () =>
                              enter('openOrca'),
                            )
                          }
                        >
                          Open Orca
                        </Button>
                      )}
                  </div>
                </Card>
                {treeHandle && (
                  <DailyControls
                    refreshButtonRef={activityRefresh}
                    snapshot={daily}
                    desktop={desktop}
                    busy={busy}
                    refresh={() =>
                      void perform('Refreshing activity…', () => refreshDaily())
                    }
                    action={(action, surface) =>
                      void perform('Updating Orca surface…', () =>
                        dailyAction(action, surface),
                      )
                    }
                    handoff={(destination) =>
                      void perform('Verifying desktop handoff…', () =>
                        handoff(destination),
                      )
                    }
                  />
                )}
              </>
            )}
          </section>
        )}
      </div>
    </div>
  )
}
