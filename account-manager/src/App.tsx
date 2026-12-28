import { Outlet, useLocation } from 'react-router-dom'
import { createContext, useState, type SetStateAction } from 'react'
import { ChevronRight, Search } from 'lucide-react'
import Sidebar from '@/components/Sidebar'
import { CommandPalette } from '@/components/ui'
import { AccountMutationProvider, MutationNotice } from '@/lib/accountMutation'
import type {
  SessionRun,
  PlanningQuestions,
  CandidatePreview,
} from '@/lib/sessions'
import type { WorkbenchProject, WorkbenchWorktree } from '@/types/workbench'

// In-window observations from the existing pages. No credentials, new disk
// cache, or implicit connection: a cold start has no workspace/run observation.
export type OverviewSession = {
  run: SessionRun
  route: string
  observedAt: string
  disconnected: boolean
}
export type OverviewEvidence = {
  runId: string
  attempt: number
  nativeRunId: string | null
  observedAt: string
  questions?: PlanningQuestions | null
  preview?: Pick<
    CandidatePreview,
    'assignment_id' | 'candidate_validation_status' | 'native_validation_status'
  > | null
}
export const OverviewContext = createContext({
  workspace: null as {
    project: WorkbenchProject
    tree: WorkbenchWorktree
  } | null,
  setWorkspace: (
    _value: { project: WorkbenchProject; tree: WorkbenchWorktree } | null,
  ) => {},
  session: null as OverviewSession | null,
  setSession: (_value: OverviewSession | null) => {},
  evidence: null as OverviewEvidence | null,
  setEvidence: (_value: SetStateAction<OverviewEvidence | null>) => {},
})

/** `/` is Overview; every other route slug is its first path segment. */
function routeSlug(pathname: string): string {
  return pathname.split('/').find(Boolean) ?? 'overview'
}

const ROUTE_LABELS: Readonly<Record<string, string>> = {
  overview: 'Overview',
  workbench: 'Workbench',
  sessions: 'Sessions',
  analytics: 'Analytics',
  accounts: 'Accounts',
  providers: 'Providers',
  relay: 'Relay',
  router: 'Router',
  settings: 'Settings',
}

function routeLabel(pathname: string): string {
  const slug = routeSlug(pathname)
  return ROUTE_LABELS[slug] ?? slug.charAt(0).toUpperCase() + slug.slice(1)
}

function shortcutLabel(): string {
  const platform =
    typeof navigator === 'undefined'
      ? ''
      : `${navigator.platform} ${navigator.userAgent}`
  return /Mac|iPhone|iPad/i.test(platform) ? '⌘K' : 'Ctrl K'
}

/** Sticky 48px utility strip, optically aligned with the sidebar brand row. */
function TopBar({ onOpenPalette }: { onOpenPalette: () => void }) {
  const { pathname } = useLocation()
  return (
    <div
      data-slot="top-bar"
      className="sticky top-0 z-10 flex h-12 shrink-0 items-center justify-between border-b border-border-subtle bg-surface-sheet/90 px-6 backdrop-blur-sm md:px-8"
    >
      <div
        data-slot="breadcrumb"
        className="flex min-w-0 items-center gap-1.5 text-[13px] leading-5 text-ink-subtle"
      >
        <span aria-hidden="true">MARS</span>
        <ChevronRight aria-hidden="true" className="size-3.5 shrink-0" />
        <span aria-hidden="true" className="truncate font-medium text-ink">
          {routeLabel(pathname)}
        </span>
      </div>
      <button
        type="button"
        aria-label="Open command palette"
        onClick={onOpenPalette}
        className="inline-flex h-7 items-center gap-2 rounded-control border border-border-subtle bg-transparent pr-1.5 pl-2 text-xs text-ink-muted transition-[background-color,border-color,color] duration-120 hover:bg-ink/[0.035] hover:text-ink focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus"
      >
        <Search aria-hidden="true" className="size-3.5" />
        Jump to…
        <kbd className="rounded-[4px] bg-ink/[0.06] px-1 py-px font-mono text-[10px] leading-3 text-ink-subtle">
          {shortcutLabel()}
        </kbd>
      </button>
    </div>
  )
}

export default function App() {
  const [paletteOpen, setPaletteOpen] = useState(false)
  const [workspace, setWorkspace] = useState<{
    project: WorkbenchProject
    tree: WorkbenchWorktree
  } | null>(null)
  const [session, setSession] = useState<OverviewSession | null>(null)
  const [evidence, setEvidence] = useState<OverviewEvidence | null>(null)
  return (
    <OverviewContext.Provider
      value={{
        workspace,
        setWorkspace,
        session,
        setSession,
        evidence,
        setEvidence,
      }}
    >
      <AccountMutationProvider>
        <div className="app-shell flex h-full flex-col bg-surface-chrome md:flex-row">
          <a
            className="skip-link"
            href="#main-content"
            onClick={(event) => {
              event.preventDefault()
              document.getElementById('main-content')?.focus()
            }}
          >
            Skip to content
          </a>
          <Sidebar />
          <main
            id="main-content"
            tabIndex={-1}
            className="app-canvas min-h-0 min-w-0 flex-1 overflow-y-auto bg-surface-sheet outline-none md:my-2 md:mr-2 md:rounded-[14px] md:border md:border-border-sheet md:shadow-sheet"
          >
            <TopBar onOpenPalette={() => setPaletteOpen(true)} />
            <div className="app-page">
              <div className="mx-auto w-full max-w-[1440px]">
                <MutationNotice />
                <Outlet />
              </div>
            </div>
          </main>
          <CommandPalette open={paletteOpen} onOpenChange={setPaletteOpen} />
        </div>
      </AccountMutationProvider>
    </OverviewContext.Provider>
  )
}
