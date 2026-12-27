import type { Ref } from 'react'
import {
  Globe,
  GitCompare,
  RefreshCw,
  SquareTerminal,
  FileCode2,
} from 'lucide-react'
import {
  Button,
  Card,
  CardAction,
  CardContent,
  CardHeader,
  CardTitle,
} from '@/components/ui'
import type {
  WorkbenchDaily,
  WorkbenchDailyAction,
  WorkbenchDesktopStatus,
} from '@/types/workbench'

export const handoffs = {
  bots: 'In Orca, open Settings → Bots and choose an existing bot to inspect. Bot setup and connector choices stay in Orca.',
  mobile:
    'In Orca, open Settings → Mobile → Mobile pairing. Pairing is a separate action there; Workbench does not request a code.',
  ci: 'In Orca, open the selected worktree’s pull request checks. CI results and any rerun stay in Orca.',
  automations:
    'In Orca, open Automations. Inspect definitions and run history there; Workbench does not start a run.',
  notifications:
    'In Orca, open Settings → Notifications to inspect desktop notification preferences. Review any changes there. Workbench does not enable notifications, pair mobile devices, or send a test notification.',
  links:
    'In Orca, manage the selected worktree’s linked issues and pull requests. Reference URLs and Linear issue input stay in Orca.',
} as const

interface Props {
  snapshot: WorkbenchDaily | null
  desktop: WorkbenchDesktopStatus | null
  busy: boolean
  refreshButtonRef: Ref<HTMLButtonElement>
  refresh: () => void
  action: (action: WorkbenchDailyAction, surface?: string) => void
  handoff: (destination: keyof typeof handoffs) => void
}

export default function WorkbenchDailyControls({
  snapshot,
  desktop,
  busy,
  refreshButtonRef,
  refresh,
  action,
  handoff,
}: Props) {
  const canHandoff =
    desktop?.running &&
    desktop.reachable &&
    (desktop.window === 'available' || desktop.window === 'openable')
  return (
    <section
      className="min-w-0 space-y-4"
      aria-label="Daily developer controls"
      aria-busy={busy}
    >
      <Card className="gap-3 p-4">
        <CardHeader>
          <CardTitle>Daily controls</CardTitle>
          <CardAction>
            <Button
              ref={refreshButtonRef}
              size="sm"
              disabled={busy}
              onClick={refresh}
            >
              <RefreshCw />
              Refresh activity
            </Button>
          </CardAction>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="flex flex-wrap gap-2">
            <Button
              variant="primary"
              disabled={busy}
              onClick={() => action('createTerminal')}
            >
              <SquareTerminal />
              New terminal
            </Button>
            <Button
              disabled={busy || !canHandoff}
              onClick={() => action('openFiles')}
            >
              <FileCode2 />
              Edit changed files
            </Button>
            <Button
              disabled={busy || !canHandoff}
              onClick={() => action('openDiff')}
            >
              <GitCompare />
              Review changes
            </Button>
            <Button
              disabled={busy || !canHandoff}
              onClick={() => action('openBrowser')}
            >
              <Globe />
              New browser tab
            </Button>
          </div>
          <p className="text-xs leading-5 text-ink-muted">
            Selected worktree only · New terminal starts the default shell. View
            controls explicitly hand off to a verified Orca window.
          </p>
        </CardContent>
        {!snapshot && (
          <p
            role="status"
            className="border-t border-border-subtle pt-3 text-sm text-ink-muted"
          >
            Activity not loaded. Refresh activity to retry.
          </p>
        )}
        {snapshot && (
          <div className="space-y-2 border-t border-border-subtle pt-3">
            {!snapshot.agents.error && (
              <p
                className="tnum font-mono text-xs"
                aria-label="Agent progress counts"
              >
                {(['working', 'blocked', 'waiting', 'done'] as const)
                  .map(
                    (state) =>
                      `${snapshot.agents.rows.filter((row) => row.state === state).length} ${state}`,
                  )
                  .join(' · ')}
              </p>
            )}
            <p className="text-xs leading-5 text-ink-muted">
              Latest refresh · Chat support:{' '}
              {snapshot.structuredChat === null
                ? 'unverified'
                : snapshot.structuredChat
                  ? 'advertised'
                  : 'not advertised'}
              {' · '}Terminal progress:{' '}
              {snapshot.terminalProgress === null
                ? 'unverified'
                : snapshot.terminalProgress
                  ? 'advertised'
                  : 'not advertised'}
            </p>
          </div>
        )}
      </Card>
      {snapshot && (
        <div className="grid min-w-0 grid-cols-1 gap-4 lg:grid-cols-2">
          {(
            [
              ['terminals', 'Terminals'],
              ['agents', 'Agents & chats'],
              ['tabs', 'Browser tabs'],
              ['references', 'Linked references'],
            ] as const
          ).map(([key, title]) => {
            const section = snapshot[key]
            return (
              <section
                key={key}
                className="panel min-w-0 p-4"
                aria-label={title}
              >
                <h3 className="tnum mb-2 text-sm font-semibold">
                  {title} ·{' '}
                  {section.error ? 'unavailable' : section.rows.length}
                </h3>
                {section.tabCount != null && (
                  <p className="tnum mb-2 text-xs text-ink-muted">
                    {section.tabCount} terminal tabs in topology
                  </p>
                )}
                {section.error ? (
                  <p className="text-sm text-ink-muted">
                    {section.error === 'invalidResponse'
                      ? 'Incomplete or unverified metadata.'
                      : 'Orca could not list this surface.'}{' '}
                    Refresh activity or continue in Orca.
                  </p>
                ) : section.rows.length === 0 ? (
                  <p className="text-sm text-ink-muted">
                    None in this worktree.
                  </p>
                ) : (
                  <ul className="divide-y divide-border-subtle border-t border-border-subtle">
                    {section.rows.map((row) => (
                      <li
                        key={row.handle}
                        className="flex min-w-0 flex-wrap items-center justify-between gap-2 py-2"
                      >
                        <div className="min-w-0 flex-1 break-words">
                          <p className="text-sm font-medium">{row.label}</p>
                          <p className="text-xs text-ink-muted">
                            {row.state}
                            {!row.canReturn && ' · verify live process in Orca'}
                            {row.active
                              ? row.target === 'terminal'
                                ? ' · active pane'
                                : ' · active'
                              : ''}
                          </p>
                        </div>
                        <Button
                          size="xs"
                          className="shrink-0"
                          disabled={busy || !canHandoff || !row.canReturn}
                          onClick={() => action('returnSurface', row.handle)}
                          aria-label={`${!row.canReturn ? 'Verify live process in Orca for' : row.target === 'workspace' ? 'Open workspace for' : 'Return to'} ${row.label}`}
                        >
                          {!row.canReturn
                            ? 'Check in Orca'
                            : row.target === 'workspace'
                              ? 'Workspace ↗'
                              : 'Return ↗'}
                        </Button>
                      </li>
                    ))}
                  </ul>
                )}
              </section>
            )
          })}
        </div>
      )}
      <Card
        role="region"
        aria-label="Existing Orca workflows"
        className="gap-3 p-4"
      >
        <CardHeader>
          <CardTitle>Existing Orca Bots &amp; automations</CardTitle>
        </CardHeader>
        <CardContent className="space-y-2">
          <p className="text-sm leading-5">
            Open the verified selected workspace, then inspect existing
            workflows in Orca’s first-party management. These are separate from
            MARS templates and run instances. Choose the matching project in
            Orca; its bot and automation inventories are global.
          </p>
          <p className="text-xs leading-5 text-ink-muted">
            Opening management does not pair, enable a schedule, create, run or
            delete a bot, subscribe, or send messages. The destination panel is
            a manual next step.
          </p>
        </CardContent>
        <ul className="divide-y divide-border-subtle rounded-control border border-border-subtle">
          {(
            [
              ['bots', 'Bots', 'Settings → Bots → choose an existing bot'],
              [
                'automations',
                'Automations',
                'Automations → inspect a definition and run history',
              ],
              [
                'notifications',
                'Notification preferences',
                'Settings → Notifications → desktop notification preferences',
              ],
            ] as const
          ).map(([key, label, path]) => (
            <li
              key={key}
              className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1.5 px-3 py-2"
            >
              <p className="min-w-0 flex-1 basis-48 font-mono text-xs text-ink-muted">
                {path}
              </p>
              <Button
                size="sm"
                disabled={busy || !canHandoff}
                onClick={() => handoff(key)}
              >
                {label} ↗
              </Button>
            </li>
          ))}
        </ul>
        <p className="text-xs leading-5 text-ink-muted">
          Notification changes remain in Orca. Mobile delivery uses its separate
          Settings → Mobile flow. Workbench has no notification subscription or
          test-send control.
        </p>
        {!canHandoff && (
          <p className="text-sm">
            Desktop handoff unavailable. Check Orca’s window status and
            reconnect.
          </p>
        )}
      </Card>
      <Card className="gap-3 p-4">
        <CardHeader>
          <CardTitle>Continue in Orca</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <p className="text-xs leading-5 text-ink-muted">
            These controls verify and activate this workspace, then show the
            next step. The destination panel opens in Orca by your choice.
          </p>
          <div className="flex flex-wrap gap-2">
            {(
              [
                ['mobile', 'Mobile companion'],
                ['ci', 'PR / CI checks'],
                ['links', 'Issues / PR links'],
              ] as const
            ).map(([key, label]) => (
              <Button
                key={key}
                size="sm"
                disabled={busy || !canHandoff}
                onClick={() => handoff(key)}
              >
                {label} ↗
              </Button>
            ))}
          </div>
        </CardContent>
        {!canHandoff && (
          <p className="text-sm">
            Desktop handoff unavailable. Check Orca’s window status and
            reconnect.
          </p>
        )}
      </Card>
    </section>
  )
}
