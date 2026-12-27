import {
  discoverSessionRoutes,
  runOutcome,
  sameSessionBinding,
  validSessionBinding,
} from '@/lib/sessions'
import type { RouteDiscovery, SessionBinding } from '@/lib/sessions'
import {
  ciReason,
  inboxWorkflow,
  rememberInboxRevision,
  rememberedInboxRevision,
  forgetInboxRevision,
} from '@/lib/tauri'
import type {
  InboxObservation,
  InboxRevision,
  PendingInboxRevision,
} from '@/lib/tauri'
import { useEffect, useRef, useState } from 'react'
import { Inbox, RefreshCw, Search } from 'lucide-react'
import {
  Alert,
  AlertDescription,
  Button,
  Card,
  CardAction,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
  Select,
} from '@/components/ui'
import { workbenchInbox } from '@/lib/tauri'
import type { WorkbenchProjectInbox } from '@/types/workbench'

export default function ProjectInbox({
  projectHandle,
  disabled,
}: {
  projectHandle: string
  disabled: boolean
}) {
  const [snapshot, setSnapshot] = useState<WorkbenchProjectInbox | null>(null)
  const [pending, setPending] = useState(false)
  const [failure, setFailure] = useState(false)
  const alive = useRef(true)
  const inFlight = useRef(false)
  useEffect(() => {
    alive.current = true
    return () => {
      alive.current = false
    }
  }, [])
  async function refresh() {
    if (inFlight.current) return
    inFlight.current = true
    setPending(true)
    setSnapshot(null)
    setFailure(false)
    try {
      const value = await workbenchInbox(projectHandle)
      if (alive.current) setSnapshot(value)
    } catch {
      if (alive.current) setFailure(true)
    } finally {
      inFlight.current = false
      if (alive.current) setPending(false)
    }
  }
  return (
    <Card role="region" aria-label="Project Inbox" className="gap-3 p-4">
      <CardHeader>
        <CardTitle>
          <Inbox className="size-4 text-ink-muted" aria-hidden />
          Project Inbox
        </CardTitle>
        <CardDescription className="text-xs">
          Stored GitHub and Linear references in this project’s local worktrees.
          Link only; attachment does not establish intake or a responsible
          worker.
        </CardDescription>
        <CardAction>
          <Button
            size="sm"
            disabled={disabled || pending}
            onClick={() => void refresh()}
          >
            <RefreshCw className={pending ? 'animate-spin' : undefined} />
            {pending ? 'Reading Inbox…' : 'Refresh Inbox'}
          </Button>
        </CardAction>
      </CardHeader>
      <CardContent className="space-y-2">
        {failure && (
          <Alert variant="danger" role="alert">
            <AlertDescription>
              Inbox unavailable. Refresh the project and reconnect to the pinned
              Orca runtime.
            </AlertDescription>
          </Alert>
        )}
        {!snapshot && !failure && !pending && (
          <p className="text-sm text-ink-muted">Inbox has not been read.</p>
        )}
        {snapshot && (
          <>
            <p className="tnum text-sm">
              {snapshot.worktrees} worktrees inspected · {snapshot.links.length}{' '}
              known links
            </p>
            <p className="tnum text-xs leading-5 text-ink-muted">
              Known actors: {snapshot.actors.working} working ·{' '}
              {snapshot.actors.blocked} blocked · {snapshot.actors.waiting}{' '}
              waiting · {snapshot.actors.done} done. Presence does not establish
              assignment ownership.
            </p>
            {snapshot.linksUnavailable > 0 && (
              <p role="status" className="text-xs text-warn">
                References unavailable for {snapshot.linksUnavailable}{' '}
                worktrees; the link count is incomplete.
              </p>
            )}
            {snapshot.actorsUnavailable > 0 && (
              <p role="status" className="text-xs text-warn">
                Actors unavailable for {snapshot.actorsUnavailable} worktrees;
                actor counts are incomplete.
              </p>
            )}
            {snapshot.links.length > 0 && (
              <ul className="divide-y divide-border-subtle rounded-control border border-border-subtle text-sm">
                {snapshot.links.map((link, index) => (
                  <li key={`${index}:${link.url}`} className="px-3 py-2">
                    <a
                      className="font-medium underline underline-offset-2"
                      href={link.url}
                      target="_blank"
                      rel="noreferrer"
                    >
                      {link.provider === 'github' ? 'GitHub' : 'Linear'}{' '}
                      {link.kind} {link.label}
                    </a>
                    {' · '}
                    <span className="font-mono text-xs text-ink-muted">
                      {link.worktree}
                    </span>
                    {' · Link only'}
                  </li>
                ))}
              </ul>
            )}
          </>
        )}
      </CardContent>
      <FailedCIInbox projectHandle={projectHandle} disabled={disabled} />
    </Card>
  )
}

export function FailedCIInbox({
  projectHandle,
  disabled,
}: {
  projectHandle: string
  disabled: boolean
}) {
  const [routes, setRoutes] = useState<RouteDiscovery | null>(null)
  const [route, setRoute] = useState('')
  const [observation, setObservation] = useState<InboxObservation | null>(null)
  const [revision, setRevision] = useState<InboxRevision | null>(null)
  const [binding, setBinding] = useState<SessionBinding | null>(null)
  const [submitted, setSubmitted] = useState<PendingInboxRevision | null>(null)
  const [refused, setRefused] = useState(false)
  const [reason, setReason] = useState('')
  const [pending, setPending] = useState(false)
  const inFlight = useRef(false)
  const generation = useRef(0)
  useEffect(() => {
    setObservation(null)
    setBinding(null)
    setSubmitted(null)
    setRevision(null)
    setRefused(false)
    return () => {
      generation.current += 1
    }
  }, [projectHandle, route])
  async function perform(operation: () => Promise<void>) {
    if (inFlight.current) return
    inFlight.current = true
    setPending(true)
    try {
      await operation()
    } finally {
      inFlight.current = false
      setPending(false)
    }
  }
  async function discover() {
    try {
      const value = await discoverSessionRoutes()
      setRoutes(value)
      setRoute(value.selected?.handle ?? '')
      setReason(value.routes.length ? '' : 'CI service routes unavailable.')
    } catch {
      setReason('CI service route discovery unavailable.')
    }
  }
  async function read() {
    const expected = generation.current
    setObservation(null)
    setBinding(null)
    setReason('')
    try {
      const value = await inboxWorkflow(
        projectHandle,
        { handle: route },
        { command: 'scan' },
      )
      if (expected !== generation.current) return
      if (!validSessionBinding(value.binding)) throw { code: 'unbound_request' }
      const saved = value.inbox ? rememberedInboxRevision(value.inbox) : null
      const original = submitted ?? saved
      if (original && !sameSessionBinding(original.binding, value.binding))
        throw { code: 'service_mismatch' }
      setSubmitted(original)
      setBinding(value.binding)
      setObservation(value.inbox ?? null)
      if (!value.inbox) setReason('Verified CI observation unavailable.')
    } catch (error) {
      if (expected === generation.current) setReason(ciReason(code(error)))
    }
  }
  async function request(observationId: string) {
    const expected = generation.current
    // Deterministic identity survives remount and lost responses. The backend
    // durably deduplicates before dispatch; clicks only reconcile that identity.
    setReason('')
    try {
      if (!observation) throw new Error('Missing workspace observation')
      const original = submitted ?? { observation_id: observationId, binding }
      if (
        !validSessionBinding(original.binding) ||
        !sameSessionBinding(original.binding, binding)
      )
        throw { code: 'unbound_request' }
      if (original.observation_id !== observationId)
        throw { code: 'service_mismatch' }
      rememberInboxRevision(observation, observationId, original.binding)
      setSubmitted({ observation_id: observationId, binding: original.binding })
      setRefused(false)
      const value = await inboxWorkflow(
        projectHandle,
        { handle: route },
        {
          command: 'revision',
          observation_id: observationId,
          request_id: observationId,
          binding: original.binding,
        },
      )
      if (expected !== generation.current) return
      if (value.inbox_revision) setRevision(value.inbox_revision)
      else
        setReason(
          'Revision dispatch unconfirmed. Reconcile the original request.',
        )
    } catch (error) {
      if (expected === generation.current) {
        const failure = code(error)
        setReason(ciReason(failure))
        setRefused(
          failure.startsWith('ci_') ||
            ['repository_mismatch', 'stale_project', 'stale_identity'].includes(
              failure,
            ),
        )
      }
    }
  }
  return (
    <div
      className="space-y-3 border-t border-border-subtle pt-3"
      aria-label="Failed CI revision"
    >
      <p className="text-xs leading-5 text-ink-muted">
        Read failed CI through the operator’s authenticated MARS service. Linear
        remains link only.
      </p>
      <div className="flex flex-wrap items-center gap-2">
        <Button
          size="sm"
          disabled={disabled || pending || submitted !== null}
          onClick={() => void perform(discover)}
        >
          <Search />
          Find CI service routes
        </Button>
        {routes && (
          <>
            <label className="flex items-center gap-2 text-xs font-medium text-ink-muted">
              CI service route
              <Select
                aria-label="CI service route"
                className="h-8 w-auto min-w-40 text-xs"
                value={route}
                disabled={pending || submitted !== null}
                onChange={(e) => {
                  setRoute(e.target.value)
                  setObservation(null)
                  setRevision(null)
                  setReason('')
                }}
              >
                <option value="">Choose a route</option>
                {routes.routes.map((r) => (
                  <option key={r.route.handle} value={r.route.handle}>
                    {r.label}
                  </option>
                ))}
              </Select>
            </label>
            <Button
              size="sm"
              disabled={disabled || pending || !route}
              onClick={() => void perform(read)}
            >
              <RefreshCw />
              Refresh CI checks
            </Button>
          </>
        )}
      </div>
      {pending && (
        <p role="status" className="text-sm text-ink-muted">
          Reading CI service…
        </p>
      )}
      {reason && (
        <Alert variant="warn" role="alert">
          <AlertDescription>{reason}</AlertDescription>
        </Alert>
      )}
      {!observation && (
        <div className="flex flex-wrap items-center justify-between gap-2">
          <p className="text-sm text-ink-muted">
            No verified failed check is bound to an owning run.
          </p>
          <Button size="sm" disabled title="Read verified failed checks first">
            Prepare revision
          </Button>
        </div>
      )}
      {observation && (
        <>
          <p className="font-mono text-xs">
            {observation.repository} · {observation.project_path}
          </p>
          {!observation.items.length && (
            <p className="text-sm text-ink-muted">
              No PRs in the read-only Inbox scan.
            </p>
          )}
          <ul className="divide-y divide-border-subtle rounded-control border border-border-subtle">
            {observation.items.map((item) => (
              <li
                key={item.pr}
                className="flex flex-wrap items-start justify-between gap-x-4 gap-y-2 px-3 py-2.5"
              >
                <div className="min-w-0 flex-1 basis-64 space-y-1 text-sm">
                  <p className="tnum font-medium">
                    PR #{item.pr}
                    {item.head_sha && (
                      <>
                        {' '}
                        · head{' '}
                        <code className="font-mono text-xs">
                          {item.head_sha}
                        </code>
                      </>
                    )}
                  </p>
                  {item.checks?.map((check) => (
                    <p key={check.id} className="tnum text-xs text-ink-muted">
                      Check #{check.id}: {check.conclusion}
                    </p>
                  ))}
                  {item.requestable ? (
                    <p className="tnum font-mono text-xs text-ink-muted">
                      Source {item.run_id} · native {item.native_run_id} ·
                      attempt {item.attempt} · assignment {item.assignment_id}
                    </p>
                  ) : (
                    <p className="text-xs text-ink-muted">
                      {ciReason(item.reason)}
                    </p>
                  )}
                </div>
                <Button
                  size="sm"
                  disabled={
                    disabled ||
                    pending ||
                    !item.requestable ||
                    !item.observation_id ||
                    !binding ||
                    (!!submitted &&
                      submitted.observation_id !== item.observation_id)
                  }
                  onClick={() =>
                    item.observation_id &&
                    void perform(() => request(item.observation_id!))
                  }
                >
                  {submitted && submitted.observation_id === item.observation_id
                    ? 'Reconcile revision request'
                    : 'Request revision'}
                </Button>
              </li>
            ))}
          </ul>
        </>
      )}
      <div className="flex flex-wrap items-center gap-2">
        {submitted &&
          observation &&
          !observation.items.some(
            (i) => i.observation_id === submitted.observation_id,
          ) && (
            <Button
              size="sm"
              disabled={disabled || pending || !route || !binding}
              onClick={() =>
                void perform(() => request(submitted.observation_id))
              }
            >
              Reconcile original revision request
            </Button>
          )}
        {(revision || refused) && observation && (
          <Button
            size="sm"
            variant="ghost"
            disabled={pending}
            onClick={() => {
              forgetInboxRevision(observation)
              setSubmitted(null)
              setRevision(null)
              setRefused(false)
            }}
          >
            Clear displayed request
          </Button>
        )}
      </div>
      {submitted && refused && (
        <p role="status" className="text-sm text-danger">
          Request refused; no new admission was dispatched.
        </p>
      )}
      {submitted && !revision && !refused && (
        <p role="status" className="text-sm text-warn">
          Revision request outcome unconfirmed. Reconcile the original request.
        </p>
      )}
      {revision && (
        <div
          role="status"
          className="space-y-1 rounded-control border border-border-subtle bg-surface-raised px-3 py-2 text-sm"
        >
          <p className="tnum font-medium">
            Revision submitted, acceptance unconfirmed · {revision.run.run_id}
          </p>
          <p className="tnum text-xs">
            {runOutcome(revision.run)} · attempt {revision.run.attempt} · native{' '}
            {revision.run.native_run_id ?? 'unconfirmed'}
          </p>
          <p className="text-xs">
            MARS lifecycle: {revision.run.mars.lifecycle ?? 'unavailable'}
          </p>
          <p className="text-xs text-ink-muted">
            Inspect this run in Sessions for candidate preview, exact validation
            and evidence-only review.
          </p>
        </div>
      )}
      <p className="text-xs leading-5 text-ink-muted">
        A submitted service request is separate from an accepted or reviewed
        revision. Normal admission, correction, validation and review gates
        retain their authority.
      </p>
    </div>
  )
}
function code(error: unknown): string {
  return typeof error === 'object' &&
    error !== null &&
    'code' in error &&
    typeof error.code === 'string'
    ? error.code
    : 'unavailable'
}
