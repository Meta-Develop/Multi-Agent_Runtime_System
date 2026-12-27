import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  CircleDashed,
  FolderGit2,
  LayoutGrid,
  List,
  Loader2,
  RefreshCw,
  ShieldAlert,
  Users,
  Wrench,
  type LucideIcon,
} from 'lucide-react'
import { useContext, useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { OverviewContext } from '@/App'
import { planLabelForAccount, snapshotMatchesAccount } from '@/lib/quotaExpiry'
import { rememberedRun, runOutcome } from '@/lib/sessions'
import { accountDisplayName } from '@/components/AccountActions'
import AccountQuotaCard, { type QuotaView } from '@/components/AccountQuotaCard'
import PageHeader from '@/components/PageHeader'
import {
  alertVariants,
  Badge,
  Button,
  buttonVariants,
  Card,
  CardAction,
  CardContent,
  CardHeader,
  CardTitle,
  EmptyState,
} from '@/components/ui'
import { cn } from '@/lib/utils'
import {
  accountAuthorityState,
  listAccounts,
  listProviders,
  listQuota,
  type AccountAuthorityError,
  type AccountAuthorityState,
} from '@/lib/tauri'
import type {
  ProviderAccountList,
  ProviderDescriptor,
  ProviderQuotaList,
} from '@/types'

/** Per-account quota rows in list and grid views (`FR-5`, `NFR-8`). */
export default function Dashboard() {
  const [retryVersion, setRetryVersion] = useState(0)
  const [providers, setProviders] = useState<ProviderDescriptor[]>([])
  const [listings, setListings] = useState<ProviderAccountList[]>([])
  const [summaryErrors, setSummaryErrors] = useState<
    { source: string; cause: unknown }[]
  >([])
  const [summaryLoading, setSummaryLoading] = useState(true)
  const [quota, setQuota] = useState<ProviderQuotaList[]>([])
  const [quotaError, setQuotaError] = useState<unknown>(null)
  const [quotaLoading, setQuotaLoading] = useState(true)
  const [quotaView, setQuotaView] = useState<QuotaView>('grid')
  const [authority, setAuthority] = useState<AccountAuthorityState | null>(null)
  const [authorityLoading, setAuthorityLoading] = useState(true)
  const [authorityFailed, setAuthorityFailed] = useState(false)

  useEffect(() => {
    let cancelled = false
    setSummaryLoading(true)
    setQuotaLoading(true)
    setQuotaError(null)
    setAuthorityLoading(true)
    setAuthorityFailed(false)

    Promise.resolve()
      .then(accountAuthorityState)
      .then((value) => {
        if (!cancelled) setAuthority(value)
      })
      .catch(() => {
        if (!cancelled) setAuthorityFailed(true)
      })
      .finally(() => {
        if (!cancelled) setAuthorityLoading(false)
      })

    Promise.allSettled([
      Promise.resolve().then(listProviders),
      Promise.resolve().then(() => listAccounts()),
    ]).then(([providerResult, listingResult]) => {
      if (cancelled) return

      const failures: { source: string; cause: unknown }[] = []
      if (providerResult.status === 'fulfilled') {
        setProviders(providerResult.value)
      } else {
        failures.push({ source: 'providers', cause: providerResult.reason })
      }
      if (listingResult.status === 'fulfilled') {
        setListings(listingResult.value)
      } else {
        failures.push({ source: 'accounts', cause: listingResult.reason })
      }
      setSummaryErrors(failures)
      setSummaryLoading(false)
    })

    Promise.resolve()
      .then(listQuota)
      .then((nextQuota) => {
        if (cancelled) return
        setQuota(nextQuota)
      })
      .catch((cause: unknown) => {
        if (cancelled) return
        setQuotaError(cause)
      })
      .finally(() => {
        if (cancelled) return
        setQuotaLoading(false)
      })

    return () => {
      cancelled = true
    }
  }, [retryVersion])

  const rows = accountQuotaRows(providers, listings)
  const currentListings = summaryErrors.some(
    ({ source }) => source === 'accounts',
  )
    ? []
    : listings
  const currentQuota = quotaError === null ? quota : []
  const statusNotes = adapterStatusNotes(
    providers,
    currentListings,
    currentQuota,
  )
  if (
    !summaryLoading &&
    !summaryErrors.some(({ source }) => source === 'accounts')
  ) {
    for (const provider of providers) {
      if (!listings.some((item) => item.providerId === provider.id)) {
        statusNotes.push(
          `${provider.displayName}: account listing result missing; account availability is unverified.`,
        )
      }
    }
  }
  const authorityIssues = accountAuthorityIssues(
    currentListings,
    currentQuota,
    [
      ...summaryErrors,
      ...(quotaError === null ? [] : [{ source: 'quota', cause: quotaError }]),
    ],
  )
  const affectedProviders = [
    ...new Set(authorityIssues.flatMap((issue) => issue.providerIds)),
  ]
  const ordinarySummaryErrors = summaryErrors.filter(
    ({ cause }) => !isAuthorityError(cause),
  )
  const busy = summaryLoading || quotaLoading || authorityLoading
  const accountsVerified =
    providers.every((provider) => {
      const listing = listings.find((item) => item.providerId === provider.id)
      return (
        listing?.outcome.kind === 'listed' ||
        listing?.outcome.kind === 'listed-api-key-only'
      )
    }) && !summaryErrors.some(({ source }) => source === 'accounts')

  const authorityReady =
    authority?.state === 'ready' &&
    authorityIssues.length === 0 &&
    !authorityFailed
  const authorityTone: {
    Icon: LucideIcon
    variant: 'default' | 'ok' | 'warn' | 'danger'
  } =
    authorityLoading && authority === null
      ? { Icon: Loader2, variant: 'default' }
      : authorityReady
        ? { Icon: CheckCircle2, variant: 'ok' }
        : authorityFailed || authority?.state === 'unavailable'
          ? { Icon: ShieldAlert, variant: 'danger' }
          : authority?.state === 'setup-required'
            ? { Icon: Wrench, variant: 'warn' }
            : { Icon: AlertTriangle, variant: 'warn' }

  return (
    <>
      <PageHeader
        compact
        title="Overview"
        description="Workspace, account quota and the last observed session."
        actions={
          <>
            <Link
              className={buttonVariants({ variant: 'ghost', size: 'sm' })}
              to="/accounts"
            >
              <Users aria-hidden="true" />
              Open Accounts
            </Link>
            <Link
              className={buttonVariants({ variant: 'ghost', size: 'sm' })}
              to="/workbench"
            >
              <FolderGit2 aria-hidden="true" />
              Open Workbench
            </Link>
            <Button
              variant="primary"
              size="sm"
              disabled={busy}
              onClick={() => setRetryVersion((value) => value + 1)}
            >
              <RefreshCw
                aria-hidden="true"
                className={cn(busy && 'animate-spin')}
              />
              Refresh account summary
            </Button>
          </>
        }
      />
      <WorkOverview />
      <section
        className={cn(
          alertVariants({ variant: authorityTone.variant }),
          'mb-4 p-3.5',
        )}
        aria-labelledby="account-authority-heading"
      >
        <authorityTone.Icon
          aria-hidden="true"
          className={cn(
            authorityLoading && authority === null && 'animate-spin',
          )}
        />
        <h2
          id="account-authority-heading"
          className="col-start-2 text-[13px] leading-5 font-semibold"
        >
          Account authority
        </h2>
        <div className="col-start-2 grid justify-items-start gap-1.5 text-[13px] leading-5">
          <p role="status">
            {authorityLoading
              ? 'Checking account authority…'
              : authorityFailed
                ? 'Account authority state could not be checked. Open Settings and retry.'
                : authorityIssues.length > 0 && authority?.state === 'ready'
                  ? 'Account authority unavailable for some account operations.'
                  : (authority?.message ?? 'Account authority unavailable.')}
          </p>
          {affectedProviders.length > 0 && (
            <p className="text-ink-muted">
              Affected providers ({affectedProviders.length}):{' '}
              {affectedProviders
                .map((id) => providerName(providers, id))
                .join(', ')}
              . Account and quota availability may be unverified.
            </p>
          )}
          {(authorityFailed ||
            authority?.state !== 'ready' ||
            authorityIssues.length > 0) && (
            <p className="text-ink-muted">
              Open{' '}
              <Link
                className="rounded-sm font-medium text-ink underline underline-offset-2"
                to="/settings"
              >
                Settings → Account authority
              </Link>
              . Ask the operator to configure or restore the genuine managed
              authority, then retry.
            </p>
          )}
          {(authority !== null || authorityIssues.length > 0) && (
            <details className="text-xs text-ink-muted">
              <summary className="cursor-pointer rounded-sm font-medium select-none hover:text-ink">
                Account authority technical details
              </summary>
              {authority !== null && (
                <p className="mt-2 tabular-nums">
                  Last completed check {authority.checkGeneration}:{' '}
                  {authority.state}.
                </p>
              )}
              <ul className="mt-2 space-y-2">
                {authorityIssues.map((issue) => (
                  <li className="break-words" key={issue.key}>
                    {issue.sources.join(', ')}
                    {issue.providerIds.length > 0 &&
                      ` — ${issue.providerIds.map((id) => providerName(providers, id)).join(', ')}`}
                    : account-authority-unavailable
                    {issue.state && ` (${issue.state})`}. {issue.message}
                    {issue.path !== null && (
                      <span className="fs-path"> {issue.path}</span>
                    )}
                  </li>
                ))}
              </ul>
            </details>
          )}
          <Button
            size="sm"
            className="mt-1.5"
            disabled={busy}
            onClick={() => setRetryVersion((value) => value + 1)}
          >
            <RefreshCw aria-hidden="true" />
            Retry account authority
          </Button>
        </div>
      </section>
      {summaryLoading && (
        <p className="mb-4 text-[13px] text-ink-muted" role="status">
          Loading summary…
        </p>
      )}
      {ordinarySummaryErrors.length > 0 && (
        <p
          className="notice notice-danger mb-4 flex items-start gap-2"
          role="alert"
        >
          <AlertTriangle
            aria-hidden="true"
            className="mt-0.5 size-4 shrink-0 text-danger"
          />
          <span>
            Failed to load dashboard summary:{' '}
            {ordinarySummaryErrors
              .map(({ source, cause }) => `${source}: ${String(cause)}`)
              .join('; ')}
          </span>
        </p>
      )}
      {statusNotes.length > 0 && (
        <ul
          className="notice notice-warn mb-4 space-y-1"
          aria-label="Adapter status"
        >
          {statusNotes.map((note) => (
            <li key={note}>{note}</li>
          ))}
        </ul>
      )}
      {!summaryLoading &&
        providers.length === 0 &&
        !summaryErrors.some(({ source }) => source === 'providers') && (
          <p className="notice mb-4">
            No providers were returned. Retry the account summary or open
            Accounts to check setup.
          </p>
        )}

      <section className="mt-2" aria-labelledby="quota-heading">
        <div className="flex flex-wrap items-end justify-between gap-3">
          <div>
            <h2
              id="quota-heading"
              className="flex items-center gap-2 text-[15px] leading-6 font-semibold tracking-[-0.01em]"
            >
              Account quota
            </h2>
            <p className="mt-0.5 max-w-[42rem] text-[13px] leading-5 text-ink-muted">
              Provider selections below are independent of the workspace and
              session. Quota is a recorded observation, not a live balance.
            </p>
          </div>
          <div
            className="inline-flex items-center gap-0.5 rounded-[7px] border border-border-subtle bg-surface-sunken p-0.5"
            role="group"
            aria-label="Quota view"
          >
            <ViewButton
              icon={List}
              selected={quotaView === 'list'}
              onClick={() => setQuotaView('list')}
            >
              List
            </ViewButton>
            <ViewButton
              icon={LayoutGrid}
              selected={quotaView === 'grid'}
              onClick={() => setQuotaView('grid')}
            >
              Grid
            </ViewButton>
          </div>
        </div>

        {quotaLoading && (
          <p className="mt-4 text-[13px] text-ink-muted" role="status">
            Loading quota…
          </p>
        )}
        {!quotaLoading &&
          quotaError !== null &&
          !isAuthorityError(quotaError) &&
          rows.length === 0 && (
            <p
              className="notice notice-danger mt-4 flex items-start gap-2"
              role="alert"
            >
              <AlertTriangle
                aria-hidden="true"
                className="mt-0.5 size-4 shrink-0 text-danger"
              />
              <span>Quota collection failed: {String(quotaError)}</span>
            </p>
          )}
        {!summaryLoading && providers.length > 0 && rows.length === 0 && (
          <EmptyState
            className="mt-4"
            icon={accountsVerified ? Users : CircleDashed}
            title={accountsVerified ? 'No accounts yet' : 'Nothing to show yet'}
            description={
              accountsVerified
                ? 'No accounts are listed. Open Accounts to add or inspect an account, then refresh this summary.'
                : 'Account availability is unverified. Open Accounts to inspect provider results, then refresh this summary.'
            }
          />
        )}
        {!summaryLoading && rows.length > 0 && (
          <ul
            className={
              quotaView === 'grid'
                ? 'mt-3 grid gap-3 md:grid-cols-2 2xl:grid-cols-3'
                : 'mt-3 space-y-2'
            }
            aria-label={quotaView === 'grid' ? 'Quota grid' : 'Quota list'}
          >
            {rows.map((row) => {
              const result = quota.find(
                (candidate) => candidate.providerId === row.provider.id,
              )
              const providerRows = rows.filter(
                (candidate) => candidate.provider.id === row.provider.id,
              )
              const providerHasSelected = providerRows.some(
                (candidate) => candidate.isSelectedForLaunch,
              )
              return (
                <li key={row.key}>
                  <AccountQuotaCard
                    provider={row.provider}
                    accountId={row.accountId}
                    displayName={row.displayName}
                    isSelectedForLaunch={row.isSelectedForLaunch}
                    isActive={row.isActive}
                    planLabel={planLabelForAccount(
                      result,
                      row,
                      providerHasSelected,
                    )}
                    snapshots={snapshotsFor(
                      result,
                      row.accountId,
                      row.accountIncarnation,
                    )}
                    result={result}
                    requestError={
                      quotaError === null
                        ? null
                        : isAuthorityError(quotaError)
                          ? quotaError.message
                          : String(quotaError)
                    }
                    authorityFailureGrouped={
                      isAuthorityError(quotaError) ||
                      (quotaError === null &&
                        result?.outcome.kind === 'failed' &&
                        result.outcome.error.kind ===
                          'account-authority-unavailable')
                    }
                    loading={quotaLoading}
                    view={quotaView}
                  />
                </li>
              )
            })}
          </ul>
        )}
      </section>
    </>
  )
}

function WorkOverview() {
  const { workspace, session, evidence } = useContext(OverviewContext)
  const [saved] = useState(() => {
    try {
      return { run: rememberedRun(), failed: false }
    } catch {
      return { run: null, failed: true }
    }
  })
  const offeredRun = session?.run.run_id ?? saved.run
  const boundEvidence =
    session &&
    evidence &&
    evidence.runId === session.run.run_id &&
    evidence.attempt === session.run.attempt &&
    evidence.nativeRunId === (session.run.native_run_id ?? null)
      ? evidence
      : null
  const questions = boundEvidence?.questions
  const eligible =
    questions?.run_id === session?.run.run_id && questions?.available
      ? questions.questions?.filter(
          (question) => question.native_run_id === session?.run.native_run_id,
        )
      : undefined
  return (
    <div className="mb-4 grid min-w-0 gap-3 lg:grid-cols-2">
      <Card
        role="region"
        aria-labelledby="workspace-heading"
        className="flex-1 justify-between"
      >
        <CardHeader>
          <CardTitle id="workspace-heading">Selected workspace</CardTitle>
          <CardAction>
            <Badge variant={workspace ? 'ok' : 'secondary'}>
              {workspace ? 'In use' : 'None'}
            </Badge>
          </CardAction>
        </CardHeader>
        <CardContent className="flex-1">
          {workspace ? (
            <dl className="space-y-2.5 text-[13px]">
              <div>
                <dt className="text-xs text-ink-muted">Project</dt>
                <dd className="font-medium">{workspace.project.name}</dd>
              </div>
              <div>
                <dt className="text-xs text-ink-muted">Worktree</dt>
                <dd className="font-medium">
                  {workspace.tree.name} ·{' '}
                  {workspace.tree.branch ?? 'Detached HEAD'}
                </dd>
                <dd className="fs-path mt-0.5 text-xs text-ink-muted">
                  {workspace.tree.path}
                </dd>
              </div>
            </dl>
          ) : (
            <p className="text-[13px] leading-5 text-ink-muted">
              No workspace selected in this window. Open Workbench, connect to
              local Orca, and choose a project and worktree.
            </p>
          )}
          {workspace && (
            <p className="mt-3 text-xs text-ink-muted">
              Last selected in Workbench. Runtime activation is a separate
              action.
            </p>
          )}
        </CardContent>
        <div className="border-t border-border-subtle pt-3">
          <Link
            className="inline-flex items-center gap-1 rounded-sm text-[13px] font-medium text-ink-muted transition-colors hover:text-ink"
            to="/workbench"
          >
            Choose workspace in Workbench
            <ArrowRight aria-hidden="true" className="size-3.5" />
          </Link>
        </div>
      </Card>
      <Card
        role="region"
        aria-labelledby="session-heading"
        className="flex-1 justify-between"
      >
        <CardHeader>
          <CardTitle id="session-heading">Session progress</CardTitle>
          <CardAction>
            <Badge variant={session ? 'accent' : 'secondary'}>
              {session ? 'Observed' : 'No data'}
            </Badge>
          </CardAction>
        </CardHeader>
        <CardContent className="flex-1">
          {session ? (
            <>
              <p className="font-mono text-xs break-all text-ink-muted">
                {session.run.run_id}
              </p>
              <p className="mt-2 text-[13px] font-medium">
                {runOutcome(session.run)}
              </p>
              <p className="mt-2 text-[13px] tabular-nums">
                Attempt {session.run.attempt} ·{' '}
                {session.run.mars.lifecycle ?? session.run.state}. Assignment
                progress is not reported.
              </p>
              <p className="mt-2 text-xs text-ink-muted">
                {session.route} ·{' '}
                {session.run.freshness === 'saved_snapshot'
                  ? 'Saved service snapshot'
                  : session.run.freshness === 'refreshed'
                    ? 'Refreshed by service'
                    : 'Service freshness unknown'}
                . Last read in this window:{' '}
                <time dateTime={session.observedAt}>
                  {new Date(session.observedAt).toLocaleString()}
                </time>
                .{' '}
                {session.disconnected
                  ? 'Connection unavailable; reconnect to update.'
                  : 'Not refreshed on this page; open this run to update.'}
              </p>
              {session.run.observed_at != null && (
                <p className="mt-2 text-xs text-ink-muted">
                  Execution observed by service:{' '}
                  <time
                    dateTime={new Date(
                      session.run.observed_at * 1000,
                    ).toISOString()}
                  >
                    {new Date(session.run.observed_at * 1000).toLocaleString()}
                  </time>
                </p>
              )}
            </>
          ) : (
            <p className="text-[13px] leading-5 text-ink-muted">
              {offeredRun
                ? 'A run ID is saved; current progress has not been observed in this window.'
                : 'No session observed in this window. Open Sessions and connect a prepared route to inspect or start work.'}
            </p>
          )}
          <div className="mt-3 border-t border-border-subtle pt-3 text-[13px]">
            <h3 className="text-[11px] font-medium tracking-[0.05em] text-ink-muted uppercase">
              Outstanding questions
            </h3>
            {eligible && eligible.length > 0 ? (
              <ul className="mt-1.5 space-y-1">
                {eligible.map((question) => (
                  <li
                    className="break-words whitespace-pre-wrap"
                    key={question.question_id}
                  >
                    {question.prompt}
                  </li>
                ))}
              </ul>
            ) : (
              <p className="mt-1.5 text-ink-muted">
                {eligible
                  ? 'No eligible planning clarification reported for this attempt. Native agent questions remain unknown.'
                  : 'Unknown — load planning questions in this run’s Sessions view.'}
              </p>
            )}
            <h3 className="mt-4 text-[11px] font-medium tracking-[0.05em] text-ink-muted uppercase">
              Validation
            </h3>
            {boundEvidence?.preview ? (
              <p className="mt-1.5 break-words">
                Assignment {boundEvidence.preview.assignment_id}: candidate{' '}
                {boundEvidence.preview.candidate_validation_status}; native{' '}
                {boundEvidence.preview.native_validation_status ??
                  'not reported'}
                .
              </p>
            ) : (
              <p className="mt-1.5 text-ink-muted">
                Not reported — load an assignment preview in Sessions. Service
                completion does not establish validation.
              </p>
            )}
            {boundEvidence && (
              <p className="mt-2 text-xs text-ink-muted">
                Latest evidence read:{' '}
                <time dateTime={boundEvidence.observedAt}>
                  {new Date(boundEvidence.observedAt).toLocaleString()}
                </time>
                . Recheck before acting.
              </p>
            )}
          </div>
          {saved.failed && (
            <p className="notice notice-danger mt-3" role="alert">
              Saved run selection could not be read. Restore app storage and
              open Sessions for recovery.
            </p>
          )}
        </CardContent>
        <div className="border-t border-border-subtle pt-3">
          <Link
            className="inline-flex items-center gap-1 rounded-sm text-[13px] font-medium break-all text-ink-muted transition-colors hover:text-ink"
            to={
              offeredRun
                ? `/sessions?run=${encodeURIComponent(offeredRun)}`
                : '/sessions'
            }
          >
            {offeredRun ? `Open run ${offeredRun}` : 'Open Sessions'}
            <ArrowRight aria-hidden="true" className="size-3.5 shrink-0" />
          </Link>
        </div>
      </Card>
    </div>
  )
}

function ViewButton({
  icon: Icon,
  selected,
  onClick,
  children,
}: {
  icon: LucideIcon
  selected: boolean
  onClick: () => void
  children: string
}) {
  return (
    <button
      type="button"
      className={cn(
        'inline-flex h-6 items-center gap-1.5 rounded-[5px] border px-2.5 text-[13px] transition-[background-color,color,box-shadow] duration-120 focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-focus',
        selected
          ? 'border-border-subtle bg-surface-card font-medium text-ink shadow-xs'
          : 'border-transparent text-ink-muted hover:text-ink',
      )}
      aria-pressed={selected}
      onClick={onClick}
    >
      <Icon aria-hidden="true" className="size-3.5" />
      {children}
    </button>
  )
}

type AccountQuotaRow = {
  key: string
  provider: ProviderDescriptor
  accountId: string
  accountIncarnation?: string | null | undefined
  displayName: string
  isSelectedForLaunch: boolean
  isActive: boolean
}

function accountQuotaRows(
  providers: ProviderDescriptor[],
  listings: ProviderAccountList[],
): AccountQuotaRow[] {
  const rows: AccountQuotaRow[] = []
  for (const provider of providers) {
    const listing = listings.find((item) => item.providerId === provider.id)
    if (listing === undefined) continue
    for (const account of listing.accounts) {
      rows.push({
        key: `${provider.id}:${account.id}`,
        provider,
        accountId: account.id,
        accountIncarnation: account.accountIncarnation,
        displayName: accountDisplayName(account),
        isSelectedForLaunch: account.isSelectedForLaunch,
        isActive: account.isActive,
      })
    }
  }
  return rows
}

function snapshotsFor(
  result: ProviderQuotaList | undefined,
  accountId: string,
  accountIncarnation?: string | null,
): ProviderQuotaList['snapshots'] {
  if (result === undefined) return []
  return result.snapshots.filter((snapshot) =>
    snapshotMatchesAccount(snapshot, accountId, accountIncarnation),
  )
}

function adapterStatusNotes(
  providers: ProviderDescriptor[],
  listings: ProviderAccountList[],
  quota: ProviderQuotaList[],
): string[] {
  const notes: string[] = []
  for (const listing of listings) {
    const name = providerName(providers, listing.providerId)
    switch (listing.outcome.kind) {
      case 'failed':
        if (listing.outcome.error.kind === 'account-authority-unavailable')
          break
        notes.push(
          `${name}: account listing failed — ${listing.outcome.error.message}`,
        )
        break
      case 'listed-with-error':
        if (listing.outcome.error.kind === 'account-authority-unavailable')
          break
        notes.push(`${name}: ${listing.outcome.error.message}`)
        break
      case 'not-implemented':
        notes.push(
          `${name}: account listing is not implemented; account availability is unverified.`,
        )
        break
      default:
        break
    }
  }
  for (const result of quota) {
    if (result.outcome.kind !== 'failed') continue
    if (result.outcome.error.kind === 'account-authority-unavailable') continue
    const listing = listings.find(
      (item) => item.providerId === result.providerId,
    )
    if (listing !== undefined && listing.accounts.length > 0) continue
    notes.push(
      `${providerName(providers, result.providerId)}: quota collection failed — ${result.outcome.error.message}`,
    )
  }
  for (const provider of providers) {
    if (!provider.capabilities.includes('launch-tool')) continue
    const listing = listings.find((item) => item.providerId === provider.id)
    if (listing === undefined) continue
    const storedComplete = listing.accounts.filter(
      (account) => account.isStored && !account.isIncomplete,
    )
    if (storedComplete.length === 0) continue
    if (storedComplete.some((account) => account.isSelectedForLaunch)) continue
    notes.push(
      `${provider.displayName} has stored accounts but none is selected for app launch.`,
    )
  }
  return notes
}

function isAuthorityError(
  cause: unknown,
): cause is Pick<AccountAuthorityError, 'code' | 'state' | 'message'> {
  return (
    typeof cause === 'object' &&
    cause !== null &&
    'code' in cause &&
    cause.code === 'account-authority-unavailable' &&
    'message' in cause &&
    typeof cause.message === 'string' &&
    'state' in cause &&
    (cause.state === 'setup-required' ||
      cause.state === 'invalid-configuration' ||
      cause.state === 'unavailable')
  )
}

/** Group only typed authority failures; other adapter diagnostics stay independent. */
function accountAuthorityIssues(
  listings: ProviderAccountList[],
  quota: ProviderQuotaList[],
  requests: { source: string; cause: unknown }[],
) {
  const issues = new Map<
    string,
    {
      key: string
      message: string
      path: string | null
      state: AccountAuthorityError['state'] | undefined
      sources: string[]
      providerIds: string[]
    }
  >()
  function add(
    source: string,
    message: string,
    path: string | null,
    providerId?: string,
    state?: AccountAuthorityError['state'],
  ) {
    const key = JSON.stringify([message, path, state])
    let issue = issues.get(key)
    if (issue === undefined) {
      issue = { key, message, path, state, sources: [], providerIds: [] }
      issues.set(key, issue)
    }
    if (!issue.sources.includes(source)) issue.sources.push(source)
    if (providerId !== undefined && !issue.providerIds.includes(providerId)) {
      issue.providerIds.push(providerId)
    }
  }
  for (const { source, cause } of requests) {
    if (isAuthorityError(cause))
      add(source, cause.message, null, undefined, cause.state)
  }
  for (const listing of listings) {
    if (
      (listing.outcome.kind === 'failed' ||
        listing.outcome.kind === 'listed-with-error') &&
      listing.outcome.error.kind === 'account-authority-unavailable'
    ) {
      const { message, path } = listing.outcome.error
      add('account listing', message, path, listing.providerId)
    }
  }
  for (const result of quota) {
    if (
      result.outcome.kind === 'failed' &&
      result.outcome.error.kind === 'account-authority-unavailable'
    ) {
      const { message, path } = result.outcome.error
      add('quota collection', message, path, result.providerId)
    }
  }
  return [...issues.values()]
}

function providerName(
  providers: ProviderDescriptor[],
  providerId: string,
): string {
  return (
    providers.find((provider) => provider.id === providerId)?.displayName ??
    providerId
  )
}
