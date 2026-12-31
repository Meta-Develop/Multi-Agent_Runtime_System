import { AlertTriangle, ArrowRight, RefreshCw, Users } from 'lucide-react'
import { useCallback, useContext, useEffect, useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import { OverviewContext } from '@/App'
import { isRetiredProvider } from '@/lib/providerOrdering'
import { rememberedRun, runOutcome } from '@/lib/sessions'
import AccountAuthorityNotice, {
  type AccountAuthorityIssue,
} from '@/components/AccountAuthorityNotice'
import PageHeader from '@/components/PageHeader'
import { MultiAccountUsage } from '@/components/ProviderUsagePanel'
import RequiredEnvironmentBanner from '@/components/RequiredEnvironmentBanner'
import {
  Badge,
  Button,
  buttonVariants,
  Card,
  CardAction,
  CardContent,
  CardHeader,
  CardTitle,
} from '@/components/ui'
import { cn } from '@/lib/utils'
import {
  accountAuthorityState,
  listAccounts,
  listDependencies,
  listProviders,
  type AccountAuthorityError,
  type AccountAuthorityState,
} from '@/lib/tauri'
import type {
  DependencyStatus,
  ProviderAccountList,
  ProviderDescriptor,
} from '@/types'

/** Overview page: session progress, credential store status, and canonical multi-account usage. */
export default function Dashboard() {
  const [retryVersion, setRetryVersion] = useState(0)
  const [providers, setProviders] = useState<ProviderDescriptor[]>([])
  const [listings, setListings] = useState<ProviderAccountList[]>([])
  const [summaryErrors, setSummaryErrors] = useState<
    { source: string; cause: unknown }[]
  >([])
  const [summaryLoading, setSummaryLoading] = useState(true)
  const [authority, setAuthority] = useState<AccountAuthorityState | null>(null)
  const [authorityLoading, setAuthorityLoading] = useState(true)
  const [authorityFailed, setAuthorityFailed] = useState(false)
  const [dependencies, setDependencies] = useState<DependencyStatus[] | null>(
    null,
  )
  const mounted = useRef(true)
  const dependencyCheck = useRef(0)

  const refreshDependencies = useCallback(async () => {
    let fetchDependencies: typeof listDependencies | undefined
    try {
      fetchDependencies = listDependencies
    } catch {
      fetchDependencies = undefined
    }
    if (typeof fetchDependencies !== 'function') {
      setDependencies(null)
      return
    }
    const generation = ++dependencyCheck.current
    const result = await Promise.resolve()
      .then(fetchDependencies)
      .catch(() => null)
    if (!mounted.current || generation !== dependencyCheck.current) return
    setDependencies(
      Array.isArray(result)
        ? result.filter((dep) => !isRetiredProvider(dep.id))
        : null,
    )
  }, [])

  useEffect(() => {
    mounted.current = true
    return () => {
      mounted.current = false
    }
  }, [])

  useEffect(() => {
    let cancelled = false
    setSummaryLoading(true)
    setAuthorityLoading(true)
    setAuthorityFailed(false)
    void refreshDependencies()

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
        setProviders(
          providerResult.value.filter(
            (provider) => !isRetiredProvider(provider.id),
          ),
        )
      } else {
        failures.push({ source: 'providers', cause: providerResult.reason })
      }
      if (listingResult.status === 'fulfilled') {
        setListings(
          listingResult.value.filter(
            (listing) => !isRetiredProvider(listing.providerId),
          ),
        )
      } else {
        failures.push({ source: 'accounts', cause: listingResult.reason })
      }
      setSummaryErrors(failures)
      setSummaryLoading(false)
    })

    return () => {
      cancelled = true
    }
  }, [refreshDependencies, retryVersion])

  const currentListings = summaryErrors.some(
    ({ source }) => source === 'accounts',
  )
    ? []
    : listings
  const statusNotes = adapterStatusNotes(providers, currentListings)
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
    providers,
    currentListings,
    summaryErrors,
  )
  const affectedProviderNames = [
    ...new Set(authorityIssues.flatMap((issue) => issue.providerNames)),
  ]
  const ordinarySummaryErrors = summaryErrors.filter(
    ({ cause }) => !isAuthorityError(cause),
  )
  const busy = summaryLoading || authorityLoading
  const accountsVerified =
    !summaryLoading &&
    providers.every((provider) => {
      const listing = listings.find((item) => item.providerId === provider.id)
      return (
        listing?.outcome.kind === 'listed' ||
        listing?.outcome.kind === 'listed-api-key-only'
      )
    }) &&
    !summaryErrors.some(({ source }) => source === 'accounts')

  const refreshSummary = () => setRetryVersion((value) => value + 1)

  return (
    <>
      <PageHeader
        compact
        title="Overview"
        description="Account quota and the last observed session."
        actions={
          <>
            <Link
              className={buttonVariants({ variant: 'ghost', size: 'sm' })}
              to="/accounts"
            >
              <Users aria-hidden="true" />
              Open Accounts
            </Link>
            <Button
              variant="primary"
              size="sm"
              disabled={busy}
              onClick={refreshSummary}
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
      <RequiredEnvironmentBanner
        dependencies={dependencies}
        onRefresh={refreshDependencies}
        showProvidersLink
        className="mb-4"
      />
      <WorkOverview />
      <AccountAuthorityNotice
        state={authority}
        loading={authorityLoading}
        failed={authorityFailed}
        issues={authorityIssues}
        affectedProviderNames={affectedProviderNames}
        showSettingsLink
        retryDisabled={busy}
        headingId="account-authority-heading"
        onRetry={refreshSummary}
      />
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

      <MultiAccountUsage
        key={retryVersion}
        providerNames={Object.fromEntries(
          providers.map((provider) => [provider.id, provider.displayName]),
        )}
        emptyMessage={
          summaryLoading || accountsVerified || providers.length === 0
            ? 'No registered accounts to rank yet. Add accounts on the Accounts page.'
            : 'Account availability is unverified. Open Accounts to inspect provider results, then refresh this summary.'
        }
      />
    </>
  )
}

function WorkOverview() {
  const { session, evidence } = useContext(OverviewContext)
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

  if (session === null) {
    return (
      <Card role="region" aria-labelledby="session-heading" className="mb-4">
        <CardContent className="flex flex-wrap items-center justify-between gap-3 py-3">
          <div className="min-w-0 space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <h2
                id="session-heading"
                className="text-[13px] leading-5 font-semibold"
              >
                Session progress
              </h2>
              <Badge variant="secondary">No data</Badge>
            </div>
            <p className="text-[13px] leading-5 text-ink-muted">
              {offeredRun
                ? 'A run ID is saved; current progress has not been observed in this window.'
                : 'No session observed in this window.'}
            </p>
            {saved.failed && (
              <p className="notice notice-danger mt-2" role="alert">
                Saved run selection could not be read. Restore app storage and
                open Sessions for recovery.
              </p>
            )}
          </div>
          <Link
            className="inline-flex items-center gap-1 rounded-[7px] px-2 py-1 text-[13px] font-medium break-all text-ink-muted transition-colors hover:bg-ink/[0.05] hover:text-ink"
            to={
              offeredRun
                ? `/sessions?run=${encodeURIComponent(offeredRun)}`
                : '/sessions'
            }
          >
            {offeredRun ? `Open run ${offeredRun}` : 'Open Sessions'}
            <ArrowRight aria-hidden="true" className="size-3.5 shrink-0" />
          </Link>
        </CardContent>
      </Card>
    )
  }

  return (
    <Card role="region" aria-labelledby="session-heading" className="mb-4">
      <CardHeader>
        <CardTitle id="session-heading">Session progress</CardTitle>
        <CardAction>
          <Badge variant="accent">Observed</Badge>
        </CardAction>
      </CardHeader>
      <CardContent className="flex-1">
        <p className="font-mono text-xs break-all text-ink-muted">
          {session.run.run_id}
        </p>
        <p className="mt-2 text-[13px] font-medium">
          {runOutcome(session.run)}
        </p>
        <p className="mt-2 text-[13px] tabular-nums">
          Attempt {session.run.attempt} ·{' '}
          {session.run.mars.lifecycle ?? session.run.state}. Assignment progress
          is not reported.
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
              dateTime={new Date(session.run.observed_at * 1000).toISOString()}
            >
              {new Date(session.run.observed_at * 1000).toLocaleString()}
            </time>
          </p>
        )}
        <div className="mt-3 surface-well p-3 text-[13px]">
          <h3 className="text-xs font-medium text-ink-muted">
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
          <h3 className="mt-4 text-xs font-medium text-ink-muted">
            Validation
          </h3>
          {boundEvidence?.preview ? (
            <p className="mt-1.5 break-words">
              Assignment {boundEvidence.preview.assignment_id}: candidate{' '}
              {boundEvidence.preview.candidate_validation_status}; native{' '}
              {boundEvidence.preview.native_validation_status ?? 'not reported'}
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
            Saved run selection could not be read. Restore app storage and open
            Sessions for recovery.
          </p>
        )}
      </CardContent>
      <div className="border-t border-border-subtle pt-3">
        <Link
          className="-ml-2 inline-flex items-center gap-1 rounded-[7px] px-2 py-1 text-[13px] font-medium break-all text-ink-muted transition-colors hover:bg-ink/[0.05] hover:text-ink"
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
  )
}

function adapterStatusNotes(
  providers: ProviderDescriptor[],
  listings: ProviderAccountList[],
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
  providers: ProviderDescriptor[],
  listings: ProviderAccountList[],
  requests: { source: string; cause: unknown }[],
): AccountAuthorityIssue[] {
  const issues = new Map<string, AccountAuthorityIssue>()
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
      issue = { key, message, path, state, sources: [], providerNames: [] }
      issues.set(key, issue)
    }
    if (!issue.sources.includes(source)) issue.sources.push(source)
    if (providerId !== undefined) {
      const name = providerName(providers, providerId)
      if (!issue.providerNames.includes(name)) {
        issue.providerNames.push(name)
      }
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
