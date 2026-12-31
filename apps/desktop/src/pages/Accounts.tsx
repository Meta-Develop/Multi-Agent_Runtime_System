import {
  CheckCircle2,
  Copy,
  Check,
  ExternalLink,
  Loader2,
  Plus,
  RefreshCw,
  RotateCcw,
  X,
} from 'lucide-react'
import {
  Fragment,
  useCallback,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type KeyboardEvent as ReactKeyboardEvent,
  type ReactElement,
  type ReactNode,
} from 'react'
import { useSearchParams } from 'react-router-dom'
import AccountActions, {
  Confirmation,
  accountDisplayName,
  type PendingKind,
} from '@/components/AccountActions'
import AddAccountForm from '@/components/AddAccountForm'
import InitialMark from '@/components/InitialMark'
import NotImplemented from '@/components/NotImplemented'
import PageHeader from '@/components/PageHeader'
import { MultiAccountUsage } from '@/components/ProviderUsagePanel'
import SelectedAccountObservation from '@/components/SelectedAccountObservation'
import { Badge, Button, Select } from '@/components/ui'
import {
  useAccountMutation,
  type CompletedAccountInfo,
  type Notice,
  type OAuthLoginSession,
  type PendingConfirmation,
} from '@/lib/accountMutation'
import { isActiveLoginState } from '@/lib/oauthLoginLifecycle'
import {
  isRetiredProvider,
  sortProvidersForAccounts,
} from '@/lib/providerOrdering'
import { listAccounts, listProviders } from '@/lib/tauri'
import type {
  Account,
  AuthKind,
  ProviderAccountList,
  ProviderCapability,
  ProviderDescriptor,
} from '@/types'

const CODEX_PROVIDER_ID = 'codex-cli'
const AUTO_REFRESH_MIN_INTERVAL_MS = 1500

type AccountsTab = 'credentials' | 'usage'

const ACCOUNTS_TABS: readonly { id: AccountsTab; label: string }[] = [
  { id: 'credentials', label: 'Credentials' },
  { id: 'usage', label: 'Usage' },
]

type AuthModalState =
  | {
      mode: 'add'
      providerId: string
      lastAccountId: string
    }
  | {
      mode: 'reauthenticate'
      providerId: string
      accountId: string
      accountName: string
      isIncomplete: boolean
    }

/**
 * Lists accounts from every adapter, grouped by provider. Empty, unfinished,
 * failed, listed-with-error, and API-key-only listings are distinct (`NFR-8`).
 * Add and in-place Retry/Re-auth appear when the adapter advertises them.
 * Activation is presented either as a legacy tool-wide switch or as selection
 * for an app-owned launch. Delete appears when the adapter advertises it and
 * the row is stored, including incomplete slots (`FR-1`, `NFR-8`).
 */
export default function Accounts() {
  const [params, setParams] = useSearchParams()
  const providerFilter = params.get('provider')
  const activeTab: AccountsTab =
    params.get('tab') === 'usage' ? 'usage' : 'credentials'
  const [providers, setProviders] = useState<ProviderDescriptor[]>([])
  const [listings, setListings] = useState<ProviderAccountList[]>([])
  const [error, setError] = useState<string | null>(null)
  const [loading, setLoading] = useState(true)
  const [refreshing, setRefreshing] = useState(false)
  const [modal, setModal] = useState<AuthModalState | null>(null)
  const [modalFocusCount, setModalFocusCount] = useState(0)
  const [modalAttempted, setModalAttempted] = useState(false)
  const [modalFailureDismissed, setModalFailureDismissed] = useState(false)
  const modalStartedCompletionIdRef = useRef(0)
  const modalPanelRef = useRef<HTMLDivElement | null>(null)
  const tabRefs = useRef<Record<AccountsTab, HTMLButtonElement | null>>({
    credentials: null,
    usage: null,
  })
  const listingInFlightRef = useRef(false)
  const lastRefreshAtRef = useRef(0)
  const {
    busy,
    notice,
    pending,
    oauth,
    lastCompletedAccount,
    clearLastCompletedAccount,
    listingEpoch,
    refreshListings,
    requestPending,
    cancelPending,
    runMutation,
    cancelOAuthLogin,
    checkOAuthLoginStatus,
    openOAuthAuthorization,
    openingAuthorization,
    setSuppressGlobalNotice,
  } = useAccountMutation()

  // Unconfirmed actions belong to this provider view. Leaving the page,
  // switching tabs, or changing the filter via Back/Forward must not hide
  // a pending confirmation.
  useEffect(() => {
    return () => cancelPending()
  }, [cancelPending, providerFilter, activeTab])

  useEffect(() => {
    let cancelled = false
    listingInFlightRef.current = true
    lastRefreshAtRef.current = Date.now()
    if (listingEpoch > 0) {
      setRefreshing(true)
    }
    Promise.all([listProviders(), listAccounts()])
      .then(([nextProviders, nextListings]) => {
        if (cancelled) return
        setProviders(nextProviders.filter((p) => !isRetiredProvider(p.id)))
        setListings(
          nextListings.filter((l) => !isRetiredProvider(l.providerId)),
        )
        setError(null)
      })
      .catch((cause: unknown) => {
        if (cancelled) return
        // A reload after a successful mutation must not blank a listing
        // the user can still act on. The page-level error is only for
        // the first look.
        if (listingEpoch === 0) {
          setError(String(cause))
        }
      })
      .finally(() => {
        if (cancelled) return
        listingInFlightRef.current = false
        setLoading(false)
        setRefreshing(false)
      })
    return () => {
      cancelled = true
    }
  }, [listingEpoch])

  const handleManualRefresh = useCallback(() => {
    if (listingInFlightRef.current) return
    refreshListings()
  }, [refreshListings])

  useEffect(() => {
    function maybeAutoRefresh() {
      if (listingInFlightRef.current) return
      const now = Date.now()
      if (now - lastRefreshAtRef.current < AUTO_REFRESH_MIN_INTERVAL_MS) {
        return
      }
      lastRefreshAtRef.current = now
      refreshListings()
    }
    function handleFocus() {
      maybeAutoRefresh()
    }
    function handleVisibilityChange() {
      if (document.visibilityState === 'visible') {
        maybeAutoRefresh()
      }
    }
    window.addEventListener('focus', handleFocus)
    document.addEventListener('visibilitychange', handleVisibilityChange)
    return () => {
      window.removeEventListener('focus', handleFocus)
      document.removeEventListener('visibilitychange', handleVisibilityChange)
    }
  }, [refreshListings])

  const sortedProviders = useMemo(
    () => sortProvidersForAccounts(providers, listings),
    [providers, listings],
  )
  const selected = sortedProviders.find((p) => p.id === providerFilter)
  const visibleProviders = selected ? [selected] : sortedProviders
  const providerNames = useMemo(
    () =>
      Object.fromEntries(
        providers.map((provider) => [provider.id, provider.displayName]),
      ),
    [providers],
  )

  function handleTabSelect(nextTab: AccountsTab) {
    if (nextTab === activeTab) return
    const next = new URLSearchParams(params)
    if (nextTab === 'usage') {
      next.set('tab', 'usage')
    } else {
      next.delete('tab')
    }
    setParams(next)
  }

  function handleTabKeyDown(
    event: ReactKeyboardEvent<HTMLButtonElement>,
    current: AccountsTab,
  ) {
    const index = ACCOUNTS_TABS.findIndex((tab) => tab.id === current)
    let nextIndex: number | null = null
    if (event.key === 'ArrowRight') {
      nextIndex = (index + 1) % ACCOUNTS_TABS.length
    } else if (event.key === 'ArrowLeft') {
      nextIndex = (index - 1 + ACCOUNTS_TABS.length) % ACCOUNTS_TABS.length
    } else if (event.key === 'Home') {
      nextIndex = 0
    } else if (event.key === 'End') {
      nextIndex = ACCOUNTS_TABS.length - 1
    }
    if (nextIndex === null) return
    event.preventDefault()
    const nextTab = ACCOUNTS_TABS[nextIndex]!.id
    handleTabSelect(nextTab)
    tabRefs.current[nextTab]?.focus()
  }
  const addableProviders = providers.filter(
    (provider) =>
      !isRetiredProvider(provider.id) && hasCapability(provider, 'add-account'),
  )
  const activeModalProvider =
    modal === null
      ? null
      : (addableProviders.find(
          (provider) => provider.id === modal.providerId,
        ) ??
        addableProviders[0] ??
        null)
  const cannotSwitch = visibleProviders.filter(
    (provider) =>
      !hasCapability(provider, 'switch-account') &&
      !hasCapability(provider, 'launch-tool'),
  )
  const fullCardProviders =
    selected !== undefined
      ? visibleProviders
      : visibleProviders.filter(
          (provider) =>
            !isCompactAvailableProvider(listingFor(listings, provider.id)),
        )
  const availableProviders =
    selected !== undefined
      ? []
      : visibleProviders.filter((provider) =>
          isCompactAvailableProvider(listingFor(listings, provider.id)),
        )

  const activeOAuthForModal =
    modal !== null &&
    activeModalProvider !== null &&
    oauth !== null &&
    oauth.providerId === activeModalProvider.id
      ? oauth
      : null

  const completedForModal =
    modal !== null &&
    activeModalProvider !== null &&
    lastCompletedAccount !== null &&
    lastCompletedAccount.providerId === activeModalProvider.id &&
    lastCompletedAccount.completionId > modalStartedCompletionIdRef.current
      ? lastCompletedAccount
      : null

  const isModalInProgress =
    activeOAuthForModal !== null &&
    (isActiveLoginState(activeOAuthForModal.lastState) ||
      activeOAuthForModal.pollStopped ||
      activeOAuthForModal.lastState === 'unknown')

  const isModalSuccess = !isModalInProgress && completedForModal !== null

  const isModalFailure =
    !isModalInProgress &&
    !isModalSuccess &&
    modalAttempted &&
    !modalFailureDismissed &&
    notice !== null &&
    notice.tone === 'failure'

  const showModalNotice =
    modal !== null &&
    activeModalProvider !== null &&
    (modalAttempted ||
      activeOAuthForModal !== null ||
      completedForModal !== null)

  useLayoutEffect(() => {
    setSuppressGlobalNotice(showModalNotice)
    return () => {
      setSuppressGlobalNotice(false)
    }
  }, [showModalNotice, setSuppressGlobalNotice])

  useEffect(() => {
    if (modal === null || modalFocusCount === 0) return
    const panel = modalPanelRef.current
    if (!panel) return
    const nameInput = panel.querySelector<HTMLInputElement>(
      'input[name="accountName"]',
    )
    if (nameInput && !nameInput.disabled) {
      nameInput.focus({ preventScroll: true })
    } else {
      panel.focus({ preventScroll: true })
    }
  }, [modal, modalFocusCount])

  useEffect(() => {
    if (modal === null) return
    function handleKeyDown(event: KeyboardEvent) {
      if (event.key === 'Escape' && !busy) {
        event.preventDefault()
        setModal(null)
        setModalAttempted(false)
        setModalFailureDismissed(false)
        clearLastCompletedAccount()
      }
    }
    window.addEventListener('keydown', handleKeyDown)
    return () => {
      window.removeEventListener('keydown', handleKeyDown)
    }
  }, [modal, busy, clearLastCompletedAccount])

  function closeModal() {
    if (busy) return
    setModal(null)
    setModalAttempted(false)
    setModalFailureDismissed(false)
    clearLastCompletedAccount()
  }

  function openAddPanel(preferredProviderId?: string) {
    const preferred =
      preferredProviderId !== undefined
        ? addableProviders.find((p) => p.id === preferredProviderId)
        : undefined
    const fallback =
      selected !== undefined && hasCapability(selected, 'add-account')
        ? selected
        : addableProviders[0]
    const target = preferred ?? fallback
    if (target === undefined) return
    modalStartedCompletionIdRef.current =
      lastCompletedAccount?.completionId ?? 0
    setModal({
      mode: 'add',
      providerId: target.id,
      lastAccountId: '',
    })
    setModalAttempted(oauth !== null && oauth.providerId === target.id)
    setModalFailureDismissed(false)
    setModalFocusCount((count) => count + 1)
  }

  function openReauthPanel(provider: ProviderDescriptor, account: Account) {
    if (busy) return
    const name = accountDisplayName(account)
    modalStartedCompletionIdRef.current =
      lastCompletedAccount?.completionId ?? 0
    setModal({
      mode: 'reauthenticate',
      providerId: provider.id,
      accountId: account.id,
      accountName: name,
      isIncomplete: account.isIncomplete,
    })
    setModalFailureDismissed(false)
    setModalFocusCount((count) => count + 1)

    // Single-method OAuth providers jump straight into Step 2 progress.
    // Codex CLI offers browser vs device-code choice in Step 1 first.
    if (provider.id !== CODEX_PROVIDER_ID) {
      setModalAttempted(true)
      void runMutation(
        'add',
        provider,
        account.id,
        account.id,
        'oauth',
        undefined,
        { reauthenticate: true },
      )
    } else {
      setModalAttempted(oauth !== null && oauth.providerId === provider.id)
    }
  }

  function handleConfirmPending() {
    if (pending === null) return
    const provider = providers.find((item) => item.id === pending.providerId)
    if (provider === undefined) {
      cancelPending()
      return
    }
    const listing = listingFor(listings, pending.providerId)
    const account = listing?.accounts.find(
      (item) => item.id === pending.accountId,
    )
    const accountName =
      account === undefined ? pending.accountId : accountDisplayName(account)
    void runMutation(
      pending.kind,
      provider,
      pending.accountId,
      accountName,
      pending.authKind ?? account?.authKind,
      pending.expectedIncarnation,
    )
  }

  const modalHeading =
    modal === null || activeModalProvider === null
      ? ''
      : modal.mode === 'reauthenticate'
        ? modal.isIncomplete
          ? `Finish sign-in: ${modal.accountName}`
          : `Re-authenticate: ${modal.accountName}`
        : `Add ${activeModalProvider.displayName} account`

  return (
    <>
      <PageHeader
        title="Accounts"
        description="Manage accounts, sign-in status, and quota across your coding agents."
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <Button
              variant="secondary"
              size="sm"
              disabled={loading || refreshing}
              onClick={handleManualRefresh}
            >
              <RefreshCw
                className={refreshing ? 'animate-spin' : undefined}
                aria-hidden="true"
              />
              Refresh
            </Button>
            {addableProviders.length > 0 && (
              <Button
                variant="primary"
                size="sm"
                disabled={loading || busy}
                aria-expanded={modal !== null}
                onClick={() => openAddPanel(selected?.id)}
              >
                <Plus aria-hidden="true" />
                Add account
              </Button>
            )}
          </div>
        }
      />
      {modal !== null && activeModalProvider !== null && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/40 p-4 backdrop-blur-[2px]"
          onMouseDown={(event) => {
            if (event.target === event.currentTarget) {
              closeModal()
            }
          }}
        >
          <div
            ref={modalPanelRef}
            tabIndex={-1}
            role="dialog"
            aria-modal="true"
            aria-labelledby="add-account-panel-heading"
            className="max-h-[min(42rem,90vh)] w-full max-w-lg overflow-y-auto rounded-[10px] border border-border-strong bg-surface-card p-5 text-ink shadow-sheet focus:outline-none"
            data-testid="top-add-account-panel"
          >
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-2.5">
                <InitialMark name={activeModalProvider.displayName} />
                <div>
                  <h2
                    id="add-account-panel-heading"
                    className="text-[15px] leading-6 font-semibold tracking-[-0.01em]"
                  >
                    {modalHeading}
                  </h2>
                  {modal.mode === 'reauthenticate' && (
                    <p className="text-xs text-ink-muted">
                      {activeModalProvider.displayName}
                    </p>
                  )}
                </div>
              </div>
              <Button
                variant="ghost"
                size="xs"
                disabled={busy}
                onClick={closeModal}
              >
                <X aria-hidden="true" />
                Close
              </Button>
            </div>

            {isModalInProgress && activeOAuthForModal !== null ? (
              <SignInProgressStep
                oauth={activeOAuthForModal}
                notice={notice}
                openingAuthorization={openingAuthorization}
                onOpenAuthorization={openOAuthAuthorization}
                onCancel={cancelOAuthLogin}
                onCheckStatus={checkOAuthLoginStatus}
              />
            ) : isModalSuccess && completedForModal !== null ? (
              <SignInSuccessStep
                completed={completedForModal}
                notice={notice}
                onDone={closeModal}
              />
            ) : isModalFailure && notice !== null ? (
              <SignInFailureStep
                message={notice.message}
                onTryAgain={() => {
                  setModalFailureDismissed(true)
                  setModalFocusCount((count) => count + 1)
                }}
                onClose={closeModal}
              />
            ) : (
              <>
                {modal.mode === 'add' && addableProviders.length > 1 && (
                  <label className="mt-4 flex flex-wrap items-center gap-3 text-[13px] font-medium">
                    Provider for new account
                    <Select
                      className="w-auto min-w-48"
                      value={activeModalProvider.id}
                      disabled={busy}
                      onChange={(event) => {
                        const nextProviderId = event.target.value
                        setModal({
                          mode: 'add',
                          providerId: nextProviderId,
                          lastAccountId: '',
                        })
                        setModalAttempted(
                          oauth !== null && oauth.providerId === nextProviderId,
                        )
                        setModalFailureDismissed(false)
                      }}
                    >
                      {addableProviders.map((provider) => (
                        <option key={provider.id} value={provider.id}>
                          {provider.displayName}
                        </option>
                      ))}
                    </Select>
                  </label>
                )}
                {modalAttempted &&
                  notice !== null &&
                  (notice.tone === 'progress' || notice.tone === 'success') && (
                    <p
                      role="status"
                      className="notice mt-4 bg-surface-raised text-ink-muted"
                    >
                      {notice.message}
                    </p>
                  )}
                <AddAccountForm
                  key={`${modal.mode}:${activeModalProvider.id}:${modal.mode === 'reauthenticate' ? modal.accountId : ''}`}
                  provider={activeModalProvider}
                  mode={modal.mode}
                  initialAccountId={
                    modal.mode === 'reauthenticate'
                      ? modal.accountId
                      : modal.lastAccountId
                  }
                  isIncomplete={
                    modal.mode === 'reauthenticate' ? modal.isIncomplete : false
                  }
                  disabled={busy}
                  onAdd={async (accountId, authKind, options) => {
                    if (modal.mode === 'add') {
                      setModal((current) =>
                        current !== null && current.mode === 'add'
                          ? { ...current, lastAccountId: accountId }
                          : current,
                      )
                    }
                    setModalAttempted(true)
                    setModalFailureDismissed(false)
                    return runMutation(
                      'add',
                      activeModalProvider,
                      accountId,
                      accountId,
                      authKind,
                      undefined,
                      options,
                    )
                  }}
                />
              </>
            )}
          </div>
        </div>
      )}
      {loading && (
        <p className="text-[13px] text-ink-muted" role="status">
          Loading accounts…
        </p>
      )}
      {error !== null && (
        <p className="notice notice-danger mb-4">
          Failed to load accounts: {error}
        </p>
      )}
      {!loading && error === null && (
        <div className="space-y-6" aria-busy={busy}>
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div
              role="tablist"
              aria-label="Accounts view"
              className="inline-flex rounded-control bg-ink/[0.05] p-0.5 text-[13px]"
            >
              {ACCOUNTS_TABS.map((tab) => {
                const isSelected = activeTab === tab.id
                return (
                  <button
                    key={tab.id}
                    ref={(node) => {
                      tabRefs.current[tab.id] = node
                    }}
                    type="button"
                    role="tab"
                    id={`accounts-tab-${tab.id}`}
                    aria-selected={isSelected}
                    aria-controls={`accounts-panel-${tab.id}`}
                    tabIndex={isSelected ? 0 : -1}
                    onClick={() => handleTabSelect(tab.id)}
                    onKeyDown={(event) => handleTabKeyDown(event, tab.id)}
                    className={
                      isSelected
                        ? 'rounded-[5px] bg-surface-card px-3 py-1.5 font-medium text-ink shadow-card'
                        : 'rounded-[5px] px-3 py-1.5 text-ink-muted hover:text-ink'
                    }
                  >
                    {tab.label}
                  </button>
                )
              })}
            </div>
            {providers.length > 1 && (
              <label className="flex items-center gap-3 text-[13px] font-medium">
                Provider
                <Select
                  className="w-auto min-w-44"
                  value={selected?.id ?? ''}
                  disabled={busy || pending !== null}
                  onChange={(event) => {
                    const next = new URLSearchParams(params)
                    if (event.target.value) {
                      next.set('provider', event.target.value)
                    } else {
                      next.delete('provider')
                    }
                    setParams(next)
                  }}
                >
                  <option value="">All providers</option>
                  {sortedProviders.map((provider) => (
                    <option key={provider.id} value={provider.id}>
                      {provider.displayName}
                    </option>
                  ))}
                </Select>
              </label>
            )}
          </div>
          {activeTab === 'credentials' ? (
            <div
              role="tabpanel"
              id="accounts-panel-credentials"
              aria-labelledby="accounts-tab-credentials"
              className="space-y-6"
            >
              {providers.length === 0 && (
                <p className="text-[13px] text-ink-muted">
                  No providers were returned.
                </p>
              )}
              {fullCardProviders.map((provider) => (
                <ProviderAccounts
                  key={`${provider.id}:${listingEpoch}`}
                  provider={provider}
                  listing={listingFor(listings, provider.id)}
                  busy={busy}
                  pending={
                    pending !== null && pending.providerId === provider.id
                      ? pending
                      : null
                  }
                  onOpenAdd={() => openAddPanel(provider.id)}
                  onReauthenticate={(account) =>
                    openReauthPanel(provider, account)
                  }
                  onRequest={(accountId, kind, authKind, expectedIncarnation) =>
                    requestPending({
                      providerId: provider.id,
                      accountId,
                      kind,
                      ...(authKind === undefined ? {} : { authKind }),
                      ...(expectedIncarnation ? { expectedIncarnation } : {}),
                    })
                  }
                  onCancelPending={cancelPending}
                  onConfirmPending={handleConfirmPending}
                />
              ))}
              {availableProviders.length > 0 && (
                <AvailableProvidersCard
                  providers={availableProviders}
                  busy={busy}
                  onOpenAdd={openAddPanel}
                />
              )}
              {cannotSwitch.length > 0 && (
                <NotImplemented requirement="FR-1">
                  {cannotSwitch
                    .map((provider) => provider.displayName)
                    .join(', ')}{' '}
                  cannot switch accounts yet. This page only lists what those
                  adapters can see.
                </NotImplemented>
              )}
            </div>
          ) : (
            <div
              role="tabpanel"
              id="accounts-panel-usage"
              aria-labelledby="accounts-tab-usage"
            >
              <MultiAccountUsage
                key={`${selected?.id ?? 'all'}:${listingEpoch}`}
                {...(selected !== undefined ? { providerId: selected.id } : {})}
                providerNames={providerNames}
                heading={
                  selected
                    ? `${selected.displayName} usage & selection`
                    : 'Account usage & selection'
                }
                description="Ranked by verified usage and reset timing. Auto is the default; pin one account to opt out."
                emptyMessage={
                  selected
                    ? `No ${selected.displayName} accounts connected yet. Switch to Credentials or click Add account to connect one.`
                    : 'No accounts connected yet. Switch to Credentials or click Add account to connect one.'
                }
              />
            </div>
          )}
        </div>
      )}
    </>
  )
}

function SignInProgressStep({
  oauth,
  notice,
  openingAuthorization,
  onOpenAuthorization,
  onCancel,
  onCheckStatus,
}: {
  oauth: OAuthLoginSession
  notice: Notice | null
  openingAuthorization: boolean
  onOpenAuthorization: () => void
  onCancel: () => void
  onCheckStatus: () => void
}) {
  const [copiedCode, setCopiedCode] = useState<string | null>(null)
  const copiedTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null)
  const active = isActiveLoginState(oauth.lastState)
  const activeUserCode =
    active && !oauth.cancelRequested ? oauth.userCode : null
  const copied = copiedCode !== null && copiedCode === activeUserCode
  const isErrorState =
    notice?.tone === 'failure' ||
    oauth.pollStopped ||
    oauth.lastState === 'unknown'

  useEffect(() => {
    return () => {
      if (copiedTimerRef.current !== null) {
        clearTimeout(copiedTimerRef.current)
        copiedTimerRef.current = null
      }
    }
  }, [])

  useEffect(() => {
    if (copiedCode !== null && copiedCode !== activeUserCode) {
      setCopiedCode(null)
      if (copiedTimerRef.current !== null) {
        clearTimeout(copiedTimerRef.current)
        copiedTimerRef.current = null
      }
    }
  }, [activeUserCode, copiedCode])

  async function handleCopyUserCode(code: string) {
    try {
      if (
        typeof navigator === 'undefined' ||
        navigator.clipboard?.writeText === undefined
      ) {
        return
      }
      await navigator.clipboard.writeText(code)
      setCopiedCode(code)
      if (copiedTimerRef.current !== null) {
        clearTimeout(copiedTimerRef.current)
      }
      copiedTimerRef.current = setTimeout(() => {
        copiedTimerRef.current = null
        setCopiedCode(null)
      }, 2000)
    } catch {
      // Clipboard writes may be blocked in restricted webviews or tests.
    }
  }

  return (
    <div className="mt-5 space-y-4" data-testid="oauth-progress-step">
      <div className="flex items-center gap-3">
        {!isErrorState && (
          <Loader2
            className="h-5 w-5 shrink-0 animate-spin text-ink"
            aria-hidden="true"
          />
        )}
        <div>
          <h3 className="text-[14px] font-semibold text-ink">
            {oauth.cancelRequested
              ? `Cancelling sign-in for ${oauth.accountId}…`
              : `Signing in to ${oauth.displayName} as ${oauth.accountId}`}
          </h3>
          {!isErrorState && !oauth.cancelRequested && (
            <p className="mt-0.5 text-xs text-ink-muted">
              {oauth.browserOpened
                ? `Finish signing in inside your browser to continue.`
                : 'Starting sign-in…'}
            </p>
          )}
        </div>
      </div>

      {notice !== null && (
        <p
          key={notice.message}
          role={notice.tone === 'failure' ? 'alert' : 'status'}
          className={
            notice.tone === 'failure'
              ? 'notice notice-danger text-danger'
              : 'notice bg-surface-raised text-ink-muted'
          }
        >
          {notice.message}
        </p>
      )}

      {activeUserCode !== null && (
        <div className="surface-well-item flex flex-col items-center gap-2.5 px-4 py-4 text-center">
          <p className="text-xs font-medium tracking-wide text-ink-muted uppercase">
            Verification code
          </p>
          <p
            data-testid="oauth-user-code"
            className="select-all font-mono text-2xl font-semibold tracking-[0.18em] text-ink"
          >
            {activeUserCode}
          </p>
          <Button
            type="button"
            variant="secondary"
            size="sm"
            onClick={() => {
              void handleCopyUserCode(activeUserCode)
            }}
          >
            {copied ? (
              <>
                <Check aria-hidden="true" />
                Copied
              </>
            ) : (
              <>
                <Copy aria-hidden="true" />
                Copy code
              </>
            )}
          </Button>
        </div>
      )}

      <div className="flex flex-wrap items-center gap-2 pt-1">
        {active && !oauth.cancelRequested && oauth.authorizationAvailable && (
          <Button
            type="button"
            variant="primary"
            disabled={openingAuthorization}
            aria-label={`Open ${oauth.displayName} sign-in`}
            onClick={onOpenAuthorization}
          >
            <ExternalLink aria-hidden="true" />
            Open browser again
          </Button>
        )}
        {active && !oauth.cancelRequested && (
          <Button type="button" variant="secondary" onClick={onCancel}>
            Cancel sign-in
          </Button>
        )}
        {(oauth.pollStopped || oauth.lastState === 'unknown') && (
          <Button type="button" variant="primary" onClick={onCheckStatus}>
            Check status
          </Button>
        )}
      </div>
    </div>
  )
}

function SignInSuccessStep({
  completed,
  notice,
  onDone,
}: {
  completed: CompletedAccountInfo
  notice: Notice | null
  onDone: () => void
}) {
  const headline =
    completed.authKind === 'api-key'
      ? `Imported credentials for ${completed.accountId}`
      : completed.reauthenticate
        ? `Re-authenticated ${completed.displayName} as ${completed.accountId}`
        : `Signed in to ${completed.displayName} as ${completed.accountId}`

  return (
    <div className="mt-5 space-y-4" data-testid="oauth-success-step">
      <div className="flex items-start gap-3 rounded-inner border border-ok/30 bg-ok/8 p-4">
        <CheckCircle2
          className="mt-0.5 h-5 w-5 shrink-0 text-ok"
          aria-hidden="true"
        />
        <div className="space-y-1">
          <h3 className="text-[14px] font-semibold text-ink">{headline}</h3>
          <p role="status" className="text-[13px] text-ink-muted">
            {notice?.message ??
              `${completed.accountId} is ready on ${completed.displayName}.`}
          </p>
        </div>
      </div>
      <div className="flex justify-end">
        <Button type="button" variant="primary" autoFocus onClick={onDone}>
          Done
        </Button>
      </div>
    </div>
  )
}

function SignInFailureStep({
  message,
  onTryAgain,
  onClose,
}: {
  message: string
  onTryAgain: () => void
  onClose: () => void
}) {
  return (
    <div className="mt-5 space-y-4" data-testid="oauth-failure-step">
      <p role="alert" className="notice notice-danger text-danger">
        {message}
      </p>
      <div className="flex flex-wrap items-center gap-2">
        <Button type="button" variant="primary" onClick={onTryAgain}>
          <RotateCcw aria-hidden="true" />
          Try again
        </Button>
        <Button type="button" variant="secondary" onClick={onClose}>
          Close
        </Button>
      </div>
    </div>
  )
}

function ProviderAccounts({
  provider,
  listing,
  busy,
  pending,
  onOpenAdd,
  onReauthenticate,
  onRequest,
  onCancelPending,
  onConfirmPending,
}: {
  provider: ProviderDescriptor
  listing: ProviderAccountList | undefined
  busy: boolean
  pending: PendingConfirmation | null
  onOpenAdd: () => void
  onReauthenticate: (account: Account) => void
  onRequest: (
    accountId: string,
    kind: PendingKind,
    authKind?: AuthKind,
    expectedIncarnation?: string | null,
  ) => void
  onCancelPending: () => void
  onConfirmPending: () => void
}) {
  const headingId = `accounts-heading-${provider.id}`
  const canAdd = hasCapability(provider, 'add-account')
  const canSwitch = hasCapability(provider, 'switch-account')
  const canLaunch = hasCapability(provider, 'launch-tool')
  const canDelete = hasCapability(provider, 'delete-account')
  const canOAuthReauth = canAdd && provider.authKinds.includes('oauth')
  const storedAccounts =
    listing?.accounts.filter((account) => account.isStored) ?? []
  const unstoredAccounts =
    listing?.accounts.filter((account) => !account.isStored) ?? []
  const selectedAccount = storedAccounts.find(
    (account) => account.isSelectedForLaunch && !account.isIncomplete,
  )
  const summaryBadge = accountSummaryBadge(listing)

  return (
    <section
      aria-labelledby={headingId}
      data-provider={provider.id}
      className="provider-block rounded-panel bg-surface-card p-4"
    >
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3">
          <InitialMark name={provider.displayName} />
          <div className="flex flex-wrap items-center gap-2">
            <h2
              id={headingId}
              className="text-[15px] leading-6 font-semibold tracking-[-0.01em]"
            >
              {provider.displayName}
            </h2>
            <Badge>{provider.vendor}</Badge>
            {summaryBadge !== null && (
              <span className={summaryBadge.className}>
                {summaryBadge.label}
              </span>
            )}
          </div>
        </div>
        {canAdd && (
          <Button
            variant="secondary"
            size="xs"
            disabled={busy}
            aria-label={`Add ${provider.displayName} account`}
            onClick={onOpenAdd}
          >
            <Plus aria-hidden="true" />
            Add account
          </Button>
        )}
      </div>
      {listingBody({
        headingId,
        listing,
        storedAccounts,
        provider,
        busy,
        pending,
        canSwitch,
        canLaunch,
        canOAuthReauth,
        canDelete,
        onRequest,
        onReauthenticate,
        onCancelPending,
        onConfirmPending,
      })}
      {unstoredAccounts.length > 0 &&
        listing !== undefined &&
        listing.outcome.kind !== 'failed' &&
        listing.outcome.kind !== 'not-implemented' && (
          <details className="mt-3 rounded-inner border border-border-subtle bg-surface-raised/50 px-3 py-2">
            <summary className="cursor-pointer text-xs font-medium text-ink-muted select-none">
              Local CLI session (read-only)
            </summary>
            <ul className="mt-2 space-y-1.5 text-xs text-ink-muted">
              {unstoredAccounts.map((account) => (
                <li
                  key={account.id}
                  className="flex flex-wrap items-center justify-between gap-2 border-t border-border-subtle pt-1.5 first:border-t-0 first:pt-0"
                >
                  <span className="font-medium text-ink">
                    {presentOrAbsent(account.label, 'No label')}
                  </span>
                  <span className="flex flex-wrap items-center gap-2">
                    <span>
                      {presentOrAbsent(
                        account.maskedIdentity,
                        'Not established',
                      )}
                    </span>
                    <span>{account.authKind}</span>
                    {account.isActive && (
                      <span className="chip chip-muted">Active in CLI</span>
                    )}
                  </span>
                </li>
              ))}
            </ul>
          </details>
        )}
      {selectedAccount !== undefined && (
        <details className="mt-3 rounded-inner border border-border-subtle bg-surface-raised/50 px-3 py-2">
          <summary className="cursor-pointer text-xs font-medium text-ink-muted select-none">
            Account details
          </summary>
          <SelectedAccountObservation
            key={selectedAccount.id}
            providerId={provider.id}
            accountId={selectedAccount.id}
            disabled={busy}
          />
        </details>
      )}
    </section>
  )
}

function accountSummaryBadge(
  listing: ProviderAccountList | undefined,
): { label: string; className: string } | null {
  if (
    listing === undefined ||
    listing.outcome.kind === 'failed' ||
    listing.outcome.kind === 'not-implemented'
  ) {
    return null
  }
  const stored = listing.accounts.filter((account) => account.isStored)
  const total = stored.length
  if (total === 0) {
    return { label: 'Not connected', className: 'chip chip-muted' }
  }
  const incompleteCount = stored.filter(
    (account) => account.isIncomplete,
  ).length
  const readyCount = total - incompleteCount
  if (incompleteCount > 0 && readyCount > 0) {
    return {
      label: `${readyCount} ready · ${incompleteCount} incomplete`,
      className: 'chip chip-warn',
    }
  }
  if (incompleteCount > 0) {
    return {
      label: `${incompleteCount} incomplete`,
      className: 'chip chip-warn',
    }
  }
  return { label: `${readyCount} ready`, className: 'chip chip-ok' }
}

function listingBody({
  headingId,
  listing,
  storedAccounts,
  provider,
  busy,
  pending,
  canSwitch,
  canLaunch,
  canOAuthReauth,
  canDelete,
  onRequest,
  onReauthenticate,
  onCancelPending,
  onConfirmPending,
}: {
  headingId: string
  listing: ProviderAccountList | undefined
  storedAccounts: Account[]
  provider: ProviderDescriptor
  busy: boolean
  pending: PendingConfirmation | null
  canSwitch: boolean
  canLaunch: boolean
  canOAuthReauth: boolean
  canDelete: boolean
  onRequest: (
    accountId: string,
    kind: PendingKind,
    authKind?: AuthKind,
    expectedIncarnation?: string | null,
  ) => void
  onReauthenticate: (account: Account) => void
  onCancelPending: () => void
  onConfirmPending: () => void
}): ReactElement {
  if (listing === undefined) {
    return (
      <p className="mt-3 text-[13px] text-ink-muted">
        No listing was returned for this provider.
      </p>
    )
  }

  const table = (accounts: Account[]) => (
    <AccountTable
      headingId={headingId}
      accounts={accounts}
      provider={provider}
      busy={busy}
      pending={pending}
      canSwitch={canSwitch}
      canLaunch={canLaunch}
      canOAuthReauth={canOAuthReauth}
      canDelete={canDelete}
      onRequest={onRequest}
      onReauthenticate={onReauthenticate}
      onCancelPending={onCancelPending}
      onConfirmPending={onConfirmPending}
    />
  )

  switch (listing.outcome.kind) {
    case 'listed':
      if (storedAccounts.length === 0) {
        return (
          <p className="mt-3 text-[13px] text-ink-muted">
            No accounts added yet.
          </p>
        )
      }
      return table(storedAccounts)
    case 'listed-api-key-only':
      if (storedAccounts.length === 0) {
        return (
          <LimitationNote>
            No stored API-key account is available. This listing does not
            include other auth kinds.
          </LimitationNote>
        )
      }
      return (
        <>
          {table(storedAccounts)}
          <LimitationNote>
            This adapter lists API-key accounts only.
          </LimitationNote>
        </>
      )
    case 'listed-with-error':
      return (
        <>
          <DamagedLiveFileNote
            provider={provider}
            message={listing.outcome.error.message}
            path={listing.outcome.error.path}
          />
          {storedAccounts.length > 0 ? (
            table(storedAccounts)
          ) : (
            <p className="mt-3 text-[13px] text-ink-muted">
              No stored copy is available to switch over the damaged file.
            </p>
          )}
        </>
      )
    case 'not-implemented':
      return (
        <LimitationNote>This adapter cannot list accounts yet.</LimitationNote>
      )
    case 'failed':
      return (
        <p className="notice notice-danger mt-3">
          Looking failed: {listing.outcome.error.message}
        </p>
      )
    default: {
      const _exhaustive: never = listing.outcome
      return _exhaustive
    }
  }
}

/**
 * A successful look that also found a damaged live login file. The
 * stored rows are the repair path (SPEC §7): switch one of them over
 * the file. This is the opposite of `failed`, which hides the table.
 */
function DamagedLiveFileNote({
  provider,
  message,
  path,
}: {
  provider: ProviderDescriptor
  message: string
  path: string | null
}) {
  return (
    <div className="notice notice-warn mt-3">
      <p>
        {provider.displayName}&apos;s own login file is damaged, so this
        application cannot tell which account the tool would use. Switching a
        stored copy over that file (behind a restorable backup) is the recovery
        path. This application will not rewrite a file it does not understand.
      </p>
      <p className="mt-2 text-ink-muted">{textWithPath(message, path)}</p>
    </div>
  )
}

function LimitationNote({ children }: { children: React.ReactNode }) {
  return (
    <div className="notice notice-empty mt-3">
      <p className="text-[13px]">{children}</p>
    </div>
  )
}

function AccountTable({
  headingId,
  accounts,
  provider,
  busy,
  pending,
  canSwitch,
  canLaunch,
  canOAuthReauth,
  canDelete,
  onRequest,
  onReauthenticate,
  onCancelPending,
  onConfirmPending,
}: {
  headingId: string
  accounts: Account[]
  provider: ProviderDescriptor
  busy: boolean
  pending: PendingConfirmation | null
  canSwitch: boolean
  canLaunch: boolean
  canOAuthReauth: boolean
  canDelete: boolean
  onRequest: (
    accountId: string,
    kind: PendingKind,
    authKind?: AuthKind,
    expectedIncarnation?: string | null,
  ) => void
  onReauthenticate: (account: Account) => void
  onCancelPending: () => void
  onConfirmPending: () => void
}) {
  const activeKnown = accounts.some((account) => account.isActive)
  const showExpires = accounts.some(hasExpiry)
  const canLegacyConfigSwitch = canSwitch && !canLaunch
  const rowCanReauth = (account: Account) =>
    canOAuthReauth &&
    account.isStored &&
    (account.isIncomplete || account.authKind === 'oauth')
  const showActions = accounts.some(
    (account) =>
      (canLegacyConfigSwitch && account.isStored && !account.isIncomplete) ||
      rowCanReauth(account) ||
      (canDelete && account.isStored),
  )
  const columnCount = 3 + (showExpires ? 1 : 0) + (showActions ? 1 : 0)

  return (
    <div className="table-frame mt-3 w-0 min-w-full overflow-x-auto">
      <table
        className="accounts-table text-left text-[13px]"
        aria-labelledby={headingId}
      >
        <colgroup>
          <col className="col-label" />
          <col className="col-identity" />
          <col className="col-status" />
          {showExpires && <col className="col-expires" />}
          {showActions && <col className="col-actions" />}
        </colgroup>
        <thead className="text-[11px] font-medium tracking-[0.05em] text-ink-muted uppercase">
          <tr>
            <th scope="col" className="py-2 pr-3 pl-3">
              Account
            </th>
            <th scope="col" className="py-2 pr-3">
              Identity
            </th>
            <th
              scope="col"
              className={showExpires || showActions ? 'py-2 pr-3' : 'py-2'}
            >
              Status
            </th>
            {showExpires && (
              <th scope="col" className={showActions ? 'py-2 pr-3' : 'py-2'}>
                Expires
              </th>
            )}
            {showActions && (
              <th scope="col" className="py-2">
                Actions
              </th>
            )}
          </tr>
        </thead>
        <tbody>
          {accounts.map((account) => {
            const labelId = `${headingId}-label-${account.id}`
            const rowId = `${headingId}-row-${account.id}`
            const confirmId = `${headingId}-confirm-${account.id}`
            const confirmRowId = `${headingId}-confirm-row-${account.id}`
            const isPending =
              pending !== null && pending.accountId === account.id
            const pendingKind = isPending ? pending.kind : null

            return (
              <Fragment key={account.id}>
                <tr
                  id={rowId}
                  className={accountRowClass(account.isActive)}
                  aria-owns={isPending ? confirmRowId : undefined}
                  aria-describedby={isPending ? confirmId : undefined}
                >
                  <th
                    id={labelId}
                    scope="row"
                    className="py-2 pr-3 pl-3 text-left font-medium"
                    title={
                      account.label.trim() === '' ? undefined : account.label
                    }
                  >
                    {presentOrAbsent(account.label, 'No label')}
                  </th>
                  <td className="py-2 pr-3 text-ink-muted">
                    {account.isIncomplete
                      ? 'No usable credential'
                      : presentOrAbsent(
                          account.maskedIdentity,
                          'Not established',
                        )}
                  </td>
                  <td
                    className={
                      showExpires || showActions
                        ? 'py-2 pr-3 whitespace-nowrap'
                        : 'py-2 whitespace-nowrap'
                    }
                  >
                    {statusCell(account, activeKnown)}
                  </td>
                  {showExpires && (
                    <td
                      className={
                        showActions
                          ? 'py-2 pr-3 text-ink-muted'
                          : 'py-2 text-ink-muted'
                      }
                    >
                      {formatExpiry(account.expiresAt)}
                    </td>
                  )}
                  {showActions && (
                    <td className="py-2 whitespace-nowrap">
                      {pendingKind === null && (
                        <AccountActions
                          account={account}
                          canSwitch={
                            canLegacyConfigSwitch &&
                            account.isStored &&
                            !account.isIncomplete
                          }
                          canReauthenticate={rowCanReauth(account)}
                          isIncomplete={account.isIncomplete}
                          canDelete={canDelete && account.isStored}
                          forgetsMetadataOnly={retainsVendorHome(
                            provider,
                            account,
                          )}
                          disabled={busy}
                          onRequest={(kind) =>
                            onRequest(
                              account.id,
                              kind,
                              account.authKind,
                              account.accountIncarnation,
                            )
                          }
                          onReauthenticate={() => onReauthenticate(account)}
                        />
                      )}
                    </td>
                  )}
                </tr>
                {pendingKind !== null && pending !== null && (
                  <tr
                    id={confirmRowId}
                    className="border-t border-border-subtle bg-surface-raised"
                  >
                    <td
                      colSpan={columnCount}
                      headers={labelId}
                      className="py-3 pr-4 pl-3"
                    >
                      <Confirmation
                        id={confirmId}
                        confirmDanger={pendingKind === 'delete'}
                        label={
                          pendingKind === 'switch'
                            ? `Confirm switch to ${accountDisplayName(account)}`
                            : retainsVendorHome(provider, account)
                              ? `Confirm forgetting ${accountDisplayName(account)}`
                              : `Confirm deletion of ${accountDisplayName(account)}`
                        }
                        confirmLabel={
                          pendingKind === 'switch'
                            ? `Confirm switch to ${accountDisplayName(account)}`
                            : retainsVendorHome(provider, account)
                              ? `Confirm forgetting ${accountDisplayName(account)}`
                              : `Confirm deletion of ${accountDisplayName(account)}`
                        }
                        cancelLabel={
                          pendingKind === 'switch'
                            ? 'Cancel switch'
                            : retainsVendorHome(provider, account)
                              ? 'Cancel forgetting'
                              : 'Cancel deletion'
                        }
                        disabled={busy}
                        onCancel={onCancelPending}
                        onConfirm={onConfirmPending}
                      >
                        {pendingKind === 'switch' ? (
                          <>
                            Switch {provider.displayName} to{' '}
                            {accountDisplayName(account)}? This rewrites the
                            live tool config, behind a restorable backup.{' '}
                            {provider.displayName} must not be running.
                          </>
                        ) : (
                          deleteConfirmation(provider, account)
                        )}
                      </Confirmation>
                    </td>
                  </tr>
                )}
              </Fragment>
            )
          })}
        </tbody>
      </table>
    </div>
  )
}

function isCompactAvailableProvider(
  listing: ProviderAccountList | undefined,
): boolean {
  if (listing === undefined || listing.outcome.kind !== 'listed') {
    return false
  }
  return listing.accounts.length === 0
}

function AvailableProvidersCard({
  providers,
  busy,
  onOpenAdd,
}: {
  providers: ProviderDescriptor[]
  busy: boolean
  onOpenAdd: (providerId: string) => void
}) {
  const headingId = 'accounts-available-providers-heading'
  return (
    <section
      aria-labelledby={headingId}
      className="rounded-panel bg-surface-card p-4"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2
          id={headingId}
          className="text-[14px] leading-6 font-semibold tracking-[-0.01em] text-ink"
        >
          Available providers ({providers.length})
        </h2>
        <span className="text-xs text-ink-muted">No accounts added yet</span>
      </div>
      <ul className="mt-3 divide-y divide-border-subtle">
        {providers.map((provider) => {
          const canAdd = hasCapability(provider, 'add-account')
          return (
            <li
              key={provider.id}
              data-provider={provider.id}
              className="flex flex-wrap items-center justify-between gap-3 py-2.5 first:pt-0 last:pb-0"
            >
              <div className="flex min-w-0 flex-wrap items-center gap-2.5">
                <InitialMark name={provider.displayName} />
                <span className="text-[13px] font-medium text-ink">
                  {provider.displayName}
                </span>
                <Badge>{provider.vendor}</Badge>
                {provider.installState === 'installed' ? (
                  <Badge variant="ok">Installed</Badge>
                ) : provider.installState === 'not-installed' ? (
                  <Badge variant="secondary">Not installed</Badge>
                ) : (
                  <Badge variant="warn">Unknown</Badge>
                )}
              </div>
              {canAdd && (
                <Button
                  variant="secondary"
                  size="xs"
                  disabled={busy}
                  aria-label={`Add ${provider.displayName} account`}
                  onClick={() => onOpenAdd(provider.id)}
                >
                  <Plus aria-hidden="true" />
                  Add account
                </Button>
              )}
            </li>
          )
        })}
      </ul>
    </section>
  )
}

function listingFor(
  listings: ProviderAccountList[],
  providerId: string,
): ProviderAccountList | undefined {
  return listings.find((listing) => listing.providerId === providerId)
}

function presentOrAbsent(
  value: string | null,
  absent: string,
): string | ReactElement {
  if (value === null || value.trim() === '') {
    return <span className="text-ink-muted">{absent}</span>
  }
  return value
}

function hasExpiry(account: Account): boolean {
  return account.expiresAt !== null && account.expiresAt.trim() !== ''
}

/**
 * Render an expiry for a person, not a log. Date and time sit on two
 * nowrap lines so the column is only as wide as the date. Unparseable
 * values are shown as the adapter produced them — they may not be
 * timestamps at all.
 */
function formatExpiry(value: string | null): ReactNode {
  if (value === null || value.trim() === '') {
    return <span className="text-ink-muted">Not established</span>
  }
  const parsed = Date.parse(value)
  if (Number.isNaN(parsed)) {
    return value
  }
  const date = new Date(parsed)
  const datePart = new Intl.DateTimeFormat(undefined, {
    dateStyle: 'medium',
  }).format(date)
  const timePart = new Intl.DateTimeFormat(undefined, {
    timeStyle: 'short',
  }).format(date)
  return (
    <time dateTime={value} title={value} className="expiry">
      <span>{datePart}</span>
      <span>{timePart}</span>
    </time>
  )
}

function accountRowClass(isActive: boolean): string {
  if (isActive) {
    return 'is-active border-t border-border-subtle'
  }
  return 'border-t border-border-subtle'
}

/**
 * Incomplete is a structural fact about the stored directory, not a
 * missing active-account probe. Say that first with an unmistakable warning
 * pill and short inline hint. Complete rows show Active or Ready so the user
 * can scan status at a glance.
 */
function statusCell(account: Account, activeKnown: boolean): ReactNode {
  if (account.isIncomplete) {
    const detail = 'Incomplete — sign-in pending or not completed'
    return (
      <span className="inline-flex flex-wrap items-center gap-1.5">
        <span className="chip chip-warn" title={detail}>
          Incomplete
        </span>
        {account.authKind !== 'unknown' && <Badge>{account.authKind}</Badge>}
        <span className="text-xs text-ink-muted">Sign-in not finished</span>
      </span>
    )
  }
  return (
    <span className="inline-flex flex-wrap items-center gap-1.5">
      {activeKnown && account.isActive ? (
        <span className="chip chip-ok">Active</span>
      ) : (
        <span className="chip chip-ok">Ready</span>
      )}
      {account.authKind !== 'unknown' && <Badge>{account.authKind}</Badge>}
    </span>
  )
}

function deleteConfirmation(
  provider: ProviderDescriptor,
  account: Account,
): ReactNode {
  const name = accountDisplayName(account)
  if (retainsVendorHome(provider, account)) {
    return (
      <>
        Forget {name} from this application&apos;s metadata? The vendor-written
        isolated home and credential deliberately remain on disk. This does not
        sign out {provider.displayName} or destroy its credential.
      </>
    )
  }
  return (
    <>
      Forget this application&apos;s stored copy of {name}?{' '}
      {provider.displayName} is not signed out, and its own files are left
      untouched.
    </>
  )
}

/** Embed a filesystem path as a path, not as wrapping prose. */
function textWithPath(message: string, path: string | null): ReactNode {
  if (path === null || path === '' || !message.includes(path)) {
    return message
  }
  const pieces = message.split(path)
  return pieces.map((piece, index) => (
    <Fragment key={index}>
      {index > 0 && <code className="fs-path">{path}</code>}
      {piece}
    </Fragment>
  ))
}

function hasCapability(
  provider: ProviderDescriptor,
  capability: ProviderCapability,
): boolean {
  return provider.capabilities.includes(capability)
}

function retainsVendorHome(
  provider: ProviderDescriptor,
  account: Account,
): boolean {
  return (
    provider.id === 'grok-cli' ||
    provider.id === 'antigravity-cli' ||
    provider.id === 'deepseek-cli' ||
    provider.id === 'opencode-cli' ||
    (provider.id === 'vibe-cli' && account.authKind === 'oauth') ||
    (provider.id === 'github-copilot' && account.authKind === 'oauth')
  )
}
