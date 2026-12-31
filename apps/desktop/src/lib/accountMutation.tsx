import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from 'react'
import type { PendingKind } from '@/components/AccountActions'
import {
  OAUTH_LOGIN_POLL_INTERVAL_MS,
  oauthCancelledMessage,
  oauthFailedMessage,
  oauthPollErrorMessage,
  oauthProgressMessage,
  oauthReadyMessage,
  oauthUnknownMessage,
  hasLiveAuthorization,
  isActiveLoginState,
  newIdempotencyKey,
  shouldStopAutomaticPoll,
  statusMatchesSession,
} from '@/lib/oauthLoginLifecycle'
import {
  activateAccount,
  addAccount,
  deleteAccount,
  launchProvider,
  loginCancel,
  loginOpenAuthorization,
  loginStart,
  loginStatus,
} from '@/lib/tauri'
import type {
  AuthKind,
  LaunchOperationStatus,
  LoginState,
  LoginStatus,
  ProviderDescriptor,
} from '@/types'

export interface OAuthLoginOptions {
  deviceAuth?: boolean
  reauthenticate?: boolean
}

export interface CompletedAccountInfo {
  providerId: string
  accountId: string
  displayName: string
  reauthenticate: boolean
  authKind: AuthKind
  completionId: number
}

export interface OAuthLoginSession {
  providerId: string
  accountId: string
  displayName: string
  handle: string
  binding: LoginStatus['binding']
  idempotencyKey: string
  deviceAuth: boolean
  reauthenticate: boolean
  cancelRequested: boolean
  pollStopped: boolean
  lastState: LoginState
  authorizationAvailable: boolean
  browserOpened: boolean
  userCode: string | null
}

export interface PendingConfirmation {
  providerId: string
  accountId: string
  kind: PendingKind
  authKind?: AuthKind
  expectedIncarnation?: string
}

export interface Notice {
  tone: 'progress' | 'success' | 'failure'
  message: string
}

interface AccountMutationValue {
  busy: boolean
  remoteLaunches: LaunchOperationStatus[]
  updateRemoteLaunch: (status: LaunchOperationStatus) => void
  notice: Notice | null
  pending: PendingConfirmation | null
  oauth: OAuthLoginSession | null
  lastCompletedAccount: CompletedAccountInfo | null
  clearLastCompletedAccount: () => void
  /** Bumped after a mutation or manual/focus refresh so a mounted page re-fetches. */
  listingEpoch: number
  refreshListings: () => void
  requestPending: (pending: PendingConfirmation) => void
  cancelPending: () => void
  runMutation: (
    kind: PendingKind | 'add',
    provider: ProviderDescriptor,
    accountId: string,
    accountName: string,
    authKind?: AuthKind,
    expectedIncarnation?: string,
    options?: OAuthLoginOptions,
  ) => Promise<boolean>
  runLaunch: (
    provider: ProviderDescriptor,
    accountName: string,
    expectedIncarnation?: string,
  ) => Promise<boolean>
  cancelOAuthLogin: () => void
  checkOAuthLoginStatus: () => void
  openOAuthAuthorization: () => void
  openingAuthorization: boolean
  setSuppressGlobalNotice: (suppressed: boolean) => void
}

const AccountMutationContext = createContext<AccountMutationValue | null>(null)

/**
 * Holds in-flight add/switch/delete across route changes. The Accounts
 * page unmounts when the sidebar is used; vendor sign-in can block for a
 * long time. OAuth uses the explicit core login lifecycle with
 * bounded status polling instead of blocking `add_account`.
 */
export function AccountMutationProvider({ children }: { children: ReactNode }) {
  const [remoteLaunches, setRemoteLaunches] = useState<LaunchOperationStatus[]>(
    [],
  )
  const updateRemoteLaunch = useCallback((status: LaunchOperationStatus) => {
    setRemoteLaunches((current) => [
      ...current.filter((item) => item.handle !== status.handle),
      status,
    ])
  }, [])
  const [busy, setBusy] = useState(false)
  const [notice, setNotice] = useState<Notice | null>(null)
  const [pending, setPending] = useState<PendingConfirmation | null>(null)
  const [oauth, setOAuth] = useState<OAuthLoginSession | null>(null)
  const [lastCompletedAccount, setLastCompletedAccount] =
    useState<CompletedAccountInfo | null>(null)
  const completionIdRef = useRef(0)
  const [listingEpoch, setListingEpoch] = useState(0)
  const [openingAuthorization, setOpeningAuthorization] = useState(false)
  const [suppressGlobalNotice, setSuppressGlobalNotice] = useState(false)
  const openingAuthorizationRef = useRef(false)
  const autoOpenedHandlesRef = useRef<Set<string>>(new Set())
  const busyRef = useRef(false)
  const oauthRef = useRef<OAuthLoginSession | null>(null)
  const idempotencyKeysRef = useRef<Map<string, string>>(new Map())
  const pollInFlightRef = useRef(false)
  const pollTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null)
  const pollGenerationRef = useRef(0)

  oauthRef.current = oauth

  const clearPollTimer = useCallback(() => {
    if (pollTimerRef.current !== null) {
      clearTimeout(pollTimerRef.current)
      pollTimerRef.current = null
    }
  }, [])

  const clearLastCompletedAccount = useCallback(() => {
    setLastCompletedAccount(null)
  }, [])

  const refreshListings = useCallback(() => {
    setListingEpoch((epoch) => epoch + 1)
  }, [])

  const clearIdempotencyKey = useCallback(
    (
      providerId: string,
      accountId: string,
      deviceAuth?: boolean,
      reauthenticate?: boolean,
    ) => {
      idempotencyKeysRef.current.delete(
        oauthIdempotencyMapKey(
          providerId,
          accountId,
          deviceAuth,
          reauthenticate,
        ),
      )
    },
    [],
  )

  const finishOAuthSession = useCallback(
    (
      providerId: string,
      accountId: string,
      handle?: string,
      deviceAuth?: boolean,
      reauthenticate?: boolean,
    ) => {
      clearPollTimer()
      pollGenerationRef.current += 1
      clearIdempotencyKey(providerId, accountId, deviceAuth, reauthenticate)
      if (handle !== undefined) {
        autoOpenedHandlesRef.current.delete(handle)
      } else {
        autoOpenedHandlesRef.current.clear()
      }
      oauthRef.current = null
      setOAuth(null)
      busyRef.current = false
      setBusy(false)
    },
    [clearIdempotencyKey, clearPollTimer],
  )

  const openAuthorizationForSession = useCallback(
    (session: OAuthLoginSession) => {
      if (
        session.cancelRequested ||
        !session.authorizationAvailable ||
        !isActiveLoginState(session.lastState) ||
        openingAuthorizationRef.current
      ) {
        return
      }
      const generation = pollGenerationRef.current
      const handle = session.handle
      openingAuthorizationRef.current = true
      setOpeningAuthorization(true)
      setNotice({
        tone: 'progress',
        message: `Opening ${session.displayName} sign-in in your browser…`,
      })
      void loginOpenAuthorization({
        handle: session.handle,
        binding: session.binding,
      })
        .then(() => {
          if (generation !== pollGenerationRef.current) return
          const current = oauthRef.current
          if (
            current === null ||
            current.handle !== handle ||
            current.cancelRequested ||
            !isActiveLoginState(current.lastState)
          )
            return
          const opened: OAuthLoginSession = {
            ...current,
            browserOpened: true,
          }
          oauthRef.current = opened
          setOAuth(opened)
          setNotice({
            tone: 'progress',
            message: oauthBrowserOpenedMessage(
              current.displayName,
              current.userCode,
            ),
          })
        })
        .catch(() => {
          if (generation !== pollGenerationRef.current) return
          const current = oauthRef.current
          if (
            current === null ||
            current.handle !== handle ||
            current.cancelRequested ||
            !isActiveLoginState(current.lastState)
          )
            return
          const failedOpen: OAuthLoginSession = {
            ...current,
            authorizationAvailable: false,
            pollStopped: true,
          }
          oauthRef.current = failedOpen
          setOAuth(failedOpen)
          clearPollTimer()
          setNotice({
            tone: 'failure',
            message: `Could not open current sign-in instructions for ${current.displayName}. Use Check status to retrieve the current login action.`,
          })
        })
        .finally(() => {
          openingAuthorizationRef.current = false
          setOpeningAuthorization(false)
        })
    },
    [clearPollTimer],
  )

  const applyOAuthStatus = useCallback(
    (status: LoginStatus, session: OAuthLoginSession) => {
      if (!statusMatchesSession(status, session.handle, session.binding)) {
        return
      }

      const nextUserCode =
        !session.cancelRequested && isActiveLoginState(status.state)
          ? (normalizeUserCode(status.authorization?.userCode) ??
            session.userCode)
          : null

      const nextSession: OAuthLoginSession = {
        ...session,
        lastState: status.state,
        authorizationAvailable:
          !session.cancelRequested && hasLiveAuthorization(status),
        userCode: nextUserCode,
      }
      oauthRef.current = nextSession
      setOAuth(nextSession)

      if (status.state === 'ready') {
        completionIdRef.current += 1
        setLastCompletedAccount({
          providerId: session.providerId,
          accountId: session.accountId,
          displayName: session.displayName,
          reauthenticate: session.reauthenticate,
          authKind: 'oauth',
          completionId: completionIdRef.current,
        })
        refreshListings()
        setNotice({
          tone: 'success',
          message: session.reauthenticate
            ? `Re-authenticated ${session.accountId} on ${session.displayName}. Nothing was activated automatically.`
            : oauthReadyMessage(session.accountId, session.displayName),
        })
        finishOAuthSession(
          session.providerId,
          session.accountId,
          session.handle,
          session.deviceAuth,
          session.reauthenticate,
        )
        return
      }

      if (status.state === 'cancelled') {
        refreshListings()
        setNotice({
          tone: 'success',
          message: oauthCancelledMessage(
            session.accountId,
            session.displayName,
          ),
        })
        finishOAuthSession(
          session.providerId,
          session.accountId,
          session.handle,
          session.deviceAuth,
          session.reauthenticate,
        )
        return
      }

      if (status.state === 'failed') {
        refreshListings()
        setNotice({
          tone: 'failure',
          message: oauthFailedMessage(
            session.accountId,
            session.displayName,
            status.failureReason,
          ),
        })
        finishOAuthSession(
          session.providerId,
          session.accountId,
          session.handle,
          session.deviceAuth,
          session.reauthenticate,
        )
        return
      }

      if (status.state === 'unknown') {
        const stoppedSession: OAuthLoginSession = {
          ...nextSession,
          pollStopped: true,
        }
        oauthRef.current = stoppedSession
        setOAuth(stoppedSession)
        busyRef.current = false
        setBusy(false)
        refreshListings()
        setNotice({
          tone: 'failure',
          message: oauthUnknownMessage(session.accountId, session.displayName),
        })
        return
      }

      if (
        nextSession.authorizationAvailable &&
        !nextSession.cancelRequested &&
        !openingAuthorizationRef.current &&
        !autoOpenedHandlesRef.current.has(nextSession.handle)
      ) {
        autoOpenedHandlesRef.current.add(nextSession.handle)
        openAuthorizationForSession(nextSession)
        return
      }

      if (
        openingAuthorizationRef.current &&
        !nextSession.cancelRequested &&
        isActiveLoginState(status.state)
      ) {
        setNotice({
          tone: 'progress',
          message: `Opening ${session.displayName} sign-in in your browser…`,
        })
        return
      }

      if (
        nextSession.browserOpened &&
        !nextSession.cancelRequested &&
        isActiveLoginState(status.state)
      ) {
        setNotice({
          tone: 'progress',
          message: oauthBrowserOpenedMessage(
            session.displayName,
            nextSession.userCode,
          ),
        })
        return
      }

      setNotice({
        tone: 'progress',
        message: oauthProgressMessage(
          session.accountId,
          session.displayName,
          status.state,
          session.cancelRequested,
        ),
      })
    },
    [finishOAuthSession, openAuthorizationForSession, refreshListings],
  )

  const runPollTick = useCallback(
    async (generation: number) => {
      if (generation !== pollGenerationRef.current) {
        return
      }
      const session = oauthRef.current
      if (session === null || session.pollStopped) {
        return
      }
      if (shouldStopAutomaticPoll(session.lastState)) {
        return
      }
      if (pollInFlightRef.current) {
        pollTimerRef.current = setTimeout(() => {
          void runPollTick(generation)
        }, OAUTH_LOGIN_POLL_INTERVAL_MS)
        return
      }
      pollInFlightRef.current = true
      try {
        const status = await loginStatus({
          handle: session.handle,
          binding: session.binding,
        })
        if (generation !== pollGenerationRef.current) {
          return
        }
        const current = oauthRef.current
        if (current === null) {
          return
        }
        applyOAuthStatus(status, current)
        if (
          generation === pollGenerationRef.current &&
          oauthRef.current !== null &&
          !oauthRef.current.pollStopped &&
          isActiveLoginState(oauthRef.current.lastState)
        ) {
          pollTimerRef.current = setTimeout(() => {
            void runPollTick(generation)
          }, OAUTH_LOGIN_POLL_INTERVAL_MS)
        }
      } catch {
        if (generation !== pollGenerationRef.current) {
          return
        }
        const current = oauthRef.current
        if (current === null) {
          return
        }
        setOAuth({
          ...current,
          pollStopped: true,
          authorizationAvailable: false,
        })
        busyRef.current = false
        setBusy(false)
        setNotice({
          tone: 'failure',
          message: oauthPollErrorMessage(
            current.accountId,
            current.displayName,
          ),
        })
      } finally {
        pollInFlightRef.current = false
      }
    },
    [applyOAuthStatus],
  )

  useEffect(() => {
    const session = oauth
    if (session === null || session.pollStopped) {
      clearPollTimer()
      return
    }
    if (shouldStopAutomaticPoll(session.lastState)) {
      clearPollTimer()
      return
    }
    const generation = pollGenerationRef.current
    pollTimerRef.current = setTimeout(() => {
      void runPollTick(generation)
    }, OAUTH_LOGIN_POLL_INTERVAL_MS)
    return () => {
      clearPollTimer()
    }
  }, [
    oauth?.handle,
    oauth?.binding.accountIncarnation,
    oauth?.pollStopped,
    oauth?.lastState,
    runPollTick,
    clearPollTimer,
    oauth,
  ])

  useEffect(() => {
    return () => {
      pollGenerationRef.current += 1
      clearPollTimer()
    }
  }, [clearPollTimer])

  const startOAuthLogin = useCallback(
    async (
      provider: ProviderDescriptor,
      accountId: string,
      options?: OAuthLoginOptions,
    ): Promise<boolean> => {
      const deviceAuth = options?.deviceAuth === true
      const reauthenticate = options?.reauthenticate === true
      const existing = oauthRef.current
      if (existing !== null && isActiveLoginState(existing.lastState)) {
        return false
      }
      if (existing !== null) {
        clearPollTimer()
        pollGenerationRef.current += 1
        autoOpenedHandlesRef.current.delete(existing.handle)
        oauthRef.current = null
        setOAuth(null)
      }

      const idempotencyMapKey = oauthIdempotencyMapKey(
        provider.id,
        accountId,
        deviceAuth,
        reauthenticate,
      )
      let idempotencyKey = idempotencyKeysRef.current.get(idempotencyMapKey)
      if (idempotencyKey === undefined) {
        idempotencyKey = newIdempotencyKey()
        idempotencyKeysRef.current.set(idempotencyMapKey, idempotencyKey)
      }

      busyRef.current = true
      setPending(null)
      setLastCompletedAccount(null)
      setBusy(true)
      pollGenerationRef.current += 1
      clearPollTimer()
      setNotice({
        tone: 'progress',
        message: oauthProgressMessage(
          accountId,
          provider.displayName,
          'waiting-for-user',
          false,
        ),
      })

      try {
        const status = await loginStart({
          providerId: provider.id,
          accountId,
          label: accountId,
          authKind: 'oauth',
          idempotencyKey,
          ...(deviceAuth ? { deviceAuth: true } : {}),
          ...(reauthenticate ? { reauthenticate: true } : {}),
        })
        if (
          status.binding.providerId !== provider.id ||
          status.binding.accountId !== accountId ||
          status.binding.accountIncarnation.trim() === '' ||
          status.handle.trim() === ''
        ) {
          throw new Error(
            'The login response did not match the requested account.',
          )
        }
        const session: OAuthLoginSession = {
          providerId: provider.id,
          accountId,
          displayName: provider.displayName,
          handle: status.handle,
          binding: status.binding,
          idempotencyKey,
          deviceAuth,
          reauthenticate,
          cancelRequested: false,
          pollStopped: false,
          lastState: status.state,
          authorizationAvailable: hasLiveAuthorization(status),
          browserOpened: false,
          userCode: isActiveLoginState(status.state)
            ? normalizeUserCode(status.authorization?.userCode)
            : null,
        }
        oauthRef.current = session
        setOAuth(session)
        if (isActiveLoginState(status.state)) {
          refreshListings()
        }
        applyOAuthStatus(status, session)
        return status.state === 'ready'
      } catch (cause: unknown) {
        clearIdempotencyKey(provider.id, accountId, deviceAuth, reauthenticate)
        refreshListings()
        setNotice({
          tone: 'failure',
          message: oauthFailedMessage(
            accountId,
            provider.displayName,
            commandErrorMessage(cause),
          ),
        })
        busyRef.current = false
        setBusy(false)
        return false
      }
    },
    [applyOAuthStatus, clearIdempotencyKey, clearPollTimer, refreshListings],
  )

  const requestPending = useCallback((next: PendingConfirmation) => {
    if (busyRef.current) return
    setPending(next)
  }, [])

  const cancelPending = useCallback(() => {
    setPending(null)
  }, [])

  const runMutation = useCallback(
    async (
      kind: PendingKind | 'add',
      provider: ProviderDescriptor,
      accountId: string,
      accountName: string,
      authKind?: AuthKind,
      expectedIncarnation?: string,
      options?: OAuthLoginOptions,
    ): Promise<boolean> => {
      if (busyRef.current) {
        return false
      }
      if (
        kind === 'add' &&
        (authKind === 'oauth' ||
          (authKind === undefined && provider.authKinds.includes('oauth')))
      ) {
        return startOAuthLogin(provider, accountId, options)
      }
      busyRef.current = true
      setPending(null)
      if (kind === 'add') {
        setLastCompletedAccount(null)
      }
      setBusy(true)
      setNotice({
        tone: 'progress',
        message: progressMessage(
          kind,
          provider,
          accountId,
          accountName,
          authKind,
        ),
      })
      try {
        try {
          if (kind === 'add') {
            await addAccount(provider.id, accountId, authKind)
          } else if (kind === 'switch') {
            await activateAccount(provider.id, accountId, expectedIncarnation)
          } else {
            await deleteAccount(provider.id, accountId, expectedIncarnation)
          }
        } catch (cause: unknown) {
          refreshListings()
          setNotice({
            tone: 'failure',
            message: `${failureLead(kind, provider, accountId, accountName, authKind)} ${commandErrorMessage(cause)}`,
          })
          return false
        }
        if (kind === 'add') {
          completionIdRef.current += 1
          setLastCompletedAccount({
            providerId: provider.id,
            accountId,
            displayName: provider.displayName,
            reauthenticate: false,
            authKind: authKind ?? 'api-key',
            completionId: completionIdRef.current,
          })
        }
        refreshListings()
        setNotice({
          tone: 'success',
          message: successMessage(
            kind,
            provider,
            accountId,
            accountName,
            authKind,
          ),
        })
        return true
      } finally {
        busyRef.current = false
        setBusy(false)
      }
    },
    [refreshListings, startOAuthLogin],
  )

  const cancelOAuthLogin = useCallback(() => {
    const session = oauthRef.current
    if (session === null) {
      return
    }
    const generation = pollGenerationRef.current
    const cancelling = {
      ...session,
      cancelRequested: true,
      authorizationAvailable: false,
      userCode: null,
    }
    oauthRef.current = cancelling
    setOAuth(cancelling)
    setNotice({
      tone: 'progress',
      message: oauthProgressMessage(
        session.accountId,
        session.displayName,
        session.lastState,
        true,
      ),
    })
    void loginCancel({
      handle: session.handle,
      binding: session.binding,
    })
      .then((status) => {
        if (generation !== pollGenerationRef.current) {
          return
        }
        const current = oauthRef.current
        if (current === null) {
          return
        }
        applyOAuthStatus(status, current)
      })
      .catch(() => {
        if (generation !== pollGenerationRef.current) {
          return
        }
        const current = oauthRef.current
        if (current === null) {
          return
        }
        setOAuth({
          ...current,
          pollStopped: true,
          authorizationAvailable: false,
        })
        busyRef.current = false
        setBusy(false)
        setNotice({
          tone: 'failure',
          message: oauthPollErrorMessage(
            current.accountId,
            current.displayName,
          ),
        })
      })
  }, [applyOAuthStatus])

  const checkOAuthLoginStatus = useCallback(() => {
    const session = oauthRef.current
    if (session === null) {
      return
    }
    const generation = pollGenerationRef.current
    void loginStatus({
      handle: session.handle,
      binding: session.binding,
    })
      .then((status) => {
        if (generation !== pollGenerationRef.current) {
          return
        }
        const current = oauthRef.current
        if (
          current === null ||
          !statusMatchesSession(status, current.handle, current.binding)
        ) {
          return
        }
        const resumed: OAuthLoginSession = {
          ...current,
          pollStopped: false,
        }
        setOAuth(resumed)
        applyOAuthStatus(status, resumed)
      })
      .catch(() => {
        if (generation !== pollGenerationRef.current) {
          return
        }
        const current = oauthRef.current
        if (current === null) {
          return
        }
        setNotice({
          tone: 'failure',
          message: oauthPollErrorMessage(
            current.accountId,
            current.displayName,
          ),
        })
      })
  }, [applyOAuthStatus])

  const openOAuthAuthorization = useCallback(() => {
    const session = oauthRef.current
    if (session === null) {
      return
    }
    openAuthorizationForSession(session)
  }, [openAuthorizationForSession])

  const runLaunch = useCallback(
    async (
      provider: ProviderDescriptor,
      accountName: string,
      expectedIncarnation?: string,
    ): Promise<boolean> => {
      if (busyRef.current) {
        return false
      }
      busyRef.current = true
      setPending(null)
      setBusy(true)
      setNotice({
        tone: 'progress',
        message: `Launching ${provider.displayName} with ${accountName}, using the account selected for this app-owned process…`,
      })
      try {
        try {
          const process = await launchProvider(provider.id, expectedIncarnation)
          if ('handle' in process) {
            updateRemoteLaunch(process)
            setNotice({
              tone: process.state === 'failed' ? 'failure' : 'progress',
              message: `Authority launch ${process.handle}: ${process.state}.`,
            })
          } else
            setNotice({
              tone: 'success',
              message: `Launched an app-owned ${provider.displayName} child for ${process.accountId} (PID ${process.processId}). External launches and already-running sessions are unchanged.`,
            })
        } catch (cause: unknown) {
          const reason = commandErrorMessage(cause)
          const lead = reason.startsWith(
            'configuration for `account-authority` could not be read: launch reply unconfirmed;',
          )
            ? `Could not confirm launch of ${provider.displayName} for ${accountName}`
            : `Could not launch ${provider.displayName} for ${accountName}`
          setNotice({
            tone: 'failure',
            message: `${lead}: ${reason}`,
          })
          return false
        }
        return true
      } finally {
        busyRef.current = false
        setBusy(false)
      }
    },
    [updateRemoteLaunch],
  )

  const value = useMemo<AccountMutationValue>(
    () => ({
      remoteLaunches,
      updateRemoteLaunch,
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
      runLaunch,
      cancelOAuthLogin,
      checkOAuthLoginStatus,
      openOAuthAuthorization,
      openingAuthorization,
      setSuppressGlobalNotice,
    }),
    [
      remoteLaunches,
      updateRemoteLaunch,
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
      runLaunch,
      cancelOAuthLogin,
      checkOAuthLoginStatus,
      openOAuthAuthorization,
      openingAuthorization,
    ],
  )

  return (
    <AccountMutationContext.Provider value={value}>
      <SuppressGlobalNoticeContext.Provider value={suppressGlobalNotice}>
        {children}
      </SuppressGlobalNoticeContext.Provider>
    </AccountMutationContext.Provider>
  )
}

const SuppressGlobalNoticeContext = createContext(false)

export function useAccountMutation(): AccountMutationValue {
  const value = useContext(AccountMutationContext)
  if (value === null) {
    throw new Error(
      'useAccountMutation must be used within AccountMutationProvider',
    )
  }
  return value
}

/** Renders the active mutation status/error banner and OAuth controls. */
export function MutationNoticeContent({ className }: { className?: string }) {
  const {
    notice,
    oauth,
    cancelOAuthLogin,
    checkOAuthLoginStatus,
    openOAuthAuthorization,
    openingAuthorization,
  } = useAccountMutation()
  const [copiedCode, setCopiedCode] = useState<string | null>(null)
  const copiedTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null)
  const activeUserCode =
    oauth !== null &&
    isActiveLoginState(oauth.lastState) &&
    !oauth.cancelRequested
      ? oauth.userCode
      : null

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

  if (notice === null) {
    return null
  }
  const showOAuthActions =
    oauth !== null &&
    (isActiveLoginState(oauth.lastState) ||
      oauth.pollStopped ||
      oauth.lastState === 'unknown')
  const copied = copiedCode !== null && copiedCode === activeUserCode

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
    <div className={className}>
      <p
        key={notice.message}
        role={notice.tone === 'failure' ? 'alert' : 'status'}
        className={noticeClass(notice.tone)}
      >
        {notice.message}
      </p>
      {activeUserCode !== null && (
        <div className="surface-well-item mt-2 flex flex-wrap items-center justify-between gap-3 px-3 py-2.5">
          <div>
            <p className="text-xs font-medium text-ink">Verification code</p>
            <p className="text-xs text-ink-muted">
              Enter this code in your browser:
            </p>
            <p
              data-testid="oauth-user-code"
              className="mt-1 select-all font-mono text-lg font-semibold tracking-widest text-ink"
            >
              {activeUserCode}
            </p>
          </div>
          <button
            type="button"
            className="btn"
            onClick={() => {
              void handleCopyUserCode(activeUserCode)
            }}
          >
            {copied ? 'Copied' : 'Copy code'}
          </button>
        </div>
      )}
      {showOAuthActions && (
        <div className="mt-2 flex flex-wrap gap-2">
          {isActiveLoginState(oauth.lastState) &&
            !oauth.cancelRequested &&
            oauth.authorizationAvailable && (
              <button
                type="button"
                className="btn btn-primary"
                disabled={openingAuthorization}
                onClick={openOAuthAuthorization}
              >
                Open {oauth.displayName} sign-in
              </button>
            )}
          {isActiveLoginState(oauth.lastState) && !oauth.cancelRequested && (
            <button type="button" className="btn" onClick={cancelOAuthLogin}>
              Cancel sign-in
            </button>
          )}
          {(oauth.pollStopped || oauth.lastState === 'unknown') && (
            <button
              type="button"
              className="btn btn-primary"
              onClick={checkOAuthLoginStatus}
            >
              Check status
            </button>
          )}
        </div>
      )}
    </div>
  )
}

/** Visible from every page so a running mutation is not an Accounts-only fact. */
export function MutationNotice() {
  const suppressed = useContext(SuppressGlobalNoticeContext)
  if (suppressed) {
    return null
  }
  return <MutationNoticeContent className="mb-4" />
}

function noticeClass(tone: Notice['tone']): string {
  if (tone === 'failure') {
    return 'notice notice-danger text-danger'
  }
  if (tone === 'progress') {
    return 'notice bg-surface-raised'
  }
  return 'text-sm text-ink-muted'
}

function progressMessage(
  kind: PendingKind | 'add',
  provider: ProviderDescriptor,
  accountId: string,
  accountName: string,
  authKind?: AuthKind,
): string {
  if (kind === 'add') {
    if (importsParentApiKey(provider, authKind)) {
      if (usesIsolatedApiKeyFile(provider)) {
        return `Importing ${importedSecretNoun(provider)} for ${accountId} from the native parent process into an isolated local file (0600) without touching OS Keychain…`
      }
      return `Importing ${importedSecretNoun(provider)} for ${accountId} from the native parent process into CredentialStore…`
    }
    if (provider.id === 'grok-cli') {
      return `Signing in to ${provider.displayName} as ${accountId}. The vendor window or terminal completes OAuth and will write a retained isolated home; leaving this page does not cancel it.`
    }
    if (provider.id === 'antigravity-cli' || provider.id === 'vibe-cli') {
      return `Signing in to ${provider.displayName} as ${accountId}. The vendor CLI completes sign-in in a retained isolated home so this account can be ranked alongside your other ${provider.displayName} accounts; leaving this page does not cancel it.`
    }
    return `Signing in to ${provider.displayName} as ${accountId}. The vendor window or terminal completes OAuth; this window will update when it finishes. Closing this window does not cancel that sign-in, and this application cannot cancel it either.`
  }
  if (kind === 'switch') {
    if (provider.capabilities.includes('launch-tool')) {
      return `Selecting ${accountName} for ${provider.displayName} app launches…`
    }
    return `Switching ${provider.displayName} to ${accountName}…`
  }
  if (retainsVendorHome(provider, authKind)) {
    return `Forgetting ${accountName} from this application's metadata. The vendor-written home and credential will remain on disk.`
  }
  return `Deleting this application's stored copy of ${accountName}…`
}

function successMessage(
  kind: PendingKind | 'add',
  provider: ProviderDescriptor,
  accountId: string,
  accountName: string,
  authKind?: AuthKind,
): string {
  if (kind === 'add') {
    if (importsParentApiKey(provider, authKind)) {
      if (usesIsolatedApiKeyFile(provider)) {
        return `Imported ${importedSecretNoun(provider)} for ${accountId} into an isolated local file (0600) without touching OS Keychain.`
      }
      return `Imported ${importedSecretNoun(provider)} for ${accountId}.`
    }
    return `Signed in to ${provider.displayName} as ${accountId}.`
  }
  if (kind === 'switch') {
    if (provider.capabilities.includes('launch-tool')) {
      return `Selected ${accountName} for ${provider.displayName} app launches.`
    }
    return `Switched ${provider.displayName} to ${accountName}.`
  }
  if (retainsVendorHome(provider, authKind)) {
    return `Forgot ${accountName} from this application's metadata. Its vendor-written home and credential remain on disk.`
  }
  return `Deleted this application's stored copy of ${accountName}.`
}

function failureLead(
  kind: PendingKind | 'add',
  provider: ProviderDescriptor,
  accountId: string,
  accountName: string,
  authKind?: AuthKind,
): string {
  if (kind === 'add') {
    if (importsParentApiKey(provider, authKind)) {
      return `Could not import ${importedSecretNoun(provider)} for ${accountId}:`
    }
    return `Could not sign in to ${provider.displayName} as ${accountId}:`
  }
  if (kind === 'switch') {
    if (provider.capabilities.includes('launch-tool')) {
      return `Could not select ${accountName} for ${provider.displayName} app launches:`
    }
    return `Could not switch ${provider.displayName} to ${accountName}:`
  }
  if (retainsVendorHome(provider, authKind)) {
    return `Could not forget ${accountName} from this application's metadata:`
  }
  return `Could not delete ${accountName}:`
}

/** Providers whose API key is written to an isolated 0600 local file without OS Keychain. */
function usesIsolatedApiKeyFile(provider: ProviderDescriptor): boolean {
  return provider.id === 'deepseek-cli' || provider.id === 'opencode-cli'
}

/** What a parent-process import is called for this provider. */
function importedSecretNoun(provider: ProviderDescriptor): string {
  if (provider.id === 'github-copilot') {
    return 'GitHub token'
  }
  if (provider.id === 'deepseek-cli') {
    return 'DEEPSEEK_API_KEY'
  }
  if (provider.id === 'opencode-cli') {
    return 'OPENCODE_API_KEY'
  }
  return 'API key'
}

/** Providers whose API key is imported from the native parent process environment. */
function importsParentApiKey(
  provider: ProviderDescriptor,
  authKind?: AuthKind,
): boolean {
  if (usesIsolatedApiKeyFile(provider)) {
    return authKind === undefined || authKind === 'api-key'
  }
  return (
    authKind === 'api-key' &&
    (provider.id === 'vibe-cli' || provider.id === 'github-copilot')
  )
}

function retainsVendorHome(
  provider: ProviderDescriptor,
  authKind?: AuthKind,
): boolean {
  return (
    provider.id === 'grok-cli' ||
    provider.id === 'antigravity-cli' ||
    provider.id === 'deepseek-cli' ||
    provider.id === 'opencode-cli' ||
    (provider.id === 'vibe-cli' && authKind === 'oauth') ||
    (provider.id === 'github-copilot' && authKind === 'oauth')
  )
}

function oauthIdempotencyMapKey(
  providerId: string,
  accountId: string,
  deviceAuth?: boolean,
  reauthenticate?: boolean,
): string {
  return `${providerId}:${accountId}:${reauthenticate ? 'reauth' : 'add'}:${deviceAuth ? 'device' : 'browser'}`
}

function normalizeUserCode(value: string | null | undefined): string | null {
  if (typeof value !== 'string') {
    return null
  }
  const trimmed = value.trim()
  return trimmed === '' ? null : trimmed
}

function oauthBrowserOpenedMessage(
  displayName: string,
  userCode: string | null,
): string {
  if (userCode !== null) {
    return `Opened ${displayName} sign-in in your browser. Enter the verification code below to finish signing in.`
  }
  return `Opened ${displayName} sign-in in your browser. Complete the provider's sign-in there; this application is waiting for its login result.`
}

function commandErrorMessage(cause: unknown): string {
  if (typeof cause === 'string' && cause.trim() !== '') {
    return cause
  }
  if (cause instanceof Error && cause.message.trim() !== '') {
    return cause.message
  }
  return 'The command failed without an error message.'
}
