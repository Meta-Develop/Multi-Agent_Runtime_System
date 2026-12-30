import { invoke as nativeInvoke } from '@tauri-apps/api/core'
import type {
  AccountLimits,
  AccountObserveRequest,
  AccountObserveResult,
  AccountSelectionMode,
  AuthKind,
  DependencyStatus,
  InstallItemResult,
  LaunchedProcess,
  LaunchOperationStatus,
  LoginAccountBinding,
  LoginStatus,
  ManualResetOverride,
  ProviderAccountList,
  ProviderAccountUsage,
  ProviderDescriptor,
  ProviderQuotaList,
  ProviderSelectionPolicy,
  RelaySettings,
  RelayStatus,
  RouteRule,
  SelectedAccountBinding,
} from '@/types'

export type AccountAuthorityState = {
  state: 'ready' | 'setup-required' | 'invalid-configuration' | 'unavailable'
  message: string
  checkGeneration: number
}

export type AccountAuthorityError = Error & {
  code: 'account-authority-unavailable'
  state: Exclude<AccountAuthorityState['state'], 'ready'>
}

// Keep typed native availability errors useful in existing String(error) UI.
async function invoke<T>(
  command: string,
  args?: Record<string, unknown>,
): Promise<T> {
  try {
    return await (args === undefined
      ? nativeInvoke<T>(command)
      : nativeInvoke<T>(command, args))
  } catch (cause) {
    if (
      typeof cause === 'object' &&
      cause !== null &&
      'code' in cause &&
      cause.code === 'account-authority-unavailable' &&
      'message' in cause &&
      typeof cause.message === 'string'
    ) {
      throw Object.assign(new Error(cause.message), cause)
    }
    throw cause
  }
}

export function accountAuthorityState(): Promise<AccountAuthorityState> {
  return invoke<AccountAuthorityState>('account_authority_state')
}

/**
 * Typed wrappers around the Tauri command surface.
 *
 * Keep this file as the single place the front end reaches into Rust so the
 * command names exist in exactly one location.
 */

export function listProviders(): Promise<ProviderDescriptor[]> {
  return invoke<ProviderDescriptor[]>('list_providers')
}

export function listDependencies(): Promise<DependencyStatus[]> {
  return invoke<DependencyStatus[]>('list_dependencies')
}

export function installDependency(
  targetId: string,
): Promise<InstallItemResult> {
  return invoke<InstallItemResult>('install_dependency', { targetId })
}

/** Install the given dependency ids, or every missing auto-installable one. */
export function installMissingDependencies(
  targetIds?: string[],
): Promise<InstallItemResult[]> {
  return invoke<InstallItemResult[]>('install_missing_dependencies', {
    targetIds: targetIds ?? null,
  })
}

export function listAccounts(
  providerId?: string,
): Promise<ProviderAccountList[]> {
  return invoke<ProviderAccountList[]>('list_accounts', {
    providerId: providerId ?? null,
  })
}

export function addAccount(
  providerId: string,
  accountId: string,
  authKind?: AuthKind,
): Promise<void> {
  return invoke<void>(
    'add_account',
    authKind === undefined
      ? { providerId, accountId }
      : { providerId, accountId, authKind },
  )
}

export function activateAccount(
  providerId: string,
  accountId: string,
  expectedIncarnation?: string | null,
): Promise<void> {
  return invoke<void>(
    'activate_account',
    expectedIncarnation
      ? { providerId, accountId, expectedIncarnation }
      : { providerId, accountId },
  )
}

export function deleteAccount(
  providerId: string,
  accountId: string,
  expectedIncarnation?: string | null,
): Promise<void> {
  return invoke<void>(
    'delete_account',
    expectedIncarnation === undefined || expectedIncarnation === null
      ? { providerId, accountId }
      : { providerId, accountId, expectedIncarnation },
  )
}

/** Read the authority's current public selection tuple; never selects or resolves a secret. */
export function selectedAccountBinding(
  providerId: string,
): Promise<SelectedAccountBinding | null> {
  return invoke<SelectedAccountBinding | null>('selected_account_binding', {
    providerId,
  })
}

/** Observes only the account named by `request.binding`; never auto-selects. */
export function observeAccount(
  request: AccountObserveRequest,
): Promise<AccountObserveResult> {
  return invoke<AccountObserveResult>('observe_account', { request })
}

/**
 * Launches only the account already selected in Rust-owned metadata. Account
 * ids, programs, arguments, environment names, paths, and secret values are
 * deliberately absent from this IPC boundary. When `expectedIncarnation` is
 * supplied, Rust refuses to launch if selection moved to a different binding.
 */
export function launchProvider(
  providerId: string,
  expectedIncarnation?: string,
): Promise<LaunchedProcess> {
  return invoke<LaunchedProcess>(
    'launch_provider',
    expectedIncarnation === undefined
      ? { providerId }
      : { providerId, expectedIncarnation },
  )
}

/** Queries only a handle retained by this desktop process. */
export function launchStatus(handle: string): Promise<LaunchOperationStatus> {
  return invoke<LaunchOperationStatus>('launch_status', { handle })
}

/** A cancellation request is not confirmation of child exit. */
export function launchCancel(handle: string): Promise<LaunchOperationStatus> {
  return invoke<LaunchOperationStatus>('launch_cancel', { handle })
}

export function listQuota(): Promise<ProviderQuotaList[]> {
  return invoke<ProviderQuotaList[]>('list_quota')
}

/** Per-provider multi-account usage ranking from verified observations only. */
export function listAccountUsage(
  providerId?: string,
): Promise<ProviderAccountUsage[]> {
  return invoke<ProviderAccountUsage[]>('list_account_usage', {
    providerId: providerId ?? null,
  })
}

/** Probe every complete account (of one provider, or all) and return fresh usage. */
export function refreshAccountUsage(
  providerId?: string,
): Promise<ProviderAccountUsage[]> {
  return invoke<ProviderAccountUsage[]>('refresh_account_usage', {
    providerId: providerId ?? null,
  })
}

export function listResetOverrides(
  providerId?: string,
): Promise<ManualResetOverride[]> {
  return invoke<ManualResetOverride[]>('list_reset_overrides', {
    providerId: providerId ?? null,
  })
}

export function setResetOverride(input: {
  providerId: string
  accountId?: string | null
  resetsAt: string
  note?: string | null
}): Promise<ManualResetOverride> {
  return invoke<ManualResetOverride>('set_reset_override', {
    ...input,
    accountId: input.accountId ?? null,
    note: input.note ?? null,
  })
}

export function clearResetOverride(
  providerId: string,
  accountId?: string | null,
): Promise<boolean> {
  return invoke<boolean>('clear_reset_override', {
    providerId,
    accountId: accountId ?? null,
  })
}

/** Current selection policies; providers without a stored preference are `auto`. */
export function getSelectionPolicy(
  providerId?: string,
): Promise<ProviderSelectionPolicy[]> {
  return invoke<ProviderSelectionPolicy[]>('get_selection_policy', {
    providerId: providerId ?? null,
  })
}

/** Switch a provider between `auto` selection and a manual pin to one account. */
export function setSelectionPolicy(
  providerId: string,
  mode: AccountSelectionMode,
  pinnedAccountId?: string | null,
): Promise<ProviderSelectionPolicy> {
  return invoke<ProviderSelectionPolicy>(
    'set_selection_policy',
    mode === 'pinned' && pinnedAccountId
      ? { providerId, mode, pinnedAccountId }
      : { providerId, mode },
  )
}

/** Configure per-account soft/hard thresholds and reserve floor; all omitted clears them. */
export function setAccountLimits(
  providerId: string,
  accountId: string,
  limits: AccountLimits,
): Promise<AccountLimits> {
  return invoke<AccountLimits>('set_account_limits', {
    providerId,
    accountId,
    softThreshold: limits.softThreshold ?? null,
    hardThreshold: limits.hardThreshold ?? null,
    reserveFloor: limits.reserveFloor ?? null,
  })
}

export function listRouteRules(): Promise<RouteRule[]> {
  return invoke<RouteRule[]>('list_route_rules')
}

/** Atomically replaces the complete ordered routing-rule list. */
export function replaceRouteRules(rules: RouteRule[]): Promise<void> {
  return invoke<void>('replace_route_rules', { rules })
}

export function relayStatus(): Promise<RelayStatus> {
  return invoke<RelayStatus>('relay_status')
}

export function getRelaySettings(): Promise<RelaySettings> {
  return invoke<RelaySettings>('get_relay_settings')
}

export function updateRelaySettings(settings: RelaySettings): Promise<void> {
  return invoke<void>('update_relay_settings', { settings })
}

/** Starts only the Rust core's safe default loopback configuration. */
export function startRelay(): Promise<RelayStatus> {
  return invoke<RelayStatus>('start_relay')
}

export function stopRelay(): Promise<RelayStatus> {
  return invoke<RelayStatus>('stop_relay')
}

/** Mirrors the Rust `CliInstallStatus` for the bundled `mars` CLI. */
export type CliInstallStatus = {
  platform: 'macos' | 'linux' | 'windows'
  bundledBinaryPath: string | null
  bundledAvailable: boolean
  installTargetPath: string | null
  installedViaBundle: boolean
  existingNonBundleBinary: boolean
  onPath: boolean
  needsShellPathHint: boolean
  shellPathSnippet: string | null
  detail: string
}

/** Read-only: reports whether the bundled `mars` CLI is present and on PATH. */
export function cliInstallStatus(): Promise<CliInstallStatus> {
  return invoke<CliInstallStatus>('cli_install_status')
}

/**
 * Puts the bundled `mars` CLI on the user's PATH. An unrelated existing `mars` is
 * only replaced when `replaceExisting` is true.
 */
export function installBundledCliToPath(
  replaceExisting?: boolean,
): Promise<CliInstallStatus> {
  return invoke<CliInstallStatus>('install_bundled_cli_to_path', {
    replaceExisting: replaceExisting ?? false,
  })
}

export function loginStart(input: {
  providerId: string
  accountId: string
  label: string
  authKind: AuthKind
  idempotencyKey: string
  deviceAuth?: boolean
  reauthenticate?: boolean
}): Promise<LoginStatus> {
  return invoke<LoginStatus>('login_start', input)
}

export function loginStatus(input: {
  handle: string
  binding: LoginAccountBinding
}): Promise<LoginStatus> {
  return invoke<LoginStatus>('login_status', input)
}

export function loginCancel(input: {
  handle: string
  binding: LoginAccountBinding
}): Promise<LoginStatus> {
  return invoke<LoginStatus>('login_cancel', input)
}

/** Native code fetches the current bound owner action; the caller cannot supply a URL. */
export function loginOpenAuthorization(input: {
  handle: string
  binding: LoginAccountBinding
}): Promise<void> {
  return invoke<void>('login_open_authorization', input)
}
