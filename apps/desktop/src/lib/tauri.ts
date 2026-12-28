import { invoke as nativeInvoke } from '@tauri-apps/api/core'
import type {
  OrcaRuntime,
  WorkbenchDaily,
  WorkbenchDailyAction,
  WorkbenchDailyResult,
  WorkbenchConnection,
  WorkbenchHandoff,
  WorkbenchManagementDestination,
  WorkbenchManagementHandoff,
  WorkbenchProject,
  WorkbenchProjectInbox,
  WorkbenchWorktree,
} from '@/types/workbench'

import type {
  AccountObserveRequest,
  AccountObserveResult,
  AccountSelectionMode,
  AuthKind,
  LaunchedProcess,
  LaunchOperationStatus,
  LoginAccountBinding,
  LoginStatus,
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

export function workbenchDaily(
  worktreeHandle: string,
): Promise<WorkbenchDaily> {
  return invoke<WorkbenchDaily>('workbench_daily', { worktreeHandle })
}

export function workbenchDailyAction(
  worktreeHandle: string,
  action: WorkbenchDailyAction,
  surfaceHandle?: string,
): Promise<WorkbenchDailyResult> {
  return invoke<WorkbenchDailyResult>('workbench_daily_action', {
    worktreeHandle,
    action,
    ...(surfaceHandle ? { surfaceHandle } : {}),
  })
}
export function workbenchRuntimes(): Promise<OrcaRuntime[]> {
  return invoke<OrcaRuntime[]>('workbench_runtimes')
}

export function workbenchManagement(
  worktreeHandle: string,
  destination: WorkbenchManagementDestination,
): Promise<WorkbenchManagementHandoff> {
  return invoke<WorkbenchManagementHandoff>('workbench_management', {
    worktreeHandle,
    destination,
  })
}

export function workbenchConnect(
  runtimeId: string,
  action?: 'openOrca',
): Promise<WorkbenchConnection> {
  return invoke<WorkbenchConnection>('workbench_connect', {
    runtimeId,
    ...(action ? { action } : {}),
  })
}

export function workbenchProjects(): Promise<WorkbenchProject[]> {
  return invoke<WorkbenchProject[]>('workbench_projects')
}

export function workbenchWorktrees(
  projectHandle: string,
): Promise<WorkbenchWorktree[]> {
  return invoke<WorkbenchWorktree[]>('workbench_worktrees', { projectHandle })
}

export function workbenchEnter(
  worktreeHandle: string,
  action?: 'openOrca',
): Promise<WorkbenchHandoff> {
  return invoke<WorkbenchHandoff>('workbench_enter', {
    worktreeHandle,
    ...(action ? { action } : {}),
  })
}

export function workbenchInbox(
  projectHandle: string,
): Promise<WorkbenchProjectInbox> {
  return invoke<WorkbenchProjectInbox>('workbench_inbox', { projectHandle })
}

import { validSessionBinding } from './sessions'
import type {
  RouteHandle,
  SessionBinding,
  SessionResponse,
  SessionRun,
} from './sessions'

export interface FailedCI {
  pr: number
  requestable: boolean
  reason: string
  head_sha?: string
  checks?: { id: number; conclusion: string }[]
  observation_id?: string
  run_id?: string
  native_run_id?: string
  attempt?: number
  assignment_id?: string
}
export interface InboxObservation {
  project_path: string
  repository: string
  items: FailedCI[]
}
export interface InboxRevision {
  project_path: string
  observation_id: string
  state: 'submitted_unconfirmed'
  run: SessionRun
}
export type InboxResponse = SessionResponse & {
  inbox?: InboxObservation | null
  inbox_revision?: InboxRevision | null
}
export function inboxWorkflow(
  projectHandle: string,
  route: RouteHandle,
  action:
    | { command: 'scan' }
    | {
        command: 'revision'
        observation_id: string
        request_id: string
        binding: SessionBinding
      },
): Promise<InboxResponse> {
  return invoke('workbench_inbox_workflow', { projectHandle, route, action })
}
export function ciReason(reason: string): string {
  const reasons: Record<string, string> = {
    ci_read_unavailable:
      'Authenticated read or complete check inventory unavailable.',
    ci_identity_mismatch: 'Repository, PR or check SHA could not be verified.',
    ci_permission_denied:
      'Backend repository permission does not allow revision intake.',
    ci_stale_head:
      'PR head changed, closed or belongs to a fork. Refresh checks.',
    ci_stale_owner: 'Owning source run or attempt changed. Refresh checks.',
    ci_protected_ref:
      'Head branch is protected, default, stale or protection is unverified.',
    ci_no_failure: 'No completed failed check at this head.',
    ci_ownership_unavailable:
      'No unique eligible immutable MARS source assignment.',
    ci_unknown_observation:
      'Observation is absent or belongs to another workspace.',
    repository_mismatch:
      'Selected project is not the exact service repository root.',
    native_unsupported:
      'Installed MARS does not support the required Inbox contract.',
    stale_project: 'Project registration changed. Refresh Workbench.',
    stale_identity:
      'Service repository, root mapping or trusted configuration changed. Operator setup must be reconciled.',
    unbound_request:
      'Original service identity unavailable. Preserve the request and investigate with operator tools.',
    service_mismatch:
      'Service identity changed. Reconnect to the original verified service before reconciling.',
    route_mismatch:
      'Reconnect to the original verified route and service before reconciling.',
    source_unavailable:
      'Authenticated source assignment evidence is unavailable.',
    native_unavailable: 'Required native source or Inbox query failed.',
    state_busy: 'Service state is busy. Reconcile the original request.',
    command_timeout:
      'The service exchange timed out. Reconcile the original request.',
  }
  return (
    reasons[reason] ??
    'CI service unavailable or dispatch unconfirmed. Reconcile using the original request.'
  )
}

function journalKey(observation: InboxObservation): string {
  return `mars.inbox.revision.v1:${observation.repository}:${observation.project_path}`
}
export interface PendingInboxRevision {
  observation_id: string
  binding: SessionBinding
}
export function rememberInboxRevision(
  observation: InboxObservation,
  id: string,
  binding: SessionBinding,
): void {
  if (!/^ci-[a-f0-9]{64}$/.test(id) || !validSessionBinding(binding))
    throw new Error('Invalid revision identity')
  localStorage.setItem(
    journalKey(observation),
    JSON.stringify({ observation_id: id, binding }),
  )
}
export function rememberedInboxRevision(
  observation: InboxObservation,
): PendingInboxRevision | null {
  const raw = localStorage.getItem(journalKey(observation))
  if (raw === null) return null
  // Legacy IDs have no verified domain and cannot authorize a replay.
  let value: PendingInboxRevision
  try {
    value = JSON.parse(raw) as PendingInboxRevision
  } catch {
    throw { code: 'unbound_request' }
  }
  if (
    !value ||
    !/^ci-[a-f0-9]{64}$/.test(value.observation_id) ||
    !validSessionBinding(value.binding)
  )
    throw { code: 'unbound_request' }
  return value
}

export function forgetInboxRevision(observation: InboxObservation): void {
  localStorage.removeItem(journalKey(observation))
}
