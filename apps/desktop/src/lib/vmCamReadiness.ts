import { invoke } from '@tauri-apps/api/core'

/** Host-to-VM execution state reported by `vm_cam_readiness`. */
export type VmExecutionState =
  | 'vm-execution-ready'
  | 'host-signed-in'
  | 'catalog-unobserved'
  | 'host-sign-in-required'
  | 'guest-login-required'
  | 'unsupported'
  | 'offline'

/** Secret-free readiness: digests and deadlines only, never account ids or tokens. */
export interface VmCamReadiness {
  providerId: string
  state: VmExecutionState
  executionSupport:
    'host-broker-required' | 'guest-login-required' | 'unsupported-provider'
  hostSignedIn: boolean
  vmExecutionReady: boolean
  reason: string
  guestLoginGuidance?: string
  routeKind: 'ssh' | 'wsl' | 'lima' | null
  brokerRouteReady: boolean
  routeReason: string | null
  selectionRevision: number | null
  bindingSha256: string | null
  catalogSha256: string | null
  catalogObservedAt: string | null
  relayDeadlineUnixMillis: number | null
  activeRelays: number
  activeRelayDeadlineUnixMillis: number | null
}

/** Explicit Start selection; the digest fences the launch to the reviewed binding. */
export interface HostBrokerSelection {
  provider_id: 'claude-code' | 'vibe-cli' | 'codex-cli' | 'antigravity-cli'
  binding_sha256: string
}

export const BROKERED_PROVIDER = 'claude-code'
export const HOST_BROKERED_PROVIDERS = [
  'claude-code',
  'vibe-cli',
  'codex-cli',
  'antigravity-cli',
] as const
const DIGEST = /^[0-9a-f]{64}$/

/** Read-only. May verify the selected Lima route; never starts a relay or run. */
export function checkVmCamReadiness(
  providerId: string,
  route?: { handle: string } | null,
): Promise<VmCamReadiness> {
  return invoke<VmCamReadiness>('vm_cam_readiness', {
    providerId,
    ...(route ? { route } : {}),
  })
}

export function validHostBrokerSelection(
  value: unknown,
): value is HostBrokerSelection {
  if (typeof value !== 'object' || value === null) return false
  const v = value as Record<string, unknown>
  return (
    Object.keys(v).length === 2 &&
    typeof v.provider_id === 'string' &&
    (HOST_BROKERED_PROVIDERS as readonly string[]).includes(v.provider_id) &&
    typeof v.binding_sha256 === 'string' &&
    DIGEST.test(v.binding_sha256)
  )
}

/** Only a fully verified host account, catalog and Lima route can be brokered. */
export function hostBrokerSelection(
  readiness: VmCamReadiness | null,
): HostBrokerSelection | null {
  if (
    readiness === null ||
    !(HOST_BROKERED_PROVIDERS as readonly string[]).includes(
      readiness.providerId,
    ) ||
    readiness.state !== 'vm-execution-ready' ||
    !readiness.brokerRouteReady ||
    readiness.bindingSha256 === null ||
    !DIGEST.test(readiness.bindingSha256)
  )
    return null
  return {
    provider_id: readiness.providerId as HostBrokerSelection['provider_id'],
    binding_sha256: readiness.bindingSha256,
  }
}

export function vmExecutionLabel(state: VmExecutionState): string {
  switch (state) {
    case 'vm-execution-ready':
      return 'VM execution ready'
    case 'host-signed-in':
      return 'Host signed in'
    case 'catalog-unobserved':
      return 'Catalog unobserved'
    case 'host-sign-in-required':
      return 'Host sign-in required'
    case 'guest-login-required':
      return 'Guest login required'
    case 'offline':
      return 'Offline VM'
    default:
      return 'Unsupported'
  }
}

function shortDigest(value: string | null): string {
  return value === null ? 'unobserved' : `${value.slice(0, 12)}…`
}

function time(value: number | null): string | null {
  return value === null ? null : new Date(value).toISOString()
}

/** Operator diagnostics without secrets: digests, revision, deadlines, counts. */
export function vmReadinessSummary(readiness: VmCamReadiness): string {
  const parts = [`${vmExecutionLabel(readiness.state)}. ${readiness.reason}`]
  if (readiness.routeReason) parts.push(`Route: ${readiness.routeReason}`)
  if (readiness.bindingSha256 !== null)
    parts.push(
      `Binding ${shortDigest(readiness.bindingSha256)} (selection revision ${readiness.selectionRevision ?? 'unknown'}), catalog ${shortDigest(readiness.catalogSha256)}.`,
    )
  const deadline = time(readiness.relayDeadlineUnixMillis)
  if (deadline) parts.push(`A new relay would expire by ${deadline}.`)
  if (readiness.activeRelays > 0)
    parts.push(
      `Active host relays: ${readiness.activeRelays}, earliest expiry ${time(readiness.activeRelayDeadlineUnixMillis) ?? 'unknown'}.`,
    )
  return parts.join(' ')
}

export const GUEST_LOGIN_PROVIDERS = [
  'gemini-cli',
  'grok-cli',
  'cursor',
  'github-copilot',
  'deepseek-cli',
  'opencode-cli',
] as const

/** Before an explicit check, state only the provider's execution contract. */
export function vmExecutionRequirement(providerId: string): string {
  if ((HOST_BROKERED_PROVIDERS as readonly string[]).includes(providerId)) {
    return 'VM execution is brokered from this host account; check VM readiness to verify the selected account, catalog and Lima route.'
  }
  if ((GUEST_LOGIN_PROVIDERS as readonly string[]).includes(providerId)) {
    return 'VM execution not ready: a separately authenticated, CAM-managed guest account is required.'
  }
  return 'VM execution is unsupported for this provider.'
}
