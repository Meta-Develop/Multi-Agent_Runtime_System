import { beforeEach, describe, expect, it } from 'vitest'
import { readPending, savePending } from './sessions'
import {
  GUEST_LOGIN_PROVIDERS,
  HOST_BROKERED_PROVIDERS,
  hostBrokerSelection,
  validHostBrokerSelection,
  vmExecutionLabel,
  vmExecutionRequirement,
  type VmCamReadiness,
} from './vmCamReadiness'

const digest = 'a'.repeat(64)

function readiness(overrides: Partial<VmCamReadiness> = {}): VmCamReadiness {
  return {
    providerId: 'claude-code',
    state: 'vm-execution-ready',
    executionSupport: 'host-broker-required',
    hostSignedIn: true,
    vmExecutionReady: true,
    reason: 'ready',
    routeKind: 'lima',
    brokerRouteReady: true,
    routeReason: null,
    selectionRevision: 1,
    bindingSha256: digest,
    catalogSha256: 'b'.repeat(64),
    catalogObservedAt: '2026-12-24T00:00:00Z',
    relayDeadlineUnixMillis: 1,
    activeRelays: 0,
    activeRelayDeadlineUnixMillis: null,
    ...overrides,
  }
}

const binding = {
  route: { kind: 'lima' as const, instance: 'mars-linux' },
  service_id: 's-' + 'c'.repeat(64),
}

describe('host broker selection', () => {
  it('is offered only for a fully verified host account and Lima route', () => {
    for (const providerId of [
      'claude-code',
      'vibe-cli',
      'codex-cli',
      'antigravity-cli',
    ] as const) {
      expect(hostBrokerSelection(readiness({ providerId }))).toEqual({
        provider_id: providerId,
        binding_sha256: digest,
      })
    }
    for (const blocked of [
      readiness({ state: 'host-signed-in' }),
      readiness({ state: 'catalog-unobserved' }),
      readiness({ brokerRouteReady: false }),
      readiness({ providerId: 'grok-cli' }),
      readiness({ providerId: 'deepseek-cli' }),
      readiness({ providerId: 'github-copilot' }),
      readiness({ bindingSha256: null }),
      readiness({ bindingSha256: 'A'.repeat(64) }),
      null,
    ])
      expect(hostBrokerSelection(blocked)).toBeNull()
  })

  it('validates the exact wire shape', () => {
    for (const provider_id of [
      'claude-code',
      'vibe-cli',
      'codex-cli',
      'antigravity-cli',
    ] as const) {
      expect(
        validHostBrokerSelection({
          provider_id,
          binding_sha256: digest,
        }),
      ).toBe(true)
    }
    for (const bad of [
      { provider_id: 'grok-cli', binding_sha256: digest },
      { provider_id: 'deepseek-cli', binding_sha256: digest },
      { provider_id: 'github-copilot', binding_sha256: digest },
      { provider_id: 'claude-code', binding_sha256: 'short' },
      { provider_id: 'claude-code', binding_sha256: digest, extra: 1 },
      'claude-code',
    ])
      expect(validHostBrokerSelection(bad)).toBe(false)
  })
})

describe('pending brokered starts', () => {
  beforeEach(() => localStorage.clear())

  it('replays with the original broker selection, never without it', () => {
    const host_broker = {
      provider_id: 'claude-code' as const,
      binding_sha256: digest,
    }
    savePending(
      {
        command: 'start',
        request_id: 'req-1',
        task: 'Fix parser',
        host_broker,
      },
      binding,
    )
    expect(readPending()).toEqual({
      command: 'start',
      request_id: 'req-1',
      task: 'Fix parser',
      host_broker,
    })
  })

  it('refuses a tampered or scoped brokered replay', () => {
    localStorage.setItem(
      'mars.sessions.v1.pending',
      JSON.stringify({
        command: 'start',
        request_id: 'req-1',
        task: 'Fix parser',
        host_broker: { provider_id: 'grok-cli', binding_sha256: digest },
        binding,
      }),
    )
    expect(() => readPending()).toThrow('invalid pending host broker')
  })
})

describe('provider VM execution contracts', () => {
  it('classifies every supported CAM provider without falling back to unsupported', () => {
    expect(HOST_BROKERED_PROVIDERS).toEqual([
      'claude-code',
      'vibe-cli',
      'codex-cli',
      'antigravity-cli',
    ])
    for (const provider of HOST_BROKERED_PROVIDERS) {
      expect(vmExecutionRequirement(provider)).toContain(
        'brokered from this host account',
      )
    }
    expect(GUEST_LOGIN_PROVIDERS).toEqual([
      'gemini-cli',
      'grok-cli',
      'cursor',
      'github-copilot',
      'deepseek-cli',
      'opencode-cli',
    ])
    for (const provider of GUEST_LOGIN_PROVIDERS) {
      expect(vmExecutionRequirement(provider)).toContain(
        'separately authenticated, CAM-managed guest account is required',
      )
    }
    expect(vmExecutionRequirement('future-runtime')).toContain(
      'unsupported for this provider',
    )
    expect(vmExecutionLabel('guest-login-required')).toBe(
      'Guest login required',
    )
    expect(vmExecutionLabel('host-sign-in-required')).toBe(
      'Host sign-in required',
    )
  })
})
