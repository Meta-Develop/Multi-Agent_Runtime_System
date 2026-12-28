import { beforeEach, describe, expect, it } from 'vitest'
import { readPending, savePending } from './sessions'
import {
  hostBrokerSelection,
  validHostBrokerSelection,
  type VmCamReadiness,
} from './vmCamReadiness'

const digest = 'a'.repeat(64)

function readiness(overrides: Partial<VmCamReadiness> = {}): VmCamReadiness {
  return {
    providerId: 'claude-code',
    state: 'vm-execution-ready',
    executionSupport: 'host-broker-required',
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
    expect(hostBrokerSelection(readiness())).toEqual({
      provider_id: 'claude-code',
      binding_sha256: digest,
    })
    for (const blocked of [
      readiness({ state: 'host-signed-in' }),
      readiness({ state: 'catalog-unobserved' }),
      readiness({ brokerRouteReady: false }),
      readiness({ providerId: 'codex-cli' }),
      readiness({ bindingSha256: null }),
      readiness({ bindingSha256: 'A'.repeat(64) }),
      null,
    ])
      expect(hostBrokerSelection(blocked)).toBeNull()
  })

  it('validates the exact wire shape', () => {
    expect(
      validHostBrokerSelection({
        provider_id: 'claude-code',
        binding_sha256: digest,
      }),
    ).toBe(true)
    for (const bad of [
      { provider_id: 'codex-cli', binding_sha256: digest },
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
        host_broker: { provider_id: 'codex-cli', binding_sha256: digest },
        binding,
      }),
    )
    expect(() => readPending()).toThrow('invalid pending host broker')
  })
})
