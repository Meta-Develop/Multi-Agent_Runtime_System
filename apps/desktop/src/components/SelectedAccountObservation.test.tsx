import { act, fireEvent, render, screen } from '@testing-library/react'
import { invoke } from '@tauri-apps/api/core'
import { describe, expect, it, vi } from 'vitest'
import SelectedAccountObservation from './SelectedAccountObservation'
import type {
  AccountObserveResult,
  ModelsObservation,
  ObservedModel,
  SelectedAccountBinding,
} from '@/types'

const binding: SelectedAccountBinding = {
  providerId: 'grok-cli',
  accountId: 'work',
  accountIncarnation: 'incarnation-1',
  selectionRevision: 7,
}

type ObservationFixture = AccountObserveResult & {
  models: {
    content: ModelsObservation & { models: [ObservedModel] }
  }
}

function observation(): ObservationFixture {
  return {
    binding,
    observedAt: '2026-10-03T00:00:00Z',
    auth: { outcome: { kind: 'unavailable' } },
    quota: { outcome: { kind: 'unknown' } },
    models: {
      outcome: { kind: 'observed' },
      content: {
        models: [{ modelId: 'fixture-model', access: 'available' }],
        provenance: {
          sourceKind: 'authenticated-catalog',
          fetchedAt: '2026-10-03T00:00:00Z',
          stale: false,
          principalBinding: binding,
          accessBasis: 'confirmed-model-entitlement',
        },
      },
    },
  }
}

function stub(result: AccountObserveResult, selections = [binding, binding]) {
  vi.mocked(invoke).mockImplementation(async (command) => {
    if (command === 'selected_account_binding')
      return selections.shift() ?? null
    if (command === 'observe_account') return result
    throw new Error('Unexpected fixture IPC')
  })
}

function mount() {
  return render(
    <SelectedAccountObservation
      providerId="grok-cli"
      accountId="work"
      disabled={false}
    />,
  )
}

function check() {
  fireEvent.click(
    screen.getByRole('button', {
      name: 'Check selected account access for grok-cli',
    }),
  )
}

describe('selected account observation', () => {
  it('checks only on request and sends the exact public binding, without selecting or logging in', async () => {
    stub(observation())
    mount()
    expect(invoke).not.toHaveBeenCalled()
    check()
    await screen.findByText('fixture-model: Available')
    expect(invoke).toHaveBeenCalledWith('observe_account', {
      request: { binding, categories: ['auth', 'models', 'quota'] },
    })
    expect(vi.mocked(invoke).mock.calls.map(([command]) => command)).toEqual([
      'selected_account_binding',
      'observe_account',
      'selected_account_binding',
    ])
    expect(screen.getByRole('status')).toHaveTextContent(
      'Auth: Observation unsupported',
    )
    expect(screen.getByRole('status')).toHaveTextContent('Quota: Unknown')
    expect(
      screen.getByText(/Catalog source: Authenticated provider catalog/),
    ).toBeInTheDocument()
  })

  it('keeps VM execution unavailable after valid host authentication and catalog observations', async () => {
    const result = observation()
    result.auth = {
      outcome: { kind: 'observed' },
      content: { authKind: 'oauth' },
    }
    stub(result)
    mount()
    expect(screen.getByTestId('vm-execution-readiness')).toHaveTextContent(
      'Catalog unobserved',
    )
    check()
    await screen.findByText('fixture-model: Available')
    expect(screen.getByTestId('vm-execution-readiness')).toHaveTextContent(
      'Catalog observed',
    )
    expect(screen.getByTestId('vm-execution-readiness')).toHaveTextContent(
      'a separately authenticated, CAM-managed guest account is required',
    )
    expect(screen.getByTestId('vm-execution-readiness')).toHaveTextContent(
      'Host authentication and catalog observations do not confirm VM execution readiness',
    )
  })

  it.each([
    ['claude-code', 'check VM readiness to verify the selected account'],
    [
      'codex-cli',
      'a separately authenticated, CAM-managed guest account is required',
    ],
    [
      'gemini-cli',
      'a separately authenticated, CAM-managed guest account is required',
    ],
    [
      'grok-cli',
      'a separately authenticated, CAM-managed guest account is required',
    ],
    [
      'cursor',
      'a separately authenticated, CAM-managed guest account is required',
    ],
    [
      'antigravity-cli',
      'a separately authenticated, CAM-managed guest account is required',
    ],
    ['vibe-cli', 'VM execution is brokered from this host account'],
    [
      'github-copilot',
      'a separately authenticated, CAM-managed guest account is required',
    ],
    ['future-runtime', 'unsupported for this provider'],
  ])(
    'shows the actual VM execution requirement for %s without probing',
    (providerId, detail) => {
      render(
        <SelectedAccountObservation
          providerId={providerId}
          accountId="work"
          disabled={false}
        />,
      )
      expect(screen.getByTestId('vm-execution-readiness')).toHaveTextContent(
        detail,
      )
      expect(invoke).not.toHaveBeenCalled()
    },
  )

  it.each(['missing', 'cache', 'stale', 'unknown'] as const)(
    'never promotes %s catalog evidence into known model access',
    async (kind) => {
      const result = observation()
      const catalog = result.models!.content!
      if (kind === 'missing') delete catalog.provenance
      if (kind === 'cache')
        catalog.provenance!.sourceKind = 'managed-home-cache'
      if (kind === 'stale') catalog.provenance!.stale = true
      if (kind === 'unknown') delete catalog.models[0].access
      stub(result)
      mount()
      check()
      await screen.findByText('fixture-model: Access unknown')
      expect(
        screen.queryByText('fixture-model: Available'),
      ).not.toBeInTheDocument()
      if (kind === 'stale')
        expect(
          screen.getByText(/Catalog metadata is stale/),
        ).toBeInTheDocument()
      if (kind === 'cache')
        expect(
          screen.getByText(/Catalog source: Managed account cache/),
        ).toBeInTheDocument()
    },
  )

  it('preserves confirmed unavailable separately from unknown access', async () => {
    const result = observation()
    result.models!.content!.models[0].access = 'unavailable'
    stub(result)
    mount()
    check()
    await screen.findByText('fixture-model: Unavailable')
  })

  it.each([
    'providerId',
    'accountId',
    'accountIncarnation',
    'selectionRevision',
  ] as const)('refuses a response with another %s', async (field) => {
    const result = observation()
    result.binding = {
      ...binding,
      [field]: field === 'selectionRevision' ? 8 : 'other',
    }
    stub(result)
    mount()
    check()
    await screen.findByText(/Selected account access could not be confirmed/)
    expect(screen.queryByText(/fixture-model:/)).not.toBeInTheDocument()
  })

  it('refuses a different catalog principal even when the outer binding matches', async () => {
    const result = observation()
    result.models!.content!.provenance!.principalBinding = {
      ...binding,
      accountId: 'other',
    }
    stub(result)
    mount()
    check()
    await screen.findByText(/Selected account access could not be confirmed/)
    expect(screen.queryByText(/fixture-model:/)).not.toBeInTheDocument()
  })

  it('refuses a selection revision changed while observation was running', async () => {
    stub(observation(), [binding, { ...binding, selectionRevision: 8 }])
    mount()
    check()
    await screen.findByText(/Selected account access could not be confirmed/)
    expect(screen.queryByText(/fixture-model:/)).not.toBeInTheDocument()
  })

  it('does not observe an account different from the displayed selected account', async () => {
    stub(observation(), [{ ...binding, accountId: 'other' }])
    mount()
    check()
    await screen.findByText(/Selected account access could not be confirmed/)
    expect(vi.mocked(invoke).mock.calls.map(([command]) => command)).toEqual([
      'selected_account_binding',
    ])
  })

  it('discards a pending observation after account selection remounts the view', async () => {
    let resolve: (result: AccountObserveResult) => void = () => {
      throw new Error('Fixture not started')
    }
    const pending = new Promise<AccountObserveResult>((complete) => {
      resolve = complete
    })
    vi.mocked(invoke).mockImplementation(async (command) => {
      if (command === 'selected_account_binding') return binding
      if (command === 'observe_account') return pending
      throw new Error('Unexpected fixture IPC')
    })
    const view = mount()
    check()
    await act(async () => {
      await Promise.resolve()
    })
    view.rerender(
      <SelectedAccountObservation
        key="other"
        providerId="grok-cli"
        accountId="other"
        disabled={false}
      />,
    )
    await act(async () => {
      resolve(observation())
      await pending
    })
    expect(screen.getByRole('status')).toHaveTextContent(
      'Selected account access has not been checked',
    )
    expect(screen.queryByText(/fixture-model:/)).not.toBeInTheDocument()
    expect(vi.mocked(invoke).mock.calls.map(([command]) => command)).toEqual([
      'selected_account_binding',
      'observe_account',
    ])
  })

  it('does not render raw IPC failure text or retry automatically', async () => {
    vi.mocked(invoke).mockRejectedValue(new Error('FAKE-secret-error'))
    mount()
    check()
    await screen.findByText(/Selected account access could not be confirmed/)
    expect(screen.queryByText(/FAKE-secret-error/)).not.toBeInTheDocument()
    expect(invoke).toHaveBeenCalledTimes(1)
  })

  it.each([
    [
      'vm-execution-ready',
      true,
      'VM execution ready. Host account, catalog and relay custody are verified.',
    ],
    ['host-signed-in', false, 'Host signed in.'],
    ['catalog-unobserved', false, 'Catalog unobserved.'],
    ['host-sign-in-required', false, 'Host sign-in required.'],
  ] as const)(
    'shows Desktop VM readiness %s only after an explicit check',
    async (state, routeReady, label) => {
      vi.mocked(invoke).mockImplementation(async (command, args) => {
        if (command !== 'vm_cam_readiness') throw new Error('Unexpected IPC')
        expect(args).toEqual({ providerId: 'claude-code' })
        return {
          providerId: 'claude-code',
          state,
          executionSupport: 'host-broker-required',
          hostSignedIn: state !== 'host-sign-in-required',
          vmExecutionReady: state === 'vm-execution-ready',
          reason: 'Host account, catalog and relay custody are verified.',
          routeKind: 'lima',
          brokerRouteReady: routeReady,
          routeReason: routeReady ? null : 'Choose a Lima route.',
          selectionRevision: 3,
          bindingSha256: 'a'.repeat(64),
          catalogSha256: 'b'.repeat(64),
          catalogObservedAt: '2026-12-24T00:00:00Z',
          relayDeadlineUnixMillis: 0,
          activeRelays: 1,
          activeRelayDeadlineUnixMillis: 0,
        }
      })
      render(
        <SelectedAccountObservation
          providerId="claude-code"
          accountId="private-account"
          disabled={false}
        />,
      )
      expect(invoke).not.toHaveBeenCalled()
      fireEvent.click(
        screen.getByRole('button', {
          name: 'Check VM execution readiness for claude-code',
        }),
      )
      const line = screen.getByTestId('vm-execution-readiness')
      await vi.waitFor(() =>
        expect(line).toHaveTextContent('Binding aaaaaaaaaaaa…'),
      )
      expect(line.textContent?.startsWith(label)).toBe(true)
      expect(line).toHaveTextContent('Active host relays: 1')
      expect(line).not.toHaveTextContent('private-account')
      expect(line.textContent).not.toContain('a'.repeat(64))
    },
  )

  it('reports a failed VM readiness check without starting anything', async () => {
    vi.mocked(invoke).mockRejectedValue({ code: 'readiness_unavailable' })
    render(
      <SelectedAccountObservation
        providerId="claude-code"
        accountId="work"
        disabled={false}
      />,
    )
    fireEvent.click(
      screen.getByRole('button', {
        name: 'Check VM execution readiness for claude-code',
      }),
    )
    await screen.findByText(
      'VM readiness could not be checked. Nothing was started.',
    )
    expect(vi.mocked(invoke).mock.calls.map(([command]) => command)).toEqual([
      'vm_cam_readiness',
    ])
  })
})
