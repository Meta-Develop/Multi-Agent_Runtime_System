import { render, screen, waitFor, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import Dashboard from '@/pages/Dashboard'
import {
  OverviewContext,
  type OverviewEvidence,
  type OverviewSession,
} from '@/App'
import { invoke } from '@tauri-apps/api/core'
import {
  accountAuthorityState,
  installMissingDependencies,
  listAccountUsage,
  listAccounts,
  listDependencies,
  listProviders,
  type AccountAuthorityState,
} from '@/lib/tauri'
import type {
  Account,
  DependencyStatus,
  InstallItemResult,
  ProviderAccountList,
  ProviderAccountUsage,
  ProviderDescriptor,
} from '@/types'

vi.mock('@/lib/tauri', () => ({
  accountAuthorityState: vi.fn(async () => ({
    state: 'ready',
    message: 'Account authority is ready.',
    checkGeneration: 1,
  })),
  installBundledCliToPath: vi.fn(),
  installMissingDependencies: vi.fn(async () => []),
  listAccounts: vi.fn(),
  listDependencies: vi.fn(async () => []),
  listProviders: vi.fn(),
  listAccountUsage: vi.fn(async () => []),
  refreshAccountUsage: vi.fn(async () => []),
  setSelectionPolicy: vi.fn(),
}))

describe('Dashboard overview', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    vi.mocked(accountAuthorityState).mockResolvedValue({
      state: 'ready',
      message: 'Account authority is ready.',
      checkGeneration: 1,
    })
    localStorage.clear()
    vi.mocked(listDependencies).mockResolvedValue([])
    vi.mocked(listProviders).mockResolvedValue(PROVIDERS)
    vi.mocked(listAccounts).mockResolvedValue(
      PROVIDERS.map((item) => listing(item)),
    )
    vi.mocked(listAccountUsage).mockResolvedValue([])
  })

  afterEach(() => {
    vi.useRealTimers()
    vi.restoreAllMocks()
  })

  it('produces no "none is selected for app launch" warning for Auto-mode stored accounts with isSelectedForLaunch=false', async () => {
    const launchProvider = provider(
      'antigravity-cli',
      'Antigravity CLI',
      'experimental',
      ['launch-tool'],
    )
    const noLaunchProvider = CODEX_PROVIDER
    vi.mocked(listProviders).mockResolvedValue([
      launchProvider,
      noLaunchProvider,
    ])
    vi.mocked(listAccounts).mockResolvedValue([
      listing(launchProvider, [
        account(launchProvider, { isSelectedForLaunch: false }),
      ]),
      listing(noLaunchProvider, [
        account(noLaunchProvider, { isSelectedForLaunch: false }),
      ]),
    ])
    vi.mocked(listAccountUsage).mockResolvedValue([
      providerUsage(launchProvider),
      providerUsage(noLaunchProvider),
    ])

    render(<Dashboard />, { wrapper: MemoryRouter })

    expect(
      await screen.findByRole('region', { name: 'Antigravity CLI' }),
    ).toBeVisible()
    expect(
      screen.queryByRole('list', { name: 'Adapter status' }),
    ).not.toBeInTheDocument()
    expect(
      screen.queryByText(/none is selected for app launch/i),
    ).not.toBeInTheDocument()
  })

  it('shows a slim empty WorkOverview when no session is observed and avoids probing accounts', async () => {
    vi.mocked(listAccounts).mockResolvedValue(
      PROVIDERS.map((item) => listing(item, [])),
    )
    render(<Dashboard />, { wrapper: MemoryRouter })

    expect(screen.getByRole('heading', { name: 'Overview' })).toBeVisible()
    expect(
      screen.getByText('No session observed in this window.'),
    ).toBeVisible()
    expect(
      screen.queryByText(/Unknown — load planning questions/),
    ).not.toBeInTheDocument()
    expect(
      screen.queryByText(/Not reported — load an assignment preview/),
    ).not.toBeInTheDocument()
    expect(
      await screen.findByText(/No registered accounts to rank yet/),
    ).toBeVisible()
    expect(screen.getByRole('link', { name: 'Open Accounts' })).toHaveAttribute(
      'href',
      '/accounts',
    )
    expect(screen.getByRole('link', { name: 'Open Sessions' })).toHaveAttribute(
      'href',
      '/sessions',
    )
    expect(invoke).not.toHaveBeenCalled()
  })

  it('summarizes the shared first-run failure once with distinct provider names and accessible details', async () => {
    const user = userEvent.setup()
    const providers = [...PROVIDERS, provider('copilot', 'GitHub Copilot')]
    const message = 'Managed Windows authority connection record is required.'
    vi.mocked(accountAuthorityState).mockResolvedValue({
      state: 'setup-required',
      message: 'Account authority setup required.',
      checkGeneration: 12,
    })
    vi.mocked(listProviders).mockResolvedValue(providers)
    vi.mocked(listAccounts).mockResolvedValue(
      providers.map((item) => failedListing(item, message)),
    )

    render(<Dashboard />, { wrapper: MemoryRouter })

    const summary = await screen.findByRole('region', {
      name: /Local credential store/,
    })
    expect(
      await within(summary).findByText(/Affected providers \(6\)/),
    ).toHaveTextContent(providers.map((item) => item.displayName).join(', '))
    expect(
      screen.getAllByRole('heading', { name: /Local credential store/ }),
    ).toHaveLength(1)
    expect(within(summary).getByText('Not set up')).toBeVisible()
    expect(
      within(summary).getByRole('link', {
        name: 'Settings → Local credential store',
      }),
    ).toHaveAttribute('href', '/settings')
    expect(
      screen.queryByRole('list', { name: 'Adapter status' }),
    ).not.toBeInTheDocument()
    expect(screen.getByText(/Account availability is unverified/)).toBeVisible()
    expect(
      screen.queryByText(/No registered accounts to rank yet/),
    ).not.toBeInTheDocument()
    expect(screen.queryByRole('alert')).not.toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Open Sessions' })).toHaveAttribute(
      'href',
      '/sessions',
    )
    expect(screen.getByRole('link', { name: 'Open Accounts' })).toHaveAttribute(
      'href',
      '/accounts',
    )
    expect(screen.getByText(message, { exact: false })).not.toBeVisible()

    await user.click(within(summary).getByText('Technical details'))
    expect(
      within(summary).getByText(/Last completed check 12: Not set up/),
    ).toBeVisible()
    expect(within(summary).getByText('setup-required')).toBeVisible()
    expect(within(summary).getAllByRole('listitem')).toHaveLength(1)
    expect(within(summary).getByRole('listitem')).toHaveTextContent(
      'account listing',
    )
    expect(within(summary).getByText(message, { exact: false })).toBeVisible()
    expect(invoke).not.toHaveBeenCalled()
  })

  it('keeps distinct provider failures beside a shared authority failure', async () => {
    const user = userEvent.setup()
    const [successful, blocked, distinct, retained, missing] = PROVIDERS as [
      ProviderDescriptor,
      ProviderDescriptor,
      ProviderDescriptor,
      ProviderDescriptor,
      ProviderDescriptor,
    ]
    const message = 'Authority connection unavailable'
    vi.mocked(listAccounts).mockResolvedValue([
      listing(successful),
      failedListing(blocked, message),
      {
        ...failedListing(distinct, message),
        outcome: {
          kind: 'failed',
          error: { kind: 'config-read', path: 'config.json', message },
        },
      },
      {
        ...listing(retained),
        outcome: {
          kind: 'listed-with-error',
          error: {
            kind: 'credential-store-unavailable',
            path: null,
            message: 'Credential store locked',
          },
        },
      },
    ])
    vi.mocked(listAccountUsage).mockResolvedValue([providerUsage(successful)])

    render(<Dashboard />, { wrapper: MemoryRouter })

    expect(
      await screen.findByRole('region', { name: successful.displayName }),
    ).toBeVisible()
    const summary = screen.getByRole('region', {
      name: /Local credential store/,
    })
    expect(
      within(summary).getByText(/Affected providers \(1\)/),
    ).toHaveTextContent(blocked.displayName)
    expect(within(summary).getByRole('status')).not.toHaveTextContent(
      'Account authority is ready.',
    )
    const notes = screen.getByRole('list', { name: 'Adapter status' })
    expect(notes).toHaveTextContent(
      `${distinct.displayName}: account listing failed — ${message}`,
    )
    expect(notes).toHaveTextContent('Credential store locked')
    expect(notes).toHaveTextContent(
      `${missing.displayName}: account listing result missing; account availability is unverified.`,
    )
    await user.click(within(summary).getByText('Technical details'))
    expect(within(summary).getAllByRole('listitem')).toHaveLength(1)
  })

  it.each([
    'missing',
    'failed',
    'not-implemented',
    'listed-with-error',
  ] as const)(
    'does not describe %s account results as zero accounts',
    async (kind) => {
      vi.mocked(listProviders).mockResolvedValue([CLAUDE_PROVIDER])
      vi.mocked(listAccounts).mockResolvedValue(
        kind === 'missing'
          ? []
          : [
              {
                ...listing(CLAUDE_PROVIDER, []),
                outcome:
                  kind === 'not-implemented'
                    ? { kind }
                    : {
                        kind,
                        error: {
                          kind: 'config-read',
                          path: null,
                          message: 'Account file unreadable',
                        },
                      },
              },
            ],
      )
      render(<Dashboard />, { wrapper: MemoryRouter })
      expect(
        await screen.findByText(/Account availability is unverified/),
      ).toBeVisible()
      expect(
        screen.queryByText(/No registered accounts to rank yet/),
      ).not.toBeInTheDocument()
    },
  )

  it('refreshes authority and provider results together after ordinary retry recovery', async () => {
    const user = userEvent.setup()
    vi.mocked(accountAuthorityState).mockResolvedValueOnce({
      state: 'setup-required',
      message: 'Managed authority setup required.',
      checkGeneration: 8,
    })
    vi.mocked(listAccounts).mockResolvedValueOnce(
      PROVIDERS.map((item) =>
        failedListing(item, 'Install the managed authority connection'),
      ),
    )
    vi.mocked(listAccountUsage)
      .mockResolvedValueOnce([])
      .mockResolvedValueOnce([providerUsage(CLAUDE_PROVIDER)])

    render(<Dashboard />, { wrapper: MemoryRouter })
    expect(await screen.findByText(/Affected providers \(5\)/)).toBeVisible()

    await user.click(
      screen.getByRole('button', { name: 'Refresh account summary' }),
    )
    expect(
      await screen.findByRole('region', { name: CLAUDE_PROVIDER.displayName }),
    ).toBeVisible()
    // Once healthy, the local credential store notice is completely hidden.
    expect(
      screen.queryByRole('heading', { name: /Local credential store/ }),
    ).not.toBeInTheDocument()
    expect(
      screen.queryByText('Account authority is ready.'),
    ).not.toBeInTheDocument()
    expect(screen.queryByText(/Affected providers/)).not.toBeInTheDocument()
    expect(
      screen.queryByText(/Install the managed authority connection/),
    ).not.toBeInTheDocument()
    expect(
      screen.queryByText(/Account availability is unverified/),
    ).not.toBeInTheDocument()
    for (const request of [
      accountAuthorityState,
      listProviders,
      listAccounts,
      listAccountUsage,
    ]) {
      expect(request).toHaveBeenCalledTimes(2)
    }
    expect(invoke).not.toHaveBeenCalled()
  })

  it('retains different authority diagnostics inside the shared summary', async () => {
    const user = userEvent.setup()
    vi.mocked(listProviders).mockResolvedValue([
      CLAUDE_PROVIDER,
      CODEX_PROVIDER,
    ])
    vi.mocked(listAccounts).mockResolvedValue([
      failedListing(CLAUDE_PROVIDER, 'Authority connection record missing'),
      failedListing(CODEX_PROVIDER, 'Authority connection refused'),
    ])
    render(<Dashboard />, { wrapper: MemoryRouter })
    const affected = await screen.findByText(/Affected providers \(2\)/)
    expect(affected).toHaveTextContent('Claude Code, Codex CLI')
    const summary = screen.getByRole('region', {
      name: /Local credential store/,
    })
    await user.click(within(summary).getByText('Technical details'))
    const diagnostics = within(summary).getAllByRole('listitem')
    expect(diagnostics).toHaveLength(2)
    expect(diagnostics[0]).toHaveTextContent(
      'Claude Code: account-authority-unavailable. Authority connection record missing',
    )
    expect(diagnostics[1]).toHaveTextContent(
      'Codex CLI: account-authority-unavailable. Authority connection refused',
    )
  })

  it('surfaces ordinary account usage failures cleanly', async () => {
    vi.mocked(listAccountUsage).mockRejectedValueOnce(
      new Error('Usage command unavailable'),
    )
    render(<Dashboard />, { wrapper: MemoryRouter })
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'Usage command unavailable',
    )
  })

  it('offers the remembered run without inventing current progress', async () => {
    const id = 'wb-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
    localStorage.setItem('mars.sessions.v1.selected', id)
    render(<Dashboard />, { wrapper: MemoryRouter })
    expect(
      screen.getByRole('link', { name: `Open run ${id}` }),
    ).toHaveAttribute('href', `/sessions?run=${id}`)
    expect(
      screen.getByText(/current progress has not been observed/),
    ).toBeVisible()
    expect(screen.queryByText(/Running —/)).not.toBeInTheDocument()
    await waitFor(() =>
      expect(
        screen.getByRole('button', { name: 'Refresh account summary' }),
      ).toBeEnabled(),
    )
  })

  it('shows full WorkOverview evidence bound to the displayed native attempt when session is present', async () => {
    const runId = 'wb-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'
    const nativeId = 'wb-cccccccccccccccccccccccccccccccc'
    const session: OverviewSession = {
      route: 'Remote SSH · operator',
      observedAt: '2026-11-30T06:00:00Z',
      disconnected: true,
      run: {
        run_id: runId,
        native_run_id: nativeId,
        kind: 'task',
        attempt: 2,
        state: 'running',
        terminal: false,
        freshness: 'saved_snapshot',
        mars: { available: false },
      },
    }
    const evidence: OverviewEvidence = {
      runId,
      nativeRunId: nativeId,
      attempt: 2,
      observedAt: '2026-11-30T05:59:00Z',
      questions: {
        run_id: runId,
        available: true,
        native_agent_questions_available: false,
        questions: [
          {
            question_id: 'q1',
            kind: 'planning_clarification',
            native_run_id: nativeId,
            observations: [],
            prompt: 'Which verification target?',
          },
        ],
      },
      preview: {
        assignment_id: 'primary',
        candidate_validation_status: 'pending',
        native_validation_status: 'failed',
      },
    }
    const value = {
      session,
      evidence,
      setSession: vi.fn(),
      setEvidence: vi.fn(),
    }
    const view = render(
      <MemoryRouter>
        <OverviewContext.Provider value={value}>
          <Dashboard />
        </OverviewContext.Provider>
      </MemoryRouter>,
    )
    expect(screen.getByText('Which verification target?')).toBeVisible()
    expect(screen.getByText(/candidate pending; native failed/)).toBeVisible()
    expect(screen.getByText(/Saved service snapshot/)).toHaveTextContent(
      'Connection unavailable',
    )
    expect(
      screen.getByRole('link', { name: `Open run ${runId}` }),
    ).toHaveAttribute('href', `/sessions?run=${runId}`)
    view.rerender(
      <MemoryRouter>
        <OverviewContext.Provider
          value={{ ...value, evidence: { ...evidence, attempt: 1 } }}
        >
          <Dashboard />
        </OverviewContext.Provider>
      </MemoryRouter>,
    )
    expect(
      screen.queryByText('Which verification target?'),
    ).not.toBeInTheDocument()
    expect(screen.queryByText(/candidate pending/)).not.toBeInTheDocument()
    await waitFor(() =>
      expect(
        screen.getByRole('button', { name: 'Refresh account summary' }),
      ).toBeEnabled(),
    )
  })

  it('shows Required environment setup banner when host prerequisites are missing, installs in one click, and hides once ready', async () => {
    const user = userEvent.setup()
    const missingDeps: DependencyStatus[] = [
      {
        id: 'git',
        displayName: 'Git',
        category: 'hostPrerequisite',
        installed: false,
        canAutoInstall: true,
        installCommandDisplay: 'brew install git',
        manualNote: null,
        resolvedPath: null,
      },
      {
        id: 'mars',
        displayName: 'MARS CLI',
        category: 'hostPrerequisite',
        installed: false,
        canAutoInstall: true,
        installCommandDisplay: 'Link bundled mars CLI to user PATH',
        manualNote: null,
        resolvedPath: null,
        requiresReplaceConfirmation: false,
      },
      {
        id: 'node',
        displayName: 'Node.js & npm',
        category: 'hostPrerequisite',
        installed: false,
        canAutoInstall: true,
        installCommandDisplay: 'brew install node',
        manualNote: null,
        resolvedPath: null,
      },
      {
        id: 'codex-cli',
        displayName: 'Codex CLI',
        category: 'providerCli',
        installed: false,
        canAutoInstall: true,
        installCommandDisplay: 'npm install -g @openai/codex',
        manualNote: null,
        resolvedPath: null,
      },
    ]
    vi.mocked(listDependencies)
      .mockResolvedValueOnce(missingDeps)
      .mockResolvedValueOnce(
        missingDeps.map((dep) =>
          dep.category === 'hostPrerequisite'
            ? { ...dep, installed: true, resolvedPath: `/usr/bin/${dep.id}` }
            : dep,
        ),
      )
    vi.mocked(installMissingDependencies).mockResolvedValue([
      {
        id: 'git',
        displayName: 'Git',
        commandDisplay: 'brew install git',
        succeeded: true,
        installedAfter: true,
        exitCode: 0,
        outputSummary: '',
        error: null,
      },
      {
        id: 'mars',
        displayName: 'MARS CLI',
        commandDisplay: 'Link bundled mars CLI to user PATH',
        succeeded: true,
        installedAfter: true,
        exitCode: 0,
        outputSummary: '',
        error: null,
      },
      {
        id: 'node',
        displayName: 'Node.js & npm',
        commandDisplay: 'brew install node',
        succeeded: true,
        installedAfter: true,
        exitCode: 0,
        outputSummary: '',
        error: null,
      },
    ] satisfies InstallItemResult[])

    render(<Dashboard />, { wrapper: MemoryRouter })

    const banner = await screen.findByRole('region', {
      name: 'Required environment setup',
    })
    expect(
      within(banner).getByRole('link', { name: 'Open Providers' }),
    ).toHaveAttribute('href', '/providers')
    expect(within(banner).queryByText('Codex CLI')).not.toBeInTheDocument()
    const setupButton = within(banner).getByRole('button', {
      name: 'Set up environment (3)',
    })
    await user.click(setupButton)

    expect(installMissingDependencies).toHaveBeenCalledExactlyOnceWith([
      'git',
      'mars',
      'node',
    ])
    expect(
      await screen.findByRole('status', { name: 'Install result' }),
    ).toHaveTextContent('Installed 3 of 3')
    await waitFor(() => {
      expect(
        screen.queryByRole('region', { name: 'Required environment setup' }),
      ).not.toBeInTheDocument()
    })
    await user.click(screen.getByRole('button', { name: 'Dismiss' }))
    expect(
      screen.queryByRole('status', { name: 'Install result' }),
    ).not.toBeInTheDocument()
  })

  it('renders no setup banner when all required prerequisites are installed or listDependencies rejects', async () => {
    vi.mocked(listDependencies).mockResolvedValueOnce([
      {
        id: 'git',
        displayName: 'Git',
        category: 'hostPrerequisite',
        installed: true,
        canAutoInstall: false,
        installCommandDisplay: null,
        manualNote: null,
        resolvedPath: '/usr/bin/git',
      },
      {
        id: 'github-cli',
        displayName: 'GitHub CLI (gh)',
        category: 'optionalIntegration',
        installed: false,
        canAutoInstall: true,
        installCommandDisplay: 'brew install gh',
        manualNote: null,
        resolvedPath: null,
      },
    ])

    const { unmount } = render(<Dashboard />, { wrapper: MemoryRouter })
    await waitFor(() =>
      expect(
        screen.getByRole('button', { name: 'Refresh account summary' }),
      ).toBeEnabled(),
    )
    expect(
      screen.queryByRole('region', { name: 'Required environment setup' }),
    ).not.toBeInTheDocument()
    unmount()

    vi.mocked(listDependencies).mockRejectedValueOnce(new Error('no tauri'))
    render(<Dashboard />, { wrapper: MemoryRouter })
    await waitFor(() =>
      expect(
        screen.getByRole('button', { name: 'Refresh account summary' }),
      ).toBeEnabled(),
    )
    expect(
      screen.queryByRole('region', { name: 'Required environment setup' }),
    ).not.toBeInTheDocument()
    expect(screen.queryByRole('alert')).not.toBeInTheDocument()
  })
})

describe('Dashboard native account authority errors', () => {
  beforeEach(async () => {
    vi.clearAllMocks()
    localStorage.clear()
    const native =
      await vi.importActual<typeof import('@/lib/tauri')>('@/lib/tauri')
    vi.mocked(accountAuthorityState).mockImplementation(
      native.accountAuthorityState,
    )
    vi.mocked(listProviders).mockImplementation(native.listProviders)
    vi.mocked(listAccounts).mockImplementation(native.listAccounts)
    vi.mocked(listAccountUsage).mockImplementation(native.listAccountUsage)
  })

  it.each(['setup-required', 'invalid-configuration', 'unavailable'] as const)(
    'groups typed native %s rejections and recovers through Retry connection',
    async (state) => {
      const user = userEvent.setup()
      let recovered = false
      const cause = {
        code: 'account-authority-unavailable',
        state,
        message:
          'Open Settings and retry account authority after operator setup.',
        privateConnection: 'secret-must-never-be-rendered',
      }
      vi.mocked(invoke).mockImplementation(async (command) => {
        if (!recovered) throw cause
        switch (command) {
          case 'account_authority_state':
            return {
              state: 'ready',
              message: 'Account authority is ready.',
              checkGeneration: 4,
            } satisfies AccountAuthorityState
          case 'list_providers':
            return [CLAUDE_PROVIDER]
          case 'list_accounts':
            return [listing(CLAUDE_PROVIDER)]
          case 'list_account_usage':
            return [providerUsage(CLAUDE_PROVIDER)]
          default:
            throw new Error(`Unexpected command: ${command}`)
        }
      })
      render(<Dashboard />, { wrapper: MemoryRouter })
      expect(
        await screen.findByText(/Could not check the local credential store/),
      ).toBeVisible()
      await waitFor(() =>
        expect(
          screen.getByRole('button', { name: 'Retry connection' }),
        ).toBeEnabled(),
      )
      const summary = screen.getByRole('region', {
        name: /Local credential store/,
      })
      expect(
        within(summary).getByRole('link', {
          name: 'Settings → Local credential store',
        }),
      ).toHaveAttribute('href', '/settings')
      expect(screen.queryByText(/Affected providers/)).not.toBeInTheDocument()
      expect(
        screen.queryByText(/No providers were returned/),
      ).not.toBeInTheDocument()
      expect(
        screen.queryByText(/No registered accounts to rank yet/),
      ).not.toBeInTheDocument()
      expect(screen.queryByRole('alert')).not.toBeInTheDocument()
      await user.click(within(summary).getByText('Technical details'))
      const diagnostic = within(summary).getByRole('listitem')
      expect(diagnostic).toHaveTextContent(
        `account-authority-unavailable (${state})`,
      )
      expect(diagnostic).toHaveTextContent('providers, accounts')
      expect(diagnostic).toHaveTextContent(cause.message)
      expect(
        screen.queryByText(
          /\[object Object\]|secret-must-never-be-rendered|privateConnection/,
        ),
      ).not.toBeInTheDocument()
      expect(screen.queryByText(/Last completed check/)).not.toBeInTheDocument()

      recovered = true
      await user.click(screen.getByRole('button', { name: 'Retry connection' }))
      await waitFor(() =>
        expect(
          screen.queryByRole('heading', { name: /Local credential store/ }),
        ).not.toBeInTheDocument(),
      )
      expect(
        await screen.findByRole('region', {
          name: CLAUDE_PROVIDER.displayName,
        }),
      ).toBeVisible()
      expect(
        screen.queryByText(cause.message, { exact: false }),
      ).not.toBeInTheDocument()
      expect(
        screen.queryByText(/Could not check the local credential store/),
      ).not.toBeInTheDocument()
      expect(screen.queryByRole('alert')).not.toBeInTheDocument()
      expect(vi.mocked(invoke).mock.calls.map(([command]) => command)).toEqual([
        'list_account_usage',
        'account_authority_state',
        'list_providers',
        'list_accounts',
        'list_account_usage',
        'account_authority_state',
        'list_providers',
        'list_accounts',
      ])
    },
  )
})

const CLAUDE_PROVIDER = provider('claude-code', 'Claude Code')
const CODEX_PROVIDER = provider('codex-cli', 'Codex CLI')
const PROVIDERS: ProviderDescriptor[] = [
  CLAUDE_PROVIDER,
  CODEX_PROVIDER,
  provider('opencode-cli', 'OpenCode', 'supported'),
  provider('grok-cli', 'Grok Build'),
  provider('antigravity-cli', 'Antigravity CLI'),
]

function provider(
  id: string,
  displayName: string,
  maturity: ProviderDescriptor['maturity'] = 'experimental',
  capabilities: ProviderDescriptor['capabilities'] = [],
): ProviderDescriptor {
  return {
    id,
    displayName,
    vendor: 'Vendor',
    authKinds: ['oauth'],
    maturity,
    installState: 'installed',
    capabilities,
  }
}

function accountLabel(item: ProviderDescriptor): string {
  return `${item.displayName} work`
}

function account(
  item: ProviderDescriptor,
  partial: Partial<Account> = {},
): Account {
  return {
    id: `${item.id}-work`,
    providerId: item.id,
    label: accountLabel(item),
    maskedIdentity: 'a***@example.com',
    authKind: 'oauth',
    isActive: false,
    isSelectedForLaunch: false,
    isStored: true,
    isIncomplete: false,
    expiresAt: null,
    ...partial,
  }
}

function listing(
  item: ProviderDescriptor,
  accounts: Account[] = [account(item)],
): ProviderAccountList {
  return {
    providerId: item.id,
    accounts,
    outcome: { kind: 'listed' },
  }
}

function providerUsage(item: ProviderDescriptor): ProviderAccountUsage {
  const acct = account(item)
  return {
    providerId: item.id,
    selectionMode: 'auto',
    pinnedAccountId: null,
    autoSelectedAccountId: acct.id,
    accounts: [
      {
        accountId: acct.id,
        label: acct.label,
        rank: 1,
        eligibility: 'eligible',
        nearExhaustion: false,
        isAutoSelected: true,
        isPinned: false,
        isSelected: false,
        throttledUntil: null,
        quota: [],
        refreshFailed: false,
      },
    ],
  }
}

function failedListing(
  item: ProviderDescriptor,
  message: string,
): ProviderAccountList {
  return {
    ...listing(item, []),
    outcome: {
      kind: 'failed',
      error: {
        kind: 'account-authority-unavailable',
        path: null,
        message,
      },
    },
  }
}
