import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import AddAccountForm from '@/components/AddAccountForm'
import Providers from '@/pages/Providers'
import * as tauri from '@/lib/tauri'
import type {
  DependencyStatus,
  InstallItemResult,
  ProviderDescriptor,
} from '@/types'

vi.mock('@/lib/tauri', async () => {
  const actual = await vi.importActual<typeof tauri>('@/lib/tauri')
  return {
    ...actual,
    listProviders: vi.fn(),
    listDependencies: vi.fn(),
    installDependency: vi.fn(),
    installMissingDependencies: vi.fn(),
  }
})

const SAMPLE_PROVIDERS: ProviderDescriptor[] = [
  {
    id: 'codex-cli',
    displayName: 'Codex CLI',
    vendor: 'OpenAI',
    authKinds: ['oauth'],
    maturity: 'supported',
    installState: 'not-installed',
    capabilities: ['add-account', 'launch-tool'],
  },
  {
    id: 'claude-code',
    displayName: 'Claude Code',
    vendor: 'Anthropic',
    authKinds: ['oauth'],
    maturity: 'experimental',
    installState: 'installed',
    capabilities: ['launch-tool'],
  },
  {
    id: 'gemini-cli',
    displayName: 'Gemini CLI',
    vendor: 'Google',
    authKinds: ['api-key'],
    maturity: 'experimental',
    installState: 'installed',
    capabilities: ['add-account'],
  },
  {
    id: 'custom/unknown',
    displayName: 'Custom Tool',
    vendor: 'Custom',
    authKinds: ['unknown'],
    maturity: 'planned',
    installState: 'unknown',
    capabilities: [],
  },
]

describe('Providers page onboarding & dual GUI/CLI guidance', () => {
  beforeEach(() => {
    vi.resetAllMocks()
    vi.mocked(tauri.listDependencies).mockResolvedValue([])
    vi.mocked(tauri.listProviders).mockResolvedValue(SAMPLE_PROVIDERS)
  })

  it('gates GUI OAuth links strictly on capabilities and shows install/CLI hints', async () => {
    render(
      <MemoryRouter>
        <Providers />
      </MemoryRouter>,
    )

    await waitFor(() => {
      expect(screen.getByText('Codex CLI')).toBeInTheDocument()
    })

    // Only codex-cli has both add-account and oauth
    const oauthLinks = screen.getAllByRole('link', {
      name: 'Sign in (GUI OAuth)',
    })
    expect(oauthLinks).toHaveLength(1)
    expect(oauthLinks[0]).toHaveAttribute(
      'href',
      '/accounts?provider=codex-cli',
    )

    // not-installed codex-cli shows install hint + CLI login
    expect(screen.getByText('npm install -g @openai/codex')).toBeInTheDocument()
    expect(screen.getByText('codex login')).toBeInTheDocument()

    // installed claude-code (oauth without add-account) shows CLI login but no install hint
    expect(screen.getByText('claude auth login')).toBeInTheDocument()
    expect(
      screen.queryByText('npm install -g @anthropic-ai/claude-code'),
    ).not.toBeInTheDocument()

    // unknown provider renders honest fallback without fabricated commands
    expect(
      screen.getByText('No automated setup instructions for this provider.'),
    ).toBeInTheDocument()

    expect(screen.getByText('Gemini CLI')).toBeInTheDocument()
    expect(
      screen.getByRole('link', { name: 'Manage accounts' }),
    ).toHaveAttribute('href', '/accounts?provider=gemini-cli')
    expect(
      screen.getByText(
        /Personal Google Account OAuth for Gemini CLI is deprecated/,
      ),
    ).toBeInTheDocument()

    // Antigravity CLI onboarding is reachable even before an in-app provider adapter is registered
    expect(
      screen.getByRole('heading', {
        name: 'Additional Supported CLI Runtimes',
      }),
    ).toBeInTheDocument()
    expect(
      screen.getByText(
        'curl -fsSL https://antigravity.google/cli/install.sh | bash',
      ),
    ).toBeInTheDocument()
    expect(screen.getByText('agy login --no-browser')).toBeInTheDocument()
  })

  it('uses the Antigravity, Vibe, and Copilot provider rows for onboarding and installs', async () => {
    vi.mocked(tauri.listProviders).mockResolvedValue([
      {
        id: 'antigravity-cli',
        displayName: 'Antigravity CLI',
        vendor: 'Google',
        authKinds: ['oauth'],
        maturity: 'experimental',
        installState: 'not-installed',
        capabilities: ['add-account', 'switch-account', 'launch-tool'],
      },
      {
        id: 'vibe-cli',
        displayName: 'Mistral Vibe',
        vendor: 'Mistral AI',
        authKinds: ['oauth', 'api-key'],
        maturity: 'experimental',
        installState: 'installed',
        capabilities: ['add-account', 'switch-account', 'launch-tool'],
      },
      {
        id: 'github-copilot',
        displayName: 'GitHub Copilot',
        vendor: 'GitHub',
        authKinds: ['oauth', 'api-key'],
        maturity: 'experimental',
        installState: 'not-installed',
        capabilities: ['add-account', 'launch-tool'],
      },
    ])
    vi.mocked(tauri.listDependencies).mockResolvedValue([
      dependency({
        id: 'antigravity-cli',
        displayName: 'Antigravity CLI (agy)',
        canAutoInstall: false,
        installCommandDisplay: null,
        manualNote: 'Install the Antigravity CLI manually on Windows.',
      }),
      dependency({ id: 'vibe-cli', installed: true }),
      dependency({
        id: 'github-copilot',
        displayName: 'GitHub Copilot',
        installCommandDisplay: 'npm install -g @github/copilot',
      }),
    ])
    render(
      <MemoryRouter>
        <Providers />
      </MemoryRouter>,
    )

    await waitFor(() => {
      expect(screen.getByText('Antigravity CLI')).toBeInTheDocument()
    })
    expect(screen.getByText('Mistral Vibe')).toBeInTheDocument()
    const oauthLinks = screen.getAllByRole('link', {
      name: 'Sign in (GUI OAuth)',
    })
    expect(oauthLinks.map((link) => link.getAttribute('href'))).toEqual([
      '/accounts?provider=antigravity-cli',
      '/accounts?provider=vibe-cli',
      '/accounts?provider=github-copilot',
    ])
    expect(screen.getByText('agy login --no-browser')).toBeInTheDocument()
    expect(screen.getByText('vibe --setup')).toBeInTheDocument()
    expect(screen.queryByText('uv tool install mistral-vibe')).toBeNull()
    expect(
      screen.getByText('Install the Antigravity CLI manually on Windows.'),
    ).toBeInTheDocument()
    expect(
      screen.queryByRole('button', { name: 'Install Antigravity CLI' }),
    ).toBeNull()
    expect(screen.getByText('copilot login')).toBeInTheDocument()
    expect(
      screen.getByRole('button', { name: 'Install GitHub Copilot' }),
    ).toBeEnabled()
    expect(
      screen.queryByRole('heading', {
        name: 'Additional Supported CLI Runtimes',
      }),
    ).toBeNull()
  })

  it('switches OS setup tabs and surfaces exact verified prerequisite commands and disclosures', async () => {
    const user = userEvent.setup()
    render(
      <MemoryRouter>
        <Providers />
      </MemoryRouter>,
    )

    await waitFor(() => {
      expect(
        screen.getByRole('tab', { name: 'macOS (Lima)' }),
      ).toBeInTheDocument()
    })

    await user.click(screen.getByRole('tab', { name: 'macOS (Lima)' }))
    expect(
      screen.getByText('python3 scripts/macos/mars-macos-setup.py --plan'),
    ).toBeInTheDocument()
    expect(
      screen.getByText(
        'python3 scripts/macos/mars-macos-run.py --execute --repo /home/<linux-user>/repo -- doctor --repo .',
      ),
    ).toBeInTheDocument()
    expect(
      screen.getByText('limactl shell --workdir / mars-linux -- codex login'),
    ).toBeInTheDocument()
    expect(
      screen.getByText(
        /verifies or installs a compatible guest MARS binary automatically during `--apply`/i,
      ),
    ).toBeInTheDocument()

    await user.click(screen.getByRole('tab', { name: 'Windows (WSL2)' }))
    expect(
      screen.getByText(
        String.raw`.\scripts\wsl\mars-wsl-setup.ps1 -Apply -Distro Ubuntu`,
      ),
    ).toBeInTheDocument()
    expect(
      screen.getByText('wsl -d Ubuntu -- mars doctor --repo <linux-repo>'),
    ).toBeInTheDocument()
    expect(
      screen.getByText(
        /may restart the distro, but does not install MARS itself/i,
      ),
    ).toBeInTheDocument()

    await user.click(screen.getByRole('tab', { name: 'Linux (Native)' }))
    expect(
      screen.getByText('./target/release/mars doctor --repo .'),
    ).toBeInTheDocument()
  })

  it('handles clipboard failure gracefully without throwing', async () => {
    const user = userEvent.setup()
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: {
        writeText: vi.fn().mockRejectedValue(new Error('Clipboard denied')),
      },
    })

    render(
      <MemoryRouter>
        <Providers />
      </MemoryRouter>,
    )

    await waitFor(() => {
      expect(
        screen.getAllByRole('button', { name: 'Copy' }).length,
      ).toBeGreaterThan(0)
    })

    await user.click(screen.getAllByRole('button', { name: 'Copy' })[0]!)
    await waitFor(() => {
      expect(
        screen.getByText(/Clipboard unavailable; copy the command manually\./i),
      ).toBeInTheDocument()
    })
  })

  it('conditionally renders CLI sign-in alternative in AddAccountForm', () => {
    const { rerender } = render(
      <AddAccountForm
        provider={SAMPLE_PROVIDERS[0]!}
        disabled={false}
        onAdd={vi.fn().mockResolvedValue(true)}
      />,
    )

    expect(screen.getByText('Prefer CLI sign-in?')).toBeInTheDocument()
    expect(screen.getByText('codex login')).toBeInTheDocument()
    expect(
      screen.getByText('limactl shell --workdir / mars-linux -- codex login'),
    ).toBeInTheDocument()
    expect(
      screen.getByText(
        /from your macOS host to authenticate inside the Lima guest VM/i,
      ),
    ).toBeInTheDocument()
    expect(
      screen.getByText(
        /does not automatically create a MARS-managed stored account/i,
      ),
    ).toBeInTheDocument()

    rerender(
      <AddAccountForm
        provider={SAMPLE_PROVIDERS[3]!}
        disabled={false}
        onAdd={vi.fn().mockResolvedValue(true)}
      />,
    )
    expect(screen.queryByText('Prefer CLI sign-in?')).not.toBeInTheDocument()
  })
})

function dependency(
  overrides: Partial<DependencyStatus> & Pick<DependencyStatus, 'id'>,
): DependencyStatus {
  return {
    displayName: overrides.id,
    category: 'providerCli',
    installed: false,
    canAutoInstall: true,
    installCommandDisplay: `install ${overrides.id}`,
    manualNote: null,
    resolvedPath: null,
    ...overrides,
  }
}

function installResult(
  overrides: Partial<InstallItemResult> & Pick<InstallItemResult, 'id'>,
): InstallItemResult {
  return {
    displayName: overrides.id,
    commandDisplay: `install ${overrides.id}`,
    succeeded: true,
    installedAfter: true,
    exitCode: 0,
    outputSummary: '',
    error: null,
    ...overrides,
  }
}

const MISSING_NODE = dependency({
  id: 'node',
  displayName: 'Node.js & npm',
  category: 'hostPrerequisite',
  installCommandDisplay: 'brew install node',
})
const MISSING_CODEX = dependency({
  id: 'codex-cli',
  displayName: 'Codex CLI',
  installCommandDisplay: 'npm install -g @openai/codex',
})
const MISSING_MARS = dependency({
  id: 'mars',
  displayName: 'MARS CLI',
  category: 'hostPrerequisite',
  canAutoInstall: false,
  installCommandDisplay: null,
  manualNote: 'Install with cargo install --locked --path . --bin mars.',
})

function renderProviders() {
  return render(
    <MemoryRouter>
      <Providers />
    </MemoryRouter>,
  )
}

describe('Providers one-button dependency installer', () => {
  beforeEach(() => {
    vi.resetAllMocks()
    vi.mocked(tauri.listProviders).mockResolvedValue(SAMPLE_PROVIDERS)
  })

  it('installs a single missing provider CLI from its row and refreshes status', async () => {
    const user = userEvent.setup()
    vi.mocked(tauri.listDependencies)
      .mockResolvedValueOnce([MISSING_NODE, MISSING_CODEX, MISSING_MARS])
      .mockResolvedValue([
        { ...MISSING_NODE, installed: true },
        { ...MISSING_CODEX, installed: true, resolvedPath: '/bin/codex' },
        MISSING_MARS,
      ])
    let finish: (result: InstallItemResult) => void = () => undefined
    vi.mocked(tauri.installDependency).mockReturnValue(
      new Promise((resolve) => {
        finish = resolve
      }),
    )
    renderProviders()

    const install = await screen.findByRole('button', {
      name: 'Install Codex CLI',
    })
    // Only the not-installed, auto-installable provider gets a row button.
    expect(
      screen.queryByRole('button', { name: 'Install Claude Code' }),
    ).not.toBeInTheDocument()
    expect(screen.getByText('3 missing')).toBeInTheDocument()
    await user.click(install)

    expect(tauri.installDependency).toHaveBeenCalledWith('codex-cli')
    expect(
      await screen.findByRole('button', { name: 'Installing Codex CLI' }),
    ).toBeDisabled()
    expect(
      screen.getByRole('status', { name: 'Installation progress' }),
    ).toHaveTextContent('npm install -g @openai/codex')
    expect(screen.getByRole('button', { name: 'Refresh' })).toBeDisabled()

    finish(
      installResult({
        id: 'codex-cli',
        displayName: 'Codex CLI',
        commandDisplay: 'npm install -g @openai/codex',
      }),
    )

    const result = await screen.findByRole('status', {
      name: 'Install result',
    })
    expect(result).toHaveTextContent('Installed 1 of 1')
    expect(result).toHaveTextContent('Codex CLI installed')
    expect(tauri.listProviders).toHaveBeenCalledTimes(2)
    expect(tauri.listDependencies).toHaveBeenCalledTimes(2)
    await waitFor(() => {
      expect(
        screen.queryByRole('button', { name: /Install Codex CLI/ }),
      ).not.toBeInTheDocument()
    })
    expect(screen.queryByRole('button', { name: 'Installing…' })).toBeNull()
  })

  it('installs the exact previewed dependencies and surfaces failures with retry', async () => {
    const user = userEvent.setup()
    vi.mocked(tauri.listDependencies).mockResolvedValue([
      MISSING_NODE,
      MISSING_CODEX,
      MISSING_MARS,
    ])
    let finish: (results: InstallItemResult[]) => void = () => undefined
    vi.mocked(tauri.installMissingDependencies).mockReturnValue(
      new Promise((resolve) => {
        finish = resolve
      }),
    )
    renderProviders()

    const all = await screen.findByRole('button', {
      name: 'Install missing (2)',
    })
    const preview = screen.getByRole('region', {
      name: 'Dependency install preview',
    })
    const previewItems = within(preview).getAllByRole('listitem')
    expect(previewItems).toHaveLength(2)
    expect(previewItems[0]).toHaveTextContent('brew install node')
    expect(previewItems[1]).toHaveTextContent('npm install -g @openai/codex')
    await user.click(all)

    expect(tauri.installMissingDependencies).toHaveBeenCalledExactlyOnceWith([
      'node',
      'codex-cli',
    ])
    expect(all).toBeDisabled()
    expect(
      screen.getByRole('status', { name: 'Installation progress' }),
    ).toHaveTextContent('Installing…')
    expect(
      screen.getByRole('button', { name: 'Install Codex CLI' }),
    ).toBeDisabled()
    expect(screen.getByRole('button', { name: 'Refresh' })).toBeDisabled()

    finish([
      installResult({
        id: 'node',
        displayName: 'Node.js & npm',
        commandDisplay: 'brew install node',
      }),
      installResult({
        id: 'codex-cli',
        displayName: 'Codex CLI',
        commandDisplay: 'npm install -g @openai/codex',
        succeeded: false,
        installedAfter: false,
        exitCode: 243,
        outputSummary: 'npm error code EACCES',
        error: 'Installer exited with code 243',
      }),
    ])

    const alert = await screen.findByRole('alert', { name: 'Install result' })
    expect(alert).toHaveTextContent('Installed 1 of 2')
    expect(alert).toHaveTextContent('Installer exited with code 243')
    expect(
      within(alert).getByLabelText('Codex CLI installer output'),
    ).toHaveTextContent('npm error code EACCES')
    expect(tauri.listProviders).toHaveBeenCalledTimes(2)
    expect(tauri.listDependencies).toHaveBeenCalledTimes(2)

    // Retry re-runs only the failed item through the allowlisted single install.
    vi.mocked(tauri.installDependency).mockResolvedValue(
      installResult({ id: 'codex-cli', displayName: 'Codex CLI' }),
    )
    await user.click(
      within(alert).getByRole('button', { name: 'Retry failed' }),
    )
    expect(tauri.installDependency).toHaveBeenCalledWith('codex-cli')
    expect(
      await screen.findByRole('status', { name: 'Install result' }),
    ).toHaveTextContent('Installed 1 of 1')
  })

  it('reports an install call failure and lists host prerequisites with manual notes', async () => {
    const user = userEvent.setup()
    vi.mocked(tauri.listDependencies).mockResolvedValue([
      MISSING_NODE,
      MISSING_MARS,
    ])
    vi.mocked(tauri.installMissingDependencies)
      .mockRejectedValueOnce(
        new Error('Another installation is already running.'),
      )
      .mockResolvedValueOnce([
        installResult({ id: 'node', displayName: 'Node.js & npm' }),
      ])
    renderProviders()

    const panel = await screen.findByRole('region', {
      name: 'Host Prerequisites',
    })
    expect(within(panel).getByText('brew install node')).toBeInTheDocument()
    expect(
      within(panel).getByText(
        'Install with cargo install --locked --path . --bin mars.',
      ),
    ).toBeInTheDocument()
    // MARS CLI has no automated installer, so no button for it.
    expect(
      within(panel).queryByRole('button', { name: 'Install MARS CLI' }),
    ).not.toBeInTheDocument()
    expect(
      within(panel).getByRole('link', {
        name: 'Install the bundled MARS CLI in Settings',
      }),
    ).toHaveAttribute('href', '/settings')

    await user.click(
      screen.getByRole('button', { name: 'Install missing (1)' }),
    )
    expect(tauri.installMissingDependencies).toHaveBeenCalledExactlyOnceWith([
      'node',
    ])
    expect(tauri.installDependency).not.toHaveBeenCalled()

    const alert = await screen.findByRole('alert', { name: 'Install result' })
    expect(alert).toHaveTextContent('Another installation is already running.')
    await user.click(
      within(alert).getByRole('button', { name: 'Retry installation' }),
    )
    expect(tauri.installMissingDependencies).toHaveBeenNthCalledWith(2, [
      'node',
    ])
    expect(
      await screen.findByRole('status', { name: 'Install result' }),
    ).toHaveTextContent('Installed 1 of 1')
  })

  it('refreshes dependency and provider detection on demand', async () => {
    const user = userEvent.setup()
    vi.mocked(tauri.listDependencies)
      .mockResolvedValueOnce([MISSING_CODEX])
      .mockResolvedValueOnce([{ ...MISSING_CODEX, installed: true }])
    vi.mocked(tauri.listProviders)
      .mockResolvedValueOnce(SAMPLE_PROVIDERS)
      .mockResolvedValueOnce(
        SAMPLE_PROVIDERS.map((provider) =>
          provider.id === 'codex-cli'
            ? { ...provider, installState: 'installed' }
            : provider,
        ),
      )
    renderProviders()

    expect(
      await screen.findByRole('button', { name: 'Install Codex CLI' }),
    ).toBeEnabled()
    await user.click(screen.getByRole('button', { name: 'Refresh' }))
    expect(await screen.findByText('All installed')).toBeInTheDocument()
    expect(
      screen.queryByRole('button', { name: 'Install Codex CLI' }),
    ).toBeNull()
    expect(
      within(screen.getByRole('row', { name: /Codex CLI/ })).getByText(
        'installed',
      ),
    ).toBeInTheDocument()
    expect(tauri.listProviders).toHaveBeenCalledTimes(2)
    expect(tauri.listDependencies).toHaveBeenCalledTimes(2)
  })

  it('shows All installed once nothing is missing and hides Install missing', async () => {
    vi.mocked(tauri.listDependencies).mockResolvedValue([
      { ...MISSING_NODE, installed: true },
    ])
    renderProviders()
    expect(await screen.findByText('All installed')).toBeInTheDocument()
    expect(
      screen.queryByRole('button', { name: /Install missing/ }),
    ).not.toBeInTheDocument()
  })

  it('stays quiet about dependencies when detection is unavailable', async () => {
    vi.mocked(tauri.listDependencies).mockRejectedValue(new Error('no tauri'))
    vi.mocked(tauri.listProviders).mockRejectedValue(new Error('boom'))
    renderProviders()
    expect(
      await screen.findByText(/Failed to load providers: Error: boom/),
    ).toBeInTheDocument()
    expect(screen.queryByText(/no tauri/)).not.toBeInTheDocument()
    expect(screen.queryByText(/missing/)).not.toBeInTheDocument()
  })
})
