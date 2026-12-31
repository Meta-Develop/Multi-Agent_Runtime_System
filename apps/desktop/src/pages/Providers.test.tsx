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
    installBundledCliToPath: vi.fn(),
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
    id: 'cursor',
    displayName: 'Cursor',
    vendor: 'Anysphere',
    authKinds: ['oauth'],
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

    // not-installed codex-cli shows install hint + CLI login directly (not collapsed)
    const codexRow = screen.getByRole('row', { name: /Codex CLI/ })
    expect(
      within(codexRow).getByText('npm install -g @openai/codex'),
    ).toBeInTheDocument()
    expect(within(codexRow).getByText('codex login')).toBeInTheDocument()
    expect(
      within(codexRow).queryByText('Setup & CLI commands'),
    ).not.toBeInTheDocument()

    // Duplicate vendor chip is removed from the Provider cell (Vendor column alone shows it)
    expect(codexRow.querySelector('.provider-chip')).toBeNull()
    expect(within(codexRow).getAllByText('OpenAI')).toHaveLength(1)

    // installed claude-code (oauth without add-account) collapses CLI login/notes inside <details>
    const claudeRow = screen.getByRole('row', { name: /Claude Code/ })
    const claudeSummary = within(claudeRow).getByText('Setup & CLI commands')
    const claudeDisclosure = claudeSummary.closest('details')
    expect(claudeDisclosure).not.toBeNull()
    expect(claudeDisclosure).not.toHaveAttribute('open')
    expect(
      within(claudeDisclosure!).getByText('claude auth login'),
    ).toBeInTheDocument()
    expect(
      screen.queryByText('npm install -g @anthropic-ai/claude-code'),
    ).not.toBeInTheDocument()

    // unknown provider renders honest fallback without fabricated commands
    expect(
      screen.getByText('No automated setup instructions for this provider.'),
    ).toBeInTheDocument()

    // Retired Gemini CLI and Cursor are filtered out and never shown in the GUI
    expect(screen.queryByText('Gemini CLI')).not.toBeInTheDocument()
    expect(screen.queryByText('Cursor')).not.toBeInTheDocument()
    expect(
      screen.queryByRole('link', { name: 'Manage accounts' }),
    ).not.toBeInTheDocument()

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
    const vibeRow = screen.getByRole('row', { name: /Mistral Vibe/ })
    const vibeDisclosure = within(vibeRow)
      .getByText('Setup & CLI commands')
      .closest('details')
    expect(vibeDisclosure).not.toBeNull()
    expect(vibeDisclosure).not.toHaveAttribute('open')
    expect(
      within(vibeDisclosure!).getByText('vibe --setup'),
    ).toBeInTheDocument()
    expect(
      within(vibeRow).getByRole('link', { name: 'Sign in (GUI OAuth)' }),
    ).toBeVisible()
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

  it('keeps OS setup guide collapsed by default and switches OS setup tabs when expanded', async () => {
    const user = userEvent.setup()
    render(
      <MemoryRouter>
        <Providers />
      </MemoryRouter>,
    )

    const summary = await screen.findByText(
      'Environment details & OS setup guide',
    )
    const disclosure = summary.closest('details')
    expect(disclosure).not.toBeNull()
    expect(disclosure).not.toHaveAttribute('open')

    await user.click(summary)
    expect(disclosure).toHaveAttribute('open')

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
      screen.getByText('limactl shell --workdir / mars-runtime -- codex login'),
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

    await user.click(
      await screen.findByText('Environment details & OS setup guide'),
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
      screen.getByText('limactl shell --workdir / mars-runtime -- codex login'),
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

const MISSING_GIT = dependency({
  id: 'git',
  displayName: 'Git',
  category: 'hostPrerequisite',
  installCommandDisplay: 'brew install git',
})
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

  it('installs a single missing provider CLI from its row and counts only required prerequisites in the header badge', async () => {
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
    // Header badge counts only missing required host prerequisites (node + mars = 2), not Codex CLI.
    expect(screen.getAllByText('2 required missing')).toHaveLength(2)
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

  it('sets up missing required host prerequisites via one bulk button without individual buttons or provider CLIs, and retries failed items', async () => {
    const user = userEvent.setup()
    vi.mocked(tauri.listDependencies).mockResolvedValue([
      MISSING_GIT,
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

    const banner = await screen.findByRole('region', {
      name: 'Required environment setup',
    })
    const setupButton = within(banner).getByRole('button', {
      name: 'Set up environment (2)',
    })
    // Lists all 3 missing required host prerequisites (git, node, mars), never provider CLIs.
    const bannerItems = within(banner).getAllByRole('listitem')
    expect(bannerItems).toHaveLength(3)
    expect(bannerItems[0]).toHaveTextContent('brew install git')
    expect(bannerItems[1]).toHaveTextContent('brew install node')
    expect(bannerItems[2]).toHaveTextContent(
      'Install with cargo install --locked --path . --bin mars.',
    )
    expect(within(banner).queryByText('Codex CLI')).toBeNull()
    // No individual Install buttons on required host prerequisites.
    expect(
      within(banner).queryByRole('button', { name: 'Install Git' }),
    ).toBeNull()
    expect(
      within(banner).queryByRole('button', { name: 'Install Node.js & npm' }),
    ).toBeNull()

    await user.click(setupButton)

    expect(tauri.installMissingDependencies).toHaveBeenCalledExactlyOnceWith([
      'git',
      'node',
    ])
    expect(setupButton).toBeDisabled()
    expect(
      screen.getByRole('status', { name: 'Installation progress' }),
    ).toHaveTextContent('Installing…')
    expect(
      screen.getByRole('button', { name: 'Install Codex CLI' }),
    ).toBeDisabled()
    expect(screen.getByRole('button', { name: 'Refresh' })).toBeDisabled()

    finish([
      installResult({
        id: 'git',
        displayName: 'Git',
        commandDisplay: 'brew install git',
      }),
      installResult({
        id: 'node',
        displayName: 'Node.js & npm',
        commandDisplay: 'brew install node',
        succeeded: false,
        installedAfter: false,
        exitCode: 243,
        outputSummary: 'brew error permission denied',
        error: 'Installer exited with code 243',
      }),
    ])

    const alert = await screen.findByRole('alert', { name: 'Install result' })
    expect(alert).toHaveTextContent('Installed 1 of 2')
    expect(alert).toHaveTextContent('Installer exited with code 243')
    expect(
      within(alert).getByLabelText('Node.js & npm installer output'),
    ).toHaveTextContent('brew error permission denied')
    expect(tauri.listProviders).toHaveBeenCalledTimes(2)
    expect(tauri.listDependencies).toHaveBeenCalledTimes(2)

    // Retry re-runs only the failed required prerequisite.
    vi.mocked(tauri.installMissingDependencies).mockResolvedValue([
      installResult({ id: 'node', displayName: 'Node.js & npm' }),
    ])
    await user.click(
      within(alert).getByRole('button', { name: 'Retry failed' }),
    )
    expect(tauri.installMissingDependencies).toHaveBeenNthCalledWith(2, [
      'node',
    ])
    expect(
      await screen.findByRole('status', { name: 'Install result' }),
    ).toHaveTextContent('Installed 1 of 1')
  })

  it('reports an install call failure and retries installation from the banner', async () => {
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

    const banner = await screen.findByRole('region', {
      name: 'Required environment setup',
    })
    expect(within(banner).getByText('brew install node')).toBeInTheDocument()
    expect(
      within(banner).getByText(
        'Install with cargo install --locked --path . --bin mars.',
      ),
    ).toBeInTheDocument()
    expect(
      within(banner).queryByRole('button', { name: 'Install MARS CLI' }),
    ).not.toBeInTheDocument()

    await user.click(
      within(banner).getByRole('button', { name: 'Set up environment (1)' }),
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
      .mockResolvedValueOnce([MISSING_NODE, MISSING_CODEX])
      .mockResolvedValueOnce([
        { ...MISSING_NODE, installed: true, resolvedPath: '/bin/node' },
        { ...MISSING_CODEX, installed: true },
      ])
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
    expect(await screen.findByText('Environment ready')).toBeInTheDocument()
    expect(
      screen.queryByRole('region', { name: 'Required environment setup' }),
    ).toBeNull()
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

  it('shows Environment ready badge, hides setup banner, and reveals read-only host paths inside collapsed disclosure', async () => {
    const user = userEvent.setup()
    vi.mocked(tauri.listDependencies).mockResolvedValue([
      {
        ...MISSING_NODE,
        installed: true,
        resolvedPath: '/opt/homebrew/bin/node',
      },
      MISSING_CODEX,
    ])
    renderProviders()

    expect(await screen.findByText('Environment ready')).toBeInTheDocument()
    expect(
      screen.queryByRole('region', { name: 'Required environment setup' }),
    ).not.toBeInTheDocument()
    expect(
      screen.queryByRole('button', { name: /Set up environment/ }),
    ).not.toBeInTheDocument()

    // Disclosure summary shows Ready and is collapsed by default.
    const summary = screen.getByText('Environment details & OS setup guide')
    const disclosure = summary.closest('details')
    expect(disclosure).not.toHaveAttribute('open')
    expect(within(disclosure!).getByText('Ready')).toBeInTheDocument()

    await user.click(summary)
    expect(disclosure).toHaveAttribute('open')
    expect(
      within(disclosure!).getByText('/opt/homebrew/bin/node'),
    ).toBeInTheDocument()
    expect(
      within(disclosure!).queryByRole('button', { name: /Install/ }),
    ).toBeNull()
  })

  it('stays quiet about dependencies when detection is unavailable', async () => {
    vi.mocked(tauri.listDependencies).mockRejectedValue(new Error('no tauri'))
    vi.mocked(tauri.listProviders).mockRejectedValue(new Error('boom'))
    renderProviders()
    expect(
      await screen.findByText(/Failed to load providers: Error: boom/),
    ).toBeInTheDocument()
    expect(screen.queryByText(/no tauri/)).not.toBeInTheDocument()
    expect(screen.queryByText(/required missing/)).not.toBeInTheDocument()
    expect(screen.queryByText('Environment ready')).not.toBeInTheDocument()
  })

  it('installs bundled MARS CLI via Set up environment without per-item buttons', async () => {
    const user = userEvent.setup()
    const bundledMars = dependency({
      id: 'mars',
      displayName: 'MARS CLI',
      category: 'hostPrerequisite',
      canAutoInstall: true,
      installCommandDisplay: 'Link bundled mars CLI to user PATH',
      requiresReplaceConfirmation: false,
    })
    vi.mocked(tauri.listDependencies)
      .mockResolvedValueOnce([bundledMars])
      .mockResolvedValue([
        {
          ...bundledMars,
          installed: true,
          resolvedPath: '/Users/example/.local/bin/mars',
        },
      ])
    vi.mocked(tauri.installMissingDependencies).mockResolvedValue([
      installResult({
        id: 'mars',
        displayName: 'MARS CLI',
        commandDisplay: 'Link bundled mars CLI to user PATH',
      }),
    ])
    renderProviders()

    const banner = await screen.findByRole('region', {
      name: 'Required environment setup',
    })
    expect(
      within(banner).queryByRole('button', { name: 'Install MARS CLI' }),
    ).not.toBeInTheDocument()

    await user.click(
      within(banner).getByRole('button', { name: 'Set up environment (1)' }),
    )
    expect(tauri.installMissingDependencies).toHaveBeenCalledExactlyOnceWith([
      'mars',
    ])
    expect(tauri.installBundledCliToPath).not.toHaveBeenCalled()
    expect(await screen.findByText('Environment ready')).toBeInTheDocument()
    expect(
      screen.queryByRole('region', { name: 'Required environment setup' }),
    ).toBeNull()

    await user.click(screen.getByText('Environment details & OS setup guide'))
    expect(
      screen.getByText('/Users/example/.local/bin/mars'),
    ).toBeInTheDocument()
  })

  it('requires explicit inline confirmation before replacing an existing non-bundle mars binary', async () => {
    const user = userEvent.setup()
    const conflictingMars = dependency({
      id: 'mars',
      displayName: 'MARS CLI',
      category: 'hostPrerequisite',
      installed: false,
      canAutoInstall: false,
      installCommandDisplay: null,
      manualNote:
        'An existing non-bundle mars binary is already at the install path. Confirm replacement to link the bundled CLI.',
      resolvedPath: '/Users/example/.local/bin/mars',
      requiresReplaceConfirmation: true,
    })
    vi.mocked(tauri.listDependencies)
      .mockResolvedValueOnce([conflictingMars])
      .mockResolvedValue([
        {
          ...conflictingMars,
          installed: true,
          requiresReplaceConfirmation: false,
          manualNote: null,
        },
      ])
    vi.mocked(tauri.installBundledCliToPath).mockResolvedValue({
      platform: 'macos',
      bundledBinaryPath: '/Applications/MARS Desktop.app/Contents/MacOS/mars',
      bundledAvailable: true,
      installTargetPath: '/Users/example/.local/bin/mars',
      installedViaBundle: true,
      existingNonBundleBinary: false,
      onPath: true,
      needsShellPathHint: false,
      shellPathSnippet: null,
      detail: 'Linked bundled mars CLI.',
    })
    renderProviders()

    const banner = await screen.findByRole('region', {
      name: 'Required environment setup',
    })
    // Conflicting mars is not auto-installable in bulk Set up environment.
    expect(
      within(banner).queryByRole('button', { name: /Set up environment/ }),
    ).not.toBeInTheDocument()

    await user.click(
      within(banner).getByRole('button', {
        name: 'Replace existing mars CLI',
      }),
    )
    expect(tauri.installBundledCliToPath).not.toHaveBeenCalled()

    const dialog = within(banner).getByRole('alertdialog', {
      name: 'Confirm MARS CLI replacement',
    })
    expect(dialog).toHaveTextContent('/Users/example/.local/bin/mars')

    // Cancelling leaves the existing binary untouched.
    await user.click(within(dialog).getByRole('button', { name: 'Cancel' }))
    expect(tauri.installBundledCliToPath).not.toHaveBeenCalled()

    // Confirming calls installBundledCliToPath(true) and refreshes.
    await user.click(
      within(banner).getByRole('button', {
        name: 'Replace existing mars CLI',
      }),
    )
    await user.click(
      within(banner).getByRole('button', { name: 'Confirm replacement' }),
    )
    expect(tauri.installBundledCliToPath).toHaveBeenCalledExactlyOnceWith(true)
    expect(
      await screen.findByRole('status', { name: 'Install result' }),
    ).toHaveTextContent('MARS CLI installed')
    expect(await screen.findByText('Environment ready')).toBeInTheDocument()
  })

  it('renders Optional Git Services with connection badges, individual install, and excludes them from bulk Set up environment', async () => {
    const user = userEvent.setup()
    const installedGh = dependency({
      id: 'github-cli',
      displayName: 'GitHub CLI (gh)',
      category: 'optionalIntegration',
      installed: true,
      canAutoInstall: false,
      installCommandDisplay: null,
      resolvedPath: '/opt/homebrew/bin/gh',
      connectionStatus: 'connected',
      connectionDetail: 'Authenticated with GitHub',
    })
    const missingGlab = dependency({
      id: 'gitlab-cli',
      displayName: 'GitLab CLI (glab)',
      category: 'optionalIntegration',
      installed: false,
      canAutoInstall: true,
      installCommandDisplay: 'brew install glab',
    })
    vi.mocked(tauri.listDependencies)
      .mockResolvedValueOnce([MISSING_NODE, installedGh, missingGlab])
      .mockResolvedValue([
        MISSING_NODE,
        installedGh,
        {
          ...missingGlab,
          installed: true,
          resolvedPath: '/opt/homebrew/bin/glab',
          connectionStatus: 'not-signed-in',
          connectionDetail:
            'Run `glab auth login` to connect GitLab for remote backups and MRs.',
        },
      ])
    vi.mocked(tauri.installDependency).mockResolvedValue(
      installResult({
        id: 'gitlab-cli',
        displayName: 'GitLab CLI (glab)',
        commandDisplay: 'brew install glab',
      }),
    )
    renderProviders()

    const optionalPanel = await screen.findByRole('region', {
      name: 'Optional Git Services',
    })
    expect(
      within(optionalPanel).getByText(
        /MARS runs completely on local Git\. Connect GitHub or GitLab optionally/i,
      ),
    ).toBeInTheDocument()
    expect(
      within(optionalPanel).getByText('GitHub CLI (gh)'),
    ).toBeInTheDocument()
    expect(within(optionalPanel).getByText('Connected')).toBeInTheDocument()
    expect(
      within(optionalPanel).getByText('Authenticated with GitHub'),
    ).toBeInTheDocument()
    expect(
      within(optionalPanel).getByText('GitLab CLI (glab)'),
    ).toBeInTheDocument()
    expect(within(optionalPanel).getByText('Not installed')).toBeInTheDocument()

    // Bulk Set up environment includes ONLY required Node.js, NEVER optional gitlab-cli.
    const banner = screen.getByRole('region', {
      name: 'Required environment setup',
    })
    expect(
      within(banner).getByRole('button', { name: 'Set up environment (1)' }),
    ).toBeInTheDocument()
    expect(screen.getAllByText('1 required missing')).toHaveLength(2)
    expect(within(banner).queryByText('GitLab CLI (glab)')).toBeNull()

    // Individual install button works for optional GitLab CLI.
    await user.click(
      within(optionalPanel).getByRole('button', {
        name: 'Install GitLab CLI (glab)',
      }),
    )
    expect(tauri.installDependency).toHaveBeenCalledExactlyOnceWith(
      'gitlab-cli',
    )
    expect(
      await within(optionalPanel).findByText('Not signed in'),
    ).toBeInTheDocument()
    expect(
      within(optionalPanel).getByText(
        'Run `glab auth login` to connect GitLab for remote backups and MRs.',
      ),
    ).toBeInTheDocument()
  })
})
