import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import AddAccountForm from '@/components/AddAccountForm'
import Providers from '@/pages/Providers'
import * as tauri from '@/lib/tauri'
import type { ProviderDescriptor } from '@/types'

vi.mock('@/lib/tauri', async () => {
  const actual = await vi.importActual<typeof tauri>('@/lib/tauri')
  return {
    ...actual,
    listProviders: vi.fn(),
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
    vi.clearAllMocks()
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

  it('lists Antigravity CLI and Mistral Vibe rows and drops the duplicate runtime card', async () => {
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
    ])
    expect(screen.getByText('agy login --no-browser')).toBeInTheDocument()
    expect(screen.getByText('vibe --setup')).toBeInTheDocument()
    // Installed Vibe hides its install hint; not-installed Antigravity shows one.
    expect(screen.queryByText('uv tool install mistral-vibe')).toBeNull()
    expect(
      screen.getByText(
        'curl -fsSL https://antigravity.google/cli/install.sh | bash',
      ),
    ).toBeInTheDocument()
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
