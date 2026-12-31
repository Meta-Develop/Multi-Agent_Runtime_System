import { describe, expect, it } from 'vitest'
import {
  CLI_LOGIN_DISCLOSURE,
  HOST_SETUP_GUIDES,
  MANUAL_INSTALL_DISCLOSURE,
  detectHostPlatform,
  findDependency,
  macosGuestCliCommand,
  missingAutoInstallable,
  missingHostPrerequisites,
  providerOnboardingGuide,
  supportsGuiOAuth,
} from '@/lib/onboarding'
import type { DependencyStatus } from '@/types'

describe('onboarding helpers', () => {
  it('detects macOS, Windows, and Linux platforms with safe Linux fallback', () => {
    expect(
      detectHostPlatform(
        'Mozilla/5.0 (Macintosh; Intel Mac OS X 15_0)',
        'MacIntel',
      ),
    ).toBe('macos')
    expect(
      detectHostPlatform('Mozilla/5.0 (Windows NT 10.0; Win64; x64)', 'Win32'),
    ).toBe('windows')
    expect(
      detectHostPlatform('Mozilla/5.0 (X11; Linux x86_64)', 'Linux x86_64'),
    ).toBe('linux')
    expect(detectHostPlatform('', '')).toBe('linux')
  })

  it('publishes exact, verified setup commands and operational disclosures per OS', () => {
    const mac = HOST_SETUP_GUIDES.macos
    expect(mac.steps.map((s) => s.id)).toEqual([
      'macos-setup-detect',
      'macos-lima-install',
      'macos-lima-setup',
      'macos-guest-repo',
      'macos-doctor',
      'macos-guest-cli-login',
    ])
    expect(mac.steps.map((s) => s.command)).toEqual([
      'mars setup detect --no-record',
      'brew install lima',
      'python3 scripts/macos/mars-macos-setup.py --plan',
      null,
      'python3 scripts/macos/mars-macos-run.py --execute --repo /home/<linux-user>/repo -- doctor --repo .',
      'limactl shell --workdir / mars-runtime -- codex login',
    ])
    expect(mac.steps[0]?.detail).toMatch(/read-only prerequisite detection/i)
    expect(mac.steps[0]?.detail).toMatch(/mars setup/)
    expect(mac.steps[2]?.detail).toMatch(/--apply/)
    expect(mac.steps[2]?.detail).toMatch(
      /--check` reports VM and provisioning state only, not runtime readiness/i,
    )
    expect(mac.steps[3]?.detail).toMatch(
      /Prepare or clone your repository inside a guest-private Linux path/i,
    )
    expect(mac.steps[3]?.detail).toMatch(
      /verifies or installs a compatible guest MARS binary automatically during `--apply`/i,
    )

    const win = HOST_SETUP_GUIDES.windows
    expect(win.steps.map((s) => s.id)).toEqual([
      'windows-setup-detect',
      'windows-wsl-setup',
      'windows-guest-binary',
      'windows-doctor',
    ])
    expect(win.steps.map((s) => s.command)).toEqual([
      'mars setup detect --no-record',
      String.raw`.\scripts\wsl\mars-wsl-setup.ps1 -Apply -Distro Ubuntu`,
      null,
      'wsl -d Ubuntu -- mars doctor --repo <linux-repo>',
    ])
    expect(win.steps[0]?.detail).toMatch(/read-only prerequisite detection/i)
    expect(win.steps[0]?.detail).toMatch(/mars setup/)
    expect(win.steps[1]?.detail).toMatch(/existing WSL2 Ubuntu distribution/i)
    expect(win.steps[1]?.detail).toMatch(/may restart the distro/i)
    expect(win.steps[1]?.detail).toMatch(/does not install MARS itself/i)
    expect(win.steps[2]?.detail).toMatch(/compatible Linux `mars` binary/i)
    expect(win.steps[3]?.detail).toMatch(
      /Native Windows host diagnostics are separate/i,
    )

    const linux = HOST_SETUP_GUIDES.linux
    expect(linux.steps.map((s) => s.id)).toEqual([
      'linux-build',
      'linux-setup-detect',
      'linux-doctor',
    ])
    expect(linux.steps.map((s) => s.command)).toEqual([
      'cargo build --release --locked',
      './target/release/mars setup detect --no-record',
      './target/release/mars doctor --repo .',
    ])
    expect(linux.steps[1]?.detail).toMatch(/read-only prerequisite detection/i)
    expect(linux.steps[1]?.detail).toMatch(/mars setup/)
    expect(linux.steps[2]?.detail).toMatch(/systemd-run --user/)
    expect(MANUAL_INSTALL_DISCLOSURE).toMatch(
      /does not silently run privileged/i,
    )
    expect(CLI_LOGIN_DISCLOSURE).toMatch(/does not automatically create/i)
  })

  it('returns known provider guides and null for unknown IDs', () => {
    expect(providerOnboardingGuide('codex-cli')).toEqual({
      providerId: 'codex-cli',
      cliInstallCommand: 'npm install -g @openai/codex',
      cliLoginCommand: 'codex login',
      note: null,
    })
    expect(providerOnboardingGuide('claude-code')?.cliLoginCommand).toBe(
      'claude auth login',
    )
    expect(providerOnboardingGuide('gemini-cli')).toBeNull()
    expect(providerOnboardingGuide('cursor')).toBeNull()
    expect(providerOnboardingGuide('grok-cli')).toMatchObject({
      providerId: 'grok-cli',
      cliInstallCommand:
        'curl -fsSL https://x.ai/cli/unified/install.sh | bash',
      cliLoginCommand: null,
    })
    expect(providerOnboardingGuide('grok-cli')?.note).toMatch(/Grok Build/i)
    expect(providerOnboardingGuide('antigravity-cli')).toMatchObject({
      providerId: 'antigravity-cli',
      cliInstallCommand:
        'curl -fsSL https://antigravity.google/cli/install.sh | bash',
      cliLoginCommand: 'agy login --no-browser',
    })
    expect(providerOnboardingGuide('antigravity-cli')?.note).toMatch(
      /ranks them by verified/i,
    )
    expect(providerOnboardingGuide('vibe-cli')).toMatchObject({
      providerId: 'vibe-cli',
      cliInstallCommand: 'uv tool install mistral-vibe',
      cliLoginCommand: 'vibe --setup',
    })
    expect(providerOnboardingGuide('vibe-cli')?.note).toMatch(
      /OAuth and API-key accounts/,
    )
    expect(providerOnboardingGuide('github-copilot')).toMatchObject({
      providerId: 'github-copilot',
      cliInstallCommand: 'npm install -g @github/copilot',
      cliLoginCommand: 'copilot login',
    })
    expect(providerOnboardingGuide('github-copilot')?.note).toMatch(
      /device-flow and token accounts/i,
    )
    expect(providerOnboardingGuide('github-copilot')?.note).toMatch(
      /copilot_internal\/user/,
    )
    expect(providerOnboardingGuide('deepseek-cli')).toMatchObject({
      providerId: 'deepseek-cli',
      cliInstallCommand: 'npm install -g @deepseek-ai/dsh',
      cliLoginCommand: null,
    })
    expect(providerOnboardingGuide('deepseek-cli')?.note).toMatch(
      /DEEPSEEK_API_KEY/,
    )
    expect(providerOnboardingGuide('deepseek-cli')?.note).toMatch(/0600/)
    expect(providerOnboardingGuide('deepseek-cli')?.note).toMatch(/Keychain/i)
    expect(providerOnboardingGuide('opencode-cli')).toMatchObject({
      providerId: 'opencode-cli',
      cliInstallCommand: 'curl -fsSL https://opencode.ai/install | bash',
      cliLoginCommand: null,
    })
    expect(providerOnboardingGuide('opencode-cli')?.note).toMatch(
      /OPENCODE_API_KEY/,
    )
    expect(providerOnboardingGuide('opencode-cli')?.note).toMatch(/0600/)
    expect(providerOnboardingGuide('opencode-cli')?.note).toMatch(/XDG/)
    expect(providerOnboardingGuide('opencode-cli')?.note).toMatch(/Keychain/i)
    expect(providerOnboardingGuide('unknown-provider')).toBeNull()
    expect(providerOnboardingGuide('constructor')).toBeNull()
    expect(providerOnboardingGuide('toString')).toBeNull()
    expect(providerOnboardingGuide('__proto__')).toBeNull()
    expect(macosGuestCliCommand('codex login')).toBe(
      'limactl shell --workdir / mars-runtime -- codex login',
    )
    expect(macosGuestCliCommand('codex login', 'mars-linux')).toBe(
      'limactl shell --workdir / mars-linux -- codex login',
    )
  })

  it('finds dependencies by exact catalog ID, preserves install order, and scopes bulk setup to required host prerequisites only', () => {
    const git: DependencyStatus = {
      id: 'git',
      displayName: 'Git',
      category: 'hostPrerequisite',
      installed: false,
      canAutoInstall: true,
      installCommandDisplay: 'brew install git',
      manualNote: null,
      resolvedPath: null,
    }
    const node: DependencyStatus = {
      id: 'node',
      displayName: 'Node.js & npm',
      category: 'hostPrerequisite',
      installed: false,
      canAutoInstall: true,
      installCommandDisplay: 'brew install node',
      manualNote: null,
      resolvedPath: null,
    }
    const marsManual: DependencyStatus = {
      ...node,
      id: 'mars',
      displayName: 'MARS CLI',
      canAutoInstall: false,
      installCommandDisplay: null,
      manualNote: 'Install MARS CLI manually.',
    }
    const vibe: DependencyStatus = {
      ...node,
      id: 'vibe-cli',
      displayName: 'Mistral Vibe',
      category: 'providerCli',
      installCommandDisplay: 'uv tool install mistral-vibe',
    }
    const gh: DependencyStatus = {
      id: 'github-cli',
      displayName: 'GitHub CLI (gh)',
      category: 'optionalIntegration',
      installed: false,
      canAutoInstall: true,
      installCommandDisplay: 'brew install gh',
      manualNote: null,
      resolvedPath: null,
    }
    const glab: DependencyStatus = {
      id: 'gitlab-cli',
      displayName: 'GitLab CLI (glab)',
      category: 'optionalIntegration',
      installed: false,
      canAutoInstall: true,
      installCommandDisplay: 'brew install glab',
      manualNote: null,
      resolvedPath: null,
    }
    const dependencies = [
      git,
      node,
      marsManual,
      { ...node, id: 'lima', installed: true, resolvedPath: '/bin/limactl' },
      vibe,
      gh,
      glab,
    ]

    expect(findDependency(dependencies, 'vibe-cli')).toBe(vibe)
    expect(findDependency(dependencies, 'vibe')).toBeUndefined()
    expect(findDependency(dependencies, 'gemini-cli')).toBeUndefined()
    expect(missingHostPrerequisites(dependencies)).toEqual([
      git,
      node,
      marsManual,
    ])
    expect(missingHostPrerequisites([vibe, gh, glab])).toEqual([])
    expect(missingHostPrerequisites([])).toEqual([])
    expect(missingAutoInstallable(dependencies)).toEqual([git, node])
    expect(missingAutoInstallable([vibe, gh, glab])).toEqual([])
    expect(missingAutoInstallable([])).toEqual([])
  })

  it('gates GUI OAuth strictly on both add-account capability and oauth authKind', () => {
    expect(
      supportsGuiOAuth({
        capabilities: ['add-account', 'launch-tool'],
        authKinds: ['oauth'],
      }),
    ).toBe(true)
    // add-account without oauth
    expect(
      supportsGuiOAuth({
        capabilities: ['add-account'],
        authKinds: ['api-key'],
      }),
    ).toBe(false)
    // oauth without add-account
    expect(
      supportsGuiOAuth({
        capabilities: ['launch-tool'],
        authKinds: ['oauth'],
      }),
    ).toBe(false)
  })
})
