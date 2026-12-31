import type { DependencyStatus, ProviderDescriptor } from '@/types'

export type HostPlatform = 'macos' | 'windows' | 'linux'

export interface SetupStep {
  id: string
  title: string
  command: string | null
  detail: string
}

export interface HostSetupGuide {
  platform: HostPlatform
  label: string
  summary: string
  steps: readonly SetupStep[]
}

export interface ProviderOnboardingGuide {
  providerId: string
  cliInstallCommand: string | null
  cliLoginCommand: string | null
  note: string | null
}

export const MANUAL_INSTALL_DISCLOSURE =
  'MARS Desktop does not silently run privileged system installers from this page. Review and run the commands below in your terminal.'

export const CLI_LOGIN_DISCLOSURE =
  'Standalone CLI login configures the tool on disk and does not automatically create a MARS-managed stored account.'

export function detectHostPlatform(
  userAgent?: string,
  platform?: string,
): HostPlatform {
  const ua =
    userAgent ?? (typeof navigator !== 'undefined' ? navigator.userAgent : '')
  const plat =
    platform ?? (typeof navigator !== 'undefined' ? navigator.platform : '')
  const combined = `${plat} ${ua}`.toLowerCase()
  if (combined.includes('mac') || combined.includes('darwin')) {
    return 'macos'
  }
  if (combined.includes('win')) {
    return 'windows'
  }
  return 'linux'
}

export const HOST_SETUP_GUIDES: Record<HostPlatform, HostSetupGuide> = {
  macos: {
    platform: 'macos',
    label: 'macOS (Lima)',
    summary:
      'Run MARS inside an isolated, mount-free Lima Linux VM on Apple Silicon or Intel macOS.',
    steps: [
      {
        id: 'macos-setup-detect',
        title: 'Detect host prerequisites (read-only)',
        command: 'mars setup detect --no-record',
        detail:
          'Read-only prerequisite detection that inspects host tooling without installing packages or writing a checkpoint. Omit `--no-record` to record progress in the resumable `mars setup` checkpoint.',
      },
      {
        id: 'macos-lima-install',
        title: 'Install Lima via Homebrew',
        command: 'brew install lima',
        detail:
          'Installs the Lima VM manager used to host the Linux execution environment.',
      },
      {
        id: 'macos-lima-setup',
        title: 'Inspect and provision the mount-free VM',
        command: 'python3 scripts/macos/mars-macos-setup.py --plan',
        detail:
          'Review the plan, then run `python3 scripts/macos/mars-macos-setup.py --apply` to provision the mount-free VM. Note: `--check` reports VM and provisioning state only, not runtime readiness.',
      },
      {
        id: 'macos-guest-repo',
        title: 'Prepare a guest-private repository',
        command: null,
        detail:
          'Prepare or clone your repository inside a guest-private Linux path. The setup script verifies or installs a compatible guest MARS binary automatically during `--apply`.',
      },
      {
        id: 'macos-doctor',
        title: 'Verify runtime readiness with doctor',
        command:
          'python3 scripts/macos/mars-macos-run.py --execute --repo /home/<linux-user>/repo -- doctor --repo .',
        detail:
          'Runs the runtime readiness check against your guest-private repository.',
      },
      {
        id: 'macos-guest-cli-login',
        title: 'Authenticate CLI runtimes inside the guest VM',
        command: 'limactl shell --workdir / mars-runtime -- codex login',
        detail:
          'Use `limactl shell --workdir / mars-runtime -- <cli-login>` for mount-free guest CLI authentication (`mars-macos-run.py` forwards `mars` subcommands only; existing `mars-linux` VMs remain supported).',
      },
    ],
  },
  windows: {
    platform: 'windows',
    label: 'Windows (WSL2)',
    summary:
      'Prepare an existing WSL2 Ubuntu distribution for MARS execution while keeping native Windows host diagnostics separate from WSL2 guest auth.',
    steps: [
      {
        id: 'windows-setup-detect',
        title: 'Detect host prerequisites (read-only)',
        command: 'mars setup detect --no-record',
        detail:
          'Read-only prerequisite detection that checks Windows and WSL2 prerequisites without installing packages or writing a checkpoint. Omit `--no-record` to record progress in the resumable `mars setup` checkpoint.',
      },
      {
        id: 'windows-wsl-setup',
        title: 'Prepare prerequisites in an existing WSL2 Ubuntu distro',
        command: String.raw`.\scripts\wsl\mars-wsl-setup.ps1 -Apply -Distro Ubuntu`,
        detail:
          'Requires an existing WSL2 Ubuntu distribution. Run from the repository root; this prepares WSL prerequisites and may restart the distro, but does not install MARS itself.',
      },
      {
        id: 'windows-guest-binary',
        title: 'Install a compatible guest MARS binary inside Ubuntu',
        command: null,
        detail:
          'Build or install a compatible Linux `mars` binary inside your WSL2 Ubuntu distribution before running readiness checks.',
      },
      {
        id: 'windows-doctor',
        title: 'Verify WSL2 guest readiness with doctor',
        command: 'wsl -d Ubuntu -- mars doctor --repo <linux-repo>',
        detail:
          'Checks readiness inside the WSL2 guest environment. Native Windows host diagnostics are separate from WSL2 guest execution and authentication.',
      },
    ],
  },
  linux: {
    platform: 'linux',
    label: 'Linux (Native)',
    summary:
      'Build MARS directly on Linux and verify user-level systemd readiness.',
    steps: [
      {
        id: 'linux-build',
        title: 'Build the release binary',
        command: 'cargo build --release --locked',
        detail:
          'Compiles `./target/release/mars` from the repository root without modifying your `PATH`.',
      },
      {
        id: 'linux-setup-detect',
        title: 'Detect host prerequisites (read-only)',
        command: './target/release/mars setup detect --no-record',
        detail:
          'Read-only prerequisite detection that checks native Linux tooling without installing packages or writing a checkpoint. Omit `--no-record` to record progress in the resumable `mars setup` checkpoint.',
      },
      {
        id: 'linux-doctor',
        title: 'Verify native runtime readiness',
        command: './target/release/mars doctor --repo .',
        detail:
          'Invoke `./target/release/mars` directly (since `cargo build` does not install onto `PATH`). MARS requires `systemd-run --user` for bounded process execution.',
      },
    ],
  },
}

const PROVIDER_GUIDES: Record<string, ProviderOnboardingGuide> = {
  'codex-cli': {
    providerId: 'codex-cli',
    cliInstallCommand: 'npm install -g @openai/codex',
    cliLoginCommand: 'codex login',
    note: null,
  },
  'claude-code': {
    providerId: 'claude-code',
    cliInstallCommand: 'npm install -g @anthropic-ai/claude-code',
    cliLoginCommand: 'claude auth login',
    note: null,
  },
  'antigravity-cli': {
    providerId: 'antigravity-cli',
    cliInstallCommand:
      'curl -fsSL https://antigravity.google/cli/install.sh | bash',
    cliLoginCommand: 'agy login --no-browser',
    note: 'Antigravity CLI (`agy`) for personal Google AI Pro/Ultra and Workspace plans. Add several accounts on the Accounts page; MARS ranks them by verified `agy usage` and reset timing.',
  },
  'vibe-cli': {
    providerId: 'vibe-cli',
    cliInstallCommand: 'uv tool install mistral-vibe',
    cliLoginCommand: 'vibe --setup',
    note: 'Mistral Vibe supports OAuth and API-key accounts. Add several accounts on the Accounts page; MARS ranks them by verified billing/usage and reset timing.',
  },
  'grok-cli': {
    providerId: 'grok-cli',
    cliInstallCommand: 'curl -fsSL https://x.ai/cli/unified/install.sh | bash',
    cliLoginCommand: null,
    note: "Grok Build is xAI's unified coding TUI and CLI (succeeding Cursor and legacy Grok CLI). Follow the Grok Build authentication flow or sign in on the Accounts page.",
  },
  'github-copilot': {
    providerId: 'github-copilot',
    cliInstallCommand: 'npm install -g @github/copilot',
    cliLoginCommand: 'copilot login',
    note: 'GitHub Copilot supports OAuth device-flow and token accounts. Import a token on the Accounts page, or run `mars account add copilot` for the device flow; MARS ranks accounts by live Copilot quota from the `/copilot_internal/user` endpoint.',
  },
  'deepseek-cli': {
    providerId: 'deepseek-cli',
    cliInstallCommand: 'npm install -g @deepseek-ai/dsh',
    cliLoginCommand: null,
    note: 'DeepSeek Harness (`dsh`) uses API-key accounts. Import your key from `DEEPSEEK_API_KEY` on the Accounts page into an isolated `0600` file (never stored in Keychain).',
  },
  'opencode-cli': {
    providerId: 'opencode-cli',
    cliInstallCommand: 'curl -fsSL https://opencode.ai/install | bash',
    cliLoginCommand: null,
    note: 'OpenCode uses API-key accounts. Import your key from `OPENCODE_API_KEY` on the Accounts page into an isolated `0600` local file with isolated XDG home directories (never touching OS Keychain).',
  },
}

export function providerOnboardingGuide(
  providerId: string,
): ProviderOnboardingGuide | null {
  return Object.hasOwn(PROVIDER_GUIDES, providerId)
    ? (PROVIDER_GUIDES[providerId] ?? null)
    : null
}

/**
 * True only when the adapter explicitly advertises both `add-account` and
 * `oauth` capabilities (`NFR-8`).
 */
export function supportsGuiOAuth(
  provider: Pick<ProviderDescriptor, 'capabilities' | 'authKinds'>,
): boolean {
  return (
    provider.capabilities.includes('add-account') &&
    provider.authKinds.includes('oauth')
  )
}

export function macosGuestCliCommand(
  cliLoginCommand: string,
  vmName = 'mars-runtime',
): string {
  return `limactl shell --workdir / ${vmName} -- ${cliLoginCommand}`
}

export function missingHostPrerequisites(
  dependencies: readonly DependencyStatus[],
): DependencyStatus[] {
  return dependencies.filter(
    (dependency) =>
      dependency.category === 'hostPrerequisite' && !dependency.installed,
  )
}

export function missingAutoInstallable(
  dependencies: readonly DependencyStatus[],
): DependencyStatus[] {
  return missingHostPrerequisites(dependencies).filter(
    (dependency) => dependency.canAutoInstall,
  )
}

export function findDependency(
  dependencies: readonly DependencyStatus[],
  id: string,
): DependencyStatus | undefined {
  return dependencies.find((dependency) => dependency.id === id)
}
