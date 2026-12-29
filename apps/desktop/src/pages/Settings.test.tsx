import {
  cleanup,
  render,
  screen,
  waitFor,
  within,
} from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import Settings from './Settings'
import * as tauri from '@/lib/tauri'

vi.mock('@/lib/tauri', () => ({
  accountAuthorityState: vi.fn(),
  cliInstallStatus: vi.fn(),
  installBundledCliToPath: vi.fn(),
}))

const mockStatus = vi.mocked(tauri.cliInstallStatus)
const mockInstall = vi.mocked(tauri.installBundledCliToPath)

function cliStatus(
  overrides: Partial<tauri.CliInstallStatus> = {},
): tauri.CliInstallStatus {
  return {
    platform: 'macos',
    bundledBinaryPath: '/Applications/MARS Desktop.app/Contents/MacOS/mars',
    bundledAvailable: true,
    installTargetPath: '/Users/me/.local/bin/mars',
    installedViaBundle: false,
    existingNonBundleBinary: false,
    onPath: false,
    needsShellPathHint: false,
    shellPathSnippet: null,
    detail: 'The bundled `mars` CLI is available.',
    ...overrides,
  }
}

function cliSection() {
  return within(screen.getByTestId('mars-cli-section'))
}

describe('Settings MARS CLI section', () => {
  beforeEach(() => {
    vi.resetAllMocks()
    vi.mocked(tauri.accountAuthorityState).mockResolvedValue({
      state: 'ready',
      message: 'ready',
      checkGeneration: 1,
    })
  })

  afterEach(() => {
    cleanup()
  })

  it('shows a quiet Local credential store row without a ready alert when healthy', async () => {
    mockStatus.mockResolvedValue(cliStatus())
    render(<Settings />)

    expect(
      await screen.findByRole('heading', { name: 'Local credential store' }),
    ).toBeTruthy()
    expect(screen.getByText(/Connected/)).toBeTruthy()
    expect(
      screen.getByRole('button', { name: 'Check connection' }),
    ).toBeTruthy()
    expect(screen.queryByText(/Account authority is ready/i)).toBeNull()
  })

  it('loads status on mount and offers installation', async () => {
    mockStatus.mockResolvedValue(cliStatus())
    render(<Settings />)

    expect(await cliSection().findByText('Present')).toBeTruthy()
    expect(
      screen.getByRole('heading', { name: 'MARS CLI (mars)' }),
    ).toBeTruthy()
    expect(cliSection().getByText('/Users/me/.local/bin/mars')).toBeTruthy()
    expect(
      cliSection().getByRole('button', { name: 'Install mars CLI to PATH' }),
    ).toBeTruthy()
    expect(cliSection().queryByLabelText('Shell PATH snippet')).toBeNull()
    expect(mockStatus).toHaveBeenCalledTimes(1)
  })

  it('shows the section above third-party notices', async () => {
    mockStatus.mockResolvedValue(cliStatus())
    render(<Settings />)
    const cli = await screen.findByTestId('mars-cli-section')
    const notices = screen.getByRole('heading', {
      name: 'Third-party notices',
    })
    expect(
      cli.compareDocumentPosition(notices) & Node.DOCUMENT_POSITION_FOLLOWING,
    ).toBeTruthy()
  })

  it('installs without replacement and shows the PATH hint', async () => {
    const user = userEvent.setup()
    mockStatus.mockResolvedValue(cliStatus())
    mockInstall.mockResolvedValue(
      cliStatus({
        installedViaBundle: true,
        needsShellPathHint: true,
        shellPathSnippet: 'export PATH="$HOME/.local/bin:$PATH"',
        detail: '~/.local/bin is not on your PATH.',
      }),
    )
    render(<Settings />)

    await user.click(
      await cliSection().findByRole('button', {
        name: 'Install mars CLI to PATH',
      }),
    )

    expect(mockInstall).toHaveBeenCalledWith(false)
    const snippet = await cliSection().findByLabelText('Shell PATH snippet')
    expect(snippet.textContent).toBe('export PATH="$HOME/.local/bin:$PATH"')
    expect(
      cliSection().queryByRole('button', { name: /Install mars CLI/ }),
    ).toBeNull()
  })

  it('reports an installed CLI that is already on PATH without actions', async () => {
    mockStatus.mockResolvedValue(
      cliStatus({ installedViaBundle: true, onPath: true }),
    )
    render(<Settings />)

    await cliSection().findByText('Present')
    expect(cliSection().getAllByText('Yes')).toHaveLength(2)
    expect(cliSection().queryByRole('button')).toBeNull()
    expect(cliSection().queryByLabelText('Shell PATH snippet')).toBeNull()
  })

  it('requires explicit confirmation before replacing an existing mars', async () => {
    const user = userEvent.setup()
    mockStatus.mockResolvedValue(cliStatus({ existingNonBundleBinary: true }))
    mockInstall.mockResolvedValue(
      cliStatus({ installedViaBundle: true, onPath: true }),
    )
    render(<Settings />)

    await user.click(
      await cliSection().findByRole('button', {
        name: 'Replace existing mars CLI',
      }),
    )
    expect(mockInstall).not.toHaveBeenCalled()

    // Cancelling leaves the existing binary alone.
    await user.click(cliSection().getByRole('button', { name: 'Cancel' }))
    expect(mockInstall).not.toHaveBeenCalled()

    await user.click(
      cliSection().getByRole('button', { name: 'Replace existing mars CLI' }),
    )
    await user.click(
      cliSection().getByRole('button', { name: 'Confirm replacement' }),
    )

    expect(mockInstall).toHaveBeenCalledTimes(1)
    expect(mockInstall).toHaveBeenCalledWith(true)
    await waitFor(() =>
      expect(
        cliSection().queryByRole('button', { name: 'Confirm replacement' }),
      ).toBeNull(),
    )
    expect(cliSection().getAllByText('Yes')).toHaveLength(2)
  })

  it('disables installation when the sidecar is missing', async () => {
    mockStatus.mockResolvedValue(
      cliStatus({
        bundledAvailable: false,
        bundledBinaryPath: null,
        detail: 'The bundled `mars` CLI was not found beside this app.',
      }),
    )
    render(<Settings />)

    expect(await cliSection().findByText('Not found')).toBeTruthy()
    expect(cliSection().queryByRole('button')).toBeNull()
  })

  it('surfaces status and install errors', async () => {
    const user = userEvent.setup()
    mockStatus.mockRejectedValueOnce('i/o error: status unavailable')
    render(<Settings />)
    expect((await cliSection().findByRole('alert')).textContent).toBe(
      'i/o error: status unavailable',
    )
    cleanup()

    mockStatus.mockResolvedValue(cliStatus())
    mockInstall.mockRejectedValue(new Error('could not create link'))
    render(<Settings />)
    await user.click(
      await cliSection().findByRole('button', {
        name: 'Install mars CLI to PATH',
      }),
    )
    expect((await cliSection().findByRole('alert')).textContent).toBe(
      'could not create link',
    )
    // The action stays available so the user can retry.
    expect(
      cliSection().getByRole('button', { name: 'Install mars CLI to PATH' }),
    ).toBeTruthy()
  })
})
