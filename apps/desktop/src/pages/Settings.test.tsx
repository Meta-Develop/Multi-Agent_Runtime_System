import { cleanup, render, screen, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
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
    installTargetPath: '/Users/example/.local/bin/mars',
    installedViaBundle: false,
    existingNonBundleBinary: false,
    onPath: false,
    needsShellPathHint: false,
    shellPathSnippet: null,
    detail: 'The bundled `mars` CLI is available.',
    ...overrides,
  }
}

function renderSettings() {
  return render(
    <MemoryRouter>
      <Settings />
    </MemoryRouter>,
  )
}

function cliSection() {
  return within(screen.getByTestId('mars-cli-section'))
}

describe('Settings MARS CLI summary section', () => {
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
    renderSettings()

    expect(
      await screen.findByRole('heading', { name: 'Local credential store' }),
    ).toBeTruthy()
    expect(screen.getByText(/Connected/)).toBeTruthy()
    expect(
      screen.getByRole('button', { name: 'Check connection' }),
    ).toBeTruthy()
    expect(screen.queryByText(/Account authority is ready/i)).toBeNull()
  })

  it('loads compact status on mount and links to Providers without duplicating install controls', async () => {
    mockStatus.mockResolvedValue(cliStatus())
    renderSettings()

    expect(await cliSection().findByText('Not linked')).toBeTruthy()
    expect(
      screen.getByRole('heading', { name: /MARS CLI \(mars\)/ }),
    ).toBeTruthy()
    expect(
      cliSection().getByText('/Users/example/.local/bin/mars'),
    ).toBeTruthy()
    expect(
      cliSection().getByRole('link', {
        name: 'Manage prerequisites in Providers',
      }),
    ).toHaveAttribute('href', '/providers')
    expect(cliSection().queryByRole('button')).toBeNull()
    expect(cliSection().queryByLabelText('Shell PATH snippet')).toBeNull()
    expect(mockStatus).toHaveBeenCalledTimes(1)
    expect(mockInstall).not.toHaveBeenCalled()
  })

  it('shows the section above collapsed third-party notices and omits FR-3 placeholder and stale subtitle', async () => {
    mockStatus.mockResolvedValue(cliStatus())
    renderSettings()
    const cli = await screen.findByTestId('mars-cli-section')
    const summary = screen.getByText('Third-party licenses & notices')
    const details = summary.closest('details')
    expect(details).not.toBeNull()
    expect(details).not.toHaveAttribute('open')
    expect(
      cli.compareDocumentPosition(summary) & Node.DOCUMENT_POSITION_FOLLOWING,
    ).toBeTruthy()
    expect(screen.queryByText(/Storage & diagnostics/i)).toBeNull()
    expect(screen.queryByText(/backup retention/i)).toBeNull()
    expect(screen.queryByText(/relay binding/i)).toBeNull()
  })

  it('shows On PATH when linked and on PATH', async () => {
    mockStatus.mockResolvedValue(
      cliStatus({ installedViaBundle: true, onPath: true }),
    )
    renderSettings()

    expect(await cliSection().findByText('On PATH')).toBeTruthy()
    expect(cliSection().queryByRole('button')).toBeNull()
    expect(cliSection().queryByLabelText('Shell PATH snippet')).toBeNull()
  })

  it('shows the shell PATH snippet when linked but not yet on PATH', async () => {
    mockStatus.mockResolvedValue(
      cliStatus({
        installedViaBundle: true,
        onPath: false,
        needsShellPathHint: true,
        shellPathSnippet: 'export PATH="$HOME/.local/bin:$PATH"',
        detail: '~/.local/bin is not on your PATH.',
      }),
    )
    renderSettings()

    expect(await cliSection().findByText('Linked (not on PATH)')).toBeTruthy()
    const snippet = await cliSection().findByLabelText('Shell PATH snippet')
    expect(snippet.textContent).toBe('export PATH="$HOME/.local/bin:$PATH"')
  })

  it('never overwrites an existing non-bundle mars binary from Settings and routes management to Providers', async () => {
    mockStatus.mockResolvedValue(cliStatus({ existingNonBundleBinary: true }))
    renderSettings()

    expect(await cliSection().findByText('Existing binary found')).toBeTruthy()
    expect(cliSection().queryByRole('button')).toBeNull()
    expect(
      cliSection().getByRole('link', {
        name: 'Manage prerequisites in Providers',
      }),
    ).toHaveAttribute('href', '/providers')
    expect(mockInstall).not.toHaveBeenCalled()
  })

  it('reports Not found when the sidecar is missing', async () => {
    mockStatus.mockResolvedValue(
      cliStatus({
        bundledAvailable: false,
        bundledBinaryPath: null,
        detail: 'The bundled `mars` CLI was not found beside this app.',
      }),
    )
    renderSettings()

    expect(await cliSection().findByText('Not found')).toBeTruthy()
    expect(cliSection().queryByRole('button')).toBeNull()
  })

  it('surfaces status errors cleanly', async () => {
    mockStatus.mockRejectedValueOnce('i/o error: status unavailable')
    renderSettings()
    expect((await cliSection().findByRole('alert')).textContent).toBe(
      'i/o error: status unavailable',
    )
  })
})
