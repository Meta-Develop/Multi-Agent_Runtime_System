import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { createMemoryRouter, RouterProvider } from 'react-router-dom'
import { invoke } from '@tauri-apps/api/core'
import { describe, expect, it, vi } from 'vitest'
import App from '@/App'
import Dashboard from '@/pages/Dashboard'
import Settings from '@/pages/Settings'
import {
  loginStart,
  type AccountAuthorityState,
  type CliInstallStatus,
} from '@/lib/tauri'

const IDLE_CLI_STATUS: CliInstallStatus = {
  platform: 'macos',
  bundledBinaryPath: null,
  bundledAvailable: false,
  installTargetPath: null,
  installedViaBundle: false,
  existingNonBundleBinary: false,
  onPath: false,
  needsShellPathHint: false,
  shellPathSnippet: null,
  detail: 'No bundled mars CLI detected.',
}

function mount(state: Omit<AccountAuthorityState, 'checkGeneration'>) {
  let current = state
  let generation = 0
  vi.mocked(invoke).mockImplementation(async (command) => {
    switch (command) {
      case 'account_authority_state':
        return { ...current, checkGeneration: ++generation }
      case 'list_providers':
        return []
      case 'list_dependencies':
        return []
      case 'list_accounts':
        return []
      case 'list_quota':
        return []
      case 'list_account_usage':
        return []
      case 'cli_install_status':
        return IDLE_CLI_STATUS
      default:
        throw new Error(`Unexpected command: ${command}`)
    }
  })
  const router = createMemoryRouter([
    {
      path: '/',
      element: <App />,
      children: [
        { index: true, element: <Dashboard /> },
        { path: 'settings', element: <Settings /> },
        { path: 'providers', element: <h1>Providers</h1> },
      ],
    },
  ])
  render(<RouterProvider router={router} />)
  return {
    ready: () => {
      current = { state: 'ready', message: 'Account authority is ready.' }
    },
  }
}

describe('first-run local credential store recovery', () => {
  it.each([
    ['setup-required', 'Not set up'],
    ['invalid-configuration', 'Needs repair'],
    ['unavailable', 'Not reachable'],
  ] as const)(
    'keeps normal navigation usable when credential store is %s and hides notice once ready',
    async (state, statusLabel) => {
      const user = userEvent.setup()
      const fixture = mount({
        state,
        message: `Credential store ${state}: configure the genuine managed store.`,
      })
      expect(
        await screen.findByRole('heading', { name: 'Overview' }),
      ).toBeVisible()
      expect(
        await screen.findByRole('heading', { name: /Local credential store/ }),
      ).toBeVisible()
      expect(screen.getByText(statusLabel)).toBeVisible()
      expect(
        screen.getByText(
          /MARS cannot reach the local credential store that holds your provider sign-ins/,
        ),
      ).toBeVisible()
      await user.click(screen.getByRole('link', { name: 'Providers' }))
      expect(
        await screen.findByRole('heading', { name: 'Providers' }),
      ).toBeVisible()
      await user.click(screen.getByRole('link', { name: 'Settings' }))
      expect(
        await screen.findByRole('heading', { name: 'Settings' }),
      ).toBeVisible()
      expect(
        await screen.findByRole('heading', { name: /Local credential store/ }),
      ).toBeVisible()
      expect(screen.getByText(statusLabel)).toBeVisible()
      await user.click(screen.getByRole('link', { name: 'Overview' }))
      await screen.findByRole('heading', { name: /Local credential store/ })
      const before = vi
        .mocked(invoke)
        .mock.calls.filter(([command]) => command === 'list_accounts').length
      fixture.ready()
      await user.click(screen.getByRole('button', { name: 'Retry connection' }))
      // Once healthy, the notice disappears completely on Dashboard.
      await waitFor(() =>
        expect(
          screen.queryByRole('heading', { name: /Local credential store/ }),
        ).toBeNull(),
      )
      expect(screen.queryByText(/Account authority is ready/)).toBeNull()
      await waitFor(() =>
        expect(
          vi
            .mocked(invoke)
            .mock.calls.filter(([command]) => command === 'list_accounts'),
        ).toHaveLength(before + 1),
      )
      // Settings shows only the quiet Local credential store row when healthy.
      await user.click(screen.getByRole('link', { name: 'Settings' }))
      expect(
        await screen.findByRole('heading', { name: 'Settings' }),
      ).toBeVisible()
      expect(await screen.findByText(/Connected/)).toBeVisible()
      expect(
        screen.getByRole('button', { name: 'Check connection' }),
      ).toBeVisible()
      expect(screen.queryByText(/Account authority is ready/)).toBeNull()
      await user.click(screen.getByRole('link', { name: 'Providers' }))
      expect(
        await screen.findByRole('heading', { name: 'Providers' }),
      ).toBeVisible()
      expect(
        vi
          .mocked(invoke)
          .mock.calls.every(([command]) =>
            [
              'account_authority_state',
              'list_accounts',
              'list_providers',
              'list_dependencies',
              'list_quota',
              'list_account_usage',
              'cli_install_status',
            ].includes(command),
          ),
      ).toBe(true)
    },
  )

  it.each([
    ['setup-required', 'Not set up', '{Enter}'],
    ['invalid-configuration', 'Needs repair', ' '],
    ['unavailable', 'Not reachable', '{Enter}'],
    ['ready', 'Connected', ' '],
  ] as const)(
    'reports the completed native generation and %s result after keyboard retry',
    async (state, label, key) => {
      const user = userEvent.setup()
      const message = 'Configure the local credential store, then retry.'
      let authorityCall = 0
      let complete!: (value: AccountAuthorityState) => void
      vi.mocked(invoke).mockImplementation((command) => {
        if (command === 'cli_install_status') {
          return Promise.resolve(IDLE_CLI_STATUS)
        }
        if (command === 'account_authority_state') {
          authorityCall += 1
          if (authorityCall === 1) {
            return Promise.resolve({
              state: 'setup-required',
              message,
              checkGeneration: 41,
            })
          }
          return new Promise<AccountAuthorityState>((resolve) => {
            complete = resolve
          })
        }
        return Promise.reject(new Error(`Unexpected command: ${command}`))
      })
      render(<Settings />)
      await screen.findByText('Last completed check 41: Not set up.')
      screen.getByRole('button', { name: 'Retry connection' }).focus()
      await user.keyboard(key)
      expect(authorityCall).toBe(2)
      expect(
        screen.getByRole('button', {
          name: 'Checking local credential store…',
        }),
      ).toBeDisabled()
      expect(
        screen.queryByText(/Last completed check 57/),
      ).not.toBeInTheDocument()
      const retryMessage =
        state === 'ready' ? 'Account authority is ready.' : message
      complete({ state, message: retryMessage, checkGeneration: 57 })
      if (state === 'ready') {
        expect(
          await screen.findByText('Connected · Last check #57'),
        ).toBeVisible()
        expect(
          screen.getByRole('button', { name: 'Check connection' }),
        ).toBeEnabled()
      } else {
        expect(
          await screen.findByText(`Last completed check 57: ${label}.`),
        ).toBeInTheDocument()
        expect(
          screen.getByRole('button', { name: 'Retry connection' }),
        ).toBeEnabled()
      }
      expect(
        vi
          .mocked(invoke)
          .mock.calls.filter(([cmd]) => cmd === 'account_authority_state'),
      ).toHaveLength(2)
    },
  )

  it('does not claim a completed native check on IPC rejection and allows another retry', async () => {
    const user = userEvent.setup()
    const result: AccountAuthorityState = {
      state: 'setup-required',
      message: 'Configure the local credential store, then retry.',
      checkGeneration: 12,
    }
    let authorityCall = 0
    vi.mocked(invoke).mockImplementation((command) => {
      if (command === 'cli_install_status') {
        return Promise.resolve(IDLE_CLI_STATUS)
      }
      if (command === 'account_authority_state') {
        authorityCall += 1
        if (authorityCall === 1) return Promise.resolve(result)
        if (authorityCall === 2) {
          return Promise.reject(new Error('private IPC details'))
        }
        return Promise.resolve({ ...result, checkGeneration: 13 })
      }
      return Promise.reject(new Error(`Unexpected command: ${command}`))
    })
    render(<Settings />)
    await screen.findByText('Last completed check 12: Not set up.')
    await user.click(screen.getByRole('button', { name: 'Retry connection' }))
    expect(
      await screen.findByText(/Could not check the local credential store/),
    ).toBeVisible()
    expect(
      screen.getByText('Last completed check 12: Not set up.'),
    ).toBeInTheDocument()
    expect(screen.queryByText(/private IPC details/)).not.toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Retry connection' }))
    expect(
      await screen.findByText('Last completed check 13: Not set up.'),
    ).toBeInTheDocument()
  })

  it('preserves a typed actionable IPC error and the original login retry key', async () => {
    const error = {
      code: 'account-authority-unavailable',
      state: 'setup-required',
      message: 'Open Settings and retry account authority.',
    }
    vi.mocked(invoke).mockRejectedValue(error)
    const request = {
      providerId: 'codex-cli',
      accountId: 'work',
      label: 'Work',
      authKind: 'oauth' as const,
      idempotencyKey: 'original-key',
    }
    await expect(loginStart(request)).rejects.toMatchObject(error)
    await expect(loginStart(request)).rejects.toThrow(
      'Open Settings and retry account authority.',
    )
    expect(invoke).toHaveBeenNthCalledWith(1, 'login_start', request)
    expect(invoke).toHaveBeenNthCalledWith(2, 'login_start', request)
  })
})
