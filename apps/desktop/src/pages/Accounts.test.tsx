import { act, fireEvent, render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { createMemoryRouter, RouterProvider } from 'react-router-dom'
import { invoke } from '@tauri-apps/api/core'
import { OAUTH_LOGIN_POLL_INTERVAL_MS } from '@/lib/oauthLoginLifecycle'
import { describe, expect, it, afterEach, vi } from 'vitest'
import App from '@/App'
import Dashboard from '@/pages/Dashboard'
import Accounts from '@/pages/Accounts'
import Providers from '@/pages/Providers'
import Relay from '@/pages/Relay'
import RouterRules from '@/pages/RouterRules'
import Settings from '@/pages/Settings'
import type {
  Account,
  LaunchedProcess,
  LoginAccountBinding,
  LoginStatus,
  ProviderAccountList,
  ProviderAccountUsage,
  ProviderDescriptor,
  ProviderQuotaList,
} from '@/types'

describe('Accounts page', () => {
  it('opens Accounts from Overview on the Credentials tab and filters by provider', async () => {
    const user = userEvent.setup()
    stubInvoke({
      providers: [provider(), claudeProviderDescriptor()],
      listings: [
        listing('codex-cli', {
          accounts: [account({ id: 'work' }), account({ id: 'other' })],
        }),
        listing('claude-code', {
          accounts: [account({ id: 'work', providerId: 'claude-code' })],
        }),
      ],
    })
    renderApp('/')
    await user.click(await screen.findByRole('link', { name: 'Open Accounts' }))
    expect(
      await screen.findByRole('tab', { name: 'Credentials', selected: true }),
    ).toBeVisible()
    const codexSection = screen.getByRole('region', { name: 'Codex CLI' })
    expect(
      within(codexSection).getByRole('row', { name: /work/ }),
    ).toBeVisible()
    expect(
      within(codexSection).getByRole('row', { name: /other/ }),
    ).toBeVisible()
    expect(
      screen.queryByRole('columnheader', { name: /Quota|Usage/i }),
    ).toBeNull()
    await user.selectOptions(
      screen.getByRole('combobox', { name: 'Provider' }),
      'claude-code',
    )
    const otherProvider = screen.getByRole('region', { name: 'Claude Code' })
    expect(
      within(otherProvider).getByRole('row', { name: /work/ }),
    ).toBeVisible()
    expect(screen.queryByRole('heading', { name: 'Codex CLI' })).toBeNull()
  })

  it.each(['switch', 'delete'] as const)(
    'discards an unconfirmed %s when navigating through Dashboard to another provider',
    async (kind) => {
      const user = userEvent.setup()
      stubInvoke({
        providers: [provider(), claudeProviderDescriptor()],
        listings: [
          listing('codex-cli', {
            accounts: [account({ id: 'work', label: 'Work' })],
          }),
          listing('claude-code', {
            accounts: [account({ id: 'work', providerId: 'claude-code' })],
          }),
        ],
      })
      renderApp('/accounts?provider=codex-cli')

      await user.click(
        await screen.findByRole('button', {
          name: kind === 'switch' ? 'Switch to Work' : 'Delete Work',
        }),
      )
      expect(
        screen.getByRole('button', {
          name: kind === 'switch' ? 'Cancel switch' : 'Cancel deletion',
        }),
      ).toBeVisible()
      expect(screen.getByRole('combobox', { name: 'Provider' })).toBeDisabled()

      await user.click(screen.getByRole('link', { name: 'Overview' }))
      await user.click(
        await screen.findByRole('link', { name: 'Open Accounts' }),
      )

      expect(
        await screen.findByRole('region', { name: 'Claude Code' }),
      ).toBeVisible()
      const filter = screen.getByRole('combobox', { name: 'Provider' })
      expect(filter).toHaveValue('')
      expect(filter).toBeEnabled()

      await user.selectOptions(filter, 'claude-code')
      expect(screen.queryByRole('heading', { name: 'Codex CLI' })).toBeNull()

      await user.selectOptions(filter, 'codex-cli')
      expect(screen.getByRole('region', { name: 'Codex CLI' })).toBeVisible()
      expect(
        screen.queryByRole('button', { name: /Confirm|Cancel/ }),
      ).not.toBeInTheDocument()
      expect(screen.getByRole('button', { name: 'Delete Work' })).toBeEnabled()
      expect(
        vi
          .mocked(invoke)
          .mock.calls.every(([command]) =>
            [
              'account_authority_state',
              'list_providers',
              'list_dependencies',
              'list_accounts',
              'list_quota',
              'list_account_usage',
            ].includes(command),
          ),
      ).toBe(true)
    },
  )

  describe.each(['Back', 'Forward'] as const)(
    'query-only %s navigation',
    (direction) => {
      it.each(['switch', 'delete'] as const)(
        'discards an unconfirmed %s and leaves the selected provider usable',
        async (kind) => {
          const user = userEvent.setup()
          const secondProvider =
            kind === 'switch'
              ? provider({
                  id: 'config-switch-tool',
                  displayName: 'Config Switch Tool',
                  vendor: 'Example',
                  capabilities: [
                    'add-account',
                    'switch-account',
                    'delete-account',
                  ],
                })
              : claudeProviderDescriptor()
          stubInvoke({
            providers: [provider(), secondProvider],
            listings: [
              listing('codex-cli', {
                accounts: [account({ id: 'work', label: 'Work' })],
              }),
              listing(secondProvider.id, {
                accounts: [
                  account({
                    id: 'work',
                    label: 'Work',
                    providerId: secondProvider.id,
                  }),
                ],
              }),
            ],
          })
          const { router } = renderApp('/accounts?provider=codex-cli')
          const filter = await screen.findByRole('combobox', {
            name: 'Provider',
          })
          // Push a second query-only entry through the real provider picker.
          await user.selectOptions(filter, secondProvider.id)
          if (direction === 'Forward') {
            await act(async () => {
              await router.navigate(-1)
            })
          }
          const delta = direction === 'Back' ? -1 : 1
          const destination =
            direction === 'Back' ? 'codex-cli' : secondProvider.id
          const destinationName =
            direction === 'Back' ? 'Codex CLI' : secondProvider.displayName
          const origin = direction === 'Back' ? secondProvider.id : 'codex-cli'
          const originActionLabel =
            kind === 'switch' ? 'Switch to Work' : 'Delete Work'
          const originCancelLabel =
            kind === 'switch' ? 'Cancel switch' : 'Cancel deletion'
          const destinationActionLabel =
            kind === 'switch' ? 'Switch to Work' : 'Delete Work'
          const destinationCancelLabel =
            kind === 'switch' ? 'Cancel switch' : 'Cancel deletion'

          await user.click(
            screen.getByRole('button', { name: originActionLabel }),
          )
          expect(
            screen.getByRole('button', { name: originCancelLabel }),
          ).toBeVisible()
          expect(filter).toBeDisabled()

          // A history delta exercises POP navigation without remounting Accounts.
          await act(async () => {
            await router.navigate(delta)
          })

          expect(router.state.historyAction).toBe('POP')
          expect(router.state.location.pathname).toBe('/accounts')
          expect(router.state.location.search).toBe(`?provider=${destination}`)
          expect(filter).toHaveValue(destination)
          expect(filter).toBeEnabled()
          expect(
            screen.getByRole('region', { name: destinationName }),
          ).toBeVisible()
          expect(screen.getAllByRole('region')).toHaveLength(1)
          expect(
            screen.queryByRole('button', { name: /Confirm|Cancel/ }),
          ).toBeNull()

          // The destination can open a new confirmation and cancel by keyboard.
          await user.click(
            screen.getByRole('button', { name: destinationActionLabel }),
          )
          await user.tab()
          expect(
            screen.getByRole('button', { name: destinationCancelLabel }),
          ).toHaveFocus()
          await user.keyboard('{Enter}')
          expect(filter).toBeEnabled()
          expect(
            screen.getByRole('button', { name: destinationActionLabel }),
          ).toBeEnabled()

          await act(async () => {
            await router.navigate(-delta)
          })
          expect(filter).toHaveValue(origin)
          expect(filter).toBeEnabled()
          expect(
            screen.queryByRole('button', { name: /Confirm|Cancel/ }),
          ).toBeNull()
          expect(
            screen.getByRole('button', { name: originActionLabel }),
          ).toBeEnabled()
          expect(
            vi
              .mocked(invoke)
              .mock.calls.every(([command]) =>
                [
                  'list_providers',
                  'list_accounts',
                  'list_quota',
                  'list_account_usage',
                ].includes(command),
              ),
          ).toBe(true)
        },
      )
    },
  )

  it('shows no Add, Switch, or Delete when the provider advertises nothing', async () => {
    stubInvoke({
      providers: [
        provider({
          id: 'custom-tool',
          displayName: 'Custom Tool',
          vendor: 'Custom',
          capabilities: [],
        }),
      ],
      listings: [
        listing('custom-tool', {
          accounts: [
            account({
              id: 'work',
              providerId: 'custom-tool',
              label: 'Work',
              isStored: true,
            }),
          ],
        }),
      ],
    })
    renderApp()

    await screen.findByRole('heading', { name: 'Custom Tool' })
    expect(
      screen.queryByRole('button', {
        name: /Add account|Sign in|Import API key/i,
      }),
    ).not.toBeInTheDocument()
    expect(
      screen.queryByRole('button', { name: /Switch/i }),
    ).not.toBeInTheDocument()
    expect(
      screen.queryByRole('button', { name: /Delete/i }),
    ).not.toBeInTheDocument()
  })

  it('offers Claude sign-in, omits unstored on-disk sessions, and omits Select/Launch buttons', async () => {
    const user = userEvent.setup()
    const loginStart = vi.fn(async () =>
      loginStatusFixture('ready', {
        binding: loginBinding({
          providerId: 'claude-code',
          accountId: 'personal',
        }),
      }),
    )
    stubInvoke({
      providers: [claudeProviderDescriptor()],
      listings: [
        listing('claude-code', {
          accounts: [
            account({
              id: 'claude-code-on-disk',
              providerId: 'claude-code',
              label: 'Live Claude',
              isActive: true,
              isStored: false,
            }),
            account({
              id: 'work',
              providerId: 'claude-code',
              label: 'Work',
              isStored: true,
            }),
          ],
        }),
      ],
      loginStart,
    })
    renderApp()

    await screen.findByRole('heading', { name: 'Claude Code' })
    expect(
      screen.queryByText(/cannot start Claude sign-in/i),
    ).not.toBeInTheDocument()
    expect(
      screen.queryByText(/OAuth is unavailable|cannot start.*sign-in/i),
    ).not.toBeInTheDocument()
    expect(
      screen.queryByText(/cannot switch accounts or select an account/i),
    ).not.toBeInTheDocument()
    expect(
      screen.queryByText(/current identity is not stored here/i),
    ).not.toBeInTheDocument()

    // Unmanaged local CLI row is NOT rendered on Accounts at all.
    expect(
      screen.queryByRole('row', { name: /Live Claude/ }),
    ).not.toBeInTheDocument()
    expect(screen.queryByText('Live Claude')).not.toBeInTheDocument()
    expect(
      screen.queryByText('Local CLI session (read-only)'),
    ).not.toBeInTheDocument()

    // Summary badge counts only managed stored accounts (1 ready, not 2).
    const section = screen.getByRole('region', { name: 'Claude Code' })
    expect(within(section).getByText('1 ready')).toBeVisible()

    // No Select or Launch buttons on stored rows.
    expect(
      screen.queryByRole('button', { name: /Select Work|Launch Work/i }),
    ).not.toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: 'Add account' }))
    await user.type(
      screen.getByRole('textbox', { name: 'Nickname' }),
      'personal',
    )
    await user.click(
      screen.getByRole('button', { name: 'Sign in to Claude Code' }),
    )
    expect(loginStart).toHaveBeenCalledWith(
      'claude-code',
      'personal',
      'oauth',
      expect.any(String),
    )
    expect(callsOf('login_start').at(-1)?.[1]).toEqual({
      providerId: 'claude-code',
      accountId: 'personal',
      label: 'personal',
      authKind: 'oauth',
      idempotencyKey: expect.any(String),
    })
    expect(callsOf('add_account')).toHaveLength(0)

    await user.click(screen.getByRole('button', { name: 'Done' }))
    await user.click(screen.getByRole('button', { name: 'Delete Work' }))
    const deleteCopy = screen.getByText(
      /Forget this application's stored copy of Work\?/,
    )
    expect(deleteCopy).toHaveTextContent(/Claude Code is not signed out/i)
    expect(deleteCopy).toHaveTextContent(/own files are left untouched/i)
  })

  it('keeps live-config switch copy for non-launch tool-configuration providers', async () => {
    const user = userEvent.setup()
    stubInvoke({
      providers: [
        provider({
          id: 'config-switch-tool',
          displayName: 'Config Switch Tool',
          vendor: 'Example',
          capabilities: ['add-account', 'switch-account', 'delete-account'],
        }),
      ],
      listings: [
        listing('config-switch-tool', {
          accounts: [
            account({
              id: 'work',
              providerId: 'config-switch-tool',
              label: 'Work',
              isStored: true,
            }),
          ],
        }),
      ],
    })
    renderApp()

    await screen.findByRole('heading', { name: 'Config Switch Tool' })
    await user.click(screen.getByRole('button', { name: 'Switch to Work' }))
    const switchCopy = screen.getByText(/Switch Config Switch Tool to Work\?/)
    expect(switchCopy).toHaveTextContent(/rewrites the live tool config/i)
    expect(switchCopy).toHaveTextContent(/restorable backup/i)
    expect(switchCopy).not.toHaveTextContent(
      /app-owned launch|launch environment/i,
    )
  })

  it('rejects the reserved Claude live-slot id before calling add_account', async () => {
    const user = userEvent.setup()
    const add = vi.fn(async () => undefined)
    stubInvoke({
      providers: [claudeProviderDescriptor()],
      listings: [listing('claude-code', { accounts: [] })],
      add,
    })
    renderApp()

    await user.click(await screen.findByRole('button', { name: 'Add account' }))
    await user.type(
      screen.getByRole('textbox', { name: 'Nickname' }),
      'claude-code-on-disk',
    )
    await user.click(
      screen.getByRole('button', { name: 'Sign in to Claude Code' }),
    )
    expect(screen.getByRole('alert')).toHaveTextContent(
      '`claude-code-on-disk` is reserved for the live on-disk Claude Code identity; choose a different name.',
    )
    expect(add).not.toHaveBeenCalled()
    expect(callsOf('add_account')).toHaveLength(0)
  })

  it('offers Switch and Delete only on stored complete rows', async () => {
    stubInvoke({
      listings: [
        listing('codex-cli', {
          accounts: [
            account({
              id: 'codex-cli-on-disk',
              label: 'Codex CLI',
              maskedIdentity: '****ab12',
              isActive: true,
              isStored: false,
            }),
            account({
              id: 'work',
              label: 'Work',
              maskedIdentity: '****cd34',
              isStored: true,
            }),
            account({
              id: 'unfinished',
              label: 'unfinished',
              maskedIdentity: null,
              authKind: 'unknown',
              isStored: true,
              isIncomplete: true,
            }),
          ],
        }),
      ],
    })
    renderApp()

    await screen.findByRole('table')

    expect(
      screen.queryByRole('button', { name: 'Switch to Codex CLI' }),
    ).not.toBeInTheDocument()
    expect(
      screen.queryByRole('button', { name: 'Delete Codex CLI' }),
    ).not.toBeInTheDocument()

    expect(
      screen.getByRole('button', { name: 'Switch to Work' }),
    ).toBeInTheDocument()
    expect(
      screen.getByRole('button', { name: 'Delete Work' }),
    ).toBeInTheDocument()

    expect(
      screen.queryByRole('button', { name: 'Switch to unfinished' }),
    ).not.toBeInTheDocument()
    expect(
      screen.getByRole('button', { name: 'Delete unfinished' }),
    ).toBeInTheDocument()

    const incompleteRow = screen.getByRole('row', { name: /unfinished/i })
    expect(
      within(incompleteRow).getByText('No usable credential'),
    ).toBeInTheDocument()
    // Visible status is the one-word label so the cell stays on one line;
    // the full explanation is on title (and identity already says the
    // credential is unusable).
    const incompleteStatus = within(incompleteRow).getByTitle(
      'Incomplete — sign-in pending or not completed',
    )
    expect(incompleteStatus).toHaveTextContent(/^Incomplete$/)
  })

  it('renders the table and the damaged-file error for listed-with-error', async () => {
    stubInvoke({
      listings: [
        listing('codex-cli', {
          outcome: {
            kind: 'listed-with-error',
            error: {
              kind: 'config-read',
              path: '/tmp/cam-test/auth.json',
              message:
                'configuration for `codex-cli` could not be read: /tmp/cam-test/auth.json is not valid JSON',
            },
          },
          accounts: [
            account({
              id: 'work',
              label: 'Work',
              maskedIdentity: '****ab12',
              isStored: true,
            }),
          ],
        }),
      ],
    })
    renderApp()

    await screen.findByRole('table')
    expect(screen.getByText(/own login file is damaged/i)).toBeInTheDocument()
    // The adapter path is an inline <code>, so the sentence is no longer
    // one text node. The notice still carries the same error text.
    expect(
      screen.getByText(/own login file is damaged/i).parentElement,
    ).toHaveTextContent(/auth\.json is not valid JSON/)
    expect(screen.queryByText(/Looking failed/i)).not.toBeInTheDocument()
    expect(
      screen.getByRole('button', { name: 'Switch to Work' }),
    ).toBeInTheDocument()
  })

  it('renders the error and no table for a failed listing', async () => {
    stubInvoke({
      listings: [
        listing('codex-cli', {
          outcome: {
            kind: 'failed',
            error: {
              kind: 'config-read',
              path: '/tmp/cam-test/auth.json',
              message:
                'configuration for `codex-cli` could not be read: /tmp/cam-test/auth.json is not valid JSON',
            },
          },
          accounts: [
            account({
              id: 'work',
              label: 'Work',
              maskedIdentity: '****ab12',
              isStored: true,
            }),
          ],
        }),
      ],
    })
    renderApp()

    await screen.findByText(/Looking failed:/)
    expect(screen.queryByRole('table')).not.toBeInTheDocument()
    expect(
      screen.queryByRole('button', { name: 'Switch to Work' }),
    ).not.toBeInTheDocument()
  })

  it('asks before switch, cancels, confirms, and dismisses on Escape', async () => {
    const user = userEvent.setup()
    const activate = vi.fn(async () => undefined)
    stubInvoke({
      listings: [
        listing('codex-cli', {
          accounts: [
            account({
              id: 'work',
              label: 'Work',
              maskedIdentity: '****ab12',
              isStored: true,
            }),
          ],
        }),
      ],
      activate,
    })
    renderApp()

    await screen.findByRole('button', { name: 'Switch to Work' })

    await user.click(screen.getByRole('button', { name: 'Switch to Work' }))
    expect(screen.getByText(/Switch Codex CLI to Work\?/)).toBeInTheDocument()
    expect(activate).not.toHaveBeenCalled()

    await user.click(screen.getByRole('button', { name: 'Cancel switch' }))
    expect(
      screen.queryByText(/Switch Codex CLI to Work\?/),
    ).not.toBeInTheDocument()
    expect(
      screen.getByRole('button', { name: 'Switch to Work' }),
    ).toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: 'Switch to Work' }))
    await user.keyboard('{Escape}')
    expect(
      screen.queryByText(/Switch Codex CLI to Work\?/),
    ).not.toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: 'Switch to Work' }))
    await user.click(
      screen.getByRole('button', { name: 'Confirm switch to Work' }),
    )
    expect(activate).toHaveBeenCalledTimes(1)
    expect(activate).toHaveBeenCalledWith('codex-cli', 'work')
  })

  it('shows a failed mutation as an alert and keeps the previous listing', async () => {
    const user = userEvent.setup()
    stubInvoke({
      listings: [
        listing('codex-cli', {
          accounts: [
            account({
              id: 'work',
              label: 'Work',
              maskedIdentity: '****ab12',
              isStored: true,
            }),
            account({
              id: 'personal',
              label: 'Personal',
              maskedIdentity: '****cd34',
              isActive: true,
              isStored: true,
            }),
          ],
        }),
      ],
      activate: async () => {
        throw 'Codex CLI appears to be running (process name `codex`). Close the Codex CLI before switching.'
      },
    })
    renderApp()

    await screen.findByRole('button', { name: 'Switch to Work' })
    const listsBefore = callsOf('list_accounts').length

    await user.click(screen.getByRole('button', { name: 'Switch to Work' }))
    await user.click(
      screen.getByRole('button', { name: 'Confirm switch to Work' }),
    )

    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent('Could not switch Codex CLI to Work:')
    expect(alert).toHaveTextContent(
      'Codex CLI appears to be running (process name `codex`). Close the Codex CLI before switching.',
    )
    expect(callsOf('list_accounts').length).toBeGreaterThan(listsBefore)
    expect(screen.getByRole('table')).toBeInTheDocument()
    expect(
      within(screen.getByRole('row', { name: /Personal/ })).getByText('Active'),
    ).toBeInTheDocument()
    expect(
      screen.getByRole('button', { name: 'Switch to Work' }),
    ).toBeInTheDocument()
  })

  it('re-fetches the listing after a successful mutation instead of editing it in place', async () => {
    const user = userEvent.setup()
    let listings: ProviderAccountList[] = [
      listing('codex-cli', {
        accounts: [
          account({
            id: 'work',
            label: 'Work',
            maskedIdentity: '****ab12',
            isStored: true,
          }),
          account({
            id: 'personal',
            label: 'Personal',
            maskedIdentity: '****cd34',
            isActive: true,
            isStored: true,
          }),
        ],
      }),
    ]
    stubInvoke({
      listings: () => listings,
      activate: async () => {
        listings = [
          listing('codex-cli', {
            accounts: [
              account({
                id: 'work',
                label: 'Work',
                maskedIdentity: '****zz99',
                isActive: true,
                isStored: true,
              }),
              account({
                id: 'personal',
                label: 'Personal',
                maskedIdentity: '****cd34',
                isStored: true,
              }),
            ],
          }),
        ]
      },
    })
    renderApp()

    await screen.findByText('****ab12')
    const listsBefore = callsOf('list_accounts').length

    await user.click(screen.getByRole('button', { name: 'Switch to Work' }))
    await user.click(
      screen.getByRole('button', { name: 'Confirm switch to Work' }),
    )

    expect(await screen.findByText('****zz99')).toBeInTheDocument()
    expect(screen.queryByText('****ab12')).not.toBeInTheDocument()
    expect(
      within(screen.getByRole('row', { name: /Work/ })).getByText('Active'),
    ).toBeInTheDocument()
    expect(callsOf('list_accounts').length).toBeGreaterThan(listsBefore)
  })

  it('disables mutating controls while a mutation is running, including after remount', async () => {
    const user = userEvent.setup()
    stubInvoke({
      listings: [
        listing('codex-cli', {
          accounts: [
            account({
              id: 'work',
              label: 'Work',
              maskedIdentity: '****ab12',
              isStored: true,
            }),
          ],
        }),
      ],
      loginStart: async () =>
        loginStatusFixture('waiting-for-user', {
          binding: loginBinding({
            providerId: 'codex-cli',
            accountId: 'unfinished',
          }),
        }),
    })
    renderApp()

    await user.click(await screen.findByRole('button', { name: 'Add account' }))
    await user.type(
      screen.getByRole('textbox', { name: 'Nickname' }),
      'unfinished',
    )
    await user.click(
      screen.getByRole('button', { name: 'Sign in to Codex CLI' }),
    )

    expect(
      await screen.findByRole('heading', {
        name: 'Signing in to Codex CLI as unfinished',
      }),
    ).toBeInTheDocument()
    expect(screen.getByTestId('oauth-progress-step')).toBeVisible()
    expect(
      screen.queryByRole('button', { name: 'Sign in to Codex CLI' }),
    ).not.toBeInTheDocument()
    expect(
      screen.queryByRole('textbox', { name: 'Nickname' }),
    ).not.toBeInTheDocument()
    expect(
      screen.getByRole('button', { name: 'Switch to Work' }),
    ).toBeDisabled()
    expect(screen.getByRole('button', { name: 'Delete Work' })).toBeDisabled()
    expect(
      screen.getByRole('button', { name: 'Cancel sign-in' }),
    ).toBeInTheDocument()

    await user.click(screen.getByRole('link', { name: 'Overview' }))
    expect(
      screen.getByText(/Signing in to Codex CLI as unfinished/),
    ).toBeInTheDocument()
    expect(
      screen.getByRole('button', { name: 'Cancel sign-in' }),
    ).toBeInTheDocument()
    expect(
      screen.queryByRole('textbox', { name: 'Nickname' }),
    ).not.toBeInTheDocument()

    await user.click(screen.getByRole('link', { name: 'Accounts' }))
    expect(
      await screen.findByRole('button', { name: 'Add account' }),
    ).toBeDisabled()
    expect(
      screen.getByText(/Signing in to Codex CLI as unfinished/),
    ).toBeInTheDocument()
    expect(
      screen.getByRole('button', { name: 'Switch to Work' }),
    ).toBeDisabled()
    expect(
      screen.getByRole('button', { name: 'Cancel sign-in' }),
    ).toBeInTheDocument()
    expect(callsOf('login_start')).toHaveLength(1)
    expect(callsOf('add_account')).toHaveLength(0)
  })

  it('rejects an id the backend would reject before calling add_account', async () => {
    const user = userEvent.setup()
    const add = vi.fn(async () => undefined)
    stubInvoke({
      listings: [listing('codex-cli', { accounts: [] })],
      add,
    })
    renderApp()

    await user.click(await screen.findByRole('button', { name: 'Add account' }))
    const name = screen.getByRole('textbox', { name: 'Nickname' })
    const submit = screen.getByRole('button', {
      name: 'Sign in to Codex CLI',
    })

    await user.click(submit)
    expect(screen.getByRole('alert')).toHaveTextContent(
      'Enter an account name.',
    )
    expect(add).not.toHaveBeenCalled()

    await user.type(name, 'acct/work')
    await user.click(submit)
    expect(screen.getByRole('alert')).toHaveTextContent(
      'Use only letters, digits, `-` and `_`, at most 128 characters.',
    )
    expect(add).not.toHaveBeenCalled()

    await user.clear(name)
    await user.type(name, 'codex-cli-on-disk')
    await user.click(submit)
    expect(screen.getByRole('alert')).toHaveTextContent(
      '`codex-cli-on-disk` is reserved for the live on-disk Codex identity; choose a different name.',
    )
    expect(add).not.toHaveBeenCalled()
    expect(callsOf('add_account')).toHaveLength(0)
  })

  it('omits Selected for app launch and Select/Launch buttons while keeping crisp Ready/Active/Incomplete status and usage details on the Usage tab', async () => {
    const user = userEvent.setup()
    stubInvoke({
      providers: [
        provider({
          id: 'antigravity-cli',
          displayName: 'Antigravity CLI',
          vendor: 'Google',
          capabilities: [
            'add-account',
            'switch-account',
            'delete-account',
            'launch-tool',
          ],
        }),
      ],
      listings: [
        listing('antigravity-cli', {
          accounts: [
            account({
              id: 'selected',
              providerId: 'antigravity-cli',
              label: 'Selected',
              authKind: 'api-key',
              isSelectedForLaunch: true,
            }),
            account({
              id: 'google-work',
              providerId: 'antigravity-cli',
              label: 'Google work',
              authKind: 'oauth',
            }),
            account({
              id: 'active',
              providerId: 'antigravity-cli',
              label: 'Active elsewhere',
              authKind: 'api-key',
              isActive: true,
            }),
            account({
              id: 'unfinished',
              providerId: 'antigravity-cli',
              label: 'Unfinished',
              authKind: 'api-key',
              isSelectedForLaunch: true,
              isIncomplete: true,
            }),
          ],
        }),
      ],
      usage: [
        {
          providerId: 'antigravity-cli',
          selectionMode: 'auto',
          pinnedAccountId: null,
          autoSelectedAccountId: 'google-work',
          accounts: [
            {
              accountId: 'google-work',
              label: 'Google work',
              rank: 1,
              eligibility: 'eligible',
              nearExhaustion: false,
              isAutoSelected: true,
              isPinned: false,
              isSelected: false,
              throttledUntil: null,
              refreshFailed: false,
              quota: [
                {
                  accountId: 'google-work',
                  model: null,
                  utilization: 0.25,
                  windowLabel: '5 hours',
                  resetsAt: null,
                  capturedAt: new Date().toISOString(),
                  source: 'api',
                },
              ],
            },
          ],
        },
      ],
    })
    renderApp()

    const selectedRow = await screen.findByRole('row', { name: /Selected/ })
    const oauthRow = screen.getByRole('row', { name: /Google work/ })
    const activeRow = screen.getByRole('row', { name: /Active elsewhere/ })
    const incompleteRow = screen.getByRole('row', { name: /Unfinished/ })

    expect(within(oauthRow).getByText('oauth')).toBeInTheDocument()
    expect(
      screen.queryByText(/lists API-key accounts only/i),
    ).not.toBeInTheDocument()
    expect(
      screen.queryByText('Selected for app launch'),
    ).not.toBeInTheDocument()
    expect(within(selectedRow).getByText(/^Ready$/)).toBeInTheDocument()
    expect(within(activeRow).getByText(/^Active$/)).toBeInTheDocument()
    expect(within(incompleteRow).getByText(/^Incomplete$/)).toBeInTheDocument()

    // No Select or Launch buttons anywhere in the Accounts table.
    expect(
      screen.queryByRole('button', { name: /Select .* for app launch/i }),
    ).not.toBeInTheDocument()
    expect(
      screen.queryByRole('button', { name: /^Launch /i }),
    ).not.toBeInTheDocument()

    // Row actions are minimal: Retry sign-in / Re-auth / Forget.
    expect(
      within(incompleteRow).getByRole('button', {
        name: 'Retry sign-in for Unfinished',
      }),
    ).toBeInTheDocument()
    expect(
      within(oauthRow).getByRole('button', {
        name: 'Re-authenticate Google work',
      }),
    ).toBeInTheDocument()
    expect(
      within(selectedRow).queryByRole('button', {
        name: /Re-authenticate|Retry/,
      }),
    ).not.toBeInTheDocument()
    expect(
      within(selectedRow).getByRole('button', { name: 'Forget Selected' }),
    ).toBeInTheDocument()

    // Account details observation remains available inside its disclosure.
    expect(
      screen.getByRole('button', {
        name: 'Check selected account access for antigravity-cli',
      }),
    ).toBeInTheDocument()
    expect(callsOf('observe_account')).toHaveLength(0)
    expect(callsOf('selected_account_binding')).toHaveLength(0)

    // MultiAccountUsage is NOT rendered on the Credentials tab; switching to Usage reveals ranked account usage.
    expect(screen.queryByText('25%')).not.toBeInTheDocument()
    await user.click(screen.getByRole('tab', { name: 'Usage' }))
    expect(await screen.findByText('25%')).toBeVisible()
    expect(
      screen.queryByRole('radio', { name: 'Auto (Usage + Reset)' }),
    ).not.toBeInTheDocument()
    expect(
      screen.queryByRole('radio', { name: 'Pin account' }),
    ).not.toBeInTheDocument()
  })

  it('forwards the confirmed accountIncarnation when activating a legacy config-switch account', async () => {
    const user = userEvent.setup()
    const activate = vi.fn(async () => {})
    stubInvoke({
      providers: [
        provider({
          id: 'config-switch-tool',
          displayName: 'Config Switch Tool',
          vendor: 'Example',
          capabilities: ['add-account', 'switch-account', 'delete-account'],
        }),
      ],
      listings: [
        listing('config-switch-tool', {
          accounts: [
            account({
              id: 'legacy-work',
              providerId: 'config-switch-tool',
              label: 'Legacy Work',
              isStored: true,
              isSelectedForLaunch: false,
              accountIncarnation: 'legacy:abcdef0123456789',
            }),
          ],
        }),
      ],
      activate,
    })

    renderApp()

    await user.click(
      await screen.findByRole('button', {
        name: 'Switch to Legacy Work',
      }),
    )
    await user.click(
      screen.getByRole('button', {
        name: 'Confirm switch to Legacy Work',
      }),
    )

    expect(activate).toHaveBeenCalledWith(
      'config-switch-tool',
      'legacy-work',
      'legacy:abcdef0123456789',
    )
    expect(callsOf('activate_account').at(-1)?.[1]).toEqual({
      providerId: 'config-switch-tool',
      accountId: 'legacy-work',
      expectedIncarnation: 'legacy:abcdef0123456789',
    })
  })

  it('opens the top Add account panel from the header or per-provider button and filters out retired Gemini CLI and Cursor', async () => {
    const user = userEvent.setup()
    const loginStart = vi.fn(async () =>
      loginStatusFixture('waiting-for-user', {
        binding: loginBinding({ providerId: 'antigravity-cli' }),
      }),
    )
    stubInvoke({
      providers: [
        provider(),
        launchProviderDescriptor('antigravity-cli', 'Antigravity CLI'),
        launchProviderDescriptor('gemini-cli', 'Gemini CLI'),
        launchProviderDescriptor('cursor', 'Cursor'),
      ],
      listings: [
        listing('codex-cli'),
        listing('antigravity-cli'),
        listing('gemini-cli'),
        listing('cursor'),
      ],
      usage: [
        {
          providerId: 'gemini-cli',
          selectionMode: 'auto',
          pinnedAccountId: null,
          autoSelectedAccountId: 'g1',
          accounts: [
            {
              accountId: 'g1',
              label: 'G1',
              rank: 1,
              eligibility: 'eligible',
              nearExhaustion: false,
              isAutoSelected: true,
              isPinned: false,
              isSelected: true,
              throttledUntil: null,
              quota: [],
              refreshFailed: false,
            },
          ],
        },
        {
          providerId: 'cursor',
          selectionMode: 'auto',
          pinnedAccountId: null,
          autoSelectedAccountId: 'cur1',
          accounts: [
            {
              accountId: 'cur1',
              label: 'Cur1',
              rank: 1,
              eligibility: 'eligible',
              nearExhaustion: false,
              isAutoSelected: true,
              isPinned: false,
              isSelected: true,
              throttledUntil: null,
              quota: [],
              refreshFailed: false,
            },
          ],
        },
      ],
      loginStart,
    })
    renderApp()

    // Retired Gemini CLI and Cursor are never shown in the GUI.
    const availableCard = await screen.findByRole('region', {
      name: 'Available providers (2)',
    })
    expect(within(availableCard).getByText('Codex CLI')).toBeVisible()
    expect(within(availableCard).getByText('Antigravity CLI')).toBeVisible()
    expect(screen.queryByText('Gemini CLI')).toBeNull()
    expect(screen.queryByText('Cursor')).toBeNull()
    expect(screen.queryByTestId('top-add-account-panel')).toBeNull()

    // Usage tab also hides retired Gemini CLI and Cursor.
    await user.click(screen.getByRole('tab', { name: 'Usage' }))
    expect(await screen.findByText(/No accounts connected yet/i)).toBeVisible()
    expect(screen.queryByRole('region', { name: 'Gemini CLI' })).toBeNull()
    expect(screen.queryByRole('region', { name: 'Cursor' })).toBeNull()
    await user.click(screen.getByRole('tab', { name: 'Credentials' }))

    // Per-provider + Add button opens the Add account modal dialog pre-selected to that provider.
    await user.click(
      screen.getByRole('button', { name: 'Add Antigravity CLI account' }),
    )
    const panel = screen.getByRole('dialog', {
      name: 'Add Antigravity CLI account',
    })
    expect(panel).toHaveAttribute('data-testid', 'top-add-account-panel')
    expect(panel).toHaveAttribute('aria-modal', 'true')
    expect(
      within(panel).getByRole('button', {
        name: 'Sign in to Antigravity CLI',
      }),
    ).toBeVisible()
    const providerSelect = within(panel).getByRole('combobox', {
      name: 'Provider for new account',
    })
    expect(providerSelect).toHaveValue('antigravity-cli')
    expect(
      within(providerSelect).queryByRole('option', { name: 'Gemini CLI' }),
    ).toBeNull()
    expect(
      within(providerSelect).queryByRole('option', { name: 'Cursor' }),
    ).toBeNull()
    expect(
      within(panel).getByRole('textbox', { name: 'Nickname' }),
    ).toHaveFocus()
    expect(screen.queryByLabelText(/password/i)).not.toBeInTheDocument()

    // Pressing Escape dismisses the modal when idle, and clicking Add re-opens it.
    await user.keyboard('{Escape}')
    expect(screen.queryByRole('dialog')).toBeNull()
    await user.click(
      screen.getByRole('button', { name: 'Add Antigravity CLI account' }),
    )
    const reopenedPanel = screen.getByRole('dialog', {
      name: 'Add Antigravity CLI account',
    })

    await user.type(
      within(reopenedPanel).getByRole('textbox', { name: 'Nickname' }),
      'work',
    )
    await user.click(
      within(reopenedPanel).getByRole('button', {
        name: 'Sign in to Antigravity CLI',
      }),
    )

    expect(loginStart).toHaveBeenCalledWith(
      'antigravity-cli',
      'work',
      'oauth',
      expect.any(String),
    )
    expect(callsOf('login_start').at(-1)?.[1]).toEqual({
      providerId: 'antigravity-cli',
      accountId: 'work',
      label: 'work',
      authKind: 'oauth',
      idempotencyKey: expect.any(String),
    })
    expect(callsOf('add_account')).toHaveLength(0)
  })

  it('imports a Mistral Vibe API key as a secondary path and sends no key through IPC', async () => {
    const user = userEvent.setup()
    const add = vi.fn(async () => undefined)
    stubInvoke({
      providers: [launchProviderDescriptor('vibe-cli', 'Mistral Vibe')],
      listings: [listing('vibe-cli')],
      add,
    })
    renderApp()

    await user.click(await screen.findByRole('button', { name: 'Add account' }))
    await user.click(screen.getByText('Other sign-in options'))
    expect(
      screen.getByRole('heading', { name: 'Import API key' }),
    ).toBeInTheDocument()
    expect(
      screen.getByText(/Start or restart this application with/i),
    ).toHaveTextContent(/MISTRAL_API_KEY/)
    expect(
      screen.getByText(/Start or restart this application with/i),
    ).toHaveTextContent(/different source key/)
    const explanation = screen.getByText(
      /parent-process key into CredentialStore/i,
    )
    expect(explanation).toHaveTextContent(
      /never typed into or returned to this webview/i,
    )
    await user.type(screen.getByRole('textbox', { name: 'Nickname' }), 'work')
    await user.click(
      screen.getByRole('button', { name: 'Import API key for Mistral Vibe' }),
    )

    expect(add).toHaveBeenCalledWith('vibe-cli', 'work', 'api-key')
    expect(callsOf('add_account').at(-1)?.[1]).toEqual({
      providerId: 'vibe-cli',
      accountId: 'work',
      authKind: 'api-key',
    })
  })

  it('warns that forgetting Grok Build metadata retains the vendor home and credential', async () => {
    const user = userEvent.setup()
    const remove = vi.fn(async () => undefined)
    stubInvoke({
      providers: [launchProviderDescriptor('grok-cli', 'Grok Build')],
      listings: [
        listing('grok-cli', {
          accounts: [
            account({
              id: 'work',
              providerId: 'grok-cli',
              label: 'Work',
            }),
          ],
        }),
      ],
      remove,
    })
    renderApp()

    expect(
      await screen.findByRole('button', { name: 'Add Grok Build account' }),
    ).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Forget Work' }))
    expect(screen.getByText(/vendor-written isolated home/i)).toHaveTextContent(
      /credential deliberately remain on disk/i,
    )
    expect(screen.getByText(/vendor-written isolated home/i)).toHaveTextContent(
      /does not sign out Grok Build or destroy its credential/i,
    )
    await user.click(
      screen.getByRole('button', { name: 'Confirm forgetting Work' }),
    )
    expect(remove).toHaveBeenCalledWith('grok-cli', 'work')
  })

  it('warns that forgetting DeepSeek metadata retains the isolated file and uses Forget copy', async () => {
    const user = userEvent.setup()
    const remove = vi.fn(async () => undefined)
    stubInvoke({
      providers: [
        provider({
          id: 'deepseek-cli',
          displayName: 'DeepSeek CLI',
          vendor: 'DeepSeek',
          authKinds: ['api-key'],
          capabilities: [
            'add-account',
            'switch-account',
            'delete-account',
            'launch-tool',
          ],
        }),
      ],
      listings: [
        listing('deepseek-cli', {
          accounts: [
            account({
              id: 'work',
              providerId: 'deepseek-cli',
              label: 'Work',
              authKind: 'api-key',
            }),
          ],
        }),
      ],
      remove,
    })
    renderApp()

    expect(
      await screen.findByRole('button', { name: 'Add DeepSeek CLI account' }),
    ).toBeInTheDocument()
    expect(
      screen.queryByRole('button', { name: 'Delete Work' }),
    ).not.toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Forget Work' }))
    expect(screen.getByText(/vendor-written isolated home/i)).toHaveTextContent(
      /credential deliberately remain on disk/i,
    )
    expect(screen.getByText(/vendor-written isolated home/i)).toHaveTextContent(
      /does not sign out DeepSeek CLI or destroy its credential/i,
    )
    await user.click(
      screen.getByRole('button', { name: 'Confirm forgetting Work' }),
    )
    expect(remove).toHaveBeenCalledWith('deepseek-cli', 'work')
    expect(
      await screen.findByText(
        /Forgot Work from this application's metadata\. Its vendor-written home and credential remain on disk\./i,
      ),
    ).toBeVisible()
  })

  it('shows isolated 0600 local file API-key import notices for DeepSeek without OAuth or CredentialStore copy', async () => {
    const user = userEvent.setup()
    let resolveAdd: (() => void) | undefined
    const add = vi.fn(
      () =>
        new Promise<void>((resolve) => {
          resolveAdd = resolve
        }),
    )
    stubInvoke({
      providers: [
        provider({
          id: 'deepseek-cli',
          displayName: 'DeepSeek CLI',
          vendor: 'DeepSeek',
          authKinds: ['api-key'],
          capabilities: [
            'add-account',
            'switch-account',
            'delete-account',
            'launch-tool',
          ],
        }),
      ],
      listings: [listing('deepseek-cli')],
      add,
    })
    renderApp()

    await user.click(
      await screen.findByRole('button', { name: 'Add DeepSeek CLI account' }),
    )
    await user.type(screen.getByRole('textbox', { name: 'Nickname' }), 'work')
    await user.click(
      screen.getByRole('button', { name: 'Import API key for DeepSeek CLI' }),
    )

    const progressNotice = await screen.findByText(
      /Importing DEEPSEEK_API_KEY for work/i,
    )
    expect(progressNotice).toHaveTextContent(/isolated local file \(0600\)/i)
    expect(progressNotice).toHaveTextContent(/without touching OS Keychain/i)
    expect(progressNotice.textContent).not.toMatch(
      /OAuth|Signing in|CredentialStore/i,
    )

    await act(async () => {
      resolveAdd?.()
    })

    const successNotice = await screen.findByText(
      /Imported DEEPSEEK_API_KEY for work/i,
    )
    expect(successNotice).toHaveTextContent(/isolated local file \(0600\)/i)
    expect(successNotice).toHaveTextContent(/without touching OS Keychain/i)
    expect(successNotice.textContent).not.toMatch(
      /OAuth|Signed in|CredentialStore/i,
    )
    expect(add).toHaveBeenCalledWith('deepseek-cli', 'work', 'api-key')
  })

  it('shows API-key import failure copy for DeepSeek without OAuth or CredentialStore copy', async () => {
    const user = userEvent.setup()
    const add = vi.fn(async () => {
      throw new Error('DEEPSEEK_API_KEY is not set')
    })
    stubInvoke({
      providers: [
        provider({
          id: 'deepseek-cli',
          displayName: 'DeepSeek CLI',
          vendor: 'DeepSeek',
          authKinds: ['api-key'],
          capabilities: [
            'add-account',
            'switch-account',
            'delete-account',
            'launch-tool',
          ],
        }),
      ],
      listings: [listing('deepseek-cli')],
      add,
    })
    renderApp()

    await user.click(
      await screen.findByRole('button', { name: 'Add DeepSeek CLI account' }),
    )
    await user.type(screen.getByRole('textbox', { name: 'Nickname' }), 'work')
    await user.click(
      screen.getByRole('button', { name: 'Import API key for DeepSeek CLI' }),
    )

    const failureNotice = await screen.findByText(
      /Could not import DEEPSEEK_API_KEY for work: DEEPSEEK_API_KEY is not set/i,
    )
    expect(failureNotice.textContent).not.toMatch(
      /OAuth|sign in|CredentialStore/i,
    )
  })

  it('warns that forgetting OpenCode metadata retains the isolated file and uses Forget copy', async () => {
    const user = userEvent.setup()
    const remove = vi.fn(async () => undefined)
    stubInvoke({
      providers: [
        provider({
          id: 'opencode-cli',
          displayName: 'OpenCode',
          vendor: 'OpenCode',
          authKinds: ['api-key'],
          capabilities: [
            'add-account',
            'switch-account',
            'delete-account',
            'launch-tool',
          ],
        }),
      ],
      listings: [
        listing('opencode-cli', {
          accounts: [
            account({
              id: 'work',
              providerId: 'opencode-cli',
              label: 'Work',
              authKind: 'api-key',
            }),
          ],
        }),
      ],
      remove,
    })
    renderApp()

    expect(
      await screen.findByRole('button', { name: 'Add OpenCode account' }),
    ).toBeInTheDocument()
    expect(
      screen.queryByRole('button', { name: 'Delete Work' }),
    ).not.toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Forget Work' }))
    expect(screen.getByText(/vendor-written isolated home/i)).toHaveTextContent(
      /credential deliberately remain on disk/i,
    )
    expect(screen.getByText(/vendor-written isolated home/i)).toHaveTextContent(
      /does not sign out OpenCode or destroy its credential/i,
    )
    await user.click(
      screen.getByRole('button', { name: 'Confirm forgetting Work' }),
    )
    expect(remove).toHaveBeenCalledWith('opencode-cli', 'work')
    expect(
      await screen.findByText(
        /Forgot Work from this application's metadata\. Its vendor-written home and credential remain on disk\./i,
      ),
    ).toBeVisible()
  })

  it('shows isolated 0600 local file API-key import notices for OpenCode without OAuth or CredentialStore copy', async () => {
    const user = userEvent.setup()
    let resolveAdd: (() => void) | undefined
    const add = vi.fn(
      () =>
        new Promise<void>((resolve) => {
          resolveAdd = resolve
        }),
    )
    stubInvoke({
      providers: [
        provider({
          id: 'opencode-cli',
          displayName: 'OpenCode',
          vendor: 'OpenCode',
          authKinds: ['api-key'],
          capabilities: [
            'add-account',
            'switch-account',
            'delete-account',
            'launch-tool',
          ],
        }),
      ],
      listings: [listing('opencode-cli')],
      add,
    })
    renderApp()

    await user.click(
      await screen.findByRole('button', { name: 'Add OpenCode account' }),
    )
    await user.type(screen.getByRole('textbox', { name: 'Nickname' }), 'work')
    await user.click(
      screen.getByRole('button', { name: 'Import API key for OpenCode' }),
    )

    const progressNotice = await screen.findByText(
      /Importing OPENCODE_API_KEY for work/i,
    )
    expect(progressNotice).toHaveTextContent(/isolated local file \(0600\)/i)
    expect(progressNotice).toHaveTextContent(/without touching OS Keychain/i)
    expect(progressNotice.textContent).not.toMatch(
      /OAuth|Signing in|CredentialStore/i,
    )

    await act(async () => {
      resolveAdd?.()
    })

    const successNotice = await screen.findByText(
      /Imported OPENCODE_API_KEY for work/i,
    )
    expect(successNotice).toHaveTextContent(/isolated local file \(0600\)/i)
    expect(successNotice).toHaveTextContent(/without touching OS Keychain/i)
    expect(successNotice.textContent).not.toMatch(
      /OAuth|Signed in|CredentialStore/i,
    )
    expect(add).toHaveBeenCalledWith('opencode-cli', 'work', 'api-key')
  })

  it('shows API-key import failure copy for OpenCode without OAuth or CredentialStore copy', async () => {
    const user = userEvent.setup()
    const add = vi.fn(async () => {
      throw new Error('OPENCODE_API_KEY is not set')
    })
    stubInvoke({
      providers: [
        provider({
          id: 'opencode-cli',
          displayName: 'OpenCode',
          vendor: 'OpenCode',
          authKinds: ['api-key'],
          capabilities: [
            'add-account',
            'switch-account',
            'delete-account',
            'launch-tool',
          ],
        }),
      ],
      listings: [listing('opencode-cli')],
      add,
    })
    renderApp()

    await user.click(
      await screen.findByRole('button', { name: 'Add OpenCode account' }),
    )
    await user.type(screen.getByRole('textbox', { name: 'Nickname' }), 'work')
    await user.click(
      screen.getByRole('button', { name: 'Import API key for OpenCode' }),
    )

    const failureNotice = await screen.findByText(
      /Could not import OPENCODE_API_KEY for work: OPENCODE_API_KEY is not set/i,
    )
    expect(failureNotice.textContent).not.toMatch(
      /OAuth|sign in|CredentialStore/i,
    )
  })

  it('does not render an unstored Antigravity OAuth on-disk row on Accounts', async () => {
    stubInvoke({
      providers: [
        launchProviderDescriptor('antigravity-cli', 'Antigravity CLI'),
      ],
      listings: [
        listing('antigravity-cli', {
          accounts: [
            account({
              id: 'antigravity-cli-on-disk',
              providerId: 'antigravity-cli',
              label: 'On-disk Antigravity OAuth',
              authKind: 'oauth',
              isStored: false,
            }),
            account({
              id: 'work',
              providerId: 'antigravity-cli',
              label: 'Work',
              authKind: 'oauth',
              isStored: true,
            }),
          ],
        }),
      ],
    })
    renderApp()

    const storedRow = await screen.findByRole('row', { name: /^Work/ })
    expect(
      screen.queryByRole('row', { name: /On-disk Antigravity OAuth/ }),
    ).not.toBeInTheDocument()
    expect(
      screen.queryByText('On-disk Antigravity OAuth'),
    ).not.toBeInTheDocument()
    expect(
      screen.queryByText('Local CLI session (read-only)'),
    ).not.toBeInTheDocument()

    expect(
      within(storedRow).getByRole('button', { name: 'Re-authenticate Work' }),
    ).toBeInTheDocument()
    expect(
      within(storedRow).getByRole('button', { name: 'Forget Work' }),
    ).toBeInTheDocument()
    expect(
      within(storedRow).queryByRole('button', {
        name: /Select Work|Launch Work/i,
      }),
    ).not.toBeInTheDocument()
  })

  it('warns that forgetting Antigravity OAuth metadata retains the isolated home', async () => {
    const user = userEvent.setup()
    const remove = vi.fn(async () => undefined)
    stubInvoke({
      providers: [
        launchProviderDescriptor('antigravity-cli', 'Antigravity CLI'),
      ],
      listings: [
        listing('antigravity-cli', {
          accounts: [
            account({
              id: 'work',
              providerId: 'antigravity-cli',
              label: 'Work',
              authKind: 'oauth',
            }),
          ],
        }),
      ],
      remove,
    })
    renderApp()

    await user.click(await screen.findByRole('button', { name: 'Forget Work' }))
    expect(screen.getByText(/vendor-written isolated home/i)).toHaveTextContent(
      /credential deliberately remain on disk/i,
    )
    expect(screen.getByText(/vendor-written isolated home/i)).toHaveTextContent(
      /does not sign out Antigravity CLI or destroy its credential/i,
    )
    await user.click(
      screen.getByRole('button', { name: 'Confirm forgetting Work' }),
    )
    expect(remove).toHaveBeenCalledWith('antigravity-cli', 'work')
  })

  describe.each([
    ['codex-cli', 'Codex CLI'],
    ['grok-cli', 'Grok Build'],
    ['antigravity-cli', 'Antigravity CLI'],
  ])('%s OAuth login lifecycle', (providerId, displayName) => {
    function boundStatus(
      state: LoginStatus['state'],
      partial: Partial<LoginStatus> = {},
    ) {
      return loginStatusFixture(state, {
        binding: loginBinding({ providerId }),
        ...partial,
      })
    }
    afterEach(() => {
      vi.useRealTimers()
    })

    it('polls from waiting to ready without activating an account', async () => {
      let statusCalls = 0
      stubInvoke({
        providers: [launchProviderDescriptor(providerId, displayName)],
        listings: [listing(providerId)],
        loginStart: async () => boundStatus('waiting-for-user'),
        loginStatus: async () => {
          statusCalls += 1
          return boundStatus(statusCalls >= 2 ? 'ready' : 'in-progress')
        },
      })
      const nickname = await mountAccountsNicknameField()
      vi.useFakeTimers()
      await submitOAuthSignIn(nickname, displayName)
      expect(callsOf('login_start')).toHaveLength(1)
      expect(callsOf('login_start')[0]?.[1]).toEqual({
        providerId,
        accountId: 'work',
        label: 'work',
        authKind: 'oauth',
        idempotencyKey: expect.any(String),
      })
      expect(callsOf('add_account')).toHaveLength(0)
      expect(screen.getByRole('status')).not.toHaveTextContent('Google')
      await advanceOAuthPollTimers(OAUTH_LOGIN_POLL_INTERVAL_MS * 2)

      expect(
        screen.getByText(new RegExp(`Added work to ${displayName}`, 'i')),
      ).toHaveTextContent(/nothing was activated automatically/i)
      expect(callsOf('activate_account')).toHaveLength(0)
      expect(callsOf('list_accounts').length).toBeGreaterThan(1)
    })

    it('keeps progress visible after cancel is requested until core reports cancelled', async () => {
      let statusPolls = 0
      stubInvoke({
        providers: [launchProviderDescriptor(providerId, displayName)],
        listings: [listing(providerId)],
        loginStart: async () => boundStatus('waiting-for-user'),
        loginCancel: async () => boundStatus('in-progress'),
        loginStatus: async () => {
          statusPolls += 1
          return boundStatus(statusPolls >= 3 ? 'cancelled' : 'in-progress')
        },
      })
      const nickname = await mountAccountsNicknameField()
      vi.useFakeTimers()
      await submitOAuthSignIn(nickname, displayName)
      fireEvent.click(screen.getByRole('button', { name: 'Cancel sign-in' }))
      await flushReactUpdates()
      expect(screen.getByRole('status')).toHaveTextContent(
        /Cancelling sign-in/i,
      )
      expect(callsOf('login_cancel')).toHaveLength(1)
      await advanceOAuthPollTimers(OAUTH_LOGIN_POLL_INTERVAL_MS * 3)
      expect(
        screen.getByText(`Sign-in to ${displayName} as work was cancelled.`),
      ).toBeInTheDocument()
    })

    it('opens only a bound owner action without rendering or submitting its URI', async () => {
      const authorization = {
        authorizationUrl: 'https://official.invalid/FAKE-URI-sentinel',
      }
      const open = vi.fn(async () => undefined)
      stubInvoke({
        providers: [launchProviderDescriptor(providerId, displayName)],
        listings: [listing(providerId)],
        loginStart: async () =>
          boundStatus('waiting-for-user', { authorization }),
        loginOpenAuthorization: open,
      })
      const nickname = await mountAccountsNicknameField()
      vi.useFakeTimers()
      await submitOAuthSignIn(nickname, displayName)
      fireEvent.click(
        screen.getByRole('button', { name: `Open ${displayName} sign-in` }),
      )
      await flushReactUpdates()
      expect(open).toHaveBeenCalledWith({
        handle: 'login-handle-1',
        binding: loginBinding({ providerId }),
      })
      expect(callsOf('login_open_authorization')[0]?.[1]).toEqual({
        handle: 'login-handle-1',
        binding: loginBinding({ providerId }),
      })
      expect(document.body.innerHTML).not.toContain('FAKE-URI-sentinel')
      expect(callsOf('activate_account')).toHaveLength(0)
      fireEvent.click(screen.getByRole('button', { name: 'Cancel sign-in' }))
      await flushReactUpdates()
      expect(
        screen.queryByRole('button', { name: `Open ${displayName} sign-in` }),
      ).not.toBeInTheDocument()
    })

    it('does not offer authorization from a stale provider or incarnation', async () => {
      let calls = 0
      stubInvoke({
        providers: [launchProviderDescriptor(providerId, displayName)],
        listings: [listing(providerId)],
        loginStart: async () => boundStatus('waiting-for-user'),
        loginStatus: async () => {
          calls += 1
          return boundStatus('in-progress', {
            binding:
              calls === 1
                ? loginBinding({ providerId: 'other-provider' })
                : loginBinding({ providerId, accountIncarnation: 'stale' }),
            authorization: {
              authorizationUrl: 'https://official.invalid/FAKE-stale',
            },
          })
        },
      })
      const nickname = await mountAccountsNicknameField()
      vi.useFakeTimers()
      await submitOAuthSignIn(nickname, displayName)
      await advanceOAuthPollTimers(OAUTH_LOGIN_POLL_INTERVAL_MS * 2)
      expect(
        screen.queryByRole('button', { name: `Open ${displayName} sign-in` }),
      ).not.toBeInTheDocument()
      expect(callsOf('login_open_authorization')).toHaveLength(0)
      expect(document.body.innerHTML).not.toContain('FAKE-stale')
    })

    it('drops an unavailable owner action without exposing its IPC error', async () => {
      stubInvoke({
        providers: [launchProviderDescriptor(providerId, displayName)],
        listings: [listing(providerId)],
        loginStart: async () =>
          boundStatus('waiting-for-user', {
            authorization: {
              authorizationUrl: 'https://official.invalid/FAKE-action',
            },
          }),
        loginOpenAuthorization: async () => {
          throw new Error('FAKE-private-error')
        },
      })
      const nickname = await mountAccountsNicknameField()
      vi.useFakeTimers()
      await submitOAuthSignIn(nickname, displayName)
      expect(callsOf('login_open_authorization')).toHaveLength(1)
      const dialog = screen.getByRole('dialog', {
        name: `Add ${displayName} account`,
      })
      const alert = within(dialog).getByRole('alert')
      expect(alert).toHaveTextContent('Use Check status')
      expect(alert).toHaveClass('notice-danger')
      expect(document.body.innerHTML).not.toContain('FAKE-private-error')
      expect(
        screen.queryByRole('button', { name: `Open ${displayName} sign-in` }),
      ).not.toBeInTheDocument()
      expect(
        within(dialog).getByRole('button', { name: 'Check status' }),
      ).toBeVisible()
      await advanceOAuthPollTimers(OAUTH_LOGIN_POLL_INTERVAL_MS * 2)
      expect(callsOf('login_status')).toHaveLength(0)
    })

    it('auto-opens browser once when login_start returns authorization and allows manual re-open', async () => {
      const authorization = {
        authorizationUrl: 'https://official.invalid/FAKE-auto-start',
      }
      const open = vi.fn(async () => undefined)
      stubInvoke({
        providers: [launchProviderDescriptor(providerId, displayName)],
        listings: [listing(providerId)],
        loginStart: async () =>
          boundStatus('waiting-for-user', { authorization }),
        loginStatus: async () =>
          boundStatus('waiting-for-user', { authorization }),
        loginOpenAuthorization: open,
      })
      const nickname = await mountAccountsNicknameField()
      vi.useFakeTimers()
      await submitOAuthSignIn(nickname, displayName)

      expect(open).toHaveBeenCalledTimes(1)
      expect(open).toHaveBeenCalledWith({
        handle: 'login-handle-1',
        binding: loginBinding({ providerId }),
      })

      const dialog = screen.getByRole('dialog', {
        name: `Add ${displayName} account`,
      })
      expect(within(dialog).getByRole('status')).toHaveTextContent(
        new RegExp(`Opened ${displayName} sign-in in your browser`, 'i'),
      )

      // Repeated polls returning the same authorization must not auto-open again.
      await advanceOAuthPollTimers(OAUTH_LOGIN_POLL_INTERVAL_MS * 2)
      expect(open).toHaveBeenCalledTimes(1)

      // Manual re-open button inside the modal still works.
      fireEvent.click(
        within(dialog).getByRole('button', {
          name: `Open ${displayName} sign-in`,
        }),
      )
      await flushReactUpdates()
      expect(open).toHaveBeenCalledTimes(2)
    })

    it('auto-opens browser once when authorization arrives on a subsequent login_status poll', async () => {
      const authorization = {
        authorizationUrl: 'https://official.invalid/FAKE-auto-poll',
      }
      let polls = 0
      const open = vi.fn(async () => undefined)
      stubInvoke({
        providers: [launchProviderDescriptor(providerId, displayName)],
        listings: [listing(providerId)],
        loginStart: async () => boundStatus('waiting-for-user'),
        loginStatus: async () => {
          polls += 1
          return boundStatus('waiting-for-user', { authorization })
        },
        loginOpenAuthorization: open,
      })
      const nickname = await mountAccountsNicknameField()
      vi.useFakeTimers()
      await submitOAuthSignIn(nickname, displayName)
      expect(open).not.toHaveBeenCalled()

      await advanceOAuthPollTimers(OAUTH_LOGIN_POLL_INTERVAL_MS)
      expect(polls).toBe(1)
      expect(open).toHaveBeenCalledTimes(1)

      // Subsequent poll must not auto-open a second time.
      await advanceOAuthPollTimers(OAUTH_LOGIN_POLL_INTERVAL_MS)
      expect(polls).toBe(2)
      expect(open).toHaveBeenCalledTimes(1)

      // Manual re-open button inside the modal still works.
      const dialog = screen.getByRole('dialog', {
        name: `Add ${displayName} account`,
      })
      fireEvent.click(
        within(dialog).getByRole('button', {
          name: `Open ${displayName} sign-in`,
        }),
      )
      await flushReactUpdates()
      expect(open).toHaveBeenCalledTimes(2)
    })

    it('auto-opens once and preserves browser-opened notice across in-progress polls', async () => {
      const authorization = {
        authorizationUrl: 'https://official.invalid/FAKE-in-progress',
      }
      let polls = 0
      const open = vi.fn(async () => undefined)
      stubInvoke({
        providers: [launchProviderDescriptor(providerId, displayName)],
        listings: [listing(providerId)],
        loginStart: async () => boundStatus('in-progress', { authorization }),
        loginStatus: async () => {
          polls += 1
          return boundStatus('in-progress', { authorization })
        },
        loginOpenAuthorization: open,
      })
      const nickname = await mountAccountsNicknameField()
      vi.useFakeTimers()
      await submitOAuthSignIn(nickname, displayName)

      expect(open).toHaveBeenCalledTimes(1)
      const dialog = screen.getByRole('dialog', {
        name: `Add ${displayName} account`,
      })
      expect(within(dialog).getByRole('status')).toHaveTextContent(
        new RegExp(`Opened ${displayName} sign-in in your browser`, 'i'),
      )

      await advanceOAuthPollTimers(OAUTH_LOGIN_POLL_INTERVAL_MS * 2)
      expect(polls).toBe(2)
      expect(open).toHaveBeenCalledTimes(1)
      expect(within(dialog).getByRole('status')).toHaveTextContent(
        new RegExp(`Opened ${displayName} sign-in in your browser`, 'i'),
      )
    })

    it('preserves opening notice and avoids duplicate open calls while login_open_authorization is in-flight', async () => {
      const authorization = {
        authorizationUrl: 'https://official.invalid/FAKE-inflight-open',
      }
      let polls = 0
      let resolveOpen: (() => void) | undefined
      const open = vi.fn(
        () =>
          new Promise<void>((resolve) => {
            resolveOpen = resolve
          }),
      )
      stubInvoke({
        providers: [launchProviderDescriptor(providerId, displayName)],
        listings: [listing(providerId)],
        loginStart: async () => boundStatus('in-progress', { authorization }),
        loginStatus: async () => {
          polls += 1
          return boundStatus('in-progress', { authorization })
        },
        loginOpenAuthorization: open,
      })
      const nickname = await mountAccountsNicknameField()
      vi.useFakeTimers()
      await submitOAuthSignIn(nickname, displayName)

      expect(open).toHaveBeenCalledTimes(1)
      const dialog = screen.getByRole('dialog', {
        name: `Add ${displayName} account`,
      })
      expect(within(dialog).getByRole('status')).toHaveTextContent(
        new RegExp(`Opening ${displayName} sign-in in your browser`, 'i'),
      )

      // Poll tick while login_open_authorization is still pending.
      await advanceOAuthPollTimers(OAUTH_LOGIN_POLL_INTERVAL_MS)
      expect(polls).toBe(1)
      expect(open).toHaveBeenCalledTimes(1)
      expect(within(dialog).getByRole('status')).toHaveTextContent(
        new RegExp(`Opening ${displayName} sign-in in your browser`, 'i'),
      )

      // Completing the in-flight open transitions to the opened notice,
      // which subsequent in-progress polls also preserve.
      resolveOpen?.()
      await flushReactUpdates()
      expect(within(dialog).getByRole('status')).toHaveTextContent(
        new RegExp(`Opened ${displayName} sign-in in your browser`, 'i'),
      )

      await advanceOAuthPollTimers(OAUTH_LOGIN_POLL_INTERVAL_MS)
      expect(polls).toBe(2)
      expect(open).toHaveBeenCalledTimes(1)
      expect(within(dialog).getByRole('status')).toHaveTextContent(
        new RegExp(`Opened ${displayName} sign-in in your browser`, 'i'),
      )
    })

    it('ignores stale status responses for a different binding', async () => {
      stubInvoke({
        providers: [launchProviderDescriptor(providerId, displayName)],
        listings: [listing(providerId)],
        loginStart: async () => boundStatus('waiting-for-user'),
        loginStatus: async () =>
          boundStatus('ready', {
            handle: 'stale-handle',
            binding: {
              providerId,
              accountId: 'work',
              accountIncarnation: 'wrong-incarnation',
            },
          }),
      })
      const nickname = await mountAccountsNicknameField()
      vi.useFakeTimers()
      await submitOAuthSignIn(nickname, displayName)
      await advanceOAuthPollTimers(OAUTH_LOGIN_POLL_INTERVAL_MS)
      expect(screen.queryByText(/Added work/i)).not.toBeInTheDocument()
      expect(callsOf('activate_account')).toHaveLength(0)
    })

    it('surfaces unknown outcomes with Check status and no auto activation', async () => {
      const authorization = {
        authorizationUrl: 'https://official.invalid/FAKE-unknown',
      }
      stubInvoke({
        providers: [launchProviderDescriptor(providerId, displayName)],
        listings: [listing(providerId)],
        loginStart: async () =>
          boundStatus('waiting-for-user', { authorization }),
        loginStatus: async () => boundStatus('unknown', { authorization }),
      })
      const nickname = await mountAccountsNicknameField()
      vi.useFakeTimers()
      await submitOAuthSignIn(nickname, displayName)
      await advanceOAuthPollTimers(OAUTH_LOGIN_POLL_INTERVAL_MS)
      expect(screen.getByRole('alert')).toHaveTextContent(
        new RegExp(`outcome for ${displayName} as work is unknown`, 'i'),
      )
      expect(
        screen.getByRole('button', { name: 'Check status' }),
      ).toBeInTheDocument()
      expect(callsOf('activate_account')).toHaveLength(0)
      expect(
        screen.queryByRole('button', { name: `Open ${displayName} sign-in` }),
      ).not.toBeInTheDocument()
    })

    it('stops automatic polling after status errors and offers Check status', async () => {
      stubInvoke({
        providers: [launchProviderDescriptor(providerId, displayName)],
        listings: [listing(providerId)],
        loginStart: async () => boundStatus('waiting-for-user'),
        loginStatus: async () => {
          throw new Error('ipc unavailable')
        },
      })
      const nickname = await mountAccountsNicknameField()
      vi.useFakeTimers()
      await submitOAuthSignIn(nickname, displayName)
      await advanceOAuthPollTimers(OAUTH_LOGIN_POLL_INTERVAL_MS)
      expect(screen.getByRole('alert')).toHaveTextContent(
        /will not retry automatically/i,
      )
      expect(
        screen.getByRole('button', { name: 'Check status' }),
      ).toBeInTheDocument()
      const statusCallsAfterFirstPoll = callsOf('login_status').length
      await advanceOAuthPollTimers(OAUTH_LOGIN_POLL_INTERVAL_MS * 3)
      expect(callsOf('login_status').length).toBe(statusCallsAfterFirstPoll)
    })

    it('refuses a start response bound to a different provider', async () => {
      stubInvoke({
        providers: [launchProviderDescriptor(providerId, displayName)],
        listings: [listing(providerId)],
        loginStart: async () =>
          boundStatus('ready', {
            binding: loginBinding({ providerId: 'other-provider' }),
          }),
      })
      const nickname = await mountAccountsNicknameField()
      vi.useFakeTimers()
      await submitOAuthSignIn(nickname, displayName)
      expect(screen.getByRole('alert')).toHaveTextContent(
        'did not match the requested account',
      )
      expect(screen.queryByText(/Added work/i)).not.toBeInTheDocument()
      await advanceOAuthPollTimers(OAUTH_LOGIN_POLL_INTERVAL_MS * 2)
      expect(callsOf('login_status')).toHaveLength(0)
      expect(callsOf('activate_account')).toHaveLength(0)
    })

    it('does not resume polling when Check status returns another incarnation', async () => {
      let calls = 0
      stubInvoke({
        providers: [launchProviderDescriptor(providerId, displayName)],
        listings: [listing(providerId)],
        loginStart: async () => boundStatus('waiting-for-user'),
        loginStatus: async () => {
          calls += 1
          return calls === 1
            ? boundStatus('unknown')
            : boundStatus('ready', {
                binding: loginBinding({
                  providerId,
                  accountIncarnation: 'other-incarnation',
                }),
              })
        },
      })
      const nickname = await mountAccountsNicknameField()
      vi.useFakeTimers()
      await submitOAuthSignIn(nickname, displayName)
      await advanceOAuthPollTimers(OAUTH_LOGIN_POLL_INTERVAL_MS)
      fireEvent.click(screen.getByRole('button', { name: 'Check status' }))
      await flushReactUpdates()
      await advanceOAuthPollTimers(OAUTH_LOGIN_POLL_INTERVAL_MS * 2)
      expect(calls).toBe(2)
      expect(screen.getByRole('alert')).toHaveTextContent('is unknown')
      expect(screen.queryByText(/Added work/i)).not.toBeInTheDocument()
      expect(callsOf('activate_account')).toHaveLength(0)
    })
  })

  it('still imports Mistral Vibe API keys through add_account', async () => {
    const user = userEvent.setup()
    const add = vi.fn(async () => undefined)
    stubInvoke({
      providers: [launchProviderDescriptor('vibe-cli', 'Mistral Vibe')],
      listings: [listing('vibe-cli')],
      add,
    })
    renderApp()

    await user.click(await screen.findByRole('button', { name: 'Add account' }))
    await user.type(screen.getByRole('textbox', { name: 'Nickname' }), 'work')
    await user.click(
      screen.getByRole('button', {
        name: 'Import API key for Mistral Vibe',
      }),
    )
    expect(add).toHaveBeenCalledWith('vibe-cli', 'work', 'api-key')
    expect(callsOf('login_start')).toHaveLength(0)
  })

  it('starts GitHub Copilot OAuth device flow, auto-opens browser, displays userCode with working Copy code button, and preserves it across polls', async () => {
    const copilotBinding = loginBinding({
      providerId: 'github-copilot',
      accountId: 'work',
    })
    const open = vi.fn(async () => undefined)
    const loginStart = vi.fn(async () =>
      loginStatusFixture('waiting-for-user', {
        binding: copilotBinding,
        authorization: {
          authorizationUrl: 'https://github.com/login/device',
          userCode: 'ABCD-1234',
        },
      }),
    )
    let pollCalls = 0
    const writeText = vi.fn(async () => undefined)
    const originalClipboard = navigator.clipboard
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { writeText },
    })
    stubInvoke({
      providers: [launchProviderDescriptor('github-copilot', 'GitHub Copilot')],
      listings: [listing('github-copilot')],
      loginStart,
      loginStatus: async () => {
        pollCalls += 1
        return loginStatusFixture('waiting-for-user', {
          binding: copilotBinding,
          authorization: {
            authorizationUrl: 'https://github.com/login/device',
          },
        })
      },
      loginOpenAuthorization: open,
    })

    const nickname = await mountAccountsNicknameField()
    vi.useFakeTimers()
    try {
      await submitOAuthSignIn(nickname, 'GitHub Copilot')
      expect(loginStart).toHaveBeenCalledWith(
        'github-copilot',
        'work',
        'oauth',
        expect.any(String),
      )
      expect(callsOf('add_account')).toHaveLength(0)
      expect(open).toHaveBeenCalledTimes(1)

      const dialog = screen.getByRole('dialog', {
        name: 'Add GitHub Copilot account',
      })
      expect(within(dialog).getByTestId('oauth-user-code')).toHaveTextContent(
        'ABCD-1234',
      )
      expect(within(dialog).getByRole('status')).toHaveTextContent(
        /Opened GitHub Copilot sign-in in your browser\. Enter the verification code below to finish signing in\./i,
      )

      const copyButton = within(dialog).getByRole('button', {
        name: 'Copy code',
      })
      fireEvent.click(copyButton)
      await flushReactUpdates()
      expect(writeText).toHaveBeenCalledWith('ABCD-1234')
      expect(
        within(dialog).getByRole('button', { name: 'Copied' }),
      ).toBeVisible()

      // Subsequent poll omitting userCode preserves the active verification code.
      await advanceOAuthPollTimers(OAUTH_LOGIN_POLL_INTERVAL_MS)
      expect(pollCalls).toBe(1)
      expect(within(dialog).getByTestId('oauth-user-code')).toHaveTextContent(
        'ABCD-1234',
      )
      expect(within(dialog).getByRole('status')).toHaveTextContent(
        /Enter the verification code below to finish signing in\./i,
      )

      // Cancelling clears the verification code immediately.
      fireEvent.click(
        within(dialog).getByRole('button', { name: 'Cancel sign-in' }),
      )
      await flushReactUpdates()
      expect(within(dialog).queryByTestId('oauth-user-code')).toBeNull()
    } finally {
      vi.useRealTimers()
      Object.defineProperty(navigator, 'clipboard', {
        configurable: true,
        value: originalClipboard,
      })
    }
  })

  it('still imports a GitHub token for GitHub Copilot through add_account', async () => {
    const user = userEvent.setup()
    const add = vi.fn(async () => undefined)
    stubInvoke({
      providers: [launchProviderDescriptor('github-copilot', 'GitHub Copilot')],
      listings: [listing('github-copilot')],
      add,
    })
    renderApp()

    await user.click(await screen.findByRole('button', { name: 'Add account' }))
    await user.type(screen.getByRole('textbox', { name: 'Nickname' }), 'work')
    await user.click(
      screen.getByRole('button', {
        name: 'Import GitHub token for GitHub Copilot',
      }),
    )
    expect(add).toHaveBeenCalledWith('github-copilot', 'work', 'api-key')
    expect(callsOf('login_start')).toHaveLength(0)
  })

  it('uses Forget (retains vendor home) for GitHub Copilot OAuth rows and Delete for API-key rows', async () => {
    const user = userEvent.setup()
    const remove = vi.fn(async () => undefined)
    stubInvoke({
      providers: [launchProviderDescriptor('github-copilot', 'GitHub Copilot')],
      listings: [
        listing('github-copilot', {
          accounts: [
            account({
              id: 'copilot-oauth',
              providerId: 'github-copilot',
              label: 'Copilot OAuth',
              authKind: 'oauth',
              isStored: true,
            }),
            account({
              id: 'copilot-token',
              providerId: 'github-copilot',
              label: 'Copilot Token',
              authKind: 'api-key',
              isStored: true,
            }),
          ],
        }),
      ],
      remove,
    })
    renderApp()

    const oauthRow = await screen.findByRole('row', { name: /Copilot OAuth/ })
    const tokenRow = screen.getByRole('row', { name: /Copilot Token/ })

    expect(
      within(oauthRow).getByRole('button', { name: 'Forget Copilot OAuth' }),
    ).toBeInTheDocument()
    expect(
      within(oauthRow).queryByRole('button', { name: 'Delete Copilot OAuth' }),
    ).not.toBeInTheDocument()
    expect(
      within(tokenRow).getByRole('button', { name: 'Delete Copilot Token' }),
    ).toBeInTheDocument()
    expect(
      within(tokenRow).queryByRole('button', { name: 'Forget Copilot Token' }),
    ).not.toBeInTheDocument()

    await user.click(
      within(oauthRow).getByRole('button', { name: 'Forget Copilot OAuth' }),
    )
    expect(screen.getByText(/vendor-written isolated home/i)).toHaveTextContent(
      /credential deliberately remain on disk/i,
    )
    expect(screen.getByText(/vendor-written isolated home/i)).toHaveTextContent(
      /does not sign out GitHub Copilot or destroy its credential/i,
    )
    await user.click(
      screen.getByRole('button', { name: 'Confirm forgetting Copilot OAuth' }),
    )
    expect(remove).toHaveBeenCalledWith('github-copilot', 'copilot-oauth')
    expect(screen.getByRole('status')).toHaveTextContent(
      /Forgot Copilot OAuth from this application's metadata\. Its vendor-written home and credential remain on disk\./i,
    )

    const deleteTokenButton = await screen.findByRole('button', {
      name: 'Delete Copilot Token',
    })
    expect(deleteTokenButton).toBeEnabled()
    await user.click(deleteTokenButton)
    const deleteCopy = screen.getByText(
      /Forget this application's stored copy of Copilot Token\?/,
    )
    expect(deleteCopy).toHaveTextContent(/GitHub Copilot is not signed out/i)
    expect(deleteCopy).not.toHaveTextContent(/vendor-written isolated home/i)
    await user.click(
      screen.getByRole('button', {
        name: 'Confirm deletion of Copilot Token',
      }),
    )
    expect(remove).toHaveBeenCalledWith('github-copilot', 'copilot-token')
    expect(screen.getByRole('status')).toHaveTextContent(
      /Deleted this application's stored copy of Copilot Token\./i,
    )
  })

  it('shows live OAuth error with Try again and renders Success state with Done button on ready', async () => {
    let statusCalls = 0
    stubInvoke({
      providers: [claudeProviderDescriptor()],
      listings: [listing('claude-code')],
      loginStart: async () =>
        loginStatusFixture('waiting-for-user', {
          binding: loginBinding({
            providerId: 'claude-code',
            accountId: 'work',
          }),
        }),
      loginStatus: async () => {
        statusCalls += 1
        return loginStatusFixture(
          statusCalls === 1 ? 'failed' : 'ready',
          statusCalls === 1
            ? {
                binding: loginBinding({
                  providerId: 'claude-code',
                  accountId: 'work',
                }),
                failureReason: 'OAuth callback timed out.',
              }
            : {
                binding: loginBinding({
                  providerId: 'claude-code',
                  accountId: 'work',
                }),
              },
        )
      },
    })
    const nickname = await mountAccountsNicknameField()
    vi.useFakeTimers()
    try {
      await submitOAuthSignIn(nickname, 'Claude Code')
      const dialog = screen.getByRole('dialog', {
        name: 'Add Claude Code account',
      })
      expect(within(dialog).getByTestId('oauth-progress-step')).toBeVisible()
      expect(
        within(dialog).queryByRole('textbox', { name: 'Nickname' }),
      ).toBeNull()
      expect(within(dialog).getByRole('status')).toHaveTextContent(
        /Signing in to Claude Code as work/i,
      )
      expect(
        within(dialog).getByRole('button', { name: 'Cancel sign-in' }),
      ).toBeVisible()

      // First poll fails -> modal stays open on Failure step with red danger alert and Try again.
      await advanceOAuthPollTimers(OAUTH_LOGIN_POLL_INTERVAL_MS)
      expect(within(dialog).getByTestId('oauth-failure-step')).toBeVisible()
      const alert = within(dialog).getByRole('alert')
      expect(alert).toHaveTextContent(/OAuth callback timed out/i)
      expect(alert).toHaveClass('notice-danger')

      // Clicking Try again returns to Step 1 with the same nickname pre-filled.
      fireEvent.click(within(dialog).getByRole('button', { name: 'Try again' }))
      await flushReactUpdates()
      const prefilledInput = within(dialog).getByRole('textbox', {
        name: 'Nickname',
      })
      expect(prefilledInput).toHaveValue('work')

      // Retry sign-in -> next poll succeeds -> modal stays open on Success step with Done button.
      fireEvent.click(
        within(dialog).getByRole('button', { name: 'Sign in to Claude Code' }),
      )
      await flushReactUpdates()
      await advanceOAuthPollTimers(OAUTH_LOGIN_POLL_INTERVAL_MS)
      expect(within(dialog).getByTestId('oauth-success-step')).toBeVisible()
      expect(
        within(dialog).getByRole('heading', {
          name: 'Signed in to Claude Code as work',
        }),
      ).toBeVisible()
      expect(within(dialog).getByRole('status')).toHaveTextContent(
        /Added work to Claude Code/i,
      )

      // Clicking Done closes the modal cleanly.
      fireEvent.click(within(dialog).getByRole('button', { name: 'Done' }))
      await flushReactUpdates()
      expect(screen.queryByRole('dialog')).toBeNull()
    } finally {
      vi.useRealTimers()
    }
  })

  it('starts Codex CLI device-code OAuth fallback, auto-opens browser, and displays userCode with working Copy code button', async () => {
    const codexBinding = loginBinding({
      providerId: 'codex-cli',
      accountId: 'work',
    })
    const open = vi.fn(async () => undefined)
    const writeText = vi.fn(async () => undefined)
    const originalClipboard = navigator.clipboard
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { writeText },
    })
    stubInvoke({
      providers: [provider()],
      listings: [listing('codex-cli')],
      loginStart: async () =>
        loginStatusFixture('waiting-for-user', {
          binding: codexBinding,
          authorization: {
            authorizationUrl: 'https://auth.openai.com/codex/device',
            userCode: 'VN73-N2PIQ',
          },
        }),
      loginOpenAuthorization: open,
    })

    const nickname = await mountAccountsNicknameField()
    vi.useFakeTimers()
    try {
      fireEvent.change(nickname, { target: { value: 'work' } })
      fireEvent.click(
        screen.getByRole('button', { name: 'Sign in with device code' }),
      )
      await flushReactUpdates()

      expect(callsOf('login_start')).toHaveLength(1)
      expect(callsOf('login_start')[0]?.[1]).toEqual({
        providerId: 'codex-cli',
        accountId: 'work',
        label: 'work',
        authKind: 'oauth',
        idempotencyKey: expect.any(String),
        deviceAuth: true,
      })
      expect(open).toHaveBeenCalledTimes(1)

      const dialog = screen.getByRole('dialog', {
        name: 'Add Codex CLI account',
      })
      expect(within(dialog).getByTestId('oauth-user-code')).toHaveTextContent(
        'VN73-N2PIQ',
      )
      expect(within(dialog).getByRole('status')).toHaveTextContent(
        /Opened Codex CLI sign-in in your browser\. Enter the verification code below to finish signing in\./i,
      )

      fireEvent.click(within(dialog).getByRole('button', { name: 'Copy code' }))
      await flushReactUpdates()
      expect(writeText).toHaveBeenCalledWith('VN73-N2PIQ')
      expect(
        within(dialog).getByRole('button', { name: 'Copied' }),
      ).toBeVisible()
    } finally {
      vi.useRealTimers()
      Object.defineProperty(navigator, 'clipboard', {
        configurable: true,
        value: originalClipboard,
      })
    }
  })

  it('uses a fresh idempotencyKey when switching from a cancelled Codex browser login to device code for the same nickname', async () => {
    const browserBinding = loginBinding({
      providerId: 'codex-cli',
      accountId: 'work',
      accountIncarnation: 'inc-browser-1',
    })
    const deviceBinding = loginBinding({
      providerId: 'codex-cli',
      accountId: 'work',
      accountIncarnation: 'inc-device-1',
    })
    let startCount = 0
    stubInvoke({
      providers: [provider()],
      listings: [listing('codex-cli')],
      loginStart: async () => {
        startCount += 1
        if (startCount === 1) {
          return loginStatusFixture('waiting-for-user', {
            handle: 'handle-browser-1',
            binding: browserBinding,
            authorization: {
              authorizationUrl: 'https://auth.openai.com/oauth/authorize',
            },
          })
        }
        return loginStatusFixture('waiting-for-user', {
          handle: 'handle-device-1',
          binding: deviceBinding,
          authorization: {
            authorizationUrl: 'https://auth.openai.com/codex/device',
            userCode: 'VN73-N2PIQ',
          },
        })
      },
      loginCancel: async ({ handle, binding }) =>
        loginStatusFixture('cancelled', { handle, binding }),
    })

    const nickname = await mountAccountsNicknameField()
    vi.useFakeTimers()
    try {
      await submitOAuthSignIn(nickname, 'Codex CLI')

      const dialog = screen.getByRole('dialog', {
        name: 'Add Codex CLI account',
      })
      fireEvent.click(
        within(dialog).getByRole('button', { name: 'Cancel sign-in' }),
      )
      await flushReactUpdates()

      fireEvent.click(
        within(dialog).getByRole('button', {
          name: 'Sign in with device code',
        }),
      )
      await flushReactUpdates()

      const startCalls = callsOf('login_start')
      expect(startCalls).toHaveLength(2)
      const firstPayload = startCalls[0]?.[1] as Record<string, unknown>
      const secondPayload = startCalls[1]?.[1] as Record<string, unknown>
      expect(firstPayload).toEqual({
        providerId: 'codex-cli',
        accountId: 'work',
        label: 'work',
        authKind: 'oauth',
        idempotencyKey: expect.any(String),
      })
      expect(firstPayload).not.toHaveProperty('deviceAuth')
      expect(secondPayload).toEqual({
        providerId: 'codex-cli',
        accountId: 'work',
        label: 'work',
        authKind: 'oauth',
        idempotencyKey: expect.any(String),
        deviceAuth: true,
      })
      expect(secondPayload.idempotencyKey).not.toBe(firstPayload.idempotencyKey)
      expect(within(dialog).getByTestId('oauth-user-code')).toHaveTextContent(
        'VN73-N2PIQ',
      )
    } finally {
      vi.useRealTimers()
    }
  })

  it('forwards the displayed accountIncarnation when confirming deletion', async () => {
    const user = userEvent.setup()
    const remove = vi.fn(async () => {})
    stubInvoke({
      providers: [provider()],
      listings: [
        listing('codex-cli', {
          accounts: [
            account({
              id: 'work',
              label: 'Work',
              accountIncarnation: 'inc-original-1',
            }),
          ],
        }),
      ],
      remove,
    })

    renderApp('/accounts?provider=codex-cli')
    await user.click(await screen.findByRole('button', { name: 'Delete Work' }))
    await user.click(
      screen.getByRole('button', { name: 'Confirm deletion of Work' }),
    )

    expect(remove).toHaveBeenCalledWith('codex-cli', 'work', 'inc-original-1')
  })

  it('offers Retry sign-in on an Incomplete row and starts in-place OAuth with reauthenticate: true', async () => {
    const user = userEvent.setup()
    const loginStart = vi.fn(async () =>
      loginStatusFixture('waiting-for-user', {
        binding: loginBinding({
          providerId: 'claude-code',
          accountId: 'unfinished',
        }),
        authorization: {
          authorizationUrl: 'https://claude.ai/oauth/authorize',
        },
      }),
    )
    stubInvoke({
      providers: [claudeProviderDescriptor()],
      listings: [
        listing('claude-code', {
          accounts: [
            account({
              id: 'unfinished',
              providerId: 'claude-code',
              label: 'Unfinished',
              maskedIdentity: null,
              authKind: 'unknown',
              isStored: true,
              isIncomplete: true,
            }),
          ],
        }),
      ],
      loginStart,
    })

    renderApp()

    const row = await screen.findByRole('row', { name: /Unfinished/ })
    expect(within(row).getByText('Sign-in not finished')).toBeVisible()
    const retryButton = within(row).getByRole('button', {
      name: 'Retry sign-in for Unfinished',
    })
    expect(retryButton).toHaveTextContent('Retry sign-in')

    await user.click(retryButton)

    const dialog = screen.getByRole('dialog', {
      name: 'Finish sign-in: Unfinished',
    })
    expect(within(dialog).getByTestId('oauth-progress-step')).toBeVisible()
    expect(callsOf('login_start')).toHaveLength(1)
    expect(callsOf('login_start')[0]?.[1]).toEqual({
      providerId: 'claude-code',
      accountId: 'unfinished',
      label: 'unfinished',
      authKind: 'oauth',
      idempotencyKey: expect.any(String),
      reauthenticate: true,
    })
    expect(callsOf('delete_account')).toHaveLength(0)
  })

  it('offers Re-auth on a Complete OAuth row and calls login_start with reauthenticate: true', async () => {
    const user = userEvent.setup()
    stubInvoke({
      providers: [provider()],
      listings: [
        listing('codex-cli', {
          accounts: [
            account({
              id: 'work',
              providerId: 'codex-cli',
              label: 'Work',
              authKind: 'oauth',
              isStored: true,
              isIncomplete: false,
            }),
            account({
              id: 'api-only',
              providerId: 'codex-cli',
              label: 'API Only',
              authKind: 'api-key',
              isStored: true,
              isIncomplete: false,
            }),
            account({
              id: 'codex-cli-on-disk',
              providerId: 'codex-cli',
              label: 'Live On Disk',
              authKind: 'oauth',
              isStored: false,
              isIncomplete: false,
            }),
          ],
        }),
      ],
      loginStart: async () =>
        loginStatusFixture('ready', {
          binding: loginBinding({
            providerId: 'codex-cli',
            accountId: 'work',
          }),
        }),
    })

    renderApp()

    const workRow = await screen.findByRole('row', { name: /Work/ })
    const reauthButton = within(workRow).getByRole('button', {
      name: 'Re-authenticate Work',
    })
    expect(reauthButton).toHaveTextContent('Re-auth')

    // Complete API-key rows do not show OAuth Re-auth, and unstored rows are not rendered.
    const apiRow = screen.getByRole('row', { name: /API Only/ })
    expect(
      within(apiRow).queryByRole('button', { name: /Re-authenticate|Retry/ }),
    ).toBeNull()
    expect(
      screen.queryByRole('row', { name: /Live On Disk/ }),
    ).not.toBeInTheDocument()
    expect(screen.queryByText('Live On Disk')).not.toBeInTheDocument()
    expect(
      screen.queryByText('Local CLI session (read-only)'),
    ).not.toBeInTheDocument()

    // For Codex, Re-auth opens Step 1 with locked account and browser/device choices.
    await user.click(reauthButton)
    const dialog = screen.getByRole('dialog', {
      name: 'Re-authenticate: Work',
    })
    expect(
      within(dialog).queryByRole('textbox', { name: 'Nickname' }),
    ).toBeNull()
    expect(within(dialog).getByText('work')).toBeVisible()

    await user.click(
      within(dialog).getByRole('button', { name: 'Sign in with device code' }),
    )
    expect(callsOf('login_start')).toHaveLength(1)
    expect(callsOf('login_start')[0]?.[1]).toEqual({
      providerId: 'codex-cli',
      accountId: 'work',
      label: 'work',
      authKind: 'oauth',
      idempotencyKey: expect.any(String),
      deviceAuth: true,
      reauthenticate: true,
    })

    // Ready response shows Success step inside the modal until Done is clicked.
    expect(within(dialog).getByTestId('oauth-success-step')).toBeVisible()
    expect(
      within(dialog).getByRole('heading', {
        name: 'Re-authenticated Codex CLI as work',
      }),
    ).toBeVisible()
    await user.click(within(dialog).getByRole('button', { name: 'Done' }))
    expect(screen.queryByRole('dialog')).toBeNull()
  })

  it('groups a provider with only an unstored local session into Available providers (N) and omits Local CLI session disclosure', async () => {
    stubInvoke({
      providers: [
        launchProviderDescriptor('grok-cli', 'Grok Build'),
        claudeProviderDescriptor(),
      ],
      listings: [
        listing('grok-cli', {
          accounts: [
            account({
              id: 'grok-cli-on-disk',
              providerId: 'grok-cli',
              label: 'Ambient Grok CLI',
              maskedIdentity: null,
              isActive: true,
              isStored: false,
            }),
          ],
        }),
        listing('claude-code', {
          accounts: [
            account({
              id: 'work',
              providerId: 'claude-code',
              label: 'Work',
              isStored: true,
            }),
          ],
        }),
      ],
    })
    renderApp()

    expect(
      await screen.findByRole('region', { name: 'Claude Code' }),
    ).toBeVisible()
    // Grok Build has 0 stored accounts (only an ambient on-disk session), so it is grouped into Available providers (1).
    const availableCard = screen.getByRole('region', {
      name: 'Available providers (1)',
    })
    expect(within(availableCard).getByText('Grok Build')).toBeVisible()
    expect(screen.queryByRole('region', { name: 'Grok Build' })).toBeNull()
    expect(screen.queryByText('Ambient Grok CLI')).not.toBeInTheDocument()
    expect(
      screen.queryByText('Local CLI session (read-only)'),
    ).not.toBeInTheDocument()
    expect(
      screen.queryByText(/current identity is not stored here/i),
    ).not.toBeInTheDocument()
  })

  it('orders providers deterministically A-Z by displayName within connected, installed, and not-installed tiers', async () => {
    stubInvoke({
      providers: [
        launchProviderDescriptor('vibe-cli', 'Mistral Vibe'),
        launchProviderDescriptor('antigravity-cli', 'Antigravity CLI'),
        {
          ...launchProviderDescriptor('opencode-cli', 'OpenCode'),
          installState: 'not-installed',
        },
        {
          ...launchProviderDescriptor('deepseek-cli', 'DeepSeek CLI'),
          installState: 'not-installed',
        },
        provider(),
        claudeProviderDescriptor(),
      ],
      listings: [
        listing('vibe-cli', {
          accounts: [
            account({ id: 'v1', providerId: 'vibe-cli', isStored: true }),
          ],
        }),
        listing('antigravity-cli', {
          accounts: [
            account({
              id: 'a1',
              providerId: 'antigravity-cli',
              isStored: true,
            }),
          ],
        }),
        listing('codex-cli', { accounts: [] }),
        listing('claude-code', { accounts: [] }),
        listing('opencode-cli', { accounts: [] }),
        listing('deepseek-cli', { accounts: [] }),
      ],
    })
    renderApp()

    const availableCard = await screen.findByRole('region', {
      name: 'Available providers (4)',
    })
    const fullCards = Array.from(
      document.querySelectorAll('section[data-provider]'),
    ).map((el) => el.getAttribute('data-provider'))
    expect(fullCards).toEqual(['antigravity-cli', 'vibe-cli'])

    const availableItems = Array.from(
      availableCard.querySelectorAll('li[data-provider]'),
    ).map((el) => el.getAttribute('data-provider'))
    expect(availableItems).toEqual([
      // Installed & unconnected A-Z: Claude Code, Codex CLI
      'claude-code',
      'codex-cli',
      // Not-installed & unconnected A-Z: DeepSeek CLI, OpenCode
      'deepseek-cli',
      'opencode-cli',
    ])
  })

  it('groups unconnected healthy providers into Available providers (N) on All providers view and renders full card when filtered', async () => {
    const user = userEvent.setup()
    stubInvoke({
      providers: [
        provider(),
        claudeProviderDescriptor(),
        {
          ...launchProviderDescriptor('antigravity-cli', 'Antigravity CLI'),
          installState: 'not-installed',
        },
        {
          ...launchProviderDescriptor('vibe-cli', 'Mistral Vibe'),
          vendor: 'Mistral AI',
        },
      ],
      listings: [
        listing('codex-cli', {
          accounts: [account({ id: 'work', label: 'Work', isStored: true })],
        }),
        listing('claude-code', {
          outcome: {
            kind: 'failed',
            error: {
              kind: 'config-read',
              path: null,
              message: 'permission denied',
            },
          },
          accounts: [],
        }),
        listing('antigravity-cli', { accounts: [] }),
        listing('vibe-cli', { accounts: [] }),
      ],
    })
    renderApp()

    // Connected provider and errored provider stay as full provider-block cards.
    expect(
      await screen.findByRole('region', { name: 'Codex CLI' }),
    ).toBeVisible()
    const failedSection = screen.getByRole('region', { name: 'Claude Code' })
    expect(
      within(failedSection).getByText(/Looking failed: permission denied/),
    ).toBeVisible()

    // Unconnected healthy providers are grouped into a compact Available providers (2) card.
    const availableCard = screen.getByRole('region', {
      name: 'Available providers (2)',
    })
    expect(within(availableCard).getByText('Antigravity CLI')).toBeVisible()
    expect(within(availableCard).getByText('Not installed')).toBeVisible()
    expect(within(availableCard).getByText('Mistral Vibe')).toBeVisible()
    expect(within(availableCard).getByText('Mistral AI')).toBeVisible()
    expect(screen.queryByRole('region', { name: 'Antigravity CLI' })).toBeNull()
    expect(screen.queryByRole('region', { name: 'Mistral Vibe' })).toBeNull()

    // 1-click Add account button opens the modal pre-selected to that provider.
    await user.click(
      within(availableCard).getByRole('button', {
        name: 'Add Mistral Vibe account',
      }),
    )
    expect(
      screen.getByRole('dialog', { name: 'Add Mistral Vibe account' }),
    ).toBeVisible()
    await user.keyboard('{Escape}')

    // Filtering to a specific unconnected provider renders its full provider card directly.
    await user.selectOptions(
      screen.getByRole('combobox', { name: 'Provider' }),
      'antigravity-cli',
    )
    const antigravitySection = screen.getByRole('region', {
      name: 'Antigravity CLI',
    })
    expect(within(antigravitySection).getByText('Not connected')).toBeVisible()
    expect(
      within(antigravitySection).getByText('No accounts added yet.'),
    ).toBeVisible()
    expect(
      screen.queryByRole('region', { name: /Available providers/ }),
    ).toBeNull()
  })

  it('updates NotImplemented copy to omit app-launch wording and hides it when all providers support switching or launching', async () => {
    stubInvoke({
      providers: [
        provider({
          id: 'custom-tool',
          displayName: 'Custom Tool',
          vendor: 'Custom',
          capabilities: [],
        }),
      ],
      listings: [
        listing('custom-tool', {
          accounts: [
            account({
              id: 'work',
              providerId: 'custom-tool',
              label: 'Work',
              isStored: true,
            }),
          ],
        }),
      ],
    })
    renderApp()

    const note = await screen.findByText(
      /Custom Tool cannot switch accounts yet\./,
    )
    expect(note).toBeVisible()
    expect(note).not.toHaveTextContent(/app launch/i)
  })

  it('refreshes list_accounts immediately on login_start and on failed or cancelled OAuth outcomes', async () => {
    let statusOutcome: 'failed' | 'cancelled' = 'failed'
    stubInvoke({
      providers: [claudeProviderDescriptor()],
      listings: [listing('claude-code')],
      loginStart: async () =>
        loginStatusFixture('waiting-for-user', {
          binding: loginBinding({
            providerId: 'claude-code',
            accountId: 'work',
          }),
        }),
      loginStatus: async () =>
        loginStatusFixture(statusOutcome, {
          binding: loginBinding({
            providerId: 'claude-code',
            accountId: 'work',
          }),
          ...(statusOutcome === 'failed'
            ? { failureReason: 'OAuth timed out.' }
            : {}),
        }),
      loginCancel: async ({ handle, binding }) =>
        loginStatusFixture('cancelled', { handle, binding }),
    })

    const nickname = await mountAccountsNicknameField()
    const callsBeforeStart = callsOf('list_accounts').length
    vi.useFakeTimers()
    try {
      await submitOAuthSignIn(nickname, 'Claude Code')
      // login_start resolving to waiting-for-user triggers an immediate refresh.
      const callsAfterStart = callsOf('list_accounts').length
      expect(callsAfterStart).toBeGreaterThan(callsBeforeStart)

      // Failed OAuth outcome also triggers a refresh.
      await advanceOAuthPollTimers(OAUTH_LOGIN_POLL_INTERVAL_MS)
      const callsAfterFailure = callsOf('list_accounts').length
      expect(callsAfterFailure).toBeGreaterThan(callsAfterStart)

      // Retry and cancel -> cancelled OAuth outcome also triggers a refresh.
      statusOutcome = 'cancelled'
      fireEvent.click(screen.getByRole('button', { name: 'Try again' }))
      await flushReactUpdates()
      fireEvent.click(
        screen.getByRole('button', { name: 'Sign in to Claude Code' }),
      )
      await flushReactUpdates()
      const callsAfterSecondStart = callsOf('list_accounts').length
      expect(callsAfterSecondStart).toBeGreaterThan(callsAfterFailure)

      fireEvent.click(screen.getByRole('button', { name: 'Cancel sign-in' }))
      await flushReactUpdates()
      expect(callsOf('list_accounts').length).toBeGreaterThan(
        callsAfterSecondStart,
      )
    } finally {
      vi.useRealTimers()
    }
  })

  it('refreshes list_accounts on header Refresh click and throttled window focus / visibilitychange', async () => {
    const user = userEvent.setup()
    stubInvoke({
      providers: [claudeProviderDescriptor()],
      listings: [listing('claude-code')],
    })
    renderApp()

    const refreshButton = await screen.findByRole('button', { name: 'Refresh' })
    const initialCalls = callsOf('list_accounts').length

    // Manual Refresh button triggers an immediate re-fetch.
    await user.click(refreshButton)
    expect(callsOf('list_accounts').length).toBe(initialCalls + 1)

    // Focus right after a refresh is throttled.
    const baseTime = Date.now()
    const nowSpy = vi.spyOn(Date, 'now')
    try {
      nowSpy.mockReturnValue(baseTime + 2000)
      fireEvent(window, new Event('focus'))
      await flushReactUpdates()
      const callsAfterFocus = callsOf('list_accounts').length
      expect(callsAfterFocus).toBe(initialCalls + 2)

      // Immediate visibilitychange within 1500ms is throttled.
      nowSpy.mockReturnValue(baseTime + 2500)
      Object.defineProperty(document, 'visibilityState', {
        configurable: true,
        value: 'visible',
      })
      fireEvent(document, new Event('visibilitychange'))
      await flushReactUpdates()
      expect(callsOf('list_accounts').length).toBe(callsAfterFocus)

      // visibilitychange after >= 1500ms triggers a re-fetch.
      nowSpy.mockReturnValue(baseTime + 4500)
      fireEvent(document, new Event('visibilitychange'))
      await flushReactUpdates()
      expect(callsOf('list_accounts').length).toBe(callsAfterFocus + 1)
    } finally {
      nowSpy.mockRestore()
    }
  })

  it('defaults to the Credentials tab without a Usage column or MultiAccountUsage panel', async () => {
    stubInvoke({
      providers: [claudeProviderDescriptor()],
      listings: [
        listing('claude-code', {
          accounts: [
            account({
              id: 'work',
              providerId: 'claude-code',
              label: 'Work',
              authKind: 'oauth',
              isStored: true,
            }),
          ],
        }),
      ],
      usage: [
        {
          providerId: 'claude-code',
          selectionMode: 'auto',
          pinnedAccountId: null,
          autoSelectedAccountId: 'work',
          accounts: [
            {
              accountId: 'work',
              label: 'Work',
              rank: 1,
              eligibility: 'eligible',
              nearExhaustion: false,
              isAutoSelected: true,
              isPinned: false,
              isSelected: false,
              throttledUntil: null,
              refreshFailed: false,
              quota: [
                {
                  accountId: 'work',
                  model: null,
                  utilization: 0.3,
                  windowLabel: '5 hours',
                  resetsAt: null,
                  capturedAt: new Date().toISOString(),
                  source: 'api',
                },
              ],
            },
          ],
        },
      ],
    })
    renderApp()

    const tablist = await screen.findByRole('tablist', {
      name: 'Accounts view',
    })
    const credentialsTab = within(tablist).getByRole('tab', {
      name: 'Credentials',
    })
    const usageTab = within(tablist).getByRole('tab', { name: 'Usage' })
    expect(credentialsTab).toHaveAttribute('aria-selected', 'true')
    expect(usageTab).toHaveAttribute('aria-selected', 'false')

    const panel = screen.getByRole('tabpanel', { name: 'Credentials' })
    const headers = within(panel)
      .getAllByRole('columnheader')
      .map((cell) => cell.textContent?.trim())
    expect(headers).toEqual(['Account', 'Identity', 'Status', 'Actions'])
    expect(within(panel).getByRole('row', { name: /Work/ })).toBeVisible()
    expect(
      screen.queryByRole('heading', { name: /usage & selection/i }),
    ).not.toBeInTheDocument()
    expect(
      screen.queryByRole('radio', { name: 'Auto (Usage + Reset)' }),
    ).not.toBeInTheDocument()
    expect(callsOf('list_account_usage')).toHaveLength(0)
  })

  it('switches to the Usage tab, hides the credentials table, preserves ?provider, and refreshes on header Refresh', async () => {
    const user = userEvent.setup()
    stubInvoke({
      providers: [provider(), claudeProviderDescriptor()],
      listings: [
        listing('codex-cli', {
          accounts: [account({ id: 'work', label: 'Work' })],
        }),
        listing('claude-code', {
          accounts: [
            account({
              id: 'personal',
              providerId: 'claude-code',
              label: 'Personal',
            }),
          ],
        }),
      ],
      usage: [
        {
          providerId: 'codex-cli',
          selectionMode: 'auto',
          pinnedAccountId: null,
          autoSelectedAccountId: 'work',
          accounts: [
            {
              accountId: 'work',
              label: 'Work',
              rank: 1,
              eligibility: 'eligible',
              nearExhaustion: false,
              isAutoSelected: true,
              isPinned: false,
              isSelected: false,
              throttledUntil: null,
              refreshFailed: false,
              quota: [
                {
                  accountId: 'work',
                  model: null,
                  utilization: 0.42,
                  windowLabel: '5 hours',
                  resetsAt: null,
                  capturedAt: new Date().toISOString(),
                  source: 'api',
                },
              ],
            },
          ],
        },
      ],
    })
    const { router } = renderApp('/accounts?provider=codex-cli')

    await screen.findByRole('table')
    const usageTab = screen.getByRole('tab', { name: 'Usage' })
    await user.click(usageTab)

    expect(usageTab).toHaveAttribute('aria-selected', 'true')
    expect(router.state.location.search).toBe('?provider=codex-cli&tab=usage')
    expect(screen.queryByRole('table')).not.toBeInTheDocument()
    const usagePanel = screen.getByRole('tabpanel', { name: 'Usage' })
    expect(
      await within(usagePanel).findByRole('heading', {
        name: 'Codex CLI usage & selection',
      }),
    ).toBeVisible()
    expect(within(usagePanel).getByText('42%')).toBeVisible()
    expect(
      within(usagePanel).getByRole('button', { name: 'Adjust reset…' }),
    ).toBeInTheDocument()
    expect(
      within(usagePanel).queryByRole('radio', { name: 'Auto (Usage + Reset)' }),
    ).not.toBeInTheDocument()

    // Header Refresh button reloads account usage while on the Usage tab.
    const usageCallsBefore = callsOf('list_account_usage').length
    await user.click(screen.getByRole('button', { name: 'Refresh' }))
    expect(callsOf('list_account_usage').length).toBeGreaterThan(
      usageCallsBefore,
    )

    // Keyboard ArrowLeft switches back to Credentials and preserves ?provider=codex-cli.
    usageTab.focus()
    await user.keyboard('{ArrowLeft}')
    expect(
      screen.getByRole('tab', { name: 'Credentials', selected: true }),
    ).toHaveFocus()
    expect(router.state.location.search).toBe('?provider=codex-cli')
    expect(screen.getByRole('table')).toBeVisible()
  })

  it('opens the Usage tab directly when navigating to /accounts?tab=usage', async () => {
    stubInvoke({
      providers: [claudeProviderDescriptor()],
      listings: [listing('claude-code')],
      usage: [],
    })
    renderApp('/accounts?tab=usage')

    expect(
      await screen.findByRole('tab', { name: 'Usage', selected: true }),
    ).toBeVisible()
    expect(
      screen.getByRole('tab', { name: 'Credentials', selected: false }),
    ).toBeVisible()
    expect(screen.queryByRole('table')).not.toBeInTheDocument()
    expect(
      await screen.findByText(
        /No accounts connected yet\. Switch to Credentials or click Add account to connect one\./i,
      ),
    ).toBeVisible()
  })
})

async function flushReactUpdates() {
  await act(async () => {
    await Promise.resolve()
    await Promise.resolve()
  })
}

/** Mount Accounts with real timers so `findBy` can resolve listing load. */
async function mountAccountsNicknameField() {
  renderApp()
  const addButton = await screen.findByRole('button', { name: 'Add account' })
  fireEvent.click(addButton)
  return screen.findByRole('textbox', { name: 'Nickname' })
}

/** Start OAuth after fake timers are active so poll `setTimeout`s are faked. */
async function submitOAuthSignIn(
  nickname: HTMLElement,
  displayName = 'Antigravity CLI',
) {
  fireEvent.change(nickname, { target: { value: 'work' } })
  fireEvent.click(
    screen.getByRole('button', { name: `Sign in to ${displayName}` }),
  )
  await flushReactUpdates()
}

async function advanceOAuthPollTimers(totalMs: number) {
  await act(async () => {
    await vi.advanceTimersByTimeAsync(totalMs)
  })
}

function renderApp(path = '/accounts') {
  const router = createMemoryRouter(
    [
      {
        path: '/',
        element: <App />,
        children: [
          { index: true, element: <Dashboard /> },
          { path: 'accounts', element: <Accounts /> },
          { path: 'providers', element: <Providers /> },
          { path: 'relay', element: <Relay /> },
          { path: 'router', element: <RouterRules /> },
          { path: 'settings', element: <Settings /> },
        ],
      },
    ],
    { initialEntries: [path] },
  )
  return { ...render(<RouterProvider router={router} />), router }
}

function stubInvoke(options: {
  quota?: ProviderQuotaList[]
  usage?: ProviderAccountUsage[]
  providers?: ProviderDescriptor[]
  listings?: ProviderAccountList[] | (() => ProviderAccountList[])
  add?: (
    providerId: string,
    accountId: string,
    authKind?: string,
  ) => Promise<void>
  activate?: (
    providerId: string,
    accountId: string,
    expectedIncarnation?: string | null,
  ) => Promise<void>
  remove?: (
    providerId: string,
    accountId: string,
    expectedIncarnation?: string | null,
  ) => Promise<void>
  launch?: (providerId: string) => Promise<LaunchedProcess>
  loginStart?: (
    providerId: string,
    accountId: string,
    authKind: string,
    idempotencyKey: string,
  ) => Promise<LoginStatus>
  loginStatus?: (input: {
    handle: string
    binding: LoginAccountBinding
  }) => Promise<LoginStatus>
  loginCancel?: (input: {
    handle: string
    binding: LoginAccountBinding
  }) => Promise<LoginStatus>
  loginOpenAuthorization?: (input: {
    handle: string
    binding: LoginAccountBinding
  }) => Promise<void>
}) {
  const providers = options.providers ?? [provider()]
  vi.mocked(invoke).mockImplementation(async (command, args) => {
    const payload = (args ?? {}) as {
      providerId?: string | null
      accountId?: string
      expectedIncarnation?: string | null
      authKind?: string
      idempotencyKey?: string
      handle?: string
      binding?: LoginAccountBinding
    }
    switch (command) {
      case 'account_authority_state':
        return { state: 'ready', message: 'Account authority is ready.' }
      case 'list_quota':
        return options.quota ?? []
      case 'list_account_usage':
      case 'refresh_account_usage':
        return options.usage ?? []
      case 'get_selection_policy':
        return []
      case 'list_providers':
        return providers
      case 'list_dependencies':
        return []
      case 'list_accounts':
        return typeof options.listings === 'function'
          ? options.listings()
          : (options.listings ?? [])
      case 'add_account':
        if (options.add) {
          await options.add(
            payload.providerId ?? '',
            payload.accountId ?? '',
            payload.authKind,
          )
        }
        return undefined
      case 'activate_account':
        if (options.activate) {
          if (payload.expectedIncarnation !== undefined) {
            await options.activate(
              payload.providerId ?? '',
              payload.accountId ?? '',
              payload.expectedIncarnation,
            )
          } else {
            await options.activate(
              payload.providerId ?? '',
              payload.accountId ?? '',
            )
          }
        }
        return undefined
      case 'delete_account':
        if (options.remove) {
          if (payload.expectedIncarnation !== undefined) {
            await options.remove(
              payload.providerId ?? '',
              payload.accountId ?? '',
              payload.expectedIncarnation,
            )
          } else {
            await options.remove(
              payload.providerId ?? '',
              payload.accountId ?? '',
            )
          }
        }
        return undefined
      case 'launch_provider':
        if (options.launch) {
          return options.launch(payload.providerId ?? '')
        }
        throw new Error('launch was not stubbed')
      case 'login_start':
        if (options.loginStart) {
          return options.loginStart(
            payload.providerId ?? '',
            payload.accountId ?? '',
            payload.authKind ?? 'oauth',
            payload.idempotencyKey ?? '',
          )
        }
        return loginStatusFixture('waiting-for-user', {
          binding: loginBinding({
            providerId: payload.providerId ?? '',
            accountId: payload.accountId ?? '',
          }),
        })
      case 'login_status':
        if (options.loginStatus) {
          return options.loginStatus({
            handle: payload.handle ?? '',
            binding: payload.binding ?? loginBinding(),
          })
        }
        return loginStatusFixture('in-progress', {
          handle: payload.handle ?? '',
          binding: payload.binding ?? loginBinding(),
        })
      case 'login_cancel':
        if (options.loginCancel) {
          return options.loginCancel({
            handle: payload.handle ?? '',
            binding: payload.binding ?? loginBinding(),
          })
        }
        return loginStatusFixture('cancelled', {
          handle: payload.handle ?? '',
          binding: payload.binding ?? loginBinding(),
        })
      case 'login_open_authorization':
        if (options.loginOpenAuthorization) {
          await options.loginOpenAuthorization({
            handle: payload.handle ?? '',
            binding: payload.binding ?? loginBinding(),
          })
        }
        return undefined
      default:
        throw new Error(`unexpected command: ${String(command)}`)
    }
  })
}

function claudeProviderDescriptor(): ProviderDescriptor {
  return provider({
    id: 'claude-code',
    displayName: 'Claude Code',
    vendor: 'Anthropic',
    capabilities: [
      'add-account',
      'switch-account',
      'delete-account',
      'launch-tool',
    ],
  })
}

function launchProviderDescriptor(
  id: string,
  displayName: string,
): ProviderDescriptor {
  return provider({
    id,
    displayName,
    vendor:
      id === 'antigravity-cli'
        ? 'Google'
        : id === 'vibe-cli'
          ? 'Mistral AI'
          : id === 'grok-cli'
            ? 'xAI'
            : 'Unknown',
    capabilities: [
      'add-account',
      'switch-account',
      'delete-account',
      'launch-tool',
    ],
  })
}

function callsOf(command: string) {
  return vi.mocked(invoke).mock.calls.filter(([name]) => name === command)
}

function provider(
  partial: Partial<ProviderDescriptor> = {},
): ProviderDescriptor {
  return {
    id: 'codex-cli',
    displayName: 'Codex CLI',
    vendor: 'OpenAI',
    authKinds: ['oauth', 'api-key'],
    maturity: 'experimental',
    installState: 'installed',
    capabilities: ['add-account', 'switch-account', 'delete-account'],
    ...partial,
  }
}

function listing(
  providerId: string,
  partial: Partial<ProviderAccountList> = {},
): ProviderAccountList {
  return {
    providerId,
    accounts: [],
    outcome: { kind: 'listed' },
    ...partial,
  }
}

function account(partial: Partial<Account> & Pick<Account, 'id'>): Account {
  return {
    providerId: 'codex-cli',
    label: partial.id,
    maskedIdentity: '****ab12',
    authKind: 'oauth',
    isActive: false,
    isSelectedForLaunch: false,
    isStored: true,
    isIncomplete: false,
    expiresAt: null,
    ...partial,
  }
}

function loginBinding(
  partial: Partial<LoginAccountBinding> = {},
): LoginAccountBinding {
  return {
    providerId: 'antigravity-cli',
    accountId: 'work',
    accountIncarnation: 'incarnation-1',
    ...partial,
  }
}

function loginStatusFixture(
  state: LoginStatus['state'],
  partial: Partial<LoginStatus> = {},
): LoginStatus {
  return {
    handle: 'login-handle-1',
    binding: loginBinding(),
    state,
    ...partial,
  }
}
