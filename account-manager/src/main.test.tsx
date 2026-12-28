import { createRoot, type Root } from 'react-dom/client'
import { act, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { expect, it, vi } from 'vitest'
import { invoke } from '@tauri-apps/api/core'

vi.mock('react-dom/client', async (importOriginal) => {
  const original = await importOriginal<typeof import('react-dom/client')>()
  return { ...original, createRoot: vi.fn(original.createRoot) }
})

it('boots the real hash-router entry point and keeps Sessions, Workbench, and existing routes reachable', async () => {
  localStorage.clear()
  window.location.hash = '#/sessions'
  vi.mocked(invoke).mockImplementation(async (command) => {
    switch (command) {
      case 'account_authority_state':
        return {
          state: 'setup-required',
          message: 'Configure the genuine managed authority.',
        }
      case 'session_routes':
        return {
          routes: [],
          selected: null,
          local: 'unavailable',
          remote: 'unavailable',
        }
      case 'session_request':
        return { runs: [], capabilities: { start: true, cancel: true } }
      case 'orca_accounts_runtimes':
      case 'workbench_runtimes':
      case 'list_providers':
      case 'list_accounts':
      case 'list_quota':
      case 'list_route_rules':
      case 'list_account_usage':
      case 'get_selection_policy':
        return []
      case 'relay_status':
        return {
          running: false,
          bindAddress: '127.0.0.1',
          port: 8317,
          prefixes: [],
        }
      case 'get_relay_settings':
        return { defaultReasoningBudget: null }
      case 'cli_install_status':
        return {
          platform: 'macos',
          bundledBinaryPath: null,
          bundledAvailable: false,
          installTargetPath: null,
          installedViaBundle: false,
          existingNonBundleBinary: false,
          onPath: false,
          needsShellPathHint: false,
          shellPathSnippet: null,
          detail: 'The bundled `mars` CLI was not found beside this app.',
        }
      default:
        throw new Error(`Unexpected startup IPC: ${command}`)
    }
  })
  const container = document.createElement('div')
  container.id = 'root'
  document.body.append(container)
  let root: Root | undefined
  try {
    await act(async () => {
      await import('./main')
    })
    root = vi.mocked(createRoot).mock.results[0]?.value as Root | undefined
    expect(
      await screen.findByRole(
        'heading',
        { name: 'Sessions' },
        { timeout: 15000 },
      ),
    ).toBeVisible()
    await waitFor(() => expect(invoke).toHaveBeenCalledWith('session_routes'))
    const user = userEvent.setup()
    expect(screen.getByText('MARS Desktop')).toBeVisible()
    await user.tab()
    expect(screen.getByRole('link', { name: 'Skip to content' })).toHaveFocus()
    await user.keyboard('{Enter}')
    expect(screen.getByRole('main')).toHaveFocus()
    expect(window.location.hash).toBe('#/sessions')
    for (const [label, path, heading] of [
      ['Workbench', 'workbench', 'Workbench'],
      ['Accounts', 'accounts', 'Accounts'],
      ['Providers', 'providers', 'Providers'],
      ['Relay', 'relay', 'Relay'],
      ['Router', 'router', 'Router'],
      ['Settings', 'settings', 'Settings'],
      ['Overview', '', 'Overview'],
      ['Sessions', 'sessions', 'Sessions'],
    ] as const) {
      await user.click(
        within(screen.getByRole('navigation', { name: 'Primary' })).getByRole(
          'link',
          { name: label },
        ),
      )
      expect(
        await screen.findByRole(
          'heading',
          { name: heading },
          { timeout: 15000 },
        ),
      ).toBeVisible()
      expect(window.location.hash).toBe(`#/${path}`)
    }
    expect(invoke).toHaveBeenCalledWith('workbench_runtimes')
    expect(
      vi
        .mocked(invoke)
        .mock.calls.every(([name]) =>
          [
            'account_authority_state',
            'session_request',
            'session_routes',
            'orca_accounts_runtimes',
            'workbench_runtimes',
            'list_providers',
            'list_accounts',
            'list_quota',
            'list_account_usage',
            'get_selection_policy',
            'list_route_rules',
            'relay_status',
            'get_relay_settings',
            'cli_install_status',
          ].includes(name),
        ),
    ).toBe(true)
  } finally {
    await act(async () => root?.unmount())
    container.remove()
    window.location.hash = ''
    localStorage.clear()
  }
}, 60000)
