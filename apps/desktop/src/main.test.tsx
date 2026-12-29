import { createRoot, type Root } from 'react-dom/client'
import { act, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { expect, it, vi } from 'vitest'
import { invoke } from '@tauri-apps/api/core'
import { THEME_STORAGE_KEY } from '@/lib/theme'

vi.mock('react-dom/client', async (importOriginal) => {
  const original = await importOriginal<typeof import('react-dom/client')>()
  return { ...original, createRoot: vi.fn(original.createRoot) }
})

it('boots the real hash-router entry point and keeps Sessions and existing routes reachable', async () => {
  localStorage.clear()
  localStorage.setItem(THEME_STORAGE_KEY, 'dark')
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
      case 'list_providers':
      case 'list_dependencies':
      case 'list_accounts':
      case 'list_quota':
      case 'list_route_rules':
      case 'list_account_usage':
      case 'get_selection_policy':
      case 'scope_list_projects':
        return []
      case 'scope_discover_runs':
        return { projects: [], runs: [], warnings: [] }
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
    expect(document.documentElement).toHaveAttribute('data-theme', 'dark')
    await user.tab()
    expect(screen.getByRole('link', { name: 'Skip to content' })).toHaveFocus()
    await user.keyboard('{Enter}')
    expect(screen.getByRole('main')).toHaveFocus()
    expect(window.location.hash).toBe('#/sessions')
    const paletteTrigger = screen.getByRole('button', {
      name: 'Open command palette',
    })
    await user.click(paletteTrigger)
    const liveOrg = screen.getByRole('option', { name: /Live Org/ })
    expect(
      within(liveOrg).getByText('Real-time organization & model topology view'),
    ).toBeVisible()
    await user.keyboard('{Escape}')
    expect(paletteTrigger).toHaveFocus()
    for (const [label, path, heading] of [
      ['Live Org', 'organization', 'Live Organization'],
      ['Analytics', 'analytics', 'Analytics'],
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
    expect(
      vi
        .mocked(invoke)
        .mock.calls.every(([name]) =>
          [
            'account_authority_state',
            'session_request',
            'session_routes',
            'list_providers',
            'list_dependencies',
            'list_accounts',
            'list_quota',
            'list_account_usage',
            'get_selection_policy',
            'list_route_rules',
            'relay_status',
            'get_relay_settings',
            'cli_install_status',
            'scope_discover_runs',
            'scope_list_projects',
          ].includes(name),
        ),
    ).toBe(true)
  } finally {
    await act(async () => root?.unmount())
    container.remove()
    window.location.hash = ''
    localStorage.clear()
    document.documentElement.removeAttribute('data-theme')
  }
}, 60000)
