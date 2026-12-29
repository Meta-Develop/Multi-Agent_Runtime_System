import { invoke } from '@tauri-apps/api/core'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import {
  clearResetOverride,
  getSelectionPolicy,
  listAccountUsage,
  listResetOverrides,
  refreshAccountUsage,
  setResetOverride,
  setSelectionPolicy,
} from '@/lib/tauri'

vi.mock('@tauri-apps/api/core', () => ({ invoke: vi.fn() }))

describe('multi-account usage IPC wrappers', () => {
  beforeEach(() => {
    vi.mocked(invoke).mockReset()
    vi.mocked(invoke).mockResolvedValue([])
  })

  it('lists and refreshes usage for one provider or all providers', async () => {
    await listAccountUsage()
    await listAccountUsage('codex-cli')
    await refreshAccountUsage()
    await refreshAccountUsage('vibe-cli')
    expect(vi.mocked(invoke).mock.calls).toEqual([
      ['list_account_usage', { providerId: null }],
      ['list_account_usage', { providerId: 'codex-cli' }],
      ['refresh_account_usage', { providerId: null }],
      ['refresh_account_usage', { providerId: 'vibe-cli' }],
    ])
  })

  it('uses the manual-reset IPC contract for provider and account scopes', async () => {
    const providerId = 'codex-cli'
    const resetsAt = '2026-12-29T02:00:00Z'
    await listResetOverrides()
    await listResetOverrides(providerId)
    await setResetOverride({ providerId, resetsAt })
    await setResetOverride({
      providerId,
      accountId: 'work',
      resetsAt,
      note: 'Published reset',
    })
    await clearResetOverride(providerId)
    await clearResetOverride(providerId, 'work')
    expect(vi.mocked(invoke).mock.calls).toEqual([
      ['list_reset_overrides', { providerId: null }],
      ['list_reset_overrides', { providerId }],
      [
        'set_reset_override',
        { providerId, accountId: null, resetsAt, note: null },
      ],
      [
        'set_reset_override',
        { providerId, accountId: 'work', resetsAt, note: 'Published reset' },
      ],
      ['clear_reset_override', { providerId, accountId: null }],
      ['clear_reset_override', { providerId, accountId: 'work' }],
    ])
  })

  it('reads policies for one provider or all providers', async () => {
    await getSelectionPolicy()
    await getSelectionPolicy('antigravity-cli')
    expect(vi.mocked(invoke).mock.calls).toEqual([
      ['get_selection_policy', { providerId: null }],
      ['get_selection_policy', { providerId: 'antigravity-cli' }],
    ])
  })

  it('sends a pinned account only when pinning', async () => {
    vi.mocked(invoke).mockResolvedValue({
      providerId: 'codex-cli',
      mode: 'auto',
    })
    await setSelectionPolicy('codex-cli', 'pinned', 'work')
    await setSelectionPolicy('codex-cli', 'auto')
    await setSelectionPolicy('codex-cli', 'auto', 'work')
    expect(vi.mocked(invoke).mock.calls).toEqual([
      [
        'set_selection_policy',
        { providerId: 'codex-cli', mode: 'pinned', pinnedAccountId: 'work' },
      ],
      ['set_selection_policy', { providerId: 'codex-cli', mode: 'auto' }],
      ['set_selection_policy', { providerId: 'codex-cli', mode: 'auto' }],
    ])
  })
})
