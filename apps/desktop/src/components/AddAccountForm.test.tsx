import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it, vi } from 'vitest'
import AddAccountForm from '@/components/AddAccountForm'
import type { ProviderDescriptor } from '@/types'

function provider(overrides: Partial<ProviderDescriptor>): ProviderDescriptor {
  return {
    id: 'codex-cli',
    displayName: 'Codex CLI',
    vendor: 'OpenAI',
    authKinds: ['oauth'],
    maturity: 'experimental',
    installState: 'installed',
    capabilities: ['add-account', 'switch-account', 'delete-account'],
    ...overrides,
  }
}

const ANTIGRAVITY = provider({
  id: 'antigravity-cli',
  displayName: 'Antigravity CLI',
  vendor: 'Google',
})
const VIBE = provider({
  id: 'vibe-cli',
  displayName: 'Mistral Vibe',
  vendor: 'Mistral AI',
  authKinds: ['oauth', 'api-key'],
})

const COPILOT = provider({
  id: 'github-copilot',
  displayName: 'GitHub Copilot',
  vendor: 'GitHub',
  authKinds: ['oauth', 'api-key'],
  capabilities: [
    'add-account',
    'switch-account',
    'delete-account',
    'launch-tool',
  ],
})

describe('AddAccountForm multi-account providers', () => {
  it('signs in Antigravity CLI accounts through the OAuth lifecycle', async () => {
    const user = userEvent.setup()
    const onAdd = vi.fn().mockResolvedValue(true)
    render(
      <AddAccountForm provider={ANTIGRAVITY} disabled={false} onAdd={onAdd} />,
    )

    expect(screen.getByText(/isolated Antigravity home/)).toBeVisible()
    expect(screen.queryByText(/Import API key/)).toBeNull()

    await user.click(screen.getByText('Other sign-in options'))
    expect(screen.getByText('agy login --no-browser')).toBeVisible()

    await user.type(screen.getByLabelText('Nickname'), 'personal-two')
    await user.click(
      screen.getByRole('button', { name: 'Sign in to Antigravity CLI' }),
    )
    expect(onAdd).toHaveBeenCalledWith('personal-two', 'oauth')
  })

  it('offers OAuth and a parent-process MISTRAL_API_KEY import inside Other sign-in options for Mistral Vibe', async () => {
    const user = userEvent.setup()
    const onAdd = vi.fn().mockResolvedValue(true)
    render(<AddAccountForm provider={VIBE} disabled={false} onAdd={onAdd} />)

    expect(
      screen.getByText(/Opens your browser to sign in with Mistral/i),
    ).toBeVisible()
    expect(screen.getByText(/isolated Vibe home/)).toBeVisible()
    expect(screen.queryByText('GEMINI_API_KEY')).toBeNull()

    await user.click(screen.getByText('Other sign-in options'))
    expect(screen.getByText('MISTRAL_API_KEY')).toBeVisible()
    expect(screen.getByText('vibe --setup')).toBeVisible()

    await user.type(screen.getByLabelText('Nickname'), 'team')
    await user.click(
      screen.getByRole('button', { name: 'Import API key for Mistral Vibe' }),
    )
    expect(onAdd).toHaveBeenLastCalledWith('team', 'api-key')

    // A successful add clears the nickname, so enter it again.
    await user.type(screen.getByLabelText('Nickname'), 'team')
    await user.click(
      screen.getByRole('button', { name: 'Sign in to Mistral Vibe' }),
    )
    expect(onAdd).toHaveBeenLastCalledWith('team', 'oauth')
  })

  it('does not offer GEMINI_API_KEY import for retired Gemini CLI', () => {
    render(
      <AddAccountForm
        provider={provider({
          id: 'gemini-cli',
          displayName: 'Gemini CLI',
          authKinds: ['oauth', 'api-key'],
        })}
        disabled={false}
        onAdd={vi.fn()}
      />,
    )
    expect(screen.queryByText('GEMINI_API_KEY')).toBeNull()
    expect(screen.queryByText(/Import API key/)).toBeNull()
  })

  it('does not offer an API key import for providers that cannot import one', () => {
    render(
      <AddAccountForm
        provider={provider({})}
        disabled={false}
        onAdd={vi.fn()}
      />,
    )
    expect(screen.queryByText(/Import API key/)).toBeNull()
  })

  it('offers OAuth device sign-in as primary and parent-process token import inside Other sign-in options for GitHub Copilot', async () => {
    const user = userEvent.setup()
    const onAdd = vi.fn().mockResolvedValue(true)
    render(<AddAccountForm provider={COPILOT} disabled={false} onAdd={onAdd} />)

    expect(screen.getByText('github.com/login/device')).toBeVisible()
    expect(screen.getByText(/one-time verification code/)).toBeVisible()
    expect(screen.queryByText(/Import API key/)).toBeNull()

    await user.click(screen.getByText('Other sign-in options'))
    expect(
      screen.getByRole('heading', { name: 'Import GitHub token' }),
    ).toBeVisible()
    expect(screen.getByText('COPILOT_GITHUB_TOKEN')).toBeVisible()
    expect(screen.getByText('GH_TOKEN')).toBeVisible()
    expect(screen.getByText('GITHUB_TOKEN')).toBeVisible()
    expect(screen.getByText('copilot login')).toBeVisible()

    await user.type(screen.getByLabelText('Nickname'), 'personal')
    await user.click(
      screen.getByRole('button', {
        name: 'Sign in to GitHub Copilot',
      }),
    )
    expect(onAdd).toHaveBeenLastCalledWith('personal', 'oauth')

    await user.type(screen.getByLabelText('Nickname'), 'work')
    await user.click(
      screen.getByRole('button', {
        name: 'Import GitHub token for GitHub Copilot',
      }),
    )
    expect(onAdd).toHaveBeenLastCalledWith('work', 'api-key')
  })

  it('submits the GitHub Copilot form with Enter as OAuth sign-in', async () => {
    const user = userEvent.setup()
    const onAdd = vi.fn().mockResolvedValue(true)
    render(<AddAccountForm provider={COPILOT} disabled={false} onAdd={onAdd} />)
    await user.type(screen.getByLabelText('Nickname'), 'work{Enter}')
    expect(onAdd).toHaveBeenCalledWith('work', 'oauth')
    expect(
      screen.queryByRole('button', { name: 'Sign in with device code' }),
    ).toBeNull()
  })

  it('offers normal browser OAuth and device-code fallback for Codex CLI with nickname validation', async () => {
    const user = userEvent.setup()
    const onAdd = vi.fn().mockResolvedValue(true)
    render(
      <AddAccountForm provider={provider({})} disabled={false} onAdd={onAdd} />,
    )

    expect(
      screen.getByRole('button', { name: 'Sign in to Codex CLI' }),
    ).toBeVisible()
    expect(
      screen.getByRole('button', { name: 'Sign in with device code' }),
    ).toBeVisible()
    expect(screen.getByText('auth.openai.com/codex/device')).toBeVisible()

    // Empty nickname is rejected before invoking device-code sign-in.
    await user.click(
      screen.getByRole('button', { name: 'Sign in with device code' }),
    )
    expect(screen.getByRole('alert')).toHaveTextContent(
      'Enter an account name.',
    )
    expect(onAdd).not.toHaveBeenCalled()

    // Reserved Codex live-slot nickname is rejected by the same validation.
    await user.type(screen.getByLabelText('Nickname'), 'codex-cli-on-disk')
    await user.click(
      screen.getByRole('button', { name: 'Sign in with device code' }),
    )
    expect(screen.getByRole('alert')).toHaveTextContent(
      '`codex-cli-on-disk` is reserved for the live on-disk Codex identity; choose a different name.',
    )
    expect(onAdd).not.toHaveBeenCalled()

    // Valid nickname with primary button starts normal OAuth without deviceAuth.
    await user.clear(screen.getByLabelText('Nickname'))
    await user.type(screen.getByLabelText('Nickname'), 'personal')
    await user.click(
      screen.getByRole('button', { name: 'Sign in to Codex CLI' }),
    )
    expect(onAdd).toHaveBeenLastCalledWith('personal', 'oauth')

    // Valid nickname with device-code button passes { deviceAuth: true }.
    await user.type(screen.getByLabelText('Nickname'), 'work')
    await user.click(
      screen.getByRole('button', { name: 'Sign in with device code' }),
    )
    expect(onAdd).toHaveBeenLastCalledWith('work', 'oauth', {
      deviceAuth: true,
    })
  })

  it('locks the nickname and passes reauthenticate: true in reauthenticate mode', async () => {
    const user = userEvent.setup()
    const onAdd = vi.fn().mockResolvedValue(true)
    render(
      <AddAccountForm
        provider={provider({})}
        disabled={false}
        mode="reauthenticate"
        initialAccountId="existing-work"
        isIncomplete
        onAdd={onAdd}
      />,
    )

    expect(screen.queryByLabelText('Nickname')).toBeNull()
    expect(screen.getByText('existing-work')).toBeVisible()
    expect(screen.queryByText('Other sign-in options')).toBeNull()

    await user.click(screen.getByRole('button', { name: 'Sign in in browser' }))
    expect(onAdd).toHaveBeenLastCalledWith('existing-work', 'oauth', {
      reauthenticate: true,
    })

    await user.click(
      screen.getByRole('button', { name: 'Sign in with device code' }),
    )
    expect(onAdd).toHaveBeenLastCalledWith('existing-work', 'oauth', {
      deviceAuth: true,
      reauthenticate: true,
    })
  })

  it('imports DEEPSEEK_API_KEY as the primary flow for DeepSeek Harness', async () => {
    const user = userEvent.setup()
    const onAdd = vi.fn().mockResolvedValue(true)
    const deepseek = provider({
      id: 'deepseek-cli',
      displayName: 'DeepSeek Harness',
      vendor: 'DeepSeek',
      authKinds: ['api-key'],
      capabilities: ['add-account', 'delete-account', 'launch-tool'],
    })

    render(
      <AddAccountForm provider={deepseek} disabled={false} onAdd={onAdd} />,
    )

    expect(screen.getByText('DEEPSEEK_API_KEY')).toBeVisible()
    expect(screen.getByText('0600')).toBeVisible()
    expect(screen.getByText(/never stored in Keychain/i)).toBeVisible()
    expect(screen.queryByText('Other sign-in options')).toBeNull()

    await user.type(screen.getByLabelText('Nickname'), 'ds-work')
    await user.click(
      screen.getByRole('button', {
        name: 'Import API key for DeepSeek Harness',
      }),
    )
    expect(onAdd).toHaveBeenLastCalledWith('ds-work', 'api-key')
  })

  it('imports OPENCODE_API_KEY as the primary flow for OpenCode', async () => {
    const user = userEvent.setup()
    const onAdd = vi.fn().mockResolvedValue(true)
    const opencode = provider({
      id: 'opencode-cli',
      displayName: 'OpenCode',
      vendor: 'OpenCode',
      authKinds: ['api-key'],
      capabilities: ['add-account', 'delete-account', 'launch-tool'],
    })

    render(
      <AddAccountForm provider={opencode} disabled={false} onAdd={onAdd} />,
    )

    expect(screen.getByText('OPENCODE_API_KEY')).toBeVisible()
    expect(screen.getByText('0600')).toBeVisible()
    expect(screen.getByText(/never stored in Keychain/i)).toBeVisible()
    expect(screen.queryByText('Other sign-in options')).toBeNull()

    await user.type(screen.getByLabelText('Nickname'), 'oc-work')
    await user.click(
      screen.getByRole('button', {
        name: 'Import API key for OpenCode',
      }),
    )
    expect(onAdd).toHaveBeenLastCalledWith('oc-work', 'api-key')
  })
})
