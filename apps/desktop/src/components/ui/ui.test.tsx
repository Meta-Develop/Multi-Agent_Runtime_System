import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { Inbox } from 'lucide-react'
import { useState } from 'react'
import { MemoryRouter, useLocation } from 'react-router-dom'
import { beforeEach, describe, expect, it } from 'vitest'
import Sidebar from '@/components/Sidebar'
import {
  Alert,
  AlertDescription,
  AlertTitle,
  Badge,
  Button,
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
  CommandPalette,
  EmptyState,
  Input,
  Select,
  Separator,
  ThemeToggle,
} from '@/components/ui'
import { cn } from '@/lib/utils'

describe('cn', () => {
  it('merges conflicting utilities and drops falsy values', () => {
    expect(cn('px-2', false, 'px-4', undefined, 'text-sm')).toBe('px-4 text-sm')
  })
})

describe('ui primitives', () => {
  it('renders Button variants and defaults to type=button', async () => {
    const user = userEvent.setup()
    let clicks = 0
    render(
      <Button variant="primary" size="sm" onClick={() => (clicks += 1)}>
        Save
      </Button>,
    )
    const button = screen.getByRole('button', { name: 'Save' })
    expect(button).toHaveAttribute('type', 'button')
    await user.click(button)
    expect(clicks).toBe(1)
  })

  it('composes Card slots', () => {
    render(
      <Card>
        <CardHeader>
          <CardTitle>Title</CardTitle>
          <CardDescription>Helper</CardDescription>
        </CardHeader>
        <CardContent>Body</CardContent>
      </Card>,
    )
    expect(screen.getByRole('heading', { name: 'Title' })).toBeVisible()
    expect(screen.getByText('Helper')).toBeVisible()
    expect(screen.getByText('Body')).toBeVisible()
  })

  it('renders Badge, Alert, Input, Select and Separator', () => {
    render(
      <>
        <Badge variant="ok">Ready</Badge>
        <Alert variant="warn">
          <AlertTitle>Heads up</AlertTitle>
          <AlertDescription>Details</AlertDescription>
        </Alert>
        <Input aria-label="Name" />
        <Select aria-label="Mode">
          <option>One</option>
        </Select>
        <Separator decorative={false} />
      </>,
    )
    expect(screen.getByText('Ready')).toBeVisible()
    expect(screen.getByText('Details')).toBeVisible()
    expect(screen.getByRole('textbox', { name: 'Name' })).toBeVisible()
    expect(screen.getByRole('combobox', { name: 'Mode' })).toBeVisible()
    expect(screen.getByRole('separator')).toBeInTheDocument()
  })

  it('renders EmptyState with an optional action', () => {
    render(
      <EmptyState
        icon={Inbox}
        title="Nothing here"
        description="Add one"
        action={<Button>Add</Button>}
      />,
    )
    expect(screen.getByText('Nothing here')).toBeVisible()
    expect(screen.getByRole('button', { name: 'Add' })).toBeVisible()
  })
})

describe('ThemeToggle', () => {
  beforeEach(() => {
    window.localStorage.clear()
    document.documentElement.removeAttribute('data-theme')
  })

  it('switches theme and reflects pressed state', async () => {
    const user = userEvent.setup()
    render(<ThemeToggle />)
    expect(screen.getByRole('button', { name: 'System' })).toHaveAttribute(
      'aria-pressed',
      'true',
    )
    await user.click(screen.getByRole('button', { name: 'Dark' }))
    expect(document.documentElement).toHaveAttribute('data-theme', 'dark')
    expect(screen.getByRole('button', { name: 'Dark' })).toHaveAttribute(
      'aria-pressed',
      'true',
    )
    await user.click(screen.getByRole('button', { name: 'System' }))
    expect(document.documentElement).not.toHaveAttribute('data-theme')
  })

  it('keeps every mounted toggle in sync', async () => {
    const user = userEvent.setup()
    render(
      <>
        <ThemeToggle />
        <ThemeToggle />
      </>,
    )
    const nth = (name: string, index: number): HTMLElement => {
      const button = screen.getAllByRole('button', { name })[index]
      if (!button) throw new Error(`Missing ${name} button ${index}`)
      return button
    }
    const pressed = (name: string) =>
      screen
        .getAllByRole('button', { name })
        .map((button) => button.getAttribute('aria-pressed'))
    await user.click(nth('Dark', 0))
    expect(pressed('Dark')).toEqual(['true', 'true'])
    expect(pressed('System')).toEqual(['false', 'false'])
    await user.click(nth('System', 1))
    expect(pressed('System')).toEqual(['true', 'true'])
    expect(pressed('Dark')).toEqual(['false', 'false'])
  })
})

function PaletteHarness() {
  const [open, setOpen] = useState(false)
  const { pathname } = useLocation()
  return (
    <>
      <button type="button" onClick={() => setOpen(true)}>
        Launcher
      </button>
      <output aria-label="Current path">{pathname}</output>
      <CommandPalette open={open} onOpenChange={setOpen} />
    </>
  )
}

function renderPalette() {
  return render(
    <MemoryRouter initialEntries={['/']}>
      <PaletteHarness />
    </MemoryRouter>,
  )
}

describe('CommandPalette', () => {
  beforeEach(() => {
    window.localStorage.clear()
    document.documentElement.removeAttribute('data-theme')
  })

  it('opens with Ctrl+K and Meta+K and closes with Escape, restoring focus', async () => {
    const user = userEvent.setup()
    renderPalette()
    const launcher = screen.getByRole('button', { name: 'Launcher' })
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()

    launcher.focus()
    await user.keyboard('{Control>}k{/Control}')
    expect(
      screen.getByRole('dialog', { name: 'Command palette' }),
    ).toBeVisible()
    expect(
      screen.getByRole('combobox', { name: 'Search commands' }),
    ).toHaveFocus()

    await user.keyboard('{Escape}')
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
    expect(launcher).toHaveFocus()

    await user.keyboard('{Meta>}k{/Meta}')
    expect(screen.getByRole('dialog')).toBeVisible()
    await user.keyboard('{Control>}k{/Control}')
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
  })

  it('lists all nine routes and the theme commands', async () => {
    const user = userEvent.setup()
    renderPalette()
    await user.click(screen.getByRole('button', { name: 'Launcher' }))
    const names = screen
      .getAllByRole('option')
      .map((option) => option.querySelector('span')?.textContent)
    expect(names).toEqual([
      'Overview',
      'Sessions',
      'Live Org',
      'Analytics',
      'Accounts',
      'Providers',
      'Relay',
      'Router',
      'Settings',
      'Theme: System',
      'Theme: Light',
      'Theme: Dark',
    ])
  })

  it('filters commands as you type and reports an empty state', async () => {
    const user = userEvent.setup()
    renderPalette()
    await user.click(screen.getByRole('button', { name: 'Launcher' }))
    const input = screen.getByRole('combobox', { name: 'Search commands' })
    await user.type(input, 'providers')
    const options = screen.getAllByRole('option')
    expect(options).toHaveLength(1)
    expect(within(options[0]!).getByText('Providers')).toBeVisible()

    await user.clear(input)
    await user.type(input, 'zzzz-nothing')
    expect(screen.queryAllByRole('option')).toHaveLength(0)
    expect(screen.getByText('No matching commands.')).toBeVisible()
  })

  it('navigates with arrow keys and Enter, then closes', async () => {
    const user = userEvent.setup()
    renderPalette()
    await user.click(screen.getByRole('button', { name: 'Launcher' }))
    const input = screen.getByRole('combobox', { name: 'Search commands' })
    expect(screen.getAllByRole('option')[0]).toHaveAttribute(
      'aria-selected',
      'true',
    )

    await user.keyboard('{ArrowDown}{ArrowDown}')
    const active = screen
      .getAllByRole('option')
      .find((option) => option.getAttribute('aria-selected') === 'true')
    expect(active).toHaveTextContent('Live Org')
    expect(input).toHaveAttribute('aria-activedescendant', active!.id)

    await user.keyboard('{ArrowUp}')
    expect(screen.getByRole('option', { name: /Sessions/ })).toHaveAttribute(
      'aria-selected',
      'true',
    )
    await user.keyboard('{ArrowDown}{Enter}')
    expect(screen.getByLabelText('Current path')).toHaveTextContent(
      '/organization',
    )
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
  })

  it('selects with the mouse and navigates on click', async () => {
    const user = userEvent.setup()
    renderPalette()
    await user.click(screen.getByRole('button', { name: 'Launcher' }))
    const settings = screen.getByRole('option', { name: /Settings/ })
    await user.hover(settings)
    expect(settings).toHaveAttribute('aria-selected', 'true')
    await user.click(settings)
    expect(screen.getByLabelText('Current path')).toHaveTextContent('/settings')
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
  })

  it('switches the theme from the palette', async () => {
    const user = userEvent.setup()
    renderPalette()
    await user.click(screen.getByRole('button', { name: 'Launcher' }))
    await user.type(
      screen.getByRole('combobox', { name: 'Search commands' }),
      'theme dark',
    )
    await user.keyboard('{Enter}')
    expect(document.documentElement).toHaveAttribute('data-theme', 'dark')
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: 'Launcher' }))
    await user.click(screen.getByRole('option', { name: /Theme: System/ }))
    expect(document.documentElement).not.toHaveAttribute('data-theme')
  })

  it('closes when the backdrop is pressed and keeps Tab inside', async () => {
    const user = userEvent.setup()
    renderPalette()
    await user.click(screen.getByRole('button', { name: 'Launcher' }))
    await user.tab()
    expect(
      screen.getByRole('combobox', { name: 'Search commands' }),
    ).toHaveFocus()
    await user.click(screen.getByRole('dialog').parentElement!)
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
  })
})

describe('Sidebar collapse toggle', () => {
  beforeEach(() => {
    window.localStorage.clear()
  })

  function renderSidebar() {
    return render(
      <MemoryRouter initialEntries={['/']}>
        <Sidebar />
      </MemoryRouter>,
    )
  }

  it('collapses and expands, persisting the state and keeping link names', async () => {
    const user = userEvent.setup()
    renderSidebar()
    const nav = screen.getByRole('navigation', { name: 'Primary' })
    const toggle = screen.getByRole('button', { name: 'Collapse sidebar' })
    expect(toggle).toHaveAttribute('aria-expanded', 'true')
    expect(nav).toHaveAttribute('data-collapsed', 'false')

    await user.click(toggle)
    const expand = screen.getByRole('button', { name: 'Expand sidebar' })
    expect(expand).toHaveAttribute('aria-expanded', 'false')
    expect(nav).toHaveAttribute('data-collapsed', 'true')
    expect(window.localStorage.getItem('mars-desktop-sidebar-collapsed')).toBe(
      'true',
    )
    // Labels stay in the accessible name while the rail is collapsed.
    for (const name of ['Overview', 'Live Org', 'Settings']) {
      expect(within(nav).getByRole('link', { name })).toBeInTheDocument()
    }

    await user.click(expand)
    expect(nav).toHaveAttribute('data-collapsed', 'false')
    expect(window.localStorage.getItem('mars-desktop-sidebar-collapsed')).toBe(
      'false',
    )
  })

  it('restores the persisted collapsed state and keeps link Tab order', async () => {
    window.localStorage.setItem('mars-desktop-sidebar-collapsed', 'true')
    const user = userEvent.setup()
    renderSidebar()
    expect(
      screen.getByRole('button', { name: 'Expand sidebar' }),
    ).toHaveAttribute('aria-expanded', 'false')
    const nav = screen.getByRole('navigation', { name: 'Primary' })
    const links = within(nav).getAllByRole('link')
    expect(links.map((link) => link.textContent)).toEqual([
      'Overview',
      'Sessions',
      'Live Org',
      'Analytics',
      'Accounts',
      'Providers',
      'Relay',
      'Router',
      'Settings',
    ])
    links[0]!.focus()
    await user.tab()
    expect(links[1]).toHaveFocus()
  })
})
