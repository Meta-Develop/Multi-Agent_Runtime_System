import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { Inbox } from 'lucide-react'
import { beforeEach, describe, expect, it } from 'vitest'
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
