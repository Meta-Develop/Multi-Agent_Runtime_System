import {
  ArrowLeftRight,
  BarChart3,
  Blocks,
  CornerDownLeft,
  GitFork,
  LayoutDashboard,
  Monitor,
  Moon,
  Network,
  Search,
  Settings,
  Sun,
  Terminal,
  Users,
  type LucideIcon,
} from 'lucide-react'
import {
  useCallback,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
  type KeyboardEvent,
} from 'react'
import { useNavigate } from 'react-router-dom'
import { setThemePreference, type ThemePreference } from '@/lib/theme'
import { cn } from '@/lib/utils'

type PaletteCommand = {
  id: string
  label: string
  subtitle: string
  group: 'Navigate' | 'Appearance'
  icon: LucideIcon
  keywords?: string
  run: (context: {
    navigate: (to: string) => void
    setTheme: (value: ThemePreference) => void
  }) => void
}

function route(
  id: string,
  to: string,
  label: string,
  subtitle: string,
  icon: LucideIcon,
): PaletteCommand {
  return {
    id,
    label,
    subtitle,
    group: 'Navigate',
    icon,
    keywords: `go open ${to}`,
    run: ({ navigate }) => navigate(to),
  }
}

function theme(
  value: ThemePreference,
  label: string,
  subtitle: string,
  icon: LucideIcon,
): PaletteCommand {
  return {
    id: `theme-${value}`,
    label: `Theme: ${label}`,
    subtitle,
    group: 'Appearance',
    icon,
    keywords: 'appearance color mode switch',
    run: ({ setTheme }) => setTheme(value),
  }
}

export const PALETTE_COMMANDS: readonly PaletteCommand[] = [
  route(
    'go-overview',
    '/',
    'Overview',
    'Workspace, quota and last session',
    LayoutDashboard,
  ),
  route(
    'go-sessions',
    '/sessions',
    'Sessions',
    'Start and observe MARS runs',
    Terminal,
  ),
  route(
    'go-organization',
    '/organization',
    'Live Org',
    'Real-time organization & model topology view',
    Network,
  ),
  route(
    'go-analytics',
    '/analytics',
    'Analytics',
    'Runtime share, outcomes and quota',
    BarChart3,
  ),
  route(
    'go-accounts',
    '/accounts',
    'Accounts',
    'Provider sign-in and quota',
    Users,
  ),
  route(
    'go-providers',
    '/providers',
    'Providers',
    'Detected agent tools and setup',
    Blocks,
  ),
  route(
    'go-relay',
    '/relay',
    'Relay',
    'Relay binding and status',
    ArrowLeftRight,
  ),
  route('go-router', '/router', 'Router', 'Routing rules', GitFork),
  route(
    'go-settings',
    '/settings',
    'Settings',
    'Appearance, storage and notices',
    Settings,
  ),
  theme('system', 'System', 'Follow the operating system', Monitor),
  theme('light', 'Light', 'Always use the light theme', Sun),
  theme('dark', 'Dark', 'Always use the dark theme', Moon),
]

function matches(command: PaletteCommand, query: string): boolean {
  const haystack =
    `${command.label} ${command.subtitle} ${command.keywords ?? ''}`.toLowerCase()
  return query
    .toLowerCase()
    .split(/\s+/)
    .filter(Boolean)
    .every((token) => haystack.includes(token))
}

export interface CommandPaletteProps {
  open: boolean
  onOpenChange: (open: boolean) => void
}

/**
 * Keyboard-first command palette. Owns the global Ctrl/Cmd+K shortcut and,
 * while open, a focus-trapped combobox over navigation and theme commands.
 */
export function CommandPalette({ open, onOpenChange }: CommandPaletteProps) {
  useEffect(() => {
    function onKeyDown(event: globalThis.KeyboardEvent) {
      if (
        (event.metaKey || event.ctrlKey) &&
        !event.altKey &&
        !event.shiftKey &&
        event.key.toLowerCase() === 'k'
      ) {
        event.preventDefault()
        onOpenChange(!open)
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [open, onOpenChange])

  if (!open) return null
  return <PaletteDialog onClose={() => onOpenChange(false)} />
}

function PaletteDialog({ onClose }: { onClose: () => void }) {
  const navigate = useNavigate()
  const inputRef = useRef<HTMLInputElement>(null)
  const listRef = useRef<HTMLUListElement>(null)
  const returnFocus = useRef<HTMLElement | null>(null)
  const listId = useId()
  const [query, setQuery] = useState('')
  const [active, setActive] = useState(0)

  const results = useMemo(
    () => PALETTE_COMMANDS.filter((command) => matches(command, query)),
    [query],
  )
  const activeIndex = Math.min(active, Math.max(results.length - 1, 0))
  const activeCommand = results[activeIndex]

  useEffect(() => {
    returnFocus.current =
      document.activeElement instanceof HTMLElement
        ? document.activeElement
        : null
    inputRef.current?.focus()
    return () => {
      const target = returnFocus.current
      if (target && target.isConnected) target.focus()
    }
  }, [])

  useEffect(() => {
    listRef.current
      ?.querySelector<HTMLElement>('[aria-selected="true"]')
      ?.scrollIntoView?.({ block: 'nearest' })
  }, [activeIndex, results])

  const execute = useCallback(
    (command: PaletteCommand | undefined) => {
      if (!command) return
      command.run({ navigate, setTheme: setThemePreference })
      onClose()
    },
    [navigate, onClose],
  )

  function onKeyDown(event: KeyboardEvent<HTMLDivElement>) {
    switch (event.key) {
      case 'ArrowDown':
        event.preventDefault()
        if (results.length > 0) setActive((activeIndex + 1) % results.length)
        break
      case 'ArrowUp':
        event.preventDefault()
        if (results.length > 0)
          setActive((activeIndex - 1 + results.length) % results.length)
        break
      case 'Home':
        event.preventDefault()
        setActive(0)
        break
      case 'End':
        event.preventDefault()
        setActive(Math.max(results.length - 1, 0))
        break
      case 'Enter':
        event.preventDefault()
        execute(activeCommand)
        break
      case 'Escape':
        event.preventDefault()
        event.stopPropagation()
        onClose()
        break
      case 'Tab':
        // Keep focus inside the palette; the input is the only tab stop.
        event.preventDefault()
        break
    }
  }

  let lastGroup: PaletteCommand['group'] | null = null
  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center bg-black/40 px-4 pt-[14vh] backdrop-blur-[2px]"
      onMouseDown={(event) => {
        if (event.target === event.currentTarget) onClose()
      }}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-label="Command palette"
        data-slot="command-palette"
        tabIndex={-1}
        onKeyDown={onKeyDown}
        className="flex max-h-[min(30rem,70vh)] w-full max-w-[34rem] flex-col overflow-hidden rounded-[10px] border border-border-strong bg-surface-card text-ink shadow-sheet outline-none"
      >
        <div className="flex items-center gap-2.5 border-b border-border-subtle px-3.5">
          <Search
            aria-hidden="true"
            className="size-4 shrink-0 text-ink-subtle"
          />
          <input
            ref={inputRef}
            type="text"
            role="combobox"
            aria-label="Search commands"
            aria-expanded="true"
            aria-controls={listId}
            aria-autocomplete="list"
            aria-activedescendant={
              activeCommand ? `${listId}-${activeCommand.id}` : undefined
            }
            autoComplete="off"
            spellCheck={false}
            placeholder="Jump to a page or run a command…"
            value={query}
            onChange={(event) => {
              setQuery(event.target.value)
              setActive(0)
            }}
            className="h-11 min-w-0 flex-1 bg-transparent text-[13px] text-ink outline-none placeholder:text-ink-subtle"
          />
          <kbd className="rounded-[4px] border border-border-subtle bg-surface-sunken px-1.5 py-px font-mono text-[10px] text-ink-subtle">
            Esc
          </kbd>
        </div>
        <ul
          ref={listRef}
          id={listId}
          role="listbox"
          aria-label="Commands"
          className="min-h-0 flex-1 overflow-y-auto p-1.5"
        >
          {results.length === 0 && (
            <li
              role="presentation"
              className="px-3 py-6 text-center text-[13px] text-ink-subtle"
            >
              No matching commands.
            </li>
          )}
          {results.map((command, index) => {
            const showGroup = command.group !== lastGroup
            lastGroup = command.group
            const selected = index === activeIndex
            return (
              <li key={command.id} role="presentation">
                {showGroup && (
                  <p
                    role="presentation"
                    className="px-2.5 pt-2 pb-1 text-[11px] leading-4 font-medium tracking-[0.04em] text-ink-subtle uppercase"
                  >
                    {command.group}
                  </p>
                )}
                <div
                  id={`${listId}-${command.id}`}
                  role="option"
                  aria-selected={selected}
                  onMouseMove={() => setActive(index)}
                  onClick={() => execute(command)}
                  className={cn(
                    'flex cursor-default items-center gap-2.5 rounded-control px-2.5 py-2 text-[13px]',
                    selected ? 'bg-ink/[0.07] text-ink' : 'text-ink-muted',
                  )}
                >
                  <command.icon
                    aria-hidden="true"
                    className={cn(
                      'size-4 shrink-0',
                      selected ? 'text-ink' : 'text-ink-subtle',
                    )}
                  />
                  <span className="font-medium text-ink">{command.label}</span>
                  <span className="min-w-0 flex-1 truncate text-xs text-ink-subtle">
                    {command.subtitle}
                  </span>
                  {selected && (
                    <CornerDownLeft
                      aria-hidden="true"
                      className="size-3.5 shrink-0 text-ink-subtle"
                    />
                  )}
                </div>
              </li>
            )
          })}
        </ul>
      </div>
    </div>
  )
}
