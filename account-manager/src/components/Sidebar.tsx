import {
  ArrowLeftRight,
  BarChart3,
  Blocks,
  ChevronsLeft,
  ChevronsRight,
  FolderGit2,
  GitFork,
  LayoutDashboard,
  Settings,
  Terminal,
  Users,
  type LucideIcon,
} from 'lucide-react'
import { useState } from 'react'
import { NavLink } from 'react-router-dom'
import { ThemeToggle } from '@/components/ui'
import { cn } from '@/lib/utils'

type NavItem = {
  to: string
  label: string
  end: boolean
  icon: LucideIcon
}

// DOM order is the keyboard order and is a tested contract: Overview,
// Workbench, Sessions, Analytics, Accounts, Providers, Relay, Router, Settings.
// Settings is pinned to the bottom of the rail but stays inside the Primary
// nav as its ninth link.
const NAV_GROUPS: readonly { label: string; items: readonly NavItem[] }[] = [
  {
    label: 'Workspace',
    items: [
      { to: '/', label: 'Overview', end: true, icon: LayoutDashboard },
      { to: '/workbench', label: 'Workbench', end: false, icon: FolderGit2 },
      { to: '/sessions', label: 'Sessions', end: false, icon: Terminal },
      { to: '/analytics', label: 'Analytics', end: false, icon: BarChart3 },
    ],
  },
  {
    label: 'Access & routing',
    items: [
      { to: '/accounts', label: 'Accounts', end: false, icon: Users },
      { to: '/providers', label: 'Providers', end: false, icon: Blocks },
      { to: '/relay', label: 'Relay', end: false, icon: ArrowLeftRight },
      { to: '/router', label: 'Router', end: false, icon: GitFork },
    ],
  },
]

const COLLAPSED_STORAGE_KEY = 'mars-desktop-sidebar-collapsed'

function readCollapsed(): boolean {
  try {
    return window.localStorage.getItem(COLLAPSED_STORAGE_KEY) === 'true'
  } catch {
    return false
  }
}

function writeCollapsed(collapsed: boolean) {
  try {
    window.localStorage.setItem(COLLAPSED_STORAGE_KEY, String(collapsed))
  } catch {
    // Restricted storage: the rail still collapses for this window.
  }
}

const SETTINGS_ITEM: NavItem = {
  to: '/settings',
  label: 'Settings',
  end: false,
  icon: Settings,
}

function NavItemLink({
  item,
  collapsed,
}: {
  item: NavItem
  collapsed: boolean
}) {
  return (
    <NavLink
      to={item.to}
      end={item.end}
      className={({ isActive }) =>
        cn(
          'relative flex items-center gap-2 rounded-[8px] px-2.5 py-1.5 text-[13px] whitespace-nowrap transition-[background-color,color] duration-120 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus',
          collapsed && 'md:justify-center md:gap-0 md:px-0',
          isActive
            ? 'bg-nav-active font-medium text-ink'
            : 'text-ink-muted hover:bg-ink/[0.035] hover:text-ink',
        )
      }
    >
      {({ isActive }) => (
        <>
          <item.icon
            aria-hidden="true"
            className={cn(
              'size-4 shrink-0',
              isActive ? 'text-ink' : 'text-ink-subtle',
            )}
          />
          {/* Collapsed rail keeps the label in the accessible name. */}
          <span className={cn(collapsed && 'md:sr-only')}>{item.label}</span>
        </>
      )}
    </NavLink>
  )
}

export default function Sidebar() {
  const [collapsed, setCollapsed] = useState(readCollapsed)

  function toggleCollapsed() {
    const next = !collapsed
    setCollapsed(next)
    writeCollapsed(next)
  }

  const CollapseIcon = collapsed ? ChevronsRight : ChevronsLeft
  const collapseLabel = collapsed ? 'Expand sidebar' : 'Collapse sidebar'

  return (
    <nav
      aria-label="Primary"
      data-collapsed={collapsed}
      className={cn(
        'relative flex shrink-0 flex-col border-b border-border-subtle bg-surface-chrome transition-[width] duration-150 md:border-r-0 md:border-b-0',
        collapsed ? 'md:w-[56px]' : 'md:w-[224px]',
      )}
    >
      <div
        className={cn(
          'sidebar-brand flex h-12 shrink-0 items-center gap-2.5 px-4 md:px-3.5',
          collapsed && 'md:justify-center md:px-0',
        )}
      >
        <AppMark />
        <p
          className={cn(
            'flex min-w-0 items-center gap-2 text-[13px] leading-4 font-semibold tracking-[-0.01em]',
            collapsed && 'md:hidden',
          )}
        >
          <span className="truncate">MARS Desktop</span>
          <span className="rounded-[4px] bg-ink/[0.06] px-1 py-px font-mono text-[10px] leading-3 font-medium text-ink-subtle">
            0.1
          </span>
        </p>
        <button
          type="button"
          aria-label={collapseLabel}
          aria-expanded={!collapsed}
          title={collapseLabel}
          onClick={toggleCollapsed}
          className={cn(
            'hidden size-6 shrink-0 items-center justify-center rounded-[6px] text-ink-subtle transition-[background-color,color] duration-120 hover:bg-ink/[0.06] hover:text-ink focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus md:inline-flex',
            collapsed
              ? 'md:absolute md:top-12 md:left-1/2 md:-translate-x-1/2'
              : 'md:ml-auto',
          )}
        >
          <CollapseIcon aria-hidden="true" className="size-4" />
        </button>
      </div>
      <div
        className={cn(
          'sidebar-groups flex gap-3 overflow-x-auto px-3 pb-3 md:flex-1 md:flex-col md:gap-4 md:overflow-x-visible md:overflow-y-auto md:px-2.5 md:pb-4',
          collapsed && 'md:pt-9',
        )}
      >
        {NAV_GROUPS.map((group) => (
          <div key={group.label} className="flex items-center md:block">
            <p
              className={cn(
                'sidebar-label mb-1 hidden px-2.5 text-xs leading-4 font-medium tracking-normal text-ink-subtle md:block',
                collapsed && 'md:hidden',
              )}
            >
              {group.label}
            </p>
            <ul className="flex gap-1 md:block md:space-y-px">
              {group.items.map((item) => (
                <li key={item.to}>
                  <NavItemLink item={item} collapsed={collapsed} />
                </li>
              ))}
            </ul>
          </div>
        ))}
      </div>
      <div className="sidebar-utility mx-3 flex items-center border-border-subtle pb-2 md:mx-2.5 md:border-t md:pt-2 md:pb-1">
        <ul className="flex w-full">
          <li className="w-full">
            <NavItemLink item={SETTINGS_ITEM} collapsed={collapsed} />
          </li>
        </ul>
      </div>
      <div
        className={cn(
          'sidebar-footer flex items-center justify-between gap-2 px-4 py-2.5 md:px-3.5',
          collapsed && 'md:justify-center md:px-0',
        )}
      >
        <span
          className={cn(
            'sidebar-label hidden text-xs text-ink-subtle md:inline',
            collapsed && 'md:hidden',
          )}
        >
          Theme
        </span>
        <ThemeToggle className={cn(collapsed && 'md:flex-col')} />
      </div>
    </nav>
  )
}

function AppMark() {
  return (
    <svg aria-hidden="true" viewBox="0 0 24 24" className="size-6 shrink-0">
      <rect width="24" height="24" rx="5.5" fill="var(--color-accent)" />
      <path
        d="M6.5 17V7.5l5.5 6 5.5-6V17"
        fill="none"
        stroke="var(--color-accent-foreground)"
        strokeWidth="1.8"
        strokeLinecap="square"
        strokeLinejoin="miter"
      />
      <circle cx="12" cy="16.9" r="1" fill="#E54837" />
    </svg>
  )
}
