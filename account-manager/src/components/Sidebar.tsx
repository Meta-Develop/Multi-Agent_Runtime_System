import {
  ArrowLeftRight,
  BarChart3,
  Blocks,
  FolderGit2,
  GitFork,
  LayoutDashboard,
  Settings,
  Terminal,
  Users,
  type LucideIcon,
} from 'lucide-react'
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
    label: 'Access & Routing',
    items: [
      { to: '/accounts', label: 'Accounts', end: false, icon: Users },
      { to: '/providers', label: 'Providers', end: false, icon: Blocks },
      { to: '/relay', label: 'Relay', end: false, icon: ArrowLeftRight },
      { to: '/router', label: 'Router', end: false, icon: GitFork },
    ],
  },
]

const SETTINGS_ITEM: NavItem = {
  to: '/settings',
  label: 'Settings',
  end: false,
  icon: Settings,
}

function NavItemLink({ item }: { item: NavItem }) {
  return (
    <NavLink
      to={item.to}
      end={item.end}
      className={({ isActive }) =>
        cn(
          'relative flex items-center gap-2 rounded-control border px-2.5 py-1.5 text-[13px] whitespace-nowrap transition-[background-color,color,box-shadow] duration-120 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus',
          isActive
            ? 'border-nav-active-border bg-nav-active font-medium text-ink shadow-xs'
            : 'border-transparent text-ink-muted hover:bg-ink/[0.05] hover:text-ink',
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
          {item.label}
        </>
      )}
    </NavLink>
  )
}

export default function Sidebar() {
  return (
    <nav
      aria-label="Primary"
      className="flex shrink-0 flex-col border-b border-border-subtle bg-surface-chrome md:w-[224px] md:border-r-0 md:border-b-0"
    >
      <div className="sidebar-brand flex items-center gap-2.5 px-4 py-3.5 md:px-4 md:pt-4 md:pb-3">
        <AppMark />
        <p className="flex min-w-0 items-center gap-2 text-[13px] leading-4 font-semibold tracking-[-0.01em]">
          <span className="truncate">MARS Desktop</span>
          <span className="rounded-[4px] border border-border-subtle px-1 py-px font-mono text-[10px] leading-3 font-medium text-ink-subtle">
            0.1
          </span>
        </p>
      </div>
      <div className="sidebar-groups flex gap-3 overflow-x-auto px-3 pb-3 md:flex-1 md:flex-col md:gap-4 md:overflow-x-visible md:overflow-y-auto md:pb-4">
        {NAV_GROUPS.map((group) => (
          <div key={group.label} className="flex items-center md:block">
            <p className="sidebar-label mb-1 hidden px-2.5 text-[11px] leading-4 font-medium tracking-[0.04em] text-ink-subtle uppercase md:block">
              {group.label}
            </p>
            <ul className="flex gap-1 md:block md:space-y-px">
              {group.items.map((item) => (
                <li key={item.to}>
                  <NavItemLink item={item} />
                </li>
              ))}
            </ul>
          </div>
        ))}
      </div>
      <div className="sidebar-utility flex items-center border-border-subtle px-3 pb-2 md:border-t md:py-2">
        <ul className="flex w-full">
          <li className="w-full">
            <NavItemLink item={SETTINGS_ITEM} />
          </li>
        </ul>
      </div>
      <div className="sidebar-footer flex items-center justify-between gap-2 px-4 py-2.5">
        <span className="sidebar-label hidden text-xs text-ink-subtle md:inline">
          Theme
        </span>
        <ThemeToggle />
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
