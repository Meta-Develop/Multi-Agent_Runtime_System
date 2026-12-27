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
const NAV_GROUPS: readonly { label: string; items: readonly NavItem[] }[] = [
  {
    label: 'Workspace',
    items: [
      { to: '/', label: 'Overview', end: true, icon: LayoutDashboard },
      { to: '/workbench', label: 'Workbench', end: false, icon: FolderGit2 },
      { to: '/sessions', label: 'Sessions', end: false, icon: Terminal },
    ],
  },
  {
    label: 'Observability',
    items: [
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
  {
    label: 'System',
    items: [{ to: '/settings', label: 'Settings', end: false, icon: Settings }],
  },
]

export default function Sidebar() {
  return (
    <nav
      aria-label="Primary"
      className="flex shrink-0 flex-col border-b border-border-subtle bg-surface-raised md:w-[224px] md:border-r md:border-b-0"
    >
      <div className="sidebar-brand flex items-center gap-2.5 px-4 py-3.5 md:px-4 md:py-4">
        <AppMark />
        <div className="min-w-0">
          <p className="text-[13px] leading-4 font-semibold tracking-[-0.01em]">
            MARS Desktop
          </p>
          <p className="text-[11px] leading-4 text-ink-subtle">Control Plane</p>
        </div>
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
                  <NavLink
                    to={item.to}
                    end={item.end}
                    className={({ isActive }) =>
                      cn(
                        'relative flex items-center gap-2 rounded-control border border-transparent py-1.5 pr-2.5 pl-2.5 text-[13px] whitespace-nowrap transition-[background-color,color,box-shadow] duration-120 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus',
                        isActive
                          ? 'border-border-subtle bg-surface-card font-medium text-ink shadow-xs'
                          : 'text-ink-muted hover:bg-ink/[0.05] hover:text-ink',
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
                </li>
              ))}
            </ul>
          </div>
        ))}
      </div>
      <div className="sidebar-footer flex items-center justify-between gap-2 border-t border-border-subtle px-4 py-2.5">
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
    <svg aria-hidden="true" viewBox="0 0 28 28" className="size-7 shrink-0">
      <rect width="28" height="28" rx="6" fill="var(--color-accent)" />
      <path
        d="M8 20V9l6 6.5L20 9v11"
        fill="none"
        stroke="var(--color-accent-foreground)"
        strokeWidth="2"
        strokeLinecap="square"
        strokeLinejoin="miter"
      />
    </svg>
  )
}
