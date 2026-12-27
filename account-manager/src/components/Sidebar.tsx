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
      className="flex shrink-0 flex-col border-b border-border-subtle bg-surface-raised md:w-60 md:border-r md:border-b-0"
    >
      <div className="sidebar-brand flex items-center gap-3 px-4 py-4 md:px-5 md:py-5">
        <AppMark />
        <div className="min-w-0">
          <p className="text-sm leading-5 font-semibold tracking-tight">
            MARS Desktop
          </p>
          <p className="text-xs leading-4 text-ink-subtle">Control Plane</p>
        </div>
      </div>
      <div className="sidebar-groups flex gap-3 overflow-x-auto px-3 pb-3 md:flex-1 md:flex-col md:gap-5 md:overflow-x-visible md:overflow-y-auto md:pb-4">
        {NAV_GROUPS.map((group) => (
          <div key={group.label} className="flex items-center md:block">
            <p className="sidebar-label mb-1.5 hidden px-3 text-[0.6875rem] leading-4 font-semibold tracking-[0.08em] text-ink-subtle uppercase md:block">
              {group.label}
            </p>
            <ul className="flex gap-1 md:block md:space-y-0.5">
              {group.items.map((item) => (
                <li key={item.to}>
                  <NavLink
                    to={item.to}
                    end={item.end}
                    className={({ isActive }) =>
                      cn(
                        'relative flex items-center gap-2.5 rounded-control border border-transparent py-1.5 pr-3 pl-3 text-sm whitespace-nowrap transition-[background-color,color,box-shadow] duration-150 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent',
                        isActive
                          ? 'border-border-subtle bg-surface-card font-semibold text-ink shadow-sm'
                          : 'font-medium text-ink-muted hover:bg-ink/5 hover:text-ink',
                      )
                    }
                  >
                    {({ isActive }) => (
                      <>
                        {isActive && (
                          <span
                            aria-hidden="true"
                            className="absolute top-1.5 bottom-1.5 left-0 w-0.5 rounded-full bg-accent"
                          />
                        )}
                        <item.icon
                          aria-hidden="true"
                          className={cn(
                            'size-4 shrink-0',
                            isActive ? 'text-accent' : 'text-ink-subtle',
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
      <div className="sidebar-footer flex items-center justify-between gap-2 border-t border-border-subtle px-4 py-3 md:px-5">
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
    <svg
      aria-hidden="true"
      viewBox="0 0 32 32"
      className="size-8 shrink-0 drop-shadow-sm"
    >
      <defs>
        <linearGradient id="mars-mark-fill" x1="0" y1="0" x2="1" y2="1">
          <stop offset="0" stopColor="var(--color-accent)" />
          <stop
            offset="1"
            stopColor="color-mix(in oklch, var(--color-accent) 70%, black)"
          />
        </linearGradient>
      </defs>
      <rect width="32" height="32" rx="9" fill="url(#mars-mark-fill)" />
      <path
        d="M9 22V10.5l7 7.5 7-7.5V22"
        fill="none"
        stroke="var(--color-accent-foreground)"
        strokeWidth="2.4"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <circle cx="16" cy="23.2" r="1.3" fill="var(--color-accent-foreground)" />
    </svg>
  )
}
