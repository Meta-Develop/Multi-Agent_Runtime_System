import { Monitor, Moon, Sun, type LucideIcon } from 'lucide-react'
import { useState } from 'react'
import {
  readThemePreference,
  setThemePreference,
  type ThemePreference,
} from '@/lib/theme'
import { cn } from '@/lib/utils'

const OPTIONS: readonly {
  value: ThemePreference
  label: string
  Icon: LucideIcon
}[] = [
  { value: 'system', label: 'System', Icon: Monitor },
  { value: 'light', label: 'Light', Icon: Sun },
  { value: 'dark', label: 'Dark', Icon: Moon },
]

export interface ThemeToggleProps {
  className?: string
  /** Show text labels beside the icons (Settings); icons only when compact. */
  showLabels?: boolean
  onChange?: (value: ThemePreference) => void
}

/** Accessible segmented System / Light / Dark control. */
export function ThemeToggle({
  className,
  showLabels = false,
  onChange,
}: ThemeToggleProps) {
  const [value, setValue] = useState<ThemePreference>(readThemePreference)

  function select(next: ThemePreference) {
    setValue(next)
    setThemePreference(next)
    onChange?.(next)
  }

  return (
    <div
      role="group"
      aria-label="Theme"
      className={cn(
        'inline-flex items-center gap-0.5 rounded-control border border-border-subtle bg-surface-sunken p-px',
        className,
      )}
    >
      {OPTIONS.map(({ value: option, label, Icon }) => {
        const selected = value === option
        return (
          <button
            key={option}
            type="button"
            aria-pressed={selected}
            aria-label={label}
            title={label}
            onClick={() => select(option)}
            className={cn(
              'inline-flex h-6 items-center justify-center gap-1.5 rounded-[calc(var(--radius-control)-1px)] text-xs font-medium transition-[background-color,color,box-shadow] duration-120 focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-focus',
              showLabels ? 'px-2.5' : 'w-6',
              selected
                ? 'border border-border-subtle bg-surface-card text-ink shadow-xs'
                : 'border border-transparent text-ink-muted hover:text-ink',
            )}
          >
            <Icon className="size-3.5" aria-hidden="true" />
            {showLabels && <span>{label}</span>}
          </button>
        )
      })}
    </div>
  )
}
