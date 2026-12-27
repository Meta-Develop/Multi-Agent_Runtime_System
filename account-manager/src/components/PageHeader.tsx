import type { ReactNode } from 'react'
import { cn } from '@/lib/utils'

interface PageHeaderProps {
  title: string
  description: string
  compact?: boolean
  /** Small uppercase label above the title. */
  eyebrow?: ReactNode
  /** Status badge rendered beside the title. */
  badge?: ReactNode
  /** Right-aligned actions (buttons, toggles). */
  actions?: ReactNode
}

export default function PageHeader({
  title,
  description,
  compact = false,
  eyebrow,
  badge,
  actions,
}: PageHeaderProps) {
  return (
    <header
      className={cn(
        'flex flex-wrap items-end justify-between gap-x-6 gap-y-3 border-b border-border-subtle',
        compact ? 'mb-5 pb-4' : 'mb-8 pb-6',
      )}
    >
      <div className="min-w-0">
        {eyebrow && (
          <p className="mb-1.5 text-xs font-semibold tracking-[0.08em] text-accent uppercase">
            {eyebrow}
          </p>
        )}
        <div className="flex flex-wrap items-center gap-3">
          <h1 className="text-2xl leading-8 font-semibold tracking-tight">
            {title}
          </h1>
          {badge}
        </div>
        <p className="mt-1.5 max-w-[42rem] text-sm leading-6 text-ink-muted">
          {description}
        </p>
      </div>
      {actions && (
        <div className="flex flex-wrap items-center gap-2">{actions}</div>
      )}
    </header>
  )
}
