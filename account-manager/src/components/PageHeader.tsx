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
        compact ? 'mb-4 pb-3' : 'mb-5 pb-4',
      )}
    >
      <div className="min-w-0">
        {eyebrow && (
          <p className="mb-1 text-[11px] leading-4 font-medium tracking-[0.06em] text-ink-subtle uppercase">
            {eyebrow}
          </p>
        )}
        <div className="flex flex-wrap items-center gap-2.5">
          <h1 className="text-xl leading-7 font-semibold tracking-[-0.02em]">
            {title}
          </h1>
          {badge}
        </div>
        <p className="mt-0.5 max-w-[42rem] text-[13px] leading-5 text-ink-muted">
          {description}
        </p>
      </div>
      {actions && (
        <div className="flex flex-wrap items-center gap-2">{actions}</div>
      )}
    </header>
  )
}
