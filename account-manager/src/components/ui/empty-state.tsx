import type { LucideIcon } from 'lucide-react'
import type { HTMLAttributes, ReactNode } from 'react'
import { cn } from '@/lib/utils'

export interface EmptyStateProps extends Omit<
  HTMLAttributes<HTMLDivElement>,
  'title'
> {
  icon?: LucideIcon
  title: ReactNode
  description?: ReactNode
  action?: ReactNode
}

export function EmptyState({
  icon: Icon,
  title,
  description,
  action,
  className,
  ...props
}: EmptyStateProps) {
  return (
    <div
      data-slot="empty-state"
      className={cn(
        'flex flex-col items-center gap-1.5 rounded-panel border border-dashed border-border-strong px-6 py-8 text-center',
        className,
      )}
      {...props}
    >
      {Icon && (
        <span aria-hidden="true" className="mb-1 flex text-ink-subtle">
          <Icon className="size-4" />
        </span>
      )}
      <p className="text-[13px] font-medium">{title}</p>
      {description && (
        <div className="max-w-md text-[13px] leading-5 text-ink-muted">
          {description}
        </div>
      )}
      {action && <div className="mt-2">{action}</div>}
    </div>
  )
}
