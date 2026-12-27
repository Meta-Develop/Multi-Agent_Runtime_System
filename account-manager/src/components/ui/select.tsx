import { forwardRef, type SelectHTMLAttributes } from 'react'
import { cn } from '@/lib/utils'

export type SelectProps = SelectHTMLAttributes<HTMLSelectElement>

/** Native select styled as a field; keeps platform keyboard and a11y behavior. */
export const Select = forwardRef<HTMLSelectElement, SelectProps>(
  ({ className, ...props }, ref) => (
    <select
      ref={ref}
      data-slot="select"
      className={cn('field h-9 pr-8', className)}
      {...props}
    />
  ),
)
Select.displayName = 'Select'
