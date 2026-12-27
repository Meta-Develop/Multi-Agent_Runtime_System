import { cva, type VariantProps } from 'class-variance-authority'
import { forwardRef, type HTMLAttributes } from 'react'
import { cn } from '@/lib/utils'

export const alertVariants = cva(
  'relative grid w-full grid-cols-[0_minmax(0,1fr)] items-start gap-y-0.5 rounded-control border px-3.5 py-3 text-[13px] outline-none has-[>svg]:grid-cols-[1rem_minmax(0,1fr)] has-[>svg]:gap-x-2.5 [&>svg]:size-4 [&>svg]:translate-y-px [&>svg]:text-current',
  {
    variants: {
      variant: {
        default: 'border-border-subtle bg-surface-card text-ink',
        warn: 'border-warn/25 border-l-[3px] border-l-warn bg-warn/[0.07] text-ink [&>svg]:text-warn',
        danger:
          'border-danger/25 border-l-[3px] border-l-danger bg-danger/[0.06] text-ink [&>svg]:text-danger',
        ok: 'border-ok/25 border-l-[3px] border-l-ok bg-ok/[0.07] text-ink [&>svg]:text-ok',
      },
    },
    defaultVariants: { variant: 'default' },
  },
)

export interface AlertProps
  extends HTMLAttributes<HTMLDivElement>, VariantProps<typeof alertVariants> {}

export const Alert = forwardRef<HTMLDivElement, AlertProps>(
  ({ className, variant, ...props }, ref) => (
    <div
      ref={ref}
      data-slot="alert"
      className={cn(alertVariants({ variant }), className)}
      {...props}
    />
  ),
)
Alert.displayName = 'Alert'

export const AlertTitle = forwardRef<
  HTMLHeadingElement,
  HTMLAttributes<HTMLHeadingElement>
>(({ className, children, ...props }, ref) => (
  <h2
    ref={ref}
    data-slot="alert-title"
    className={cn('col-start-2 text-[13px] leading-5 font-semibold', className)}
    {...props}
  >
    {children}
  </h2>
))
AlertTitle.displayName = 'AlertTitle'

export const AlertDescription = forwardRef<
  HTMLDivElement,
  HTMLAttributes<HTMLDivElement>
>(({ className, ...props }, ref) => (
  <div
    ref={ref}
    data-slot="alert-description"
    className={cn(
      'col-start-2 grid justify-items-start gap-1 text-[13px] leading-5 text-ink-muted [&_p]:leading-relaxed',
      className,
    )}
    {...props}
  />
))
AlertDescription.displayName = 'AlertDescription'
