import { cva, type VariantProps } from 'class-variance-authority'
import { forwardRef, type ButtonHTMLAttributes } from 'react'
import { cn } from '@/lib/utils'

export const buttonVariants = cva(
  "inline-flex shrink-0 items-center justify-center gap-1.5 rounded-control font-medium whitespace-nowrap transition-[background-color,border-color,box-shadow,color,transform] duration-120 select-none focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus active:translate-y-px disabled:pointer-events-none disabled:opacity-50 [&_svg]:pointer-events-none [&_svg]:shrink-0 [&_svg:not([class*='size-'])]:size-4",
  {
    variants: {
      variant: {
        default:
          'border border-border-strong bg-surface-card text-ink shadow-xs hover:border-ink-subtle hover:bg-surface-raised',
        primary:
          'border border-accent bg-accent text-accent-foreground shadow-xs hover:bg-accent/85',
        secondary:
          'border border-transparent bg-surface-sunken text-ink hover:bg-border-subtle',
        ghost:
          'border border-transparent text-ink-muted hover:bg-ink/5 hover:text-ink',
        outline:
          'border border-border-strong bg-transparent text-ink hover:bg-surface-raised',
        destructive:
          'border border-danger/35 bg-surface-card text-danger shadow-xs hover:border-danger hover:bg-danger/8',
      },
      size: {
        xs: 'h-6 px-2 text-xs',
        sm: 'h-7 px-2.5 text-[13px]',
        default: 'h-8 px-3 text-[13px]',
        lg: 'h-9 px-4 text-sm',
        icon: 'size-8',
      },
    },
    defaultVariants: { variant: 'default', size: 'default' },
  },
)

export interface ButtonProps
  extends
    ButtonHTMLAttributes<HTMLButtonElement>,
    VariantProps<typeof buttonVariants> {}

export const Button = forwardRef<HTMLButtonElement, ButtonProps>(
  ({ className, variant, size, type = 'button', ...props }, ref) => (
    <button
      ref={ref}
      type={type}
      className={cn(buttonVariants({ variant, size }), className)}
      {...props}
    />
  ),
)
Button.displayName = 'Button'
