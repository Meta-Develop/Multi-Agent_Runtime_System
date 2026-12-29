import { Hourglass } from 'lucide-react'

interface NotImplementedProps {
  /** Requirement id from `docs/SPEC.md`, e.g. `FR-6`. */
  requirement: string
  children: React.ReactNode
}

/**
 * Placeholder for a screen whose behaviour is specified but not yet built.
 * Keeping the requirement id visible makes unfinished surface area auditable.
 */
export default function NotImplemented({
  requirement,
  children,
}: NotImplementedProps) {
  return (
    <div className="flex items-start gap-3 rounded-control bg-surface-sunken/60 px-3.5 py-3">
      <Hourglass
        aria-hidden="true"
        className="mt-0.5 size-3.5 shrink-0 text-ink-subtle"
      />
      <div className="min-w-0">
        <p className="font-mono text-[11px] tracking-wide text-ink-subtle uppercase">
          Not implemented — {requirement}
        </p>
        <div className="mt-1 text-[13px] leading-5 text-ink-muted">
          {children}
        </div>
      </div>
    </div>
  )
}
