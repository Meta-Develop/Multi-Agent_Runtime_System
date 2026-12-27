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
    <div className="notice notice-empty flex items-start gap-3 p-5">
      <Hourglass
        aria-hidden="true"
        className="mt-0.5 size-4 shrink-0 text-ink-subtle"
      />
      <div className="min-w-0">
        <p className="font-mono text-xs tracking-wide text-ink-muted uppercase">
          Not implemented — {requirement}
        </p>
        <div className="mt-1.5 text-sm text-ink-muted">{children}</div>
      </div>
    </div>
  )
}
