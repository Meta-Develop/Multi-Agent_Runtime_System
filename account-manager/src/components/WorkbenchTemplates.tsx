import { useContext } from 'react'
import { ArrowUpRight, FileCode2 } from 'lucide-react'
import { OverviewContext } from '@/App'
import {
  buttonVariants,
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from '@/components/ui'
import { taskTemplates } from '@/lib/taskTemplates'

export default function WorkbenchTemplates() {
  const { session } = useContext(OverviewContext)
  return (
    <Card
      role="region"
      aria-label="Reusable task templates"
      className="gap-3 p-4"
    >
      <CardHeader>
        <CardTitle>
          <FileCode2 className="size-4 text-ink-muted" aria-hidden />
          Reusable task templates
        </CardTitle>
        <CardDescription className="text-xs">
          Templates are recipes, separate from run instances. Prepare one in
          Sessions, choose the existing repository route and issue or scoped
          goal, then deliberately Start session. MARS retains planning, assigned
          paths and acceptance. The Orca workspace selected below does not
          select a Sessions repository.
        </CardDescription>
      </CardHeader>
      <CardContent>
        <ul className="surface-well space-y-1.5">
          {taskTemplates.map((template) => (
            <li
              key={template.id}
              className="surface-well-item flex flex-wrap items-center justify-between gap-x-4 gap-y-2 px-3.5 py-3 transition-shadow duration-120 hover:shadow-sm"
            >
              <div className="min-w-0 flex-1 basis-56">
                <h3 className="text-[13px] leading-5 font-semibold">
                  {template.name}
                </h3>
                <p className="text-xs leading-5 text-ink-muted">
                  {template.description}
                </p>
              </div>
              <a
                className={buttonVariants({ size: 'sm' })}
                href={`#/sessions?template=${template.id}`}
              >
                Prepare {template.name}
                <ArrowUpRight />
              </a>
            </li>
          ))}
        </ul>
      </CardContent>
      <p className="border-t border-border-subtle pt-3 text-xs leading-5 text-ink-muted">
        Run instances:{' '}
        <a
          className="text-ink underline underline-offset-2"
          href={session ? `#/sessions?run=${session.run.run_id}` : '#/sessions'}
        >
          {session
            ? `Inspect run ${session.run.run_id}`
            : 'Open Sessions to inspect real runs'}
        </a>
        . Failed attempts remain with their run; preparing a template does not
        retry one.
      </p>
    </Card>
  )
}
