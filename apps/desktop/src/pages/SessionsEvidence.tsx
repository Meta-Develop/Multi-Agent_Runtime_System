import { TriangleAlert } from 'lucide-react'
import { Alert, AlertDescription } from '@/components/ui'
import type { SessionRun } from '@/lib/sessions'

const nextActions = {
  wait_for_native_status: 'Wait for native status, then refresh.',
  resume_finalization:
    'Safe finalization may be requested below; native admission is rechecked.',
  inspect_authenticated_checkpoint:
    'Inspect the authenticated checkpoint using operator tools. Do not retry Worker execution.',
  reconcile_external_side_effect:
    'Reconcile the external side effect using operator tools before further action.',
  inspect_final_report:
    'Inspect the authenticated final report and candidate evidence.',
}

export default function SessionsEvidence({ run }: { run: SessionRun }) {
  const evidence = run.mars.operator_evidence
  const denial = run.mars.resume_gate_denial
  return (
    <section
      className="mt-3 space-y-3 rounded-control border border-border-subtle bg-surface-raised px-3 py-3 text-sm leading-5"
      aria-label="Native operator evidence"
    >
      <p>
        Service progress: {run.state}.{' '}
        {run.freshness === 'saved_snapshot'
          ? 'Saved observation — refresh before acting.'
          : 'Observed status; completion and independent review are separate facts.'}
      </p>
      {!run.mars.available ? (
        <p>
          Native evidence unavailable. Service exit alone does not establish
          task success.
        </p>
      ) : evidence === undefined ? (
        <p>Operator evidence unsupported by this server.</p>
      ) : evidence === null ? (
        <p>Operator evidence unavailable from the installed native binary.</p>
      ) : (
        <>
          {evidence.weekly_quota_warnings?.map((warning) => (
            <Alert key={warning} variant="warn" role="status">
              <TriangleAlert />
              <AlertDescription>
                <p>
                  <strong>Warning</strong> {warning}
                </p>
              </AlertDescription>
            </Alert>
          ))}
          {evidence.truncated && (
            <Alert variant="warn">
              <TriangleAlert />
              <AlertDescription>
                Evidence is truncated. These rows are incomplete; no overall
                progress or review acceptance is inferred.
              </AlertDescription>
            </Alert>
          )}
          {evidence.progress === null ? (
            <p>Authenticated assignment progress unavailable.</p>
          ) : (
            <>
              <p>
                {evidence.progress.source === 'authenticated_checkpoint'
                  ? 'Authenticated checkpoint progress — completed means durable execution, not review acceptance.'
                  : 'Authenticated final report progress — native report statuses.'}
              </p>
              {evidence.progress.assignments.length === 0 ? (
                <p>No assignment rows in this observation.</p>
              ) : (
                <ul
                  aria-label="Assignment progress"
                  className="space-y-1 break-all font-mono text-xs"
                >
                  {evidence.progress.assignments.map((a) => (
                    <li key={a.assignment_id}>
                      {a.assignment_id}:{' '}
                      {a.checkpoint_state ??
                        a.report_status ??
                        'status unavailable'}
                    </li>
                  ))}
                </ul>
              )}
            </>
          )}
          <p>
            Independent role/lens verdicts are historical evidence and do not
            authorize application.
          </p>
          {evidence.independent_review.length === 0 ? (
            <p>
              No independent review rows in this observation; acceptance is
              unconfirmed.
            </p>
          ) : (
            <div className="table-frame">
              <table
                className="data-table"
                aria-label="Independent review verdicts"
              >
                <thead>
                  <tr>
                    <th>Assignment / auditor lens</th>
                    <th>Auditor execution</th>
                    <th>Qualified decision</th>
                  </tr>
                </thead>
                <tbody>
                  {evidence.independent_review.map((r, i) => (
                    <tr key={i}>
                      <td className="break-all pr-3">
                        {r.assignment_id}
                        <br />
                        {r.auditor_id}
                      </td>
                      <td className="pr-3">{r.status}</td>
                      <td>
                        {r.qualified
                          ? `Qualified ${r.outcome}`
                          : r.outcome === 'procedural_failure'
                            ? 'Unqualified — procedural failure'
                            : 'Unqualified — decision unavailable'}
                        {r.rejection_kind &&
                          `; ${r.rejection_kind.replaceAll('_', ' ')}`}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}
      {denial && (
        <Alert variant="warn">
          <TriangleAlert />
          <AlertDescription>
            Native refusal:{' '}
            {denial.reason.family === 'resume_checkpoint'
              ? denial.reason.denial.replaceAll('_', ' ')
              : 'ambiguous external side effect'}
            . Not retryable. {nextActions[denial.next_safe_operation]}
          </AlertDescription>
        </Alert>
      )}
      {!denial && run.mars.supported_next_action && (
        <p>
          Next safe operation: {nextActions[run.mars.supported_next_action]}
        </p>
      )}
    </section>
  )
}
