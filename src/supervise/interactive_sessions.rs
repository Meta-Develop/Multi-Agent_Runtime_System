//! Interactive terminal recovery never supplies scheduler completion evidence.

use crate::{
    execution_backend::{ManagedSessions, ReattachReport},
    orchestrator::RunId,
};
use anyhow::{ensure, Context, Result};
use std::path::Path;

/// Called by production supervisor resume paths before finalization or dispatch.
/// Recovery re-registers surviving workloads using their recorded endpoints,
/// even when the registry entry disappeared. It never launches a replacement.
pub(super) fn recover_before_resume(repo: &Path, run_id: &RunId) -> Result<()> {
    let report = ManagedSessions::recover_run(repo, run_id.as_str())
        .context("supervisor interactive-session recovery failed")?;
    require_operator_reconciliation(&report)
}

fn require_operator_reconciliation(report: &ReattachReport) -> Result<()> {
    let failures = report
        .failures()
        .map(|session| format!("{}: {:?}", session.agent_id, session.outcome))
        .collect::<Vec<_>>();
    ensure!(
        failures.is_empty(),
        "supervisor interactive-session recovery refused: {}",
        failures.join("; ")
    );
    // Exited/lost terminals are also pending: neither exit status nor captured
    // output proves that an assignment completed or its descendants stopped.
    // Explicit session stop retires the durable terminal record. Checkpoint
    // verification and normal acceptance still decide scheduler completion.
    ensure!(
        report.sessions.is_empty(),
        "supervisor resume requires operator reconciliation of interactive sessions [{}]; \
         inspect and explicitly stop each session before resuming; terminal output and exit \
         status are not assignment completion evidence",
        report
            .sessions
            .iter()
            .map(|session| session.agent_id.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::execution_backend::{ReattachOutcome, ReattachedSession};

    #[test]
    fn every_retained_terminal_requires_operator_reconciliation() {
        for outcome in [
            ReattachOutcome::AlreadyRegistered,
            ReattachOutcome::Reregistered,
            ReattachOutcome::Unmanaged,
            ReattachOutcome::Unrecorded,
            ReattachOutcome::Exited,
            ReattachOutcome::Lost,
        ] {
            let report = ReattachReport {
                sessions: vec![ReattachedSession {
                    agent_id: "interactive-worker".into(),
                    run_id: Some("run-1".into()),
                    pid: Some(42),
                    outcome,
                }],
            };
            let error = require_operator_reconciliation(&report).unwrap_err();
            assert!(error.to_string().contains("interactive-worker"));
            assert!(error
                .to_string()
                .contains("not assignment completion evidence"));
        }
        assert!(require_operator_reconciliation(&ReattachReport::default()).is_ok());
    }

    #[test]
    fn failed_recovery_never_advances_to_supervisor_continuation() {
        let report = ReattachReport {
            sessions: vec![ReattachedSession {
                agent_id: "interactive-worker".into(),
                run_id: Some("run-1".into()),
                pid: None,
                outcome: ReattachOutcome::Failed {
                    error: "workload incarnation changed".into(),
                },
            }],
        };
        let error = require_operator_reconciliation(&report).unwrap_err();
        assert!(error.to_string().contains("recovery refused"));
        assert!(error.to_string().contains("workload incarnation changed"));
    }

    #[test]
    fn resume_recovery_without_records_needs_no_terminal_endpoint() -> Result<()> {
        let directory = tempfile::tempdir()?;
        git2::Repository::init(directory.path())?;
        let repo = directory.path().canonicalize()?;
        recover_before_resume(&repo, &RunId::new("run-without-terminals")?)
    }
}
