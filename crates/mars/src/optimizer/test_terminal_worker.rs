//! Test-only terminal worker identity and fixture-derived economics.
//!
//! Production code pins no model, runtime, or effort; tests that need a
//! deterministic synthetic terminal-worker prior use these constants together
//! with the staged seed-evidence fixture.

use super::error::OptimizerError;
use super::objective::{
    terminal_worker_routing_economics_from_document, TerminalWorkerEvidenceIdentity,
    TerminalWorkerRoutingEconomics,
};

pub(crate) const RUNTIME: &str = "grok";
pub(crate) const MODEL: &str = "grok-4.6";
pub(crate) const EFFORT: &str = "xhigh";
pub(crate) const EVIDENCE_OBSERVED_ON: &str = "2026-08-22";
pub(crate) const EVIDENCE_SOURCE_ID: &str = "optimizer-seed-grok-4-6-cost-quality-2026-08";

pub(crate) fn identity() -> TerminalWorkerEvidenceIdentity<'static> {
    TerminalWorkerEvidenceIdentity {
        runtime: RUNTIME,
        model: MODEL,
        effort: EFFORT,
        observed_on: EVIDENCE_OBSERVED_ON,
        source_id: EVIDENCE_SOURCE_ID,
    }
}

/// Economics derived from the (test) fixture seed evidence.
pub(crate) fn routing_economics() -> Result<Option<TerminalWorkerRoutingEconomics>, OptimizerError>
{
    let document = super::seed_evidence::load_shipped_seed_evidence()?;
    terminal_worker_routing_economics_from_document(&document, &identity())
}
