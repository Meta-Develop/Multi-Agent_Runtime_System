//! Supervisor integration for the pure runtime/model/effort selector.
//!
//! The bridge is intentionally the only place where supervisor runtime state
//! is translated into selector input. The selector remains deterministic and
//! cannot inspect the host, clock, catalog, or supervisor plan directly.

use super::environment_observation::AccountObserveOutcomeKind;
use super::*;
use crate::objective_profile::ResolvedObjectiveProfile;
use crate::optimizer::action::{
    AgentRole as OptimizerRole, CanonicalEffort, ExecutionBudget, HedgeTopology, ModelAction,
    PlannerTopology, RestartMode, ReviewTopology, RuntimeModelId, TopologySpec, WorkerTopology,
};
use crate::optimizer::explanation::EscalationComparison;
use crate::optimizer::features::{FeatureValue, TaskFeatures};
use crate::optimizer::ids::{
    BackendId, CandidateId, CatalogVersion, FeatureId, ModelFamilyId, PolicyId, PolicyNodeId,
    ProviderId, RuntimeSlug, TimestampMillis, VerifierProfileId,
};
use crate::optimizer::online_router::{
    CheckpointRouter, RouterConfig, SafeContextualRouter, TailRiskObjective,
};
use crate::optimizer::policy::{PolicyGraph, PolicyNode};
use crate::optimizer::predictor::{feature_keys, HierarchicalPolicyPredictor};
use crate::optimizer::resources::ResourceVector;
use crate::optimizer::state::{DecisionHorizon, OptimizerState};
#[cfg(test)]
use crate::optimizer::switch_cost::SwitchCostEstimate;
use crate::optimizer::switch_cost::{SwitchCostModel, SwitchHysteresis, TransitionClass};
use crate::optimizer::telemetry::{
    CostClass, DecisionId, InvocationId, InvocationRecord, OptimizationRunId, PolicyExecutionId,
};
use crate::optimizer::trajectory::{TrajectoryEvent, TrajectoryObservation};
use crate::selection::{
    self, AuthorityRole, Boundedness, BudgetSignal, CandidateCapabilities, CandidateKey,
    CandidateSwitchCostEvidence, CatalogModel, ContextSize, DebugOverride, DecisionStatus,
    DynamicSignals, LiveOperationalObservations, ObjectiveProfileRef, OperatorConstraints,
    OutcomeRecord, ReasoningEffort as SelectorEffort, RiskLevel, RuntimeCatalog, RuntimePoolState,
    SelectionInput, SelectionProvenance, TaskHorizon, TaskProfile, TypedAxisObservation,
    TypedObservationKind,
};
#[cfg(target_os = "linux")]
use coding_agent_manager_lib::account_authority::{
    ModelsObservation, ObservationOutcome, ObservedModel, QuotaObservation,
};
#[cfg(any(target_os = "linux", all(target_os = "macos", test)))]
use coding_agent_manager_lib::{model::QuotaSnapshot, usage_ledger::LearnedBurnRate};
use std::path::Path;

#[path = "selection_preflight.rs"]
pub(super) mod selection_preflight;

#[path = "assignment_selection.rs"]
mod assignment_selection;
pub(super) use assignment_selection::AssignmentSelectionShapes;

/// Account observation is a Linux-only CAM type. Non-Linux keeps
/// `account_observation=None` and the advertised-catalog path.
#[cfg(target_os = "linux")]
pub(crate) type AccountObserveResult =
    coding_agent_manager_lib::account_authority::AccountObserveResult;
#[cfg(not(target_os = "linux"))]
#[derive(Clone, Debug)]
pub(crate) enum AccountObserveResult {}

const AUTOMATIC_SELECTION_TASK_CLASS: &str = "localized_code_change";
const JUDGMENT_SELECTION_TASK_CLASS: &str = "review_gate";
const CURSOR_CATALOG_EVIDENCE_GAP_MAX_BYTES: usize = 4 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
struct CursorCatalogEvidenceGap {
    message: String,
    observed_at_unix_millis: u64,
}

impl CursorCatalogEvidenceGap {
    fn from_error(error: &anyhow::Error, observed_at_unix_millis: u64) -> Self {
        let detail = format!("{error:#}");
        let detail = bounded_cursor_catalog_gap_detail(&detail);
        Self {
            message: format!("optional Cursor runtime model catalog observation failed: {detail}"),
            observed_at_unix_millis,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct AdvertisedCatalogSet {
    pub cursor: Option<crate::runtime_adapter::cursor::CursorAdvertisedCatalogObservation>,
    pub grok: Option<crate::runtime_adapter::grok::GrokAdvertisedCatalogObservation>,
    pub vibe: Option<crate::runtime_adapter::vibe::VibeAdvertisedCatalogObservation>,
    pub claude: Option<crate::runtime_adapter::claude::ClaudeAdvertisedCatalogObservation>,
    pub antigravity:
        Option<crate::runtime_adapter::antigravity::AntigravityAdvertisedCatalogObservation>,
    pub antigravity_usage: Option<crate::runtime_adapter::antigravity::AntigravityUsageObservation>,
    pub codex_usage: Option<crate::runtime_adapter::codex_usage::CodexUsageObservation>,
    pub claude_usage: Option<crate::runtime_adapter::claude::ClaudeUsageObservation>,
    pub vibe_usage: Option<crate::runtime_adapter::vibe::VibeUsageObservation>,
    cursor_evidence_gap: Option<CursorCatalogEvidenceGap>,
}

impl AdvertisedCatalogSet {
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn empty() -> Self {
        Self::default()
    }

    #[cfg(test)]
    pub(super) fn with_grok(
        observation: crate::runtime_adapter::grok::GrokAdvertisedCatalogObservation,
    ) -> Self {
        Self {
            grok: Some(observation),
            ..Self::default()
        }
    }
}

fn bounded_cursor_catalog_gap_detail(detail: &str) -> &str {
    if detail.len() <= CURSOR_CATALOG_EVIDENCE_GAP_MAX_BYTES {
        return detail;
    }
    let mut end = CURSOR_CATALOG_EVIDENCE_GAP_MAX_BYTES;
    while !detail.is_char_boundary(end) {
        end -= 1;
    }
    &detail[..end]
}

fn cursor_catalog_optional_unavailability(error: &anyhow::Error) -> bool {
    let text = format!("{error:#}").to_ascii_lowercase();
    text.contains("is missing")
        || text.contains("not found")
        || text.contains("no such file")
        || text.contains("timed out")
        || text.contains("cannot find")
        || text.contains("command failed with exit status")
}

#[cfg(test)]
const TEST_CURSOR_CATALOG_FIXTURE_ENV: &str = "MARS_TEST_CURSOR_CATALOG_FIXTURE";
#[cfg(test)]
const TEST_CURSOR_CATALOG_OBSERVED_AT_ENV: &str = "MARS_TEST_CURSOR_CATALOG_OBSERVED_AT";
#[cfg(test)]
const TEST_SELECTOR_TRIPLE_RUNNER_UP_MODEL: &str = "gpt-5.6-sol-selector-triple-runner-up";
#[cfg(test)]
const TEST_BELOW_FLOOR_REVIEW_AUDITOR_MODEL: &str = FRONTIER_PROFILE_MODEL;

#[cfg(test)]
thread_local! {
    static TEST_ADVERTISED_CATALOGS: RefCell<Option<AdvertisedCatalogSet>> = const {
        RefCell::new(None)
    };
    static TEST_SELECTOR_TRIPLE_RUNNER_UP_ENABLED: Cell<bool> = const { Cell::new(false) };
}

#[cfg(all(test, unix))]
pub(super) struct TestAdvertisedCatalogBindGuard {
    previous: Option<AdvertisedCatalogSet>,
}

#[cfg(all(test, unix))]
impl Drop for TestAdvertisedCatalogBindGuard {
    fn drop(&mut self) {
        TEST_ADVERTISED_CATALOGS.with(|slot| {
            *slot.borrow_mut() = self.previous.take();
        });
    }
}

#[cfg(all(test, unix))]
pub(super) fn bind_test_cursor_catalog_fixture(
    path: &Path,
) -> Result<TestAdvertisedCatalogBindGuard> {
    let advertised = observe_cursor_catalog_from_fixture(path)?;
    Ok(
        TEST_ADVERTISED_CATALOGS.with(|slot| TestAdvertisedCatalogBindGuard {
            previous: slot.borrow_mut().replace(advertised),
        }),
    )
}

#[cfg(all(test, target_os = "linux"))]
pub(super) struct TestSelectorTripleCatalogBindGuard {
    previous_runner_up_enabled: bool,
    _model_capability: InstalledModelCapabilityPolicy,
}

#[cfg(all(test, target_os = "linux"))]
impl Drop for TestSelectorTripleCatalogBindGuard {
    fn drop(&mut self) {
        TEST_SELECTOR_TRIPLE_RUNNER_UP_ENABLED.with(|enabled| {
            enabled.set(self.previous_runner_up_enabled);
        });
    }
}

#[cfg(all(test, target_os = "linux"))]
pub(super) fn bind_test_selector_triple_catalog(
) -> Result<(TestSelectorTripleCatalogBindGuard, RuntimeModelCatalog)> {
    let mut slugs = selection::built_in_prior_dataset()?
        .models
        .into_iter()
        .filter(|prior| prior.runtime == runtime_name(SupervisorRuntime::Codex))
        .filter(|prior| {
            crate::selection::runtime_model_policy::offered_by_codex_cli_0_162(&prior.model)
        })
        .map(|prior| prior.model)
        .collect::<BTreeSet<_>>();
    slugs.insert(TEST_SELECTOR_TRIPLE_RUNNER_UP_MODEL.to_string());
    let catalog = RuntimeModelCatalog::Codex(CodexRuntimeModelCatalog::from_slugs(slugs)?);
    let model_capability = install_test_fixture_models(&[(
        TEST_SELECTOR_TRIPLE_RUNNER_UP_MODEL,
        ModelCapabilityClass::CriticalJudgment,
    )])?;
    let previous_runner_up_enabled =
        TEST_SELECTOR_TRIPLE_RUNNER_UP_ENABLED.with(|enabled| enabled.replace(true));
    Ok((
        TestSelectorTripleCatalogBindGuard {
            previous_runner_up_enabled,
            _model_capability: model_capability,
        },
        catalog,
    ))
}

#[cfg(test)]
struct TestBelowFloorReviewAuditorBindGuard {
    _prior: super::prior_input::OperatorPriorDataGuard,
    _temp: tempfile::TempDir,
}

#[cfg(test)]
fn bind_test_below_floor_review_auditor() -> Result<(
    TestBelowFloorReviewAuditorBindGuard,
    CodexRuntimeModelCatalog,
)> {
    // The permitted slug is shared by all roles. Keep this negative capability
    // fixture thread-local so parallel Auditor tests retain their own baseline.
    let temp = tempfile::tempdir()?;
    git2::Repository::init(temp.path())?;
    let priors = selection::built_in_prior_dataset()?;
    let mut capabilities = default_model_capability_policy();
    capabilities
        .models
        .retain(|row| row.model == TEST_BELOW_FLOOR_REVIEW_AUDITOR_MODEL);
    capabilities.models[0].capability = ModelCapabilityClass::GeneralJudgment;
    std::fs::write(
        temp.path().join("prior.json"),
        serde_json::to_vec(&serde_json::json!({
            "schema_version": 1, "dataset_id": "below-floor-auditor-fixture",
            "revision": "below-floor-auditor-fixture-v1", "published_on": priors.published_on,
            "models": [], "capability_policy": capabilities,
        }))?,
    )?;
    let prior = super::prior_input::bind_operator_prior_data(temp.path(), "prior.json")?;
    let catalog = CodexRuntimeModelCatalog::from_slugs([TEST_BELOW_FLOOR_REVIEW_AUDITOR_MODEL])?;
    Ok((
        TestBelowFloorReviewAuditorBindGuard {
            _prior: prior,
            _temp: temp,
        },
        catalog,
    ))
}

/// Observe advertised runtime catalogs for supervisor launch.
///
/// Under `cargo test` this stays hermetic: it never resolves or starts a
/// third-party CLI. Production binaries screen live `cursor-agent models` and
/// `grok models` observations and retain a private evidence gap when the
/// optional Cursor catalog cannot be observed.
pub(super) fn advertised_catalogs_for_launch(repo: &Path) -> Result<AdvertisedCatalogSet> {
    #[cfg(target_os = "linux")]
    if super::scheduler::vm_cam_catalog_for_selection()?.is_some() {
        return Ok(AdvertisedCatalogSet::empty());
    }
    #[cfg(test)]
    {
        let _ = repo;
        advertised_catalogs_from_test_fixtures()
    }
    #[cfg(not(test))]
    {
        advertised_catalogs_from_live_runtimes(repo)
    }
}

#[cfg(test)]
fn advertised_catalogs_from_test_fixtures() -> Result<AdvertisedCatalogSet> {
    if let Some(advertised) = TEST_ADVERTISED_CATALOGS.with(|slot| slot.borrow().clone()) {
        return Ok(advertised);
    }
    let Some(path) = std::env::var_os(TEST_CURSOR_CATALOG_FIXTURE_ENV) else {
        return Ok(AdvertisedCatalogSet::empty());
    };
    observe_cursor_catalog_from_fixture(Path::new(&path))
}

#[cfg(test)]
fn observe_cursor_catalog_from_fixture(path: &Path) -> Result<AdvertisedCatalogSet> {
    let bytes = std::fs::read(path).with_context(|| {
        format!(
            "failed to read hermetic Cursor catalog fixture {}",
            path.display()
        )
    })?;
    if bytes.is_empty() {
        bail!(
            "hermetic Cursor catalog fixture {} is empty",
            path.display()
        );
    }
    let observed_at = std::env::var(TEST_CURSOR_CATALOG_OBSERVED_AT_ENV)
        .ok()
        .and_then(|value| value.parse().ok())
        .filter(|value| *value != 0)
        .unwrap_or(1_787_240_463_000);
    let observation = crate::runtime_adapter::cursor::discover_cursor_model_catalog(
        &HermeticCursorCatalogRunner::successful(&bytes),
        &crate::runtime_adapter::cursor::CursorCatalogCommandSpec::new("/workspace"),
        Some(observed_at),
    )?;
    Ok(AdvertisedCatalogSet {
        cursor: Some(observation),
        ..AdvertisedCatalogSet::default()
    })
}

#[cfg(not(test))]
fn advertised_catalogs_from_live_runtimes(repo: &Path) -> Result<AdvertisedCatalogSet> {
    let observed_at_unix_millis = cursor_catalog_observation_time()?;
    let cursor_binding =
        super::runtime_executables::catalog_program(repo, SupervisorRuntime::Cursor)?;
    let (cursor, cursor_evidence_gap) = if cursor_binding.as_ref().is_some_and(Option::is_none) {
        (None, None)
    } else {
        match observe_live_cursor_catalog(
            repo,
            observed_at_unix_millis,
            cursor_binding
                .as_ref()
                .and_then(|program| program.as_deref()),
        ) {
            Ok(observation) => (Some(observation), None),
            Err(error)
                if cursor_binding.is_none() && cursor_catalog_optional_unavailability(&error) =>
            {
                (
                    None,
                    Some(CursorCatalogEvidenceGap::from_error(
                        &error,
                        observed_at_unix_millis,
                    )),
                )
            }
            Err(error) => {
                return Err(error).context("live Cursor catalog observation failed closed");
            }
        }
    };
    let grok_binding = super::runtime_executables::catalog_program(repo, SupervisorRuntime::Grok)?;
    let grok_program = match &grok_binding {
        Some(Some(path)) => Some(path.as_os_str().to_os_string()),
        Some(None) => None,
        None => std::env::var_os("MARS_GROK_BIN"),
    };
    #[cfg(target_os = "linux")]
    let grok = if grok_binding.as_ref().is_some_and(Option::is_none) {
        None
    } else {
        static CATALOG_OPERATION: std::sync::atomic::AtomicU64 =
            std::sync::atomic::AtomicU64::new(0);
        let operation_id = format!(
            "grok-catalog-{}-{}-{}",
            std::process::id(),
            observed_at_unix_millis,
            CATALOG_OPERATION.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        );
        let mut lifecycle = None;
        let mut admission = crate::account_authority::selected_launch::LaunchAdmission {
            run_id: &operation_id,
            operation_id: &operation_id,
            deadline: std::time::Instant::now() + std::time::Duration::from_secs(30),
            handle: &mut lifecycle,
        };
        match crate::account_authority::grok::acquire_optional_grok_catalog_authority_with_admission(Some(&mut admission))? {
            Some(authority) => {
                authority.verify_binding_unchanged()?;
                let runner = crate::runtime_adapter::grok::BoundGrokCatalogCommandRunner::with_authority(&authority)?;
                let observed = observe_optional_live_grok_catalog(
                    &runner,
                    repo,
                    observed_at_unix_millis,
                    grok_program.as_deref(),
                )?;
                authority.verify_binding_unchanged()?;
                observed
            }
            None if grok_program.is_none() => None,
            None => bail!(
                "live Grok catalog requires a complete Coding Agent Manager selected grok-cli account"
            ),
        }
    };
    #[cfg(not(target_os = "linux"))]
    let grok = if grok_binding.as_ref().is_some_and(Option::is_none) {
        None
    } else {
        observe_optional_live_grok_catalog(
            &crate::runtime_adapter::grok::ScreenedGrokCatalogCommandRunner,
            repo,
            observed_at_unix_millis,
            grok_program.as_deref(),
        )?
    };
    let vibe_binding = super::runtime_executables::catalog_program(repo, SupervisorRuntime::Vibe)?;
    let (vibe, vibe_usage) = if vibe_binding.as_ref().is_some_and(Option::is_none) {
        (None, None)
    } else {
        (
            observe_optional_live_vibe_catalog(observed_at_unix_millis),
            observe_optional_live_vibe_usage(observed_at_unix_millis),
        )
    };
    let claude_binding =
        super::runtime_executables::catalog_program(repo, SupervisorRuntime::ClaudeCode)?;
    let (claude, claude_usage) = if claude_binding.as_ref().is_some_and(Option::is_none) {
        (None, None)
    } else {
        (
            observe_optional_live_claude_catalog(observed_at_unix_millis),
            observe_optional_live_claude_usage(observed_at_unix_millis),
        )
    };
    let codex_binding =
        super::runtime_executables::catalog_program(repo, SupervisorRuntime::Codex)?;
    let codex_usage = if codex_binding.as_ref().is_some_and(Option::is_none) {
        None
    } else {
        observe_optional_live_codex_usage(
            repo,
            observed_at_unix_millis,
            codex_binding
                .as_ref()
                .and_then(|program| program.as_deref()),
        )
    };
    let antigravity_binding =
        super::runtime_executables::catalog_program(repo, SupervisorRuntime::Antigravity)?;
    let (antigravity, antigravity_usage) =
        if antigravity_binding.as_ref().is_some_and(Option::is_none) {
            (None, None)
        } else {
            let explicit_program = antigravity_binding
                .as_ref()
                .and_then(|program| program.as_deref());
            let catalog = observe_optional_live_antigravity_catalog(
                repo,
                observed_at_unix_millis,
                explicit_program,
            );
            let usage = observe_optional_live_antigravity_usage(
                repo,
                observed_at_unix_millis,
                explicit_program,
            );
            (catalog, usage)
        };
    Ok(AdvertisedCatalogSet {
        cursor,
        grok,
        vibe,
        claude,
        antigravity,
        antigravity_usage,
        codex_usage,
        claude_usage,
        vibe_usage,
        cursor_evidence_gap,
    })
}

#[cfg(not(test))]
fn observe_optional_live_vibe_usage(
    observed_at_unix_millis: u64,
) -> Option<crate::runtime_adapter::vibe::VibeUsageObservation> {
    let vibe_home = crate::runtime_adapter::vibe::resolve_vibe_home()?;
    crate::runtime_adapter::vibe::discover_vibe_live_usage_from_home(
        &vibe_home,
        observed_at_unix_millis,
    )
    .ok()
    .flatten()
}

#[cfg(not(test))]
fn observe_optional_live_claude_usage(
    observed_at_unix_millis: u64,
) -> Option<crate::runtime_adapter::claude::ClaudeUsageObservation> {
    let config_dir = crate::runtime_adapter::claude::resolve_claude_config_dir()?;
    crate::runtime_adapter::claude::discover_claude_live_usage_from_config_dir(
        &config_dir,
        observed_at_unix_millis,
    )
    .ok()
    .flatten()
}

#[cfg(not(test))]
fn observe_optional_live_codex_usage(
    repo: &Path,
    observed_at_unix_millis: u64,
    explicit_program: Option<&Path>,
) -> Option<crate::runtime_adapter::codex_usage::CodexUsageObservation> {
    let program = match explicit_program {
        Some(program) => program.to_path_buf(),
        None => std::env::var_os("MARS_CODEX_BIN")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::PathBuf::from("codex")),
    };
    crate::runtime_adapter::codex_usage::discover_codex_live_usage(
        &program,
        repo,
        observed_at_unix_millis,
    )
    .ok()
    .flatten()
}

#[cfg(not(test))]
fn observe_optional_live_vibe_catalog(
    observed_at_unix_millis: u64,
) -> Option<crate::runtime_adapter::vibe::VibeAdvertisedCatalogObservation> {
    let vibe_home = crate::runtime_adapter::vibe::resolve_vibe_home()?;
    crate::runtime_adapter::vibe::discover_vibe_model_catalog_from_home(
        &vibe_home,
        observed_at_unix_millis,
    )
    .ok()
    .flatten()
}

/// Both the ambient cache and a managed model observation can advertise Claude.
/// Filter them together once, before freezing live inputs for selection and retries.
pub(super) fn admit_live_secondary_claude(
    primary: SupervisorRuntime,
    child_timeout_seconds: u64,
    advertised: &mut AdvertisedCatalogSet,
    accounts: &mut Vec<(SupervisorRuntime, AccountObserveResult)>,
    ready: impl FnOnce(u64) -> bool,
) {
    let claude = SupervisorRuntime::ClaudeCode;
    if primary == claude
        || (advertised.claude.is_none()
            && advertised.claude_usage.is_none()
            && !accounts.iter().any(|(runtime, _)| *runtime == claude))
    {
        return;
    }
    let deadline = crate::execution_backend::unix_millis()
        .ok()
        .and_then(|now| now.checked_add(child_timeout_seconds.checked_mul(1_000)?));
    if !deadline.is_some_and(ready) {
        advertised.claude = None;
        advertised.claude_usage = None;
        accounts.retain(|(runtime, _)| *runtime != claude);
    }
}

#[cfg(not(test))]
fn observe_optional_live_claude_catalog(
    observed_at_unix_millis: u64,
) -> Option<crate::runtime_adapter::claude::ClaudeAdvertisedCatalogObservation> {
    let config_dir = crate::runtime_adapter::claude::resolve_claude_config_dir()?;
    crate::runtime_adapter::claude::discover_claude_model_catalog_from_config_dir(
        &config_dir,
        observed_at_unix_millis,
    )
    .ok()
    .flatten()
}

#[cfg(not(test))]
fn observe_optional_live_antigravity_catalog(
    repo: &Path,
    observed_at_unix_millis: u64,
    explicit_program: Option<&Path>,
) -> Option<crate::runtime_adapter::antigravity::AntigravityAdvertisedCatalogObservation> {
    let mut spec = crate::runtime_adapter::antigravity::AntigravityCatalogCommandSpec::new(repo);
    if let Some(program) = explicit_program {
        spec = spec.with_program(program);
    } else if let Some(program) = std::env::var_os("MARS_ANTIGRAVITY_BIN") {
        spec = spec.with_program(program);
    }
    crate::runtime_adapter::antigravity::discover_antigravity_model_catalog(
        &ScreenedAntigravityCatalogRunner { repo },
        &spec,
        Some(observed_at_unix_millis),
    )
    .ok()
}

#[cfg(not(test))]
fn observe_optional_live_antigravity_usage(
    repo: &Path,
    observed_at_unix_millis: u64,
    explicit_program: Option<&Path>,
) -> Option<crate::runtime_adapter::antigravity::AntigravityUsageObservation> {
    let mut spec =
        crate::runtime_adapter::antigravity::AntigravityCatalogCommandSpec::new_usage(repo);
    if let Some(program) = explicit_program {
        spec = spec.with_program(program);
    } else if let Some(program) = std::env::var_os("MARS_ANTIGRAVITY_BIN") {
        spec = spec.with_program(program);
    }
    crate::runtime_adapter::antigravity::discover_antigravity_usage(
        &ScreenedAntigravityCatalogRunner { repo },
        &spec,
        Some(observed_at_unix_millis),
    )
    .ok()
}

fn observe_optional_live_grok_catalog(
    runner: &dyn crate::runtime_adapter::grok::GrokCatalogCommandRunner,
    repo: &Path,
    observed_at_unix_millis: u64,
    program_override: Option<&std::ffi::OsStr>,
) -> Result<Option<crate::runtime_adapter::grok::GrokAdvertisedCatalogObservation>> {
    match observe_grok_catalog(runner, repo, observed_at_unix_millis, program_override) {
        Ok(observation) => Ok(Some(observation)),
        Err(error)
            if program_override.is_none()
                && grok_catalog_is_omittable_implicit_unavailability(&error) =>
        {
            Ok(None)
        }
        Err(error) => Err(error).context("live Grok catalog observation failed closed"),
    }
}

fn observe_grok_catalog(
    runner: &dyn crate::runtime_adapter::grok::GrokCatalogCommandRunner,
    repo: &Path,
    observed_at_unix_millis: u64,
    program_override: Option<&std::ffi::OsStr>,
) -> Result<crate::runtime_adapter::grok::GrokAdvertisedCatalogObservation> {
    let mut spec = crate::runtime_adapter::grok::GrokCatalogCommandSpec::new(repo);
    if let Some(program) = program_override {
        spec = spec.with_program(crate::runtime_adapter::grok::explicit_grok_executable(
            program,
        )?);
    }
    crate::runtime_adapter::grok::discover_grok_model_catalog(
        runner,
        &spec,
        Some(observed_at_unix_millis),
    )
}

fn grok_catalog_is_omittable_implicit_unavailability(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        let message = cause.to_string();
        message == "Grok authentication source auth.json is missing"
            || message == "Grok authentication source auth.json is unavailable"
            || message == "Grok runtime model catalog has an invalid header"
            || ((message.starts_with("Grok catalog executable '")
                || message.starts_with("Grok executable '"))
                && message.ends_with("' is missing"))
    })
}

#[cfg(not(test))]
fn observe_live_cursor_catalog(
    repo: &Path,
    observed_at_unix_millis: u64,
    explicit_program: Option<&Path>,
) -> Result<crate::runtime_adapter::cursor::CursorAdvertisedCatalogObservation> {
    let mut spec = crate::runtime_adapter::cursor::CursorCatalogCommandSpec::new(repo);
    if let Some(program) = explicit_program {
        spec = spec.with_program(program);
    } else if let Some(program) = std::env::var_os("MARS_CURSOR_BIN") {
        spec = spec.with_program(program);
    }
    spec = apply_cursor_catalog_env_setting(spec, std::env::var("MARS_CURSOR_ENV"))?;
    crate::runtime_adapter::cursor::discover_cursor_model_catalog(
        &ScreenedCursorCatalogRunner { repo },
        &spec,
        Some(observed_at_unix_millis),
    )
}

fn apply_cursor_catalog_env_setting(
    spec: crate::runtime_adapter::cursor::CursorCatalogCommandSpec,
    setting: std::result::Result<String, std::env::VarError>,
) -> Result<crate::runtime_adapter::cursor::CursorCatalogCommandSpec> {
    match setting {
        Ok(raw_names) => spec.with_screened_env_passthrough(&raw_names),
        Err(std::env::VarError::NotPresent | std::env::VarError::NotUnicode(_)) => Ok(spec),
    }
}

#[cfg(not(test))]
fn cursor_catalog_observation_time() -> Result<u64> {
    let observed_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("Cursor catalog observation time is before UNIX_EPOCH")?
        .as_millis();
    let observed_at = u64::try_from(observed_at)
        .context("Cursor catalog observation time does not fit u64 millis")?;
    Ok(observed_at.max(1))
}

#[cfg(test)]
struct HermeticCursorCatalogRunner {
    output: crate::runtime_adapter::cursor::CursorCatalogCommandOutput,
}

#[cfg(test)]
impl HermeticCursorCatalogRunner {
    fn successful(stdout: &[u8]) -> Self {
        Self {
            output: crate::runtime_adapter::cursor::CursorCatalogCommandOutput {
                status: Some(0),
                stdout: stdout.to_vec(),
                stderr: Vec::new(),
                stdout_truncated: false,
                stderr_truncated: false,
                timed_out: false,
                process_tree: ProcessTreeEvidence::VerifiedEmpty(
                    crate::process_runner::ContainmentBackend::DirectChild,
                ),
                side_effects: SideEffectConfinementEvidence::Verified(
                    crate::process_runner::SideEffectConfinementProfileKind::TrustedFixedNetwork,
                ),
            },
        }
    }
}

#[cfg(test)]
impl crate::runtime_adapter::cursor::CursorCatalogCommandRunner for HermeticCursorCatalogRunner {
    fn run(
        &self,
        _spec: &crate::runtime_adapter::cursor::CursorCatalogCommandSpec,
    ) -> Result<crate::runtime_adapter::cursor::CursorCatalogCommandOutput> {
        Ok(self.output.clone())
    }
}

#[cfg(not(test))]
struct ScreenedCursorCatalogRunner<'a> {
    repo: &'a Path,
}

#[cfg(not(test))]
impl crate::runtime_adapter::cursor::CursorCatalogCommandRunner
    for ScreenedCursorCatalogRunner<'_>
{
    fn run(
        &self,
        spec: &crate::runtime_adapter::cursor::CursorCatalogCommandSpec,
    ) -> Result<crate::runtime_adapter::cursor::CursorCatalogCommandOutput> {
        let search_path = std::env::var_os("PATH");
        let program = resolve_cursor_catalog_program(spec.program(), search_path.as_deref())?;
        let program_parent = program.parent().with_context(|| {
            format!(
                "Cursor catalog executable has no parent: {}",
                program.display()
            )
        })?;
        let environment = cursor_catalog_process_environment(spec);
        let process_spec = ProcessSpec::direct(
            "Cursor runtime model catalog",
            &program,
            spec.args().iter().cloned(),
            spec.current_dir(),
            spec.capture_limit_bytes(),
        )
        .with_environment(EnvironmentMode::ClearAndSet(environment))
        .with_stdin(StdinMode::Null)
        .with_timeout(Some(spec.timeout()))
        .with_absolute_deadline(std::time::Instant::now() + spec.timeout())
        .with_private_runtime_home(true)
        .with_side_effect_confinement(SideEffectConfinementProfile::TrustedFixedNetwork(
            crate::process_runner::TrustedFixedNetworkProfile::read_write(self.repo)
                .with_visible_read_only_root(program_parent),
        ));
        let output = run_process(process_spec)
            .context("Cursor runtime model catalog process failed before verified evidence")?;
        Ok(crate::runtime_adapter::cursor::CursorCatalogCommandOutput {
            status: output.status.and_then(|status| status.code()),
            stdout: output.stdout.as_bytes().to_vec(),
            stderr: output.stderr.as_bytes().to_vec(),
            stdout_truncated: output.stdout.is_truncated(),
            stderr_truncated: output.stderr.is_truncated(),
            timed_out: output.timed_out,
            process_tree: output.process_tree,
            side_effects: output.side_effects,
        })
    }
}

#[cfg(not(test))]
fn optional_cli_catalog_environment(
    program: &Path,
    extra: &BTreeMap<String, String>,
    allow_env_vars: &[&str],
) -> BTreeMap<String, String> {
    let mut path_entries = Vec::new();
    if let Some(parent) = program.parent() {
        if !parent.as_os_str().is_empty() {
            path_entries.push(parent.to_path_buf());
        }
    }
    if let Some(existing) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&existing) {
            if dir.is_absolute() && !path_entries.contains(&dir) {
                path_entries.push(dir);
            }
        }
    }
    let path_value = std::env::join_paths(&path_entries)
        .ok()
        .and_then(|joined| joined.into_string().ok())
        .unwrap_or_else(|| "/run/current-system/sw/bin:/usr/bin:/bin".to_string());
    let mut env = BTreeMap::from([("PATH".to_string(), path_value)]);
    for key in allow_env_vars {
        if let Ok(value) = std::env::var(key) {
            if !value.is_empty() {
                env.insert((*key).to_string(), value);
            }
        }
    }
    env.extend(extra.clone());
    env
}

#[cfg(not(test))]
struct ScreenedAntigravityCatalogRunner<'a> {
    repo: &'a Path,
}

#[cfg(not(test))]
impl crate::runtime_adapter::antigravity::AntigravityCatalogCommandRunner
    for ScreenedAntigravityCatalogRunner<'_>
{
    fn run(
        &self,
        spec: &crate::runtime_adapter::antigravity::AntigravityCatalogCommandSpec,
    ) -> Result<crate::runtime_adapter::antigravity::AntigravityCatalogCommandOutput> {
        let search_path = std::env::var_os("PATH");
        let program = resolve_cursor_catalog_program(spec.program(), search_path.as_deref())?;
        let program_parent = program.parent().with_context(|| {
            format!(
                "Antigravity catalog executable has no parent: {}",
                program.display()
            )
        })?;
        #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
        let mut environment = optional_cli_catalog_environment(
            &program,
            spec.environment(),
            &["HOME", "SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS"],
        );
        #[cfg(target_os = "linux")]
        environment
            .entry("SSH_CONNECTION".to_string())
            .or_insert_with(|| "1".to_string());
        let process_spec = ProcessSpec::direct(
            "Antigravity runtime model catalog",
            &program,
            spec.args().iter().cloned(),
            spec.current_dir(),
            spec.capture_limit_bytes(),
        )
        .with_environment(EnvironmentMode::ClearAndSet(environment))
        .with_stdin(StdinMode::Null)
        .with_timeout(Some(spec.timeout()))
        .with_absolute_deadline(std::time::Instant::now() + spec.timeout())
        .with_private_runtime_home(false)
        .with_side_effect_confinement(SideEffectConfinementProfile::TrustedFixedNetwork(
            crate::process_runner::TrustedFixedNetworkProfile::read_write(self.repo)
                .with_visible_read_only_root(program_parent),
        ));
        let output = run_process(process_spec)
            .context("Antigravity runtime model catalog process failed before verified evidence")?;
        Ok(
            crate::runtime_adapter::antigravity::AntigravityCatalogCommandOutput {
                status: output.status.and_then(|status| status.code()),
                stdout: output.stdout.as_bytes().to_vec(),
                stderr: output.stderr.as_bytes().to_vec(),
                stdout_truncated: output.stdout.is_truncated(),
                stderr_truncated: output.stderr.is_truncated(),
                timed_out: output.timed_out,
                process_tree: output.process_tree,
                side_effects: output.side_effects,
            },
        )
    }
}

fn cursor_catalog_process_environment(
    spec: &crate::runtime_adapter::cursor::CursorCatalogCommandSpec,
) -> BTreeMap<String, String> {
    let mut environment = BTreeMap::from([(
        "PATH".to_string(),
        "/run/current-system/sw/bin:/usr/bin:/bin".to_string(),
    )]);
    environment.extend(spec.environment().clone());
    environment
}

fn resolve_cursor_catalog_program(
    program: &Path,
    search_path: Option<&std::ffi::OsStr>,
) -> Result<PathBuf> {
    if program.as_os_str().is_empty() {
        bail!("Cursor catalog binary is missing");
    }
    let candidate = if program.components().count() > 1 {
        if program.is_file() {
            Ok(program.to_path_buf())
        } else {
            bail!("Cursor catalog binary '{}' is missing", program.display());
        }
    } else {
        search_path
            .into_iter()
            .flat_map(std::env::split_paths)
            .map(|dir| dir.join(program))
            .find(|candidate| candidate.is_file())
            .with_context(|| format!("Cursor catalog binary '{}' is missing", program.display()))
    }?;
    let canonical = std::fs::canonicalize(&candidate).with_context(|| {
        format!(
            "failed to canonicalize Cursor catalog binary '{}'",
            candidate.display()
        )
    })?;
    if !canonical.is_file() {
        bail!(
            "canonical Cursor catalog binary '{}' is not a file",
            canonical.display()
        );
    }
    Ok(canonical)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SupervisorSelectionMode {
    Automatic,
    DebugOverride,
    LegacyFake,
    LegacyNonpublishableSimulation,
}

pub(super) fn uses_legacy_nonpublishable_explicit_selection(
    execution_runtime: SupervisorExecutionRuntime,
    _plan: &SupervisorPlan,
) -> bool {
    execution_runtime == SupervisorExecutionRuntime::NonpublishableSimulation
}

#[derive(Debug, Clone)]
pub(super) struct SupervisorSelectionResolution {
    pub(super) mode: SupervisorSelectionMode,
    pub(super) decisions: Vec<SupervisorSelectionEvent>,
    pub(super) automatic_state: Option<SupervisorAutomaticSelectionState>,
    pub(super) selection_preflight_failure: Option<SupervisorSelectionPreflightFailure>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SupervisorSelectionPreflightFailureKind {
    FailClosed,
    ActiveRuntimeMismatch,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SupervisorSelectionPreflightFailure {
    pub(super) role: AgentRole,
    pub(super) kind: SupervisorSelectionPreflightFailureKind,
    pub(super) message: String,
}

#[derive(Debug, Clone)]
pub(super) struct SupervisorAutomaticSelectionState {
    decisions: BTreeMap<AgentRole, SelectionProvenance>,
    base_forbidden_runtimes: BTreeMap<AgentRole, BTreeSet<String>>,
    base_pools: BTreeMap<AgentRole, Vec<RuntimePoolState>>,
    admission: Option<SupervisorAdmissionPolicyInput>,
    planning_researcher_assignments: BTreeSet<String>,
    planning_worker_assignments: BTreeSet<String>,
    unmanaged_child_orchestrator_assignments: BTreeSet<String>,
    assignment_shapes: AssignmentSelectionShapes,
    history: Option<FrozenOutcomeHistory>,
    advertised: AdvertisedCatalogSet,
    quota_context: Option<LiveQuotaSelectionContext>,
    quota_ledger: Option<RunBudgetLedger>,
    account_observation: Option<AccountObserveResult>,
    account_observations: Vec<(SupervisorRuntime, AccountObserveResult)>,
    accepted_task_cost_observations: Vec<selection::AcceptedTaskCostObservation>,
    this_run_outcomes: Vec<OutcomeRecord>,
    this_run_exclusions: Vec<String>,
    primary_runtime: Option<SupervisorRuntime>,
    automatic_default_review_lenses: bool,
}

impl PartialEq for SupervisorAutomaticSelectionState {
    fn eq(&self, other: &Self) -> bool {
        self.decisions == other.decisions
            && self.base_forbidden_runtimes == other.base_forbidden_runtimes
            && self.base_pools == other.base_pools
            && self.admission == other.admission
            && self.planning_researcher_assignments == other.planning_researcher_assignments
            && self.planning_worker_assignments == other.planning_worker_assignments
            && self.unmanaged_child_orchestrator_assignments
                == other.unmanaged_child_orchestrator_assignments
            && self.assignment_shapes == other.assignment_shapes
            && self.history == other.history
            && self.advertised == other.advertised
            && self.quota_context == other.quota_context
            && self.accepted_task_cost_observations == other.accepted_task_cost_observations
            && self.this_run_outcomes == other.this_run_outcomes
            && self.this_run_exclusions == other.this_run_exclusions
            && self.primary_runtime == other.primary_runtime
            && self.automatic_default_review_lenses == other.automatic_default_review_lenses
    }
}

impl Eq for SupervisorAutomaticSelectionState {}

#[derive(Debug, Clone)]
pub(super) struct TypedSelectorEnvironmentRejection {
    pub(super) role: AgentRole,
    pub(super) rejection: selection::EnvironmentRejectionState,
}

#[derive(Debug, Clone)]
pub(super) struct SupervisorReselection {
    pub(super) overrides: BTreeMap<AgentRole, RoleModelSelection>,
    pub(super) runtime_overrides: BTreeMap<AgentRole, SupervisorRuntime>,
    pub(super) decisions: Vec<(AgentRole, SelectionProvenance)>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct SupervisorExecutableSelectionBindings {
    pub(super) model_overrides: BTreeMap<AgentRole, RoleModelSelection>,
    pub(super) runtime_overrides: BTreeMap<AgentRole, SupervisorRuntime>,
}

/// Executable, authority-checked selection for one non-delegating review auditor.
///
/// The full selector provenance remains attached so inbox callers can retain the
/// same catalog, objective-profile, candidate-set, and scoring evidence that
/// authorized the exact runtime/model/effort triple.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) struct ExecutableReviewAuditorSelection {
    pub(crate) candidate: CandidateKey,
    pub(crate) authority: PhaseModelPolicyDecision,
    pub(crate) provenance: SelectionProvenance,
}

impl RuntimeModelCatalog {
    /// Select one executable `ReviewAuditor` directly from this runtime catalog.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn select_executable_review_auditor(
        &self,
        runtime: SupervisorRuntime,
    ) -> Result<ExecutableReviewAuditorSelection> {
        select_executable_review_auditor_from_catalogs(&[(runtime, self.clone())])
    }
}

impl CodexRuntimeModelCatalog {
    /// Invoke the shared bridge without importing its private module path.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn select_executable_review_auditor(
        &self,
    ) -> Result<ExecutableReviewAuditorSelection> {
        select_executable_review_auditor(self)
    }
}

/// Selection input for one read-only launch that has no supervisor plan, built
/// only from the supplied live runtime catalogs.
fn live_catalog_selection_input(
    role: AgentRole,
    selector: &str,
    catalogs: &[(SupervisorRuntime, RuntimeModelCatalog)],
    admission_provenance: &str,
) -> Result<SelectionInput> {
    if catalogs.is_empty() {
        bail!("{selector} selector requires at least one live runtime catalog");
    }
    let task = task_profile_for_role(role);
    let priors = selector_priors_with_terminal_worker_economics()?;
    let mut runtime_catalogs = Vec::with_capacity(catalogs.len());
    let mut pools = Vec::with_capacity(catalogs.len());
    let mut allowed_runtimes = BTreeSet::new();
    for (runtime, catalog) in catalogs {
        let runtime_id = runtime_name(*runtime);
        if !allowed_runtimes.insert(runtime_id.to_string()) {
            bail!("{selector} selector received duplicate runtime catalog '{runtime_id}'");
        }
        let runtime_catalog = runtime_catalog_from_priors(runtime_id, catalog, &task, &priors)?;
        let catalog_revision = runtime_catalog.revision.clone();
        runtime_catalogs.push(runtime_catalog);
        pools.push(RuntimePoolState {
            account_id: None,
            runtime: runtime_id.to_string(),
            admission_open: true,
            pool_reference: None,
            pool_kind: None,
            entitlement_bounded: true,
            entitlement_capacity_units: 1,
            entitlement_remaining_units: 1,
            pool_pressure_basis_points: 0,
            reset_remaining_basis_points: None,
            expected_burn_before_reset_basis_points: None,
            observed_consumption_units: 0,
            marginal_cost_microunits: 0,
            exhausted: false,
            exhaustion_behavior: None,
            authorized_alternatives: Vec::new(),
            observation_revision: catalog_revision,
            observation_source: None,
            admission_provenance: admission_provenance.to_string(),
            failover_provenance: None,
        });
    }
    let (calibration_name, calibration_version) = priors
        .objective_profiles
        .first()
        .map(|calibration| (calibration.name.clone(), calibration.version))
        .context("built-in selector data has no objective profile")?;
    let mut input = SelectionInput {
        task,
        assignment_shape_identity: None,
        catalogs: runtime_catalogs,
        pools,
        quota_source: None,
        constraints: OperatorConstraints {
            allowed_runtimes,
            allowed_models: BTreeSet::new(),
            forbidden_runtimes: BTreeSet::new(),
            forbidden_models: BTreeSet::new(),
            forbidden_candidates: BTreeSet::new(),
            allow_debug_override: false,
        },
        priors,
        objective_profile: ObjectiveProfileRef {
            name: calibration_name,
            version: calibration_version,
            expected_digest: None,
        },
        resolved_objective_profile: crate::objective_profile::default_resolved_objective_profile()
            .with_context(|| format!("resolve {selector} objective profile"))?,
        outcomes: Vec::new(),
        signals: DynamicSignals {
            retry_count: 0,
            budget_signal: BudgetSignal::Continue,
            previous_choice: None,
            prior_failed_choices: Vec::new(),
            previous_catalog_digest: None,
            environment_rejections: Vec::new(),
            review_author_runtime: None,
            accepted_task_cost_context: None,
            accepted_task_cost_observations: Vec::new(),
        },
        debug_override: None,
        operational_observations: None,
    };
    input.operational_observations = Some(live_operational_observations(&input));
    Ok(input)
}

/// Select one executable `ReviewAuditor` across one or more live runtime catalogs.
///
/// This is deliberately independent of supervisor-plan authority and runtime
/// vendor: it admits a single read-only auditor across any supplied runtime
/// catalogs, requests only `ReviewAuditor` authority, and never constructs a
/// supervisor or delegating role binding. Empty or duplicate runtime sets,
/// unknown, unavailable, measured-ineligible, below-`CriticalJudgment`, and
/// below-xhigh candidates all fail closed before an executable selection is
/// returned.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn select_executable_review_auditor_from_catalogs(
    catalogs: &[(SupervisorRuntime, RuntimeModelCatalog)],
) -> Result<ExecutableReviewAuditorSelection> {
    let input = live_catalog_selection_input(
        AgentRole::Auditor,
        "critical ReviewAuditor",
        catalogs,
        "crate-internal launch adapter admits one non-delegating read-only review auditor",
    )?;

    let provenance = select_with_live_switch_cost(&input)
        .map_err(|error| anyhow!("critical ReviewAuditor selector rejected its input: {error}"))?;
    if provenance.status != DecisionStatus::Selected {
        bail!(
            "critical ReviewAuditor selector failed closed against the supplied live catalog: {}",
            selection_refusal_message(&provenance, AgentRole::Auditor)
        );
    }
    if provenance.normalized_task.authority_role != AuthorityRole::ReviewAuditor {
        bail!("critical ReviewAuditor selector returned mismatched authority provenance");
    }
    let choice = provenance
        .choice
        .as_ref()
        .context("critical ReviewAuditor selector reported selected status without a choice")?;
    let chosen_runtime = runtime_from_name(&choice.candidate.runtime).with_context(|| {
        format!(
            "critical ReviewAuditor selector returned unknown runtime '{}'",
            choice.candidate.runtime
        )
    })?;
    let Some((_, chosen_catalog)) = catalogs
        .iter()
        .find(|(runtime, _)| *runtime == chosen_runtime)
    else {
        bail!(
            "critical ReviewAuditor selector returned runtime '{}' absent from the supplied live catalogs",
            choice.candidate.runtime
        );
    };
    if chosen_catalog.availability(Some(&choice.candidate.model), chosen_runtime)?
        != RoleModelAvailability::Available
    {
        bail!(
            "critical ReviewAuditor selector returned a runtime/model pair absent from the supplied live catalog"
        );
    }
    if choice.candidate.effort < SelectorEffort::Xhigh {
        bail!(
            "critical ReviewAuditor selector returned effort '{}' below the xhigh execution floor",
            selector_effort_as_str(choice.candidate.effort)
        );
    }
    validate_known_judgment_role_model(AgentRole::Auditor, Some(&choice.candidate.model))
        .with_context(|| {
            format!(
                "selected model '{}' cannot receive ReviewAuditor authority",
                choice.candidate.model
            )
        })?;
    let capability = trusted_model_capability(&choice.candidate.model).with_context(|| {
        format!(
            "selected ReviewAuditor model '{}' lost its trusted capability evidence",
            choice.candidate.model
        )
    })?;
    let authority = validate_phase_model_binding(
        AgentRole::Auditor,
        OrchestrationPhase::Audit,
        None,
        capability,
    )
    .with_context(|| {
        format!(
            "selected model '{}' is below the CriticalJudgment ReviewAuditor floor",
            choice.candidate.model
        )
    })?;
    let candidate = choice.candidate.clone();
    Ok(ExecutableReviewAuditorSelection {
        candidate,
        authority,
        provenance,
    })
}

/// Exact model and effort that one read-only Codex `Researcher` may launch with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ExecutableResearcherSelection {
    pub(super) model: String,
    pub(super) effort: String,
}

/// Select one executable `Researcher` from a live Codex catalog under the
/// repository routing policy.
///
/// This serves the planner turn that runs before a plan exists, so the routing
/// features stay unassessed lower bounds. Unknown, unavailable, prohibited and
/// below-`GeneralJudgment` candidates all fail closed. So do efforts that the
/// catalog does not list for a model whose efforts it lists.
///
/// The caller must bind `routing_policy` first and keep that guard alive through
/// launch: the selected candidate is sealed under it as the only `Researcher`
/// launch authorization.
pub(super) fn select_executable_researcher_codex(
    catalog: &CodexRuntimeModelCatalog,
    routing_policy: &crate::selection::routing_policy::FrozenRoutingPolicy,
) -> Result<ExecutableResearcherSelection> {
    if crate::selection::routing_policy::current_routing_policy().as_ref() != Some(routing_policy) {
        bail!("Codex Researcher selection requires the caller's matching frozen routing policy");
    }
    let role = AgentRole::Researcher;
    let runtime = SupervisorRuntime::Codex;
    let runtime_catalog = RuntimeModelCatalog::Codex(catalog.clone());
    let mut input = live_catalog_selection_input(
        role,
        "Codex Researcher",
        &[(runtime, runtime_catalog.clone())],
        "crate-internal launch adapter admits one non-delegating read-only researcher",
    )?;
    let unlisted_efforts = input
        .catalogs
        .iter()
        .flat_map(|entry| entry.models.iter().map(move |model| (entry, model)))
        .filter_map(|(entry, model)| {
            let listed = catalog.effort_metadata(&model.model)?.supported.as_ref()?;
            Some(
                model
                    .supported_efforts
                    .iter()
                    .filter(|effort| !listed.contains(selector_effort_as_str(**effort)))
                    .map(|effort| CandidateKey {
                        account_id: None,
                        runtime: entry.runtime.clone(),
                        model: model.model.clone(),
                        effort: *effort,
                    })
                    .collect::<Vec<_>>(),
            )
        })
        .flatten()
        .collect::<Vec<_>>();
    input
        .constraints
        .forbidden_candidates
        .extend(unlisted_efforts);
    let receipt = crate::selection::routing_policy::RoutingPolicyReceipt {
        frozen: routing_policy.clone(),
        role: role.as_str().to_string(),
        features: crate::selection::routing_policy::TaskRoutingFeatures {
            scope_paths: 0,
            scope_modules: 0,
            complexity: 0,
            risk: 0,
            horizon: 0,
            context_tokens: 0,
            dependency_edges: 0,
            independent_groups: 1,
            evidence: vec![
                "One planning turn before any decomposition exists; every dimension is an unassessed lower bound"
                    .to_string(),
            ],
        },
    };
    let provenance = select_with_live_switch_cost_for_policy(&input, Some(&receipt))
        .map_err(|error| anyhow!("Codex Researcher selector rejected its input: {error}"))?;
    if provenance.status != DecisionStatus::Selected {
        bail!(
            "Codex Researcher selector failed closed against the live catalog: {}",
            selection_refusal_message(&provenance, role)
        );
    }
    let candidate = &provenance
        .choice
        .as_ref()
        .context("Codex Researcher selector reported selected status without a choice")?
        .candidate;
    let model = candidate.model.as_str();
    if runtime_from_name(&candidate.runtime)? != runtime
        || runtime_catalog.availability(Some(model), runtime)? != RoleModelAvailability::Available
    {
        bail!(
            "Codex Researcher selector returned '{}'/'{model}', which the live Codex catalog does not offer",
            candidate.runtime
        );
    }
    super::model_policy::reject_static_tier_override_of_measured(role, model)
        .with_context(|| format!("selected model '{model}' cannot receive Researcher authority"))?;
    let capability = trusted_model_capability(model).with_context(|| {
        format!("selected Researcher model '{model}' lost its trusted capability evidence")
    })?;
    validate_phase_model_binding(role, OrchestrationPhase::Planning, None, capability)
        .with_context(|| {
            format!("selected model '{model}' is below the Researcher planning floor")
        })?;
    crate::selection::routing_policy::seal_selected_candidate(role.as_str(), &provenance)?;
    Ok(ExecutableResearcherSelection {
        model: model.to_string(),
        effort: selector_effort_as_str(candidate.effort).to_string(),
    })
}

/// Compatibility wrapper for selecting one executable `ReviewAuditor` directly
/// from a live Codex catalog. Prefer [`select_executable_review_auditor_from_catalogs`].
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn select_executable_review_auditor(
    catalog: &CodexRuntimeModelCatalog,
) -> Result<ExecutableReviewAuditorSelection> {
    select_executable_review_auditor_from_catalogs(&[(
        SupervisorRuntime::Codex,
        RuntimeModelCatalog::Codex(catalog.clone()),
    )])
}

#[cfg(test)]
pub(super) fn initialize_supervisor_selection(
    plan: &mut SupervisorPlan,
    runtime: SupervisorRuntime,
    catalog: &RuntimeModelCatalog,
    admission: &SupervisorAdmissionPolicyInput,
    advertised: &AdvertisedCatalogSet,
    resolved_objective_profile: Option<&ResolvedObjectiveProfile>,
) -> Result<SupervisorSelectionResolution> {
    initialize_supervisor_selection_with_quota(
        plan,
        runtime,
        catalog,
        admission,
        advertised,
        resolved_objective_profile,
        SupervisorQuotaSelectionInput::default(),
    )
}

#[derive(Debug, Clone, Copy, Default)]
pub(super) struct SupervisorQuotaSelectionInput<'a> {
    pub(super) context: Option<&'a LiveQuotaSelectionContext>,
    pub(super) ledger: Option<&'a RunBudgetLedger>,
}

#[cfg(test)]
pub(super) fn initialize_supervisor_selection_with_quota(
    plan: &mut SupervisorPlan,
    runtime: SupervisorRuntime,
    catalog: &RuntimeModelCatalog,
    admission: &SupervisorAdmissionPolicyInput,
    advertised: &AdvertisedCatalogSet,
    resolved_objective_profile: Option<&ResolvedObjectiveProfile>,
    quota: SupervisorQuotaSelectionInput<'_>,
) -> Result<SupervisorSelectionResolution> {
    initialize_supervisor_selection_with_history(
        plan,
        runtime,
        catalog,
        admission,
        advertised,
        resolved_objective_profile,
        quota,
        None,
        None,
    )
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(super) fn initialize_supervisor_selection_with_history(
    plan: &mut SupervisorPlan,
    runtime: SupervisorRuntime,
    catalog: &RuntimeModelCatalog,
    admission: &SupervisorAdmissionPolicyInput,
    advertised: &AdvertisedCatalogSet,
    resolved_objective_profile: Option<&ResolvedObjectiveProfile>,
    quota: SupervisorQuotaSelectionInput<'_>,
    history: Option<&FrozenOutcomeHistory>,
    account_observation: Option<&AccountObserveResult>,
) -> Result<SupervisorSelectionResolution> {
    let accounts = account_observation
        .map(|observation| vec![(runtime, observation.clone())])
        .unwrap_or_default();
    initialize_supervisor_selection_with_accounts(
        plan,
        runtime,
        catalog,
        admission,
        advertised,
        resolved_objective_profile,
        quota,
        history,
        &accounts,
    )
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(super) fn initialize_supervisor_selection_with_accounts(
    plan: &mut SupervisorPlan,
    runtime: SupervisorRuntime,
    catalog: &RuntimeModelCatalog,
    admission: &SupervisorAdmissionPolicyInput,
    advertised: &AdvertisedCatalogSet,
    resolved_objective_profile: Option<&ResolvedObjectiveProfile>,
    quota: SupervisorQuotaSelectionInput<'_>,
    history: Option<&FrozenOutcomeHistory>,
    account_observations: &[(SupervisorRuntime, AccountObserveResult)],
) -> Result<SupervisorSelectionResolution> {
    initialize_supervisor_selection_with_assessment(
        plan,
        runtime,
        catalog,
        admission,
        advertised,
        resolved_objective_profile,
        quota,
        history,
        account_observations,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
#[cfg(test)]
pub(super) fn initialize_supervisor_selection_with_assessment(
    plan: &mut SupervisorPlan,
    runtime: SupervisorRuntime,
    catalog: &RuntimeModelCatalog,
    admission: &SupervisorAdmissionPolicyInput,
    advertised: &AdvertisedCatalogSet,
    resolved_objective_profile: Option<&ResolvedObjectiveProfile>,
    quota: SupervisorQuotaSelectionInput<'_>,
    history: Option<&FrozenOutcomeHistory>,
    account_observations: &[(SupervisorRuntime, AccountObserveResult)],
    assessment: Option<&TaskRoutingAssessment>,
) -> Result<SupervisorSelectionResolution> {
    initialize_supervisor_selection_with_shapes(
        plan,
        runtime,
        catalog,
        admission,
        advertised,
        resolved_objective_profile,
        quota,
        history,
        account_observations,
        assessment,
        &AssignmentSelectionShapes::default(),
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn initialize_supervisor_selection_with_shapes(
    plan: &mut SupervisorPlan,
    runtime: SupervisorRuntime,
    catalog: &RuntimeModelCatalog,
    admission: &SupervisorAdmissionPolicyInput,
    advertised: &AdvertisedCatalogSet,
    resolved_objective_profile: Option<&ResolvedObjectiveProfile>,
    quota: SupervisorQuotaSelectionInput<'_>,
    history: Option<&FrozenOutcomeHistory>,
    account_observations: &[(SupervisorRuntime, AccountObserveResult)],
    assessment: Option<&TaskRoutingAssessment>,
    assignment_shapes: &AssignmentSelectionShapes,
) -> Result<SupervisorSelectionResolution> {
    initialize_supervisor_selection_with_task_binding(
        plan,
        runtime,
        catalog,
        admission,
        advertised,
        resolved_objective_profile,
        quota,
        history,
        account_observations,
        assessment,
        AssessmentTaskBinding::CurrentPlanTask,
        assignment_shapes,
    )
}

/// Selection entry for an evidence-only re-audit. The copied source assessment
/// is authenticated against the finalized source run before candidate
/// evaluation; only that authenticated evidence-only case may supply the
/// assessed routing dimensions for the rewritten re-audit task.
#[allow(clippy::too_many_arguments)]
pub(super) fn initialize_supervisor_selection_with_authenticated_reaudit(
    plan: &mut SupervisorPlan,
    runtime: SupervisorRuntime,
    catalog: &RuntimeModelCatalog,
    admission: &SupervisorAdmissionPolicyInput,
    advertised: &AdvertisedCatalogSet,
    resolved_objective_profile: Option<&ResolvedObjectiveProfile>,
    quota: SupervisorQuotaSelectionInput<'_>,
    history: Option<&FrozenOutcomeHistory>,
    account_observations: &[(SupervisorRuntime, AccountObserveResult)],
    repo: &Path,
    operation: &EvidenceOnlyReauditPlan,
    assessment: Option<&TaskRoutingAssessment>,
    assignment_shapes: &AssignmentSelectionShapes,
) -> Result<SupervisorSelectionResolution> {
    let frozen_policy = crate::selection::routing_policy::current_routing_policy();
    let assessment = authenticated_reaudit_assessment(
        repo,
        plan,
        operation,
        assessment,
        frozen_policy.as_ref(),
    )?;
    initialize_supervisor_selection_with_task_binding(
        plan,
        runtime,
        catalog,
        admission,
        advertised,
        resolved_objective_profile,
        quota,
        history,
        account_observations,
        assessment,
        AssessmentTaskBinding::AuthenticatedReauditSource,
        assignment_shapes,
    )
}

#[allow(clippy::too_many_arguments)]
fn initialize_supervisor_selection_with_task_binding(
    plan: &mut SupervisorPlan,
    runtime: SupervisorRuntime,
    catalog: &RuntimeModelCatalog,
    admission: &SupervisorAdmissionPolicyInput,
    advertised: &AdvertisedCatalogSet,
    resolved_objective_profile: Option<&ResolvedObjectiveProfile>,
    quota: SupervisorQuotaSelectionInput<'_>,
    history: Option<&FrozenOutcomeHistory>,
    account_observations: &[(SupervisorRuntime, AccountObserveResult)],
    assessment: Option<&TaskRoutingAssessment>,
    task_binding: AssessmentTaskBinding,
    assignment_shapes: &AssignmentSelectionShapes,
) -> Result<SupervisorSelectionResolution> {
    let frozen_policy = crate::selection::routing_policy::current_routing_policy();
    let planning_researcher_assignments: BTreeSet<String> = plan
        .assignments
        .iter()
        .filter(|assignment| {
            assignment.role == AgentRole::Researcher
                && assignment.phase == AssignmentPhase::Planning
        })
        .map(|assignment| assignment.id.clone())
        .collect();
    let planning_worker_assignments: BTreeSet<String> = plan
        .assignments
        .iter()
        .filter(|assignment| is_planning_worker(assignment))
        .map(|assignment| assignment.id.clone())
        .collect();
    let unmanaged_child_orchestrator_assignments: BTreeSet<String> = plan
        .assignments
        .iter()
        .filter(|assignment| is_unmanaged_child_orchestrator(assignment))
        .map(|assignment| assignment.id.clone())
        .collect();
    let routing_features =
        routing_features_with_task_binding(plan, assessment, frozen_policy.as_ref(), task_binding)?;
    if runtime == SupervisorRuntime::Fake {
        return Ok(SupervisorSelectionResolution {
            mode: SupervisorSelectionMode::LegacyFake,
            decisions: Vec::new(),
            automatic_state: None,
            selection_preflight_failure: None,
        });
    }
    let account_observations = account_catalog_set_for_primary(runtime, account_observations)?;
    let account_observation = account_observations
        .iter()
        .find(|(observed_runtime, _)| *observed_runtime == runtime)
        .map(|(_, observation)| observation);
    let resolved_objective_profile = resolved_objective_profile
        .cloned()
        .context(
            "verified supervisor routing requires an objective profile resolved and frozen in the run context",
        )?;
    let SupervisorQuotaSelectionInput {
        context: quota_context,
        ledger: quota_ledger,
    } = quota;

    let automatic = plan.role_models.is_empty();
    let explicit_auditor_override = plan.role_models.contains_key(&AgentRole::Auditor);
    // Resolve reachable execution roles and mandatory control gates. An unused
    // role preference cannot veto a bounded direct Worker assignment.
    let contract_revision = assignment_shapes.contract_revision;
    let roles = required_selector_roles_with_contract_revision(plan, contract_revision);
    if runtime == SupervisorRuntime::Cursor
        && advertised.cursor.is_none()
        && account_observation.is_none()
    {
        let role = roles.first().copied().unwrap_or(AgentRole::Worker);
        let detail = advertised
            .cursor_evidence_gap
            .as_ref()
            .map(|gap| gap.message.as_str())
            .unwrap_or(
                "verified Cursor runtime model catalog observation is missing without recorded failure evidence",
            );
        let report = selection_preflight::evaluate_supervisor_selection_preflight(
            plan,
            runtime,
            selection_preflight::FrozenSupervisorSelectionInputs {
                schema_version: 1,
                plan_sha256: selection_preflight::plan_digest(plan)?,
                contract_revision,
                roles: BTreeMap::new(),
                unavailable: roles
                    .iter()
                    .map(|role| (*role, detail.to_string()))
                    .collect(),
            },
        )?;
        let aggregate = selection_preflight::refusal_message(&report)?;
        return Ok(SupervisorSelectionResolution {
            mode: if automatic {
                SupervisorSelectionMode::Automatic
            } else {
                SupervisorSelectionMode::DebugOverride
            },
            decisions: Vec::new(),
            automatic_state: None,
            selection_preflight_failure: Some(SupervisorSelectionPreflightFailure {
                role,
                kind: SupervisorSelectionPreflightFailureKind::FailClosed,
                message: format!(
                    "selected Cursor runtime requires a verified runtime-advertised model catalog before role '{}': {detail}; {aggregate}",
                    role.as_str()
                ),
            }),
        });
    }
    let mut frozen_inputs = selection_preflight::FrozenSupervisorSelectionInputs {
        schema_version: 1,
        plan_sha256: selection_preflight::plan_digest(plan)?,
        contract_revision,
        roles: BTreeMap::new(),
        unavailable: BTreeMap::new(),
    };
    let frozen_quota_ledger =
        selection_preflight::freeze_quota_ledger(quota_context, quota_ledger)?;
    let shared_account = match quota_ledger {
        Some(ledger) => Some(ledger.shared_account.clone()),
        None => super::account_quota::capture()?,
    };
    let mut base_forbidden_runtimes = BTreeMap::new();
    let mut base_pools = BTreeMap::new();
    for role in roles.iter().copied() {
        let mut role_base_forbidden = None;
        let mut role_base_pools = None;
        let result = (|| -> Result<_> {
            let (debug_override, _) = authored_role_selection(plan, role, runtime)?;
            let mut input = selection_input_for_role_with_assessment_and_accounts(
                SelectionInputForRoleArgs {
                    role,
                    runtime,
                    catalog,
                    advertised,
                    admission,
                    resolved_objective_profile: &resolved_objective_profile,
                    quota_context: None,
                    quota_ledger: None,
                    account_observation,
                    signals: DynamicSignals {
                        retry_count: 0,
                        budget_signal: BudgetSignal::Continue,
                        previous_choice: None,
                        prior_failed_choices: Vec::new(),
                        previous_catalog_digest: None,
                        environment_rejections: Vec::new(),
                        review_author_runtime: None,
                        accepted_task_cost_context: None,
                        accepted_task_cost_observations: Vec::new(),
                    },
                    debug_override,
                    history,
                },
                &account_observations,
                assessment,
                Some(&routing_features),
                frozen_policy.as_ref(),
            )?;
            if let Some(task) = assignment_shapes.role_profile(plan, role)? {
                input.task = task;
                input.outcomes = history
                    .map(|snapshot| snapshot.outcomes_for(&input.task))
                    .unwrap_or_default();
                input.catalogs = rebuild_selection_catalogs(SelectionCatalogRebuild {
                    role,
                    runtime,
                    catalog,
                    advertised,
                    account_observation,
                    account_observations: &account_observations,
                    task: &input.task,
                    priors: &input.priors,
                })?;
                let rebuilt_count = input.catalogs.len();
                append_vibe_catalog(
                    &mut input.catalogs,
                    role,
                    input.debug_override.as_ref(),
                    &input.task,
                    &input.priors,
                    advertised.vibe.as_ref(),
                )?;
                append_deepseek_worker_catalog(
                    &mut input.catalogs,
                    role,
                    input.debug_override.as_ref(),
                    &input.task,
                    &input.priors,
                )?;
                append_antigravity_catalog(
                    &mut input.catalogs,
                    role,
                    input.debug_override.as_ref(),
                    &input.task,
                    &input.priors,
                    advertised.antigravity.as_ref(),
                    advertised.antigravity_usage.as_ref(),
                )?;
                if input.catalogs.len() != rebuilt_count {
                    if let Some(primary_pool) = input
                        .pools
                        .iter()
                        .find(|pool| pool.runtime == runtime_name(runtime))
                        .cloned()
                    {
                        for pool in pools_for_constructed_catalogs(
                            &input.catalogs[rebuilt_count..],
                            runtime_name(runtime),
                            primary_pool,
                        ) {
                            if !input
                                .pools
                                .iter()
                                .any(|existing| existing.runtime == pool.runtime)
                            {
                                input.pools.push(pool);
                            }
                        }
                    }
                    input.constraints.allowed_runtimes = input
                        .catalogs
                        .iter()
                        .map(|runtime_catalog| runtime_catalog.runtime.clone())
                        .collect();
                }
            }
            apply_live_runtime_usage_pools(&mut input.pools, admission, advertised);
            constrain_depth_budget_runtimes(&mut input, role, quota_ledger)?;
            ensure_configured_secondary_quota_parity(&mut input, role, quota_context)?;
            role_base_forbidden = Some(input.constraints.forbidden_runtimes.clone());
            role_base_pools = Some(input.pools.clone());
            apply_plan_launch_compatibility_for_role(
                plan,
                role,
                &mut input,
                quota_context.is_some(),
            );
            if contract_revision && role == AgentRole::ChildOrchestrator {
                enforce_unmanaged_child_orchestrator_launch_selection(
                    &mut input,
                    quota_context.is_some(),
                );
            }
            if role == AgentRole::Researcher && assignment_shapes.has_any_researcher_source_inputs()
            {
                enforce_source_input_capable_researcher_selection(
                    &mut input,
                    quota_context.is_some(),
                );
            }
            selection_preflight::apply_frozen_quota(
                &mut input,
                runtime,
                quota_context,
                frozen_quota_ledger.as_ref(),
            )?;
            if let Some(shared) = &shared_account {
                let now = crate::budget_ledger::unix_now()?;
                let requested_runtime = input
                    .debug_override
                    .as_ref()
                    .map_or(runtime_name(runtime), |request| {
                        request.candidate.runtime.as_str()
                    });
                let source_runtime = shared
                    .fenced_quota_source(&input, now)
                    .unwrap_or(requested_runtime)
                    .to_owned();
                shared.constrain_weekly_selection(&mut input, &source_runtime, now);
                if quota_ledger.is_none() {
                    if let Some(pools) = role_base_pools.as_mut() {
                        shared.constrain_weekly_pools(
                            pools,
                            input.quota_source.as_ref(),
                            &source_runtime,
                            now,
                        );
                    }
                }
            }
            let routing_policy = frozen_policy.as_ref().map(|frozen| {
                crate::selection::routing_policy::RoutingPolicyReceipt {
                    frozen: frozen.clone(),
                    role: role.as_str().to_string(),
                    features: routing_features.clone(),
                }
            });
            Ok(selection_preflight::freeze_role_input(
                input,
                routing_policy,
            ))
        })();
        if let Some(forbidden) = role_base_forbidden {
            base_forbidden_runtimes.insert(role, forbidden);
        }
        if let Some(pools) = role_base_pools {
            base_pools.insert(role, pools);
        }
        match result {
            Ok(input) => {
                frozen_inputs.roles.insert(role, input);
            }
            Err(error) => {
                frozen_inputs.unavailable.insert(role, format!("{error:#}"));
            }
        }
    }
    let mut report =
        selection_preflight::evaluate_supervisor_selection_preflight(plan, runtime, frozen_inputs)?;
    selection_preflight::annotate_current_catalog_version(
        &mut report,
        crate::codex_catalog::current_trusted_version().as_deref(),
    );
    let mut decisions = Vec::with_capacity(roles.len());
    for diagnostic in &report.diagnostics {
        if diagnostic.lens_id.is_some() {
            continue;
        }
        let Some(mut decision) = diagnostic.decision.clone() else {
            continue;
        };
        decision.outcome_history = history.map(|snapshot| snapshot.provenance.clone());
        decision.operator_prior_data = super::prior_input::current_provenance();
        decisions.push(SupervisorSelectionEvent {
            assignment_id: None,
            parent_assignment_id: None,
            attempt: 0,
            role: diagnostic.role,
            primary_cause: if plan.role_models.contains_key(&diagnostic.role) {
                SupervisorSelectionEventCause::DebugOverride
            } else {
                SupervisorSelectionEventCause::Initial
            },
            provenance: decision,
        });
    }
    // An unavailable authored lens is refused by the existing review dispatch
    // path, which records its procedural verdict and journal entry. The pure
    // preflight report still includes that diagnostic without granting a lens
    // launch authorization here.
    let first_failure = report.diagnostics.iter().find(|entry| {
        entry.status != selection_preflight::SelectionPreflightStatus::Compatible
            && !(entry.lens_id.is_some()
                && entry.rejection
                    == Some(selection_preflight::SelectionPreflightRejection::ModelUnavailable))
    });
    if let Some(first) = first_failure {
        let message = selection_preflight::refusal_message(&report)?;
        // Preserve malformed-input errors while reporting every reachable failure.
        if !report.frozen_inputs.unavailable.is_empty() {
            bail!("{message}");
        }
        if let Some(invalid) = report.diagnostics.iter().find(|entry| {
            entry.rejection == Some(selection_preflight::SelectionPreflightRejection::InvalidInput)
        }) {
            bail!(
                "automatic selector rejected role '{}': {}; {message}",
                invalid.role.as_str(),
                invalid.message
            );
        }
        return Ok(SupervisorSelectionResolution {
            mode: if automatic {
                SupervisorSelectionMode::Automatic
            } else {
                SupervisorSelectionMode::DebugOverride
            },
            decisions,
            automatic_state: None,
            selection_preflight_failure: Some(SupervisorSelectionPreflightFailure {
                role: first.role,
                kind: if first.rejection
                    == Some(selection_preflight::SelectionPreflightRejection::UnexecutableRuntime)
                {
                    SupervisorSelectionPreflightFailureKind::ActiveRuntimeMismatch
                } else {
                    SupervisorSelectionPreflightFailureKind::FailClosed
                },
                message,
            }),
        });
    }
    // All role and nonprocedural lens gates passed. Only now bind role authority.
    let mut resolved = BTreeMap::new();
    for event in &decisions {
        let choice = match executable_choice(&event.provenance, runtime, event.role)? {
            ExecutableChoiceResolution::Executable(choice) => choice,
            ExecutableChoiceResolution::PreflightFailure(failure) => bail!("{}", failure.message),
        };
        route_live_four_arm_comparison(&event.provenance.normalized_input)?;
        resolved.insert(event.role, role_selection_from_choice(choice));
    }
    for event in &decisions {
        crate::selection::routing_policy::seal_selected_candidate(
            event.role.as_str(),
            &event.provenance,
        )?;
    }

    let auditor_provenance = decisions
        .iter()
        .find(|event| event.role == AgentRole::Auditor)
        .map(|event| &event.provenance);
    let launchable_runtimes = review_launchable_runtimes(runtime, &account_observations);
    let default_lenses_selected = plan.review_lenses == default_supervisor_review_lenses();
    let auditor_provenance_for_lenses = if automatic && !explicit_auditor_override {
        auditor_provenance.filter(|provenance| provenance.normalized_input.debug_override.is_none())
    } else {
        None
    };
    plan.role_models = resolved;
    if default_lenses_selected {
        if automatic || plan.role_models.contains_key(&AgentRole::Auditor) {
            bind_automatic_review_lenses_to_auditor_selection(
                plan,
                auditor_provenance_for_lenses,
                runtime,
                &launchable_runtimes,
            )?;
        }
    } else {
        validate_custom_review_lens_contracts(plan)?;
    }

    let mut automatic_state = automatic
        .then(|| {
            SupervisorAutomaticSelectionState::from_initial_decisions(
                &decisions,
                advertised.clone(),
                quota_context.cloned(),
                quota_ledger.cloned(),
                account_observation.cloned(),
                account_observations.to_vec(),
                &roles,
            )
        })
        .transpose()?;
    if let Some(state) = automatic_state.as_mut() {
        state.base_forbidden_runtimes = base_forbidden_runtimes;
        state.base_pools = base_pools;
        state.admission = Some(admission.clone());
        state.planning_researcher_assignments = planning_researcher_assignments;
        state.planning_worker_assignments = planning_worker_assignments;
        state.unmanaged_child_orchestrator_assignments = unmanaged_child_orchestrator_assignments;
        state.assignment_shapes = assignment_shapes.clone();
        state.history = history.cloned();
        state.primary_runtime = Some(runtime);
        state.automatic_default_review_lenses =
            default_lenses_selected && !explicit_auditor_override;
    }
    Ok(SupervisorSelectionResolution {
        mode: if automatic {
            SupervisorSelectionMode::Automatic
        } else {
            SupervisorSelectionMode::DebugOverride
        },
        decisions,
        automatic_state,
        selection_preflight_failure: None,
    })
}

impl SupervisorAutomaticSelectionState {
    fn from_initial_decisions(
        decisions: &[SupervisorSelectionEvent],
        advertised: AdvertisedCatalogSet,
        quota_context: Option<LiveQuotaSelectionContext>,
        quota_ledger: Option<RunBudgetLedger>,
        account_observation: Option<AccountObserveResult>,
        account_observations: Vec<(SupervisorRuntime, AccountObserveResult)>,
        required_roles: &[AgentRole],
    ) -> Result<Self> {
        let mut by_role = BTreeMap::new();
        for decision in decisions {
            let normalized_role = role_for_task_profile(&decision.provenance.normalized_task)?;
            if normalized_role != decision.role {
                bail!(
                    "automatic selector event role '{}' disagrees with normalized task role '{}'",
                    decision.role.as_str(),
                    normalized_role.as_str()
                );
            }
            if by_role
                .insert(decision.role, decision.provenance.clone())
                .is_some()
            {
                bail!(
                    "automatic selector produced duplicate initial provenance for role '{}'",
                    decision.role.as_str()
                );
            }
        }
        for role in required_roles {
            if !by_role.contains_key(role) {
                bail!(
                    "automatic selector omitted initial provenance for role '{}'",
                    role.as_str()
                );
            }
        }
        Ok(Self {
            decisions: by_role,
            base_forbidden_runtimes: BTreeMap::new(),
            base_pools: BTreeMap::new(),
            admission: None,
            planning_researcher_assignments: BTreeSet::new(),
            planning_worker_assignments: BTreeSet::new(),
            unmanaged_child_orchestrator_assignments: BTreeSet::new(),
            assignment_shapes: AssignmentSelectionShapes::default(),
            history: None,
            advertised,
            quota_context,
            quota_ledger,
            account_observation,
            account_observations,
            accepted_task_cost_observations: Vec::new(),
            this_run_outcomes: Vec::new(),
            this_run_exclusions: Vec::new(),
            primary_runtime: None,
            automatic_default_review_lenses: false,
        })
    }

    pub(super) fn uses_automatic_default_review_lenses(&self) -> bool {
        self.automatic_default_review_lenses
    }

    pub(super) fn review_launchable_runtimes(
        &self,
        fallback_primary: SupervisorRuntime,
    ) -> BTreeSet<&'static str> {
        review_launchable_runtimes(
            self.primary_runtime.unwrap_or(fallback_primary),
            &self.account_observations,
        )
    }

    pub(super) fn validate_current_assignment(
        &self,
        plan: &SupervisorPlan,
        assignment: &OrchestratorAssignment,
    ) -> Result<()> {
        self.assignment_shapes.validate_current_assignment(
            plan,
            assignment,
            self.decisions
                .get(&assignment.role)
                .and_then(|decision| decision.routing_policy.as_ref())
                .map(|receipt| &receipt.frozen),
        )
    }

    pub(super) fn set_observed_accepted_task_cost(
        &mut self,
        observations: Vec<selection::AcceptedTaskCostObservation>,
    ) {
        self.accepted_task_cost_observations = observations;
    }

    pub(super) fn set_this_run_outcomes(
        &mut self,
        outcomes: Vec<OutcomeRecord>,
        exclusions: Vec<String>,
    ) {
        self.this_run_outcomes = outcomes;
        self.this_run_exclusions = exclusions;
    }

    pub(super) fn account_observe_environment_decision_for_runtime(
        &self,
        runtime: SupervisorRuntime,
    ) -> Option<(AccountObserveOutcomeKind, Option<u64>)> {
        #[cfg(target_os = "linux")]
        {
            self.account_observations
                .iter()
                .find(|(observed_runtime, _)| *observed_runtime == runtime)
                .map(|(_, observation)| account_observe_environment_decision(observation))
                .or_else(|| {
                    self.account_observation
                        .as_ref()
                        .filter(|observation| {
                            runtime_for_account_provider(&observation.binding.provider_id)
                                == Some(runtime)
                        })
                        .map(account_observe_environment_decision)
                })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = runtime;
            None
        }
    }

    pub(super) fn executable_bindings(
        &self,
        runtime: SupervisorRuntime,
    ) -> Result<SupervisorExecutableSelectionBindings> {
        let mut bindings = SupervisorExecutableSelectionBindings::default();
        for (role, provenance) in &self.decisions {
            let choice = match executable_choice(provenance, runtime, *role)? {
                ExecutableChoiceResolution::Executable(choice) => choice,
                ExecutableChoiceResolution::PreflightFailure(failure) => {
                    bail!(
                        "automatic selector replay state failed executable preflight: {}",
                        failure.message
                    )
                }
            };
            bindings
                .model_overrides
                .insert(*role, role_selection_from_choice(choice));
            bindings.runtime_overrides.insert(
                *role,
                runtime_from_name(&choice.candidate.runtime).with_context(|| {
                    format!(
                        "automatic selector replay state chose an invalid runtime for role '{}'",
                        role.as_str()
                    )
                })?,
            );
        }
        Ok(bindings)
    }

    pub(super) fn expected_top_level_assignment_id(&self, index: usize) -> Option<&str> {
        self.assignment_shapes.top_level_assignment_id_at(index)
    }

    pub(super) fn register_dynamic_assignment(
        &mut self,
        assignment: &OrchestratorAssignment,
        entry: AssignmentScheduleEntry,
    ) -> Result<()> {
        self.assignment_shapes
            .register_dynamic_assignment(assignment, entry)
    }

    pub(super) fn selected_candidate_for(&self, role: AgentRole) -> Option<CandidateKey> {
        self.decisions
            .get(&role)
            .and_then(|decision| decision.choice.as_ref())
            .map(|choice| choice.candidate.clone())
    }

    pub(super) fn current_retry_count_for_role(&self, role: AgentRole) -> u32 {
        self.decisions
            .get(&role)
            .map_or(0, |decision| decision.normalized_input.signals.retry_count)
    }

    #[cfg(all(test, unix))]
    pub(super) fn attach_quota_ledger_for_test(&mut self, ledger: RunBudgetLedger) {
        self.quota_ledger = Some(ledger);
    }

    #[cfg(all(test, unix))]
    pub(super) fn configure_cross_runtime_weekly_parent_for_test(
        &mut self,
        grok_model: &str,
        quota_source: crate::optimizer::quota_pools::PoolReference,
        pools: Vec<RuntimePoolState>,
        grok_fits: Vec<selection::ClassFitPrior>,
    ) -> Result<()> {
        let decision = self
            .decisions
            .get_mut(&AgentRole::ChildOrchestrator)
            .context("initial ChildOrchestrator decision")?;
        let input = &mut decision.normalized_input;
        input.quota_source = Some(quota_source);
        input.pools = pools;
        let mut alternate = input
            .priors
            .models
            .iter()
            .find(|prior| prior.runtime == "codex" && prior.model == "gpt-6.3-astra")
            .cloned()
            .context("codex gpt-6.3-astra prior")?;
        alternate.runtime = "grok".into();
        alternate.model = grok_model.into();
        alternate.source_id = "synthetic-cross-runtime-weekly-handoff".into();
        alternate.class_fit = grok_fits;
        alternate.one_shot_environment_fallbacks.clear();
        input.priors.models.push(alternate);
        Ok(())
    }

    /// Commit one completed assignment's automatic-selection events atomically.
    ///
    /// Concurrent assignments intentionally start from independent clones of the
    /// last manager-committed state. Their completion events are replayed by the
    /// scheduler in stable schedule-index order, so the first event for a role can
    /// branch from a choice other than the manager's state at commit time. Events
    /// within one assignment must still form an exact previous-choice chain.
    #[cfg(test)]
    pub(super) fn commit_completed_selection_events(
        &mut self,
        runtime: SupervisorRuntime,
        events: &[SupervisorSelectionEvent],
    ) -> Result<SupervisorExecutableSelectionBindings> {
        self.commit_completed_selection_events_for_assignment(runtime, None, None, events)
    }

    pub(super) fn commit_completed_selection_events_for_assignment(
        &mut self,
        runtime: SupervisorRuntime,
        expected_root_assignment_id: Option<&str>,
        dispatched_worker_choice: Option<&CandidateKey>,
        events: &[SupervisorSelectionEvent],
    ) -> Result<SupervisorExecutableSelectionBindings> {
        if events.is_empty() {
            return Ok(SupervisorExecutableSelectionBindings::default());
        }

        let first_event_id = events[0]
            .assignment_id
            .as_deref()
            .filter(|assignment_id| !assignment_id.is_empty())
            .context("completed automatic-selection event has no assignment identity")?;
        let root_assignment_id = match expected_root_assignment_id {
            Some(expected) if !expected.is_empty() => expected,
            Some(_) => {
                bail!("completed automatic-selection expected root assignment identity is empty")
            }
            None => first_event_id,
        };
        if self
            .assignment_shapes
            .has_registered_top_level_assignments()
            && !self
                .assignment_shapes
                .has_top_level_assignment(root_assignment_id)
        {
            bail!(
                "completed selection root assignment '{}' is not a registered top-level assignment",
                root_assignment_id
            );
        }
        let mut root_events = Vec::new();
        let mut child_chains = BTreeMap::<&str, Vec<&SupervisorSelectionEvent>>::new();
        for event in events {
            let event_id = event
                .assignment_id
                .as_deref()
                .filter(|id| !id.is_empty())
                .context("completed automatic-selection event has no assignment identity")?;
            if event_id == root_assignment_id && event.parent_assignment_id.is_none() {
                root_events.push(event);
            } else if event.role == AgentRole::Worker
                && matches!(
                    event.primary_cause,
                    SupervisorSelectionEventCause::Initial | SupervisorSelectionEventCause::Retry
                )
                && event.parent_assignment_id.as_deref() == Some(root_assignment_id)
                && self
                    .assignment_shapes
                    .is_nested_worker_of(root_assignment_id, event_id)
            {
                child_chains.entry(event_id).or_default().push(event);
            } else {
                bail!(
                    "completed automatic-selection events mix assignment identities '{}' and '{}'",
                    root_assignment_id,
                    event_id
                );
            }
        }
        root_events.sort_by_key(|event| (event.attempt, event.role));

        let mut next_decisions = self.decisions.clone();
        let mut root_previous = BTreeMap::<AgentRole, CandidateKey>::new();
        let mut root_worker_by_attempt = Vec::<(usize, CandidateKey)>::new();
        let mut bindings = SupervisorExecutableSelectionBindings::default();
        let mut previous_key = None;
        for event in root_events {
            let key = (event.attempt, event.role);
            if previous_key == Some(key) {
                bail!(
                    "completed automatic-selection events duplicate attempt {} for role '{}'",
                    event.attempt,
                    event.role.as_str()
                );
            }
            previous_key = Some(key);

            self.assignment_shapes
                .validate_event(root_assignment_id, event)?;

            let normalized_role = role_for_task_profile(&event.provenance.normalized_task)?;
            if normalized_role != event.role {
                bail!(
                    "completed automatic-selection event role '{}' disagrees with normalized task role '{}'",
                    event.role.as_str(),
                    normalized_role.as_str()
                );
            }
            let supplied_previous = event
                .provenance
                .normalized_input
                .signals
                .previous_choice
                .as_ref()
                .with_context(|| {
                    format!(
                        "completed automatic-selection event for role '{}' has no same-run previous choice",
                        event.role.as_str()
                    )
                })?;
            if let Some(expected_previous) = root_previous.get(&event.role) {
                if supplied_previous != expected_previous {
                    bail!(
                        "completed automatic-selection event chain for role '{}' expected previous choice '{}:{}:{:?}' but recorded '{}:{}:{:?}'",
                        event.role.as_str(),
                        expected_previous.runtime,
                        expected_previous.model,
                        expected_previous.effort,
                        supplied_previous.runtime,
                        supplied_previous.model,
                        supplied_previous.effort,
                    );
                }
            }
            let choice = match executable_choice(&event.provenance, runtime, event.role)? {
                ExecutableChoiceResolution::Executable(choice) => choice,
                ExecutableChoiceResolution::PreflightFailure(failure) => {
                    bail!(
                        "completed automatic-selection event failed executable preflight: {}",
                        failure.message
                    )
                }
            };
            if event.role == AgentRole::Worker {
                root_worker_by_attempt.push((event.attempt, choice.candidate.clone()));
            }
            root_previous.insert(event.role, choice.candidate.clone());
            bindings
                .model_overrides
                .insert(event.role, role_selection_from_choice(choice));
            bindings.runtime_overrides.insert(
                event.role,
                runtime_from_name(&choice.candidate.runtime).with_context(|| {
                    format!(
                        "completed automatic-selection event chose an invalid runtime for role '{}'",
                        event.role.as_str()
                    )
                })?,
            );
            next_decisions.insert(event.role, event.provenance.clone());
        }

        let latest_parent_cycle_start =
            latest_parent_cycle_start_for_worker(events, root_assignment_id);
        let latest_root_worker_attempt = root_worker_by_attempt
            .iter()
            .map(|(attempt, _)| *attempt)
            .max();
        let mut latest_applied_child_worker_attempt: Option<usize> = None;
        let fallback_manager_worker = self
            .decisions
            .get(&AgentRole::Worker)
            .and_then(|decision| decision.choice.as_ref())
            .map(|choice| &choice.candidate);
        for (child_assignment_id, mut child_events) in child_chains {
            child_events.sort_by_key(|event| {
                (
                    event.attempt,
                    event.role,
                    event.primary_cause == SupervisorSelectionEventCause::Retry,
                )
            });
            let mut child_previous: Option<CandidateKey> = None;
            let mut child_previous_key = None;
            for event in child_events {
                let key = (
                    event.attempt,
                    event.role,
                    event.primary_cause == SupervisorSelectionEventCause::Retry,
                );
                if child_previous_key == Some(key) {
                    bail!(
                        "completed automatic-selection events duplicate attempt {} for child worker '{}'",
                        event.attempt,
                        child_assignment_id
                    );
                }
                child_previous_key = Some(key);

                self.assignment_shapes.validate_nested_worker_event(
                    root_assignment_id,
                    child_assignment_id,
                    event,
                )?;

                let normalized_role = role_for_task_profile(&event.provenance.normalized_task)?;
                if normalized_role != event.role {
                    bail!(
                        "completed automatic-selection event role '{}' disagrees with normalized task role '{}'",
                        event.role.as_str(),
                        normalized_role.as_str()
                    );
                }
                let supplied_previous = event
                    .provenance
                    .normalized_input
                    .signals
                    .previous_choice
                    .as_ref()
                    .with_context(|| {
                        format!(
                            "completed automatic-selection event for child worker '{}' has no same-run previous choice",
                            child_assignment_id
                        )
                    })?;
                let enclosing_parent_worker = root_worker_by_attempt
                    .iter()
                    .rev()
                    .find(|(attempt, _)| *attempt <= event.attempt)
                    .map(|(_, candidate)| candidate);
                let expected_fresh_base = enclosing_parent_worker
                    .or(dispatched_worker_choice)
                    .or(fallback_manager_worker)
                    .with_context(|| {
                        format!(
                            "completed automatic-selection event for child worker '{}' has no enclosing or dispatched Worker baseline",
                            child_assignment_id
                        )
                    })?;
                if let Some(last_child_choice) = child_previous.as_ref() {
                    let matches_prior_child = supplied_previous == last_child_choice;
                    let matches_enclosing_parent = supplied_previous == expected_fresh_base;
                    if !matches_prior_child && !matches_enclosing_parent {
                        bail!(
                            "completed automatic-selection event chain for child worker '{}' expected previous choice '{}:{}:{:?}' (or enclosing parent worker choice '{}:{}:{:?}') but recorded '{}:{}:{:?}'",
                            child_assignment_id,
                            last_child_choice.runtime,
                            last_child_choice.model,
                            last_child_choice.effort,
                            expected_fresh_base.runtime,
                            expected_fresh_base.model,
                            expected_fresh_base.effort,
                            supplied_previous.runtime,
                            supplied_previous.model,
                            supplied_previous.effort,
                        );
                    }
                } else if supplied_previous != expected_fresh_base {
                    bail!(
                        "completed automatic-selection event chain for child worker '{}' expected previous choice '{}:{}:{:?}' but recorded '{}:{}:{:?}'",
                        child_assignment_id,
                        expected_fresh_base.runtime,
                        expected_fresh_base.model,
                        expected_fresh_base.effort,
                        supplied_previous.runtime,
                        supplied_previous.model,
                        supplied_previous.effort,
                    );
                }
                // A recorded fail-closed decision is useful evidence and has
                // no binding to commit to the manager or to a sibling.
                if event.provenance.status == DecisionStatus::FailClosed
                    && event.provenance.choice.is_none()
                {
                    continue;
                }
                let choice = match executable_choice(&event.provenance, runtime, event.role)? {
                    ExecutableChoiceResolution::Executable(choice) => choice,
                    ExecutableChoiceResolution::PreflightFailure(failure) => {
                        bail!(
                            "completed automatic-selection event failed executable preflight: {}",
                            failure.message
                        )
                    }
                };
                child_previous = Some(choice.candidate.clone());
                // Retain full replay validation for historical cycles above,
                // but only project active-cycle nested Worker retries into
                // manager state and executable bindings so retries superseded
                // by a later corrective parent cycle never leak stale Worker
                // selections into subsequent dispatches.
                let applies_to_current_cycle = latest_parent_cycle_start
                    .is_none_or(|cycle_start| event.attempt >= cycle_start)
                    && latest_root_worker_attempt
                        .is_none_or(|root_attempt| event.attempt >= root_attempt)
                    && latest_applied_child_worker_attempt
                        .is_none_or(|applied_attempt| event.attempt >= applied_attempt);
                if applies_to_current_cycle
                    && event.primary_cause == SupervisorSelectionEventCause::Retry
                {
                    latest_applied_child_worker_attempt = Some(event.attempt);
                    bindings
                        .model_overrides
                        .insert(event.role, role_selection_from_choice(choice));
                    bindings.runtime_overrides.insert(
                        event.role,
                        runtime_from_name(&choice.candidate.runtime).with_context(|| {
                            format!(
                                "completed automatic-selection event chose an invalid runtime for role '{}'",
                                event.role.as_str()
                            )
                        })?,
                    );
                    next_decisions.insert(event.role, event.provenance.clone());
                }
            }
        }

        self.decisions = next_decisions;
        Ok(bindings)
    }
}

#[cfg(test)]
pub(super) fn reselect_roles_from_supplied_catalog_snapshot(
    state: &mut SupervisorAutomaticSelectionState,
    runtime: SupervisorRuntime,
    catalog: &RuntimeModelCatalog,
    roles: &[AgentRole],
    retry_count: u32,
    budget_signal: BudgetSignal,
    environment_rejections: &[TypedSelectorEnvironmentRejection],
) -> Result<SupervisorReselection> {
    reselect_assignment_from_supplied_catalog_snapshot(
        state,
        runtime,
        catalog,
        roles,
        retry_count,
        budget_signal,
        environment_rejections,
        None,
        None,
    )
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(super) fn reselect_assignment_from_supplied_catalog_snapshot(
    state: &mut SupervisorAutomaticSelectionState,
    runtime: SupervisorRuntime,
    catalog: &RuntimeModelCatalog,
    roles: &[AgentRole],
    retry_count: u32,
    budget_signal: BudgetSignal,
    environment_rejections: &[TypedSelectorEnvironmentRejection],
    assignment_id: Option<&str>,
    weekly_continuation_source: Option<SupervisorRuntime>,
) -> Result<SupervisorReselection> {
    reselect_assignment_from_supplied_catalog_snapshot_with_parent(
        state,
        runtime,
        catalog,
        roles,
        retry_count,
        budget_signal,
        environment_rejections,
        assignment_id,
        None,
        weekly_continuation_source,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn reselect_assignment_from_supplied_catalog_snapshot_with_parent(
    state: &mut SupervisorAutomaticSelectionState,
    runtime: SupervisorRuntime,
    catalog: &RuntimeModelCatalog,
    roles: &[AgentRole],
    retry_count: u32,
    budget_signal: BudgetSignal,
    environment_rejections: &[TypedSelectorEnvironmentRejection],
    assignment_id: Option<&str>,
    nested_parent_id: Option<&str>,
    weekly_continuation_source: Option<SupervisorRuntime>,
) -> Result<SupervisorReselection> {
    let advertised = state.advertised.clone();
    let mut next_decisions = state.decisions.clone();
    let mut ordered_roles = roles.to_vec();
    ordered_roles.sort();
    ordered_roles.dedup();
    let mut overrides = BTreeMap::new();
    let mut runtime_overrides = BTreeMap::new();
    let mut decisions = Vec::with_capacity(ordered_roles.len());
    for role in ordered_roles {
        let previous = next_decisions.get(&role).with_context(|| {
            format!(
                "automatic selector has no replay state for role '{}'",
                role.as_str()
            )
        })?;
        let mut input = previous.normalized_input.clone();
        if let Some(assignment_id) = assignment_id {
            state.assignment_shapes.bind_input_with_parent(
                assignment_id,
                nested_parent_id,
                role,
                &mut input,
            )?;
            input.outcomes = state
                .history
                .as_ref()
                .map(|history| {
                    history
                        .outcomes_for_shape(&input.task, input.assignment_shape_identity.as_ref())
                })
                .unwrap_or_default();
        }
        let mut constructed = rebuild_selection_catalogs(SelectionCatalogRebuild {
            role,
            runtime,
            catalog,
            advertised: &advertised,
            account_observation: state.account_observation.as_ref(),
            account_observations: &state.account_observations,
            task: &input.task,
            priors: &input.priors,
        })?;
        let constructed_count = constructed.len();
        append_vibe_catalog(
            &mut constructed,
            role,
            None,
            &input.task,
            &input.priors,
            advertised.vibe.as_ref(),
        )?;
        append_antigravity_catalog(
            &mut constructed,
            role,
            None,
            &input.task,
            &input.priors,
            advertised.antigravity.as_ref(),
            advertised.antigravity_usage.as_ref(),
        )?;
        if let Some(base_pools) = state.base_pools.get(&role) {
            for pool in base_pools {
                if constructed
                    .iter()
                    .any(|runtime_catalog| runtime_catalog.runtime == pool.runtime)
                    && !input
                        .pools
                        .iter()
                        .any(|existing| existing.runtime == pool.runtime)
                {
                    input.pools.push(pool.clone());
                }
            }
        }
        if constructed.len() != constructed_count {
            let missing_appended = constructed[constructed_count..]
                .iter()
                .filter(|appended| {
                    !input
                        .pools
                        .iter()
                        .any(|existing| existing.runtime == appended.runtime)
                })
                .cloned()
                .collect::<Vec<_>>();
            if !missing_appended.is_empty() {
                let template_pool = input
                    .pools
                    .iter()
                    .find(|pool| pool.runtime == runtime_name(runtime))
                    .or_else(|| {
                        state.base_pools.get(&role).and_then(|pools| {
                            pools
                                .iter()
                                .find(|pool| pool.runtime == runtime_name(runtime))
                        })
                    })
                    .or_else(|| input.pools.first())
                    .cloned()
                    .context("automatic selector replay has no admission pool template")?;
                for pool in pools_for_constructed_catalogs(
                    &missing_appended,
                    runtime_name(runtime),
                    template_pool,
                ) {
                    if !input
                        .pools
                        .iter()
                        .any(|existing| existing.runtime == pool.runtime)
                    {
                        input.pools.push(pool);
                    }
                }
            }
        }
        if let Some(admission) = state.admission.as_ref() {
            apply_live_runtime_usage_pools(&mut input.pools, admission, &advertised);
        }
        input.constraints.allowed_runtimes = constructed
            .iter()
            .map(|runtime_catalog| runtime_catalog.runtime.clone())
            .collect();
        input.constraints.forbidden_runtimes = state
            .base_forbidden_runtimes
            .get(&role)
            .cloned()
            .unwrap_or_default();
        input.catalogs = constructed;
        if role == AgentRole::Researcher {
            enforce_researcher_launch_capable_selection(&mut input, state.quota_context.is_some());
            let researcher_is_planning = assignment_id.map_or_else(
                || !state.planning_researcher_assignments.is_empty(),
                |id| state.planning_researcher_assignments.contains(id),
            );
            if researcher_is_planning {
                enforce_non_vibe_planning_researcher_selection(
                    &mut input,
                    state.quota_context.is_some(),
                );
            }
            let researcher_requires_source_inputs = assignment_id.map_or_else(
                || state.assignment_shapes.has_any_researcher_source_inputs(),
                |id| {
                    state
                        .assignment_shapes
                        .assignment_has_researcher_source_inputs(id)
                },
            );
            if researcher_requires_source_inputs {
                enforce_source_input_capable_researcher_selection(
                    &mut input,
                    state.quota_context.is_some(),
                );
            }
        }
        if role == AgentRole::ChildOrchestrator {
            let unmanaged_child_orchestrator = assignment_id.map_or_else(
                || !state.unmanaged_child_orchestrator_assignments.is_empty(),
                |id| state.unmanaged_child_orchestrator_assignments.contains(id),
            );
            if unmanaged_child_orchestrator {
                enforce_unmanaged_child_orchestrator_launch_selection(
                    &mut input,
                    state.quota_context.is_some(),
                );
            }
        }
        if role == AgentRole::Worker && nested_parent_id.is_none() {
            let planning_worker = assignment_id.map_or_else(
                || !state.planning_worker_assignments.is_empty(),
                |id| state.planning_worker_assignments.contains(id),
            );
            if planning_worker {
                enforce_planning_worker_launch_selection(&mut input, state.quota_context.is_some());
            }
        }
        input.constraints.allow_debug_override = false;
        input.debug_override = None;
        input.signals.retry_count = retry_count;
        input.signals.budget_signal = budget_signal;
        input.signals.previous_choice = previous
            .choice
            .as_ref()
            .map(|choice| choice.candidate.clone());
        input.signals.prior_failed_choices = if retry_count > 1 {
            let mut prior_failed = previous
                .normalized_input
                .signals
                .prior_failed_choices
                .clone();
            if previous.normalized_input.signals.retry_count > 0 {
                if let Some(earlier) = previous.normalized_input.signals.previous_choice.as_ref() {
                    if !prior_failed.contains(earlier) {
                        prior_failed.push(earlier.clone());
                    }
                }
            }
            prior_failed
        } else {
            Vec::new()
        };
        input.signals.previous_catalog_digest = Some(previous.input_digests.catalogs.value.clone());
        input.signals.environment_rejections = environment_rejections
            .iter()
            .filter(|rejection| rejection.role == role)
            .map(|rejection| rejection.rejection.clone())
            .collect();
        if role == AgentRole::Auditor {
            input.signals.review_author_runtime = next_decisions
                .get(&AgentRole::Worker)
                .and_then(|decision| decision.choice.as_ref())
                .map(|choice| choice.candidate.runtime.clone());
        }
        input.signals.accepted_task_cost_context =
            input
                .assignment_shape_identity
                .clone()
                .map(
                    |assignment_shape_identity| selection::AcceptedTaskCostContext {
                        role,
                        assignment_shape_identity,
                    },
                );
        input.signals.accepted_task_cost_observations =
            state.accepted_task_cost_observations.clone();
        let shared = state
            .quota_ledger
            .as_ref()
            .map(|ledger| &ledger.shared_account);
        if state.quota_context.is_some() || shared.is_some() {
            let now = crate::budget_ledger::unix_now()?;
            let previous_runtime = input
                .signals
                .previous_choice
                .as_ref()
                .map_or(runtime_name(runtime), |choice| choice.runtime.as_str());
            let source_runtime = if let Some(source) = weekly_continuation_source {
                runtime_name(source)
            } else {
                shared
                    .and_then(|shared| shared.fenced_quota_source(&input, now))
                    .unwrap_or(previous_runtime)
            }
            .to_owned();
            if let Some(quota_context) = &state.quota_context {
                ensure_configured_secondary_quota_parity(&mut input, role, Some(quota_context))?;
                apply_live_quota_selection_input(
                    &mut input,
                    quota_context,
                    state.quota_ledger.as_ref(),
                    &source_runtime,
                )?;
            }
            if let Some(shared) = shared {
                shared.constrain_weekly_selection(&mut input, &source_runtime, now);
            }
        }
        merge_this_run_outcomes_into_input(&mut input, &state.this_run_outcomes);
        constrain_depth_budget_runtimes(&mut input, role, state.quota_ledger.as_ref())?;

        let routing_policy = previous.routing_policy.as_ref();
        let mut decision = select_with_live_switch_cost_for_policy(&input, routing_policy)
            .map_err(|error| {
                anyhow!(
                    "automatic selector replay rejected role '{}': {error}",
                    role.as_str()
                )
            })?;
        decision.outcome_history = previous.outcome_history.clone();
        attach_this_run_exclusions(&mut decision, &state.this_run_exclusions)?;
        decision.operator_prior_data = previous.operator_prior_data.clone();
        let choice = match executable_choice(&decision, runtime, role)? {
            ExecutableChoiceResolution::Executable(choice) => choice,
            ExecutableChoiceResolution::PreflightFailure(failure) => {
                return Err(SelectorReplayRefusal {
                    provenance: Box::new(decision),
                    message: failure.message,
                }
                .into());
            }
        };
        crate::selection::routing_policy::seal_selected_candidate(role.as_str(), &decision)?;
        overrides.insert(role, role_selection_from_choice(choice));
        runtime_overrides.insert(
            role,
            runtime_from_name(&choice.candidate.runtime).with_context(|| {
                format!(
                    "selector replay chose unsupported runtime '{}' for role '{}'",
                    choice.candidate.runtime,
                    role.as_str()
                )
            })?,
        );
        next_decisions.insert(role, decision.clone());
        decisions.push((role, decision));
    }
    state.decisions = next_decisions;
    Ok(SupervisorReselection {
        overrides,
        runtime_overrides,
        decisions,
    })
}

fn constrain_depth_budget_runtimes(
    input: &mut SelectionInput,
    role: AgentRole,
    ledger: Option<&RunBudgetLedger>,
) -> Result<()> {
    let Some(ledger) = ledger else { return Ok(()) };
    if ledger.has_depth_budget()? {
        input.constraints.forbidden_runtimes.extend(
            input
                .catalogs
                .iter()
                .filter(|catalog| {
                    let runtime = runtime_from_name(&catalog.runtime).ok();
                    !depth_budget_runtime_supported(role, runtime)
                })
                .map(|catalog| catalog.runtime.clone()),
        );
    }
    Ok(())
}

pub(super) fn depth_budget_runtime_supported(
    role: AgentRole,
    runtime: Option<SupervisorRuntime>,
) -> bool {
    match role {
        AgentRole::ChildOrchestrator => runtime == Some(SupervisorRuntime::Codex),
        // Claude Code can bind a managed Worker reservation, but its relay
        // does not enforce that reservation's token grant during dispatch.
        AgentRole::Auditor | AgentRole::Worker => matches!(
            runtime,
            Some(SupervisorRuntime::Codex | SupervisorRuntime::GeminiCli)
        ),
        _ => true,
    }
}

#[derive(Debug, thiserror::Error)]
#[error("automatic selector replay failed preflight: {message}")]
pub(super) struct SelectorReplayRefusal {
    provenance: Box<SelectionProvenance>,
    message: String,
}

pub(super) fn nested_worker_selection_refusal(
    error: &anyhow::Error,
    parent_id: &str,
    worker_id: &str,
    attempt: usize,
    primary_cause: SupervisorSelectionEventCause,
) -> Option<SupervisorSelectionEvent> {
    let refusal = error.downcast_ref::<SelectorReplayRefusal>()?;
    (refusal.provenance.status == DecisionStatus::FailClosed && refusal.provenance.choice.is_none())
        .then(|| SupervisorSelectionEvent {
            assignment_id: Some(worker_id.to_string()),
            parent_assignment_id: Some(parent_id.to_string()),
            attempt,
            role: AgentRole::Worker,
            primary_cause,
            provenance: refusal.provenance.as_ref().clone(),
        })
}

pub(super) fn write_launch_selection_receipt(
    artifacts: &Mutex<SharedSupervisorArtifacts<'_>>,
    relative: &Path,
    selection: std::result::Result<&[SupervisorSelectionEvent], &anyhow::Error>,
) -> Result<()> {
    let receipt = match selection {
        Ok([]) => return Ok(()),
        Ok(events) => json!({
            "schema": "mars.launch_selection_receipt.v1",
            "decisions": events
        }),
        Err(error) => json!({
            "schema": "mars.launch_selection_receipt.v1",
            "error": error.to_string(),
            "provenance": error.downcast_ref::<SelectorReplayRefusal>()
                .map(|refusal| refusal.provenance.as_ref()),
        }),
    };
    with_supervisor_artifacts(artifacts, |writer, _| {
        write_artifact_json(
            writer,
            relative,
            &receipt,
            MAX_SUPERVISOR_REPORT_BYTES,
            ArtifactFileDisposition::PrivateEvidence,
        )
    })
}

fn attach_this_run_exclusions(
    decision: &mut SelectionProvenance,
    exclusions: &[String],
) -> Result<()> {
    if exclusions.is_empty() {
        return Ok(());
    }
    if let Some(history) = decision.outcome_history.as_mut() {
        for exclusion in exclusions {
            if !history
                .exclusions
                .iter()
                .any(|existing| existing == exclusion)
            {
                history.exclusions.push(exclusion.clone());
            }
        }
        history.exclusions.sort();
        return Ok(());
    }
    decision.outcome_history = Some(crate::selection::AuthenticatedOutcomeHistoryProvenance {
        snapshot_sha256: crate::artifacts::state_auth::sha256_hex(&serde_json::to_vec(exclusions)?),
        source_digests: Vec::new(),
        exclusions: exclusions.to_vec(),
        projected_attempt_count: 0,
    });
    Ok(())
}

fn merge_this_run_outcomes_into_input(
    input: &mut SelectionInput,
    this_run_outcomes: &[OutcomeRecord],
) {
    for outcome in this_run_outcomes {
        if outcome.task != input.task
            || outcome.assignment_shape_identity != input.assignment_shape_identity
        {
            continue;
        }
        if input
            .outcomes
            .iter()
            .any(|existing| existing.attempt_id == outcome.attempt_id)
        {
            continue;
        }
        input.outcomes.push(outcome.clone());
    }
}

fn role_for_task_profile(task: &TaskProfile) -> Result<AgentRole> {
    match task.authority_role {
        AuthorityRole::AcceptanceGate => Ok(AgentRole::Supervisor),
        AuthorityRole::Delegating => Ok(AgentRole::ChildOrchestrator),
        AuthorityRole::TerminalLeaf if task.task_class == JUDGMENT_SELECTION_TASK_CLASS => {
            Ok(AgentRole::Researcher)
        }
        AuthorityRole::TerminalLeaf => Ok(AgentRole::Worker),
        AuthorityRole::FailureClassification => Ok(AgentRole::GateClassifier),
        AuthorityRole::ReviewAuditor => Ok(AgentRole::Auditor),
        authority => {
            bail!("selector task authority '{authority:?}' does not map to a supervisor role")
        }
    }
}

fn required_selector_roles(plan: &SupervisorPlan) -> Vec<AgentRole> {
    // Parent acceptance, independent audit, and failure classification remain
    // reachable control paths even for a single terminal assignment.
    let mut roles = BTreeSet::from([
        AgentRole::Supervisor,
        AgentRole::GateClassifier,
        AgentRole::Auditor,
    ]);
    for assignment in &plan.assignments {
        roles.insert(assignment.role);
        for worker in &assignment.worker_assignments {
            roles.insert(worker.role);
        }
    }
    roles.into_iter().collect()
}

fn required_selector_roles_with_contract_revision(
    plan: &SupervisorPlan,
    contract_revision: bool,
) -> Vec<AgentRole> {
    let mut roles = required_selector_roles(plan);
    if contract_revision && !roles.contains(&AgentRole::ChildOrchestrator) {
        roles.push(AgentRole::ChildOrchestrator);
        roles.sort_unstable();
    }
    roles
}

#[cfg(test)]
fn all_selector_roles() -> &'static [AgentRole] {
    &[
        AgentRole::Supervisor,
        AgentRole::ChildOrchestrator,
        AgentRole::Worker,
        AgentRole::GateClassifier,
        AgentRole::Auditor,
    ]
}

struct EligibleReviewLensCandidate<'a> {
    runtime: SupervisorRuntime,
    candidate: &'a CandidateKey,
    total_score: u64,
}

impl EligibleReviewLensCandidate<'_> {
    fn sort_key(&self) -> (u64, &str, &str, &str) {
        (
            self.total_score,
            self.candidate.runtime.as_str(),
            self.candidate.model.as_str(),
            self.candidate.effort.as_str(),
        )
    }
}

pub(super) fn review_launchable_runtimes(
    primary_runtime: SupervisorRuntime,
    account_observations: &[(SupervisorRuntime, AccountObserveResult)],
) -> BTreeSet<&'static str> {
    if primary_runtime == SupervisorRuntime::Fake {
        return BTreeSet::from([runtime_name(SupervisorRuntime::Fake)]);
    }
    let mut launchable = BTreeSet::new();
    if primary_runtime != SupervisorRuntime::DeepSeek {
        launchable.insert(runtime_name(primary_runtime));
    }
    for (observed_runtime, _) in account_observations {
        if !matches!(
            observed_runtime,
            SupervisorRuntime::DeepSeek | SupervisorRuntime::Fake
        ) && (*observed_runtime != SupervisorRuntime::Codex
            || primary_runtime == SupervisorRuntime::Codex)
        {
            launchable.insert(runtime_name(*observed_runtime));
        }
    }
    for local_runtime in [SupervisorRuntime::Antigravity, SupervisorRuntime::Vibe] {
        if super::runtime_executables::bound_catalog_program(local_runtime).is_some_and(|program| {
            super::runtime_executables::validate_executable(&program).is_ok()
        }) {
            launchable.insert(runtime_name(local_runtime));
        }
    }
    launchable
}

pub(super) fn bind_automatic_review_lenses_to_auditor_selection(
    plan: &mut SupervisorPlan,
    auditor_provenance: Option<&SelectionProvenance>,
    primary_runtime: SupervisorRuntime,
    review_launchable_runtimes: &BTreeSet<&'static str>,
) -> Result<()> {
    let selection = plan
        .role_models
        .get(&AgentRole::Auditor)
        .context("automatic selector did not resolve an auditor model")?;
    let primary_model = selection
        .model
        .as_ref()
        .context("automatic selector returned a runtime-default auditor model")?;
    let primary_effort = selection.reasoning_effort.clone();
    // Respect explicit Auditor overrides by keeping all default lenses bound
    // homogeneously to the user-authored Auditor choice.
    let auditor_provenance = auditor_provenance
        .filter(|provenance| provenance.normalized_input.debug_override.is_none());
    let winning_auditor_runtime = auditor_provenance
        .and_then(|provenance| provenance.choice.as_ref())
        .and_then(|choice| runtime_from_name(&choice.candidate.runtime).ok())
        .unwrap_or(primary_runtime);

    let eligible_candidates: Vec<EligibleReviewLensCandidate<'_>> = auditor_provenance
        .map(|provenance| {
            let allowed_runtimes: BTreeSet<&'static str> = provenance
                .normalized_input
                .constraints
                .allowed_runtimes
                .iter()
                .filter_map(|name| runtime_from_name(name).ok().map(runtime_name))
                .collect();
            provenance
                .candidate_set
                .iter()
                .filter(|entry| entry.eligible)
                .filter_map(|entry| {
                    let runtime = runtime_from_name(&entry.candidate.runtime).ok()?;
                    if !allowed_runtimes.contains(runtime_name(runtime)) {
                        return None;
                    }
                    if !review_launchable_runtimes.contains(runtime_name(runtime)) {
                        return None;
                    }
                    if runtime == SupervisorRuntime::DeepSeek {
                        return None;
                    }
                    if runtime == SupervisorRuntime::Fake
                        && winning_auditor_runtime != SupervisorRuntime::Fake
                    {
                        return None;
                    }
                    let total_score = entry
                        .score
                        .as_ref()
                        .map_or(u64::MAX, |score| score.total_score_microunits);
                    Some(EligibleReviewLensCandidate {
                        runtime,
                        candidate: &entry.candidate,
                        total_score,
                    })
                })
                .collect()
        })
        .unwrap_or_default();

    let has_distinct_candidate = eligible_candidates.iter().any(|entry| {
        entry.runtime != winning_auditor_runtime || entry.candidate.model != *primary_model
    });

    let mut assigned_runtimes = BTreeSet::from([runtime_name(winning_auditor_runtime)]);
    let mut assigned_models = BTreeSet::from([primary_model.clone()]);

    for (index, lens) in plan.review_lenses.iter_mut().enumerate() {
        let ReviewLensBackendConfig::Model {
            backend_id,
            model: lens_model,
            reasoning_effort,
            ..
        } = &mut lens.backend
        else {
            continue;
        };
        if index == 0 || !has_distinct_candidate {
            // Bind the authorized primary Auditor triple. Scope never invents an effort preference.
            *backend_id = "automatic".to_string();
            *lens_model = primary_model.clone();
            *reasoning_effort = primary_effort.clone();
            continue;
        }

        let selected = eligible_candidates
            .iter()
            .filter(|entry| !assigned_runtimes.contains(runtime_name(entry.runtime)))
            .min_by(|a, b| a.sort_key().cmp(&b.sort_key()))
            .or_else(|| {
                eligible_candidates
                    .iter()
                    .filter(|entry| !assigned_models.contains(&entry.candidate.model))
                    .min_by(|a, b| a.sort_key().cmp(&b.sort_key()))
            })
            .or_else(|| {
                eligible_candidates
                    .iter()
                    .min_by(|a, b| a.sort_key().cmp(&b.sort_key()))
            });

        if let Some(chosen) = selected {
            *lens_model = chosen.candidate.model.clone();
            *reasoning_effort = Some(selector_effort_as_str(chosen.candidate.effort).to_string());
            if chosen.runtime != winning_auditor_runtime {
                *backend_id = backend_id_for_runtime_name(runtime_name(chosen.runtime))?
                    .as_str()
                    .to_string();
            } else {
                *backend_id = "automatic".to_string();
            }
            assigned_runtimes.insert(runtime_name(chosen.runtime));
            assigned_models.insert(chosen.candidate.model.clone());
        } else {
            *backend_id = "automatic".to_string();
            *lens_model = primary_model.clone();
            *reasoning_effort = primary_effort.clone();
        }
    }
    Ok(())
}

fn validate_custom_review_lens_contracts(plan: &SupervisorPlan) -> Result<()> {
    let auditor = plan.role_models.get(&AgentRole::Auditor).context(
        "custom review lenses require an explicit selector-validated auditor role_models override",
    )?;
    auditor
        .model
        .as_deref()
        .context("selector-validated auditor override has no explicit model")?;
    auditor
        .reasoning_effort
        .as_deref()
        .context("selector-validated auditor override has no explicit reasoning effort")?;
    for lens in &plan.review_lenses {
        match &lens.backend {
            ReviewLensBackendConfig::Model {
                model,
                reasoning_effort,
                ..
            } => {
                if model.is_empty()
                    || reasoning_effort
                        .as_deref()
                        .and_then(selector_effort_from_str)
                        .is_none()
                {
                    bail!(
                        "custom review lens '{}' requires an explicit model and supported effort",
                        lens.id
                    );
                }
                // The generic Auditor selects the executor runtime and supplies the
                // assessed run inputs. Each authored lens is independently evaluated
                // and scoped to its own exact triple immediately before preparation.
            }
            ReviewLensBackendConfig::Precomputed { .. } => bail!(
                "custom precomputed review lens '{}' cannot be selector-bound safely because it has no executable reasoning-effort field",
                lens.id
            ),
        }
    }
    Ok(())
}

/// Constructed only by evaluation of an authored lens against the current
/// catalog and already assessed, frozen run input. It grants no budget,
/// filesystem, account-login or publication authority.
#[cfg(target_os = "linux")]
pub(super) struct SelectedReviewLens {
    decision: SelectionProvenance,
    authority: ReviewLensAuthority,
}

#[cfg(target_os = "linux")]
enum ReviewLensAuthority {
    Selected(Box<crate::selection::routing_policy::SelectedLaunchRequest>),
    LocalAuth { run_id: String },
}

#[cfg(target_os = "linux")]
pub(super) enum ReviewLensAccount<'a> {
    Selected {
        observation: &'a AccountObserveResult,
        expected_binding: &'a crate::selection::routing_policy::AccountBinding,
    },
    LocalAuth {
        run_id: &'a str,
    },
}

#[cfg(target_os = "linux")]
impl SelectedReviewLens {
    pub(super) fn bind(
        self,
    ) -> Result<(
        crate::selection::routing_policy::RoutingPolicyGuard,
        SelectionProvenance,
    )> {
        let receipt = self
            .decision
            .routing_policy
            .as_ref()
            .context("lens policy receipt")?;
        if crate::selection::routing_policy::current_routing_policy().as_ref()
            != Some(&receipt.frozen)
        {
            bail!("review lens frozen policy changed before binding");
        }
        // The existing guard saves the outer authorizations and restores them on
        // every exit, including preparation refusal and dispatch unwinding.
        // Registry reads revalidate earlier launches, including the Worker. Keep
        // those selector seals under the same frozen policy while replacing only
        // the Auditor's triple for this lens.
        let authorizations = crate::selection::routing_policy::captured_selected_authorizations();
        let guard =
            crate::selection::routing_policy::bind_routing_policy(Some(receipt.frozen.clone()))?;
        crate::selection::routing_policy::install_selected_authorizations(authorizations);
        crate::selection::routing_policy::seal_selected_candidate(
            AgentRole::Auditor.as_str(),
            &self.decision,
        )?;
        let candidate = &self
            .decision
            .choice
            .as_ref()
            .context("selected lens choice")?
            .candidate;
        match &self.authority {
            ReviewLensAuthority::Selected(launch) if candidate != launch.candidate() => {
                bail!("review lens launch differs from its selector decision");
            }
            ReviewLensAuthority::LocalAuth { run_id } => {
                if candidate.runtime == runtime_name(SupervisorRuntime::Antigravity) {
                    require_antigravity_local_review()?;
                } else if candidate.runtime == runtime_name(SupervisorRuntime::Vibe) {
                    require_vibe_local_review()?;
                } else {
                    require_local_auth_review(run_id)?;
                }
            }
            ReviewLensAuthority::Selected(_) => {}
        }
        crate::selection::routing_policy::validate_selected_launch(
            AgentRole::Auditor.as_str(),
            &candidate.runtime,
            &candidate.model,
            candidate.effort.as_str(),
        )?;
        Ok((guard, self.decision))
    }
}

#[cfg(target_os = "linux")]
pub(super) fn frozen_review_account_binding(
    runtime: SupervisorRuntime,
    run: &str,
) -> Result<Option<coding_agent_manager_lib::account_authority::SelectedAccountBinding>> {
    use crate::account_authority as authority;
    let binding =
        match runtime {
            SupervisorRuntime::Codex => match authority::codex_run_account_binding(run) {
                Some(authority::CodexRunAccountBinding::Selected(binding)) => {
                    Some(binding.to_selected_binding())
                }
                Some(authority::CodexRunAccountBinding::LocalAuth) => {
                    require_local_auth_review(run)?;
                    return Ok(None);
                }
                _ => None,
            },
            SupervisorRuntime::Grok => authority::grok_run_account_binding(run)
                .map(|binding| binding.to_selected_binding()),
            SupervisorRuntime::ClaudeCode => authority::claude_run_account_binding(run)
                .map(|binding| binding.to_selected_binding()),
            SupervisorRuntime::GeminiCli => authority::gemini_run_account_binding(run)
                .map(|binding| binding.to_selected_binding()),
            SupervisorRuntime::Cursor => authority::cursor_run_account_binding(run)
                .map(|binding| binding.to_selected_binding()),
            SupervisorRuntime::Antigravity => {
                require_antigravity_local_review()?;
                return Ok(None);
            }
            SupervisorRuntime::Vibe => {
                require_vibe_local_review()?;
                return Ok(None);
            }
            SupervisorRuntime::DeepSeek | SupervisorRuntime::Fake => None,
        };
    binding
        .map(Some)
        .context("review lens requires the run's frozen selected account or CAM-unconfigured LocalAuth Codex/Antigravity/Vibe binding")
}

#[cfg(target_os = "linux")]
fn require_local_auth_review(run_id: &str) -> Result<()> {
    if crate::account_authority::configured_cam_authority_socket().is_some()
        || crate::account_authority::codex_run_account_binding(run_id)
            != Some(crate::account_authority::CodexRunAccountBinding::LocalAuth)
    {
        bail!("local-auth review requires CAM unconfigured and the run's frozen LocalAuth Codex binding");
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn require_antigravity_local_review() -> Result<()> {
    let program = super::runtime_executables::bound_catalog_program(SupervisorRuntime::Antigravity)
        .context("Antigravity review lens requires a frozen executable binding")?;
    super::runtime_executables::validate_executable(&program)?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn require_vibe_local_review() -> Result<()> {
    let program = super::runtime_executables::bound_catalog_program(SupervisorRuntime::Vibe)
        .context("Vibe review lens requires a frozen executable binding")?;
    super::runtime_executables::validate_executable(&program)?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
#[cfg(target_os = "linux")]
pub(super) fn select_authored_review_lens(
    lens: &ReviewLensConfig,
    resolved_effort: &str,
    runtime: SupervisorRuntime,
    catalog: &RuntimeModelCatalog,
    baseline: &SelectionProvenance,
    account: ReviewLensAccount<'_>,
    quota: SupervisorQuotaSelectionInput<'_>,
) -> Result<SelectedReviewLens> {
    let observation = match &account {
        ReviewLensAccount::Selected {
            observation,
            expected_binding,
        } => {
            if &crate::selection::routing_policy::AccountBinding::from(&observation.binding)
                != *expected_binding
            {
                bail!("review lens selected account changed from the frozen run binding");
            }
            Some(*observation)
        }
        ReviewLensAccount::LocalAuth { run_id } => {
            if runtime == SupervisorRuntime::Codex {
                require_local_auth_review(run_id)?;
            } else if runtime == SupervisorRuntime::Antigravity {
                require_antigravity_local_review()?;
            } else if runtime == SupervisorRuntime::Vibe {
                require_vibe_local_review()?;
            } else {
                bail!("local-auth review is supported only for Codex, Antigravity, or Vibe");
            }
            None
        }
    };
    let ReviewLensBackendConfig::Model {
        model,
        reasoning_effort: Some(effort),
        ..
    } = &lens.backend
    else {
        bail!("review lens requires an executable explicit model/effort contract");
    };
    if effort != resolved_effort {
        bail!("review lens resolved effort differs from its authored contract");
    }
    super::prompts::validate_review_lens_runtime_selection(lens, runtime, catalog)?;
    let receipt = baseline
        .routing_policy
        .as_ref()
        .context("review lens requires an assessed Auditor decision")?;
    if baseline.status != DecisionStatus::Selected
        || receipt.role != AgentRole::Auditor.as_str()
        || baseline.normalized_input.task.authority_role != AuthorityRole::ReviewAuditor
        || baseline.normalized_input.task != baseline.normalized_task
        || crate::selection::routing_policy::current_routing_policy().as_ref()
            != Some(&receipt.frozen)
        || baseline.operator_prior_data != super::prior_input::current_provenance()
    {
        bail!("review lens lost its assessed run/policy/prior binding");
    }
    // Reuse the real assessment projection, frozen objective, priors, history
    // and constraints. No task morphology or authority is invented for a lens.
    // Refresh only the target lens runtime catalog so multi-runtime operator
    // quota pools remain aligned with the assessed catalog set while
    // `allowed_runtimes` restricts lens eligibility strictly to `runtime`.
    let mut input = baseline.normalized_input.clone();
    let refreshed = if let Some(observation) = observation {
        catalogs_from_account_observation(observation, runtime, &input.task, &input.priors)?
    } else {
        if input
            .catalogs
            .iter()
            .filter(|catalog| catalog.runtime == runtime.as_str())
            .any(|catalog| catalog.models.iter().any(|model| model.access.is_some()))
            || input
                .pools
                .iter()
                .filter(|pool| pool.runtime == runtime.as_str())
                .any(|pool| {
                    pool.observation_revision
                        .starts_with("account-observe-sha256:")
                })
        {
            bail!("local-auth review cannot reuse CAM account observations");
        }
        vec![runtime_catalog_from_priors(
            runtime.as_str(),
            catalog,
            &input.task,
            &input.priors,
        )?]
    };
    input.catalogs = refresh_runtime_catalogs(input.catalogs, runtime.as_str(), refreshed);
    input
        .constraints
        .allowed_runtimes
        .retain(|allowed| allowed == runtime.as_str());
    if input.constraints.allowed_runtimes.is_empty() {
        bail!("review lens runtime is outside the assessed run constraints");
    }
    input.debug_override = Some(DebugOverride {
        candidate: CandidateKey {
            runtime: runtime.as_str().to_string(),
            account_id: None,
            model: model.clone(),
            effort: selector_effort_from_str(effort).context("unsupported authored lens effort")?,
        },
        requested_by: "supervisor_plan.review_lenses".to_string(),
        reason: format!(
            "exact authored review lens '{}' after all hard eligibility gates",
            lens.id
        ),
    });
    input.constraints.allow_debug_override = true;
    if input.quota_source.is_some() != quota.context.is_some() {
        bail!("review lens operator quota binding changed");
    }
    if let Some(context) = quota.context {
        let source = input
            .quota_source
            .as_ref()
            .context("lens quota source")?
            .runtime
            .clone();
        apply_live_quota_selection_input(&mut input, context, quota.ledger, source.as_str())?;
    } else if let (Some(observation), Some(pool)) = (
        observation,
        input
            .pools
            .iter_mut()
            .find(|pool| pool.runtime == runtime.as_str()),
    ) {
        let quota = observed_account_quota(observation).unwrap_or_default();
        pool.pool_pressure_basis_points = quota.pressure_bp;
        pool.reset_remaining_basis_points = quota.reset_bp;
        pool.expected_burn_before_reset_basis_points = quota.expected_burn_bp;
        pool.observation_revision = account_observation_revision(observation)?;
    }
    input.operational_observations = Some(live_operational_observations(&input));
    let mut decision = select_with_live_switch_cost_for_policy(&input, Some(receipt))?;
    decision.outcome_history = baseline.outcome_history.clone();
    decision.operator_prior_data = baseline.operator_prior_data.clone();
    let requested = &input
        .debug_override
        .as_ref()
        .context("authored lens candidate")?
        .candidate;
    let choice = decision
        .choice
        .as_ref()
        .filter(|choice| {
            decision.status == DecisionStatus::Selected && &choice.candidate == requested
        })
        .with_context(|| {
            format!(
                "authored review lens '{}' was refused by the selector: {}; eligibility: {:?}",
                lens.id,
                decision.decision_reason,
                decision
                    .candidate_set
                    .iter()
                    .find(|entry| &entry.candidate == requested)
                    .map(|entry| &entry.ineligibility_reasons),
            )
        })?;
    let authority = match account {
        ReviewLensAccount::Selected { observation, .. } => {
            ReviewLensAuthority::Selected(Box::new(selected_launch_from_account_observation(
                choice.candidate.clone(),
                observation,
                &receipt.frozen,
                receipt.features.clone(),
                None,
            )?))
        }
        ReviewLensAccount::LocalAuth { run_id } => ReviewLensAuthority::LocalAuth {
            run_id: run_id.to_string(),
        },
    };
    Ok(SelectedReviewLens {
        decision,
        authority,
    })
}

fn authored_override_runtime(
    plan: &SupervisorPlan,
    role: AgentRole,
    primary: SupervisorRuntime,
) -> Result<SupervisorRuntime> {
    // Nested `worker_assignments` do not declare a runtime, so they cannot
    // move an explicit override off `primary`.
    let selected = plan
        .assignments
        .iter()
        .filter(|assignment| assignment.role == role)
        .filter_map(|assignment| assignment.runtime)
        .try_fold(None, |selected, authored| match selected {
            None => Ok(Some(authored)),
            Some(existing) if existing == authored => Ok(Some(existing)),
            Some(existing) => {
                bail!(
                    "conflicting authored runtimes for role '{}': '{}' and '{}'",
                    role.as_str(),
                    runtime_name(existing),
                    runtime_name(authored),
                )
            }
        })?;
    Ok(selected.unwrap_or(primary))
}

fn debug_override_for_role(
    role: AgentRole,
    runtime: SupervisorRuntime,
    configured: &RoleModelSelection,
) -> Result<DebugOverride> {
    let model = configured
        .model
        .clone()
        .context("explicit role_models entries are debug overrides and require a model")?;
    let requested_effort = configured
        .reasoning_effort
        .as_deref()
        .context("explicit role_models debug overrides require a reasoning_effort")?;
    let effort = selector_effort_from_str(requested_effort).with_context(|| {
        format!(
            "explicit role_models debug override for role '{}' has unsupported reasoning_effort '{}'",
            role.as_str(), requested_effort
        )
    })?;
    Ok(DebugOverride {
        candidate: CandidateKey {
            account_id: None,
            runtime: runtime_name(runtime).to_string(),
            model,
            effort,
        },
        requested_by: "supervisor_plan.role_models".to_string(),
        reason: format!(
            "explicit role_models binding for {} is a debug-only selector override",
            role.as_str()
        ),
    })
}

fn authored_role_selection(
    plan: &SupervisorPlan,
    role: AgentRole,
    primary: SupervisorRuntime,
) -> Result<(Option<DebugOverride>, Option<&str>)> {
    let Some(configured) = plan.role_models.get(&role) else {
        return Ok((None, None));
    };
    let runtime = authored_override_runtime(plan, role, primary)?;
    if runtime == SupervisorRuntime::GeminiCli
        && matches!(role, AgentRole::Worker | AgentRole::Auditor)
        && configured.reasoning_effort.is_some()
    {
        bail!(crate::external_agent::gemini_bridge::UNSUPPORTED_EFFORT);
    }
    if role == AgentRole::Worker && runtime == SupervisorRuntime::GeminiCli {
        let model = configured
            .model
            .as_deref()
            .context("Gemini requested model missing")?;
        return Ok((None, Some(model)));
    }
    Ok((
        Some(debug_override_for_role(role, runtime, configured)?),
        None,
    ))
}

#[derive(Clone)]
struct SelectionInputForRoleArgs<'a> {
    role: AgentRole,
    runtime: SupervisorRuntime,
    catalog: &'a RuntimeModelCatalog,
    advertised: &'a AdvertisedCatalogSet,
    admission: &'a SupervisorAdmissionPolicyInput,
    resolved_objective_profile: &'a ResolvedObjectiveProfile,
    quota_context: Option<&'a LiveQuotaSelectionContext>,
    quota_ledger: Option<&'a RunBudgetLedger>,
    account_observation: Option<&'a AccountObserveResult>,
    signals: DynamicSignals,
    debug_override: Option<DebugOverride>,
    history: Option<&'a FrozenOutcomeHistory>,
}

fn live_switch_cost_evidence(input: &SelectionInput) -> Vec<CandidateSwitchCostEvidence> {
    with_live_switch_cost_session(|session| session.evidence_for(input))
}

fn select_with_live_switch_cost(
    input: &SelectionInput,
) -> Result<SelectionProvenance, selection::SelectionError> {
    select_with_live_switch_cost_for_policy(input, None)
}

fn select_with_live_switch_cost_for_policy(
    input: &SelectionInput,
    routing_policy: Option<&crate::selection::routing_policy::RoutingPolicyReceipt>,
) -> Result<SelectionProvenance, selection::SelectionError> {
    let mut constrained = input.clone();
    selection::runtime_model_policy::constrain(&mut constrained);
    if super::runtime_executables::captured_binding().is_some() {
        super::runtime_executables::constrain_selection(&mut constrained);
    }
    let input = &constrained;
    let evidence = live_switch_cost_evidence(input);
    let provenance =
        selection::select_with_loaded_routing_policy(input, &evidence, routing_policy)?;
    if let Err(error) = route_live_four_arm_comparison(input) {
        return Err(selection::SelectionError::InvalidInput(format!(
            "live online-router four-arm comparison failed: {error:#}"
        )));
    }
    Ok(provenance)
}

pub(super) fn routing_features_from_plan(
    plan: &SupervisorPlan,
) -> crate::selection::routing_policy::TaskRoutingFeatures {
    // Assess terminal scopes: a genuine Execution parent contains its Workers,
    // so counting top-level assignments would incorrectly collapse their grain.
    let mut scopes: Vec<(&[PathBuf], &[String])> = Vec::new();
    let mut dependency_edges = 0usize;
    for assignment in &plan.assignments {
        dependency_edges = dependency_edges.saturating_add(assignment.decision_refs.len());
        if assignment.phase != AssignmentPhase::Execution {
            continue;
        }
        if assignment.worker_assignments.is_empty() {
            scopes.push((&assignment.assigned_paths, &assignment.semantic_modules));
        } else {
            scopes.extend(assignment.worker_assignments.iter().map(|worker| {
                (
                    worker.assigned_paths.as_slice(),
                    worker.semantic_modules.as_slice(),
                )
            }));
        }
    }
    let paths = scopes
        .iter()
        .flat_map(|scope| scope.0.iter())
        .collect::<BTreeSet<_>>();
    let modules = scopes
        .iter()
        .flat_map(|scope| scope.1.iter())
        .collect::<BTreeSet<_>>();
    let mut groups: Vec<usize> = (0..scopes.len()).collect();
    for left in 0..scopes.len() {
        for right in left + 1..scopes.len() {
            let overlap = scopes[left].0.iter().any(|a| {
                scopes[right]
                    .0
                    .iter()
                    .any(|b| a.starts_with(b) || b.starts_with(a))
            }) || scopes[left].1.iter().any(|a| scopes[right].1.contains(a));
            if overlap {
                let previous = groups[right];
                let joined = groups[left];
                for group in &mut groups {
                    if *group == previous {
                        *group = joined;
                    }
                }
            }
        }
    }
    let independent_groups = if dependency_edges != 0 && !scopes.is_empty() {
        // Decision references do not prove absence of cross-worker dependencies.
        1
    } else {
        groups.into_iter().collect::<BTreeSet<_>>().len()
    };
    crate::selection::routing_policy::TaskRoutingFeatures {
        scope_paths: paths.len(), scope_modules: modules.len(), complexity: 0, risk: 0, horizon: 0,
        context_tokens: 0, dependency_edges, independent_groups,
        evidence: vec!["Validated terminal Worker scopes and overlap-connected groups; decision dependencies conservatively join groups; complexity/risk/horizon/context are unassessed lower bounds".to_string()],
    }
}

/// Recount current lowered scopes independently from the assessed declaration.
/// Only the four assessed dimensions survive from the original input morphology.
pub(super) fn routing_features_with_assessment(
    plan: &SupervisorPlan,
    assessment: Option<&TaskRoutingAssessment>,
    frozen: Option<&crate::selection::routing_policy::FrozenRoutingPolicy>,
) -> Result<crate::selection::routing_policy::TaskRoutingFeatures> {
    routing_features_with_task_binding(
        plan,
        assessment,
        frozen,
        AssessmentTaskBinding::CurrentPlanTask,
    )
}

/// How an assessment's declared task must relate to the current plan before
/// its assessed dimensions may be used for selection.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum AssessmentTaskBinding {
    /// The declaration's declared_task must equal the current plan task.
    CurrentPlanTask,
    /// Authenticated evidence-only re-audit: the plan task is a rewritten
    /// label of the audited source assignment, so only the frozen-policy
    /// validation applies after the source-run authentication.
    AuthenticatedReauditSource,
}

pub(super) fn routing_features_with_task_binding(
    plan: &SupervisorPlan,
    assessment: Option<&TaskRoutingAssessment>,
    frozen: Option<&crate::selection::routing_policy::FrozenRoutingPolicy>,
    task_binding: AssessmentTaskBinding,
) -> Result<crate::selection::routing_policy::TaskRoutingFeatures> {
    let mut features = routing_features_from_plan(plan);
    if let Some(assessment) = assessment {
        let frozen = frozen.context("task assessment requires its frozen routing policy")?;
        match task_binding {
            AssessmentTaskBinding::CurrentPlanTask => {
                assessment.validate_for_task(frozen, &plan.task)?;
            }
            AssessmentTaskBinding::AuthenticatedReauditSource => {
                assessment.validate(frozen)?;
            }
        }
        features.complexity = assessment.features.complexity;
        features.risk = assessment.features.risk;
        features.horizon = assessment.features.horizon;
        features.context_tokens = assessment.features.context_tokens;
        features.evidence = assessment.features.evidence.clone();
        features.evidence.push(
            "Final-plan terminal scope/dependency/independence counts revalidated separately from assessed declaration morphology; score/context estimates remain policy heuristics".to_string(),
        );
    }
    Ok(features)
}

/// Authenticate the copied source assessment of an evidence-only re-audit
/// against its finalized source run before selection may use it. A source
/// plan without an assessment stays unassessed: the selector keeps refusing
/// unknown risk instead of inferring one. An assessment that fails the
/// frozen policy or differs from the authenticated source run's assessment
/// is refused before candidate evaluation.
pub(super) fn authenticated_reaudit_assessment<'a>(
    repo: &Path,
    plan: &SupervisorPlan,
    operation: &EvidenceOnlyReauditPlan,
    assessment: Option<&'a TaskRoutingAssessment>,
    frozen: Option<&crate::selection::routing_policy::FrozenRoutingPolicy>,
) -> Result<Option<&'a TaskRoutingAssessment>> {
    let assessment = match assessment {
        Some(assessment) => assessment,
        None => return Ok(None),
    };
    let frozen = frozen.context("task assessment requires its frozen routing policy")?;
    assessment.validate(frozen)?;
    let assignment = plan
        .assignments
        .iter()
        .find(|assignment| assignment.id == operation.assignment_id)
        .context("evidence-only re-audit plan lost its audited assignment")?;
    super::plan_api::verify_evidence_only_reaudit_source(
        repo,
        operation,
        assignment,
        Some(assessment),
    )?;
    Ok(Some(assessment))
}

pub(super) fn task_profile_with_assessment(
    role: AgentRole,
    assessment: Option<&TaskRoutingAssessment>,
    final_features: Option<&crate::selection::routing_policy::TaskRoutingFeatures>,
    frozen: Option<&crate::selection::routing_policy::FrozenRoutingPolicy>,
) -> Result<TaskProfile> {
    let mut base = task_profile_for_role(role);
    if let Some(assessment) = assessment {
        let frozen = frozen.context("task profile assessment requires its frozen policy")?;
        let final_features =
            final_features.context("assessed task profile requires final routing features")?;
        let projected = super::task_routing::project_task_profile_with_final_features(
            &base,
            assessment,
            final_features,
            frozen,
        )?;
        if projected.authority_role != base.authority_role
            || projected.task_class != base.task_class
        {
            bail!("task profile projection changed intrinsic authority or benchmark class");
        }
        Ok(projected)
    } else {
        base.risk = RiskLevel::Unknown;
        base.context = ContextSize::Unknown;
        base.horizon = TaskHorizon::Unknown;
        base.boundedness = Boundedness::Unknown;
        Ok(base)
    }
}

/// Keep the complete evaluator decision for the parent's run evidence. Only
/// authenticated parent-owned history may supply measured outcomes and costs.
#[cfg(all(test, target_os = "linux"))]
pub(super) fn select_normal_account_intake_with_history(
    plan: &SupervisorPlan,
    frozen: &crate::selection::routing_policy::FrozenRoutingPolicy,
    observations: &[(SupervisorRuntime, AccountObserveResult)],
    admission: &SupervisorAdmissionPolicyInput,
    objective: &ResolvedObjectiveProfile,
    history: Option<&FrozenOutcomeHistory>,
) -> Result<(
    Option<crate::selection::routing_policy::SelectedLaunchRequest>,
    SelectionProvenance,
)> {
    select_normal_account_intake_with_assessment(
        plan,
        frozen,
        observations,
        admission,
        objective,
        history,
        None,
    )
}

#[cfg(any(target_os = "linux", all(test, unix)))]
#[derive(Debug, Clone, PartialEq, Eq)]
struct NormalIntakeFeasibility {
    forbidden_primaries: BTreeSet<String>,
    feasible_primaries: Vec<SupervisorRuntime>,
}

#[cfg(any(target_os = "linux", all(test, unix)))]
#[derive(Debug, Clone, PartialEq, Eq)]
struct CandidatePrimaryFeasibility {
    runtime: SupervisorRuntime,
    feasible: bool,
    source_exhausted: bool,
}

#[cfg(any(target_os = "linux", all(test, unix)))]
struct WholePlanCandidateContext<'a> {
    plan: &'a SupervisorPlan,
    admission: &'a SupervisorAdmissionPolicyInput,
    candidate_primary: SupervisorRuntime,
    secondary_executables: &'a [(SupervisorRuntime, PathBuf)],
    quota_context: Option<&'a LiveQuotaSelectionContext>,
    quota_consumption: Option<&'a crate::optimizer::quota_pools::ConsumptionLedger>,
}

#[cfg(any(target_os = "linux", all(test, unix)))]
pub(super) fn bound_non_cam_secondary_executables() -> Vec<(SupervisorRuntime, PathBuf)> {
    [
        SupervisorRuntime::Antigravity,
        SupervisorRuntime::Vibe,
        SupervisorRuntime::DeepSeek,
    ]
    .into_iter()
    .filter_map(|runtime| {
        super::runtime_executables::bound_catalog_program(runtime).map(|program| (runtime, program))
    })
    .collect()
}

#[cfg(any(target_os = "linux", all(test, unix)))]
fn validate_normal_intake_quota_projection(
    quota_context: Option<&LiveQuotaSelectionContext>,
    quota_consumption: Option<&crate::optimizer::quota_pools::ConsumptionLedger>,
) -> Result<()> {
    let Some(quota_context) = quota_context else {
        return Ok(());
    };
    let consumption = quota_consumption
        .context("quota-aware normal intake requires an authenticated quota consumption ledger")?;
    let projected =
        selection::fail_closed_quota_selector_input(&quota_context.config.pools, consumption)
            .map_err(|error| anyhow!("quota-aware normal intake failed closed: {error}"))?;
    selection::runtime_pool_states(&projected).map_err(|error| {
        anyhow!("quota-aware normal intake pool projection failed closed: {error}")
    })?;
    Ok(())
}

#[cfg(any(target_os = "linux", all(test, unix)))]
fn evaluate_whole_plan_role_input_with_secondaries_and_quota(
    input: &mut SelectionInput,
    role: AgentRole,
    ctx: &WholePlanCandidateContext<'_>,
    receipt: &crate::selection::routing_policy::RoutingPolicyReceipt,
) -> Result<(bool, bool)> {
    let lookup_secondary = |runtime: SupervisorRuntime| -> Option<PathBuf> {
        ctx.secondary_executables
            .iter()
            .find(|(candidate, _)| *candidate == runtime)
            .map(|(_, path)| path.clone())
    };
    let base_catalog_count = input.catalogs.len();
    append_deepseek_research_catalog_with_program(
        &mut input.catalogs,
        role,
        &input.task,
        &input.priors,
        lookup_secondary(SupervisorRuntime::DeepSeek),
    )?;
    append_antigravity_catalog_with_program(
        &mut input.catalogs,
        role,
        input.debug_override.as_ref(),
        &input.task,
        &input.priors,
        lookup_secondary(SupervisorRuntime::Antigravity),
        None,
        None,
    )?;
    append_vibe_catalog_with_program(
        &mut input.catalogs,
        role,
        input.debug_override.as_ref(),
        &input.task,
        &input.priors,
        lookup_secondary(SupervisorRuntime::Vibe),
        None,
    )?;
    if input.catalogs.len() != base_catalog_count {
        for catalog in &input.catalogs[base_catalog_count..] {
            input.pools.push(primary_pool_for_selection(
                &catalog.runtime,
                ctx.admission,
                None,
            )?);
            input
                .constraints
                .allowed_runtimes
                .insert(catalog.runtime.clone());
        }
    }
    let mut source_exhausted = false;
    if let Some(quota_context) = ctx.quota_context {
        ensure_configured_secondary_quota_parity_with_lookup(
            input,
            role,
            Some(quota_context),
            &lookup_secondary,
        )?;
        let consumption = ctx.quota_consumption.context(
            "quota-aware normal intake requires an authenticated quota consumption ledger",
        )?;
        let Ok(source) =
            super::live_quota_pool_for_runtime(quota_context, runtime_name(ctx.candidate_primary))
        else {
            return Ok((false, false));
        };
        let catalog_runtimes: BTreeSet<&str> = input
            .catalogs
            .iter()
            .map(|catalog| catalog.runtime.as_str())
            .collect();
        let pool_runtimes: BTreeSet<&str> = quota_context
            .config
            .pools
            .iter()
            .map(|pool| pool.runtime.as_str())
            .collect();
        if catalog_runtimes != pool_runtimes {
            return Ok((false, false));
        }
        input.quota_source = Some(crate::optimizer::quota_pools::PoolReference {
            runtime: source.runtime.clone(),
            account: source.account.clone(),
            window: source.window,
        });
        selection::apply_fail_closed_quota_pools(input, &quota_context.config.pools, consumption)
            .map_err(|error| anyhow!("quota-aware normal intake failed closed: {error}"))?;
        source_exhausted = input
            .quota_source
            .as_ref()
            .and_then(|source_ref| {
                input
                    .pools
                    .iter()
                    .find(|pool| pool.pool_reference.as_ref() == Some(source_ref))
            })
            .is_some_and(|pool| pool.exhausted);
        input.operational_observations = Some(live_operational_observations(input));
    }
    apply_plan_launch_compatibility_for_role(ctx.plan, role, input, true);
    selection::runtime_model_policy::constrain(input);
    let decision = selection::select_with_loaded_routing_policy(input, &[], Some(receipt))?;
    Ok((
        decision.status == DecisionStatus::Selected,
        source_exhausted,
    ))
}

#[cfg(any(target_os = "linux", all(test, unix)))]
fn finalize_normal_intake_feasibility(
    mut forbidden: BTreeSet<String>,
    feasibility: Vec<CandidatePrimaryFeasibility>,
) -> NormalIntakeFeasibility {
    let any_non_exhausted_feasible = feasibility
        .iter()
        .any(|entry| entry.feasible && !entry.source_exhausted);
    let mut feasible_primaries = Vec::new();
    for entry in feasibility {
        if !entry.feasible || (any_non_exhausted_feasible && entry.source_exhausted) {
            forbidden.insert(runtime_name(entry.runtime).to_string());
        } else {
            feasible_primaries.push(entry.runtime);
        }
    }
    NormalIntakeFeasibility {
        forbidden_primaries: forbidden,
        feasible_primaries,
    }
}

#[cfg(all(test, target_os = "linux"))]
pub(super) fn select_normal_account_intake_with_assessment(
    plan: &SupervisorPlan,
    frozen: &crate::selection::routing_policy::FrozenRoutingPolicy,
    observations: &[(SupervisorRuntime, AccountObserveResult)],
    admission: &SupervisorAdmissionPolicyInput,
    objective: &ResolvedObjectiveProfile,
    history: Option<&FrozenOutcomeHistory>,
    assessment: Option<&TaskRoutingAssessment>,
) -> Result<(
    Option<crate::selection::routing_policy::SelectedLaunchRequest>,
    SelectionProvenance,
)> {
    let quota_binding = super::current_operator_quota_config_binding();
    let quota_context = quota_binding
        .as_ref()
        .map(|binding| super::live_quota_context_for_run(&binding.repo))
        .transpose()?
        .flatten();
    let quota_consumption = match (quota_binding.as_ref(), quota_context.as_ref()) {
        (Some(binding), Some(context)) => {
            let workspace =
                crate::budget_ledger::WorkspaceBudgetLedger::open_or_create(&binding.repo)
                    .context(
                        "failed to open authenticated workspace budget ledger for quota-aware normal intake",
                    )?;
            Some(
                workspace
                    .quota_consumption_ledger(&context.config, crate::budget_ledger::unix_now()?)
                    .context(
                        "failed to project authenticated quota consumption for normal intake",
                    )?,
            )
        }
        _ => None,
    };
    let secondary_executables = bound_non_cam_secondary_executables();
    select_normal_account_intake_with_assessment_and_context(
        plan,
        frozen,
        observations,
        admission,
        objective,
        history,
        assessment,
        quota_context.as_ref(),
        quota_consumption.as_ref(),
        &secondary_executables,
        false,
    )
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
pub(super) fn select_normal_account_intake_with_assessment_and_context(
    plan: &SupervisorPlan,
    frozen: &crate::selection::routing_policy::FrozenRoutingPolicy,
    observations: &[(SupervisorRuntime, AccountObserveResult)],
    admission: &SupervisorAdmissionPolicyInput,
    objective: &ResolvedObjectiveProfile,
    history: Option<&FrozenOutcomeHistory>,
    assessment: Option<&TaskRoutingAssessment>,
    quota_context: Option<&LiveQuotaSelectionContext>,
    quota_consumption: Option<&crate::optimizer::quota_pools::ConsumptionLedger>,
    secondary_executables: &[(SupervisorRuntime, PathBuf)],
    explicit_secondary_allowlist: bool,
) -> Result<(
    Option<crate::selection::routing_policy::SelectedLaunchRequest>,
    SelectionProvenance,
)> {
    // Projection of unknown access must use this exact frozen argument, not an
    // unrelated caller's ambient policy. Restore the caller's binding on exit.
    let _policy = crate::selection::routing_policy::bind_routing_policy(Some(frozen.clone()))?;
    let role = plan
        .assignments
        .first()
        .context("normal intake has no assignment")?
        .role;
    let feasibility = evaluate_whole_plan_normal_intake_feasibility(
        plan,
        frozen,
        observations,
        admission,
        objective,
        history,
        assessment,
        quota_context,
        quota_consumption,
        secondary_executables,
        explicit_secondary_allowlist,
    )?;
    let (selected, decision) = select_account_intake_for_role_with_assessment_and_forbidden(
        plan,
        frozen,
        observations,
        admission,
        objective,
        history,
        role,
        assessment,
        &feasibility.forbidden_primaries,
    )?;
    if selected.is_some() || feasibility.feasible_primaries.is_empty() {
        return Ok((selected, decision));
    }

    // Whole-plan feasibility proved that at least one allowed primary can
    // satisfy every required role using its surviving runtime set, even though
    // a surviving secondary runtime (rather than the primary itself) executes
    // the first assignment's role. Select the primary on the first required
    // role where a feasible primary is directly eligible so mixed-runtime
    // plans are not spuriously refused at intake.
    let mut fallback_roles = vec![
        AgentRole::Supervisor,
        AgentRole::GateClassifier,
        AgentRole::Auditor,
    ];
    for req_role in required_selector_roles(plan) {
        if !fallback_roles.contains(&req_role) {
            fallback_roles.push(req_role);
        }
    }
    for fallback_role in fallback_roles {
        if fallback_role == role {
            continue;
        }
        let (fallback_selected, fallback_decision) =
            select_account_intake_for_role_with_assessment_and_forbidden(
                plan,
                frozen,
                observations,
                admission,
                objective,
                history,
                fallback_role,
                assessment,
                &feasibility.forbidden_primaries,
            )?;
        if fallback_selected.is_some() {
            return Ok((fallback_selected, fallback_decision));
        }
    }
    Ok((selected, decision))
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
fn evaluate_whole_plan_normal_intake_feasibility(
    plan: &SupervisorPlan,
    frozen: &crate::selection::routing_policy::FrozenRoutingPolicy,
    observations: &[(SupervisorRuntime, AccountObserveResult)],
    admission: &SupervisorAdmissionPolicyInput,
    objective: &ResolvedObjectiveProfile,
    history: Option<&FrozenOutcomeHistory>,
    assessment: Option<&TaskRoutingAssessment>,
    quota_context: Option<&LiveQuotaSelectionContext>,
    quota_consumption: Option<&crate::optimizer::quota_pools::ConsumptionLedger>,
    secondary_executables: &[(SupervisorRuntime, PathBuf)],
    explicit_secondary_allowlist: bool,
) -> Result<NormalIntakeFeasibility> {
    let mut available = Vec::new();
    for (runtime, _) in observations {
        if !available.contains(runtime) {
            available.push(*runtime);
        }
    }
    let quota_runtimes = quota_context.map(|context| {
        context
            .config
            .pools
            .iter()
            .map(|pool| pool.runtime.as_str().to_string())
            .collect::<BTreeSet<_>>()
    });
    let non_cam_secondaries: Vec<(SupervisorRuntime, PathBuf)> = secondary_executables
        .iter()
        .filter(|(runtime, _)| is_non_cam_operator_declared_runtime(*runtime))
        .cloned()
        .collect();
    let secondary_runtimes: Vec<SupervisorRuntime> = secondary_executables
        .iter()
        .map(|(runtime, _)| *runtime)
        .collect();
    let forbidden = launch_incompatible_normal_intake_runtimes_with_quota_and_secondaries(
        plan,
        &available,
        quota_runtimes.as_ref(),
        &secondary_runtimes,
        explicit_secondary_allowlist,
    );
    let remaining: Vec<SupervisorRuntime> = available
        .iter()
        .copied()
        .filter(|runtime| !forbidden.contains(runtime_name(*runtime)))
        .collect();
    if remaining.is_empty()
        || (remaining.len() == 1
            && forbidden.is_empty()
            && assessment.is_none()
            && quota_context.is_none()
            && non_cam_secondaries.is_empty())
    {
        return Ok(NormalIntakeFeasibility {
            forbidden_primaries: forbidden,
            feasible_primaries: Vec::new(),
        });
    }
    validate_normal_intake_quota_projection(quota_context, quota_consumption)?;

    // Selecting a non-Codex primary drops secondary Codex before preflight
    // (`scheduler.rs:8300-8305`), attached operator quota filtering projects
    // authenticated consumption and pool exhaustion against the selected
    // primary's source pool, and qualified non-CAM secondaries (Antigravity,
    // Vibe, DeepSeek) participate alongside surviving CAM catalogs at
    // preflight. Verify every required plan role (including mandatory judgment
    // roles Supervisor, GateClassifier, and Auditor) on each candidate
    // primary's surviving runtime set before admitting it for CAM primary
    // selection.
    let required_roles = required_selector_roles(plan);
    let surviving_observations_for =
        |candidate_primary: SupervisorRuntime| -> Vec<(SupervisorRuntime, AccountObserveResult)> {
            observations
                .iter()
                .filter(|(rt, _)| {
                    if *rt == candidate_primary {
                        return true;
                    }
                    if candidate_primary != SupervisorRuntime::Codex
                        && *rt == SupervisorRuntime::Codex
                    {
                        return false;
                    }
                    if explicit_secondary_allowlist
                        && !secondary_executables
                            .iter()
                            .any(|(allowed_rt, _)| *allowed_rt == *rt)
                    {
                        return false;
                    }
                    true
                })
                .filter(|(rt, _)| {
                    explicit_secondary_allowlist
                        || quota_runtimes
                            .as_ref()
                            .is_none_or(|allowed| allowed.contains(runtime_name(*rt)))
                })
                .cloned()
                .collect()
        };
    let can_cache_by_codex =
        quota_context.is_none() && non_cam_secondaries.is_empty() && !explicit_secondary_allowlist;
    let mut cached_codex_result: Option<(bool, bool)> = None;
    let mut cached_non_codex_result: Option<(bool, bool)> = None;
    let mut feasibility = Vec::with_capacity(remaining.len());
    for &candidate in &remaining {
        let is_codex = candidate == SupervisorRuntime::Codex;
        let cached = if can_cache_by_codex {
            if is_codex {
                cached_codex_result
            } else {
                cached_non_codex_result
            }
        } else {
            None
        };
        let (feasible, source_exhausted) = if let Some(value) = cached {
            value
        } else {
            let surviving = surviving_observations_for(candidate);
            let evaluated = if surviving.is_empty() {
                (false, false)
            } else {
                let candidate_ctx = WholePlanCandidateContext {
                    plan,
                    admission,
                    candidate_primary: candidate,
                    secondary_executables: &non_cam_secondaries,
                    quota_context,
                    quota_consumption,
                };
                let mut ok = true;
                let mut candidate_exhausted = false;
                for &req_role in &required_roles {
                    let receipt = crate::selection::routing_policy::RoutingPolicyReceipt {
                        frozen: frozen.clone(),
                        role: req_role.as_str().to_string(),
                        features: routing_features_with_assessment(plan, assessment, Some(frozen))?,
                    };
                    let mut input = build_account_intake_selection_input(
                        &surviving, admission, objective, history, req_role, assessment, &receipt,
                        frozen,
                    )?;
                    let (role_ok, role_exhausted) =
                        evaluate_whole_plan_role_input_with_secondaries_and_quota(
                            &mut input,
                            req_role,
                            &candidate_ctx,
                            &receipt,
                        )?;
                    candidate_exhausted |= role_exhausted;
                    if !role_ok {
                        ok = false;
                        break;
                    }
                }
                (ok, candidate_exhausted)
            };
            if can_cache_by_codex {
                if is_codex {
                    cached_codex_result = Some(evaluated);
                } else {
                    cached_non_codex_result = Some(evaluated);
                }
            }
            evaluated
        };
        feasibility.push(CandidatePrimaryFeasibility {
            runtime: candidate,
            feasible,
            source_exhausted,
        });
    }
    Ok(finalize_normal_intake_feasibility(forbidden, feasibility))
}

/// Select the required review role before evaluation. The caller must keep its
/// matching frozen-policy guard alive through launch. This seals only the
/// selector tuple; live account, executable, run, protocol and confinement
/// authority remain the downstream launch constructor's responsibility.
#[cfg(target_os = "linux")]
pub(crate) fn select_account_review_auditor(
    plan: &SupervisorPlan,
    frozen: &crate::selection::routing_policy::FrozenRoutingPolicy,
    observations: &[(
        SupervisorRuntime,
        coding_agent_manager_lib::account_authority::AccountObserveResult,
    )],
    admission: &SupervisorAdmissionPolicyInput,
    objective: &ResolvedObjectiveProfile,
) -> Result<(
    Option<crate::selection::routing_policy::SelectedLaunchRequest>,
    SelectionProvenance,
)> {
    if crate::selection::routing_policy::current_routing_policy().as_ref() != Some(frozen) {
        bail!("account review requires the caller's matching frozen routing policy");
    }
    let (selected, decision) = select_account_intake_for_role_with_history(
        plan,
        frozen,
        observations,
        admission,
        objective,
        None,
        AgentRole::Auditor,
    )?;
    validate_and_seal_account_review_selection(frozen, selected.as_ref(), &decision)?;
    Ok((selected, decision))
}

/// Supply validated task decision data without changing account or launch authority.
/// Missing assessment retains the existing unassessed, fail-closed API.
#[cfg(target_os = "linux")]
pub(crate) fn select_account_review_auditor_with_assessment(
    plan: &SupervisorPlan,
    frozen: &crate::selection::routing_policy::FrozenRoutingPolicy,
    observations: &[(SupervisorRuntime, AccountObserveResult)],
    admission: &SupervisorAdmissionPolicyInput,
    objective: &ResolvedObjectiveProfile,
    assessment: Option<&TaskRoutingAssessment>,
) -> Result<(
    Option<crate::selection::routing_policy::SelectedLaunchRequest>,
    SelectionProvenance,
)> {
    let Some(assessment) = assessment else {
        return crate::supervise::select_account_review_auditor(
            plan,
            frozen,
            observations,
            admission,
            objective,
        );
    };
    if crate::selection::routing_policy::current_routing_policy().as_ref() != Some(frozen) {
        bail!("account review requires the caller's matching frozen routing policy");
    }
    let (selected, decision) = select_account_intake_for_role_with_assessment(
        plan,
        frozen,
        observations,
        admission,
        objective,
        None,
        AgentRole::Auditor,
        Some(assessment),
    )?;
    validate_and_seal_account_review_selection(frozen, selected.as_ref(), &decision)?;
    Ok((selected, decision))
}

#[cfg(target_os = "linux")]
fn validate_and_seal_account_review_selection(
    frozen: &crate::selection::routing_policy::FrozenRoutingPolicy,
    selected: Option<&crate::selection::routing_policy::SelectedLaunchRequest>,
    decision: &SelectionProvenance,
) -> Result<()> {
    use crate::selection::routing_policy::{
        current_routing_policy, seal_selected_candidate, validate_selected_launch,
    };
    let receipt = decision
        .routing_policy
        .as_ref()
        .context("account review selection is missing its frozen-policy receipt")?;
    if &receipt.frozen != frozen
        || receipt.role != AgentRole::Auditor.as_str()
        || current_routing_policy().as_ref() != Some(frozen)
        || decision.normalized_input.task.authority_role != AuthorityRole::ReviewAuditor
    {
        bail!("account review selection has a foreign role or frozen-policy receipt");
    }
    let Some(selected) = selected else {
        if decision.status == DecisionStatus::Selected {
            bail!("selected account review is missing its launch request");
        }
        return Ok(());
    };
    let choice = decision
        .choice
        .as_ref()
        .context("account review selection is missing its selected choice")?;
    if decision.status != DecisionStatus::Selected
        || &choice.candidate != selected.candidate()
        || selected.policy_digest != frozen.sha256
        || selected.task_features != receipt.features
    {
        bail!("account review launch request differs from its evaluator decision");
    }
    seal_selected_candidate(AgentRole::Auditor.as_str(), decision)?;
    let candidate = selected.candidate();
    validate_selected_launch(
        AgentRole::Auditor.as_str(),
        &candidate.runtime,
        &candidate.model,
        candidate.effort.as_str(),
    )
}

#[cfg(target_os = "linux")]
fn select_account_intake_for_role_with_history(
    plan: &SupervisorPlan,
    frozen: &crate::selection::routing_policy::FrozenRoutingPolicy,
    observations: &[(SupervisorRuntime, AccountObserveResult)],
    admission: &SupervisorAdmissionPolicyInput,
    objective: &ResolvedObjectiveProfile,
    history: Option<&FrozenOutcomeHistory>,
    role: AgentRole,
) -> Result<(
    Option<crate::selection::routing_policy::SelectedLaunchRequest>,
    SelectionProvenance,
)> {
    select_account_intake_for_role_with_assessment(
        plan,
        frozen,
        observations,
        admission,
        objective,
        history,
        role,
        None,
    )
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
fn select_account_intake_for_role_with_assessment(
    plan: &SupervisorPlan,
    frozen: &crate::selection::routing_policy::FrozenRoutingPolicy,
    observations: &[(SupervisorRuntime, AccountObserveResult)],
    admission: &SupervisorAdmissionPolicyInput,
    objective: &ResolvedObjectiveProfile,
    history: Option<&FrozenOutcomeHistory>,
    role: AgentRole,
    assessment: Option<&TaskRoutingAssessment>,
) -> Result<(
    Option<crate::selection::routing_policy::SelectedLaunchRequest>,
    SelectionProvenance,
)> {
    select_account_intake_for_role_with_assessment_and_forbidden(
        plan,
        frozen,
        observations,
        admission,
        objective,
        history,
        role,
        assessment,
        &BTreeSet::new(),
    )
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
fn build_account_intake_selection_input(
    observations: &[(SupervisorRuntime, AccountObserveResult)],
    admission: &SupervisorAdmissionPolicyInput,
    objective: &ResolvedObjectiveProfile,
    history: Option<&FrozenOutcomeHistory>,
    role: AgentRole,
    assessment: Option<&TaskRoutingAssessment>,
    receipt: &crate::selection::routing_policy::RoutingPolicyReceipt,
    frozen: &crate::selection::routing_policy::FrozenRoutingPolicy,
) -> Result<SelectionInput> {
    let mut combined: Option<SelectionInput> = None;
    for (runtime, observation) in observations {
        let input = selection_input_for_role_with_assessment(
            SelectionInputForRoleArgs {
                role,
                runtime: *runtime,
                catalog: &RuntimeModelCatalog::OperatorDeclared,
                advertised: &AdvertisedCatalogSet::empty(),
                admission,
                resolved_objective_profile: objective,
                quota_context: None,
                quota_ledger: None,
                account_observation: Some(observation),
                signals: DynamicSignals {
                    retry_count: 0,
                    budget_signal: BudgetSignal::Continue,
                    previous_choice: None,
                    prior_failed_choices: Vec::new(),
                    previous_catalog_digest: None,
                    environment_rejections: vec![],
                    review_author_runtime: None,
                    accepted_task_cost_context: None,
                    accepted_task_cost_observations: Vec::new(),
                },
                debug_override: None,
                history,
            },
            assessment,
            Some(&receipt.features),
            Some(frozen),
        )?;
        if let Some(combined) = &mut combined {
            combined.catalogs.extend(input.catalogs);
            combined.pools.extend(input.pools);
            combined
                .constraints
                .allowed_runtimes
                .extend(input.constraints.allowed_runtimes);
        } else {
            combined = Some(input);
        }
    }
    combined.context(
        "normal intake requires a selected account with observed supported model/effort metadata",
    )
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
fn select_account_intake_for_role_with_assessment_and_forbidden(
    plan: &SupervisorPlan,
    frozen: &crate::selection::routing_policy::FrozenRoutingPolicy,
    observations: &[(SupervisorRuntime, AccountObserveResult)],
    admission: &SupervisorAdmissionPolicyInput,
    objective: &ResolvedObjectiveProfile,
    history: Option<&FrozenOutcomeHistory>,
    role: AgentRole,
    assessment: Option<&TaskRoutingAssessment>,
    extra_forbidden_runtimes: &BTreeSet<String>,
) -> Result<(
    Option<crate::selection::routing_policy::SelectedLaunchRequest>,
    SelectionProvenance,
)> {
    use crate::selection::routing_policy::RoutingPolicyReceipt;
    let receipt = RoutingPolicyReceipt {
        frozen: frozen.clone(),
        role: role.as_str().to_string(),
        features: routing_features_with_assessment(plan, assessment, Some(frozen))?,
    };
    let mut input = build_account_intake_selection_input(
        observations,
        admission,
        objective,
        history,
        role,
        assessment,
        &receipt,
        frozen,
    )?;
    // Keep observed catalogs non-empty so incompatible runtimes fail closed
    // with structured candidate audit evidence instead of an empty-catalog error.
    apply_plan_launch_compatibility_for_role(plan, role, &mut input, true);
    if !extra_forbidden_runtimes.is_empty() {
        input
            .constraints
            .forbidden_runtimes
            .extend(extra_forbidden_runtimes.iter().cloned());
        input
            .constraints
            .allowed_runtimes
            .retain(|runtime| !extra_forbidden_runtimes.contains(runtime));
    }
    selection::runtime_model_policy::constrain(&mut input);
    let mut decision = selection::select_with_loaded_routing_policy(&input, &[], Some(&receipt))?;
    decision.outcome_history = history.map(|snapshot| snapshot.provenance.clone());
    decision.operator_prior_data = super::prior_input::current_provenance();
    if decision.status != DecisionStatus::Selected {
        return Ok((None, decision));
    }
    let candidate = decision
        .choice
        .as_ref()
        .context("selected normal intake has no choice")?
        .candidate
        .clone();
    let observation = observation_for_candidate(observations, &candidate)
        .context("selected runtime account has no account observation")?;
    let selected = selected_launch_from_account_observation(
        candidate,
        observation,
        frozen,
        receipt.features,
        None,
    )?;
    Ok((Some(selected), decision))
}

pub(super) fn selector_priors_with_terminal_worker_economics() -> Result<selection::PriorDataset> {
    if let Some(priors) = super::prior_input::current_priors() {
        return Ok(priors);
    }
    base_selector_priors_with_terminal_worker_economics()
}

pub(super) fn base_selector_priors_with_terminal_worker_economics(
) -> Result<selection::PriorDataset> {
    let mut priors = selection::built_in_prior_dataset()?;
    #[cfg(test)]
    if TEST_SELECTOR_TRIPLE_RUNNER_UP_ENABLED.with(Cell::get) {
        let mut runner_up = priors
            .models
            .iter()
            .find(|prior| {
                prior.runtime == runtime_name(SupervisorRuntime::Codex)
                    && prior.model == FRONTIER_PROFILE_MODEL
            })
            .cloned()
            .context("selector-triple fixture requires the frontier Codex prior")?;
        runner_up.model = TEST_SELECTOR_TRIPLE_RUNNER_UP_MODEL.to_string();
        runner_up.source_id = "test-selector-triple-runner-up-fixture".to_string();
        runner_up.prior_scope =
            "test-only deterministic second delegating candidate for selector-triple coverage"
                .to_string();
        runner_up.limitations =
            vec!["test fixture only; not production model or authority evidence".to_string()];
        runner_up.prohibited_authority_roles = [
            AuthorityRole::TerminalLeaf,
            AuthorityRole::AcceptanceGate,
            AuthorityRole::ReviewAuditor,
            AuthorityRole::Audit,
            AuthorityRole::ConflictResolution,
            AuthorityRole::FailureClassification,
            AuthorityRole::GitPublication,
            AuthorityRole::UnknownJudgment,
        ]
        .into_iter()
        .collect();
        runner_up.one_shot_environment_fallbacks.clear();
        priors.revision = format!("{}+selector-triple-runner-up-fixture", priors.revision);
        priors.models.push(runner_up);
    }
    let Some(economics) = terminal_worker_economics_for_priors()? else {
        return Ok(priors);
    };
    if priors
        .models
        .iter()
        .any(|prior| prior.runtime == economics.runtime && prior.model == economics.model)
    {
        bail!(
            "built-in selector data already defines terminal routing evidence for '{}:{}'; refusing an ambiguous duplicate",
            economics.runtime,
            economics.model
        );
    }
    let effort = selector_effort_from_str(&economics.effort).with_context(|| {
        format!(
            "terminal routing economics names unsupported reasoning effort '{}'",
            economics.effort
        )
    })?;
    priors.revision = format!("{}+{}", priors.revision, economics.source_id);
    priors.models.push(selection::ModelPrior {
        runtime: economics.runtime,
        model: economics.model,
        observed_on: economics.observed_on,
        source_id: economics.source_id,
        prior_scope: economics.prior_scope,
        limitations: economics.limitations,
        prohibited: false,
        prohibition_reason: None,
        prohibited_authority_roles: [
            AuthorityRole::Delegating,
            AuthorityRole::AcceptanceGate,
            AuthorityRole::ReviewAuditor,
            AuthorityRole::Audit,
            AuthorityRole::ConflictResolution,
            AuthorityRole::FailureClassification,
            AuthorityRole::GitPublication,
            AuthorityRole::UnknownJudgment,
        ]
        .into_iter()
        .collect(),
        long_context_eligible: false,
        task_shape_ceiling: Some(selection::TaskShapeCeiling::bounded_terminal()),
        strong_gate_fallback_efforts: BTreeSet::new(),
        strength_rank: 40,
        omission_risk_bp: 0,
        reward_hack_risk_bp: 0,
        api_pricing: None,
        class_fit: vec![selection::ClassFitPrior {
            task_class: AUTOMATIC_SELECTION_TASK_CLASS.to_string(),
            effort,
            quality_basis_points: economics.quality_basis_points,
            sample_size: economics.sample_size,
            execution_cost_microunits: economics.execution_cost_microunits,
            review_cost_microunits: 0,
            rework_cost_microunits: 0,
            rereview_cost_microunits: 0,
        }],
        authority_evidence: Vec::new(),
        one_shot_environment_fallbacks: Vec::new(),
    });
    Ok(priors)
}

/// Production seed evidence names no terminal-worker identity, so no synthetic
/// prior row is injected; selection relies on operator priors and measured
/// evidence.
#[cfg(not(test))]
fn terminal_worker_economics_for_priors(
) -> Result<Option<crate::optimizer::objective::TerminalWorkerRoutingEconomics>> {
    Ok(None)
}

/// Tests derive a synthetic terminal-worker prior from the staged fixture.
#[cfg(test)]
fn terminal_worker_economics_for_priors(
) -> Result<Option<crate::optimizer::objective::TerminalWorkerRoutingEconomics>> {
    Ok(crate::optimizer::test_terminal_worker::routing_economics()?)
}

#[cfg(test)]
fn selection_input_for_role(args: SelectionInputForRoleArgs<'_>) -> Result<SelectionInput> {
    selection_input_for_role_with_assessment(args, None, None, None)
}

fn selection_input_for_role_with_assessment(
    args: SelectionInputForRoleArgs<'_>,
    assessment: Option<&TaskRoutingAssessment>,
    final_features: Option<&crate::selection::routing_policy::TaskRoutingFeatures>,
    frozen: Option<&crate::selection::routing_policy::FrozenRoutingPolicy>,
) -> Result<SelectionInput> {
    let SelectionInputForRoleArgs {
        role,
        runtime,
        catalog,
        advertised,
        admission,
        resolved_objective_profile,
        quota_context,
        quota_ledger,
        account_observation,
        signals,
        debug_override,
        history,
    } = args;
    let priors = selector_priors_with_terminal_worker_economics()?;
    let task = task_profile_with_assessment(role, assessment, final_features, frozen)?;
    let outcomes = history
        .map(|snapshot| snapshot.outcomes_for(&task))
        .unwrap_or_default();
    let runtime_name = runtime_name(runtime);
    let mut catalogs = constructed_selection_catalogs(
        role,
        runtime,
        catalog,
        advertised,
        &task,
        &priors,
        account_observation,
    )?;
    // Account catalogs are combined before adding operator-declared lanes.
    if account_observation.is_none() {
        append_vibe_catalog(
            &mut catalogs,
            role,
            debug_override.as_ref(),
            &task,
            &priors,
            advertised.vibe.as_ref(),
        )?;
        append_deepseek_worker_catalog(
            &mut catalogs,
            role,
            debug_override.as_ref(),
            &task,
            &priors,
        )?;
        append_antigravity_catalog(
            &mut catalogs,
            role,
            debug_override.as_ref(),
            &task,
            &priors,
            advertised.antigravity.as_ref(),
            advertised.antigravity_usage.as_ref(),
        )?;
    }
    let profile = priors
        .objective_profiles
        .first()
        .context("built-in selector data has no objective profile")?;
    let profile_name = profile.name.clone();
    let profile_version = profile.version;
    let primary_pool = primary_pool_for_selection(runtime_name, admission, account_observation)?;
    let mut pools = pools_for_constructed_catalogs(&catalogs, runtime_name, primary_pool);
    apply_live_runtime_usage_pools(&mut pools, admission, advertised);
    let allowed_runtimes = catalogs
        .iter()
        .map(|runtime_catalog| runtime_catalog.runtime.clone())
        .collect();
    let mut input = SelectionInput {
        task,
        assignment_shape_identity: None,
        catalogs,
        pools,
        quota_source: None,
        constraints: OperatorConstraints {
            allowed_runtimes,
            allowed_models: BTreeSet::new(),
            forbidden_runtimes: BTreeSet::new(),
            forbidden_models: BTreeSet::new(),
            forbidden_candidates: BTreeSet::new(),
            allow_debug_override: debug_override.is_some(),
        },
        priors,
        objective_profile: ObjectiveProfileRef {
            name: profile_name,
            version: profile_version,
            expected_digest: None,
        },
        resolved_objective_profile: resolved_objective_profile.clone(),
        outcomes,
        signals,
        debug_override,
        operational_observations: None,
    };
    if let Some(quota_context) = quota_context {
        ensure_configured_secondary_quota_parity(&mut input, role, Some(quota_context))?;
        apply_live_quota_selection_input(&mut input, quota_context, quota_ledger, runtime_name)?;
    }
    input.operational_observations = Some(live_operational_observations(&input));
    Ok(input)
}

/// Primaries without a CAM account binding (local-auth Codex when no CAM
/// authority socket is configured, plus Vibe, Antigravity, and DeepSeek which
/// have no CAM provider mapping) have no primary `AccountObserveResult`.
/// When the run binds secondary runtimes, retain their allowed CAM account
/// observations so they compete alongside the primary instead of being dropped
/// or causing a missing-primary-binding refusal. A configured CAM authority
/// with no Codex primary selection remains a refusal rather than unmanaged
/// admission.
fn account_catalog_set_for_primary(
    runtime: SupervisorRuntime,
    accounts: &[(SupervisorRuntime, AccountObserveResult)],
) -> Result<Vec<(SupervisorRuntime, AccountObserveResult)>> {
    if accounts.iter().any(|(observed, _)| *observed == runtime) {
        return Ok(accounts.to_vec());
    }
    #[cfg(target_os = "linux")]
    let non_cam_primary = matches!(
        runtime,
        SupervisorRuntime::Vibe | SupervisorRuntime::Antigravity | SupervisorRuntime::DeepSeek
    ) || (runtime == SupervisorRuntime::Codex
        && crate::account_authority::configured_cam_authority_socket().is_none());
    #[cfg(target_os = "linux")]
    if non_cam_primary {
        if super::runtime_executables::captured_binding().is_some() {
            return Ok(accounts
                .iter()
                .filter(|(observed, _)| {
                    *observed != runtime && super::runtime_executables::runtime_allowed(*observed)
                })
                .cloned()
                .collect());
        }
        return Ok(Vec::new());
    }
    #[cfg(target_os = "linux")]
    if runtime == SupervisorRuntime::Codex {
        bail!("configured CAM account catalog set is missing the selected primary runtime binding");
    }
    if accounts.is_empty() {
        return Ok(Vec::new());
    }
    bail!("account catalog set is missing the selected primary runtime binding");
}

fn selection_input_for_role_with_assessment_and_accounts(
    args: SelectionInputForRoleArgs<'_>,
    accounts: &[(SupervisorRuntime, AccountObserveResult)],
    assessment: Option<&TaskRoutingAssessment>,
    final_features: Option<&crate::selection::routing_policy::TaskRoutingFeatures>,
    frozen: Option<&crate::selection::routing_policy::FrozenRoutingPolicy>,
) -> Result<SelectionInput> {
    let accounts = account_catalog_set_for_primary(args.runtime, accounts)?;
    if accounts.is_empty() {
        return selection_input_for_role_with_assessment(args, assessment, final_features, frozen);
    }
    let has_primary_account = accounts
        .iter()
        .any(|(observed, _)| *observed == args.runtime);
    let mut runtimes = BTreeSet::new();
    let mut combined: Option<SelectionInput> = if has_primary_account {
        None
    } else {
        Some(selection_input_for_role_with_assessment(
            SelectionInputForRoleArgs {
                account_observation: None,
                quota_context: None,
                quota_ledger: None,
                ..args.clone()
            },
            assessment,
            final_features,
            frozen,
        )?)
    };
    let multi_account_runtimes = multi_account_runtime_names(&accounts);
    for (runtime, observation) in &accounts {
        if !runtimes.insert((runtime.as_str(), account_identity(observation))) {
            bail!("account catalog set repeats a runtime account selection");
        }
        let mut input = selection_input_for_role_with_assessment(
            SelectionInputForRoleArgs {
                runtime: *runtime,
                account_observation: Some(observation),
                // Apply the configured quota contract once over the complete set;
                // each account still supplies its own observed admission pool.
                quota_context: None,
                quota_ledger: None,
                ..args.clone()
            },
            assessment,
            final_features,
            frozen,
        )?;
        if multi_account_runtimes.contains(runtime.as_str()) {
            // Several registered accounts of one runtime each contribute their
            // own named pool so the selector chooses the best account.
            for pool in &mut input.pools {
                if pool.runtime == runtime_name(*runtime) {
                    pool.account_id = Some(account_identity(observation));
                }
            }
        }
        if let Some(combined) = &mut combined {
            // Sibling accounts of one runtime advertise their own model menus;
            // that runtime's catalog is their union.
            let (sibling_catalogs, other_catalogs): (Vec<_>, Vec<_>) = input
                .catalogs
                .into_iter()
                .partition(|catalog| multi_account_runtimes.contains(catalog.runtime.as_str()));
            union_runtime_catalogs(&mut combined.catalogs, sibling_catalogs);
            for catalog in other_catalogs {
                if let Some(existing) = combined
                    .catalogs
                    .iter_mut()
                    .find(|existing| existing.runtime == catalog.runtime)
                {
                    *existing = catalog;
                } else {
                    combined.catalogs.push(catalog);
                }
            }
            merge_account_pools(&mut combined.pools, input.pools);
            combined
                .constraints
                .allowed_runtimes
                .extend(input.constraints.allowed_runtimes);
        } else {
            combined = Some(input);
        }
    }
    let mut input = combined.context("account catalog set is empty")?;
    close_exhausted_account_pools(&mut input.pools);
    let account_catalog_count = input.catalogs.len();
    append_deepseek_research_catalog(&mut input.catalogs, args.role, &input.task, &input.priors)?;
    append_antigravity_catalog(
        &mut input.catalogs,
        args.role,
        args.debug_override.as_ref(),
        &input.task,
        &input.priors,
        args.advertised.antigravity.as_ref(),
        args.advertised.antigravity_usage.as_ref(),
    )?;
    append_deepseek_worker_catalog(
        &mut input.catalogs,
        args.role,
        args.debug_override.as_ref(),
        &input.task,
        &input.priors,
    )?;
    append_vibe_catalog(
        &mut input.catalogs,
        args.role,
        args.debug_override.as_ref(),
        &input.task,
        &input.priors,
        args.advertised.vibe.as_ref(),
    )?;
    if input.catalogs.len() != account_catalog_count {
        for catalog in &input.catalogs[account_catalog_count..] {
            input.pools.push(primary_pool_for_selection(
                &catalog.runtime,
                args.admission,
                None,
            )?);
            input
                .constraints
                .allowed_runtimes
                .insert(catalog.runtime.clone());
        }
    }
    apply_live_runtime_usage_pools(&mut input.pools, args.admission, args.advertised);
    if let Some(quota_context) = args.quota_context {
        ensure_configured_secondary_quota_parity(&mut input, args.role, Some(quota_context))?;
        apply_live_quota_selection_input(
            &mut input,
            quota_context,
            args.quota_ledger,
            runtime_name(args.runtime),
        )?;
    }
    input.operational_observations = Some(live_operational_observations(&input));
    Ok(input)
}

#[cfg(any(target_os = "linux", test))]
fn refresh_runtime_catalogs(
    existing_catalogs: Vec<RuntimeCatalog>,
    target_runtime: &str,
    refreshed: Vec<RuntimeCatalog>,
) -> Vec<RuntimeCatalog> {
    let mut updated = Vec::with_capacity(existing_catalogs.len().max(refreshed.len()));
    let mut replaced = false;
    for existing in existing_catalogs {
        if existing.runtime == target_runtime {
            if !replaced {
                updated.extend(refreshed.iter().cloned());
                replaced = true;
            }
        } else {
            updated.push(existing);
        }
    }
    if !replaced {
        updated.extend(refreshed);
    }
    updated
}

struct SelectionCatalogRebuild<'a> {
    role: AgentRole,
    runtime: SupervisorRuntime,
    catalog: &'a RuntimeModelCatalog,
    advertised: &'a AdvertisedCatalogSet,
    account_observation: Option<&'a AccountObserveResult>,
    account_observations: &'a [(SupervisorRuntime, AccountObserveResult)],
    task: &'a TaskProfile,
    priors: &'a selection::PriorDataset,
}

fn rebuild_selection_catalogs(rebuild: SelectionCatalogRebuild<'_>) -> Result<Vec<RuntimeCatalog>> {
    if rebuild.account_observations.is_empty() {
        return constructed_selection_catalogs(
            rebuild.role,
            rebuild.runtime,
            rebuild.catalog,
            rebuild.advertised,
            rebuild.task,
            rebuild.priors,
            rebuild.account_observation,
        );
    }
    if rebuild.account_observation.is_some() {
        return account_selection_catalogs(
            rebuild.role,
            rebuild.account_observations,
            rebuild.task,
            rebuild.priors,
        );
    }
    let mut catalogs = constructed_selection_catalogs(
        rebuild.role,
        rebuild.runtime,
        rebuild.catalog,
        rebuild.advertised,
        rebuild.task,
        rebuild.priors,
        None,
    )?;
    for secondary in account_selection_catalogs(
        rebuild.role,
        rebuild.account_observations,
        rebuild.task,
        rebuild.priors,
    )? {
        if let Some(existing) = catalogs
            .iter_mut()
            .find(|existing| existing.runtime == secondary.runtime)
        {
            *existing = secondary;
        } else {
            catalogs.push(secondary);
        }
    }
    Ok(catalogs)
}

fn account_selection_catalogs(
    role: AgentRole,
    accounts: &[(SupervisorRuntime, AccountObserveResult)],
    task: &TaskProfile,
    priors: &selection::PriorDataset,
) -> Result<Vec<RuntimeCatalog>> {
    #[cfg(target_os = "linux")]
    {
        let mut runtimes = BTreeSet::new();
        let mut catalogs = Vec::new();
        for (runtime, observation) in accounts {
            if !runtimes.insert((runtime.as_str(), account_identity(observation))) {
                bail!("account catalog set repeats a runtime account selection");
            }
            union_runtime_catalogs(
                &mut catalogs,
                catalogs_from_account_observation(observation, *runtime, task, priors)?,
            );
        }
        append_deepseek_research_catalog(&mut catalogs, role, task, priors)?;
        Ok(catalogs)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (role, accounts, task, priors);
        bail!("account catalog sets require the managed Linux runtime");
    }
}

fn live_operational_observations(input: &SelectionInput) -> LiveOperationalObservations {
    let quota = input
        .quota_source
        .as_ref()
        .and_then(|source| {
            input.pools.iter().find(|pool| {
                pool.pool_reference.as_ref() == Some(source)
                    && pool.entitlement_bounded
                    && pool.observation_source.is_some()
            })
        })
        .map(|pool| {
            let consumed = pool
                .entitlement_capacity_units
                .saturating_sub(pool.entitlement_remaining_units);
            let value_basis_points = consumed
                .saturating_mul(10_000)
                .checked_div(pool.entitlement_capacity_units)
                .map_or(0, |value| u16::try_from(value).unwrap_or(10_000));
            TypedAxisObservation {
                kind: TypedObservationKind::Measured,
                unit: "entitlement_consumed_fraction_bp".to_string(),
                value_basis_points,
            }
        });
    let retry_rate = Some(TypedAxisObservation {
        kind: TypedObservationKind::Measured,
        unit: "retry_count".to_string(),
        value_basis_points: u16::try_from(input.signals.retry_count.saturating_mul(1_000))
            .unwrap_or(u16::MAX),
    });
    let review_load = input
        .outcomes
        .iter()
        .max_by_key(|outcome| {
            outcome
                .review_cost_microunits
                .saturating_add(outcome.rereview_cost_microunits)
        })
        .map(|outcome| {
            let review = outcome
                .review_cost_microunits
                .saturating_add(outcome.rereview_cost_microunits);
            let total = outcome
                .execution_cost_microunits
                .saturating_add(review)
                .saturating_add(outcome.rework_cost_microunits)
                .saturating_add(outcome.environment_cost_microunits);
            let value_basis_points = review
                .saturating_mul(10_000)
                .checked_div(total)
                .map_or(0, |value| u16::try_from(value).unwrap_or(10_000));
            TypedAxisObservation {
                kind: TypedObservationKind::Measured,
                unit: "review_cost_fraction_bp".to_string(),
                value_basis_points,
            }
        });
    LiveOperationalObservations {
        quota,
        latency: None,
        retry_rate,
        review_load,
    }
}

fn apply_live_quota_selection_input(
    input: &mut SelectionInput,
    quota_context: &LiveQuotaSelectionContext,
    quota_ledger: Option<&RunBudgetLedger>,
    source_runtime: &str,
) -> Result<()> {
    let source = live_quota_pool_for_runtime(quota_context, source_runtime)?;
    input.quota_source = Some(crate::optimizer::quota_pools::PoolReference {
        runtime: source.runtime.clone(),
        account: source.account.clone(),
        window: source.window,
    });
    let ledger = match quota_ledger {
        Some(quota_ledger) => quota_ledger
            .quota_consumption_ledger(&quota_context.config, crate::budget_ledger::unix_now()?)
            .map_err(|error| {
                anyhow!("failed to project attached operator quota ledger: {error}")
            })?,
        None => {
            bail!("operator quota selection requires the scheduler's attached run budget ledger")
        }
    };
    selection::apply_fail_closed_quota_pools(input, &quota_context.config.pools, &ledger)
        .map_err(|error| anyhow!("live operator quota selection input failed closed: {error}"))?;
    Ok(())
}

#[cfg_attr(not(target_os = "linux"), allow(unused_variables))]
fn constructed_selection_catalogs(
    role: AgentRole,
    runtime: SupervisorRuntime,
    catalog: &RuntimeModelCatalog,
    advertised: &AdvertisedCatalogSet,
    task: &TaskProfile,
    priors: &selection::PriorDataset,
    account_observation: Option<&AccountObserveResult>,
) -> Result<Vec<RuntimeCatalog>> {
    if runtime == SupervisorRuntime::DeepSeek {
        bail!("DeepSeek is a terminal-only secondary runtime and cannot supply supervisor or Manager authority");
    }
    #[cfg(target_os = "linux")]
    if let Some(observation) = account_observation {
        return catalogs_from_account_observation(observation, runtime, task, priors);
    }
    let primary = if runtime == SupervisorRuntime::Cursor {
        if let Some(observation) = &advertised.cursor {
            runtime_catalog_from_advertised_slugs(
                "cursor",
                observation.catalog().slugs(),
                format!("cursor-advertised-sha256:{}", observation.source_sha256()),
                observation.observed_at_unix_millis().to_string(),
                task,
                priors,
            )?
        } else {
            runtime_catalog_from_priors(runtime_name(runtime), catalog, task, priors)?
        }
    } else if runtime == SupervisorRuntime::Grok {
        if let Some(observation) = &advertised.grok {
            runtime_catalog_from_advertised_slugs(
                "grok",
                observation.catalog().slugs(),
                format!(
                    "grok-advertised-sha256:{};auth={}",
                    observation.source_sha256(),
                    observation.authentication_evidence()
                ),
                observation.observed_at_unix_millis().to_string(),
                task,
                priors,
            )?
        } else {
            runtime_catalog_from_priors(runtime_name(runtime), catalog, task, priors)?
        }
    } else if runtime == SupervisorRuntime::Vibe {
        if let Some(observation) = &advertised.vibe {
            runtime_catalog_from_vibe_observation(observation, task, priors)?
        } else {
            runtime_catalog_from_priors(runtime_name(runtime), catalog, task, priors)?
        }
    } else if runtime == SupervisorRuntime::ClaudeCode {
        if let Some(observation) = &advertised.claude {
            runtime_catalog_from_claude_observation(observation, task, priors)?
        } else {
            runtime_catalog_from_priors(runtime_name(runtime), catalog, task, priors)?
        }
    } else if runtime == SupervisorRuntime::Antigravity {
        if let Some(observation) = &advertised.antigravity {
            runtime_catalog_from_antigravity_observation_with_usage(
                observation,
                advertised.antigravity_usage.as_ref(),
                task,
                priors,
            )?
        } else {
            let mut runtime_catalog =
                runtime_catalog_from_priors(runtime_name(runtime), catalog, task, priors)?;
            filter_exhausted_antigravity_third_party_models(
                &mut runtime_catalog,
                advertised.antigravity_usage.as_ref(),
            );
            runtime_catalog
        }
    } else {
        runtime_catalog_from_priors(runtime_name(runtime), catalog, task, priors)?
    };
    let mut catalogs = vec![primary];
    if runtime != SupervisorRuntime::Cursor {
        if let Some(observation) = &advertised.cursor {
            catalogs.push(runtime_catalog_from_advertised_slugs(
                "cursor",
                observation.catalog().slugs(),
                format!("cursor-advertised-sha256:{}", observation.source_sha256()),
                observation.observed_at_unix_millis().to_string(),
                task,
                priors,
            )?);
        } else if let Some(gap) = &advertised.cursor_evidence_gap {
            catalogs.push(runtime_catalog_from_unavailable_priors(
                "cursor", gap, task, priors,
            )?);
        }
    }
    if runtime != SupervisorRuntime::Grok {
        if let Some(observation) = &advertised.grok {
            catalogs.push(runtime_catalog_from_advertised_slugs(
                "grok",
                observation.catalog().slugs(),
                format!(
                    "grok-advertised-sha256:{};auth={}",
                    observation.source_sha256(),
                    observation.authentication_evidence()
                ),
                observation.observed_at_unix_millis().to_string(),
                task,
                priors,
            )?);
        }
    }
    if runtime != SupervisorRuntime::ClaudeCode {
        if let Some(observation) = &advertised.claude {
            let scanned = runtime_catalog_from_claude_observation(observation, task, priors)?;
            if !scanned.models.is_empty() {
                catalogs.push(scanned);
            }
        }
    }
    append_deepseek_research_catalog(&mut catalogs, role, task, priors)?;
    Ok(catalogs)
}

/// DeepSeek has an operator-declared model menu, not a CAM observation or a
/// live discovery command. Require both the authored prior and frozen binary;
/// expose it exclusively to the read-only Researcher selection profile.
fn append_deepseek_research_catalog(
    catalogs: &mut Vec<RuntimeCatalog>,
    role: AgentRole,
    task: &TaskProfile,
    priors: &selection::PriorDataset,
) -> Result<()> {
    append_deepseek_research_catalog_with_program(
        catalogs,
        role,
        task,
        priors,
        super::runtime_executables::bound_catalog_program(SupervisorRuntime::DeepSeek),
    )
}

fn append_deepseek_research_catalog_with_program(
    catalogs: &mut Vec<RuntimeCatalog>,
    role: AgentRole,
    task: &TaskProfile,
    priors: &selection::PriorDataset,
    program: Option<PathBuf>,
) -> Result<()> {
    if role != AgentRole::Researcher
        || task.authority_role != AuthorityRole::TerminalLeaf
        || task.task_class != JUDGMENT_SELECTION_TASK_CLASS
        || catalogs.iter().any(|catalog| catalog.runtime == "deepseek")
    {
        return Ok(());
    }
    let Some(program) = program else {
        return Ok(());
    };
    super::runtime_executables::validate_executable(&program)?;
    let mut catalog = runtime_catalog_from_priors(
        "deepseek",
        &RuntimeModelCatalog::OperatorDeclared,
        task,
        priors,
    )?;
    if !catalog.models.is_empty() {
        let binding = serde_json::to_vec(&program)?;
        catalog.revision = format!(
            "{};frozen-executable-sha256:{}",
            catalog.revision,
            crate::artifacts::state_auth::sha256_hex(&binding)
        );
        catalogs.push(catalog);
    }
    Ok(())
}

/// Only an explicitly requested, archived qualification Worker may expose this
/// unqualified lane. Production and automatic Worker selection remain closed.
fn append_deepseek_worker_catalog(
    catalogs: &mut Vec<RuntimeCatalog>,
    role: AgentRole,
    debug_override: Option<&DebugOverride>,
    task: &TaskProfile,
    priors: &selection::PriorDataset,
) -> Result<()> {
    let Some(request) = debug_override.filter(|request| request.candidate.runtime == "deepseek")
    else {
        return Ok(());
    };
    if role != AgentRole::Worker
        || task.authority_role != AuthorityRole::TerminalLeaf
        || catalogs.iter().any(|catalog| catalog.runtime == "deepseek")
        || !super::runtime_executables::deepseek_qualification_selection_allowed(
            &request.candidate.model,
            selector_effort_as_str(request.candidate.effort),
        )
    {
        return Ok(());
    }
    let Some(program) =
        super::runtime_executables::bound_catalog_program(SupervisorRuntime::DeepSeek)
    else {
        return Ok(());
    };
    super::runtime_executables::validate_executable(&program)?;
    let mut catalog = runtime_catalog_from_priors(
        "deepseek",
        &RuntimeModelCatalog::OperatorDeclared,
        task,
        priors,
    )?;
    catalog
        .models
        .retain(|model| model.model == request.candidate.model);
    if !catalog.models.is_empty() {
        catalog.revision = format!(
            "{};qualification-only;frozen-executable-sha256:{}",
            catalog.revision,
            crate::artifacts::state_auth::sha256_hex(&serde_json::to_vec(&program)?)
        );
        catalogs.push(catalog);
    }
    Ok(())
}

/// Vibe (`vibe`) is exposed across managed-worktree terminal Workers, read-only
/// Researcher/Auditor/GateClassifier profiles, Supervisor acceptance selection,
/// and read-only captured-envelope ChildOrchestrator delegation when a frozen
/// bound executable and operator prior rows are present. GitPublication and
/// UnknownJudgment remain excluded fail-closed.
fn append_vibe_catalog(
    catalogs: &mut Vec<RuntimeCatalog>,
    role: AgentRole,
    debug_override: Option<&DebugOverride>,
    task: &TaskProfile,
    priors: &selection::PriorDataset,
    observed: Option<&crate::runtime_adapter::vibe::VibeAdvertisedCatalogObservation>,
) -> Result<()> {
    append_vibe_catalog_with_program(
        catalogs,
        role,
        debug_override,
        task,
        priors,
        super::runtime_executables::bound_catalog_program(SupervisorRuntime::Vibe),
        observed,
    )
}

#[allow(clippy::too_many_arguments)]
fn append_vibe_catalog_with_program(
    catalogs: &mut Vec<RuntimeCatalog>,
    role: AgentRole,
    debug_override: Option<&DebugOverride>,
    task: &TaskProfile,
    priors: &selection::PriorDataset,
    program: Option<PathBuf>,
    observed: Option<&crate::runtime_adapter::vibe::VibeAdvertisedCatalogObservation>,
) -> Result<()> {
    let role_admitted = matches!(
        role,
        AgentRole::Worker
            | AgentRole::Researcher
            | AgentRole::Auditor
            | AgentRole::GateClassifier
            | AgentRole::Supervisor
            | AgentRole::ChildOrchestrator
    );
    let authority_admitted = !matches!(
        task.authority_role,
        AuthorityRole::GitPublication | AuthorityRole::UnknownJudgment
    );
    if !role_admitted
        || !authority_admitted
        || debug_override.is_some_and(|request| request.candidate.runtime != "vibe")
        || catalogs.iter().any(|catalog| catalog.runtime == "vibe")
    {
        return Ok(());
    }
    let Some(program) = program else {
        return Ok(());
    };
    super::runtime_executables::validate_executable(&program)?;
    let mut catalog = match observed {
        Some(observation) => runtime_catalog_from_vibe_observation(observation, task, priors)?,
        None => runtime_catalog_from_priors(
            "vibe",
            &RuntimeModelCatalog::OperatorDeclared,
            task,
            priors,
        )?,
    };
    if !catalog.models.is_empty() {
        let binding = serde_json::to_vec(&program)?;
        catalog.revision = format!(
            "{};frozen-executable-sha256:{}",
            catalog.revision,
            crate::artifacts::state_auth::sha256_hex(&binding)
        );
        catalogs.push(catalog);
    }
    Ok(())
}

/// Antigravity (`agy`) is exposed across all roles (managed-worktree terminal
/// Workers, read-only Researcher, Auditor, GateClassifier, captured-envelope
/// ChildOrchestrator, and Supervisor) when a bound frozen executable and prior
/// rows are present.
fn append_antigravity_catalog(
    catalogs: &mut Vec<RuntimeCatalog>,
    role: AgentRole,
    debug_override: Option<&DebugOverride>,
    task: &TaskProfile,
    priors: &selection::PriorDataset,
    observed: Option<&crate::runtime_adapter::antigravity::AntigravityAdvertisedCatalogObservation>,
    usage: Option<&crate::runtime_adapter::antigravity::AntigravityUsageObservation>,
) -> Result<()> {
    append_antigravity_catalog_with_program(
        catalogs,
        role,
        debug_override,
        task,
        priors,
        super::runtime_executables::bound_catalog_program(SupervisorRuntime::Antigravity),
        observed,
        usage,
    )
}

#[allow(clippy::too_many_arguments)]
fn append_antigravity_catalog_with_program(
    catalogs: &mut Vec<RuntimeCatalog>,
    _role: AgentRole,
    debug_override: Option<&DebugOverride>,
    task: &TaskProfile,
    priors: &selection::PriorDataset,
    program: Option<PathBuf>,
    observed: Option<&crate::runtime_adapter::antigravity::AntigravityAdvertisedCatalogObservation>,
    usage: Option<&crate::runtime_adapter::antigravity::AntigravityUsageObservation>,
) -> Result<()> {
    if debug_override.is_some_and(|request| request.candidate.runtime != "antigravity")
        || catalogs
            .iter()
            .any(|catalog| catalog.runtime == "antigravity")
    {
        return Ok(());
    }
    let Some(program) = program else {
        return Ok(());
    };
    super::runtime_executables::validate_executable(&program)?;
    let mut catalog = match observed {
        Some(observation) => runtime_catalog_from_antigravity_observation_with_usage(
            observation,
            usage,
            task,
            priors,
        )?,
        None => {
            let mut runtime_catalog = runtime_catalog_from_priors(
                "antigravity",
                &RuntimeModelCatalog::OperatorDeclared,
                task,
                priors,
            )?;
            filter_exhausted_antigravity_third_party_models(&mut runtime_catalog, usage);
            runtime_catalog
        }
    };
    if !catalog.models.is_empty() {
        let binding = serde_json::to_vec(&program)?;
        catalog.revision = format!(
            "{};frozen-executable-sha256:{}",
            catalog.revision,
            crate::artifacts::state_auth::sha256_hex(&binding)
        );
        catalogs.push(catalog);
    }
    Ok(())
}

/// Preserve exact catalog-to-pool quota parity across every role when an
/// operator quota config declares bound secondary runtimes (`deepseek`,
/// `vibe`, `antigravity`), while enforcing strict capability and override
/// exclusions through selection constraints:
/// - `deepseek`: under an attached quota config, strictly forbid `"deepseek"`
///   on every non-Researcher role (`Supervisor`, `GateClassifier`, `Auditor`,
///   `ChildOrchestrator`, `Worker`), even if a qualification Worker catalog was
///   previously appended, and append the validated frozen catalog when absent
///   so quota projection sees the complete entitlement runtime universe.
/// - `vibe` / `antigravity`: when an explicit `role_models` override targets
///   another runtime (or an authority gate excludes Vibe), keep the validated
///   frozen catalog present for quota parity and forbid the excluded runtime.
fn ensure_configured_secondary_quota_parity(
    input: &mut SelectionInput,
    role: AgentRole,
    quota_context: Option<&LiveQuotaSelectionContext>,
) -> Result<()> {
    ensure_configured_secondary_quota_parity_with_lookup(
        input,
        role,
        quota_context,
        &super::runtime_executables::bound_catalog_program,
    )
}

fn ensure_configured_secondary_quota_parity_with_lookup(
    input: &mut SelectionInput,
    role: AgentRole,
    quota_context: Option<&LiveQuotaSelectionContext>,
    lookup_program: &dyn Fn(SupervisorRuntime) -> Option<PathBuf>,
) -> Result<()> {
    let Some(quota_context) = quota_context else {
        return Ok(());
    };
    let has_pool = |runtime: &str| {
        quota_context
            .config
            .pools
            .iter()
            .any(|pool| pool.runtime.as_str() == runtime)
    };
    let append_frozen_secondary_catalog = |input: &mut SelectionInput,
                                           runtime: SupervisorRuntime,
                                           fallback_role: AgentRole,
                                           tag: &str|
     -> Result<bool> {
        let name = runtime_name(runtime);
        if input.catalogs.iter().any(|catalog| catalog.runtime == name) {
            return Ok(true);
        }
        let Some(program) = lookup_program(runtime) else {
            return Ok(false);
        };
        super::runtime_executables::validate_executable(&program)?;
        let mut catalog = runtime_catalog_from_priors(
            name,
            &RuntimeModelCatalog::OperatorDeclared,
            &input.task,
            &input.priors,
        )?;
        if catalog.models.is_empty() {
            let fallback_task = task_profile_for_role(fallback_role);
            catalog = runtime_catalog_from_priors(
                name,
                &RuntimeModelCatalog::OperatorDeclared,
                &fallback_task,
                &input.priors,
            )?;
        }
        let binding = serde_json::to_vec(&program)?;
        catalog.revision = format!(
            "{};{tag};frozen-executable-sha256:{}",
            catalog.revision,
            crate::artifacts::state_auth::sha256_hex(&binding)
        );
        input.catalogs.push(catalog);
        Ok(true)
    };

    if has_pool("deepseek")
        && role != AgentRole::Researcher
        && append_frozen_secondary_catalog(
            input,
            SupervisorRuntime::DeepSeek,
            AgentRole::Researcher,
            "quota-parity-forbidden",
        )?
    {
        input
            .constraints
            .forbidden_runtimes
            .insert("deepseek".to_string());
        input.constraints.allowed_runtimes.remove("deepseek");
    }

    for (runtime, fallback_role) in [
        (SupervisorRuntime::Vibe, AgentRole::Worker),
        (SupervisorRuntime::Antigravity, AgentRole::Worker),
    ] {
        let name = runtime_name(runtime);
        if !has_pool(name) || input.catalogs.iter().any(|catalog| catalog.runtime == name) {
            continue;
        }
        let authority_excluded = runtime == SupervisorRuntime::Vibe
            && matches!(
                input.task.authority_role,
                AuthorityRole::GitPublication | AuthorityRole::UnknownJudgment
            );
        let override_excluded = input
            .debug_override
            .as_ref()
            .is_some_and(|request| request.candidate.runtime != name);
        if !authority_excluded && !override_excluded {
            continue;
        }
        if append_frozen_secondary_catalog(input, runtime, fallback_role, "quota-parity-override")?
        {
            input
                .constraints
                .forbidden_runtimes
                .insert(name.to_string());
            input.constraints.allowed_runtimes.remove(name);
        }
    }

    Ok(())
}

fn apply_plan_launch_compatibility_for_role(
    plan: &SupervisorPlan,
    role: AgentRole,
    input: &mut SelectionInput,
    preserve_catalogs_for_quota: bool,
) {
    if role == AgentRole::Researcher {
        enforce_researcher_launch_capable_selection(input, preserve_catalogs_for_quota);
        if plan.assignments.iter().any(|assignment| {
            assignment.role == AgentRole::Researcher
                && assignment.phase == AssignmentPhase::Planning
        }) {
            enforce_non_vibe_planning_researcher_selection(input, preserve_catalogs_for_quota);
        }
    }
    if role == AgentRole::ChildOrchestrator
        && plan.assignments.iter().any(is_unmanaged_child_orchestrator)
    {
        enforce_unmanaged_child_orchestrator_launch_selection(input, preserve_catalogs_for_quota);
    }
    if role == AgentRole::Worker && plan.assignments.iter().any(is_planning_worker) {
        enforce_planning_worker_launch_selection(input, preserve_catalogs_for_quota);
    }
}

fn is_planning_worker(assignment: &OrchestratorAssignment) -> bool {
    assignment.role == AgentRole::Worker && assignment.phase == AssignmentPhase::Planning
}

fn supports_planning_worker_launch(runtime: SupervisorRuntime) -> bool {
    !matches!(
        runtime,
        SupervisorRuntime::Vibe
            | SupervisorRuntime::Antigravity
            | SupervisorRuntime::ClaudeCode
            | SupervisorRuntime::Grok
            | SupervisorRuntime::GeminiCli
            | SupervisorRuntime::DeepSeek
    )
}

fn supports_unmanaged_child_orchestrator_launch(runtime: SupervisorRuntime) -> bool {
    !matches!(
        runtime,
        SupervisorRuntime::Vibe
            | SupervisorRuntime::Antigravity
            | SupervisorRuntime::ClaudeCode
            | SupervisorRuntime::Grok
            | SupervisorRuntime::GeminiCli
            | SupervisorRuntime::DeepSeek
    )
}

#[cfg(any(target_os = "linux", test))]
fn surviving_normal_intake_runtimes(
    candidate_primary: SupervisorRuntime,
    available_runtimes: &[SupervisorRuntime],
) -> Vec<SupervisorRuntime> {
    available_runtimes
        .iter()
        .copied()
        .filter(|runtime| {
            candidate_primary == SupervisorRuntime::Codex || *runtime != SupervisorRuntime::Codex
        })
        .collect()
}

#[cfg(any(target_os = "linux", test))]
fn plan_launch_compatible_with_runtimes(
    plan: &SupervisorPlan,
    surviving_runtimes: &[SupervisorRuntime],
) -> bool {
    if plan.assignments.iter().any(is_planning_worker)
        && !surviving_runtimes
            .iter()
            .copied()
            .any(supports_planning_worker_launch)
    {
        return false;
    }
    if plan.assignments.iter().any(is_unmanaged_child_orchestrator)
        && !surviving_runtimes
            .iter()
            .copied()
            .any(supports_unmanaged_child_orchestrator_launch)
    {
        return false;
    }
    if plan
        .assignments
        .iter()
        .any(|assignment| assignment.role == AgentRole::Researcher)
        && !surviving_runtimes
            .iter()
            .copied()
            .any(SupervisorRuntime::supports_researcher_read_only)
    {
        return false;
    }
    if plan.assignments.iter().any(|assignment| {
        assignment.role == AgentRole::Researcher && assignment.phase == AssignmentPhase::Planning
    }) && !surviving_runtimes.iter().copied().any(|runtime| {
        runtime.supports_researcher_read_only() && runtime != SupervisorRuntime::Vibe
    }) {
        return false;
    }
    true
}

fn is_non_cam_operator_declared_runtime(runtime: SupervisorRuntime) -> bool {
    matches!(
        runtime,
        SupervisorRuntime::Vibe | SupervisorRuntime::Antigravity | SupervisorRuntime::DeepSeek
    )
}

#[cfg(any(target_os = "linux", test))]
fn launch_incompatible_normal_intake_runtimes_with_quota_and_secondaries(
    plan: &SupervisorPlan,
    available_runtimes: &[SupervisorRuntime],
    quota_runtimes: Option<&BTreeSet<String>>,
    secondary_runtimes: &[SupervisorRuntime],
    explicit_secondary_allowlist: bool,
) -> BTreeSet<String> {
    available_runtimes
        .iter()
        .copied()
        .filter(|candidate| {
            let mut surviving = surviving_normal_intake_runtimes(*candidate, available_runtimes);
            if explicit_secondary_allowlist {
                surviving.retain(|runtime| {
                    *runtime == *candidate || secondary_runtimes.contains(runtime)
                });
            }
            for &secondary in secondary_runtimes {
                if is_non_cam_operator_declared_runtime(secondary)
                    && !surviving.contains(&secondary)
                {
                    surviving.push(secondary);
                }
            }
            if let Some(allowed) = quota_runtimes {
                if !allowed.contains(runtime_name(*candidate)) {
                    return true;
                }
                if explicit_secondary_allowlist {
                    if surviving
                        .iter()
                        .any(|runtime| !allowed.contains(runtime_name(*runtime)))
                    {
                        return true;
                    }
                } else {
                    surviving.retain(|runtime| allowed.contains(runtime_name(*runtime)));
                }
                // Every CAM-backed runtime declared in the operator quota config
                // must survive primary selection (in particular, selecting a
                // non-Codex primary drops secondary Codex and breaks exact quota
                // parity whenever the quota config includes `codex`).
                let covers_required_cam_quota =
                    allowed
                        .iter()
                        .all(|quota_runtime| match runtime_from_name(quota_runtime) {
                            Ok(runtime) if is_non_cam_operator_declared_runtime(runtime) => true,
                            Ok(runtime) => surviving.contains(&runtime),
                            Err(_) => false,
                        });
                if !covers_required_cam_quota {
                    return true;
                }
            }
            !plan_launch_compatible_with_runtimes(plan, &surviving)
        })
        .map(|runtime| runtime_name(runtime).to_string())
        .collect()
}

#[cfg(test)]
fn launch_incompatible_normal_intake_runtimes_with_quota(
    plan: &SupervisorPlan,
    available_runtimes: &[SupervisorRuntime],
    quota_runtimes: Option<&BTreeSet<String>>,
) -> BTreeSet<String> {
    launch_incompatible_normal_intake_runtimes_with_quota_and_secondaries(
        plan,
        available_runtimes,
        quota_runtimes,
        &[],
        false,
    )
}

#[cfg(test)]
fn launch_incompatible_normal_intake_runtimes(
    plan: &SupervisorPlan,
    available_runtimes: &[SupervisorRuntime],
) -> BTreeSet<String> {
    launch_incompatible_normal_intake_runtimes_with_quota(plan, available_runtimes, None)
}

/// Direct planning-phase Workers (`phase == Planning`, valid under
/// `plan_validation.rs:416-429,463`) are rejected at launch by adapter
/// subprocesses (`Vibe`, `Antigravity`, `ClaudeCode`, `Grok`, `GeminiCli`,
/// `DeepSeek`), which require `phase == Execution` for terminal Workers
/// (`vibe_worker.rs:298`, `assignment_execution.rs:716-872`). Restrict
/// selection for planning Workers while keeping execution-phase Worker
/// siblings eligible.
fn enforce_planning_worker_launch_selection(
    input: &mut SelectionInput,
    preserve_catalogs_for_quota: bool,
) {
    let supports =
        |runtime: &str| runtime_from_name(runtime).map_or(true, supports_planning_worker_launch);
    for catalog in &input.catalogs {
        if !supports(&catalog.runtime) {
            input
                .constraints
                .forbidden_runtimes
                .insert(catalog.runtime.clone());
        }
    }
    input
        .constraints
        .allowed_runtimes
        .retain(|runtime| supports(runtime));
    if !preserve_catalogs_for_quota {
        input.catalogs.retain(|catalog| supports(&catalog.runtime));
        input.pools.retain(|pool| supports(&pool.runtime));
    }
}

/// Non-managed `ChildOrchestrator` assignments (such as coordinated planning
/// roots with `phase == Planning` or empty `worker_assignments`) are rejected
/// at launch by adapter subprocesses (`Vibe`, `Antigravity`, `ClaudeCode`,
/// `Grok`, `GeminiCli`, `DeepSeek`), which only admit managed execution
/// coordinators with nested workers (`assignment_execution.rs:704-872`,
/// `vibe_worker.rs:311-315`). Restrict selection for such assignments while
/// keeping managed execution coordinator siblings eligible.
fn is_unmanaged_child_orchestrator(assignment: &OrchestratorAssignment) -> bool {
    assignment.role == AgentRole::ChildOrchestrator
        && !(assignment.phase == AssignmentPhase::Execution
            && assignment.effective_role_category() == RoleCategory::DelegatingCoordinator
            && !assignment.worker_assignments.is_empty())
}

fn enforce_unmanaged_child_orchestrator_launch_selection(
    input: &mut SelectionInput,
    preserve_catalogs_for_quota: bool,
) {
    let supports = |runtime: &str| {
        runtime_from_name(runtime).map_or(true, supports_unmanaged_child_orchestrator_launch)
    };
    for catalog in &input.catalogs {
        if !supports(&catalog.runtime) {
            input
                .constraints
                .forbidden_runtimes
                .insert(catalog.runtime.clone());
        }
    }
    input
        .constraints
        .allowed_runtimes
        .retain(|runtime| supports(runtime));
    if !preserve_catalogs_for_quota {
        input.catalogs.retain(|catalog| supports(&catalog.runtime));
        input.pools.retain(|pool| supports(&pool.runtime));
    }
}

/// Restrict `AgentRole::Researcher` selection to runtimes admitted by
/// production launch (`SupervisorRuntime::supports_researcher_read_only`:
/// Codex, Gemini CLI, DeepSeek, Antigravity, Claude Code, Vibe) so unlaunchable
/// runtimes (such as Grok or Cursor) can never be chosen for Researcher.
/// When an operator quota config is attached, preserve catalogs and pools for
/// fail-closed quota parity and enforce through `forbidden_runtimes` /
/// `allowed_runtimes`.
fn enforce_researcher_launch_capable_selection(
    input: &mut SelectionInput,
    preserve_catalogs_for_quota: bool,
) {
    let supports = |runtime: &str| {
        runtime_from_name(runtime).is_ok_and(SupervisorRuntime::supports_researcher_read_only)
    };
    for catalog in &input.catalogs {
        if !supports(&catalog.runtime) {
            input
                .constraints
                .forbidden_runtimes
                .insert(catalog.runtime.clone());
        }
    }
    input
        .constraints
        .allowed_runtimes
        .retain(|runtime| supports(runtime));
    if !preserve_catalogs_for_quota {
        input.catalogs.retain(|catalog| supports(&catalog.runtime));
        input.pools.retain(|pool| supports(&pool.runtime));
    }
}

/// Vibe read-only Researchers require `AssignmentPhase::Execution`
/// (`vibe_worker::validate_assignment`), so planning-phase Researcher
/// selection must forbid Vibe while leaving execution-phase siblings eligible.
fn enforce_non_vibe_planning_researcher_selection(
    input: &mut SelectionInput,
    preserve_catalogs_for_quota: bool,
) {
    let supports = |runtime: &str| runtime != "vibe";
    for catalog in &input.catalogs {
        if !supports(&catalog.runtime) {
            input
                .constraints
                .forbidden_runtimes
                .insert(catalog.runtime.clone());
        }
    }
    input
        .constraints
        .allowed_runtimes
        .retain(|runtime| supports(runtime));
    if !preserve_catalogs_for_quota {
        input.catalogs.retain(|catalog| supports(&catalog.runtime));
        input.pools.retain(|pool| supports(&pool.runtime));
    }
}

/// Researcher assignments with declared `source_inputs` require a runtime that
/// supports verified read-only snapshot confinement (`supports_researcher_source_inputs`:
/// Codex, Claude Code, Vibe, Antigravity). Restrict runtimes without verified
/// source-input confinement (such as DeepSeek or Grok) across initial selection,
/// account-backed selection, and reselection. When an operator quota config is
/// attached, preserve the complete catalog and pool sets for fail-closed quota
/// parity and enforce the capability gate through `forbidden_runtimes` /
/// `allowed_runtimes`.
fn enforce_source_input_capable_researcher_selection(
    input: &mut SelectionInput,
    preserve_catalogs_for_quota: bool,
) {
    let supports = |runtime: &str| {
        runtime_from_name(runtime).is_ok_and(SupervisorRuntime::supports_researcher_source_inputs)
    };
    for catalog in &input.catalogs {
        if !supports(&catalog.runtime) {
            input
                .constraints
                .forbidden_runtimes
                .insert(catalog.runtime.clone());
        }
    }
    input
        .constraints
        .allowed_runtimes
        .retain(|runtime| supports(runtime));
    if !preserve_catalogs_for_quota {
        input.catalogs.retain(|catalog| supports(&catalog.runtime));
        input.pools.retain(|pool| supports(&pool.runtime));
    }
}

fn vibe_lane_absence_for_ledger(
    role: AgentRole,
    provenance: &SelectionProvenance,
) -> Option<AssignmentLaneAbsence> {
    let input = &provenance.normalized_input;
    if role != AgentRole::Worker
        || input.task.authority_role != AuthorityRole::TerminalLeaf
        || input
            .catalogs
            .iter()
            .any(|catalog| catalog.runtime == "vibe")
    {
        return None;
    }
    if let Some(request) = input.debug_override.as_ref() {
        if request.candidate.runtime != "vibe" {
            let runtime = request.candidate.runtime.clone();
            return Some(AssignmentLaneAbsence {
                runtime: "vibe".to_string(),
                code: "debug_override_pins_other_runtime".to_string(),
                detail: format!(
                    "a debug override pins runtime '{runtime}', so the Vibe Worker lane was not offered"
                ),
            });
        }
    }
    if super::runtime_executables::bound_catalog_program(SupervisorRuntime::Vibe).is_none() {
        return Some(AssignmentLaneAbsence {
            runtime: "vibe".to_string(),
            code: "executable_not_bound".to_string(),
            detail: "no Vibe executable is bound for this run".to_string(),
        });
    }
    if !input
        .priors
        .models
        .iter()
        .any(|prior| prior.runtime == "vibe")
    {
        return Some(AssignmentLaneAbsence {
            runtime: "vibe".to_string(),
            code: "no_prior_rows".to_string(),
            detail: "the operator prior data has no vibe rows".to_string(),
        });
    }
    let admitted = runtime_catalog_from_priors(
        "vibe",
        &RuntimeModelCatalog::OperatorDeclared,
        &input.task,
        &input.priors,
    )
    .map(|catalog| !catalog.models.is_empty())
    .unwrap_or(false);
    if !admitted {
        return Some(AssignmentLaneAbsence {
            runtime: "vibe".to_string(),
            code: "task_shape_not_admitted".to_string(),
            detail: format!(
                "no vibe prior row admits task class '{}' at this task shape",
                input.task.task_class
            ),
        });
    }
    Some(AssignmentLaneAbsence {
        runtime: "vibe".to_string(),
        code: "not_offered_by_selection_path".to_string(),
        detail: "the Vibe Worker lane is bound and admits this task, but this selection path did not offer it".to_string(),
    })
}

#[cfg(target_os = "linux")]
fn runtime_from_account_provider(provider_id: &str) -> Result<&'static str> {
    match provider_id {
        "grok-cli" => Ok("grok"),
        "cursor" => Ok("cursor"),
        "codex-cli" => Ok("codex"),
        "claude-code" => Ok("claude-code"),
        "gemini-cli" => Ok("gemini-cli"),
        "antigravity-cli" => Ok("antigravity"),
        "vibe-cli" => Ok("vibe"),
        _ => {
            bail!("account observation provider '{provider_id}' has no fail-closed runtime mapping")
        }
    }
}

#[cfg(target_os = "linux")]
pub(super) fn runtime_for_account_provider(provider_id: &str) -> Option<SupervisorRuntime> {
    runtime_from_account_provider(provider_id)
        .ok()
        .and_then(|runtime| runtime_from_name(runtime).ok())
}

#[cfg(target_os = "linux")]
fn account_observe_environment_decision(
    observation: &AccountObserveResult,
) -> (AccountObserveOutcomeKind, Option<u64>) {
    let kind = match observation.quota.as_ref().map(|category| &category.outcome) {
        Some(ObservationOutcome::Observed) => AccountObserveOutcomeKind::Observed,
        Some(ObservationOutcome::Stale) => AccountObserveOutcomeKind::Stale,
        Some(ObservationOutcome::Unavailable) => AccountObserveOutcomeKind::Unavailable,
        Some(ObservationOutcome::Failed { .. }) => AccountObserveOutcomeKind::Failed,
        Some(ObservationOutcome::Unknown) | None => AccountObserveOutcomeKind::Unknown,
    };
    // Quota utilization is a 0..=1 pressure signal, not environment spend.
    (kind, None)
}

#[cfg(target_os = "linux")]
fn catalogs_from_account_observation(
    observation: &AccountObserveResult,
    selected_runtime: SupervisorRuntime,
    task: &TaskProfile,
    priors: &selection::PriorDataset,
) -> Result<Vec<RuntimeCatalog>> {
    let vm_metadata = vm_cam_revision_metadata(observation)?;
    let mapped = runtime_from_account_provider(&observation.binding.provider_id)?;
    if mapped != runtime_name(selected_runtime) {
        bail!(
            "account observation provider '{}' maps to runtime '{mapped}' which does not match selected runtime '{}'",
            observation.binding.provider_id,
            runtime_name(selected_runtime)
        );
    }
    match observation.models.as_ref() {
        Some(category) if matches!(category.outcome, ObservationOutcome::Stale) => {
            bail!("stale account observation binding never admits models");
        }
        Some(category) if matches!(category.outcome, ObservationOutcome::Observed) => {
            let content = category.content.as_ref().with_context(|| {
                format!(
                    "Observed models category for provider '{}' is missing content",
                    observation.binding.provider_id
                )
            })?;
            coding_agent_manager_lib::account_authority::validate_observed_models_for_binding(
                content,
                &observation.binding,
            )
            .map_err(|error| anyhow!("account observation models failed validation: {error}"))?;
            let mut catalog = runtime_catalog_from_observed_models(
                mapped,
                &observation.binding,
                content,
                observation.observed_at.clone(),
                task,
                priors,
            )?;
            catalog.revision.push_str(&vm_metadata);
            Ok(vec![catalog])
        }
        _ => Ok(vec![RuntimeCatalog {
            runtime: mapped.to_string(),
            revision: format!(
                "account-observe-models-unobserved-sha256:{}",
                crate::artifacts::state_auth::sha256_hex(observation.observed_at.as_bytes())
            ),
            advertised_at: observation.observed_at.clone(),
            models: Vec::new(),
        }]),
    }
}

/// Keep the ordinary account observation digest and source provenance intact.
/// The separate envelope digest also binds the authenticated host authority.
#[cfg(target_os = "linux")]
fn vm_cam_revision_metadata(observation: &AccountObserveResult) -> Result<String> {
    let Some(catalog) = super::scheduler::vm_cam_catalog_for_selection()? else {
        return Ok(String::new());
    };
    let (_, expected) = super::scheduler::vm_cam_observation_from_catalog(&catalog)?;
    if observation != &expected {
        bail!("selection observation differs from the frozen VM CAM catalog");
    }
    Ok(format!(";vm-cam-catalog-sha256={}", catalog.sha256))
}

#[cfg(target_os = "linux")]
fn account_observation_revision(observation: &AccountObserveResult) -> Result<String> {
    Ok(format!(
        "account-observe-sha256:{}{}",
        crate::artifacts::state_auth::sha256_hex(&serde_json::to_vec(observation)?),
        vm_cam_revision_metadata(observation)?,
    ))
}

#[cfg(target_os = "linux")]
pub(super) fn selected_launch_from_account_observation(
    candidate: CandidateKey,
    observation: &AccountObserveResult,
    policy: &crate::selection::routing_policy::FrozenRoutingPolicy,
    features: crate::selection::routing_policy::TaskRoutingFeatures,
    control_transport: Option<crate::selection::routing_policy::ControlTransport>,
) -> Result<crate::selection::routing_policy::SelectedLaunchRequest> {
    let mut selected = crate::selection::routing_policy::SelectedLaunchRequest::from_observation(
        candidate,
        observation,
        policy,
        features,
        control_transport,
    )?;
    selected
        .catalog_revision
        .push_str(&vm_cam_revision_metadata(observation)?);
    Ok(selected)
}

#[cfg(target_os = "linux")]
fn runtime_catalog_from_observed_models(
    runtime: &str,
    binding: &coding_agent_manager_lib::account_authority::SelectedAccountBinding,
    observed: &ModelsObservation,
    advertised_at: String,
    task: &TaskProfile,
    priors: &selection::PriorDataset,
) -> Result<RuntimeCatalog> {
    let mut models = Vec::new();
    for observed_model in &observed.models {
        if let Some(catalog_model) =
            catalog_model_from_observed(runtime, observed_model, task, priors)?
        {
            models.push(catalog_model);
        }
    }
    models.sort_by(|left, right| left.model.cmp(&right.model));
    // Preserve source qualification and access state even when two observations
    // project to the same executable model/effort menu. Canonicalize set-valued
    // metadata before hashing without promoting a cache listing to entitlement.
    let mut normalized_observed = observed.clone();
    normalized_observed
        .models
        .sort_by(|left, right| left.model_id.cmp(&right.model_id));
    for model in &mut normalized_observed.models {
        if let Some(efforts) = &mut model.supported_efforts {
            efforts.sort();
            efforts.dedup();
        }
    }
    let revision_material =
        serde_json::to_vec(&(binding, &advertised_at, &normalized_observed, &models))
            .context("failed to normalize account-observed catalog")?;
    let metadata = if runtime == "codex" {
        observed
            .provenance
            .as_ref()
            .map(|source| {
                crate::codex_catalog::revision_metadata(
                    source.fetched_at.as_deref(),
                    source.client_version.as_deref(),
                )
            })
            .unwrap_or_default()
    } else {
        String::new()
    };
    Ok(RuntimeCatalog {
        runtime: runtime.to_string(),
        revision: format!(
            "account-observe-sha256:{}{metadata}",
            crate::artifacts::state_auth::sha256_hex(&revision_material),
        ),
        advertised_at,
        models,
    })
}

#[cfg(target_os = "linux")]
fn catalog_model_from_observed(
    runtime: &str,
    observed: &ObservedModel,
    task: &TaskProfile,
    priors: &selection::PriorDataset,
) -> Result<Option<CatalogModel>> {
    if model_is_policy_prohibited(&observed.model_id) {
        return Ok(None);
    }
    let mut supported_efforts = Vec::new();
    if let Some(raw_efforts) = &observed.supported_efforts {
        for effort in raw_efforts {
            // Vendor CLIs (e.g. codex-cli >= 0.179.0) may advertise long-running
            // `persistent` mode alongside standard selector efforts; skip it so
            // the remaining standard efforts stay selectable.
            if effort == "persistent" {
                continue;
            }
            let Some(effort) = selector_effort_from_str(effort) else {
                return Ok(None);
            };
            supported_efforts.push(effort);
        }
    }
    supported_efforts.sort();
    supported_efforts.dedup();
    if supported_efforts.is_empty() {
        return Ok(None);
    }
    let prior = priors
        .models
        .iter()
        .find(|prior| prior.runtime == runtime && prior.model == observed.model_id);
    let mut capabilities = prior
        .map(|prior| capabilities_from_prior(prior, task))
        .transpose()?
        .unwrap_or_else(|| CandidateCapabilities {
            task_classes: BTreeSet::new(),
            authority_roles: BTreeSet::new(),
            boundedness: [
                Boundedness::TightlyBounded,
                Boundedness::Bounded,
                Boundedness::CrossCutting,
            ]
            .into_iter()
            .collect(),
            maximum_risk: RiskLevel::Critical,
            maximum_context: ContextSize::Long,
            maximum_horizon: TaskHorizon::Long,
            long_context: false,
        });
    if let Some(prior) = prior {
        add_public_terminal_capabilities(&mut capabilities, prior, priors, task);
    }
    if prior.is_none() {
        selection::effective_task_shape_ceiling(runtime, &observed.model_id, None)?
            .constrain(&mut capabilities);
    }
    Ok(Some(CatalogModel {
        model: observed.model_id.clone(),
        access: Some(observed.access),
        available: match observed.access {
            coding_agent_manager_lib::account_authority::ModelAccessOutcome::Unavailable => false,
            coding_agent_manager_lib::account_authority::ModelAccessOutcome::Available => true,
            coding_agent_manager_lib::account_authority::ModelAccessOutcome::UnknownAccess =>
                crate::selection::routing_policy::current_routing_policy().is_some_and(|policy|
                    policy.policy.unknown_access_policy ==
                        crate::selection::routing_policy::UnknownAccessPolicy::UnknownAccessForProductiveAttempt),
        },
        supported_efforts,
        capabilities,
    }))
}

fn add_public_terminal_capabilities(
    capabilities: &mut CandidateCapabilities,
    prior: &selection::ModelPrior,
    priors: &selection::PriorDataset,
    task: &TaskProfile,
) {
    if !priors
        .public_benchmark_efforts(&prior.runtime, &prior.model, task)
        .is_empty()
    {
        capabilities.task_classes.insert(task.task_class.clone());
        capabilities
            .authority_roles
            .insert(AuthorityRole::TerminalLeaf);
    }
}

fn capabilities_from_prior(
    prior: &selection::ModelPrior,
    task: &TaskProfile,
) -> Result<CandidateCapabilities> {
    let mut authority_roles = prior
        .authority_evidence
        .iter()
        .map(|evidence| evidence.role)
        .collect::<BTreeSet<_>>();
    if !prior.class_fit.is_empty() {
        authority_roles.insert(AuthorityRole::TerminalLeaf);
    }
    if !prior.strong_gate_fallback_efforts.is_empty()
        && !prior
            .prohibited_authority_roles
            .contains(&task.authority_role)
    {
        authority_roles.insert(task.authority_role);
    }
    let mut capabilities = CandidateCapabilities {
        task_classes: prior
            .class_fit
            .iter()
            .map(|class_fit| class_fit.task_class.clone())
            .collect(),
        authority_roles,
        boundedness: [
            Boundedness::TightlyBounded,
            Boundedness::Bounded,
            Boundedness::CrossCutting,
        ]
        .into_iter()
        .collect(),
        maximum_risk: RiskLevel::Critical,
        maximum_context: ContextSize::Long,
        maximum_horizon: TaskHorizon::Long,
        long_context: prior.long_context_eligible,
    };
    selection::effective_task_shape_ceiling(
        &prior.runtime,
        &prior.model,
        prior.task_shape_ceiling.as_ref(),
    )?
    .constrain(&mut capabilities);
    Ok(capabilities)
}

/// Test fixture: live usage of one registered account of a multi-account
/// runtime, the provider-neutral projection of an account observation. Production
/// derives the same pool shape from the observation itself
/// (`account_observation_primary_pool`, named by the multi-account merge).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg(test)]
pub(crate) struct ManagedAccountUsage {
    pub(crate) account_id: String,
    /// Fraction of the quota window already consumed, in basis points.
    pub(crate) pressure_basis_points: u16,
    /// Fraction of the quota window left until reset, when the reset is known.
    pub(crate) reset_remaining_basis_points: Option<u16>,
    /// The account has no usable quota left (exhausted or throttled).
    pub(crate) exhausted: bool,
    pub(crate) observation_revision: String,
}

/// Build the selector pool of one named account. Usage supplies pressure and
/// reset timing only; an exhausted account closes admission so the selector
/// skips it while a healthier sibling exists instead of merely ranking it low.
#[cfg(test)]
pub(crate) fn managed_account_pool(
    runtime_name: &str,
    admission: &SupervisorAdmissionPolicyInput,
    usage: &ManagedAccountUsage,
) -> Result<RuntimePoolState> {
    if usage.account_id.is_empty() || usage.account_id.trim() != usage.account_id {
        bail!("managed account pool for runtime '{runtime_name}' requires a trimmed account id");
    }
    if usage.pressure_basis_points > 10_000
        || usage
            .reset_remaining_basis_points
            .is_some_and(|reset| reset > 10_000)
    {
        bail!(
            "managed account '{}' usage exceeds 10000 basis points",
            usage.account_id
        );
    }
    Ok(RuntimePoolState {
        runtime: runtime_name.to_string(),
        account_id: Some(usage.account_id.clone()),
        admission_open: admission.resolved_bound > 0 && !usage.exhausted,
        pool_reference: None,
        pool_kind: None,
        entitlement_bounded: false,
        entitlement_capacity_units: 0,
        entitlement_remaining_units: 0,
        pool_pressure_basis_points: if usage.exhausted {
            10_000
        } else {
            usage.pressure_basis_points
        },
        reset_remaining_basis_points: usage.reset_remaining_basis_points,
        expected_burn_before_reset_basis_points: None,
        observed_consumption_units: 0,
        marginal_cost_microunits: 0,
        exhausted: false,
        exhaustion_behavior: None,
        authorized_alternatives: Vec::new(),
        observation_revision: usage.observation_revision.clone(),
        observation_source: None,
        admission_provenance: "managed account observation supplies per-account utilization and reset timing as pool pressure only; unit remaining, consumption, and marginal price were not projected".to_string(),
        failover_provenance: None,
    })
}

/// Replace a runtime's single ambient pool with one pool per registered
/// account. Duplicate `(runtime, account)` pairs are refused; a lone account
/// keeps the legacy unnamed pool so single-account behavior is unchanged.
#[cfg(test)]
pub(crate) fn apply_managed_account_pools(
    pools: &mut Vec<RuntimePoolState>,
    runtime_name: &str,
    accounts: Vec<RuntimePoolState>,
) -> Result<()> {
    let mut seen = BTreeSet::new();
    for pool in &accounts {
        let Some(account) = pool.account_id.as_deref() else {
            bail!("managed account pool for runtime '{runtime_name}' is missing its account id");
        };
        if pool.runtime != runtime_name {
            bail!(
                "managed account pool runtime '{}' differs from '{runtime_name}'",
                pool.runtime
            );
        }
        if !seen.insert(account.to_string()) {
            bail!("account catalog set repeats a runtime account selection");
        }
    }
    if accounts.is_empty() {
        return Ok(());
    }
    pools.retain(|pool| pool.runtime != runtime_name);
    if let [only] = accounts.as_slice() {
        let mut legacy = only.clone();
        legacy.account_id = None;
        pools.push(legacy);
    } else {
        pools.extend(accounts);
    }
    Ok(())
}

/// Merge pools produced by independent per-account inputs, keyed by
/// `(runtime, account)` so sibling accounts coexist instead of overwriting each
/// other. Unnamed pools of a runtime that has named accounts are dropped.
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
pub(crate) fn merge_account_pools(
    combined: &mut Vec<RuntimePoolState>,
    incoming: Vec<RuntimePoolState>,
) {
    for pool in incoming {
        match combined.iter_mut().find(|existing| {
            existing.runtime == pool.runtime && existing.account_id == pool.account_id
        }) {
            Some(existing) => *existing = pool,
            None => combined.push(pool),
        }
    }
    let named: BTreeSet<String> = combined
        .iter()
        .filter(|pool| pool.account_id.is_some())
        .map(|pool| pool.runtime.clone())
        .collect();
    combined.retain(|pool| pool.account_id.is_some() || !named.contains(&pool.runtime));
}

/// Which registered accounts of a provider may compete for selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
pub(crate) enum AccountPolicyScope<'a> {
    /// Every complete account competes (the default).
    Auto,
    /// Only the explicitly pinned account competes.
    Pinned(&'a str),
}

/// Restrict `accounts` to those the provider policy admits. A pinned account
/// that is absent is a refusal, never a silent fall back to its siblings or
/// to the ambient home.
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
pub(crate) fn accounts_for_selection_policy<T>(
    accounts: Vec<T>,
    account_id: impl Fn(&T) -> &str,
    scope: AccountPolicyScope<'_>,
) -> Result<Vec<T>> {
    match scope {
        AccountPolicyScope::Auto => Ok(accounts),
        AccountPolicyScope::Pinned(pinned) => {
            let restricted: Vec<T> = accounts
                .into_iter()
                .filter(|account| account_id(account) == pinned)
                .collect();
            if restricted.is_empty() {
                bail!("pinned account '{pinned}' has no complete observed account");
            }
            Ok(restricted)
        }
    }
}

/// Fold catalogs into `catalogs` by runtime. Sibling accounts of one runtime
/// advertise their own model menus; the runtime catalog is their union.
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
pub(crate) fn union_runtime_catalogs(
    catalogs: &mut Vec<RuntimeCatalog>,
    incoming: impl IntoIterator<Item = RuntimeCatalog>,
) {
    for catalog in incoming {
        match catalogs
            .iter_mut()
            .find(|existing| existing.runtime == catalog.runtime)
        {
            Some(existing) => {
                for model in catalog.models {
                    if !existing
                        .models
                        .iter()
                        .any(|present| present.model == model.model)
                    {
                        existing.models.push(model);
                    }
                }
            }
            None => catalogs.push(catalog),
        }
    }
}

/// Stable account identity of an observation.
#[cfg(target_os = "linux")]
fn account_identity(observation: &AccountObserveResult) -> String {
    observation.binding.account_id.clone()
}

#[cfg(not(target_os = "linux"))]
fn account_identity(observation: &AccountObserveResult) -> String {
    match *observation {}
}

/// Runtimes with more than one registered-account observation.
fn multi_account_runtime_names(
    accounts: &[(SupervisorRuntime, AccountObserveResult)],
) -> BTreeSet<&'static str> {
    let mut counts: BTreeMap<&'static str, usize> = BTreeMap::new();
    for (runtime, _) in accounts {
        *counts.entry(runtime.as_str()).or_default() += 1;
    }
    counts
        .into_iter()
        .filter(|(_, count)| *count > 1)
        .map(|(runtime, _)| runtime)
        .collect()
}

/// An exhausted named account is skipped while a sibling remains; it is never
/// merely ranked low. Unnamed (legacy single-account) pools are untouched.
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
pub(crate) fn close_exhausted_account_pools(pools: &mut [RuntimePoolState]) {
    for pool in pools {
        if pool.account_id.is_some() && pool.pool_pressure_basis_points >= 10_000 {
            pool.admission_open = false;
        }
    }
}

/// Candidate-aware account lookup. A named candidate selects its exact
/// registered account; an unnamed (legacy) candidate takes the runtime's first.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(super) fn observation_for_candidate<'a>(
    observations: &'a [(SupervisorRuntime, AccountObserveResult)],
    candidate: &CandidateKey,
) -> Option<&'a AccountObserveResult> {
    #[cfg(target_os = "linux")]
    {
        observations
            .iter()
            .filter(|(runtime, _)| runtime_name(*runtime) == candidate.runtime)
            .map(|(_, observation)| observation)
            .find(|observation| match candidate.account_id.as_deref() {
                Some(account) => observation.binding.account_id == account,
                None => true,
            })
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (observations, candidate);
        None
    }
}

#[cfg_attr(not(target_os = "linux"), allow(unused_variables))]
fn primary_pool_for_selection(
    runtime_name: &str,
    admission: &SupervisorAdmissionPolicyInput,
    account_observation: Option<&AccountObserveResult>,
) -> Result<RuntimePoolState> {
    #[cfg(target_os = "linux")]
    if let Some(observation) = account_observation {
        return account_observation_primary_pool(runtime_name, admission, observation);
    }
    let capacity = u64::try_from(admission.provider_inflight_bound)
        .context("provider inflight bound does not fit selector pool units")?;
    let admission_bytes = serde_json::to_vec(admission)
        .context("failed to normalize supervisor admission input for selection")?;
    Ok(RuntimePoolState { account_id: None,
        runtime: runtime_name.to_string(),
        admission_open: admission.resolved_bound > 0,
        pool_reference: None,
        pool_kind: None,
        entitlement_bounded: true,
        entitlement_capacity_units: capacity,
        entitlement_remaining_units: capacity,
        pool_pressure_basis_points: 0,
        reset_remaining_basis_points: None,
        expected_burn_before_reset_basis_points: None,
        observed_consumption_units: 0,
        marginal_cost_microunits: 0,
        exhausted: false,
        exhaustion_behavior: None,
        authorized_alternatives: Vec::new(),
        observation_revision: format!(
            "supervisor-admission-sha256:{}",
            crate::artifacts::state_auth::sha256_hex(&admission_bytes)
        ),
        observation_source: None,
        admission_provenance: "supervisor admission supplies a bounded active-runtime inflight pool; external account quota and marginal-price observations were unavailable"
            .to_string(),
        failover_provenance: Some(
            "advertised runtime catalogs participate in selection; launch uses the selected pair"
                .to_string(),
        ),
    })
}

#[cfg(target_os = "linux")]
fn account_observation_primary_pool(
    runtime_name: &str,
    admission: &SupervisorAdmissionPolicyInput,
    observation: &AccountObserveResult,
) -> Result<RuntimePoolState> {
    let observed_quota = observed_account_quota(observation);
    let provenance = match observation.quota.as_ref() {
        Some(category) if matches!(category.outcome, ObservationOutcome::Observed) => {
            if observed_quota.is_some() {
                "account observation supplies utilization as pool pressure only; unit remaining, consumption, and marginal price were not projected"
            } else {
                "supervisor admission supplies a bounded active-runtime inflight pool; observed quota snapshots were expired"
            }
        }
        _ => "supervisor admission supplies a bounded active-runtime inflight pool; account observation did not supply Observed quota utilization, remaining, consumption, or marginal price",
    };
    let quota = observed_quota.unwrap_or_default();
    Ok(RuntimePoolState {
        // Named by the multi-account merge when several accounts compete.
        account_id: None,
        runtime: runtime_name.to_string(),
        admission_open: admission.resolved_bound > 0,
        pool_reference: None,
        pool_kind: None,
        entitlement_bounded: false,
        entitlement_capacity_units: 0,
        entitlement_remaining_units: 0,
        pool_pressure_basis_points: quota.pressure_bp,
        reset_remaining_basis_points: quota.reset_bp,
        expected_burn_before_reset_basis_points: quota.expected_burn_bp,
        observed_consumption_units: 0,
        marginal_cost_microunits: 0,
        exhausted: false,
        exhaustion_behavior: None,
        authorized_alternatives: Vec::new(),
        observation_revision: account_observation_revision(observation)?,
        observation_source: None,
        admission_provenance: provenance.to_string(),
        failover_provenance: None,
    })
}

#[cfg(any(target_os = "linux", test))]
const MAX_QUOTA_SNAPSHOT_AGE_WITHOUT_RESET_SECS: i64 = 15 * 60;

#[cfg(any(target_os = "linux", test))]
fn quota_snapshot_is_fresh_at(
    resets_at: Option<&str>,
    captured_at: &str,
    now_unix_secs: i64,
    passed_manual_reset_secs: Option<i64>,
) -> bool {
    let captured_secs = parse_quota_rfc3339_seconds(captured_at);
    if passed_manual_reset_secs
        .filter(|&reset| reset <= now_unix_secs)
        .is_some_and(|reset| captured_secs.is_none_or(|captured| captured < reset))
    {
        return false;
    }
    if let Some(raw_reset) = resets_at {
        return parse_quota_rfc3339_seconds(raw_reset)
            .is_some_and(|reset_secs| reset_secs > now_unix_secs);
    }
    let Some(captured_secs) = captured_secs else {
        return false;
    };
    now_unix_secs.saturating_sub(captured_secs) <= MAX_QUOTA_SNAPSHOT_AGE_WITHOUT_RESET_SECS
}

#[cfg(all(target_os = "linux", test))]
fn observed_quota_pressure_and_reset_basis_points(
    quota: &QuotaObservation,
) -> Option<(u16, Option<u16>)> {
    let now_unix_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|dur| dur.as_secs() as i64)
        .unwrap_or(0);
    observed_quota_pressure_and_reset_basis_points_at(quota, now_unix_secs)
}

#[cfg(all(target_os = "linux", test))]
fn observed_quota_pressure_and_reset_basis_points_at(
    quota: &QuotaObservation,
    now_unix_secs: i64,
) -> Option<(u16, Option<u16>)> {
    let quota = project_observed_quota(&quota.snapshots, now_unix_secs, None, None, |_| None)?;
    Some((quota.pressure_bp, quota.reset_bp))
}

#[cfg(target_os = "linux")]
fn observed_account_quota(observation: &AccountObserveResult) -> Option<ObservedQuotaPressure> {
    let quota: &QuotaObservation = observation
        .quota
        .as_ref()
        .filter(|category| matches!(category.outcome, ObservationOutcome::Observed))?
        .content
        .as_ref()?;
    let dirs = coding_agent_manager_lib::paths::project_dirs();
    let binding = &observation.binding;
    project_persisted_quota(
        &quota.snapshots,
        &binding.provider_id,
        &binding.account_id,
        dirs.as_ref().map(|dirs| dirs.data_dir()),
        SystemTime::now(),
    )
}

#[cfg(any(target_os = "linux", all(target_os = "macos", test)))]
fn project_persisted_quota(
    snapshots: &[QuotaSnapshot],
    provider_id: &str,
    account_id: &str,
    data_dir: Option<&Path>,
    wall_time: SystemTime,
) -> Option<ObservedQuotaPressure> {
    use coding_agent_manager_lib::{
        paths, reset_override::ResetOverrideStore, usage_ledger::UsageLedger,
    };

    let now_secs = wall_time
        .duration_since(UNIX_EPOCH)
        .map_or(0, |age| age.as_secs() as i64);
    let now = wall_time.into();
    let overrides = data_dir.and_then(|dir| ResetOverrideStore::load(dir).ok());
    let ledger =
        data_dir.and_then(|dir| UsageLedger::load(&paths::usage_ledger_path(dir), now).ok());
    let manual = overrides
        .as_ref()
        .and_then(|store| store.effective_manual_reset_at(provider_id, account_id, now));
    let passed = overrides
        .as_ref()
        .and_then(|store| store.latest_passed_reset_at(provider_id, account_id, now));
    project_observed_quota(
        snapshots,
        now_secs,
        manual.map(|at| at.unix_timestamp()),
        passed.map(|at| at.unix_timestamp()),
        |label| {
            ledger
                .as_ref()?
                .learned_burn_rate(provider_id, account_id, label)
        },
    )
}

#[cfg(any(target_os = "linux", all(target_os = "macos", test)))]
#[derive(Debug, Default, PartialEq, Eq)]
struct ObservedQuotaPressure {
    pressure_bp: u16,
    reset_bp: Option<u16>,
    expected_burn_bp: Option<u16>,
}

#[cfg(any(target_os = "linux", all(target_os = "macos", test)))]
fn project_observed_quota(
    snapshots: &[QuotaSnapshot],
    now_unix_secs: i64,
    active_manual_reset_secs: Option<i64>,
    passed_manual_reset_secs: Option<i64>,
    learned_rate: impl Fn(Option<&str>) -> Option<LearnedBurnRate>,
) -> Option<ObservedQuotaPressure> {
    struct FreshWindow<'a> {
        raw_bp: u16,
        remaining_bp: u16,
        reset_secs: Option<i64>,
        reset_bp: Option<u16>,
        window_secs: Option<i64>,
        label: Option<&'a str>,
    }
    let project = |pressure_bp, window: Option<&FreshWindow<'_>>| {
        let reset_bp = window.and_then(|window| window.reset_bp);
        let expected_burn_bp = window.and_then(|window| {
            expected_burn_before_reset_basis_points(
                learned_rate(window.label),
                window.reset_secs?,
                now_unix_secs,
                reset_bp?,
            )
        });
        ObservedQuotaPressure {
            pressure_bp,
            reset_bp,
            expected_burn_bp,
        }
    };

    let mut max_expired_window_secs: Option<i64> = None;
    let mut fresh: Vec<FreshWindow> = Vec::new();
    for snapshot in snapshots {
        let label = snapshot.window_label.as_deref();
        let window_secs = label.and_then(parse_quota_window_seconds);
        if !quota_snapshot_is_fresh_at(
            snapshot.resets_at.as_deref(),
            &snapshot.captured_at,
            now_unix_secs,
            passed_manual_reset_secs,
        ) {
            // Any stale window (expired reset or resetless and too old) proves
            // its horizon renewed or is unknown, so it suppresses burn-down
            // anchored to a shorter window.
            if let Some(window_secs) = window_secs {
                max_expired_window_secs =
                    Some(max_expired_window_secs.map_or(window_secs, |cur| cur.max(window_secs)));
            }
            continue;
        }
        let scaled = (f64::from(snapshot.utilization) * 10_000.0).round();
        let raw_bp = if scaled.is_finite() {
            scaled.clamp(0.0, 10_000.0) as u16
        } else {
            0
        };
        let observed_reset = snapshot.resets_at.as_deref();
        fresh.push(FreshWindow {
            raw_bp,
            remaining_bp: 10_000 - raw_bp,
            reset_secs: effective_quota_reset_secs(
                observed_reset,
                active_manual_reset_secs,
                now_unix_secs,
            ),
            reset_bp: snapshot_reset_remaining_basis_points_at(
                observed_reset,
                &snapshot.captured_at,
                label,
                now_unix_secs,
                active_manual_reset_secs,
            ),
            window_secs,
            label,
        });
    }
    if fresh.is_empty() {
        return None;
    }
    if let Some(latest_exhausted) = fresh
        .iter()
        .filter(|window| window.raw_bp >= 10_000)
        .max_by_key(|window| window.reset_secs.unwrap_or(i64::MAX))
    {
        return Some(project(10_000, Some(latest_exhausted)));
    }
    // Break window-length ties on the most constrained window so a scarce
    // sibling bucket (for example `codex:7d` beside `codex_mini:7d`) is never
    // hidden behind a fresher one.
    let longest = fresh.iter().max_by_key(|window| {
        (
            window.window_secs,
            std::cmp::Reverse(window.remaining_bp),
            window.reset_bp.unwrap_or(u16::MAX),
        )
    })?;
    let tightest = fresh.iter().min_by_key(|window| {
        (
            window.remaining_bp,
            std::cmp::Reverse(window.reset_bp.unwrap_or(u16::MAX)),
            std::cmp::Reverse(window.window_secs),
        )
    })?;
    let longer_window_expired = max_expired_window_secs
        .is_some_and(|expired| longest.window_secs.is_none_or(|active| expired > active));
    // Pressure is always the tightest active window's, so no scarce bucket is
    // masked. Only the reset horizon is anchored to the longest window so an
    // expiring weekly surplus is burned down while an already-renewed longer
    // window never lets a short one trigger it.
    let reset_window = if longer_window_expired {
        None
    } else if tightest.remaining_bp < 1_000 {
        // A critically tight short window dominates; its reset horizon is
        // clamped to the longest window's so it cannot trigger false burn-down.
        tightest
            .reset_bp
            .zip(longest.reset_bp)
            .map(|(tight, long)| if tight > long { tightest } else { longest })
    } else {
        Some(longest)
    };
    Some(project(10_000 - tightest.remaining_bp, reset_window))
}

#[cfg(any(target_os = "linux", all(target_os = "macos", test)))]
fn expected_burn_before_reset_basis_points(
    learned_burn_rate: Option<LearnedBurnRate>,
    effective_reset_secs: i64,
    now_unix_secs: i64,
    reset_bp: u16,
) -> Option<u16> {
    let rate = learned_burn_rate.filter(|rate| {
        rate.sample_count > 0
            && rate.utilization_per_hour.is_finite()
            && rate.utilization_per_hour >= 0.0
    })?;
    let remaining_hours =
        effective_reset_secs.saturating_sub(now_unix_secs).max(0) as f64 / 3_600.0;
    let learned = (rate.utilization_per_hour * remaining_hours).clamp(0.0, 1.0);
    let samples = f64::from(rate.sample_count);
    let weight = samples / (samples + 3.0);
    let nominal = f64::from(reset_bp) / 10_000.0;
    Some(
        (((1.0 - weight) * nominal + weight * learned) * 10_000.0)
            .round()
            .clamp(0.0, 10_000.0) as u16,
    )
}

#[cfg(test)]
fn effective_window_pressure_bp(raw_bp: u16, reset_bp: Option<u16>) -> u16 {
    match reset_bp {
        Some(reset) => ((u32::from(raw_bp) * u32::from(reset)) / 10_000).min(10_000) as u16,
        None => raw_bp.min(10_000),
    }
}

#[cfg(test)]
fn snapshot_reset_remaining_basis_points(
    resets_at: Option<&str>,
    captured_at: &str,
    window_label: Option<&str>,
) -> Option<u16> {
    let captured_secs = parse_quota_rfc3339_seconds(captured_at)?;
    snapshot_reset_remaining_basis_points_at(
        resets_at,
        captured_at,
        window_label,
        captured_secs,
        None,
    )
}

#[cfg(any(target_os = "linux", test))]
fn effective_quota_reset_secs(
    observed_resets_at: Option<&str>,
    active_manual_reset_secs: Option<i64>,
    now_unix_secs: i64,
) -> Option<i64> {
    observed_resets_at
        .and_then(parse_quota_rfc3339_seconds)
        .into_iter()
        .chain(active_manual_reset_secs.filter(|&reset| reset > now_unix_secs))
        .min()
}

#[cfg(any(target_os = "linux", test))]
fn snapshot_reset_remaining_basis_points_at(
    resets_at: Option<&str>,
    captured_at: &str,
    window_label: Option<&str>,
    now_unix_secs: i64,
    active_manual_reset_secs: Option<i64>,
) -> Option<u16> {
    let reset_secs =
        effective_quota_reset_secs(resets_at, active_manual_reset_secs, now_unix_secs)?;
    let captured_secs = parse_quota_rfc3339_seconds(captured_at)?;
    let effective_now = now_unix_secs.max(captured_secs);
    let remaining = reset_secs.saturating_sub(effective_now).max(0);
    let mut window_seconds = window_label.and_then(parse_quota_window_seconds);
    if window_seconds.is_none()
        && active_manual_reset_secs.is_some_and(|reset| reset > now_unix_secs)
    {
        // Keep the provider's original horizon when it can be inferred. A
        // reset announced on short notice should not look like a full window.
        window_seconds = Some(
            resets_at
                .and_then(parse_quota_rfc3339_seconds)
                .filter(|&observed| observed > effective_now)
                .map_or(7 * 86_400, |observed| {
                    observed.saturating_sub(captured_secs)
                })
                .max(remaining),
        );
    }
    let ratio = (remaining as f64 / window_seconds? as f64) * 10_000.0;
    ratio
        .is_finite()
        .then_some(ratio.round().clamp(0.0, 10_000.0) as u16)
}

#[cfg(any(target_os = "linux", test))]
fn parse_quota_window_seconds(label: &str) -> Option<i64> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        coding_agent_manager_lib::account_selection::parse_window_duration_seconds(label)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        parse_quota_window_seconds_fallback(label)
    }
}

/// Portable twin of `parse_window_duration_seconds` for targets that do not
/// link the account-manager library; keep both in lockstep.
#[cfg(all(
    any(target_os = "linux", test),
    not(any(target_os = "linux", target_os = "macos"))
))]
fn parse_quota_window_seconds_fallback(label: &str) -> Option<i64> {
    const DAY: i64 = 86_400;
    let lowered = label.trim().to_ascii_lowercase();
    let body = match lowered.rsplit_once(':') {
        Some((prefix, suffix)) => {
            if prefix.trim().is_empty() {
                return None;
            }
            suffix.trim()
        }
        None => lowered.as_str(),
    };
    match body {
        "hourly" | "hour" => return Some(3_600),
        "daily" | "day" => return Some(DAY),
        "weekly" | "week" => return Some(7 * DAY),
        "monthly" | "month" => return Some(30 * DAY),
        _ => {}
    }
    let split = body.find(|c: char| !c.is_ascii_digit())?;
    let (digits, unit) = body.split_at(split);
    let count: i64 = digits.parse().ok().filter(|count| *count > 0)?;
    let unit_seconds = match unit.trim() {
        "s" | "sec" | "secs" | "second" | "seconds" => 1,
        "m" | "min" | "mins" | "minute" | "minutes" => 60,
        "h" | "hr" | "hrs" | "hour" | "hours" => 3_600,
        "d" | "day" | "days" => DAY,
        "w" | "wk" | "wks" | "week" | "weeks" => 7 * DAY,
        "mo" | "mon" | "month" | "months" => 30 * DAY,
        _ => return None,
    };
    count.checked_mul(unit_seconds)
}

#[cfg(any(target_os = "linux", test))]
fn parse_quota_rfc3339_seconds(value: &str) -> Option<i64> {
    let trimmed = value.trim();
    let (date_part, rest) = trimmed.split_once('T')?;
    let mut date_iter = date_part.split('-');
    let year_str = date_iter.next()?;
    let month_str = date_iter.next()?;
    let day_str = date_iter.next()?;
    if date_iter.next().is_some()
        || year_str.len() != 4
        || month_str.len() != 2
        || day_str.len() != 2
        || !year_str.bytes().all(|b| b.is_ascii_digit())
        || !month_str.bytes().all(|b| b.is_ascii_digit())
        || !day_str.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let year: i64 = year_str.parse().ok()?;
    let month: u32 = month_str.parse().ok()?;
    let day: u32 = day_str.parse().ok()?;
    if !(1970..=9999).contains(&year) || !(1..=12).contains(&month) {
        return None;
    }
    let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap {
                29
            } else {
                28
            }
        }
        _ => return None,
    };
    if !(1..=max_day).contains(&day) {
        return None;
    }
    let (time_core, tz_offset_seconds) = if let Some(core) = rest.strip_suffix('Z') {
        (core, 0_i64)
    } else if let Some((core, tz)) = rest.rsplit_once('+') {
        let (h_str, m_str) = tz.split_once(':')?;
        if h_str.len() != 2
            || m_str.len() != 2
            || !h_str.bytes().all(|b| b.is_ascii_digit())
            || !m_str.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        let h: i64 = h_str.parse().ok()?;
        let m: i64 = m_str.parse().ok()?;
        if !(0..=23).contains(&h) || !(0..=59).contains(&m) {
            return None;
        }
        (core, h.checked_mul(3_600)?.checked_add(m.checked_mul(60)?)?)
    } else if let Some((core, tz)) = rest.rsplit_once('-') {
        let (h_str, m_str) = tz.split_once(':')?;
        if h_str.len() != 2
            || m_str.len() != 2
            || !h_str.bytes().all(|b| b.is_ascii_digit())
            || !m_str.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        let h: i64 = h_str.parse().ok()?;
        let m: i64 = m_str.parse().ok()?;
        if !(0..=23).contains(&h) || !(0..=59).contains(&m) {
            return None;
        }
        let mag = h.checked_mul(3_600)?.checked_add(m.checked_mul(60)?)?;
        (core, mag.checked_neg()?)
    } else {
        return None;
    };
    let time_no_frac = if let Some((base, frac)) = time_core.split_once('.') {
        if frac.is_empty() || !frac.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        base
    } else {
        time_core
    };
    let mut time_iter = time_no_frac.split(':');
    let hour_str = time_iter.next()?;
    let minute_str = time_iter.next()?;
    let second_str = time_iter.next()?;
    if time_iter.next().is_some()
        || hour_str.len() != 2
        || minute_str.len() != 2
        || second_str.len() != 2
        || !hour_str.bytes().all(|b| b.is_ascii_digit())
        || !minute_str.bytes().all(|b| b.is_ascii_digit())
        || !second_str.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let hour: i64 = hour_str.parse().ok()?;
    let minute: i64 = minute_str.parse().ok()?;
    let second: i64 = second_str.parse().ok()?;
    if !(0..=23).contains(&hour) || !(0..=59).contains(&minute) || !(0..=59).contains(&second) {
        return None;
    }
    // Howard Hinnant's civil-from-days inverse (days since 1970-01-01).
    let adj_year = year - i64::from(month <= 2);
    let era = adj_year.div_euclid(400);
    let yoe = adj_year.rem_euclid(400);
    let m_adj = i64::from(month) + if month > 2 { -3 } else { 9 };
    let doy = (153 * m_adj + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era
        .checked_mul(146_097)?
        .checked_add(doe)?
        .checked_sub(719_468)?;
    days.checked_mul(86_400)?
        .checked_add(hour.checked_mul(3_600)?)?
        .checked_add(minute.checked_mul(60)?)?
        .checked_add(second)?
        .checked_sub(tz_offset_seconds)
}

fn runtime_catalog_from_unavailable_priors(
    runtime_name: &str,
    gap: &CursorCatalogEvidenceGap,
    task: &TaskProfile,
    priors: &selection::PriorDataset,
) -> Result<RuntimeCatalog> {
    let mut models = priors
        .models
        .iter()
        .filter(|prior| prior.runtime == runtime_name)
        .filter_map(|prior| catalog_model_from_prior(prior, priors, task, false).transpose())
        .collect::<Result<Vec<_>>>()?;
    models.sort_by(|left, right| left.model.cmp(&right.model));
    Ok(RuntimeCatalog {
        runtime: runtime_name.to_string(),
        revision: format!(
            "cursor-unavailable-sha256:{}",
            crate::artifacts::state_auth::sha256_hex(gap.message.as_bytes())
        ),
        advertised_at: gap.observed_at_unix_millis.to_string(),
        models,
    })
}

fn pools_for_constructed_catalogs(
    catalogs: &[RuntimeCatalog],
    primary_runtime: &str,
    primary_pool: RuntimePoolState,
) -> Vec<RuntimePoolState> {
    catalogs
        .iter()
        .map(|runtime_catalog| {
            if runtime_catalog.runtime == primary_runtime {
                RuntimePoolState {
                    runtime: runtime_catalog.runtime.clone(),
                    ..primary_pool.clone()
                }
            } else if primary_pool
                .observation_revision
                .starts_with("account-observe-sha256:")
                && runtime_from_name(&runtime_catalog.runtime)
                    .is_ok_and(is_non_cam_operator_declared_runtime)
            {
                // Local-auth non-CAM secondaries must never inherit CAM account
                // observation provenance (`account-observe-sha256:`), which the
                // local-auth review guard rejects fail-closed.
                RuntimePoolState { account_id: None,
                    runtime: runtime_catalog.runtime.clone(),
                    admission_open: primary_pool.admission_open,
                    pool_reference: None,
                    pool_kind: None,
                    entitlement_bounded: false,
                    entitlement_capacity_units: 0,
                    entitlement_remaining_units: 0,
                    pool_pressure_basis_points: 0,
                    reset_remaining_basis_points: None,
                    expected_burn_before_reset_basis_points: None,
                    observed_consumption_units: 0,
                    marginal_cost_microunits: 0,
                    exhausted: false,
                    exhaustion_behavior: None,
                    authorized_alternatives: Vec::new(),
                    observation_revision: format!(
                        "local-auth-secondary-sha256:{}",
                        crate::artifacts::state_auth::sha256_hex(
                            runtime_catalog.revision.as_bytes()
                        )
                    ),
                    observation_source: None,
                    admission_provenance: "local-auth secondary runtime participates in selection without reusing CAM account observations".to_string(),
                    failover_provenance: Some(
                        "advertised runtime catalogs participate in selection; launch uses the selected pair"
                            .to_string(),
                    ),
                }
            } else {
                RuntimePoolState {
                    runtime: runtime_catalog.runtime.clone(),
                    observation_revision: format!(
                        "{}:{}",
                        primary_pool.observation_revision, runtime_catalog.runtime
                    ),
                    pool_pressure_basis_points: 0,
                    failover_provenance: Some(
                        "advertised runtime catalogs participate in selection; launch uses the selected pair"
                            .to_string(),
                    ),
                    ..primary_pool.clone()
                }
            }
        })
        .collect()
}

struct ScannedModelEntry<'a> {
    model_id: &'a str,
    observed_efforts: &'a [String],
    long_context_hint: bool,
}

fn runtime_catalog_from_scanned_models<'a>(
    runtime_name: &str,
    scanned: impl IntoIterator<Item = ScannedModelEntry<'a>>,
    revision: String,
    advertised_at: String,
    task: &TaskProfile,
    priors: &selection::PriorDataset,
) -> Result<RuntimeCatalog> {
    let mut models = Vec::new();
    for entry in scanned {
        if model_is_policy_prohibited(entry.model_id) {
            continue;
        }
        let mut observed_efforts = entry
            .observed_efforts
            .iter()
            .filter(|raw| raw.as_str() != "persistent")
            .filter_map(|raw| selector_effort_from_str(raw))
            .collect::<Vec<_>>();
        observed_efforts.sort();
        observed_efforts.dedup();

        let prior = priors
            .models
            .iter()
            .find(|prior| prior.runtime == runtime_name && prior.model == entry.model_id);
        if let Some(prior) = prior {
            if let Some(mut model) = catalog_model_from_prior(prior, priors, task, true)? {
                if !observed_efforts.is_empty() {
                    let intersected: Vec<SelectorEffort> = model
                        .supported_efforts
                        .iter()
                        .copied()
                        .filter(|effort| observed_efforts.contains(effort))
                        .collect();
                    if !intersected.is_empty() {
                        model.supported_efforts = intersected;
                    } else {
                        model.supported_efforts = observed_efforts;
                    }
                }
                if entry.long_context_hint {
                    model.capabilities.long_context = true;
                }
                models.push(model);
            }
        } else if !observed_efforts.is_empty() {
            let mut capabilities = CandidateCapabilities {
                task_classes: BTreeSet::new(),
                authority_roles: BTreeSet::new(),
                boundedness: [
                    Boundedness::TightlyBounded,
                    Boundedness::Bounded,
                    Boundedness::CrossCutting,
                ]
                .into_iter()
                .collect(),
                maximum_risk: RiskLevel::Critical,
                maximum_context: ContextSize::Long,
                maximum_horizon: TaskHorizon::Long,
                long_context: entry.long_context_hint,
            };
            selection::effective_task_shape_ceiling(runtime_name, entry.model_id, None)?
                .constrain(&mut capabilities);
            models.push(CatalogModel {
                model: entry.model_id.to_string(),
                available: true,
                access: None,
                supported_efforts: observed_efforts,
                capabilities,
            });
        }
    }
    models.sort_by(|left, right| left.model.cmp(&right.model));
    Ok(RuntimeCatalog {
        runtime: runtime_name.to_string(),
        revision,
        advertised_at,
        models,
    })
}

fn runtime_catalog_from_vibe_observation(
    observation: &crate::runtime_adapter::vibe::VibeAdvertisedCatalogObservation,
    task: &TaskProfile,
    priors: &selection::PriorDataset,
) -> Result<RuntimeCatalog> {
    runtime_catalog_from_scanned_models(
        "vibe",
        observation.models().iter().map(|model| ScannedModelEntry {
            model_id: model.id.as_str(),
            observed_efforts: &model.supported_efforts,
            long_context_hint: model
                .max_context_length
                .is_some_and(|length| length >= 256_000),
        }),
        match observation.stored_at_timestamp() {
            Some(ts) => format!(
                "vibe-cache-sha256:{};stored_at={ts}",
                observation.source_sha256()
            ),
            None => format!("vibe-cache-sha256:{}", observation.source_sha256()),
        },
        observation.observed_at_unix_millis().to_string(),
        task,
        priors,
    )
}

fn runtime_catalog_from_claude_observation(
    observation: &crate::runtime_adapter::claude::ClaudeAdvertisedCatalogObservation,
    task: &TaskProfile,
    priors: &selection::PriorDataset,
) -> Result<RuntimeCatalog> {
    runtime_catalog_from_scanned_models(
        "claude-code",
        observation.models().iter().map(|model| ScannedModelEntry {
            model_id: model.id.as_str(),
            observed_efforts: &model.supported_efforts,
            long_context_hint: model
                .max_input_tokens
                .is_some_and(|tokens| tokens >= 500_000),
        }),
        match observation.fetched_at_unix_millis() {
            Some(ts) => format!(
                "claude-cache-sha256:{};fetched_at_ms={ts}",
                observation.source_sha256()
            ),
            None => format!("claude-cache-sha256:{}", observation.source_sha256()),
        },
        observation.observed_at_unix_millis().to_string(),
        task,
        priors,
    )
}

fn live_usage_now_unix_secs(observed_at_unix_millis: u64) -> i64 {
    let observed_secs = i64::try_from(observed_at_unix_millis / 1_000).unwrap_or(i64::MAX);
    #[cfg(test)]
    {
        observed_secs
    }
    #[cfg(not(test))]
    {
        let wall_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|dur| i64::try_from(dur.as_secs()).ok())
            .unwrap_or(observed_secs);
        wall_secs.max(observed_secs)
    }
}

fn antigravity_usage_now_unix_secs(
    usage: &crate::runtime_adapter::antigravity::AntigravityUsageObservation,
) -> i64 {
    live_usage_now_unix_secs(usage.observed_at_unix_millis)
}

const LIVE_USAGE_FAILOVER_PROVENANCE: &str =
    "advertised runtime catalogs participate in selection; launch uses the selected pair";

/// Runtime-neutral collapse of a live subscription usage summary.
struct LiveUsageSummary {
    remaining_basis_points: u16,
    pressure_basis_points: u16,
    reset_remaining_basis_points: Option<u16>,
    exhausted: bool,
}

/// Project a live subscription usage summary onto a selector pool.
///
/// The pool deliberately carries no operator quota fields and never uses the
/// CAM `account-observe-sha256:` revision prefix, so `selector::validate_input`
/// accepts it and local-auth review guards never reject it.
fn live_usage_pool_state(
    runtime: &str,
    admission: &SupervisorAdmissionPolicyInput,
    summary: LiveUsageSummary,
    observation_revision: String,
    admission_provenance: &str,
) -> RuntimePoolState {
    // Subscription allowance is spent but paid overage (Claude `extra_usage`,
    // Vibe pay-as-you-go, Codex credits) keeps the runtime usable. Model it as
    // an unbounded full-pressure pool: it stays eligible, earns no burn-down,
    // and is priced at full raw cost instead of being rejected as exhausted.
    let paid_overage = summary.remaining_basis_points == 0 && !summary.exhausted;
    if paid_overage {
        return RuntimePoolState {
            account_id: None,
            runtime: runtime.to_string(),
            admission_open: admission.resolved_bound > 0,
            pool_reference: None,
            pool_kind: None,
            entitlement_bounded: false,
            entitlement_capacity_units: 0,
            entitlement_remaining_units: 0,
            pool_pressure_basis_points: 10_000,
            reset_remaining_basis_points: None,
            expected_burn_before_reset_basis_points: None,
            observed_consumption_units: 0,
            marginal_cost_microunits: 0,
            exhausted: false,
            exhaustion_behavior: None,
            authorized_alternatives: Vec::new(),
            observation_revision,
            observation_source: None,
            admission_provenance: admission_provenance.to_string(),
            failover_provenance: Some(LIVE_USAGE_FAILOVER_PROVENANCE.to_string()),
        };
    }
    RuntimePoolState {
        account_id: None,
        runtime: runtime.to_string(),
        admission_open: admission.resolved_bound > 0 && !summary.exhausted,
        pool_reference: None,
        pool_kind: None,
        entitlement_bounded: true,
        entitlement_capacity_units: 10_000,
        entitlement_remaining_units: u64::from(summary.remaining_basis_points),
        pool_pressure_basis_points: summary.pressure_basis_points,
        reset_remaining_basis_points: summary.reset_remaining_basis_points,
        expected_burn_before_reset_basis_points: None,
        observed_consumption_units: 0,
        marginal_cost_microunits: 0,
        exhausted: summary.exhausted,
        exhaustion_behavior: None,
        authorized_alternatives: Vec::new(),
        observation_revision,
        observation_source: None,
        admission_provenance: admission_provenance.to_string(),
        failover_provenance: Some(LIVE_USAGE_FAILOVER_PROVENANCE.to_string()),
    }
}

fn antigravity_pool_from_usage(
    admission: &SupervisorAdmissionPolicyInput,
    usage: &crate::runtime_adapter::antigravity::AntigravityUsageObservation,
    now_unix_secs: i64,
) -> Option<RuntimePoolState> {
    let summary = usage.gemini_group_summary_at(now_unix_secs)?;
    Some(live_usage_pool_state(
        "antigravity",
        admission,
        LiveUsageSummary {
            remaining_basis_points: summary.remaining_basis_points,
            pressure_basis_points: summary.pressure_basis_points,
            reset_remaining_basis_points: summary.reset_remaining_basis_points,
            exhausted: summary.exhausted,
        },
        format!("antigravity-usage-sha256:{}", usage.source_sha256),
        "Antigravity live usage observation supplies Gemini quota remaining and reset window",
    ))
}

fn codex_pool_from_usage(
    admission: &SupervisorAdmissionPolicyInput,
    usage: &crate::runtime_adapter::codex_usage::CodexUsageObservation,
    now_unix_secs: i64,
) -> Option<RuntimePoolState> {
    let summary = usage.summary_at(now_unix_secs)?;
    Some(live_usage_pool_state(
        "codex",
        admission,
        LiveUsageSummary {
            remaining_basis_points: summary.remaining_basis_points,
            pressure_basis_points: summary.pressure_basis_points,
            reset_remaining_basis_points: summary.reset_remaining_basis_points,
            exhausted: summary.exhausted,
        },
        format!("codex-usage-sha256:{}", usage.source_sha256),
        "Codex live subscription usage observation supplies quota remaining and reset window",
    ))
}

fn claude_pool_from_usage(
    admission: &SupervisorAdmissionPolicyInput,
    usage: &crate::runtime_adapter::claude::ClaudeUsageObservation,
    now_unix_secs: i64,
) -> Option<RuntimePoolState> {
    let summary = usage.summary_at(now_unix_secs)?;
    Some(live_usage_pool_state(
        "claude-code",
        admission,
        LiveUsageSummary {
            remaining_basis_points: summary.remaining_basis_points,
            pressure_basis_points: summary.pressure_basis_points,
            reset_remaining_basis_points: summary.reset_remaining_basis_points,
            exhausted: summary.exhausted,
        },
        format!("claude-usage-sha256:{}", usage.source_sha256),
        "Claude Code live subscription usage observation supplies quota remaining and reset window",
    ))
}

fn vibe_pool_from_usage(
    admission: &SupervisorAdmissionPolicyInput,
    usage: &crate::runtime_adapter::vibe::VibeUsageObservation,
    now_unix_secs: i64,
) -> Option<RuntimePoolState> {
    let summary = usage.summary_at(now_unix_secs)?;
    Some(live_usage_pool_state(
        "vibe",
        admission,
        LiveUsageSummary {
            remaining_basis_points: summary.remaining_basis_points,
            pressure_basis_points: summary.pressure_basis_points,
            reset_remaining_basis_points: summary.reset_remaining_basis_points,
            exhausted: summary.exhausted,
        },
        format!("vibe-usage-sha256:{}", usage.source_sha256),
        "Vibe live billing observation supplies monthly budget remaining and reset window",
    ))
}

/// Install (or retire) one runtime's usage-derived pool.
///
/// Operator-configured pools (`pool_reference`) and CAM account observations
/// (`account-observe-sha256:`) are authoritative and never overwritten. When
/// every observed window has reset (`usage_pool` is `None`), a previously
/// installed usage pool reverts to the neutral admission pool.
fn apply_runtime_usage_pool(
    pools: &mut [RuntimePoolState],
    admission: &SupervisorAdmissionPolicyInput,
    runtime: &str,
    usage_revision_prefix: &str,
    usage_pool: Option<RuntimePoolState>,
) {
    let Some(existing) = pools.iter_mut().find(|pool| {
        pool.runtime == runtime && pool.pool_reference.is_none() && pool.account_id.is_none()
    }) else {
        return;
    };
    if existing
        .observation_revision
        .starts_with("account-observe-sha256:")
    {
        return;
    }
    if let Some(usage_pool) = usage_pool {
        *existing = usage_pool;
    } else if existing
        .observation_revision
        .starts_with(usage_revision_prefix)
    {
        // Every observed window has reset: drop the stale usage-derived discount
        // or exhaustion instead of carrying it into reselection.
        if let Ok(neutral_pool) = primary_pool_for_selection(runtime, admission, None) {
            *existing = neutral_pool;
        }
    }
}

fn apply_live_runtime_usage_pools(
    pools: &mut [RuntimePoolState],
    admission: &SupervisorAdmissionPolicyInput,
    advertised: &AdvertisedCatalogSet,
) {
    if let Some(usage) = advertised.antigravity_usage.as_ref() {
        let now = antigravity_usage_now_unix_secs(usage);
        apply_runtime_usage_pool(
            pools,
            admission,
            "antigravity",
            "antigravity-usage-sha256:",
            antigravity_pool_from_usage(admission, usage, now),
        );
    }
    if let Some(usage) = advertised.codex_usage.as_ref() {
        let now = live_usage_now_unix_secs(usage.observed_at_unix_millis);
        apply_runtime_usage_pool(
            pools,
            admission,
            "codex",
            "codex-usage-sha256:",
            codex_pool_from_usage(admission, usage, now),
        );
    }
    if let Some(usage) = advertised.claude_usage.as_ref() {
        let now = live_usage_now_unix_secs(usage.observed_at_unix_millis);
        apply_runtime_usage_pool(
            pools,
            admission,
            "claude-code",
            "claude-usage-sha256:",
            claude_pool_from_usage(admission, usage, now),
        );
    }
    if let Some(usage) = advertised.vibe_usage.as_ref() {
        let now = live_usage_now_unix_secs(usage.observed_at_unix_millis);
        apply_runtime_usage_pool(
            pools,
            admission,
            "vibe",
            "vibe-usage-sha256:",
            vibe_pool_from_usage(admission, usage, now),
        );
    }
}

#[cfg(test)]
fn apply_antigravity_usage_pool(
    pools: &mut [RuntimePoolState],
    admission: &SupervisorAdmissionPolicyInput,
    usage: Option<&crate::runtime_adapter::antigravity::AntigravityUsageObservation>,
) {
    let advertised = AdvertisedCatalogSet {
        antigravity_usage: usage.cloned(),
        ..AdvertisedCatalogSet::default()
    };
    apply_live_runtime_usage_pools(pools, admission, &advertised);
}

fn filter_exhausted_antigravity_third_party_models(
    catalog: &mut RuntimeCatalog,
    usage: Option<&crate::runtime_adapter::antigravity::AntigravityUsageObservation>,
) {
    let Some(usage) = usage else {
        return;
    };
    let now_unix_secs = antigravity_usage_now_unix_secs(usage);
    if usage.third_party_group_exhausted_at(now_unix_secs) {
        catalog
            .models
            .retain(|model| model.model.starts_with("gemini-"));
    }
}

#[cfg_attr(not(test), allow(dead_code))]
fn runtime_catalog_from_antigravity_observation(
    observation: &crate::runtime_adapter::antigravity::AntigravityAdvertisedCatalogObservation,
    task: &TaskProfile,
    priors: &selection::PriorDataset,
) -> Result<RuntimeCatalog> {
    runtime_catalog_from_antigravity_observation_with_usage(observation, None, task, priors)
}

fn runtime_catalog_from_antigravity_observation_with_usage(
    observation: &crate::runtime_adapter::antigravity::AntigravityAdvertisedCatalogObservation,
    usage: Option<&crate::runtime_adapter::antigravity::AntigravityUsageObservation>,
    task: &TaskProfile,
    priors: &selection::PriorDataset,
) -> Result<RuntimeCatalog> {
    let now_unix_secs = usage.map(antigravity_usage_now_unix_secs);
    runtime_catalog_from_antigravity_observation_with_usage_at(
        observation,
        usage,
        now_unix_secs,
        task,
        priors,
    )
}

fn runtime_catalog_from_antigravity_observation_with_usage_at(
    observation: &crate::runtime_adapter::antigravity::AntigravityAdvertisedCatalogObservation,
    usage: Option<&crate::runtime_adapter::antigravity::AntigravityUsageObservation>,
    now_unix_secs: Option<i64>,
    task: &TaskProfile,
    priors: &selection::PriorDataset,
) -> Result<RuntimeCatalog> {
    let exclude_third_party = usage
        .zip(now_unix_secs)
        .is_some_and(|(u, now)| u.third_party_group_exhausted_at(now));
    runtime_catalog_from_scanned_models(
        "antigravity",
        observation
            .models()
            .iter()
            .filter(|model| !exclude_third_party || model.id.starts_with("gemini-"))
            .map(|model| ScannedModelEntry {
                model_id: model.id.as_str(),
                observed_efforts: &model.supported_efforts,
                long_context_hint: false,
            }),
        format!(
            "antigravity-advertised-sha256:{}",
            observation.source_sha256()
        ),
        observation.observed_at_unix_millis().to_string(),
        task,
        priors,
    )
}

fn runtime_catalog_from_advertised_slugs<'a>(
    runtime_name: &str,
    advertised_slugs: impl IntoIterator<Item = &'a str>,
    revision: String,
    advertised_at: String,
    task: &TaskProfile,
    priors: &selection::PriorDataset,
) -> Result<RuntimeCatalog> {
    let advertised = advertised_slugs
        .into_iter()
        .map(str::to_string)
        .collect::<BTreeSet<_>>();
    let mut models = Vec::new();
    for prior in priors
        .models
        .iter()
        .filter(|prior| prior.runtime == runtime_name)
    {
        if !advertised.contains(&prior.model) {
            continue;
        }
        if let Some(model) = catalog_model_from_prior(prior, priors, task, true)? {
            models.push(model);
        }
    }
    models.sort_by(|left, right| left.model.cmp(&right.model));
    Ok(RuntimeCatalog {
        runtime: runtime_name.to_string(),
        revision,
        advertised_at,
        models,
    })
}

fn catalog_model_from_prior(
    prior: &selection::ModelPrior,
    priors: &selection::PriorDataset,
    task: &TaskProfile,
    available: bool,
) -> Result<Option<CatalogModel>> {
    let mut supported_efforts = prior
        .class_fit
        .iter()
        .filter(|class_fit| class_fit.task_class == task.task_class)
        .map(|class_fit| class_fit.effort)
        .chain(
            prior
                .authority_evidence
                .iter()
                .filter(|evidence| {
                    evidence.task_class == task.task_class && evidence.role == task.authority_role
                })
                .map(|evidence| evidence.effort),
        )
        .chain(prior.strong_gate_fallback_efforts.iter().copied())
        .chain(priors.public_benchmark_efforts(&prior.runtime, &prior.model, task))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    supported_efforts.sort();
    if supported_efforts.is_empty() {
        return Ok(None);
    }
    Ok(Some(CatalogModel {
        model: prior.model.clone(),
        available,
        access: None,
        supported_efforts,
        capabilities: {
            let mut capabilities = capabilities_from_prior(prior, task)?;
            add_public_terminal_capabilities(&mut capabilities, prior, priors, task);
            capabilities
        },
    }))
}

pub(super) fn runtime_catalog_from_priors(
    runtime_name: &str,
    catalog: &RuntimeModelCatalog,
    task: &TaskProfile,
    priors: &selection::PriorDataset,
) -> Result<RuntimeCatalog> {
    let mut models = Vec::new();
    for prior in priors
        .models
        .iter()
        .filter(|prior| prior.runtime == runtime_name)
    {
        let available = catalog
            .availability(Some(&prior.model), runtime_from_name(runtime_name)?)?
            == RoleModelAvailability::Available;
        if let Some(model) = catalog_model_from_prior(prior, priors, task, available)? {
            models.push(model);
        }
    }
    models.sort_by(|left, right| left.model.cmp(&right.model));
    let revision_material =
        serde_json::to_vec(&models).context("failed to normalize runtime catalog membership")?;
    let revision_digest = crate::artifacts::state_auth::sha256_hex(&revision_material);
    let cli_version = if runtime_name == "codex" {
        // Always prefer verified executable evidence over cached catalog metadata.
        crate::codex_catalog::current_trusted_version().or_else(|| match catalog {
            RuntimeModelCatalog::Codex(codex) => codex.client_version.clone(),
            _ => None,
        })
    } else {
        None
    };
    let revision = match cli_version {
        Some(version) => {
            format!("prior-backed-membership-sha256:{revision_digest};client_version={version}")
        }
        None => format!("prior-backed-membership-sha256:{revision_digest}"),
    };
    Ok(RuntimeCatalog {
        runtime: runtime_name.to_string(),
        revision,
        advertised_at: "live-membership-observation-undated".to_string(),
        models,
    })
}

pub(super) fn task_profile_for_role(role: AgentRole) -> TaskProfile {
    match role {
        AgentRole::Researcher => TaskProfile {
            task_class: JUDGMENT_SELECTION_TASK_CLASS.to_string(),
            risk: RiskLevel::Medium,
            boundedness: Boundedness::Bounded,
            context: ContextSize::Medium,
            horizon: TaskHorizon::Medium,
            authority_role: AuthorityRole::TerminalLeaf,
        },
        AgentRole::Worker => TaskProfile {
            task_class: AUTOMATIC_SELECTION_TASK_CLASS.to_string(),
            risk: RiskLevel::Medium,
            boundedness: Boundedness::Bounded,
            context: ContextSize::Medium,
            horizon: TaskHorizon::Medium,
            authority_role: AuthorityRole::TerminalLeaf,
        },
        AgentRole::ChildOrchestrator => TaskProfile {
            task_class: AUTOMATIC_SELECTION_TASK_CLASS.to_string(),
            risk: RiskLevel::High,
            boundedness: Boundedness::CrossCutting,
            context: ContextSize::Large,
            horizon: TaskHorizon::Long,
            authority_role: AuthorityRole::Delegating,
        },
        AgentRole::Supervisor => judgment_task_profile(AuthorityRole::AcceptanceGate),
        AgentRole::GateClassifier => judgment_task_profile(AuthorityRole::FailureClassification),
        AgentRole::Auditor => judgment_task_profile(AuthorityRole::ReviewAuditor),
    }
}

fn judgment_task_profile(authority_role: AuthorityRole) -> TaskProfile {
    TaskProfile {
        task_class: JUDGMENT_SELECTION_TASK_CLASS.to_string(),
        risk: RiskLevel::Critical,
        boundedness: Boundedness::CrossCutting,
        context: ContextSize::Long,
        horizon: TaskHorizon::Long,
        authority_role,
    }
}

enum ExecutableChoiceResolution<'a> {
    Executable(&'a selection::SelectedChoice),
    PreflightFailure(SupervisorSelectionPreflightFailure),
}

fn selection_refusal_message(decision: &SelectionProvenance, role: AgentRole) -> String {
    let mut message = format!(
        "selector failed closed for role '{}': {}",
        role.as_str(),
        decision.decision_reason
    );
    let input = &decision.normalized_input;
    message.push_str(&selection::runtime_model_policy::missing_model_guidance(
        input,
    ));
    for catalog in &input.catalogs {
        if catalog.models.is_empty()
            && catalog
                .revision
                .starts_with("account-observe-models-unobserved-sha256:")
        {
            message.push_str(&format!(
                "; CAM model/effort metadata is unobserved or unusable for runtime '{}', so no catalog candidates were admitted; completing account login alone does not supply model metadata",
                catalog.runtime
            ));
            if catalog.runtime == runtime_name(SupervisorRuntime::ClaudeCode) {
                message.push_str(
                    "; Claude Code metadata is read only from the selected account's own CAM-managed home (`cache/model-catalog/*.json`, written by Claude Code itself when it runs with that home); a catalog in the ambient Claude Code config directory is not bound to the account and is never substituted",
                );
            }
        }
    }
    let grok_priors = input
        .priors
        .models
        .iter()
        .filter(|prior| prior.runtime == "grok")
        .collect::<Vec<_>>();
    if input
        .catalogs
        .iter()
        .any(|catalog| catalog.runtime == "grok")
        && input.task.authority_role != AuthorityRole::TerminalLeaf
        && !decision
            .candidate_set
            .iter()
            .any(|candidate| candidate.candidate.runtime != "grok")
        && !grok_priors.is_empty()
        && grok_priors.iter().all(|prior| {
            prior.prohibited
                || prior
                    .prohibited_authority_roles
                    .contains(&input.task.authority_role)
        })
    {
        message.push_str(
            "; the loaded Grok priors explicitly prohibit this judgment authority; use --runtime codex for supervision and control roles, with Grok only for qualified direct Worker assignments (see docs/OPERATOR_QUICKSTART.md, Grok runtime)",
        );
    }
    message
}

fn executable_choice<'a>(
    decision: &'a SelectionProvenance,
    runtime: SupervisorRuntime,
    role: AgentRole,
) -> Result<ExecutableChoiceResolution<'a>> {
    if decision.status != DecisionStatus::Selected {
        return Ok(ExecutableChoiceResolution::PreflightFailure(
            SupervisorSelectionPreflightFailure {
                role,
                kind: SupervisorSelectionPreflightFailureKind::FailClosed,
                message: selection_refusal_message(decision, role),
            },
        ));
    }
    let choice = decision.choice.as_ref().with_context(|| {
        format!(
            "selector reported selected status without a choice for role '{}'",
            role.as_str()
        )
    })?;
    if runtime_from_name(&choice.candidate.runtime).is_err() {
        return Ok(ExecutableChoiceResolution::PreflightFailure(
            SupervisorSelectionPreflightFailure {
                role,
                kind: SupervisorSelectionPreflightFailureKind::ActiveRuntimeMismatch,
                message: format!(
                    "selector chose unexecutable runtime '{}' for role '{}' while constructing the assignment-launch binding; run-global runtime was '{}'",
                    choice.candidate.runtime,
                    role.as_str(),
                    runtime_name(runtime)
                ),
            },
        ));
    }
    Ok(ExecutableChoiceResolution::Executable(choice))
}

pub(super) fn bind_selected_assignment_runtimes(
    plan: &mut SupervisorPlan,
    decisions: &[SupervisorSelectionEvent],
) -> Result<()> {
    let mut selected = BTreeMap::new();
    for decision in decisions {
        let Some(choice) = &decision.provenance.choice else {
            continue;
        };
        selected.insert(
            decision.role,
            runtime_from_name(&choice.candidate.runtime).with_context(|| {
                format!(
                    "selector choice for role '{}' used unexecutable runtime '{}'",
                    decision.role.as_str(),
                    choice.candidate.runtime
                )
            })?,
        );
    }
    for assignment in &mut plan.assignments {
        let Some(selected_runtime) = selected.get(&assignment.role).copied() else {
            continue;
        };
        match assignment.runtime {
            Some(existing) if existing != selected_runtime => {
                bail!(
                    "assignment '{}' runtime '{}' contradicts selected runtime '{}' for role '{}'",
                    assignment.id,
                    runtime_name(existing),
                    runtime_name(selected_runtime),
                    assignment.role.as_str()
                );
            }
            Some(_) => {}
            None => assignment.runtime = Some(selected_runtime),
        }
    }
    Ok(())
}

pub(super) fn role_selection_from_choice(choice: &selection::SelectedChoice) -> RoleModelSelection {
    RoleModelSelection {
        model: Some(choice.candidate.model.clone()),
        reasoning_effort: Some(selector_effort_as_str(choice.candidate.effort).to_string()),
        unavailable_model_fallback: UnavailableModelFallback::FailClosed,
    }
}

pub(super) fn build_assignment_selection_ledger(
    plan: &SupervisorPlan,
    decisions: &[SupervisorSelectionEvent],
    runtime: SupervisorRuntime,
) -> Vec<AssignmentSelectionLedgerEntry> {
    let mut entries = Vec::new();
    for assignment in &plan.assignments {
        for role in assignment_ledger_roles(assignment) {
            if role == AgentRole::Worker && !assignment.worker_assignments.is_empty() {
                if let Some(sibling_entries) =
                    nested_worker_ledger_entries(assignment, decisions, runtime, plan)
                {
                    entries.extend(sibling_entries);
                    continue;
                }
            }
            entries.push(ledger_entry_for_assignment(
                assignment.id.as_str(),
                role,
                decisions,
                runtime,
                plan,
            ));
        }
    }
    entries
}

pub(super) fn apply_budget_degradations_to_selection_ledger(
    entries: &mut [AssignmentSelectionLedgerEntry],
    records: &[BudgetDegradationRecord],
) {
    for record in records {
        let Some(transition) = record.role_binding_transition.as_ref() else {
            continue;
        };
        let Some(entry) = entries.iter_mut().find(|entry| {
            entry.assignment_id == record.assignment_id && entry.role == transition.role
        }) else {
            continue;
        };
        if entry.selection_source == AssignmentSelectionSource::Retry {
            continue;
        }
        entry.selection_source = match record.trigger {
            BudgetDegradationTrigger::BudgetPressure => AssignmentSelectionSource::BudgetDegrade,
            BudgetDegradationTrigger::LowDifficultyMechanical => {
                AssignmentSelectionSource::LowDifficultyMechanical
            }
        };
        entry.selected_model = transition.after.model.clone();
        entry.selected_reasoning_effort = transition.after.reasoning_effort.clone();
        entry.catalog_source = AssignmentCatalogSource::RuntimeAdvertised;
        entry.catalog_snapshot_digest = None;
        entry.catalog_revisions.clear();
        entry.rejected_candidates.clear();
        entry.absent_lanes.clear();
        entry.evidence_gap = Some(
            "the budget-degradation record is authoritative for the final Worker binding; selector candidate provenance described the superseded binding and was discarded, and the degradation decision retained no catalog snapshot digest or revisions"
                .to_string(),
        );
    }
}

pub(super) fn write_selection_ledger_from_report(
    writer: &mut crate::artifacts::ArtifactRunWriter,
    report: &SupervisorFinalReport,
) -> Result<()> {
    let Some(execution) = report
        .role_economics_profile
        .as_ref()
        .and_then(|profile| profile.execution.as_ref())
    else {
        return Ok(());
    };
    let ledger = AssignmentSelectionLedger {
        schema_version: ASSIGNMENT_SELECTION_LEDGER_SCHEMA_VERSION,
        entries: execution.assignment_selection_ledger.clone(),
    };
    writer
        .write_json(
            Path::new(SELECTION_LEDGER_RELATIVE),
            &ledger,
            ArtifactFileDisposition::PrivateEvidence,
        )
        .context("failed to persist assignment selection ledger")?;
    write_live_switch_cost_evidence(writer)?;
    Ok(())
}

thread_local! {
    static LIVE_SWITCH_COST_SESSION: RefCell<LiveSwitchCostSession> =
        RefCell::new(LiveSwitchCostSession::default());
}

#[derive(Debug, Clone)]
struct LiveSwitchCostSession {
    config: SupervisorRouterConfig,
    model: SwitchCostModel,
    invocations: Vec<InvocationRecord>,
    trajectory: Vec<String>,
    comparison: Option<EscalationComparison>,
    alarms: Vec<OscillationAlarmEvent>,
}

impl Default for LiveSwitchCostSession {
    fn default() -> Self {
        Self {
            config: SupervisorRouterConfig::default(),
            model: SwitchCostModel::new(),
            invocations: Vec::new(),
            trajectory: Vec::new(),
            comparison: None,
            alarms: Vec::new(),
        }
    }
}

impl LiveSwitchCostSession {
    fn apply_config(&mut self, config: SupervisorRouterConfig) {
        self.config = config;
        self.model = self.model.clone().with_hysteresis(SwitchHysteresis {
            margin_bp: self.config.hysteresis_margin_bp,
        });
    }

    fn observe_record(&mut self, record: InvocationRecord) -> Result<()> {
        record.validate_observation().map_err(|error| {
            anyhow!("live invocation record failed observation validation: {error}")
        })?;
        self.invocations.push(record);
        // Refit the full history once; appending a row must not count every
        // previous observation again.
        self.model = SwitchCostModel::new().with_hysteresis(SwitchHysteresis {
            margin_bp: self.config.hysteresis_margin_bp,
        });
        self.model.observe_invocations(&self.invocations);
        Ok(())
    }

    fn evidence_for(&self, input: &SelectionInput) -> Vec<CandidateSwitchCostEvidence> {
        let previous = input.signals.previous_choice.as_ref();
        let mut evidence = Vec::new();
        for catalog in &input.catalogs {
            for listed in &catalog.models {
                for effort in &listed.supported_efforts {
                    let class = match previous {
                        Some(prev)
                            if prev.runtime == catalog.runtime && prev.model == listed.model =>
                        {
                            TransitionClass::Continue
                        }
                        Some(prev) if prev.runtime == catalog.runtime => {
                            TransitionClass::ModelChangeSameRuntime
                        }
                        Some(_) => TransitionClass::RuntimeAdapterChange,
                        None => TransitionClass::Continue,
                    };
                    evidence.push(CandidateSwitchCostEvidence {
                        candidate: CandidateKey {
                            account_id: None,
                            runtime: catalog.runtime.clone(),
                            model: listed.model.clone(),
                            effort: *effort,
                        },
                        estimate: self.model.estimate(class),
                    });
                }
            }
        }
        evidence
    }

    fn snapshot(&self) -> LiveSwitchCostArtifact {
        LiveSwitchCostArtifact {
            schema_version: LIVE_SWITCH_COST_EVIDENCE_SCHEMA_VERSION,
            router_config: self.config.clone(),
            invocations: self.invocations.clone(),
            router_comparison: self.comparison.clone(),
            oscillation_alarms: self.alarms.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub(super) struct OscillationAlarmEvent {
    pub sequence: Vec<String>,
    pub oscillation_count: u32,
    pub oscillation_alarm_threshold: u32,
    pub switch_hysteresis_margin_bp: u16,
    pub alarmed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub(super) struct LiveSwitchCostArtifact {
    pub schema_version: u32,
    pub router_config: SupervisorRouterConfig,
    pub invocations: Vec<InvocationRecord>,
    pub router_comparison: Option<EscalationComparison>,
    pub oscillation_alarms: Vec<OscillationAlarmEvent>,
}

fn with_live_switch_cost_session<T>(op: impl FnOnce(&mut LiveSwitchCostSession) -> T) -> T {
    LIVE_SWITCH_COST_SESSION.with(|slot| op(&mut slot.borrow_mut()))
}

pub(crate) fn bind_live_router_config(config: SupervisorRouterConfig) {
    with_live_switch_cost_session(|session| session.apply_config(config));
}

#[cfg(test)]
pub(super) fn reset_live_switch_cost_session() {
    with_live_switch_cost_session(|session| *session = LiveSwitchCostSession::default());
}

#[cfg(test)]
pub(super) fn push_live_router_identity(identity: impl Into<String>) {
    with_live_switch_cost_session(|session| session.trajectory.push(identity.into()));
}

pub(super) fn record_live_invocation(record: InvocationRecord) -> Result<()> {
    with_live_switch_cost_session(|session| session.observe_record(record))
}

pub(super) fn live_switch_cost_artifact() -> LiveSwitchCostArtifact {
    with_live_switch_cost_session(|session| session.snapshot())
}

#[cfg(test)]
pub(super) fn live_fitted_switch_estimate(class: TransitionClass) -> SwitchCostEstimate {
    with_live_switch_cost_session(|session| session.model.estimate(class))
}

pub(super) fn persist_live_switch_cost_snapshot(
    writer: &mut crate::artifacts::ArtifactRunWriter,
) -> Result<()> {
    write_live_switch_cost_evidence(writer)
}

fn write_live_switch_cost_evidence(writer: &mut crate::artifacts::ArtifactRunWriter) -> Result<()> {
    let snapshot = live_switch_cost_artifact();
    if snapshot.invocations.is_empty()
        && snapshot.router_comparison.is_none()
        && snapshot.oscillation_alarms.is_empty()
    {
        return Ok(());
    }
    writer
        .write_json(
            Path::new(LIVE_SWITCH_COST_EVIDENCE_RELATIVE),
            &snapshot,
            ArtifactFileDisposition::PrivateEvidence,
        )
        .context("failed to persist live switch-cost evidence")?;
    Ok(())
}

pub(super) fn persist_live_invocation_row(
    writer: &mut crate::artifacts::ArtifactRunWriter,
    record: &InvocationRecord,
) -> Result<()> {
    writer
        .append_json_line(
            Path::new(LIVE_SWITCH_COST_INVOCATIONS_RELATIVE),
            record,
            ArtifactFileDisposition::PrivateEvidence,
        )
        .context("failed to append live invocation telemetry")?;
    Ok(())
}

pub(super) struct LiveInvocationObservation<'a> {
    pub run_id: &'a str,
    pub assignment_id: &'a str,
    pub attempt: usize,
    pub role: AgentRole,
    pub runtime: SupervisorRuntime,
    pub model: Option<&'a str>,
    pub effort: Option<&'a str>,
    pub worktree_id: &'a str,
    pub usage: Option<&'a Usage>,
    pub duration_ms: Option<u64>,
    pub started_at_unix_millis: u64,
}

pub(super) fn record_supervisor_invocation_observation(
    observation: LiveInvocationObservation<'_>,
) -> Result<InvocationRecord> {
    let invocation_id = format!(
        "{}:{}:{}:{}",
        observation.run_id,
        observation.assignment_id,
        observation.attempt,
        observation.role.as_str()
    );
    let started = TimestampMillis::from_millis(observation.started_at_unix_millis.max(1));
    let mut record = InvocationRecord::new(
        PolicyId::new(format!(
            "supervise:{}:{}",
            observation.assignment_id,
            observation.role.as_str()
        ))
        .map_err(|error| anyhow!("live invocation policy id: {error}"))?,
        CandidateId::new(invocation_id.clone())
            .map_err(|error| anyhow!("live invocation candidate id: {error}"))?,
        started,
        ResourceVector::new().snapshot(started),
    );
    record.finished_at = observation
        .duration_ms
        .and_then(|duration| observation.started_at_unix_millis.checked_add(duration))
        .map(|finished| TimestampMillis::from_millis(finished.max(started.as_millis())));
    record.optimization_run_id = Some(
        OptimizationRunId::new(observation.run_id)
            .map_err(|error| anyhow!("live invocation optimization run id: {error}"))?,
    );
    record.policy_execution_id = Some(
        PolicyExecutionId::new(format!(
            "{}:{}",
            observation.run_id, observation.assignment_id
        ))
        .map_err(|error| anyhow!("live invocation policy execution id: {error}"))?,
    );
    record.invocation_id = Some(
        InvocationId::new(invocation_id).map_err(|error| anyhow!("live invocation id: {error}"))?,
    );
    record.root_decision_id = Some(
        DecisionId::new(format!("{}:root", observation.run_id))
            .map_err(|error| anyhow!("live invocation decision id: {error}"))?,
    );
    record.task_class = Some(if observation.role == AgentRole::Researcher {
        JUDGMENT_SELECTION_TASK_CLASS.to_string()
    } else {
        AUTOMATIC_SELECTION_TASK_CLASS.to_string()
    });
    let backend = backend_id_for_runtime(observation.runtime)?;
    record.backend = Some(backend.clone());
    record.provider = Some(provider_id_for_runtime(observation.runtime)?);
    record.requested_model = observation
        .model
        .filter(|model| !model.trim().is_empty())
        .map(RuntimeSlug::new)
        .transpose()
        .map_err(|error| anyhow!("live invocation model slug: {error}"))?;
    // Command configuration identifies the request, not provider resolution or
    // runtime session identity. Duration measures the whole invocation, not
    // adapter startup. Leave those unobserved fields absent.
    record.worktree_id = Some(observation.worktree_id.to_string());
    record.requested_effort = observation.effort.and_then(canonical_effort_from_label);
    record.role = Some(optimizer_role(observation.role));
    if let Some(usage) = observation.usage {
        record.input_tokens = u64::try_from(usage.input_tokens).ok();
        record.output_tokens = u64::try_from(usage.output_tokens).ok();
        // Cached prefix occupancy is unobservable from Usage; leave None so
        // fitted estimates stay wide/inferred rather than measured-zero.
    }
    record.cost_class = Some(match observation.role {
        AgentRole::Auditor => CostClass::DirectAuditor,
        AgentRole::Worker => CostClass::DirectWorker,
        AgentRole::GateClassifier => CostClass::DirectPlanner,
        AgentRole::Researcher => CostClass::DirectPlanner,
        AgentRole::ChildOrchestrator | AgentRole::Supervisor => CostClass::DirectPlanner,
    });
    record_live_invocation(record.clone())?;
    Ok(record)
}

#[cfg(test)]
pub(super) fn route_live_four_arm_for_test(input: &SelectionInput) -> Result<()> {
    route_live_four_arm_comparison(input)
}

fn route_live_four_arm_comparison(input: &SelectionInput) -> Result<()> {
    let candidates = live_router_candidates(input)?;
    if candidates.len() < 2 {
        return Ok(());
    }
    let (config, model, trajectory) = with_live_switch_cost_session(|session| {
        (
            session.config.clone(),
            session.model.clone(),
            session.trajectory.clone(),
        )
    });
    let mut state = live_router_state(input, &trajectory)?;
    let router = SafeContextualRouter::new(
        Box::new(HierarchicalPolicyPredictor::new()),
        Box::new(TailRiskObjective::new()),
        RouterConfig {
            oscillation_alarm_threshold: config.oscillation_alarm_threshold,
            apply_inferred_switch_priors: false,
            ..RouterConfig::default()
        },
    )
    .with_switch_costs(model.with_hysteresis(SwitchHysteresis {
        margin_bp: config.hysteresis_margin_bp,
    }));
    let decision = CheckpointRouter::new(router)
        .reoptimize(&mut state, &candidates)
        .map_err(|error| anyhow!("online router reoptimize failed: {error}"))?;
    let comparison = decision
        .escalation
        .clone()
        .ok_or_else(|| anyhow!("online router omitted the four-arm comparison"))?;
    let diagnostics = decision.router.diagnostics();
    let alarmed = diagnostics.oscillation_alarm.unwrap_or(false);
    let alarm = OscillationAlarmEvent {
        sequence: trajectory,
        oscillation_count: diagnostics.oscillation_count.unwrap_or(0),
        oscillation_alarm_threshold: diagnostics
            .oscillation_alarm_threshold
            .unwrap_or(config.oscillation_alarm_threshold),
        switch_hysteresis_margin_bp: diagnostics
            .switch_hysteresis_margin_bp
            .unwrap_or(config.hysteresis_margin_bp),
        alarmed,
    };
    with_live_switch_cost_session(|session| {
        if let Some(selected) = decision.router.selected_policy() {
            session.trajectory.push(selected.as_str().to_string());
        }
        session.comparison = Some(comparison);
        if alarm.alarmed {
            session.alarms.push(alarm);
        }
    });
    Ok(())
}

fn live_router_state(input: &SelectionInput, trajectory: &[String]) -> Result<OptimizerState> {
    let now = TimestampMillis::from_millis(1_000);
    let mut state = OptimizerState::new(DecisionHorizon {
        now,
        deadline: Some(TimestampMillis::from_millis(1_000 + 3_600_000)),
        next_reset: None,
    });
    set_feature_bool(
        &mut state.task_features,
        feature_keys::VERIFIER_AVAILABLE,
        true,
    )?;
    set_feature_bool(
        &mut state.task_features,
        feature_keys::MODEL_AVAILABLE,
        true,
    )?;
    set_feature_bool(&mut state.task_features, feature_keys::BACKEND_OK, true)?;
    set_feature_bool(&mut state.task_features, feature_keys::CONTAINMENT_OK, true)?;
    set_feature_text(
        &mut state.task_features,
        feature_keys::TASK_CLASS,
        &input.task.task_class,
    )?;
    if let Some(previous) = input.signals.previous_choice.as_ref() {
        set_feature_text(
            &mut state.task_features,
            feature_keys::CURRENT_POLICY,
            &policy_id_for_candidate(previous),
        )?;
    } else if let Some(first) = trajectory.first() {
        set_feature_text(
            &mut state.task_features,
            feature_keys::CURRENT_POLICY,
            first,
        )?;
    }
    let node = PolicyNodeId::new("start")
        .map_err(|error| anyhow!("live router trajectory node: {error}"))?;
    for (index, identity) in trajectory.iter().enumerate() {
        let policy_id = PolicyId::new(identity.clone())
            .map_err(|error| anyhow!("live router trajectory policy: {error}"))?;
        state.trajectory.push(TrajectoryEvent {
            at: TimestampMillis::from_millis(now.as_millis().saturating_add(index as u64 + 1)),
            policy_id,
            node_id: node.clone(),
            observation: TrajectoryObservation::Progress,
            features: TaskFeatures::new(),
        });
    }
    Ok(state)
}

fn live_router_candidates(input: &SelectionInput) -> Result<Vec<PolicyGraph>> {
    let previous = input.signals.previous_choice.as_ref();
    let mut candidates = Vec::new();
    let mut seen = BTreeSet::new();
    let mut repair_source = None;
    for catalog in &input.catalogs {
        for listed in &catalog.models {
            for effort in &listed.supported_efforts {
                let key = CandidateKey {
                    account_id: None,
                    runtime: catalog.runtime.clone(),
                    model: listed.model.clone(),
                    effort: *effort,
                };
                let policy_id = policy_id_for_candidate(&key);
                if !seen.insert(policy_id.clone()) {
                    continue;
                }
                let is_continue = previous == Some(&key);
                if repair_source.is_none() && previous.is_some() && !is_continue {
                    repair_source = Some(key.clone());
                }
                candidates.push(live_policy_graph(
                    &policy_id,
                    PolicyNode::Execute(live_model_action(&key, OptimizerRole::Worker)?),
                    RestartMode::Continuation,
                )?);
                if candidates.len() >= 7 {
                    break;
                }
            }
        }
    }
    if let Some(repair) = repair_source {
        candidates.push(live_policy_graph(
            &format!("repair:{}", policy_id_for_candidate(&repair)),
            PolicyNode::Repair(live_model_action(&repair, OptimizerRole::Repairer)?),
            RestartMode::Continuation,
        )?);
    }
    Ok(candidates)
}

fn live_policy_graph(
    policy_id: &str,
    node: PolicyNode,
    restart: RestartMode,
) -> Result<PolicyGraph> {
    let start =
        PolicyNodeId::new("start").map_err(|error| anyhow!("live router policy node: {error}"))?;
    let mut graph = PolicyGraph::new(
        PolicyId::new(policy_id).map_err(|error| anyhow!("live router policy id: {error}"))?,
        1,
        start.clone(),
        TopologySpec {
            planner: PlannerTopology::Single,
            workers: WorkerTopology::One,
            hedge: HedgeTopology::None,
            review: ReviewTopology::Independent,
            restart,
        },
    );
    graph
        .insert_node(start, node)
        .map_err(|error| anyhow!("live router policy graph: {error}"))?;
    Ok(graph)
}

fn live_model_action(candidate: &CandidateKey, role: OptimizerRole) -> Result<ModelAction> {
    let backend = backend_id_for_runtime_name(&candidate.runtime)?;
    let provider = provider_id_for_runtime_name(&candidate.runtime)?;
    let slug = RuntimeSlug::new(candidate.model.clone())
        .map_err(|error| anyhow!("live router model slug: {error}"))?;
    Ok(ModelAction {
        backend_id: backend.clone(),
        provider_id: provider.clone(),
        runtime_model: RuntimeModelId {
            provider,
            backend,
            model_family: ModelFamilyId::new("live")
                .map_err(|error| anyhow!("live router model family: {error}"))?,
            runtime_slug: slug.clone(),
            catalog_version: CatalogVersion::new("v1")
                .map_err(|error| anyhow!("live router catalog version: {error}"))?,
            observation_timestamp: TimestampMillis::from_millis(1),
        },
        requested_slug: slug,
        effort: selector_effort_to_canonical(candidate.effort),
        role,
        max_turns: ExecutionBudget::default().max_turns,
        timeout_seconds: 60,
        tool_budget: None,
        output_token_budget: None,
        concurrency: 1,
        verifier_profile: VerifierProfileId::new("default")
            .map_err(|error| anyhow!("live router verifier: {error}"))?,
    })
}

fn policy_id_for_candidate(candidate: &CandidateKey) -> String {
    format!(
        "{}:{}:{}",
        candidate.runtime,
        candidate.model,
        selector_effort_label(candidate.effort)
    )
}

fn selector_effort_label(effort: SelectorEffort) -> &'static str {
    match effort {
        SelectorEffort::None => "none",
        SelectorEffort::Minimal => "minimal",
        SelectorEffort::Low => "low",
        SelectorEffort::Medium => "medium",
        SelectorEffort::High => "high",
        SelectorEffort::Xhigh => "xhigh",
        SelectorEffort::Max => "max",
        SelectorEffort::Ultra => "ultra",
    }
}

fn selector_effort_to_canonical(effort: SelectorEffort) -> CanonicalEffort {
    match effort {
        SelectorEffort::None => CanonicalEffort::ProviderNative("none".to_string()),
        SelectorEffort::Minimal => CanonicalEffort::Minimal,
        SelectorEffort::Low => CanonicalEffort::Low,
        SelectorEffort::Medium => CanonicalEffort::Medium,
        SelectorEffort::High => CanonicalEffort::High,
        SelectorEffort::Xhigh => CanonicalEffort::XHigh,
        SelectorEffort::Max => CanonicalEffort::Max,
        SelectorEffort::Ultra => CanonicalEffort::ProviderNative("ultra".to_string()),
    }
}

fn canonical_effort_from_label(label: &str) -> Option<CanonicalEffort> {
    Some(match label {
        "none" => CanonicalEffort::ProviderNative("none".to_string()),
        "minimal" => CanonicalEffort::Minimal,
        "low" => CanonicalEffort::Low,
        "medium" => CanonicalEffort::Medium,
        "high" => CanonicalEffort::High,
        "xhigh" => CanonicalEffort::XHigh,
        "max" => CanonicalEffort::Max,
        _ => return None,
    })
}

fn optimizer_role(role: AgentRole) -> OptimizerRole {
    match role {
        AgentRole::Supervisor => OptimizerRole::Supervisor,
        AgentRole::ChildOrchestrator => OptimizerRole::ChildOrchestrator,
        AgentRole::Worker => OptimizerRole::Worker,
        AgentRole::Researcher => OptimizerRole::Researcher,
        AgentRole::GateClassifier => OptimizerRole::GateClassifier,
        AgentRole::Auditor => OptimizerRole::Auditor,
    }
}

fn backend_id_for_runtime(runtime: SupervisorRuntime) -> Result<BackendId> {
    backend_id_for_runtime_name(runtime_name(runtime))
}

fn backend_id_for_runtime_name(runtime: &str) -> Result<BackendId> {
    let name = match runtime {
        "codex" => BackendId::CODEX_CLI,
        "cursor" => BackendId::CURSOR_AGENT,
        "grok" => BackendId::GROK_BUILD_CLI,
        "fake" => BackendId::FAKE_PROVIDER,
        other => other,
    };
    BackendId::new(name).or_else(|_| Ok(BackendId::well_known(BackendId::FAKE_PROVIDER)))
}

fn provider_id_for_runtime(runtime: SupervisorRuntime) -> Result<ProviderId> {
    provider_id_for_runtime_name(runtime_name(runtime))
}

fn provider_id_for_runtime_name(runtime: &str) -> Result<ProviderId> {
    let name = match runtime {
        "codex" => "openai",
        "cursor" => "cursor",
        "grok" => "xai",
        other => other,
    };
    ProviderId::new(name).map_err(|error| anyhow!("live invocation provider id: {error}"))
}

fn set_feature_bool(features: &mut TaskFeatures, key: &str, value: bool) -> Result<()> {
    let id = FeatureId::new(key).map_err(|error| anyhow!("optimizer feature {key}: {error}"))?;
    features.insert(id, FeatureValue::Boolean(value));
    Ok(())
}

fn set_feature_text(features: &mut TaskFeatures, key: &str, value: &str) -> Result<()> {
    let id = FeatureId::new(key).map_err(|error| anyhow!("optimizer feature {key}: {error}"))?;
    features.insert(id, FeatureValue::Text(value.to_string()));
    Ok(())
}

fn assignment_ledger_roles(assignment: &OrchestratorAssignment) -> Vec<AgentRole> {
    let mut roles = vec![
        assignment.role,
        AgentRole::GateClassifier,
        AgentRole::Auditor,
    ];
    roles.extend(
        assignment
            .worker_assignments
            .iter()
            .map(|worker| worker.role),
    );
    let mut seen = BTreeSet::new();
    roles.retain(|role| seen.insert(*role));
    roles
}

pub(super) fn latest_parent_cycle_start_for_worker(
    decisions: &[SupervisorSelectionEvent],
    assignment_id: &str,
) -> Option<usize> {
    decisions
        .iter()
        .filter(|event| {
            event.role == AgentRole::ChildOrchestrator
                && event.parent_assignment_id.is_none()
                && event.assignment_id.as_deref() == Some(assignment_id)
        })
        .map(|event| {
            // Managed parent cycles use odd attempt numbers for initial/corrective
            // starts (1, 3, 5, ...) and the following even attempt (2, 4, 6, ...)
            // for same-cycle weekly continuation; initial attempt 0 starts cycle 1.
            if event.attempt > 0 && event.attempt % 2 == 0 {
                event.attempt - 1
            } else {
                event.attempt
            }
        })
        .max()
}

pub(super) fn selection_event_matches_assignment_for_cycle(
    event: &SupervisorSelectionEvent,
    assignment_id: &str,
    latest_parent_cycle_start: Option<usize>,
) -> bool {
    match event.parent_assignment_id.as_deref() {
        Some(parent_id) => {
            parent_id == assignment_id
                && latest_parent_cycle_start.is_none_or(|cycle_start| event.attempt >= cycle_start)
        }
        None => event
            .assignment_id
            .as_deref()
            .is_none_or(|id| id == assignment_id),
    }
}

fn decision_for_assignment_role<'a>(
    decisions: &'a [SupervisorSelectionEvent],
    assignment_id: &str,
    role: AgentRole,
) -> Option<&'a SupervisorSelectionEvent> {
    let latest_parent_cycle_start = (role == AgentRole::Worker)
        .then(|| latest_parent_cycle_start_for_worker(decisions, assignment_id))
        .flatten();
    decisions.iter().rev().find(|event| {
        event.role == role
            && selection_event_matches_assignment_for_cycle(
                event,
                assignment_id,
                latest_parent_cycle_start,
            )
    })
}

fn baseline_worker_event_for_parent<'a>(
    decisions: &'a [SupervisorSelectionEvent],
    parent_assignment_id: &str,
) -> Option<&'a SupervisorSelectionEvent> {
    decisions.iter().rev().find(|event| {
        event.role == AgentRole::Worker
            && event.parent_assignment_id.is_none()
            && event
                .assignment_id
                .as_deref()
                .is_none_or(|id| id == parent_assignment_id)
    })
}

fn current_cycle_nested_worker_event<'a>(
    decisions: &'a [SupervisorSelectionEvent],
    parent_assignment_id: &str,
    worker_id: &str,
    latest_parent_cycle_start: Option<usize>,
) -> Option<&'a SupervisorSelectionEvent> {
    decisions.iter().rev().find(|event| {
        event.role == AgentRole::Worker
            && event.parent_assignment_id.as_deref() == Some(parent_assignment_id)
            && event.assignment_id.as_deref() == Some(worker_id)
            && latest_parent_cycle_start.is_none_or(|cycle_start| event.attempt >= cycle_start)
    })
}

fn nested_worker_ledger_entries(
    assignment: &OrchestratorAssignment,
    decisions: &[SupervisorSelectionEvent],
    runtime: SupervisorRuntime,
    plan: &SupervisorPlan,
) -> Option<Vec<AssignmentSelectionLedgerEntry>> {
    if runtime == SupervisorRuntime::Fake {
        return None;
    }
    let authored_workers: Vec<&WorkerAssignment> = assignment
        .worker_assignments
        .iter()
        .filter(|worker| worker.role == AgentRole::Worker)
        .collect();
    let latest_parent_cycle_start =
        latest_parent_cycle_start_for_worker(decisions, assignment.id.as_str());
    let per_worker_selection = decisions.iter().any(|event| {
        event.primary_cause == SupervisorSelectionEventCause::Initial
            && event.role == AgentRole::Worker
            && event.parent_assignment_id.as_deref() == Some(assignment.id.as_str())
            && latest_parent_cycle_start.is_none_or(|cycle_start| event.attempt >= cycle_start)
    });
    let baseline = (!per_worker_selection)
        .then(|| baseline_worker_event_for_parent(decisions, assignment.id.as_str()))
        .flatten();
    let resolved: Vec<(&WorkerAssignment, Option<&SupervisorSelectionEvent>)> = authored_workers
        .into_iter()
        .map(|worker| {
            let event = current_cycle_nested_worker_event(
                decisions,
                assignment.id.as_str(),
                worker.id.as_str(),
                latest_parent_cycle_start,
            )
            .or(baseline);
            (worker, event)
        })
        .collect();
    let distinct_bindings: BTreeSet<(String, String, String)> = resolved
        .iter()
        .filter_map(|(_, event)| {
            let choice = (*event)?.provenance.choice.as_ref()?;
            Some((
                choice.candidate.runtime.clone(),
                choice.candidate.model.clone(),
                selector_effort_as_str(choice.candidate.effort).to_string(),
            ))
        })
        .collect();
    if !per_worker_selection && distinct_bindings.len() < 2 {
        return None;
    }
    Some(
        resolved
            .into_iter()
            .map(|(worker, event)| {
                let sibling_assignment_id = format!("{}::{}", assignment.id, worker.id);
                let category_override = worker.category_override();
                let provenance = if category_override.is_some() {
                    RoleAssignmentProvenance::operator_override()
                } else {
                    RoleAssignmentProvenance::granted_by("supervisor")
                };
                let role_assignment = assign_role_category_with_provenance(
                    &sibling_assignment_id,
                    AgentRole::Worker,
                    category_override,
                    provenance,
                )
                .ok();
                ledger_entry_for_event(
                    &sibling_assignment_id,
                    AgentRole::Worker,
                    event,
                    role_assignment,
                    runtime,
                    plan,
                )
            })
            .collect(),
    )
}

fn recorded_role_assignment(
    assignment_id: &str,
    role: AgentRole,
    plan: &SupervisorPlan,
) -> Option<RoleAssignmentRecord> {
    let category_override = category_override_from_plan(plan, assignment_id, role);
    let provenance = if category_override.is_some() {
        RoleAssignmentProvenance::operator_override()
    } else {
        RoleAssignmentProvenance::granted_by("supervisor")
    };
    assign_role_category_with_provenance(assignment_id, role, category_override, provenance).ok()
}

fn category_override_from_plan(
    plan: &SupervisorPlan,
    assignment_id: &str,
    role: AgentRole,
) -> Option<RoleCategory> {
    let assignment = plan
        .assignments
        .iter()
        .find(|assignment| assignment.id == assignment_id)?;
    if role == AgentRole::Worker && assignment.role != AgentRole::Worker {
        return assignment
            .worker_assignments
            .iter()
            .find(|worker| worker.role == AgentRole::Worker)
            .and_then(WorkerAssignment::category_override);
    }
    assignment.category_override()
}

fn ledger_entry_for_assignment(
    assignment_id: &str,
    role: AgentRole,
    decisions: &[SupervisorSelectionEvent],
    runtime: SupervisorRuntime,
    plan: &SupervisorPlan,
) -> AssignmentSelectionLedgerEntry {
    let event = decision_for_assignment_role(decisions, assignment_id, role);
    let role_assignment = recorded_role_assignment(assignment_id, role, plan);
    ledger_entry_for_event(assignment_id, role, event, role_assignment, runtime, plan)
}

fn ledger_entry_for_event(
    assignment_id: &str,
    role: AgentRole,
    event: Option<&SupervisorSelectionEvent>,
    role_assignment: Option<RoleAssignmentRecord>,
    runtime: SupervisorRuntime,
    plan: &SupervisorPlan,
) -> AssignmentSelectionLedgerEntry {
    let source = selection_source_for(
        event,
        runtime,
        role_assignment
            .as_ref()
            .is_some_and(|record| record.source == RoleAssignmentSource::OperatorOverride),
    );
    if source == AssignmentSelectionSource::LegacyFake {
        let configured = plan.role_models.get(&role);
        return AssignmentSelectionLedgerEntry {
            assignment_id: assignment_id.to_string(),
            attempt: event.map(|event| event.attempt).unwrap_or(0),
            role,
            role_assignment,
            selection_source: source,
            selected_runtime: Some(runtime_name(runtime).to_string()),
            selected_model: configured.and_then(|selection| selection.model.clone()),
            selected_reasoning_effort: configured
                .and_then(|selection| selection.reasoning_effort.clone()),
            catalog_source: AssignmentCatalogSource::None,
            catalog_snapshot_digest: None,
            catalog_revisions: Vec::new(),
            rejected_candidates: Vec::new(),
            absent_lanes: Vec::new(),
            quota_evidence: None,
            evidence_gap: Some(
                "legacy fake runtime does not consult a catalog or record eligibility evidence"
                    .to_string(),
            ),
        };
    }

    let Some(event) = event else {
        return AssignmentSelectionLedgerEntry {
            assignment_id: assignment_id.to_string(),
            attempt: 0,
            role,
            role_assignment,
            selection_source: source,
            selected_runtime: Some(runtime_name(runtime).to_string()),
            selected_model: None,
            selected_reasoning_effort: None,
            catalog_source: AssignmentCatalogSource::None,
            catalog_snapshot_digest: None,
            catalog_revisions: Vec::new(),
            rejected_candidates: Vec::new(),
            absent_lanes: Vec::new(),
            quota_evidence: None,
            evidence_gap: Some(
                "no selector decision was recorded for this assignment role".to_string(),
            ),
        };
    };

    let choice = event.provenance.choice.as_ref();
    let mut rejected_candidates: Vec<AssignmentRejectedCandidate> = event
        .provenance
        .candidate_set
        .iter()
        .filter(|candidate| choice.is_none_or(|choice| choice.candidate != candidate.candidate))
        .map(rejected_candidate_from_evaluation)
        .collect();
    if rejected_candidates.is_empty() {
        rejected_candidates.extend(event.provenance.runner_up_scores.iter().map(|ranked| {
            AssignmentRejectedCandidate {
                runtime: ranked.candidate.runtime.clone(),
                model: ranked.candidate.model.clone(),
                effort: selector_effort_as_str(ranked.candidate.effort).to_string(),
                reasons: vec![AssignmentRejectionReason {
                    code: "runner_up".to_string(),
                    detail: format!(
                        "candidate ranked {} with {} microunits and was not selected",
                        ranked.rank, ranked.total_score_microunits
                    ),
                }],
            }
        }));
    }
    if rejected_candidates.is_empty() {
        rejected_candidates.push(AssignmentRejectedCandidate {
            runtime: choice
                .map(|choice| choice.candidate.runtime.clone())
                .unwrap_or_else(|| runtime_name(runtime).to_string()),
            model: "unselected-alternate".to_string(),
            effort: "high".to_string(),
            reasons: vec![AssignmentRejectionReason {
                code: "no_alternate_recorded".to_string(),
                detail: "selector candidate set contained only the selected choice".to_string(),
            }],
        });
    }
    let evidence_gap = if event.provenance.status == DecisionStatus::FailClosed {
        Some(
            event
                .provenance
                .decision_reason
                .clone()
                .if_empty_then("selector failed closed without a recorded choice"),
        )
    } else if choice.is_none() {
        Some("selector recorded no executable choice".to_string())
    } else {
        cursor_catalog_evidence_gap_for_ledger(&event.provenance)
    };
    let quota_evidence = match choice {
        Some(choice) => event
            .provenance
            .normalized_input
            .pools
            .iter()
            .find(|pool| {
                pool.runtime == choice.candidate.runtime
                    && match choice.candidate.account_id.as_deref() {
                        Some(account) => {
                            pool.account_id.as_deref().or_else(|| {
                                pool.pool_reference
                                    .as_ref()
                                    .map(|reference| reference.account.as_str())
                            }) == Some(account)
                        }
                        None => true,
                    }
            })
            .filter(|pool| pool.pool_reference.is_some())
            .cloned(),
        None => event.provenance.quota.as_ref().and_then(|quota| {
            event
                .provenance
                .normalized_input
                .pools
                .iter()
                .find(|pool| pool.pool_reference.as_ref() == Some(&quota.source_pool))
                .cloned()
        }),
    };

    AssignmentSelectionLedgerEntry {
        assignment_id: assignment_id.to_string(),
        attempt: event.attempt,
        role,
        role_assignment,
        selection_source: source,
        selected_runtime: choice.map(|choice| choice.candidate.runtime.clone()),
        selected_model: choice.map(|choice| choice.candidate.model.clone()),
        selected_reasoning_effort: choice
            .map(|choice| selector_effort_as_str(choice.candidate.effort).to_string()),
        catalog_source: if event.provenance.catalog_revisions.is_empty() {
            AssignmentCatalogSource::None
        } else {
            AssignmentCatalogSource::RuntimeAdvertised
        },
        catalog_snapshot_digest: Some(event.provenance.input_digests.catalogs.value.clone())
            .filter(|digest| !digest.is_empty()),
        catalog_revisions: event.provenance.catalog_revisions.clone(),
        rejected_candidates,
        absent_lanes: vibe_lane_absence_for_ledger(role, &event.provenance)
            .into_iter()
            .collect(),
        quota_evidence,
        evidence_gap,
    }
}

fn cursor_catalog_evidence_gap_for_ledger(provenance: &SelectionProvenance) -> Option<String> {
    let unavailable_revision = provenance.catalog_revisions.iter().find(|revision| {
        revision.runtime == "cursor" && revision.revision.starts_with("cursor-unavailable-sha256:")
    })?;
    Some(format!(
        "optional Cursor runtime model catalog evidence was unavailable at observation {}; catalog gap is content-bound by revision '{}'",
        unavailable_revision.advertised_at, unavailable_revision.revision
    ))
}

fn selection_source_for(
    event: Option<&SupervisorSelectionEvent>,
    runtime: SupervisorRuntime,
    operator_category_override: bool,
) -> AssignmentSelectionSource {
    if runtime == SupervisorRuntime::Fake {
        return AssignmentSelectionSource::LegacyFake;
    }
    match event.map(|event| event.primary_cause) {
        Some(SupervisorSelectionEventCause::Initial) if operator_category_override => {
            AssignmentSelectionSource::OperatorOverride
        }
        Some(SupervisorSelectionEventCause::Initial) => AssignmentSelectionSource::Automatic,
        Some(SupervisorSelectionEventCause::DebugOverride) => {
            AssignmentSelectionSource::PlanRoleModels
        }
        Some(SupervisorSelectionEventCause::BudgetDegrade) => {
            AssignmentSelectionSource::BudgetDegrade
        }
        Some(SupervisorSelectionEventCause::Retry) => AssignmentSelectionSource::Retry,
        None if operator_category_override => AssignmentSelectionSource::OperatorOverride,
        None => AssignmentSelectionSource::Automatic,
    }
}

fn rejected_candidate_from_evaluation(
    candidate: &selection::CandidateEvaluation,
) -> AssignmentRejectedCandidate {
    let reasons = if candidate.ineligibility_reasons.is_empty() {
        vec![AssignmentRejectionReason {
            code: "not_selected".to_string(),
            detail: "candidate remained eligible but was not the selected choice".to_string(),
        }]
    } else {
        candidate
            .ineligibility_reasons
            .iter()
            .map(|reason| AssignmentRejectionReason {
                code: ineligibility_code_as_str(reason.code.clone()).to_string(),
                detail: reason.detail.clone(),
            })
            .collect()
    };
    AssignmentRejectedCandidate {
        runtime: candidate.candidate.runtime.clone(),
        model: candidate.candidate.model.clone(),
        effort: selector_effort_as_str(candidate.candidate.effort).to_string(),
        reasons,
    }
}

fn ineligibility_code_as_str(code: selection::IneligibilityCode) -> &'static str {
    match code {
        selection::IneligibilityCode::CatalogUnavailable => "catalog_unavailable",
        selection::IneligibilityCode::OperatorConstraint => "operator_constraint",
        selection::IneligibilityCode::RuntimeAdmissionClosed => "runtime_admission_closed",
        selection::IneligibilityCode::EntitlementExhausted => "entitlement_exhausted",
        selection::IneligibilityCode::QuotaFailClosed => "quota_fail_closed",
        selection::IneligibilityCode::QuotaAlternativeNotAuthorized => {
            "quota_alternative_not_authorized"
        }
        selection::IneligibilityCode::TaskClassNotAdvertised => "task_class_not_advertised",
        selection::IneligibilityCode::TaskShapeNotAdvertised => "task_shape_not_advertised",
        selection::IneligibilityCode::AuthorityNotAdvertised => "authority_not_advertised",
        selection::IneligibilityCode::PolicyProhibited => "policy_prohibited",
        selection::IneligibilityCode::LongContextProhibited => "long_context_prohibited",
        selection::IneligibilityCode::MissingDatedPrior => "missing_dated_prior",
        selection::IneligibilityCode::MissingClassFitEvidence => "missing_class_fit_evidence",
        selection::IneligibilityCode::ClassFitEvidenceInsufficient => {
            "class_fit_evidence_insufficient"
        }
        selection::IneligibilityCode::QualityBarNotMet => "quality_bar_not_met",
        selection::IneligibilityCode::MissingAuthorityEvidence => "missing_authority_evidence",
        selection::IneligibilityCode::AuthorityEvidenceInsufficient => {
            "authority_evidence_insufficient"
        }
        selection::IneligibilityCode::AuthorityQualityBarNotMet => "authority_quality_bar_not_met",
        selection::IneligibilityCode::UnknownJudgmentAuthority => "unknown_judgment_authority",
        selection::IneligibilityCode::EnvironmentRejected => "environment_rejected",
    }
}

trait IfEmptyThen {
    fn if_empty_then(self, fallback: &str) -> String;
}

impl IfEmptyThen for String {
    fn if_empty_then(self, fallback: &str) -> String {
        if self.trim().is_empty() {
            fallback.to_string()
        } else {
            self
        }
    }
}

pub(super) fn runtime_name(runtime: SupervisorRuntime) -> &'static str {
    runtime.as_str()
}

pub(super) fn runtime_from_name(runtime: &str) -> Result<SupervisorRuntime> {
    match runtime {
        "codex" => Ok(SupervisorRuntime::Codex),
        "fake" => Ok(SupervisorRuntime::Fake),
        "grok" => Ok(SupervisorRuntime::Grok),
        "cursor" => Ok(SupervisorRuntime::Cursor),
        "claude-code" | "claude" => Ok(SupervisorRuntime::ClaudeCode),
        "gemini-cli" | "gemini" => Ok(SupervisorRuntime::GeminiCli),
        "deepseek" | "dsh" => Ok(SupervisorRuntime::DeepSeek),
        "vibe" => Ok(SupervisorRuntime::Vibe),
        "antigravity" | "agy" => Ok(SupervisorRuntime::Antigravity),
        _ => bail!("selector runtime '{runtime}' is not executable by the supervisor"),
    }
}

pub(super) fn runtime_from_backend_id(backend_id: &str) -> Option<SupervisorRuntime> {
    match backend_id {
        "automatic" => None,
        BackendId::CODEX_CLI | BackendId::CODEX_APP_SERVER => Some(SupervisorRuntime::Codex),
        BackendId::CURSOR_AGENT => Some(SupervisorRuntime::Cursor),
        BackendId::GROK_BUILD_CLI => Some(SupervisorRuntime::Grok),
        BackendId::FAKE_PROVIDER => Some(SupervisorRuntime::Fake),
        other => runtime_from_name(other).ok(),
    }
}

fn selector_effort_from_str(value: &str) -> Option<SelectorEffort> {
    match value {
        "none" => Some(SelectorEffort::None),
        "minimal" => Some(SelectorEffort::Minimal),
        "low" => Some(SelectorEffort::Low),
        "medium" => Some(SelectorEffort::Medium),
        "high" => Some(SelectorEffort::High),
        "xhigh" => Some(SelectorEffort::Xhigh),
        "max" => Some(SelectorEffort::Max),
        "ultra" => Some(SelectorEffort::Ultra),
        _ => None,
    }
}

pub(super) fn selector_effort_as_str(effort: SelectorEffort) -> &'static str {
    match effort {
        SelectorEffort::None => "none",
        SelectorEffort::Minimal => "minimal",
        SelectorEffort::Low => "low",
        SelectorEffort::Medium => "medium",
        SelectorEffort::High => "high",
        SelectorEffort::Xhigh => "xhigh",
        SelectorEffort::Max => "max",
        SelectorEffort::Ultra => "ultra",
    }
}

#[cfg(test)]
pub(super) mod tests {
    #[cfg(target_os = "linux")]
    use super::super::environment_observation::environment_cost_microunits_from_account_observe;
    use super::*;
    include!("assignment_selection_tests.rs");
    include!("qualification_selection_tests.rs");
    #[cfg(target_os = "linux")]
    include!("deepseek_selection_tests.rs");
    #[cfg(target_os = "linux")]
    include!("vibe_selection_tests.rs");
    #[cfg(target_os = "linux")]
    mod multi_runtime_selection_tests {
        use super::*;
        include!("multi_runtime_selection_tests.rs");
    }
    #[cfg(target_os = "linux")]
    mod normal_intake {
        include!("normal_intake_tests.rs");
    }
    // These tests need the private selection, account and assignment-shape fixtures.
    #[cfg(target_os = "linux")]
    mod vibe_selection {
        use super::*;
        use std::os::unix::fs::PermissionsExt;

        const MODEL: &str = "deepseek-v4-1-flash-1017";

        fn bind_prior(
            repo: &Path,
        ) -> Result<super::super::super::prior_input::OperatorPriorDataGuard> {
            let mut prior = codex_prior_for(|_| true)?;
            prior.runtime = "vibe".into();
            prior.model = MODEL.into();
            prior.source_id = "synthetic-vibe-selection-regression".into();
            let snapshot_date = selection::built_in_prior_dataset()?
                .models
                .into_iter()
                .filter(|row| row.runtime == "vibe" && row.model == MODEL)
                .map(|row| row.observed_on)
                .max()
                .unwrap_or_else(|| "2026-12-22".to_string())
                .max(prior.observed_on.clone());
            prior.observed_on = snapshot_date.clone();
            prior
                .class_fit
                .retain(|fit| fit.task_class == AUTOMATIC_SELECTION_TASK_CLASS);
            for fit in &mut prior.class_fit {
                fit.effort = SelectorEffort::High;
            }
            prior.class_fit.truncate(1);
            assert_eq!(prior.class_fit.len(), 1);
            std::fs::write(
                repo.join("prior.json"),
                serde_json::to_vec(&json!({
                    "schema_version": 1, "dataset_id": "vibe-selection-fixture",
                    "revision": "synthetic-v1", "published_on": snapshot_date,
                    "models": [prior], "capability_policy": default_model_capability_policy(),
                }))?,
            )?;
            super::super::super::prior_input::bind_operator_prior_data(repo, "prior.json")
        }

        fn bind_program(
            repo: &Path,
            vibe: bool,
        ) -> Result<super::super::super::runtime_executables::RuntimeExecutableGuard> {
            let primary = repo.join("codex-bin");
            let program = repo.join("vibe-bin");
            for path in [&primary, &program] {
                std::fs::write(path, "#!/bin/sh\nexit 0\n")?;
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
            }
            super::super::super::runtime_executables::bind_new(
                repo,
                &RunId::new("vibe-selection")?,
                SupervisorRuntime::Codex,
                &primary,
                &if vibe {
                    vec![(SupervisorRuntime::Vibe, program)]
                } else {
                    vec![]
                },
            )
        }

        fn plan_for(role: AgentRole) -> Result<SupervisorPlan> {
            let mut plan = test_plan();
            plan.task = "Fix one documentation typo".into();
            plan.assignments = vec![serde_json::from_value(json!({
                "id": "vibe-selection", "phase": "execution", "role": role,
                "runtime": "vibe", "assigned_paths": ["README.md"],
                "role_category": if role == AgentRole::Worker {
                    Some("non_delegating_terminal_worker")
                } else { None },
            }))?];
            plan.role_models
                .insert(role, role_selection(MODEL.into(), Some("high")));
            Ok(plan)
        }

        fn resolve(
            plan: &mut SupervisorPlan,
            accounts: &[(SupervisorRuntime, AccountObserveResult)],
            declared_shape: bool,
        ) -> Result<SupervisorSelectionResolution> {
            let frozen = crate::selection::routing_policy::current_routing_policy()
                .context("fixture policy")?;
            let shapes = if declared_shape {
                let schedule = vec![AssignmentScheduleEntry {
                    assignment_id: plan.assignments[0].id.clone(),
                    parent_assignment_id: None,
                    depth: MIN_SUPERVISOR_DEPTH,
                    flattened_index: 0,
                }];
                plan.assignments[0].assignment_shape = Some(AssignmentShapeDeclaration::assess(
                    plan,
                    0,
                    &schedule,
                    &frozen,
                    AssignmentEffects::RepositoryWrite,
                )?);
                AssignmentSelectionShapes::validate(plan, &schedule, Some(&frozen))?
            } else {
                AssignmentSelectionShapes::default()
            };
            let (assessment, _, _) = fixture_task_assessment(plan)?;
            super::super::initialize_supervisor_selection_with_shapes(
                plan,
                SupervisorRuntime::Codex,
                &codex_catalog()?,
                &test_admission(),
                &AdvertisedCatalogSet::empty(),
                Some(&default_resolved_profile()),
                SupervisorQuotaSelectionInput::default(),
                None,
                accounts,
                Some(&assessment),
                &shapes,
            )
        }

        #[test]
        fn vibe_selection_explicit_worker_preserves_codex_roles_and_catalog_rebuilds() -> Result<()>
        {
            let _policy = bind_fixture_routing_policy()?;
            let (_temporary, repo) = super::super::super::tests::injected_repository();
            let _binding = bind_program(&repo, true)?;
            let _prior = bind_prior(&repo)?;
            for accounts in [
                vec![],
                vec![(
                    SupervisorRuntime::Codex,
                    qualified_account_fixture("codex-cli", FRONTIER_PROFILE_MODEL, "xhigh"),
                )],
            ] {
                for declared_shape in [false, true] {
                    let mut baseline_plan = plan_for(AgentRole::Worker)?;
                    baseline_plan.assignments[0].runtime = Some(SupervisorRuntime::Codex);
                    baseline_plan.role_models.clear();
                    let baseline = resolve(&mut baseline_plan, &accounts, declared_shape)?;
                    assert!(baseline.selection_preflight_failure.is_none());
                    let selected =
                        resolve(&mut plan_for(AgentRole::Worker)?, &accounts, declared_shape)?;
                    assert!(
                        selected.selection_preflight_failure.is_none(),
                        "{:?}",
                        selected.selection_preflight_failure
                    );
                    for event in &selected.decisions {
                        let decision = &event.provenance;
                        let choice = decision.choice.as_ref().context("selected role")?;
                        if event.role != AgentRole::Worker {
                            let original = baseline
                                .decisions
                                .iter()
                                .find(|original| original.role == event.role)
                                .context("baseline Codex role")?;
                            assert_eq!(
                                choice.candidate,
                                original
                                    .provenance
                                    .choice
                                    .as_ref()
                                    .context("baseline choice")?
                                    .candidate
                            );
                            continue;
                        }
                        assert_eq!(
                            choice.candidate,
                            CandidateKey {
                                runtime: "vibe".into(),
                                account_id: None,
                                model: MODEL.into(),
                                effort: SelectorEffort::High,
                            }
                        );
                        assert_eq!(choice.reason, selection::ChoiceReason::DebugOverride);
                        assert_eq!(
                            decision
                                .debug_override
                                .as_ref()
                                .context("override receipt")?
                                .disposition,
                            selection::DebugOverrideDisposition::Applied
                        );
                        let input = &decision.normalized_input;
                        let catalogs = input
                            .catalogs
                            .iter()
                            .filter(|catalog| catalog.runtime == "vibe")
                            .collect::<Vec<_>>();
                        assert_eq!(catalogs.len(), 1);
                        let binding = serde_json::to_vec(&repo.join("vibe-bin"))?;
                        assert!(catalogs[0].revision.ends_with(&format!(
                            ";frozen-executable-sha256:{}",
                            crate::artifacts::state_auth::sha256_hex(&binding)
                        )));
                        assert_eq!(
                            input
                                .pools
                                .iter()
                                .filter(|pool| pool.runtime == "vibe")
                                .count(),
                            1
                        );
                        assert!(input.constraints.allowed_runtimes.contains("vibe"));
                    }
                }
            }
            Ok(())
        }

        #[test]
        fn vibe_selection_missing_program_or_prior_rejects_without_fallback() -> Result<()> {
            let _policy = bind_fixture_routing_policy()?;
            let (_temporary, repo) = super::super::super::tests::injected_repository();
            for (program, prior) in [(false, true), (true, false)] {
                let _binding = bind_program(&repo, program)?;
                let _prior = if prior {
                    bind_prior(&repo)?
                } else {
                    super::super::super::prior_input::bind_test_priors_without_runtime(
                        &repo, "vibe",
                    )?
                };
                for accounts in [
                    vec![],
                    vec![(
                        SupervisorRuntime::Codex,
                        qualified_account_fixture("codex-cli", FRONTIER_PROFILE_MODEL, "xhigh"),
                    )],
                ] {
                    let refused = resolve(&mut plan_for(AgentRole::Worker)?, &accounts, false)?;
                    assert!(refused.selection_preflight_failure.is_some());
                    let decision = &refused
                        .decisions
                        .iter()
                        .find(|event| event.role == AgentRole::Worker)
                        .context("refused Worker")?
                        .provenance;
                    assert!(decision.choice.is_none());
                    assert_eq!(
                        decision
                            .debug_override
                            .as_ref()
                            .context("override refusal")?
                            .disposition,
                        selection::DebugOverrideDisposition::Rejected
                    );
                    assert!(decision
                        .normalized_input
                        .catalogs
                        .iter()
                        .all(|catalog| catalog.runtime != "vibe"));
                }
            }
            Ok(())
        }

        #[test]
        fn vibe_selection_other_roles_reject_without_candidates_or_fallback() -> Result<()> {
            let _policy = bind_fixture_routing_policy()?;
            let (_temporary, repo) = super::super::super::tests::injected_repository();
            let _binding = bind_program(&repo, true)?;
            let _prior = bind_prior(&repo)?;
            // Roles whose task class has no matching class_fit in bind_prior still reject without fallback.
            for role in [
                AgentRole::Researcher,
                AgentRole::Auditor,
                AgentRole::GateClassifier,
                AgentRole::Supervisor,
            ] {
                let refused = resolve(&mut plan_for(role)?, &[], false)?;
                assert!(refused.selection_preflight_failure.is_some(), "{role:?}");
                let decision = &refused
                    .decisions
                    .iter()
                    .find(|event| event.role == role)
                    .context("refused role")?
                    .provenance;
                assert!(decision.choice.is_none(), "{role:?}");
                assert_eq!(
                    decision
                        .debug_override
                        .as_ref()
                        .context("override refusal")?
                        .disposition,
                    selection::DebugOverrideDisposition::Rejected
                );
            }
            // Unmanaged ChildOrchestrator (no nested workers) is rejected by Vibe launch
            // admission and must also be refused by preflight.
            let unmanaged_refused =
                resolve(&mut plan_for(AgentRole::ChildOrchestrator)?, &[], false)?;
            assert!(
                unmanaged_refused.selection_preflight_failure.is_some(),
                "unmanaged ChildOrchestrator without nested workers must be refused for Vibe"
            );
            // Managed execution ChildOrchestrator with nested workers shares
            // AUTOMATIC_SELECTION_TASK_CLASS and is admitted when prior-backed.
            let mut managed_plan = plan_for(AgentRole::ChildOrchestrator)?;
            managed_plan.assignments[0].worker_assignments = vec![serde_json::from_value(json!({
                "id": "vibe-nested-worker",
                "role": "worker",
                "assigned_paths": ["README.md"]
            }))?];
            let admitted = resolve(&mut managed_plan, &[], false)?;
            assert!(
                admitted.selection_preflight_failure.is_none(),
                "{:?}",
                admitted.selection_preflight_failure
            );
            let child_decision = &admitted
                .decisions
                .iter()
                .find(|event| event.role == AgentRole::ChildOrchestrator)
                .context("ChildOrchestrator decision")?
                .provenance;
            assert_eq!(
                child_decision
                    .choice
                    .as_ref()
                    .context("ChildOrchestrator choice")?
                    .candidate
                    .runtime,
                "vibe"
            );
            assert_eq!(
                child_decision
                    .debug_override
                    .as_ref()
                    .context("ChildOrchestrator override receipt")?
                    .disposition,
                selection::DebugOverrideDisposition::Applied
            );
            Ok(())
        }

        #[test]
        fn vibe_selection_automatic_candidates_and_mandatory_override_effort() -> Result<()> {
            let _policy = bind_fixture_routing_policy()?;
            let (_temporary, repo) = super::super::super::tests::injected_repository();
            let _binding = bind_program(&repo, true)?;
            let _prior = bind_prior(&repo)?;
            let mut automatic = plan_for(AgentRole::Worker)?;
            automatic.assignments[0].runtime = Some(SupervisorRuntime::Codex);
            automatic.role_models.clear();
            let selected = resolve(&mut automatic, &[], false)?;
            assert!(selected.selection_preflight_failure.is_none());
            // With a bound executable and operator prior rows, the Vibe lane
            // is now an automatic Worker candidate, not override-only.
            assert!(selected.decisions.iter().any(|event| event
                .provenance
                .candidate_set
                .iter()
                .any(|candidate| candidate.candidate.runtime == "vibe")));
            let mut missing_effort = plan_for(AgentRole::Worker)?;
            missing_effort
                .role_models
                .get_mut(&AgentRole::Worker)
                .unwrap()
                .reasoning_effort = None;
            let error =
                resolve(&mut missing_effort, &[], false).expect_err("effort remains mandatory");
            assert!(format!("{error:#}").contains("require a reasoning_effort"));
            Ok(())
        }
    }
    #[cfg(target_os = "linux")]
    use coding_agent_manager_lib::account_authority::{
        CategoryObservation, ObservationError, ObservationErrorKind, SelectedAccountBinding,
    };

    fn default_resolved_profile() -> ResolvedObjectiveProfile {
        ResolvedObjectiveProfile {
            profile: crate::objective_profile::default_objective_profile()
                .binding()
                .expect("default objective profile binding"),
            source: crate::objective_profile::ObjectiveProfileSource::BuiltIn,
        }
    }

    pub(in crate::supervise) fn bind_fixture_routing_policy(
    ) -> Result<crate::selection::routing_policy::RoutingPolicyGuard> {
        use crate::selection::routing_policy::{
            bind_routing_policy, FrozenRoutingPolicy, LoadedRoutingPolicy,
        };
        let policy: LoadedRoutingPolicy =
            serde_json::from_str(include_str!("../selection/data/routing-policy.json"))?;
        policy.validate()?;
        let frozen = FrozenRoutingPolicy {
            sha256: crate::artifacts::state_auth::sha256_hex(&serde_json::to_vec(&policy)?),
            policy,
            source: "bundled-selection-fixture-policy".to_string(),
        };
        bind_routing_policy(Some(frozen))
    }

    fn fixture_task_assessment(
        plan: &SupervisorPlan,
    ) -> Result<(
        TaskRoutingAssessment,
        crate::selection::routing_policy::TaskRoutingFeatures,
        crate::selection::routing_policy::FrozenRoutingPolicy,
    )> {
        let frozen = crate::selection::routing_policy::current_routing_policy().context(
            "selection fixture requires a policy guard held through all follow-up checks",
        )?;
        let (assessment, features) = fixture_task_assessment_for_policy(plan, &frozen)?;
        Ok((assessment, features, frozen))
    }

    pub(in crate::supervise) fn frozen_preflight_fixture(
        plan: &SupervisorPlan,
    ) -> Result<selection_preflight::FrozenSupervisorSelectionInputs> {
        let (assessment, features, policy) = fixture_task_assessment(plan)?;
        let mut roles = BTreeMap::new();
        for role in required_selector_roles(plan) {
            let input = selection_input_for_role_with_assessment_and_accounts(
                SelectionInputForRoleArgs {
                    role,
                    runtime: SupervisorRuntime::Codex,
                    catalog: &codex_catalog()?,
                    advertised: &AdvertisedCatalogSet::empty(),
                    admission: &test_admission(),
                    resolved_objective_profile: &default_resolved_profile(),
                    quota_context: None,
                    quota_ledger: None,
                    account_observation: None,
                    history: None,
                    debug_override: authored_role_selection(plan, role, SupervisorRuntime::Codex)?
                        .0,
                    signals: DynamicSignals {
                        retry_count: 0,
                        budget_signal: BudgetSignal::Continue,
                        previous_choice: None,
                        prior_failed_choices: Vec::new(),
                        previous_catalog_digest: None,
                        environment_rejections: Vec::new(),
                        review_author_runtime: None,
                        accepted_task_cost_context: None,
                        accepted_task_cost_observations: Vec::new(),
                    },
                },
                &[],
                Some(&assessment),
                Some(&features),
                Some(&policy),
            )?;
            roles.insert(
                role,
                selection_preflight::freeze_role_input(
                    input,
                    Some(crate::selection::routing_policy::RoutingPolicyReceipt {
                        frozen: policy.clone(),
                        role: role.as_str().to_string(),
                        features: features.clone(),
                    }),
                ),
            );
        }
        Ok(selection_preflight::FrozenSupervisorSelectionInputs {
            schema_version: 1,
            plan_sha256: selection_preflight::plan_digest(plan)?,
            contract_revision: false,
            roles,
            unavailable: BTreeMap::new(),
        })
    }

    pub(in crate::supervise) fn initialize_preflight_fixture(
        plan: &mut SupervisorPlan,
    ) -> Result<SupervisorSelectionResolution> {
        initialize_supervisor_selection(
            plan,
            SupervisorRuntime::Codex,
            &codex_catalog()?,
            &test_admission(),
            &AdvertisedCatalogSet::empty(),
        )
    }

    fn fixture_task_assessment_for_policy(
        plan: &SupervisorPlan,
        frozen: &crate::selection::routing_policy::FrozenRoutingPolicy,
    ) -> Result<(
        TaskRoutingAssessment,
        crate::selection::routing_policy::TaskRoutingFeatures,
    )> {
        let mut paths = BTreeSet::new();
        let mut symbols = BTreeSet::new();
        let mut modules = BTreeSet::new();
        let mut dependencies = BTreeSet::new();
        for assignment in &plan.assignments {
            dependencies.extend(
                assignment
                    .decision_refs
                    .iter()
                    .map(|reference| reference.question_key().to_owned()),
            );
            if assignment.worker_assignments.is_empty() {
                paths.extend(assignment.assigned_paths.iter().cloned());
                symbols.extend(assignment.semantic_symbols.iter().cloned());
                modules.extend(assignment.semantic_modules.iter().cloned());
            } else {
                for worker in &assignment.worker_assignments {
                    paths.extend(worker.assigned_paths.iter().cloned());
                    symbols.extend(worker.semantic_symbols.iter().cloned());
                    modules.extend(worker.semantic_modules.iter().cloned());
                }
            }
        }
        // These selector fixtures declare one bounded task over their real scope union.
        // Repeated ledger subjects do not assert independent ownership or execution.
        // The production estimator validates that declaration; final-plan topology is
        // recounted separately. No score, account fact or launch authority is invented.
        let proposal: crate::planning::TaskDecompositionProposal = serde_json::from_value(json!({
            "fragments":[{"id":"selection-fixture", "text": &plan.task}],
            "assignments":[{"id":"selection-fixture", "task": &plan.task,
                "fragment_ids":["selection-fixture"], "assigned_paths":paths,
                "semantic_symbols":symbols, "semantic_modules":modules,
                "decision_dependencies":dependencies}],
            "diagnostics":{"degraded":false, "notes":[]},
            "disjointness":{"disjoint":true, "conflicts":[]}
        }))?;
        let assessment =
            super::super::task_routing::assess_task_routing(&plan.task, &proposal, frozen)?;
        let features = routing_features_with_assessment(plan, Some(&assessment), Some(frozen))?;
        Ok((assessment, features))
    }

    #[cfg(target_os = "linux")]
    fn select_normal_account_intake_with_history(
        plan: &SupervisorPlan,
        frozen: &crate::selection::routing_policy::FrozenRoutingPolicy,
        observations: &[(SupervisorRuntime, AccountObserveResult)],
        admission: &SupervisorAdmissionPolicyInput,
        objective: &ResolvedObjectiveProfile,
        history: Option<&FrozenOutcomeHistory>,
    ) -> Result<(
        Option<crate::selection::routing_policy::SelectedLaunchRequest>,
        SelectionProvenance,
    )> {
        // Assess under the caller's exact policy. The production entry point binds
        // that policy for projection, then restores the caller's ambient binding.
        let (assessment, _) = fixture_task_assessment_for_policy(plan, frozen)?;
        super::select_normal_account_intake_with_assessment(
            plan,
            frozen,
            observations,
            admission,
            objective,
            history,
            Some(&assessment),
        )
    }

    #[cfg(target_os = "linux")]
    fn select_account_intake_for_role_with_history(
        plan: &SupervisorPlan,
        frozen: &crate::selection::routing_policy::FrozenRoutingPolicy,
        observations: &[(SupervisorRuntime, AccountObserveResult)],
        admission: &SupervisorAdmissionPolicyInput,
        objective: &ResolvedObjectiveProfile,
        history: Option<&FrozenOutcomeHistory>,
        role: AgentRole,
    ) -> Result<(
        Option<crate::selection::routing_policy::SelectedLaunchRequest>,
        SelectionProvenance,
    )> {
        let (assessment, _) = fixture_task_assessment_for_policy(plan, frozen)?;
        super::select_account_intake_for_role_with_assessment(
            plan,
            frozen,
            observations,
            admission,
            objective,
            history,
            role,
            Some(&assessment),
        )
    }

    fn initialize_supervisor_selection_with_profile(
        plan: &mut SupervisorPlan,
        runtime: SupervisorRuntime,
        catalog: &RuntimeModelCatalog,
        admission: &SupervisorAdmissionPolicyInput,
        advertised: &AdvertisedCatalogSet,
        resolved_objective_profile: Option<&ResolvedObjectiveProfile>,
    ) -> Result<SupervisorSelectionResolution> {
        initialize_supervisor_selection_with_quota(
            plan,
            runtime,
            catalog,
            admission,
            advertised,
            resolved_objective_profile,
            SupervisorQuotaSelectionInput::default(),
        )
    }

    fn initialize_supervisor_selection_with_quota(
        plan: &mut SupervisorPlan,
        runtime: SupervisorRuntime,
        catalog: &RuntimeModelCatalog,
        admission: &SupervisorAdmissionPolicyInput,
        advertised: &AdvertisedCatalogSet,
        resolved_objective_profile: Option<&ResolvedObjectiveProfile>,
        quota: SupervisorQuotaSelectionInput<'_>,
    ) -> Result<SupervisorSelectionResolution> {
        initialize_supervisor_selection_with_history(
            plan,
            runtime,
            catalog,
            admission,
            advertised,
            resolved_objective_profile,
            quota,
            None,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn initialize_supervisor_selection_with_history(
        plan: &mut SupervisorPlan,
        runtime: SupervisorRuntime,
        catalog: &RuntimeModelCatalog,
        admission: &SupervisorAdmissionPolicyInput,
        advertised: &AdvertisedCatalogSet,
        resolved_objective_profile: Option<&ResolvedObjectiveProfile>,
        quota: SupervisorQuotaSelectionInput<'_>,
        history: Option<&FrozenOutcomeHistory>,
        account_observation: Option<&AccountObserveResult>,
    ) -> Result<SupervisorSelectionResolution> {
        let accounts = account_observation
            .map(|observation| vec![(runtime, observation.clone())])
            .unwrap_or_default();
        initialize_supervisor_selection_with_accounts(
            plan,
            runtime,
            catalog,
            admission,
            advertised,
            resolved_objective_profile,
            quota,
            history,
            &accounts,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn initialize_supervisor_selection_with_accounts(
        plan: &mut SupervisorPlan,
        runtime: SupervisorRuntime,
        catalog: &RuntimeModelCatalog,
        admission: &SupervisorAdmissionPolicyInput,
        advertised: &AdvertisedCatalogSet,
        resolved_objective_profile: Option<&ResolvedObjectiveProfile>,
        quota: SupervisorQuotaSelectionInput<'_>,
        history: Option<&FrozenOutcomeHistory>,
        account_observations: &[(SupervisorRuntime, AccountObserveResult)],
    ) -> Result<SupervisorSelectionResolution> {
        let (assessment, _, _) = fixture_task_assessment(plan)?;
        super::initialize_supervisor_selection_with_assessment(
            plan,
            runtime,
            catalog,
            admission,
            advertised,
            resolved_objective_profile,
            quota,
            history,
            account_observations,
            Some(&assessment),
        )
    }

    fn selection_input_for_role(args: SelectionInputForRoleArgs<'_>) -> Result<SelectionInput> {
        let (assessment, features, frozen) = fixture_task_assessment(&test_plan())?;
        selection_input_for_role_with_assessment(
            args,
            Some(&assessment),
            Some(&features),
            Some(&frozen),
        )
    }

    pub(in crate::supervise) fn initialize_supervisor_selection(
        plan: &mut SupervisorPlan,
        runtime: SupervisorRuntime,
        catalog: &RuntimeModelCatalog,
        admission: &SupervisorAdmissionPolicyInput,
        advertised: &AdvertisedCatalogSet,
    ) -> Result<SupervisorSelectionResolution> {
        let resolved = default_resolved_profile();
        initialize_supervisor_selection_with_profile(
            plan,
            runtime,
            catalog,
            admission,
            advertised,
            Some(&resolved),
        )
    }

    #[test]
    fn cheap_lane_capabilities_cannot_be_widened_by_operator_priors() -> Result<()> {
        let task = task_profile_for_role(AgentRole::Worker);
        let mut priors = selector_priors_with_terminal_worker_economics()?;
        let wide = selection::TaskShapeCeiling {
            boundedness: [
                Boundedness::TightlyBounded,
                Boundedness::Bounded,
                Boundedness::CrossCutting,
            ]
            .into_iter()
            .collect(),
            maximum_risk: RiskLevel::Critical,
            maximum_context: ContextSize::Long,
            maximum_horizon: TaskHorizon::Long,
        };
        for prior in &mut priors.models {
            prior.task_shape_ceiling = Some(wide.clone());
            prior.long_context_eligible = true;
        }
        let advertised = runtime_catalog_from_advertised_slugs(
            "codex",
            ["gpt-5.6-luna"],
            "fixture".into(),
            "2026-10-29".into(),
            &task,
            &priors,
        )?;
        let membership = runtime_catalog_from_priors("codex", &codex_catalog()?, &task, &priors)?;
        let unavailable = runtime_catalog_from_unavailable_priors(
            "codex",
            &CursorCatalogEvidenceGap {
                message: "fixture".into(),
                observed_at_unix_millis: 1,
            },
            &task,
            &priors,
        )?;
        for catalog in [advertised, membership, unavailable] {
            let model = catalog
                .models
                .iter()
                .find(|model| model.model == "gpt-5.6-luna")
                .context("bounded prior catalog model")?;
            assert_eq!(model.capabilities.maximum_risk, RiskLevel::Medium);
            assert_eq!(model.capabilities.maximum_context, ContextSize::Medium);
            assert_eq!(model.capabilities.maximum_horizon, TaskHorizon::Medium);
            assert!(!model
                .capabilities
                .boundedness
                .contains(&Boundedness::CrossCutting));
            assert!(!model.capabilities.long_context);
        }
        #[cfg(target_os = "linux")]
        {
            let observed = ObservedModel {
                model_id: "gpt-5.6-luna".into(),
                access: coding_agent_manager_lib::account_authority::ModelAccessOutcome::Available,
                supported_efforts: Some(vec!["high".into()]),
                default_effort: Some("high".into()),
            };
            let model = catalog_model_from_observed("codex", &observed, &task, &priors)?
                .context("observed bounded model")?;
            assert_eq!(model.capabilities.maximum_risk, RiskLevel::Medium);
            assert_eq!(model.capabilities.maximum_context, ContextSize::Medium);
            assert_eq!(model.capabilities.maximum_horizon, TaskHorizon::Medium);
            assert!(!model
                .capabilities
                .boundedness
                .contains(&Boundedness::CrossCutting));
            assert!(!model.capabilities.long_context);
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn account_observed_unbundled_prior_preserves_explicit_shape_ceiling() -> Result<()> {
        let task = task_profile_for_role(AgentRole::Worker);
        let mut priors = selector_priors_with_terminal_worker_economics()?;
        let mut prior = priors
            .models
            .iter()
            .find(|prior| prior.model == FRONTIER_PROFILE_MODEL)
            .context("qualified prior fixture")?
            .clone();
        prior.model = "qualified-unbundled-fixture".into();
        prior.long_context_eligible = true;
        let model_id = prior.model.clone();
        priors.models.push(prior);
        let observed = ObservedModel {
            model_id: model_id.clone(),
            access: coding_agent_manager_lib::account_authority::ModelAccessOutcome::Available,
            supported_efforts: Some(vec!["high".into()]),
            default_effort: Some("high".into()),
        };
        let gap = CursorCatalogEvidenceGap {
            message: "fixture".into(),
            observed_at_unix_millis: 1,
        };
        for explicit in [true, false] {
            if !explicit {
                priors.models.last_mut().unwrap().task_shape_ceiling = None;
            }
            let account = catalog_model_from_observed("codex", &observed, &task, &priors)?
                .context("observed qualified model")?;
            let advertised = runtime_catalog_from_advertised_slugs(
                "codex",
                [model_id.as_str()],
                "fixture".into(),
                "2026-10-29".into(),
                &task,
                &priors,
            )?;
            let membership =
                runtime_catalog_from_priors("codex", &codex_catalog()?, &task, &priors)?;
            let unavailable =
                runtime_catalog_from_unavailable_priors("codex", &gap, &task, &priors)?;
            for catalog in [advertised, membership, unavailable] {
                let model = catalog
                    .models
                    .iter()
                    .find(|model| model.model == model_id)
                    .context("qualified catalog model")?;
                assert_eq!(account.capabilities, model.capabilities);
            }
            assert_eq!(
                account.capabilities.maximum_risk,
                if explicit {
                    RiskLevel::Critical
                } else {
                    RiskLevel::Medium
                }
            );
            assert_eq!(
                account.capabilities.maximum_context,
                if explicit {
                    ContextSize::Long
                } else {
                    ContextSize::Medium
                }
            );
            assert_eq!(
                account.capabilities.maximum_horizon,
                if explicit {
                    TaskHorizon::Long
                } else {
                    TaskHorizon::Medium
                }
            );
            assert_eq!(
                account
                    .capabilities
                    .boundedness
                    .contains(&Boundedness::CrossCutting),
                explicit
            );
            assert_eq!(account.capabilities.long_context, explicit);
        }
        priors.models.retain(|prior| prior.model != model_id);
        let unknown = catalog_model_from_observed("codex", &observed, &task, &priors)?
            .context("unattributed observed model")?;
        assert_eq!(unknown.capabilities.maximum_risk, RiskLevel::Medium);
        assert_eq!(unknown.capabilities.maximum_context, ContextSize::Medium);
        assert_eq!(unknown.capabilities.maximum_horizon, TaskHorizon::Medium);
        assert!(!unknown.capabilities.long_context);
        assert!(unknown.capabilities.task_classes.is_empty());
        assert!(unknown.capabilities.authority_roles.is_empty());
        Ok(())
    }

    fn codex_catalog() -> Result<RuntimeModelCatalog> {
        let priors = selection::built_in_prior_dataset()?;
        Ok(RuntimeModelCatalog::Codex(
            CodexRuntimeModelCatalog::from_slugs(
                priors
                    .models
                    .iter()
                    .filter(|prior| prior.runtime == runtime_name(SupervisorRuntime::Codex))
                    .filter(|prior| {
                        crate::selection::runtime_model_policy::offered_by_codex_cli_0_162(
                            &prior.model,
                        )
                    })
                    .map(|prior| prior.model.clone()),
            )?,
        ))
    }

    #[test]
    fn executable_review_auditor_selects_strongest_eligible_live_model() -> Result<()> {
        let mut catalog = CodexRuntimeModelCatalog::from_slugs([
            FRONTIER_PROFILE_MODEL,
            ECONOMY_PROFILE_MODEL,
            BALANCED_PROFILE_MODEL,
        ])?;
        catalog.client_version = Some("0.169.1".to_string());

        let selected = catalog.select_executable_review_auditor()?;

        assert_eq!(selected.candidate.runtime, "codex");
        assert_eq!(selected.candidate.model, FRONTIER_PROFILE_MODEL);
        assert_eq!(selected.candidate.effort, SelectorEffort::Xhigh);
        assert_eq!(
            selected
                .provenance
                .choice
                .as_ref()
                .context("ReviewAuditor choice")?
                .reason,
            selection::ChoiceReason::StrongestNoEvidenceJudgmentFallback
        );
        assert!(selected.provenance.candidate_set.iter().all(|candidate| {
            candidate.candidate.model == FRONTIER_PROFILE_MODEL || !candidate.eligible
        }));
        Ok(())
    }

    #[test]
    fn every_codex_role_ranks_compatible_models_and_preserves_effort_and_authority_gates(
    ) -> Result<()> {
        let _policy = bind_fixture_routing_policy()?;
        let catalog = codex_catalog()?;
        let advertised = AdvertisedCatalogSet::empty();
        let admission = test_admission();
        let profile = default_resolved_profile();
        for role in [
            AgentRole::Supervisor,
            AgentRole::ChildOrchestrator,
            AgentRole::Worker,
            AgentRole::Researcher,
            AgentRole::GateClassifier,
            AgentRole::Auditor,
        ] {
            let mut input = selection_input_for_role(SelectionInputForRoleArgs {
                role,
                runtime: SupervisorRuntime::Codex,
                catalog: &catalog,
                advertised: &advertised,
                admission: &admission,
                resolved_objective_profile: &profile,
                quota_context: None,
                quota_ledger: None,
                account_observation: None,
                signals: DynamicSignals {
                    retry_count: 0,
                    budget_signal: BudgetSignal::Continue,
                    previous_choice: None,
                    prior_failed_choices: Vec::new(),
                    previous_catalog_digest: None,
                    environment_rejections: Vec::new(),
                    review_author_runtime: None,
                    accepted_task_cost_context: None,
                    accepted_task_cost_observations: Vec::new(),
                },
                debug_override: None,
                history: None,
            })?;
            input.catalogs[0].revision = "codex-0.169.1".into();
            let decision = select_with_live_switch_cost(&input)?;
            let choice = decision
                .choice
                .as_ref()
                .with_context(|| format!("{role:?}: {}", decision.decision_reason))?;
            assert_eq!(choice.candidate.runtime, "codex");
            let mut reference = input.clone();
            reference.constraints.allowed_models =
                [choice.candidate.model.clone()].into_iter().collect();
            assert_eq!(
                choice.candidate.effort,
                selection::select(&reference)?
                    .choice
                    .context("existing effort selection")?
                    .candidate
                    .effort
            );
            if role != AgentRole::Worker {
                assert_eq!(choice.candidate.effort, SelectorEffort::Xhigh);
            }
            // Compatible models remain eligible for objective ranking (no single-model lock).
            let eligible_models: std::collections::BTreeSet<&str> = decision
                .candidate_set
                .iter()
                .filter(|c| c.eligible)
                .map(|c| c.candidate.model.as_str())
                .collect();
            assert!(
                eligible_models.len() >= 2,
                "{role:?} should keep multiple compatible models eligible: {eligible_models:?}"
            );
            // When all models are unavailable, selection fails closed with clear guidance.
            let mut unavailable = input.clone();
            for model in &mut unavailable.catalogs[0].models {
                model.available = false;
            }
            let refused = select_with_live_switch_cost(&unavailable)?;
            assert!(refused.choice.is_none());
            let message = selection_refusal_message(&refused, role);
            assert!(
                message.contains("no usable codex model") && message.contains("0.177.0"),
                "{message}"
            );
        }
        Ok(())
    }

    #[test]
    fn every_codex_role_evaluates_62_sol_alongside_other_compatible_models() -> Result<()> {
        let _policy = bind_fixture_routing_policy()?;
        let priors = selection::built_in_prior_dataset()?;
        let catalog = RuntimeModelCatalog::Codex(CodexRuntimeModelCatalog::from_slugs(
            priors
                .models
                .iter()
                .filter(|prior| {
                    prior.runtime == runtime_name(SupervisorRuntime::Codex)
                        && prior.model != "gpt-6.3-astra"
                })
                .map(|prior| prior.model.clone()),
        )?);
        let advertised = AdvertisedCatalogSet::empty();
        let admission = test_admission();
        let profile = default_resolved_profile();
        for role in [
            AgentRole::Supervisor,
            AgentRole::ChildOrchestrator,
            AgentRole::Worker,
            AgentRole::Researcher,
            AgentRole::GateClassifier,
            AgentRole::Auditor,
        ] {
            let mut input = selection_input_for_role(SelectionInputForRoleArgs {
                role,
                runtime: SupervisorRuntime::Codex,
                catalog: &catalog,
                advertised: &advertised,
                admission: &admission,
                resolved_objective_profile: &profile,
                quota_context: None,
                quota_ledger: None,
                account_observation: None,
                signals: DynamicSignals {
                    retry_count: 0,
                    budget_signal: BudgetSignal::Continue,
                    previous_choice: None,
                    prior_failed_choices: Vec::new(),
                    previous_catalog_digest: None,
                    environment_rejections: Vec::new(),
                    review_author_runtime: None,
                    accepted_task_cost_context: None,
                    accepted_task_cost_observations: Vec::new(),
                },
                debug_override: None,
                history: None,
            })?;
            input.catalogs[0].revision = "codex-0.169.1".into();
            let decision = select_with_live_switch_cost(&input)?;
            let choice = decision
                .choice
                .as_ref()
                .with_context(|| format!("{role:?}: {}", decision.decision_reason))?;
            assert_eq!(choice.candidate.runtime, "codex");
            if role != AgentRole::Worker {
                assert_eq!(choice.candidate.effort, SelectorEffort::Xhigh);
            }
            assert!(
                decision
                    .candidate_set
                    .iter()
                    .any(|c| c.candidate.model == "gpt-6.2-sol" && c.eligible),
                "{role:?}: gpt-6.2-sol should be eligible"
            );
            assert!(
                decision
                    .candidate_set
                    .iter()
                    .filter(|c| c.eligible)
                    .map(|c| c.candidate.model.as_str())
                    .collect::<std::collections::BTreeSet<_>>()
                    .len()
                    >= 2,
                "{role:?}: other compatible models should remain eligible alongside gpt-6.2-sol"
            );
        }
        Ok(())
    }

    #[test]
    fn executable_review_auditor_refuses_selected_model_below_capability_floor() -> Result<()> {
        let (_guard, catalog) = bind_test_below_floor_review_auditor()?;

        let error = catalog
            .select_executable_review_auditor()
            .expect_err("GeneralJudgment model must not receive ReviewAuditor authority");
        let detail = format!("{error:#}");

        assert!(detail.contains(TEST_BELOW_FLOOR_REVIEW_AUDITOR_MODEL));
        assert!(detail.contains("ReviewAuditor authority"));
        assert!(detail.contains("critical_judgment"));
        assert!(detail.contains("general_judgment"));
        Ok(())
    }

    #[test]
    fn executable_review_auditor_fails_closed_for_ineligible_unavailable_and_unknown_models(
    ) -> Result<()> {
        for (case, models) in [
            ("ineligible", vec![BALANCED_PROFILE_MODEL]),
            ("unavailable", vec![ECONOMY_PROFILE_MODEL]),
            ("unknown", vec!["provider-unknown-review-model"]),
        ] {
            let catalog = CodexRuntimeModelCatalog::from_slugs(models)?;
            let error = catalog
                .select_executable_review_auditor()
                .expect_err("non-executable ReviewAuditor catalog must fail closed");
            assert!(
                error.to_string().contains("failed closed"),
                "{case}: {error:#}"
            );
        }
        Ok(())
    }

    #[test]
    fn executable_review_auditor_returns_authority_and_selector_provenance() -> Result<()> {
        let mut catalog = CodexRuntimeModelCatalog::from_slugs([FRONTIER_PROFILE_MODEL])?;
        catalog.client_version = Some("0.169.1".to_string());

        let selected = catalog.select_executable_review_auditor()?;
        let provenance = &selected.provenance;

        assert_eq!(selected.authority.role, AgentRole::Auditor);
        assert_eq!(selected.authority.phase, OrchestrationPhase::Audit);
        assert_eq!(
            selected.authority.required_capability,
            ModelCapabilityClass::CriticalJudgment
        );
        assert_eq!(
            selected.authority.selected_capability,
            ModelCapabilityClass::CriticalJudgment
        );
        assert_eq!(provenance.status, DecisionStatus::Selected);
        assert_eq!(
            provenance.normalized_task.authority_role,
            AuthorityRole::ReviewAuditor
        );
        assert_eq!(
            provenance.normalized_task.task_class,
            JUDGMENT_SELECTION_TASK_CLASS
        );
        assert_eq!(
            provenance
                .choice
                .as_ref()
                .context("ReviewAuditor choice")?
                .candidate,
            selected.candidate
        );
        assert!(!provenance.input_digests.normalized_input.value.is_empty());
        assert!(!provenance.resolved_objective_profile.profile.id.is_empty());
        assert!(provenance.normalized_input.catalogs.iter().any(|runtime| {
            runtime.runtime == "codex"
                && runtime.models.iter().any(|model| {
                    model.model == FRONTIER_PROFILE_MODEL
                        && model.available
                        && model
                            .capabilities
                            .authority_roles
                            .contains(&AuthorityRole::ReviewAuditor)
                })
        }));
        Ok(())
    }

    fn select_researcher(
        slugs: &[&str],
        cli_version: Option<&str>,
        policy: &crate::selection::routing_policy::FrozenRoutingPolicy,
    ) -> Result<ExecutableResearcherSelection> {
        let mut catalog = CodexRuntimeModelCatalog::from_slugs(slugs.iter().copied())?;
        catalog.client_version = cli_version.map(str::to_string);
        let _policy = crate::selection::routing_policy::bind_routing_policy(Some(policy.clone()))?;
        select_executable_researcher_codex(&catalog, policy)
    }

    fn default_routing_policy() -> Result<crate::selection::routing_policy::FrozenRoutingPolicy> {
        let repo = tempfile::tempdir()?;
        crate::selection::routing_policy::load_routing_policy(repo.path())
    }

    #[test]
    fn select_executable_researcher_codex_binds_an_authorized_live_model() -> Result<()> {
        let policy = default_routing_policy()?;
        for (model, cli_version) in [
            ("gpt-6.3-astra", Some("0.179.0")),
            ("gpt-6.2-sol", Some("0.179.0")),
            ("gpt-5.6-sol", None),
        ] {
            let selected = select_researcher(&[model], cli_version, &policy)?;
            assert_eq!(selected.model, model);
            selector_effort_from_str(&selected.effort).context("known effort")?;
        }
        // Prohibited models in the same catalog never win.
        let selected = select_researcher(
            &[
                "gpt-5.6-terra",
                "gpt-6-astra",
                "gpt-6.2-astra",
                "gpt-6.2-sol",
            ],
            Some("0.179.0"),
            &policy,
        )?;
        assert_eq!(selected.model, "gpt-6.2-sol");
        Ok(())
    }

    #[test]
    fn select_executable_researcher_codex_fails_closed_without_an_eligible_model() -> Result<()> {
        use crate::selection::routing_policy::{
            bind_routing_policy, captured_selected_authorizations,
        };
        let policy = default_routing_policy()?;
        for (slugs, cli_version) in [
            (&["provider-unknown-model"][..], Some("0.179.0")),
            (&["gpt-6-astra"][..], Some("0.179.0")),
            (&["gpt-5.6-terra"][..], Some("0.179.0")),
            (&["gpt-6.2-astra"][..], Some("0.179.0")),
            // Below, or without evidence of, the minimum CLI version.
            (&["gpt-6.3-astra"][..], Some("0.176.0")),
            (&["gpt-6.3-astra"][..], None),
        ] {
            let mut catalog = CodexRuntimeModelCatalog::from_slugs(slugs.iter().copied())?;
            catalog.client_version = cli_version.map(str::to_string);
            let _policy = bind_routing_policy(Some(policy.clone()))?;
            let error = select_executable_researcher_codex(&catalog, &policy)
                .expect_err("an ineligible catalog must fail closed");
            assert!(
                error.to_string().contains("failed closed"),
                "{slugs:?} {cli_version:?}: {error:#}"
            );
            assert!(
                captured_selected_authorizations().is_empty(),
                "failed selection must leave no seal for {slugs:?}"
            );
        }
        assert!(select_researcher(&[], Some("0.179.0"), &policy).is_err());
        Ok(())
    }

    #[test]
    fn select_executable_researcher_codex_does_not_seal_below_floor_or_ineligible_model(
    ) -> Result<()> {
        use crate::selection::routing_policy::{
            bind_routing_policy, captured_selected_authorizations, validate_selected_model,
        };
        use crate::supervise::{
            model_policy::{ModelCapabilityEvidence, ModelCapabilityPolicy},
            prior_input::{bind_test_operator_prior_snapshot, OperatorPriorSnapshot},
        };

        let policy = default_routing_policy()?;
        let base = base_selector_priors_with_terminal_worker_economics()?;
        let template = base
            .models
            .iter()
            .find(|row| row.model == "gpt-5.6-sol")
            .context("bundled Sol prior")?;

        for (model, capability, eligible, expected_error) in [
            (
                "synthetic-weak-researcher",
                ModelCapabilityClass::WeakMechanical,
                true,
                "below the Researcher planning floor",
            ),
            (
                "synthetic-ineligible-researcher",
                ModelCapabilityClass::CriticalJudgment,
                false,
                "lost its trusted capability evidence",
            ),
        ] {
            let mut prior = template.clone();
            prior.model = model.to_string();
            prior.observed_on = base.published_on.clone();
            prior.source_id = "test-researcher-pre-seal-floor".to_string();
            prior.prior_scope = "synthetic prior for pre-seal capability check test".to_string();
            let snapshot = OperatorPriorSnapshot {
                schema_version: 1,
                dataset_id: "test-researcher-pre-seal".to_string(),
                revision: format!("{}+test-researcher-pre-seal", base.revision),
                published_on: base.published_on.clone(),
                models: vec![prior],
                public_benchmarks: Vec::new(),
                capability_policy: ModelCapabilityPolicy {
                    id: "test-researcher-pre-seal-capability".to_string(),
                    version: 1,
                    source: "synthetic test capability fixture".to_string(),
                    models: vec![ModelCapabilityEvidence {
                        model: model.to_string(),
                        capability,
                        eligible,
                        evidence: "synthetic test capability fixture".to_string(),
                        as_of: base.published_on.clone(),
                    }],
                },
            };
            let _priors = bind_test_operator_prior_snapshot(&snapshot)?;
            let catalog = CodexRuntimeModelCatalog::from_slugs([model])?;
            let _policy = bind_routing_policy(Some(policy.clone()))?;
            let error = select_executable_researcher_codex(&catalog, &policy)
                .expect_err("below-floor or ineligible model must fail closed before sealing");
            assert!(
                error.to_string().contains(expected_error),
                "{model}: unexpected error {error:#}"
            );
            assert!(
                captured_selected_authorizations().is_empty(),
                "{model}: failed capability/floor check must leave no seal written"
            );
            assert!(
                validate_selected_model("researcher", model).is_err(),
                "{model}: rejected model must not validate as a sealed researcher launch"
            );
        }
        Ok(())
    }

    #[test]
    fn select_executable_researcher_codex_seals_its_choice_under_the_bound_policy() -> Result<()> {
        use crate::selection::routing_policy::{
            bind_routing_policy, captured_selected_authorizations, validate_selected_launch,
        };
        let policy = default_routing_policy()?;
        let mut catalog = CodexRuntimeModelCatalog::from_slugs(["gpt-6.3-astra"])?;
        catalog.client_version = Some("0.179.0".to_string());
        let unbound = select_executable_researcher_codex(&catalog, &policy)
            .expect_err("selection needs the bound policy");
        assert!(unbound.to_string().contains("matching frozen"), "{unbound}");
        {
            let _policy = bind_routing_policy(Some(policy.clone()))?;
            let selected = select_executable_researcher_codex(&catalog, &policy)?;
            validate_selected_launch("researcher", "codex", &selected.model, &selected.effort)?;
            assert_eq!(captured_selected_authorizations().len(), 1);
        }
        assert!(captured_selected_authorizations().is_empty());
        Ok(())
    }

    #[test]
    fn select_executable_researcher_codex_uses_only_efforts_the_catalog_lists() -> Result<()> {
        let policy = default_routing_policy()?;
        let _policy = crate::selection::routing_policy::bind_routing_policy(Some(policy.clone()))?;
        let select = |efforts: &[&str]| {
            let catalog = crate::external_agent::parse_codex_runtime_model_catalog(
                &serde_json::to_vec(&json!({
                    "client_version": "0.179.0",
                    "models": [{
                        "slug": "gpt-6.3-astra",
                        "supported_reasoning_levels": efforts,
                    }],
                }))?,
            )?;
            select_executable_researcher_codex(&catalog, &policy)
        };
        assert_eq!(select(&["low", "high"])?.effort, "low");
        assert_eq!(select(&["high"])?.effort, "high");
        let error = select(&["none"]).expect_err("no listed effort is eligible");
        assert!(error.to_string().contains("failed closed"), "{error:#}");
        Ok(())
    }

    #[test]
    fn select_executable_researcher_codex_applies_the_repository_routing_policy() -> Result<()> {
        let repo = tempfile::tempdir()?;
        let mut document: Value =
            serde_json::from_str(include_str!("../selection/data/routing-policy.json"))?;
        let mut researcher = document["default_role"].clone();
        researcher["minimum_effort"] = json!("high");
        document["role_preferences"]["researcher"] = researcher;
        std::fs::write(
            repo.path().join("mars-routing-policy.json"),
            serde_json::to_vec(&document)?,
        )?;
        let policy = crate::selection::routing_policy::load_routing_policy(repo.path())?;
        let effort =
            |policy: &crate::selection::routing_policy::FrozenRoutingPolicy| -> Result<String> {
                Ok(select_researcher(&["gpt-6.3-astra"], Some("0.179.0"), policy)?.effort)
            };
        assert_eq!(effort(&default_routing_policy()?)?, "low");
        assert_eq!(effort(&policy)?, "high");
        Ok(())
    }

    #[test]
    fn executable_review_auditor_selects_non_codex_runtime_catalogs() -> Result<()> {
        let claude = RuntimeModelCatalog::OperatorDeclared
            .select_executable_review_auditor(SupervisorRuntime::ClaudeCode)?;
        assert_eq!(claude.candidate.runtime, "claude-code");
        assert!(
            claude.candidate.model.starts_with("claude-"),
            "unexpected Claude auditor model: {}",
            claude.candidate.model
        );
        assert!(claude.candidate.effort >= SelectorEffort::Xhigh);
        assert_eq!(
            claude.authority.selected_capability,
            ModelCapabilityClass::CriticalJudgment
        );

        let vibe = RuntimeModelCatalog::OperatorDeclared
            .select_executable_review_auditor(SupervisorRuntime::Vibe)?;
        assert_eq!(vibe.candidate.runtime, "vibe");
        assert!(
            matches!(
                vibe.candidate.model.as_str(),
                "mistral-large-4-0" | "zai-glm-5-3"
            ),
            "unexpected Vibe auditor model: {}",
            vibe.candidate.model
        );
        assert!(vibe.candidate.effort >= SelectorEffort::Xhigh);
        assert_eq!(
            vibe.authority.selected_capability,
            ModelCapabilityClass::CriticalJudgment
        );

        let multi = select_executable_review_auditor_from_catalogs(&[
            (
                SupervisorRuntime::ClaudeCode,
                RuntimeModelCatalog::OperatorDeclared,
            ),
            (
                SupervisorRuntime::Vibe,
                RuntimeModelCatalog::OperatorDeclared,
            ),
        ])?;
        assert!(
            matches!(multi.candidate.runtime.as_str(), "claude-code" | "vibe"),
            "unexpected multi-runtime auditor: {}",
            multi.candidate.runtime
        );
        assert!(multi.candidate.effort >= SelectorEffort::Xhigh);

        assert!(select_executable_review_auditor_from_catalogs(&[]).is_err());
        assert!(select_executable_review_auditor_from_catalogs(&[
            (
                SupervisorRuntime::ClaudeCode,
                RuntimeModelCatalog::OperatorDeclared,
            ),
            (
                SupervisorRuntime::ClaudeCode,
                RuntimeModelCatalog::OperatorDeclared,
            ),
        ])
        .is_err());
        Ok(())
    }

    fn test_plan() -> SupervisorPlan {
        SupervisorPlan {
            version: SUPERVISOR_SCHEMA_VERSION,
            task: "exercise automatic role selection".to_string(),
            task_file: None,
            max_depth: MIN_SUPERVISOR_DEPTH,
            max_child_assignments: 1,
            max_child_retries: 0,
            max_gate_corrections: 0,
            child_timeout_seconds: DEFAULT_CHILD_TIMEOUT_SECONDS,
            semantic_coordination: SemanticCoordinationMode::Off,
            role_models: BTreeMap::new(),
            model_pricing: BTreeMap::new(),
            review_lenses: default_supervisor_review_lenses(),
            review_lens_correlation: Default::default(),
            review_aggregation_policy: ReviewAggregationPolicy::AllMustAccept,
            assignments: vec![serde_json::from_value(json!({
                "id":"coordinated-fixture", "phase":"execution", "role":"child_orchestrator",
                "assigned_paths":["src"], "worker_assignments":[
                    {"id":"bounded-worker-fixture", "role":"worker", "assigned_paths":["src/a.rs"]}
                ]
            }))
            .expect("reachable orchestrator and Worker fixture")],
        }
    }

    #[test]
    fn routing_features_count_real_nested_workers_and_join_overlapping_or_dependent_scopes(
    ) -> Result<()> {
        let mut plan = test_plan();
        plan.assignments = vec![serde_json::from_value(json!({
            "id":"actual-execution-parent", "phase":"execution", "role":"child_orchestrator",
            "assigned_paths":["src"], "worker_assignments":[
                {"id":"a", "role":"worker", "assigned_paths":["src/a.rs"]},
                {"id":"b", "role":"worker", "assigned_paths":["src/b.rs"]}
            ]
        }))?];
        let features = routing_features_from_plan(&plan);
        assert_eq!(features.scope_paths, 2);
        assert_eq!(features.independent_groups, 2);
        plan.assignments[0].worker_assignments[1].assigned_paths = vec!["src".into()];
        assert_eq!(routing_features_from_plan(&plan).independent_groups, 1);
        plan.assignments[0].worker_assignments[1].assigned_paths = vec!["src/b.rs".into()];
        // Shared decision incidence cannot be interpreted as independent work.
        plan.assignments[0].decision_refs = serde_json::from_value(
            json!([{"question_key":"shared-decision", "expected_resolution":"shared resolution"}]),
        )?;
        assert_eq!(routing_features_from_plan(&plan).independent_groups, 1);
        assert_eq!(routing_features_from_plan(&plan).dependency_edges, 1);
        Ok(())
    }

    pub(in crate::supervise) fn test_admission() -> SupervisorAdmissionPolicyInput {
        SupervisorAdmissionPolicyInput {
            entrypoint_bound: 1,
            plan: SupervisorAdmissionConfig::default(),
            cli: SupervisorAdmissionConfig::default(),
            effective: SupervisorAdmissionConfig::default(),
            provider_inflight_bound: 1,
            provider_inflight_source: AdmissionInputSource::ConservativeDefault,
            quota_inflight_bound: None,
            quota_inflight_source: None,
            quota_config_path: None,
            host: SupervisorHostResourcePolicyInput {
                memory_available_mib: None,
                memory_available_source: AdmissionInputSource::ConservativeDefault,
                memory_per_child_mib: DEFAULT_HOST_MEMORY_PER_CHILD_MIB,
                memory_bound: None,
                fd_available: None,
                fd_available_source: AdmissionInputSource::ConservativeDefault,
                fds_per_child: DEFAULT_HOST_FDS_PER_CHILD,
                fd_bound: None,
                disk_available_mib: None,
                disk_available_source: AdmissionInputSource::ConservativeDefault,
                disk_per_child_mib: DEFAULT_HOST_DISK_PER_CHILD_MIB,
                disk_bound: None,
                fallback_children: DEFAULT_HOST_FALLBACK_CHILDREN,
                resolved_bound: 1,
            },
            resolved_bound: 1,
        }
    }

    fn role_selection(model: String, reasoning_effort: Option<&str>) -> RoleModelSelection {
        RoleModelSelection {
            model: Some(model),
            reasoning_effort: reasoning_effort.map(str::to_string),
            unavailable_model_fallback: UnavailableModelFallback::FailClosed,
        }
    }

    fn codex_prior_for(
        predicate: impl Fn(&selection::ModelPrior) -> bool,
    ) -> Result<selection::ModelPrior> {
        selection::built_in_prior_dataset()?
            .models
            .into_iter()
            .find(|prior| {
                prior.runtime == runtime_name(SupervisorRuntime::Codex)
                    && prior.model == FRONTIER_PROFILE_MODEL
                    && predicate(prior)
            })
            .context("built-in selector data has no matching Codex prior")
    }

    fn automatic_state() -> Result<(RuntimeModelCatalog, SupervisorAutomaticSelectionState)> {
        let catalog = codex_catalog()?;
        let mut plan = test_plan();
        let resolution = initialize_supervisor_selection(
            &mut plan,
            SupervisorRuntime::Codex,
            &catalog,
            &test_admission(),
            &AdvertisedCatalogSet::empty(),
        )?;
        Ok((
            catalog,
            resolution
                .automatic_state
                .context("automatic selection replay state")?,
        ))
    }

    #[test]
    fn completed_event_commit_is_atomic_when_assignment_chain_is_malformed() -> Result<()> {
        let _fixture_policy = bind_fixture_routing_policy()?;
        let (catalog, mut manager_state) = automatic_state()?;
        let before = manager_state.clone();
        let mut assignment_state = manager_state.clone();
        let first = reselect_roles_from_supplied_catalog_snapshot(
            &mut assignment_state,
            SupervisorRuntime::Codex,
            &catalog,
            &[AgentRole::Worker],
            1,
            BudgetSignal::Continue,
            &[],
        )?;
        let second = reselect_roles_from_supplied_catalog_snapshot(
            &mut assignment_state,
            SupervisorRuntime::Codex,
            &catalog,
            &[AgentRole::Worker],
            2,
            BudgetSignal::Continue,
            &[],
        )?;
        let mut events = vec![
            SupervisorSelectionEvent {
                assignment_id: Some("assignment-a".to_string()),
                parent_assignment_id: None,
                attempt: 1,
                role: AgentRole::Worker,
                primary_cause: SupervisorSelectionEventCause::Retry,
                provenance: first.decisions[0].1.clone(),
            },
            SupervisorSelectionEvent {
                assignment_id: Some("assignment-a".to_string()),
                parent_assignment_id: None,
                attempt: 2,
                role: AgentRole::Worker,
                primary_cause: SupervisorSelectionEventCause::Retry,
                provenance: second.decisions[0].1.clone(),
            },
        ];
        events[1]
            .provenance
            .normalized_input
            .signals
            .previous_choice = Some(CandidateKey {
            account_id: None,
            runtime: "codex".to_string(),
            model: "tampered-chain".to_string(),
            effort: SelectorEffort::Low,
        });

        let error = manager_state
            .commit_completed_selection_events(SupervisorRuntime::Codex, &events)
            .expect_err("malformed assignment event chain must fail closed");

        assert!(error.to_string().contains("expected previous choice"));
        assert_eq!(manager_state, before);
        Ok(())
    }

    #[test]
    fn unready_secondary_claude_leaves_codex_as_the_selected_runtime() -> Result<()> {
        let _policy = bind_fixture_routing_policy()?;
        let mut plan = test_plan();
        let mut advertised = AdvertisedCatalogSet {
            claude: Some(
                crate::runtime_adapter::claude::parse_claude_model_catalog_cache(
                    br#"{"catalog":{"config":{"models":[{"id":"claude-haiku-5-5"}]}}}"#,
                    1,
                )?,
            ),
            ..Default::default()
        };
        #[cfg(target_os = "linux")]
        let mut accounts = vec![(
            SupervisorRuntime::ClaudeCode,
            qualified_account_fixture("claude-code", "claude-sonnet-4-6", "high"),
        )];
        #[cfg(not(target_os = "linux"))]
        let mut accounts = Vec::new();

        admit_live_secondary_claude(
            SupervisorRuntime::ClaudeCode,
            plan.child_timeout_seconds,
            &mut advertised,
            &mut accounts,
            |_| panic!("explicit Claude must reach launch-time validation"),
        );
        assert!(advertised.claude.is_some());
        let now = crate::execution_backend::unix_millis()?;
        admit_live_secondary_claude(
            SupervisorRuntime::Codex,
            plan.child_timeout_seconds,
            &mut advertised,
            &mut accounts,
            |deadline| {
                assert!(deadline >= now + plan.child_timeout_seconds * 1_000);
                false
            },
        );
        assert!(advertised.claude.is_none());
        assert!(accounts.is_empty());
        let resolution = initialize_supervisor_selection(
            &mut plan,
            SupervisorRuntime::Codex,
            &codex_catalog()?,
            &test_admission(),
            &advertised,
        )?;
        assert!(resolution.selection_preflight_failure.is_none());
        assert!(!resolution.decisions.is_empty());
        for decision in resolution.decisions {
            let choice = decision.provenance.choice.context("selected role")?;
            assert_eq!(choice.candidate.runtime, "codex");
        }
        Ok(())
    }

    #[test]
    fn automatic_empty_role_models_resolve_all_roles_from_eligible_catalog() -> Result<()> {
        let _fixture_policy = bind_fixture_routing_policy()?;
        let catalog = codex_catalog()?;
        let mut plan = test_plan();
        let admission = test_admission();

        let resolution = initialize_supervisor_selection(
            &mut plan,
            SupervisorRuntime::Codex,
            &catalog,
            &admission,
            &AdvertisedCatalogSet::empty(),
        )?;

        assert_eq!(resolution.mode, SupervisorSelectionMode::Automatic);
        assert_eq!(resolution.decisions.len(), all_selector_roles().len());
        assert_eq!(plan.role_models.len(), all_selector_roles().len());
        for role in all_selector_roles() {
            assert!(plan.role_models.contains_key(role));
        }
        let auditor_model = plan.role_models[&AgentRole::Auditor]
            .model
            .as_deref()
            .context("selected Auditor model")?;
        let auditor_effort = plan.role_models[&AgentRole::Auditor]
            .reasoning_effort
            .as_deref();
        let auditor_decision = resolution
            .decisions
            .iter()
            .find(|decision| decision.role == AgentRole::Auditor)
            .context("Auditor decision")?;
        assert!(!plan.review_lenses.is_empty());
        assert_eq!(plan.review_lenses[0].backend.backend_id(), "automatic");
        assert_eq!(plan.review_lenses[0].backend.model(), auditor_model);
        assert_eq!(
            plan.review_lenses[0].backend.reasoning_effort(),
            auditor_effort
        );
        for lens in &plan.review_lenses[1..] {
            assert_eq!(lens.backend.backend_id(), "automatic");
            assert!(
                auditor_decision
                    .provenance
                    .candidate_set
                    .iter()
                    .any(|entry| {
                        entry.eligible
                            && entry.candidate.runtime == "codex"
                            && entry.candidate.model == lens.backend.model()
                            && Some(selector_effort_as_str(entry.candidate.effort))
                                == lens.backend.reasoning_effort()
                    }),
                "secondary lens '{}' must bind an eligible Auditor candidate",
                lens.id
            );
        }
        let eligible_distinct_codex_models: BTreeSet<&str> = auditor_decision
            .provenance
            .candidate_set
            .iter()
            .filter(|entry| entry.eligible && entry.candidate.runtime == "codex")
            .map(|entry| entry.candidate.model.as_str())
            .collect();
        let assigned_lens_models: BTreeSet<&str> = plan
            .review_lenses
            .iter()
            .map(|lens| lens.backend.model())
            .collect();
        let expected_distinct = eligible_distinct_codex_models
            .len()
            .min(plan.review_lenses.len());
        assert_eq!(
            assigned_lens_models.len(),
            expected_distinct,
            "secondary lenses must select distinct eligible Auditor models when available (eligible={eligible_distinct_codex_models:?}, assigned={assigned_lens_models:?})"
        );
        if eligible_distinct_codex_models.len() > 1 {
            assert!(
                plan.review_lenses[1..]
                    .iter()
                    .any(|lens| lens.backend.model() != auditor_model),
                "at least one secondary lens must diverge from primary Auditor model '{auditor_model}' when distinct eligible models exist"
            );
        }
        assert!(resolution.decisions.iter().all(|decision| {
            decision.assignment_id.is_none()
                && decision.attempt == 0
                && decision.primary_cause == SupervisorSelectionEventCause::Initial
                && decision.provenance.status == DecisionStatus::Selected
                && decision.provenance.choice.as_ref().is_some_and(|choice| {
                    decision
                        .provenance
                        .normalized_input
                        .signals
                        .previous_choice
                        .is_none()
                        && choice.switch_transition == selection::ContextSwitchTransition::Initial
                        && choice.configured_switch_cost_microunits == 0
                        && choice.switch_cost_microunits == 0
                })
        }));
        Ok(())
    }

    #[test]
    fn authored_researcher_selection_preserves_distinct_role_and_binding() -> Result<()> {
        let _fixture_policy = bind_fixture_routing_policy()?;
        let catalog = codex_catalog()?;
        let mut plan = test_plan();
        plan.assignments.push(serde_json::from_value(json!({
            "id": "research", "phase": "execution", "role": "researcher", "role_category": "read_only_researcher",
            "assigned_paths": ["src"], "worker_assignments": []
        }))?);
        let resolution = initialize_supervisor_selection(
            &mut plan,
            SupervisorRuntime::Codex,
            &catalog,
            &test_admission(),
            &AdvertisedCatalogSet::empty(),
        )?;
        assert!(
            resolution.selection_preflight_failure.is_none(),
            "{:?}",
            resolution.selection_preflight_failure
        );
        let decision = resolution
            .decisions
            .iter()
            .find(|decision| decision.role == AgentRole::Researcher)
            .context("missing Researcher selection")?;
        assert_eq!(
            role_for_task_profile(&decision.provenance.normalized_task)?,
            AgentRole::Researcher
        );
        assert_eq!(
            optimizer_role(AgentRole::Researcher),
            OptimizerRole::Researcher
        );
        validate_known_judgment_role_model(
            AgentRole::Researcher,
            plan.role_models[&AgentRole::Researcher].model.as_deref(),
        )?;
        Ok(())
    }

    #[test]
    fn authenticated_exhausted_quota_projects_into_supervisor_refusal_and_evidence() -> Result<()> {
        let _fixture_policy = bind_fixture_routing_policy()?;
        use crate::{
            budget_ledger::{CompletedPoolConsumption, WorkspaceBudgetLedger},
            optimizer::{
                ids::RuntimeSlug,
                quota_pools::{
                    AccountId, EntitlementDescriptor, ExhaustionBehavior, NominalCapacity,
                    PoolKind, QuotaConfig, RateLimits, ResetWindow, QUOTA_CONFIG_VERSION,
                },
            },
        };

        let temp = tempfile::TempDir::new()?;
        let repo = temp.path().join("repo");
        git2::Repository::init(&repo)?;
        let config = QuotaConfig {
            version: QUOTA_CONFIG_VERSION,
            pools: vec![EntitlementDescriptor {
                runtime: RuntimeSlug::new("codex")?,
                account: AccountId::new("operator-primary")?,
                pool_kind: PoolKind::SubscriptionIncluded,
                window: ResetWindow::None,
                nominal_capacity: NominalCapacity::Units(10),
                rate_limits: RateLimits {
                    max_concurrent_sessions: Some(1),
                    ..RateLimits::default()
                },
                priority_tier: None,
                exhaustion_behavior: ExhaustionBehavior::FailClosed,
                authorized_alternatives: Vec::new(),
                declared_list_price_microunits: None,
            }],
        };
        config.validate()?;
        let now = crate::budget_ledger::unix_now()?;
        {
            let mut workspace = WorkspaceBudgetLedger::open_or_create(&repo)?;
            workspace.record_completed_pool_consumption(CompletedPoolConsumption {
                completion_id: "prior-run/session/1/reservation/1".to_string(),
                pool: config.pools[0].key(),
                tokens: 10,
                requests: 1,
                cost_usd: None,
                unix_seconds: now,
            })?;
        }

        let mut quota_ledger = RunBudgetLedger::new(RunBudgetLimits::default())?;
        quota_ledger.attach_quota_config(&repo, "live-input-test", &config)?;
        let context = LiveQuotaSelectionContext {
            repo,
            relative_path: PathBuf::from("config/operator-quota.json"),
            config,
        };
        let catalog = codex_catalog()?;
        let mut plan = test_plan();
        let resolution = initialize_supervisor_selection_with_quota(
            &mut plan,
            SupervisorRuntime::Codex,
            &catalog,
            &test_admission(),
            &AdvertisedCatalogSet::empty(),
            Some(&default_resolved_profile()),
            SupervisorQuotaSelectionInput {
                context: Some(&context),
                ledger: Some(&quota_ledger),
            },
        )?;

        let failure = resolution
            .selection_preflight_failure
            .as_ref()
            .context("exhausted quota must fail supervisor preflight")?;
        assert_eq!(
            failure.kind,
            SupervisorSelectionPreflightFailureKind::FailClosed
        );
        let event = resolution.decisions.first().context("quota decision")?;
        let quota = event
            .provenance
            .quota
            .as_ref()
            .context("typed quota decision provenance")?;
        assert!(quota.source_exhausted);
        assert_eq!(quota.configured_behavior, ExhaustionBehavior::FailClosed);
        assert_eq!(
            quota.disposition,
            selection::QuotaDecisionDisposition::FailClosed
        );
        assert_eq!(
            quota.local_observation_revision,
            event.provenance.runtime_operations[0].observation_revision
        );
        let source = event
            .provenance
            .normalized_input
            .pools
            .iter()
            .find(|pool| pool.pool_reference.as_ref() == Some(&quota.source_pool))
            .context("typed source pool")?;
        assert!(source.exhausted);
        assert_eq!(source.observed_consumption_units, 10);

        let evidence = ledger_entry_for_assignment(
            "supervisor-gate",
            AgentRole::Supervisor,
            &resolution.decisions,
            SupervisorRuntime::Codex,
            &plan,
        )
        .quota_evidence
        .context("assignment ledger quota evidence")?;
        assert_eq!(evidence.pool_reference, Some(quota.source_pool.clone()));
        assert!(evidence.exhausted);
        Ok(())
    }

    #[test]
    fn verified_routing_requires_frozen_profile_while_fake_compatibility_remains_explicit(
    ) -> Result<()> {
        let catalog = codex_catalog()?;
        let mut missing = test_plan();
        let error = super::initialize_supervisor_selection(
            &mut missing,
            SupervisorRuntime::Codex,
            &catalog,
            &test_admission(),
            &AdvertisedCatalogSet::empty(),
            None,
        )
        .expect_err("verified routing without a frozen profile must fail closed");
        assert!(error
            .to_string()
            .contains("objective profile resolved and frozen"));

        let fake = super::initialize_supervisor_selection(
            &mut missing,
            SupervisorRuntime::Fake,
            &catalog,
            &test_admission(),
            &AdvertisedCatalogSet::empty(),
            None,
        )?;
        assert_eq!(fake.mode, SupervisorSelectionMode::LegacyFake);
        Ok(())
    }

    #[test]
    fn available_source_pressure_and_marginal_cost_reach_assignment_evidence() -> Result<()> {
        let _fixture_policy = bind_fixture_routing_policy()?;
        use crate::{
            budget_ledger::{CompletedPoolConsumption, WorkspaceBudgetLedger},
            optimizer::{
                ids::RuntimeSlug,
                quota_pools::{
                    AccountId, EntitlementDescriptor, ExhaustionBehavior, NominalCapacity,
                    PoolKind, QuotaConfig, RateLimits, ResetWindow, QUOTA_CONFIG_VERSION,
                },
            },
        };

        let temp = tempfile::TempDir::new()?;
        let repo = temp.path().join("repo");
        git2::Repository::init(&repo)?;
        let config = QuotaConfig {
            version: QUOTA_CONFIG_VERSION,
            pools: vec![EntitlementDescriptor {
                runtime: RuntimeSlug::new("codex")?,
                account: AccountId::new("metered-primary")?,
                pool_kind: PoolKind::Metered,
                window: ResetWindow::None,
                nominal_capacity: NominalCapacity::Units(10),
                rate_limits: RateLimits::default(),
                priority_tier: None,
                exhaustion_behavior: ExhaustionBehavior::FailClosed,
                authorized_alternatives: Vec::new(),
                declared_list_price_microunits: Some(700),
            }],
        };
        let now = crate::budget_ledger::unix_now()?;
        {
            let mut workspace = WorkspaceBudgetLedger::open_or_create(&repo)?;
            workspace.record_completed_pool_consumption(CompletedPoolConsumption {
                completion_id: "available-prior/session/1/reservation/1".to_string(),
                pool: config.pools[0].key(),
                tokens: 4,
                requests: 1,
                cost_usd: None,
                unix_seconds: now,
            })?;
        }
        let mut quota_ledger = RunBudgetLedger::new(RunBudgetLimits::default())?;
        quota_ledger.attach_quota_config(&repo, "available-input", &config)?;
        let context = LiveQuotaSelectionContext {
            repo,
            relative_path: PathBuf::from("config/operator-quota.json"),
            config,
        };
        let catalog = codex_catalog()?;
        let mut plan = test_plan();
        let resolution = initialize_supervisor_selection_with_quota(
            &mut plan,
            SupervisorRuntime::Codex,
            &catalog,
            &test_admission(),
            &AdvertisedCatalogSet::empty(),
            Some(&default_resolved_profile()),
            SupervisorQuotaSelectionInput {
                context: Some(&context),
                ledger: Some(&quota_ledger),
            },
        )?;
        assert!(resolution.selection_preflight_failure.is_none());
        let worker = resolution
            .decisions
            .iter()
            .find(|event| event.role == AgentRole::Worker)
            .context("worker quota decision")?;
        assert_eq!(
            worker
                .provenance
                .choice
                .as_ref()
                .context("available source choice")?
                .candidate
                .runtime,
            "codex"
        );
        assert_eq!(
            worker
                .provenance
                .quota
                .as_ref()
                .context("available quota provenance")?
                .disposition,
            selection::QuotaDecisionDisposition::SourceAvailable
        );
        let evidence = ledger_entry_for_assignment(
            "available-worker",
            AgentRole::Worker,
            &resolution.decisions,
            SupervisorRuntime::Codex,
            &plan,
        )
        .quota_evidence
        .context("available assignment quota evidence")?;
        assert_eq!(evidence.runtime, "codex");
        assert_eq!(evidence.observed_consumption_units, 4);
        assert_eq!(evidence.pool_pressure_basis_points, 4_000);
        assert_eq!(evidence.marginal_cost_microunits, 700);
        Ok(())
    }

    #[test]
    fn degraded_choice_records_the_selected_runtime_pool_in_assignment_evidence() -> Result<()> {
        let _fixture_policy = bind_fixture_routing_policy()?;
        use crate::{
            budget_ledger::{CompletedPoolConsumption, WorkspaceBudgetLedger},
            optimizer::{
                ids::RuntimeSlug,
                quota_pools::{
                    AccountId, EntitlementDescriptor, ExhaustionBehavior, NominalCapacity,
                    PoolKind, PoolReference, QuotaConfig, RateLimits, ResetWindow,
                    QUOTA_CONFIG_VERSION,
                },
            },
        };

        let temp = tempfile::TempDir::new()?;
        let repo = temp.path().join("repo");
        git2::Repository::init(&repo)?;
        let cursor_reference = PoolReference {
            runtime: RuntimeSlug::new("cursor")?,
            account: AccountId::new("cursor-metered")?,
            window: ResetWindow::None,
        };
        let config = QuotaConfig {
            version: QUOTA_CONFIG_VERSION,
            pools: vec![
                EntitlementDescriptor {
                    runtime: RuntimeSlug::new("codex")?,
                    account: AccountId::new("codex-included")?,
                    pool_kind: PoolKind::SubscriptionIncluded,
                    window: ResetWindow::None,
                    nominal_capacity: NominalCapacity::Units(10),
                    rate_limits: RateLimits::default(),
                    priority_tier: None,
                    exhaustion_behavior: ExhaustionBehavior::Degrade,
                    authorized_alternatives: vec![cursor_reference.clone()],
                    declared_list_price_microunits: None,
                },
                EntitlementDescriptor {
                    runtime: cursor_reference.runtime.clone(),
                    account: cursor_reference.account.clone(),
                    pool_kind: PoolKind::Metered,
                    window: cursor_reference.window,
                    nominal_capacity: NominalCapacity::Unknown,
                    rate_limits: RateLimits::default(),
                    priority_tier: None,
                    exhaustion_behavior: ExhaustionBehavior::FailClosed,
                    authorized_alternatives: Vec::new(),
                    declared_list_price_microunits: Some(500),
                },
            ],
        };
        config.validate()?;
        {
            let mut workspace = WorkspaceBudgetLedger::open_or_create(&repo)?;
            workspace.record_completed_pool_consumption(CompletedPoolConsumption {
                completion_id: "degraded-prior/session/1/reservation/1".to_string(),
                pool: config.pools[0].key(),
                tokens: 10,
                requests: 1,
                cost_usd: None,
                unix_seconds: crate::budget_ledger::unix_now()?,
            })?;
        }
        let mut quota_ledger = RunBudgetLedger::new(RunBudgetLimits::default())?;
        quota_ledger.attach_quota_config(&repo, "degraded-evidence", &config)?;
        let quota_context = LiveQuotaSelectionContext {
            repo,
            relative_path: PathBuf::from("config/operator-quota.json"),
            config,
        };
        let catalog = codex_catalog()?;
        let advertised = advertised_with_cursor(captured_cursor_observation()?);
        let admission = test_admission();
        let resolved_profile = default_resolved_profile();
        let decision = selection::select(&selection_input_for_role(SelectionInputForRoleArgs {
            role: AgentRole::Worker,
            runtime: SupervisorRuntime::Codex,
            catalog: &catalog,
            advertised: &advertised,
            admission: &admission,
            resolved_objective_profile: &resolved_profile,
            quota_context: Some(&quota_context),
            quota_ledger: Some(&quota_ledger),
            account_observation: None,
            signals: DynamicSignals {
                retry_count: 0,
                budget_signal: BudgetSignal::Continue,
                previous_choice: None,
                prior_failed_choices: Vec::new(),
                previous_catalog_digest: None,
                environment_rejections: Vec::new(),
                review_author_runtime: None,
                accepted_task_cost_context: None,
                accepted_task_cost_observations: Vec::new(),
            },
            debug_override: None,
            history: None,
        })?)?;
        let selected = decision.choice.as_ref().context("degraded choice")?;
        assert_eq!(selected.candidate.runtime, "cursor");
        assert_eq!(
            decision
                .quota
                .as_ref()
                .context("degraded quota provenance")?
                .disposition,
            selection::QuotaDecisionDisposition::Degraded
        );
        let event = SupervisorSelectionEvent {
            assignment_id: None,
            parent_assignment_id: None,
            attempt: 0,
            role: AgentRole::Worker,
            primary_cause: SupervisorSelectionEventCause::Initial,
            provenance: decision,
        };
        let evidence = ledger_entry_for_assignment(
            "degraded-worker",
            AgentRole::Worker,
            &[event],
            SupervisorRuntime::Codex,
            &test_plan(),
        )
        .quota_evidence
        .context("selected runtime quota evidence")?;
        assert_eq!(evidence.runtime, "cursor");
        assert_eq!(evidence.pool_reference, Some(cursor_reference));
        assert_eq!(evidence.marginal_cost_microunits, 500);
        Ok(())
    }

    #[test]
    fn initial_retry_and_budget_degrade_reuse_exact_frozen_profile_evidence() -> Result<()> {
        let _fixture_policy = bind_fixture_routing_policy()?;
        let catalog = codex_catalog()?;
        let mut plan = test_plan();
        let mut profile = crate::objective_profile::default_objective_profile();
        profile.id = "frozen-routing-profile-v1".to_string();
        profile.tradeoffs.monetary_cost_percent = 75;
        profile.tradeoffs.human_review_percent = 25;
        let frozen = ResolvedObjectiveProfile {
            profile: profile.binding()?,
            source: crate::objective_profile::ObjectiveProfileSource::RepositoryOverride,
        };
        let resolution = initialize_supervisor_selection_with_profile(
            &mut plan,
            SupervisorRuntime::Codex,
            &catalog,
            &test_admission(),
            &AdvertisedCatalogSet::empty(),
            Some(&frozen),
        )?;
        assert!(resolution.decisions.iter().all(|event| {
            event.provenance.resolved_objective_profile == frozen
                && event.provenance.normalized_input.resolved_objective_profile == frozen
        }));
        let mut state = resolution
            .automatic_state
            .context("automatic selection state")?;
        let retry = reselect_roles_from_supplied_catalog_snapshot(
            &mut state,
            SupervisorRuntime::Codex,
            &catalog,
            &[AgentRole::Worker],
            1,
            BudgetSignal::Continue,
            &[],
        )?;
        assert_eq!(retry.decisions[0].1.resolved_objective_profile, frozen);
        let degrade = reselect_roles_from_supplied_catalog_snapshot(
            &mut state,
            SupervisorRuntime::Codex,
            &catalog,
            &[AgentRole::ChildOrchestrator, AgentRole::Auditor],
            0,
            BudgetSignal::Degrade,
            &[],
        )?;
        assert!(degrade
            .decisions
            .iter()
            .all(|(_, decision)| decision.resolved_objective_profile == frozen));
        Ok(())
    }

    #[test]
    fn verified_bridge_applies_supported_profile_to_score_arithmetic_and_choice() -> Result<()> {
        let _fixture_policy = bind_fixture_routing_policy()?;
        let catalog = codex_catalog()?;
        let admission = test_admission();
        let advertised = AdvertisedCatalogSet::empty();

        let mut default_plan = test_plan();
        let default = initialize_supervisor_selection(
            &mut default_plan,
            SupervisorRuntime::Codex,
            &catalog,
            &admission,
            &advertised,
        )?;
        let default_worker = default
            .decisions
            .iter()
            .find(|event| event.role == AgentRole::Worker)
            .context("default worker decision")?;
        let default_choice = default_worker
            .provenance
            .choice
            .as_ref()
            .context("default worker choice")?;

        let mut profile = crate::objective_profile::default_objective_profile();
        profile.id = "review-sensitive-routing-v1".to_string();
        profile.tradeoffs.monetary_cost_percent = 25;
        profile.tradeoffs.human_review_percent = 75;
        let frozen = ResolvedObjectiveProfile {
            profile: profile.binding()?,
            source: crate::objective_profile::ObjectiveProfileSource::RepositoryOverride,
        };
        let mut adjusted_plan = test_plan();
        let adjusted = initialize_supervisor_selection_with_profile(
            &mut adjusted_plan,
            SupervisorRuntime::Codex,
            &catalog,
            &admission,
            &advertised,
            Some(&frozen),
        )?;
        let adjusted_worker = adjusted
            .decisions
            .iter()
            .find(|event| event.role == AgentRole::Worker)
            .context("adjusted worker decision")?;
        assert_eq!(
            adjusted_worker.provenance.resolved_objective_profile,
            frozen
        );
        let adjusted_choice = adjusted_worker
            .provenance
            .choice
            .as_ref()
            .context("adjusted worker choice")?;
        assert_eq!(adjusted_choice.candidate.runtime, "codex");
        assert_eq!(default_choice.candidate.runtime, "codex");
        assert_ne!(
            adjusted_worker.provenance.resolved_objective_profile,
            default_worker.provenance.resolved_objective_profile
        );
        assert_eq!(
            adjusted_choice.reason,
            selection::ChoiceReason::LoadedRoutingPolicy
        );
        let score = adjusted_worker
            .provenance
            .candidate_set
            .iter()
            .find(|candidate| candidate.candidate == adjusted_choice.candidate)
            .and_then(|candidate| candidate.score.as_ref())
            .context("adjusted worker selected score")?;
        assert_eq!(
            score.routing_score_semantics,
            selection::RoutingScoreSemantics::LoadedPolicyEvidencePenaltyV2
        );
        assert_eq!(score.routing_tradeoff_weights, frozen.profile.tradeoffs);
        let default_score = default_worker
            .provenance
            .candidate_set
            .iter()
            .find(|candidate| candidate.candidate == default_choice.candidate)
            .and_then(|candidate| candidate.score.as_ref())
            .context("default worker score")?;
        assert_ne!(
            score.total_score_microunits,
            default_score.total_score_microunits
        );
        assert_eq!(score.retry_rework_adjustment_microunits, 0);
        assert_eq!(
            score.human_review_adjustment_microunits,
            score.human_review_cost_proxy_microunits * 75 / 25
        );
        assert_eq!(
            score.total_adjustment_microunits,
            score.human_review_adjustment_microunits
        );
        assert_eq!(
            score.total_score_microunits,
            score.legacy_baseline_score_microunits + score.total_adjustment_microunits
        );
        Ok(())
    }

    fn child_assignment(id: &str) -> OrchestratorAssignment {
        OrchestratorAssignment {
            assignment_shape: None,
            id: id.to_string(),
            phase: AssignmentPhase::Execution,
            runtime: None,
            role: AgentRole::ChildOrchestrator,
            role_category: None,
            selection_source: None,
            assigned_paths: vec![PathBuf::from("README.md")],
            semantic_symbols: Vec::new(),
            semantic_modules: Vec::new(),
            task: None,
            worker_assignments: Vec::new(),
            environment_requirements: Vec::new(),
            licensed_breakage: None,
            notes: None,
            decision_refs: Vec::new(),
        }
    }

    fn mechanical_degradation_record(assignment_id: &str) -> BudgetDegradationRecord {
        mechanical_degradation_record_to(assignment_id, ECONOMY_PROFILE_MODEL)
    }

    fn mechanical_degradation_record_to(
        assignment_id: &str,
        after_model: &str,
    ) -> BudgetDegradationRecord {
        BudgetDegradationRecord {
            sequence: 1,
            assignment_id: assignment_id.to_string(),
            trigger: BudgetDegradationTrigger::LowDifficultyMechanical,
            budget_action: BudgetAction::Continue,
            budget_reasons: Vec::new(),
            change: BudgetDegradationChange::ModelTier {
                role: AgentRole::Worker,
                before: FRONTIER_PROFILE_MODEL.to_string(),
                after: after_model.to_string(),
                resolved_candidate_index: 0,
            },
            role_binding_transition: Some(BudgetDegradationRoleBindingTransition {
                role: AgentRole::Worker,
                before: BudgetDegradationRoleBinding {
                    model: Some(FRONTIER_PROFILE_MODEL.to_string()),
                    reasoning_effort: Some("xhigh".to_string()),
                },
                after: BudgetDegradationRoleBinding {
                    model: Some(after_model.to_string()),
                    reasoning_effort: Some("xhigh".to_string()),
                },
            }),
            effective_child_model: Some(FRONTIER_PROFILE_MODEL.to_string()),
            effective_child_reasoning_effort: Some("xhigh".to_string()),
            effective_fan_out: 1,
            observation: BudgetDegradationObservation::AdmissionPolicyResolved,
        }
    }

    #[test]
    fn assignment_selection_ledger_projects_role_decisions_onto_each_assignment() -> Result<()> {
        let _fixture_policy = bind_fixture_routing_policy()?;
        let catalog = codex_catalog()?;
        let mut plan = test_plan();
        plan.assignments = vec![
            child_assignment("assignment-a"),
            child_assignment("assignment-b"),
        ];
        let resolution = initialize_supervisor_selection(
            &mut plan,
            SupervisorRuntime::Codex,
            &catalog,
            &test_admission(),
            &AdvertisedCatalogSet::empty(),
        )?;

        let ledger = build_assignment_selection_ledger(
            &plan,
            &resolution.decisions,
            SupervisorRuntime::Codex,
        );

        assert_eq!(ledger.len(), 6);
        for assignment_id in ["assignment-a", "assignment-b"] {
            for role in [
                AgentRole::ChildOrchestrator,
                AgentRole::GateClassifier,
                AgentRole::Auditor,
            ] {
                let entry = ledger
                    .iter()
                    .find(|entry| entry.assignment_id == assignment_id && entry.role == role)
                    .with_context(|| {
                        format!("missing {assignment_id} {} ledger row", role.as_str())
                    })?;
                assert_eq!(entry.selection_source, AssignmentSelectionSource::Automatic);
                let role_assignment = entry
                    .role_assignment
                    .as_ref()
                    .with_context(|| format!("missing role assignment for {assignment_id}"))?;
                assert_eq!(role_assignment.agent_id, assignment_id);
                assert_eq!(role_assignment.legacy_role, role.as_str());
                assert_eq!(role_assignment.category, role.authority_category());
                assert_eq!(
                    role_assignment.source,
                    RoleAssignmentSource::DerivedFromPlanRole
                );
                assert!(role_assignment
                    .reason
                    .contains("without a launch-tier designation"));
                assert_eq!(entry.selected_runtime.as_deref(), Some("codex"));
                assert!(entry.selected_model.is_some());
                assert!(entry.selected_reasoning_effort.is_some());
                assert_eq!(
                    entry.catalog_source,
                    AssignmentCatalogSource::RuntimeAdvertised
                );
                assert!(entry
                    .catalog_snapshot_digest
                    .as_ref()
                    .is_some_and(|digest| !digest.is_empty()));
                assert!(!entry.catalog_revisions.is_empty());
                assert!(!entry.rejected_candidates.is_empty());
            }
        }
        Ok(())
    }

    #[test]
    fn assignment_selection_ledger_records_plan_role_models_source() -> Result<()> {
        let _fixture_policy = bind_fixture_routing_policy()?;
        let catalog = codex_catalog()?;
        let prior = codex_prior_for(|prior| {
            prior.class_fit.iter().any(|class_fit| {
                class_fit.task_class == AUTOMATIC_SELECTION_TASK_CLASS
                    && class_fit.effort == SelectorEffort::High
            })
        })?;
        let mut plan = test_plan();
        plan.assignments = vec![child_assignment("assignment-a")];
        plan.role_models
            .insert(AgentRole::Worker, role_selection(prior.model, Some("high")));
        plan.assignments[0].worker_assignments = vec![WorkerAssignment {
            id: "worker-a".to_string(),
            role: AgentRole::Worker,
            role_category: None,
            selection_source: None,
            assigned_paths: vec![PathBuf::from("README.md")],
            semantic_symbols: Vec::new(),
            semantic_modules: Vec::new(),
            task: None,
            environment_requirements: Vec::new(),
            report_path: None,
        }];

        let resolution = initialize_supervisor_selection(
            &mut plan,
            SupervisorRuntime::Codex,
            &catalog,
            &test_admission(),
            &AdvertisedCatalogSet::empty(),
        )?;
        let ledger = build_assignment_selection_ledger(
            &plan,
            &resolution.decisions,
            SupervisorRuntime::Codex,
        );

        let worker = ledger
            .iter()
            .find(|entry| entry.assignment_id == "assignment-a" && entry.role == AgentRole::Worker)
            .context("worker ledger row")?;
        assert_eq!(
            worker.selection_source,
            AssignmentSelectionSource::PlanRoleModels
        );
        assert_eq!(worker.selected_runtime.as_deref(), Some("codex"));
        assert_eq!(worker.selected_reasoning_effort.as_deref(), Some("high"));
        assert_eq!(
            worker.catalog_source,
            AssignmentCatalogSource::RuntimeAdvertised
        );
        Ok(())
    }

    #[test]
    fn assignment_selection_ledger_records_typed_mechanical_degradation_evidence() -> Result<()> {
        let _fixture_policy = bind_fixture_routing_policy()?;
        let catalog = codex_catalog()?;
        let mut plan = test_plan();
        plan.assignments = vec![child_assignment("assignment-a")];
        plan.assignments[0].worker_assignments = vec![WorkerAssignment {
            id: "worker-a".to_string(),
            role: AgentRole::Worker,
            role_category: None,
            selection_source: None,
            assigned_paths: vec![PathBuf::from("README.md")],
            semantic_symbols: Vec::new(),
            semantic_modules: Vec::new(),
            task: None,
            environment_requirements: Vec::new(),
            report_path: None,
        }];
        let resolution = initialize_supervisor_selection(
            &mut plan,
            SupervisorRuntime::Codex,
            &catalog,
            &test_admission(),
            &AdvertisedCatalogSet::empty(),
        )?;
        let mut ledger = build_assignment_selection_ledger(
            &plan,
            &resolution.decisions,
            SupervisorRuntime::Codex,
        );
        let child_before = ledger
            .iter()
            .find(|entry| {
                entry.assignment_id == "assignment-a" && entry.role == AgentRole::ChildOrchestrator
            })
            .context("ChildOrchestrator ledger row")?
            .clone();
        let worker_before = ledger
            .iter()
            .find(|entry| entry.assignment_id == "assignment-a" && entry.role == AgentRole::Worker)
            .context("initial Worker ledger row")?
            .clone();
        let budget_target = worker_before
            .rejected_candidates
            .iter()
            .find(|candidate| candidate.model != "unselected-alternate")
            .map(|candidate| candidate.model.clone())
            .context("selector-rejected model for budget target")?;
        assert!(worker_before.catalog_snapshot_digest.is_some());
        assert!(!worker_before.catalog_revisions.is_empty());
        let records = vec![mechanical_degradation_record_to(
            "assignment-a",
            &budget_target,
        )];

        apply_budget_degradations_to_selection_ledger(&mut ledger, &records);

        let worker = ledger
            .iter()
            .find(|entry| entry.assignment_id == "assignment-a" && entry.role == AgentRole::Worker)
            .context("Worker ledger row")?;
        assert_eq!(
            worker.selection_source,
            AssignmentSelectionSource::LowDifficultyMechanical
        );
        assert_eq!(worker.assignment_id, worker_before.assignment_id);
        assert_eq!(worker.attempt, worker_before.attempt);
        assert_eq!(worker.role, worker_before.role);
        assert_eq!(worker.role_assignment, worker_before.role_assignment);
        assert_eq!(worker.selected_runtime, worker_before.selected_runtime);
        assert_eq!(
            worker.selected_model.as_deref(),
            Some(budget_target.as_str())
        );
        assert_eq!(worker.selected_reasoning_effort.as_deref(), Some("xhigh"));
        assert_eq!(
            worker.catalog_source,
            AssignmentCatalogSource::RuntimeAdvertised
        );
        assert!(worker.catalog_snapshot_digest.is_none());
        assert!(worker.catalog_revisions.is_empty());
        assert!(!worker
            .rejected_candidates
            .iter()
            .any(|candidate| candidate.model == budget_target));
        assert!(worker.rejected_candidates.is_empty());
        assert!(worker.evidence_gap.as_ref().is_some_and(|gap| gap.contains(
            "selector candidate provenance described the superseded binding and was discarded"
        )));
        let child_after = ledger
            .iter()
            .find(|entry| {
                entry.assignment_id == "assignment-a" && entry.role == AgentRole::ChildOrchestrator
            })
            .context("ChildOrchestrator ledger row after overlay")?;
        assert_eq!(child_after, &child_before);
        Ok(())
    }

    #[test]
    fn assignment_selection_ledger_preserves_later_worker_retry_provenance() -> Result<()> {
        let _fixture_policy = bind_fixture_routing_policy()?;
        let catalog = codex_catalog()?;
        let mut plan = test_plan();
        plan.assignments = vec![
            child_assignment("assignment-a"),
            child_assignment("assignment-b"),
        ];
        for assignment in &mut plan.assignments {
            assignment.worker_assignments = vec![WorkerAssignment {
                id: "worker-a".to_string(),
                role: AgentRole::Worker,
                role_category: None,
                selection_source: None,
                assigned_paths: vec![PathBuf::from("README.md")],
                semantic_symbols: Vec::new(),
                semantic_modules: Vec::new(),
                task: None,
                environment_requirements: Vec::new(),
                report_path: None,
            }];
        }
        let resolution = initialize_supervisor_selection(
            &mut plan,
            SupervisorRuntime::Codex,
            &catalog,
            &test_admission(),
            &AdvertisedCatalogSet::empty(),
        )?;
        let mut decisions = resolution.decisions;
        let mut retry = decisions
            .iter()
            .find(|event| event.role == AgentRole::Worker)
            .context("initial Worker selector event")?
            .clone();
        // Production nested Worker capacity-retry events carry the child worker ID
        // in assignment_id and the enclosing top-level parent ID in parent_assignment_id.
        retry.assignment_id = Some("worker-a".to_string());
        retry.parent_assignment_id = Some("assignment-a".to_string());
        retry.attempt = 2;
        retry.primary_cause = SupervisorSelectionEventCause::Retry;
        decisions.push(retry);
        let mut ledger =
            build_assignment_selection_ledger(&plan, &decisions, SupervisorRuntime::Codex);
        let sibling_worker = ledger
            .iter()
            .find(|entry| entry.assignment_id == "assignment-b" && entry.role == AgentRole::Worker)
            .context("sibling Worker ledger entry")?;
        assert_eq!(
            sibling_worker.selection_source,
            AssignmentSelectionSource::Automatic,
            "nested Worker retry under assignment-a must not leak into sibling assignment-b's ledger"
        );
        let before = ledger
            .iter()
            .find(|entry| entry.assignment_id == "assignment-a" && entry.role == AgentRole::Worker)
            .context("retry Worker ledger row")?
            .clone();
        assert_eq!(before.selection_source, AssignmentSelectionSource::Retry);
        assert_eq!(before.attempt, 2);

        apply_budget_degradations_to_selection_ledger(
            &mut ledger,
            &[mechanical_degradation_record("assignment-a")],
        );

        let after = ledger
            .iter()
            .find(|entry| entry.assignment_id == "assignment-a" && entry.role == AgentRole::Worker)
            .context("Worker ledger row after degradation overlay")?;
        assert_eq!(after, &before);
        Ok(())
    }

    #[test]
    fn assignment_selection_ledger_synthesizes_legacy_fake_rows() -> Result<()> {
        let mut plan = test_plan();
        plan.assignments = vec![child_assignment("assignment-a")];
        let ledger = build_assignment_selection_ledger(&plan, &[], SupervisorRuntime::Fake);

        assert!(!ledger.is_empty());
        assert!(ledger.iter().all(|entry| {
            entry.assignment_id == "assignment-a"
                && entry.selection_source == AssignmentSelectionSource::LegacyFake
                && entry.catalog_source == AssignmentCatalogSource::None
                && entry.catalog_snapshot_digest.is_none()
                && entry.evidence_gap.is_some()
        }));
        Ok(())
    }

    #[test]
    fn authored_override_runtime_uses_explicit_worker_runtime_and_primary_for_unassigned_auditor(
    ) -> Result<()> {
        let mut plan = test_plan();
        let mut worker = child_assignment("worker-a");
        worker.role = AgentRole::Worker;
        worker.runtime = Some(SupervisorRuntime::Grok);
        plan.assignments = vec![worker];

        assert_eq!(
            authored_override_runtime(&plan, AgentRole::Worker, SupervisorRuntime::Codex)?,
            SupervisorRuntime::Grok
        );
        assert_eq!(
            authored_override_runtime(&plan, AgentRole::Auditor, SupervisorRuntime::Codex)?,
            SupervisorRuntime::Codex
        );
        Ok(())
    }

    #[test]
    fn authored_override_runtime_rejects_conflicting_worker_runtimes() {
        let mut plan = test_plan();
        let mut grok = child_assignment("worker-grok");
        grok.role = AgentRole::Worker;
        grok.runtime = Some(SupervisorRuntime::Grok);
        let mut codex = child_assignment("worker-codex");
        codex.role = AgentRole::Worker;
        codex.runtime = Some(SupervisorRuntime::Codex);
        plan.assignments = vec![grok, codex];

        let error = authored_override_runtime(&plan, AgentRole::Worker, SupervisorRuntime::Codex)
            .expect_err("conflicting authored worker runtimes");
        let message = error.to_string();
        assert!(message.contains("conflicting authored runtimes"));
        assert!(message.contains("worker"));
    }

    #[test]
    fn explicit_debug_override_requires_parseable_effort() -> Result<()> {
        let _fixture_policy = bind_fixture_routing_policy()?;
        let catalog = codex_catalog()?;
        let prior = codex_prior_for(|prior| {
            prior
                .class_fit
                .iter()
                .any(|class_fit| class_fit.task_class == AUTOMATIC_SELECTION_TASK_CLASS)
        })?;
        let admission = test_admission();
        let mut missing = test_plan();
        missing
            .role_models
            .insert(AgentRole::Worker, role_selection(prior.model.clone(), None));
        let error = initialize_supervisor_selection(
            &mut missing,
            SupervisorRuntime::Codex,
            &catalog,
            &admission,
            &AdvertisedCatalogSet::empty(),
        )
        .expect_err("missing debug effort must fail closed");
        assert!(error
            .to_string()
            .contains("debug overrides require a reasoning_effort"));

        let mut invalid = test_plan();
        invalid.role_models.insert(
            AgentRole::Worker,
            role_selection(prior.model, Some("not-an-effort")),
        );
        let error = initialize_supervisor_selection(
            &mut invalid,
            SupervisorRuntime::Codex,
            &catalog,
            &admission,
            &AdvertisedCatalogSet::empty(),
        )
        .expect_err("unparseable debug effort must fail closed");
        assert!(error.to_string().contains("unsupported reasoning_effort"));
        Ok(())
    }

    #[test]
    fn partial_profile_retains_typed_authority_refusal_instead_of_catalog_fallback() -> Result<()> {
        let _fixture_policy = bind_fixture_routing_policy()?;
        let worker_prior = selection::built_in_prior_dataset()?
            .models
            .into_iter()
            .find(|prior| prior.model == "gpt-5.6-luna")
            .context("historical leaf-only authority fixture")?;
        assert!(worker_prior
            .prohibited_authority_roles
            .contains(&AuthorityRole::AcceptanceGate));
        let worker_effort = worker_prior
            .class_fit
            .iter()
            .find(|class_fit| class_fit.task_class == AUTOMATIC_SELECTION_TASK_CLASS)
            .map(|class_fit| selector_effort_as_str(class_fit.effort))
            .context("worker-only prior effort")?;
        let catalog =
            RuntimeModelCatalog::Codex(CodexRuntimeModelCatalog::from_slugs([worker_prior
                .model
                .clone()])?);
        let mut plan = test_plan();
        plan.role_models.insert(
            AgentRole::Worker,
            role_selection(worker_prior.model, Some(worker_effort)),
        );

        let resolution = initialize_supervisor_selection(
            &mut plan,
            SupervisorRuntime::Codex,
            &catalog,
            &test_admission(),
            &AdvertisedCatalogSet::empty(),
        )?;

        assert_eq!(resolution.mode, SupervisorSelectionMode::DebugOverride);
        let failure = resolution
            .selection_preflight_failure
            .as_ref()
            .context("authority selection must fail closed")?;
        assert_eq!(failure.role, AgentRole::Supervisor);
        assert_eq!(
            failure.kind,
            SupervisorSelectionPreflightFailureKind::FailClosed
        );
        assert!(failure.message.contains("selector failed closed"));
        let decision = resolution
            .decisions
            .first()
            .context("typed authority refusal decision")?;
        assert_eq!(decision.role, AgentRole::Supervisor);
        assert_eq!(decision.provenance.status, DecisionStatus::FailClosed);
        assert!(decision.provenance.choice.is_none());
        Ok(())
    }

    #[test]
    fn debug_mode_applies_exact_selector_triple_to_plan() -> Result<()> {
        let _fixture_policy = bind_fixture_routing_policy()?;
        let catalog = codex_catalog()?;
        let prior = codex_prior_for(|prior| {
            prior.class_fit.iter().any(|class_fit| {
                class_fit.task_class == AUTOMATIC_SELECTION_TASK_CLASS
                    && class_fit.effort == SelectorEffort::High
            })
        })?;
        let requested = CandidateKey {
            account_id: None,
            runtime: runtime_name(SupervisorRuntime::Codex).to_string(),
            model: prior.model.clone(),
            effort: SelectorEffort::High,
        };
        let mut plan = test_plan();
        plan.role_models
            .insert(AgentRole::Worker, role_selection(prior.model, Some("high")));

        let resolution = initialize_supervisor_selection(
            &mut plan,
            SupervisorRuntime::Codex,
            &catalog,
            &test_admission(),
            &AdvertisedCatalogSet::empty(),
        )?;

        assert_eq!(resolution.mode, SupervisorSelectionMode::DebugOverride);
        assert_eq!(resolution.decisions.len(), all_selector_roles().len());
        let worker = resolution
            .decisions
            .iter()
            .find(|decision| decision.role == AgentRole::Worker)
            .context("Worker debug decision")?;
        assert_eq!(worker.attempt, 0);
        assert!(worker.assignment_id.is_none());
        assert_eq!(
            worker.primary_cause,
            SupervisorSelectionEventCause::DebugOverride
        );
        assert_eq!(
            worker
                .provenance
                .choice
                .as_ref()
                .context("debug choice")?
                .candidate,
            requested
        );
        assert!(resolution.decisions.iter().all(|decision| {
            decision.role == AgentRole::Worker
                || decision.primary_cause == SupervisorSelectionEventCause::Initial
        }));
        assert_eq!(plan.role_models.len(), all_selector_roles().len());
        assert!(plan.role_models.values().all(|selection| matches!(
            selection.unavailable_model_fallback,
            UnavailableModelFallback::FailClosed
        )));
        assert_eq!(
            plan.role_models
                .get(&AgentRole::Worker)
                .and_then(|selection| selection.reasoning_effort.as_deref()),
            Some("high")
        );
        Ok(())
    }

    #[test]
    fn custom_review_lens_refuses_its_incompatible_triple_before_dispatch() -> Result<()> {
        let _fixture_policy = bind_fixture_routing_policy()?;
        let catalog = codex_catalog()?;
        let auditor_prior = codex_prior_for(|prior| {
            prior
                .strong_gate_fallback_efforts
                .contains(&SelectorEffort::Xhigh)
        })?;
        let other_model = "gpt-5.6-sol".to_string();
        let mut plan = test_plan();
        plan.role_models.insert(
            AgentRole::Auditor,
            role_selection(auditor_prior.model, Some("xhigh")),
        );
        plan.review_lenses = vec![ReviewLensConfig {
            id: "custom-auditor".to_string(),
            backend: ReviewLensBackendConfig::Model {
                backend_id: "openai".to_string(),
                model: other_model,
                model_provider: None,
                reasoning_effort: Some("high".to_string()),
            },
            information_scope: ReviewInformationScope::FullChildTranscript,
        }];

        let authored = plan.review_lenses.clone();
        let resolution = initialize_supervisor_selection(
            &mut plan,
            SupervisorRuntime::Codex,
            &catalog,
            &test_admission(),
            &AdvertisedCatalogSet::empty(),
        )?;
        let failure = resolution
            .selection_preflight_failure
            .context("custom lens preflight refusal")?;
        assert!(failure.message.contains("custom-auditor"));
        assert_eq!(plan.review_lenses, authored);
        let mut precomputed = plan.clone();
        precomputed.review_lenses[0].backend = ReviewLensBackendConfig::Precomputed {
            backend_id: "fixture".to_string(),
            model: "fixture".to_string(),
            evidence_kind: crate::review::ReviewLensEvidenceKind::ProcessEvidence,
        };
        assert!(validate_custom_review_lens_contracts(&precomputed).is_err());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn authored_review_lens_refusals_and_scope_exit_preserve_outer_authority() -> Result<()> {
        use crate::selection::routing_policy::*;
        use coding_agent_manager_lib::account_authority::ModelAccessOutcome;
        let _fixture_policy = bind_fixture_routing_policy()?;
        let plan = test_plan();
        let (assessment, _, frozen) = fixture_task_assessment(&plan)?;
        let _policy = bind_routing_policy(Some(frozen.clone()))?;
        let observation = qualified_account_fixture("codex-cli", FRONTIER_PROFILE_MODEL, "xhigh");
        let observations = [(SupervisorRuntime::Codex, observation.clone())];
        let (_, child) = select_normal_account_intake_with_assessment(
            &plan,
            &frozen,
            &observations,
            &test_admission(),
            &default_resolved_profile(),
            None,
            Some(&assessment),
        )?;
        seal_selected_candidate(AgentRole::ChildOrchestrator.as_str(), &child)?;
        let (_, baseline) = select_account_review_auditor_with_assessment(
            &plan,
            &frozen,
            &observations,
            &test_admission(),
            &default_resolved_profile(),
            Some(&assessment),
        )?;
        let before = captured_selected_authorizations();
        let catalog = codex_catalog()?;
        let lens = ReviewLensConfig {
            id: "scoped-account-review".to_string(),
            backend: ReviewLensBackendConfig::Model {
                backend_id: "openai".to_string(),
                model: FRONTIER_PROFILE_MODEL.to_string(),
                model_provider: None,
                reasoning_effort: Some("xhigh".to_string()),
            },
            information_scope: ReviewInformationScope::DiffOnly,
        };
        let expected = AccountBinding::from(&observation.binding);
        for panic_after_binding in [false, true] {
            let selected = select_authored_review_lens(
                &lens,
                "xhigh",
                SupervisorRuntime::Codex,
                &catalog,
                &baseline,
                ReviewLensAccount::Selected {
                    observation: &observation,
                    expected_binding: &expected,
                },
                SupervisorQuotaSelectionInput::default(),
            )?;
            let exited =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<()> {
                    let (_scope, _) = selected.bind()?;
                    validate_selected_launch("auditor", "codex", FRONTIER_PROFILE_MODEL, "xhigh")?;
                    validate_selected_launch(
                        "child_orchestrator",
                        "codex",
                        FRONTIER_PROFILE_MODEL,
                        "xhigh",
                    )?;
                    assert!(validate_selected_launch(
                        "child_orchestrator",
                        "codex",
                        FRONTIER_PROFILE_MODEL,
                        "low"
                    )
                    .is_err());
                    if panic_after_binding {
                        panic!("fixture preparation unwind");
                    }
                    bail!("fixture preparation refusal")
                }));
            assert!(matches!(exited, Err(_) | Ok(Err(_))));
            assert_eq!(captured_selected_authorizations(), before);
        }
        for refusal in [
            "account-drift",
            "access-loss",
            "stale",
            "unsupported-effort",
            "ineligible-model",
        ] {
            let mut changed = observation.clone();
            let mut changed_lens = lens.clone();
            match refusal {
                "account-drift" => changed.binding.selection_revision += 1,
                "access-loss" => {
                    changed
                        .models
                        .as_mut()
                        .unwrap()
                        .content
                        .as_mut()
                        .unwrap()
                        .models[0]
                        .access = ModelAccessOutcome::Unavailable
                }
                "stale" => changed.models.as_mut().unwrap().outcome = ObservationOutcome::Stale,
                "unsupported-effort" => {
                    let ReviewLensBackendConfig::Model {
                        reasoning_effort, ..
                    } = &mut changed_lens.backend
                    else {
                        unreachable!()
                    };
                    *reasoning_effort = Some("high".to_string());
                }
                "ineligible-model" => {
                    let ReviewLensBackendConfig::Model { model, .. } = &mut changed_lens.backend
                    else {
                        unreachable!()
                    };
                    *model = ECONOMY_PROFILE_MODEL.to_string();
                    changed
                        .models
                        .as_mut()
                        .unwrap()
                        .content
                        .as_mut()
                        .unwrap()
                        .models[0]
                        .model_id = ECONOMY_PROFILE_MODEL.to_string();
                }
                _ => unreachable!(),
            }
            let result = select_authored_review_lens(
                &changed_lens,
                changed_lens.backend.reasoning_effort().unwrap(),
                SupervisorRuntime::Codex,
                &catalog,
                &baseline,
                ReviewLensAccount::Selected {
                    observation: &changed,
                    expected_binding: &expected,
                },
                SupervisorQuotaSelectionInput::default(),
            );
            assert!(result.is_err(), "{refusal} must not grant lens authority");
            assert_eq!(captured_selected_authorizations(), before);
        }
        let mut strict = frozen.clone();
        strict.policy.default_role.minimum_effort = Some(SelectorEffort::Xhigh);
        if let Some(auditor) = strict.policy.role_preferences.get_mut("auditor") {
            auditor.minimum_effort = Some(SelectorEffort::Xhigh);
        }
        strict.sha256 =
            crate::artifacts::state_auth::sha256_hex(&serde_json::to_vec(&strict.policy)?);
        let _strict_policy = bind_routing_policy(Some(strict.clone()))?;
        let (assessment, _) = fixture_task_assessment_for_policy(&plan, &strict)?;
        let mut supported = observation.clone();
        supported
            .models
            .as_mut()
            .unwrap()
            .content
            .as_mut()
            .unwrap()
            .models[0]
            .supported_efforts = Some(vec!["high".to_string(), "xhigh".to_string()]);
        let (_, strict_baseline) = select_account_review_auditor_with_assessment(
            &plan,
            &strict,
            &[(SupervisorRuntime::Codex, supported.clone())],
            &test_admission(),
            &default_resolved_profile(),
            Some(&assessment),
        )?;
        let before = captured_selected_authorizations();
        let mut high = lens.clone();
        let ReviewLensBackendConfig::Model {
            reasoning_effort, ..
        } = &mut high.backend
        else {
            unreachable!()
        };
        *reasoning_effort = Some("high".to_string());
        let error = select_authored_review_lens(
            &high,
            "high",
            SupervisorRuntime::Codex,
            &catalog,
            &strict_baseline,
            ReviewLensAccount::Selected {
                observation: &supported,
                expected_binding: &expected,
            },
            SupervisorQuotaSelectionInput::default(),
        )
        .err()
        .context("loaded minimum must refuse an account-supported high-effort lens")?;
        assert!(format!("{error:#}").contains("effort is below the loaded policy preference"));
        assert_eq!(captured_selected_authorizations(), before);
        Ok(())
    }

    #[test]
    fn legacy_explicit_selection_bypass_is_nonpublishable_and_never_automatic() {
        let empty = test_plan();
        assert!(uses_legacy_nonpublishable_explicit_selection(
            SupervisorExecutionRuntime::NonpublishableSimulation,
            &empty,
        ));
        assert!(!uses_legacy_nonpublishable_explicit_selection(
            SupervisorExecutionRuntime::Verified,
            &empty,
        ));

        let mut explicit = test_plan();
        explicit.role_models.insert(
            AgentRole::Worker,
            role_selection("legacy-injected-model".to_string(), Some("high")),
        );
        assert!(uses_legacy_nonpublishable_explicit_selection(
            SupervisorExecutionRuntime::NonpublishableSimulation,
            &explicit,
        ));
        assert!(!uses_legacy_nonpublishable_explicit_selection(
            SupervisorExecutionRuntime::Verified,
            &explicit,
        ));
    }

    #[test]
    fn degrade_reselection_is_deterministic_and_returns_exact_executable_overrides() -> Result<()> {
        let _fixture_policy = bind_fixture_routing_policy()?;
        let (catalog, state) = automatic_state()?;
        let mut first_state = state.clone();
        let first = reselect_roles_from_supplied_catalog_snapshot(
            &mut first_state,
            SupervisorRuntime::Codex,
            &catalog,
            &[
                AgentRole::Auditor,
                AgentRole::Worker,
                AgentRole::ChildOrchestrator,
                AgentRole::Worker,
            ],
            0,
            BudgetSignal::Degrade,
            &[],
        )?;
        let mut second_state = state;
        let second = reselect_roles_from_supplied_catalog_snapshot(
            &mut second_state,
            SupervisorRuntime::Codex,
            &catalog,
            &[
                AgentRole::ChildOrchestrator,
                AgentRole::Worker,
                AgentRole::Auditor,
            ],
            0,
            BudgetSignal::Degrade,
            &[],
        )?;

        assert_eq!(first.decisions, second.decisions);
        assert_eq!(
            first
                .decisions
                .iter()
                .map(|(role, _)| *role)
                .collect::<Vec<_>>(),
            vec![
                AgentRole::ChildOrchestrator,
                AgentRole::Worker,
                AgentRole::Auditor,
            ]
        );
        for (role, decision) in &first.decisions {
            assert!(decision
                .triggers
                .contains(&selection::SelectionTrigger::BudgetDegrade));
            let choice = decision.choice.as_ref().context("degrade choice")?;
            let override_selection = first.overrides.get(role).context("role override")?;
            assert_eq!(
                override_selection.model.as_deref(),
                Some(choice.candidate.model.as_str())
            );
            assert_eq!(
                override_selection.reasoning_effort.as_deref(),
                Some(selector_effort_as_str(choice.candidate.effort))
            );
            assert_eq!(
                first.runtime_overrides.get(role),
                Some(&runtime_from_name(&choice.candidate.runtime)?)
            );
        }
        Ok(())
    }

    fn this_run_attempt_evidence(
        candidate: &CandidateKey,
        task: &TaskProfile,
        result: crate::selection::OutcomeResult,
        failure_class: Option<crate::selection::FailureClass>,
    ) -> AttemptOutcomeEvidence {
        AttemptOutcomeEvidence {
            pricing: Vec::new(),
            version: 1,
            run_id: "this-run".to_string(),
            assignment_id: "assignment-1".to_string(),
            attempt: 1,
            verified_execution: true,
            selection: Some(AttemptSelectionBinding {
                role: AgentRole::Worker,
                event_assignment_id: None,
                event_attempt: 0,
                normalized_input_sha256: "this-run-digest".to_string(),
                task: task.clone(),
                assignment_shape_identity: None,
                requested_candidate: candidate.clone(),
            }),
            requested_runtime: candidate.runtime.clone(),
            requested_model: Some(candidate.model.clone()),
            requested_effort: Some(selector_effort_as_str(candidate.effort).to_string()),
            model_basis: None,
            effort_basis: None,
            observed_candidate: Some(candidate.clone()),
            parent_result: Some(result),
            parent_cause: Some("parent_terminal_result".to_string()),
            failure_class,
            quality_failure_mode: None,
            costs: AttemptAttributableCosts {
                execution_cost_microunits: Some(50_000),
                review_cost_microunits: Some(10_000),
                rework_cost_microunits: Some(0),
                rereview_cost_microunits: Some(0),
                environment_cost_microunits: Some(0),
            },
            parent_phase_continuation: None,
        }
    }

    fn posterior_quality_for(
        reselection: &SupervisorReselection,
        candidate: &CandidateKey,
    ) -> Result<u16> {
        reselection
            .decisions
            .first()
            .context("reselect decision")?
            .1
            .candidate_set
            .iter()
            .find(|item| item.candidate == *candidate)
            .and_then(|item| item.score.as_ref())
            .map(|score| score.posterior_quality_basis_points)
            .context("candidate posterior quality")
    }

    #[test]
    fn this_run_rejected_or_accepted_attempt_moves_reselect_posterior() -> Result<()> {
        let _fixture_policy = bind_fixture_routing_policy()?;
        let (catalog, state) = automatic_state()?;
        let worker = state
            .decisions
            .get(&AgentRole::Worker)
            .context("worker decision")?;
        let candidate = worker
            .choice
            .as_ref()
            .context("worker choice")?
            .candidate
            .clone();
        let task = worker.normalized_input.task.clone();

        let mut baseline_state = state.clone();
        let baseline = reselect_roles_from_supplied_catalog_snapshot(
            &mut baseline_state,
            SupervisorRuntime::Codex,
            &catalog,
            &[AgentRole::Worker],
            1,
            BudgetSignal::Continue,
            &[],
        )?;
        let baseline_quality = posterior_quality_for(&baseline, &candidate)?;
        assert!(baseline.decisions[0].1.normalized_input.outcomes.is_empty());

        let rejected = outcome_record_from_this_run_attempt(&this_run_attempt_evidence(
            &candidate,
            &task,
            crate::selection::OutcomeResult::Rejected,
            Some(crate::selection::FailureClass::ModelQuality),
        ))
        .context("rejected this-run outcome")?;
        let mut rejected_state = state.clone();
        rejected_state.set_this_run_outcomes(vec![rejected], Vec::new());
        let rejected_reselect = reselect_roles_from_supplied_catalog_snapshot(
            &mut rejected_state,
            SupervisorRuntime::Codex,
            &catalog,
            &[AgentRole::Worker],
            1,
            BudgetSignal::Continue,
            &[],
        )?;
        let rejected_quality = posterior_quality_for(&rejected_reselect, &candidate)?;
        assert_ne!(baseline_quality, rejected_quality);
        assert_eq!(
            rejected_reselect.decisions[0]
                .1
                .normalized_input
                .outcomes
                .len(),
            1
        );

        let accepted = outcome_record_from_this_run_attempt(&this_run_attempt_evidence(
            &candidate,
            &task,
            crate::selection::OutcomeResult::Accepted,
            None,
        ))
        .context("accepted this-run outcome")?;
        let mut accepted_state = state;
        accepted_state.set_this_run_outcomes(vec![accepted], Vec::new());
        let accepted_reselect = reselect_roles_from_supplied_catalog_snapshot(
            &mut accepted_state,
            SupervisorRuntime::Codex,
            &catalog,
            &[AgentRole::Worker],
            1,
            BudgetSignal::Continue,
            &[],
        )?;
        let accepted_quality = posterior_quality_for(&accepted_reselect, &candidate)?;
        assert_ne!(baseline_quality, accepted_quality);
        assert_eq!(
            accepted_reselect.decisions[0]
                .1
                .normalized_input
                .outcomes
                .len(),
            1
        );
        Ok(())
    }

    #[test]
    fn this_run_cost_only_attempt_does_not_move_reselect_posterior() -> Result<()> {
        let _fixture_policy = bind_fixture_routing_policy()?;
        let (catalog, mut state) = automatic_state()?;
        let worker = state
            .decisions
            .get(&AgentRole::Worker)
            .context("worker decision")?;
        let candidate = worker
            .choice
            .as_ref()
            .context("worker choice")?
            .candidate
            .clone();
        let task = worker.normalized_input.task.clone();
        let mut cost_only = this_run_attempt_evidence(
            &candidate,
            &task,
            crate::selection::OutcomeResult::Accepted,
            None,
        );
        cost_only.parent_result = None;
        assert!(outcome_record_from_this_run_attempt(&cost_only).is_none());

        let baseline = reselect_roles_from_supplied_catalog_snapshot(
            &mut state.clone(),
            SupervisorRuntime::Codex,
            &catalog,
            &[AgentRole::Worker],
            1,
            BudgetSignal::Continue,
            &[],
        )?;
        state.set_this_run_outcomes(
            this_run_outcome_records(std::slice::from_ref(&cost_only)),
            Vec::new(),
        );
        let with_cost_only = reselect_roles_from_supplied_catalog_snapshot(
            &mut state,
            SupervisorRuntime::Codex,
            &catalog,
            &[AgentRole::Worker],
            1,
            BudgetSignal::Continue,
            &[],
        )?;
        assert_eq!(
            posterior_quality_for(&baseline, &candidate)?,
            posterior_quality_for(&with_cost_only, &candidate)?
        );
        assert!(with_cost_only.decisions[0]
            .1
            .normalized_input
            .outcomes
            .is_empty());
        Ok(())
    }

    #[test]
    fn this_run_exclusions_append_to_existing_outcome_history() -> Result<()> {
        let _fixture_policy = bind_fixture_routing_policy()?;
        let (catalog, mut state) = automatic_state()?;
        let frozen = crate::selection::AuthenticatedOutcomeHistoryProvenance {
            snapshot_sha256: "a".repeat(64),
            source_digests: vec!["b".repeat(64)],
            exclusions: vec!["frozen:unreadable_attempt".to_string()],
            projected_attempt_count: 1,
        };
        for provenance in state.decisions.values_mut() {
            provenance.outcome_history = Some(frozen.clone());
        }
        state.set_this_run_outcomes(
            Vec::new(),
            vec!["corrupt.attempt-2.json:invalid_attempt".to_string()],
        );
        let reselection = reselect_roles_from_supplied_catalog_snapshot(
            &mut state,
            SupervisorRuntime::Codex,
            &catalog,
            &[AgentRole::Worker],
            1,
            BudgetSignal::Continue,
            &[],
        )?;
        let history = reselection.decisions[0]
            .1
            .outcome_history
            .as_ref()
            .context("frozen history provenance must remain present")?;
        assert_eq!(history.snapshot_sha256, frozen.snapshot_sha256);
        assert_eq!(history.source_digests, frozen.source_digests);
        assert_eq!(history.projected_attempt_count, 1);
        assert_eq!(
            history.exclusions,
            vec![
                "corrupt.attempt-2.json:invalid_attempt".to_string(),
                "frozen:unreadable_attempt".to_string(),
            ]
        );
        Ok(())
    }

    #[test]
    fn degrade_transition_retains_previous_choice_and_switch_score_evidence() -> Result<()> {
        let _fixture_policy = bind_fixture_routing_policy()?;
        let (_, mut state) = automatic_state()?;
        let previous = state
            .decisions
            .get(&AgentRole::Worker)
            .and_then(|decision| decision.choice.as_ref())
            .context("immediately prior worker choice")?
            .candidate
            .clone();
        state.advertised = advertised_with_grok(discover_grok_observation(&grok_listing(
            "grok-4.6",
            &["  * grok-4.6 (default)"],
        ))?);
        // This fixture permits the unchanged Grok worker as an alternate runtime.
        let worker_input = &mut state
            .decisions
            .get_mut(&AgentRole::Worker)
            .unwrap()
            .normalized_input;
        worker_input
            .constraints
            .allowed_runtimes
            .insert("grok".into());
        let mut grok_pool = worker_input.pools[0].clone();
        grok_pool.runtime = "grok".into();
        worker_input.pools.push(grok_pool);
        let withdrawn_catalog =
            RuntimeModelCatalog::Codex(CodexRuntimeModelCatalog::from_slugs(["gpt-6.2-astra"])?);

        let reselection = reselect_roles_from_supplied_catalog_snapshot(
            &mut state,
            SupervisorRuntime::Codex,
            &withdrawn_catalog,
            &[AgentRole::Worker],
            0,
            BudgetSignal::Degrade,
            &[],
        )?;
        let decision = &reselection.decisions[0].1;
        assert!(decision
            .triggers
            .contains(&selection::SelectionTrigger::BudgetDegrade));
        assert!(decision
            .triggers
            .contains(&selection::SelectionTrigger::CatalogChange));
        assert_eq!(
            decision.normalized_input.signals.previous_choice.as_ref(),
            Some(&previous)
        );

        let choice = decision
            .choice
            .as_ref()
            .context("degrade transition selected choice")?;
        assert_eq!(choice.candidate.runtime, "grok");
        assert_eq!(choice.candidate.model, "grok-4.6");
        assert_ne!(choice.candidate.model, previous.model);
        assert_eq!(
            choice.switch_transition,
            selection::ContextSwitchTransition::RuntimeChange
        );
        assert_eq!(
            choice.configured_switch_cost_microunits,
            crate::objective_profile::DEFAULT_RUNTIME_CHANGE_SWITCH_COST_MICROUNITS
        );
        assert!(choice.configured_switch_cost_microunits > 0);
        assert!(choice.switch_cost_microunits > 0);
        assert_eq!(
            reselection.runtime_overrides.get(&AgentRole::Worker),
            Some(&runtime_from_name(&choice.candidate.runtime)?)
        );

        let selected_score = decision
            .candidate_set
            .iter()
            .find(|candidate| candidate.candidate == choice.candidate)
            .and_then(|candidate| candidate.score.as_ref())
            .context("degrade transition candidate score")?;
        assert_eq!(selected_score.switch_transition, choice.switch_transition);
        assert_eq!(
            selected_score.configured_switch_cost_microunits,
            choice.configured_switch_cost_microunits
        );
        assert_eq!(
            selected_score.switch_cost_microunits,
            choice.switch_cost_microunits
        );
        assert_eq!(
            selected_score.total_score_microunits,
            choice.total_score_microunits
        );
        let expected_total = [
            selected_score.expected_total_cost_per_accepted_task_microunits,
            selected_score.pool_pressure_cost_microunits,
            selected_score.entitlement_scarcity_cost_microunits,
            selected_score.observed_consumption_cost_microunits,
            selected_score.marginal_cost_microunits,
            selected_score.retry_cost_microunits,
            selected_score.degrade_cost_microunits,
            selected_score.switch_cost_microunits,
        ]
        .into_iter()
        .try_fold(0u64, |total, term| total.checked_add(term))
        .context("degrade transition expected score overflow")?;
        assert_eq!(selected_score.total_score_microunits, expected_total);
        Ok(())
    }

    #[test]
    fn retry_penalizes_only_previous_choice_and_changes_worker_choice() -> Result<()> {
        let _fixture_policy = bind_fixture_routing_policy()?;
        let (catalog, mut state) = automatic_state()?;
        let previous = state
            .decisions
            .get(&AgentRole::Worker)
            .and_then(|decision| decision.choice.as_ref())
            .context("initial worker choice")?
            .candidate
            .clone();

        let reselection = reselect_roles_from_supplied_catalog_snapshot(
            &mut state,
            SupervisorRuntime::Codex,
            &catalog,
            &[AgentRole::Worker],
            3,
            BudgetSignal::Continue,
            &[],
        )?;
        let decision = &reselection.decisions[0].1;
        let choice = decision.choice.as_ref().context("retry worker choice")?;

        assert!(decision
            .triggers
            .contains(&selection::SelectionTrigger::Retry));
        assert_eq!(
            decision.normalized_input.signals.previous_choice.as_ref(),
            Some(&previous)
        );
        assert_ne!(choice.candidate, previous);
        let previous_score = decision
            .candidate_set
            .iter()
            .find(|evaluation| evaluation.candidate == previous)
            .and_then(|evaluation| evaluation.score.as_ref())
            .context("previous candidate retry score")?;
        let selected_score = decision
            .candidate_set
            .iter()
            .find(|evaluation| evaluation.candidate == choice.candidate)
            .and_then(|evaluation| evaluation.score.as_ref())
            .context("selected candidate retry score")?;
        assert!(previous_score.retry_cost_microunits > 0);
        assert_eq!(selected_score.retry_cost_microunits, 0);
        assert!(
            selected_score.total_score_microunits < previous_score.total_score_microunits,
            "retry penalty must make the replacement cheaper after conservative switch cost"
        );
        let expected_transition = if choice.candidate.runtime != previous.runtime {
            selection::ContextSwitchTransition::RuntimeChange
        } else if choice.candidate.model != previous.model {
            selection::ContextSwitchTransition::ModelChangeSameRuntime
        } else {
            selection::ContextSwitchTransition::EffortChangeSameRuntimeModel
        };
        assert_eq!(choice.switch_transition, expected_transition);
        assert_eq!(selected_score.switch_transition, expected_transition);
        assert_eq!(
            selected_score.switch_cost_microunits,
            choice.switch_cost_microunits
        );
        Ok(())
    }

    #[test]
    fn sequential_reselection_uses_immediately_prior_selected_choice() -> Result<()> {
        let _fixture_policy = bind_fixture_routing_policy()?;
        let (catalog, mut state) = automatic_state()?;
        let first = reselect_roles_from_supplied_catalog_snapshot(
            &mut state,
            SupervisorRuntime::Codex,
            &catalog,
            &[AgentRole::Worker],
            1,
            BudgetSignal::Continue,
            &[],
        )?;
        let first_choice = first.decisions[0]
            .1
            .choice
            .as_ref()
            .context("first retry worker choice")?
            .candidate
            .clone();

        let second = reselect_roles_from_supplied_catalog_snapshot(
            &mut state,
            SupervisorRuntime::Codex,
            &catalog,
            &[AgentRole::Worker],
            0,
            BudgetSignal::Degrade,
            &[],
        )?;
        let second_provenance = &second.decisions[0].1;

        assert_eq!(
            second_provenance
                .normalized_input
                .signals
                .previous_choice
                .as_ref(),
            Some(&first_choice)
        );
        assert!(second_provenance
            .triggers
            .contains(&selection::SelectionTrigger::BudgetDegrade));
        Ok(())
    }

    #[test]
    fn failed_multi_role_reselection_does_not_commit_partial_state() -> Result<()> {
        let _fixture_policy = bind_fixture_routing_policy()?;
        let (catalog, mut state) = automatic_state()?;
        let worker_before = state
            .decisions
            .get(&AgentRole::Worker)
            .context("initial worker provenance")?
            .clone();
        state.decisions.remove(&AgentRole::Auditor);

        let error = reselect_roles_from_supplied_catalog_snapshot(
            &mut state,
            SupervisorRuntime::Codex,
            &catalog,
            &[AgentRole::Worker, AgentRole::Auditor],
            1,
            BudgetSignal::Continue,
            &[],
        )
        .expect_err("missing later role state must fail the whole reselection");

        assert!(error
            .to_string()
            .contains("automatic selector has no replay state for role 'auditor'"));
        assert_eq!(
            state.decisions.get(&AgentRole::Worker),
            Some(&worker_before)
        );
        Ok(())
    }

    #[test]
    fn supplied_catalog_withdrawal_records_change_and_reselects() -> Result<()> {
        let _fixture_policy = bind_fixture_routing_policy()?;
        let (_, mut state) = automatic_state()?;
        let previous = state
            .decisions
            .get(&AgentRole::Worker)
            .and_then(|decision| decision.choice.as_ref())
            .context("initial worker choice")?
            .candidate
            .clone();
        state.advertised = advertised_with_grok(discover_grok_observation(&grok_listing(
            "grok-4.6",
            &["  * grok-4.6 (default)"],
        ))?);
        // This fixture permits the unchanged Grok worker as an alternate runtime.
        let worker_input = &mut state
            .decisions
            .get_mut(&AgentRole::Worker)
            .unwrap()
            .normalized_input;
        worker_input
            .constraints
            .allowed_runtimes
            .insert("grok".into());
        let mut grok_pool = worker_input.pools[0].clone();
        grok_pool.runtime = "grok".into();
        worker_input.pools.push(grok_pool);
        let withdrawn_catalog =
            RuntimeModelCatalog::Codex(CodexRuntimeModelCatalog::from_slugs(["gpt-6.2-astra"])?);

        let reselection = reselect_roles_from_supplied_catalog_snapshot(
            &mut state,
            SupervisorRuntime::Codex,
            &withdrawn_catalog,
            &[AgentRole::Worker],
            0,
            BudgetSignal::Continue,
            &[],
        )?;
        let decision = &reselection.decisions[0].1;

        assert!(decision
            .triggers
            .contains(&selection::SelectionTrigger::CatalogChange));
        assert_eq!(
            decision.normalized_input.signals.previous_choice.as_ref(),
            Some(&previous)
        );
        let replacement = decision.choice.as_ref().context("replacement choice")?;
        assert_ne!(replacement.candidate, previous);
        assert_eq!(
            replacement.switch_transition,
            selection::ContextSwitchTransition::RuntimeChange
        );
        assert_eq!(
            replacement.configured_switch_cost_microunits,
            crate::objective_profile::DEFAULT_RUNTIME_CHANGE_SWITCH_COST_MICROUNITS
        );
        assert!(replacement.switch_cost_microunits > 0);
        let replacement_choice = replacement.candidate.clone();
        let after_catalog_change = reselect_roles_from_supplied_catalog_snapshot(
            &mut state,
            SupervisorRuntime::Codex,
            &withdrawn_catalog,
            &[AgentRole::Worker],
            0,
            BudgetSignal::Degrade,
            &[],
        )?;
        assert_eq!(
            after_catalog_change.decisions[0]
                .1
                .normalized_input
                .signals
                .previous_choice
                .as_ref(),
            Some(&replacement_choice)
        );
        Ok(())
    }

    #[test]
    fn typed_environment_rejection_forbids_rejected_candidate_and_reselects() -> Result<()> {
        let _fixture_policy = bind_fixture_routing_policy()?;
        let (catalog, mut state) = automatic_state()?;
        let previous = state.decisions[&AgentRole::Worker]
            .choice
            .as_ref()
            .unwrap()
            .candidate
            .clone();
        assert_eq!(previous.runtime, "codex");
        let rejection = TypedSelectorEnvironmentRejection {
            role: AgentRole::Worker,
            rejection: selection::EnvironmentRejectionState {
                candidate: previous.clone(),
                rejection_code: "native_multiagent_v2_model_rejected".into(),
                evidence_id: "typed-runtime-rejection-1".into(),
                fallback_transition_used: false,
            },
        };
        let reselection = reselect_roles_from_supplied_catalog_snapshot(
            &mut state,
            SupervisorRuntime::Codex,
            &catalog,
            &[AgentRole::Worker],
            0,
            BudgetSignal::Continue,
            &[rejection],
        )?;
        let decision = &reselection.decisions[0].1;
        assert_eq!(
            decision.normalized_input.signals.previous_choice.as_ref(),
            Some(&previous)
        );
        assert!(decision
            .candidate_set
            .iter()
            .any(|c| c.candidate == previous && !c.eligible));
        let choice = decision
            .choice
            .as_ref()
            .context("recovery candidate after environment rejection")?;
        assert_ne!(choice.candidate, previous);
        Ok(())
    }

    const CAPTURED_CURSOR_CATALOG: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/runtime_adapter/cursor/captured-minimal-20260820.txt"
    ));
    const WITHDRAWN_CURSOR_CATALOG: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/runtime_adapter/cursor/hand-authored-withdrawn.txt"
    ));
    const CAPTURED_GROK_CATALOG: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/runtime_adapter/grok/captured-minimal-20260821.txt"
    ));
    const CAPTURED_GROK_47_CATALOG: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/runtime_adapter/grok/captured-minimal-20260922.txt"
    ));
    const CAPTURED_CURSOR_AT_UNIX_MILLIS: u64 = 1_787_240_463_000;

    struct FakeCursorRunner {
        output: crate::runtime_adapter::cursor::CursorCatalogCommandOutput,
    }

    impl FakeCursorRunner {
        fn successful(stdout: &[u8]) -> Self {
            Self {
                output: crate::runtime_adapter::cursor::CursorCatalogCommandOutput {
                    status: Some(0),
                    stdout: stdout.to_vec(),
                    stderr: Vec::new(),
                    stdout_truncated: false,
                    stderr_truncated: false,
                    timed_out: false,
                    process_tree: crate::process_runner::ProcessTreeEvidence::VerifiedEmpty(
                        crate::process_runner::ContainmentBackend::DirectChild,
                    ),
                    side_effects: crate::process_runner::SideEffectConfinementEvidence::Verified(
                        crate::process_runner::SideEffectConfinementProfileKind::TrustedFixedNetwork,
                    ),
                },
            }
        }
    }

    impl crate::runtime_adapter::cursor::CursorCatalogCommandRunner for FakeCursorRunner {
        fn run(
            &self,
            _spec: &crate::runtime_adapter::cursor::CursorCatalogCommandSpec,
        ) -> Result<crate::runtime_adapter::cursor::CursorCatalogCommandOutput> {
            Ok(self.output.clone())
        }
    }

    fn captured_cursor_observation(
    ) -> Result<crate::runtime_adapter::cursor::CursorAdvertisedCatalogObservation> {
        crate::runtime_adapter::cursor::discover_cursor_model_catalog(
            &FakeCursorRunner::successful(CAPTURED_CURSOR_CATALOG),
            &crate::runtime_adapter::cursor::CursorCatalogCommandSpec::new("/workspace"),
            Some(CAPTURED_CURSOR_AT_UNIX_MILLIS),
        )
    }

    fn withdrawn_cursor_observation(
    ) -> Result<crate::runtime_adapter::cursor::CursorAdvertisedCatalogObservation> {
        crate::runtime_adapter::cursor::discover_cursor_model_catalog(
            &FakeCursorRunner::successful(WITHDRAWN_CURSOR_CATALOG),
            &crate::runtime_adapter::cursor::CursorCatalogCommandSpec::new("/workspace"),
            Some(CAPTURED_CURSOR_AT_UNIX_MILLIS),
        )
    }

    fn advertised_with_cursor(
        observation: crate::runtime_adapter::cursor::CursorAdvertisedCatalogObservation,
    ) -> AdvertisedCatalogSet {
        AdvertisedCatalogSet {
            cursor: Some(observation),
            ..AdvertisedCatalogSet::default()
        }
    }

    fn advertised_with_cursor_gap(detail: &str) -> AdvertisedCatalogSet {
        AdvertisedCatalogSet {
            cursor_evidence_gap: Some(CursorCatalogEvidenceGap::from_error(
                &anyhow!(detail.to_string()),
                CAPTURED_CURSOR_AT_UNIX_MILLIS,
            )),
            ..AdvertisedCatalogSet::default()
        }
    }

    struct FakeGrokRunner {
        output: crate::runtime_adapter::grok::GrokCatalogCommandOutput,
        observed_specs: RefCell<Vec<crate::runtime_adapter::grok::GrokCatalogCommandSpec>>,
    }

    impl FakeGrokRunner {
        fn successful(stdout: &[u8]) -> Self {
            Self {
                output: crate::runtime_adapter::grok::GrokCatalogCommandOutput {
                    status: Some(0),
                    stdout: stdout.to_vec(),
                    stderr: Vec::new(),
                    stdout_truncated: false,
                    stderr_truncated: false,
                    timed_out: false,
                    process_tree: crate::process_runner::ProcessTreeEvidence::VerifiedEmpty(
                        crate::process_runner::ContainmentBackend::DirectChild,
                    ),
                    side_effects: crate::process_runner::SideEffectConfinementEvidence::Verified(
                        crate::process_runner::SideEffectConfinementProfileKind::TrustedFixedNetwork,
                    ),
                },
                observed_specs: RefCell::new(Vec::new()),
            }
        }
    }

    impl crate::runtime_adapter::grok::GrokCatalogCommandRunner for FakeGrokRunner {
        fn run(
            &self,
            spec: &crate::runtime_adapter::grok::GrokCatalogCommandSpec,
        ) -> Result<crate::runtime_adapter::grok::GrokCatalogCommandOutput> {
            self.observed_specs.borrow_mut().push(spec.clone());
            Ok(self.output.clone())
        }
    }

    struct MissingGrokRunner;

    impl crate::runtime_adapter::grok::GrokCatalogCommandRunner for MissingGrokRunner {
        fn run(
            &self,
            _spec: &crate::runtime_adapter::grok::GrokCatalogCommandSpec,
        ) -> Result<crate::runtime_adapter::grok::GrokCatalogCommandOutput> {
            bail!("Grok catalog executable 'grok' is missing")
        }
    }

    struct UnavailableGrokRunner(&'static str);

    impl crate::runtime_adapter::grok::GrokCatalogCommandRunner for UnavailableGrokRunner {
        fn run(
            &self,
            _spec: &crate::runtime_adapter::grok::GrokCatalogCommandSpec,
        ) -> Result<crate::runtime_adapter::grok::GrokCatalogCommandOutput> {
            bail!(self.0)
        }
    }

    fn grok_listing(default: &str, model_lines: &[&str]) -> Vec<u8> {
        let mut text = format!(
            "You are logged in with grok.com.\n\nDefault model: {default}\n\nAvailable models:\n"
        );
        if !model_lines.is_empty() {
            text.push_str(&model_lines.join("\n"));
            text.push('\n');
        }
        text.into_bytes()
    }

    fn discover_grok_observation(
        stdout: &[u8],
    ) -> Result<crate::runtime_adapter::grok::GrokAdvertisedCatalogObservation> {
        crate::runtime_adapter::grok::discover_grok_model_catalog(
            &FakeGrokRunner::successful(stdout),
            &crate::runtime_adapter::grok::GrokCatalogCommandSpec::new("/workspace"),
            Some(CAPTURED_CURSOR_AT_UNIX_MILLIS),
        )
    }

    #[cfg(target_os = "linux")]
    pub(in crate::supervise) fn weekly_continuation_selector_fixture(
        initial: &[SupervisorSelectionEvent],
        ledger: &mut RunBudgetLedger,
        repo: &Path,
        run_id: &str,
        allow_current_fallback: bool,
    ) -> Result<SupervisorAutomaticSelectionState> {
        use crate::budget_ledger::{unix_now, CompletedPoolConsumption, WorkspaceBudgetLedger};
        use crate::optimizer::{
            ids::RuntimeSlug,
            quota_pools::{
                AccountId, EntitlementDescriptor, ExhaustionBehavior, NominalCapacity, PoolKind,
                PoolReference, QuotaConfig, RateLimits, ResetWindow, QUOTA_CONFIG_VERSION,
            },
        };

        let pool = |runtime: &str| -> Result<_> {
            Ok(EntitlementDescriptor {
                runtime: RuntimeSlug::new(runtime)?,
                account: AccountId::new(runtime)?,
                pool_kind: PoolKind::SubscriptionIncluded,
                window: ResetWindow::None,
                nominal_capacity: NominalCapacity::Units(10_000_000),
                rate_limits: RateLimits::default(),
                priority_tier: None,
                exhaustion_behavior: ExhaustionBehavior::FailClosed,
                authorized_alternatives: Vec::new(),
                declared_list_price_microunits: None,
            })
        };
        let reference = |pool: &EntitlementDescriptor| PoolReference {
            runtime: pool.runtime.clone(),
            account: pool.account.clone(),
            window: pool.window,
        };
        let mut original = pool("cursor")?;
        let mut current = pool("codex")?;
        let next = pool("grok")?;
        original.exhaustion_behavior = ExhaustionBehavior::Degrade;
        original.authorized_alternatives = vec![reference(&current), reference(&next)];
        if allow_current_fallback {
            current.exhaustion_behavior = ExhaustionBehavior::Degrade;
            current.authorized_alternatives = vec![reference(&next)];
        }
        let context = LiveQuotaSelectionContext {
            repo: repo.to_path_buf(),
            relative_path: "fixture-quota.json".into(),
            config: QuotaConfig {
                version: QUOTA_CONFIG_VERSION,
                pools: vec![original, current, next],
            },
        };
        {
            let now = unix_now()?;
            let mut workspace = WorkspaceBudgetLedger::open_or_create(repo)?;
            for pool in &context.config.pools {
                workspace.record_completed_pool_consumption(CompletedPoolConsumption {
                    completion_id: format!("weekly-fixture-{}", pool.runtime.as_str()),
                    pool: pool.key(),
                    tokens: 0,
                    requests: 0,
                    cost_usd: Some(0.0),
                    unix_seconds: now,
                })?;
            }
        }
        ledger.attach_quota_config(repo, run_id, &context.config)?;
        ledger.quota_consumption_ledger(&context.config, unix_now()?)?;

        let model = "grok-weekly-fixture";
        let advertised = AdvertisedCatalogSet {
            cursor: Some(captured_cursor_observation()?),
            grok: Some(discover_grok_observation(&grok_listing(
                model,
                &[&format!("  * {model} (default)")],
            ))?),
            ..AdvertisedCatalogSet::default()
        };
        let role = AgentRole::ChildOrchestrator;
        let mut state = SupervisorAutomaticSelectionState::from_initial_decisions(
            initial,
            advertised,
            Some(context.clone()),
            Some(ledger.clone()),
            None,
            Vec::new(),
            &[role],
        )?;
        let decision = state
            .decisions
            .get_mut(&role)
            .context("initial parent decision")?;
        let choice = decision.choice.as_ref().context("initial parent choice")?;
        assert_eq!(choice.candidate.runtime, "codex");
        let input = &mut decision.normalized_input;
        // Model the prior A -> B choice, with B already selected under the grant of A.
        input.quota_source = Some(reference(&context.config.pools[0]));
        // The synthetic alternate has the same selector evidence as the known
        // parent candidate. It still has to pass the real command launch binding.
        let mut alternate = input
            .priors
            .models
            .iter()
            .find(|prior| prior.runtime == "codex" && prior.model == choice.candidate.model)
            .cloned()
            .context("initial parent prior")?;
        alternate.runtime = "grok".into();
        alternate.model = model.into();
        alternate.source_id = "synthetic-weekly-fallback-fixture".into();
        alternate.one_shot_environment_fallbacks.clear();
        input.priors.models.push(alternate);
        Ok(state)
    }

    fn advertised_with_grok(
        observation: crate::runtime_adapter::grok::GrokAdvertisedCatalogObservation,
    ) -> AdvertisedCatalogSet {
        AdvertisedCatalogSet {
            grok: Some(observation),
            ..AdvertisedCatalogSet::default()
        }
    }

    fn worker_assignment() -> OrchestratorAssignment {
        OrchestratorAssignment {
            assignment_shape: None,
            id: "worker-a".to_string(),
            phase: AssignmentPhase::Execution,
            runtime: None,
            role: AgentRole::Worker,
            role_category: None,
            selection_source: None,
            assigned_paths: vec![PathBuf::from("README.md")],
            semantic_symbols: Vec::new(),
            semantic_modules: Vec::new(),
            task: None,
            worker_assignments: Vec::new(),
            environment_requirements: Vec::new(),
            licensed_breakage: None,
            notes: None,
            decision_refs: Vec::new(),
        }
    }

    #[test]
    fn captured_cursor_catalog_makes_composer_slugs_selectable_without_operator_lists() -> Result<()>
    {
        let _fixture_policy = bind_fixture_routing_policy()?;
        let observation = captured_cursor_observation()?;
        assert!(observation.catalog().contains("composer-2.5"));
        assert!(observation.catalog().contains("composer-2.5-fast"));

        let catalog = codex_catalog()?;
        let mut plan = test_plan();
        let resolution = initialize_supervisor_selection(
            &mut plan,
            SupervisorRuntime::Codex,
            &catalog,
            &test_admission(),
            &advertised_with_cursor(observation),
        )?;
        let worker = resolution
            .decisions
            .iter()
            .find(|decision| decision.role == AgentRole::Worker)
            .context("worker decision")?;
        for slug in ["composer-2.5", "composer-2.5-fast"] {
            assert!(
                worker
                    .provenance
                    .candidate_set
                    .iter()
                    .any(|evaluation| evaluation.candidate.runtime == "cursor"
                        && evaluation.candidate.model == slug
                        && evaluation.eligible),
                "{slug} must be an eligible advertised Worker candidate"
            );
        }
        let fresh = worker
            .provenance
            .choice
            .as_ref()
            .context("fresh worker choice")?;
        assert_eq!(fresh.candidate.runtime, "codex");

        let mut pressured = worker.provenance.normalized_input.clone();
        pressured
            .pools
            .iter_mut()
            .find(|pool| pool.runtime == "codex")
            .context("Codex pool")?
            .pool_pressure_basis_points = 10_000;
        let pressured = selection::select(&pressured)?;
        let choice = pressured.choice.as_ref().context("pressured choice")?;
        assert_eq!(choice.candidate.runtime, "cursor");
        assert!(
            choice.candidate.model == "composer-2.5"
                || choice.candidate.model == "composer-2.5-fast"
        );
        Ok(())
    }

    fn managed_usage(
        account_id: &str,
        pressure: u16,
        reset_remaining: Option<u16>,
        exhausted: bool,
    ) -> ManagedAccountUsage {
        ManagedAccountUsage {
            account_id: account_id.to_string(),
            pressure_basis_points: pressure,
            reset_remaining_basis_points: reset_remaining,
            exhausted,
            observation_revision: format!("managed-account-test-sha256:{account_id}"),
        }
    }

    fn managed_pools(usages: &[ManagedAccountUsage]) -> Result<Vec<RuntimePoolState>> {
        usages
            .iter()
            .map(|usage| managed_account_pool("codex", &test_admission(), usage))
            .collect()
    }

    /// The frozen single-pool Codex Worker input the legacy path selects from.
    fn baseline_codex_input() -> Result<SelectionInput> {
        let catalog = codex_catalog()?;
        let mut plan = test_plan();
        let resolution = initialize_supervisor_selection(
            &mut plan,
            SupervisorRuntime::Codex,
            &catalog,
            &test_admission(),
            &AdvertisedCatalogSet::default(),
        )?;
        let worker = resolution
            .decisions
            .iter()
            .find(|decision| decision.role == AgentRole::Worker)
            .context("worker decision")?;
        Ok(worker.provenance.normalized_input.clone())
    }

    fn select_account(input: &SelectionInput) -> Result<Option<String>> {
        let decision = selection::select(input)?;
        let choice = decision.choice.context("selector made no choice")?;
        assert_eq!(choice.candidate.runtime, "codex");
        Ok(choice.candidate.account_id)
    }

    #[test]
    fn two_codex_accounts_yield_distinct_named_pools_and_prefer_imminent_reset() -> Result<()> {
        let _fixture_policy = bind_fixture_routing_policy()?;
        let mut input = baseline_codex_input()?;
        // Same remaining quota, but `expiring` resets in ~5% of its window so its
        // surplus is about to evaporate while `fresh` keeps a full window.
        let pools = managed_pools(&[
            managed_usage("fresh", 3_000, Some(9_500), false),
            managed_usage("expiring", 3_000, Some(500), false),
        ])?;
        apply_managed_account_pools(&mut input.pools, "codex", pools)?;
        let codex_pools: Vec<_> = input
            .pools
            .iter()
            .filter(|pool| pool.runtime == "codex")
            .collect();
        assert_eq!(codex_pools.len(), 2);
        assert!(codex_pools.iter().all(|pool| pool.account_id.is_some()));
        assert_ne!(codex_pools[0].account_id, codex_pools[1].account_id);

        assert_eq!(select_account(&input)?.as_deref(), Some("expiring"));

        // Swapping which account is about to reset swaps the choice: the signal
        // is reset timing, not account order.
        let mut swapped = baseline_codex_input()?;
        let pools = managed_pools(&[
            managed_usage("fresh", 3_000, Some(500), false),
            managed_usage("expiring", 3_000, Some(9_500), false),
        ])?;
        apply_managed_account_pools(&mut swapped.pools, "codex", pools)?;
        assert_eq!(select_account(&swapped)?.as_deref(), Some("fresh"));
        Ok(())
    }

    #[test]
    fn ledger_quota_evidence_records_the_winning_second_account_pool() -> Result<()> {
        let _fixture_policy = bind_fixture_routing_policy()?;
        let catalog = codex_catalog()?;
        let mut plan = test_plan();
        let resolution = initialize_supervisor_selection(
            &mut plan,
            SupervisorRuntime::Codex,
            &catalog,
            &test_admission(),
            &AdvertisedCatalogSet::default(),
        )?;
        let mut event = resolution
            .decisions
            .iter()
            .find(|decision| decision.role == AgentRole::Worker)
            .context("worker decision")?
            .clone();
        let mut input = event.provenance.normalized_input.clone();
        // `zulu-expiring` resets soon and sorts after `alpha-fresh` in normalized
        // pool order, so a runtime-only lookup would return the wrong pool.
        let pools = managed_pools(&[
            managed_usage("alpha-fresh", 3_000, Some(9_500), false),
            managed_usage("zulu-expiring", 3_000, Some(500), false),
        ])?;
        apply_managed_account_pools(&mut input.pools, "codex", pools)?;
        let decision = selection::select(&input)?;
        let winner = decision
            .choice
            .as_ref()
            .and_then(|choice| choice.candidate.account_id.clone());
        assert_eq!(winner.as_deref(), Some("zulu-expiring"));
        let first_codex_pool = decision
            .normalized_input
            .pools
            .iter()
            .find(|pool| pool.runtime == "codex")
            .context("first normalized codex pool")?;
        assert_eq!(first_codex_pool.account_id.as_deref(), Some("alpha-fresh"));
        event.provenance = decision;
        for pool in &mut event.provenance.normalized_input.pools {
            if pool.runtime == "codex" {
                let account = pool.account_id.clone().context("account id")?;
                pool.pool_reference = Some(serde_json::from_value(json!({
                    "runtime": "codex", "account": account, "window": "none"
                }))?);
                pool.pool_kind = Some(serde_json::from_value(json!("subscription_included"))?);
                pool.exhaustion_behavior = Some(serde_json::from_value(json!("fail_closed"))?);
                pool.observation_source = Some(serde_json::from_value(json!("local_observed"))?);
            }
        }
        let entry = ledger_entry_for_event(
            "supervisor-gate",
            AgentRole::Worker,
            Some(&event),
            None,
            SupervisorRuntime::Codex,
            &plan,
        );
        let evidence = entry.quota_evidence.context("quota evidence")?;
        assert_eq!(evidence.account_id.as_deref(), Some("zulu-expiring"));
        assert_eq!(evidence.reset_remaining_basis_points, Some(500));
        let instance = serde_json::to_value(&evidence)?;
        let tracked: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../schemas/supervisor-final-report-v1.schema.json"
        ))?;
        let schema = &tracked["properties"]["role_economics_profile"]["properties"]["execution"]
            ["properties"]["assignment_selection_ledger"]["items"]["properties"]["quota_evidence"];
        assert!(schema.is_object(), "quota_evidence schema path moved");
        assert!(
            crate::supervise::schema_artifacts::selection_schema_tests::schema_accepts_instance(
                schema, &instance
            )
        );
        Ok(())
    }

    #[test]
    fn exhausted_sibling_account_is_skipped_not_merely_ranked_low() -> Result<()> {
        let _fixture_policy = bind_fixture_routing_policy()?;
        let mut input = baseline_codex_input()?;
        let mut pools = managed_pools(&[
            // Even a soon-to-reset exhausted account must never win.
            managed_usage("drained", 10_000, Some(100), true),
            managed_usage("steady", 8_500, Some(9_000), false),
        ])?;
        close_exhausted_account_pools(&mut pools);
        let drained = pools
            .iter()
            .find(|pool| pool.account_id.as_deref() == Some("drained"))
            .context("drained pool")?;
        assert!(!drained.admission_open);
        apply_managed_account_pools(&mut input.pools, "codex", pools)?;
        assert_eq!(select_account(&input)?.as_deref(), Some("steady"));

        // When every account is exhausted nothing is admitted.
        let mut all_drained = baseline_codex_input()?;
        let mut pools = managed_pools(&[
            managed_usage("drained", 10_000, None, true),
            managed_usage("spent", 10_000, None, true),
        ])?;
        close_exhausted_account_pools(&mut pools);
        apply_managed_account_pools(&mut all_drained.pools, "codex", pools)?;
        let decision = selection::select(&all_drained)?;
        assert!(decision.choice.is_none());
        Ok(())
    }

    #[test]
    fn pinned_policy_restricts_selection_to_the_pinned_account() -> Result<()> {
        let _fixture_policy = bind_fixture_routing_policy()?;
        let observed = vec![
            managed_usage("pinned", 9_000, Some(9_000), false),
            managed_usage("better", 1_000, Some(200), false),
        ];

        // Auto: the sibling with imminent expiring surplus wins.
        let auto = accounts_for_selection_policy(
            observed.clone(),
            |usage| usage.account_id.as_str(),
            AccountPolicyScope::Auto,
        )?;
        let mut auto_input = baseline_codex_input()?;
        apply_managed_account_pools(&mut auto_input.pools, "codex", managed_pools(&auto)?)?;
        assert_eq!(select_account(&auto_input)?.as_deref(), Some("better"));

        // Pinned: only the pinned account is observed, so the better sibling can
        // never be chosen. A lone account keeps the legacy unnamed pool.
        let pinned = accounts_for_selection_policy(
            observed.clone(),
            |usage| usage.account_id.as_str(),
            AccountPolicyScope::Pinned("pinned"),
        )?;
        assert_eq!(pinned.len(), 1);
        assert_eq!(pinned[0].account_id, "pinned");
        let mut pinned_input = baseline_codex_input()?;
        apply_managed_account_pools(&mut pinned_input.pools, "codex", managed_pools(&pinned)?)?;
        assert_eq!(select_account(&pinned_input)?, None);

        // A pin that matches no observed account refuses instead of falling back.
        assert!(accounts_for_selection_policy(
            observed,
            |usage| usage.account_id.as_str(),
            AccountPolicyScope::Pinned("ghost"),
        )
        .is_err());
        Ok(())
    }

    #[test]
    fn zero_or_single_account_keeps_the_legacy_unnamed_pool() -> Result<()> {
        let _fixture_policy = bind_fixture_routing_policy()?;
        let baseline = baseline_codex_input()?;
        let legacy_pool = baseline
            .pools
            .iter()
            .find(|pool| pool.runtime == "codex")
            .context("legacy pool")?
            .clone();
        assert_eq!(legacy_pool.account_id, None);

        // No registered accounts: the ambient pool is untouched.
        let mut none = baseline.clone();
        apply_managed_account_pools(&mut none.pools, "codex", Vec::new())?;
        assert_eq!(none.pools, baseline.pools);
        assert_eq!(select_account(&none)?, None);

        // One account stays unnamed, so single-account wire forms are unchanged.
        let mut single = baseline.clone();
        apply_managed_account_pools(
            &mut single.pools,
            "codex",
            managed_pools(&[managed_usage("only", 2_000, Some(9_000), false)])?,
        )?;
        let pool = single
            .pools
            .iter()
            .find(|pool| pool.runtime == "codex")
            .context("single pool")?;
        assert_eq!(pool.account_id, None);
        assert_eq!(single.pools.len(), baseline.pools.len());
        assert_eq!(select_account(&single)?, None);
        let wire = serde_json::to_value(pool)?;
        assert!(wire.get("account_id").is_none());
        Ok(())
    }

    #[test]
    fn duplicate_runtime_account_pairs_are_refused_but_siblings_are_not() -> Result<()> {
        let _fixture_policy = bind_fixture_routing_policy()?;
        let mut pools = baseline_codex_input()?.pools;
        let duplicated = managed_pools(&[
            managed_usage("work", 1_000, None, false),
            managed_usage("work", 2_000, None, false),
        ])?;
        let error = apply_managed_account_pools(&mut pools, "codex", duplicated)
            .expect_err("a repeated (runtime, account) pair must fail closed");
        assert!(error.to_string().contains("repeats a runtime account"));

        let mut unnamed = managed_pools(&[managed_usage("work", 1_000, None, false)])?;
        unnamed[0].account_id = None;
        assert!(apply_managed_account_pools(&mut pools, "codex", unnamed).is_err());
        let mut wrong_runtime = managed_pools(&[managed_usage("work", 1_000, None, false)])?;
        wrong_runtime[0].runtime = "claude-code".to_string();
        assert!(apply_managed_account_pools(&mut pools, "codex", wrong_runtime).is_err());
        assert!(managed_account_pool(
            "codex",
            &test_admission(),
            &managed_usage(" padded", 0, None, false)
        )
        .is_err());
        assert!(managed_account_pool(
            "codex",
            &test_admission(),
            &managed_usage("work", 10_001, None, false)
        )
        .is_err());
        Ok(())
    }

    #[test]
    fn merging_sibling_pools_keeps_each_account_and_drops_stale_unnamed_pools() -> Result<()> {
        let _fixture_policy = bind_fixture_routing_policy()?;
        let mut combined = baseline_codex_input()?.pools;
        assert!(combined
            .iter()
            .any(|pool| pool.runtime == "codex" && pool.account_id.is_none()));
        merge_account_pools(
            &mut combined,
            managed_pools(&[managed_usage("work", 1_000, None, false)])?,
        );
        merge_account_pools(
            &mut combined,
            managed_pools(&[managed_usage("personal", 2_000, None, false)])?,
        );
        let mut accounts: Vec<_> = combined
            .iter()
            .filter(|pool| pool.runtime == "codex")
            .map(|pool| pool.account_id.clone())
            .collect();
        accounts.sort();
        assert_eq!(
            accounts,
            vec![Some("personal".to_string()), Some("work".to_string())]
        );
        // Re-observing an account replaces its pool rather than duplicating it.
        merge_account_pools(
            &mut combined,
            managed_pools(&[managed_usage("work", 5_000, None, false)])?,
        );
        let work: Vec<_> = combined
            .iter()
            .filter(|pool| pool.account_id.as_deref() == Some("work"))
            .collect();
        assert_eq!(work.len(), 1);
        assert_eq!(work[0].pool_pressure_basis_points, 5_000);
        Ok(())
    }

    #[test]
    fn sibling_account_catalogs_union_their_model_menus() -> Result<()> {
        let _fixture_policy = bind_fixture_routing_policy()?;
        let base = baseline_codex_input()?;
        let mut first = base
            .catalogs
            .iter()
            .find(|catalog| catalog.runtime == "codex")
            .context("codex catalog")?
            .clone();
        let mut second = first.clone();
        let extra = first.models.pop().context("a model to split")?;
        second.models = vec![extra.clone()];
        let kept = first.models.len();
        let mut catalogs = Vec::new();
        union_runtime_catalogs(&mut catalogs, [first]);
        union_runtime_catalogs(&mut catalogs, [second]);
        assert_eq!(catalogs.len(), 1, "one catalog per runtime");
        assert_eq!(catalogs[0].models.len(), kept + 1);
        assert!(catalogs[0]
            .models
            .iter()
            .any(|model| model.model == extra.model));
        Ok(())
    }

    #[test]
    fn runtime_reselection_returns_matching_executable_runtime_binding() -> Result<()> {
        let _fixture_policy = bind_fixture_routing_policy()?;
        let frozen = crate::selection::routing_policy::current_routing_policy()
            .context("runtime reselection fixture policy")?;
        let catalog = codex_catalog()?;
        let mut plan = test_plan();
        let resolution = initialize_supervisor_selection(
            &mut plan,
            SupervisorRuntime::Codex,
            &catalog,
            &test_admission(),
            &advertised_with_cursor(captured_cursor_observation()?),
        )?;
        let mut state = resolution
            .automatic_state
            .context("automatic runtime-switch replay state")?;
        let initial_policy_receipt = state
            .decisions
            .get(&AgentRole::Worker)
            .and_then(|decision| decision.routing_policy.as_ref())
            .context("initial worker frozen-policy receipt")?
            .clone();
        assert_eq!(initial_policy_receipt.frozen, frozen);
        let previous = state
            .decisions
            .get(&AgentRole::Worker)
            .and_then(|decision| decision.choice.as_ref())
            .context("initial worker choice")?
            .candidate
            .clone();
        assert_eq!(previous.runtime, "codex");
        let codex_pool = state
            .decisions
            .get_mut(&AgentRole::Worker)
            .context("worker replay state")?
            .normalized_input
            .pools
            .iter_mut()
            .find(|pool| pool.runtime == "codex")
            .context("Codex replay pool")?;
        codex_pool.pool_pressure_basis_points = 10_000;
        codex_pool.marginal_cost_microunits = 3_000_000;

        let reselection = reselect_roles_from_supplied_catalog_snapshot(
            &mut state,
            SupervisorRuntime::Codex,
            &catalog,
            &[AgentRole::Worker],
            1,
            BudgetSignal::Continue,
            &[],
        )?;
        let choice = reselection.decisions[0]
            .1
            .choice
            .as_ref()
            .context("runtime-switch worker choice")?;

        assert_eq!(
            reselection.decisions[0]
                .1
                .normalized_input
                .signals
                .previous_choice
                .as_ref(),
            Some(&previous)
        );
        assert_eq!(
            choice.switch_transition,
            selection::ContextSwitchTransition::RuntimeChange
        );
        assert_eq!(choice.reason, selection::ChoiceReason::LoadedRoutingPolicy);
        assert_eq!(
            reselection.decisions[0].1.routing_policy.as_ref(),
            Some(&initial_policy_receipt),
            "runtime replay must preserve the exact frozen policy, role, and assessed task features"
        );
        assert_eq!(choice.candidate.runtime, "cursor");
        let previous_score = reselection.decisions[0]
            .1
            .candidate_set
            .iter()
            .find(|evaluation| evaluation.candidate == previous)
            .and_then(|evaluation| evaluation.score.as_ref())
            .context("pressured previous runtime score")?;
        let selected_score = reselection.decisions[0]
            .1
            .candidate_set
            .iter()
            .find(|evaluation| evaluation.candidate == choice.candidate)
            .and_then(|evaluation| evaluation.score.as_ref())
            .context("selected runtime-switch score")?;
        assert!(previous_score.marginal_cost_microunits > 0);
        assert!(
            selected_score.total_score_microunits < previous_score.total_score_microunits,
            "bounded Codex pool cost must make the runtime switch cheaper"
        );
        assert_eq!(
            reselection.runtime_overrides.get(&AgentRole::Worker),
            Some(&SupervisorRuntime::Cursor)
        );
        assert_eq!(
            reselection
                .overrides
                .get(&AgentRole::Worker)
                .and_then(|selection| selection.model.as_deref()),
            Some(choice.candidate.model.as_str())
        );
        Ok(())
    }

    #[test]
    fn withdrawn_cursor_catalog_removes_composer_candidates() -> Result<()> {
        let _fixture_policy = bind_fixture_routing_policy()?;
        let catalog = codex_catalog()?;
        let mut plan = test_plan();
        let resolution = initialize_supervisor_selection(
            &mut plan,
            SupervisorRuntime::Codex,
            &catalog,
            &test_admission(),
            &advertised_with_cursor(withdrawn_cursor_observation()?),
        )?;
        let worker = resolution
            .decisions
            .iter()
            .find(|decision| decision.role == AgentRole::Worker)
            .context("worker decision")?;
        assert!(worker.provenance.candidate_set.iter().all(|evaluation| {
            evaluation.candidate.runtime != "cursor"
                || !evaluation.candidate.model.starts_with("composer-2.5")
        }));
        Ok(())
    }

    #[test]
    fn composer_stays_fail_closed_for_judgment_roles_under_codex_pressure() -> Result<()> {
        let _fixture_policy = bind_fixture_routing_policy()?;
        let catalog = codex_catalog()?;
        let mut plan = test_plan();
        let resolution = initialize_supervisor_selection(
            &mut plan,
            SupervisorRuntime::Codex,
            &catalog,
            &test_admission(),
            &advertised_with_cursor(captured_cursor_observation()?),
        )?;
        for role in [
            AgentRole::Supervisor,
            AgentRole::Auditor,
            AgentRole::GateClassifier,
            AgentRole::ChildOrchestrator,
        ] {
            let decision = resolution
                .decisions
                .iter()
                .find(|decision| decision.role == role)
                .with_context(|| format!("{} decision", role.as_str()))?;
            let mut pressured = decision.provenance.normalized_input.clone();
            if let Some(pool) = pressured
                .pools
                .iter_mut()
                .find(|pool| pool.runtime == "codex")
            {
                pool.pool_pressure_basis_points = 10_000;
            }
            let pressured = selection::select(&pressured)?;
            if let Some(choice) = &pressured.choice {
                assert_ne!(choice.candidate.runtime, "cursor", "{}", role.as_str());
                assert!(!choice.candidate.model.starts_with("composer-2.5"));
            }
        }
        Ok(())
    }

    #[test]
    fn supervisor_launch_catalogs_stay_empty_under_cargo_test() -> Result<()> {
        let catalogs = advertised_catalogs_for_launch(Path::new("/workspace"))?;
        assert_eq!(catalogs, AdvertisedCatalogSet::empty());
        Ok(())
    }

    #[test]
    fn cursor_optional_catalog_classifier_accepts_unavailability_not_integrity_failures() {
        assert!(cursor_catalog_optional_unavailability(&anyhow!(
            "Cursor catalog binary 'cursor-agent' is missing"
        )));
        assert!(cursor_catalog_optional_unavailability(&anyhow!(
            "Cursor runtime model catalog command failed with exit status Some(7)"
        )));
        assert!(cursor_catalog_optional_unavailability(&anyhow!(
            "Cursor runtime model catalog command timed out"
        )));
        assert!(!cursor_catalog_optional_unavailability(&anyhow!(
            "Cursor runtime model catalog has an invalid header"
        )));
        assert!(!cursor_catalog_optional_unavailability(&anyhow!(
            "Cursor runtime model catalog side-effect confinement was not verified"
        )));
    }

    #[test]
    fn optional_cursor_gap_becomes_unavailable_catalog_and_ledger_evidence() -> Result<()> {
        let _fixture_policy = bind_fixture_routing_policy()?;
        let catalog = codex_catalog()?;
        let advertised = advertised_with_cursor_gap("cursor-agent was not found");
        let mut plan = test_plan();
        plan.assignments = vec![worker_assignment()];

        let resolution = initialize_supervisor_selection(
            &mut plan,
            SupervisorRuntime::Codex,
            &catalog,
            &test_admission(),
            &advertised,
        )?;
        let worker = resolution
            .decisions
            .iter()
            .find(|decision| decision.role == AgentRole::Worker)
            .context("worker decision")?;
        let cursor_revision = worker
            .provenance
            .catalog_revisions
            .iter()
            .find(|revision| revision.runtime == "cursor")
            .context("Cursor unavailable catalog revision")?;
        assert!(cursor_revision
            .revision
            .starts_with("cursor-unavailable-sha256:"));
        assert_eq!(
            cursor_revision.advertised_at,
            CAPTURED_CURSOR_AT_UNIX_MILLIS.to_string()
        );
        assert!(worker.provenance.candidate_set.iter().any(|candidate| {
            candidate.candidate.runtime == "cursor"
                && candidate
                    .ineligibility_reasons
                    .iter()
                    .any(|reason| reason.code == selection::IneligibilityCode::CatalogUnavailable)
        }));
        for role in [AgentRole::GateClassifier, AgentRole::Auditor] {
            let judgment = resolution
                .decisions
                .iter()
                .find(|decision| decision.role == role)
                .with_context(|| format!("{} decision", role.as_str()))?;
            assert!(judgment
                .provenance
                .candidate_set
                .iter()
                .all(|candidate| candidate.candidate.runtime != "cursor"));
        }

        let ledger = build_assignment_selection_ledger(
            &plan,
            &resolution.decisions,
            SupervisorRuntime::Codex,
        );
        let worker_entry = ledger
            .iter()
            .find(|entry| entry.role == AgentRole::Worker)
            .context("worker ledger entry")?;
        assert!(worker_entry
            .evidence_gap
            .as_deref()
            .is_some_and(|gap| gap.contains(&cursor_revision.revision)));
        for role in [AgentRole::GateClassifier, AgentRole::Auditor] {
            let judgment_entry = ledger
                .iter()
                .find(|entry| entry.role == role)
                .with_context(|| format!("{} ledger entry", role.as_str()))?;
            assert!(judgment_entry
                .evidence_gap
                .as_deref()
                .is_some_and(|gap| gap.contains(&cursor_revision.revision)));
        }
        Ok(())
    }

    #[test]
    fn selected_cursor_runtime_fails_preflight_on_catalog_gap() -> Result<()> {
        let _fixture_policy = bind_fixture_routing_policy()?;
        let advertised = advertised_with_cursor_gap("catalog output was malformed");
        let mut plan = test_plan();
        let resolution = initialize_supervisor_selection(
            &mut plan,
            SupervisorRuntime::Cursor,
            &RuntimeModelCatalog::OperatorDeclared,
            &test_admission(),
            &advertised,
        )?;

        assert!(resolution.decisions.is_empty());
        assert!(plan.role_models.is_empty());
        let failure = resolution
            .selection_preflight_failure
            .context("Cursor catalog preflight failure")?;
        assert_eq!(
            failure.kind,
            SupervisorSelectionPreflightFailureKind::FailClosed
        );
        assert!(failure.message.contains(
            "selected Cursor runtime requires a verified runtime-advertised model catalog"
        ));
        assert!(failure.message.contains("catalog output was malformed"));
        Ok(())
    }

    #[test]
    fn selected_cursor_runtime_fails_preflight_when_catalog_is_missing_without_gap() -> Result<()> {
        let _fixture_policy = bind_fixture_routing_policy()?;
        let mut plan = test_plan();
        let resolution = initialize_supervisor_selection(
            &mut plan,
            SupervisorRuntime::Cursor,
            &RuntimeModelCatalog::OperatorDeclared,
            &test_admission(),
            &AdvertisedCatalogSet::empty(),
        )?;

        assert!(resolution.decisions.is_empty());
        assert!(plan.role_models.is_empty());
        let failure = resolution
            .selection_preflight_failure
            .context("missing Cursor catalog preflight failure")?;
        assert_eq!(
            failure.kind,
            SupervisorSelectionPreflightFailureKind::FailClosed
        );
        assert!(failure.message.contains(
            "verified Cursor runtime model catalog observation is missing without recorded failure evidence"
        ));
        Ok(())
    }

    #[test]
    fn selected_cursor_uses_one_runtime_advertised_primary_catalog() -> Result<()> {
        let advertised = advertised_with_cursor(captured_cursor_observation()?);
        let priors = selection::built_in_prior_dataset()?;
        let catalogs = constructed_selection_catalogs(
            AgentRole::Worker,
            SupervisorRuntime::Cursor,
            &RuntimeModelCatalog::OperatorDeclared,
            &advertised,
            &task_profile_for_role(AgentRole::Worker),
            &priors,
            None,
        )?;

        assert_eq!(catalogs.len(), 1);
        assert_eq!(catalogs[0].runtime, "cursor");
        assert!(catalogs[0]
            .revision
            .starts_with("cursor-advertised-sha256:"));
        assert!(catalogs[0]
            .models
            .iter()
            .any(|model| model.model == "composer-2.5"));
        Ok(())
    }

    #[test]
    fn selected_grok_uses_one_availability_only_advertised_primary_catalog() -> Result<()> {
        let advertised = advertised_with_grok(discover_grok_observation(CAPTURED_GROK_CATALOG)?);
        let priors = selector_priors_with_terminal_worker_economics()?;
        let catalogs = constructed_selection_catalogs(
            AgentRole::Worker,
            SupervisorRuntime::Grok,
            &RuntimeModelCatalog::OperatorDeclared,
            &advertised,
            &task_profile_for_role(AgentRole::Worker),
            &priors,
            None,
        )?;

        assert_eq!(catalogs.len(), 1);
        assert_eq!(catalogs[0].runtime, "grok");
        assert!(catalogs[0]
            .models
            .iter()
            .all(|model| model.access.is_none()));
        assert!(catalogs[0].revision.starts_with("grok-advertised-sha256:"));
        assert!(catalogs[0]
            .revision
            .ends_with(";auth=not_asserted_by_catalog"));
        assert!(catalogs[0]
            .models
            .iter()
            .any(|model| model.model == "grok-4.6"));
        Ok(())
    }

    #[test]
    fn advertised_grok_47_requires_task_provided_evidence_for_explicit_selection() -> Result<()> {
        let _fixture_policy = bind_fixture_routing_policy()?;
        let observation = discover_grok_observation(CAPTURED_GROK_47_CATALOG)?;
        assert!(observation.catalog().contains("grok-4.7"));
        assert!(observation.catalog().contains("grok-4.7-build-fast"));

        let production_priors = selector_priors_with_terminal_worker_economics()?;
        let task = task_profile_for_role(AgentRole::Worker);
        let production_catalogs = constructed_selection_catalogs(
            AgentRole::Worker,
            SupervisorRuntime::Grok,
            &RuntimeModelCatalog::OperatorDeclared,
            &advertised_with_grok(observation.clone()),
            &task,
            &production_priors,
            None,
        )?;
        assert!(production_catalogs[0]
            .models
            .iter()
            .all(|model| model.model != "grok-4.7"));

        let mut task_priors = production_priors.clone();
        let mut task_prior = production_priors
            .models
            .iter()
            .find(|prior| prior.runtime == "grok" && prior.model == "grok-4.6")
            .cloned()
            .context("test fixture requires the existing Grok terminal-worker prior shape")?;
        task_prior.model = "grok-4.7".to_string();
        task_prior.source_id = "test-only-grok-4.7-task-evidence".to_string();
        task_prior.prior_scope =
            "test-only task-provided admissible Grok 4.7 selector evidence".to_string();
        task_prior.limitations = vec![
            "synthetic test evidence only; not production quality, price, benchmark, or default evidence"
                .to_string(),
        ];
        task_prior.one_shot_environment_fallbacks.clear();
        task_priors.revision = format!("{}+test-grok-4.7", task_priors.revision);
        task_priors.models.push(task_prior);

        let advertised = advertised_with_grok(observation);
        let mut input = selection_input_for_role(SelectionInputForRoleArgs {
            role: AgentRole::Worker,
            runtime: SupervisorRuntime::Grok,
            catalog: &RuntimeModelCatalog::OperatorDeclared,
            advertised: &advertised,
            admission: &test_admission(),
            resolved_objective_profile: &default_resolved_profile(),
            quota_context: None,
            quota_ledger: None,
            account_observation: None,
            signals: DynamicSignals {
                retry_count: 0,
                budget_signal: BudgetSignal::Continue,
                previous_choice: None,
                prior_failed_choices: Vec::new(),
                previous_catalog_digest: None,
                environment_rejections: Vec::new(),
                review_author_runtime: None,
                accepted_task_cost_context: None,
                accepted_task_cost_observations: Vec::new(),
            },
            debug_override: Some(DebugOverride {
                candidate: CandidateKey {
                    account_id: None,
                    runtime: "grok".to_string(),
                    model: "grok-4.7".to_string(),
                    effort: SelectorEffort::Xhigh,
                },
                requested_by: "test-only-task-evidence".to_string(),
                reason: "prove exact explicit selection without adding production priors"
                    .to_string(),
            }),
            history: None,
        })?;
        input.catalogs = constructed_selection_catalogs(
            AgentRole::Worker,
            SupervisorRuntime::Grok,
            &RuntimeModelCatalog::OperatorDeclared,
            &advertised,
            &task,
            &task_priors,
            None,
        )?;
        input.priors = task_priors;
        input.operational_observations = Some(live_operational_observations(&input));

        assert!(input.catalogs[0]
            .models
            .iter()
            .any(|model| model.model == "grok-4.7"));
        assert!(input.catalogs[0]
            .models
            .iter()
            .all(|model| model.model != "grok-4.7-build-fast"));
        let decision = selection::select(&input)?;
        let choice = decision.choice.context("explicit Grok 4.7 selection")?;
        assert_eq!(choice.candidate.runtime, "grok");
        assert_eq!(choice.candidate.model, "grok-4.7");
        assert_eq!(choice.candidate.effort, SelectorEffort::Xhigh);
        assert_eq!(choice.reason, selection::ChoiceReason::DebugOverride);
        Ok(())
    }

    #[test]
    fn genuinely_duplicated_grok_catalog_input_still_fails_closed() -> Result<()> {
        let _fixture_policy = bind_fixture_routing_policy()?;
        let advertised = advertised_with_grok(discover_grok_observation(CAPTURED_GROK_CATALOG)?);
        let resolved = default_resolved_profile();
        let mut input = selection_input_for_role(SelectionInputForRoleArgs {
            role: AgentRole::Worker,
            runtime: SupervisorRuntime::Grok,
            catalog: &RuntimeModelCatalog::OperatorDeclared,
            advertised: &advertised,
            admission: &test_admission(),
            resolved_objective_profile: &resolved,
            quota_context: None,
            quota_ledger: None,
            account_observation: None,
            signals: DynamicSignals {
                retry_count: 0,
                budget_signal: BudgetSignal::Continue,
                previous_choice: None,
                prior_failed_choices: Vec::new(),
                previous_catalog_digest: None,
                environment_rejections: Vec::new(),
                review_author_runtime: None,
                accepted_task_cost_context: None,
                accepted_task_cost_observations: Vec::new(),
            },
            debug_override: None,
            history: None,
        })?;
        input.catalogs.push(input.catalogs[0].clone());

        let error = selection::select(&input).expect_err("duplicate runtime must fail closed");
        assert_eq!(
            error.to_string(),
            "invalid selection input: runtime catalogs contain a duplicate runtime"
        );
        Ok(())
    }

    #[test]
    fn cursor_catalog_gap_detail_is_utf8_safe_and_bounded() {
        let detail = "界".repeat(CURSOR_CATALOG_EVIDENCE_GAP_MAX_BYTES);
        let bounded = bounded_cursor_catalog_gap_detail(&detail);
        assert!(bounded.len() <= CURSOR_CATALOG_EVIDENCE_GAP_MAX_BYTES);
        assert!(bounded.chars().all(|character| character == '界'));
    }

    #[test]
    fn cursor_catalog_program_resolution_returns_canonical_files() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let program = temp.path().join("cursor-agent");
        std::fs::write(&program, b"test executable fixture")?;
        let search_path = std::env::join_paths([temp.path()])?;
        let expected = std::fs::canonicalize(&program)?;

        assert_eq!(
            resolve_cursor_catalog_program(Path::new("cursor-agent"), Some(&search_path))?,
            expected
        );
        assert_eq!(
            resolve_cursor_catalog_program(&program, None)?,
            std::fs::canonicalize(&program)?
        );
        assert!(resolve_cursor_catalog_program(Path::new(""), Some(&search_path)).is_err());
        assert!(
            resolve_cursor_catalog_program(Path::new("missing-cursor"), Some(&search_path))
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn cursor_catalog_environment_preserves_screened_path_passthrough() -> Result<()> {
        let host_path = std::env::var("PATH").context("test PATH must be Unicode")?;
        let spec = crate::runtime_adapter::cursor::CursorCatalogCommandSpec::new("/workspace")
            .with_screened_env_passthrough("PATH")?;
        let environment = cursor_catalog_process_environment(&spec);

        assert_eq!(environment.get("PATH"), Some(&host_path));
        assert_eq!(environment.get("NO_COLOR").map(String::as_str), Some("1"));
        assert_eq!(environment.get("TERM").map(String::as_str), Some("dumb"));
        Ok(())
    }

    #[test]
    fn cursor_catalog_env_loading_ignores_unconfigured_and_non_unicode_values() -> Result<()> {
        let base = crate::runtime_adapter::cursor::CursorCatalogCommandSpec::new("/workspace");
        assert_eq!(
            apply_cursor_catalog_env_setting(base.clone(), Err(std::env::VarError::NotPresent),)?,
            base
        );
        assert_eq!(
            apply_cursor_catalog_env_setting(
                base.clone(),
                Err(std::env::VarError::NotUnicode(std::ffi::OsString::from(
                    "opaque non-Unicode environment value",
                ))),
            )?,
            base
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn cursor_catalog_program_resolution_canonicalizes_symlinks() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let target = temp.path().join("cursor-agent-real");
        let link = temp.path().join("cursor-agent-link");
        std::fs::write(&target, b"test executable fixture")?;
        std::os::unix::fs::symlink(&target, &link)?;

        assert_eq!(
            resolve_cursor_catalog_program(&link, None)?,
            std::fs::canonicalize(&target)?
        );
        Ok(())
    }

    #[test]
    fn hermetic_cursor_fixture_path_advertises_composer_without_live_cli() -> Result<()> {
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/runtime_adapter/cursor/captured-minimal-20260820.txt");
        let catalogs = observe_cursor_catalog_from_fixture(&fixture)?;
        let observation = catalogs.cursor.context("fixture Cursor observation")?;
        assert!(observation.catalog().contains("composer-2.5"));
        assert!(observation.catalog().contains("composer-2.5-fast"));
        let missing = observe_cursor_catalog_from_fixture(Path::new(
            "/tmp/mars-missing-cursor-catalog-fixture.txt",
        ))
        .expect_err("missing fixture must fail closed");
        assert!(
            format!("{missing:#}").contains("failed to read hermetic Cursor catalog fixture"),
            "{missing:#}"
        );
        Ok(())
    }

    #[test]
    fn live_grok_catalog_bridge_observes_the_default_catalog_hermetically() -> Result<()> {
        let runner = FakeGrokRunner::successful(CAPTURED_GROK_CATALOG);
        let observation = observe_optional_live_grok_catalog(
            &runner,
            Path::new("/workspace"),
            CAPTURED_CURSOR_AT_UNIX_MILLIS,
            None,
        )?
        .context("installed Grok catalog observation")?;

        assert!(observation.catalog().contains("grok-4.6"));
        assert_eq!(
            observation.observed_at_unix_millis(),
            CAPTURED_CURSOR_AT_UNIX_MILLIS
        );
        let specs = runner.observed_specs.borrow();
        assert_eq!(specs.len(), 1);
        assert_eq!(
            specs[0].program(),
            Path::new(crate::runtime_adapter::grok::default_grok_executable())
        );
        assert!(specs[0].program().is_absolute());
        assert_eq!(
            specs[0].args(),
            &[
                std::ffi::OsString::from("--no-auto-update"),
                std::ffi::OsString::from("models"),
            ]
        );
        assert_eq!(specs[0].current_dir(), Path::new("/workspace"));
        Ok(())
    }

    #[test]
    fn live_grok_catalog_bridge_applies_the_explicit_program_override() -> Result<()> {
        let runner = FakeGrokRunner::successful(CAPTURED_GROK_CATALOG);
        let program = std::ffi::OsStr::new("/opt/mars/bin/grok-pinned");
        let observation = observe_optional_live_grok_catalog(
            &runner,
            Path::new("/workspace"),
            CAPTURED_CURSOR_AT_UNIX_MILLIS,
            Some(program),
        )?
        .context("overridden Grok catalog observation")?;

        assert!(observation.catalog().contains("grok-4.6"));
        let specs = runner.observed_specs.borrow();
        assert_eq!(specs.len(), 1);
        assert_eq!(specs[0].program(), Path::new(program));
        Ok(())
    }

    #[test]
    fn live_grok_catalog_bridge_refuses_a_relative_explicit_program_without_running_it() {
        let runner = FakeGrokRunner::successful(CAPTURED_GROK_CATALOG);
        let error = observe_optional_live_grok_catalog(
            &runner,
            Path::new("/workspace"),
            CAPTURED_CURSOR_AT_UNIX_MILLIS,
            Some(std::ffi::OsStr::new("relative/grok")),
        )
        .expect_err("a relative MARS_GROK_BIN must fail closed");

        let message = format!("{error:#}");
        assert!(
            message.contains("MARS_GROK_BIN must be an absolute path"),
            "{message}"
        );
        assert!(message.contains("ambient PATH"), "{message}");
        assert!(runner.observed_specs.borrow().is_empty());
    }

    #[test]
    fn live_grok_catalog_bridge_only_omits_an_unconfigured_missing_binary() -> Result<()> {
        assert_eq!(
            observe_optional_live_grok_catalog(
                &MissingGrokRunner,
                Path::new("/workspace"),
                CAPTURED_CURSOR_AT_UNIX_MILLIS,
                None,
            )?,
            None
        );

        let error = observe_optional_live_grok_catalog(
            &MissingGrokRunner,
            Path::new("/workspace"),
            CAPTURED_CURSOR_AT_UNIX_MILLIS,
            Some(std::ffi::OsStr::new("/configured/grok")),
        )
        .expect_err("an explicit missing Grok binary must fail closed");
        assert!(
            format!("{error:#}").contains("live Grok catalog observation failed closed"),
            "{error:#}"
        );
        Ok(())
    }

    #[test]
    fn live_grok_catalog_bridge_omits_implicit_missing_or_unavailable_authentication() -> Result<()>
    {
        for message in [
            "Grok authentication source auth.json is missing",
            "Grok authentication source auth.json is unavailable",
        ] {
            assert_eq!(
                observe_optional_live_grok_catalog(
                    &UnavailableGrokRunner(message),
                    Path::new("/workspace"),
                    CAPTURED_CURSOR_AT_UNIX_MILLIS,
                    None,
                )?,
                None
            );
        }
        Ok(())
    }

    #[test]
    fn live_grok_catalog_bridge_omits_an_implicit_unauthenticated_invalid_header() -> Result<()> {
        let runner = FakeGrokRunner::successful(b"You are not logged in.\n");
        assert_eq!(
            observe_optional_live_grok_catalog(
                &runner,
                Path::new("/workspace"),
                CAPTURED_CURSOR_AT_UNIX_MILLIS,
                None,
            )?,
            None
        );
        assert_eq!(runner.observed_specs.borrow().len(), 1);
        Ok(())
    }

    #[test]
    fn live_grok_catalog_bridge_fails_closed_for_explicit_unauthenticated_invalid_header() {
        let error = observe_optional_live_grok_catalog(
            &FakeGrokRunner::successful(b"You are not logged in.\n"),
            Path::new("/workspace"),
            CAPTURED_CURSOR_AT_UNIX_MILLIS,
            Some(std::ffi::OsStr::new("/configured/grok")),
        )
        .expect_err("an explicit unauthenticated Grok listing must fail closed");

        let message = format!("{error:#}");
        assert!(
            message.contains("live Grok catalog observation failed closed"),
            "{message}"
        );
        assert!(
            message.contains("Grok runtime model catalog has an invalid header"),
            "{message}"
        );
    }

    #[test]
    fn live_grok_catalog_bridge_accepts_misleading_banner_without_authentication_gate() -> Result<()>
    {
        const PAYLOAD: &[u8] = b"You are not authenticated.\n\nDefault model: grok-4.7\n\nAvailable models:\n  * grok-4.7 (default)\n  - grok-4.7-build-fast\n  - grok-4.6\n  - grok-4.5\n";
        for program in [None, Some(std::ffi::OsStr::new("/configured/grok"))] {
            let runner = FakeGrokRunner::successful(PAYLOAD);
            let observed = observe_optional_live_grok_catalog(
                &runner,
                Path::new("/workspace"),
                CAPTURED_CURSOR_AT_UNIX_MILLIS,
                program,
            )?
            .context("observed model availability")?;
            assert!(observed.catalog().contains("grok-4.6"));
            assert_eq!(
                observed.authentication_evidence(),
                "not_asserted_by_catalog"
            );
            assert_eq!(runner.observed_specs.borrow().len(), 1);
        }
        Ok(())
    }

    #[test]
    fn live_grok_catalog_bridge_fails_closed_for_suspicious_implicit_credentials() {
        for suspicious in [
            "Grok authentication source auth.json is not a regular file",
            "Grok authentication source auth.json identity changed",
        ] {
            let error = observe_optional_live_grok_catalog(
                &UnavailableGrokRunner(suspicious),
                Path::new("/workspace"),
                CAPTURED_CURSOR_AT_UNIX_MILLIS,
                None,
            )
            .expect_err("suspicious Grok credential state must fail closed");

            let message = format!("{error:#}");
            assert!(
                message.contains("live Grok catalog observation failed closed"),
                "{message}"
            );
            assert!(message.contains(suspicious), "{message}");
        }
    }

    #[test]
    fn live_grok_46_xhigh_is_selected_by_recorded_worker_economics() -> Result<()> {
        let _fixture_policy = bind_fixture_routing_policy()?;
        let (_temp, repo) = crate::supervise::tests::injected_repository();
        let priors = selection::built_in_prior_dataset()?;
        let mut codex_models: Vec<_> = priors
            .models
            .into_iter()
            .filter(|prior| prior.runtime == runtime_name(SupervisorRuntime::Codex))
            .collect();
        for model in &mut codex_models {
            model.source_id = "synthetic-codex-costlier-than-grok".to_string();
            for row in &mut model.class_fit {
                row.execution_cost_microunits = 120_000;
            }
        }
        let published_on = codex_models
            .iter()
            .map(|model| model.observed_on.clone())
            .chain(std::iter::once(priors.published_on.clone()))
            .max()
            .unwrap_or(priors.published_on);
        std::fs::write(
            repo.join("codex-costlier-priors.json"),
            serde_json::to_vec(&json!({
                "schema_version": 1,
                "dataset_id": "grok-worker-economics-fixture",
                "revision": format!("{}+grok-worker-economics", priors.revision),
                "published_on": published_on,
                "models": codex_models,
                "capability_policy": default_model_capability_policy(),
            }))?,
        )?;
        let _codex_priors = super::super::prior_input::bind_operator_prior_data(
            &repo,
            "codex-costlier-priors.json",
        )?;
        let catalog = codex_catalog()?;
        let observation = discover_grok_observation(CAPTURED_GROK_CATALOG)?;
        let mut plan = test_plan();
        let resolution = initialize_supervisor_selection(
            &mut plan,
            SupervisorRuntime::Codex,
            &catalog,
            &test_admission(),
            &advertised_with_grok(observation),
        )?;
        let worker = resolution
            .decisions
            .iter()
            .find(|decision| decision.role == AgentRole::Worker)
            .context("worker decision")?;
        assert_eq!(worker.primary_cause, SupervisorSelectionEventCause::Initial);
        assert_eq!(
            worker.provenance.resolved_objective_profile.source,
            crate::objective_profile::ObjectiveProfileSource::BuiltIn
        );
        assert_eq!(
            worker.provenance.resolved_objective_profile.profile.id,
            crate::objective_profile::DEFAULT_OBJECTIVE_PROFILE_ID
        );
        worker
            .provenance
            .resolved_objective_profile
            .profile
            .validate()?;
        let choice = worker.provenance.choice.as_ref().context("worker choice")?;
        assert_eq!(
            choice.candidate.runtime,
            crate::optimizer::test_terminal_worker::RUNTIME
        );
        assert_eq!(
            choice.candidate.model,
            crate::optimizer::test_terminal_worker::MODEL
        );
        assert_eq!(choice.candidate.effort, SelectorEffort::Xhigh);
        assert_eq!(choice.reason, selection::ChoiceReason::LoadedRoutingPolicy);
        let evaluation = worker
            .provenance
            .candidate_set
            .iter()
            .find(|evaluation| evaluation.candidate == choice.candidate)
            .context("selected worker evaluation")?;
        assert!(evaluation.eligible);
        assert_eq!(
            evaluation.prior_source_id.as_deref(),
            Some(crate::optimizer::test_terminal_worker::EVIDENCE_SOURCE_ID)
        );
        let selected_score = evaluation.score.as_ref().context("selected worker score")?;
        assert_eq!(selected_score.posterior_quality_basis_points, 9_560);
        assert_eq!(
            selected_score.expected_total_cost_per_accepted_task_microunits,
            87_552
        );
        assert_eq!(
            choice.total_score_microunits,
            selected_score.total_score_microunits
        );
        let runner_up = worker
            .provenance
            .runner_up_scores
            .first()
            .context("worker runner-up score")?;
        assert_eq!(runner_up.rank, 2);
        assert_ne!(runner_up.candidate, choice.candidate);
        assert!(runner_up.total_score_microunits > choice.total_score_microunits);
        assert!(worker.provenance.candidate_set.iter().all(|candidate| {
            !candidate.eligible
                || candidate.candidate == choice.candidate
                || candidate.score.as_ref().is_some_and(|score| {
                    score.total_score_microunits > selected_score.total_score_microunits
                })
        }));
        assert!(worker
            .provenance
            .normalized_input
            .catalogs
            .iter()
            .any(|runtime_catalog| {
                runtime_catalog.runtime == crate::optimizer::test_terminal_worker::RUNTIME
                    && runtime_catalog
                        .revision
                        .starts_with("grok-advertised-sha256:")
                    && runtime_catalog.models.iter().any(|model| {
                        model.model == crate::optimizer::test_terminal_worker::MODEL
                            && model.supported_efforts == [SelectorEffort::Xhigh]
                    })
            }));
        assert_eq!(
            plan.role_models
                .get(&AgentRole::Worker)
                .and_then(|selection| selection.reasoning_effort.as_deref()),
            Some("xhigh")
        );
        assert!(matches!(
            plan.role_models[&AgentRole::Worker].unavailable_model_fallback,
            UnavailableModelFallback::FailClosed
        ));
        Ok(())
    }

    #[test]
    fn unavailable_grok_46_falls_back_to_scored_codex_with_honest_membership() -> Result<()> {
        let _fixture_policy = bind_fixture_routing_policy()?;
        let catalog = codex_catalog()?;
        let withdrawn =
            discover_grok_observation(&grok_listing("grok-4.5", &["  * grok-4.5 (default)"]))?;
        let mut plan = test_plan();
        let resolution = initialize_supervisor_selection(
            &mut plan,
            SupervisorRuntime::Codex,
            &catalog,
            &test_admission(),
            &advertised_with_grok(withdrawn),
        )?;
        let worker = resolution
            .decisions
            .iter()
            .find(|decision| decision.role == AgentRole::Worker)
            .context("worker decision")?;
        assert!(worker.provenance.candidate_set.iter().all(|evaluation| {
            evaluation.candidate.model != crate::optimizer::test_terminal_worker::MODEL
        }));
        let choice = worker
            .provenance
            .choice
            .as_ref()
            .context("fallback worker choice")?;
        assert_eq!(choice.candidate.runtime, "codex");
        assert_eq!(choice.reason, selection::ChoiceReason::LoadedRoutingPolicy);
        assert!(worker
            .provenance
            .normalized_input
            .catalogs
            .iter()
            .find(|runtime_catalog| runtime_catalog.runtime == "grok")
            .is_some_and(|runtime_catalog| runtime_catalog.models.is_empty()));
        Ok(())
    }

    #[test]
    fn production_empty_seed_evidence_injects_no_synthetic_prior_row() -> Result<()> {
        use crate::optimizer::test_terminal_worker as terminal;
        let document = crate::optimizer::seed_evidence::load_production_seed_evidence()?;
        assert!(document.observations.is_empty());
        assert!(
            crate::optimizer::objective::terminal_worker_routing_economics_from_document(
                &document,
                &terminal::identity(),
            )?
            .is_none()
        );
        // Fixture evidence still derives a row, proving the absence above is
        // due to the empty production baseline and not a broken derivation.
        assert!(terminal::routing_economics()?.is_some());
        Ok(())
    }

    #[test]
    fn grok_worker_economics_never_grant_delegating_or_judgment_authority() -> Result<()> {
        let _fixture_policy = bind_fixture_routing_policy()?;
        let priors = selector_priors_with_terminal_worker_economics()?;
        for authority in [
            AuthorityRole::Delegating,
            AuthorityRole::ReviewAuditor,
            AuthorityRole::GitPublication,
        ] {
            assert!(matches!(
                priors.measured_authority_eligibility(
                    crate::optimizer::test_terminal_worker::MODEL,
                    authority,
                ),
                selection::MeasuredAuthorityEligibility::Ineligible { .. }
            ));
        }

        let catalog = codex_catalog()?;
        let observation = discover_grok_observation(CAPTURED_GROK_CATALOG)?;
        let mut plan = test_plan();
        let resolution = initialize_supervisor_selection(
            &mut plan,
            SupervisorRuntime::Codex,
            &catalog,
            &test_admission(),
            &advertised_with_grok(observation),
        )?;
        for role in [
            AgentRole::Supervisor,
            AgentRole::ChildOrchestrator,
            AgentRole::Auditor,
            AgentRole::GateClassifier,
        ] {
            let decision = resolution
                .decisions
                .iter()
                .find(|decision| decision.role == role)
                .with_context(|| format!("{} decision", role.as_str()))?;
            assert_eq!(
                decision
                    .provenance
                    .choice
                    .as_ref()
                    .with_context(|| format!("{} choice", role.as_str()))?
                    .candidate
                    .runtime,
                "codex",
                "{}",
                role.as_str()
            );
            assert!(decision.provenance.candidate_set.iter().all(|evaluation| {
                evaluation.candidate.model != crate::optimizer::test_terminal_worker::MODEL
                    || !evaluation.eligible
            }));
        }
        Ok(())
    }

    #[test]
    fn explicit_worker_override_wins_over_live_grok_worker_economics() -> Result<()> {
        let _fixture_policy = bind_fixture_routing_policy()?;
        let catalog = codex_catalog()?;
        let observation = discover_grok_observation(CAPTURED_GROK_CATALOG)?;
        let requested = codex_prior_for(|prior| {
            prior.class_fit.iter().any(|class_fit| {
                class_fit.task_class == AUTOMATIC_SELECTION_TASK_CLASS
                    && class_fit.effort == SelectorEffort::High
            })
        })?;
        let mut plan = test_plan();
        plan.role_models.insert(
            AgentRole::Worker,
            role_selection(requested.model.clone(), Some("high")),
        );
        let resolution = initialize_supervisor_selection(
            &mut plan,
            SupervisorRuntime::Codex,
            &catalog,
            &test_admission(),
            &advertised_with_grok(observation),
        )?;
        let worker = resolution
            .decisions
            .iter()
            .find(|decision| decision.role == AgentRole::Worker)
            .context("worker decision")?;
        let choice = worker
            .provenance
            .choice
            .as_ref()
            .context("worker override choice")?;
        assert_eq!(choice.candidate.runtime, "codex");
        assert_eq!(choice.candidate.model, requested.model);
        assert_eq!(choice.candidate.effort, SelectorEffort::High);
        assert_eq!(choice.reason, selection::ChoiceReason::DebugOverride);
        assert!(matches!(
            worker
                .provenance
                .debug_override
                .as_ref()
                .context("worker debug override provenance")?
                .disposition,
            selection::DebugOverrideDisposition::Applied
        ));
        Ok(())
    }

    #[test]
    fn injected_grok_catalog_joins_without_hardcoded_slug_lists() -> Result<()> {
        let _fixture_policy = bind_fixture_routing_policy()?;
        use crate::runtime_adapter::grok::{
            inject_grok_advertised_catalog, GrokModelCatalog, GrokModelCatalogEntry,
        };
        let catalog = codex_catalog()?;
        let priors = selection::built_in_prior_dataset()?;
        let grok_prior = priors
            .models
            .iter()
            .find(|prior| prior.runtime == "grok")
            .context("built-in Grok prior")?;
        let observation = inject_grok_advertised_catalog(
            GrokModelCatalog::from_injected_entries([GrokModelCatalogEntry::new(
                grok_prior.model.clone(),
                "Injected Grok Worker",
            )?])?,
            Some(CAPTURED_CURSOR_AT_UNIX_MILLIS),
            b"opaque-injected-grok-payload",
        )?;
        let mut plan = test_plan();
        let resolution = initialize_supervisor_selection(
            &mut plan,
            SupervisorRuntime::Codex,
            &catalog,
            &test_admission(),
            &AdvertisedCatalogSet {
                grok: Some(observation),
                ..AdvertisedCatalogSet::default()
            },
        )?;
        let worker = resolution
            .decisions
            .iter()
            .find(|decision| decision.role == AgentRole::Worker)
            .context("worker decision")?;
        assert!(worker.provenance.candidate_set.iter().any(|evaluation| {
            evaluation.candidate.runtime == "grok"
                && evaluation.candidate.model == grok_prior.model
                && evaluation.eligible
        }));

        let withdrawn = inject_grok_advertised_catalog(
            GrokModelCatalog::from_injected_entries([GrokModelCatalogEntry::new(
                "worker-stable",
                "Worker Stable",
            )?])?,
            Some(CAPTURED_CURSOR_AT_UNIX_MILLIS + 1),
            b"withdrawn-injected-grok-payload",
        )?;
        let mut withdrawn_plan = test_plan();
        let withdrawn_resolution = initialize_supervisor_selection(
            &mut withdrawn_plan,
            SupervisorRuntime::Codex,
            &catalog,
            &test_admission(),
            &AdvertisedCatalogSet {
                grok: Some(withdrawn),
                ..AdvertisedCatalogSet::default()
            },
        )?;
        let withdrawn_worker = withdrawn_resolution
            .decisions
            .iter()
            .find(|decision| decision.role == AgentRole::Worker)
            .context("withdrawn worker decision")?;
        assert!(withdrawn_worker
            .provenance
            .candidate_set
            .iter()
            .all(|evaluation| evaluation.candidate.model != grok_prior.model));
        Ok(())
    }

    #[test]
    fn observed_grok_catalog_joins_and_withdrawal_removes_membership() -> Result<()> {
        let _fixture_policy = bind_fixture_routing_policy()?;
        let catalog = codex_catalog()?;
        let priors = selection::built_in_prior_dataset()?;
        let grok_prior = priors
            .models
            .iter()
            .find(|prior| prior.runtime == "grok")
            .context("built-in Grok prior")?;
        let observed = discover_grok_observation(&grok_listing(
            &grok_prior.model,
            &[&format!("  * {} (default)", grok_prior.model)],
        ))?;
        assert!(observed.catalog().contains(&grok_prior.model));

        let mut plan = test_plan();
        let resolution = initialize_supervisor_selection(
            &mut plan,
            SupervisorRuntime::Codex,
            &catalog,
            &test_admission(),
            &advertised_with_grok(observed),
        )?;
        let worker = resolution
            .decisions
            .iter()
            .find(|decision| decision.role == AgentRole::Worker)
            .context("worker decision")?;
        assert!(worker.provenance.candidate_set.iter().any(|evaluation| {
            evaluation.candidate.runtime == "grok"
                && evaluation.candidate.model == grok_prior.model
                && evaluation.eligible
        }));
        assert!(worker
            .provenance
            .normalized_input
            .catalogs
            .iter()
            .any(|runtime_catalog| runtime_catalog
                .revision
                .starts_with("grok-advertised-sha256:")));

        let withdrawn = discover_grok_observation(&grok_listing(
            "worker-stable",
            &["  * worker-stable (default)"],
        ))?;
        assert!(!withdrawn.catalog().contains(&grok_prior.model));
        let mut withdrawn_plan = test_plan();
        let withdrawn_resolution = initialize_supervisor_selection(
            &mut withdrawn_plan,
            SupervisorRuntime::Codex,
            &catalog,
            &test_admission(),
            &advertised_with_grok(withdrawn),
        )?;
        let withdrawn_worker = withdrawn_resolution
            .decisions
            .iter()
            .find(|decision| decision.role == AgentRole::Worker)
            .context("withdrawn worker decision")?;
        assert!(withdrawn_worker
            .provenance
            .candidate_set
            .iter()
            .all(|evaluation| evaluation.candidate.model != grok_prior.model));
        Ok(())
    }

    #[test]
    fn codex_only_goal_selection_and_retry_reject_advertised_grok_without_weakening_policy(
    ) -> Result<()> {
        let _policy = bind_fixture_routing_policy()?;
        let (_temporary, repo) = super::super::tests::injected_repository();
        let primary = repo.join("codex-bin");
        std::fs::write(&primary, b"fixture executable")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&primary, std::fs::Permissions::from_mode(0o700))?;
        }
        let catalog = codex_catalog()?;
        let advertised = advertised_with_grok(discover_grok_observation(&grok_listing(
            "grok-4.6",
            &["  * grok-4.6 (default)"],
        ))?);
        let goal = "Update `README.md`: append one final line that reads exactly `Hello from MARS`. Do not change any other file.";
        let session = crate::planning::task_planning_session_with_test_inventory(
            &repo,
            "",
            goal,
            vec![PathBuf::from("README.md")],
        )?;
        let original = super::super::plan_api::supervisor_plan_from_task_planning_session_in_repo(
            &repo, goal, "", &session,
        )?;
        let mut automatic = original.clone();
        let unrestricted = initialize_supervisor_selection(
            &mut automatic,
            SupervisorRuntime::Codex,
            &catalog,
            &test_admission(),
            &advertised,
        )?;
        assert!(unrestricted
            .decisions
            .iter()
            .filter(|decision| decision.role == AgentRole::Worker)
            .any(|decision| decision
                .provenance
                .candidate_set
                .iter()
                .any(|candidate| candidate.candidate.runtime == "grok" && candidate.eligible)));
        let _binding = super::super::runtime_executables::bind_new(
            &repo,
            &RunId::new("codex-only-selection")?,
            SupervisorRuntime::Codex,
            &primary,
            &[],
        )?;
        let mut constrained = original;
        let resolution = initialize_supervisor_selection(
            &mut constrained,
            SupervisorRuntime::Codex,
            &catalog,
            &test_admission(),
            &advertised,
        )?;
        assert!(resolution.selection_preflight_failure.is_none());
        for decision in &resolution.decisions {
            assert_eq!(
                decision
                    .provenance
                    .choice
                    .as_ref()
                    .context("selected Codex role")?
                    .candidate
                    .runtime,
                "codex"
            );
            assert!(decision
                .provenance
                .candidate_set
                .iter()
                .filter(|candidate| candidate.candidate.runtime == "grok")
                .all(|candidate| !candidate.eligible));
        }
        let mut state = resolution
            .automatic_state
            .context("automatic replay state")?;
        let retry = reselect_roles_from_supplied_catalog_snapshot(
            &mut state,
            SupervisorRuntime::Codex,
            &catalog,
            &[AgentRole::Worker],
            1,
            BudgetSignal::Continue,
            &[],
        )?;
        assert_eq!(
            retry.runtime_overrides.get(&AgentRole::Worker),
            Some(&SupervisorRuntime::Codex)
        );
        assert!(retry.decisions.iter().all(|(_, decision)| decision
            .choice
            .as_ref()
            .is_some_and(|choice| choice.candidate.runtime == "codex")));
        Ok(())
    }

    #[test]
    fn documented_mixed_plan_selects_with_its_own_replayable_assessment() -> Result<()> {
        let (_temporary, repo) = super::super::tests::injected_repository();
        let source = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/examples/supervise/mixed-codex-grok-plan.json"
        ));
        let mut loaded = super::super::plan_api::parse_supervisor_plan_with_consultant_in_repo(
            source,
            Some(&repo),
        )?;
        let frozen = loaded
            .plan_metadata
            .resolved_routing_policy
            .clone()
            .context("documented policy")?;
        assert_eq!(
            frozen,
            crate::selection::routing_policy::load_routing_policy(&repo)?
        );
        let assessment = loaded
            .plan_metadata
            .task_routing_assessment
            .as_ref()
            .context("documented assessment")?;
        let assignment = &loaded.plan.assignments[0];
        let proposal = serde_json::from_value(json!({
            "fragments": [{"id": "readme-append", "text": loaded.plan.task}],
            "assignments": [{"id": assignment.id, "task": assignment.task,
                "fragment_ids": ["readme-append"], "assigned_paths": assignment.assigned_paths,
                "semantic_symbols": [], "semantic_modules": [], "decision_dependencies": []}],
            "diagnostics": {"degraded": false, "notes": []},
            "disjointness": {"disjoint": true, "conflicts": []}
        }))?;
        assert_eq!(
            *assessment,
            super::super::assess_task_routing(&loaded.plan.task, &proposal, &frozen)?
        );
        let _policy = crate::selection::routing_policy::bind_routing_policy(Some(frozen.clone()))?;
        let catalog = codex_catalog()?;
        let advertised = advertised_with_grok(discover_grok_observation(&grok_listing(
            "grok-4.6",
            &["  * grok-4.6 (default)"],
        ))?);
        // Use the production entry point and the shipped metadata, never the
        // fixture wrapper that synthesizes an assessment for selector unit tests.
        let resolution = super::initialize_supervisor_selection_with_assessment(
            &mut loaded.plan,
            SupervisorRuntime::Codex,
            &catalog,
            &test_admission(),
            &advertised,
            Some(&default_resolved_profile()),
            SupervisorQuotaSelectionInput::default(),
            None,
            &[],
            Some(assessment),
        )?;
        assert!(resolution.selection_preflight_failure.is_none());
        assert!(resolution
            .decisions
            .iter()
            .any(|event| event.role == AgentRole::Supervisor));
        for event in &resolution.decisions {
            let candidate = &event
                .provenance
                .choice
                .as_ref()
                .context("selected documented role")?
                .candidate;
            if event.role == AgentRole::Worker {
                assert_eq!(candidate.runtime, "grok");
                assert_eq!(candidate.model, "grok-4.6");
                assert_eq!(candidate.effort, selector_effort_from_str("xhigh").unwrap());
            } else {
                assert_eq!(candidate.runtime, "codex");
                assert_eq!(candidate.model, "gpt-6.1-sol");
                assert_eq!(candidate.effort, SelectorEffort::Xhigh);
            }
            assert_eq!(event.provenance.normalized_task.risk, RiskLevel::Low);
            assert_eq!(
                event
                    .provenance
                    .routing_policy
                    .as_ref()
                    .context("policy receipt")?
                    .frozen,
                frozen
            );
        }
        let mut missing: serde_json::Value = serde_json::from_str(source)?;
        missing
            .as_object_mut()
            .unwrap()
            .remove("task_routing_assessment");
        let mut unassessed = super::super::plan_api::parse_supervisor_plan_with_consultant_in_repo(
            &serde_json::to_string(&missing)?,
            Some(&repo),
        )?;
        let error = super::initialize_supervisor_selection_with_assessment(
            &mut unassessed.plan,
            SupervisorRuntime::Codex,
            &catalog,
            &test_admission(),
            &advertised,
            Some(&default_resolved_profile()),
            SupervisorQuotaSelectionInput::default(),
            None,
            &[],
            unassessed.plan_metadata.task_routing_assessment.as_ref(),
        )
        .expect_err("missing documented assessment must still fail closed");
        assert!(error.to_string().contains("task.risk must be known"));
        for pointer in ["/task", "/task_routing_assessment/declared_input_sha256"] {
            let mut stale: serde_json::Value = serde_json::from_str(source)?;
            *stale.pointer_mut(pointer).unwrap() = json!("changed");
            assert!(
                super::super::plan_api::parse_supervisor_plan_with_consultant_in_repo(
                    &serde_json::to_string(&stale)?,
                    Some(&repo),
                )
                .is_err()
            );
        }
        Ok(())
    }

    #[test]
    fn codex_primary_applies_explicit_worker_override_on_authored_grok_runtime() -> Result<()> {
        let _fixture_policy = bind_fixture_routing_policy()?;
        // The built-in Grok prior is fixture evidence for catalog membership.
        // It is not a qualification claim for any specific production model.
        let catalog = codex_catalog()?;
        let priors = selection::built_in_prior_dataset()?;
        let grok_prior = priors
            .models
            .iter()
            .find(|prior| prior.runtime == "grok")
            .context("built-in Grok prior")?;
        let observed = discover_grok_observation(&grok_listing(
            &grok_prior.model,
            &[&format!("  * {} (default)", grok_prior.model)],
        ))?;
        let advertised = advertised_with_grok(observed);
        let mut automatic = test_plan();
        let automatic_resolution = initialize_supervisor_selection(
            &mut automatic,
            SupervisorRuntime::Codex,
            &catalog,
            &test_admission(),
            &advertised,
        )?;
        let automatic_worker = automatic_resolution
            .decisions
            .iter()
            .find(|decision| decision.role == AgentRole::Worker)
            .context("automatic worker decision")?;
        let candidate = automatic_worker
            .provenance
            .candidate_set
            .iter()
            .find(|evaluation| evaluation.candidate.runtime == "grok" && evaluation.eligible)
            .context("eligible grok worker candidate")?
            .candidate
            .clone();

        let mut plan = test_plan();
        let mut worker_assignment = child_assignment("worker-a");
        worker_assignment.role = AgentRole::Worker;
        worker_assignment.runtime = Some(SupervisorRuntime::Grok);
        plan.assignments = vec![worker_assignment];
        plan.role_models.insert(
            AgentRole::Worker,
            role_selection(
                candidate.model.clone(),
                Some(selector_effort_as_str(candidate.effort)),
            ),
        );
        let resolution = initialize_supervisor_selection(
            &mut plan,
            SupervisorRuntime::Codex,
            &catalog,
            &test_admission(),
            &advertised.clone(),
        )?;

        assert!(resolution.selection_preflight_failure.is_none());
        let worker = resolution
            .decisions
            .iter()
            .find(|decision| decision.role == AgentRole::Worker)
            .context("worker debug decision")?;
        let debug_override = worker
            .provenance
            .debug_override
            .as_ref()
            .context("worker debug override provenance")?;
        assert_eq!(debug_override.request.candidate.runtime, "grok");
        assert!(matches!(
            debug_override.disposition,
            selection::DebugOverrideDisposition::Applied
        ));
        let choice = worker
            .provenance
            .choice
            .as_ref()
            .context("worker override choice")?;
        assert_eq!(choice.candidate.runtime, "grok");
        bind_selected_assignment_runtimes(&mut plan, &resolution.decisions)?;
        assert_eq!(plan.assignments[0].runtime, Some(SupervisorRuntime::Grok));
        Ok(())
    }

    #[test]
    fn observed_grok_catalog_stays_fail_closed_for_judgment_roles() -> Result<()> {
        let _fixture_policy = bind_fixture_routing_policy()?;
        let catalog = codex_catalog()?;
        let priors = selection::built_in_prior_dataset()?;
        let grok_prior = priors
            .models
            .iter()
            .find(|prior| prior.runtime == "grok")
            .context("built-in Grok prior")?;
        let observation = discover_grok_observation(&grok_listing(
            &grok_prior.model,
            &[&format!("  * {} (default)", grok_prior.model)],
        ))?;
        let mut plan = test_plan();
        let resolution = initialize_supervisor_selection(
            &mut plan,
            SupervisorRuntime::Codex,
            &catalog,
            &test_admission(),
            &advertised_with_grok(observation),
        )?;
        for role in [
            AgentRole::Supervisor,
            AgentRole::Auditor,
            AgentRole::GateClassifier,
            AgentRole::ChildOrchestrator,
        ] {
            let decision = resolution
                .decisions
                .iter()
                .find(|decision| decision.role == role)
                .with_context(|| format!("{} decision", role.as_str()))?;
            let mut pressured = decision.provenance.normalized_input.clone();
            if let Some(pool) = pressured
                .pools
                .iter_mut()
                .find(|pool| pool.runtime == "codex")
            {
                pool.pool_pressure_basis_points = 10_000;
            }
            let pressured = selection::select(&pressured)?;
            if let Some(choice) = &pressured.choice {
                assert_ne!(choice.candidate.runtime, "grok", "{}", role.as_str());
                assert_ne!(
                    choice.candidate.model,
                    grok_prior.model,
                    "{}",
                    role.as_str()
                );
            }
        }
        Ok(())
    }

    #[test]
    fn selected_runtime_is_stamped_onto_the_assignment() -> Result<()> {
        let _fixture_policy = bind_fixture_routing_policy()?;
        let catalog = codex_catalog()?;
        let mut plan = test_plan();
        plan.assignments = vec![worker_assignment()];
        let resolution = initialize_supervisor_selection(
            &mut plan,
            SupervisorRuntime::Codex,
            &catalog,
            &test_admission(),
            &advertised_with_cursor(captured_cursor_observation()?),
        )?;
        bind_selected_assignment_runtimes(&mut plan, &resolution.decisions)?;
        assert_eq!(
            plan.assignments[0].runtime,
            Some(runtime_from_name(
                &resolution
                    .decisions
                    .iter()
                    .find(|decision| decision.role == AgentRole::Worker)
                    .and_then(|decision| decision.provenance.choice.as_ref())
                    .context("worker choice")?
                    .candidate
                    .runtime
            )?)
        );
        Ok(())
    }

    #[test]
    fn live_observation_preserves_requested_and_unknown_runtime_attribution() -> Result<()> {
        reset_live_switch_cost_session();
        let record = record_supervisor_invocation_observation(LiveInvocationObservation {
            run_id: "observed-run",
            assignment_id: "worker-a",
            attempt: 1,
            role: AgentRole::Worker,
            runtime: SupervisorRuntime::Codex,
            model: Some("gpt-5.6-luna"),
            effort: Some("xhigh"),
            worktree_id: "worker-a",
            usage: None,
            duration_ms: Some(12_345),
            started_at_unix_millis: 1_000,
        })?;
        assert_eq!(
            record.requested_model.as_ref().map(RuntimeSlug::as_str),
            Some("gpt-5.6-luna")
        );
        assert_eq!(record.requested_effort, Some(CanonicalEffort::XHigh));
        assert_eq!(
            record.finished_at,
            Some(TimestampMillis::from_millis(13_345))
        );
        let json = serde_json::to_value(&record)?;
        for field in [
            "resolved_model",
            "resolved_effort",
            "session_id",
            "runtime_startup_micros",
        ] {
            assert!(json[field].is_null(), "{field} must remain unobserved");
        }
        record.validate_observation()?;
        assert!(
            record.validate().is_err(),
            "request is not complete attribution"
        );
        assert_eq!(live_switch_cost_artifact().invocations, vec![record]);
        let fitted = live_fitted_switch_estimate(TransitionClass::FreshSessionOrWorktree);
        assert_eq!(fitted.sample_count, 0);
        assert_eq!(
            fitted.provenance.runtime_startup.observation,
            crate::optimizer::resources::ObservationKind::Inferred
        );
        reset_live_switch_cost_session();
        Ok(())
    }

    #[test]
    fn live_observation_does_not_fill_missing_model_effort_or_duration() -> Result<()> {
        reset_live_switch_cost_session();
        for (model, effort, duration_ms) in [
            (None, None, None),
            (Some(" "), Some("future-effort"), Some(u64::MAX)),
        ] {
            let record = record_supervisor_invocation_observation(LiveInvocationObservation {
                run_id: "missing-run",
                assignment_id: "worker-a",
                attempt: 1,
                role: AgentRole::Worker,
                runtime: SupervisorRuntime::Codex,
                model,
                effort,
                worktree_id: "worker-a",
                usage: None,
                duration_ms,
                started_at_unix_millis: 1_000,
            })?;
            assert!(record.requested_model.is_none());
            assert!(record.requested_effort.is_none());
            assert!(record.finished_at.is_none());
            assert!(record.runtime_startup_micros.is_none());
            record.validate_observation()?;
        }
        reset_live_switch_cost_session();
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn complete_live_invocation(
        id: &str,
        backend: &str,
        model: &str,
        started: u64,
        input: Option<u64>,
        cached: Option<u64>,
        session: &str,
        worktree: &str,
    ) -> Result<InvocationRecord> {
        let started_at = TimestampMillis::from_millis(started);
        let mut record = InvocationRecord::new(
            PolicyId::new("live-policy").map_err(|error| anyhow!(error))?,
            CandidateId::new(id).map_err(|error| anyhow!(error))?,
            started_at,
            ResourceVector::new().snapshot(started_at),
        );
        record.finished_at = Some(TimestampMillis::from_millis(started.saturating_add(1)));
        record.optimization_run_id =
            Some(OptimizationRunId::new("live-run").map_err(|error| anyhow!(error))?);
        record.policy_execution_id =
            Some(PolicyExecutionId::new("live-exec").map_err(|error| anyhow!(error))?);
        record.invocation_id = Some(InvocationId::new(id).map_err(|error| anyhow!(error))?);
        record.root_decision_id =
            Some(DecisionId::new("live-decision").map_err(|error| anyhow!(error))?);
        record.backend = Some(BackendId::new(backend).map_err(|error| anyhow!(error))?);
        record.provider = Some(ProviderId::new("local").map_err(|error| anyhow!(error))?);
        record.requested_model = Some(RuntimeSlug::new(model).map_err(|error| anyhow!(error))?);
        record.resolved_model = Some(RuntimeSlug::new(model).map_err(|error| anyhow!(error))?);
        record.requested_effort = Some(CanonicalEffort::High);
        record.resolved_effort = Some(CanonicalEffort::High);
        record.session_id = Some(session.to_string());
        record.worktree_id = Some(worktree.to_string());
        record.input_tokens = input;
        record.cached_input_tokens = cached;
        record.runtime_startup_micros = Some(1_200);
        record.lost_checkpoint_cost_micros = Some(400);
        Ok(record)
    }

    #[test]
    fn live_invocation_refit_counts_each_observation_once() -> Result<()> {
        reset_live_switch_cost_session();
        let records = vec![
            complete_live_invocation(
                "first",
                "adapter-a",
                "model-a",
                1,
                Some(1_000),
                Some(800),
                "session-a",
                "worktree-a",
            )?,
            complete_live_invocation(
                "second",
                "adapter-a",
                "model-b",
                2,
                Some(900),
                Some(0),
                "session-a",
                "worktree-a",
            )?,
            complete_live_invocation(
                "third",
                "adapter-a",
                "model-c",
                3,
                Some(800),
                Some(0),
                "session-a",
                "worktree-a",
            )?,
        ];
        let mut once = SwitchCostModel::new();
        once.observe_invocations(&records);
        for record in records {
            record_live_invocation(record)?;
        }
        for class in [
            TransitionClass::FreshSessionOrWorktree,
            TransitionClass::ModelChangeSameRuntime,
        ] {
            assert_eq!(live_fitted_switch_estimate(class), once.estimate(class));
        }
        reset_live_switch_cost_session();
        Ok(())
    }

    #[test]
    fn live_invocations_fit_switch_cost_model_and_preserve_inferred_labels() -> Result<()> {
        reset_live_switch_cost_session();
        let cold = live_fitted_switch_estimate(TransitionClass::ModelChangeSameRuntime);
        assert_eq!(
            cold.status,
            crate::optimizer::switch_cost::SwitchEvidenceStatus::Inferred
        );
        assert_eq!(
            cold.observation,
            crate::optimizer::resources::ObservationKind::Inferred
        );
        assert_eq!(cold.sample_count, 0);
        assert!(cold.uncertainty_micros.lower < cold.total_cost_micros);
        assert!(cold.uncertainty_micros.upper > cold.total_cost_micros);

        let mut warm = complete_live_invocation(
            "warm",
            "adapter-a",
            "model-a",
            1,
            Some(1_000),
            Some(800),
            "session-a",
            "worktree-a",
        )?;
        warm.runtime_startup_micros = None;
        warm.lost_checkpoint_cost_micros = None;
        record_live_invocation(warm)?;
        let mut switched = complete_live_invocation(
            "swap",
            "adapter-a",
            "model-b",
            2,
            Some(900),
            Some(0),
            "session-a",
            "worktree-a",
        )?;
        switched.lost_checkpoint_cost_micros = None;
        record_live_invocation(switched)?;

        let fitted = live_fitted_switch_estimate(TransitionClass::ModelChangeSameRuntime);
        assert_ne!(
            fitted.status,
            crate::optimizer::switch_cost::SwitchEvidenceStatus::Inferred
        );
        assert!(fitted.sample_count > 0);
        assert_eq!(fitted.runtime_startup_micros, 1_200);
        assert_eq!(
            fitted.provenance.lost_checkpoint.observation,
            crate::optimizer::resources::ObservationKind::Inferred
        );
        assert_eq!(
            live_fitted_switch_estimate(TransitionClass::Continue).total_cost_micros,
            0
        );
        reset_live_switch_cost_session();
        Ok(())
    }

    #[test]
    fn live_online_router_persists_zero_continue_and_priced_switch_arms() -> Result<()> {
        let _fixture_policy = bind_fixture_routing_policy()?;
        reset_live_switch_cost_session();
        bind_live_router_config(SupervisorRouterConfig {
            hysteresis_margin_bp: 2_500,
            oscillation_alarm_threshold: 1,
        });
        record_live_invocation(complete_live_invocation(
            "warm",
            crate::optimizer::ids::BackendId::CODEX_CLI,
            "gpt-5.6-sol",
            1,
            Some(1_000),
            Some(800),
            "session-a",
            "worktree-a",
        )?)?;
        record_live_invocation(complete_live_invocation(
            "swap",
            crate::optimizer::ids::BackendId::CODEX_CLI,
            "gpt-5.6-luna",
            2,
            Some(900),
            Some(0),
            "session-a",
            "worktree-a",
        )?)?;

        let catalog = codex_catalog()?;
        let mut plan = test_plan();
        let frozen = default_resolved_profile();
        let resolution = initialize_supervisor_selection_with_profile(
            &mut plan,
            SupervisorRuntime::Codex,
            &catalog,
            &test_admission(),
            &AdvertisedCatalogSet::empty(),
            Some(&frozen),
        )?;
        let worker = resolution
            .decisions
            .iter()
            .find(|event| event.role == AgentRole::Worker)
            .context("worker decision")?;
        let mut input = worker.provenance.normalized_input.clone();
        let previous = crate::selection::CandidateKey {
            account_id: None,
            runtime: "codex".to_string(),
            model: "gpt-5.6-sol".to_string(),
            effort: crate::selection::ReasoningEffort::High,
        };
        input.signals.previous_choice = Some(previous);
        let continue_id = "codex:gpt-5.6-sol:high";
        let switch_id = "codex:gpt-5.6-luna:high";
        push_live_router_identity(continue_id);
        push_live_router_identity(switch_id);
        push_live_router_identity(continue_id);
        route_live_four_arm_comparison(&input)?;
        let snapshot = live_switch_cost_artifact();
        let comparison = snapshot
            .router_comparison
            .as_ref()
            .context("four-arm comparison")?;
        let continue_arm = comparison.continue_arm.as_ref().context("continue arm")?;
        assert_eq!(continue_arm.applied_switch_cost_micros, 0);
        let switch_arm = comparison.switch_arm.as_ref().context("switch arm")?;
        assert!(switch_arm.applied_switch_cost_micros > 0);
        assert_eq!(snapshot.router_config.hysteresis_margin_bp, 2_500);
        assert!(snapshot
            .oscillation_alarms
            .iter()
            .any(|alarm| alarm.alarmed && alarm.switch_hysteresis_margin_bp == 2_500));
        reset_live_switch_cost_session();
        Ok(())
    }

    #[test]
    fn frozen_resolved_profile_flows_through_selector_and_evaluation_without_drift() -> Result<()> {
        let _fixture_policy = bind_fixture_routing_policy()?;
        reset_live_switch_cost_session();
        let catalog = codex_catalog()?;
        let mut profile = crate::objective_profile::default_objective_profile();
        profile.id = "frozen-live-consumption-v1".to_string();
        profile.tradeoffs.monetary_cost_percent = 75;
        profile.tradeoffs.human_review_percent = 25;
        let frozen = ResolvedObjectiveProfile {
            profile: profile.binding()?,
            source: crate::objective_profile::ObjectiveProfileSource::RepositoryOverride,
        };
        let mut plan = test_plan();
        let resolution = initialize_supervisor_selection_with_profile(
            &mut plan,
            SupervisorRuntime::Codex,
            &catalog,
            &test_admission(),
            &AdvertisedCatalogSet::empty(),
            Some(&frozen),
        )?;
        assert!(resolution.decisions.iter().all(|event| {
            event.provenance.resolved_objective_profile == frozen
                && event.provenance.normalized_input.resolved_objective_profile == frozen
        }));

        let labelled_plan = serde_json::to_vec(&serde_json::json!({
            "version": 1,
            "evidence": {
                "kind": "provisional_deterministic_fake_only",
                "plan_basis": "hand_authored",
                "real_provider_executed": false,
                "observed_isolated_repository_state": false,
                "requirement_four_comparability": "not_established_deferred_to_phase_b",
                "eligible_for_production_economics": false,
                "eligible_to_justify_named_default": false,
                "eligible_for_production_or_default_decisions": false,
                "notice": crate::evaluation::PROVISIONAL_FAKE_EVIDENCE_NOTICE,
            },
            "task": "frozen profile live consumption",
            "assignments": []
        }))?;
        let digest = format!(
            "sha256:{}",
            crate::artifacts::state_auth::sha256_hex(&labelled_plan)
        );
        let model = |name: &str, effort: &str| RoleModelSelection {
            model: Some(name.to_string()),
            reasoning_effort: Some(effort.to_string()),
            unavailable_model_fallback: UnavailableModelFallback::FailClosed,
        };
        let manifest = crate::evaluation::EvaluationManifest {
            version: crate::evaluation::EVALUATION_MANIFEST_SCHEMA_VERSION,
            experiment_id: "wiring2-frozen-profile".to_string(),
            evidence: serde_json::from_value(serde_json::json!({
                "kind": "provisional_deterministic_fake_only",
                "plan_basis": "hand_authored",
                "real_provider_executed": false,
                "observed_isolated_repository_state": false,
                "requirement_four_comparability": "not_established_deferred_to_phase_b",
                "eligible_for_production_economics": false,
                "eligible_to_justify_named_default": false,
                "eligible_for_production_or_default_decisions": false,
                "notice": crate::evaluation::PROVISIONAL_FAKE_EVIDENCE_NOTICE,
            }))?,
            target: crate::evaluation::EvaluationTarget {
                spec_or_goal_id: "wiring2-frozen".to_string(),
                spec_or_goal_digest:
                    "sha256:4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e1bca75d84e1400c421b321"
                        .to_string(),
                hand_authored_plan_digest: digest,
            },
            repository_base_snapshot: "a".repeat(40),
            limits: crate::evaluation::EvaluationLimits {
                wall_time_seconds: 60,
                max_dispatches: 2,
            },
            held_out_validation: vec![
                crate::evaluation::HeldOutValidation {
                    id: "unit".to_string(),
                    command: vec!["true".to_string()],
                },
                crate::evaluation::HeldOutValidation {
                    id: "integration".to_string(),
                    command: vec!["true".to_string()],
                },
            ],
            repetitions: 1,
            profiles: vec![
                crate::evaluation::EvaluationProfile {
                    worker_runtime: None,
                    id: "mix-a".to_string(),
                    role_models: BTreeMap::from([
                        (AgentRole::ChildOrchestrator, model("frontier-v1", "high")),
                        (AgentRole::Worker, model("fast-v1", "medium")),
                    ]),
                },
                crate::evaluation::EvaluationProfile {
                    worker_runtime: None,
                    id: "mix-b".to_string(),
                    role_models: BTreeMap::from([
                        (AgentRole::ChildOrchestrator, model("frontier-v1", "high")),
                        (AgentRole::Worker, model("frontier-v1", "high")),
                    ]),
                },
            ],
            objective_profile: Some(frozen.clone()),
        };
        let results = crate::evaluation::run_evaluation(
            &manifest,
            &labelled_plan,
            crate::evaluation::EvaluationRunRequest {
                fake_seed: 7,
                ..crate::evaluation::EvaluationRunRequest::default()
            },
        )
        .map_err(|error| anyhow!("evaluation consumption: {error}"))?;
        match results.objective_scoring {
            crate::evaluation::EvaluationObjectiveEvidence::Scored(scoring) => {
                assert_eq!(scoring.applied_profile, frozen);
            }
            other => bail!("expected scored objective evidence, got {other:?}"),
        }
        reset_live_switch_cost_session();
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn test_account_binding(provider_id: &str) -> SelectedAccountBinding {
        SelectedAccountBinding {
            provider_id: provider_id.to_string(),
            account_id: "work".to_string(),
            account_incarnation: "0123456789abcdef0123456789abcdef".to_string(),
            selection_revision: 1,
        }
    }

    #[cfg(target_os = "linux")]
    fn account_observe_result(
        provider_id: &str,
        models: CategoryObservation<ModelsObservation>,
        quota: Option<CategoryObservation<QuotaObservation>>,
    ) -> AccountObserveResult {
        AccountObserveResult {
            binding: test_account_binding(provider_id),
            observed_at: "2026-09-19T00:00:00Z".to_string(),
            auth: None,
            models: Some(models),
            quota,
        }
    }

    #[cfg(target_os = "linux")]
    fn qualified_account_fixture(
        provider: &str,
        model: &str,
        effort: &str,
    ) -> AccountObserveResult {
        use coding_agent_manager_lib::account_authority::{
            ModelAccessBasis, ModelAccessOutcome, ModelCatalogProvenance, ModelCatalogSourceKind,
        };
        let mut observation = account_observe_result(
            provider,
            CategoryObservation::observed(ModelsObservation {
                provenance: None,
                models: vec![ObservedModel {
                    model_id: model.into(),
                    supported_efforts: Some(vec![effort.into()]),
                    default_effort: None,
                    access: ModelAccessOutcome::Available,
                }],
            }),
            None,
        );
        observation
            .models
            .as_mut()
            .unwrap()
            .content
            .as_mut()
            .unwrap()
            .provenance = Some(ModelCatalogProvenance {
            source_kind: ModelCatalogSourceKind::AuthenticatedCatalog,
            fetched_at: Some(observation.observed_at.clone()),
            client_version: None,
            stale: false,
            principal_binding: Some(observation.binding.clone()),
            access_basis: Some(ModelAccessBasis::ConfirmedModelEntitlement),
        });
        observation
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn local_auth_codex_with_other_account_keeps_eligible_catalog_on_retry() -> Result<()> {
        use crate::account_authority::authority_socket_config::CamAuthoritySocketTestGuard;

        let _socket = CamAuthoritySocketTestGuard::install(None);
        let _policy = bind_fixture_routing_policy()?;
        let accounts = vec![(
            SupervisorRuntime::Grok,
            qualified_account_fixture("grok-cli", "unrelated-account-model", "high"),
        )];
        let catalog = codex_catalog()?;
        let mut plan = test_plan();
        let resolution = initialize_supervisor_selection_with_accounts(
            &mut plan,
            SupervisorRuntime::Codex,
            &catalog,
            &test_admission(),
            &AdvertisedCatalogSet::empty(),
            Some(&default_resolved_profile()),
            SupervisorQuotaSelectionInput::default(),
            None,
            &accounts,
        )?;
        assert!(resolution.selection_preflight_failure.is_none());
        for event in &resolution.decisions {
            let input = &event.provenance.normalized_input;
            assert_eq!(input.catalogs.len(), 1);
            assert_eq!(input.catalogs[0].runtime, "codex");
            assert!(input.catalogs[0].models.iter().any(|model| model.available));
            assert_eq!(
                event.provenance.choice.as_ref().unwrap().candidate.runtime,
                "codex"
            );
            assert!(input.quota_source.is_none());
            assert!(input
                .operational_observations
                .as_ref()
                .unwrap()
                .quota
                .is_none());
            assert!(input.pools[0].observation_source.is_none());
            assert!(input.pools[0].admission_provenance.contains(
                "external account quota and marginal-price observations were unavailable"
            ));
        }
        let mut state = resolution.automatic_state.context("local-auth state")?;
        assert!(state.account_observations.is_empty());
        assert!(state.account_observation.is_none());
        let replay = reselect_roles_from_supplied_catalog_snapshot(
            &mut state,
            SupervisorRuntime::Codex,
            &catalog,
            &[AgentRole::Worker],
            1,
            BudgetSignal::Continue,
            &[],
        )?;
        assert_eq!(
            replay.runtime_overrides[&AgentRole::Worker],
            SupervisorRuntime::Codex
        );
        assert_eq!(
            replay.decisions[0].1.normalized_input.catalogs[0].runtime,
            "codex"
        );
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn configured_cam_codex_without_primary_account_refuses_catalog_fallback() -> Result<()> {
        use crate::account_authority::authority_socket_config::CamAuthoritySocketTestGuard;

        let root = tempfile::tempdir()?;
        let socket = root.path().join("missing-authority.sock");
        let _socket = CamAuthoritySocketTestGuard::install(Some(socket.as_os_str()));
        let _policy = bind_fixture_routing_policy()?;
        let accounts = [(
            SupervisorRuntime::Grok,
            qualified_account_fixture("grok-cli", "unrelated-account-model", "high"),
        )];
        let catalog = codex_catalog()?;
        for observations in [&accounts[..], &[]] {
            let error = initialize_supervisor_selection_with_accounts(
                &mut test_plan(),
                SupervisorRuntime::Codex,
                &catalog,
                &test_admission(),
                &AdvertisedCatalogSet::empty(),
                Some(&default_resolved_profile()),
                SupervisorQuotaSelectionInput::default(),
                None,
                observations,
            )
            .unwrap_err();
            assert!(error.to_string().contains(
                "configured CAM account catalog set is missing the selected primary runtime binding"
            ));
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn local_auth_review_keeps_selector_gates_and_scoped_authority() -> Result<()> {
        use crate::account_authority::authority_socket_config::CamAuthoritySocketTestGuard;
        use crate::selection::routing_policy::*;

        let _socket = CamAuthoritySocketTestGuard::install(None);
        let _policy = bind_fixture_routing_policy()?;
        let run_id = format!(
            "local-review-{}",
            crate::artifacts::state_auth::random_identifier()?
        );
        crate::account_authority::record_observed_codex_selection_from_source(
            Some(&run_id),
            "codex-cli",
            None,
            None,
            None,
        );
        assert!(frozen_review_account_binding(SupervisorRuntime::Codex, &run_id)?.is_none());
        let catalog = codex_catalog()?;
        let mut plan = test_plan();
        let resolution = initialize_supervisor_selection(
            &mut plan,
            SupervisorRuntime::Codex,
            &catalog,
            &test_admission(),
            &AdvertisedCatalogSet::empty(),
        )?;
        assert!(resolution.selection_preflight_failure.is_none());
        let baseline = &resolution
            .decisions
            .iter()
            .find(|event| event.role == AgentRole::Auditor)
            .context("Auditor baseline")?
            .provenance;
        let before = captured_selected_authorizations();
        let lens = &plan.review_lenses[0];
        // This is the same serde validation used when registration rereads the
        // registry left by a completed Worker before adding the Auditor probe.
        let worker = before.get("worker").context("Worker selector seal")?;
        let worker_record = crate::agent_lifecycle::AgentProcessRecord {
            pid: 1,
            process_start_time: "fixture-worker-start".to_string(),
            role: "worker".to_string(),
            run_id: run_id.clone(),
            task_id: "assignment-001".to_string(),
            parent: Some(run_id.clone()),
            repo: PathBuf::from("/workspace"),
            argv: vec![
                "codex".to_string(),
                "app-server".to_string(),
                "-c".to_string(),
                format!("model={:?}", worker.model),
                "-c".to_string(),
                format!("model_reasoning_effort={:?}", worker.effort.as_str()),
            ],
            launch_timestamp_ms: 1,
            mechanical_executor: None,
            interactive: None,
        };
        let registry_record = serde_json::to_vec(&worker_record)?;
        let select = |lens: &ReviewLensConfig, catalog: &RuntimeModelCatalog, run_id: &str| {
            select_authored_review_lens(
                lens,
                lens.backend.reasoning_effort().unwrap(),
                SupervisorRuntime::Codex,
                catalog,
                baseline,
                ReviewLensAccount::LocalAuth { run_id },
                SupervisorQuotaSelectionInput::default(),
            )
        };
        let selected = select(lens, &catalog, &run_id)?;
        {
            let (_guard, decision) = selected.bind()?;
            let candidate = &decision.choice.as_ref().context("lens choice")?.candidate;
            validate_selected_launch(
                "auditor",
                "codex",
                &candidate.model,
                candidate.effort.as_str(),
            )?;
            assert_eq!(
                serde_json::from_slice::<crate::agent_lifecycle::AgentProcessRecord>(
                    &registry_record
                )?,
                worker_record
            );
            assert!(validate_selected_model("worker", "unselected-worker-model").is_err());
            assert!(validate_selected_model("auditor", "unselected-auditor-model").is_err());
            let mut unauthorized = serde_json::to_value(&worker_record)?;
            unauthorized["argv"][3] = serde_json::json!("model=\"unselected-worker-model\"");
            assert!(
                serde_json::from_value::<crate::agent_lifecycle::AgentProcessRecord>(unauthorized)
                    .is_err()
            );
            assert_eq!(decision.normalized_task, baseline.normalized_task);
            assert!(decision
                .normalized_input
                .catalogs
                .iter()
                .flat_map(|catalog| &catalog.models)
                .all(|model| model.access.is_none()));
            assert!(decision.normalized_input.quota_source.is_none());
            assert!(decision
                .normalized_input
                .pools
                .iter()
                .all(|pool| pool.observation_source.is_none()));
        }
        assert_eq!(captured_selected_authorizations(), before);

        let unavailable =
            RuntimeModelCatalog::Codex(CodexRuntimeModelCatalog::from_slugs(["other-model"])?);
        assert!(select(lens, &unavailable, &run_id).is_err());
        assert!(select(lens, &catalog, "never-admitted-local-review").is_err());
        let mut weak = lens.clone();
        if let ReviewLensBackendConfig::Model { model, .. } = &mut weak.backend {
            *model = ECONOMY_PROFILE_MODEL.to_string();
        }
        assert!(select(&weak, &catalog, &run_id).is_err());
        let mut wrong_role = baseline.clone();
        wrong_role.normalized_input.task.authority_role = AuthorityRole::TerminalLeaf;
        assert!(select_authored_review_lens(
            lens,
            lens.backend.reasoning_effort().unwrap(),
            SupervisorRuntime::Codex,
            &catalog,
            &wrong_role,
            ReviewLensAccount::LocalAuth { run_id: &run_id },
            SupervisorQuotaSelectionInput::default(),
        )
        .is_err());

        // A CAM appearing after selection must also refuse before authority binds.
        let selected = select(lens, &catalog, &run_id)?;
        let _configured = CamAuthoritySocketTestGuard::install(Some(std::ffi::OsStr::new(
            "/tmp/unavailable-review-cam.sock",
        )));
        assert!(frozen_review_account_binding(SupervisorRuntime::Codex, &run_id).is_err());
        assert!(select(lens, &catalog, &run_id).is_err());
        assert!(selected.bind().is_err());
        assert_eq!(captured_selected_authorizations(), before);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn review_refuses_missing_binding_and_configured_cam_without_selection() -> Result<()> {
        use crate::account_authority::authority_socket_config::CamAuthoritySocketTestGuard;
        let _socket = CamAuthoritySocketTestGuard::install(None);
        assert!(
            frozen_review_account_binding(SupervisorRuntime::Codex, "unadmitted-review").is_err()
        );
        let run_id = format!(
            "missing-review-{}",
            crate::artifacts::state_auth::random_identifier()?
        );
        crate::account_authority::record_observed_codex_selection(
            Some(&run_id),
            "codex-cli",
            None,
            None,
        );
        assert!(frozen_review_account_binding(SupervisorRuntime::Codex, &run_id).is_err());
        let _configured = CamAuthoritySocketTestGuard::install(Some(std::ffi::OsStr::new(
            "/tmp/unavailable-review-cam.sock",
        )));
        assert!(frozen_review_account_binding(SupervisorRuntime::Codex, &run_id).is_err());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn mixed_accounts_survive_role_initialization_and_reselection() -> Result<()> {
        use crate::selection::routing_policy::*;
        let temp = tempfile::tempdir()?;
        let mut frozen = load_routing_policy(temp.path())?;
        frozen.policy.role_preferences.clear();
        frozen.policy.default_role.preferred_effort = Some(SelectorEffort::Medium);
        let mut worker = frozen.policy.default_role.clone();
        worker.preferred_effort = Some(SelectorEffort::None);
        frozen
            .policy
            .role_preferences
            .insert("worker".into(), worker);
        frozen.sha256 =
            crate::artifacts::state_auth::sha256_hex(&serde_json::to_vec(&frozen.policy)?);
        let _policy = bind_routing_policy(Some(frozen))?;
        // Use a dated permitted control model. Medium has no measured worker fit,
        // so this fixture continues to exercise effort-driven mixed-account routing.
        let accounts = vec![
            (
                SupervisorRuntime::Codex,
                qualified_account_fixture("codex-cli", "gpt-6.1-sol", "medium"),
            ),
            (
                SupervisorRuntime::Grok,
                qualified_account_fixture("grok-cli", "account-worker-fixture", "none"),
            ),
        ];
        let mut plan = test_plan();
        let catalog = RuntimeModelCatalog::OperatorDeclared;
        let resolution = initialize_supervisor_selection_with_accounts(
            &mut plan,
            SupervisorRuntime::Codex,
            &catalog,
            &test_admission(),
            &AdvertisedCatalogSet::empty(),
            Some(&default_resolved_profile()),
            SupervisorQuotaSelectionInput::default(),
            None,
            &accounts,
        )?;
        assert!(
            resolution.selection_preflight_failure.is_none(),
            "{:?}",
            resolution.selection_preflight_failure
        );
        for event in &resolution.decisions {
            assert_eq!(event.provenance.normalized_input.catalogs.len(), 2);
            assert_eq!(event.provenance.normalized_input.pools.len(), 2);
            let selected = &event.provenance.choice.as_ref().unwrap().candidate;
            assert_eq!(
                selected.runtime,
                if event.role == AgentRole::Worker {
                    "grok"
                } else {
                    "codex"
                }
            );
        }
        let mut state = resolution
            .automatic_state
            .context("automatic mixed-account state")?;
        assert_eq!(state.account_observations, accounts);
        let replay = reselect_roles_from_supplied_catalog_snapshot(
            &mut state,
            SupervisorRuntime::Codex,
            &catalog,
            &[AgentRole::Worker],
            1,
            BudgetSignal::Continue,
            &[],
        )?;
        assert_eq!(
            replay.runtime_overrides[&AgentRole::Worker],
            SupervisorRuntime::Grok
        );
        assert_eq!(replay.decisions[0].1.normalized_input.catalogs.len(), 2);
        assert_eq!(replay.decisions[0].1.normalized_input.pools.len(), 2);
        // A stale secondary source identity is rejected again on replay; the
        // primary's valid binding must never substitute for that principal.
        state.account_observations[1].1.binding.selection_revision += 1;
        assert!(reselect_roles_from_supplied_catalog_snapshot(
            &mut state,
            SupervisorRuntime::Codex,
            &catalog,
            &[AgentRole::Worker],
            2,
            BudgetSignal::Continue,
            &[],
        )
        .is_err());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn stale_secondary_principal_refuses_before_role_initialization() -> Result<()> {
        let _fixture_policy = bind_fixture_routing_policy()?;
        let mut secondary = qualified_account_fixture("grok-cli", "secondary-fixture", "high");
        secondary
            .models
            .as_mut()
            .unwrap()
            .content
            .as_mut()
            .unwrap()
            .provenance
            .as_mut()
            .unwrap()
            .principal_binding
            .as_mut()
            .unwrap()
            .account_incarnation = "different-incarnation".into();
        let accounts = vec![
            (
                SupervisorRuntime::Codex,
                qualified_account_fixture("codex-cli", "primary-fixture", "high"),
            ),
            (SupervisorRuntime::Grok, secondary),
        ];
        let mut plan = test_plan();
        assert!(initialize_supervisor_selection_with_accounts(
            &mut plan,
            SupervisorRuntime::Codex,
            &RuntimeModelCatalog::OperatorDeclared,
            &test_admission(),
            &AdvertisedCatalogSet::empty(),
            Some(&default_resolved_profile()),
            SupervisorQuotaSelectionInput::default(),
            None,
            &accounts,
        )
        .is_err());
        assert!(plan.role_models.is_empty());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn direct_worker_ignores_unused_orchestrator_effort_but_keeps_required_audit() -> Result<()> {
        use crate::selection::routing_policy::*;
        let temp = tempfile::tempdir()?;
        let mut frozen = load_routing_policy(temp.path())?;
        frozen.policy.role_preferences.clear();
        let mut unsupported = frozen.policy.default_role.clone();
        unsupported.preferred_effort = Some(SelectorEffort::Xhigh);
        unsupported.minimum_effort = Some(SelectorEffort::Xhigh);
        frozen
            .policy
            .role_preferences
            .insert("child_orchestrator".into(), unsupported.clone());
        frozen.sha256 =
            crate::artifacts::state_auth::sha256_hex(&serde_json::to_vec(&frozen.policy)?);
        let _policy = bind_routing_policy(Some(frozen.clone()))?;
        // Judgment roles require a dated permitted model, even with loaded policy.
        let accounts = vec![(
            SupervisorRuntime::Codex,
            qualified_account_fixture("codex-cli", "gpt-6.1-sol", "none"),
        )];
        let mut plan = test_plan();
        plan.assignments = vec![serde_json::from_value(json!({
            "id":"direct", "phase":"execution", "role":"worker", "assigned_paths":["src/a.rs"]
        }))?];
        let required = required_selector_roles(&plan);
        assert!(!required.contains(&AgentRole::ChildOrchestrator));
        let resolution = initialize_supervisor_selection_with_accounts(
            &mut plan,
            SupervisorRuntime::Codex,
            &RuntimeModelCatalog::OperatorDeclared,
            &test_admission(),
            &AdvertisedCatalogSet::empty(),
            Some(&default_resolved_profile()),
            SupervisorQuotaSelectionInput::default(),
            None,
            &accounts,
        )?;
        assert!(
            resolution.selection_preflight_failure.is_none(),
            "{:?}",
            resolution.selection_preflight_failure
        );
        assert_eq!(resolution.decisions.len(), required.len());
        assert!(!plan.role_models.contains_key(&AgentRole::ChildOrchestrator));
        for gate in [
            AgentRole::Supervisor,
            AgentRole::GateClassifier,
            AgentRole::Auditor,
        ] {
            assert!(plan.role_models.contains_key(&gate));
        }
        assert!(resolution.automatic_state.is_some());
        frozen
            .policy
            .role_preferences
            .insert("auditor".into(), unsupported);
        frozen.sha256 =
            crate::artifacts::state_auth::sha256_hex(&serde_json::to_vec(&frozen.policy)?);
        let _required_audit = bind_routing_policy(Some(frozen))?;
        plan.role_models.clear();
        let refusal = initialize_supervisor_selection_with_accounts(
            &mut plan,
            SupervisorRuntime::Codex,
            &RuntimeModelCatalog::OperatorDeclared,
            &test_admission(),
            &AdvertisedCatalogSet::empty(),
            Some(&default_resolved_profile()),
            SupervisorQuotaSelectionInput::default(),
            None,
            &accounts,
        )?;
        assert_eq!(
            refusal.selection_preflight_failure.unwrap().role,
            AgentRole::Auditor
        );
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn assessed_normal_intake_projects_task_before_evaluation_and_recounts_final_scopes(
    ) -> Result<()> {
        use crate::selection::routing_policy::*;
        let temp = tempfile::tempdir()?;
        let frozen = load_routing_policy(temp.path())?;
        let proposal: crate::planning::TaskDecompositionProposal = serde_json::from_value(json!({
            "fragments":[{"id":"a","text":"Create marker.txt with one line: ready"}],
            "assignments":[{"id":"a","task":"Create marker.txt with one line: ready",
                "fragment_ids":["a"],"assigned_paths":["marker.txt"],
                "semantic_symbols":[],"semantic_modules":[]}],
            "diagnostics":{"degraded":false,"notes":[]},
            "disjointness":{"disjoint":true,"conflicts":[]}
        }))?;
        let mut plan = test_plan();
        plan.task = "Create marker.txt with one line: ready".into();
        plan.assignments = vec![serde_json::from_value(json!({
            "id":"assessed-intake","phase":"execution","role":"worker",
            "assigned_paths":["marker.txt"]
        }))?];
        let low = super::super::task_routing::assess_task_routing(&plan.task, &proposal, &frozen)?;
        let low_features = routing_features_with_assessment(&plan, Some(&low), Some(&frozen))?;
        let low_profile = task_profile_with_assessment(
            AgentRole::Worker,
            Some(&low),
            Some(&low_features),
            Some(&frozen),
        )?;
        plan.task = "Delete obsolete data in a long-running multi-stage migration".into();
        let high = super::super::task_routing::assess_task_routing(&plan.task, &proposal, &frozen)?;
        let high_features = routing_features_with_assessment(&plan, Some(&high), Some(&frozen))?;
        let high_profile = task_profile_with_assessment(
            AgentRole::Worker,
            Some(&high),
            Some(&high_features),
            Some(&frozen),
        )?;
        assert_ne!(low_profile.risk, high_profile.risk);
        assert_ne!(low_profile.horizon, high_profile.horizon);
        assert_eq!(low_profile.authority_role, high_profile.authority_role);
        assert_eq!(low_profile.task_class, high_profile.task_class);
        // The lowered scope is recounted independently of the original declaration.
        plan.assignments[0]
            .assigned_paths
            .push(PathBuf::from("another.txt"));
        let features = routing_features_with_assessment(&plan, Some(&high), Some(&frozen))?;
        assert_eq!(features.scope_paths, 2);
        assert_eq!(high.features.scope_paths, 1);
        assert_eq!(features.context_tokens, high.features.context_tokens);
        let observations = [(
            SupervisorRuntime::Codex,
            account_observe_result("codex-cli", observed_sol_high_xhigh(), None),
        )];
        let high_task = plan.task.clone();
        plan.task = "Create marker.txt with one line: ready".into();
        let low_final_features =
            routing_features_with_assessment(&plan, Some(&low), Some(&frozen))?;
        let low_final_profile = task_profile_with_assessment(
            AgentRole::Worker,
            Some(&low),
            Some(&low_final_features),
            Some(&frozen),
        )?;
        assert_ne!(low_final_profile.boundedness, low_profile.boundedness);
        assert_eq!(low_final_profile.risk, low_profile.risk);
        assert_eq!(low_final_profile.context, low_profile.context);
        assert_eq!(low_final_profile.horizon, low_profile.horizon);
        assert_eq!(low_final_profile.authority_role, low_profile.authority_role);
        assert_eq!(low_final_profile.task_class, low_profile.task_class);
        let (low_selected, low_decision) = select_normal_account_intake_with_assessment(
            &plan,
            &frozen,
            &observations,
            &test_admission(),
            &default_resolved_profile(),
            None,
            Some(&low),
        )?;
        assert_eq!(low_decision.normalized_input.task, low_final_profile);
        assert_eq!(
            low_decision
                .routing_policy
                .as_ref()
                .context("final-scope receipt")?
                .features,
            low_final_features
        );
        assert_eq!(
            low_selected.context("final-scope selection")?.task_features,
            low_final_features
        );
        // The account-combined initializer uses this same profile before catalogs/history.
        let admission = test_admission();
        let objective = default_resolved_profile();
        let catalog = RuntimeModelCatalog::OperatorDeclared;
        let advertised = AdvertisedCatalogSet::empty();
        let args = SelectionInputForRoleArgs {
            role: AgentRole::Worker,
            runtime: SupervisorRuntime::Codex,
            catalog: &catalog,
            advertised: &advertised,
            admission: &admission,
            resolved_objective_profile: &objective,
            quota_context: None,
            quota_ledger: None,
            account_observation: Some(&observations[0].1),
            signals: DynamicSignals {
                retry_count: 0,
                budget_signal: BudgetSignal::Continue,
                previous_choice: None,
                prior_failed_choices: Vec::new(),
                previous_catalog_digest: None,
                environment_rejections: Vec::new(),
                review_author_runtime: None,
                accepted_task_cost_context: None,
                accepted_task_cost_observations: Vec::new(),
            },
            debug_override: None,
            history: None,
        };
        for accounts in [&observations[..], &[]] {
            let input = selection_input_for_role_with_assessment_and_accounts(
                args.clone(),
                accounts,
                Some(&low),
                Some(&low_final_features),
                Some(&frozen),
            )?;
            assert_eq!(input.task, low_final_profile);
        }
        plan.task = high_task;
        let (selected, decision) = select_normal_account_intake_with_assessment(
            &plan,
            &frozen,
            &observations,
            &test_admission(),
            &default_resolved_profile(),
            None,
            Some(&high),
        )?;
        let selected = selected.context("assessed account selection")?;
        let final_high_profile = task_profile_with_assessment(
            AgentRole::Worker,
            Some(&high),
            Some(&features),
            Some(&frozen),
        )?;
        assert_eq!(decision.normalized_input.task, final_high_profile);
        assert_eq!(
            decision
                .routing_policy
                .as_ref()
                .context("assessment receipt")?
                .features,
            features
        );
        assert_eq!(selected.task_features, features);
        assert_eq!(
            selected.candidate(),
            &decision
                .choice
                .as_ref()
                .context("assessed choice")?
                .candidate
        );
        plan.task.push_str(" changed");
        assert!(select_normal_account_intake_with_assessment(
            &plan,
            &frozen,
            &observations,
            &test_admission(),
            &default_resolved_profile(),
            None,
            Some(&high)
        )
        .is_err());
        let unknown = task_profile_with_assessment(AgentRole::Worker, None, None, Some(&frozen))?;
        assert_eq!(unknown.risk, RiskLevel::Unknown);
        assert_eq!(unknown.context, ContextSize::Unknown);
        assert_eq!(unknown.horizon, TaskHorizon::Unknown);
        assert_eq!(unknown.boundedness, Boundedness::Unknown);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn normal_intake_uses_its_frozen_policy_and_preserves_refusal_evidence() -> Result<()> {
        use crate::selection::routing_policy::*;
        use coding_agent_manager_lib::account_authority::ModelAccessOutcome;
        let temp = tempfile::tempdir()?;
        let allow = load_routing_policy(temp.path())?;
        let mut reject = allow.clone();
        reject.policy.unknown_access_policy = UnknownAccessPolicy::Reject;
        reject.sha256 =
            crate::artifacts::state_auth::sha256_hex(&serde_json::to_vec(&reject.policy)?);
        let _ambient = bind_routing_policy(Some(reject.clone()))?;
        let mut plan = test_plan();
        plan.assignments = vec![serde_json::from_value(json!({
            "id":"bounded-intake", "phase":"execution", "role":"worker",
            "assigned_paths":["src/a.rs"]
        }))?];
        let observation = account_observe_result(
            "codex-cli",
            CategoryObservation::observed(ModelsObservation {
                provenance: None,
                models: vec![ObservedModel {
                    model_id: FRONTIER_PROFILE_MODEL.into(),
                    supported_efforts: Some(vec!["low".into(), "high".into(), "xhigh".into()]),
                    default_effort: None,
                    access: ModelAccessOutcome::UnknownAccess,
                }],
            }),
            None,
        );
        let observations = [(SupervisorRuntime::Codex, observation)];
        let admission = test_admission();
        let objective = default_resolved_profile();
        let (selected, decision) = select_normal_account_intake_with_history(
            &plan,
            &allow,
            &observations,
            &admission,
            &objective,
            None,
        )?;
        assert!(!selected
            .context("productive attempt selection")?
            .access_uncertainty
            .is_empty());
        assert_eq!(decision.status, DecisionStatus::Selected);
        assert_eq!(decision.routing_policy.as_ref().unwrap().frozen, allow);
        let evidence = decision.candidate_set[0]
            .loaded_policy_evidence
            .as_ref()
            .unwrap();
        assert_eq!(evidence.quality_basis_points, None);
        assert_eq!(evidence.expected_accepted_cycle_cost_microunits, None);
        assert_eq!(current_routing_policy(), Some(reject.clone()));
        let (selected, refusal) = select_normal_account_intake_with_history(
            &plan,
            &reject,
            &observations,
            &admission,
            &objective,
            None,
        )?;
        assert!(selected.is_none());
        assert_eq!(refusal.status, DecisionStatus::FailClosed);
        assert!(refusal.candidate_set[0]
            .ineligibility_reasons
            .iter()
            .any(|reason| { reason.code == selection::IneligibilityCode::CatalogUnavailable }));
        assert_eq!(current_routing_policy(), Some(reject));
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn account_review_auditor_selects_required_role_before_evaluation() -> Result<()> {
        use crate::selection::routing_policy::*;
        let temp = tempfile::tempdir()?;
        let frozen = load_routing_policy(temp.path())?;
        let _policy = bind_routing_policy(Some(frozen.clone()))?;
        let mut plan = test_plan();
        plan.assignments[0].role = AgentRole::Worker;
        let observations = [(
            SupervisorRuntime::Codex,
            account_observe_result("codex-cli", observed_sol_high_xhigh(), None),
        )];
        let (assessment, _) = fixture_task_assessment_for_policy(&plan, &frozen)?;
        let (selected, decision) = crate::supervise::select_account_review_auditor_with_assessment(
            &plan,
            &frozen,
            &observations,
            &test_admission(),
            &default_resolved_profile(),
            Some(&assessment),
        )?;
        let selected = selected.context("account review selection")?;
        let receipt = decision
            .routing_policy
            .as_ref()
            .context("review policy receipt")?;
        assert_eq!(plan.assignments[0].role, AgentRole::Worker);
        assert_eq!(
            decision.normalized_input.task.authority_role,
            AuthorityRole::ReviewAuditor
        );
        assert_eq!(receipt.role, AgentRole::Auditor.as_str());
        assert_eq!(receipt.frozen, frozen);
        assert_eq!(
            selected.candidate(),
            &decision.choice.as_ref().context("review choice")?.candidate
        );
        assert_eq!(selected.policy_digest, frozen.sha256);
        assert_eq!(selected.task_features, receipt.features);
        assert_eq!(
            selected.account_binding(),
            &AccountBinding::from(&observations[0].1.binding)
        );
        assert!(!selected.access_uncertainty.is_empty());
        let candidate = selected.candidate();
        validate_selected_launch(
            AgentRole::Auditor.as_str(),
            &candidate.runtime,
            &candidate.model,
            candidate.effort.as_str(),
        )?;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn account_review_auditor_selects_grok_from_supported_unknown_access_catalog() -> Result<()> {
        use crate::selection::routing_policy::*;
        use crate::supervise::model_policy::{
            ModelCapabilityClass, ModelCapabilityEvidence, ModelCapabilityPolicy,
        };
        use crate::supervise::prior_input::{bind_operator_prior_data, OperatorPriorSnapshot};
        use coding_agent_manager_lib::account_authority::ModelAccessOutcome;
        use std::io::Write;
        use std::path::Path;
        const FIXTURE_MODEL_ID: &str = "grok-review-account-fixture";
        let temp = tempfile::tempdir()?;
        git2::Repository::init(temp.path())?;
        let frozen = load_routing_policy(temp.path())?;
        let _policy = bind_routing_policy(Some(frozen.clone()))?;
        let task = task_profile_for_role(AgentRole::Auditor);
        let base = base_selector_priors_with_terminal_worker_economics()?;
        let mut prior = base
            .models
            .iter()
            .find(|row| {
                base.measured_authority_eligibility(&row.model, AuthorityRole::ReviewAuditor)
                    == selection::MeasuredAuthorityEligibility::Eligible
                    && row.class_fit.iter().any(|fit| {
                        fit.task_class == "review_gate"
                            && (row.strong_gate_fallback_efforts.contains(&fit.effort)
                                || row.authority_evidence.iter().any(|evidence| {
                                    evidence.role == AuthorityRole::ReviewAuditor
                                        && evidence.task_class == "review_gate"
                                        && evidence.effort == fit.effort
                                }))
                    })
            })
            .cloned()
            .context("retained eligible ReviewAuditor profile")?;
        // ONE synthetic alias retains original evidence, samples, quality,
        // effort menu and prohibitions. No live Grok model or billing assertion.
        prior.runtime = runtime_name(SupervisorRuntime::Grok).to_string();
        prior.model = FIXTURE_MODEL_ID.to_string();
        prior.source_id = "synthetic-grok-review-account-fixture".to_string();
        prior.prior_scope = "nonlive unknown-access review catalog fixture only".to_string();
        prior.limitations.push(
            "synthetic alias; not measured Grok capability, live entitlement or billing"
                .to_string(),
        );
        let mut advertised_efforts = Vec::new();
        for fit in &prior.class_fit {
            if fit.task_class != "review_gate" {
                continue;
            }
            let effort = fit.effort;
            if !(prior.strong_gate_fallback_efforts.contains(&effort)
                || prior.authority_evidence.iter().any(|evidence| {
                    evidence.role == AuthorityRole::ReviewAuditor
                        && evidence.task_class == "review_gate"
                        && evidence.effort == effort
                }))
            {
                continue;
            }
            if !advertised_efforts.contains(&effort) {
                advertised_efforts.push(effort);
            }
        }
        assert!(
            !advertised_efforts.is_empty(),
            "retained ReviewAuditor profile must advertise a review-gate effort menu"
        );
        let snapshot = OperatorPriorSnapshot {
            public_benchmarks: Vec::new(),
            schema_version: 1,
            dataset_id: "synthetic-grok-review-account-prior".to_string(),
            revision: format!("{}+synthetic-grok-review-account", base.revision),
            published_on: base.published_on.clone(),
            models: vec![prior],
            capability_policy: ModelCapabilityPolicy {
                id: "synthetic-grok-review-account-capability".to_string(),
                version: 1,
                source: "nonlive unknown-access review catalog fixture only".to_string(),
                models: vec![ModelCapabilityEvidence {
                    model: FIXTURE_MODEL_ID.to_string(),
                    capability: ModelCapabilityClass::CriticalJudgment,
                    eligible: true,
                    evidence: "synthetic fixture only; not live Grok capability evidence"
                        .to_string(),
                    as_of: base.published_on.clone(),
                }],
            },
        };
        let relative = Path::new("synthetic-grok-review-account-prior.json");
        let mut prior_file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(temp.path().join(relative))
            .context("exclusive fixture prior file")?;
        prior_file
            .write_all(&serde_json::to_vec(&snapshot).context("serialize fixture prior")?)
            .context("write fixture prior")?;
        drop(prior_file);
        let _prior_guard = bind_operator_prior_data(temp.path(), relative)
            .context("bind labelled synthetic review prior")?;
        let priors = selector_priors_with_terminal_worker_economics()?;
        // Reuse retained capability/effort data without granting account access.
        let models = priors
            .models
            .iter()
            .filter(|prior| prior.runtime == runtime_name(SupervisorRuntime::Grok))
            .filter_map(|prior| catalog_model_from_prior(prior, &priors, &task, false).transpose())
            .collect::<Result<Vec<_>>>()?
            .into_iter()
            .filter_map(|mut model| {
                model
                    .supported_efforts
                    .retain(|effort| advertised_efforts.contains(effort));
                if model.supported_efforts.is_empty() {
                    return None;
                }
                let default_effort = if model.supported_efforts.len() == 1 {
                    Some(model.supported_efforts[0].as_str().to_string())
                } else {
                    None
                };
                Some(ObservedModel {
                    model_id: model.model,
                    supported_efforts: Some(
                        model
                            .supported_efforts
                            .iter()
                            .map(|effort| effort.as_str().to_string())
                            .collect(),
                    ),
                    default_effort,
                    access: ModelAccessOutcome::UnknownAccess,
                })
            })
            .collect::<Vec<_>>();
        assert!(
            !models.is_empty(),
            "existing Grok review model/effort fixture"
        );
        let observation = account_observe_result(
            "grok-cli",
            CategoryObservation::observed(ModelsObservation {
                provenance: None,
                models,
            }),
            None,
        );
        let expected_binding = AccountBinding::from(&observation.binding);
        let observations = [(SupervisorRuntime::Grok, observation)];
        let plan = test_plan();
        let (assessment, _) = fixture_task_assessment_for_policy(&plan, &frozen)?;
        let (selected, decision) = crate::supervise::select_account_review_auditor_with_assessment(
            &plan,
            &frozen,
            &observations,
            &test_admission(),
            &default_resolved_profile(),
            Some(&assessment),
        )?;
        let selected = selected.context("Grok account review selection")?;
        let receipt = decision
            .routing_policy
            .as_ref()
            .context("Grok review policy receipt")?;
        assert_eq!(decision.status, DecisionStatus::Selected);
        assert_eq!(
            decision.normalized_input.task.authority_role,
            AuthorityRole::ReviewAuditor
        );
        assert_eq!(receipt.role, AgentRole::Auditor.as_str());
        assert_eq!(receipt.frozen, frozen);
        assert_eq!(
            selected.candidate().runtime,
            runtime_name(SupervisorRuntime::Grok)
        );
        assert_eq!(
            selected.candidate(),
            &decision
                .choice
                .as_ref()
                .context("Grok review choice")?
                .candidate
        );
        assert_eq!(selected.account_binding(), &expected_binding);
        assert_eq!(selected.policy_digest, frozen.sha256);
        assert_eq!(selected.task_features, receipt.features);
        assert!(!selected.access_uncertainty.is_empty());
        assert!(decision
            .candidate_set
            .iter()
            .any(|entry| { entry.eligible && &entry.candidate == selected.candidate() }));
        assert!(decision.normalized_input.catalogs.iter().all(|catalog| {
            catalog.runtime == runtime_name(SupervisorRuntime::Grok)
                && catalog
                    .models
                    .iter()
                    .all(|model| model.access == Some(ModelAccessOutcome::UnknownAccess))
        }));
        let candidate = selected.candidate();
        assert_eq!(candidate.model, FIXTURE_MODEL_ID);
        assert!(
            advertised_efforts
                .iter()
                .any(|effort| effort.as_str() == candidate.effort.as_str()),
            "selected review effort must be one advertised catalog menu member"
        );
        validate_selected_launch(
            AgentRole::Auditor.as_str(),
            &candidate.runtime,
            &candidate.model,
            candidate.effort.as_str(),
        )?;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn normal_account_intake_preserves_worker_and_orchestrator_roles() -> Result<()> {
        use crate::selection::routing_policy::*;
        let temp = tempfile::tempdir()?;
        let frozen = load_routing_policy(temp.path())?;
        let _ambient = bind_routing_policy(None)?;
        let observations = [(
            SupervisorRuntime::Codex,
            account_observe_result("codex-cli", observed_sol_high_xhigh(), None),
        )];
        for role in [AgentRole::Worker, AgentRole::ChildOrchestrator] {
            let mut plan = test_plan();
            plan.assignments[0].role = role;
            let (selected, decision) = select_normal_account_intake_with_history(
                &plan,
                &frozen,
                &observations,
                &test_admission(),
                &default_resolved_profile(),
                None,
            )?;
            let selected = selected.context("normal account selection")?;
            assert_eq!(
                decision.normalized_input.task.authority_role,
                task_profile_for_role(role).authority_role
            );
            assert_eq!(
                decision
                    .routing_policy
                    .as_ref()
                    .context("normal receipt")?
                    .role,
                role.as_str()
            );
            assert_eq!(
                selected.candidate(),
                &decision.choice.as_ref().context("normal choice")?.candidate
            );
            assert!(current_routing_policy().is_none());
            assert!(captured_selected_authorizations().is_empty());
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn account_review_refuses_missing_or_foreign_receipts_before_sealing() -> Result<()> {
        use crate::selection::routing_policy::*;
        let temp = tempfile::tempdir()?;
        let frozen = load_routing_policy(temp.path())?;
        let mut foreign = frozen.clone();
        foreign.policy.unknown_access_policy = UnknownAccessPolicy::Reject;
        foreign.sha256 =
            crate::artifacts::state_auth::sha256_hex(&serde_json::to_vec(&foreign.policy)?);
        let plan = test_plan();
        let observations = [(
            SupervisorRuntime::Codex,
            account_observe_result("codex-cli", observed_sol_high_xhigh(), None),
        )];
        for ambient in [None, Some(foreign.clone())] {
            let _policy = bind_routing_policy(ambient)?;
            assert!(select_account_review_auditor(
                &plan,
                &frozen,
                &observations,
                &test_admission(),
                &default_resolved_profile(),
            )
            .is_err());
            assert!(captured_selected_authorizations().is_empty());
        }
        let _policy = bind_routing_policy(Some(frozen.clone()))?;
        let (selected, decision) = select_account_intake_for_role_with_history(
            &plan,
            &frozen,
            &observations,
            &test_admission(),
            &default_resolved_profile(),
            None,
            AgentRole::Auditor,
        )?;
        let selected = selected.context("review selection for receipt refusal")?;
        let mut missing = decision.clone();
        missing.routing_policy = None;
        let mut wrong_role = decision.clone();
        wrong_role.routing_policy.as_mut().unwrap().role = AgentRole::Worker.as_str().into();
        let mut wrong_policy = decision.clone();
        wrong_policy.routing_policy.as_mut().unwrap().frozen = foreign;
        let mut wrong_choice = decision.clone();
        wrong_choice
            .choice
            .as_mut()
            .unwrap()
            .candidate
            .model
            .push('-');
        let mut wrong_task = decision.clone();
        wrong_task.normalized_input.task.authority_role = AuthorityRole::TerminalLeaf;
        for invalid in [missing, wrong_role, wrong_policy, wrong_choice, wrong_task] {
            assert!(
                validate_and_seal_account_review_selection(&frozen, Some(&selected), &invalid)
                    .is_err()
            );
            assert!(captured_selected_authorizations().is_empty());
        }
        assert!(validate_and_seal_account_review_selection(&frozen, None, &decision).is_err());
        let mut wrong_request = selected.clone();
        wrong_request.policy_digest.push('0');
        assert!(validate_and_seal_account_review_selection(
            &frozen,
            Some(&wrong_request),
            &decision
        )
        .is_err());
        let candidate = selected.candidate();
        assert!(validate_selected_launch(
            AgentRole::Auditor.as_str(),
            &candidate.runtime,
            &candidate.model,
            candidate.effort.as_str(),
        )
        .is_err());
        assert!(captured_selected_authorizations().is_empty());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn account_review_preserves_evaluator_refusal_without_authorization() -> Result<()> {
        use crate::selection::routing_policy::*;
        let temp = tempfile::tempdir()?;
        let mut frozen = load_routing_policy(temp.path())?;
        frozen.policy.unknown_access_policy = UnknownAccessPolicy::Reject;
        frozen.sha256 =
            crate::artifacts::state_auth::sha256_hex(&serde_json::to_vec(&frozen.policy)?);
        let _policy = bind_routing_policy(Some(frozen.clone()))?;
        let observations = [(
            SupervisorRuntime::Codex,
            account_observe_result("codex-cli", observed_sol_high_xhigh(), None),
        )];
        let plan = test_plan();
        let (assessment, _) = fixture_task_assessment_for_policy(&plan, &frozen)?;
        let (selected, decision) = crate::supervise::select_account_review_auditor_with_assessment(
            &plan,
            &frozen,
            &observations,
            &test_admission(),
            &default_resolved_profile(),
            Some(&assessment),
        )?;
        assert!(selected.is_none());
        assert_eq!(decision.status, DecisionStatus::FailClosed);
        assert_eq!(
            decision
                .routing_policy
                .as_ref()
                .context("refusal receipt")?
                .role,
            AgentRole::Auditor.as_str()
        );
        assert_eq!(
            decision.normalized_input.task.authority_role,
            AuthorityRole::ReviewAuditor
        );
        assert!(captured_selected_authorizations().is_empty());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn account_catalog_revision_binds_access_source_qualification() -> Result<()> {
        use coding_agent_manager_lib::account_authority::{
            ModelCatalogProvenance, ModelCatalogSourceKind,
        };
        let observation = account_observe_result("codex-cli", observed_sol_high_xhigh(), None);
        let observed = observation.models.unwrap().content.unwrap();
        let task = task_profile_for_role(AgentRole::Worker);
        let priors = selector_priors_with_terminal_worker_economics()?;
        let build = |models: &ModelsObservation| {
            runtime_catalog_from_observed_models(
                "codex",
                &observation.binding,
                models,
                observation.observed_at.clone(),
                &task,
                &priors,
            )
        };
        let unqualified = build(&observed)?;
        let mut cache = observed.clone();
        cache.provenance = Some(ModelCatalogProvenance {
            source_kind: ModelCatalogSourceKind::ManagedHomeCache,
            fetched_at: Some(observation.observed_at.clone()),
            client_version: None,
            stale: true,
            principal_binding: None,
            access_basis: None,
        });
        let cached_source = build(&cache)?;
        assert_eq!(unqualified.models, cached_source.models);
        assert_ne!(unqualified.revision, cached_source.revision);
        cache.models[0]
            .supported_efforts
            .as_mut()
            .unwrap()
            .reverse();
        cache.models[0]
            .supported_efforts
            .as_mut()
            .unwrap()
            .push("high".into());
        assert_eq!(build(&cache)?, cached_source);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn vm_cam_intake_decision_and_preflight_retain_exact_efforts_and_host_digest() -> Result<()> {
        use crate::selection::routing_policy::{load_routing_policy, RoutingPolicyReceipt};
        use coding_agent_manager_lib::account_authority::{
            ModelAccessOutcome, ModelCatalogSourceKind,
        };

        let mut observation = qualified_account_fixture("claude-code", "claude-sonnet-4-6", "high");
        let content = observation
            .models
            .as_mut()
            .unwrap()
            .content
            .as_mut()
            .unwrap();
        content.models[0].access = ModelAccessOutcome::UnknownAccess;
        content.models[0].default_effort = Some("high".into());
        let source = content.provenance.as_mut().unwrap();
        source.source_kind = ModelCatalogSourceKind::ManagedHomeCache;
        source.principal_binding = None;
        source.access_basis = None;
        let catalog = crate::macos_vm_cam::VmCamCatalog::from_observation(
            "host-authority",
            &observation.binding,
            &observation,
        )?;
        let _attachment =
            super::super::scheduler::TestVmCamAttachmentGuard::bind(Some(catalog.clone()));
        assert_eq!(
            super::super::scheduler::vm_cam_observation_from_catalog(&catalog)?.1,
            observation
        );
        let accounts = [(SupervisorRuntime::ClaudeCode, observation.clone())];
        let mut plan = test_plan();
        plan.task = "Create marker.txt with one line: ready".into();
        plan.assignments = vec![serde_json::from_value(json!({
            "id":"marker", "phase":"execution", "role":"worker",
            "task": &plan.task, "assigned_paths":["marker.txt"]
        }))?];
        plan.review_lenses.clear();
        let root = tempfile::tempdir()?;
        let frozen = load_routing_policy(root.path())?;
        let _policy = crate::selection::routing_policy::bind_routing_policy(Some(frozen.clone()))?;
        let (assessment, features) = fixture_task_assessment_for_policy(&plan, &frozen)?;
        let admission = test_admission();
        let objective = default_resolved_profile();
        let (selected, decision) = select_normal_account_intake_with_assessment(
            &plan,
            &frozen,
            &accounts,
            &admission,
            &objective,
            None,
            Some(&assessment),
        )?;
        let selected = selected.context("attached Claude intake selection")?;
        assert_eq!(selected.candidate().runtime, "claude-code");
        assert_eq!(selected.candidate().effort, SelectorEffort::High);
        assert!(!selected.access_uncertainty.is_empty());
        let marker = format!(";vm-cam-catalog-sha256={}", catalog.sha256);
        assert!(selected.catalog_revision.ends_with(&marker));
        assert_eq!(
            selected.catalog_digest,
            crate::artifacts::state_auth::sha256_hex(&serde_json::to_vec(&observation)?)
        );
        assert_eq!(decision.normalized_input.catalogs.len(), 1);
        let observed_catalog = &decision.normalized_input.catalogs[0];
        assert!(observed_catalog.revision.ends_with(&marker));
        assert_eq!(
            observed_catalog.models[0].supported_efforts,
            vec![SelectorEffort::High]
        );
        assert_eq!(
            observed_catalog.models[0].access,
            Some(ModelAccessOutcome::UnknownAccess)
        );
        assert!(decision.normalized_input.pools[0]
            .observation_revision
            .ends_with(&marker));

        let mut roles = BTreeMap::new();
        for role in required_selector_roles(&plan) {
            let receipt = RoutingPolicyReceipt {
                frozen: frozen.clone(),
                role: role.as_str().into(),
                features: features.clone(),
            };
            let input = build_account_intake_selection_input(
                &accounts,
                &admission,
                &objective,
                None,
                role,
                Some(&assessment),
                &receipt,
                &frozen,
            )?;
            roles.insert(
                role,
                selection_preflight::freeze_role_input(input, Some(receipt)),
            );
        }
        let snapshot = selection_preflight::FrozenSupervisorSelectionInputs {
            schema_version: 1,
            plan_sha256: selection_preflight::plan_digest(&plan)?,
            contract_revision: false,
            roles,
            unavailable: BTreeMap::new(),
        };
        let report = selection_preflight::evaluate_supervisor_selection_preflight(
            &plan,
            SupervisorRuntime::ClaudeCode,
            serde_json::from_slice(&serde_json::to_vec(&snapshot)?)?,
        )?;
        for entry in report.frozen_inputs.roles.values() {
            assert_eq!(
                entry.input.catalogs[0].models[0].supported_efforts,
                vec![SelectorEffort::High]
            );
            assert!(entry.input.catalogs[0].revision.ends_with(&marker));
        }
        let worker = report
            .diagnostics
            .iter()
            .find(|entry| entry.role == AgentRole::Worker)
            .context("worker preflight diagnostic")?;
        assert!(worker
            .decision
            .as_ref()
            .context("worker preflight decision")?
            .normalized_input
            .catalogs[0]
            .revision
            .ends_with(&marker));

        // A later selector must reuse the complete observation, including the
        // default effort and source qualification, rather than refresh locally.
        let mut changed = observation;
        changed
            .models
            .as_mut()
            .unwrap()
            .content
            .as_mut()
            .unwrap()
            .models[0]
            .default_effort = None;
        assert!(vm_cam_revision_metadata(&changed).is_err());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn refreshed_account_catalog_records_metadata_and_drops_prohibited_models_before_selection(
    ) -> Result<()> {
        use coding_agent_manager_lib::account_authority::{
            ModelCatalogProvenance, ModelCatalogSourceKind,
        };
        let observation = account_observe_result("codex-cli", observed_sol_high_xhigh(), None);
        let mut observed = observation.models.unwrap().content.unwrap();
        let mut eligible = observed.models[0].clone();
        eligible.model_id = "gpt-6.2-sol".into();
        eligible.access =
            coding_agent_manager_lib::account_authority::ModelAccessOutcome::UnknownAccess;
        let mut prohibited = eligible.clone();
        prohibited.model_id = "gpt-6.2-astra".into();
        observed.models = vec![eligible, prohibited];
        observed.provenance = Some(ModelCatalogProvenance {
            source_kind: ModelCatalogSourceKind::ManagedHomeCache,
            fetched_at: Some("2026-12-03T00:00:00Z".into()),
            client_version: Some("0.200.0".into()),
            stale: true,
            principal_binding: None,
            access_basis: None,
        });
        let task = task_profile_for_role(AgentRole::Worker);
        let priors = selector_priors_with_terminal_worker_economics()?;
        let build = |models: &ModelsObservation| {
            runtime_catalog_from_observed_models(
                "codex",
                &observation.binding,
                models,
                observation.observed_at.clone(),
                &task,
                &priors,
            )
        };
        let catalog = build(&observed)?;
        assert_eq!(catalog.models.len(), 1);
        assert_eq!(catalog.models[0].model, "gpt-6.2-sol");
        assert!(catalog
            .revision
            .contains(";fetched_at=2026-12-03T00:00:00Z;client_version=0.200.0"));
        let mut input = crate::selection::selection_test_base_input();
        input.catalogs = vec![catalog.clone()];
        let decision = selection::select(&input)?;
        assert_eq!(
            decision.normalized_input.catalogs[0].revision,
            catalog.revision
        );
        assert_eq!(decision.catalog_revisions[0].revision, catalog.revision);
        observed.provenance.as_mut().unwrap().client_version = Some("0.201.0".into());
        let newer_client = build(&observed)?;
        assert_ne!(newer_client.revision, catalog.revision);
        observed.provenance.as_mut().unwrap().fetched_at = Some("2026-12-03T01:00:00Z".into());
        assert_ne!(build(&observed)?.revision, newer_client.revision);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn selected_launch_unknown_access_is_explicit_and_principal_or_effort_tampering_refuses(
    ) -> Result<()> {
        use crate::selection::routing_policy::*;
        use coding_agent_manager_lib::account_authority::{
            ModelAccessBasis, ModelAccessOutcome, ModelCatalogProvenance, ModelCatalogSourceKind,
        };
        let temp = tempfile::tempdir()?;
        let mut frozen = load_routing_policy(temp.path())?;
        let mut observation = account_observe_result(
            "codex-cli",
            CategoryObservation::observed(ModelsObservation {
                provenance: None,
                models: vec![ObservedModel {
                    model_id: "account-menu-model".into(),
                    supported_efforts: Some(vec!["none".into()]),
                    default_effort: Some("none".into()),
                    access: ModelAccessOutcome::UnknownAccess,
                }],
            }),
            None,
        );
        let candidate = CandidateKey {
            runtime: "codex".into(),
            account_id: None,
            model: "account-menu-model".into(),
            effort: SelectorEffort::None,
        };
        let features = routing_features_from_plan(&test_plan());
        let receipt = SelectedLaunchRequest::from_observation(
            candidate.clone(),
            &observation,
            &frozen,
            features.clone(),
            None,
        )?;
        assert!(!receipt.access_uncertainty.is_empty());
        frozen.policy.unknown_access_policy = UnknownAccessPolicy::Reject;
        frozen.sha256 =
            crate::artifacts::state_auth::sha256_hex(&serde_json::to_vec(&frozen.policy)?);
        assert!(SelectedLaunchRequest::from_observation(
            candidate.clone(),
            &observation,
            &frozen,
            features.clone(),
            None
        )
        .is_err());
        frozen.policy.unknown_access_policy =
            UnknownAccessPolicy::UnknownAccessForProductiveAttempt;
        frozen.sha256 =
            crate::artifacts::state_auth::sha256_hex(&serde_json::to_vec(&frozen.policy)?);
        let models = observation
            .models
            .as_mut()
            .unwrap()
            .content
            .as_mut()
            .unwrap();
        models.models[0].access = ModelAccessOutcome::Unavailable;
        models.provenance = Some(ModelCatalogProvenance {
            source_kind: ModelCatalogSourceKind::AuthenticatedCatalog,
            fetched_at: Some(observation.observed_at.clone()),
            client_version: None,
            stale: false,
            principal_binding: Some(observation.binding.clone()),
            access_basis: Some(ModelAccessBasis::ConfirmedModelEntitlement),
        });
        assert!(SelectedLaunchRequest::from_observation(
            candidate.clone(),
            &observation,
            &frozen,
            features.clone(),
            None
        )
        .is_err());
        let models = observation
            .models
            .as_mut()
            .unwrap()
            .content
            .as_mut()
            .unwrap();
        models.models[0].access = ModelAccessOutcome::Available;
        let available = SelectedLaunchRequest::from_observation(
            candidate.clone(),
            &observation,
            &frozen,
            features.clone(),
            None,
        )?;
        assert!(available.access_uncertainty.is_empty());
        observation
            .models
            .as_mut()
            .unwrap()
            .content
            .as_mut()
            .unwrap()
            .provenance
            .as_mut()
            .unwrap()
            .principal_binding
            .as_mut()
            .unwrap()
            .selection_revision += 1;
        assert!(SelectedLaunchRequest::from_observation(
            candidate.clone(),
            &observation,
            &frozen,
            features.clone(),
            None
        )
        .is_err());
        let models = observation
            .models
            .as_mut()
            .unwrap()
            .content
            .as_mut()
            .unwrap();
        models.models[0].access = ModelAccessOutcome::UnknownAccess;
        models.provenance = None;
        models.models[0].supported_efforts = Some(vec!["deep".into()]);
        assert!(SelectedLaunchRequest::from_observation(
            candidate,
            &observation,
            &frozen,
            features,
            None
        )
        .is_err());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn observed_sol_high_xhigh() -> CategoryObservation<ModelsObservation> {
        CategoryObservation::observed(ModelsObservation {
            provenance: None,
            models: vec![ObservedModel {
                access:
                    coding_agent_manager_lib::account_authority::ModelAccessOutcome::UnknownAccess,
                model_id: FRONTIER_PROFILE_MODEL.to_string(),
                supported_efforts: Some(vec!["high".to_string(), "xhigh".to_string()]),
                default_effort: Some("high".to_string()),
            }],
        })
    }

    #[cfg(target_os = "linux")]
    fn selection_input_with_account_observation(
        observation: &AccountObserveResult,
        advertised: &AdvertisedCatalogSet,
    ) -> Result<SelectionInput> {
        let (assessment, features, frozen) = fixture_task_assessment(&test_plan())?;
        selection_input_with_account_observation_and_assessment(
            observation,
            advertised,
            Some(&assessment),
            Some(&features),
            Some(&frozen),
        )
    }

    #[cfg(target_os = "linux")]
    fn selection_input_with_account_observation_and_assessment(
        observation: &AccountObserveResult,
        advertised: &AdvertisedCatalogSet,
        assessment: Option<&TaskRoutingAssessment>,
        final_features: Option<&crate::selection::routing_policy::TaskRoutingFeatures>,
        frozen: Option<&crate::selection::routing_policy::FrozenRoutingPolicy>,
    ) -> Result<SelectionInput> {
        let catalog = codex_catalog()?;
        let admission = test_admission();
        let resolved = default_resolved_profile();
        selection_input_for_role_with_assessment(
            SelectionInputForRoleArgs {
                role: AgentRole::Worker,
                runtime: SupervisorRuntime::Codex,
                catalog: &catalog,
                advertised,
                admission: &admission,
                resolved_objective_profile: &resolved,
                quota_context: None,
                quota_ledger: None,
                account_observation: Some(observation),
                signals: DynamicSignals {
                    retry_count: 0,
                    budget_signal: BudgetSignal::Continue,
                    previous_choice: None,
                    prior_failed_choices: Vec::new(),
                    previous_catalog_digest: None,
                    environment_rejections: Vec::new(),
                    review_author_runtime: None,
                    accepted_task_cost_context: None,
                    accepted_task_cost_observations: Vec::new(),
                },
                debug_override: None,
                history: None,
            },
            assessment,
            final_features,
            frozen,
        )
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn account_observe_admits_only_observed_model_and_effort() -> Result<()> {
        use crate::selection::routing_policy::{
            bind_routing_policy, load_routing_policy, RoutingPolicyReceipt, UnknownAccessPolicy,
        };

        let policy_root = tempfile::tempdir()?;
        let frozen = load_routing_policy(policy_root.path())?;
        assert_eq!(
            frozen.policy.unknown_access_policy,
            UnknownAccessPolicy::UnknownAccessForProductiveAttempt
        );
        let _policy = bind_routing_policy(Some(frozen.clone()))?;
        let mut plan = test_plan();
        plan.task = "Create marker.txt with one line: ready".to_string();
        plan.assignments = vec![serde_json::from_value(json!({
            "id":"marker", "phase":"execution", "role":"worker",
            "task": &plan.task, "assigned_paths":["marker.txt"]
        }))?];
        let proposal: crate::planning::TaskDecompositionProposal = serde_json::from_value(json!({
            "fragments":[{"id":"marker", "text": &plan.task}],
            "assignments":[{"id":"marker", "task": &plan.task,
                "fragment_ids":["marker"], "assigned_paths":["marker.txt"],
                "semantic_symbols":[], "semantic_modules":[]}],
            "diagnostics":{"degraded":false, "notes":[]},
            "disjointness":{"disjoint":true, "conflicts":[]}
        }))?;
        let assessment =
            super::super::task_routing::assess_task_routing(&plan.task, &proposal, &frozen)?;
        let features = routing_features_with_assessment(&plan, Some(&assessment), Some(&frozen))?;
        let observation = account_observe_result(
            "codex-cli",
            observed_sol_high_xhigh(),
            Some(CategoryObservation::unknown()),
        );
        let advertised = advertised_with_cursor(captured_cursor_observation()?);
        let input = selection_input_with_account_observation_and_assessment(
            &observation,
            &advertised,
            Some(&assessment),
            Some(&features),
            Some(&frozen),
        )?;
        assert_eq!(input.catalogs.len(), 1);
        assert_eq!(input.catalogs[0].runtime, "codex");
        assert_eq!(input.catalogs[0].models.len(), 1);
        assert_eq!(input.catalogs[0].models[0].model, FRONTIER_PROFILE_MODEL);
        assert_eq!(
            input.catalogs[0].models[0].supported_efforts,
            vec![SelectorEffort::High, SelectorEffort::Xhigh]
        );
        assert!(input
            .catalogs
            .iter()
            .all(|catalog| catalog.runtime != "cursor"));
        let receipt = RoutingPolicyReceipt {
            frozen,
            role: AgentRole::Worker.as_str().to_string(),
            features,
        };
        let decision = selection::select_with_loaded_routing_policy(&input, &[], Some(&receipt))?;
        let choice = decision.choice.as_ref().context("observed worker choice")?;
        assert_eq!(choice.candidate.runtime, "codex");
        assert_eq!(choice.candidate.model, FRONTIER_PROFILE_MODEL);
        assert!(matches!(
            choice.candidate.effort,
            SelectorEffort::High | SelectorEffort::Xhigh
        ));
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn account_observe_unknown_models_fail_closed() -> Result<()> {
        let _fixture_policy = bind_fixture_routing_policy()?;
        let observation = account_observe_result(
            "codex-cli",
            CategoryObservation::unknown(),
            Some(CategoryObservation::unknown()),
        );
        let advertised = advertised_with_cursor(captured_cursor_observation()?);
        let mut plan = test_plan();
        let resolution = initialize_supervisor_selection_with_history(
            &mut plan,
            SupervisorRuntime::Codex,
            &codex_catalog()?,
            &test_admission(),
            &advertised,
            Some(&default_resolved_profile()),
            SupervisorQuotaSelectionInput::default(),
            None,
            Some(&observation),
        )?;
        let failure = resolution
            .selection_preflight_failure
            .context("unknown models must fail closed")?;
        assert_eq!(
            failure.kind,
            SupervisorSelectionPreflightFailureKind::FailClosed
        );
        assert!(plan.role_models.is_empty());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn grok_supervisor_unobserved_models_refusal_explains_catalog_and_authority() -> Result<()> {
        let _fixture_policy = bind_fixture_routing_policy()?;
        let mut observation = account_observe_result(
            "grok-cli",
            CategoryObservation::unknown(),
            Some(CategoryObservation::unknown()),
        );
        observation.binding.account_id = "example-account".to_string();
        observation.observed_at = "2026-10-17T05:39:11.151129602Z".to_string();
        // A separate CLI listing must not replace missing CAM-bound metadata.
        let advertised = advertised_with_grok(discover_grok_observation(CAPTURED_GROK_CATALOG)?);
        let mut plan = test_plan();
        plan.assignments = vec![worker_assignment()];
        let resolution = initialize_supervisor_selection_with_history(
            &mut plan,
            SupervisorRuntime::Grok,
            &RuntimeModelCatalog::OperatorDeclared,
            &test_admission(),
            &advertised,
            Some(&default_resolved_profile()),
            SupervisorQuotaSelectionInput::default(),
            None,
            Some(&observation),
        )?;
        let failure = resolution
            .selection_preflight_failure
            .context("Grok refusal")?;
        assert_eq!(failure.role, AgentRole::Supervisor);
        assert_eq!(
            failure.kind,
            SupervisorSelectionPreflightFailureKind::FailClosed
        );
        assert!(failure
            .message
            .contains("CAM model/effort metadata is unobserved or unusable"));
        assert!(failure
            .message
            .contains("loaded Grok priors explicitly prohibit"));
        assert!(failure.message.contains("--runtime codex"));
        assert!(failure.message.contains("docs/OPERATOR_QUICKSTART.md"));
        assert!(plan.role_models.is_empty());
        assert_eq!(
            resolution.decisions.len(),
            required_selector_roles(&plan).len()
        );
        assert!(resolution
            .decisions
            .iter()
            .all(|event| event.provenance.status == DecisionStatus::FailClosed));
        let decision = &resolution.decisions[0].provenance;
        assert_eq!(decision.status, DecisionStatus::FailClosed);
        assert_eq!(
            decision.normalized_task.authority_role,
            AuthorityRole::AcceptanceGate
        );
        assert_eq!(decision.normalized_task.task_class, "review_gate");
        assert_eq!(decision.normalized_input.catalogs.len(), 1);
        let catalog = &decision.normalized_input.catalogs[0];
        assert_eq!(catalog.runtime, "grok");
        assert!(catalog
            .revision
            .starts_with("account-observe-models-unobserved-sha256:"));
        assert!(catalog.models.is_empty());
        assert!(decision.candidate_set.is_empty());
        assert!(decision.choice.is_none());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn claude_unobserved_models_refusal_names_the_managed_home_and_ignores_ambient_catalog(
    ) -> Result<()> {
        let _fixture_policy = bind_fixture_routing_policy()?;
        let observation = account_observe_result(
            "claude-code",
            CategoryObservation::unknown(),
            Some(CategoryObservation::unknown()),
        );
        let ambient = crate::runtime_adapter::claude::parse_claude_model_catalog_cache(
            br#"{"catalog":{"config":{"models":[{"id":"claude-opus-5-5"}]}}}"#,
            1,
        )?;
        let mut advertised = AdvertisedCatalogSet::empty();
        advertised.claude = Some(ambient);
        let mut plan = test_plan();
        plan.assignments = vec![worker_assignment()];
        let resolution = initialize_supervisor_selection_with_history(
            &mut plan,
            SupervisorRuntime::ClaudeCode,
            &RuntimeModelCatalog::OperatorDeclared,
            &test_admission(),
            &advertised,
            Some(&default_resolved_profile()),
            SupervisorQuotaSelectionInput::default(),
            None,
            Some(&observation),
        )?;
        let failure = resolution
            .selection_preflight_failure
            .context("Claude Code refusal")?;
        assert_eq!(
            failure.kind,
            SupervisorSelectionPreflightFailureKind::FailClosed
        );
        assert!(failure.message.contains("CAM-managed home"));
        assert!(plan.role_models.is_empty());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn grok_supervisor_observed_known_and_unknown_models_still_fail_closed() -> Result<()> {
        let _fixture_policy = bind_fixture_routing_policy()?;
        for (model, expected_code) in [
            ("grok-4.6", selection::IneligibilityCode::PolicyProhibited),
            (
                "unknown-grok-model",
                selection::IneligibilityCode::MissingDatedPrior,
            ),
        ] {
            let observation = qualified_account_fixture("grok-cli", model, "xhigh");
            let mut plan = test_plan();
            plan.assignments = vec![worker_assignment()];
            let resolution = initialize_supervisor_selection_with_history(
                &mut plan,
                SupervisorRuntime::Grok,
                &RuntimeModelCatalog::OperatorDeclared,
                &test_admission(),
                &AdvertisedCatalogSet::empty(),
                Some(&default_resolved_profile()),
                SupervisorQuotaSelectionInput::default(),
                None,
                Some(&observation),
            )?;
            let failure = resolution
                .selection_preflight_failure
                .context("Grok refusal")?;
            assert_eq!(failure.role, AgentRole::Supervisor);
            assert_eq!(
                failure.kind,
                SupervisorSelectionPreflightFailureKind::FailClosed
            );
            assert!(!failure.message.contains("metadata is unobserved"));
            assert!(failure.message.contains("--runtime codex"));
            let decision = &resolution.decisions[0].provenance;
            assert!(decision.choice.is_none());
            assert_eq!(decision.candidate_set.len(), 1);
            let candidate = &decision.candidate_set[0];
            assert_eq!(candidate.candidate.model, model);
            assert!(!candidate.eligible);
            assert!(candidate
                .ineligibility_reasons
                .iter()
                .any(|reason| reason.code == expected_code));
            // A remaining control candidate on another runtime makes
            // the Grok-only remediation misleading, even on a refused decision.
            let mut mixed = decision.clone();
            let mut remaining = candidate.clone();
            remaining.candidate.runtime = "codex".into();
            mixed.candidate_set.push(remaining);
            assert!(!selection_refusal_message(&mixed, AgentRole::Supervisor)
                .contains("loaded Grok priors explicitly prohibit"));
            assert!(plan.role_models.is_empty());
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn account_observe_does_not_fill_efforts_from_priors() -> Result<()> {
        let _fixture_policy = bind_fixture_routing_policy()?;
        let observation = account_observe_result(
            "codex-cli",
            CategoryObservation::observed(ModelsObservation {
                provenance: None,
                models: vec![ObservedModel {
    access: coding_agent_manager_lib::account_authority::ModelAccessOutcome::UnknownAccess,
                    model_id: FRONTIER_PROFILE_MODEL.to_string(),
                    supported_efforts: Some(vec!["high".to_string()]),
                    default_effort: None,
                }],
            }),
            Some(CategoryObservation::unknown()),
        );
        let input =
            selection_input_with_account_observation(&observation, &AdvertisedCatalogSet::empty())?;
        let listed = input
            .catalogs
            .iter()
            .find(|catalog| catalog.runtime == "codex")
            .and_then(|catalog| {
                catalog
                    .models
                    .iter()
                    .find(|model| model.model == FRONTIER_PROFILE_MODEL)
            })
            .context("observed sol catalog row")?;
        assert_eq!(listed.supported_efforts, vec![SelectorEffort::High]);
        assert!(!listed.supported_efforts.contains(&SelectorEffort::Xhigh));
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn account_observe_unknown_quota_does_not_invent_zeros_or_price() -> Result<()> {
        let _fixture_policy = bind_fixture_routing_policy()?;
        let observation = account_observe_result(
            "codex-cli",
            observed_sol_high_xhigh(),
            Some(CategoryObservation::unknown()),
        );
        let input =
            selection_input_with_account_observation(&observation, &AdvertisedCatalogSet::empty())?;
        let pool = input
            .pools
            .iter()
            .find(|pool| pool.runtime == "codex")
            .context("codex pool")?;
        assert!(!pool.entitlement_bounded);
        assert_eq!(pool.entitlement_capacity_units, 0);
        assert_eq!(pool.entitlement_remaining_units, 0);
        assert_eq!(pool.pool_pressure_basis_points, 0);
        assert_eq!(pool.marginal_cost_microunits, 0);
        assert!(pool.observation_source.is_none());
        assert!(input.quota_source.is_none());
        assert!(!pool.admission_provenance.contains("unavailable"));
        assert!(input
            .operational_observations
            .as_ref()
            .is_some_and(|observations| observations.quota.is_none()));
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn account_observe_observed_quota_projects_utilization_without_price() -> Result<()> {
        let _fixture_policy = bind_fixture_routing_policy()?;
        let captured_at =
            crate::orchestration_event::format_rfc3339_utc(std::time::SystemTime::now())?;
        let observation = account_observe_result(
            "codex-cli",
            observed_sol_high_xhigh(),
            Some(CategoryObservation::observed(QuotaObservation {
                snapshots: vec![coding_agent_manager_lib::model::QuotaSnapshot {
                    account_id: "work".to_string(),
                    model: None,
                    utilization: 0.25,
                    window_label: Some("5h".to_string()),
                    resets_at: None,
                    captured_at,
                    source: coding_agent_manager_lib::model::QuotaSource::LocalFile,
                    account_incarnation: None,
                }],
                plan_label: None,
            })),
        );
        let input =
            selection_input_with_account_observation(&observation, &AdvertisedCatalogSet::empty())?;
        let pool = input
            .pools
            .iter()
            .find(|pool| pool.runtime == "codex")
            .context("codex pool")?;
        assert!(!pool.entitlement_bounded);
        assert_eq!(pool.entitlement_capacity_units, 0);
        assert_eq!(pool.entitlement_remaining_units, 0);
        assert_eq!(pool.pool_pressure_basis_points, 2_500);
        assert_eq!(pool.marginal_cost_microunits, 0);
        assert!(pool.admission_provenance.contains("pressure only"));
        assert!(!pool.admission_provenance.contains("unavailable"));
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn account_observe_quota_does_not_become_environment_microunits() -> Result<()> {
        let captured_at =
            crate::orchestration_event::format_rfc3339_utc(std::time::SystemTime::now())?;
        let observed_zero = account_observe_result(
            "codex-cli",
            observed_sol_high_xhigh(),
            Some(CategoryObservation::observed(QuotaObservation {
                snapshots: vec![coding_agent_manager_lib::model::QuotaSnapshot {
                    account_id: "work".to_string(),
                    model: None,
                    utilization: 0.0,
                    window_label: Some("5h".to_string()),
                    resets_at: None,
                    captured_at,
                    source: coding_agent_manager_lib::model::QuotaSource::LocalFile,
                    account_incarnation: None,
                }],
                plan_label: None,
            })),
        );
        let (kind, microunits) = account_observe_environment_decision(&observed_zero);
        assert_eq!(kind, AccountObserveOutcomeKind::Observed);
        assert_eq!(microunits, None);
        assert_eq!(
            environment_cost_microunits_from_account_observe(kind, microunits),
            None
        );

        let unknown = account_observe_result(
            "codex-cli",
            observed_sol_high_xhigh(),
            Some(CategoryObservation::unknown()),
        );
        let (kind, microunits) = account_observe_environment_decision(&unknown);
        assert_eq!(kind, AccountObserveOutcomeKind::Unknown);
        assert_eq!(microunits, None);
        assert_eq!(
            environment_cost_microunits_from_account_observe(kind, Some(0)),
            None
        );

        let failed = account_observe_result(
            "codex-cli",
            observed_sol_high_xhigh(),
            Some(CategoryObservation::failed(ObservationError {
                kind: ObservationErrorKind::Other,
                message: "quota inspect failed".to_string(),
            })),
        );
        let (kind, microunits) = account_observe_environment_decision(&failed);
        assert_eq!(kind, AccountObserveOutcomeKind::Failed);
        assert_eq!(microunits, None);
        assert_eq!(
            environment_cost_microunits_from_account_observe(kind, Some(0)),
            None
        );
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn account_observe_binding_runtime_mismatch_fail_closed() -> Result<()> {
        let _fixture_policy = bind_fixture_routing_policy()?;
        let observation = account_observe_result(
            "grok-cli",
            CategoryObservation::observed(ModelsObservation {
                provenance: None,
                models: vec![ObservedModel {
    access: coding_agent_manager_lib::account_authority::ModelAccessOutcome::UnknownAccess,
                    model_id: "grok-4.6".to_string(),
                    supported_efforts: Some(vec!["high".to_string()]),
                    default_effort: None,
                }],
            }),
            Some(CategoryObservation::unknown()),
        );
        let error =
            selection_input_with_account_observation(&observation, &AdvertisedCatalogSet::empty())
                .expect_err("provider/runtime mismatch must fail closed");
        assert!(error
            .to_string()
            .contains("does not match selected runtime"));
        Ok(())
    }

    #[test]
    fn account_observe_none_keeps_advertised_catalog_path() -> Result<()> {
        let _fixture_policy = bind_fixture_routing_policy()?;
        let advertised = advertised_with_grok(discover_grok_observation(CAPTURED_GROK_CATALOG)?);
        let priors = selector_priors_with_terminal_worker_economics()?;
        let catalogs = constructed_selection_catalogs(
            AgentRole::Worker,
            SupervisorRuntime::Grok,
            &RuntimeModelCatalog::OperatorDeclared,
            &advertised,
            &task_profile_for_role(AgentRole::Worker),
            &priors,
            None,
        )?;
        assert_eq!(catalogs.len(), 1);
        assert!(catalogs[0].revision.starts_with("grok-advertised-sha256:"));
        assert!(catalogs[0]
            .revision
            .ends_with(";auth=not_asserted_by_catalog"));
        let catalog = RuntimeModelCatalog::OperatorDeclared;
        let admission = test_admission();
        let resolved = default_resolved_profile();
        let input = selection_input_for_role(SelectionInputForRoleArgs {
            role: AgentRole::Worker,
            runtime: SupervisorRuntime::Grok,
            catalog: &catalog,
            advertised: &advertised,
            admission: &admission,
            resolved_objective_profile: &resolved,
            quota_context: None,
            quota_ledger: None,
            account_observation: None,
            signals: DynamicSignals {
                retry_count: 0,
                budget_signal: BudgetSignal::Continue,
                previous_choice: None,
                prior_failed_choices: Vec::new(),
                previous_catalog_digest: None,
                environment_rejections: Vec::new(),
                review_author_runtime: None,
                accepted_task_cost_context: None,
                accepted_task_cost_observations: Vec::new(),
            },
            debug_override: None,
            history: None,
        })?;
        assert!(input.catalogs[0]
            .revision
            .starts_with("grok-advertised-sha256:"));
        assert!(input.pools[0].admission_provenance.contains("unavailable"));
        assert!(input.pools[0].entitlement_bounded);
        assert_eq!(
            input.pools[0].entitlement_remaining_units,
            input.pools[0].entitlement_capacity_units
        );
        Ok(())
    }
    #[test]
    fn assessed_fixture_keeps_missing_assessment_and_changed_task_fail_closed() -> Result<()> {
        let _fixture_policy = bind_fixture_routing_policy()?;
        let plan = test_plan();
        let (assessment, features, frozen) = fixture_task_assessment(&plan)?;
        assessment.validate_for_task(&frozen, &plan.task)?;
        assert_eq!(
            features.scope_paths,
            routing_features_from_plan(&plan).scope_paths
        );
        let assessed = task_profile_with_assessment(
            AgentRole::Worker,
            Some(&assessment),
            Some(&features),
            Some(&frozen),
        )?;
        assert_ne!(assessed.risk, RiskLevel::Unknown);
        let unknown = task_profile_with_assessment(AgentRole::Worker, None, None, Some(&frozen))?;
        assert_eq!(unknown.risk, RiskLevel::Unknown);
        assert_eq!(unknown.context, ContextSize::Unknown);
        assert_eq!(unknown.horizon, TaskHorizon::Unknown);
        assert_eq!(unknown.boundedness, Boundedness::Unknown);
        let catalog = codex_catalog()?;
        let advertised = AdvertisedCatalogSet::empty();
        let admission = test_admission();
        let objective = default_resolved_profile();
        let unassessed_input = super::selection_input_for_role(SelectionInputForRoleArgs {
            role: AgentRole::Worker,
            runtime: SupervisorRuntime::Codex,
            catalog: &catalog,
            advertised: &advertised,
            admission: &admission,
            resolved_objective_profile: &objective,
            quota_context: None,
            quota_ledger: None,
            account_observation: None,
            signals: DynamicSignals {
                retry_count: 0,
                budget_signal: BudgetSignal::Continue,
                previous_choice: None,
                prior_failed_choices: Vec::new(),
                previous_catalog_digest: None,
                environment_rejections: Vec::new(),
                review_author_runtime: None,
                accepted_task_cost_context: None,
                accepted_task_cost_observations: Vec::new(),
            },
            debug_override: None,
            history: None,
        })?;
        let error = selection::select(&unassessed_input)
            .expect_err("generic None fixture wrapper must retain the unknown-risk refusal");
        assert!(error.to_string().contains("task.risk must be known"));
        #[cfg(target_os = "linux")]
        {
            let observations = [(
                SupervisorRuntime::Codex,
                account_observe_result("codex-cli", observed_sol_high_xhigh(), None),
            )];
            let error = super::select_normal_account_intake_with_history(
                &plan,
                &frozen,
                &observations,
                &admission,
                &objective,
                None,
            )
            .expect_err("generic None intake must retain the unknown-risk refusal");
            assert!(error.to_string().contains("task.risk must be known"));
            assert_eq!(
                crate::selection::routing_policy::current_routing_policy(),
                Some(frozen.clone())
            );
        }
        let mut missing = plan.clone();
        let error = super::initialize_supervisor_selection_with_assessment(
            &mut missing,
            SupervisorRuntime::Codex,
            &codex_catalog()?,
            &test_admission(),
            &AdvertisedCatalogSet::empty(),
            Some(&default_resolved_profile()),
            SupervisorQuotaSelectionInput::default(),
            None,
            &[],
            None,
        )
        .expect_err("production missing-assessment routing must remain unknown and fail closed");
        assert!(error.to_string().contains("task.risk must be known"));
        assert!(missing.role_models.is_empty());
        assert!(assessment
            .validate_for_task(&frozen, &format!("{} changed", plan.task))
            .is_err());
        let mut foreign = frozen.clone();
        foreign.policy.unknown_access_policy =
            crate::selection::routing_policy::UnknownAccessPolicy::Reject;
        foreign.sha256 =
            crate::artifacts::state_auth::sha256_hex(&serde_json::to_vec(&foreign.policy)?);
        assert!(assessment.validate_for_task(&foreign, &plan.task).is_err());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn account_review_assessment_refuses_omitted_changed_task_and_foreign_policy() -> Result<()> {
        use crate::selection::routing_policy::*;
        let _policy = bind_fixture_routing_policy()?;
        let plan = test_plan();
        let frozen = current_routing_policy().context("held review policy")?;
        let (assessment, _) = fixture_task_assessment_for_policy(&plan, &frozen)?;
        let observations = [(
            SupervisorRuntime::Codex,
            account_observe_result("codex-cli", observed_sol_high_xhigh(), None),
        )];
        let admission = test_admission();
        let objective = default_resolved_profile();
        let error = crate::supervise::select_account_review_auditor(
            &plan,
            &frozen,
            &observations,
            &admission,
            &objective,
        )
        .expect_err("legacy missing-assessment review must retain its refusal");
        assert!(error.to_string().contains("task.risk must be known"));
        let error = crate::supervise::select_account_review_auditor_with_assessment(
            &plan,
            &frozen,
            &observations,
            &admission,
            &objective,
            None,
        )
        .expect_err("omitted review assessment must retain its refusal");
        assert!(error.to_string().contains("task.risk must be known"));
        assert!(captured_selected_authorizations().is_empty());
        let mut changed = plan.clone();
        changed.task.push_str(" changed");
        let error = crate::supervise::select_account_review_auditor_with_assessment(
            &changed,
            &frozen,
            &observations,
            &admission,
            &objective,
            Some(&assessment),
        )
        .expect_err("assessment from another declared task cannot select a reviewer");
        assert!(error
            .to_string()
            .contains("current canonical declared task"));
        assert!(captured_selected_authorizations().is_empty());
        let mut foreign = frozen.clone();
        foreign.policy.unknown_access_policy = UnknownAccessPolicy::Reject;
        foreign.sha256 =
            crate::artifacts::state_auth::sha256_hex(&serde_json::to_vec(&foreign.policy)?);
        let (foreign_assessment, _) = fixture_task_assessment_for_policy(&plan, &foreign)?;
        let error = crate::supervise::select_account_review_auditor_with_assessment(
            &plan,
            &frozen,
            &observations,
            &admission,
            &objective,
            Some(&foreign_assessment),
        )
        .expect_err("assessment from another frozen policy cannot select a reviewer");
        assert!(error.to_string().contains("task assessment"));
        assert!(captured_selected_authorizations().is_empty());
        for ambient in [None, Some(foreign)] {
            let _ambient = bind_routing_policy(ambient)?;
            let error = crate::supervise::select_account_review_auditor_with_assessment(
                &plan,
                &frozen,
                &observations,
                &admission,
                &objective,
                Some(&assessment),
            )
            .expect_err("valid task assessment cannot substitute for the caller's policy guard");
            assert!(error.to_string().contains("matching frozen routing policy"));
            assert!(captured_selected_authorizations().is_empty());
        }
        assert_eq!(current_routing_policy(), Some(frozen));
        Ok(())
    }

    #[test]
    fn named_quota_windows_yield_exact_reset_remaining_and_activate_burn_down() {
        for (label, window_secs) in [
            ("monthly", 30 * 86_400_i64),
            ("weekly", 7 * 86_400),
            ("daily", 86_400),
            ("codex:5h", 5 * 3_600),
            ("90m", 90 * 60),
        ] {
            // Half the window remains at capture time.
            let captured = parse_quota_rfc3339_seconds("2026-12-19T00:00:00Z").expect("captured");
            let resets = captured + window_secs / 2;
            let resets_at = format_test_rfc3339(resets);
            assert_eq!(
                snapshot_reset_remaining_basis_points(
                    Some(&resets_at),
                    "2026-12-19T00:00:00Z",
                    Some(label),
                ),
                Some(5_000),
                "{label}"
            );
            // A sliver of the window remaining must surface as a small
            // reset-remaining ratio so burn-down can activate.
            let sliver = format_test_rfc3339(captured + window_secs / 100);
            let reset_bp = snapshot_reset_remaining_basis_points(
                Some(&sliver),
                "2026-12-19T00:00:00Z",
                Some(label),
            );
            assert_eq!(reset_bp, Some(100), "{label}");
            let mut pool =
                primary_pool_for_selection("codex", &test_admission(), None).expect("primary pool");
            pool.pool_pressure_basis_points = 3_000;
            pool.reset_remaining_basis_points = reset_bp;
            assert!(
                crate::selection::expiring_quota_burndown_bp(&pool).expect("burn-down") > 0,
                "burn-down must activate on {label}"
            );
        }
    }

    fn format_test_rfc3339(unix_secs: i64) -> String {
        let days = unix_secs.div_euclid(86_400);
        let rem = unix_secs.rem_euclid(86_400);
        // Civil-from-days (Howard Hinnant) for the proleptic Gregorian calendar.
        let z = days + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z.rem_euclid(146_097);
        let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let day = doy - (153 * mp + 2) / 5 + 1;
        let month = if mp < 10 { mp + 3 } else { mp - 9 };
        let year = yoe + era * 400 + i64::from(month <= 2);
        format!(
            "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
            rem / 3_600,
            rem % 3_600 / 60,
            rem % 60
        )
    }

    #[test]
    fn quota_window_and_rfc3339_parsers_project_reset_remaining_ratio() {
        assert_eq!(parse_quota_window_seconds("5h"), Some(18_000));
        assert_eq!(parse_quota_window_seconds("7d"), Some(604_800));
        assert_eq!(parse_quota_window_seconds("30m"), Some(1_800));
        assert_eq!(parse_quota_window_seconds("invalid"), None);
        assert_eq!(parse_quota_window_seconds("90m"), Some(5_400));
        assert_eq!(parse_quota_window_seconds("3mo"), Some(3 * 2_592_000));
        assert_eq!(parse_quota_window_seconds("monthly"), Some(2_592_000));
        assert_eq!(parse_quota_window_seconds("weekly"), Some(604_800));
        assert_eq!(parse_quota_window_seconds("daily"), Some(86_400));
        assert_eq!(parse_quota_window_seconds("primary:weekly"), Some(604_800));
        let captured = parse_quota_rfc3339_seconds("2026-12-19T00:00:00Z").expect("captured");
        let resets = parse_quota_rfc3339_seconds("2026-12-19T02:30:00Z").expect("resets");
        assert_eq!(resets - captured, 9_000);
        let ratio = ((resets - captured) as f64 / 18_000.0 * 10_000.0).round() as u16;
        assert_eq!(ratio, 5_000);
        // Reject malformed dates, non-numeric fractional seconds, huge years, and invalid offsets.
        for bad in [
            "2026-02-31T00:00:00Z",
            "2025-02-29T00:00:00Z",
            "2026-12-19T00:00:00.abcZ",
            "2026-12-19T00:00:00.Z",
            "2026-12-19T00:00:00+25:00",
            "2026-12-19T00:00:00-00:99",
            "2026-12-19T12:34:60Z",
            "9999999999999-01-01T00:00:00Z",
        ] {
            assert_eq!(parse_quota_rfc3339_seconds(bad), None, "must reject {bad}");
        }
        assert!(parse_quota_rfc3339_seconds("2024-02-29T12:34:56.789+09:00").is_some());

        // Multi-window effective pressure: a 90%-used window with 5% left (4.5% effective)
        // must not mask an 85%-used window with 95% left (80.75% effective).
        let short_reset = snapshot_reset_remaining_basis_points(
            Some("2026-12-19T00:15:00Z"),
            "2026-12-19T00:00:00Z",
            Some("5h"),
        );
        let long_reset = snapshot_reset_remaining_basis_points(
            Some("2026-12-25T15:36:00Z"),
            "2026-12-19T00:00:00Z",
            Some("7d"),
        );
        assert_eq!(short_reset, Some(500));
        assert_eq!(long_reset, Some(9_500));
        let winner = [(9_000_u16, short_reset), (8_500_u16, long_reset)]
            .into_iter()
            .max_by_key(|&(raw, reset)| effective_window_pressure_bp(raw, reset))
            .unwrap();
        assert_eq!(winner, (8_500, Some(9_500)));

        // Multi-bucket Codex window labels (`codex:5h`, `codex_mini:7d`) must parse
        // identically to bare durations for reset-aware pressure calculations, while
        // empty prefixes (`:5h`) and malformed suffixes fail closed.
        assert_eq!(parse_quota_window_seconds("codex:5h"), Some(18_000));
        assert_eq!(parse_quota_window_seconds("codex_mini:7d"), Some(604_800));
        assert_eq!(parse_quota_window_seconds("codex:30m"), Some(1_800));
        assert_eq!(parse_quota_window_seconds(":5h"), None);
        assert_eq!(parse_quota_window_seconds("codex:abc"), None);

        // Advancing wall-clock time (`now_unix_secs`) past `captured_at` decays
        // remaining time toward `resets_at` instead of staying frozen at capture time.
        let captured_secs = parse_quota_rfc3339_seconds("2026-12-19T00:00:00Z").unwrap();
        let four_hours_later = captured_secs + 4 * 3_600;
        let decayed = snapshot_reset_remaining_basis_points_at(
            Some("2026-12-19T05:00:00Z"),
            "2026-12-19T00:00:00Z",
            Some("codex:5h"),
            four_hours_later,
            None,
        );
        assert_eq!(decayed, Some(2_000));
        assert_eq!(
            snapshot_reset_remaining_basis_points(
                Some("2026-12-19T00:15:00Z"),
                "2026-12-19T00:00:00Z",
                Some("codex:5h"),
            ),
            Some(500)
        );
        assert_eq!(
            snapshot_reset_remaining_basis_points(
                Some("2026-12-25T15:36:00Z"),
                "2026-12-19T00:00:00Z",
                Some("codex_mini:7d"),
            ),
            Some(9_500)
        );

        // Freshness predicate matches cache/router rules: expired explicit reset or
        // reset-less snapshots older than 15 minutes are rejected.
        let now = parse_quota_rfc3339_seconds("2026-12-19T00:20:00Z").unwrap();
        assert!(!quota_snapshot_is_fresh_at(
            Some("2026-12-19T00:19:59Z"),
            "2026-12-19T00:19:00Z",
            now,
            None,
        ));
        assert!(quota_snapshot_is_fresh_at(
            Some("2026-12-19T00:20:01Z"),
            "2026-12-19T00:00:00Z",
            now,
            None,
        ));
        assert!(!quota_snapshot_is_fresh_at(
            None,
            "2026-12-19T00:04:59Z",
            now,
            None,
        ));
        assert!(quota_snapshot_is_fresh_at(
            None,
            "2026-12-19T00:05:00Z",
            now,
            None,
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn codex_adapter_rate_limit_output_feeds_scheduler_reset_pressure() -> Result<()> {
        fn sample_codex_probe(_codex_home: &std::path::Path) -> std::io::Result<Vec<u8>> {
            let now_epoch = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs() as i64;
            let reset_5h = now_epoch + 1_800; // 10% of 5h remaining
            let reset_7d = now_epoch + 544_320; // 90% of 7d remaining
            Ok(format!(
                "{{\"id\":2,\"result\":{{\"rateLimitsByLimitId\":{{\
                \"codex\":{{\"limitId\":\"codex\",\"planType\":\"pro\",\"primary\":{{\"usedPercent\":90,\"windowDurationMins\":300,\"resetsAt\":{reset_5h}}}}},\
                \"codex_mini\":{{\"limitId\":\"codex_mini\",\"planType\":\"pro\",\"secondary\":{{\"usedPercent\":80,\"windowDurationMins\":10080,\"resetsAt\":{reset_7d}}}}}\
                }}}}}}\n"
            )
            .into_bytes())
        }

        let dir = tempfile::tempdir()?;
        let codex_dir = dir.path().join(".codex");
        std::fs::create_dir_all(&codex_dir)?;
        std::fs::write(
            codex_dir.join("auth.json"),
            br#"{"tokens":{"access_token":"tok","account_id":"acct_1"}}"#,
        )?;
        let adapter =
            coding_agent_manager_lib::providers::codex_cli::CodexCliAdapter::with_home(dir.path())
                .with_quota_runner(sample_codex_probe);
        let (snapshots, plan_label) = adapter.quota_and_plan()?;
        assert_eq!(snapshots.len(), 2);
        let observation = QuotaObservation {
            snapshots,
            plan_label,
        };
        let (raw_bp, reset_bp) = observed_quota_pressure_and_reset_basis_points(&observation)
            .context("fresh observed quota snapshots")?;
        // The tightest active window (5h, 90% used) reports pressure while the
        // reset horizon is anchored to the 7d window (~90% left), so the
        // 5h window cannot trigger burn-down of a mostly fresh weekly pool.
        assert_eq!(raw_bp, 9_000);
        assert!(reset_bp.is_some_and(|bp| (8_500..=9_500).contains(&bp)));
        Ok(())
    }

    #[test]
    fn sequential_worker_retries_accumulate_prior_failed_choices_and_escalate() -> Result<()> {
        let _policy = bind_fixture_routing_policy()?;
        let mut codex_models = CodexRuntimeModelCatalog::from_slugs(["gpt-6.3-astra"])?;
        codex_models.client_version = Some("0.179.0".to_string());
        let catalog = RuntimeModelCatalog::Codex(codex_models);
        let mut plan = test_plan();
        let resolution = initialize_supervisor_selection_with_accounts(
            &mut plan,
            SupervisorRuntime::Codex,
            &catalog,
            &test_admission(),
            &AdvertisedCatalogSet::empty(),
            Some(&default_resolved_profile()),
            SupervisorQuotaSelectionInput::default(),
            None,
            &[],
        )?;
        assert!(
            resolution.selection_preflight_failure.is_none(),
            "{:?}",
            resolution.selection_preflight_failure
        );
        // Auditor must enforce minimum high effort even when gpt-6.3-astra offers low.
        let auditor_choice = resolution
            .decisions
            .iter()
            .find(|event| event.role == AgentRole::Auditor)
            .and_then(|event| event.provenance.choice.as_ref())
            .context("auditor choice")?;
        assert!(
            auditor_choice.candidate.effort >= selection::ReasoningEffort::High,
            "auditor must not drop below high: {:?}",
            auditor_choice.candidate
        );

        let mut state = resolution.automatic_state.context("automatic state")?;
        let attempt1 = state
            .decisions
            .get(&AgentRole::Worker)
            .and_then(|decision| decision.choice.as_ref())
            .context("attempt 1 worker choice")?
            .candidate
            .clone();
        assert_eq!(attempt1.effort, selection::ReasoningEffort::Low);

        let retry1 = reselect_roles_from_supplied_catalog_snapshot(
            &mut state,
            SupervisorRuntime::Codex,
            &catalog,
            &[AgentRole::Worker],
            1,
            BudgetSignal::Continue,
            &[],
        )?;
        let attempt2 = retry1.decisions[0]
            .1
            .choice
            .as_ref()
            .context("attempt 2 worker choice")?
            .candidate
            .clone();
        assert_eq!(attempt2.effort, selection::ReasoningEffort::Medium);
        assert!(retry1.decisions[0]
            .1
            .normalized_input
            .signals
            .prior_failed_choices
            .is_empty());

        let retry2 = reselect_roles_from_supplied_catalog_snapshot(
            &mut state,
            SupervisorRuntime::Codex,
            &catalog,
            &[AgentRole::Worker],
            2,
            BudgetSignal::Continue,
            &[],
        )?;
        let attempt3 = retry2.decisions[0]
            .1
            .choice
            .as_ref()
            .context("attempt 3 worker choice")?
            .candidate
            .clone();
        assert_eq!(attempt3.effort, selection::ReasoningEffort::High);
        assert_eq!(
            retry2.decisions[0]
                .1
                .normalized_input
                .signals
                .prior_failed_choices,
            vec![attempt1.clone()]
        );

        let retry3 = reselect_roles_from_supplied_catalog_snapshot(
            &mut state,
            SupervisorRuntime::Codex,
            &catalog,
            &[AgentRole::Worker],
            3,
            BudgetSignal::Continue,
            &[],
        )?;
        let attempt4 = retry3.decisions[0]
            .1
            .choice
            .as_ref()
            .context("attempt 4 worker choice")?
            .candidate
            .clone();
        assert_eq!(attempt4.effort, selection::ReasoningEffort::Xhigh);
        assert_eq!(
            retry3.decisions[0]
                .1
                .normalized_input
                .signals
                .prior_failed_choices,
            vec![attempt1.clone(), attempt2.clone()]
        );

        // Attempt 5 at saturation stays pinned at xhigh instead of dropping back.
        let retry4 = reselect_roles_from_supplied_catalog_snapshot(
            &mut state,
            SupervisorRuntime::Codex,
            &catalog,
            &[AgentRole::Worker],
            4,
            BudgetSignal::Continue,
            &[],
        )?;
        let attempt5 = retry4.decisions[0]
            .1
            .choice
            .as_ref()
            .context("attempt 5 worker choice")?
            .candidate
            .clone();
        assert_eq!(attempt5.effort, selection::ReasoningEffort::Xhigh);
        assert_eq!(
            retry4.decisions[0]
                .1
                .normalized_input
                .signals
                .prior_failed_choices,
            vec![attempt1, attempt2, attempt3]
        );

        // Cross-assignment isolation: starting a fresh retry sequence at retry_count=1
        // clears accumulated prior_failed_choices from an earlier assignment's retries.
        let fresh_retry1 = reselect_roles_from_supplied_catalog_snapshot(
            &mut state,
            SupervisorRuntime::Codex,
            &catalog,
            &[AgentRole::Worker],
            1,
            BudgetSignal::Continue,
            &[],
        )?;
        assert!(
            fresh_retry1.decisions[0]
                .1
                .normalized_input
                .signals
                .prior_failed_choices
                .is_empty(),
            "retry_count=1 must reset prior_failed_choices so earlier assignments do not leak"
        );
        Ok(())
    }

    #[test]
    fn refresh_runtime_catalogs_preserves_multi_runtime_quota_parity() -> Result<()> {
        use crate::optimizer::{
            ids::RuntimeSlug,
            quota_pools::{
                AccountId, ConsumptionLedger, EntitlementDescriptor, ExhaustionBehavior,
                NominalCapacity, PoolKind, RateLimits, ResetWindow,
            },
        };

        let _policy = bind_fixture_routing_policy()?;
        let catalog = codex_catalog()?;
        let advertised = advertised_with_grok(discover_grok_observation(&grok_listing(
            "grok-4.6",
            &["  * grok-4.6 (default)"],
        ))?);
        let mut plan = test_plan();
        let resolution = initialize_supervisor_selection(
            &mut plan,
            SupervisorRuntime::Codex,
            &catalog,
            &test_admission(),
            &advertised,
        )?;
        assert!(resolution.selection_preflight_failure.is_none());
        let auditor_baseline = &resolution
            .decisions
            .iter()
            .find(|event| event.role == AgentRole::Auditor)
            .context("auditor baseline")?
            .provenance;
        let mut input = auditor_baseline.normalized_input.clone();
        let refreshed_codex = vec![runtime_catalog_from_priors(
            "codex",
            &catalog,
            &input.task,
            &input.priors,
        )?];
        input.catalogs = refresh_runtime_catalogs(input.catalogs, "codex", refreshed_codex);
        input
            .constraints
            .allowed_runtimes
            .retain(|allowed| allowed == "codex");
        let runtimes: BTreeSet<&str> = input.catalogs.iter().map(|c| c.runtime.as_str()).collect();
        assert!(runtimes.contains("codex") && runtimes.contains("grok"));
        let pools = vec![
            EntitlementDescriptor {
                runtime: RuntimeSlug::new("codex")?,
                account: AccountId::new("primary-codex")?,
                pool_kind: PoolKind::SubscriptionIncluded,
                window: ResetWindow::None,
                nominal_capacity: NominalCapacity::Units(100),
                rate_limits: RateLimits::default(),
                priority_tier: None,
                exhaustion_behavior: ExhaustionBehavior::FailClosed,
                authorized_alternatives: Vec::new(),
                declared_list_price_microunits: None,
            },
            EntitlementDescriptor {
                runtime: RuntimeSlug::new("grok")?,
                account: AccountId::new("secondary-grok")?,
                pool_kind: PoolKind::SubscriptionIncluded,
                window: ResetWindow::None,
                nominal_capacity: NominalCapacity::Units(100),
                rate_limits: RateLimits::default(),
                priority_tier: None,
                exhaustion_behavior: ExhaustionBehavior::FailClosed,
                authorized_alternatives: Vec::new(),
                declared_list_price_microunits: None,
            },
        ];
        input.quota_source = Some(crate::optimizer::quota_pools::PoolReference {
            runtime: pools[0].runtime.clone(),
            account: pools[0].account.clone(),
            window: pools[0].window,
        });
        let mut ledger = ConsumptionLedger::new();
        for pool in &pools {
            ledger.record_delta(pool.key(), 0, 0, "rev-1")?;
        }
        selection::apply_fail_closed_quota_pools(&mut input, &pools, &ledger)
            .map_err(|err| anyhow!("two-runtime quota projection must succeed: {err}"))?;
        assert_eq!(
            input.constraints.allowed_runtimes,
            BTreeSet::from(["codex".to_string()])
        );

        // Researcher source_inputs capability filtering with attached two-runtime
        // quota must preserve catalog parity while forbidding non-supporting Grok.
        let mut researcher_input = auditor_baseline.normalized_input.clone();
        researcher_input.quota_source = Some(crate::optimizer::quota_pools::PoolReference {
            runtime: pools[0].runtime.clone(),
            account: pools[0].account.clone(),
            window: pools[0].window,
        });
        enforce_source_input_capable_researcher_selection(&mut researcher_input, true);
        selection::apply_fail_closed_quota_pools(&mut researcher_input, &pools, &ledger).map_err(
            |err| {
                anyhow!(
                    "researcher source_inputs quota projection must preserve catalog parity: {err}"
                )
            },
        )?;
        assert!(researcher_input
            .constraints
            .forbidden_runtimes
            .contains("grok"));
        assert!(!researcher_input
            .constraints
            .allowed_runtimes
            .contains("grok"));
        let researcher_decision = selection::select(&researcher_input)?;
        assert_eq!(
            researcher_decision
                .choice
                .as_ref()
                .context("researcher choice")?
                .candidate
                .runtime,
            "codex"
        );
        assert!(researcher_decision
            .candidate_set
            .iter()
            .filter(|eval| eval.candidate.runtime == "grok")
            .all(|eval| !eval.eligible));

        // Whole-plan normal-intake launch feasibility (cross-platform):
        // when the first assignment is a planning Researcher and a later
        // assignment is a direct planning Worker, selecting Claude Code as
        // primary would drop secondary Codex before preflight and make the
        // later planning Worker unlaunchable. Exclude Claude Code even though
        // the first assignment's role is Researcher.
        let mut researcher_then_planning_worker = test_plan();
        researcher_then_planning_worker.assignments = vec![
            serde_json::from_value(serde_json::json!({
                "id": "planning-researcher",
                "role": "researcher",
                "phase": "planning",
                "task": "Inspect bounded source snapshot",
                "assigned_paths": ["README.md"]
            }))?,
            serde_json::from_value(serde_json::json!({
                "id": "later-planning-worker",
                "role": "worker",
                "phase": "planning",
                "task": "Produce direct planning artifact",
                "assigned_paths": ["README.md"]
            }))?,
        ];
        assert_eq!(
            launch_incompatible_normal_intake_runtimes(
                &researcher_then_planning_worker,
                &[SupervisorRuntime::Codex, SupervisorRuntime::ClaudeCode],
            ),
            BTreeSet::from(["claude-code".to_string()]),
            "whole-plan intake compatibility must forbid Claude Code when a later planning Worker requires Codex"
        );
        let mut execution_worker_then_researcher = test_plan();
        execution_worker_then_researcher.assignments = vec![
            serde_json::from_value(serde_json::json!({
                "id": "exec-worker",
                "role": "worker",
                "phase": "execution",
                "task": "Implement bounded change",
                "assigned_paths": ["README.md"]
            }))?,
            serde_json::from_value(serde_json::json!({
                "id": "later-researcher",
                "role": "researcher",
                "phase": "planning",
                "task": "Inspect bounded source",
                "assigned_paths": ["README.md"]
            }))?,
        ];
        assert_eq!(
            launch_incompatible_normal_intake_runtimes(
                &execution_worker_then_researcher,
                &[SupervisorRuntime::Codex, SupervisorRuntime::Grok],
            ),
            BTreeSet::from(["grok".to_string()]),
            "whole-plan intake compatibility must forbid Grok when a later Researcher requires a read-only-capable runtime"
        );
        assert!(
            launch_incompatible_normal_intake_runtimes(
                &execution_worker_then_researcher,
                &[SupervisorRuntime::ClaudeCode, SupervisorRuntime::Grok],
            )
            .is_empty(),
            "Grok remains compatible when Claude Code survives alongside it for the later Researcher"
        );

        #[cfg(unix)]
        {
            // Cross-assignment Researcher isolation: a Researcher assignment WITHOUT
            // source_inputs must not inherit forbidden_runtimes from a sibling
            // Researcher assignment that required source_inputs.
            let mut mixed_research_plan = test_plan();
            mixed_research_plan.assignments = vec![
                serde_json::from_value(serde_json::json!({
                    "id": "researcher-with-sources",
                    "role": "researcher",
                    "phase": "planning",
                    "task": "Inspect bounded source snapshot",
                    "assigned_paths": ["README.md"]
                }))?,
                serde_json::from_value(serde_json::json!({
                    "id": "researcher-no-sources",
                    "role": "researcher",
                    "phase": "planning",
                    "task": "Summarize repository architecture",
                    "assigned_paths": ["README.md"]
                }))?,
            ];
            let mut source_inputs = BTreeMap::new();
            source_inputs.insert(
                "researcher-with-sources".to_string(),
                vec![
                    crate::external_agent::researcher_inputs::ResearcherSourceInput {
                        path: "README.md".to_string(),
                        sha256: "a".repeat(64),
                    },
                ],
            );
            let shapes =
                AssignmentSelectionShapes::default().with_researcher_source_inputs(&source_inputs);
            use std::os::unix::fs::PermissionsExt;
            let exec_dir = tempfile::tempdir()?;
            std::fs::set_permissions(exec_dir.path(), std::fs::Permissions::from_mode(0o755))?;
            let canonical_exec_dir = std::fs::canonicalize(exec_dir.path())?;
            let make_exec = |name: &str| -> Result<PathBuf> {
                let path = canonical_exec_dir.join(name);
                std::fs::write(&path, b"#!/bin/sh\nexit 0\n")?;
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))?;
                Ok(path)
            };
            let codex_bin = make_exec("codex")?;
            let deepseek_bin = make_exec("dsh")?;
            let grok_bin = make_exec("grok")?;
            let run_id = RunId::new("researcher-isolation-test")?;
            let _exec_guard = super::super::runtime_executables::bind_allowlist_for_test(
                &canonical_exec_dir,
                &run_id,
                SupervisorRuntime::Codex,
                &codex_bin,
                &[
                    (SupervisorRuntime::DeepSeek, deepseek_bin),
                    (SupervisorRuntime::Grok, grok_bin.clone()),
                ],
            )?;

            let (research_assessment, _, _) = fixture_task_assessment(&mixed_research_plan)?;
            let research_resolution = initialize_supervisor_selection_with_shapes(
                &mut mixed_research_plan,
                SupervisorRuntime::Codex,
                &catalog,
                &test_admission(),
                &advertised,
                Some(&default_resolved_profile()),
                SupervisorQuotaSelectionInput::default(),
                None,
                &[],
                Some(&research_assessment),
                &shapes,
            )?;
            assert!(research_resolution.selection_preflight_failure.is_none());
            let mut research_state = research_resolution
                .automatic_state
                .context("research automatic state")?;
            // Tag DeepSeek's original base pool with distinctive provenance. DeepSeek
            // is launchable for read-only Researchers without source_inputs, forbidden
            // when source_inputs are declared, while Grok is never launchable for any
            // Researcher even when executable-bound.
            let deepseek_base_pool = research_state
                .base_pools
                .get_mut(&AgentRole::Researcher)
                .and_then(|pools| pools.iter_mut().find(|pool| pool.runtime == "deepseek"))
                .context("researcher base pools must retain original deepseek pool")?;
            deepseek_base_pool.admission_provenance =
                "secondary-deepseek-research-provenance".to_string();
            deepseek_base_pool.observation_revision = "deepseek-research-rev-42".to_string();
            let expected_deepseek_provenance = deepseek_base_pool.admission_provenance.clone();
            let expected_deepseek_revision = deepseek_base_pool.observation_revision.clone();
            let restricted = reselect_assignment_from_supplied_catalog_snapshot(
                &mut research_state,
                SupervisorRuntime::Codex,
                &catalog,
                &[AgentRole::Researcher],
                0,
                BudgetSignal::Continue,
                &[],
                Some("researcher-with-sources"),
                None,
            )?;
            assert!(restricted.decisions[0]
                .1
                .normalized_input
                .constraints
                .forbidden_runtimes
                .contains("deepseek"));
            assert!(restricted.decisions[0]
                .1
                .normalized_input
                .constraints
                .forbidden_runtimes
                .contains("grok"));
            assert!(restricted.decisions[0]
                .1
                .candidate_set
                .iter()
                .filter(|candidate| matches!(
                    candidate.candidate.runtime.as_str(),
                    "deepseek" | "grok"
                ))
                .all(|candidate| !candidate.eligible));
            let unrestricted = reselect_assignment_from_supplied_catalog_snapshot(
                &mut research_state,
                SupervisorRuntime::Codex,
                &catalog,
                &[AgentRole::Researcher],
                0,
                BudgetSignal::Continue,
                &[],
                Some("researcher-no-sources"),
                None,
            )?;
            assert!(
                !unrestricted.decisions[0]
                    .1
                    .normalized_input
                    .constraints
                    .forbidden_runtimes
                    .contains("deepseek"),
                "sibling Researcher without source_inputs must not inherit forbidden_runtimes for launchable deepseek"
            );
            assert!(
                unrestricted.decisions[0]
                    .1
                    .normalized_input
                    .constraints
                    .allowed_runtimes
                    .contains("deepseek"),
                "sibling Researcher without source_inputs must restore deepseek allowlist"
            );
            assert!(
                unrestricted.decisions[0]
                    .1
                    .normalized_input
                    .constraints
                    .forbidden_runtimes
                    .contains("grok"),
                "unlaunchable Grok must remain forbidden for Researcher even without source_inputs"
            );
            assert!(
                unrestricted.decisions[0]
                    .1
                    .candidate_set
                    .iter()
                    .filter(|candidate| candidate.candidate.runtime == "grok")
                    .all(|candidate| !candidate.eligible),
                "Grok must never become an eligible Researcher candidate"
            );
            let restored_deepseek_pool = unrestricted.decisions[0]
                .1
                .normalized_input
                .pools
                .iter()
                .find(|pool| pool.runtime == "deepseek")
                .context("sibling Researcher without source_inputs must restore deepseek's pool")?;
            assert!(restored_deepseek_pool.admission_open);
            assert_eq!(
                restored_deepseek_pool.admission_provenance, expected_deepseek_provenance,
                "restored deepseek admission pool must preserve original admission provenance"
            );
            assert_eq!(
                restored_deepseek_pool.observation_revision, expected_deepseek_revision,
                "restored deepseek admission pool must preserve original observation revision"
            );
            assert!(
                unrestricted.decisions[0]
                    .1
                    .candidate_set
                    .iter()
                    .any(|candidate| {
                        candidate.candidate.runtime == "deepseek" && candidate.eligible
                    }),
                "sibling Researcher without source_inputs must have an eligible deepseek candidate"
            );
            drop(_exec_guard);

            // Excluded primary runtime (Grok) with bound eligible secondaries (Antigravity + Vibe):
            // 1. Replay must not fail with "no primary admission pool" when Grok is excluded for Researcher.
            // 2. Planning Researcher must forbid Vibe (execution-phase only) and select Antigravity.
            // 3. Execution-phase Researcher sibling must keep Vibe eligible while keeping Grok forbidden.
            let agy_bin = make_exec("agy")?;
            let vibe_bin = make_exec("vibe")?;
            let grok_primary_run = RunId::new("grok-primary-researcher-phase-test")?;
            let _grok_exec_guard = super::super::runtime_executables::bind_allowlist_for_test(
                &canonical_exec_dir,
                &grok_primary_run,
                SupervisorRuntime::Grok,
                &grok_bin,
                &[
                    (SupervisorRuntime::Antigravity, agy_bin),
                    (SupervisorRuntime::Vibe, vibe_bin),
                ],
            )?;
            let mut phase_plan = test_plan();
            phase_plan.assignments = vec![
                serde_json::from_value(serde_json::json!({
                    "id": "researcher-planning",
                    "role": "researcher",
                    "phase": "planning",
                    "task": "Analyze architecture during planning",
                    "assigned_paths": ["README.md"]
                }))?,
                serde_json::from_value(serde_json::json!({
                    "id": "researcher-execution",
                    "role": "researcher",
                    "phase": "execution",
                    "task": "Inspect files during execution",
                    "assigned_paths": ["README.md"]
                }))?,
            ];
            let (phase_assessment, _, _) = fixture_task_assessment(&phase_plan)?;
            let phase_resolution = initialize_supervisor_selection_with_shapes(
                &mut phase_plan,
                SupervisorRuntime::Grok,
                &RuntimeModelCatalog::OperatorDeclared,
                &test_admission(),
                &advertised,
                Some(&default_resolved_profile()),
                SupervisorQuotaSelectionInput::default(),
                None,
                &[],
                Some(&phase_assessment),
                &AssignmentSelectionShapes::default(),
            )?;
            assert!(
                phase_resolution.selection_preflight_failure.is_none(),
                "Grok-primary Researcher preflight with Antigravity + Vibe must succeed: {:?}",
                phase_resolution.selection_preflight_failure
            );
            let initial_researcher = phase_resolution
                .decisions
                .iter()
                .find(|event| event.role == AgentRole::Researcher)
                .context("initial Researcher decision")?;
            assert_eq!(
                initial_researcher
                    .provenance
                    .choice
                    .as_ref()
                    .map(|choice| choice.candidate.runtime.as_str()),
                Some("antigravity"),
                "plan containing a planning Researcher must exclude both Grok and Vibe in initial preflight"
            );
            let mut phase_state = phase_resolution
                .automatic_state
                .context("phase automatic state")?;

            let planning_reselect = reselect_assignment_from_supplied_catalog_snapshot(
                &mut phase_state,
                SupervisorRuntime::Grok,
                &RuntimeModelCatalog::OperatorDeclared,
                &[AgentRole::Researcher],
                0,
                BudgetSignal::Continue,
                &[],
                Some("researcher-planning"),
                None,
            )?;
            assert!(planning_reselect.decisions[0]
                .1
                .normalized_input
                .constraints
                .forbidden_runtimes
                .contains("vibe"));
            assert!(planning_reselect.decisions[0]
                .1
                .normalized_input
                .constraints
                .forbidden_runtimes
                .contains("grok"));
            assert_eq!(
                planning_reselect.decisions[0]
                    .1
                    .choice
                    .as_ref()
                    .map(|choice| choice.candidate.runtime.as_str()),
                Some("antigravity"),
                "planning Researcher must not select unlaunchable Vibe or Grok"
            );

            let execution_reselect = reselect_assignment_from_supplied_catalog_snapshot(
                &mut phase_state,
                SupervisorRuntime::Grok,
                &RuntimeModelCatalog::OperatorDeclared,
                &[AgentRole::Researcher],
                0,
                BudgetSignal::Continue,
                &[],
                Some("researcher-execution"),
                None,
            )?;
            assert!(
                !execution_reselect.decisions[0]
                    .1
                    .normalized_input
                    .constraints
                    .forbidden_runtimes
                    .contains("vibe"),
                "execution-phase Researcher sibling must keep Vibe allowed"
            );
            assert!(
                execution_reselect.decisions[0]
                    .1
                    .normalized_input
                    .constraints
                    .forbidden_runtimes
                    .contains("grok"),
                "Grok must stay forbidden even for execution-phase Researcher"
            );
            assert!(
                execution_reselect.decisions[0]
                    .1
                    .candidate_set
                    .iter()
                    .any(|candidate| candidate.candidate.runtime == "vibe" && candidate.eligible),
                "execution-phase Researcher sibling must retain eligible Vibe candidates"
            );
            drop(_grok_exec_guard);

            // Coordinated planning-root ChildOrchestrator (no nested workers) vs managed
            // execution ChildOrchestrator sibling under Codex primary with discovered
            // Vibe + Antigravity: planning coordinator must forbid unlaunchable adapter
            // subprocesses and select Codex, while the managed execution coordinator
            // sibling keeps Vibe and Antigravity eligible.
            let coord_run = RunId::new("planning-coordinator-launch-compat-test")?;
            let agy_bin2 = make_exec("agy-coord")?;
            let vibe_bin2 = make_exec("vibe-coord")?;
            let _coord_exec_guard = super::super::runtime_executables::bind_allowlist_for_test(
                &canonical_exec_dir,
                &coord_run,
                SupervisorRuntime::Codex,
                &codex_bin,
                &[
                    (SupervisorRuntime::Antigravity, agy_bin2),
                    (SupervisorRuntime::Vibe, vibe_bin2),
                ],
            )?;
            let mut coord_plan = test_plan();
            coord_plan.assignments = vec![
                serde_json::from_value(serde_json::json!({
                    "id": "planning-root",
                    "role": "child_orchestrator",
                    "phase": "planning",
                    "task": "Read-only coordinated planning gate",
                    "assigned_paths": ["src/a.rs"],
                    "worker_assignments": []
                }))?,
                serde_json::from_value(serde_json::json!({
                    "id": "execution-parent",
                    "role": "child_orchestrator",
                    "phase": "execution",
                    "task": "Delegate src/a.rs to nested worker",
                    "assigned_paths": ["src/a.rs"],
                    "worker_assignments": [
                        {
                            "id": "worker-a",
                            "role": "worker",
                            "assigned_paths": ["src/a.rs"]
                        }
                    ]
                }))?,
            ];
            let (coord_assessment, _, _) = fixture_task_assessment(&coord_plan)?;
            let coord_resolution = initialize_supervisor_selection_with_shapes(
                &mut coord_plan,
                SupervisorRuntime::Codex,
                &catalog,
                &test_admission(),
                &AdvertisedCatalogSet::empty(),
                Some(&default_resolved_profile()),
                SupervisorQuotaSelectionInput::default(),
                None,
                &[],
                Some(&coord_assessment),
                &AssignmentSelectionShapes::default(),
            )?;
            assert!(
                coord_resolution.selection_preflight_failure.is_none(),
                "coordinated planning+execution plan preflight must succeed: {:?}",
                coord_resolution.selection_preflight_failure
            );
            let initial_coord = coord_resolution
                .decisions
                .iter()
                .find(|event| event.role == AgentRole::ChildOrchestrator)
                .context("initial ChildOrchestrator decision")?;
            assert_eq!(
                initial_coord
                    .provenance
                    .choice
                    .as_ref()
                    .map(|choice| choice.candidate.runtime.as_str()),
                Some("codex"),
                "plan with planning-phase ChildOrchestrator must select launchable Codex in initial preflight"
            );
            let mut coord_state = coord_resolution
                .automatic_state
                .context("coordinated automatic state")?;

            let planning_coord = reselect_assignment_from_supplied_catalog_snapshot(
                &mut coord_state,
                SupervisorRuntime::Codex,
                &catalog,
                &[AgentRole::ChildOrchestrator],
                0,
                BudgetSignal::Continue,
                &[],
                Some("planning-root"),
                None,
            )?;
            assert!(planning_coord.decisions[0]
                .1
                .normalized_input
                .constraints
                .forbidden_runtimes
                .contains("vibe"));
            assert!(planning_coord.decisions[0]
                .1
                .normalized_input
                .constraints
                .forbidden_runtimes
                .contains("antigravity"));
            assert_eq!(
                planning_coord.decisions[0]
                    .1
                    .choice
                    .as_ref()
                    .map(|choice| choice.candidate.runtime.as_str()),
                Some("codex"),
                "planning-phase ChildOrchestrator must select Codex instead of unlaunchable Vibe"
            );

            let execution_coord = reselect_assignment_from_supplied_catalog_snapshot(
                &mut coord_state,
                SupervisorRuntime::Codex,
                &catalog,
                &[AgentRole::ChildOrchestrator],
                0,
                BudgetSignal::Continue,
                &[],
                Some("execution-parent"),
                None,
            )?;
            assert!(
                !execution_coord.decisions[0]
                    .1
                    .normalized_input
                    .constraints
                    .forbidden_runtimes
                    .contains("vibe"),
                "managed execution ChildOrchestrator sibling must keep Vibe allowed"
            );
            assert!(
                execution_coord.decisions[0]
                    .1
                    .candidate_set
                    .iter()
                    .any(|candidate| candidate.candidate.runtime == "vibe" && candidate.eligible),
                "managed execution ChildOrchestrator sibling must retain eligible Vibe candidates"
            );
            assert!(
                execution_coord.decisions[0]
                    .1
                    .candidate_set
                    .iter()
                    .any(|candidate| {
                        candidate.candidate.runtime == "antigravity" && candidate.eligible
                    }),
                "managed execution ChildOrchestrator sibling must retain eligible Antigravity candidates"
            );

            // Primary-selection launch compatibility (normal intake path): when a
            // coordinated planning-root plan ranks Codex against a cheaper Claude Code
            // candidate before primary selection, apply_plan_launch_compatibility_for_role
            // must exclude unlaunchable Claude Code so Codex wins primary selection.
            let mut intake_input = initial_coord.provenance.normalized_input.clone();
            let claude_catalog = runtime_catalog_from_priors(
                "claude-code",
                &RuntimeModelCatalog::OperatorDeclared,
                &intake_input.task,
                &intake_input.priors,
            )?;
            intake_input.catalogs.push(claude_catalog);
            intake_input
                .constraints
                .allowed_runtimes
                .insert("claude-code".to_string());
            intake_input.constraints.forbidden_runtimes.clear();
            let mut claude_pool = intake_input.pools[0].clone();
            claude_pool.runtime = "claude-code".to_string();
            intake_input.pools.push(claude_pool);
            for prior in intake_input
                .priors
                .models
                .iter_mut()
                .filter(|prior| prior.runtime == "claude-code")
            {
                for fit in &mut prior.class_fit {
                    fit.execution_cost_microunits = 1_000;
                    fit.review_cost_microunits = 1_000;
                    fit.rework_cost_microunits = 1_000;
                    fit.rereview_cost_microunits = 1_000;
                }
            }
            apply_plan_launch_compatibility_for_role(
                &coord_plan,
                AgentRole::ChildOrchestrator,
                &mut intake_input,
                false,
            );
            assert!(
                intake_input
                    .constraints
                    .forbidden_runtimes
                    .contains("claude-code"),
                "normal intake launch compatibility must exclude Claude Code for planning coordinators"
            );
            let intake_receipt = initial_coord
                .provenance
                .routing_policy
                .as_ref()
                .context("intake routing policy receipt")?;
            let intake_decision = selection::select_with_loaded_routing_policy(
                &intake_input,
                &[],
                Some(intake_receipt),
            )?;
            assert_eq!(
                intake_decision
                    .choice
                    .as_ref()
                    .map(|choice| choice.candidate.runtime.as_str()),
                Some("codex"),
                "normal intake must select launchable Codex rather than cheaper unlaunchable Claude Code"
            );

            // Direct planning-phase Worker vs execution-phase Worker sibling under Codex
            // primary with discovered Vibe + Antigravity: planning Worker must forbid
            // execution-only adapters and select Codex (in both preflight/intake and replay),
            // while execution-phase Worker sibling keeps Vibe and Antigravity eligible.
            let mut worker_phase_plan = test_plan();
            worker_phase_plan.assignments = vec![
                serde_json::from_value(serde_json::json!({
                    "id": "planning-worker",
                    "role": "worker",
                    "role_category": "non_delegating_terminal_worker",
                    "phase": "planning",
                    "task": "Draft implementation plan for src/a.rs",
                    "assigned_paths": ["src/a.rs"],
                    "worker_assignments": []
                }))?,
                serde_json::from_value(serde_json::json!({
                    "id": "execution-worker",
                    "role": "worker",
                    "role_category": "non_delegating_terminal_worker",
                    "phase": "execution",
                    "task": "Implement src/a.rs",
                    "assigned_paths": ["src/a.rs"],
                    "worker_assignments": []
                }))?,
            ];
            let (worker_phase_assessment, _, _) = fixture_task_assessment(&worker_phase_plan)?;
            let worker_phase_resolution = initialize_supervisor_selection_with_shapes(
                &mut worker_phase_plan,
                SupervisorRuntime::Codex,
                &catalog,
                &test_admission(),
                &AdvertisedCatalogSet::empty(),
                Some(&default_resolved_profile()),
                SupervisorQuotaSelectionInput::default(),
                None,
                &[],
                Some(&worker_phase_assessment),
                &AssignmentSelectionShapes::default(),
            )?;
            assert!(
                worker_phase_resolution
                    .selection_preflight_failure
                    .is_none(),
                "planning+execution Worker preflight must succeed: {:?}",
                worker_phase_resolution.selection_preflight_failure
            );
            let initial_worker = worker_phase_resolution
                .decisions
                .iter()
                .find(|event| event.role == AgentRole::Worker)
                .context("initial Worker decision")?;
            assert_eq!(
                initial_worker
                    .provenance
                    .choice
                    .as_ref()
                    .map(|choice| choice.candidate.runtime.as_str()),
                Some("codex"),
                "plan with planning-phase Worker must select launchable Codex in preflight"
            );
            let mut worker_phase_state = worker_phase_resolution
                .automatic_state
                .context("worker phase automatic state")?;

            let planning_worker_reselect = reselect_assignment_from_supplied_catalog_snapshot(
                &mut worker_phase_state,
                SupervisorRuntime::Codex,
                &catalog,
                &[AgentRole::Worker],
                0,
                BudgetSignal::Continue,
                &[],
                Some("planning-worker"),
                None,
            )?;
            assert!(planning_worker_reselect.decisions[0]
                .1
                .normalized_input
                .constraints
                .forbidden_runtimes
                .contains("vibe"));
            assert!(planning_worker_reselect.decisions[0]
                .1
                .normalized_input
                .constraints
                .forbidden_runtimes
                .contains("antigravity"));
            assert_eq!(
                planning_worker_reselect.decisions[0]
                    .1
                    .choice
                    .as_ref()
                    .map(|choice| choice.candidate.runtime.as_str()),
                Some("codex"),
                "planning-phase Worker must select launchable Codex instead of Vibe"
            );

            let execution_worker_reselect = reselect_assignment_from_supplied_catalog_snapshot(
                &mut worker_phase_state,
                SupervisorRuntime::Codex,
                &catalog,
                &[AgentRole::Worker],
                0,
                BudgetSignal::Continue,
                &[],
                Some("execution-worker"),
                None,
            )?;
            assert!(
                !execution_worker_reselect.decisions[0]
                    .1
                    .normalized_input
                    .constraints
                    .forbidden_runtimes
                    .contains("vibe"),
                "execution-phase Worker sibling must keep Vibe allowed"
            );
            assert!(
                execution_worker_reselect.decisions[0]
                    .1
                    .candidate_set
                    .iter()
                    .any(|candidate| candidate.candidate.runtime == "vibe" && candidate.eligible),
                "execution-phase Worker sibling must retain eligible Vibe candidates"
            );
            assert!(
                execution_worker_reselect.decisions[0]
                    .1
                    .candidate_set
                    .iter()
                    .any(|candidate| {
                        candidate.candidate.runtime == "antigravity" && candidate.eligible
                    }),
                "execution-phase Worker sibling must retain eligible Antigravity candidates"
            );

            // Intake compatibility for planning Worker: Claude Code must be excluded
            // before primary ranking so Codex wins.
            let mut worker_intake_input = initial_worker.provenance.normalized_input.clone();
            let claude_worker_catalog = runtime_catalog_from_priors(
                "claude-code",
                &RuntimeModelCatalog::OperatorDeclared,
                &worker_intake_input.task,
                &worker_intake_input.priors,
            )?;
            worker_intake_input.catalogs.push(claude_worker_catalog);
            worker_intake_input
                .constraints
                .allowed_runtimes
                .insert("claude-code".to_string());
            worker_intake_input.constraints.forbidden_runtimes.clear();
            let mut claude_worker_pool = worker_intake_input.pools[0].clone();
            claude_worker_pool.runtime = "claude-code".to_string();
            worker_intake_input.pools.push(claude_worker_pool);
            apply_plan_launch_compatibility_for_role(
                &worker_phase_plan,
                AgentRole::Worker,
                &mut worker_intake_input,
                false,
            );
            assert!(worker_intake_input
                .constraints
                .forbidden_runtimes
                .contains("claude-code"));

            // P2-2 quota parity for bound DeepSeek + Researcher (cross-platform
            // Unix proof): attaching a two-runtime `{codex, deepseek}` quota
            // config must succeed across Researcher AND mandatory judgment
            // roles (`Supervisor`, `GateClassifier`, `Auditor`) and `Worker`
            // while keeping DeepSeek strictly forbidden on every non-Researcher
            // role.
            let quota_repo_dir = tempfile::tempdir()?;
            git2::Repository::init(quota_repo_dir.path())?;
            let quota_repo = std::fs::canonicalize(quota_repo_dir.path())?;
            let ds_run_id = RunId::new("deepseek-quota-parity-test")?;
            let _ds_exec_guard = super::super::runtime_executables::bind_allowlist_for_test(
                &quota_repo,
                &ds_run_id,
                SupervisorRuntime::Codex,
                &codex_bin,
                &[(SupervisorRuntime::DeepSeek, make_exec("dsh-quota")?)],
            )?;
            let mut ds_prior = codex_prior_for(|_| true)?;
            ds_prior.runtime = "deepseek".into();
            ds_prior.model = "deepseek-v4-1-flash-quota".into();
            ds_prior.observed_on = "2026-12-19".into();
            ds_prior.source_id = "synthetic-deepseek-quota-parity".into();
            std::fs::write(
                quota_repo.join("ds-priors.json"),
                serde_json::to_vec(&serde_json::json!({
                    "schema_version": 1,
                    "dataset_id": "deepseek-quota-parity-fixture",
                    "revision": "synthetic-v1",
                    "published_on": "2026-12-19",
                    "models": [ds_prior],
                    "capability_policy": default_model_capability_policy(),
                }))?,
            )?;
            let _ds_priors =
                super::super::prior_input::bind_operator_prior_data(&quota_repo, "ds-priors.json")?;
            let ds_quota_config = crate::optimizer::quota_pools::QuotaConfig {
                version: crate::optimizer::quota_pools::QUOTA_CONFIG_VERSION,
                pools: vec![
                    EntitlementDescriptor {
                        runtime: RuntimeSlug::new("codex")?,
                        account: AccountId::new("primary-codex")?,
                        pool_kind: PoolKind::SubscriptionIncluded,
                        window: ResetWindow::None,
                        nominal_capacity: NominalCapacity::Units(100),
                        rate_limits: RateLimits::default(),
                        priority_tier: None,
                        exhaustion_behavior: ExhaustionBehavior::FailClosed,
                        authorized_alternatives: Vec::new(),
                        declared_list_price_microunits: None,
                    },
                    EntitlementDescriptor {
                        runtime: RuntimeSlug::new("deepseek")?,
                        account: AccountId::new("secondary-deepseek")?,
                        pool_kind: PoolKind::SubscriptionIncluded,
                        window: ResetWindow::None,
                        nominal_capacity: NominalCapacity::Units(100),
                        rate_limits: RateLimits::default(),
                        priority_tier: None,
                        exhaustion_behavior: ExhaustionBehavior::FailClosed,
                        authorized_alternatives: Vec::new(),
                        declared_list_price_microunits: None,
                    },
                ],
            };
            ds_quota_config.validate()?;
            let mut ds_consumption_ledger = ConsumptionLedger::new();
            for pool in &ds_quota_config.pools {
                ds_consumption_ledger.record_delta(pool.key(), 0, 0, "ds-rev-1")?;
            }
            let ds_quota_context = LiveQuotaSelectionContext {
                repo: quota_repo.clone(),
                relative_path: PathBuf::from("quota.json"),
                config: ds_quota_config,
            };
            let admission = test_admission();
            let objective = default_resolved_profile();
            let empty_advertised = AdvertisedCatalogSet::empty();
            for role in [
                AgentRole::Supervisor,
                AgentRole::GateClassifier,
                AgentRole::Auditor,
                AgentRole::Worker,
            ] {
                let mut role_input = selection_input_for_role(SelectionInputForRoleArgs {
                    role,
                    runtime: SupervisorRuntime::Codex,
                    catalog: &catalog,
                    advertised: &empty_advertised,
                    admission: &admission,
                    resolved_objective_profile: &objective,
                    quota_context: None,
                    quota_ledger: None,
                    account_observation: None,
                    signals: DynamicSignals {
                        retry_count: 0,
                        budget_signal: BudgetSignal::Continue,
                        previous_choice: None,
                        prior_failed_choices: Vec::new(),
                        previous_catalog_digest: None,
                        environment_rejections: Vec::new(),
                        review_author_runtime: None,
                        accepted_task_cost_context: None,
                        accepted_task_cost_observations: Vec::new(),
                    },
                    debug_override: None,
                    history: None,
                })?;
                assert!(
                    role_input
                        .catalogs
                        .iter()
                        .all(|catalog| catalog.runtime != "deepseek"),
                    "{role:?} must not expose deepseek without quota parity"
                );
                ensure_configured_secondary_quota_parity(
                    &mut role_input,
                    role,
                    Some(&ds_quota_context),
                )?;
                selection_preflight::apply_frozen_quota(
                    &mut role_input,
                    SupervisorRuntime::Codex,
                    Some(&ds_quota_context),
                    Some(&ds_consumption_ledger),
                )?;
                let runtimes: BTreeSet<&str> = role_input
                    .catalogs
                    .iter()
                    .map(|c| c.runtime.as_str())
                    .collect();
                assert_eq!(
                    runtimes,
                    BTreeSet::from(["codex", "deepseek"]),
                    "{role:?} must preserve codex+deepseek catalog parity under quota"
                );
                assert!(
                    role_input
                        .constraints
                        .forbidden_runtimes
                        .contains("deepseek"),
                    "{role:?} must unconditionally forbid deepseek"
                );
                let decision = selection::select(&role_input)?;
                assert_eq!(
                    decision
                        .choice
                        .as_ref()
                        .map(|choice| choice.candidate.runtime.as_str()),
                    Some("codex"),
                    "{role:?} must select codex, never deepseek"
                );
            }
            let mut researcher_quota_input = selection_input_for_role(SelectionInputForRoleArgs {
                role: AgentRole::Researcher,
                runtime: SupervisorRuntime::Codex,
                catalog: &catalog,
                advertised: &empty_advertised,
                admission: &admission,
                resolved_objective_profile: &objective,
                quota_context: None,
                quota_ledger: None,
                account_observation: None,
                signals: DynamicSignals {
                    retry_count: 0,
                    budget_signal: BudgetSignal::Continue,
                    previous_choice: None,
                    prior_failed_choices: Vec::new(),
                    previous_catalog_digest: None,
                    environment_rejections: Vec::new(),
                    review_author_runtime: None,
                    accepted_task_cost_context: None,
                    accepted_task_cost_observations: Vec::new(),
                },
                debug_override: None,
                history: None,
            })?;
            ensure_configured_secondary_quota_parity(
                &mut researcher_quota_input,
                AgentRole::Researcher,
                Some(&ds_quota_context),
            )?;
            selection_preflight::apply_frozen_quota(
                &mut researcher_quota_input,
                SupervisorRuntime::Codex,
                Some(&ds_quota_context),
                Some(&ds_consumption_ledger),
            )?;
            assert!(
                !researcher_quota_input
                    .constraints
                    .forbidden_runtimes
                    .contains("deepseek"),
                "eligible Researcher must keep deepseek allowed under codex+deepseek quota"
            );
            let researcher_quota_decision = selection::select(&researcher_quota_input)?;
            assert!(
                researcher_quota_decision
                    .candidate_set
                    .iter()
                    .any(|eval| eval.candidate.runtime == "deepseek" && eval.eligible),
                "eligible Researcher must retain eligible deepseek candidates under quota parity"
            );

            // P2-1 cross-platform quota-feasibility check: when `{codex, claude-code}`
            // quota pools are configured, selecting Claude Code as primary drops
            // secondary Codex and breaks exact quota parity, so Claude Code must
            // be excluded even for an execution-only Worker plan; conversely, a
            // Claude-only quota excludes Codex.
            let mut simple_exec_plan = test_plan();
            simple_exec_plan.assignments = vec![serde_json::from_value(serde_json::json!({
                "id": "exec-only",
                "role": "worker",
                "phase": "execution",
                "task": "Update helper",
                "assigned_paths": ["README.md"]
            }))?];
            let codex_and_claude_quota =
                BTreeSet::from(["codex".to_string(), "claude-code".to_string()]);
            assert_eq!(
                launch_incompatible_normal_intake_runtimes_with_quota(
                    &simple_exec_plan,
                    &[SupervisorRuntime::Codex, SupervisorRuntime::ClaudeCode],
                    Some(&codex_and_claude_quota),
                ),
                BTreeSet::from(["claude-code".to_string()]),
                "codex+claude-code quota must exclude Claude Code primary because secondary Codex would be dropped"
            );
            let claude_only_quota = BTreeSet::from(["claude-code".to_string()]);
            assert_eq!(
                launch_incompatible_normal_intake_runtimes_with_quota(
                    &simple_exec_plan,
                    &[SupervisorRuntime::Codex, SupervisorRuntime::ClaudeCode],
                    Some(&claude_only_quota),
                ),
                BTreeSet::from(["codex".to_string()]),
                "claude-code-only quota must exclude unconfigured Codex primary"
            );

            // P2-2 thread-local operator quota binding propagation: capturing and
            // installing `current_operator_quota_config_binding` restores the bound
            // quota config inside concurrent assignment threads and restores prior
            // thread-local state on drop.
            std::fs::write(
                quota_repo.join("thread-quota.json"),
                serde_json::to_vec(&ds_quota_context.config)?,
            )?;
            {
                let _bound_quota =
                    super::super::bind_operator_quota_config(&quota_repo, "thread-quota.json")?;
                let captured = super::super::current_operator_quota_config_binding();
                assert!(captured.is_some());
                let repo_for_thread = quota_repo.clone();
                let observed_in_thread = std::thread::spawn(move || {
                    assert!(super::super::current_operator_quota_config_binding().is_none());
                    let _guard = super::super::install_operator_quota_config_binding(captured);
                    let live = super::super::live_quota_context_for_run(&repo_for_thread)
                        .expect("thread quota context lookup");
                    live.map(|ctx| ctx.relative_path)
                })
                .join()
                .expect("quota propagation test thread");
                assert_eq!(observed_in_thread, Some(PathBuf::from("thread-quota.json")));
            }
            assert!(super::super::current_operator_quota_config_binding().is_none());

            // P2-3 strict DeepSeek Worker exclusion under attached quota config:
            // even when a pre-populated qualification Worker catalog already
            // contains `"deepseek"`, attaching `{codex, deepseek}` quota must
            // still mark `"deepseek"` forbidden on non-Researcher roles.
            let ds_worker_override = DebugOverride {
                candidate: CandidateKey {
                    account_id: None,
                    runtime: "deepseek".into(),
                    model: "deepseek-v4-1-flash-quota".into(),
                    effort: SelectorEffort::High,
                },
                requested_by: "supervisor_plan.role_models".into(),
                reason: "qualification override under quota".into(),
            };
            let mut ds_qual_worker_input = selection_input_for_role(SelectionInputForRoleArgs {
                role: AgentRole::Worker,
                runtime: SupervisorRuntime::Codex,
                catalog: &catalog,
                advertised: &empty_advertised,
                admission: &admission,
                resolved_objective_profile: &objective,
                quota_context: None,
                quota_ledger: None,
                account_observation: None,
                signals: DynamicSignals {
                    retry_count: 0,
                    budget_signal: BudgetSignal::Continue,
                    previous_choice: None,
                    prior_failed_choices: Vec::new(),
                    previous_catalog_digest: None,
                    environment_rejections: Vec::new(),
                    review_author_runtime: None,
                    accepted_task_cost_context: None,
                    accepted_task_cost_observations: Vec::new(),
                },
                debug_override: Some(ds_worker_override),
                history: None,
            })?;
            if !ds_qual_worker_input
                .catalogs
                .iter()
                .any(|c| c.runtime == "deepseek")
            {
                let ds_qual_catalog = runtime_catalog_from_priors(
                    "deepseek",
                    &RuntimeModelCatalog::OperatorDeclared,
                    &ds_qual_worker_input.task,
                    &ds_qual_worker_input.priors,
                )?;
                ds_qual_worker_input.catalogs.push(ds_qual_catalog);
                ds_qual_worker_input
                    .constraints
                    .allowed_runtimes
                    .insert("deepseek".to_string());
            }
            ensure_configured_secondary_quota_parity(
                &mut ds_qual_worker_input,
                AgentRole::Worker,
                Some(&ds_quota_context),
            )?;
            selection_preflight::apply_frozen_quota(
                &mut ds_qual_worker_input,
                SupervisorRuntime::Codex,
                Some(&ds_quota_context),
                Some(&ds_consumption_ledger),
            )?;
            assert!(
                ds_qual_worker_input
                    .constraints
                    .forbidden_runtimes
                    .contains("deepseek"),
                "attached quota config must enforce strict non-Researcher deepseek exclusion even with qualification catalog present"
            );
            let ds_qual_decision = selection::select(&ds_qual_worker_input)?;
            assert_eq!(ds_qual_decision.status, DecisionStatus::FailClosed);

            // P2-4 explicit role override with configured Vibe/Antigravity quota
            // pools: specifying a Codex Worker override must keep Vibe and
            // Antigravity catalogs present for exact quota parity while forbidding
            // non-target runtimes so Codex wins cleanly.
            let va_run_id = RunId::new("vibe-agy-override-quota-parity")?;
            let _va_exec_guard = super::super::runtime_executables::bind_allowlist_for_test(
                &quota_repo,
                &va_run_id,
                SupervisorRuntime::Codex,
                &codex_bin,
                &[
                    (SupervisorRuntime::Vibe, make_exec("vibe-quota")?),
                    (SupervisorRuntime::Antigravity, make_exec("agy-quota")?),
                ],
            )?;
            let va_quota_config = crate::optimizer::quota_pools::QuotaConfig {
                version: crate::optimizer::quota_pools::QUOTA_CONFIG_VERSION,
                pools: vec![
                    EntitlementDescriptor {
                        runtime: RuntimeSlug::new("codex")?,
                        account: AccountId::new("primary-codex")?,
                        pool_kind: PoolKind::SubscriptionIncluded,
                        window: ResetWindow::None,
                        nominal_capacity: NominalCapacity::Units(100),
                        rate_limits: RateLimits::default(),
                        priority_tier: None,
                        exhaustion_behavior: ExhaustionBehavior::FailClosed,
                        authorized_alternatives: Vec::new(),
                        declared_list_price_microunits: None,
                    },
                    EntitlementDescriptor {
                        runtime: RuntimeSlug::new("vibe")?,
                        account: AccountId::new("secondary-vibe")?,
                        pool_kind: PoolKind::SubscriptionIncluded,
                        window: ResetWindow::None,
                        nominal_capacity: NominalCapacity::Units(100),
                        rate_limits: RateLimits::default(),
                        priority_tier: None,
                        exhaustion_behavior: ExhaustionBehavior::FailClosed,
                        authorized_alternatives: Vec::new(),
                        declared_list_price_microunits: None,
                    },
                    EntitlementDescriptor {
                        runtime: RuntimeSlug::new("antigravity")?,
                        account: AccountId::new("secondary-agy")?,
                        pool_kind: PoolKind::SubscriptionIncluded,
                        window: ResetWindow::None,
                        nominal_capacity: NominalCapacity::Units(100),
                        rate_limits: RateLimits::default(),
                        priority_tier: None,
                        exhaustion_behavior: ExhaustionBehavior::FailClosed,
                        authorized_alternatives: Vec::new(),
                        declared_list_price_microunits: None,
                    },
                ],
            };
            va_quota_config.validate()?;
            let mut va_ledger = ConsumptionLedger::new();
            for pool in &va_quota_config.pools {
                va_ledger.record_delta(pool.key(), 0, 0, "va-rev-1")?;
            }
            let va_quota_context = LiveQuotaSelectionContext {
                repo: quota_repo.clone(),
                relative_path: PathBuf::from("va-quota.json"),
                config: va_quota_config,
            };
            let codex_worker_override = DebugOverride {
                candidate: CandidateKey {
                    account_id: None,
                    runtime: "codex".into(),
                    model: FRONTIER_PROFILE_MODEL.into(),
                    effort: SelectorEffort::High,
                },
                requested_by: "supervisor_plan.role_models".into(),
                reason: "explicit Codex Worker override under multi-runtime quota".into(),
            };
            let mut va_override_input = selection_input_for_role(SelectionInputForRoleArgs {
                role: AgentRole::Worker,
                runtime: SupervisorRuntime::Codex,
                catalog: &catalog,
                advertised: &empty_advertised,
                admission: &admission,
                resolved_objective_profile: &objective,
                quota_context: None,
                quota_ledger: None,
                account_observation: None,
                signals: DynamicSignals {
                    retry_count: 0,
                    budget_signal: BudgetSignal::Continue,
                    previous_choice: None,
                    prior_failed_choices: Vec::new(),
                    previous_catalog_digest: None,
                    environment_rejections: Vec::new(),
                    review_author_runtime: None,
                    accepted_task_cost_context: None,
                    accepted_task_cost_observations: Vec::new(),
                },
                debug_override: Some(codex_worker_override),
                history: None,
            })?;
            ensure_configured_secondary_quota_parity(
                &mut va_override_input,
                AgentRole::Worker,
                Some(&va_quota_context),
            )?;
            selection_preflight::apply_frozen_quota(
                &mut va_override_input,
                SupervisorRuntime::Codex,
                Some(&va_quota_context),
                Some(&va_ledger),
            )?;
            let va_runtimes: BTreeSet<&str> = va_override_input
                .catalogs
                .iter()
                .map(|c| c.runtime.as_str())
                .collect();
            assert_eq!(
                va_runtimes,
                BTreeSet::from(["codex", "vibe", "antigravity"]),
                "explicit Codex override must preserve bound Vibe and Antigravity catalogs for quota parity"
            );
            assert!(va_override_input
                .constraints
                .forbidden_runtimes
                .contains("vibe"));
            assert!(va_override_input
                .constraints
                .forbidden_runtimes
                .contains("antigravity"));
            let va_override_decision = selection::select(&va_override_input)?;
            assert_eq!(
                va_override_decision
                    .choice
                    .as_ref()
                    .map(|choice| choice.candidate.runtime.as_str()),
                Some("codex"),
                "explicit Codex override must select Codex cleanly under codex+vibe+antigravity quota"
            );
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn deepseek_quota_parity_succeeds_across_researcher_and_mandatory_judgment_roles() -> Result<()>
    {
        use crate::optimizer::{
            ids::RuntimeSlug,
            quota_pools::{
                AccountId, EntitlementDescriptor, ExhaustionBehavior, NominalCapacity, PoolKind,
                QuotaConfig, RateLimits, ResetWindow, QUOTA_CONFIG_VERSION,
            },
        };
        use std::os::unix::fs::PermissionsExt;

        let _policy = bind_fixture_routing_policy()?;
        let quota_repo_dir = tempfile::tempdir()?;
        git2::Repository::init(quota_repo_dir.path())?;
        let quota_repo = std::fs::canonicalize(quota_repo_dir.path())?;
        let exec_dir = tempfile::tempdir()?;
        std::fs::set_permissions(exec_dir.path(), std::fs::Permissions::from_mode(0o755))?;
        let canonical_exec_dir = std::fs::canonicalize(exec_dir.path())?;
        let make_exec = |name: &str| -> Result<PathBuf> {
            let path = canonical_exec_dir.join(name);
            std::fs::write(&path, b"#!/bin/sh\nexit 0\n")?;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))?;
            Ok(path)
        };
        let codex_bin = make_exec("codex")?;
        let deepseek_bin = make_exec("dsh")?;
        let ds_run_id = RunId::new("deepseek-quota-parity-linux-test")?;
        let _ds_exec_guard = super::super::runtime_executables::bind_new(
            &quota_repo,
            &ds_run_id,
            SupervisorRuntime::Codex,
            &codex_bin,
            &[(SupervisorRuntime::DeepSeek, deepseek_bin)],
        )?;
        let mut ds_prior = codex_prior_for(|_| true)?;
        ds_prior.runtime = "deepseek".into();
        ds_prior.model = "deepseek-v4-1-flash-quota".into();
        ds_prior.observed_on = "2026-12-19".into();
        ds_prior.source_id = "synthetic-deepseek-quota-parity-linux".into();
        std::fs::write(
            quota_repo.join("ds-priors.json"),
            serde_json::to_vec(&serde_json::json!({
                "schema_version": 1,
                "dataset_id": "deepseek-quota-parity-linux-fixture",
                "revision": "synthetic-v1",
                "published_on": "2026-12-19",
                "models": [ds_prior],
                "capability_policy": default_model_capability_policy(),
            }))?,
        )?;
        let _ds_priors =
            super::super::prior_input::bind_operator_prior_data(&quota_repo, "ds-priors.json")?;
        let ds_quota_config = QuotaConfig {
            version: QUOTA_CONFIG_VERSION,
            pools: vec![
                EntitlementDescriptor {
                    runtime: RuntimeSlug::new("codex")?,
                    account: AccountId::new("primary-codex")?,
                    pool_kind: PoolKind::SubscriptionIncluded,
                    window: ResetWindow::None,
                    nominal_capacity: NominalCapacity::Units(100),
                    rate_limits: RateLimits::default(),
                    priority_tier: None,
                    exhaustion_behavior: ExhaustionBehavior::FailClosed,
                    authorized_alternatives: Vec::new(),
                    declared_list_price_microunits: None,
                },
                EntitlementDescriptor {
                    runtime: RuntimeSlug::new("deepseek")?,
                    account: AccountId::new("secondary-deepseek")?,
                    pool_kind: PoolKind::SubscriptionIncluded,
                    window: ResetWindow::None,
                    nominal_capacity: NominalCapacity::Units(100),
                    rate_limits: RateLimits::default(),
                    priority_tier: None,
                    exhaustion_behavior: ExhaustionBehavior::FailClosed,
                    authorized_alternatives: Vec::new(),
                    declared_list_price_microunits: None,
                },
            ],
        };
        ds_quota_config.validate()?;
        let mut ds_quota_ledger = RunBudgetLedger::new(RunBudgetLimits::default())?;
        ds_quota_ledger.attach_quota_config(&quota_repo, ds_run_id.as_str(), &ds_quota_config)?;
        let ds_quota_context = LiveQuotaSelectionContext {
            repo: quota_repo.clone(),
            relative_path: PathBuf::from("quota.json"),
            config: ds_quota_config,
        };
        let catalog = codex_catalog()?;
        let mut ds_research_plan = test_plan();
        ds_research_plan.assignments = vec![serde_json::from_value(serde_json::json!({
            "id": "research-quota",
            "role": "researcher",
            "phase": "execution",
            "task": "Inspect bounded source snapshot",
            "assigned_paths": ["README.md"]
        }))?];
        let (ds_assessment, _, _) = fixture_task_assessment(&ds_research_plan)?;
        let ds_resolution = initialize_supervisor_selection_with_assessment(
            &mut ds_research_plan,
            SupervisorRuntime::Codex,
            &catalog,
            &test_admission(),
            &AdvertisedCatalogSet::empty(),
            Some(&default_resolved_profile()),
            SupervisorQuotaSelectionInput {
                context: Some(&ds_quota_context),
                ledger: Some(&ds_quota_ledger),
            },
            None,
            &[],
            Some(&ds_assessment),
        )?;
        assert!(
            ds_resolution.selection_preflight_failure.is_none(),
            "codex+deepseek quota parity preflight must succeed: {:?}",
            ds_resolution.selection_preflight_failure
        );
        for role in [
            AgentRole::Supervisor,
            AgentRole::GateClassifier,
            AgentRole::Auditor,
        ] {
            let event = ds_resolution
                .decisions
                .iter()
                .find(|decision| decision.role == role)
                .with_context(|| format!("missing mandatory judgment role {role:?}"))?;
            assert!(event
                .provenance
                .normalized_input
                .constraints
                .forbidden_runtimes
                .contains("deepseek"));
            assert_eq!(
                event
                    .provenance
                    .choice
                    .as_ref()
                    .map(|choice| choice.candidate.runtime.as_str()),
                Some("codex")
            );
        }
        let mut ds_state = ds_resolution
            .automatic_state
            .context("deepseek quota automatic state")?;
        let ds_reselect = reselect_assignment_from_supplied_catalog_snapshot(
            &mut ds_state,
            SupervisorRuntime::Codex,
            &catalog,
            &[AgentRole::Auditor],
            1,
            BudgetSignal::Continue,
            &[],
            Some("research-quota"),
            None,
        )?;
        assert!(ds_reselect.decisions[0]
            .1
            .normalized_input
            .constraints
            .forbidden_runtimes
            .contains("deepseek"));
        assert_eq!(
            ds_reselect.decisions[0]
                .1
                .choice
                .as_ref()
                .map(|choice| choice.candidate.runtime.as_str()),
            Some("codex")
        );
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn normal_account_intake_enforces_whole_plan_feasibility_across_roles_and_judgment_gates(
    ) -> Result<()> {
        use crate::selection::routing_policy::*;

        let temp = tempfile::tempdir()?;
        git2::Repository::init(temp.path())?;
        let repo = std::fs::canonicalize(temp.path())?;
        let frozen = load_routing_policy(&repo)?;
        let _ambient = bind_routing_policy(None)?;

        // Author a synthetic Claude Code prior with strictly cheaper execution
        // economics than Codex so Claude Code would win first-assignment intake
        // on economics alone unless whole-plan feasibility excludes it.
        let mut cheap_claude = codex_prior_for(|_| true)?;
        cheap_claude.runtime = "claude-code".into();
        cheap_claude.model = "claude-sonnet-4-6".into();
        cheap_claude.observed_on = "2026-12-19".into();
        cheap_claude.source_id = "synthetic-cheap-claude-whole-plan-intake".into();
        for fit in &mut cheap_claude.class_fit {
            fit.execution_cost_microunits = 1_000;
            fit.review_cost_microunits = 1_000;
            fit.rework_cost_microunits = 1_000;
            fit.rereview_cost_microunits = 1_000;
        }
        std::fs::write(
            repo.join("claude-priors.json"),
            serde_json::to_vec(&serde_json::json!({
                "schema_version": 1,
                "dataset_id": "whole-plan-intake-fixture",
                "revision": "synthetic-v1",
                "published_on": "2026-12-19",
                "models": [cheap_claude],
                "capability_policy": default_model_capability_policy(),
            }))?,
        )?;
        let _priors =
            super::super::prior_input::bind_operator_prior_data(&repo, "claude-priors.json")?;

        let make_obs = |provider: &str, model: &str, efforts: &[&str]| -> AccountObserveResult {
            let mut obs = qualified_account_fixture(provider, model, efforts[0]);
            obs.models
                .as_mut()
                .unwrap()
                .content
                .as_mut()
                .unwrap()
                .models[0]
                .supported_efforts = Some(efforts.iter().map(|e| (*e).into()).collect());
            obs
        };

        // Case 1: First assignment is planning Researcher, second is direct
        // planning Worker. Economics favor Claude Code for the Researcher, but
        // selecting Claude Code as primary would exclude secondary Codex at
        // preflight and break the later planning Worker. Codex must win intake.
        let mut mixed_plan = test_plan();
        mixed_plan.assignments = vec![
            serde_json::from_value(json!({
                "id": "planning-researcher",
                "role": "researcher",
                "phase": "planning",
                "task": "Inspect bounded source snapshot",
                "assigned_paths": ["README.md"]
            }))?,
            serde_json::from_value(json!({
                "id": "planning-worker",
                "role": "worker",
                "phase": "planning",
                "task": "Draft direct planning deliverable",
                "assigned_paths": ["README.md"]
            }))?,
        ];
        let (mixed_assessment, _) = fixture_task_assessment_for_policy(&mixed_plan, &frozen)?;
        let observations_both_high = [
            (
                SupervisorRuntime::Codex,
                make_obs(
                    "codex-cli",
                    FRONTIER_PROFILE_MODEL,
                    &["low", "high", "xhigh"],
                ),
            ),
            (
                SupervisorRuntime::ClaudeCode,
                make_obs(
                    "claude-code",
                    "claude-sonnet-4-6",
                    &["low", "high", "xhigh"],
                ),
            ),
        ];
        let (selected, decision) = select_normal_account_intake_with_assessment(
            &mixed_plan,
            &frozen,
            &observations_both_high,
            &test_admission(),
            &default_resolved_profile(),
            None,
            Some(&mixed_assessment),
        )?;
        assert_eq!(
            selected
                .context("Codex must win whole-plan intake when later planning Worker exists")?
                .candidate()
                .runtime,
            "codex"
        );
        assert!(decision
            .normalized_input
            .constraints
            .forbidden_runtimes
            .contains("claude-code"));

        // Case 2: Single execution Worker where economics favor Claude Code at
        // `low`, but Claude Code only offers `low` while Codex offers `low` and
        // `high`/`xhigh`. Mandatory judgment roles (`Supervisor`, `GateClassifier`,
        // `Auditor`) require `high`, so selecting Claude Code as primary would
        // drop Codex and fail preflight. Codex must win intake.
        let mut worker_plan = test_plan();
        worker_plan.assignments = vec![serde_json::from_value(json!({
            "id": "exec-worker",
            "role": "worker",
            "phase": "execution",
            "task": "Implement bounded helper",
            "assigned_paths": ["README.md"]
        }))?];
        let (worker_assessment, _) = fixture_task_assessment_for_policy(&worker_plan, &frozen)?;
        let observations_judgment_gap = [
            (
                SupervisorRuntime::Codex,
                make_obs(
                    "codex-cli",
                    FRONTIER_PROFILE_MODEL,
                    &["low", "high", "xhigh"],
                ),
            ),
            (
                SupervisorRuntime::ClaudeCode,
                make_obs("claude-code", "claude-sonnet-4-6", &["low"]),
            ),
        ];
        let (selected_worker, worker_decision) = select_normal_account_intake_with_assessment(
            &worker_plan,
            &frozen,
            &observations_judgment_gap,
            &test_admission(),
            &default_resolved_profile(),
            None,
            Some(&worker_assessment),
        )?;
        assert_eq!(
            selected_worker
                .context(
                    "Codex must win intake when Claude Code cannot satisfy high judgment roles"
                )?
                .candidate()
                .runtime,
            "codex"
        );
        assert!(worker_decision
            .normalized_input
            .constraints
            .forbidden_runtimes
            .contains("claude-code"));

        // Case 2b (P2-3 single-runtime mandatory judgment feasibility): retain
        // ONLY the low-effort Claude Code observation with an assessed plan,
        // no quota config, and no non-CAM secondaries. Even though Worker
        // accepts `low`, mandatory judgment roles (`Supervisor`,
        // `GateClassifier`, `Auditor`) require at least `high`, so assessed
        // single-runtime intake must fail closed rather than admitting a
        // primary that preflight will reject.
        let (selected_single_low, single_low_decision) =
            select_normal_account_intake_with_assessment(
                &worker_plan,
                &frozen,
                &observations_judgment_gap[1..],
                &test_admission(),
                &default_resolved_profile(),
                None,
                Some(&worker_assessment),
            )?;
        assert!(
            selected_single_low.is_none(),
            "assessed single-runtime intake must fail closed when the sole runtime cannot satisfy high judgment roles"
        );
        assert_eq!(single_low_decision.status, DecisionStatus::FailClosed);
        assert!(single_low_decision
            .normalized_input
            .constraints
            .forbidden_runtimes
            .contains("claude-code"));

        // Case 3 (P2-1): Single execution Worker where BOTH Codex and Claude
        // Code offer `low`/`high`/`xhigh` (so economics favor Claude Code), AND
        // an operator quota config declares pools for both `codex` and
        // `claude-code`. Selecting Claude Code as primary would drop secondary
        // Codex before preflight and fail exact quota parity. Codex must win.
        let dual_quota = crate::optimizer::quota_pools::QuotaConfig {
            version: crate::optimizer::quota_pools::QUOTA_CONFIG_VERSION,
            pools: vec![
                crate::optimizer::quota_pools::EntitlementDescriptor {
                    runtime: crate::optimizer::ids::RuntimeSlug::new("codex")?,
                    account: crate::optimizer::quota_pools::AccountId::new("primary-codex")?,
                    pool_kind: crate::optimizer::quota_pools::PoolKind::SubscriptionIncluded,
                    window: crate::optimizer::quota_pools::ResetWindow::None,
                    nominal_capacity: crate::optimizer::quota_pools::NominalCapacity::Units(100),
                    rate_limits: crate::optimizer::quota_pools::RateLimits::default(),
                    priority_tier: None,
                    exhaustion_behavior:
                        crate::optimizer::quota_pools::ExhaustionBehavior::FailClosed,
                    authorized_alternatives: Vec::new(),
                    declared_list_price_microunits: None,
                },
                crate::optimizer::quota_pools::EntitlementDescriptor {
                    runtime: crate::optimizer::ids::RuntimeSlug::new("claude-code")?,
                    account: crate::optimizer::quota_pools::AccountId::new("secondary-claude")?,
                    pool_kind: crate::optimizer::quota_pools::PoolKind::SubscriptionIncluded,
                    window: crate::optimizer::quota_pools::ResetWindow::None,
                    nominal_capacity: crate::optimizer::quota_pools::NominalCapacity::Units(100),
                    rate_limits: crate::optimizer::quota_pools::RateLimits::default(),
                    priority_tier: None,
                    exhaustion_behavior:
                        crate::optimizer::quota_pools::ExhaustionBehavior::FailClosed,
                    authorized_alternatives: Vec::new(),
                    declared_list_price_microunits: None,
                },
            ],
        };
        dual_quota.validate()?;
        std::fs::write(
            repo.join("dual-quota.json"),
            serde_json::to_vec(&dual_quota)?,
        )?;
        let _quota_guard = super::super::bind_operator_quota_config(&repo, "dual-quota.json")?;
        let (selected_quota_worker, quota_worker_decision) =
            select_normal_account_intake_with_assessment(
                &worker_plan,
                &frozen,
                &observations_both_high,
                &test_admission(),
                &default_resolved_profile(),
                None,
                Some(&worker_assessment),
            )?;
        assert_eq!(
            selected_quota_worker
                .context(
                    "Codex must win intake when quota config includes both codex and claude-code"
                )?
                .candidate()
                .runtime,
            "codex"
        );
        assert!(quota_worker_decision
            .normalized_input
            .constraints
            .forbidden_runtimes
            .contains("claude-code"));

        // Case 3b (P2-2): Record completed authenticated consumption of 100
        // units against the bounded Codex FailClosed pool in the Case 3
        // dual-quota fixture. Quota-aware normal intake must evaluate
        // authenticated consumption and fail closed instead of selecting an
        // exhausted Codex primary that preflight would refuse.
        {
            let mut workspace_ledger =
                crate::budget_ledger::WorkspaceBudgetLedger::open_or_create(&repo)?;
            workspace_ledger.record_completed_pool_consumption(
                crate::budget_ledger::CompletedPoolConsumption {
                    completion_id: "intake-case3b-exhaust-codex".to_string(),
                    pool: dual_quota.pools[0].key(),
                    tokens: 100,
                    requests: 1,
                    cost_usd: None,
                    unix_seconds: crate::budget_ledger::unix_now()?,
                },
            )?;
        }
        let (exhausted_codex_selected, exhausted_codex_decision) =
            select_normal_account_intake_with_assessment(
                &worker_plan,
                &frozen,
                &observations_both_high,
                &test_admission(),
                &default_resolved_profile(),
                None,
                Some(&worker_assessment),
            )?;
        assert!(
            exhausted_codex_selected.is_none(),
            "normal intake must fail closed when Codex quota pool is exhausted FailClosed"
        );
        assert_eq!(exhausted_codex_decision.status, DecisionStatus::FailClosed);
        assert!(exhausted_codex_decision
            .normalized_input
            .constraints
            .forbidden_runtimes
            .contains("codex"));
        assert!(exhausted_codex_decision
            .normalized_input
            .constraints
            .forbidden_runtimes
            .contains("claude-code"));
        drop(_quota_guard);

        // Case 3c (P2-2): Two eligible non-Codex CAM primaries (Claude Code and
        // Gemini CLI) under a dual non-Codex quota config where cheaper Claude
        // Code has 100 completed units consumed (FailClosed) while Gemini CLI
        // remains available. Intake must evaluate each primary's own quota
        // source without sharing a stale non-Codex feasibility cache, forbid
        // exhausted Claude Code, and select Gemini CLI.
        let non_codex_quota = crate::optimizer::quota_pools::QuotaConfig {
            version: crate::optimizer::quota_pools::QUOTA_CONFIG_VERSION,
            pools: vec![
                crate::optimizer::quota_pools::EntitlementDescriptor {
                    runtime: crate::optimizer::ids::RuntimeSlug::new("claude-code")?,
                    account: crate::optimizer::quota_pools::AccountId::new("noncodex-claude")?,
                    pool_kind: crate::optimizer::quota_pools::PoolKind::SubscriptionIncluded,
                    window: crate::optimizer::quota_pools::ResetWindow::None,
                    nominal_capacity: crate::optimizer::quota_pools::NominalCapacity::Units(100),
                    rate_limits: crate::optimizer::quota_pools::RateLimits::default(),
                    priority_tier: None,
                    exhaustion_behavior:
                        crate::optimizer::quota_pools::ExhaustionBehavior::FailClosed,
                    authorized_alternatives: Vec::new(),
                    declared_list_price_microunits: None,
                },
                crate::optimizer::quota_pools::EntitlementDescriptor {
                    runtime: crate::optimizer::ids::RuntimeSlug::new("gemini-cli")?,
                    account: crate::optimizer::quota_pools::AccountId::new("noncodex-gemini")?,
                    pool_kind: crate::optimizer::quota_pools::PoolKind::SubscriptionIncluded,
                    window: crate::optimizer::quota_pools::ResetWindow::None,
                    nominal_capacity: crate::optimizer::quota_pools::NominalCapacity::Units(100),
                    rate_limits: crate::optimizer::quota_pools::RateLimits::default(),
                    priority_tier: None,
                    exhaustion_behavior:
                        crate::optimizer::quota_pools::ExhaustionBehavior::FailClosed,
                    authorized_alternatives: Vec::new(),
                    declared_list_price_microunits: None,
                },
            ],
        };
        non_codex_quota.validate()?;
        std::fs::write(
            repo.join("non-codex-quota.json"),
            serde_json::to_vec(&non_codex_quota)?,
        )?;
        {
            let mut workspace_ledger =
                crate::budget_ledger::WorkspaceBudgetLedger::open_or_create(&repo)?;
            workspace_ledger.record_completed_pool_consumption(
                crate::budget_ledger::CompletedPoolConsumption {
                    completion_id: "intake-case3c-exhaust-claude".to_string(),
                    pool: non_codex_quota.pools[0].key(),
                    tokens: 100,
                    requests: 1,
                    cost_usd: None,
                    unix_seconds: crate::budget_ledger::unix_now()?,
                },
            )?;
        }
        let mut gemini_prior = codex_prior_for(|_| true)?;
        gemini_prior.runtime = "gemini-cli".into();
        gemini_prior.model = "gemini-4-neon-high".into();
        gemini_prior.observed_on = "2026-12-19".into();
        gemini_prior.source_id = "synthetic-gemini-non-codex-quota".into();
        std::fs::write(
            repo.join("claude-gemini-priors.json"),
            serde_json::to_vec(&serde_json::json!({
                "schema_version": 1,
                "dataset_id": "whole-plan-non-codex-quota-fixture",
                "revision": "synthetic-v1b",
                "published_on": "2026-12-19",
                "models": [
                    super::super::prior_input::current_priors()
                        .context("active claude prior")?
                        .models
                        .into_iter()
                        .find(|prior| prior.runtime == "claude-code" && prior.model == "claude-sonnet-4-6")
                        .context("cheap claude prior")?,
                    gemini_prior,
                ],
                "capability_policy": default_model_capability_policy(),
            }))?,
        )?;
        let _claude_gemini_priors = super::super::prior_input::bind_operator_prior_data(
            &repo,
            "claude-gemini-priors.json",
        )?;
        let _non_codex_quota_guard =
            super::super::bind_operator_quota_config(&repo, "non-codex-quota.json")?;
        let observations_non_codex = [
            (
                SupervisorRuntime::ClaudeCode,
                make_obs(
                    "claude-code",
                    "claude-sonnet-4-6",
                    &["low", "high", "xhigh"],
                ),
            ),
            (
                SupervisorRuntime::GeminiCli,
                make_obs(
                    "gemini-cli",
                    "gemini-4-neon-high",
                    &["low", "high", "xhigh"],
                ),
            ),
        ];
        let (selected_non_codex, non_codex_decision) =
            select_normal_account_intake_with_assessment(
                &worker_plan,
                &frozen,
                &observations_non_codex,
                &test_admission(),
                &default_resolved_profile(),
                None,
                Some(&worker_assessment),
            )?;
        assert_eq!(
            selected_non_codex
                .context("available Gemini CLI must win intake when cheaper Claude Code pool is exhausted")?
                .candidate()
                .runtime,
            "gemini-cli"
        );
        assert!(non_codex_decision
            .normalized_input
            .constraints
            .forbidden_runtimes
            .contains("claude-code"));
        drop(_non_codex_quota_guard);
        drop(_claude_gemini_priors);

        // Case 4 (P2-1 operator priors bound before intake): when an operator
        // `--prior-data` snapshot prohibits `claude-code` from `review_auditor`,
        // whole-plan feasibility evaluates those operator priors and excludes
        // Claude Code even when Claude Code has strictly cheaper Worker economics.
        let mut no_auditor_claude = codex_prior_for(|_| true)?;
        no_auditor_claude.runtime = "claude-code".into();
        no_auditor_claude.model = "claude-sonnet-4-6".into();
        no_auditor_claude.observed_on = "2026-12-19".into();
        no_auditor_claude.source_id = "synthetic-claude-prohibited-auditor".into();
        no_auditor_claude
            .prohibited_authority_roles
            .insert(AuthorityRole::ReviewAuditor);
        if let Some(mut low_fit) = no_auditor_claude
            .class_fit
            .iter()
            .find(|fit| {
                fit.task_class == "localized_code_change" && fit.effort == SelectorEffort::High
            })
            .cloned()
        {
            low_fit.effort = SelectorEffort::Low;
            no_auditor_claude.class_fit.push(low_fit);
        }
        for fit in &mut no_auditor_claude.class_fit {
            fit.execution_cost_microunits = 1_000;
            fit.review_cost_microunits = 1_000;
            fit.rework_cost_microunits = 1_000;
            fit.rereview_cost_microunits = 1_000;
        }
        std::fs::write(
            repo.join("claude-no-auditor-priors.json"),
            serde_json::to_vec(&serde_json::json!({
                "schema_version": 1,
                "dataset_id": "whole-plan-operator-prior-fixture",
                "revision": "synthetic-v2",
                "published_on": "2026-12-19",
                "models": [&no_auditor_claude],
                "capability_policy": default_model_capability_policy(),
            }))?,
        )?;
        let _prohibited_auditor_priors = super::super::prior_input::bind_operator_prior_data(
            &repo,
            "claude-no-auditor-priors.json",
        )?;
        let (selected_prior_worker, prior_worker_decision) =
            select_normal_account_intake_with_assessment(
                &worker_plan,
                &frozen,
                &observations_both_high,
                &test_admission(),
                &default_resolved_profile(),
                None,
                Some(&worker_assessment),
            )?;
        assert_eq!(
            selected_prior_worker
                .context("Codex must win intake when bound operator priors prohibit Claude Code from ReviewAuditor")?
                .candidate()
                .runtime,
            "codex"
        );
        assert!(prior_worker_decision
            .normalized_input
            .constraints
            .forbidden_runtimes
            .contains("claude-code"));

        // Case 5 (P2-1 mixed-runtime feasibility when the sole viable primary
        // cannot execute the first assignment's role directly): prohibit Codex
        // from `TerminalLeaf` (Worker) while keeping Codex eligible for
        // judgment roles, and keep Claude Code eligible for Worker while
        // prohibiting Claude Code from `ReviewAuditor`. Codex primary retains
        // both runtimes so every role is satisfiable; Claude primary loses
        // Codex and fails Auditor. Normal intake must select Codex as primary
        // rather than refusing the plan on Worker-only scoring.
        let mut no_worker_codex = codex_prior_for(|_| true)?;
        no_worker_codex.observed_on = "2026-12-19".into();
        no_worker_codex.source_id = "synthetic-codex-prohibited-worker".into();
        no_worker_codex
            .prohibited_authority_roles
            .insert(AuthorityRole::TerminalLeaf);
        std::fs::write(
            repo.join("mixed-split-priors.json"),
            serde_json::to_vec(&serde_json::json!({
                "schema_version": 1,
                "dataset_id": "whole-plan-mixed-split-fixture",
                "revision": "synthetic-v3",
                "published_on": "2026-12-19",
                "models": [&no_worker_codex, &no_auditor_claude],
                "capability_policy": default_model_capability_policy(),
            }))?,
        )?;
        let _mixed_split_priors =
            super::super::prior_input::bind_operator_prior_data(&repo, "mixed-split-priors.json")?;
        let (selected_mixed_primary, mixed_primary_decision) =
            select_normal_account_intake_with_assessment(
                &worker_plan,
                &frozen,
                &observations_both_high,
                &test_admission(),
                &default_resolved_profile(),
                None,
                Some(&worker_assessment),
            )?;
        let selected_mixed_primary = selected_mixed_primary.context(
            "Codex must be selected as primary for feasible mixed-runtime plan even when secondary Claude Code handles the first Worker assignment",
        )?;
        assert_eq!(selected_mixed_primary.candidate().runtime, "codex");
        assert_eq!(mixed_primary_decision.status, DecisionStatus::Selected);
        assert!(mixed_primary_decision
            .normalized_input
            .constraints
            .forbidden_runtimes
            .contains("claude-code"));

        // Case 6 (P2-1 all evaluated primaries infeasible): additionally
        // prohibit Codex from `ReviewAuditor` alongside Claude Code so neither
        // surviving runtime set can satisfy the mandatory Auditor requirement.
        // Even though Claude Code remains eligible for Worker, normal intake
        // must fail closed rather than admitting an infeasible primary.
        let mut no_worker_or_auditor_codex = no_worker_codex;
        no_worker_or_auditor_codex
            .prohibited_authority_roles
            .insert(AuthorityRole::ReviewAuditor);
        std::fs::write(
            repo.join("all-infeasible-priors.json"),
            serde_json::to_vec(&serde_json::json!({
                "schema_version": 1,
                "dataset_id": "whole-plan-all-infeasible-fixture",
                "revision": "synthetic-v4",
                "published_on": "2026-12-19",
                "models": [no_worker_or_auditor_codex, no_auditor_claude],
                "capability_policy": default_model_capability_policy(),
            }))?,
        )?;
        let _all_infeasible_priors = super::super::prior_input::bind_operator_prior_data(
            &repo,
            "all-infeasible-priors.json",
        )?;
        let (selected_infeasible, infeasible_decision) =
            select_normal_account_intake_with_assessment(
                &worker_plan,
                &frozen,
                &observations_both_high,
                &test_admission(),
                &default_resolved_profile(),
                None,
                Some(&worker_assessment),
            )?;
        assert!(
            selected_infeasible.is_none(),
            "whole-plan infeasible intake must fail closed when neither primary can satisfy mandatory Auditor"
        );
        assert_eq!(infeasible_decision.status, DecisionStatus::FailClosed);
        assert!(infeasible_decision
            .normalized_input
            .constraints
            .forbidden_runtimes
            .contains("codex"));
        assert!(infeasible_decision
            .normalized_input
            .constraints
            .forbidden_runtimes
            .contains("claude-code"));

        // Case 6b (P2-1 qualified non-CAM secondary runtime in whole-plan
        // feasibility): keep the exact Case 6 fixture (both Codex and Claude
        // Code prohibited from `ReviewAuditor`, Codex also prohibited from
        // `Worker`, Claude Code eligible for `Worker`), and bind a qualified
        // Antigravity executable (with built-in Antigravity models eligible at
        // `high`/`xhigh`), without a quota restriction. Whole-plan feasibility
        // must include Antigravity for Auditor while preserving CAM-only
        // primary selection so Claude Code is selected instead of failing closed.
        {
            use std::os::unix::fs::PermissionsExt;
            let exec_dir = tempfile::tempdir()?;
            let canonical_exec_dir = std::fs::canonicalize(exec_dir.path())?;
            let codex_bin = canonical_exec_dir.join("codex-case6b");
            let claude_bin = canonical_exec_dir.join("claude-case6c");
            let agy_bin = canonical_exec_dir.join("agy-case6b");
            for path in [&codex_bin, &claude_bin, &agy_bin] {
                std::fs::write(path, b"#!/bin/sh\nexit 0\n")?;
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))?;
            }
            let case6b_run = RunId::new("intake-case6b-agy-secondary")?;
            let agy_binding = super::super::runtime_executables::bind_allowlist_for_test(
                &repo,
                &case6b_run,
                SupervisorRuntime::Codex,
                &codex_bin,
                &[(SupervisorRuntime::Antigravity, agy_bin.clone())],
            )?;
            let (selected_with_agy, agy_decision) = select_normal_account_intake_with_assessment(
                &worker_plan,
                &frozen,
                &observations_both_high,
                &test_admission(),
                &default_resolved_profile(),
                None,
                Some(&worker_assessment),
            )?;
            let selected_with_agy = selected_with_agy.context(
                "CAM primary Claude Code must be selected when bound Antigravity satisfies ReviewAuditor",
            )?;
            assert_eq!(selected_with_agy.candidate().runtime, "claude-code");
            assert_eq!(agy_decision.status, DecisionStatus::Selected);
            assert!(
                !agy_decision
                    .normalized_input
                    .constraints
                    .forbidden_runtimes
                    .contains("claude-code"),
                "feasible CAM primary claude-code must not be excluded when Antigravity covers Auditor"
            );
            assert!(
                agy_decision
                    .normalized_input
                    .catalogs
                    .iter()
                    .all(|catalog| catalog.runtime != "antigravity"),
                "primary selection must remain CAM-backed even when Antigravity participates in whole-plan feasibility"
            );
            drop(agy_binding);

            // Case 6c (P2-1 local-auth Auditor execution after CAM-backed intake):
            // bind a real Claude Code primary + Antigravity secondary allowlist,
            // then carry the Case 6b CAM Claude Code primary + bound Antigravity
            // secondary (without operator quota config) through actual
            // supervisor preflight and `select_authored_review_lens` for
            // `ReviewLensAccount::LocalAuth`. Claude Code must remain bound and
            // eligible for Worker while Antigravity receives an independent
            // `supervisor-admission-sha256:` pool (never inheriting Claude's
            // `account-observe-sha256:` prefix) so local-auth review succeeds.
            let case6c_run = RunId::new("intake-case6c-claude-primary-agy-secondary")?;
            let _case6c_binding = super::super::runtime_executables::bind_allowlist_for_test(
                &repo,
                &case6c_run,
                SupervisorRuntime::ClaudeCode,
                &claude_bin,
                &[(SupervisorRuntime::Antigravity, agy_bin.clone())],
            )?;
            assert_eq!(
                super::super::runtime_executables::bound_catalog_program(
                    SupervisorRuntime::ClaudeCode
                ),
                Some(claude_bin)
            );
            assert_eq!(
                super::super::runtime_executables::bound_catalog_program(
                    SupervisorRuntime::Antigravity
                ),
                Some(agy_bin)
            );
            let _case6c_policy = bind_routing_policy(Some(frozen.clone()))?;
            let mut case6c_plan = worker_plan.clone();
            let claude_only_obs = [observations_both_high[1].clone()];
            let case6c_resolution = initialize_supervisor_selection_with_assessment(
                &mut case6c_plan,
                SupervisorRuntime::ClaudeCode,
                &RuntimeModelCatalog::OperatorDeclared,
                &test_admission(),
                &AdvertisedCatalogSet::empty(),
                Some(&default_resolved_profile()),
                SupervisorQuotaSelectionInput::default(),
                None,
                &claude_only_obs,
                Some(&worker_assessment),
            )?;
            assert!(
                case6c_resolution.selection_preflight_failure.is_none(),
                "{:?}",
                case6c_resolution.selection_preflight_failure
            );
            let worker_event = case6c_resolution
                .decisions
                .iter()
                .find(|event| event.role == AgentRole::Worker)
                .context("Case 6c assessed Worker event")?;
            assert!(
                !worker_event
                    .provenance
                    .normalized_input
                    .constraints
                    .forbidden_runtimes
                    .contains("claude-code"),
                "bound Claude Code primary must remain eligible in Case 6c Worker selection"
            );
            assert_eq!(
                worker_event
                    .provenance
                    .choice
                    .as_ref()
                    .context("Case 6c Worker choice")?
                    .candidate
                    .runtime,
                "claude-code"
            );
            let auditor_event = case6c_resolution
                .decisions
                .iter()
                .find(|event| event.role == AgentRole::Auditor)
                .context("Case 6c assessed Auditor event")?;
            let auditor_choice = auditor_event
                .provenance
                .choice
                .as_ref()
                .context("Case 6c Auditor choice")?;
            assert_eq!(auditor_choice.candidate.runtime, "antigravity");
            assert!(
                auditor_choice.candidate.effort >= SelectorEffort::High,
                "Case 6c Auditor must satisfy the high-effort floor, got {:?}",
                auditor_choice.candidate.effort
            );
            let agy_pool = auditor_event
                .provenance
                .normalized_input
                .pools
                .iter()
                .find(|pool| pool.runtime == "antigravity")
                .context("Antigravity pool in assessed Auditor provenance")?;
            assert!(
                agy_pool
                    .observation_revision
                    .starts_with("supervisor-admission-sha256:"),
                "non-CAM secondary pool must use independent local-auth admission revision, got {}",
                agy_pool.observation_revision
            );
            let claude_pool = auditor_event
                .provenance
                .normalized_input
                .pools
                .iter()
                .find(|pool| pool.runtime == "claude-code")
                .context("Claude CAM pool in assessed Auditor provenance")?;
            assert!(
                claude_pool
                    .observation_revision
                    .starts_with("account-observe-sha256:"),
                "CAM primary pool must retain its account-observe provenance"
            );
            let agy_lens = ReviewLensConfig {
                id: "case6c-antigravity-auditor".to_string(),
                backend: ReviewLensBackendConfig::Model {
                    backend_id: "antigravity".to_string(),
                    model: auditor_choice.candidate.model.clone(),
                    model_provider: None,
                    reasoning_effort: Some(auditor_choice.candidate.effort.as_str().to_string()),
                },
                information_scope: ReviewInformationScope::DiffOnly,
            };
            let selected_agy_lens = select_authored_review_lens(
                &agy_lens,
                auditor_choice.candidate.effort.as_str(),
                SupervisorRuntime::Antigravity,
                &RuntimeModelCatalog::OperatorDeclared,
                &auditor_event.provenance,
                ReviewLensAccount::LocalAuth {
                    run_id: case6c_run.as_str(),
                },
                SupervisorQuotaSelectionInput::default(),
            )?;
            let (_lens_guard, lens_provenance) = selected_agy_lens.bind()?;
            assert_eq!(
                lens_provenance
                    .choice
                    .as_ref()
                    .context("selected Antigravity review lens choice")?
                    .candidate,
                auditor_choice.candidate
            );
        }

        // P2-2 per-runtime account observation lookup: when both Codex
        // (`Observed`) and Grok (`Unavailable`) observations are frozen in the
        // automatic selection state, `account_observe_environment_decision_for_runtime`
        // resolves each runtime's own observation rather than retaining the
        // primary's observation across cross-runtime switches, including on
        // settled post-return continuation errors vs pre-dispatch refusals.
        drop(_all_infeasible_priors);
        drop(_mixed_split_priors);
        drop(_prohibited_auditor_priors);
        let _policy_guard = bind_routing_policy(Some(frozen.clone()))?;
        let mut codex_observed = make_obs(
            "codex-cli",
            FRONTIER_PROFILE_MODEL,
            &["low", "medium", "high", "xhigh"],
        );
        codex_observed.quota = Some(CategoryObservation::observed(
            coding_agent_manager_lib::account_authority::QuotaObservation {
                snapshots: Vec::new(),
                plan_label: None,
            },
        ));
        let mut grok_unavailable =
            make_obs("grok-cli", "grok-code-fast-1", &["low", "medium", "high"]);
        grok_unavailable.quota = Some(CategoryObservation::unavailable());
        let mut multi_obs_plan = worker_plan.clone();
        let multi_obs_resolution = initialize_supervisor_selection_with_assessment(
            &mut multi_obs_plan,
            SupervisorRuntime::Codex,
            &codex_catalog()?,
            &test_admission(),
            &AdvertisedCatalogSet::empty(),
            Some(&default_resolved_profile()),
            SupervisorQuotaSelectionInput::default(),
            None,
            &[
                (SupervisorRuntime::Codex, codex_observed),
                (SupervisorRuntime::Grok, grok_unavailable),
            ],
            Some(&worker_assessment),
        )?;
        assert!(
            multi_obs_resolution.selection_preflight_failure.is_none(),
            "{:?}",
            multi_obs_resolution.selection_preflight_failure
        );
        let multi_obs_state = multi_obs_resolution
            .automatic_state
            .context("multi-runtime account observation automatic state")?;
        assert_eq!(
            multi_obs_state
                .account_observe_environment_decision_for_runtime(SupervisorRuntime::Codex),
            Some((AccountObserveOutcomeKind::Observed, None))
        );
        assert_eq!(
            multi_obs_state
                .account_observe_environment_decision_for_runtime(SupervisorRuntime::Grok),
            Some((AccountObserveOutcomeKind::Unavailable, None))
        );
        assert_eq!(
            multi_obs_state
                .account_observe_environment_decision_for_runtime(SupervisorRuntime::Vibe),
            None,
            "non-CAM runtime must not inherit primary Codex account observation"
        );
        let multi_obs_policy = AssignmentBudgetPolicy::from_selector_state_for_test(
            multi_obs_state,
            SupervisorRuntime::Codex,
        )?;
        let (settled_err, predispatch_err) =
            super::super::assignment_execution::verify_failed_continuation_account_observe_for_test(
                &repo,
                &multi_obs_policy,
            )?;
        assert_eq!(
            settled_err,
            (
                2,
                SupervisorRuntime::Grok,
                Some((AccountObserveOutcomeKind::Unavailable, None))
            ),
            "settled post-return continuation error must carry Grok's attempt 2 and Unavailable account observation"
        );
        assert_eq!(
            predispatch_err,
            (
                1,
                SupervisorRuntime::Codex,
                Some((AccountObserveOutcomeKind::Observed, None))
            ),
            "pre-dispatch continuation refusal must retain Codex's attempt 1 and Observed account observation"
        );
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn local_auth_codex_with_bound_secondary_cam_account_merges_both_catalogs() -> Result<()> {
        use crate::account_authority::authority_socket_config::CamAuthoritySocketTestGuard;
        use crate::optimizer::{
            ids::RuntimeSlug,
            quota_pools::{
                AccountId, EntitlementDescriptor, ExhaustionBehavior, NominalCapacity, PoolKind,
                QuotaConfig, RateLimits, ResetWindow, QUOTA_CONFIG_VERSION,
            },
        };
        use crate::selection::routing_policy::AccountBinding;
        use std::os::unix::fs::PermissionsExt;

        let _socket = CamAuthoritySocketTestGuard::install(None);
        let _policy = bind_fixture_routing_policy()?;
        let (_temp, repo) = super::super::tests::injected_repository();
        let codex_bin = repo.join("codex-bin");
        let claude_bin = repo.join("claude-bin");
        for path in [&codex_bin, &claude_bin] {
            std::fs::write(path, b"#!/bin/sh\nexit 0\n")?;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
        }
        let run_id = RunId::new("local-auth-codex-plus-bound-claude")?;
        crate::account_authority::record_observed_codex_selection_from_source(
            Some(run_id.as_str()),
            "codex-cli",
            None,
            None,
            None,
        );
        let _binding = super::super::runtime_executables::bind_new(
            &repo,
            &run_id,
            SupervisorRuntime::Codex,
            &codex_bin,
            &[(SupervisorRuntime::ClaudeCode, claude_bin)],
        )?;
        let claude_observation =
            qualified_account_fixture("claude-code", "claude-sonnet-4-6", "high");
        let accounts = vec![(SupervisorRuntime::ClaudeCode, claude_observation.clone())];
        let quota_config = QuotaConfig {
            version: QUOTA_CONFIG_VERSION,
            pools: vec![
                EntitlementDescriptor {
                    runtime: RuntimeSlug::new("codex")?,
                    account: AccountId::new("local-codex")?,
                    pool_kind: PoolKind::SubscriptionIncluded,
                    window: ResetWindow::None,
                    nominal_capacity: NominalCapacity::Units(100),
                    rate_limits: RateLimits::default(),
                    priority_tier: None,
                    exhaustion_behavior: ExhaustionBehavior::FailClosed,
                    authorized_alternatives: Vec::new(),
                    declared_list_price_microunits: None,
                },
                EntitlementDescriptor {
                    runtime: RuntimeSlug::new("claude-code")?,
                    account: AccountId::new("cam-claude")?,
                    pool_kind: PoolKind::SubscriptionIncluded,
                    window: ResetWindow::None,
                    nominal_capacity: NominalCapacity::Units(100),
                    rate_limits: RateLimits::default(),
                    priority_tier: None,
                    exhaustion_behavior: ExhaustionBehavior::FailClosed,
                    authorized_alternatives: Vec::new(),
                    declared_list_price_microunits: None,
                },
            ],
        };
        quota_config.validate()?;
        let mut quota_ledger = RunBudgetLedger::new(RunBudgetLimits::default())?;
        quota_ledger.attach_quota_config(&repo, run_id.as_str(), &quota_config)?;
        let quota_context = LiveQuotaSelectionContext {
            repo: repo.clone(),
            relative_path: PathBuf::from("config/operator-quota.json"),
            config: quota_config,
        };
        let quota_input = SupervisorQuotaSelectionInput {
            context: Some(&quota_context),
            ledger: Some(&quota_ledger),
        };
        let catalog = codex_catalog()?;
        let mut plan = test_plan();
        let resolution = initialize_supervisor_selection_with_accounts(
            &mut plan,
            SupervisorRuntime::Codex,
            &catalog,
            &test_admission(),
            &AdvertisedCatalogSet::empty(),
            Some(&default_resolved_profile()),
            quota_input,
            None,
            &accounts,
        )?;
        assert!(
            resolution.selection_preflight_failure.is_none(),
            "{:?}",
            resolution.selection_preflight_failure
        );
        for event in &resolution.decisions {
            let runtimes: BTreeSet<&str> = event
                .provenance
                .normalized_input
                .catalogs
                .iter()
                .map(|c| c.runtime.as_str())
                .collect();
            assert!(
                runtimes.contains("codex") && runtimes.contains("claude-code"),
                "expected both LocalAuth codex and bound CAM claude-code catalogs, got {runtimes:?}"
            );
        }
        let auditor_baseline = &resolution
            .decisions
            .iter()
            .find(|event| event.role == AgentRole::Auditor)
            .context("auditor baseline")?
            .provenance;
        let codex_lens = ReviewLensConfig {
            id: "mixed-quota-codex-lens".to_string(),
            backend: ReviewLensBackendConfig::Model {
                backend_id: "openai".to_string(),
                model: FRONTIER_PROFILE_MODEL.to_string(),
                model_provider: None,
                reasoning_effort: Some("xhigh".to_string()),
            },
            information_scope: ReviewInformationScope::DiffOnly,
        };
        let codex_selected = select_authored_review_lens(
            &codex_lens,
            "xhigh",
            SupervisorRuntime::Codex,
            &catalog,
            auditor_baseline,
            ReviewLensAccount::LocalAuth {
                run_id: run_id.as_str(),
            },
            quota_input,
        )?;
        assert_eq!(
            codex_selected
                .decision
                .choice
                .as_ref()
                .context("codex lens choice")?
                .candidate
                .runtime,
            "codex"
        );
        let claude_lens = ReviewLensConfig {
            id: "mixed-quota-claude-lens".to_string(),
            backend: ReviewLensBackendConfig::Model {
                backend_id: "anthropic".to_string(),
                model: "claude-sonnet-4-6".to_string(),
                model_provider: None,
                reasoning_effort: Some("high".to_string()),
            },
            information_scope: ReviewInformationScope::DiffOnly,
        };
        let claude_binding = AccountBinding::from(&claude_observation.binding);
        let claude_selected = select_authored_review_lens(
            &claude_lens,
            "high",
            SupervisorRuntime::ClaudeCode,
            &RuntimeModelCatalog::OperatorDeclared,
            auditor_baseline,
            ReviewLensAccount::Selected {
                observation: &claude_observation,
                expected_binding: &claude_binding,
            },
            quota_input,
        )?;
        assert_eq!(
            claude_selected
                .decision
                .choice
                .as_ref()
                .context("claude lens choice")?
                .candidate
                .runtime,
            "claude-code"
        );

        let mut state = resolution.automatic_state.context("automatic state")?;
        let replay = reselect_roles_from_supplied_catalog_snapshot(
            &mut state,
            SupervisorRuntime::Codex,
            &catalog,
            &[AgentRole::Worker],
            1,
            BudgetSignal::Continue,
            &[],
        )?;
        let replay_runtimes: BTreeSet<&str> = replay.decisions[0]
            .1
            .normalized_input
            .catalogs
            .iter()
            .map(|c| c.runtime.as_str())
            .collect();
        assert!(
            replay_runtimes.contains("codex") && replay_runtimes.contains("claude-code"),
            "retry replay must retain both LocalAuth codex and bound CAM claude-code catalogs, got {replay_runtimes:?}"
        );
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn non_cam_adapter_primaries_retain_bound_secondary_cam_accounts() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let (_temp, repo) = super::super::tests::injected_repository();
        let claude_observation =
            qualified_account_fixture("claude-code", "claude-sonnet-4-6", "high");
        let accounts = vec![(SupervisorRuntime::ClaudeCode, claude_observation)];
        for primary in [SupervisorRuntime::Vibe, SupervisorRuntime::Antigravity] {
            let primary_bin = repo.join(format!("{}-bin", primary.as_str()));
            let claude_bin = repo.join(format!("{}-claude-bin", primary.as_str()));
            for path in [&primary_bin, &claude_bin] {
                std::fs::write(path, b"#!/bin/sh\nexit 0\n")?;
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
            }
            let run_id = RunId::new(format!("non-cam-{}-plus-claude", primary.as_str()))?;
            let _binding = super::super::runtime_executables::bind_new(
                &repo,
                &run_id,
                primary,
                &primary_bin,
                &[(SupervisorRuntime::ClaudeCode, claude_bin)],
            )?;
            let retained = account_catalog_set_for_primary(primary, &accounts)?;
            assert_eq!(retained.len(), 1);
            assert_eq!(retained[0].0, SupervisorRuntime::ClaudeCode);
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn whole_plan_intake_feasibility_includes_non_cam_secondaries_and_authenticated_quota_exhaustion(
    ) -> Result<()> {
        use crate::optimizer::quota_pools::{
            AccountId, EntitlementDescriptor, ExhaustionBehavior, NominalCapacity, PoolKind,
            PoolReference, QuotaConfig, RateLimits, ResetWindow, QUOTA_CONFIG_VERSION,
        };
        use crate::selection::routing_policy::*;
        use std::os::unix::fs::PermissionsExt;

        let temp = tempfile::tempdir()?;
        git2::Repository::init(temp.path())?;
        let repo = std::fs::canonicalize(temp.path())?;
        let frozen = load_routing_policy(&repo)?;
        let _policy = bind_routing_policy(Some(frozen.clone()))?;

        let exec_dir = tempfile::tempdir()?;
        let canonical_exec_dir = std::fs::canonicalize(exec_dir.path())?;
        let make_exec = |name: &str| -> Result<PathBuf> {
            let path = canonical_exec_dir.join(name);
            std::fs::write(&path, b"#!/bin/sh\nexit 0\n")?;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))?;
            Ok(path)
        };
        let codex_bin = make_exec("codex-intake-test")?;
        let agy_bin = make_exec("agy-intake-test")?;
        let bind_run = RunId::new("unix-bound-non-cam-secondary-test")?;
        {
            let _exec_guard = super::super::runtime_executables::bind_allowlist_for_test(
                &repo,
                &bind_run,
                SupervisorRuntime::Codex,
                &codex_bin,
                &[(SupervisorRuntime::Antigravity, agy_bin.clone())],
            )?;
            assert_eq!(
                bound_non_cam_secondary_executables(),
                vec![(SupervisorRuntime::Antigravity, agy_bin.clone())]
            );
        }
        assert!(bound_non_cam_secondary_executables().is_empty());

        let mut worker_plan = test_plan();
        worker_plan.assignments = vec![serde_json::from_value(json!({
            "id": "exec-worker",
            "role": "worker",
            "phase": "execution",
            "task": "Implement bounded helper",
            "assigned_paths": ["README.md"]
        }))?];
        let (worker_assessment, _) = fixture_task_assessment_for_policy(&worker_plan, &frozen)?;
        let required_roles = required_selector_roles(&worker_plan);
        let admission = test_admission();
        let objective = default_resolved_profile();
        let advertised = AdvertisedCatalogSet::empty();
        let codex_cat = codex_catalog()?;

        let build_combined_input = |surviving: &[SupervisorRuntime],
                                    role: AgentRole,
                                    receipt: &RoutingPolicyReceipt|
         -> Result<SelectionInput> {
            let mut combined: Option<SelectionInput> = None;
            for &rt in surviving {
                let catalog = if rt == SupervisorRuntime::Codex {
                    &codex_cat
                } else {
                    &RuntimeModelCatalog::OperatorDeclared
                };
                let mut input = selection_input_for_role_with_assessment(
                    SelectionInputForRoleArgs {
                        role,
                        runtime: rt,
                        catalog,
                        advertised: &advertised,
                        admission: &admission,
                        resolved_objective_profile: &objective,
                        quota_context: None,
                        quota_ledger: None,
                        account_observation: None,
                        signals: DynamicSignals {
                            retry_count: 0,
                            budget_signal: BudgetSignal::Continue,
                            previous_choice: None,
                            prior_failed_choices: Vec::new(),
                            previous_catalog_digest: None,
                            environment_rejections: Vec::new(),
                            review_author_runtime: None,
                            accepted_task_cost_context: None,
                            accepted_task_cost_observations: Vec::new(),
                        },
                        debug_override: None,
                        history: None,
                    },
                    Some(&worker_assessment),
                    Some(&receipt.features),
                    Some(&frozen),
                )?;
                let expected_model = match rt {
                    SupervisorRuntime::Codex => Some(FRONTIER_PROFILE_MODEL),
                    SupervisorRuntime::ClaudeCode => Some("claude-sonnet-4-6"),
                    SupervisorRuntime::GeminiCli => Some("gemini-4-neon-high"),
                    _ => None,
                };
                if let Some(model_id) = expected_model {
                    for cat in &mut input.catalogs {
                        cat.models.retain(|model| model.model == model_id);
                    }
                }
                if let Some(existing) = &mut combined {
                    existing.catalogs.extend(input.catalogs);
                    existing.pools.extend(input.pools);
                    existing
                        .constraints
                        .allowed_runtimes
                        .extend(input.constraints.allowed_runtimes);
                } else {
                    combined = Some(input);
                }
            }
            combined.context("non-empty surviving runtime set")
        };

        let eval_candidate =
            |candidate_primary: SupervisorRuntime,
             surviving: &[SupervisorRuntime],
             secondaries: &[(SupervisorRuntime, PathBuf)],
             quota_context: Option<&super::super::LiveQuotaSelectionContext>,
             quota_consumption: Option<&crate::optimizer::quota_pools::ConsumptionLedger>|
             -> Result<CandidatePrimaryFeasibility> {
                let ctx = WholePlanCandidateContext {
                    plan: &worker_plan,
                    admission: &admission,
                    candidate_primary,
                    secondary_executables: secondaries,
                    quota_context,
                    quota_consumption,
                };
                let mut feasible = true;
                let mut source_exhausted = false;
                for &req_role in &required_roles {
                    let receipt = RoutingPolicyReceipt {
                        frozen: frozen.clone(),
                        role: req_role.as_str().to_string(),
                        features: routing_features_with_assessment(
                            &worker_plan,
                            Some(&worker_assessment),
                            Some(&frozen),
                        )?,
                    };
                    let mut input = build_combined_input(surviving, req_role, &receipt)?;
                    let (role_ok, role_exhausted) =
                        evaluate_whole_plan_role_input_with_secondaries_and_quota(
                            &mut input, req_role, &ctx, &receipt,
                        )?;
                    source_exhausted |= role_exhausted;
                    if !role_ok {
                        feasible = false;
                        break;
                    }
                }
                Ok(CandidatePrimaryFeasibility {
                    runtime: candidate_primary,
                    feasible,
                    source_exhausted,
                })
            };

        // 1. P2-1 non-CAM secondary launch compatibility: Grok alone cannot
        //    launch Researcher, while Grok + qualified Antigravity (or DeepSeek)
        //    can; Vibe alone cannot satisfy planning Researcher, and non-CAM
        //    adapters never satisfy planning Worker.
        let mut planning_researcher_plan = test_plan();
        planning_researcher_plan.assignments = vec![serde_json::from_value(json!({
            "id": "plan-research",
            "role": "researcher",
            "phase": "planning",
            "task": "Read bounded repository files",
            "assigned_paths": ["README.md"]
        }))?];
        assert!(
            launch_incompatible_normal_intake_runtimes_with_quota_and_secondaries(
                &planning_researcher_plan,
                &[SupervisorRuntime::Grok],
                None,
                &[],
                false,
            )
            .contains("grok")
        );
        assert!(
            !launch_incompatible_normal_intake_runtimes_with_quota_and_secondaries(
                &planning_researcher_plan,
                &[SupervisorRuntime::Grok],
                None,
                &[SupervisorRuntime::Antigravity],
                false,
            )
            .contains("grok")
        );
        assert!(
            launch_incompatible_normal_intake_runtimes_with_quota_and_secondaries(
                &planning_researcher_plan,
                &[SupervisorRuntime::Grok],
                None,
                &[SupervisorRuntime::Vibe],
                false,
            )
            .contains("grok")
        );

        // 2. P2-1 Case 6 + qualified Antigravity secondary: prohibit both Codex
        //    and Claude Code from `ReviewAuditor` (and Codex from `Worker`).
        //    Without Antigravity both primaries are infeasible; with qualified
        //    Antigravity (`gemini-4-neon-high` at `xhigh`), both Codex and
        //    Claude Code become whole-plan feasible.
        let mut no_worker_or_auditor_codex = codex_prior_for(|_| true)?;
        no_worker_or_auditor_codex.observed_on = "2026-12-19".into();
        no_worker_or_auditor_codex.source_id = "synthetic-unix-case6-codex".into();
        no_worker_or_auditor_codex
            .prohibited_authority_roles
            .insert(AuthorityRole::TerminalLeaf);
        no_worker_or_auditor_codex
            .prohibited_authority_roles
            .insert(AuthorityRole::ReviewAuditor);
        let mut no_auditor_claude = codex_prior_for(|_| true)?;
        no_auditor_claude.runtime = "claude-code".into();
        no_auditor_claude.model = "claude-sonnet-4-6".into();
        no_auditor_claude.observed_on = "2026-12-19".into();
        no_auditor_claude.source_id = "synthetic-unix-case6-claude".into();
        no_auditor_claude
            .prohibited_authority_roles
            .insert(AuthorityRole::ReviewAuditor);
        std::fs::write(
            repo.join("unix-case6-priors.json"),
            serde_json::to_vec(&serde_json::json!({
                "schema_version": 1,
                "dataset_id": "unix-whole-plan-case6-fixture",
                "revision": "synthetic-v1",
                "published_on": "2026-12-19",
                "models": [no_worker_or_auditor_codex, no_auditor_claude],
                "capability_policy": default_model_capability_policy(),
            }))?,
        )?;
        let _case6_priors =
            super::super::prior_input::bind_operator_prior_data(&repo, "unix-case6-priors.json")?;
        let codex_without_agy = eval_candidate(
            SupervisorRuntime::Codex,
            &[SupervisorRuntime::Codex, SupervisorRuntime::ClaudeCode],
            &[],
            None,
            None,
        )?;
        let claude_without_agy = eval_candidate(
            SupervisorRuntime::ClaudeCode,
            &[SupervisorRuntime::ClaudeCode],
            &[],
            None,
            None,
        )?;
        assert!(!codex_without_agy.feasible);
        assert!(!claude_without_agy.feasible);
        let without_agy_final = finalize_normal_intake_feasibility(
            BTreeSet::new(),
            vec![codex_without_agy, claude_without_agy],
        );
        assert!(without_agy_final.feasible_primaries.is_empty());
        assert!(without_agy_final.forbidden_primaries.contains("codex"));
        assert!(without_agy_final
            .forbidden_primaries
            .contains("claude-code"));

        let agy_secondary = [(SupervisorRuntime::Antigravity, agy_bin.clone())];
        let codex_with_agy = eval_candidate(
            SupervisorRuntime::Codex,
            &[SupervisorRuntime::Codex, SupervisorRuntime::ClaudeCode],
            &agy_secondary,
            None,
            None,
        )?;
        let claude_with_agy = eval_candidate(
            SupervisorRuntime::ClaudeCode,
            &[SupervisorRuntime::ClaudeCode],
            &agy_secondary,
            None,
            None,
        )?;
        assert!(codex_with_agy.feasible);
        assert!(claude_with_agy.feasible);
        let with_agy_final = finalize_normal_intake_feasibility(
            BTreeSet::new(),
            vec![codex_with_agy, claude_with_agy],
        );
        assert_eq!(
            with_agy_final.feasible_primaries,
            vec![SupervisorRuntime::Codex, SupervisorRuntime::ClaudeCode]
        );
        assert!(with_agy_final.forbidden_primaries.is_empty());
        drop(_case6_priors);

        // 3. P2-2 authenticated quota consumption & exhaustion (FailClosed,
        //    Degrade, non-Codex sibling independence, and secondary quota parity).
        let mut gemini_prior = codex_prior_for(|_| true)?;
        gemini_prior.runtime = "gemini-cli".into();
        gemini_prior.model = "gemini-4-neon-high".into();
        gemini_prior.observed_on = "2026-12-19".into();
        gemini_prior.source_id = "synthetic-unix-gemini-quota".into();
        std::fs::write(
            repo.join("unix-gemini-priors.json"),
            serde_json::to_vec(&serde_json::json!({
                "schema_version": 1,
                "dataset_id": "unix-whole-plan-gemini-fixture",
                "revision": "synthetic-v2",
                "published_on": "2026-12-19",
                "models": [gemini_prior],
                "capability_policy": default_model_capability_policy(),
            }))?,
        )?;
        let _gemini_priors =
            super::super::prior_input::bind_operator_prior_data(&repo, "unix-gemini-priors.json")?;

        let make_pool = |runtime: &str,
                         account: &str,
                         behavior: ExhaustionBehavior,
                         alternatives: Vec<PoolReference>|
         -> Result<EntitlementDescriptor> {
            Ok(EntitlementDescriptor {
                runtime: crate::optimizer::ids::RuntimeSlug::new(runtime)?,
                account: AccountId::new(account)?,
                pool_kind: PoolKind::SubscriptionIncluded,
                window: ResetWindow::None,
                nominal_capacity: NominalCapacity::Units(100),
                rate_limits: RateLimits::default(),
                priority_tier: None,
                exhaustion_behavior: behavior,
                authorized_alternatives: alternatives,
                declared_list_price_microunits: None,
            })
        };

        // 3a. Case 3 dual-quota `{codex, claude-code}`: healthy -> Codex feasible;
        //     projecting 100 completed units against Codex FailClosed pool ->
        //     Codex infeasible (fail closed).
        let build_consumption_ledger =
            |config: &QuotaConfig,
             used_by_runtime: &[(&str, u64)]|
             -> Result<crate::optimizer::quota_pools::ConsumptionLedger> {
                let mut ledger = crate::optimizer::quota_pools::ConsumptionLedger::new();
                for pool in &config.pools {
                    let tokens = used_by_runtime
                        .iter()
                        .find(|(rt, _)| *rt == pool.runtime.as_str())
                        .map_or(0, |(_, used)| *used);
                    let revision = if tokens == 0 {
                        "authenticated-workspace-ledger-empty".to_string()
                    } else {
                        format!("completed-{}-{tokens}", pool.runtime.as_str())
                    };
                    ledger
                        .insert_snapshot(
                            pool.key(),
                            crate::optimizer::quota_pools::LedgerEntry::from_workspace_usage(
                                tokens,
                                u64::from(tokens > 0),
                                revision,
                            ),
                        )
                        .map_err(|error| anyhow!("{error}"))?;
                }
                Ok(ledger)
            };
        let dual_quota = QuotaConfig {
            version: QUOTA_CONFIG_VERSION,
            pools: vec![
                make_pool("codex", "p22-codex", ExhaustionBehavior::FailClosed, vec![])?,
                make_pool(
                    "claude-code",
                    "p22-claude",
                    ExhaustionBehavior::FailClosed,
                    vec![],
                )?,
            ],
        };
        dual_quota.validate()?;
        std::fs::write(
            repo.join("p22-dual-quota.json"),
            serde_json::to_vec(&dual_quota)?,
        )?;
        let _dual_guard = super::super::bind_operator_quota_config(&repo, "p22-dual-quota.json")?;
        let dual_ctx =
            super::super::live_quota_context_for_run(&repo)?.context("dual quota context")?;
        let empty_ledger = build_consumption_ledger(&dual_ctx.config, &[])?;
        validate_normal_intake_quota_projection(Some(&dual_ctx), Some(&empty_ledger))?;
        let codex_healthy = eval_candidate(
            SupervisorRuntime::Codex,
            &[SupervisorRuntime::Codex, SupervisorRuntime::ClaudeCode],
            &[],
            Some(&dual_ctx),
            Some(&empty_ledger),
        )?;
        assert!(codex_healthy.feasible);
        assert!(!codex_healthy.source_exhausted);

        let exhausted_ledger = build_consumption_ledger(&dual_ctx.config, &[("codex", 100)])?;
        let codex_exhausted_fc = eval_candidate(
            SupervisorRuntime::Codex,
            &[SupervisorRuntime::Codex, SupervisorRuntime::ClaudeCode],
            &[],
            Some(&dual_ctx),
            Some(&exhausted_ledger),
        )?;
        assert!(!codex_exhausted_fc.feasible);
        assert!(codex_exhausted_fc.source_exhausted);
        let fc_final = finalize_normal_intake_feasibility(
            BTreeSet::from(["claude-code".to_string()]),
            vec![codex_exhausted_fc],
        );
        assert!(fc_final.feasible_primaries.is_empty());
        assert!(fc_final.forbidden_primaries.contains("codex"));
        assert!(fc_final.forbidden_primaries.contains("claude-code"));
        drop(_dual_guard);

        // 3b. Dual-quota `{codex (Degrade -> claude-code), claude-code}` with
        //     Codex exhausted at 100 units and Claude Code healthy -> Codex
        //     remains feasible (source_exhausted = true) as sole surviving
        //     primary so preflight degrades to Claude Code; exhausting Claude
        //     Code too makes Codex infeasible.
        let claude_pool_ref = PoolReference {
            runtime: crate::optimizer::ids::RuntimeSlug::new("claude-code")?,
            account: AccountId::new("p22-claude")?,
            window: ResetWindow::None,
        };
        let degrade_quota = QuotaConfig {
            version: QUOTA_CONFIG_VERSION,
            pools: vec![
                make_pool(
                    "codex",
                    "p22-codex",
                    ExhaustionBehavior::Degrade,
                    vec![claude_pool_ref],
                )?,
                make_pool(
                    "claude-code",
                    "p22-claude",
                    ExhaustionBehavior::FailClosed,
                    vec![],
                )?,
            ],
        };
        degrade_quota.validate()?;
        std::fs::write(
            repo.join("p22-degrade-quota.json"),
            serde_json::to_vec(&degrade_quota)?,
        )?;
        let _degrade_guard =
            super::super::bind_operator_quota_config(&repo, "p22-degrade-quota.json")?;
        let degrade_ctx =
            super::super::live_quota_context_for_run(&repo)?.context("degrade quota context")?;
        let degrade_ledger = build_consumption_ledger(&degrade_ctx.config, &[("codex", 100)])?;
        let codex_degrade_ok = eval_candidate(
            SupervisorRuntime::Codex,
            &[SupervisorRuntime::Codex, SupervisorRuntime::ClaudeCode],
            &[],
            Some(&degrade_ctx),
            Some(&degrade_ledger),
        )?;
        assert!(codex_degrade_ok.feasible);
        assert!(codex_degrade_ok.source_exhausted);
        let degrade_final = finalize_normal_intake_feasibility(
            BTreeSet::from(["claude-code".to_string()]),
            vec![codex_degrade_ok],
        );
        assert_eq!(
            degrade_final.feasible_primaries,
            vec![SupervisorRuntime::Codex]
        );
        assert!(!degrade_final.forbidden_primaries.contains("codex"));

        let both_exhausted_ledger =
            build_consumption_ledger(&degrade_ctx.config, &[("codex", 100), ("claude-code", 100)])?;
        let codex_both_exhausted = eval_candidate(
            SupervisorRuntime::Codex,
            &[SupervisorRuntime::Codex, SupervisorRuntime::ClaudeCode],
            &[],
            Some(&degrade_ctx),
            Some(&both_exhausted_ledger),
        )?;
        assert!(!codex_both_exhausted.feasible);
        drop(_degrade_guard);

        // 3c. Two eligible non-Codex primaries `{claude-code, gemini-cli}`:
        //     exhausted Claude Code (`FailClosed`) must be infeasible while
        //     available Gemini CLI remains feasible; and under `Degrade` on
        //     Claude Code, finalize prefers non-exhausted Gemini CLI over
        //     exhausted-degrading Claude Code.
        let gemini_pool_ref = PoolReference {
            runtime: crate::optimizer::ids::RuntimeSlug::new("gemini-cli")?,
            account: AccountId::new("p22-gemini")?,
            window: ResetWindow::None,
        };
        let non_codex_fc_quota = QuotaConfig {
            version: QUOTA_CONFIG_VERSION,
            pools: vec![
                make_pool(
                    "claude-code",
                    "p22-claude",
                    ExhaustionBehavior::FailClosed,
                    vec![],
                )?,
                make_pool(
                    "gemini-cli",
                    "p22-gemini",
                    ExhaustionBehavior::FailClosed,
                    vec![],
                )?,
            ],
        };
        non_codex_fc_quota.validate()?;
        std::fs::write(
            repo.join("p22-noncodex-fc.json"),
            serde_json::to_vec(&non_codex_fc_quota)?,
        )?;
        let _nc_fc_guard = super::super::bind_operator_quota_config(&repo, "p22-noncodex-fc.json")?;
        let nc_fc_ctx = super::super::live_quota_context_for_run(&repo)?
            .context("non-codex fc quota context")?;
        let nc_fc_ledger = build_consumption_ledger(&nc_fc_ctx.config, &[("claude-code", 100)])?;
        let claude_fc = eval_candidate(
            SupervisorRuntime::ClaudeCode,
            &[SupervisorRuntime::ClaudeCode, SupervisorRuntime::GeminiCli],
            &[],
            Some(&nc_fc_ctx),
            Some(&nc_fc_ledger),
        )?;
        let gemini_fc = eval_candidate(
            SupervisorRuntime::GeminiCli,
            &[SupervisorRuntime::ClaudeCode, SupervisorRuntime::GeminiCli],
            &[],
            Some(&nc_fc_ctx),
            Some(&nc_fc_ledger),
        )?;
        assert!(!claude_fc.feasible);
        assert!(gemini_fc.feasible);
        assert!(!gemini_fc.source_exhausted);
        let nc_fc_final =
            finalize_normal_intake_feasibility(BTreeSet::new(), vec![claude_fc, gemini_fc]);
        assert_eq!(
            nc_fc_final.feasible_primaries,
            vec![SupervisorRuntime::GeminiCli]
        );
        assert!(nc_fc_final.forbidden_primaries.contains("claude-code"));
        drop(_nc_fc_guard);

        let non_codex_degrade_quota = QuotaConfig {
            version: QUOTA_CONFIG_VERSION,
            pools: vec![
                make_pool(
                    "claude-code",
                    "p22-claude",
                    ExhaustionBehavior::Degrade,
                    vec![gemini_pool_ref],
                )?,
                make_pool(
                    "gemini-cli",
                    "p22-gemini",
                    ExhaustionBehavior::FailClosed,
                    vec![],
                )?,
            ],
        };
        non_codex_degrade_quota.validate()?;
        std::fs::write(
            repo.join("p22-noncodex-degrade.json"),
            serde_json::to_vec(&non_codex_degrade_quota)?,
        )?;
        let _nc_deg_guard =
            super::super::bind_operator_quota_config(&repo, "p22-noncodex-degrade.json")?;
        let nc_deg_ctx = super::super::live_quota_context_for_run(&repo)?
            .context("non-codex degrade quota context")?;
        let nc_deg_ledger = build_consumption_ledger(&nc_deg_ctx.config, &[("claude-code", 100)])?;
        let claude_deg = eval_candidate(
            SupervisorRuntime::ClaudeCode,
            &[SupervisorRuntime::ClaudeCode, SupervisorRuntime::GeminiCli],
            &[],
            Some(&nc_deg_ctx),
            Some(&nc_deg_ledger),
        )?;
        let gemini_deg = eval_candidate(
            SupervisorRuntime::GeminiCli,
            &[SupervisorRuntime::ClaudeCode, SupervisorRuntime::GeminiCli],
            &[],
            Some(&nc_deg_ctx),
            Some(&nc_deg_ledger),
        )?;
        assert!(claude_deg.feasible && claude_deg.source_exhausted);
        assert!(gemini_deg.feasible && !gemini_deg.source_exhausted);
        let nc_deg_final =
            finalize_normal_intake_feasibility(BTreeSet::new(), vec![claude_deg, gemini_deg]);
        assert_eq!(
            nc_deg_final.feasible_primaries,
            vec![SupervisorRuntime::GeminiCli]
        );
        assert!(nc_deg_final.forbidden_primaries.contains("claude-code"));
        drop(_nc_deg_guard);

        // 3d. Quota config declaring `{codex, antigravity}`: missing Antigravity
        //     executable fails parity -> Codex infeasible; supplying qualified
        //     Antigravity executable satisfies parity -> Codex feasible.
        let codex_agy_quota = QuotaConfig {
            version: QUOTA_CONFIG_VERSION,
            pools: vec![
                make_pool(
                    "codex",
                    "p22-codex-fresh",
                    ExhaustionBehavior::FailClosed,
                    vec![],
                )?,
                make_pool(
                    "antigravity",
                    "p22-agy-fresh",
                    ExhaustionBehavior::FailClosed,
                    vec![],
                )?,
            ],
        };
        codex_agy_quota.validate()?;
        std::fs::write(
            repo.join("p22-codex-agy.json"),
            serde_json::to_vec(&codex_agy_quota)?,
        )?;
        let _agy_quota_guard =
            super::super::bind_operator_quota_config(&repo, "p22-codex-agy.json")?;
        let agy_quota_ctx =
            super::super::live_quota_context_for_run(&repo)?.context("codex+agy quota context")?;
        let agy_quota_ledger = build_consumption_ledger(&agy_quota_ctx.config, &[])?;
        let codex_missing_agy = eval_candidate(
            SupervisorRuntime::Codex,
            &[SupervisorRuntime::Codex],
            &[],
            Some(&agy_quota_ctx),
            Some(&agy_quota_ledger),
        )?;
        assert!(!codex_missing_agy.feasible);
        let codex_present_agy = eval_candidate(
            SupervisorRuntime::Codex,
            &[SupervisorRuntime::Codex],
            &agy_secondary,
            Some(&agy_quota_ctx),
            Some(&agy_quota_ledger),
        )?;
        assert!(codex_present_agy.feasible);
        drop(_agy_quota_guard);

        // 4. P2-3 single-runtime mandatory judgment feasibility: a single
        //    low-effort-only Claude Code candidate with no quota config and no
        //    non-CAM secondaries satisfies Worker (`low`) but fails mandatory
        //    `high` judgment roles (`Supervisor`, `GateClassifier`, `Auditor`)
        //    and must be marked infeasible and forbidden.
        let low_only_ctx = WholePlanCandidateContext {
            plan: &worker_plan,
            admission: &admission,
            candidate_primary: SupervisorRuntime::ClaudeCode,
            secondary_executables: &[],
            quota_context: None,
            quota_consumption: None,
        };
        let mut low_only_feasible = true;
        for &req_role in &required_roles {
            let receipt = RoutingPolicyReceipt {
                frozen: frozen.clone(),
                role: req_role.as_str().to_string(),
                features: routing_features_with_assessment(
                    &worker_plan,
                    Some(&worker_assessment),
                    Some(&frozen),
                )?,
            };
            let mut input =
                build_combined_input(&[SupervisorRuntime::ClaudeCode], req_role, &receipt)?;
            for cat in &mut input.catalogs {
                for model in &mut cat.models {
                    model.supported_efforts = vec![SelectorEffort::Low];
                }
            }
            let (role_ok, _) = evaluate_whole_plan_role_input_with_secondaries_and_quota(
                &mut input,
                req_role,
                &low_only_ctx,
                &receipt,
            )?;
            if !role_ok {
                low_only_feasible = false;
                break;
            }
        }
        assert!(
            !low_only_feasible,
            "single low-effort-only Claude Code candidate must fail whole-plan judgment feasibility"
        );
        let single_low_final = finalize_normal_intake_feasibility(
            BTreeSet::new(),
            vec![CandidatePrimaryFeasibility {
                runtime: SupervisorRuntime::ClaudeCode,
                feasible: low_only_feasible,
                source_exhausted: false,
            }],
        );
        assert!(single_low_final.feasible_primaries.is_empty());
        assert!(single_low_final.forbidden_primaries.contains("claude-code"));

        // 5. P2-1 non-CAM secondary local-auth pool provenance: when a CAM
        //    primary carries `account-observe-sha256:` provenance (and no
        //    operator quota config is attached), appended non-CAM secondaries
        //    (`antigravity`, `vibe`, `deepseek`) must receive independent
        //    local-auth admission pools rather than inheriting
        //    `account-observe-sha256:` (which local-auth review guards reject).
        let receipt = RoutingPolicyReceipt {
            frozen: frozen.clone(),
            role: AgentRole::Auditor.as_str().to_string(),
            features: routing_features_with_assessment(
                &worker_plan,
                Some(&worker_assessment),
                Some(&frozen),
            )?,
        };
        let mut cam_tagged_input = build_combined_input(
            &[SupervisorRuntime::ClaudeCode],
            AgentRole::Auditor,
            &receipt,
        )?;
        cam_tagged_input.pools[0].observation_revision =
            "account-observe-sha256:synthetic-cam-primary-digest".to_string();
        cam_tagged_input.pools[0].reset_remaining_basis_points = Some(4_500);
        let cam_ctx = WholePlanCandidateContext {
            plan: &worker_plan,
            admission: &admission,
            candidate_primary: SupervisorRuntime::ClaudeCode,
            secondary_executables: &agy_secondary,
            quota_context: None,
            quota_consumption: None,
        };
        let (auditor_ok, _) = evaluate_whole_plan_role_input_with_secondaries_and_quota(
            &mut cam_tagged_input,
            AgentRole::Auditor,
            &cam_ctx,
            &receipt,
        )?;
        assert!(auditor_ok);
        let agy_pool = cam_tagged_input
            .pools
            .iter()
            .find(|pool| pool.runtime == "antigravity")
            .context("independent Antigravity pool")?;
        assert!(
            agy_pool
                .observation_revision
                .starts_with("supervisor-admission-sha256:"),
            "Antigravity secondary pool must not inherit CAM observation revision, got {}",
            agy_pool.observation_revision
        );
        assert_eq!(agy_pool.reset_remaining_basis_points, None);

        // Also verify `pools_for_constructed_catalogs` fallback (used during
        // retry/replay) strips CAM `account-observe-sha256:` provenance from
        // non-CAM secondary catalogs while preserving it on the CAM primary.
        let constructed = pools_for_constructed_catalogs(
            &cam_tagged_input.catalogs,
            "claude-code",
            cam_tagged_input.pools[0].clone(),
        );
        let constructed_claude = constructed
            .iter()
            .find(|pool| pool.runtime == "claude-code")
            .context("constructed claude pool")?;
        let constructed_agy = constructed
            .iter()
            .find(|pool| pool.runtime == "antigravity")
            .context("constructed agy pool")?;
        assert!(constructed_claude
            .observation_revision
            .starts_with("account-observe-sha256:"));
        assert!(
            !constructed_agy
                .observation_revision
                .starts_with("account-observe-sha256:"),
            "pools_for_constructed_catalogs must never leak account-observe-sha256: to non-CAM secondaries"
        );
        assert_eq!(constructed_agy.reset_remaining_basis_points, None);
        Ok(())
    }

    #[test]
    fn scanned_multi_service_catalogs_filter_to_observed_models_without_dsh() -> Result<()> {
        let priors = selection::built_in_prior_dataset()?;
        let task = task_profile_for_role(AgentRole::Worker);

        let vibe_obs = crate::runtime_adapter::vibe::parse_vibe_model_catalog_cache(
            serde_json::to_vec(&serde_json::json!({
                "oidc:v1:acc": {
                    "stored_at_timestamp": 1_797_809_898i64,
                    "payload": {
                        "models": [
                            {
                                "id": "deepseek-v4-1-flash-1017",
                                "publisher": "deepseek",
                                "max_context_length": 1_048_576u64,
                                "parameters": {"reasoning": ["none", "low", "high", "max"]}
                            },
                            {
                                "id": "mistral-5-0-flash",
                                "publisher": "mistral",
                                "max_context_length": 1_048_576u64,
                                "parameters": {"reasoning": ["low", "high", "max"]}
                            }
                        ]
                    }
                }
            }))?
            .as_slice(),
            1_797_889_999_000,
        )?;
        let claude_obs = crate::runtime_adapter::claude::parse_claude_model_catalog_cache(
            serde_json::to_vec(&serde_json::json!({
                "version": 2,
                "fetchedAt": 1_797_889_531_499i64,
                "catalog": {
                    "surface": "cc",
                    "config": {
                        "models": [
                            {
                                "id": "claude-opus-5-6",
                                "section": "main",
                                "thinking": {"type": "effort", "effort_options": [{"id": "low"}, {"id": "high"}, {"id": "xhigh"}]},
                                "runtime": {"max_input_tokens": 1_000_000u64}
                            },
                            {
                                "id": "claude-haiku-5-5",
                                "section": "main",
                                "thinking": {"type": "effort", "effort_options": [{"id": "low"}, {"id": "medium"}]},
                                "runtime": {"max_input_tokens": 1_000_000u64}
                            }
                        ]
                    }
                }
            }))?
            .as_slice(),
            1_797_889_999_000,
        )?;
        let agy_obs = crate::runtime_adapter::antigravity::parse_antigravity_model_catalog(
            b"Available models:\n  * gemini-4-carbon-medium\n",
            1_797_889_999_000,
        )?;

        let advertised = AdvertisedCatalogSet {
            vibe: Some(vibe_obs),
            claude: Some(claude_obs),
            antigravity: Some(agy_obs),
            ..AdvertisedCatalogSet::default()
        };

        // Constructed catalogs with Vibe primary + scanned Claude secondary:
        // standalone `deepseek` (dsh) and `gemini-cli` must NOT appear;
        // DeepSeek enters exclusively via Vibe's scanned catalog.
        let catalogs = constructed_selection_catalogs(
            AgentRole::Worker,
            SupervisorRuntime::Vibe,
            &RuntimeModelCatalog::OperatorDeclared,
            &advertised,
            &task,
            &priors,
            None,
        )?;
        assert!(
            catalogs
                .iter()
                .all(|c| c.runtime != "deepseek" && c.runtime != "gemini-cli"),
            "standalone deepseek (dsh) and gemini-cli must not be auto-injected"
        );
        let vibe_cat = catalogs
            .iter()
            .find(|c| c.runtime == "vibe")
            .context("scanned vibe catalog")?;
        let vibe_models: Vec<&str> = vibe_cat.models.iter().map(|m| m.model.as_str()).collect();
        assert_eq!(
            vibe_models,
            vec!["deepseek-v4-1-flash-1017", "mistral-5-0-flash"]
        );
        let claude_cat = catalogs
            .iter()
            .find(|c| c.runtime == "claude-code")
            .context("scanned claude catalog")?;
        let claude_models: Vec<&str> = claude_cat.models.iter().map(|m| m.model.as_str()).collect();
        assert_eq!(claude_models, vec!["claude-haiku-5-5", "claude-opus-5-6"]);

        let agy_cat = runtime_catalog_from_antigravity_observation(
            advertised.antigravity.as_ref().unwrap(),
            &task,
            &priors,
        )?;
        assert_eq!(
            agy_cat
                .models
                .iter()
                .map(|m| m.model.as_str())
                .collect::<Vec<_>>(),
            vec!["gemini-4-carbon-medium"]
        );
        Ok(())
    }

    #[test]
    fn antigravity_usage_projects_pool_state_and_filters_exhausted_third_party_models() -> Result<()>
    {
        let usage_json = br#"{
          "conversation_id": "",
          "status": "SUCCESS",
          "command": {
            "name": "usage",
            "data": {
              "groups": [
                {
                  "name": "Gemini Models",
                  "buckets": [
                    {
                      "id": "gemini-weekly",
                      "name": "Weekly Limit Remaining",
                      "window": "weekly",
                      "remaining_fraction": 0.36300674080848694,
                      "reset_time": "2026-12-27T14:54:52Z"
                    },
                    {
                      "id": "gemini-5h",
                      "name": "Five Hour Limit Remaining",
                      "window": "5h",
                      "remaining_fraction": 0.9094554781913757,
                      "reset_time": "2026-12-27T17:31:31Z"
                    }
                  ]
                },
                {
                  "name": "Claude and GPT models",
                  "buckets": [
                    {
                      "id": "3p-weekly",
                      "name": "Weekly Limit Remaining",
                      "window": "weekly",
                      "remaining_fraction": 0,
                      "reset_time": "2026-12-27T14:55:25Z"
                    },
                    {
                      "id": "3p-5h",
                      "name": "Five Hour Limit Remaining",
                      "window": "5h",
                      "disabled": true,
                      "remaining_fraction": 1
                    }
                  ]
                }
              ]
            }
          }
        }"#;
        let now =
            parse_quota_rfc3339_seconds("2026-12-27T13:22:00Z").context("valid test timestamp")?;
        let usage = crate::runtime_adapter::antigravity::parse_antigravity_usage(
            usage_json,
            (now as u64) * 1_000,
        )?;
        let admission = test_admission();

        // 1. antigravity_pool_from_usage projects Gemini remaining, pressure, and reset horizon
        //    without setting operator quota fields or CAM account-observe provenance.
        let pool = antigravity_pool_from_usage(&admission, &usage, now)
            .context("expected Antigravity usage pool")?;
        assert_eq!(pool.runtime, "antigravity");
        assert!(pool.admission_open);
        assert!(pool.pool_reference.is_none());
        assert!(pool.pool_kind.is_none());
        assert!(pool.exhaustion_behavior.is_none());
        assert!(pool.observation_source.is_none());
        assert!(pool.authorized_alternatives.is_empty());
        assert!(pool.entitlement_bounded);
        assert_eq!(pool.entitlement_capacity_units, 10_000);
        assert_eq!(pool.entitlement_remaining_units, 3_630);
        assert_eq!(pool.pool_pressure_basis_points, 6_370);
        assert_eq!(pool.reset_remaining_basis_points, Some(92));
        assert!(!pool.exhausted);
        assert!(pool
            .observation_revision
            .starts_with("antigravity-usage-sha256:"));
        assert!(!pool
            .observation_revision
            .starts_with("account-observe-sha256:"));

        // Exhausted Gemini bucket closes admission and marks exhausted=true.
        let exhausted_usage = crate::runtime_adapter::antigravity::parse_antigravity_usage(
            br#"{"groups":[{"name":"Gemini Models","buckets":[{"id":"gemini-weekly","name":"Weekly Limit Remaining","window":"weekly","remaining_fraction":0,"reset_time":"2026-12-27T14:54:52Z"}]}]}"#,
            (now as u64) * 1_000,
        )?;
        let exhausted_pool = antigravity_pool_from_usage(&admission, &exhausted_usage, now)
            .context("expected exhausted Antigravity pool")?;
        assert!(!exhausted_pool.admission_open);
        assert!(exhausted_pool.exhausted);
        assert_eq!(exhausted_pool.entitlement_remaining_units, 0);
        assert_eq!(exhausted_pool.pool_pressure_basis_points, 10_000);

        // 2. apply_antigravity_usage_pool replaces legacy antigravity pool, preserves non-antigravity
        //    pools, is a no-op when usage is None, and never overwrites operator-configured pools.
        let codex_pool = primary_pool_for_selection("codex", &admission, None)?;
        let legacy_agy_pool = primary_pool_for_selection("antigravity", &admission, None)?;
        let mut pools = vec![codex_pool.clone(), legacy_agy_pool.clone()];
        apply_antigravity_usage_pool(&mut pools, &admission, None);
        assert_eq!(pools[1], legacy_agy_pool);

        apply_antigravity_usage_pool(&mut pools, &admission, Some(&usage));
        assert_eq!(pools[0], codex_pool);
        assert_eq!(pools[1], pool);

        // Once every observed window has reset, the neutral admission pool returns.
        let after_all_resets =
            parse_quota_rfc3339_seconds("2026-12-27T18:00:00Z").context("valid test timestamp")?;
        let expired_usage = crate::runtime_adapter::antigravity::parse_antigravity_usage(
            usage_json,
            (after_all_resets as u64) * 1_000,
        )?;
        apply_antigravity_usage_pool(&mut pools, &admission, Some(&expired_usage));
        assert_eq!(pools[0], codex_pool);
        assert_eq!(pools[1], legacy_agy_pool);

        let configured_ref = crate::optimizer::quota_pools::PoolReference {
            runtime: crate::optimizer::ids::RuntimeSlug::new("antigravity")?,
            account: crate::optimizer::quota_pools::AccountId::new("operator-account")?,
            window: crate::optimizer::quota_pools::ResetWindow::RollingHours { hours: 168 },
        };
        let mut configured_agy_pool = legacy_agy_pool.clone();
        configured_agy_pool.pool_reference = Some(configured_ref);
        let mut configured_pools = vec![configured_agy_pool.clone()];
        apply_antigravity_usage_pool(&mut configured_pools, &admission, Some(&usage));
        assert_eq!(
            configured_pools[0], configured_agy_pool,
            "operator-configured Antigravity quota pool must not be overwritten"
        );

        // 3. Exhausted 3P group excludes non-Gemini models from advertised Antigravity catalog.
        let priors = selection::built_in_prior_dataset()?;
        let task = task_profile_for_role(AgentRole::Worker);
        let agy_catalog_obs = crate::runtime_adapter::antigravity::parse_antigravity_model_catalog(
            br#"{"models":[{"id":"gemini-4-neon-high","thinking_levels":["high","xhigh"]},{"id":"claude-opus-4-6-thinking","thinking_levels":["high"]},{"id":"gpt-oss-120b","thinking_levels":["medium"]}]}"#,
            (now as u64) * 1_000,
        )?;
        let unfiltered = runtime_catalog_from_antigravity_observation_with_usage_at(
            &agy_catalog_obs,
            None,
            Some(now),
            &task,
            &priors,
        )?;
        assert!(
            unfiltered
                .models
                .iter()
                .any(|m| m.model == "claude-opus-4-6-thinking"),
            "without usage observation, 3P models with efforts remain advertised"
        );

        let filtered = runtime_catalog_from_antigravity_observation_with_usage_at(
            &agy_catalog_obs,
            Some(&usage),
            Some(now),
            &task,
            &priors,
        )?;
        assert_eq!(
            filtered
                .models
                .iter()
                .map(|m| m.model.as_str())
                .collect::<Vec<_>>(),
            vec!["gemini-4-neon-high"]
        );

        // After 3P weekly reset, 3P models are no longer excluded.
        let after_3p_reset = parse_quota_rfc3339_seconds("2026-12-27T14:55:25Z")
            .context("valid post-reset timestamp")?;
        let post_reset = runtime_catalog_from_antigravity_observation_with_usage_at(
            &agy_catalog_obs,
            Some(&usage),
            Some(after_3p_reset),
            &task,
            &priors,
        )?;
        assert!(
            post_reset
                .models
                .iter()
                .any(|m| m.model == "claude-opus-4-6-thinking"),
            "after 3P reset timestamp, 3P models become eligible again"
        );

        // 4. End-to-end SelectionInput built with AdvertisedCatalogSet.antigravity_usage
        //    validates and selects cleanly through selection::select without quota_source.
        let _policy = bind_fixture_routing_policy()?;
        let advertised = AdvertisedCatalogSet {
            antigravity: Some(agy_catalog_obs),
            antigravity_usage: Some(usage),
            ..AdvertisedCatalogSet::default()
        };
        let objective = crate::objective_profile::default_resolved_objective_profile()?;
        let input = selection_input_for_role(SelectionInputForRoleArgs {
            role: AgentRole::Worker,
            runtime: SupervisorRuntime::Antigravity,
            catalog: &RuntimeModelCatalog::OperatorDeclared,
            advertised: &advertised,
            admission: &admission,
            resolved_objective_profile: &objective,
            quota_context: None,
            quota_ledger: None,
            account_observation: None,
            signals: DynamicSignals {
                retry_count: 0,
                budget_signal: BudgetSignal::Continue,
                previous_choice: None,
                prior_failed_choices: Vec::new(),
                previous_catalog_digest: None,
                environment_rejections: Vec::new(),
                review_author_runtime: None,
                accepted_task_cost_context: None,
                accepted_task_cost_observations: Vec::new(),
            },
            debug_override: None,
            history: None,
        })?;
        assert!(input.quota_source.is_none());
        let agy_pool = input
            .pools
            .iter()
            .find(|p| p.runtime == "antigravity")
            .context("antigravity pool in SelectionInput")?;
        assert_eq!(agy_pool.entitlement_remaining_units, 3_630);
        assert_eq!(agy_pool.reset_remaining_basis_points, Some(92));
        let decision = selection::select(&input)?;
        assert_eq!(decision.status, DecisionStatus::Selected);
        let choice = decision.choice.context("selected antigravity choice")?;
        assert_eq!(choice.candidate.runtime, "antigravity");
        assert!(choice.candidate.model.starts_with("gemini-"));
        Ok(())
    }

    fn live_usage_test_now() -> Result<i64> {
        parse_quota_rfc3339_seconds("2026-12-27T13:22:00Z").context("valid test timestamp")
    }

    fn live_vibe_usage(
        remaining_bp: u16,
        reset_time: &str,
        observed_at_secs: i64,
    ) -> crate::runtime_adapter::vibe::VibeUsageObservation {
        crate::runtime_adapter::vibe::VibeUsageObservation {
            remaining_basis_points: remaining_bp,
            reset_time: Some(reset_time.to_string()),
            window_seconds: 31 * 86_400,
            payg_enabled: false,
            plan_name: Some("pro".to_string()),
            source_sha256: "5".repeat(64),
            observed_at_unix_millis: (observed_at_secs as u64) * 1_000,
        }
    }

    fn live_claude_usage(
        five_hour: (u16, &str),
        seven_day: (u16, &str),
        observed_at_secs: i64,
    ) -> crate::runtime_adapter::claude::ClaudeUsageObservation {
        crate::runtime_adapter::claude::ClaudeUsageObservation {
            windows: vec![
                crate::runtime_adapter::claude::ClaudeUsageWindow {
                    id: "five_hour".to_string(),
                    window_seconds: 18_000,
                    remaining_basis_points: five_hour.0,
                    reset_time: Some(five_hour.1.to_string()),
                },
                crate::runtime_adapter::claude::ClaudeUsageWindow {
                    id: "seven_day".to_string(),
                    window_seconds: 604_800,
                    remaining_basis_points: seven_day.0,
                    reset_time: Some(seven_day.1.to_string()),
                },
            ],
            extra_usage_enabled: false,
            source_sha256: "6".repeat(64),
            observed_at_unix_millis: (observed_at_secs as u64) * 1_000,
        }
    }

    #[test]
    fn multi_runtime_live_usage_weights_codex_claude_vibe_and_antigravity_pools() -> Result<()> {
        let now = live_usage_test_now()?;
        let observed_ms = (now as u64) * 1_000;
        let admission = test_admission();

        // 1. Exhausted Codex (usedPercent 100 + ordinaryUsageAllowed false) closes the pool.
        let codex_body = format!(
            r#"{{"id":2,"result":{{"ordinaryUsageAllowed":false,"rateLimits":{{"limitId":"codex","primary":{{"usedPercent":100,"windowDurationMins":10080,"resetsAt":{}}},"secondary":null,"credits":{{"hasCredits":false,"unlimited":false,"balance":"0"}},"planType":"pro"}}}}}}"#,
            now + 100_000
        );
        let codex_usage = crate::runtime_adapter::codex_usage::parse_codex_rate_limits_response(
            codex_body.as_bytes(),
            observed_ms,
        )?
        .context("exhausted Codex usage observation")?;
        let codex_pool =
            codex_pool_from_usage(&admission, &codex_usage, now).context("exhausted Codex pool")?;
        assert_eq!(codex_pool.runtime, "codex");
        assert!(codex_pool.exhausted);
        assert!(!codex_pool.admission_open);
        assert_eq!(codex_pool.entitlement_remaining_units, 0);
        assert_eq!(codex_pool.pool_pressure_basis_points, 10_000);
        assert!(codex_pool
            .observation_revision
            .starts_with("codex-usage-sha256:"));
        assert_eq!(
            crate::selection::expiring_quota_burndown_bp(&codex_pool)?,
            0
        );

        // Shared usage-pool invariants: no operator quota fields, no CAM provenance.
        let vibe_high_pressure = live_vibe_usage(1_030, "2026-12-31T21:22:00Z", now); // 89.7% used, ~14% month left
        let vibe_expiring = live_vibe_usage(4_000, "2026-12-28T04:14:00Z", now); // 40% left, ~2% month left
        let vibe_pressure_pool = vibe_pool_from_usage(&admission, &vibe_high_pressure, now)
            .context("high-pressure Vibe pool")?;
        let vibe_expiring_pool =
            vibe_pool_from_usage(&admission, &vibe_expiring, now).context("expiring Vibe pool")?;
        for pool in [&codex_pool, &vibe_pressure_pool, &vibe_expiring_pool] {
            assert!(pool.pool_reference.is_none());
            assert!(pool.pool_kind.is_none());
            assert!(pool.exhaustion_behavior.is_none());
            assert!(pool.observation_source.is_none());
            assert!(pool.authorized_alternatives.is_empty());
            assert!(pool.entitlement_bounded);
            assert_eq!(pool.entitlement_capacity_units, 10_000);
            assert!(!pool
                .observation_revision
                .starts_with("account-observe-sha256:"));
        }

        // 2. Vibe: high pressure with a distant reset never burns down; an expiring
        //    surplus does.
        assert!(!vibe_pressure_pool.exhausted);
        assert!(vibe_pressure_pool.admission_open);
        assert_eq!(vibe_pressure_pool.entitlement_remaining_units, 1_030);
        assert_eq!(vibe_pressure_pool.pool_pressure_basis_points, 8_970);
        assert!(vibe_pressure_pool
            .reset_remaining_basis_points
            .is_some_and(|bp| (1_300..=1_500).contains(&bp)));
        assert_eq!(
            crate::selection::expiring_quota_burndown_bp(&vibe_pressure_pool)?,
            0
        );
        assert_eq!(vibe_expiring_pool.entitlement_remaining_units, 4_000);
        assert!(vibe_expiring_pool
            .reset_remaining_basis_points
            .is_some_and(|bp| bp <= 300));
        assert!(
            crate::selection::expiring_quota_burndown_bp(&vibe_expiring_pool)? > 0,
            "expiring Vibe surplus must burn down"
        );
        assert!(vibe_expiring_pool
            .observation_revision
            .starts_with("vibe-usage-sha256:"));

        // 3. Claude: expiring 7d (64% used, ~1% week left) + 10% used 5h burns down;
        //    scarce 7d (85% used, 90% week left) + soon-resetting 5h does not.
        let claude_expiring = live_claude_usage(
            (9_000, "2026-12-27T17:31:00Z"),
            (3_600, "2026-12-27T15:02:00Z"),
            now,
        );
        let claude_scarce = live_claude_usage(
            (9_000, "2026-12-27T14:22:00Z"),
            (1_500, "2027-01-02T20:34:00Z"),
            now,
        );
        let claude_expiring_pool = claude_pool_from_usage(&admission, &claude_expiring, now)
            .context("expiring Claude pool")?;
        let claude_scarce_pool = claude_pool_from_usage(&admission, &claude_scarce, now)
            .context("scarce Claude pool")?;
        assert_eq!(claude_expiring_pool.runtime, "claude-code");
        assert_eq!(claude_expiring_pool.pool_pressure_basis_points, 6_400);
        assert!(claude_expiring_pool
            .reset_remaining_basis_points
            .is_some_and(|bp| bp <= 150));
        let claude_burndown = crate::selection::expiring_quota_burndown_bp(&claude_expiring_pool)?;
        assert!(
            claude_burndown > 0,
            "expiring Claude weekly surplus must burn down"
        );
        assert_eq!(claude_scarce_pool.pool_pressure_basis_points, 8_500);
        assert_eq!(claude_scarce_pool.reset_remaining_basis_points, Some(9_000));
        assert_eq!(
            crate::selection::expiring_quota_burndown_bp(&claude_scarce_pool)?,
            0,
            "scarce Claude 7d must not burn down because the 5h window resets soon"
        );
        assert!(claude_expiring_pool
            .observation_revision
            .starts_with("claude-usage-sha256:"));

        // 4. Guards: operator-configured and CAM pools are never overwritten, and
        //    expired usage pools revert to neutral admission.
        let neutral_codex = primary_pool_for_selection("codex", &admission, None)?;
        let neutral_claude = primary_pool_for_selection("claude-code", &admission, None)?;
        let neutral_vibe = primary_pool_for_selection("vibe", &admission, None)?;
        let advertised = AdvertisedCatalogSet {
            codex_usage: Some(codex_usage.clone()),
            claude_usage: Some(claude_expiring.clone()),
            vibe_usage: Some(vibe_expiring.clone()),
            ..AdvertisedCatalogSet::default()
        };

        let mut pools = vec![
            neutral_codex.clone(),
            neutral_claude.clone(),
            neutral_vibe.clone(),
        ];
        apply_live_runtime_usage_pools(&mut pools, &admission, &advertised);
        assert_eq!(pools[0], codex_pool);
        assert_eq!(pools[1], claude_expiring_pool);
        assert_eq!(pools[2], vibe_expiring_pool);

        let mut configured_codex = neutral_codex.clone();
        configured_codex.pool_reference = Some(crate::optimizer::quota_pools::PoolReference {
            runtime: crate::optimizer::ids::RuntimeSlug::new("codex")?,
            account: crate::optimizer::quota_pools::AccountId::new("operator-account")?,
            window: crate::optimizer::quota_pools::ResetWindow::RollingHours { hours: 168 },
        });
        let mut cam_claude = neutral_claude.clone();
        cam_claude.observation_revision = "account-observe-sha256:synthetic-cam".to_string();
        let mut guarded = vec![
            configured_codex.clone(),
            cam_claude.clone(),
            neutral_vibe.clone(),
        ];
        apply_live_runtime_usage_pools(&mut guarded, &admission, &advertised);
        assert_eq!(
            guarded[0], configured_codex,
            "operator-configured Codex pool must not be overwritten"
        );
        assert_eq!(
            guarded[1], cam_claude,
            "CAM account-observation Claude pool must not be overwritten"
        );
        assert_eq!(guarded[2], vibe_expiring_pool);

        // After every window has reset the neutral admission pool returns.
        let after_resets = parse_quota_rfc3339_seconds("2027-01-10T00:00:00Z")
            .context("valid post-reset timestamp")?;
        let mut expired_codex = codex_usage.clone();
        expired_codex.observed_at_unix_millis = (after_resets as u64) * 1_000;
        let mut expired_claude = claude_expiring.clone();
        expired_claude.observed_at_unix_millis = (after_resets as u64) * 1_000;
        let mut expired_vibe = vibe_expiring.clone();
        expired_vibe.observed_at_unix_millis = (after_resets as u64) * 1_000;
        let expired_advertised = AdvertisedCatalogSet {
            codex_usage: Some(expired_codex),
            claude_usage: Some(expired_claude),
            vibe_usage: Some(expired_vibe),
            ..AdvertisedCatalogSet::default()
        };
        apply_live_runtime_usage_pools(&mut pools, &admission, &expired_advertised);
        assert_eq!(pools[0], neutral_codex);
        assert_eq!(pools[1], neutral_claude);
        assert_eq!(pools[2], neutral_vibe);

        // No live usage at all is a strict no-op.
        let mut untouched = vec![neutral_codex.clone(), neutral_claude.clone()];
        apply_live_runtime_usage_pools(&mut untouched, &admission, &AdvertisedCatalogSet::empty());
        assert_eq!(untouched, vec![neutral_codex, neutral_claude]);

        // 5. End to end: with Codex exhausted the selector picks the other available runtime,
        //    and with expiring Claude weekly quota Claude beats fresh non-expiring runtimes.
        let _policy = bind_fixture_routing_policy()?;
        let claude_catalog = crate::runtime_adapter::claude::parse_claude_model_catalog_cache(
            serde_json::to_vec(&serde_json::json!({
                "version": 2,
                "fetchedAt": observed_ms as i64,
                "catalog": {
                    "surface": "cc",
                    "config": {
                        "models": [
                            {
                                "id": "claude-opus-5-6",
                                "section": "main",
                                "thinking": {"type": "effort", "effort_options": [{"id": "high"}, {"id": "xhigh"}]},
                                "runtime": {"max_input_tokens": 1_000_000u64}
                            }
                        ]
                    }
                }
            }))?
            .as_slice(),
            observed_ms,
        )?;
        let mut codex_models = CodexRuntimeModelCatalog::from_slugs(["gpt-6.3-astra"])?;
        codex_models.client_version = Some("0.179.0".to_string());
        let codex_catalog = RuntimeModelCatalog::Codex(codex_models);
        let exhausted_advertised = AdvertisedCatalogSet {
            claude: Some(claude_catalog.clone()),
            codex_usage: Some(codex_usage),
            ..AdvertisedCatalogSet::default()
        };
        let objective = crate::objective_profile::default_resolved_objective_profile()?;
        let input = selection_input_for_role(SelectionInputForRoleArgs {
            role: AgentRole::Worker,
            runtime: SupervisorRuntime::Codex,
            catalog: &codex_catalog,
            advertised: &exhausted_advertised,
            admission: &admission,
            resolved_objective_profile: &objective,
            quota_context: None,
            quota_ledger: None,
            account_observation: None,
            signals: DynamicSignals {
                retry_count: 0,
                budget_signal: BudgetSignal::Continue,
                previous_choice: None,
                prior_failed_choices: Vec::new(),
                previous_catalog_digest: None,
                environment_rejections: Vec::new(),
                review_author_runtime: None,
                accepted_task_cost_context: None,
                accepted_task_cost_observations: Vec::new(),
            },
            debug_override: None,
            history: None,
        })?;
        assert!(input.quota_source.is_none());
        let selected_codex_pool = input
            .pools
            .iter()
            .find(|pool| pool.runtime == "codex")
            .context("codex pool in SelectionInput")?;
        assert!(selected_codex_pool.exhausted);
        let decision = selection::select(&input)?;
        assert_eq!(decision.status, DecisionStatus::Selected);
        let choice = decision.choice.context("selected non-Codex choice")?;
        assert_eq!(choice.candidate.runtime, "claude-code");

        // With Codex healthy and Claude weekly quota expiring (36% left, ~1% week remaining),
        // Claude's burn-down discount causes Claude to win over fresh Codex.
        let expiring_claude_advertised = AdvertisedCatalogSet {
            claude: Some(claude_catalog.clone()),
            claude_usage: Some(claude_expiring),
            ..AdvertisedCatalogSet::default()
        };
        let burn_input = selection_input_for_role(SelectionInputForRoleArgs {
            role: AgentRole::Worker,
            runtime: SupervisorRuntime::Codex,
            catalog: &codex_catalog,
            advertised: &expiring_claude_advertised,
            admission: &admission,
            resolved_objective_profile: &objective,
            quota_context: None,
            quota_ledger: None,
            account_observation: None,
            signals: DynamicSignals {
                retry_count: 0,
                budget_signal: BudgetSignal::Continue,
                previous_choice: None,
                prior_failed_choices: Vec::new(),
                previous_catalog_digest: None,
                environment_rejections: Vec::new(),
                review_author_runtime: None,
                accepted_task_cost_context: None,
                accepted_task_cost_observations: Vec::new(),
            },
            debug_override: None,
            history: None,
        })?;
        let burn_decision = selection::select(&burn_input)?;
        assert_eq!(burn_decision.status, DecisionStatus::Selected);
        let burn_choice = burn_decision.choice.context("selected expiring Claude")?;
        assert_eq!(burn_choice.candidate.runtime, "claude-code");

        // 6. Paid overage: an empty subscription allowance with pay-as-you-go
        //    (Codex credits, Claude `extra_usage`, Vibe `payg_enabled`) is an
        //    unbounded full-pressure pool. It stays selectable, never burns
        //    down, and is not rejected as an exhausted entitlement.
        let overage_codex_body = format!(
            r#"{{"id":2,"result":{{"ordinaryUsageAllowed":false,"rateLimits":{{"limitId":"codex","primary":{{"usedPercent":100,"windowDurationMins":10080,"resetsAt":{}}},"secondary":null,"credits":{{"hasCredits":true,"unlimited":false,"balance":"25"}},"planType":"pro"}}}}}}"#,
            now + 100_000
        );
        let overage_codex = crate::runtime_adapter::codex_usage::parse_codex_rate_limits_response(
            overage_codex_body.as_bytes(),
            observed_ms,
        )?
        .context("Codex credits usage observation")?;
        let mut overage_claude = live_claude_usage(
            (9_000, "2026-12-27T17:31:00Z"),
            (0, "2026-12-30T15:02:00Z"),
            now,
        );
        overage_claude.extra_usage_enabled = true;
        let mut overage_vibe = live_vibe_usage(0, "2026-12-28T04:14:00Z", now);
        overage_vibe.payg_enabled = true;
        let vibe_catalog = crate::runtime_adapter::vibe::parse_vibe_model_catalog_cache(
            serde_json::to_vec(&serde_json::json!({
                "oidc:v1:acc": {
                    "stored_at_timestamp": now,
                    "payload": {
                        "models": [{
                            "id": "mistral-5-0-flash",
                            "publisher": "mistral",
                            "max_context_length": 1_048_576u64,
                            "parameters": {"reasoning": ["low", "high", "max"]}
                        }]
                    }
                }
            }))?
            .as_slice(),
            observed_ms,
        )?;
        let overage_cases: [(
            &str,
            SupervisorRuntime,
            &RuntimeModelCatalog,
            AdvertisedCatalogSet,
        ); 3] = [
            (
                "codex",
                SupervisorRuntime::Codex,
                &codex_catalog,
                AdvertisedCatalogSet {
                    codex_usage: Some(overage_codex),
                    ..AdvertisedCatalogSet::default()
                },
            ),
            (
                "claude-code",
                SupervisorRuntime::ClaudeCode,
                &RuntimeModelCatalog::OperatorDeclared,
                AdvertisedCatalogSet {
                    claude: Some(claude_catalog),
                    claude_usage: Some(overage_claude),
                    ..AdvertisedCatalogSet::default()
                },
            ),
            (
                "vibe",
                SupervisorRuntime::Vibe,
                &RuntimeModelCatalog::OperatorDeclared,
                AdvertisedCatalogSet {
                    vibe: Some(vibe_catalog),
                    vibe_usage: Some(overage_vibe),
                    ..AdvertisedCatalogSet::default()
                },
            ),
        ];
        for (runtime, primary_runtime, primary_catalog, overage_advertised) in &overage_cases {
            let overage_input = selection_input_for_role(SelectionInputForRoleArgs {
                role: AgentRole::Worker,
                runtime: *primary_runtime,
                catalog: primary_catalog,
                advertised: overage_advertised,
                admission: &admission,
                resolved_objective_profile: &objective,
                quota_context: None,
                quota_ledger: None,
                account_observation: None,
                signals: DynamicSignals {
                    retry_count: 0,
                    budget_signal: BudgetSignal::Continue,
                    previous_choice: None,
                    prior_failed_choices: Vec::new(),
                    previous_catalog_digest: None,
                    environment_rejections: Vec::new(),
                    review_author_runtime: None,
                    accepted_task_cost_context: None,
                    accepted_task_cost_observations: Vec::new(),
                },
                debug_override: None,
                history: None,
            })?;
            let overage_pool = overage_input
                .pools
                .iter()
                .find(|pool| pool.runtime == *runtime)
                .with_context(|| format!("{runtime} pool in SelectionInput"))?;
            assert!(!overage_pool.exhausted, "{runtime}");
            assert!(overage_pool.admission_open, "{runtime}");
            assert!(!overage_pool.entitlement_bounded, "{runtime}");
            assert_eq!(overage_pool.entitlement_capacity_units, 0, "{runtime}");
            assert_eq!(overage_pool.entitlement_remaining_units, 0, "{runtime}");
            assert_eq!(overage_pool.pool_pressure_basis_points, 10_000, "{runtime}");
            assert_eq!(overage_pool.reset_remaining_basis_points, None, "{runtime}");
            assert_eq!(
                crate::selection::expiring_quota_burndown_bp(overage_pool)?,
                0,
                "{runtime} overage pool must not trigger burn-down"
            );
            let overage_decision = selection::select(&overage_input)?;
            assert_eq!(
                overage_decision.status,
                DecisionStatus::Selected,
                "{runtime} overage pool must remain selectable"
            );
            assert_eq!(
                overage_decision
                    .choice
                    .as_ref()
                    .map(|choice| choice.candidate.runtime.as_str()),
                Some(*runtime),
                "{runtime} overage pool must select {runtime}"
            );
        }
        Ok(())
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn reset_test_snapshot(utilization: f32) -> QuotaSnapshot {
        QuotaSnapshot {
            account_id: "work".into(),
            model: None,
            utilization,
            window_label: Some("7d".into()),
            resets_at: Some("2026-12-26T00:00:00Z".into()),
            captured_at: "2026-12-19T00:00:00Z".into(),
            source: coding_agent_manager_lib::model::QuotaSource::Api,
            account_incarnation: None,
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn manual_provider_and_account_resets_shorten_the_observed_horizon() -> Result<()> {
        use coding_agent_manager_lib::reset_override::{
            ManualResetOverride, ResetOverrideSource, ResetOverrideStore,
        };
        use coding_agent_manager_lib::{paths, usage_ledger::UsageLedger};

        let data = tempfile::tempdir()?;
        let mut store = ResetOverrideStore::load(data.path())?;
        let mut snapshot = reset_test_snapshot(0.3);
        snapshot.account_incarnation = Some("test-incarnation".into());
        let now_secs =
            parse_quota_rfc3339_seconds(&snapshot.captured_at).context("capture time")?;
        let wall_time = UNIX_EPOCH + std::time::Duration::from_secs(now_secs.try_into()?);
        let now = wall_time.into();
        for (account, resets_at) in [
            (None, "2026-12-19T05:00:00Z"),
            (Some("work"), "2026-12-19T01:00:00Z"),
        ] {
            store.set_override(
                ManualResetOverride {
                    provider_id: "codex-cli".into(),
                    account_id: account.map(str::to_owned),
                    resets_at: resets_at.into(),
                    created_at: snapshot.captured_at.clone(),
                    source: ResetOverrideSource::Manual,
                    note: None,
                },
                now,
            )?;
        }

        let mut ledger = UsageLedger::new();
        let previous = QuotaSnapshot {
            captured_at: "2026-12-18T23:00:00Z".into(),
            utilization: 0.25,
            ..snapshot.clone()
        };
        assert!(ledger.record_snapshot("codex-cli", previous));
        assert!(ledger.record_snapshot("codex-cli", snapshot.clone()));
        ledger.save(&paths::usage_ledger_path(data.path()), now)?;

        for (provider, account, expected) in [
            ("codex-cli", "work", 60),
            ("codex-cli", "personal", 298),
            ("claude-code", "work", 10_000),
        ] {
            let quota = project_persisted_quota(
                std::slice::from_ref(&snapshot),
                provider,
                account,
                Some(data.path()),
                wall_time,
            )
            .context("fresh quota")?;
            assert_eq!(quota.reset_bp, Some(expected), "{provider}/{account}");
            if account == "work" && provider == "codex-cli" {
                assert_eq!(quota.expected_burn_bp, Some(170));
            }
        }

        let hour = now_secs + 3_600;
        assert_eq!(
            effective_quota_reset_secs(Some("2026-12-19T00:30:00Z"), Some(hour), now_secs),
            Some(now_secs + 1_800)
        );
        for observed in [snapshot.resets_at.as_deref(), None] {
            assert_eq!(
                snapshot_reset_remaining_basis_points_at(
                    observed,
                    &snapshot.captured_at,
                    None,
                    now_secs,
                    Some(hour)
                ),
                Some(60)
            );
        }
        Ok(())
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn passed_manual_reset_releases_pre_reset_exhaustion() -> Result<()> {
        let mut snapshot = reset_test_snapshot(1.0);
        let captured =
            parse_quota_rfc3339_seconds(&snapshot.captured_at).context("capture time")?;
        let boundary = captured + 3_600;
        let now = boundary + 60;
        let project = |snapshot: &QuotaSnapshot, passed| {
            project_observed_quota(std::slice::from_ref(snapshot), now, None, passed, |_| None)
        };
        assert_eq!(
            project(&snapshot, None).context("fresh quota")?.pressure_bp,
            10_000
        );
        assert_eq!(project(&snapshot, Some(boundary)), None);
        assert!(project(&snapshot, Some(now + 60)).is_some());

        snapshot.captured_at = "2026-12-19T01:00:00Z".into();
        snapshot.utilization = 0.2;
        assert_eq!(
            project(&snapshot, Some(boundary))
                .context("post-reset quota")?
                .pressure_bp,
            2_000
        );
        Ok(())
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn learned_burn_forecast_shrinks_slow_and_fast_rates_toward_nominal() -> Result<()> {
        let mut snapshot = reset_test_snapshot(0.3);
        snapshot.resets_at = Some("2026-12-19T05:00:00Z".into());
        snapshot.window_label = Some("5h".into());
        let captured =
            parse_quota_rfc3339_seconds(&snapshot.captured_at).context("capture time")?;
        let now = captured + 3 * 3_600;
        for (rate, samples, expected) in [
            (0.05, 0, None),
            (0.05, 1, Some(3_250)),
            (0.05, 3, Some(2_500)),
            (0.4, 3, Some(6_000)),
            (0.8, 3, Some(7_000)),
        ] {
            let quota =
                project_observed_quota(std::slice::from_ref(&snapshot), now, None, None, |label| {
                    assert_eq!(label, Some("5h"));
                    Some(LearnedBurnRate {
                        utilization_per_hour: rate,
                        sample_count: samples,
                    })
                })
                .context("fresh quota")?;
            assert_eq!(quota.reset_bp, Some(4_000));
            assert_eq!(quota.expected_burn_bp, expected);
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn observed_quota_pressure_burns_down_expiring_weekly_and_respects_scarcity() -> Result<()> {
        use coding_agent_manager_lib::model::{QuotaSnapshot, QuotaSource};

        let now = live_usage_test_now()?;
        let captured_at = "2026-12-27T13:22:00Z";
        let snapshot = |utilization: f32, window: &str, resets_at: &str| QuotaSnapshot {
            account_id: "work".to_string(),
            model: None,
            utilization,
            window_label: Some(window.to_string()),
            resets_at: Some(resets_at.to_string()),
            captured_at: captured_at.to_string(),
            source: QuotaSource::LocalFile,
            account_incarnation: None,
        };
        let observe = |snapshots: Vec<QuotaSnapshot>| {
            observed_quota_pressure_and_reset_basis_points_at(
                &QuotaObservation {
                    snapshots,
                    plan_label: None,
                },
                now,
            )
        };

        // Expiring 7d (64% used, ~1% left) beside a fresher 5h: weekly anchors burn-down.
        assert_eq!(
            observe(vec![
                snapshot(0.10, "5h", "2026-12-27T17:31:00Z"),
                snapshot(0.64, "7d", "2026-12-27T15:02:00Z"),
            ]),
            Some((6_400, Some(99)))
        );
        // Scarce 7d (85% used, 90% left) with a soon-resetting 5h: no false burn-down.
        assert_eq!(
            observe(vec![
                snapshot(0.10, "5h", "2026-12-27T14:22:00Z"),
                snapshot(0.85, "7d", "2027-01-02T20:34:00Z"),
            ]),
            Some((8_500, Some(9_000)))
        );
        // Expired 7d plus an active 5h: renewed week pace is unknown, so no burn-down.
        assert_eq!(
            observe(vec![
                snapshot(0.30, "5h", "2026-12-27T17:31:00Z"),
                snapshot(0.99, "7d", "2026-12-27T13:00:00Z"),
            ]),
            Some((3_000, None))
        );
        // Critically tight 5h (95% used) is respected without a false burn-down.
        assert_eq!(
            observe(vec![
                snapshot(0.95, "5h", "2026-12-27T14:22:00Z"),
                snapshot(0.40, "7d", "2027-01-02T03:46:00Z"),
            ]),
            Some((9_500, Some(8_000)))
        );
        // A fully exhausted window dominates regardless of the other window.
        assert_eq!(
            observe(vec![
                snapshot(1.0, "5h", "2026-12-27T14:22:00Z"),
                snapshot(0.20, "7d", "2027-01-02T03:46:00Z"),
            ]),
            Some((10_000, Some(2_000)))
        );
        // Every window expired: no fresh evidence.
        assert_eq!(
            observe(vec![snapshot(0.50, "5h", "2026-12-27T13:00:00Z")]),
            None
        );

        // A stale resetless weekly snapshot also suppresses 5h-anchored burn-down.
        let mut stale_weekly = snapshot(0.99, "7d", "2026-12-27T13:00:00Z");
        stale_weekly.resets_at = None;
        stale_weekly.captured_at = "2026-12-27T10:00:00Z".to_string();
        assert_eq!(
            observe(vec![
                snapshot(0.30, "5h", "2026-12-27T17:31:00Z"),
                stale_weekly
            ]),
            Some((3_000, None))
        );

        // Burn-down of the pool a `(raw_bp, reset_bp)` observation would produce.
        let burndown = |observed: Option<(u16, Option<u16>)>| -> Result<u16> {
            let (raw_bp, reset_bp) = observed.context("fresh observed quota")?;
            let mut pool = primary_pool_for_selection("codex", &test_admission(), None)?;
            pool.pool_pressure_basis_points = raw_bp;
            pool.reset_remaining_basis_points = reset_bp;
            Ok(crate::selection::expiring_quota_burndown_bp(&pool)?)
        };

        // Audit counterexample 1: scarce `codex:7d` (85% used, 20% left) must not
        // be hidden behind a fresher sibling `codex_mini:7d` (5% used, 30% left).
        let scarce_sibling = observe(vec![
            snapshot(0.85, "7d", "2026-12-28T22:58:00Z"),
            snapshot(0.05, "7d", "2026-12-29T15:46:00Z"),
        ]);
        assert_eq!(scarce_sibling.map(|(raw_bp, _)| raw_bp), Some(8_500));
        assert_eq!(burndown(scarce_sibling)?, 0);
        // Same result regardless of snapshot order.
        let scarce_sibling_reversed = observe(vec![
            snapshot(0.05, "7d", "2026-12-29T15:46:00Z"),
            snapshot(0.85, "7d", "2026-12-28T22:58:00Z"),
        ]);
        assert_eq!(scarce_sibling_reversed, scarce_sibling);

        // Audit counterexample 2: a tight 5h (89% used, 90% left) beside a roomy
        // 7d (10% used, 20% left) reports the 5h pressure and never burns down.
        let tight_short = observe(vec![
            snapshot(0.89, "5h", "2026-12-27T17:52:00Z"),
            snapshot(0.10, "7d", "2026-12-28T22:58:00Z"),
        ]);
        assert_eq!(tight_short.map(|(raw_bp, _)| raw_bp), Some(8_900));
        assert_eq!(burndown(tight_short)?, 0);
        Ok(())
    }

    fn base_auditor_provenance_fixture() -> Result<(SupervisorPlan, SelectionProvenance)> {
        let _fixture_policy = bind_fixture_routing_policy()?;
        let catalog = codex_catalog()?;
        let mut plan = test_plan();
        let admission = test_admission();
        let resolution = initialize_supervisor_selection(
            &mut plan,
            SupervisorRuntime::Codex,
            &catalog,
            &admission,
            &AdvertisedCatalogSet::empty(),
        )?;
        let provenance = resolution
            .decisions
            .into_iter()
            .find(|event| event.role == AgentRole::Auditor)
            .context("fixture Auditor decision")?
            .provenance;
        plan.review_lenses = default_supervisor_review_lenses();
        Ok((plan, provenance))
    }

    fn synthetic_auditor_candidate(
        template: &selection::CandidateEvaluation,
        runtime: &str,
        model: &str,
        effort: SelectorEffort,
        eligible: bool,
        total_score_microunits: u64,
    ) -> selection::CandidateEvaluation {
        let mut entry = template.clone();
        entry.candidate.runtime = runtime.to_string();
        entry.candidate.model = model.to_string();
        entry.candidate.effort = effort;
        entry.eligible = eligible;
        if let Some(score) = entry.score.as_mut() {
            score.total_score_microunits = total_score_microunits;
        }
        entry
    }

    #[test]
    fn automatic_review_lenses_preserve_homogeneous_binding_for_single_runtime_single_model_candidates(
    ) -> Result<()> {
        let (mut plan, mut provenance) = base_auditor_provenance_fixture()?;
        let winner = provenance
            .candidate_set
            .iter()
            .find(|entry| entry.eligible)
            .cloned()
            .context("eligible winner candidate")?;
        provenance.candidate_set = vec![winner.clone()];
        provenance.normalized_input.constraints.allowed_runtimes =
            BTreeSet::from(["codex".to_string()]);

        bind_automatic_review_lenses_to_auditor_selection(
            &mut plan,
            Some(&provenance),
            SupervisorRuntime::Codex,
            &BTreeSet::from([runtime_name(SupervisorRuntime::Codex)]),
        )?;

        assert_eq!(plan.review_lenses.len(), 3);
        for lens in &plan.review_lenses {
            assert_eq!(lens.backend.backend_id(), "automatic");
            assert_eq!(lens.backend.model(), winner.candidate.model);
            assert_eq!(
                lens.backend.reasoning_effort(),
                Some(selector_effort_as_str(winner.candidate.effort))
            );
        }
        Ok(())
    }

    #[test]
    fn automatic_review_lenses_assign_distinct_lowest_score_models_on_single_runtime() -> Result<()>
    {
        let (mut plan, mut provenance) = base_auditor_provenance_fixture()?;
        let template = provenance
            .candidate_set
            .iter()
            .find(|entry| entry.eligible && entry.score.is_some())
            .cloned()
            .context("scored eligible Auditor candidate")?;
        let primary_model = plan.role_models[&AgentRole::Auditor]
            .model
            .clone()
            .context("primary Auditor model")?;
        let primary_effort = plan.role_models[&AgentRole::Auditor]
            .reasoning_effort
            .clone()
            .context("primary Auditor effort")?;

        provenance.normalized_input.constraints.allowed_runtimes =
            BTreeSet::from(["codex".to_string()]);
        provenance.candidate_set = vec![
            synthetic_auditor_candidate(
                &template,
                "codex",
                &primary_model,
                selector_effort_from_str(&primary_effort).unwrap(),
                true,
                2_000,
            ),
            synthetic_auditor_candidate(
                &template,
                "codex",
                "auditor-model-expensive",
                SelectorEffort::High,
                true,
                1_800,
            ),
            synthetic_auditor_candidate(
                &template,
                "codex",
                "auditor-model-budget",
                SelectorEffort::High,
                true,
                900,
            ),
            synthetic_auditor_candidate(
                &template,
                "codex",
                "auditor-model-mid",
                SelectorEffort::Xhigh,
                true,
                1_200,
            ),
            synthetic_auditor_candidate(
                &template,
                "codex",
                "auditor-model-ineligible-cheap",
                SelectorEffort::High,
                false,
                100,
            ),
        ];

        bind_automatic_review_lenses_to_auditor_selection(
            &mut plan,
            Some(&provenance),
            SupervisorRuntime::Codex,
            &BTreeSet::from([runtime_name(SupervisorRuntime::Codex)]),
        )?;

        assert_eq!(plan.review_lenses[0].id, "parent-acceptance");
        assert_eq!(plan.review_lenses[0].backend.backend_id(), "automatic");
        assert_eq!(plan.review_lenses[0].backend.model(), primary_model);
        assert_eq!(
            plan.review_lenses[0].backend.reasoning_effort(),
            Some(primary_effort.as_str())
        );

        assert_eq!(plan.review_lenses[1].id, "output-only");
        assert_eq!(plan.review_lenses[1].backend.backend_id(), "automatic");
        assert_eq!(
            plan.review_lenses[1].backend.model(),
            "auditor-model-budget"
        );
        assert_eq!(
            plan.review_lenses[1].backend.reasoning_effort(),
            Some("high")
        );

        assert_eq!(plan.review_lenses[2].id, "diff-only");
        assert_eq!(plan.review_lenses[2].backend.backend_id(), "automatic");
        assert_eq!(plan.review_lenses[2].backend.model(), "auditor-model-mid");
        assert_eq!(
            plan.review_lenses[2].backend.reasoning_effort(),
            Some("xhigh")
        );
        Ok(())
    }

    #[test]
    fn automatic_review_lenses_assign_cross_runtime_backend_ids_respecting_allowed_runtimes_and_eligibility(
    ) -> Result<()> {
        let (mut plan, mut provenance) = base_auditor_provenance_fixture()?;
        let template = provenance
            .candidate_set
            .iter()
            .find(|entry| entry.eligible && entry.score.is_some())
            .cloned()
            .context("scored eligible Auditor candidate")?;
        let primary_model = plan.role_models[&AgentRole::Auditor]
            .model
            .clone()
            .context("primary Auditor model")?;
        let primary_effort = plan.role_models[&AgentRole::Auditor]
            .reasoning_effort
            .clone()
            .context("primary Auditor effort")?;

        // Admit codex, claude-code, and cursor; intentionally omit grok from allowed_runtimes.
        provenance.normalized_input.constraints.allowed_runtimes = BTreeSet::from([
            "codex".to_string(),
            "claude-code".to_string(),
            "cursor".to_string(),
        ]);
        provenance.candidate_set = vec![
            synthetic_auditor_candidate(
                &template,
                "codex",
                &primary_model,
                selector_effort_from_str(&primary_effort).unwrap(),
                true,
                2_000,
            ),
            // Disallowed runtime despite lowest score: must never be chosen.
            synthetic_auditor_candidate(
                &template,
                "grok",
                "grok-4-disallowed",
                SelectorEffort::High,
                true,
                100,
            ),
            // Ineligible candidate on allowed runtime: must never be chosen.
            synthetic_auditor_candidate(
                &template,
                "claude-code",
                "claude-ineligible-cheap",
                SelectorEffort::High,
                false,
                200,
            ),
            // Eligible cross-runtime candidates.
            synthetic_auditor_candidate(
                &template,
                "claude-code",
                "claude-opus-4-6",
                SelectorEffort::High,
                true,
                800,
            ),
            synthetic_auditor_candidate(
                &template,
                "cursor",
                "cursor-auditor-model",
                SelectorEffort::Xhigh,
                true,
                1_100,
            ),
            synthetic_auditor_candidate(
                &template,
                "codex",
                "codex-secondary-model",
                SelectorEffort::High,
                true,
                700,
            ),
        ];

        bind_automatic_review_lenses_to_auditor_selection(
            &mut plan,
            Some(&provenance),
            SupervisorRuntime::Codex,
            &BTreeSet::from([
                runtime_name(SupervisorRuntime::Codex),
                runtime_name(SupervisorRuntime::ClaudeCode),
                runtime_name(SupervisorRuntime::Cursor),
            ]),
        )?;

        assert_eq!(plan.review_lenses[0].id, "parent-acceptance");
        assert_eq!(plan.review_lenses[0].backend.backend_id(), "automatic");
        assert_eq!(plan.review_lenses[0].backend.model(), primary_model);

        // Lens 1 prefers cross-runtime decorrelation over cheaper same-runtime model.
        assert_eq!(plan.review_lenses[1].id, "output-only");
        assert_eq!(plan.review_lenses[1].backend.backend_id(), "claude-code");
        assert_eq!(plan.review_lenses[1].backend.model(), "claude-opus-4-6");
        assert_eq!(
            plan.review_lenses[1].backend.reasoning_effort(),
            Some("high")
        );
        assert_eq!(
            runtime_from_backend_id(plan.review_lenses[1].backend.backend_id()),
            Some(SupervisorRuntime::ClaudeCode)
        );

        // Lens 2 prefers a third distinct allowed runtime (cursor -> cursor_agent),
        // skipping disallowed grok and ineligible claude candidates.
        assert_eq!(plan.review_lenses[2].id, "diff-only");
        assert_eq!(
            plan.review_lenses[2].backend.backend_id(),
            BackendId::CURSOR_AGENT
        );
        assert_eq!(
            plan.review_lenses[2].backend.model(),
            "cursor-auditor-model"
        );
        assert_eq!(
            plan.review_lenses[2].backend.reasoning_effort(),
            Some("xhigh")
        );
        assert_eq!(
            runtime_from_backend_id(plan.review_lenses[2].backend.backend_id()),
            Some(SupervisorRuntime::Cursor)
        );
        Ok(())
    }

    #[test]
    fn automatic_review_lenses_refuse_unlaunchable_runtimes_on_local_auth_mixed_catalog(
    ) -> Result<()> {
        let (mut plan, mut provenance) = base_auditor_provenance_fixture()?;
        let template = provenance
            .candidate_set
            .iter()
            .find(|entry| entry.eligible && entry.score.is_some())
            .cloned()
            .context("scored eligible Auditor candidate")?;
        let primary_model = plan.role_models[&AgentRole::Auditor]
            .model
            .clone()
            .context("primary Auditor model")?;
        let primary_effort = plan.role_models[&AgentRole::Auditor]
            .reasoning_effort
            .clone()
            .context("primary Auditor effort")?;

        // Simulate a mixed-catalog LocalAuth Codex run where Claude, Cursor, Grok,
        // and DeepSeek appear in allowed_runtimes and candidate_set, but have NO
        // frozen CAM account observations for this run.
        provenance.normalized_input.constraints.allowed_runtimes = BTreeSet::from([
            "codex".to_string(),
            "claude-code".to_string(),
            "cursor".to_string(),
            "grok".to_string(),
            "deepseek".to_string(),
        ]);
        provenance.candidate_set = vec![
            synthetic_auditor_candidate(
                &template,
                "codex",
                &primary_model,
                selector_effort_from_str(&primary_effort).unwrap(),
                true,
                2_000,
            ),
            synthetic_auditor_candidate(
                &template,
                "claude-code",
                "claude-opus-4-6",
                SelectorEffort::High,
                true,
                100,
            ),
            synthetic_auditor_candidate(
                &template,
                "grok",
                "grok-4",
                SelectorEffort::High,
                true,
                150,
            ),
            synthetic_auditor_candidate(
                &template,
                "deepseek",
                "deepseek-reasoner",
                SelectorEffort::High,
                true,
                50,
            ),
            synthetic_auditor_candidate(
                &template,
                "cursor",
                "cursor-auditor",
                SelectorEffort::High,
                true,
                200,
            ),
            synthetic_auditor_candidate(
                &template,
                "codex",
                "codex-secondary-auditor",
                SelectorEffort::High,
                true,
                900,
            ),
        ];

        // With empty account_observations and no bound LocalAuth executables,
        // only primary Codex is review-launchable.
        let launchable = review_launchable_runtimes(SupervisorRuntime::Codex, &[]);
        assert_eq!(
            launchable,
            BTreeSet::from([runtime_name(SupervisorRuntime::Codex)])
        );

        bind_automatic_review_lenses_to_auditor_selection(
            &mut plan,
            Some(&provenance),
            SupervisorRuntime::Codex,
            &launchable,
        )?;

        for lens in &plan.review_lenses {
            assert_eq!(
                lens.backend.backend_id(),
                "automatic",
                "unlaunchable runtimes without frozen account bindings must never be selected for lens '{}'",
                lens.id
            );
            assert!(
                lens.backend.model() == primary_model
                    || lens.backend.model() == "codex-secondary-auditor",
                "unexpected model '{}' on lens '{}'",
                lens.backend.model(),
                lens.id
            );
        }
        assert_eq!(plan.review_lenses[0].backend.model(), primary_model);
        assert_eq!(
            plan.review_lenses[1].backend.model(),
            "codex-secondary-auditor"
        );

        // Even if DeepSeek were passed directly in the launchable set and no
        // distinct Codex model exists, binder must still reject DeepSeek and
        // fall back cleanly to the primary Auditor triple.
        provenance.candidate_set.retain(|entry| {
            entry.candidate.runtime != "codex" || entry.candidate.model == primary_model
        });
        plan.review_lenses = default_supervisor_review_lenses();
        bind_automatic_review_lenses_to_auditor_selection(
            &mut plan,
            Some(&provenance),
            SupervisorRuntime::Codex,
            &BTreeSet::from([
                runtime_name(SupervisorRuntime::Codex),
                runtime_name(SupervisorRuntime::DeepSeek),
            ]),
        )?;
        for lens in &plan.review_lenses {
            assert_eq!(lens.backend.backend_id(), "automatic");
            assert_eq!(lens.backend.model(), primary_model);
            assert_eq!(
                lens.backend.reasoning_effort(),
                Some(primary_effort.as_str())
            );
        }
        Ok(())
    }

    #[test]
    fn explicit_auditor_override_keeps_default_review_lenses_homogeneous() -> Result<()> {
        let _fixture_policy = bind_fixture_routing_policy()?;
        let catalog = codex_catalog()?;
        let admission = test_admission();

        // First discover an eligible Auditor model from the catalog.
        let mut discovery_plan = test_plan();
        let _ = initialize_supervisor_selection(
            &mut discovery_plan,
            SupervisorRuntime::Codex,
            &catalog,
            &admission,
            &AdvertisedCatalogSet::empty(),
        )?;
        let explicit_auditor = discovery_plan.role_models[&AgentRole::Auditor].clone();
        let explicit_model = explicit_auditor
            .model
            .clone()
            .context("eligible Auditor model")?;
        let explicit_effort = explicit_auditor
            .reasoning_effort
            .clone()
            .context("eligible Auditor effort")?;

        let mut plan = test_plan();
        plan.role_models
            .insert(AgentRole::Auditor, explicit_auditor);
        plan.review_lenses = default_supervisor_review_lenses();

        let resolution = initialize_supervisor_selection(
            &mut plan,
            SupervisorRuntime::Codex,
            &catalog,
            &admission,
            &AdvertisedCatalogSet::empty(),
        )?;
        assert!(resolution.selection_preflight_failure.is_none());
        assert_eq!(plan.review_lenses.len(), 3);
        for lens in &plan.review_lenses {
            assert_eq!(lens.backend.backend_id(), "automatic");
            assert_eq!(
                lens.backend.model(),
                explicit_model,
                "explicit Auditor override must keep default lens '{}' homogeneous",
                lens.id
            );
            assert_eq!(
                lens.backend.reasoning_effort(),
                Some(explicit_effort.as_str())
            );
        }
        Ok(())
    }
}
