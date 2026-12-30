//! Multi-module, multi-wave Phase B benchmark qualification harness and empirical
//! Pareto / economics KPI computation.
//!
//! Expands MARS benchmark qualification beyond 2-4 file smoke repositories into a
//! deterministic, reproducible multi-module repository spanning Rust, TypeScript,
//! and Go with strict manifest budget enforcement and explicit operator opt-in for
//! real-provider runs.

use super::{
    coordination_tokens::coordination_token_observation,
    executed_experiment::{ObservedExperimentRun, RealProviderExecutionObservation},
    experiment::{
        parse_experiment_manifest, parse_observation_experiment_manifest, ExperimentManifest,
    },
    EvaluationExecution, EvaluationLimits, EvaluationProfile, HeldOutValidation,
};
use crate::{
    artifacts::state_auth::sha256_hex,
    supervise::{AgentRole, RoleModelSelection, UnavailableModelFallback},
};
use anyhow::{bail, Context, Result};
use git2::{Repository, Signature};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};

pub const BENCHMARK_SUITE_SCHEMA_VERSION: u32 = 1;

/// Strict manifest budget envelope enforced before any Phase B benchmark cells run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BenchmarkBudget {
    pub max_total_cost_usd: f64,
    pub max_wall_time_seconds: u64,
    pub max_total_dispatches: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_amplification_ratio: Option<f64>,
    #[serde(default = "default_true")]
    pub require_explicit_real_provider_opt_in: bool,
}

fn default_true() -> bool {
    true
}

impl BenchmarkBudget {
    pub fn validate(&self) -> Result<()> {
        if !self.max_total_cost_usd.is_finite() || self.max_total_cost_usd <= 0.0 {
            bail!("benchmark budget max_total_cost_usd must be finite and positive");
        }
        if self.max_wall_time_seconds == 0 {
            bail!("benchmark budget max_wall_time_seconds must be greater than zero");
        }
        if self.max_total_dispatches == 0 {
            bail!("benchmark budget max_total_dispatches must be greater than zero");
        }
        if let Some(ratio) = self.max_amplification_ratio {
            if !ratio.is_finite() || ratio <= 0.0 {
                bail!("benchmark budget max_amplification_ratio must be finite and positive");
            }
        }
        Ok(())
    }
}

/// One coordinated wave inside a multi-workstream benchmark suite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BenchmarkWaveSpec {
    pub wave_id: String,
    pub description: String,
    pub target_paths: Vec<PathBuf>,
    pub expected_languages: Vec<String>,
    pub conflict_prone: bool,
}

/// Declarative specification for generating a multi-module, multi-wave held-out
/// benchmark fixture and bound `ExperimentManifest`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MultiWorkstreamBenchmarkSpec {
    pub version: u32,
    pub suite_id: String,
    pub description: String,
    pub waves: Vec<BenchmarkWaveSpec>,
    pub limits: EvaluationLimits,
    pub budget: BenchmarkBudget,
    pub repetitions: u32,
    pub profiles: Vec<EvaluationProfile>,
}

/// Reproducible generated multi-module benchmark repository + bound manifest.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GeneratedBenchmarkFixture {
    pub suite_id: String,
    pub repo_dir: PathBuf,
    pub base_commit: String,
    pub tracked_files: Vec<PathBuf>,
    pub wave_count: usize,
    pub manifest_sha256: String,
    pub manifest: ExperimentManifest,
    pub budget: BenchmarkBudget,
}

/// Explicit budget envelope resolved from persisted `manifest.json`
/// `benchmark_budget` and/or explicit CLI ceiling flags. Absent ceilings stay
/// `None` and are never synthesized from `manifest.limits`.
#[derive(Debug, Clone, PartialEq)]
pub struct EffectiveBenchmarkBudget {
    pub max_total_cost_usd: Option<f64>,
    pub max_wall_time_seconds: Option<u64>,
    pub max_total_dispatches: Option<u32>,
    pub max_amplification_ratio: Option<f64>,
    pub require_explicit_real_provider_opt_in: bool,
}

impl From<&BenchmarkBudget> for EffectiveBenchmarkBudget {
    fn from(budget: &BenchmarkBudget) -> Self {
        Self {
            max_total_cost_usd: Some(budget.max_total_cost_usd),
            max_wall_time_seconds: Some(budget.max_wall_time_seconds),
            max_total_dispatches: Some(budget.max_total_dispatches),
            max_amplification_ratio: budget.max_amplification_ratio,
            require_explicit_real_provider_opt_in: budget.require_explicit_real_provider_opt_in,
        }
    }
}

impl EffectiveBenchmarkBudget {
    pub fn validate(&self) -> Result<()> {
        if let Some(cost) = self.max_total_cost_usd {
            if !cost.is_finite() || cost <= 0.0 {
                bail!("benchmark budget max_total_cost_usd must be finite and positive");
            }
        }
        if let Some(wall) = self.max_wall_time_seconds {
            if wall == 0 {
                bail!("benchmark budget max_wall_time_seconds must be greater than zero");
            }
        }
        if let Some(dispatches) = self.max_total_dispatches {
            if dispatches == 0 {
                bail!("benchmark budget max_total_dispatches must be greater than zero");
            }
        }
        if let Some(ratio) = self.max_amplification_ratio {
            if !ratio.is_finite() || ratio <= 0.0 {
                bail!("benchmark budget max_amplification_ratio must be finite and positive");
            }
        }
        Ok(())
    }

    pub fn has_any_limit(&self) -> bool {
        self.max_total_cost_usd.is_some()
            || self.max_wall_time_seconds.is_some()
            || self.max_total_dispatches.is_some()
            || self.max_amplification_ratio.is_some()
    }
}

/// Serialize an `ExperimentManifest` with an optional persisted `benchmark_budget`
/// field directly inside `manifest.json`.
pub fn serialize_experiment_manifest_with_budget(
    manifest: &ExperimentManifest,
    budget: Option<&BenchmarkBudget>,
) -> Result<Vec<u8>> {
    if let Some(budget) = budget {
        budget.validate()?;
    }
    let mut value = serde_json::to_value(manifest)
        .context("failed to serialize experiment manifest to JSON value")?;
    let object = value
        .as_object_mut()
        .context("serialized experiment manifest must be a JSON object")?;
    if let Some(budget) = budget {
        object.insert(
            "benchmark_budget".to_string(),
            serde_json::to_value(budget)
                .context("failed to serialize benchmark_budget for manifest.json")?,
        );
    }
    serde_json::to_vec_pretty(&value)
        .context("failed to encode experiment manifest JSON with benchmark_budget")
}

/// Parse an `ExperimentManifest` and optional backward-compatible
/// `benchmark_budget` persisted inside `manifest.json`. Unknown fields other
/// than `benchmark_budget` remain strictly rejected fail-closed.
pub fn parse_experiment_manifest_with_budget(
    bytes: &[u8],
    for_observation: bool,
) -> Result<(ExperimentManifest, Option<BenchmarkBudget>)> {
    let mut value: serde_json::Value =
        serde_json::from_slice(bytes).context("manifest is not valid JSON")?;
    let object = value
        .as_object_mut()
        .context("manifest must be a JSON object")?;
    let budget = match object.remove("benchmark_budget") {
        Some(serde_json::Value::Null) | None => None,
        Some(budget_value) => {
            let parsed: BenchmarkBudget = serde_json::from_value(budget_value)
                .context("manifest benchmark_budget is invalid")?;
            parsed.validate()?;
            Some(parsed)
        }
    };
    let manifest_bytes =
        serde_json::to_vec(&value).context("failed to re-encode stripped experiment manifest")?;
    let manifest = if for_observation {
        parse_observation_experiment_manifest(&manifest_bytes)
            .map_err(|error| anyhow::anyhow!("{error}"))?
    } else {
        parse_experiment_manifest(&manifest_bytes).map_err(|error| anyhow::anyhow!("{error}"))?
    };
    Ok((manifest, budget))
}

/// Optional per-run wave / conflict / human-intervention telemetry supplied
/// alongside `ObservedExperimentRun` when computing full benchmark KPIs.
///
/// Each evidence counter is optional so absent telemetry stays `None` rather
/// than fabricating zeros or inferring retries from dispatch counts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BenchmarkRunGovernanceTelemetry {
    pub profile_id: String,
    pub repetition: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_events: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt_events: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conflict_events: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_waves: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub human_interventions: Option<u32>,
}

/// Empirical Pareto & economics KPIs for one evaluated profile.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileEconomicsKpis {
    pub profile_id: String,
    pub total_runs: u32,
    pub accepted_tasks: u32,
    pub held_out_passed_runs: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost_per_accepted_task_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub held_out_pass_rate: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub planner_to_worker_amplification_ratio: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub churn_retry_rate: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conflict_rate: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub human_interventions_per_accepted_change: Option<f64>,
    pub total_dispatches: u32,
    pub total_wall_time_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_reported_cost_usd: Option<f64>,
}

/// Experiment-wide empirical Pareto & economics KPI report with budget audit.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmpiricalEconomicsKpis {
    pub version: u32,
    pub profiles: Vec<ProfileEconomicsKpis>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overall_cost_per_accepted_task_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overall_held_out_pass_rate: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overall_planner_to_worker_amplification_ratio: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overall_churn_retry_rate: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overall_conflict_rate: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overall_human_interventions_per_accepted_change: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget_compliant: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub budget_violations: Vec<String>,
}

/// Built-in reproducible medium-scale multi-module, 3-wave benchmark specification.
///
/// Spans 18 tracked files across Rust, TypeScript, and Go modules with cross-module
/// imports, interfaces, and wave dependencies. Uses conservative local fake profiles
/// by default; live provider comparisons require explicit operator opt-in and budget.
pub fn default_multi_workstream_benchmark_spec() -> MultiWorkstreamBenchmarkSpec {
    let mut baseline_roles = BTreeMap::new();
    baseline_roles.insert(
        AgentRole::Supervisor,
        RoleModelSelection {
            model: Some("benchmark-supervisor-v1".to_string()),
            reasoning_effort: Some("medium".to_string()),
            unavailable_model_fallback: UnavailableModelFallback::LocalDeterministicFake,
        },
    );
    baseline_roles.insert(
        AgentRole::ChildOrchestrator,
        RoleModelSelection {
            model: Some("benchmark-planner-balanced-v1".to_string()),
            reasoning_effort: Some("medium".to_string()),
            unavailable_model_fallback: UnavailableModelFallback::LocalDeterministicFake,
        },
    );
    baseline_roles.insert(
        AgentRole::Worker,
        RoleModelSelection {
            model: Some("benchmark-worker-fast-v1".to_string()),
            reasoning_effort: Some("low".to_string()),
            unavailable_model_fallback: UnavailableModelFallback::LocalDeterministicFake,
        },
    );
    baseline_roles.insert(
        AgentRole::Auditor,
        RoleModelSelection {
            model: Some("benchmark-auditor-v1".to_string()),
            reasoning_effort: Some("high".to_string()),
            unavailable_model_fallback: UnavailableModelFallback::LocalDeterministicFake,
        },
    );

    let mut high_planner_roles = baseline_roles.clone();
    if let Some(planner) = high_planner_roles.get_mut(&AgentRole::ChildOrchestrator) {
        planner.model = Some("benchmark-planner-strong-v1".to_string());
        planner.reasoning_effort = Some("high".to_string());
    }
    if let Some(worker) = high_planner_roles.get_mut(&AgentRole::Worker) {
        worker.model = Some("benchmark-worker-balanced-v1".to_string());
        worker.reasoning_effort = Some("medium".to_string());
    }

    MultiWorkstreamBenchmarkSpec {
        version: BENCHMARK_SUITE_SCHEMA_VERSION,
        suite_id: "multi-workstream-medium-v1".to_string(),
        description: "Multi-module, 3-wave held-out qualification fixture across Rust, TypeScript, and Go".to_string(),
        waves: vec![
            BenchmarkWaveSpec {
                wave_id: "wave-1-core-schema".to_string(),
                description: "Update shared Rust pricing/ledger types and TypeScript API contracts".to_string(),
                target_paths: vec![
                    PathBuf::from("crates/core/src/model.rs"),
                    PathBuf::from("crates/core/src/pricing.rs"),
                    PathBuf::from("web/src/types.ts"),
                ],
                expected_languages: vec!["rust".to_string(), "typescript".to_string()],
                conflict_prone: false,
            },
            BenchmarkWaveSpec {
                wave_id: "wave-2-router-and-coordinator".to_string(),
                description: "Extend Rust routing selector with `pub fn fitted_transition_cost(samples: &[u64], fallback: u64) -> Option<u64>` in crates/router/src/switch_cost.rs and Go coordinator worker pool with `func (p *WorkerPool) RecordAmplificationMetrics(tasks int) int` in services/coordinator/worker_pool.go".to_string(),
                target_paths: vec![
                    PathBuf::from("crates/router/src/selector.rs"),
                    PathBuf::from("crates/router/src/switch_cost.rs"),
                    PathBuf::from("services/coordinator/planner.go"),
                    PathBuf::from("services/coordinator/worker_pool.go"),
                ],
                expected_languages: vec!["rust".to_string(), "go".to_string()],
                conflict_prone: true,
            },
            BenchmarkWaveSpec {
                wave_id: "wave-3-cross-module-integration".to_string(),
                description: "Wire Rust ledger helper `pub fn planner_amplification_ratio(entry: &LedgerEntry) -> Option<f64>` in crates/core/src/ledger.rs, TypeScript method `computeAmplificationReport(): number` on TelemetryAggregator in web/src/telemetry.ts, and Go metrics exporter against shared contracts".to_string(),
                target_paths: vec![
                    PathBuf::from("web/src/telemetry.ts"),
                    PathBuf::from("web/src/conflict_view.ts"),
                    PathBuf::from("services/coordinator/metrics.go"),
                    PathBuf::from("crates/core/src/ledger.rs"),
                ],
                expected_languages: vec![
                    "rust".to_string(),
                    "typescript".to_string(),
                    "go".to_string(),
                ],
                conflict_prone: true,
            },
        ],
        limits: EvaluationLimits {
            wall_time_seconds: 120,
            max_dispatches: 12,
        },
        budget: BenchmarkBudget {
            max_total_cost_usd: 5.0,
            max_wall_time_seconds: 1_200,
            max_total_dispatches: 96,
            max_amplification_ratio: Some(8.0),
            require_explicit_real_provider_opt_in: true,
        },
        repetitions: 1,
        profiles: vec![
            EvaluationProfile {
                id: "balanced-low-worker".to_string(),
                role_models: baseline_roles,
                worker_runtime: None,
            },
            EvaluationProfile {
                id: "high-planner-medium-worker".to_string(),
                role_models: high_planner_roles,
                worker_runtime: None,
            },
        ],
    }
}

/// Strictly enforce manifest budget and explicit real-provider opt-in before execution.
pub fn enforce_benchmark_manifest_budget(
    manifest: &ExperimentManifest,
    budget: &BenchmarkBudget,
    execution: EvaluationExecution,
    allow_real_provider: bool,
    estimated_cost_per_dispatch_usd: Option<f64>,
) -> Result<()> {
    budget.validate()?;
    let effective = EffectiveBenchmarkBudget::from(budget);
    enforce_effective_benchmark_budget(
        manifest,
        &effective,
        execution,
        allow_real_provider,
        estimated_cost_per_dispatch_usd,
    )
}

/// Strictly enforce an explicit `EffectiveBenchmarkBudget` (persisted and/or
/// CLI-supplied ceilings) without synthesizing ceilings from `manifest.limits`.
///
/// For `EvaluationExecution::RealProvider`, requires explicit operator opt-in,
/// an explicit positive cost bound (`max_total_cost_usd`), and an explicit
/// positive per-dispatch cost estimate (`estimated_cost_per_dispatch_usd`).
pub fn enforce_effective_benchmark_budget(
    manifest: &ExperimentManifest,
    budget: &EffectiveBenchmarkBudget,
    execution: EvaluationExecution,
    allow_real_provider: bool,
    estimated_cost_per_dispatch_usd: Option<f64>,
) -> Result<()> {
    budget.validate()?;
    if execution == EvaluationExecution::RealProvider
        && budget.require_explicit_real_provider_opt_in
        && !allow_real_provider
    {
        bail!(
            "real-provider benchmark execution requires explicit operator opt-in (--allow-real-provider)"
        );
    }
    let total_cells = manifest
        .profiles
        .len()
        .checked_mul(manifest.repetitions as usize)
        .context("benchmark cell count overflowed")?;
    let total_cells_u64 = u64::try_from(total_cells).context("benchmark cell count overflowed")?;
    let total_cells_u32 = u32::try_from(total_cells).context("benchmark cell count overflowed")?;

    let worst_case_wall = manifest
        .limits
        .wall_time_seconds
        .checked_mul(total_cells_u64)
        .context("benchmark worst-case wall time overflowed")?;
    if let Some(max_wall) = budget.max_wall_time_seconds {
        if worst_case_wall > max_wall {
            bail!(
                "manifest worst-case wall time ({worst_case_wall}s across {total_cells} cells) exceeds benchmark budget ({max_wall}s)"
            );
        }
    }

    let worst_case_dispatches = manifest
        .limits
        .max_dispatches
        .checked_mul(total_cells_u32)
        .context("benchmark worst-case dispatch count overflowed")?;
    if let Some(max_dispatches) = budget.max_total_dispatches {
        if worst_case_dispatches > max_dispatches {
            bail!(
                "manifest worst-case dispatches ({worst_case_dispatches} across {total_cells} cells) exceeds benchmark budget ({max_dispatches})"
            );
        }
    }

    if execution == EvaluationExecution::RealProvider {
        let max_cost_usd = budget.max_total_cost_usd.context(
            "real-provider benchmark execution requires an explicit cost ceiling (--max-budget-usd or manifest benchmark_budget)",
        )?;
        let per_dispatch_usd = estimated_cost_per_dispatch_usd.context(
            "real-provider benchmark execution requires --estimated-cost-per-dispatch-usd for pre-flight cost accounting",
        )?;
        if !per_dispatch_usd.is_finite() || per_dispatch_usd <= 0.0 {
            bail!("estimated_cost_per_dispatch_usd must be finite and positive for real-provider execution");
        }
        let worst_case_cost = per_dispatch_usd * f64::from(worst_case_dispatches);
        if !worst_case_cost.is_finite() || worst_case_cost > max_cost_usd {
            bail!(
                "estimated worst-case cost (${worst_case_cost:.4} for {worst_case_dispatches} dispatches) exceeds benchmark budget (${max_cost_usd:.4})"
            );
        }
    } else if let (Some(max_cost_usd), Some(per_dispatch_usd)) =
        (budget.max_total_cost_usd, estimated_cost_per_dispatch_usd)
    {
        if !per_dispatch_usd.is_finite() || per_dispatch_usd < 0.0 {
            bail!("estimated_cost_per_dispatch_usd must be finite and non-negative");
        }
        let worst_case_cost = per_dispatch_usd * f64::from(worst_case_dispatches);
        if !worst_case_cost.is_finite() || worst_case_cost > max_cost_usd {
            bail!(
                "estimated worst-case cost (${worst_case_cost:.4} for {worst_case_dispatches} dispatches) exceeds benchmark budget (${max_cost_usd:.4})"
            );
        }
    }
    Ok(())
}

/// Build a validated `ExperimentManifest` from a `MultiWorkstreamBenchmarkSpec`.
pub fn build_phase_b_experiment_manifest(
    spec: &MultiWorkstreamBenchmarkSpec,
) -> Result<ExperimentManifest> {
    if spec.version != BENCHMARK_SUITE_SCHEMA_VERSION {
        bail!(
            "unsupported benchmark suite version {}; expected {BENCHMARK_SUITE_SCHEMA_VERSION}",
            spec.version
        );
    }
    if spec.waves.len() < 2 {
        bail!("multi-workstream benchmark spec requires at least two waves");
    }
    spec.budget.validate()?;
    let wave_summary = spec
        .waves
        .iter()
        .map(|wave| {
            format!(
                "- {} ({}): targets={:?}",
                wave.wave_id, wave.description, wave.target_paths
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    let manifest = ExperimentManifest {
        version: super::EXPERIMENT_MANIFEST_SCHEMA_VERSION,
        experiment_id: spec.suite_id.clone(),
        goal: format!(
            "Execute multi-workstream benchmark suite '{}': {}",
            spec.suite_id, spec.description
        ),
        spec: format!(
            "Multi-wave benchmark workstreams:\n{wave_summary}\n\n\
             Required public API contracts:\n\
             - crates/core/src/ledger.rs: `pub fn planner_amplification_ratio(entry: &LedgerEntry) -> Option<f64>`\n\
             - crates/router/src/switch_cost.rs: `pub fn fitted_transition_cost(samples: &[u64], fallback: u64) -> Option<u64>`\n\
             - web/src/telemetry.ts: `computeAmplificationReport(): number` method on `TelemetryAggregator`\n\
             - services/coordinator/worker_pool.go: `func (p *WorkerPool) RecordAmplificationMetrics(tasks int) int`\n"
        ),
        limits: spec.limits,
        held_out_validation: vec![
            HeldOutValidation {
                id: "verify-wave-core-and-router-contract".to_string(),
                command: vec![
                    "sh".to_string(),
                    "-c".to_string(),
                    "grep -q '^pub fn planner_amplification_ratio(' crates/core/src/ledger.rs && grep -q '^pub fn fitted_transition_cost(' crates/router/src/switch_cost.rs".to_string(),
                ],
            },
            HeldOutValidation {
                id: "verify-wave-polyglot-telemetry-contract".to_string(),
                command: vec![
                    "sh".to_string(),
                    "-c".to_string(),
                    "grep -q '^[[:space:]]*computeAmplificationReport(' web/src/telemetry.ts && grep -q '^func (p \\*WorkerPool) RecordAmplificationMetrics(' services/coordinator/worker_pool.go".to_string(),
                ],
            },
        ],
        repetitions: spec.repetitions,
        profiles: spec.profiles.clone(),
        objective_profile: None,
    };
    manifest
        .validate()
        .map_err(|error| anyhow::anyhow!("generated benchmark manifest is invalid: {error}"))?;
    enforce_benchmark_manifest_budget(
        &manifest,
        &spec.budget,
        EvaluationExecution::DeterministicFake,
        false,
        None,
    )?;
    Ok(manifest)
}

fn ensure_empty_or_absent_dir(target_dir: &Path) -> Result<()> {
    match fs::symlink_metadata(target_dir) {
        Ok(meta) => {
            if !meta.is_dir() {
                bail!(
                    "refusing to overwrite existing non-directory benchmark target {}",
                    target_dir.display()
                );
            }
            let mut entries = fs::read_dir(target_dir).with_context(|| {
                format!(
                    "failed to inspect benchmark fixture directory {}",
                    target_dir.display()
                )
            })?;
            if entries.next().is_some() {
                bail!(
                    "refusing to overwrite non-empty benchmark fixture directory {}",
                    target_dir.display()
                );
            }
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| {
            format!(
                "failed to inspect benchmark fixture target {}",
                target_dir.display()
            )
        }),
    }
}

/// Generate a reproducible medium-scale multi-module Git fixture repository
/// (18 tracked files across Rust, TypeScript, and Go) and a bound Phase B manifest.
///
/// Fails closed if `target_dir` already exists non-empty or is not a directory.
pub fn generate_multi_workstream_fixture_repo(
    target_dir: &Path,
    spec: &MultiWorkstreamBenchmarkSpec,
) -> Result<GeneratedBenchmarkFixture> {
    let manifest = build_phase_b_experiment_manifest(spec)?;
    ensure_empty_or_absent_dir(target_dir)?;
    fs::create_dir_all(target_dir).with_context(|| {
        format!(
            "failed to create benchmark fixture directory {}",
            target_dir.display()
        )
    })?;
    let repo = Repository::init(target_dir).with_context(|| {
        format!(
            "failed to initialize benchmark fixture repository {}",
            target_dir.display()
        )
    })?;

    let files = fixture_source_files();
    let mut tracked_files = Vec::with_capacity(files.len());
    let mut index = repo.index()?;
    for (relative, contents) in files {
        let full = target_dir.join(&relative);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&full, contents)?;
        index.add_path(&relative)?;
        tracked_files.push(relative);
    }
    tracked_files.sort();
    index.write()?;
    let tree_oid = index.write_tree()?;
    let tree = repo.find_tree(tree_oid)?;
    let sig = Signature::new(
        "MARS Benchmark Fixture",
        "benchmark@mars.invalid",
        &git2::Time::new(1_700_000_000, 0),
    )?;
    let commit_oid = repo.commit(
        Some("HEAD"),
        &sig,
        &sig,
        "Initialize reproducible multi-module benchmark fixture",
        &tree,
        &[],
    )?;
    let manifest_sha256 = sha256_hex(&serde_json::to_vec(&manifest)?);
    Ok(GeneratedBenchmarkFixture {
        suite_id: spec.suite_id.clone(),
        repo_dir: target_dir.to_path_buf(),
        base_commit: commit_oid.to_string(),
        tracked_files,
        wave_count: spec.waves.len(),
        manifest_sha256,
        manifest,
        budget: spec.budget.clone(),
    })
}

/// Generate a complete Phase B benchmark bundle (`<out_dir>/repo` and
/// `<out_dir>/manifest.json` with persisted `benchmark_budget`).
///
/// Fails closed without writing or overwriting any files if `<out_dir>/repo`
/// already exists non-empty or `<out_dir>/manifest.json` already exists.
pub fn write_multi_workstream_fixture_bundle(
    out_dir: &Path,
    spec: &MultiWorkstreamBenchmarkSpec,
) -> Result<GeneratedBenchmarkFixture> {
    let repo_dir = out_dir.join("repo");
    let manifest_path = out_dir.join("manifest.json");
    if fs::symlink_metadata(&manifest_path).is_ok() {
        bail!(
            "refusing to overwrite existing benchmark manifest {}",
            manifest_path.display()
        );
    }
    ensure_empty_or_absent_dir(&repo_dir)?;
    let fixture = generate_multi_workstream_fixture_repo(&repo_dir, spec)?;
    let _languages = verify_fixture_language_coverage(&fixture, spec)?;
    let manifest_bytes =
        serialize_experiment_manifest_with_budget(&fixture.manifest, Some(&fixture.budget))?;
    fs::write(&manifest_path, manifest_bytes).with_context(|| {
        format!(
            "failed to write generated benchmark manifest {}",
            manifest_path.display()
        )
    })?;
    Ok(fixture)
}

/// Compute empirical Pareto & economics KPIs across executed Phase B runs,
/// enforcing fail-closed `None` semantics whenever cost, governance, or budget
/// evidence is incomplete or absent.
pub fn compute_empirical_economics_kpis(
    manifest: &ExperimentManifest,
    runs: &[ObservedExperimentRun],
    governance: &[BenchmarkRunGovernanceTelemetry],
    budget: Option<&BenchmarkBudget>,
) -> Result<EmpiricalEconomicsKpis> {
    let effective = budget.map(EffectiveBenchmarkBudget::from);
    compute_empirical_economics_kpis_with_effective_budget(
        manifest,
        runs,
        governance,
        effective.as_ref(),
    )
}

/// Compute empirical Pareto & economics KPIs using an optional explicit
/// `EffectiveBenchmarkBudget`.
pub fn compute_empirical_economics_kpis_with_effective_budget(
    manifest: &ExperimentManifest,
    runs: &[ObservedExperimentRun],
    governance: &[BenchmarkRunGovernanceTelemetry],
    budget: Option<&EffectiveBenchmarkBudget>,
) -> Result<EmpiricalEconomicsKpis> {
    if let Some(budget) = budget {
        budget.validate()?;
    }
    let mut gov_by_cell: BTreeMap<(&str, u32), &BenchmarkRunGovernanceTelemetry> = BTreeMap::new();
    for entry in governance {
        gov_by_cell.insert((entry.profile_id.as_str(), entry.repetition), entry);
    }

    let mut profiles = Vec::with_capacity(manifest.profiles.len());
    let mut overall_runs = 0u32;
    let mut overall_accepted = 0u32;
    let mut overall_passed = 0u32;
    let mut overall_cost_complete = !runs.is_empty();
    let mut overall_cost_usd = 0.0f64;
    let mut overall_planner_tokens = 0u128;
    let mut overall_worker_tokens = 0u128;
    let mut overall_amp_complete = !runs.is_empty();
    let mut overall_retry_complete = !runs.is_empty();
    let mut overall_retries = 0u64;
    let mut overall_attempts = 0u64;
    let mut overall_conflict_complete = !runs.is_empty();
    let mut overall_conflicts = 0u64;
    let mut overall_waves = 0u64;
    let mut overall_interventions_complete = !runs.is_empty();
    let mut overall_interventions = 0u64;
    let mut overall_dispatches = 0u32;
    let mut overall_wall_ms = 0u64;
    let mut any_real_provider_run = false;

    for profile in &manifest.profiles {
        let profile_runs: Vec<&ObservedExperimentRun> = runs
            .iter()
            .filter(|run| run.held_out.run.profile_id == profile.id)
            .collect();
        let total_runs = u32::try_from(profile_runs.len()).unwrap_or(u32::MAX);
        let mut accepted_tasks = 0u32;
        let mut held_out_passed_runs = 0u32;
        let mut cost_complete = !profile_runs.is_empty();
        let mut reported_cost_usd = 0.0f64;
        let mut planner_tokens = 0u128;
        let mut worker_tokens = 0u128;
        let mut amp_complete = !profile_runs.is_empty();
        let mut retry_complete = !profile_runs.is_empty();
        let mut retry_events = 0u64;
        let mut attempt_events = 0u64;
        let mut conflict_complete = !profile_runs.is_empty();
        let mut conflict_events = 0u64;
        let mut wave_events = 0u64;
        let mut interventions_complete = !profile_runs.is_empty();
        let mut human_interventions = 0u64;
        let mut total_dispatches = 0u32;
        let mut total_wall_time_ms = 0u64;

        for run in &profile_runs {
            if run.real_provider_execution != RealProviderExecutionObservation::NotRequested {
                any_real_provider_run = true;
            }
            total_dispatches = total_dispatches.saturating_add(run.admitted_dispatches);
            total_wall_time_ms = total_wall_time_ms.saturating_add(run.wall_time_ms);
            if run.required_validation_passed {
                held_out_passed_runs = held_out_passed_runs.saturating_add(1);
            }
            let accepted = run.required_validation_passed
                && run.supervisor_succeeded
                && run
                    .measurements
                    .as_ref()
                    .and_then(|m| m.supervisor_final_accepted)
                    == Some(true)
                && run
                    .measurements
                    .as_ref()
                    .and_then(|m| m.supervisor_final_rejected)
                    != Some(true);
            if accepted {
                accepted_tasks = accepted_tasks.saturating_add(1);
            }

            match run
                .measurements
                .as_ref()
                .and_then(|m| m.total_cost_usd)
                .filter(|cost| cost.is_finite() && *cost >= 0.0)
            {
                Some(cost) => reported_cost_usd += cost,
                None => cost_complete = false,
            }

            if let Some(measurements) = run.measurements.as_ref() {
                let coord = coordination_token_observation(
                    &measurements.role_usage,
                    measurements.supervisor_own_usage.as_ref(),
                );
                let worker_usage = measurements
                    .role_usage
                    .get(&AgentRole::Worker)
                    .and_then(|report| report.usage);
                match (coord.total, worker_usage) {
                    (Some(coord_usage), Some(worker)) => {
                        let p_tok = (coord_usage.input_tokens as u128)
                            .saturating_add(coord_usage.output_tokens as u128);
                        let w_tok = (worker.input_tokens as u128)
                            .saturating_add(worker.output_tokens as u128);
                        planner_tokens = planner_tokens.saturating_add(p_tok);
                        worker_tokens = worker_tokens.saturating_add(w_tok);
                    }
                    _ => amp_complete = false,
                }
            } else {
                amp_complete = false;
            }

            let cell_gov = gov_by_cell.get(&(profile.id.as_str(), run.held_out.run.repetition));
            match cell_gov {
                Some(gov) => {
                    match gov.retry_events {
                        Some(retries) => {
                            let attempts = gov
                                .attempt_events
                                .map(u64::from)
                                .unwrap_or_else(|| u64::from(retries).saturating_add(1));
                            if attempts == 0 {
                                retry_complete = false;
                            } else {
                                retry_events = retry_events.saturating_add(u64::from(retries));
                                attempt_events = attempt_events.saturating_add(attempts);
                            }
                        }
                        None => retry_complete = false,
                    }
                    match (gov.conflict_events, gov.total_waves) {
                        (Some(conflicts), Some(waves)) if waves > 0 => {
                            conflict_events = conflict_events.saturating_add(u64::from(conflicts));
                            wave_events = wave_events.saturating_add(u64::from(waves));
                        }
                        _ => conflict_complete = false,
                    }
                    match gov.human_interventions {
                        Some(interventions) => {
                            human_interventions =
                                human_interventions.saturating_add(u64::from(interventions));
                        }
                        None => interventions_complete = false,
                    }
                }
                None => {
                    // Fail closed: never infer retries from dispatches - 1 or
                    // fabricate 0.0 conflict/human-intervention counts.
                    retry_complete = false;
                    conflict_complete = false;
                    interventions_complete = false;
                }
            }
        }

        let total_reported_cost_usd = cost_complete.then_some(reported_cost_usd);
        let cost_per_accepted_task_usd = if cost_complete && accepted_tasks > 0 {
            Some(reported_cost_usd / f64::from(accepted_tasks))
        } else {
            None
        };
        let held_out_pass_rate =
            (total_runs > 0).then(|| f64::from(held_out_passed_runs) / f64::from(total_runs));
        let planner_to_worker_amplification_ratio = if amp_complete && planner_tokens > 0 {
            Some(worker_tokens as f64 / planner_tokens as f64)
        } else {
            None
        };
        let churn_retry_rate = (retry_complete && attempt_events > 0)
            .then(|| retry_events as f64 / attempt_events as f64);
        let conflict_rate = (conflict_complete && wave_events > 0)
            .then(|| conflict_events as f64 / wave_events as f64);
        let human_interventions_per_accepted_change = (interventions_complete
            && accepted_tasks > 0)
            .then(|| human_interventions as f64 / f64::from(accepted_tasks));

        overall_runs = overall_runs.saturating_add(total_runs);
        overall_accepted = overall_accepted.saturating_add(accepted_tasks);
        overall_passed = overall_passed.saturating_add(held_out_passed_runs);
        overall_cost_complete &= cost_complete;
        overall_cost_usd += reported_cost_usd;
        overall_amp_complete &= amp_complete;
        overall_planner_tokens = overall_planner_tokens.saturating_add(planner_tokens);
        overall_worker_tokens = overall_worker_tokens.saturating_add(worker_tokens);
        overall_retry_complete &= retry_complete;
        overall_retries = overall_retries.saturating_add(retry_events);
        overall_attempts = overall_attempts.saturating_add(attempt_events);
        overall_conflict_complete &= conflict_complete;
        overall_conflicts = overall_conflicts.saturating_add(conflict_events);
        overall_waves = overall_waves.saturating_add(wave_events);
        overall_interventions_complete &= interventions_complete;
        overall_interventions = overall_interventions.saturating_add(human_interventions);
        overall_dispatches = overall_dispatches.saturating_add(total_dispatches);
        overall_wall_ms = overall_wall_ms.saturating_add(total_wall_time_ms);

        profiles.push(ProfileEconomicsKpis {
            profile_id: profile.id.clone(),
            total_runs,
            accepted_tasks,
            held_out_passed_runs,
            cost_per_accepted_task_usd,
            held_out_pass_rate,
            planner_to_worker_amplification_ratio,
            churn_retry_rate,
            conflict_rate,
            human_interventions_per_accepted_change,
            total_dispatches,
            total_wall_time_ms,
            total_reported_cost_usd,
        });
    }

    let overall_cost_per_accepted_task_usd = if overall_cost_complete && overall_accepted > 0 {
        Some(overall_cost_usd / f64::from(overall_accepted))
    } else {
        None
    };
    let overall_held_out_pass_rate =
        (overall_runs > 0).then(|| f64::from(overall_passed) / f64::from(overall_runs));
    let overall_planner_to_worker_amplification_ratio =
        if overall_amp_complete && overall_planner_tokens > 0 {
            Some(overall_worker_tokens as f64 / overall_planner_tokens as f64)
        } else {
            None
        };
    let overall_churn_retry_rate = (overall_retry_complete && overall_attempts > 0)
        .then(|| overall_retries as f64 / overall_attempts as f64);
    let overall_conflict_rate = (overall_conflict_complete && overall_waves > 0)
        .then(|| overall_conflicts as f64 / overall_waves as f64);
    let overall_human_interventions_per_accepted_change = (overall_interventions_complete
        && overall_accepted > 0)
        .then(|| overall_interventions as f64 / f64::from(overall_accepted));

    let mut budget_violations = Vec::new();
    let budget_compliant = match budget.filter(|b| b.has_any_limit()) {
        Some(budget) if !runs.is_empty() => {
            let mut any_unevaluated_ceiling = false;
            if let Some(max_cost) = budget.max_total_cost_usd {
                if overall_cost_usd > max_cost {
                    budget_violations.push(format!(
                        "observed total cost (${overall_cost_usd:.4}) exceeded budget (${max_cost:.4})"
                    ));
                }
                if !overall_cost_complete {
                    if any_real_provider_run {
                        budget_violations.push(
                            "real-provider run lacks complete observed cost to verify spend against budget"
                                .to_string(),
                        );
                    } else if overall_cost_usd <= max_cost {
                        any_unevaluated_ceiling = true;
                    }
                }
            }
            if let Some(max_dispatches) = budget.max_total_dispatches {
                if overall_dispatches > max_dispatches {
                    budget_violations.push(format!(
                        "observed dispatches ({overall_dispatches}) exceeded budget ({max_dispatches})"
                    ));
                }
            }
            if let Some(max_wall_seconds) = budget.max_wall_time_seconds {
                let max_wall_ms = max_wall_seconds.saturating_mul(1_000);
                if overall_wall_ms > max_wall_ms {
                    budget_violations.push(format!(
                        "observed wall time ({overall_wall_ms}ms) exceeded budget ({max_wall_ms}ms)"
                    ));
                }
            }
            if let Some(limit) = budget.max_amplification_ratio {
                match overall_planner_to_worker_amplification_ratio {
                    Some(observed) => {
                        if observed > limit {
                            budget_violations.push(format!(
                                "observed planner-to-worker amplification ({observed:.2}x) exceeded budget ({limit:.2}x)"
                            ));
                        }
                    }
                    None => {
                        any_unevaluated_ceiling = true;
                    }
                }
            }
            if !budget_violations.is_empty() {
                Some(false)
            } else if any_unevaluated_ceiling {
                None
            } else {
                Some(true)
            }
        }
        _ => None,
    };

    Ok(EmpiricalEconomicsKpis {
        version: BENCHMARK_SUITE_SCHEMA_VERSION,
        profiles,
        overall_cost_per_accepted_task_usd,
        overall_held_out_pass_rate,
        overall_planner_to_worker_amplification_ratio,
        overall_churn_retry_rate,
        overall_conflict_rate,
        overall_human_interventions_per_accepted_change,
        budget_compliant,
        budget_violations,
    })
}

/// Verify that a generated fixture covers all expected languages in `spec.waves`.
pub fn verify_fixture_language_coverage(
    fixture: &GeneratedBenchmarkFixture,
    spec: &MultiWorkstreamBenchmarkSpec,
) -> Result<BTreeSet<String>> {
    let mut covered = BTreeSet::new();
    for path in &fixture.tracked_files {
        match path.extension().and_then(|ext| ext.to_str()) {
            Some("rs") => {
                covered.insert("rust".to_string());
            }
            Some("ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs") => {
                covered.insert("typescript".to_string());
            }
            Some("go") => {
                covered.insert("go".to_string());
            }
            _ => {}
        }
    }
    for wave in &spec.waves {
        for lang in &wave.expected_languages {
            if !covered.contains(lang) {
                bail!(
                    "benchmark fixture for wave '{}' is missing required language '{lang}'",
                    wave.wave_id
                );
            }
        }
    }
    Ok(covered)
}

fn fixture_source_files() -> Vec<(PathBuf, &'static str)> {
    vec![
        (
            PathBuf::from("README.md"),
            "# Multi-Workstream Benchmark Fixture\n\nReproducible medium-scale multi-module workspace spanning Rust, TypeScript, and Go.\n",
        ),
        (
            PathBuf::from("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/core\", \"crates/router\"]\nresolver = \"2\"\n",
        ),
        (
            PathBuf::from("crates/core/Cargo.toml"),
            "[package]\nname = \"bench-core\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        ),
        (
            PathBuf::from("crates/core/src/lib.rs"),
            "pub mod ledger;\npub mod model;\npub mod pricing;\n\npub use ledger::LedgerEntry;\npub use model::TaskSpec;\npub use pricing::TokenRate;\n",
        ),
        (
            PathBuf::from("crates/core/src/model.rs"),
            "#[derive(Debug, Clone, PartialEq, Eq)]\npub struct TaskSpec {\n    pub id: String,\n    pub wave: u32,\n    pub priority: u16,\n}\n\npub trait Scorable {\n    fn score(&self) -> u64;\n}\n",
        ),
        (
            PathBuf::from("crates/core/src/pricing.rs"),
            "use crate::model::TaskSpec;\n\n#[derive(Debug, Clone, Copy, PartialEq, Eq)]\npub struct TokenRate {\n    pub input_microusd_per_mtok: u64,\n    pub output_microusd_per_mtok: u64,\n}\n\npub fn estimate_cost_microunits(rate: TokenRate, input: u64, output: u64) -> u64 {\n    let pico = u128::from(input) * u128::from(rate.input_microusd_per_mtok)\n        + u128::from(output) * u128::from(rate.output_microusd_per_mtok);\n    (pico / 10_000_000) as u64\n}\n\npub fn task_weight(spec: &TaskSpec) -> u64 {\n    u64::from(spec.priority).saturating_mul(100)\n}\n",
        ),
        (
            PathBuf::from("crates/core/src/ledger.rs"),
            "use crate::pricing::TokenRate;\n\n#[derive(Debug, Clone, PartialEq, Eq)]\npub struct LedgerEntry {\n    pub attempt_id: String,\n    pub planner_tokens: u64,\n    pub worker_tokens: u64,\n    pub cost_microunits: u64,\n}\n\n// TODO(wave-3): implement pub fn planner_amplification_ratio(entry: &LedgerEntry) -> Option<f64>\n\npub fn default_rate() -> TokenRate {\n    TokenRate { input_microusd_per_mtok: 1_500_000, output_microusd_per_mtok: 6_000_000 }\n}\n",
        ),
        (
            PathBuf::from("crates/router/Cargo.toml"),
            "[package]\nname = \"bench-router\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nbench-core = { path = \"../core\" }\n",
        ),
        (
            PathBuf::from("crates/router/src/lib.rs"),
            "pub mod selector;\npub mod switch_cost;\n",
        ),
        (
            PathBuf::from("crates/router/src/switch_cost.rs"),
            "pub const DEFAULT_MODEL_SWITCH_MICROUNITS: u64 = 10_000;\npub const DEFAULT_RUNTIME_SWITCH_MICROUNITS: u64 = 25_000;\n\npub fn calibrated_cost(samples: &[u64], fallback: u64) -> u64 {\n    if samples.len() < 3 {\n        return fallback;\n    }\n    let sum: u64 = samples.iter().copied().sum();\n    sum / (samples.len() as u64)\n}\n\n// TODO(wave-2): implement pub fn fitted_transition_cost(samples: &[u64], fallback: u64) -> Option<u64>\n",
        ),
        (
            PathBuf::from("crates/router/src/selector.rs"),
            "use crate::switch_cost::{calibrated_cost, DEFAULT_MODEL_SWITCH_MICROUNITS};\n\npub struct RouteDecision {\n    pub candidate: String,\n    pub switch_cost_microunits: u64,\n}\n\npub fn select_candidate(samples: &[u64]) -> RouteDecision {\n    RouteDecision {\n        candidate: \"balanced\".to_string(),\n        switch_cost_microunits: calibrated_cost(samples, DEFAULT_MODEL_SWITCH_MICROUNITS),\n    }\n}\n",
        ),
        (
            PathBuf::from("web/src/types.ts"),
            "export interface WaveTelemetry {\n  waveId: string;\n  plannerTokens: number;\n  workerTokens: number;\n  retries: number;\n  conflicts: number;\n}\n\nexport type VerdictStatus = \"accepted\" | \"rejected\" | \"pending\";\n\nexport enum RiskTier {\n  Low = \"low\",\n  Medium = \"medium\",\n  High = \"high\",\n}\n",
        ),
        (
            PathBuf::from("web/src/api.ts"),
            "import { WaveTelemetry, VerdictStatus } from \"./types\";\n\nexport const API_VERSION = \"v1\";\n\nexport interface TelemetryEnvelope {\n  status: VerdictStatus;\n  waves: WaveTelemetry[];\n}\n\nexport function summarizeWaves(waves: WaveTelemetry[]): number {\n  return waves.reduce((acc, item) => acc + item.workerTokens, 0);\n}\n",
        ),
        (
            PathBuf::from("web/src/telemetry.ts"),
            "import { WaveTelemetry } from \"./types\";\nimport { summarizeWaves } from \"./api\";\n\nexport class TelemetryAggregator {\n  private readonly waves: WaveTelemetry[];\n\n  constructor(waves: WaveTelemetry[]) {\n    this.waves = waves;\n  }\n\n  summarize(): number {\n    return summarizeWaves(this.waves);\n  }\n\n  // TODO(wave-3): implement computeAmplificationReport(): number\n}\n",
        ),
        (
            PathBuf::from("web/src/conflict_view.ts"),
            "import { RiskTier, WaveTelemetry } from \"./types\";\n\nexport function classifyWaveRisk(wave: WaveTelemetry): RiskTier {\n  if (wave.conflicts > 1) {\n    return RiskTier.High;\n  }\n  if (wave.retries > 0) {\n    return RiskTier.Medium;\n  }\n  return RiskTier.Low;\n}\n",
        ),
        (
            PathBuf::from("web/src/index.ts"),
            "export * from \"./types\";\nexport { summarizeWaves } from \"./api\";\nexport { TelemetryAggregator } from \"./telemetry\";\nexport { classifyWaveRisk } from \"./conflict_view\";\n",
        ),
        (
            PathBuf::from("services/coordinator/go.mod"),
            "module example.com/mars-bench/services/coordinator\n\ngo 1.22\n",
        ),
        (
            PathBuf::from("services/coordinator/planner.go"),
            "package coordinator\n\ntype PlanWave struct {\n\tID      string\n\tTargets []string\n}\n\ntype Planner interface {\n\tSchedule(waves []PlanWave) int\n}\n\nfunc CountTargets(waves []PlanWave) int {\n\ttotal := 0\n\tfor _, w := range waves {\n\t\ttotal += len(w.Targets)\n\t}\n\treturn total\n}\n",
        ),
        (
            PathBuf::from("services/coordinator/worker_pool.go"),
            "package coordinator\n\nconst DefaultMaxConcurrency = 4\n\ntype WorkerPool struct {\n\tLimit   int\n\tRetries int\n}\n\nfunc (p *WorkerPool) DispatchCount(tasks int) int {\n\tif tasks <= 0 {\n\t\treturn 0\n\t}\n\treturn tasks + p.Retries\n}\n\n// TODO(wave-2): implement func (p *WorkerPool) RecordAmplificationMetrics(tasks int) int\n",
        ),
        (
            PathBuf::from("services/coordinator/metrics.go"),
            "package coordinator\n\nimport (\n\t\"fmt\"\n)\n\nfunc FormatAmplification(plannerTokens int, workerTokens int) string {\n\tif plannerTokens <= 0 {\n\t\treturn \"unknown\"\n\t}\n\treturn fmt.Sprintf(\"%.2fx\", float64(workerTokens)/float64(plannerTokens))\n}\n",
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evaluation::{
        ObservedCandidateFootprint, ObservedRunMeasurements, ParentReviewCaptureObservation,
        RealProviderExecutionObservation,
    };
    use crate::llm::provider::Usage;
    use crate::supervise::{
        held_out::{HeldOutCandidateEvidence, HeldOutRunBinding},
        RoleUsageObservation, RoleUsageReport, SupervisorOwnUsage,
    };

    struct SampleObservedRunSpec<'a> {
        profile_id: &'a str,
        repetition: u32,
        passed: bool,
        accepted: bool,
        cost_usd: Option<f64>,
        planner_tokens: usize,
        worker_tokens: usize,
        dispatches: u32,
    }

    fn sample_observed_run(spec: SampleObservedRunSpec<'_>) -> ObservedExperimentRun {
        let SampleObservedRunSpec {
            profile_id,
            repetition,
            passed,
            accepted,
            cost_usd,
            planner_tokens,
            worker_tokens,
            dispatches,
        } = spec;
        let mut role_usage = BTreeMap::new();
        role_usage.insert(
            AgentRole::ChildOrchestrator,
            RoleUsageReport {
                models: vec!["planner-model".to_string()],
                observation: RoleUsageObservation::ProcessObserved,
                usage: Some(Usage {
                    input_tokens: planner_tokens,
                    output_tokens: 0,
                    total_tokens: planner_tokens,
                }),
                cost_usd: None,
                unavailable_reason: None,
            },
        );
        role_usage.insert(
            AgentRole::Worker,
            RoleUsageReport {
                models: vec!["worker-model".to_string()],
                observation: RoleUsageObservation::ProcessObserved,
                usage: Some(Usage {
                    input_tokens: worker_tokens,
                    output_tokens: 0,
                    total_tokens: worker_tokens,
                }),
                cost_usd: None,
                unavailable_reason: None,
            },
        );
        ObservedExperimentRun {
            profile_binding: None,
            held_out: HeldOutCandidateEvidence {
                version: 1,
                run: HeldOutRunBinding {
                    manifest_sha256: "a".repeat(64),
                    profile_sha256: "b".repeat(64),
                    profile_id: profile_id.to_string(),
                    repetition,
                    experiment_run_id: "exp-1".to_string(),
                    supervisor_run_id: format!("sup-{profile_id}-{repetition}"),
                    assignment_id: "child-a".to_string(),
                    baseline_head: "1".repeat(40),
                    baseline_tree: "2".repeat(40),
                },
                candidate: None,
                candidate_revalidated: passed,
                commands: Vec::new(),
            },
            admitted_dispatches: dispatches,
            wall_time_ms: 1_500,
            supervisor_succeeded: accepted,
            required_validation_passed: passed,
            supervisor_evidence: None,
            failure: (!accepted).then(|| "rejected".to_string()),
            real_provider_execution: RealProviderExecutionObservation::NotRequested,
            measurements: Some(ObservedRunMeasurements {
                version: 1,
                manifest_sha256: "a".repeat(64),
                profile_sha256: "b".repeat(64),
                profile_id: profile_id.to_string(),
                repetition,
                baseline_head: "1".repeat(40),
                baseline_tree: "2".repeat(40),
                retained_supervisor_report_sha256: Some("c".repeat(64)),
                retained_supervisor_report_unavailable_reason: None,
                total_usage: Some(Usage {
                    input_tokens: planner_tokens + worker_tokens,
                    output_tokens: 0,
                    total_tokens: planner_tokens + worker_tokens,
                }),
                total_cost_usd: cost_usd,
                pricing: None,
                cost_notice: "test".to_string(),
                role_usage,
                supervisor_own_usage: Some(
                    SupervisorOwnUsage::process_observed_no_provider_client(),
                ),
                usage_complete: Some(true),
                findings: Vec::new(),
                observed_dispatch: None,
                execution_unavailable_reason: None,
                candidate_footprint: ObservedCandidateFootprint {
                    files_touched: Some(3),
                    lines_added: Some(40),
                    lines_deleted: Some(5),
                    bytes_added: Some(1200),
                    bytes_deleted: Some(150),
                    unavailable_reason: None,
                },
                review_lens_aggregate: None,
                review_evidence_unavailable_reason: None,
                supervisor_final_accepted: Some(accepted),
                supervisor_final_rejected: Some(!accepted),
                parent_auditor_accepted: Some(accepted),
                parent_auditor_id: Some("auditor-1".to_string()),
                parent_review_capture: ParentReviewCaptureObservation::UnprovenAfterDeserialize,
                parent_review_capture_unavailable_reason: None,
                parent_review_capture_proof: None,
            }),
        }
    }

    #[test]
    fn multi_workstream_fixture_generates_polyglot_repo_and_scans_cleanly() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let spec = default_multi_workstream_benchmark_spec();
        let fixture = generate_multi_workstream_fixture_repo(&temp.path().join("repo"), &spec)?;
        assert!(
            fixture.tracked_files.len() >= 18,
            "fixture must exceed 2-4 file smoke repos"
        );
        assert_eq!(fixture.wave_count, 3);
        assert_eq!(fixture.base_commit.len(), 40);
        let languages = verify_fixture_language_coverage(&fixture, &spec)?;
        assert!(languages.contains("rust"));
        assert!(languages.contains("typescript"));
        assert!(languages.contains("go"));

        let semantic = crate::repo_semantic::scan_repository(&fixture.repo_dir)?;
        assert!(
            semantic.errors.is_empty(),
            "generated multi-module fixture must parse cleanly across Rust/TS/Go: {:?}",
            semantic.errors
        );
        assert!(semantic
            .symbols
            .iter()
            .any(|s| s.name == "TelemetryAggregator"));
        assert!(semantic.symbols.iter().any(|s| s.name == "WorkerPool"));
        assert!(semantic.symbols.iter().any(|s| s.name == "calibrated_cost"));
        Ok(())
    }

    #[test]
    fn benchmark_manifest_budget_enforces_limits_and_real_provider_opt_in() -> Result<()> {
        let spec = default_multi_workstream_benchmark_spec();
        let manifest = build_phase_b_experiment_manifest(&spec)?;

        // Valid deterministic-fake budget passes.
        enforce_benchmark_manifest_budget(
            &manifest,
            &spec.budget,
            EvaluationExecution::DeterministicFake,
            false,
            Some(0.05),
        )?;

        // Real-provider without explicit operator opt-in must fail closed.
        let err = enforce_benchmark_manifest_budget(
            &manifest,
            &spec.budget,
            EvaluationExecution::RealProvider,
            false,
            Some(0.05),
        )
        .unwrap_err();
        assert!(err.to_string().contains("explicit operator opt-in"));

        // Real-provider with explicit opt-in within budget succeeds.
        enforce_benchmark_manifest_budget(
            &manifest,
            &spec.budget,
            EvaluationExecution::RealProvider,
            true,
            Some(0.05),
        )?;

        // Real-provider without explicit cost estimate must fail closed.
        let missing_est_err = enforce_benchmark_manifest_budget(
            &manifest,
            &spec.budget,
            EvaluationExecution::RealProvider,
            true,
            None,
        )
        .unwrap_err();
        assert!(missing_est_err
            .to_string()
            .contains("estimated-cost-per-dispatch-usd"));

        // Exceeding cost ceiling fails closed.
        let cost_err = enforce_benchmark_manifest_budget(
            &manifest,
            &spec.budget,
            EvaluationExecution::RealProvider,
            true,
            Some(1.0),
        )
        .unwrap_err();
        assert!(cost_err.to_string().contains("exceeds benchmark budget"));

        // Exceeding dispatch budget fails closed.
        let mut tight_budget = spec.budget.clone();
        tight_budget.max_total_dispatches = 10;
        let dispatch_err = enforce_benchmark_manifest_budget(
            &manifest,
            &tight_budget,
            EvaluationExecution::DeterministicFake,
            false,
            None,
        )
        .unwrap_err();
        assert!(dispatch_err.to_string().contains("worst-case dispatches"));
        Ok(())
    }

    #[test]
    fn held_out_checks_fail_on_untouched_base_fixture_and_pass_after_target_edits() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let spec = default_multi_workstream_benchmark_spec();
        let fixture = generate_multi_workstream_fixture_repo(&temp.path().join("repo"), &spec)?;
        assert!(!fixture.manifest.held_out_validation.is_empty());

        // Every held-out check MUST fail on the untouched generated base commit.
        for check in &fixture.manifest.held_out_validation {
            let status = std::process::Command::new(&check.command[0])
                .args(&check.command[1..])
                .current_dir(&fixture.repo_dir)
                .status()?;
            assert!(
                !status.success(),
                "held-out check '{}' unexpectedly passed on untouched base fixture",
                check.id
            );
        }

        // Apply the target benchmark edits across Rust, TypeScript, and Go.
        let ledger_path = fixture.repo_dir.join("crates/core/src/ledger.rs");
        let mut ledger = fs::read_to_string(&ledger_path)?;
        ledger.push_str(
            "\npub fn planner_amplification_ratio(entry: &LedgerEntry) -> Option<f64> {\n    (entry.planner_tokens > 0).then(|| entry.worker_tokens as f64 / entry.planner_tokens as f64)\n}\n",
        );
        fs::write(&ledger_path, ledger)?;

        let switch_path = fixture.repo_dir.join("crates/router/src/switch_cost.rs");
        let mut switch_src = fs::read_to_string(&switch_path)?;
        switch_src.push_str(
            "\npub fn fitted_transition_cost(samples: &[u64], fallback: u64) -> Option<u64> {\n    Some(calibrated_cost(samples, fallback))\n}\n",
        );
        fs::write(&switch_path, switch_src)?;

        let telemetry_path = fixture.repo_dir.join("web/src/telemetry.ts");
        let telemetry_src = fs::read_to_string(&telemetry_path)?.replace(
            "// TODO(wave-3): implement computeAmplificationReport(): number",
            "computeAmplificationReport(): number { return this.summarize(); }",
        );
        fs::write(&telemetry_path, telemetry_src)?;

        let pool_path = fixture.repo_dir.join("services/coordinator/worker_pool.go");
        let mut pool_src = fs::read_to_string(&pool_path)?;
        pool_src.push_str(
            "\nfunc (p *WorkerPool) RecordAmplificationMetrics(tasks int) int { return p.DispatchCount(tasks) }\n",
        );
        fs::write(&pool_path, pool_src)?;

        // Every held-out check MUST now pass.
        for check in &fixture.manifest.held_out_validation {
            let status = std::process::Command::new(&check.command[0])
                .args(&check.command[1..])
                .current_dir(&fixture.repo_dir)
                .status()?;
            assert!(
                status.success(),
                "held-out check '{}' failed after applying target edits",
                check.id
            );
        }
        Ok(())
    }

    #[test]
    fn manifest_json_persists_benchmark_budget_and_preserves_backward_compatibility() -> Result<()>
    {
        let spec = default_multi_workstream_benchmark_spec();
        let manifest = build_phase_b_experiment_manifest(&spec)?;

        // Round-trip with persisted benchmark_budget.
        let bytes = serialize_experiment_manifest_with_budget(&manifest, Some(&spec.budget))?;
        let (parsed_manifest, parsed_budget) =
            parse_experiment_manifest_with_budget(&bytes, false)?;
        assert_eq!(parsed_manifest, manifest);
        assert_eq!(parsed_budget.as_ref(), Some(&spec.budget));

        // Backward-compatible manifest omitting benchmark_budget parses with None.
        let legacy_bytes = serde_json::to_vec_pretty(&manifest)?;
        let (legacy_manifest, legacy_budget) =
            parse_experiment_manifest_with_budget(&legacy_bytes, false)?;
        assert_eq!(legacy_manifest, manifest);
        assert!(legacy_budget.is_none());

        // Unknown top-level fields remain rejected fail-closed.
        let mut bad_val: serde_json::Value = serde_json::from_slice(&bytes)?;
        bad_val
            .as_object_mut()
            .expect("json object")
            .insert("unexpected_field".to_string(), serde_json::json!(true));
        let bad_bytes = serde_json::to_vec(&bad_val)?;
        assert!(parse_experiment_manifest_with_budget(&bad_bytes, false).is_err());
        Ok(())
    }

    #[test]
    fn fixture_generator_refuses_non_empty_repo_or_existing_manifest_without_overwriting(
    ) -> Result<()> {
        let spec = default_multi_workstream_benchmark_spec();

        // Case 1: existing README.md in <out-dir>/repo must be refused and untouched.
        let temp1 = tempfile::tempdir()?;
        let repo_dir1 = temp1.path().join("repo");
        fs::create_dir_all(&repo_dir1)?;
        let existing_readme = repo_dir1.join("README.md");
        fs::write(&existing_readme, "DO NOT OVERWRITE\n")?;
        let err1 = write_multi_workstream_fixture_bundle(temp1.path(), &spec).unwrap_err();
        assert!(err1.to_string().contains("non-empty"));
        assert_eq!(fs::read_to_string(&existing_readme)?, "DO NOT OVERWRITE\n");
        assert!(!temp1.path().join("manifest.json").exists());

        // Case 2: existing manifest.json in <out-dir> must be refused and untouched.
        let temp2 = tempfile::tempdir()?;
        let existing_manifest = temp2.path().join("manifest.json");
        fs::write(&existing_manifest, "{\"keep\":true}\n")?;
        let err2 = write_multi_workstream_fixture_bundle(temp2.path(), &spec).unwrap_err();
        assert!(err2.to_string().contains("existing benchmark manifest"));
        assert_eq!(fs::read_to_string(&existing_manifest)?, "{\"keep\":true}\n");
        assert!(!temp2.path().join("repo").exists());
        Ok(())
    }

    #[test]
    fn empirical_economics_kpis_compute_all_axes_and_fail_closed_on_missing_cost() -> Result<()> {
        let spec = default_multi_workstream_benchmark_spec();
        let manifest = build_phase_b_experiment_manifest(&spec)?;
        let runs = vec![
            sample_observed_run(SampleObservedRunSpec {
                profile_id: "balanced-low-worker",
                repetition: 0,
                passed: true,
                accepted: true,
                cost_usd: Some(0.40),
                planner_tokens: 1_000,
                worker_tokens: 4_000,
                dispatches: 2,
            }),
            sample_observed_run(SampleObservedRunSpec {
                profile_id: "high-planner-medium-worker",
                repetition: 0,
                passed: true,
                accepted: true,
                cost_usd: Some(0.80),
                planner_tokens: 2_000,
                worker_tokens: 4_000,
                dispatches: 1,
            }),
        ];
        let governance = vec![
            BenchmarkRunGovernanceTelemetry {
                profile_id: "balanced-low-worker".to_string(),
                repetition: 0,
                retry_events: Some(1),
                attempt_events: Some(2),
                conflict_events: Some(1),
                total_waves: Some(3),
                human_interventions: Some(1),
            },
            BenchmarkRunGovernanceTelemetry {
                profile_id: "high-planner-medium-worker".to_string(),
                repetition: 0,
                retry_events: Some(0),
                attempt_events: Some(1),
                conflict_events: Some(0),
                total_waves: Some(3),
                human_interventions: Some(0),
            },
        ];

        let kpis =
            compute_empirical_economics_kpis(&manifest, &runs, &governance, Some(&spec.budget))?;
        assert_eq!(kpis.budget_compliant, Some(true));
        assert_eq!(kpis.overall_held_out_pass_rate, Some(1.0));
        assert!((kpis.overall_cost_per_accepted_task_usd.unwrap() - 0.60).abs() < 1e-9);
        // (4000 + 4000) / (1000 + 2000) = 8000 / 3000 = 2.666...
        assert!(
            (kpis.overall_planner_to_worker_amplification_ratio.unwrap() - (8.0 / 3.0)).abs()
                < 1e-9
        );
        // 1 retry out of 3 attempts (2 + 1)
        assert!((kpis.overall_churn_retry_rate.unwrap() - (1.0 / 3.0)).abs() < 1e-9);
        // 1 conflict across 6 waves
        assert!((kpis.overall_conflict_rate.unwrap() - (1.0 / 6.0)).abs() < 1e-9);
        // 1 human intervention across 2 accepted changes
        assert!(
            (kpis
                .overall_human_interventions_per_accepted_change
                .unwrap()
                - 0.5)
                .abs()
                < 1e-9
        );

        // Absent governance telemetry & absent budget MUST report None (never fabricating 0.0 / dispatches-1 / true).
        let absent_kpis = compute_empirical_economics_kpis(&manifest, &runs, &[], None)?;
        assert!(absent_kpis.overall_churn_retry_rate.is_none());
        assert!(absent_kpis.overall_conflict_rate.is_none());
        assert!(absent_kpis
            .overall_human_interventions_per_accepted_change
            .is_none());
        assert!(absent_kpis.budget_compliant.is_none());

        // Missing cost on any cell must fail closed (`None`) rather than inventing $0.
        let mut incomplete_runs = runs.clone();
        incomplete_runs[1]
            .measurements
            .as_mut()
            .unwrap()
            .total_cost_usd = None;
        let incomplete_kpis =
            compute_empirical_economics_kpis(&manifest, &incomplete_runs, &governance, None)?;
        assert!(incomplete_kpis.overall_cost_per_accepted_task_usd.is_none());
        assert!(incomplete_kpis.budget_compliant.is_none());

        // Real-provider run with missing observed cost fails budget compliance closed.
        incomplete_runs[1].real_provider_execution =
            RealProviderExecutionObservation::NativeRuntimeResultCaptured;
        let incomplete_real = compute_empirical_economics_kpis(
            &manifest,
            &incomplete_runs,
            &governance,
            Some(&spec.budget),
        )?;
        assert_eq!(incomplete_real.budget_compliant, Some(false));

        // Tight amplification budget flags violation.
        let mut tight_budget = spec.budget.clone();
        tight_budget.max_amplification_ratio = Some(2.0);
        let audited =
            compute_empirical_economics_kpis(&manifest, &runs, &governance, Some(&tight_budget))?;
        assert_eq!(audited.budget_compliant, Some(false));
        assert!(audited
            .budget_violations
            .iter()
            .any(|v| v.contains("amplification")));
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn phase_b_synthetic_dry_run_over_multi_module_fixture_reports_kpis() -> Result<()> {
        use crate::evaluation::{
            run_experiment_with_held_out_source_and_budget, ExperimentRunRequest,
            HeldOutExplicitSourceBaseline,
        };
        let fixture_dir = tempfile::tempdir()?;
        let artifact_dir = tempfile::tempdir()?;
        let artifact_repo = Repository::init(artifact_dir.path())?;
        fs::write(artifact_dir.path().join("README.md"), "# artifacts\n")?;
        let mut index = artifact_repo.index()?;
        index.add_path(Path::new("README.md"))?;
        index.write()?;
        let tree = artifact_repo.find_tree(index.write_tree()?)?;
        let sig = Signature::now("MARS Test", "test@mars.invalid")?;
        artifact_repo.commit(Some("HEAD"), &sig, &sig, "init", &tree, &[])?;

        let spec = default_multi_workstream_benchmark_spec();
        let fixture =
            generate_multi_workstream_fixture_repo(&fixture_dir.path().join("repo"), &spec)?;
        let effective_budget = EffectiveBenchmarkBudget::from(&fixture.budget);
        let results = run_experiment_with_held_out_source_and_budget(
            &fixture.manifest,
            ExperimentRunRequest {
                execution: EvaluationExecution::DeterministicFake,
                allow_real_provider: false,
            },
            artifact_dir.path(),
            Some(&HeldOutExplicitSourceBaseline {
                source_repo: fixture.repo_dir.clone(),
                base_commit: fixture.base_commit.clone(),
            }),
            Some(&effective_budget),
        )?;
        assert_eq!(results.runs.len(), 2);
        let kpis = results
            .economics_kpis
            .as_ref()
            .expect("economics KPIs populated");
        assert_eq!(kpis.profiles.len(), 2);
        // Untouched base fixture checks fail until real target edits are implemented.
        assert_eq!(kpis.overall_held_out_pass_rate, Some(0.0));
        // Deterministic fake runs have no real provider spend -> cost ceiling cannot be evaluated,
        // so both cost_per_accepted_task_usd and budget_compliant stay None (fail-closed).
        assert!(kpis.overall_cost_per_accepted_task_usd.is_none());
        assert!(kpis.budget_violations.is_empty());
        assert!(kpis.budget_compliant.is_none());
        Ok(())
    }

    #[test]
    fn budget_compliant_returns_none_when_any_configured_ceiling_cannot_be_evaluated() -> Result<()>
    {
        let spec = default_multi_workstream_benchmark_spec();
        let manifest = build_phase_b_experiment_manifest(&spec)?;

        // Case 1: max_amplification_ratio configured, but observed amplification is None
        // (planner_tokens == 0 so ratio is undefined), while cost/dispatches/wall-time satisfy limits.
        let runs_missing_amp = vec![
            sample_observed_run(SampleObservedRunSpec {
                profile_id: "balanced-low-worker",
                repetition: 0,
                passed: true,
                accepted: true,
                cost_usd: Some(0.40),
                planner_tokens: 0,
                worker_tokens: 4_000,
                dispatches: 2,
            }),
            sample_observed_run(SampleObservedRunSpec {
                profile_id: "high-planner-medium-worker",
                repetition: 0,
                passed: true,
                accepted: true,
                cost_usd: Some(0.80),
                planner_tokens: 0,
                worker_tokens: 4_000,
                dispatches: 1,
            }),
        ];
        let kpis_missing_amp = compute_empirical_economics_kpis(
            &manifest,
            &runs_missing_amp,
            &[],
            Some(&spec.budget),
        )?;
        assert!(kpis_missing_amp
            .overall_planner_to_worker_amplification_ratio
            .is_none());
        assert!(kpis_missing_amp.budget_violations.is_empty());
        assert_eq!(
            kpis_missing_amp.budget_compliant, None,
            "configured max_amplification_ratio with None amplification must yield budget_compliant=None"
        );

        // Violation on another ceiling still takes precedence over an unevaluated ceiling.
        let mut tight_dispatches_budget = spec.budget.clone();
        tight_dispatches_budget.max_total_dispatches = 1;
        let kpis_violated_despite_missing_amp = compute_empirical_economics_kpis(
            &manifest,
            &runs_missing_amp,
            &[],
            Some(&tight_dispatches_budget),
        )?;
        assert_eq!(
            kpis_violated_despite_missing_amp.budget_compliant,
            Some(false)
        );

        // Case 2: max_total_cost_usd configured, but cost is incomplete on a non-real run
        // (RealProviderExecutionObservation::NotRequested), while amplification/dispatches/wall-time pass.
        let runs_missing_cost = vec![
            sample_observed_run(SampleObservedRunSpec {
                profile_id: "balanced-low-worker",
                repetition: 0,
                passed: true,
                accepted: true,
                cost_usd: Some(0.40),
                planner_tokens: 1_000,
                worker_tokens: 2_000,
                dispatches: 2,
            }),
            sample_observed_run(SampleObservedRunSpec {
                profile_id: "high-planner-medium-worker",
                repetition: 0,
                passed: true,
                accepted: true,
                cost_usd: None,
                planner_tokens: 1_000,
                worker_tokens: 2_000,
                dispatches: 1,
            }),
        ];
        let kpis_missing_cost = compute_empirical_economics_kpis(
            &manifest,
            &runs_missing_cost,
            &[],
            Some(&spec.budget),
        )?;
        assert!(kpis_missing_cost
            .overall_planner_to_worker_amplification_ratio
            .is_some());
        assert!(kpis_missing_cost.budget_violations.is_empty());
        assert_eq!(
            kpis_missing_cost.budget_compliant, None,
            "configured max_total_cost_usd with incomplete cost on a non-real run must yield budget_compliant=None"
        );

        // When only evaluable ceilings (dispatches + wall time + amplification) are configured
        // and satisfied, budget_compliant is Some(true) even if cost is absent.
        let non_cost_budget = EffectiveBenchmarkBudget {
            max_total_cost_usd: None,
            max_wall_time_seconds: Some(600),
            max_total_dispatches: Some(10),
            max_amplification_ratio: Some(8.0),
            require_explicit_real_provider_opt_in: true,
        };
        let kpis_all_evaluated = compute_empirical_economics_kpis_with_effective_budget(
            &manifest,
            &runs_missing_cost,
            &[],
            Some(&non_cost_budget),
        )?;
        assert_eq!(kpis_all_evaluated.budget_compliant, Some(true));
        Ok(())
    }

    #[test]
    fn held_out_checked_symbols_are_named_in_spec_and_waves_while_base_repo_still_fails(
    ) -> Result<()> {
        let temp = tempfile::tempdir()?;
        let spec = default_multi_workstream_benchmark_spec();
        let fixture = generate_multi_workstream_fixture_repo(&temp.path().join("repo"), &spec)?;

        let expected_symbols = [
            ("planner_amplification_ratio", "crates/core/src/ledger.rs"),
            ("fitted_transition_cost", "crates/router/src/switch_cost.rs"),
            ("computeAmplificationReport", "web/src/telemetry.ts"),
            (
                "RecordAmplificationMetrics",
                "services/coordinator/worker_pool.go",
            ),
        ];
        let combined_commands = fixture
            .manifest
            .held_out_validation
            .iter()
            .flat_map(|check| check.command.iter())
            .cloned()
            .collect::<Vec<_>>()
            .join("\n");

        for (symbol, target_file) in expected_symbols {
            assert!(
                combined_commands.contains(symbol),
                "expected held-out validation commands to check symbol '{symbol}'"
            );
            assert!(
                fixture.manifest.spec.contains(symbol),
                "generated manifest spec must explicitly name held-out symbol '{symbol}'"
            );
            assert!(
                spec.waves
                    .iter()
                    .any(|wave| wave.description.contains(symbol)),
                "at least one benchmark wave description must explicitly name held-out symbol '{symbol}'"
            );
            let stub_contents = fs::read_to_string(fixture.repo_dir.join(target_file))?;
            assert!(
                stub_contents.contains(symbol),
                "target stub file '{target_file}' TODO comment must name held-out symbol '{symbol}'"
            );
        }

        // Untouched base repo MUST still fail every held-out check.
        for check in &fixture.manifest.held_out_validation {
            let status = std::process::Command::new(&check.command[0])
                .args(&check.command[1..])
                .current_dir(&fixture.repo_dir)
                .status()?;
            assert!(
                !status.success(),
                "held-out check '{}' unexpectedly passed on untouched base fixture",
                check.id
            );
        }
        Ok(())
    }

    #[test]
    fn partial_observed_spend_exceeding_cost_ceiling_records_violation_on_non_real_run(
    ) -> Result<()> {
        let spec = default_multi_workstream_benchmark_spec();
        let manifest = build_phase_b_experiment_manifest(&spec)?;

        // Single-cell partial spend ($5.25) already exceeds max_total_cost_usd ($5.00), while the
        // second profile lacks observed cost (`overall_cost_complete == false`) on a non-real run.
        let single_cell_overrun_runs = vec![
            sample_observed_run(SampleObservedRunSpec {
                profile_id: "balanced-low-worker",
                repetition: 0,
                passed: true,
                accepted: true,
                cost_usd: Some(5.25),
                planner_tokens: 1_000,
                worker_tokens: 2_000,
                dispatches: 2,
            }),
            sample_observed_run(SampleObservedRunSpec {
                profile_id: "high-planner-medium-worker",
                repetition: 0,
                passed: true,
                accepted: true,
                cost_usd: None,
                planner_tokens: 1_000,
                worker_tokens: 2_000,
                dispatches: 1,
            }),
        ];
        let overrun_kpis = compute_empirical_economics_kpis(
            &manifest,
            &single_cell_overrun_runs,
            &[],
            Some(&spec.budget),
        )?;
        assert!(
            overrun_kpis.overall_cost_per_accepted_task_usd.is_none(),
            "incomplete cost must still keep overall_cost_per_accepted_task_usd None"
        );
        assert_eq!(overrun_kpis.budget_compliant, Some(false));
        assert!(
            overrun_kpis.budget_violations.iter().any(|violation| {
                violation.contains("observed total cost ($5.2500) exceeded budget ($5.0000)")
            }),
            "expected cost overrun budget violation, got {:?}",
            overrun_kpis.budget_violations
        );

        // Multi-cell partial spend ($3.00 + $2.50 = $5.50 > $5.00) with a third incomplete cell
        // also records a budget violation and returns Some(false).
        let mut two_rep_manifest = manifest.clone();
        two_rep_manifest.repetitions = 2;
        let multi_cell_overrun_runs = vec![
            sample_observed_run(SampleObservedRunSpec {
                profile_id: "balanced-low-worker",
                repetition: 0,
                passed: true,
                accepted: true,
                cost_usd: Some(3.00),
                planner_tokens: 1_000,
                worker_tokens: 2_000,
                dispatches: 1,
            }),
            sample_observed_run(SampleObservedRunSpec {
                profile_id: "balanced-low-worker",
                repetition: 1,
                passed: true,
                accepted: true,
                cost_usd: Some(2.50),
                planner_tokens: 1_000,
                worker_tokens: 2_000,
                dispatches: 1,
            }),
            sample_observed_run(SampleObservedRunSpec {
                profile_id: "high-planner-medium-worker",
                repetition: 0,
                passed: true,
                accepted: true,
                cost_usd: None,
                planner_tokens: 1_000,
                worker_tokens: 2_000,
                dispatches: 1,
            }),
        ];
        let multi_overrun_kpis = compute_empirical_economics_kpis(
            &two_rep_manifest,
            &multi_cell_overrun_runs,
            &[],
            Some(&spec.budget),
        )?;
        assert_eq!(multi_overrun_kpis.budget_compliant, Some(false));
        assert!(
            multi_overrun_kpis
                .budget_violations
                .iter()
                .any(|violation| {
                    violation.contains("observed total cost ($5.5000) exceeded budget ($5.0000)")
                }),
            "expected cumulative partial cost overrun violation, got {:?}",
            multi_overrun_kpis.budget_violations
        );

        // Partial spend equal to the ceiling ($5.00 <= $5.00) with another cell missing cost on a
        // non-real run remains unevaluated (None) without recording a false violation.
        let at_ceiling_incomplete_runs = vec![
            sample_observed_run(SampleObservedRunSpec {
                profile_id: "balanced-low-worker",
                repetition: 0,
                passed: true,
                accepted: true,
                cost_usd: Some(5.00),
                planner_tokens: 1_000,
                worker_tokens: 2_000,
                dispatches: 1,
            }),
            sample_observed_run(SampleObservedRunSpec {
                profile_id: "high-planner-medium-worker",
                repetition: 0,
                passed: true,
                accepted: true,
                cost_usd: None,
                planner_tokens: 1_000,
                worker_tokens: 2_000,
                dispatches: 1,
            }),
        ];
        let at_ceiling_kpis = compute_empirical_economics_kpis(
            &manifest,
            &at_ceiling_incomplete_runs,
            &[],
            Some(&spec.budget),
        )?;
        assert!(at_ceiling_kpis.budget_violations.is_empty());
        assert_eq!(at_ceiling_kpis.budget_compliant, None);
        Ok(())
    }
}
