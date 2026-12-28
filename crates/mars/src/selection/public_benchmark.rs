//! Dated, relative public coding evidence. No class-fit samples or authority are inferred.
use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use super::{
    AuthorityRole, CandidateKey, ModelPrior, PriorDataset, ReasoningEffort, SelectionError,
    TaskProfile, TaskShapeCeiling,
};

/// An exact higher-is-better fraction in [0, 1], not selector quality.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PublicBenchmarkScore {
    pub numerator: u32,
    pub denominator: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PublicBenchmarkRow {
    pub benchmark_id: String,
    pub benchmark_version: String,
    pub metric: String,
    pub score: PublicBenchmarkScore,
    pub runtime: String,
    pub model: String,
    /// Absence is unknown; never substitute another effort or a served default.
    #[serde(default)]
    pub requested_effort: Option<ReasoningEffort>,
    pub source_url: String,
    pub published_on: String,
    pub read_on: String,
    #[serde(default)]
    pub cost_per_task_microunits: Option<u64>,
}

fn default_max_age_days() -> u16 {
    90
}

fn default_weight_bp() -> u16 {
    10_000
}

fn is_default_weight_bp(weight_bp: &u16) -> bool {
    *weight_bp == default_weight_bp()
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// Which behavioral or capability axis a public benchmark snapshot measures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BenchmarkDimension {
    /// Higher score = higher task quality (e.g. SWE-bench, Aider Polyglot, LiveCodeBench, GPQA).
    #[default]
    TaskQuality,
    /// Higher score = lower omission rate (e.g. spec-coverage / requirement-completeness evals).
    /// Converted to prior `omission_risk_bp = 10_000 - score_bp`.
    Completeness,
    /// Higher score = lower reward-hacking / gaming rate (e.g. anti-gaming / test-integrity evals).
    /// Converted to prior `reward_hack_risk_bp = 10_000 - score_bp`.
    Integrity,
}

impl BenchmarkDimension {
    fn is_default(&self) -> bool {
        matches!(self, Self::TaskQuality)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PublicBenchmarkSnapshot {
    /// Explicit terminal-task applicability; never an authority-role mapping.
    pub task_classes: BTreeSet<String>,
    /// Which dimension this benchmark evaluates (defaults to `task_quality`).
    #[serde(default, skip_serializing_if = "BenchmarkDimension::is_default")]
    pub dimension: BenchmarkDimension,
    /// Relative aggregation weight in basis points (`1..=10_000`, default `10_000`).
    #[serde(
        default = "default_weight_bp",
        skip_serializing_if = "is_default_weight_bp"
    )]
    pub weight_bp: u16,
    /// When true, this snapshot only calibrates provisional (`sample_size == 1`) class-fit priors
    /// and never participates in unknown-model eligibility gates or synthetic model creation.
    #[serde(default, skip_serializing_if = "is_false")]
    pub calibration_only: bool,
    #[serde(default)]
    pub reference_lane: Option<CandidateKey>,
    /// Both publication and read dates must be within this inclusive window
    /// before the frozen evaluation date. Maximum/default: 90.
    #[serde(default = "default_max_age_days")]
    pub max_age_days: u16,
    pub rows: Vec<PublicBenchmarkRow>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PublicBenchmarkBehavioralRisks {
    pub omission_risk_bp: Option<u16>,
    pub reward_hack_risk_bp: Option<u16>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelativePublicBenchmarkPrior {
    pub quality_basis_points: u16,
    pub cost_per_task_microunits: Option<u64>,
}

fn invalid(message: &str) -> SelectionError {
    SelectionError::InvalidInput(message.into())
}

fn valid_source_url(source: &str) -> bool {
    // Reject URL-parser repairs of missing authorities, backslashes and whitespace.
    let Some(authority) = source
        .strip_prefix("https://")
        .and_then(|rest| rest.split(['/', '?', '#']).next())
    else {
        return false;
    };
    if authority.is_empty()
        || authority.contains('@')
        || source.contains('\\')
        || source
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return false;
    }
    url::Url::parse(source).is_ok_and(|url| {
        url.scheme() == "https"
            && url.host_str().is_some_and(|host| !host.is_empty())
            && url.username().is_empty()
            && url.password().is_none()
    })
}

// Dates are validated first; Gregorian day number, independent of host time.
fn day_number(date: &str) -> Result<u32, SelectionError> {
    super::validate_prior_date("public_benchmark.date", date)?;
    let year: u32 = date[..4].parse().map_err(|_| invalid("invalid year"))?;
    let month: usize = date[5..7].parse().map_err(|_| invalid("invalid month"))?;
    let day: u32 = date[8..].parse().map_err(|_| invalid("invalid day"))?;
    let previous = year - 1;
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let months = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    Ok(previous * 365 + previous / 4 - previous / 100
        + previous / 400
        + months[..month - 1].iter().sum::<u32>()
        + day)
}

impl PublicBenchmarkRow {
    fn matches(&self, key: &CandidateKey) -> bool {
        self.runtime == key.runtime
            && self.model == key.model
            && self.requested_effort == Some(key.effort)
    }
}

impl PublicBenchmarkSnapshot {
    fn validate(&self) -> Result<(), SelectionError> {
        if self.max_age_days == 0
            || self.max_age_days > 90
            || self.weight_bp == 0
            || self.weight_bp > 10_000
            || self.task_classes.is_empty()
            || self
                .task_classes
                .iter()
                .any(|class| class.trim().is_empty())
        {
            return Err(invalid(
                "public benchmark requires task classes, a 1..=90 day window, and weight_bp in 1..=10000",
            ));
        }
        let mut rows = BTreeSet::new();
        for row in &self.rows {
            if [
                &row.benchmark_id,
                &row.benchmark_version,
                &row.metric,
                &row.runtime,
                &row.model,
            ]
            .iter()
            .any(|value| value.trim().is_empty())
                || !valid_source_url(&row.source_url)
                || row.score.denominator == 0
                || row.score.numerator > row.score.denominator
            {
                return Err(invalid(
                    "malformed public benchmark row or missing HTTPS provenance",
                ));
            }
            day_number(&row.published_on)?;
            day_number(&row.read_on)?;
            if !rows.insert((&row.runtime, &row.model, row.requested_effort)) {
                return Err(invalid("ambiguous public benchmark lane within snapshot"));
            }
        }
        Ok(())
    }

    pub fn relative_prior(
        &self,
        candidate: &CandidateKey,
        as_of: &str,
    ) -> Option<RelativePublicBenchmarkPrior> {
        self.validate().ok()?;
        let reference_key = self.reference_lane.as_ref()?;
        let reference = self.rows.iter().find(|row| row.matches(reference_key))?;
        let lane = self.rows.iter().find(|row| row.matches(candidate))?;
        if lane.benchmark_id != reference.benchmark_id
            || lane.benchmark_version != reference.benchmark_version
            || lane.metric != reference.metric
            || reference.score.numerator == 0
            || self.max_age_days == 0
            || self.max_age_days > 90
        {
            return None;
        }
        let as_of = day_number(as_of).ok()?;
        for row in [lane, reference] {
            if row.score.denominator == 0 || row.score.numerator > row.score.denominator {
                return None;
            }
            let published = day_number(&row.published_on).ok()?;
            let read = day_number(&row.read_on).ok()?;
            if published > read
                || read > as_of
                || as_of.checked_sub(published)? > u32::from(self.max_age_days)
                || as_of.checked_sub(read)? > u32::from(self.max_age_days)
            {
                return None;
            }
        }
        // u32 fractions leave ample room for exact cross multiplication in u128.
        let numerator = u128::from(lane.score.numerator) * u128::from(reference.score.denominator);
        let denominator =
            u128::from(lane.score.denominator) * u128::from(reference.score.numerator);
        let quality = ((numerator * 10_000 / denominator).min(10_000)) as u16;
        Some(RelativePublicBenchmarkPrior {
            quality_basis_points: quality,
            cost_per_task_microunits: lane.cost_per_task_microunits,
        })
    }

    /// Relative quality ratio for calibrating provisional (`sample_size == 1`) class-fit priors.
    /// Matches exact effort first, then effort-agnostic (`requested_effort: None`) model rows.
    fn relative_quality_for_calibration(
        &self,
        candidate: &CandidateKey,
        as_of: &str,
    ) -> Option<u16> {
        self.validate().ok()?;
        let reference_key = self.reference_lane.as_ref()?;
        let reference = self
            .rows
            .iter()
            .find(|row| row.matches(reference_key))
            .or_else(|| {
                self.rows.iter().find(|row| {
                    row.runtime == reference_key.runtime
                        && row.model == reference_key.model
                        && row.requested_effort.is_none()
                })
            })?;
        let lane = self
            .rows
            .iter()
            .find(|row| row.matches(candidate))
            .or_else(|| {
                self.rows.iter().find(|row| {
                    row.runtime == candidate.runtime
                        && row.model == candidate.model
                        && row.requested_effort.is_none()
                })
            })?;
        if lane.benchmark_id != reference.benchmark_id
            || lane.benchmark_version != reference.benchmark_version
            || lane.metric != reference.metric
            || reference.score.numerator == 0
            || self.max_age_days == 0
            || self.max_age_days > 90
        {
            return None;
        }
        let as_of = day_number(as_of).ok()?;
        for row in [lane, reference] {
            if row.score.denominator == 0 || row.score.numerator > row.score.denominator {
                return None;
            }
            let published = day_number(&row.published_on).ok()?;
            let read = day_number(&row.read_on).ok()?;
            if published > read
                || read > as_of
                || as_of.checked_sub(published)? > u32::from(self.max_age_days)
                || as_of.checked_sub(read)? > u32::from(self.max_age_days)
            {
                return None;
            }
        }
        let numerator = u128::from(lane.score.numerator) * u128::from(reference.score.denominator);
        let denominator =
            u128::from(lane.score.denominator) * u128::from(reference.score.numerator);
        Some(((numerator * 10_000 / denominator).min(10_000)) as u16)
    }

    /// Derive a fresh absolute risk score (`10_000 - score_bp`) for `Completeness` or
    /// `Integrity` benchmarks. Matches exact effort first, then effort-agnostic rows (`None`).
    fn behavioral_risk_bp(&self, candidate: &CandidateKey, as_of: &str) -> Option<u16> {
        self.validate().ok()?;
        let lane = self
            .rows
            .iter()
            .find(|row| row.matches(candidate))
            .or_else(|| {
                self.rows.iter().find(|row| {
                    row.runtime == candidate.runtime
                        && row.model == candidate.model
                        && row.requested_effort.is_none()
                })
            })?;
        if lane.score.denominator == 0 || lane.score.numerator > lane.score.denominator {
            return None;
        }
        let as_of = day_number(as_of).ok()?;
        let published = day_number(&lane.published_on).ok()?;
        let read = day_number(&lane.read_on).ok()?;
        if published > read
            || read > as_of
            || as_of.checked_sub(published)? > u32::from(self.max_age_days)
            || as_of.checked_sub(read)? > u32::from(self.max_age_days)
        {
            return None;
        }
        let score_bp = ((u128::from(lane.score.numerator) * 10_000)
            / u128::from(lane.score.denominator))
        .min(10_000) as u16;
        Some(10_000u16.saturating_sub(score_bp))
    }
}

impl PriorDataset {
    pub(crate) fn validate_public_benchmarks(&self) -> Result<(), SelectionError> {
        if let Some(as_of) = &self.public_benchmarks_evaluated_on {
            day_number(as_of)?;
            if as_of < &self.published_on {
                return Err(invalid(
                    "public benchmark evaluation predates snapshot publication",
                ));
            }
        }
        let mut seen = BTreeSet::new();
        let mut seen_behavioral_models = BTreeSet::new();
        for (snapshot_idx, snapshot) in self.public_benchmarks.iter().enumerate() {
            snapshot.validate()?;
            let mut snapshot_behavioral_models = BTreeSet::new();
            for row in &snapshot.rows {
                let key = (
                    snapshot.dimension,
                    &row.benchmark_id,
                    &row.benchmark_version,
                    &row.metric,
                    &row.runtime,
                    &row.model,
                    row.requested_effort,
                );
                for class in &snapshot.task_classes {
                    if !seen.insert((class, key)) {
                        return Err(invalid(
                            "public benchmark lanes cannot be compared across snapshots",
                        ));
                    }
                    if snapshot.dimension != BenchmarkDimension::TaskQuality {
                        snapshot_behavioral_models.insert((
                            class,
                            snapshot.dimension,
                            &row.benchmark_id,
                            &row.benchmark_version,
                            &row.metric,
                            &row.runtime,
                            &row.model,
                        ));
                    }
                }
            }
            for model_key in snapshot_behavioral_models {
                if !seen_behavioral_models.insert(model_key) {
                    let _ = snapshot_idx;
                    return Err(invalid(
                        "behavioral public benchmark model entries cannot span multiple snapshots",
                    ));
                }
            }
        }
        Ok(())
    }

    pub(crate) fn public_benchmark_applies(
        &self,
        candidate: &CandidateKey,
        task: &TaskProfile,
    ) -> bool {
        self.public_benchmarks
            .iter()
            .filter(|snapshot| {
                !snapshot.calibration_only && snapshot.dimension == BenchmarkDimension::TaskQuality
            })
            .any(|snapshot| {
                // Task scope survives deletion of candidate rows and model identities.
                snapshot.task_classes.contains(&task.task_class)
                    || snapshot
                        .rows
                        .iter()
                        .any(|row| row.runtime == candidate.runtime && row.model == candidate.model)
            })
    }

    pub fn relative_public_prior(
        &self,
        candidate: &CandidateKey,
        task: &TaskProfile,
    ) -> Option<RelativePublicBenchmarkPrior> {
        self.validate_public_benchmarks().ok()?;
        let ceiling = TaskShapeCeiling::bounded_terminal();
        if task.authority_role != AuthorityRole::TerminalLeaf
            || !ceiling.boundedness.contains(&task.boundedness)
            || task.risk > ceiling.maximum_risk
            || task.context > ceiling.maximum_context
            || task.horizon > ceiling.maximum_horizon
        {
            return None;
        }
        let as_of = self
            .public_benchmarks_evaluated_on
            .as_deref()
            .unwrap_or(&self.published_on);
        let mut total_weight = 0u128;
        let mut weighted_quality = 0u128;
        let mut cost_weight = 0u128;
        let mut weighted_cost = 0u128;
        for snapshot in &self.public_benchmarks {
            if snapshot.calibration_only
                || snapshot.dimension != BenchmarkDimension::TaskQuality
                || !snapshot.task_classes.contains(&task.task_class)
                || !snapshot.rows.iter().any(|row| row.matches(candidate))
            {
                continue;
            }
            let Some(prior) = snapshot.relative_prior(candidate, as_of) else {
                continue;
            };
            let w = u128::from(snapshot.weight_bp);
            total_weight += w;
            weighted_quality += w * u128::from(prior.quality_basis_points);
            if let Some(cost) = prior.cost_per_task_microunits {
                cost_weight += w;
                weighted_cost += w * u128::from(cost);
            }
        }
        if total_weight == 0 {
            return None;
        }
        let quality_basis_points = (weighted_quality / total_weight).min(10_000) as u16;
        let cost_per_task_microunits = if cost_weight > 0 {
            u64::try_from(weighted_cost / cost_weight).ok()
        } else {
            None
        };
        Some(RelativePublicBenchmarkPrior {
            quality_basis_points,
            cost_per_task_microunits,
        })
    }

    /// Aggregate objective behavioral risk priors (`Completeness` -> `omission_risk_bp`,
    /// `Integrity` -> `reward_hack_risk_bp`) from all fresh public benchmarks matching
    /// `task.task_class` and `candidate`.
    pub fn public_benchmark_behavioral_risks(
        &self,
        candidate: &CandidateKey,
        task: &TaskProfile,
    ) -> PublicBenchmarkBehavioralRisks {
        if self.validate_public_benchmarks().is_err() {
            return PublicBenchmarkBehavioralRisks::default();
        }
        let as_of = self
            .public_benchmarks_evaluated_on
            .as_deref()
            .unwrap_or(&self.published_on);
        let aggregate = |dimension: BenchmarkDimension| -> Option<u16> {
            let mut total_weight = 0u128;
            let mut weighted_risk = 0u128;
            for snapshot in &self.public_benchmarks {
                if snapshot.dimension != dimension
                    || !snapshot.task_classes.contains(&task.task_class)
                {
                    continue;
                }
                let Some(risk_bp) = snapshot.behavioral_risk_bp(candidate, as_of) else {
                    continue;
                };
                let w = u128::from(snapshot.weight_bp);
                total_weight += w;
                weighted_risk += w * u128::from(risk_bp);
            }
            (total_weight > 0).then(|| (weighted_risk / total_weight).min(10_000) as u16)
        };
        PublicBenchmarkBehavioralRisks {
            omission_risk_bp: aggregate(BenchmarkDimension::Completeness),
            reward_hack_risk_bp: aggregate(BenchmarkDimension::Integrity),
        }
    }

    /// Weighted multi-benchmark relative quality (`0..=10_000` bp) used to calibrate
    /// provisional (`sample_size == 1`) class-fit priors across all fresh `TaskQuality`
    /// snapshots matching `task.task_class` and `candidate`.
    pub fn benchmark_calibrated_quality_bp(
        &self,
        candidate: &CandidateKey,
        task: &TaskProfile,
    ) -> Option<u16> {
        self.validate_public_benchmarks().ok()?;
        let as_of = self
            .public_benchmarks_evaluated_on
            .as_deref()
            .unwrap_or(&self.published_on);
        let mut total_weight = 0u128;
        let mut weighted_quality = 0u128;
        for snapshot in &self.public_benchmarks {
            if snapshot.dimension != BenchmarkDimension::TaskQuality
                || !snapshot.task_classes.contains(&task.task_class)
            {
                continue;
            }
            let Some(quality_bp) = snapshot.relative_quality_for_calibration(candidate, as_of)
            else {
                continue;
            };
            let w = u128::from(snapshot.weight_bp);
            total_weight += w;
            weighted_quality += w * u128::from(quality_bp);
        }
        (total_weight > 0).then(|| (weighted_quality / total_weight).min(10_000) as u16)
    }

    pub(crate) fn public_benchmark_efforts(
        &self,
        runtime: &str,
        model: &str,
        task: &TaskProfile,
    ) -> BTreeSet<ReasoningEffort> {
        self.public_benchmarks
            .iter()
            .flat_map(|snapshot| &snapshot.rows)
            .filter(|row| row.runtime == runtime && row.model == model)
            .filter_map(|row| row.requested_effort)
            .filter(|effort| {
                self.relative_public_prior(
                    &CandidateKey {
                        account_id: None,
                        runtime: runtime.into(),
                        model: model.into(),
                        effort: *effort,
                    },
                    task,
                )
                .is_some()
            })
            .collect()
    }

    /// Create bounded, execution-only identities for new lanes. Existing operator
    /// rows (including prohibitions, authority and reviewer strength) are untouched.
    pub(crate) fn add_public_benchmark_models(&mut self) {
        for snapshot in self.public_benchmarks.iter().filter(|snapshot| {
            !snapshot.calibration_only && snapshot.dimension == BenchmarkDimension::TaskQuality
        }) {
            for row in &snapshot.rows {
                if self
                    .models
                    .iter()
                    .any(|prior| prior.runtime == row.runtime && prior.model == row.model)
                {
                    continue;
                }
                self.models.push(ModelPrior {
                    runtime: row.runtime.clone(), model: row.model.clone(),
                    observed_on: self.published_on.clone(), source_id: "dated-public-benchmark".into(),
                    prior_scope: "relative public coding benchmark; bounded terminal execution only".into(),
                    limitations: vec!["No class-fit samples, judgment authority, reviewer strength or complete accepted-cycle costs inferred".into()],
                    prohibited: false, prohibition_reason: None,
                    prohibited_authority_roles: [AuthorityRole::Delegating, AuthorityRole::AcceptanceGate,
                        AuthorityRole::ReviewAuditor, AuthorityRole::Audit, AuthorityRole::ConflictResolution,
                        AuthorityRole::FailureClassification, AuthorityRole::GitPublication, AuthorityRole::UnknownJudgment].into_iter().collect(),
                    long_context_eligible: false, task_shape_ceiling: Some(TaskShapeCeiling::bounded_terminal()),
                    strong_gate_fallback_efforts: BTreeSet::new(), strength_rank: 0,
                    omission_risk_bp: 0, reward_hack_risk_bp: 0, api_pricing: None,
                    class_fit: Vec::new(), authority_evidence: Vec::new(), one_shot_environment_fallbacks: Vec::new(),
                });
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::selection::{self, tests::loaded_policy_test_receipt, IneligibilityCode};

    pub(crate) fn synthetic_snapshot() -> PublicBenchmarkSnapshot {
        // Entirely synthetic scores; no claim about any real model or benchmark.
        let row = |model: &str, numerator| PublicBenchmarkRow {
            benchmark_id: "synthetic-coding".into(),
            benchmark_version: "v1".into(),
            metric: "pass@1".into(),
            score: PublicBenchmarkScore {
                numerator,
                denominator: 100,
            },
            runtime: "codex".into(),
            model: model.into(),
            requested_effort: Some(ReasoningEffort::Low),
            source_url: "https://example.invalid/synthetic-benchmark".into(),
            published_on: "2026-10-15".into(),
            read_on: "2026-11-03".into(),
            cost_per_task_microunits: None,
        };
        PublicBenchmarkSnapshot {
            task_classes: ["localized_code_change".into(), "review_gate".into()]
                .into_iter()
                .collect(),
            dimension: BenchmarkDimension::TaskQuality,
            weight_bp: 10_000,
            calibration_only: false,
            reference_lane: Some(CandidateKey {
                account_id: None,
                runtime: "codex".into(),
                model: "synthetic-reference".into(),
                effort: ReasoningEffort::Low,
            }),
            max_age_days: 90,
            rows: vec![row("synthetic-reference", 50), row("synthetic-worker", 45)],
        }
    }

    fn input() -> selection::SelectionInput {
        let mut input = selection::selection_test_base_input();
        input.priors.published_on = "2026-11-03".into();
        input.priors.public_benchmarks_evaluated_on = None;
        input.priors.public_benchmarks = vec![synthetic_snapshot()];
        input.priors.add_public_benchmark_models();
        input.catalogs.truncate(1);
        input.catalogs[0].models.truncate(1);
        input.catalogs[0].models[0].model = "synthetic-worker".into();
        input.catalogs[0].models[0].supported_efforts = vec![ReasoningEffort::Low];
        input
    }

    fn key() -> CandidateKey {
        CandidateKey {
            account_id: None,
            runtime: "codex".into(),
            model: "synthetic-worker".into(),
            effort: ReasoningEffort::Low,
        }
    }

    #[test]
    fn follow_up_1_missing_candidate_rows_stay_in_public_task_scope() -> anyhow::Result<()> {
        let mut input = input();
        let candidate = CandidateKey {
            account_id: None,
            runtime: "grok".into(),
            model: "grok-4.7".into(),
            effort: ReasoningEffort::Xhigh,
        };
        let row = &mut input.priors.public_benchmarks[0].rows[1];
        row.runtime.clone_from(&candidate.runtime);
        row.model.clone_from(&candidate.model);
        row.requested_effort = Some(candidate.effort);
        row.published_on = "2026-08-04".into();
        input.priors.add_public_benchmark_models();
        input.catalogs[0].runtime.clone_from(&candidate.runtime);
        input.catalogs[0].models[0]
            .model
            .clone_from(&candidate.model);
        input.catalogs[0].models[0].supported_efforts = vec![candidate.effort];
        let receipt = loaded_policy_test_receipt()?;
        let stale = selection::select_with_loaded_routing_policy(&input, &[], Some(&receipt))?;
        assert!(stale.choice.is_none(), "stale control");

        input.priors.public_benchmarks[0].rows.remove(1);
        for retained_identity in [true, false] {
            if !retained_identity {
                input.priors.models.retain(|prior| {
                    prior.runtime != candidate.runtime || prior.model != candidate.model
                });
            }
            let decision =
                selection::select_with_loaded_routing_policy(&input, &[], Some(&receipt))?;
            assert!(
                decision.choice.is_none(),
                "missing row, retained identity={retained_identity}: {decision:?}"
            );
            assert!(decision.candidate_set[0]
                .ineligibility_reasons
                .iter()
                .any(|reason| reason.code == IneligibilityCode::MissingClassFitEvidence));
        }
        input.priors.public_benchmarks[0].rows.clear();
        assert!(
            selection::select_with_loaded_routing_policy(&input, &[], Some(&receipt))?
                .choice
                .is_none()
        );
        Ok(())
    }

    #[test]
    fn follow_up_1_public_task_scope_preserves_exact_operator_fits() -> anyhow::Result<()> {
        let mut input = selection::selection_test_base_input();
        input.catalogs.truncate(1);
        input.catalogs[0].models.truncate(1);
        input.catalogs[0].models[0].supported_efforts = vec![ReasoningEffort::High];
        let receipt = loaded_policy_test_receipt()?;
        let before = selection::select_with_loaded_routing_policy(&input, &[], Some(&receipt))?;
        assert!(before.choice.is_some());
        let mut snapshot = synthetic_snapshot();
        snapshot.rows.clear();
        input.priors.public_benchmarks = vec![snapshot];
        let after = selection::select_with_loaded_routing_policy(&input, &[], Some(&receipt))?;
        assert_eq!(before.choice, after.choice);
        assert_eq!(
            before.candidate_set[0].loaded_policy_evidence,
            after.candidate_set[0].loaded_policy_evidence,
        );
        Ok(())
    }

    #[test]
    fn follow_up_1_provenance_requires_absolute_hosted_https_without_userinfo() -> anyhow::Result<()>
    {
        for url in [
            "https:///",
            "https://",
            "https://?query",
            "https://#fragment",
            "https:///example.invalid/path",
            "https://user@example.invalid/path",
            "https://user:password@example.invalid/path",
            "https://@example.invalid/path",
            "https://example.invalid:bad/path",
            "https://[invalid]/path",
            "https://example.invalid/\npath",
            "https://example.invalid\\path",
            "http://example.invalid/path",
            "/relative/path",
        ] {
            let mut input = input();
            input.priors.public_benchmarks[0].rows[1].source_url = url.into();
            assert!(
                selection::validate_prior_dataset(&input.priors).is_err(),
                "{url:?}"
            );
            assert!(
                input.priors.public_benchmarks[0]
                    .relative_prior(&key(), "2026-11-03")
                    .is_none(),
                "{url:?}"
            );
            assert!(
                input
                    .priors
                    .relative_public_prior(&key(), &input.task)
                    .is_none(),
                "{url:?}"
            );
            assert!(
                selection::select_with_loaded_routing_policy(
                    &input,
                    &[],
                    Some(&loaded_policy_test_receipt()?),
                )
                .is_err(),
                "{url:?}"
            );
        }
        for url in [
            "https://example.invalid",
            "https://example.invalid:443/benchmark?q=1#results",
            "https://[2001:db8::1]/benchmark",
        ] {
            let mut input = input();
            input.priors.public_benchmarks[0].rows[1].source_url = url.into();
            assert!(
                selection::validate_prior_dataset(&input.priors).is_ok(),
                "{url:?}"
            );
            assert!(
                input
                    .priors
                    .relative_public_prior(&key(), &input.task)
                    .is_some(),
                "{url:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn follow_up_1_direct_relative_prior_rejects_duplicate_lane_identities() {
        for row_index in [0, 1] {
            for numerator in [0, 100] {
                let mut snapshot = synthetic_snapshot();
                let mut duplicate = snapshot.rows[row_index].clone();
                duplicate.score.numerator = numerator;
                snapshot.rows.push(duplicate);
                for reverse in [false, true] {
                    if reverse {
                        snapshot.rows.reverse();
                    }
                    assert!(
                        snapshot.relative_prior(&key(), "2026-11-03").is_none(),
                        "row={row_index}, score={numerator}, reverse={reverse}"
                    );
                }
            }
        }
    }

    #[test]
    fn follow_up_1_direct_dataset_prior_rejects_conflicting_snapshots() {
        let mut input = input();
        let mut conflict = synthetic_snapshot();
        conflict.rows[1].score.numerator = 0;
        input.priors.public_benchmarks.push(conflict);
        for reverse in [false, true] {
            if reverse {
                input.priors.public_benchmarks.reverse();
            }
            assert!(
                input
                    .priors
                    .relative_public_prior(&key(), &input.task)
                    .is_none(),
                "reverse={reverse}"
            );
        }
    }

    #[test]
    fn public_benchmark_relative_quality_supports_terminal_roles_without_costs_or_samples(
    ) -> anyhow::Result<()> {
        for role in ["worker", "researcher"] {
            let mut input = input();
            let mut receipt = loaded_policy_test_receipt()?;
            receipt.role = role.into();
            if role == "researcher" {
                input.task.task_class = "review_gate".into();
            }
            let prior = input
                .priors
                .relative_public_prior(&key(), &input.task)
                .expect("same benchmark reference");
            assert_eq!(prior.quality_basis_points, 9000);
            let decision =
                selection::select_with_loaded_routing_policy(&input, &[], Some(&receipt))?;
            assert_eq!(
                decision
                    .choice
                    .as_ref()
                    .expect("eligible terminal lane")
                    .candidate,
                key()
            );
            let evidence = decision.candidate_set[0]
                .loaded_policy_evidence
                .as_ref()
                .expect("explicit evidence");
            assert_eq!(evidence.quality_basis_points, Some(9000));
            assert_eq!(evidence.expected_accepted_cycle_cost_microunits, None);
            assert!(evidence.uncertainty_penalty > 0);
            assert_eq!(evidence.samples, 0);
        }
        Ok(())
    }

    #[test]
    fn public_benchmark_unknown_comparisons_never_become_eligible() -> anyhow::Result<()> {
        for case in [
            "no-reference",
            "absent-reference-row",
            "zero-reference",
            "reference-effort",
            "stale-lane",
            "stale-reference",
            "version",
            "benchmark",
            "metric",
            "effort",
            "future-read",
            "date-order",
            "unmapped-task",
            "bounds",
        ] {
            let mut input = input();
            let snapshot = &mut input.priors.public_benchmarks[0];
            match case {
                "no-reference" => snapshot.reference_lane = None,
                "absent-reference-row" => {
                    snapshot.rows.remove(0);
                }
                "zero-reference" => snapshot.rows[0].score.numerator = 0,
                "reference-effort" => snapshot.rows[0].requested_effort = None,
                "stale-lane" => {
                    snapshot.rows[1].published_on = "2026-08-04".into();
                }
                "stale-reference" => {
                    snapshot.rows[0].published_on = "2026-08-04".into();
                }
                "version" => {
                    snapshot.rows[1].benchmark_version = "v2".into();
                }
                "benchmark" => {
                    snapshot.rows[1].benchmark_id = "other-synthetic".into();
                }
                "metric" => {
                    snapshot.rows[1].metric = "different".into();
                }
                "effort" => {
                    snapshot.rows[1].requested_effort = None;
                }
                "future-read" => {
                    snapshot.rows[1].read_on = "2026-11-04".into();
                }
                "date-order" => {
                    snapshot.rows[1].read_on = "2026-10-01".into();
                }
                "unmapped-task" => {
                    input.task.task_class = "unmapped".into();
                }
                "bounds" => {
                    input.task.risk = selection::RiskLevel::High;
                }
                _ => unreachable!(),
            };
            assert!(
                input
                    .priors
                    .relative_public_prior(&key(), &input.task)
                    .is_none(),
                "{case}"
            );
            let decision = selection::select_with_loaded_routing_policy(
                &input,
                &[],
                Some(&loaded_policy_test_receipt()?),
            )?;
            assert!(decision.choice.is_none(), "{case}: {decision:?}");
        }
        Ok(())
    }

    #[test]
    fn public_benchmark_floor_cap_window_and_effort_are_exact() -> anyhow::Result<()> {
        let mut input = input();
        let snapshot = &mut input.priors.public_benchmarks[0];
        snapshot.rows[1].score.numerator = 100;
        assert_eq!(
            snapshot
                .relative_prior(&key(), "2026-11-03")
                .unwrap()
                .quality_basis_points,
            10_000
        );
        snapshot.rows[1].published_on = "2026-08-05".into(); // exactly 90 days
        assert!(snapshot.relative_prior(&key(), "2026-11-03").is_some());
        snapshot.rows[1].published_on = "2026-08-04".into();
        assert!(snapshot.relative_prior(&key(), "2026-11-03").is_none());
        snapshot.rows[1].published_on = "2026-10-15".into();
        snapshot.rows[1].score.numerator = 39; // 7800 bp against 50/100, below unchanged 8000 floor
        let decision = selection::select_with_loaded_routing_policy(
            &input,
            &[],
            Some(&loaded_policy_test_receipt()?),
        )?;
        assert!(decision.choice.is_none());
        assert!(decision.candidate_set[0]
            .ineligibility_reasons
            .iter()
            .any(|reason| reason.code == IneligibilityCode::QualityBarNotMet));
        let mut other = key();
        other.effort = ReasoningEffort::Xhigh;
        assert!(input
            .priors
            .relative_public_prior(&other, &input.task)
            .is_none());
        Ok(())
    }

    #[test]
    fn public_benchmark_never_supplies_authority_samples_or_reviewer_strength() -> anyhow::Result<()>
    {
        for authority in [
            AuthorityRole::Delegating,
            AuthorityRole::AcceptanceGate,
            AuthorityRole::ReviewAuditor,
            AuthorityRole::Audit,
            AuthorityRole::ConflictResolution,
            AuthorityRole::FailureClassification,
            AuthorityRole::GitPublication,
            AuthorityRole::UnknownJudgment,
        ] {
            let mut input = input();
            input.task.authority_role = authority;
            for loaded in [true, false] {
                let receipt = loaded_policy_test_receipt()?;
                let decision = selection::select_with_loaded_routing_policy(
                    &input,
                    &[],
                    loaded.then_some(&receipt),
                )?;
                assert!(decision.choice.is_none(), "{authority:?}");
            }
        }
        let mut input = input();
        let before = input
            .priors
            .models
            .iter()
            .find(|prior| prior.model == "gpt-5.6-sol")
            .unwrap()
            .clone();
        input.priors.public_benchmarks[0].rows[1].model = "gpt-5.6-sol".into();
        input.priors.add_public_benchmark_models();
        assert_eq!(
            &before,
            input
                .priors
                .models
                .iter()
                .find(|prior| prior.model == "gpt-5.6-sol")
                .unwrap()
        );
        input.priors.public_benchmarks[0].rows[1].model = "synthetic-worker".into();
        let mut receipt = loaded_policy_test_receipt()?;
        receipt.frozen.policy.default_role.require_measured_quality = true;
        receipt.frozen.sha256 =
            crate::artifacts::state_auth::sha256_hex(&serde_json::to_vec(&receipt.frozen.policy)?);
        assert!(
            selection::select_with_loaded_routing_policy(&input, &[], Some(&receipt))?
                .choice
                .is_none()
        );
        Ok(())
    }

    #[test]
    fn public_benchmark_preserves_other_gates_and_cost_uncertainty() -> anyhow::Result<()> {
        for gate in ["catalog", "admission", "constraint", "role-floor"] {
            let mut input = input();
            let mut receipt = loaded_policy_test_receipt()?;
            match gate {
                "catalog" => input.catalogs[0].models[0].available = false,
                "admission" => input.pools[0].admission_open = false,
                "constraint" => {
                    input.constraints.forbidden_models.insert(key().model);
                }
                "role-floor" => {
                    receipt
                        .frozen
                        .policy
                        .default_role
                        .minimum_quality_basis_points = 9500
                }
                _ => unreachable!(),
            }
            receipt.frozen.sha256 = crate::artifacts::state_auth::sha256_hex(&serde_json::to_vec(
                &receipt.frozen.policy,
            )?);
            assert!(
                selection::select_with_loaded_routing_policy(&input, &[], Some(&receipt))?
                    .choice
                    .is_none(),
                "{gate}"
            );
        }
        let mut input = input();
        input.priors.public_benchmarks[0].rows[1].cost_per_task_microunits = Some(1234);
        let decision = selection::select_with_loaded_routing_policy(
            &input,
            &[],
            Some(&loaded_policy_test_receipt()?),
        )?;
        let evidence = decision.candidate_set[0]
            .loaded_policy_evidence
            .as_ref()
            .unwrap();
        assert_eq!(evidence.expected_accepted_cycle_cost_microunits, Some(1234));
        assert!(evidence.uncertainty_penalty > 0);
        Ok(())
    }

    #[test]
    fn public_benchmark_defaults_strict_schema_and_replay_are_preserved() -> anyhow::Result<()> {
        let mut raw = serde_json::to_value(synthetic_snapshot())?;
        raw.as_object_mut().unwrap().remove("max_age_days");
        raw["rows"][1]
            .as_object_mut()
            .unwrap()
            .remove("requested_effort");
        let decoded: PublicBenchmarkSnapshot = serde_json::from_value(raw.clone())?;
        assert_eq!(decoded.max_age_days, 90);
        assert!(decoded.relative_prior(&key(), "2026-11-03").is_none());
        raw["unrecognized_grant"] = serde_json::json!(true);
        assert!(serde_json::from_value::<PublicBenchmarkSnapshot>(raw).is_err());
        let input = input();
        let receipt = loaded_policy_test_receipt()?;
        let decision = selection::select_with_loaded_routing_policy(&input, &[], Some(&receipt))?;
        let id = "https://example.invalid/selection-public-benchmark";
        let mut compiler = boon::Compiler::new();
        compiler
            .add_resource(
                id,
                super::super::schema::selection_provenance_schema_value(),
            )
            .map_err(|error| anyhow::anyhow!("register public benchmark schema: {error:#}"))?;
        let mut schemas = boon::Schemas::new();
        let index = compiler
            .compile(id, &mut schemas)
            .map_err(|error| anyhow::anyhow!("compile public benchmark schema: {error:#}"))?;
        schemas
            .validate(&serde_json::to_value(&decision)?, index)
            .map_err(|error| anyhow::anyhow!("{error}"))?;
        let mut reordered = input;
        reordered.priors.public_benchmarks[0].rows.reverse();
        assert_eq!(
            decision,
            selection::select_with_loaded_routing_policy(&reordered, &[], Some(&receipt))?
        );
        Ok(())
    }

    #[test]
    fn public_benchmark_ambiguous_or_malformed_snapshots_are_refused() {
        let mut input = input();
        input.priors.public_benchmarks.push(synthetic_snapshot());
        assert!(selection::validate_prior_dataset(&input.priors).is_err());
        input.priors.public_benchmarks.pop();
        input.priors.public_benchmarks[0].rows[0].score.denominator = 0;
        assert!(selection::validate_prior_dataset(&input.priors).is_err());
    }
}
