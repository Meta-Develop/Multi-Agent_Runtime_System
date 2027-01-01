use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet},
};

use crate::objective_profile::ObjectiveProfile as RoutingObjectiveProfile;
use serde::Serialize;

use crate::optimizer::quota_pools::{ConsumptionSource, ExhaustionBehavior, PoolKind, ResetWindow};

use super::types::*;

const BUILT_IN_PRIORS: &str = include_str!("data/priors-baseline.json");
const PRIOR_DATASET_SCHEMA_VERSION: u32 = 2;
const SELECTOR_CALIBRATION_VERSION: u32 = 3;
const SELECTION_SCHEMA_VERSION: u32 = 4;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SelectionError {
    #[error("invalid selection input: {0}")]
    InvalidInput(String),
    #[error("selector data could not be decoded: {0}")]
    Data(String),
    #[error("selector input could not be normalized: {0}")]
    Serialization(String),
}

#[cfg(test)]
fn built_in_priors_json() -> &'static str {
    include_str!("../../tests/fixtures/model-data/priors-fixture.json")
}

#[cfg(not(test))]
fn built_in_priors_json() -> &'static str {
    BUILT_IN_PRIORS
}

pub fn built_in_prior_dataset() -> Result<PriorDataset, SelectionError> {
    serde_json::from_str(built_in_priors_json())
        .map_err(|error| SelectionError::Data(error.to_string()))
}

/// Parses the shipped baseline directly so tests can guard the real JSON.
#[cfg(test)]
pub(crate) fn production_built_in_prior_dataset() -> Result<PriorDataset, SelectionError> {
    serde_json::from_str(BUILT_IN_PRIORS).map_err(|error| SelectionError::Data(error.to_string()))
}

fn observed_accepted_task_cost(input: &SelectionInput, candidate: &CandidateKey) -> Option<u64> {
    let context = input.signals.accepted_task_cost_context.as_ref()?;
    let mut matches = input
        .signals
        .accepted_task_cost_observations
        .iter()
        .filter(|observation| {
            observation.lane.candidate == *candidate
                && observation.lane.task == input.task
                && observation.lane.role == context.role
                && observation.lane.assignment_shape_identity == context.assignment_shape_identity
        });
    let observed = matches.next()?;
    // Ambiguous observations cannot establish one complete cohort.
    matches
        .next()
        .is_none()
        .then_some(observed.cost_per_accepted_task_microunits)
}

/// Operator declarations can narrow bundled bounds. Wider qualification needs
/// a separately reviewed update of the bundled capability evidence.
pub fn effective_task_shape_ceiling(
    runtime: &str,
    model: &str,
    declared: Option<&TaskShapeCeiling>,
) -> Result<TaskShapeCeiling, SelectionError> {
    let bundled = built_in_prior_dataset()?
        .models
        .into_iter()
        .find(|prior| prior.runtime == runtime && prior.model == model)
        .and_then(|prior| prior.task_shape_ceiling);
    Ok(match (declared, bundled) {
        (Some(declared), Some(bundled)) => declared.intersect(&bundled),
        (Some(declared), None) => declared.clone(),
        (None, Some(bundled)) => bundled,
        (None, None) => TaskShapeCeiling::bounded_terminal(),
    })
}

impl PriorDataset {
    /// With no dated baseline, retain the live advertisement as the upper
    /// bound. Authority and measured-quality gates are evaluated separately.
    pub(crate) fn constrain_unpriored_model(
        &self,
        runtime: &str,
        model: &str,
        capabilities: &mut CandidateCapabilities,
    ) -> Result<(), SelectionError> {
        if self.models.is_empty() {
            let bundled = built_in_prior_dataset()?;
            #[cfg(not(test))]
            let baseline_empty = bundled.models.is_empty();
            // Unrelated fixture rows must not mask the shipped cold start.
            #[cfg(test)]
            let baseline_empty = production_built_in_prior_dataset()?.models.is_empty();
            if baseline_empty
                && !bundled
                    .models
                    .iter()
                    .any(|prior| prior.runtime == runtime && prior.model == model)
            {
                return Ok(());
            }
        }
        effective_task_shape_ceiling(runtime, model, None)?.constrain(capabilities);
        Ok(())
    }
}

fn validate_task_shape_ceiling(ceiling: &TaskShapeCeiling) -> Result<(), SelectionError> {
    if ceiling.boundedness.contains(&Boundedness::Unknown)
        || ceiling.maximum_risk == RiskLevel::Unknown
        || ceiling.maximum_context == ContextSize::Unknown
        || ceiling.maximum_horizon == TaskHorizon::Unknown
    {
        return invalid("task_shape_ceiling must contain only known task bounds");
    }
    Ok(())
}

/// Validate an operator-provided prior snapshot before it can enter a run.
/// The selector validates the same fields again on each normalized decision.
pub fn validate_prior_dataset(priors: &PriorDataset) -> Result<(), SelectionError> {
    validate_identifier("priors.dataset_id", &priors.dataset_id)?;
    validate_identifier("priors.revision", &priors.revision)?;
    validate_calendar_date("priors.published_on", &priors.published_on)?;
    priors.validate_public_benchmarks()?;
    if priors.schema_version != PRIOR_DATASET_SCHEMA_VERSION {
        return invalid("operator prior dataset has an unsupported schema version");
    }
    if duplicate_semantic_key(&priors.models, |prior| {
        (prior.runtime.clone(), prior.model.clone())
    }) {
        return invalid("prior dataset contains a duplicate runtime/model entry");
    }
    if duplicate_semantic_key(&priors.objective_profiles, |profile| {
        (profile.name.clone(), profile.version)
    }) {
        return invalid("prior dataset contains a duplicate selector calibration name/version");
    }
    for profile in &priors.objective_profiles {
        validate_identifier("objective_profile.name", &profile.name)?;
        if profile.version != SELECTOR_CALIBRATION_VERSION {
            return invalid("operator prior dataset has an incompatible calibration version");
        }
        validate_calendar_date("objective_profile.effective_date", &profile.effective_date)?;
        if profile.minimum_quality_basis_points > 10_000
            || profile.minimum_class_fit_samples == 0
            || profile.minimum_authority_samples == 0
        {
            return invalid("operator prior dataset has invalid calibration evidence floors");
        }
    }
    for prior in &priors.models {
        if let Some(ceiling) = &prior.task_shape_ceiling {
            validate_task_shape_ceiling(ceiling)?;
        }
        validate_identifier("prior.runtime", &prior.runtime)?;
        validate_identifier("prior.model", &prior.model)?;
        validate_calendar_date("prior.observed_on", &prior.observed_on)?;
        validate_identifier("prior.source_id", &prior.source_id)?;
        validate_identifier("prior.prior_scope", &prior.prior_scope)?;
        if let Some(reason) = &prior.prohibition_reason {
            validate_identifier("prior.prohibition_reason", reason)?;
        }
        if prior.omission_risk_bp > 10_000 || prior.reward_hack_risk_bp > 10_000 {
            return invalid("operator prior behavioral risk basis points exceed 10000");
        }
        if duplicate_semantic_key(&prior.class_fit, |fit| (fit.task_class.clone(), fit.effort))
            || duplicate_semantic_key(&prior.authority_evidence, |evidence| {
                (evidence.task_class.clone(), evidence.role, evidence.effort)
            })
            || duplicate_semantic_key(&prior.one_shot_environment_fallbacks, |fallback| {
                fallback.rejection_code.clone()
            })
        {
            return invalid("operator prior dataset has duplicate model evidence keys");
        }
        for fit in &prior.class_fit {
            validate_identifier("class_fit.task_class", &fit.task_class)?;
            if fit.quality_basis_points > 10_000 || fit.sample_size == 0 {
                return invalid("operator class-fit prior has invalid quality or sample size");
            }
        }
        for evidence in &prior.authority_evidence {
            validate_identifier("authority_evidence.task_class", &evidence.task_class)?;
            if evidence.quality_basis_points > 10_000 || evidence.sample_size == 0 {
                return invalid("operator authority prior has invalid quality or sample size");
            }
        }
        for fallback in &prior.one_shot_environment_fallbacks {
            validate_identifier(
                "environment_fallback.rejection_code",
                &fallback.rejection_code,
            )?;
            validate_identifier(
                "environment_fallback.target_runtime",
                &fallback.target_runtime,
            )?;
            validate_identifier("environment_fallback.target_model", &fallback.target_model)?;
        }
    }
    Ok(())
}

pub fn validate_prior_date(name: &str, date: &str) -> Result<(), SelectionError> {
    validate_calendar_date(name, date)
}

/// Dated catalog/evidence eligibility for `model` under `authority`.
///
/// Unknown slugs return [`MeasuredAuthorityEligibility::NoDatedEvidence`] so a
/// static capability tier can still be used as fallback. Measured ineligibility
/// must fail closed and cannot be overridden by that table.
pub fn measured_authority_eligibility(
    model: &str,
    authority: AuthorityRole,
) -> Result<MeasuredAuthorityEligibility, SelectionError> {
    Ok(built_in_prior_dataset()?.measured_authority_eligibility(model, authority))
}

pub fn select(input: &SelectionInput) -> Result<SelectionProvenance, SelectionError> {
    select_with_switch_cost_estimates(input, &[])
}

/// Select with candidate-keyed evidence produced by the optimizer's canonical
/// switch-cost model. Missing switch entries retain the optimizer's canonical
/// cold-start estimate, including its inferred provenance and uncertainty. A
/// switching arm charges the more conservative of that estimate and the
/// resolved-profile prior; continue remains zero.
pub fn select_with_switch_cost_estimates(
    input: &SelectionInput,
    switch_cost_evidence: &[CandidateSwitchCostEvidence],
) -> Result<SelectionProvenance, SelectionError> {
    select_with_loaded_routing_policy(input, switch_cost_evidence, None)
}

pub fn select_with_loaded_routing_policy(
    input: &SelectionInput,
    switch_cost_evidence: &[CandidateSwitchCostEvidence],
    routing_policy: Option<&super::routing_policy::RoutingPolicyReceipt>,
) -> Result<SelectionProvenance, SelectionError> {
    if let Some(receipt) = routing_policy {
        receipt
            .frozen
            .policy
            .validate()
            .map_err(|error| SelectionError::InvalidInput(error.to_string()))?;
        let policy_digest = crate::artifacts::state_auth::sha256_hex(
            &serde_json::to_vec(&receipt.frozen.policy)
                .map_err(|error| SelectionError::Serialization(error.to_string()))?,
        );
        if policy_digest != receipt.frozen.sha256 {
            return invalid("routing policy digest changed");
        }
        super::routing_policy::evaluate_task_grain(&receipt.features, &receipt.frozen.policy.tree)
            .map_err(|error| SelectionError::InvalidInput(error.to_string()))?;
    }
    validate_retry_history_bounds(&input.signals)?;
    let mut normalized = input.clone();
    normalize_input(&mut normalized);
    validate_input(&normalized)?;
    // Record the enforced bounds in replay input after rejecting malformed raw
    // capabilities. A replay cannot widen a previously intersected catalog.
    for catalog in &mut normalized.catalogs {
        for model in &mut catalog.models {
            let declared = normalized
                .priors
                .models
                .iter()
                .find(|prior| prior.runtime == catalog.runtime && prior.model == model.model);
            if let Some(prior) = declared {
                effective_task_shape_ceiling(
                    &catalog.runtime,
                    &model.model,
                    prior.task_shape_ceiling.as_ref(),
                )?
                .constrain(&mut model.capabilities);
            } else {
                normalized.priors.constrain_unpriored_model(
                    &catalog.runtime,
                    &model.model,
                    &mut model.capabilities,
                )?;
            }
        }
    }
    let mut normalized_switch_cost_evidence = switch_cost_evidence.to_vec();
    normalized_switch_cost_evidence.sort_by(|left, right| left.candidate.cmp(&right.candidate));
    validate_switch_cost_evidence(&normalized, &normalized_switch_cost_evidence)?;

    let calibration = normalized
        .priors
        .objective_profiles
        .iter()
        .find(|profile| {
            profile.name == normalized.objective_profile.name
                && profile.version == normalized.objective_profile.version
        })
        .ok_or_else(|| {
            SelectionError::InvalidInput(format!(
                "selector calibration '{}@{}' is absent from dataset '{}@{}'",
                normalized.objective_profile.name,
                normalized.objective_profile.version,
                normalized.priors.dataset_id,
                normalized.priors.revision
            ))
        })?;
    let input_digests = input_digests(&normalized, &normalized_switch_cost_evidence)?;
    let profile_digest = digest(calibration)?;
    if normalized
        .objective_profile
        .expected_digest
        .as_ref()
        .is_some_and(|expected| expected != &profile_digest.value)
    {
        return Err(SelectionError::InvalidInput(format!(
            "selector calibration digest did not match calibration '{}@{}'",
            calibration.name, calibration.version
        )));
    }

    let mut candidate_set = Vec::new();
    for catalog in &normalized.catalogs {
        for account_id in candidate_accounts(&normalized, &catalog.runtime) {
            for model in &catalog.models {
                for effort in &model.supported_efforts {
                    let candidate = CandidateKey {
                        runtime: catalog.runtime.clone(),
                        account_id: account_id.clone(),
                        model: model.model.clone(),
                        effort: *effort,
                    };
                    candidate_set.push(evaluate_candidate(
                        &normalized,
                        calibration,
                        catalog,
                        model,
                        candidate,
                        &normalized_switch_cost_evidence,
                        routing_policy,
                    )?);
                }
            }
        }
    }
    candidate_set.sort_by(|left, right| left.candidate.cmp(&right.candidate));

    let catalogs_digest = &input_digests.catalogs.value;
    let mut triggers = selection_triggers(&normalized, catalogs_digest);
    let quota_source = quota_source_pool(&normalized)?;
    let quota_exhausted = quota_source.is_some_and(RuntimePoolState::source_unavailable);
    if quota_exhausted {
        triggers.push(SelectionTrigger::QuotaExhaustion);
        triggers.sort();
        triggers.dedup();
    }
    let mut debug_override = None;
    let mut environment_fallback = None;
    let mut choice = None;
    let decision_reason;

    if quota_source.is_some_and(|pool| {
        pool.source_unavailable()
            && pool.exhaustion_behavior == Some(ExhaustionBehavior::FailClosed)
    }) {
        if let Some(request) = &normalized.debug_override {
            debug_override = Some(DebugOverrideProvenance {
                request: request.clone(),
                disposition: DebugOverrideDisposition::Rejected,
                reason: "debug override cannot bypass configured quota fail-closed behavior"
                    .to_string(),
            });
        }
        decision_reason = if quota_source.is_some_and(|pool| pool.exhausted) {
            "configured source quota pool is exhausted and requires fail-closed refusal"
        } else {
            "configured source quota pool is closed by an operator limit and requires fail-closed refusal"
        }
        .to_string();
    } else if let Some(request) = &normalized.debug_override {
        let evaluation = candidate_set
            .iter()
            .find(|evaluation| evaluation.candidate == request.candidate);
        let applied = normalized.constraints.allow_debug_override
            && evaluation.is_some_and(|evaluation| evaluation.eligible);
        debug_override = Some(DebugOverrideProvenance {
            request: request.clone(),
            disposition: if applied {
                DebugOverrideDisposition::Applied
            } else {
                DebugOverrideDisposition::Rejected
            },
            reason: if !normalized.constraints.allow_debug_override {
                "operator constraints disable debug overrides".to_string()
            } else if evaluation.is_none() {
                "debug override is absent from the runtime-advertised candidate set".to_string()
            } else {
                "debug override failed one or more hard eligibility gates".to_string()
            },
        });
        if applied {
            let evaluation = evaluation.ok_or_else(|| {
                SelectionError::InvalidInput(
                    "eligible debug override disappeared during selection".to_string(),
                )
            })?;
            choice = Some(selected_choice(evaluation, ChoiceReason::DebugOverride)?);
            decision_reason =
                "eligible provenance-recorded debug override selected after all hard gates"
                    .to_string();
        } else {
            decision_reason =
                "debug override rejected; automatic fallback is forbidden for an explicit override"
                    .to_string();
        }
    } else if let Some((selected, transition)) =
        environment_fallback_choice(&normalized, &candidate_set, routing_policy.is_some())?
    {
        triggers.push(SelectionTrigger::EnvironmentFallback);
        triggers.sort();
        triggers.dedup();
        choice = Some(selected);
        environment_fallback = Some(transition);
        decision_reason =
            "one-shot data-declared environment fallback selected after an evidenced native rejection"
                .to_string();
    } else if let Some(mut selected) = if routing_policy.is_some() {
        candidate_set
            .iter()
            .filter(|candidate| {
                candidate.eligible
                    && !is_superseded_by_higher_same_model_effort(
                        &normalized,
                        &candidate_set,
                        candidate,
                    )
            })
            .min_by(|left, right| candidate_score_order(&normalized, left, right))
            .map(|candidate| selected_choice(candidate, ChoiceReason::LoadedRoutingPolicy))
            .transpose()?
    } else {
        automatic_choice(&normalized, &candidate_set)?
    } {
        if quota_source.is_some_and(|pool| {
            pool.source_unavailable()
                && pool.exhaustion_behavior == Some(ExhaustionBehavior::Degrade)
        }) {
            selected.reason = ChoiceReason::AuthorizedQuotaDegrade;
        }
        decision_reason = match selected.reason {
            ChoiceReason::LoadedRoutingPolicy =>
                "selected supported account-catalog candidate by frozen routing policy; absent quality/cost evidence remains explicitly unknown".to_string(),
            ChoiceReason::StrongestNoEvidenceJudgmentFallback =>
                "no comparable exact judgment evidence was eligible; selected the strongest data-declared xhigh gate fallback"
                    .to_string(),
            ChoiceReason::AuthorizedQuotaDegrade if quota_source.is_some_and(|pool| !pool.exhausted) =>
                "source quota pool is closed by an operator limit; selected the lowest-cost independently eligible operator-authorized alternative"
                    .to_string(),
            ChoiceReason::AuthorizedQuotaDegrade =>
                "source quota pool is exhausted; selected the lowest-cost independently eligible operator-authorized alternative"
                    .to_string(),
            ChoiceReason::LowestLegacyBaselinePlusCostProxyAdjustments =>
                "selected the eligible runtime/model/effort candidate with the lowest legacy baseline plus explicit retry/rework and human-review cost-proxy adjustments"
                    .to_string(),
            _ =>
                "selected the eligible runtime/model/effort candidate with the lowest expected total cost per accepted task"
                    .to_string(),
        };
        choice = Some(selected);
    } else {
        decision_reason = if normalized
            .task
            .authority_role
            .requires_exact_judgment_evidence()
        {
            "no candidate satisfied fail-closed judgment authority and class-fit requirements"
                .to_string()
        } else {
            "no candidate satisfied runtime catalog, operator, task-fit, evidence, and pool gates"
                .to_string()
        };
    }

    let runner_up_scores = runner_ups(&normalized, &candidate_set, choice.as_ref())?;
    let status = if choice.is_some() {
        DecisionStatus::Selected
    } else {
        DecisionStatus::FailClosed
    };
    let catalog_revisions = normalized
        .catalogs
        .iter()
        .map(|catalog| CatalogRevisionProvenance {
            runtime: catalog.runtime.clone(),
            revision: catalog.revision.clone(),
            advertised_at: catalog.advertised_at.clone(),
        })
        .collect();
    let quota = quota_decision_provenance(&normalized, &candidate_set, choice.as_ref())?;

    Ok(SelectionProvenance {
        routing_policy: routing_policy.cloned(),
        schema_version: SELECTION_SCHEMA_VERSION,
        status,
        normalized_input: normalized.clone(),
        normalized_task: normalized.task,
        input_digests,
        provided_switch_cost_evidence: normalized_switch_cost_evidence,
        objective_profile: SelectorCalibrationProvenance {
            dataset_id: normalized.priors.dataset_id,
            dataset_revision: normalized.priors.revision,
            dataset_published_on: normalized.priors.published_on,
            profile_name: calibration.name.clone(),
            profile_version: calibration.version,
            profile_effective_date: calibration.effective_date.clone(),
            profile_digest,
        },
        resolved_objective_profile: normalized.resolved_objective_profile.clone(),
        catalog_revisions,
        runtime_operations: normalized.pools,
        triggers,
        candidate_set,
        choice,
        runner_up_scores,
        decision_reason,
        debug_override,
        environment_fallback,
        quota,
        outcome_history: None,
        operator_prior_data: None,
    })
}

fn normalize_input(input: &mut SelectionInput) {
    input
        .catalogs
        .sort_by(|left, right| left.runtime.cmp(&right.runtime));
    for catalog in &mut input.catalogs {
        catalog
            .models
            .sort_by(|left, right| left.model.cmp(&right.model));
        for model in &mut catalog.models {
            // Runtime effort advertisements are set-valued capabilities. Canonicalizing repeated
            // tokens here keeps equivalent catalogs replay- and digest-identical.
            model.supported_efforts.sort();
            model.supported_efforts.dedup();
        }
    }
    input.pools.sort_by(|left, right| {
        (
            &left.runtime,
            effective_account_id(left),
            left.quota_group.as_deref(),
        )
            .cmp(&(
                &right.runtime,
                effective_account_id(right),
                right.quota_group.as_deref(),
            ))
    });
    for pool in &mut input.pools {
        pool.authorized_alternatives.sort();
        pool.authorized_alternatives.dedup();
    }
    input
        .priors
        .objective_profiles
        .sort_by(|left, right| (&left.name, left.version).cmp(&(&right.name, right.version)));
    input
        .priors
        .models
        .sort_by(|left, right| (&left.runtime, &left.model).cmp(&(&right.runtime, &right.model)));
    for prior in &mut input.priors.models {
        prior.class_fit.sort_by(|left, right| {
            (&left.task_class, left.effort).cmp(&(&right.task_class, right.effort))
        });
        prior.authority_evidence.sort_by(|left, right| {
            (&left.task_class, left.role, left.effort).cmp(&(
                &right.task_class,
                right.role,
                right.effort,
            ))
        });
        prior.one_shot_environment_fallbacks.sort_by(|left, right| {
            (
                &left.rejection_code,
                &left.target_runtime,
                &left.target_model,
                left.target_effort,
            )
                .cmp(&(
                    &right.rejection_code,
                    &right.target_runtime,
                    &right.target_model,
                    right.target_effort,
                ))
        });
        prior.limitations.sort();
        prior.limitations.dedup();
    }
    for snapshot in &mut input.priors.public_benchmarks {
        snapshot.rows.sort_by(|left, right| {
            (&left.runtime, &left.model, left.requested_effort).cmp(&(
                &right.runtime,
                &right.model,
                right.requested_effort,
            ))
        });
    }
    input.priors.public_benchmarks.sort();
    // A valid ledger has globally unique attempt IDs, so this is a total order over valid records.
    input
        .outcomes
        .sort_by(|left, right| left.attempt_id.cmp(&right.attempt_id));
    input.signals.prior_failed_choices.sort();
    input.signals.prior_failed_choices.dedup();
    input.signals.environment_rejections.sort_by(|left, right| {
        (&left.candidate, &left.rejection_code, &left.evidence_id).cmp(&(
            &right.candidate,
            &right.rejection_code,
            &right.evidence_id,
        ))
    });
}

fn validate_input(input: &SelectionInput) -> Result<(), SelectionError> {
    validate_identifier("task.task_class", &input.task.task_class)?;
    if input.task.risk == RiskLevel::Unknown {
        return invalid("task.risk must be known before candidate evaluation");
    }
    if input.task.boundedness == Boundedness::Unknown {
        return invalid("task.boundedness must be known before candidate evaluation");
    }
    if input.task.context == ContextSize::Unknown {
        return invalid("task.context must be known before candidate evaluation");
    }
    if input.task.horizon == TaskHorizon::Unknown {
        return invalid("task.horizon must be known before candidate evaluation");
    }
    validate_identifier("priors.dataset_id", &input.priors.dataset_id)?;
    validate_identifier("priors.revision", &input.priors.revision)?;
    if input.priors.schema_version != PRIOR_DATASET_SCHEMA_VERSION
        || input.objective_profile.version != SELECTOR_CALIBRATION_VERSION
    {
        return invalid(format!(
            "legacy selector wire is incompatible: expected prior schema {PRIOR_DATASET_SCHEMA_VERSION} and selector calibration {SELECTOR_CALIBRATION_VERSION}, got prior schema {} and selector calibration {}; calibration v2 embedded switch-cost objective semantics and cannot be safely replayed after the canonical resolved-objective split",
            input.priors.schema_version, input.objective_profile.version
        ));
    }
    validate_calendar_date("priors.published_on", &input.priors.published_on)?;
    input.priors.validate_public_benchmarks()?;
    validate_identifier("objective_profile.name", &input.objective_profile.name)?;
    if let Some(expected_digest) = &input.objective_profile.expected_digest {
        validate_sha256_digest("objective_profile.expected_digest", expected_digest)?;
    }
    validate_resolved_objective_profile(input)?;
    if input.catalogs.is_empty() {
        return invalid("at least one runtime catalog is required");
    }
    if duplicate_by(&input.catalogs, |catalog| catalog.runtime.as_str()) {
        return invalid("runtime catalogs contain a duplicate runtime");
    }
    validate_pool_accounts(&input.pools)?;
    for catalog in &input.catalogs {
        validate_identifier("catalog.runtime", &catalog.runtime)?;
        validate_identifier("catalog.revision", &catalog.revision)?;
        validate_identifier("catalog.advertised_at", &catalog.advertised_at)?;
        if duplicate_by(&catalog.models, |model| model.model.as_str()) {
            return invalid(format!(
                "runtime catalog '{}' contains a duplicate model",
                catalog.runtime
            ));
        }
        for model in &catalog.models {
            validate_identifier("catalog.model", &model.model)?;
            for task_class in &model.capabilities.task_classes {
                validate_identifier("catalog.capabilities.task_class", task_class)?;
            }
            if model
                .capabilities
                .boundedness
                .contains(&Boundedness::Unknown)
            {
                return invalid(format!(
                    "catalog model '{}:{}' capabilities.boundedness must not contain unknown",
                    catalog.runtime, model.model
                ));
            }
            if model.capabilities.maximum_risk == RiskLevel::Unknown {
                return invalid(format!(
                    "catalog model '{}:{}' capabilities.maximum_risk must be known",
                    catalog.runtime, model.model
                ));
            }
            if model.capabilities.maximum_context == ContextSize::Unknown {
                return invalid(format!(
                    "catalog model '{}:{}' capabilities.maximum_context must be known",
                    catalog.runtime, model.model
                ));
            }
            if model.capabilities.maximum_horizon == TaskHorizon::Unknown {
                return invalid(format!(
                    "catalog model '{}:{}' capabilities.maximum_horizon must be known",
                    catalog.runtime, model.model
                ));
            }
            if model.supported_efforts.is_empty() {
                return invalid(format!(
                    "catalog model '{}:{}' has no supported efforts",
                    catalog.runtime, model.model
                ));
            }
        }
    }
    for pool in &input.pools {
        validate_identifier("pool.runtime", &pool.runtime)?;
        validate_identifier("pool.observation_revision", &pool.observation_revision)?;
        validate_identifier("pool.admission_provenance", &pool.admission_provenance)?;
        if let Some(provenance) = &pool.failover_provenance {
            validate_identifier("pool.failover_provenance", provenance)?;
        }
        if pool.pool_pressure_basis_points > 10_000 {
            return invalid(format!(
                "pool '{}' pressure exceeds 10000 basis points",
                pool.runtime
            ));
        }
        if pool
            .reset_remaining_basis_points
            .is_some_and(|bp| bp > 10_000)
        {
            return invalid(format!(
                "pool '{}' reset_remaining_basis_points exceeds 10000 basis points",
                pool.runtime
            ));
        }
        if pool
            .expected_burn_before_reset_basis_points
            .is_some_and(|bp| bp > 10_000)
        {
            return invalid(format!(
                "pool '{}' expected_burn_before_reset_basis_points exceeds 10000 basis points",
                pool.runtime
            ));
        }
        if pool.entitlement_bounded
            && pool.entitlement_remaining_units > pool.entitlement_capacity_units
        {
            return invalid(format!(
                "pool '{}' remaining entitlement exceeds capacity",
                pool.runtime
            ));
        }
        if !pool.entitlement_bounded
            && (pool.entitlement_capacity_units != 0
                || pool.entitlement_remaining_units != 0
                || pool.exhausted)
        {
            return invalid(format!(
                "unbounded pool '{}' must use zero capacity/remaining units and cannot be exhausted",
                pool.runtime
            ));
        }
        let has_configured_field = pool.pool_reference.is_some()
            || pool.pool_kind.is_some()
            || pool.exhaustion_behavior.is_some()
            || pool.observation_source.is_some()
            || !pool.authorized_alternatives.is_empty();
        let has_complete_configured_fields = pool.pool_reference.is_some()
            && pool.pool_kind.is_some()
            && pool.exhaustion_behavior.is_some()
            && pool.observation_source.is_some();
        if has_configured_field && !has_complete_configured_fields {
            return invalid(format!(
                "configured quota pool '{}' is missing typed identity, kind, behavior, or observation source",
                pool.runtime
            ));
        }
        if pool.limit_closed && (pool.pool_reference.is_none() || pool.admission_open) {
            return invalid(format!(
                "quota pool '{}' declares an operator limit closure without a configured pool or with admission still open",
                pool.runtime
            ));
        }
        if let Some(reference) = &pool.pool_reference {
            if reference.runtime.as_str() != pool.runtime {
                return invalid(format!(
                    "quota pool '{}' runtime does not match its exact pool reference",
                    pool.runtime
                ));
            }
            if pool.observation_source != Some(ConsumptionSource::LocalObserved) {
                return invalid(format!(
                    "configured quota pool '{}' must use local observed consumption",
                    pool.runtime
                ));
            }
            if pool.entitlement_bounded {
                if pool.entitlement_capacity_units == 0 {
                    return invalid(format!(
                        "configured bounded quota pool '{}' must have positive capacity",
                        pool.runtime
                    ));
                }
                if pool.exhausted != (pool.entitlement_remaining_units == 0) {
                    return invalid(format!(
                        "configured quota pool '{}' exhaustion disagrees with remaining entitlement",
                        pool.runtime
                    ));
                }
            }
            match pool.exhaustion_behavior {
                Some(ExhaustionBehavior::FailClosed)
                    if !pool.authorized_alternatives.is_empty() =>
                {
                    return invalid(format!(
                        "fail-closed quota pool '{}' cannot authorize alternatives",
                        pool.runtime
                    ));
                }
                Some(ExhaustionBehavior::Degrade) if pool.authorized_alternatives.is_empty() => {
                    return invalid(format!(
                        "degrading quota pool '{}' requires an authorized alternative",
                        pool.runtime
                    ));
                }
                Some(ExhaustionBehavior::FailClosed | ExhaustionBehavior::Degrade) => {}
                None => {
                    return invalid(format!(
                        "configured quota pool '{}' is missing exhaustion behavior",
                        pool.runtime
                    ));
                }
            }
            if duplicate_semantic_key(&pool.authorized_alternatives, Clone::clone) {
                return invalid(format!(
                    "quota pool '{}' contains duplicate authorized alternatives",
                    pool.runtime
                ));
            }
            if pool
                .authorized_alternatives
                .iter()
                .any(|alternative| alternative == reference)
            {
                return invalid(format!(
                    "quota pool '{}' cannot authorize itself as an alternative",
                    pool.runtime
                ));
            }
        }
    }
    let configured_pools = input
        .pools
        .iter()
        .filter(|pool| pool.pool_reference.is_some())
        .collect::<Vec<_>>();
    match &input.quota_source {
        None if !configured_pools.is_empty() => {
            return invalid(
                "configured quota pools require an exact quota_source; catalog order is not authority",
            );
        }
        Some(source) => {
            let matches = configured_pools
                .iter()
                .filter(|pool| pool.pool_reference.as_ref() == Some(source))
                .count();
            if matches != 1 {
                return invalid(
                    "quota_source must exactly match one configured runtime pool reference",
                );
            }
            for pool in &configured_pools {
                for alternative in &pool.authorized_alternatives {
                    if !configured_pools
                        .iter()
                        .any(|candidate| candidate.pool_reference.as_ref() == Some(alternative))
                    {
                        return invalid(format!(
                            "quota pool '{}' authorizes an undeclared alternative",
                            pool.runtime
                        ));
                    }
                }
            }
        }
        None => {}
    }
    if duplicate_pair(&input.priors.models, |prior| {
        (prior.runtime.as_str(), prior.model.as_str())
    }) {
        return invalid("prior dataset contains a duplicate runtime/model entry");
    }
    if duplicate_semantic_key(&input.priors.objective_profiles, |profile| {
        (profile.name.clone(), profile.version)
    }) {
        return invalid("prior dataset contains a duplicate selector calibration name/version");
    }
    for profile in &input.priors.objective_profiles {
        validate_identifier("objective_profile.name", &profile.name)?;
        if profile.version != SELECTOR_CALIBRATION_VERSION {
            return invalid(format!(
                "selector calibration '{}@{}' is incompatible with calibration version {SELECTOR_CALIBRATION_VERSION}; calibration v2 embedded switch-cost objective semantics",
                profile.name, profile.version
            ));
        }
        validate_calendar_date("objective_profile.effective_date", &profile.effective_date)?;
        if profile.minimum_quality_basis_points > 10_000 {
            return invalid(format!(
                "selector calibration '{}@{}' quality bar exceeds 10000 basis points",
                profile.name, profile.version
            ));
        }
        if profile.minimum_class_fit_samples == 0 || profile.minimum_authority_samples == 0 {
            return invalid(format!(
                "selector calibration '{}@{}' requires nonzero evidence minima",
                profile.name, profile.version
            ));
        }
    }
    for prior in &input.priors.models {
        if let Some(ceiling) = &prior.task_shape_ceiling {
            validate_task_shape_ceiling(ceiling)?;
        }
        validate_identifier("prior.runtime", &prior.runtime)?;
        validate_identifier("prior.model", &prior.model)?;
        validate_calendar_date("prior.observed_on", &prior.observed_on)?;
        validate_identifier("prior.source_id", &prior.source_id)?;
        validate_identifier("prior.prior_scope", &prior.prior_scope)?;
        if let Some(reason) = &prior.prohibition_reason {
            validate_identifier("prior.prohibition_reason", reason)?;
        }
        if prior.omission_risk_bp > 10_000 || prior.reward_hack_risk_bp > 10_000 {
            return invalid("operator prior behavioral risk basis points exceed 10000");
        }
        if duplicate_semantic_key(&prior.class_fit, |class_fit| {
            (class_fit.task_class.clone(), class_fit.effort)
        }) {
            return invalid(format!(
                "prior '{}:{}' contains duplicate task-class/effort evidence",
                prior.runtime, prior.model
            ));
        }
        if duplicate_semantic_key(&prior.authority_evidence, |evidence| {
            (evidence.task_class.clone(), evidence.role, evidence.effort)
        }) {
            return invalid(format!(
                "prior '{}:{}' contains duplicate task-class/authority/effort evidence",
                prior.runtime, prior.model
            ));
        }
        if duplicate_semantic_key(&prior.one_shot_environment_fallbacks, |fallback| {
            fallback.rejection_code.clone()
        }) {
            return invalid(format!(
                "prior '{}:{}' contains duplicate environment fallback rejection codes",
                prior.runtime, prior.model
            ));
        }
        for class_fit in &prior.class_fit {
            validate_identifier("class_fit.task_class", &class_fit.task_class)?;
            if class_fit.quality_basis_points > 10_000 {
                return invalid(format!(
                    "class-fit prior '{}:{}' quality exceeds 10000 basis points",
                    prior.runtime, prior.model
                ));
            }
        }
        for authority in &prior.authority_evidence {
            validate_identifier("authority_evidence.task_class", &authority.task_class)?;
            if authority.quality_basis_points > 10_000 {
                return invalid(format!(
                    "authority prior '{}:{}' quality exceeds 10000 basis points",
                    prior.runtime, prior.model
                ));
            }
        }
        for fallback in &prior.one_shot_environment_fallbacks {
            validate_identifier(
                "environment_fallback.rejection_code",
                &fallback.rejection_code,
            )?;
            validate_identifier(
                "environment_fallback.target_runtime",
                &fallback.target_runtime,
            )?;
            validate_identifier("environment_fallback.target_model", &fallback.target_model)?;
        }
    }
    for candidate in &input.constraints.forbidden_candidates {
        validate_candidate_key("constraints.forbidden_candidate", candidate)?;
    }
    for outcome in &input.outcomes {
        validate_identifier("outcome.attempt_id", &outcome.attempt_id)?;
        validate_task_profile("outcome.task", &outcome.task)?;
        validate_candidate_key("outcome.candidate", &outcome.candidate)?;
        if outcome.quality_failure_mode.is_some()
            && (outcome.result != OutcomeResult::Rejected
                || outcome.failure_class != Some(FailureClass::ModelQuality))
        {
            return invalid(
                "outcome.quality_failure_mode requires result=rejected and failure_class=model_quality",
            );
        }
        for failure in &outcome.environment_failures {
            validate_identifier("outcome.environment_failure.code", &failure.code)?;
            validate_identifier(
                "outcome.environment_failure.evidence_id",
                &failure.evidence_id,
            )?;
        }
        if let Some(relaunch) = &outcome.fixed_cause_relaunch {
            validate_identifier(
                "outcome.fixed_cause_relaunch.proven_failure_cause",
                &relaunch.proven_failure_cause,
            )?;
            validate_identifier(
                "outcome.fixed_cause_relaunch.exact_corrective_change",
                &relaunch.exact_corrective_change,
            )?;
            validate_identifier(
                "outcome.fixed_cause_relaunch.same_cause_fix_verification",
                &relaunch.same_cause_fix_verification,
            )?;
        }
        if let Some(amplification) = &outcome.amplification {
            amplification.validate().map_err(|reason| {
                SelectionError::InvalidInput(format!("outcome.amplification: {reason}"))
            })?;
            if let Some(review_outcome) = amplification.parent_review_outcome {
                if review_outcome != outcome.result {
                    return invalid(
                        "outcome.amplification.parent_review_outcome must match outcome.result",
                    );
                }
            }
        }
    }
    if duplicate_by(&input.outcomes, |outcome| outcome.attempt_id.as_str()) {
        return invalid("outcome ledger contains a duplicate attempt_id");
    }
    if let Some(author) = &input.signals.review_author_runtime {
        validate_identifier("signals.review_author_runtime", author)?;
    }
    if duplicate_semantic_key(&input.signals.environment_rejections, |rejection| {
        (
            rejection.candidate.clone(),
            rejection.rejection_code.clone(),
        )
    }) {
        return invalid("dynamic signals contain duplicate candidate/rejection-code evidence");
    }
    if let Some(previous_choice) = &input.signals.previous_choice {
        validate_candidate_key("signals.previous_choice", previous_choice)?;
    }
    for prior_failed in &input.signals.prior_failed_choices {
        validate_candidate_key("signals.prior_failed_choices", prior_failed)?;
    }
    validate_retry_history_bounds(&input.signals)?;
    if let Some(previous_digest) = &input.signals.previous_catalog_digest {
        validate_sha256_digest("signals.previous_catalog_digest", previous_digest)?;
    }
    for rejection in &input.signals.environment_rejections {
        validate_candidate_key(
            "signals.environment_rejection.candidate",
            &rejection.candidate,
        )?;
        validate_identifier(
            "signals.environment_rejection.rejection_code",
            &rejection.rejection_code,
        )?;
        validate_identifier(
            "signals.environment_rejection.evidence_id",
            &rejection.evidence_id,
        )?;
    }
    if let Some(debug_override) = &input.debug_override {
        validate_candidate_key("debug_override.candidate", &debug_override.candidate)?;
        validate_identifier("debug_override.requested_by", &debug_override.requested_by)?;
        validate_identifier("debug_override.reason", &debug_override.reason)?;
    }
    Ok(())
}

fn validate_switch_cost_evidence(
    input: &SelectionInput,
    evidence: &[CandidateSwitchCostEvidence],
) -> Result<(), SelectionError> {
    if evidence
        .windows(2)
        .any(|pair| pair[0].candidate == pair[1].candidate)
    {
        return invalid("switch-cost evidence contains a duplicate candidate");
    }
    for item in evidence {
        validate_candidate_key("switch_cost_evidence.candidate", &item.candidate)?;
        if !candidate_is_advertised(input, &item.candidate) {
            return invalid(format!(
                "switch-cost evidence candidate '{}:{}:{:?}' is absent from the advertised candidate set",
                item.candidate.runtime, item.candidate.model, item.candidate.effort
            ));
        }
        item.estimate.validate().map_err(|error| {
            SelectionError::InvalidInput(format!(
                "switch-cost evidence for '{}:{}:{:?}' is invalid: {error}",
                item.candidate.runtime, item.candidate.model, item.candidate.effort
            ))
        })?;
        let expected =
            canonical_switch_transition(input.signals.previous_choice.as_ref(), &item.candidate);
        if item.estimate.class != expected
            && item.estimate.class != TransitionClass::FreshSessionOrWorktree
        {
            return invalid(format!(
                "switch-cost evidence for '{}:{}:{:?}' has class '{}' but candidate keys imply '{}'",
                item.candidate.runtime,
                item.candidate.model,
                item.candidate.effort,
                item.estimate.class.as_str(),
                expected.as_str()
            ));
        }
    }
    Ok(())
}

/// Account identity of a pool: the explicit `account_id`, otherwise the
/// account of its configured pool reference.
fn effective_account_id(pool: &RuntimePoolState) -> Option<&str> {
    pool.account_id.as_deref().or_else(|| {
        pool.pool_reference
            .as_ref()
            .map(|reference| reference.account.as_str())
    })
}

/// Reject empty/whitespace accounts or quota groups, duplicate
/// `(runtime, account, quota_group)` pools, runtimes that mix an unnamed
/// account with named accounts, and `(runtime, account)` pairs that mix
/// ungrouped and group-scoped pools.
fn validate_pool_accounts(pools: &[RuntimePoolState]) -> Result<(), SelectionError> {
    let mut by_runtime: BTreeMap<&str, BTreeMap<Option<&str>, Vec<Option<&str>>>> = BTreeMap::new();
    for pool in pools {
        if let Some(account) = pool.account_id.as_deref() {
            if account.trim().is_empty() || account.trim() != account {
                return invalid(format!(
                    "pool '{}' account_id must be non-empty and trimmed",
                    pool.runtime
                ));
            }
        }
        if let Some(group) = pool.quota_group.as_deref() {
            if group.trim().is_empty()
                || group.trim() != group
                || group.chars().any(char::is_control)
            {
                return invalid(format!(
                    "pool '{}' quota_group must be non-empty, trimmed, and contain no control characters",
                    pool.runtime
                ));
            }
            match pool.runtime.as_str() {
                "antigravity"
                    if matches!(
                        group,
                        crate::runtime_adapter::antigravity::ANTIGRAVITY_GEMINI_QUOTA_GROUP
                            | crate::runtime_adapter::antigravity::ANTIGRAVITY_THIRD_PARTY_QUOTA_GROUP
                    ) => {}
                "antigravity" => {
                    return invalid(format!(
                        "pool '{}' has unsupported quota_group '{group}'",
                        pool.runtime
                    ));
                }
                _ => {
                    return invalid(format!(
                        "pool '{}' does not support quota_group '{group}'",
                        pool.runtime
                    ));
                }
            }
        }
        by_runtime
            .entry(pool.runtime.as_str())
            .or_default()
            .entry(effective_account_id(pool))
            .or_default()
            .push(pool.quota_group.as_deref());
    }
    for (runtime, accounts) in by_runtime {
        if accounts.len() >= 2 && accounts.contains_key(&None) {
            return invalid(format!(
                "runtime pools for '{runtime}' mix an unnamed account with other pools or duplicate the runtime"
            ));
        }
        for (account, groups) in accounts {
            if groups.len() < 2 {
                continue;
            }
            if groups.iter().any(Option::is_none) {
                return match account {
                    None if groups.iter().all(Option::is_none) => invalid(format!(
                        "runtime pools for '{runtime}' mix an unnamed account with other pools or duplicate the runtime"
                    )),
                    Some(_) if groups.iter().all(Option::is_none) => invalid(format!(
                        "runtime pools contain a duplicate runtime/account for '{runtime}'"
                    )),
                    _ => invalid(format!(
                        "runtime pools for '{runtime}' mix ungrouped and quota_group-scoped pools for the same account"
                    )),
                };
            }
            let unique: BTreeSet<_> = groups.iter().collect();
            if unique.len() != groups.len() {
                return invalid(format!(
                    "runtime pools contain a duplicate runtime/account/quota_group for '{runtime}'"
                ));
            }
        }
    }
    Ok(())
}

/// Candidate account identities for a runtime. A single (legacy) account keeps
/// its own `account_id` (usually `None`); several accounts yield one entry per
/// distinct account (deduplicated across model-family quota groups).
fn candidate_accounts(input: &SelectionInput, runtime: &str) -> Vec<Option<String>> {
    candidate_account_identities(input, runtime)
        .into_iter()
        .map(|(key_account, _)| key_account)
        .collect()
}

/// Candidate account entries of `runtime` as `(candidate key account, backing
/// account identity)`. The key account is exactly what [`candidate_accounts`]
/// puts into a [`CandidateKey`]; the identity is the account the backing pool
/// names, from its `account_id` or its quota `pool_reference`. A sole account
/// that stays unnamed and has no quota reference has no recoverable identity.
pub(crate) fn candidate_account_identities(
    input: &SelectionInput,
    runtime: &str,
) -> Vec<(Option<String>, Option<String>)> {
    let mut distinct_accounts: Vec<(Option<String>, Option<String>)> = Vec::new();
    for pool in input.pools.iter().filter(|pool| pool.runtime == runtime) {
        let identity = effective_account_id(pool).map(str::to_string);
        if !distinct_accounts
            .iter()
            .any(|(_, existing)| existing == &identity)
        {
            distinct_accounts.push((pool.account_id.clone(), identity));
        }
    }
    match distinct_accounts.as_slice() {
        [] => vec![(None, None)],
        [only] => vec![only.clone()],
        many => many
            .iter()
            .map(|(_, identity)| (identity.clone(), identity.clone()))
            .collect(),
    }
}

/// Model-family quota group for a candidate when the runtime partitions quota
/// across independent model families (currently Antigravity `"gemini"` vs
/// `"third_party"`).
fn candidate_quota_group(candidate: &CandidateKey) -> Option<&'static str> {
    if candidate.runtime == "antigravity" {
        Some(crate::runtime_adapter::antigravity::antigravity_model_quota_group(&candidate.model))
    } else {
        None
    }
}

/// Resolve the pool backing a candidate. A named candidate matches its exact
/// `(runtime, account)`; an unnamed candidate falls back to the runtime's sole
/// account and is an error when several accounts make that ambiguous. Within
/// that account, a group-scoped candidate prefers its matching `quota_group`
/// pool and falls back only to an ungrouped (`quota_group == None`) pool, so
/// one model family's quota never masquerades as another's.
pub(super) fn pool_for_candidate<'a>(
    input: &'a SelectionInput,
    candidate: &CandidateKey,
) -> Result<Option<&'a RuntimePoolState>, SelectionError> {
    let runtime_pools: Vec<&'a RuntimePoolState> = input
        .pools
        .iter()
        .filter(|pool| pool.runtime == candidate.runtime)
        .collect();
    let account_pools: Vec<&'a RuntimePoolState> = match candidate.account_id.as_deref() {
        Some(account) => runtime_pools
            .into_iter()
            .filter(|pool| effective_account_id(pool) == Some(account))
            .collect(),
        None => {
            let mut distinct_accounts = BTreeSet::new();
            for pool in &runtime_pools {
                distinct_accounts.insert(effective_account_id(pool));
            }
            if distinct_accounts.len() > 1 {
                return invalid(format!(
                    "candidate for runtime '{}' has no account but several pools exist",
                    candidate.runtime
                ));
            }
            runtime_pools
        }
    };
    if account_pools.is_empty() {
        return Ok(None);
    }
    if let Some(group) = candidate_quota_group(candidate) {
        if let Some(grouped) = account_pools
            .iter()
            .copied()
            .find(|pool| pool.quota_group.as_deref() == Some(group))
        {
            return Ok(Some(grouped));
        }
    }
    Ok(account_pools
        .into_iter()
        .find(|pool| pool.quota_group.is_none()))
}

/// Tie-break helper: remaining reset window of an unexhausted pool. Smaller
/// means the window resets sooner, so its quota should be spent first.
fn reset_remaining_tie_break(input: &SelectionInput, candidate: &CandidateKey) -> u16 {
    pool_for_candidate(input, candidate)
        .ok()
        .flatten()
        .filter(|pool| !pool.exhausted)
        .and_then(|pool| pool.reset_remaining_basis_points)
        .unwrap_or(u16::MAX)
}

fn candidate_is_advertised(input: &SelectionInput, candidate: &CandidateKey) -> bool {
    input.catalogs.iter().any(|catalog| {
        catalog.runtime == candidate.runtime
            && catalog.models.iter().any(|model| {
                model.model == candidate.model
                    && model.supported_efforts.contains(&candidate.effort)
            })
    })
}

fn evaluate_candidate(
    input: &SelectionInput,
    profile: &SelectorCalibration,
    _catalog: &RuntimeCatalog,
    model: &CatalogModel,
    candidate: CandidateKey,
    switch_cost_evidence: &[CandidateSwitchCostEvidence],
    routing_policy: Option<&super::routing_policy::RoutingPolicyReceipt>,
) -> Result<CandidateEvaluation, SelectionError> {
    let prior = input
        .priors
        .models
        .iter()
        .find(|prior| prior.runtime == candidate.runtime && prior.model == candidate.model);
    let pool = pool_for_candidate(input, &candidate)?;
    let quota = quota_candidate_provenance(input, &candidate)?;
    let ledger = ledger_summary(input, &candidate)?;
    let mut reasons = Vec::new();
    if crate::supervise::model_is_policy_prohibited(&candidate.model) {
        reject(
            &mut reasons,
            IneligibilityCode::PolicyProhibited,
            "active model capability policy marks the model ineligible",
        );
    }

    if !model.available || model.access == Some(ModelAccessOutcome::Unavailable) {
        reject(
            &mut reasons,
            IneligibilityCode::CatalogUnavailable,
            "runtime catalog marks the model unavailable",
        );
    }
    let runtime_allowed = input.constraints.allowed_runtimes.is_empty()
        || input
            .constraints
            .allowed_runtimes
            .contains(&candidate.runtime);
    let model_allowed = input.constraints.allowed_models.is_empty()
        || input.constraints.allowed_models.contains(&candidate.model);
    if !runtime_allowed
        || !model_allowed
        || input
            .constraints
            .forbidden_runtimes
            .contains(&candidate.runtime)
        || input
            .constraints
            .forbidden_models
            .contains(&candidate.model)
        || input.constraints.forbidden_candidates.contains(&candidate)
    {
        reject(
            &mut reasons,
            IneligibilityCode::OperatorConstraint,
            "operator constraints exclude the candidate",
        );
    }
    match pool {
        None => reject(
            &mut reasons,
            IneligibilityCode::RuntimeAdmissionClosed,
            "runtime has no pool descriptor",
        ),
        Some(pool) if !pool.admission_open => reject(
            &mut reasons,
            IneligibilityCode::RuntimeAdmissionClosed,
            "runtime pool admission is closed",
        ),
        Some(pool)
            if pool.exhausted
                || (pool.pool_reference.is_none()
                    && pool.entitlement_bounded
                    && pool.entitlement_remaining_units == 0) =>
        {
            reject(
                &mut reasons,
                IneligibilityCode::EntitlementExhausted,
                "runtime pool entitlement is exhausted",
            )
        }
        Some(_) => {}
    }
    match quota.disposition {
        QuotaCandidateDisposition::FailClosed => reject(
            &mut reasons,
            IneligibilityCode::QuotaFailClosed,
            "configured exhausted source pool requires fail-closed refusal",
        ),
        QuotaCandidateDisposition::RejectedUnauthorizedAlternative => reject(
            &mut reasons,
            IneligibilityCode::QuotaAlternativeNotAuthorized,
            "candidate is not an exact operator-authorized alternative for the exhausted source pool",
        ),
        QuotaCandidateDisposition::LegacyUnconfigured
        | QuotaCandidateDisposition::SourceAvailable
        | QuotaCandidateDisposition::SourceExhausted
        | QuotaCandidateDisposition::AuthorizedAlternative => {}
    }
    if let Some(prior) = prior {
        if prior.prohibited
            || prior
                .prohibited_authority_roles
                .contains(&input.task.authority_role)
        {
            reject(
                &mut reasons,
                IneligibilityCode::PolicyProhibited,
                prior.prohibition_reason.as_deref().unwrap_or(
                    "dated policy data prohibits this candidate for the requested authority",
                ),
            );
        }
    }
    if !model
        .capabilities
        .boundedness
        .contains(&input.task.boundedness)
        || input.task.risk > model.capabilities.maximum_risk
        || input.task.context > model.capabilities.maximum_context
        || input.task.horizon > model.capabilities.maximum_horizon
    {
        reject(
            &mut reasons,
            IneligibilityCode::TaskShapeNotAdvertised,
            "task shape exceeds the intersected capability ceiling",
        );
    }
    if input.task.context == ContextSize::Long
        && (!model.capabilities.long_context
            || prior.is_some_and(|prior| !prior.long_context_eligible))
    {
        reject(
            &mut reasons,
            IneligibilityCode::LongContextProhibited,
            "candidate lacks long-context qualification",
        );
    }
    if let Some(receipt) = routing_policy {
        return evaluate_loaded_policy_candidate(
            input,
            profile,
            model,
            candidate,
            prior,
            pool,
            quota,
            ledger,
            reasons,
            receipt,
            switch_cost_evidence,
        );
    }
    if !model
        .capabilities
        .task_classes
        .contains(&input.task.task_class)
    {
        reject(
            &mut reasons,
            IneligibilityCode::TaskClassNotAdvertised,
            "task class is absent from advertised capabilities",
        );
    }
    if input.task.authority_role == AuthorityRole::UnknownJudgment {
        reject(
            &mut reasons,
            IneligibilityCode::UnknownJudgmentAuthority,
            "unknown judgment authority is never eligible for evidence fallback",
        );
    }
    if !model
        .capabilities
        .authority_roles
        .contains(&input.task.authority_role)
    {
        reject(
            &mut reasons,
            IneligibilityCode::AuthorityNotAdvertised,
            "required authority role is absent from advertised capabilities",
        );
    }
    if input
        .signals
        .environment_rejections
        .iter()
        .any(|rejection| rejection.candidate == candidate)
    {
        reject(
            &mut reasons,
            IneligibilityCode::EnvironmentRejected,
            "candidate has an evidenced environment rejection for this decision state",
        );
    }

    let mut strong_gate_fallback = false;
    let mut posterior_quality = 0u16;
    let mut authority_quality = None;
    let mut expected_cost = 0u64;
    let mut expected_retry_rework_cost = 0u64;
    let mut expected_human_review_cost = 0u64;
    let mut strength_rank = 0u16;
    match prior {
        None => reject(
            &mut reasons,
            IneligibilityCode::MissingDatedPrior,
            "candidate has no dated capability and benchmark prior",
        ),
        Some(prior) => {
            strength_rank = prior.strength_rank;
            let class_fit = prior.class_fit.iter().find(|class_fit| {
                class_fit.task_class == input.task.task_class
                    && class_fit.effort == candidate.effort
            });
            match class_fit {
                None => reject(
                    &mut reasons,
                    IneligibilityCode::MissingClassFitEvidence,
                    "no exact task-class and effort prior exists",
                ),
                Some(class_fit) => {
                    let calibrated_fit = effective_class_fit(
                        class_fit,
                        prior,
                        &input.priors,
                        &candidate,
                        &input.task,
                        pool,
                    )?;
                    let class_fit = &calibrated_fit;
                    if class_fit.sample_size < profile.minimum_class_fit_samples {
                        reject(
                            &mut reasons,
                            IneligibilityCode::ClassFitEvidenceInsufficient,
                            "class-fit sample count is below the selector calibration minimum",
                        );
                    }
                    posterior_quality = posterior_quality_basis_points(class_fit, &ledger)?;
                    if posterior_quality < profile.minimum_quality_basis_points {
                        reject(
                            &mut reasons,
                            IneligibilityCode::QualityBarNotMet,
                            "posterior class-fit quality is below the hard quality bar",
                        );
                    }
                    expected_cost = expected_cost_per_accepted(class_fit, &ledger)?;
                    if let Some(observed) = observed_accepted_task_cost(input, &candidate) {
                        expected_cost = observed;
                    }
                    expected_retry_rework_cost = expected_cost_component_per_accepted(
                        class_fit.rework_cost_microunits,
                        ledger.rework_cost_microunits,
                        class_fit,
                        &ledger,
                        "expected retry/rework cost per accepted task",
                    )?;
                    let prior_human_review_cost = checked_sum_costs(
                        [
                            class_fit.review_cost_microunits,
                            class_fit.rereview_cost_microunits,
                        ],
                        "prior human-review cost",
                    )?;
                    let observed_human_review_cost = checked_sum_costs(
                        [
                            ledger.review_cost_microunits,
                            ledger.rereview_cost_microunits,
                        ],
                        "observed human-review cost",
                    )?;
                    expected_human_review_cost = expected_cost_component_per_accepted(
                        prior_human_review_cost,
                        observed_human_review_cost,
                        class_fit,
                        &ledger,
                        "expected human-review cost per accepted task",
                    )?;
                }
            }
            if input.task.authority_role.requires_exact_judgment_evidence()
                && input.task.authority_role != AuthorityRole::UnknownJudgment
            {
                let evidence = prior.authority_evidence.iter().find(|evidence| {
                    evidence.task_class == input.task.task_class
                        && evidence.role == input.task.authority_role
                        && evidence.effort == candidate.effort
                });
                strong_gate_fallback = evidence.is_none()
                    && candidate.effort == ReasoningEffort::Xhigh
                    && prior
                        .strong_gate_fallback_efforts
                        .contains(&candidate.effort)
                    && !prior
                        .prohibited_authority_roles
                        .contains(&input.task.authority_role);
                match evidence {
                    Some(evidence) => {
                        authority_quality = Some(evidence.quality_basis_points);
                        if evidence.sample_size < profile.minimum_authority_samples {
                            reject(
                                &mut reasons,
                                IneligibilityCode::AuthorityEvidenceInsufficient,
                                "authority sample count is below the selector calibration minimum",
                            );
                        }
                        if evidence.quality_basis_points < profile.minimum_quality_basis_points {
                            reject(
                                &mut reasons,
                                IneligibilityCode::AuthorityQualityBarNotMet,
                                "authority quality is below the hard quality bar",
                            );
                        }
                    }
                    None if !strong_gate_fallback => {
                        reject(&mut reasons, IneligibilityCode::MissingAuthorityEvidence, "no exact authority evidence or data-declared strong-gate fallback exists");
                        reject(
                            &mut reasons,
                            IneligibilityCode::UnknownJudgmentAuthority,
                            "judgment authority is unknown and therefore fails closed",
                        );
                    }
                    None => {}
                }
            }
        }
    }

    let score = if reasons.is_empty() {
        let switch = resolve_switch_cost(input, &candidate, switch_cost_evidence)?;
        pool.map(|pool| {
            score_candidate(CandidateScoringInput {
                selection_input: input,
                profile,
                routing_weights: &input.resolved_objective_profile.profile.tradeoffs,
                switch,
                task: &input.task,
                priors: &input.priors,
                prior,
                pool,
                candidate: &candidate,
                signals: &input.signals,
                outcomes: &input.outcomes,
                ledger: &ledger,
                posterior_quality_basis_points: posterior_quality,
                authority_quality_basis_points: authority_quality,
                expected_total_cost_per_accepted_task_microunits: expected_cost,
                expected_retry_rework_cost_per_accepted_task_microunits: expected_retry_rework_cost,
                expected_human_review_cost_per_accepted_task_microunits: expected_human_review_cost,
            })
        })
        .transpose()?
    } else {
        None
    };
    let _ = strength_rank;
    Ok(CandidateEvaluation {
        candidate,
        loaded_policy_evidence: None,
        prior_source_id: prior.map(|prior| prior.source_id.clone()),
        prior_observed_on: prior.map(|prior| prior.observed_on.clone()),
        prior_scope: prior.map(|prior| prior.prior_scope.clone()),
        prior_limitations: prior
            .map(|prior| prior.limitations.clone())
            .unwrap_or_default(),
        strong_gate_fallback,
        eligible: reasons.is_empty() && score.is_some(),
        ineligibility_reasons: reasons,
        quota,
        ledger,
        score,
    })
}

#[allow(clippy::too_many_arguments)]
fn evaluate_loaded_policy_candidate(
    input: &SelectionInput,
    profile: &SelectorCalibration,
    model: &CatalogModel,
    candidate: CandidateKey,
    prior: Option<&ModelPrior>,
    pool: Option<&RuntimePoolState>,
    quota: QuotaCandidateProvenance,
    ledger: LedgerSummary,
    mut reasons: Vec<IneligibilityReason>,
    receipt: &super::routing_policy::RoutingPolicyReceipt,
    switch_evidence: &[CandidateSwitchCostEvidence],
) -> Result<CandidateEvaluation, SelectionError> {
    let policy = &receipt.frozen.policy;
    let role = policy.role(&receipt.role);
    // An uncertainty penalty may price an exploratory terminal attempt, or a
    // cold-start run with empty priors when the loaded role policy does not
    // require measured quality, but cannot qualify an unpriored model when
    // dated priors are populated or measured quality is required. Preserve
    // the exact, unused environment fallback declared by the source's prior;
    // all other gates (including UnknownJudgment, prohibition, public-benchmark
    // substitution, and minimum_effort) still apply.
    if prior.is_none()
        && input.task.authority_role.requires_exact_judgment_evidence()
        && (!input.priors.models.is_empty() || role.require_measured_quality)
        && (input.debug_override.is_some()
            || environment_fallback_transition(input)
                .is_none_or(|transition| transition.target != candidate))
    {
        reject(
            &mut reasons,
            IneligibilityCode::MissingDatedPrior,
            "judgment authority requires a dated model prior; loaded routing preferences cannot qualify an unknown model",
        );
    }
    if input.task.authority_role == AuthorityRole::UnknownJudgment {
        reject(
            &mut reasons,
            IneligibilityCode::UnknownJudgmentAuthority,
            "task authority must be known; model choice cannot grant authority",
        );
    }
    let intensity = receipt
        .features
        .complexity
        .max(receipt.features.risk)
        .max(receipt.features.horizon)
        .max(
            u16::try_from(
                (u128::from(receipt.features.context_tokens) * 10_000)
                    / u128::from(policy.tree.coordinated_context_tokens_min.max(1)),
            )
            .unwrap_or(10_000)
            .min(10_000),
        );
    let mut supported = model.supported_efforts.clone();
    supported.sort();
    let base_desired = role.preferred_effort.unwrap_or_else(|| {
        let index = usize::from(intensity) * supported.len().saturating_sub(1) / 10_000;
        supported[index]
    });
    let floor_desired = role
        .minimum_effort
        .map_or(base_desired, |minimum| base_desired.max(minimum));
    let highest_failed_same_model =
        highest_failed_effort_for_model(&input.signals, &candidate.runtime, &candidate.model);
    let highest_failed_any = highest_failed_effort(&input.signals);
    if role
        .minimum_effort
        .is_some_and(|minimum| candidate.effort < minimum)
    {
        reject(
            &mut reasons,
            IneligibilityCode::OperatorConstraint,
            "effort is below the loaded policy preference",
        );
    }
    if input.signals.retry_count > 0 {
        if input.signals.budget_signal == BudgetSignal::Degrade {
            let degraded_anchor = input
                .signals
                .previous_choice
                .as_ref()
                .map(|prior| prior.effort)
                .or_else(|| {
                    input
                        .signals
                        .prior_failed_choices
                        .iter()
                        .map(|prior| prior.effort)
                        .min()
                });
            if let Some(anchor) = degraded_anchor {
                let degraded_cap = role
                    .minimum_effort
                    .map_or(anchor, |minimum| anchor.max(minimum));
                if candidate.effort > degraded_cap {
                    reject(
                        &mut reasons,
                        IneligibilityCode::OperatorConstraint,
                        "budget degradation forbids escalating to a higher effort on retry",
                    );
                }
            }
        } else if highest_failed_any.is_some_and(|highest_failed| candidate.effort < highest_failed)
        {
            reject(
                &mut reasons,
                IneligibilityCode::OperatorConstraint,
                "effort is below a previously failed retry effort",
            );
        }
    }
    if input
        .signals
        .environment_rejections
        .iter()
        .any(|rejection| rejection.candidate == candidate)
    {
        reject(
            &mut reasons,
            IneligibilityCode::EnvironmentRejected,
            "candidate has an evidenced environment rejection",
        );
    }
    let fit = prior
        .and_then(|prior| {
            prior
                .class_fit
                .iter()
                .find(|fit| {
                    fit.task_class == input.task.task_class && fit.effort == candidate.effort
                })
                .map(|fit| {
                    effective_class_fit(fit, prior, &input.priors, &candidate, &input.task, pool)
                })
        })
        .transpose()?;
    let fit = fit.as_ref();
    let public_applies = fit.is_none()
        && input
            .priors
            .public_benchmark_applies(&candidate, &input.task);
    let public = fit
        .is_none()
        .then(|| input.priors.relative_public_prior(&candidate, &input.task))
        .flatten();
    if public_applies {
        if input.task.authority_role != AuthorityRole::TerminalLeaf {
            reject(
                &mut reasons,
                IneligibilityCode::MissingAuthorityEvidence,
                "public benchmarks never establish judgment or delegation authority",
            );
        }
        if public.is_none() {
            reject(
                &mut reasons,
                IneligibilityCode::MissingClassFitEvidence,
                "public benchmark relative quality is unknown for this exact lane and task",
            );
        }
    }
    let quality = fit
        .map(|fit| posterior_quality_basis_points(fit, &ledger))
        .transpose()?;
    let samples = fit
        .map_or(0, |fit| fit.sample_size)
        .saturating_add(ledger.quality_attempts);
    let observed_quality = (ledger.quality_attempts > 0).then(|| {
        ((u64::from(ledger.accepted) * 10_000) / u64::from(ledger.quality_attempts)).min(10_000)
            as u16
    });
    // Relative evidence is not an acceptance-rate pseudo-sample. Real observed
    // quality can constrain it, but cannot rescue an unknown public comparison.
    let quality = quality
        .or(public.map(|prior| {
            observed_quality.map_or(prior.quality_basis_points, |observed| {
                observed.min(prior.quality_basis_points)
            })
        }))
        .or(observed_quality);
    let quality_floor = if public.is_some() {
        role.minimum_quality_basis_points
            .max(profile.minimum_quality_basis_points)
    } else {
        role.minimum_quality_basis_points
    };
    if quality.is_some_and(|value| value < quality_floor) {
        reject(
            &mut reasons,
            IneligibilityCode::QualityBarNotMet,
            "measured quality is below the loaded policy quality threshold",
        );
    }
    let authority_evidence = prior.and_then(|prior| {
        prior.authority_evidence.iter().find(|evidence| {
            evidence.task_class == input.task.task_class
                && evidence.role == input.task.authority_role
                && evidence.effort == candidate.effort
        })
    });
    if role.require_measured_quality
        && (quality.is_none_or(|value| value < role.minimum_quality_basis_points)
            || samples < role.minimum_samples)
    {
        reject(
            &mut reasons,
            IneligibilityCode::ClassFitEvidenceInsufficient,
            "loaded policy requires measured class-fit quality and sufficient samples",
        );
    }
    let evidence_unknown = quality.is_none();
    let mut limitations = prior
        .map(|prior| prior.limitations.clone())
        .unwrap_or_default();
    if public.is_some() {
        limitations.push("Quality is a same-benchmark reference ratio, not measured class-fit samples or acceptance probability; benchmark task cost is only a routing proxy; accepted-cycle review/rework costs remain unknown".into());
    }
    if evidence_unknown {
        limitations.push("Model quality and accepted-cycle cost are unknown; routing uses a loaded-policy inference penalty, not fabricated benchmark evidence".to_string());
    }
    let expected_cost = if ledger.accepted > 0 {
        Some(ledger.total_cycle_cost_microunits / u64::from(ledger.accepted))
    } else if let Some(fit) = fit {
        Some(expected_cost_per_accepted(fit, &ledger)?)
    } else if let Some(cost) = public.and_then(|prior| prior.cost_per_task_microunits) {
        Some(cost)
    } else if !evidence_unknown {
        if let Some(pricing) = prior.and_then(|prior| prior.api_pricing) {
            let raw_api_cost =
                estimated_api_cost_microunits(pricing, &input.task, candidate.effort)?;
            Some(effective_pool_execution_cost_microunits(
                raw_api_cost,
                pool,
            )?)
        } else {
            None
        }
    } else {
        None
    };
    let score = if reasons.is_empty() {
        let switch = resolve_switch_cost(input, &candidate, switch_evidence)?;
        let configured_switch_cost = switch.configured_profile_prior_microunits;
        let evidence_derived_switch_cost = u64::try_from(switch.estimate.total_cost_micros)
            .map_err(|_| SelectionError::InvalidInput("negative routing switch cost".into()))?;
        let applied_switch_cost = applied_switch_cost_microunits(
            &switch,
            evidence_derived_switch_cost,
            configured_switch_cost,
        );
        let pool = pool.ok_or_else(|| {
            SelectionError::InvalidInput("selected policy candidate lost pool".into())
        })?;
        let desired =
            if input.signals.budget_signal == BudgetSignal::Degrade || supported.is_empty() {
                floor_desired
            } else if let Some(highest_failed) = highest_failed_same_model {
                let anchor = highest_failed.max(floor_desired);
                let next_index = supported
                    .iter()
                    .position(|effort| *effort > anchor)
                    .unwrap_or(supported.len().saturating_sub(1));
                supported[next_index]
            } else if let Some(highest_failed) = highest_failed_any {
                let anchor = highest_failed.max(floor_desired);
                let next_index = supported
                    .iter()
                    .position(|effort| *effort >= anchor)
                    .unwrap_or(supported.len().saturating_sub(1));
                supported[next_index]
            } else if input.signals.retry_count > 0 {
                let retry_step = usize::try_from(input.signals.retry_count).unwrap_or(usize::MAX);
                let base_index = supported
                    .iter()
                    .position(|effort| *effort >= floor_desired)
                    .unwrap_or(supported.len().saturating_sub(1));
                let index = base_index
                    .saturating_add(retry_step)
                    .min(supported.len().saturating_sub(1));
                supported[index]
            } else {
                floor_desired
            };
        let distance = candidate.effort.rank().abs_diff(desired.rank());
        let weighted = |value: u64, weight: u64| {
            value.checked_mul(weight).ok_or_else(|| {
                SelectionError::InvalidInput("loaded routing objective overflow".into())
            })
        };
        let evidence_penalty = if evidence_unknown
            || expected_cost.is_none()
            || (public.is_some() && ledger.accepted == 0)
        {
            policy.objective.unknown_evidence_penalty
        } else {
            0
        };
        let cycle_cost = weighted(
            expected_cost.unwrap_or(0),
            policy.objective.accepted_cycle_cost_weight,
        )?;
        let rejection_penalty = weighted(
            u64::from(ledger.rejected),
            policy.objective.rejected_attempt_weight,
        )?;
        let effort_penalty = weighted(distance, policy.objective.effort_distance_weight)?;
        let known_quality = quality.filter(|value| *value > 0);
        let retry_cost_microunits = if is_retried_failed_candidate(&input.signals, &candidate) {
            if let Some(known_quality) = known_quality {
                normalize_cost_per_accepted(
                    u128_to_u64(
                        u128::from(input.signals.retry_count)
                            * u128::from(profile.retry_penalty_microunits),
                        "loaded-policy retry score",
                    )?,
                    known_quality,
                    "loaded-policy retry cost per accepted task",
                )?
            } else {
                0
            }
        } else {
            0
        };
        let (expected_retry_rework_cost, expected_human_review_cost) =
            match (fit, known_quality, ledger.accepted) {
                (Some(fit), Some(_), _) => {
                    let expected_retry_rework = expected_cost_component_per_accepted(
                        fit.rework_cost_microunits,
                        ledger.rework_cost_microunits,
                        fit,
                        &ledger,
                        "expected retry/rework cost per accepted task",
                    )?;
                    let prior_human_review_cost = checked_sum_costs(
                        [fit.review_cost_microunits, fit.rereview_cost_microunits],
                        "prior human-review cost",
                    )?;
                    let observed_human_review_cost = checked_sum_costs(
                        [
                            ledger.review_cost_microunits,
                            ledger.rereview_cost_microunits,
                        ],
                        "observed human-review cost",
                    )?;
                    let expected_human_review = expected_cost_component_per_accepted(
                        prior_human_review_cost,
                        observed_human_review_cost,
                        fit,
                        &ledger,
                        "expected human-review cost per accepted task",
                    )?;
                    (expected_retry_rework, expected_human_review)
                }
                (None, Some(_), accepted) if accepted > 0 => {
                    let accepted = u64::from(accepted);
                    let observed_rework = ledger.rework_cost_microunits / accepted;
                    let observed_human_review = checked_sum_costs(
                        [
                            ledger.review_cost_microunits,
                            ledger.rereview_cost_microunits,
                        ],
                        "observed human-review cost",
                    )? / accepted;
                    (observed_rework, observed_human_review)
                }
                _ => (0, 0),
            };
        let routing_weights = &input.resolved_objective_profile.profile.tradeoffs;
        let retry_rework_cost_proxy_microunits = checked_sum_costs(
            [expected_retry_rework_cost, retry_cost_microunits],
            "loaded-policy retry/rework cost proxy",
        )?;
        let human_review_cost_proxy_microunits = expected_human_review_cost;
        let retry_rework_adjustment_microunits = proportional_cost_proxy_adjustment(
            retry_rework_cost_proxy_microunits,
            routing_weights.retry_rework_percent,
            routing_weights.monetary_cost_percent,
            "loaded-policy retry/rework cost-proxy adjustment",
        )?;
        let human_review_adjustment_microunits = proportional_cost_proxy_adjustment(
            human_review_cost_proxy_microunits,
            routing_weights.human_review_percent,
            routing_weights.monetary_cost_percent,
            "loaded-policy human-review cost-proxy adjustment",
        )?;
        let total_adjustment_microunits = checked_sum_costs(
            [
                retry_rework_adjustment_microunits,
                human_review_adjustment_microunits,
            ],
            "loaded-policy total cost-proxy adjustment",
        )?;
        let quality_for_pressure = quality.unwrap_or(10_000);
        let pool_pressure_cost_microunits = normalize_cost_per_accepted(
            scale_basis_points(
                profile.pool_pressure_full_cost_microunits,
                effective_pool_pressure_bp(pool),
                "loaded-policy pool-pressure score",
            )?,
            quality_for_pressure,
            "loaded-policy pool-pressure cost per accepted task",
        )?;
        let entitlement_scarcity_bp = effective_entitlement_scarcity_bp(pool)?;
        let entitlement_scarcity_cost_microunits = normalize_cost_per_accepted(
            scale_basis_points(
                profile.entitlement_scarcity_full_cost_microunits,
                entitlement_scarcity_bp,
                "loaded-policy entitlement-scarcity score",
            )?,
            quality_for_pressure,
            "loaded-policy entitlement-scarcity cost per accepted task",
        )?;
        let observed_consumption_cost_microunits = normalize_cost_per_accepted(
            u128_to_u64(
                u128::from(pool.observed_consumption_units)
                    * u128::from(profile.observed_consumption_unit_cost_microunits),
                "loaded-policy observed-consumption score",
            )?,
            quality_for_pressure,
            "loaded-policy observed-consumption cost per accepted task",
        )?;
        let pool_opportunity_cost_microunits = shared_pool_opportunity_cost_microunits(
            input,
            profile,
            pool,
            prior,
            &candidate,
            quality_for_pressure,
        )?;
        let trait_risk_cost_microunits = behavioral_trait_risk_cost_microunits(
            profile,
            &input.task,
            &input.priors,
            prior,
            &candidate,
            &input.outcomes,
            quality_for_pressure,
        )?;
        let downstream_amplification_cost_microunits =
            downstream_amplification_cost_microunits(profile, &ledger, quality_for_pressure)?;
        let cross_family_audit_discount_microunits =
            cross_family_audit_discount(profile, &input.task, &candidate, &input.signals);
        let quota_cost_subtotal = checked_sum_costs(
            [
                cycle_cost,
                pool_pressure_cost_microunits,
                entitlement_scarcity_cost_microunits,
                observed_consumption_cost_microunits,
                pool_opportunity_cost_microunits,
                pool.marginal_cost_microunits,
            ],
            "loaded routing objective quota and monetary costs",
        )?;
        let raw_baseline_score_microunits = checked_sum_costs(
            [
                quota_cost_subtotal,
                rejection_penalty,
                effort_penalty,
                evidence_penalty,
                applied_switch_cost,
                retry_cost_microunits,
                trait_risk_cost_microunits,
                downstream_amplification_cost_microunits,
            ],
            "loaded routing objective",
        )?;
        let after_audit_microunits =
            raw_baseline_score_microunits.saturating_sub(cross_family_audit_discount_microunits);
        let burndown_bp = expiring_quota_burndown_bp(pool)?;
        let expiring_quota_burndown_discount_microunits = scale_basis_points(
            quota_cost_subtotal.min(after_audit_microunits),
            burndown_bp,
            "expiring-quota burn-down discount",
        )?;
        let legacy_baseline_score_microunits =
            after_audit_microunits.saturating_sub(expiring_quota_burndown_discount_microunits);
        let total = checked_sum_costs(
            [
                legacy_baseline_score_microunits,
                total_adjustment_microunits,
            ],
            "loaded routing objective plus cost-proxy adjustments",
        )?;
        Some(ScoreBreakdown {
            // Zero here is paired with explicit unknown provenance, never used as measured quality.
            posterior_quality_basis_points: quality.unwrap_or(0),
            authority_quality_basis_points: authority_evidence
                .map(|evidence| evidence.quality_basis_points),
            expected_total_cost_per_accepted_task_microunits: expected_cost.unwrap_or(0),
            pool_pressure_cost_microunits,
            entitlement_scarcity_cost_microunits,
            observed_consumption_cost_microunits,
            pool_opportunity_cost_microunits,
            marginal_cost_microunits: pool.marginal_cost_microunits,
            retry_cost_microunits,
            degrade_cost_microunits: effort_penalty,
            trait_risk_cost_microunits,
            downstream_amplification_cost_microunits,
            cross_family_audit_discount_microunits,
            expiring_quota_burndown_discount_microunits,
            switch_transition: switch.estimate.class,
            switch_cost_origin: switch.origin,
            switch_cost_estimate: switch.estimate,
            configured_switch_cost_microunits: configured_switch_cost,
            configured_switch_cost_origin: switch.configured_profile_prior_origin,
            applied_switch_cost_microunits: applied_switch_cost,
            switch_cost_microunits: applied_switch_cost,
            routing_score_semantics: RoutingScoreSemantics::LoadedPolicyEvidencePenaltyV2,
            routing_tradeoff_weights: routing_weights.clone(),
            legacy_baseline_score_microunits,
            retry_rework_cost_proxy_microunits,
            human_review_cost_proxy_microunits,
            retry_rework_adjustment_microunits,
            human_review_adjustment_microunits,
            total_adjustment_microunits,
            total_score_microunits: total,
        })
    } else {
        None
    };
    Ok(CandidateEvaluation {
        candidate,
        prior_source_id: prior.map(|prior| prior.source_id.clone()),
        loaded_policy_evidence: Some(LoadedCandidateEvidence {
            quality_basis_points: quality,
            expected_accepted_cycle_cost_microunits: expected_cost,
            samples,
            uncertainty_penalty: if evidence_unknown
                || expected_cost.is_none()
                || (public.is_some() && ledger.accepted == 0)
            {
                policy.objective.unknown_evidence_penalty
            } else {
                0
            },
        }),
        prior_observed_on: prior.map(|prior| prior.observed_on.clone()),
        prior_scope: prior.map(|prior| prior.prior_scope.clone()),
        prior_limitations: limitations,
        strong_gate_fallback: false,
        eligible: reasons.is_empty() && score.is_some(),
        ineligibility_reasons: reasons,
        quota,
        ledger,
        score,
    })
}

fn quota_source_pool(input: &SelectionInput) -> Result<Option<&RuntimePoolState>, SelectionError> {
    let Some(source) = input.quota_source.as_ref() else {
        return Ok(None);
    };
    input
        .pools
        .iter()
        .find(|pool| pool.pool_reference.as_ref() == Some(source))
        .map(Some)
        .ok_or_else(|| {
            SelectionError::InvalidInput(
                "quota_source disappeared after validated input normalization".to_string(),
            )
        })
}

fn quota_candidate_provenance(
    input: &SelectionInput,
    candidate: &CandidateKey,
) -> Result<QuotaCandidateProvenance, SelectionError> {
    let target = pool_for_candidate(input, candidate)?;
    let target_pool = target.and_then(|pool| pool.pool_reference.clone());
    let target_marginal_cost_microunits = target.map(|pool| pool.marginal_cost_microunits);
    let Some(source) = quota_source_pool(input)? else {
        return Ok(QuotaCandidateProvenance {
            source_pool: None,
            target_pool,
            source_exhausted: false,
            configured_behavior: None,
            authorized_alternative: false,
            disposition: QuotaCandidateDisposition::LegacyUnconfigured,
            source_observation_revision: None,
            source_observation: None,
            target_marginal_cost_microunits,
            reason: "no operator quota source was declared; legacy selector behavior applies"
                .to_string(),
        });
    };
    let source_pool = source.pool_reference.clone().ok_or_else(|| {
        SelectionError::InvalidInput("configured quota source has no pool reference".to_string())
    })?;
    let behavior = source.exhaustion_behavior.ok_or_else(|| {
        SelectionError::InvalidInput(
            "configured quota source has no exhaustion behavior".to_string(),
        )
    })?;
    let unavailable_cause = if source.exhausted {
        "exhausted"
    } else {
        "closed by an operator limit"
    };
    let (authorized_alternative, disposition, reason) = if !source.source_unavailable() {
        (
            false,
            QuotaCandidateDisposition::SourceAvailable,
            "configured source pool is available; exhaustion routing is inactive".to_string(),
        )
    } else {
        match behavior {
            ExhaustionBehavior::FailClosed => (
                false,
                QuotaCandidateDisposition::FailClosed,
                format!("configured source pool is {unavailable_cause} and fail-closed behavior forbids every target"),
            ),
            ExhaustionBehavior::Degrade if target_pool.as_ref() == Some(&source_pool) => (
                false,
                QuotaCandidateDisposition::SourceExhausted,
                format!("source candidate belongs to the {unavailable_cause} pool"),
            ),
            ExhaustionBehavior::Degrade
                if target_pool
                    .as_ref()
                    .is_some_and(|target| source.authorized_alternatives.contains(target)) =>
            {
                (
                    true,
                    QuotaCandidateDisposition::AuthorizedAlternative,
                    "target pool exactly matches an operator-authorized alternative; independent hard gates still apply"
                        .to_string(),
                )
            }
            ExhaustionBehavior::Degrade => (
                false,
                QuotaCandidateDisposition::RejectedUnauthorizedAlternative,
                "target pool does not exactly match an operator-authorized alternative"
                    .to_string(),
            ),
        }
    };
    Ok(QuotaCandidateProvenance {
        source_pool: Some(source_pool),
        target_pool,
        source_exhausted: source.exhausted,
        configured_behavior: Some(behavior),
        authorized_alternative,
        disposition,
        source_observation_revision: Some(source.observation_revision.clone()),
        source_observation: source.observation_source,
        target_marginal_cost_microunits,
        reason,
    })
}

fn quota_decision_provenance(
    input: &SelectionInput,
    candidates: &[CandidateEvaluation],
    choice: Option<&SelectedChoice>,
) -> Result<Option<QuotaDecisionProvenance>, SelectionError> {
    let Some(source) = quota_source_pool(input)? else {
        return Ok(None);
    };
    let source_pool = source.pool_reference.clone().ok_or_else(|| {
        SelectionError::InvalidInput("configured quota source has no pool reference".to_string())
    })?;
    let configured_behavior = source.exhaustion_behavior.ok_or_else(|| {
        SelectionError::InvalidInput(
            "configured quota source has no exhaustion behavior".to_string(),
        )
    })?;
    let observation_source = source.observation_source.ok_or_else(|| {
        SelectionError::InvalidInput(
            "configured quota source has no observation source".to_string(),
        )
    })?;

    let mut eligible_alternatives = Vec::new();
    let mut rejected_alternatives = Vec::new();
    // A candidate belongs to the exhausted source when it targets the same
    // configured pool; another account of the same runtime is a distinct pool.
    let in_source_pool = |evaluation: &CandidateEvaluation| match evaluation.quota.target_pool {
        Some(ref target) => *target == source_pool,
        None => evaluation.candidate.runtime == source.runtime,
    };
    if source.source_unavailable() {
        for candidate in candidates
            .iter()
            .filter(|candidate| !in_source_pool(candidate))
        {
            if candidate.quota.authorized_alternative && candidate.eligible {
                eligible_alternatives.push(candidate.candidate.clone());
            } else {
                rejected_alternatives.push(RejectedQuotaAlternative {
                    candidate: candidate.candidate.clone(),
                    reasons: candidate.ineligibility_reasons.clone(),
                });
            }
        }
    }
    eligible_alternatives.sort();
    rejected_alternatives.sort_by(|left, right| left.candidate.cmp(&right.candidate));

    let selected_alternative = choice
        .filter(|choice| {
            candidates
                .iter()
                .find(|candidate| candidate.candidate == choice.candidate)
                .is_none_or(|candidate| !in_source_pool(candidate))
        })
        .map(|choice| choice.candidate.clone());
    if source.source_unavailable()
        && configured_behavior == ExhaustionBehavior::Degrade
        && selected_alternative.as_ref().is_some_and(|selected| {
            !candidates.iter().any(|candidate| {
                candidate.candidate == *selected
                    && candidate.eligible
                    && candidate.quota.authorized_alternative
            })
        })
    {
        return invalid("quota degradation selected a target without exact authorization");
    }
    let (disposition, reason) = if !source.source_unavailable() {
        (
            QuotaDecisionDisposition::SourceAvailable,
            "configured source pool remains available; ordinary selection applies".to_string(),
        )
    } else {
        match (
            configured_behavior,
            selected_alternative.is_some(),
            !eligible_alternatives.is_empty(),
            input.debug_override.is_some(),
        ) {
            (ExhaustionBehavior::FailClosed, _, _, _) => (
                QuotaDecisionDisposition::FailClosed,
                if source.exhausted {
                    "configured fail-closed behavior refused the decision without considering unrelated alternatives"
                } else {
                    "configured fail-closed behavior refused the decision because an operator limit closed the source pool, without considering unrelated alternatives"
                }
                .to_string(),
            ),
            (ExhaustionBehavior::Degrade, true, _, _) => (
                QuotaDecisionDisposition::Degraded,
                "selected an exact operator-authorized alternative that independently passed every hard gate"
                    .to_string(),
            ),
            (ExhaustionBehavior::Degrade, false, true, true) => (
                QuotaDecisionDisposition::RefusedByExplicitOverride,
                "an explicit debug override targeted an unauthorized or otherwise ineligible candidate; automatic fallback remained forbidden"
                    .to_string(),
            ),
            (ExhaustionBehavior::Degrade, false, _, _) => (
                QuotaDecisionDisposition::RefusedNoEligibleAlternative,
                "no exact operator-authorized alternative independently passed every hard gate"
                    .to_string(),
            ),
        }
    };

    Ok(Some(QuotaDecisionProvenance {
        source_pool,
        configured_behavior,
        source_exhausted: source.exhausted,
        local_observation_revision: source.observation_revision.clone(),
        observation_source,
        marginal_cost_assumption_microunits: source.marginal_cost_microunits,
        authorized_alternatives: source.authorized_alternatives.clone(),
        eligible_alternatives,
        rejected_alternatives,
        selected_alternative,
        disposition,
        reason,
    }))
}

struct CandidateScoringInput<'a> {
    selection_input: &'a SelectionInput,
    profile: &'a SelectorCalibration,
    routing_weights: &'a crate::objective_profile::TradeoffWeights,
    switch: ResolvedSwitchCost,
    task: &'a TaskProfile,
    priors: &'a PriorDataset,
    prior: Option<&'a ModelPrior>,
    pool: &'a RuntimePoolState,
    candidate: &'a CandidateKey,
    signals: &'a DynamicSignals,
    outcomes: &'a [OutcomeRecord],
    ledger: &'a LedgerSummary,
    posterior_quality_basis_points: u16,
    authority_quality_basis_points: Option<u16>,
    expected_total_cost_per_accepted_task_microunits: u64,
    expected_retry_rework_cost_per_accepted_task_microunits: u64,
    expected_human_review_cost_per_accepted_task_microunits: u64,
}

struct ResolvedSwitchCost {
    estimate: SwitchCostEstimate,
    origin: SwitchCostEvidenceOrigin,
    configured_profile_prior_microunits: u64,
    configured_profile_prior_origin: ConfiguredSwitchCostOrigin,
}

fn resolve_switch_cost(
    input: &SelectionInput,
    candidate: &CandidateKey,
    evidence: &[CandidateSwitchCostEvidence],
) -> Result<ResolvedSwitchCost, SelectionError> {
    let implied_class =
        canonical_switch_transition(input.signals.previous_choice.as_ref(), candidate);
    let (configured_profile_prior_microunits, configured_profile_prior_origin) = match implied_class
    {
        TransitionClass::ModelChangeSameRuntime => (
            input
                .resolved_objective_profile
                .profile
                .switch_costs
                .model_change_same_runtime_microunits,
            ConfiguredSwitchCostOrigin::ResolvedProfileInferredPrior,
        ),
        TransitionClass::RuntimeAdapterChange => (
            input
                .resolved_objective_profile
                .profile
                .switch_costs
                .runtime_change_microunits,
            ConfiguredSwitchCostOrigin::ResolvedProfileInferredPrior,
        ),
        TransitionClass::Continue | TransitionClass::FreshSessionOrWorktree => {
            (0, ConfiguredSwitchCostOrigin::NotApplicable)
        }
    };
    if let Ok(index) = evidence.binary_search_by(|item| item.candidate.cmp(candidate)) {
        return Ok(ResolvedSwitchCost {
            estimate: evidence[index].estimate.clone(),
            origin: SwitchCostEvidenceOrigin::OptimizerEstimate,
            configured_profile_prior_microunits,
            configured_profile_prior_origin,
        });
    }

    if implied_class == TransitionClass::Continue {
        return Ok(ResolvedSwitchCost {
            estimate: SwitchCostEstimate::zero(implied_class),
            origin: SwitchCostEvidenceOrigin::ContinueZero,
            configured_profile_prior_microunits,
            configured_profile_prior_origin,
        });
    }
    let estimate = crate::optimizer::switch_cost::SwitchCostModel::new().estimate(implied_class);
    estimate.validate().map_err(|error| {
        SelectionError::InvalidInput(format!(
            "canonical optimizer cold-start switch-cost prior is invalid: {error}"
        ))
    })?;
    Ok(ResolvedSwitchCost {
        estimate,
        origin: SwitchCostEvidenceOrigin::OptimizerColdStartPrior,
        configured_profile_prior_microunits,
        configured_profile_prior_origin,
    })
}

fn is_calibrated_measured_switch_cost(switch: &ResolvedSwitchCost) -> bool {
    switch.origin == SwitchCostEvidenceOrigin::OptimizerEstimate
        && switch.estimate.status == crate::optimizer::switch_cost::SwitchEvidenceStatus::Measured
        && switch.estimate.sample_count >= MIN_MEASURED_SWITCH_CALIBRATION_SAMPLES
}

fn applied_switch_cost_microunits(
    switch: &ResolvedSwitchCost,
    evidence_derived_microunits: u64,
    configured_fallback_microunits: u64,
) -> u64 {
    if !switch.estimate.class.is_switch() {
        return 0;
    }
    if is_calibrated_measured_switch_cost(switch) {
        evidence_derived_microunits
    } else {
        evidence_derived_microunits.max(configured_fallback_microunits)
    }
}

fn downstream_amplification_cost_microunits(
    profile: &SelectorCalibration,
    ledger: &LedgerSummary,
    posterior_quality_basis_points: u16,
) -> Result<u64, SelectionError> {
    if ledger.amplification_samples == 0 {
        return Ok(0);
    }
    let samples = u128::from(ledger.amplification_samples);
    let mean_downstream_cost = u128::from(ledger.downstream_worker_cost_microunits) / samples;
    let friction_events = u128::from(ledger.downstream_retry_count)
        .checked_add(u128::from(ledger.downstream_churn_count))
        .and_then(|sum| sum.checked_add(u128::from(ledger.downstream_conflict_count)))
        .ok_or_else(|| {
            SelectionError::InvalidInput("downstream amplification friction overflowed".to_string())
        })?;
    let mean_friction_penalty = friction_events
        .checked_mul(u128::from(profile.retry_penalty_microunits))
        .ok_or_else(|| {
            SelectionError::InvalidInput("downstream amplification penalty overflowed".to_string())
        })?
        / samples;
    let raw_amplification_cost = u128_to_u64(
        mean_downstream_cost
            .checked_add(mean_friction_penalty)
            .ok_or_else(|| {
                SelectionError::InvalidInput("downstream amplification cost overflowed".to_string())
            })?,
        "downstream amplification cost",
    )?;
    if raw_amplification_cost == 0 {
        return Ok(0);
    }
    normalize_cost_per_accepted(
        raw_amplification_cost,
        posterior_quality_basis_points,
        "downstream amplification cost per accepted task",
    )
}

fn score_candidate(input: CandidateScoringInput<'_>) -> Result<ScoreBreakdown, SelectionError> {
    let CandidateScoringInput {
        selection_input,
        profile,
        routing_weights,
        switch,
        task,
        priors,
        prior,
        pool,
        candidate,
        signals,
        outcomes,
        ledger,
        posterior_quality_basis_points,
        authority_quality_basis_points,
        expected_total_cost_per_accepted_task_microunits,
        expected_retry_rework_cost_per_accepted_task_microunits,
        expected_human_review_cost_per_accepted_task_microunits,
    } = input;
    let pool_pressure_cost_microunits = normalize_cost_per_accepted(
        scale_basis_points(
            profile.pool_pressure_full_cost_microunits,
            effective_pool_pressure_bp(pool),
            "pool-pressure score",
        )?,
        posterior_quality_basis_points,
        "pool-pressure cost per accepted task",
    )?;
    let entitlement_scarcity_bp = effective_entitlement_scarcity_bp(pool)?;
    let entitlement_scarcity_cost_microunits = normalize_cost_per_accepted(
        scale_basis_points(
            profile.entitlement_scarcity_full_cost_microunits,
            entitlement_scarcity_bp,
            "entitlement-scarcity score",
        )?,
        posterior_quality_basis_points,
        "entitlement-scarcity cost per accepted task",
    )?;
    let observed_consumption_cost_microunits = normalize_cost_per_accepted(
        u128_to_u64(
            u128::from(pool.observed_consumption_units)
                * u128::from(profile.observed_consumption_unit_cost_microunits),
            "observed-consumption score",
        )?,
        posterior_quality_basis_points,
        "observed-consumption cost per accepted task",
    )?;
    let pool_opportunity_cost_microunits = shared_pool_opportunity_cost_microunits(
        selection_input,
        profile,
        pool,
        prior,
        candidate,
        posterior_quality_basis_points,
    )?;
    let marginal_cost_microunits = normalize_cost_per_accepted(
        pool.marginal_cost_microunits,
        posterior_quality_basis_points,
        "marginal cost per accepted task",
    )?;
    let retry_cost_microunits = if is_retried_failed_candidate(signals, candidate) {
        normalize_cost_per_accepted(
            u128_to_u64(
                u128::from(signals.retry_count) * u128::from(profile.retry_penalty_microunits),
                "retry score",
            )?,
            posterior_quality_basis_points,
            "retry cost per accepted task",
        )?
    } else {
        0
    };
    let degrade_cost_microunits = if signals.budget_signal == BudgetSignal::Degrade {
        normalize_cost_per_accepted(
            u128_to_u64(
                u128::from(candidate.effort.rank())
                    * u128::from(profile.degrade_effort_rank_penalty_microunits),
                "budget-degrade score",
            )?,
            posterior_quality_basis_points,
            "budget-degrade cost per accepted task",
        )?
    } else {
        0
    };
    let switch_transition = switch.estimate.class;
    let configured_switch_cost_microunits = switch.configured_profile_prior_microunits;
    let configured_switch_cost_origin = switch.configured_profile_prior_origin;
    let evidence_derived_switch_cost_microunits = i64_to_u64(
        switch.estimate.applied_objective_term_micros(true),
        "evidence-derived canonical context-switch estimate",
    )?;
    let applied_switch_cost_microunits = applied_switch_cost_microunits(
        &switch,
        evidence_derived_switch_cost_microunits,
        configured_switch_cost_microunits,
    );
    let switch_cost_microunits = normalize_cost_per_accepted(
        applied_switch_cost_microunits,
        posterior_quality_basis_points,
        "context-switch cost per accepted task",
    )?;
    let trait_risk_cost_microunits = behavioral_trait_risk_cost_microunits(
        profile,
        task,
        priors,
        prior,
        candidate,
        outcomes,
        posterior_quality_basis_points,
    )?;
    let downstream_amplification_cost_microunits =
        downstream_amplification_cost_microunits(profile, ledger, posterior_quality_basis_points)?;
    let cross_family_audit_discount_microunits =
        cross_family_audit_discount(profile, task, candidate, signals);
    let quota_cost_subtotal = checked_sum_costs(
        [
            expected_total_cost_per_accepted_task_microunits,
            pool_pressure_cost_microunits,
            entitlement_scarcity_cost_microunits,
            observed_consumption_cost_microunits,
            pool_opportunity_cost_microunits,
            marginal_cost_microunits,
        ],
        "total candidate score quota and monetary costs",
    )?;
    let raw_baseline_score_microunits = checked_sum_costs(
        [
            quota_cost_subtotal,
            retry_cost_microunits,
            degrade_cost_microunits,
            trait_risk_cost_microunits,
            downstream_amplification_cost_microunits,
            switch_cost_microunits,
        ],
        "total candidate score",
    )?;
    let after_audit_microunits =
        raw_baseline_score_microunits.saturating_sub(cross_family_audit_discount_microunits);
    let burndown_bp = expiring_quota_burndown_bp(pool)?;
    let expiring_quota_burndown_discount_microunits = scale_basis_points(
        quota_cost_subtotal.min(after_audit_microunits),
        burndown_bp,
        "expiring-quota burn-down discount",
    )?;
    let legacy_baseline_score_microunits =
        after_audit_microunits.saturating_sub(expiring_quota_burndown_discount_microunits);
    let retry_rework_cost_proxy_microunits = checked_sum_costs(
        [
            expected_retry_rework_cost_per_accepted_task_microunits,
            retry_cost_microunits,
        ],
        "retry/rework cost proxy",
    )?;
    let human_review_cost_proxy_microunits =
        expected_human_review_cost_per_accepted_task_microunits;
    let retry_rework_adjustment_microunits = proportional_cost_proxy_adjustment(
        retry_rework_cost_proxy_microunits,
        routing_weights.retry_rework_percent,
        routing_weights.monetary_cost_percent,
        "retry/rework cost-proxy adjustment",
    )?;
    let human_review_adjustment_microunits = proportional_cost_proxy_adjustment(
        human_review_cost_proxy_microunits,
        routing_weights.human_review_percent,
        routing_weights.monetary_cost_percent,
        "human-review cost-proxy adjustment",
    )?;
    let total_adjustment_microunits = checked_sum_costs(
        [
            retry_rework_adjustment_microunits,
            human_review_adjustment_microunits,
        ],
        "total cost-proxy adjustment",
    )?;
    let total_score_microunits = checked_sum_costs(
        [
            legacy_baseline_score_microunits,
            total_adjustment_microunits,
        ],
        "legacy baseline plus cost-proxy adjustments",
    )?;
    Ok(ScoreBreakdown {
        posterior_quality_basis_points,
        authority_quality_basis_points,
        expected_total_cost_per_accepted_task_microunits,
        pool_pressure_cost_microunits,
        entitlement_scarcity_cost_microunits,
        observed_consumption_cost_microunits,
        pool_opportunity_cost_microunits,
        marginal_cost_microunits,
        retry_cost_microunits,
        degrade_cost_microunits,
        trait_risk_cost_microunits,
        downstream_amplification_cost_microunits,
        cross_family_audit_discount_microunits,
        expiring_quota_burndown_discount_microunits,
        switch_transition,
        switch_cost_origin: switch.origin,
        switch_cost_estimate: switch.estimate,
        configured_switch_cost_microunits,
        configured_switch_cost_origin,
        applied_switch_cost_microunits,
        switch_cost_microunits,
        routing_score_semantics: RoutingScoreSemantics::LegacyBaselinePlusCostProxyAdjustmentsV1,
        routing_tradeoff_weights: routing_weights.clone(),
        legacy_baseline_score_microunits,
        retry_rework_cost_proxy_microunits,
        human_review_cost_proxy_microunits,
        retry_rework_adjustment_microunits,
        human_review_adjustment_microunits,
        total_adjustment_microunits,
        total_score_microunits,
    })
}

fn validate_retry_history_bounds(signals: &DynamicSignals) -> Result<(), SelectionError> {
    if signals.retry_count == 0 && !signals.prior_failed_choices.is_empty() {
        return invalid(
            "signals.prior_failed_choices requires signals.retry_count to be greater than zero",
        );
    }
    let max_prior_failed = if signals.previous_choice.is_some() {
        usize::try_from(signals.retry_count.saturating_sub(1)).unwrap_or(usize::MAX)
    } else {
        usize::try_from(signals.retry_count).unwrap_or(usize::MAX)
    };
    if signals.prior_failed_choices.len() > max_prior_failed {
        return invalid(
            "signals.prior_failed_choices exceeds the retries recorded by signals.retry_count",
        );
    }
    Ok(())
}

fn is_superseded_by_higher_same_model_effort(
    input: &SelectionInput,
    candidates: &[CandidateEvaluation],
    evaluation: &CandidateEvaluation,
) -> bool {
    input.signals.retry_count > 0
        && input.signals.budget_signal != BudgetSignal::Degrade
        && highest_failed_effort_for_model(
            &input.signals,
            &evaluation.candidate.runtime,
            &evaluation.candidate.model,
        ) == Some(evaluation.candidate.effort)
        && candidates.iter().any(|other| {
            other.eligible
                && other.candidate.runtime == evaluation.candidate.runtime
                && other.candidate.account_id == evaluation.candidate.account_id
                && other.candidate.model == evaluation.candidate.model
                && other.candidate.effort > evaluation.candidate.effort
        })
}

fn is_retried_failed_candidate(signals: &DynamicSignals, candidate: &CandidateKey) -> bool {
    signals.retry_count > 0
        && (signals.previous_choice.as_ref() == Some(candidate)
            || signals.prior_failed_choices.contains(candidate))
}

fn highest_failed_effort(signals: &DynamicSignals) -> Option<ReasoningEffort> {
    if signals.retry_count == 0 {
        return None;
    }
    signals
        .previous_choice
        .iter()
        .chain(signals.prior_failed_choices.iter())
        .map(|prior| prior.effort)
        .max()
}

fn highest_failed_effort_for_model(
    signals: &DynamicSignals,
    runtime: &str,
    model: &str,
) -> Option<ReasoningEffort> {
    if signals.retry_count == 0 {
        return None;
    }
    signals
        .previous_choice
        .iter()
        .chain(signals.prior_failed_choices.iter())
        .filter(|prior| prior.runtime == runtime && prior.model == model)
        .map(|prior| prior.effort)
        .max()
}

fn canonical_switch_transition(
    previous: Option<&CandidateKey>,
    candidate: &CandidateKey,
) -> TransitionClass {
    let Some(previous) = previous else {
        return TransitionClass::Continue;
    };
    if previous.runtime != candidate.runtime {
        TransitionClass::RuntimeAdapterChange
    } else if previous.model != candidate.model {
        TransitionClass::ModelChangeSameRuntime
    } else {
        TransitionClass::Continue
    }
}

fn automatic_choice(
    input: &SelectionInput,
    candidates: &[CandidateEvaluation],
) -> Result<Option<SelectedChoice>, SelectionError> {
    let eligible = candidates.iter().filter(|candidate| candidate.eligible);
    if input.task.authority_role.requires_exact_judgment_evidence() {
        if let Some(candidate) = eligible
            .clone()
            .filter(|candidate| !candidate.strong_gate_fallback)
            .min_by(|left, right| candidate_score_order(input, left, right))
        {
            return selected_choice(candidate, automatic_score_choice_reason(input)).map(Some);
        }
        if let Some(candidate) = eligible
            .filter(|candidate| candidate.strong_gate_fallback)
            .max_by(|left, right| {
                prior_strength(input, left)
                    .cmp(&prior_strength(input, right))
                    .then_with(|| {
                        soft_reached_rank(input, &right.candidate)
                            .cmp(&soft_reached_rank(input, &left.candidate))
                    })
                    .then_with(|| {
                        billing_pool_preference_rank(input, &right.candidate)
                            .cmp(&billing_pool_preference_rank(input, &left.candidate))
                    })
                    .then_with(|| {
                        reset_remaining_tie_break(input, &right.candidate)
                            .cmp(&reset_remaining_tie_break(input, &left.candidate))
                    })
                    .then_with(|| right.candidate.cmp(&left.candidate))
            })
        {
            return selected_choice(candidate, ChoiceReason::StrongestNoEvidenceJudgmentFallback)
                .map(Some);
        }
        return Ok(None);
    }
    eligible
        .min_by(|left, right| candidate_score_order(input, left, right))
        .map(|candidate| selected_choice(candidate, automatic_score_choice_reason(input)))
        .transpose()
}

fn automatic_score_choice_reason(input: &SelectionInput) -> ChoiceReason {
    let weights = &input.resolved_objective_profile.profile.tradeoffs;
    if weights.monetary_cost_percent == 100
        && weights.quota_consumption_percent == 0
        && weights.latency_percent == 0
        && weights.retry_rework_percent == 0
        && weights.human_review_percent == 0
    {
        ChoiceReason::LowestExpectedTotalCostPerAcceptedTask
    } else {
        ChoiceReason::LowestLegacyBaselinePlusCostProxyAdjustments
    }
}

fn environment_fallback_choice(
    input: &SelectionInput,
    candidates: &[CandidateEvaluation],
    enforce_retry_escalation: bool,
) -> Result<Option<(SelectedChoice, EnvironmentFallbackTransition)>, SelectionError> {
    let Some(transition) = environment_fallback_transition(input) else {
        return Ok(None);
    };
    let Some(evaluation) = candidates.iter().find(|evaluation| {
        evaluation.candidate == transition.target
            && evaluation.eligible
            && (!enforce_retry_escalation
                || !is_superseded_by_higher_same_model_effort(input, candidates, evaluation))
    }) else {
        return Ok(None);
    };
    Ok(Some((
        selected_choice(evaluation, ChoiceReason::OneShotEnvironmentFallback)?,
        transition,
    )))
}

fn environment_fallback_transition(
    input: &SelectionInput,
) -> Option<EnvironmentFallbackTransition> {
    let previous = input.signals.previous_choice.as_ref()?;
    let rejection = input
        .signals
        .environment_rejections
        .iter()
        .find(|rejection| rejection.candidate == *previous && !rejection.fallback_transition_used);
    let rejection = rejection?;
    let prior = input
        .priors
        .models
        .iter()
        .find(|prior| prior.runtime == previous.runtime && prior.model == previous.model);
    let fallback = prior.and_then(|prior| {
        prior
            .one_shot_environment_fallbacks
            .iter()
            .find(|fallback| fallback.rejection_code == rejection.rejection_code)
    })?;
    let target = CandidateKey {
        runtime: fallback.target_runtime.clone(),
        account_id: previous
            .account_id
            .clone()
            .filter(|_| fallback.target_runtime == previous.runtime),
        model: fallback.target_model.clone(),
        effort: fallback.target_effort,
    };
    Some(EnvironmentFallbackTransition {
        source: previous.clone(),
        target,
        rejection_code: rejection.rejection_code.clone(),
        evidence_id: rejection.evidence_id.clone(),
        transition_ordinal: 1,
        maximum_transitions: 1,
    })
}

fn selected_choice(
    evaluation: &CandidateEvaluation,
    reason: ChoiceReason,
) -> Result<SelectedChoice, SelectionError> {
    let score = evaluation.score.as_ref().ok_or_else(|| {
        SelectionError::InvalidInput(format!(
            "eligible candidate '{}:{}:{:?}' has no score",
            evaluation.candidate.runtime, evaluation.candidate.model, evaluation.candidate.effort
        ))
    })?;
    Ok(SelectedChoice {
        candidate: evaluation.candidate.clone(),
        switch_transition: score.switch_transition,
        switch_cost_origin: score.switch_cost_origin,
        switch_cost_estimate: score.switch_cost_estimate.clone(),
        configured_switch_cost_microunits: score.configured_switch_cost_microunits,
        configured_switch_cost_origin: score.configured_switch_cost_origin,
        applied_switch_cost_microunits: score.applied_switch_cost_microunits,
        switch_cost_microunits: score.switch_cost_microunits,
        total_score_microunits: score.total_score_microunits,
        reason,
    })
}

fn runner_ups(
    input: &SelectionInput,
    candidates: &[CandidateEvaluation],
    choice: Option<&SelectedChoice>,
) -> Result<Vec<RankedScore>, SelectionError> {
    let mut scored = candidates
        .iter()
        .filter(|candidate| candidate.eligible)
        .filter(|candidate| choice.is_none_or(|choice| choice.candidate != candidate.candidate))
        .filter_map(|candidate| {
            candidate
                .score
                .as_ref()
                .map(|score| (candidate.candidate.clone(), score))
        })
        .collect::<Vec<_>>();
    scored.sort_by(|left, right| {
        left.1
            .total_score_microunits
            .cmp(&right.1.total_score_microunits)
            .then_with(|| {
                soft_reached_rank(input, &left.0).cmp(&soft_reached_rank(input, &right.0))
            })
            .then_with(|| {
                billing_pool_preference_rank(input, &left.0)
                    .cmp(&billing_pool_preference_rank(input, &right.0))
            })
            .then_with(|| {
                reset_remaining_tie_break(input, &left.0)
                    .cmp(&reset_remaining_tie_break(input, &right.0))
            })
            .then_with(|| left.0.cmp(&right.0))
    });
    let mut ranked = Vec::with_capacity(scored.len());
    for (index, (candidate, score)) in scored.into_iter().enumerate() {
        let ordinal = index.checked_add(2).ok_or_else(|| {
            SelectionError::InvalidInput("runner-up rank overflowed usize".to_string())
        })?;
        ranked.push(RankedScore {
            rank: usize_to_u32(ordinal, "runner-up rank")?,
            candidate,
            switch_transition: score.switch_transition,
            switch_cost_origin: score.switch_cost_origin,
            switch_cost_estimate: score.switch_cost_estimate.clone(),
            configured_switch_cost_microunits: score.configured_switch_cost_microunits,
            configured_switch_cost_origin: score.configured_switch_cost_origin,
            applied_switch_cost_microunits: score.applied_switch_cost_microunits,
            switch_cost_microunits: score.switch_cost_microunits,
            total_score_microunits: score.total_score_microunits,
        });
    }
    Ok(ranked)
}

fn candidate_score_order(
    input: &SelectionInput,
    left: &&CandidateEvaluation,
    right: &&CandidateEvaluation,
) -> Ordering {
    evaluation_score(left)
        .cmp(&evaluation_score(right))
        .then_with(|| {
            soft_reached_rank(input, &left.candidate)
                .cmp(&soft_reached_rank(input, &right.candidate))
        })
        .then_with(|| {
            billing_pool_preference_rank(input, &left.candidate)
                .cmp(&billing_pool_preference_rank(input, &right.candidate))
        })
        .then_with(|| {
            reset_remaining_tie_break(input, &left.candidate)
                .cmp(&reset_remaining_tie_break(input, &right.candidate))
        })
        .then_with(|| left.candidate.cmp(&right.candidate))
}

/// `1` when the candidate's pool crossed its operator soft threshold, else
/// `0`: a soft-reached pool ranks below an otherwise equal pool within limits.
fn soft_reached_rank(input: &SelectionInput, candidate: &CandidateKey) -> u8 {
    u8::from(
        pool_for_candidate(input, candidate)
            .ok()
            .flatten()
            .is_some_and(|pool| pool.soft_reached),
    )
}

/// Exact total-score ties are broken by billing pool preference before the
/// canonical CandidateKey order: unexhausted SubscriptionIncluded pools come
/// first, unexhausted PrepaidCredits second, unspecified kinds third, and
/// Metered or exhausted pools last.
fn billing_pool_preference_rank(input: &SelectionInput, candidate: &CandidateKey) -> u8 {
    pool_for_candidate(input, candidate)
        .ok()
        .flatten()
        .map(|pool| {
            if pool.exhausted || (pool.entitlement_bounded && pool.entitlement_remaining_units == 0)
            {
                3
            } else {
                match pool.pool_kind {
                    Some(PoolKind::SubscriptionIncluded) => 0,
                    Some(PoolKind::PrepaidCredits) => 1,
                    Some(PoolKind::Metered) => 3,
                    None => 2,
                }
            }
        })
        .unwrap_or(2)
}

fn evaluation_score(candidate: &CandidateEvaluation) -> u64 {
    candidate
        .score
        .as_ref()
        .map(|score| score.total_score_microunits)
        .unwrap_or(u64::MAX)
}

fn prior_strength(input: &SelectionInput, candidate: &CandidateEvaluation) -> u16 {
    input
        .priors
        .models
        .iter()
        .find(|prior| {
            prior.runtime == candidate.candidate.runtime && prior.model == candidate.candidate.model
        })
        .map(|prior| prior.strength_rank)
        .unwrap_or_default()
}

/// Whether a recorded outcome counts as evidence for `candidate`. A past outcome
/// recorded before account-level routing (`account_id: None`) still counts for
/// every account of the same runtime, model and effort.
fn outcome_matches_candidate(outcome: &CandidateKey, candidate: &CandidateKey) -> bool {
    outcome == candidate
        || (candidate.account_id.is_some()
            && outcome.account_id.is_none()
            && outcome.runtime == candidate.runtime
            && outcome.model == candidate.model
            && outcome.effort == candidate.effort)
}

pub(super) fn ledger_summary(
    input: &SelectionInput,
    candidate: &CandidateKey,
) -> Result<LedgerSummary, SelectionError> {
    let matching = input
        .outcomes
        .iter()
        .filter(|record| {
            record.task == input.task
                && record.assignment_shape_identity == input.assignment_shape_identity
                && outcome_matches_candidate(&record.candidate, candidate)
        })
        .collect::<Vec<_>>();
    let accepted = matching
        .iter()
        .filter(|record| record.result == OutcomeResult::Accepted)
        .count();
    let rejected = matching
        .iter()
        .filter(|record| record.result == OutcomeResult::Rejected)
        .count();
    let blocked = matching
        .iter()
        .filter(|record| record.result == OutcomeResult::Blocked)
        .count();
    let quality_attempts = matching
        .iter()
        .filter(|record| {
            record.result == OutcomeResult::Accepted
                || (record.result == OutcomeResult::Rejected
                    && record.failure_class == Some(FailureClass::ModelQuality))
        })
        .count();
    let environment_failure_count = matching
        .iter()
        .map(|record| record.environment_failures.len())
        .try_fold(0usize, |total, count| total.checked_add(count))
        .ok_or_else(|| {
            SelectionError::InvalidInput(
                "environment failure evidence count overflowed usize".to_string(),
            )
        })?;
    let execution = sum_cost(&matching, |record| record.execution_cost_microunits)?;
    let review = sum_cost(&matching, |record| record.review_cost_microunits)?;
    let rework = sum_cost(&matching, |record| record.rework_cost_microunits)?;
    let rereview = sum_cost(&matching, |record| record.rereview_cost_microunits)?;
    let environment = sum_cost(&matching, |record| record.environment_cost_microunits)?;
    let mut amplification_samples = 0u32;
    let mut downstream_worker_cost_microunits = 0u64;
    let mut downstream_retry_count = 0u32;
    let mut downstream_churn_count = 0u32;
    let mut downstream_conflict_count = 0u32;
    let mut planner_tokens_sum = 0u128;
    let mut downstream_tokens_sum = 0u128;
    for record in &matching {
        if let Some(amplification) = &record.amplification {
            amplification_samples = amplification_samples.checked_add(1).ok_or_else(|| {
                SelectionError::InvalidInput("amplification sample count overflowed".to_string())
            })?;
            downstream_worker_cost_microunits = downstream_worker_cost_microunits
                .checked_add(amplification.downstream_worker_cost_microunits)
                .ok_or_else(|| {
                    SelectionError::InvalidInput(
                        "downstream worker cost sum overflowed".to_string(),
                    )
                })?;
            downstream_retry_count = downstream_retry_count
                .checked_add(amplification.retry_count)
                .ok_or_else(|| {
                    SelectionError::InvalidInput("downstream retry count overflowed".to_string())
                })?;
            downstream_churn_count = downstream_churn_count
                .checked_add(amplification.churn_count)
                .ok_or_else(|| {
                    SelectionError::InvalidInput("downstream churn count overflowed".to_string())
                })?;
            downstream_conflict_count = downstream_conflict_count
                .checked_add(amplification.conflict_count)
                .ok_or_else(|| {
                    SelectionError::InvalidInput("downstream conflict count overflowed".to_string())
                })?;
            planner_tokens_sum = planner_tokens_sum
                .checked_add(u128::from(amplification.planner_tokens))
                .ok_or_else(|| {
                    SelectionError::InvalidInput("planner token sum overflowed".to_string())
                })?;
            downstream_tokens_sum = downstream_tokens_sum
                .checked_add(u128::from(amplification.downstream_worker_tokens))
                .ok_or_else(|| {
                    SelectionError::InvalidInput(
                        "downstream worker token sum overflowed".to_string(),
                    )
                })?;
        }
    }
    let mean_amplification_ratio_bp = if amplification_samples == 0 {
        None
    } else if planner_tokens_sum == 0 {
        (downstream_tokens_sum == 0).then_some(0)
    } else {
        let scaled = downstream_tokens_sum
            .checked_mul(10_000)
            .and_then(|v| v.checked_add(planner_tokens_sum / 2))
            .ok_or_else(|| {
                SelectionError::InvalidInput("mean amplification ratio overflowed".to_string())
            })?;
        let ratio = scaled / planner_tokens_sum;
        Some(u32::try_from(ratio.min(u128::from(u32::MAX))).unwrap_or(u32::MAX))
    };
    Ok(LedgerSummary {
        matching_attempts: usize_to_u32(matching.len(), "matching attempt count")?,
        accepted: usize_to_u32(accepted, "accepted attempt count")?,
        rejected: usize_to_u32(rejected, "rejected attempt count")?,
        blocked: usize_to_u32(blocked, "blocked attempt count")?,
        quality_attempts: usize_to_u32(quality_attempts, "quality attempt count")?,
        environment_failure_count: usize_to_u32(
            environment_failure_count,
            "environment failure count",
        )?,
        execution_cost_microunits: execution,
        review_cost_microunits: review,
        rework_cost_microunits: rework,
        rereview_cost_microunits: rereview,
        environment_cost_microunits: environment,
        total_cycle_cost_microunits: checked_sum_costs(
            [execution, review, rework, rereview, environment],
            "outcome ledger total cycle cost",
        )?,
        amplification_samples,
        downstream_worker_cost_microunits,
        downstream_retry_count,
        downstream_churn_count,
        downstream_conflict_count,
        mean_amplification_ratio_bp,
    })
}

/// Calibrate provisional (`sample_size == 1`) class-fit priors with weighted multi-benchmark
/// relative quality when fresh `TaskQuality` public benchmarks match the lane and task class.
/// Measured operator priors (`sample_size > 1`) are preserved verbatim.
fn estimated_api_cost_microunits(
    pricing: ApiTokenPricing,
    task: &TaskProfile,
    effort: ReasoningEffort,
) -> Result<u64, SelectionError> {
    let uncached_input_tokens: u128 = match task.context {
        ContextSize::Small => 2_000,
        ContextSize::Medium | ContextSize::Unknown => 4_000,
        ContextSize::Large => 8_000,
        ContextSize::Long => 16_000,
    };
    let cached_turns: u128 = match task.horizon {
        TaskHorizon::Short => 2,
        TaskHorizon::Medium | TaskHorizon::Unknown => 3,
        TaskHorizon::Long => 4,
    };
    let cached_input_tokens = uncached_input_tokens * cached_turns;
    let base_output_tokens: u128 = match effort {
        ReasoningEffort::None => 800,
        ReasoningEffort::Minimal => 1_000,
        ReasoningEffort::Low => 1_500,
        ReasoningEffort::Medium => 2_500,
        ReasoningEffort::High => 4_000,
        ReasoningEffort::Xhigh => 5_800,
        ReasoningEffort::Max => 8_500,
        ReasoningEffort::Ultra => 12_000,
    };
    let boundedness_percent: u128 = match task.boundedness {
        Boundedness::TightlyBounded => 100,
        Boundedness::Bounded | Boundedness::Unknown => 125,
        Boundedness::CrossCutting => 150,
    };
    let output_tokens = (base_output_tokens * boundedness_percent) / 100;
    let total_pico_usd = uncached_input_tokens
        .checked_mul(u128::from(pricing.input_microusd_per_mtok))
        .and_then(|input_cost| {
            cached_input_tokens
                .checked_mul(u128::from(pricing.cached_input_microusd_per_mtok))
                .and_then(|cached_cost| input_cost.checked_add(cached_cost))
        })
        .and_then(|input_total| {
            output_tokens
                .checked_mul(u128::from(pricing.output_microusd_per_mtok))
                .and_then(|output_cost| input_total.checked_add(output_cost))
        })
        .ok_or_else(|| SelectionError::InvalidInput("API token cost overflowed".to_string()))?;
    let micro_usd = total_pico_usd / 1_000_000;
    let has_nonzero_price = pricing.input_microusd_per_mtok > 0
        || pricing.cached_input_microusd_per_mtok > 0
        || pricing.output_microusd_per_mtok > 0;
    u128_to_u64(
        if has_nonzero_price {
            micro_usd.max(1)
        } else {
            micro_usd
        },
        "API-equivalent task cost",
    )
}

fn is_windowed_subscription_pool(pool: &RuntimePoolState) -> bool {
    !matches!(
        pool.pool_kind,
        Some(crate::optimizer::quota_pools::PoolKind::Metered)
    ) && (pool.entitlement_bounded || pool.reset_remaining_basis_points.is_some())
}

/// On an unexhausted windowed subscription pool with a known reset horizon, unused
/// quota evaporates at reset for zero marginal cash cost. Discount the derived
/// execution cost by `reset_remaining_basis_points` so imminent resets prefer the
/// highest-quality model inside that expiring subscription rather than downgrading
/// to a weaker sibling.
pub(super) fn effective_pool_execution_cost_microunits(
    raw_api_cost: u64,
    pool: Option<&RuntimePoolState>,
) -> Result<u64, SelectionError> {
    let Some(pool) = pool else {
        return Ok(raw_api_cost);
    };
    // An unexhausted SubscriptionIncluded pool with remaining capacity is a
    // sunk entitlement: its marginal execution cost scales with the effective
    // usage scarcity (pool pressure and entitlement scarcity, each of which
    // already incorporates reset_remaining_basis_points once). A pool with
    // headroom stays cheaper than metered cash cost and rises to the raw price
    // as quota tightens or exhausts.
    if pool.pool_kind == Some(PoolKind::SubscriptionIncluded)
        && !pool.exhausted
        && !(pool.entitlement_bounded && pool.entitlement_remaining_units == 0)
    {
        let usage_scarcity_bp = effective_pool_pressure_bp(pool)
            .max(effective_entitlement_scarcity_bp(pool)?)
            .min(10_000);
        return scale_basis_points(
            raw_api_cost,
            usage_scarcity_bp,
            "subscription-included execution cost",
        );
    }
    if !is_windowed_subscription_pool(pool)
        || pool.exhausted
        || (pool.entitlement_bounded && pool.entitlement_remaining_units == 0)
    {
        return Ok(raw_api_cost);
    }
    match pool.reset_remaining_basis_points {
        Some(reset_bp) => scale_basis_points(
            raw_api_cost,
            reset_bp.min(10_000),
            "reset-discounted subscription execution cost",
        ),
        None => Ok(raw_api_cost),
    }
}

fn task_review_baseline_microunits(task: &TaskProfile) -> u64 {
    let base = match task.boundedness {
        Boundedness::TightlyBounded => 10_000,
        Boundedness::Bounded | Boundedness::Unknown => 15_000,
        Boundedness::CrossCutting => 25_000,
    };
    let risk_percent = match task.risk {
        RiskLevel::Low | RiskLevel::Medium | RiskLevel::Unknown => 100,
        RiskLevel::High => 250,
        RiskLevel::Critical => 900,
    };
    (base * risk_percent) / 100
}

fn effective_class_fit(
    class_fit: &ClassFitPrior,
    prior: &ModelPrior,
    priors: &PriorDataset,
    candidate: &CandidateKey,
    task: &TaskProfile,
    pool: Option<&RuntimePoolState>,
) -> Result<ClassFitPrior, SelectionError> {
    let mut calibrated = class_fit.clone();
    if calibrated.sample_size == 1 {
        if let Some(bench_quality_bp) = priors.benchmark_calibrated_quality_bp(candidate, task) {
            calibrated.quality_basis_points = bench_quality_bp;
        }
    }
    let has_explicit_prior_costs = calibrated.execution_cost_microunits > 0
        || calibrated.review_cost_microunits > 0
        || calibrated.rework_cost_microunits > 0
        || calibrated.rereview_cost_microunits > 0;
    if !has_explicit_prior_costs {
        if let Some(pricing) = prior.api_pricing {
            let raw_api_cost = estimated_api_cost_microunits(pricing, task, candidate.effort)?;
            let execution_cost = effective_pool_execution_cost_microunits(raw_api_cost, pool)?;
            let failure_bp = 10_000u16.saturating_sub(calibrated.quality_basis_points);
            let rework_cost =
                scale_basis_points(execution_cost, failure_bp, "API-derived rework cost")?;
            let base_review_cost = task_review_baseline_microunits(task);
            let defect_audit_cost = u128_to_u64(
                (u128::from(base_review_cost) * u128::from(failure_bp)) / 1_000,
                "API-derived defect audit review cost",
            )?;
            let review_cost = checked_sum_costs(
                [base_review_cost, defect_audit_cost],
                "API-derived quality-scaled review cost",
            )?;
            let rereview_cost =
                scale_basis_points(review_cost, failure_bp, "API-derived rereview cost")?;
            calibrated.execution_cost_microunits = execution_cost;
            calibrated.rework_cost_microunits = rework_cost;
            calibrated.review_cost_microunits = review_cost;
            calibrated.rereview_cost_microunits = rereview_cost;
        }
    }
    Ok(calibrated)
}

/// Computes the opportunity cost of spending an entitlement-bounded subscription pool
/// that is shared across multiple models (e.g., a flagship subscription containing both
/// a frontier model and a weaker sibling model).
///
/// - Metered / unbounded pools (`!entitlement_bounded` or `PoolKind::Metered`, such as
///   pay-as-you-go APIs) incur zero shared-subscription opportunity cost.
/// - For entitlement-bounded pools, all available non-prohibited sibling models sharing
///   the same pool (`pool_reference` when present, otherwise `runtime`) define the pool's
///   flagship API-equivalent value `pool_flagship_api_cost` and `pool_max_strength_rank`.
/// - Spending that shared subscription on a weaker sibling model (`strength_rank <
///   pool_max_strength_rank`) incurs a subscription-dilution surcharge proportional to
///   `(pool_flagship_api_cost - candidate_api_cost)`, discounted to zero when the quota
///   window is about to reset (`reset_remaining_basis_points == 0`), and rising to full
///   gap under usage pressure.
/// - Under usage pressure, all models in the bounded pool also incur flagship-scaled
///   scarcity cost proportional to `pool_flagship_api_cost * usage_scarcity_bp`.
fn shared_pool_opportunity_cost_microunits(
    input: &SelectionInput,
    profile: &SelectorCalibration,
    pool: &RuntimePoolState,
    prior: Option<&ModelPrior>,
    candidate: &CandidateKey,
    quality_bp: u16,
) -> Result<u64, SelectionError> {
    if !is_windowed_subscription_pool(pool) {
        return Ok(0);
    }
    let Some(candidate_prior) = prior else {
        return Ok(0);
    };
    let Some(candidate_pricing) = candidate_prior.api_pricing else {
        return Ok(0);
    };
    let candidate_api_cost =
        estimated_api_cost_microunits(candidate_pricing, &input.task, candidate.effort)?;

    let matching_runtimes: BTreeSet<&str> = match pool.pool_reference.as_ref() {
        Some(reference) => input
            .pools
            .iter()
            .filter(|other| other.pool_reference.as_ref() == Some(reference))
            .map(|other| other.runtime.as_str())
            .collect(),
        None => BTreeSet::from([pool.runtime.as_str()]),
    };

    let mut pool_max_strength_rank = candidate_prior.strength_rank;
    let mut pool_flagship_api_cost = candidate_api_cost;
    for catalog in &input.catalogs {
        if !matching_runtimes.contains(catalog.runtime.as_str())
            || input
                .constraints
                .forbidden_runtimes
                .contains(&catalog.runtime)
        {
            continue;
        }
        for model in &catalog.models {
            if !model.available || input.constraints.forbidden_models.contains(&model.model) {
                continue;
            }
            if let Some(group) = pool.quota_group.as_deref() {
                if catalog.runtime == "antigravity"
                    && crate::runtime_adapter::antigravity::antigravity_model_quota_group(
                        &model.model,
                    ) != group
                {
                    continue;
                }
            }
            let Some(peer_prior) = input
                .priors
                .models
                .iter()
                .find(|entry| entry.runtime == catalog.runtime && entry.model == model.model)
            else {
                continue;
            };
            if peer_prior.prohibited {
                continue;
            }
            pool_max_strength_rank = pool_max_strength_rank.max(peer_prior.strength_rank);
            if let Some(peer_pricing) = peer_prior.api_pricing {
                let representative_effort = model
                    .supported_efforts
                    .iter()
                    .copied()
                    .filter(|effort| *effort <= ReasoningEffort::High)
                    .max()
                    .or_else(|| model.supported_efforts.iter().copied().min())
                    .unwrap_or(candidate.effort);
                let peer_api_cost = estimated_api_cost_microunits(
                    peer_pricing,
                    &input.task,
                    representative_effort,
                )?;
                pool_flagship_api_cost = pool_flagship_api_cost.max(peer_api_cost);
            }
        }
    }

    let retention_bp = if pool.exhausted {
        10_000
    } else {
        pool.reset_remaining_basis_points
            .unwrap_or(10_000)
            .min(10_000)
    };
    let usage_scarcity_bp =
        effective_pool_pressure_bp(pool).max(effective_entitlement_scarcity_bp(pool)?);

    let dilution_microunits = if candidate_prior.strength_rank < pool_max_strength_rank
        && pool_flagship_api_cost > candidate_api_cost
    {
        let gap = pool_flagship_api_cost - candidate_api_cost;
        let capped_base_gap = gap.min(profile.pool_pressure_full_cost_microunits);
        let base_dilution = scale_basis_points(
            scale_basis_points(
                capped_base_gap,
                2_500,
                "shared-pool baseline dilution score",
            )?,
            retention_bp,
            "shared-pool retention-weighted dilution score",
        )?;
        let scarcity_dilution = scale_basis_points(
            gap,
            usage_scarcity_bp,
            "shared-pool scarcity dilution score",
        )?;
        base_dilution.max(scarcity_dilution)
    } else {
        0
    };

    let flagship_scarcity_microunits = scale_basis_points(
        pool_flagship_api_cost,
        usage_scarcity_bp,
        "shared-pool flagship scarcity score",
    )?;
    let raw_opportunity_cost = checked_sum_costs(
        [dilution_microunits, flagship_scarcity_microunits],
        "shared-pool opportunity cost",
    )?;
    if raw_opportunity_cost == 0 {
        return Ok(0);
    }
    normalize_cost_per_accepted(
        raw_opportunity_cost,
        quality_bp.max(1),
        "shared-pool opportunity cost per accepted task",
    )
}

fn posterior_quality_basis_points(
    class_fit: &ClassFitPrior,
    ledger: &LedgerSummary,
) -> Result<u16, SelectionError> {
    let accepted = u128::from(ledger.accepted);
    let local_quality_attempts = u128::from(ledger.quality_attempts);
    let prior_samples = u128::from(class_fit.sample_size);
    let denominator = prior_samples
        .checked_add(local_quality_attempts)
        .ok_or_else(|| {
            SelectionError::InvalidInput("quality denominator overflowed".to_string())
        })?;
    if denominator == 0 {
        return Ok(0);
    }
    let numerator = u128::from(class_fit.quality_basis_points)
        .checked_mul(prior_samples)
        .and_then(|prior| {
            accepted
                .checked_mul(10_000)
                .and_then(|local| prior.checked_add(local))
        })
        .ok_or_else(|| SelectionError::InvalidInput("quality numerator overflowed".to_string()))?;
    Ok((numerator / denominator).min(10_000) as u16)
}

fn task_risk_trait_multiplier_bp(risk: RiskLevel) -> u16 {
    match risk {
        RiskLevel::Low => 2_500,
        RiskLevel::Medium => 6_000,
        RiskLevel::High => 10_000,
        RiskLevel::Critical | RiskLevel::Unknown => 15_000,
    }
}

const DEFAULT_TRAIT_PRIOR_SAMPLES: u128 = 2;

struct BehavioralTraitLedger {
    quality_attempts: u32,
    omission_rejections: u32,
    reward_hack_rejections: u32,
}

fn model_behavioral_trait_ledger(
    outcomes: &[OutcomeRecord],
    candidate: &CandidateKey,
) -> Result<BehavioralTraitLedger, SelectionError> {
    let mut classified_attempts = 0usize;
    let mut omission_rejections = 0usize;
    let mut reward_hack_rejections = 0usize;
    for record in outcomes {
        if record.candidate.runtime != candidate.runtime
            || record.candidate.model != candidate.model
        {
            continue;
        }
        if record.result == OutcomeResult::Accepted {
            classified_attempts += 1;
            continue;
        }
        if record.result == OutcomeResult::Rejected
            && record.failure_class == Some(FailureClass::ModelQuality)
        {
            // Only count rejections with a classified quality_failure_mode so unclassified
            // legacy rejections never dilute the posterior denominator.
            match record.quality_failure_mode {
                Some(QualityFailureMode::Omission) => {
                    classified_attempts += 1;
                    omission_rejections += 1;
                }
                Some(QualityFailureMode::RewardHack) => {
                    classified_attempts += 1;
                    reward_hack_rejections += 1;
                }
                Some(QualityFailureMode::Other) => {
                    classified_attempts += 1;
                }
                None => {}
            }
        }
    }
    Ok(BehavioralTraitLedger {
        quality_attempts: usize_to_u32(classified_attempts, "model quality attempt count")?,
        omission_rejections: usize_to_u32(omission_rejections, "model omission rejection count")?,
        reward_hack_rejections: usize_to_u32(
            reward_hack_rejections,
            "model reward-hack rejection count",
        )?,
    })
}

fn posterior_trait_rate_bp(prior_bp: u16, observed_events: u32, observed_attempts: u32) -> u16 {
    if prior_bp == 0 && observed_events == 0 {
        return 0;
    }
    let denominator = DEFAULT_TRAIT_PRIOR_SAMPLES + u128::from(observed_attempts);
    let numerator =
        u128::from(prior_bp) * DEFAULT_TRAIT_PRIOR_SAMPLES + u128::from(observed_events) * 10_000;
    (numerator / denominator).min(10_000) as u16
}

fn behavioral_trait_risk_cost_microunits(
    profile: &SelectorCalibration,
    task: &TaskProfile,
    priors: &PriorDataset,
    prior: Option<&ModelPrior>,
    candidate: &CandidateKey,
    outcomes: &[OutcomeRecord],
    posterior_quality_basis_points: u16,
) -> Result<u64, SelectionError> {
    let trait_ledger = model_behavioral_trait_ledger(outcomes, candidate)?;
    let benchmark_risks = priors.public_benchmark_behavioral_risks(candidate, task);
    let prior_omission_bp = benchmark_risks
        .omission_risk_bp
        .unwrap_or_else(|| prior.map(|p| p.omission_risk_bp).unwrap_or(0));
    let prior_reward_hack_bp = benchmark_risks
        .reward_hack_risk_bp
        .unwrap_or_else(|| prior.map(|p| p.reward_hack_risk_bp).unwrap_or(0));
    let posterior_omission_bp = posterior_trait_rate_bp(
        prior_omission_bp,
        trait_ledger.omission_rejections,
        trait_ledger.quality_attempts,
    );
    let posterior_reward_hack_bp = posterior_trait_rate_bp(
        prior_reward_hack_bp,
        trait_ledger.reward_hack_rejections,
        trait_ledger.quality_attempts,
    );
    if (posterior_omission_bp == 0 || profile.omission_risk_full_cost_microunits == 0)
        && (posterior_reward_hack_bp == 0 || profile.reward_hack_risk_full_cost_microunits == 0)
    {
        return Ok(0);
    }
    let risk_mult_bp = task_risk_trait_multiplier_bp(task.risk);
    let audit_hack_mult_bp = if matches!(
        task.authority_role,
        AuthorityRole::AcceptanceGate | AuthorityRole::ReviewAuditor | AuthorityRole::Audit
    ) {
        // Reward hacking on an audit/gate role is amplified 1.5x.
        ((u32::from(risk_mult_bp) * 15_000) / 10_000).min(22_500) as u16
    } else {
        risk_mult_bp
    };
    let omission_base = scale_basis_points(
        profile.omission_risk_full_cost_microunits,
        posterior_omission_bp,
        "omission risk score",
    )?;
    let omission_scaled = scale_basis_points(omission_base, risk_mult_bp, "omission risk scaling")?;
    let hack_base = scale_basis_points(
        profile.reward_hack_risk_full_cost_microunits,
        posterior_reward_hack_bp,
        "reward-hack risk score",
    )?;
    let hack_scaled =
        scale_basis_points(hack_base, audit_hack_mult_bp, "reward-hack risk scaling")?;
    let raw_trait_cost =
        checked_sum_costs([omission_scaled, hack_scaled], "behavioral trait risk")?;
    if raw_trait_cost == 0 {
        return Ok(0);
    }
    normalize_cost_per_accepted(
        raw_trait_cost,
        posterior_quality_basis_points,
        "behavioral trait risk cost per accepted task",
    )
}

fn cross_family_audit_discount(
    profile: &SelectorCalibration,
    task: &TaskProfile,
    candidate: &CandidateKey,
    signals: &DynamicSignals,
) -> u64 {
    if profile.cross_family_audit_discount_microunits == 0 {
        return 0;
    }
    let is_audit_or_review = matches!(
        task.authority_role,
        AuthorityRole::AcceptanceGate | AuthorityRole::ReviewAuditor | AuthorityRole::Audit
    );
    if !is_audit_or_review {
        return 0;
    }
    let Some(author_runtime) = signals.review_author_runtime.as_deref() else {
        return 0;
    };
    if author_runtime != candidate.runtime {
        profile.cross_family_audit_discount_microunits
    } else {
        0
    }
}

pub(super) fn effective_pool_pressure_bp(pool: &RuntimePoolState) -> u16 {
    let raw_pressure_bp = pool.pool_pressure_basis_points.min(10_000);
    match pool.reset_remaining_basis_points {
        Some(reset_remaining_bp) if !pool.exhausted => {
            ((u128::from(raw_pressure_bp) * u128::from(reset_remaining_bp)) / 10_000).min(10_000)
                as u16
        }
        _ => raw_pressure_bp,
    }
}

pub(super) fn effective_entitlement_scarcity_bp(
    pool: &RuntimePoolState,
) -> Result<u16, SelectionError> {
    if !pool.entitlement_bounded {
        return Ok(0);
    }
    if pool.entitlement_capacity_units == 0 {
        return Ok(10_000);
    }
    let used = pool
        .entitlement_capacity_units
        .checked_sub(pool.entitlement_remaining_units)
        .ok_or_else(|| {
            SelectionError::InvalidInput(
                "remaining entitlement exceeds capacity while scoring".to_string(),
            )
        })?;
    let raw_scarcity_bp = ((u128::from(used) * 10_000)
        / u128::from(pool.entitlement_capacity_units))
    .min(10_000) as u16;
    Ok(match pool.reset_remaining_basis_points {
        Some(reset_remaining_bp) if !pool.exhausted && pool.entitlement_remaining_units > 0 => {
            ((u128::from(raw_scarcity_bp) * u128::from(reset_remaining_bp)) / 10_000).min(10_000)
                as u16
        }
        _ => raw_scarcity_bp,
    })
}

pub(crate) fn expiring_quota_burndown_bp(pool: &RuntimePoolState) -> Result<u16, SelectionError> {
    if !is_windowed_subscription_pool(pool)
        || pool
            .pool_reference
            .as_ref()
            .is_some_and(|reference| reference.window == ResetWindow::None)
        || pool.exhausted
        || (pool.entitlement_bounded && pool.entitlement_remaining_units == 0)
    {
        return Ok(0);
    }
    let Some(reset_remaining_bp) = pool.reset_remaining_basis_points else {
        return Ok(0);
    };
    let reset_bp = reset_remaining_bp.min(10_000);
    let pressure_rem_bp = 10_000u16.saturating_sub(pool.pool_pressure_basis_points.min(10_000));
    let remaining_quota_bp = if pool.entitlement_bounded && pool.entitlement_capacity_units > 0 {
        if pool.entitlement_remaining_units > pool.entitlement_capacity_units {
            return invalid("remaining entitlement exceeds capacity while scoring");
        }
        let entitlement_rem_bp = ((u128::from(pool.entitlement_remaining_units) * 10_000)
            / u128::from(pool.entitlement_capacity_units))
        .min(10_000) as u16;
        entitlement_rem_bp.min(pressure_rem_bp)
    } else {
        pressure_rem_bp
    };
    let expected_burn_bp = pool
        .expected_burn_before_reset_basis_points
        .map_or(reset_bp, |bp| bp.min(10_000));
    let surplus_bp = remaining_quota_bp.saturating_sub(expected_burn_bp);
    if surplus_bp == 0 {
        return Ok(0);
    }

    const SENSITIVITY: f64 = 2.0;
    const MAX_DISCOUNT_BP: f64 = 9_950.0;
    let surplus = f64::from(surplus_bp) / 10_000.0;
    let remaining_window = f64::from(reset_bp) / 10_000.0;
    let tau = remaining_window.max(0.005);
    let imminence = 1.0 - remaining_window;
    let exponent = -SENSITIVITY * (surplus / tau) * (0.25 + 0.75 * imminence);
    let discount_bp = -exponent.exp_m1() * 10_000.0;
    Ok(discount_bp.round().min(MAX_DISCOUNT_BP) as u16)
}

fn expected_cost_per_accepted(
    class_fit: &ClassFitPrior,
    ledger: &LedgerSummary,
) -> Result<u64, SelectionError> {
    let prior_cycle_cost = checked_sum_costs(
        [
            class_fit.execution_cost_microunits,
            class_fit.review_cost_microunits,
            class_fit.rework_cost_microunits,
            class_fit.rereview_cost_microunits,
        ],
        "prior cycle cost",
    )?;
    let prior_samples = u128::from(class_fit.sample_size);
    let total_cost = u128::from(prior_cycle_cost)
        .checked_mul(prior_samples)
        .and_then(|prior| prior.checked_add(u128::from(ledger.total_cycle_cost_microunits)))
        .ok_or_else(|| {
            SelectionError::InvalidInput("weighted cycle cost overflowed".to_string())
        })?;
    let accepted_basis_units = u128::from(class_fit.quality_basis_points)
        .checked_mul(prior_samples)
        .and_then(|prior| {
            u128::from(ledger.accepted)
                .checked_mul(10_000)
                .and_then(|local| prior.checked_add(local))
        })
        .ok_or_else(|| {
            SelectionError::InvalidInput("accepted-basis units overflowed".to_string())
        })?;
    if accepted_basis_units == 0 {
        return Ok(u64::MAX);
    }
    let scaled = total_cost.checked_mul(10_000).ok_or_else(|| {
        SelectionError::InvalidInput("accepted-task cost scaling overflowed".to_string())
    })?;
    u128_to_u64(
        scaled / accepted_basis_units,
        "expected cost per accepted task",
    )
}

fn expected_cost_component_per_accepted(
    prior_component_cost_microunits: u64,
    observed_component_cost_microunits: u64,
    class_fit: &ClassFitPrior,
    ledger: &LedgerSummary,
    context: &str,
) -> Result<u64, SelectionError> {
    let prior_samples = u128::from(class_fit.sample_size);
    let total_cost = u128::from(prior_component_cost_microunits)
        .checked_mul(prior_samples)
        .and_then(|prior| prior.checked_add(u128::from(observed_component_cost_microunits)))
        .ok_or_else(|| SelectionError::InvalidInput(format!("{context} numerator overflowed")))?;
    let accepted_basis_units = u128::from(class_fit.quality_basis_points)
        .checked_mul(prior_samples)
        .and_then(|prior| {
            u128::from(ledger.accepted)
                .checked_mul(10_000)
                .and_then(|local| prior.checked_add(local))
        })
        .ok_or_else(|| SelectionError::InvalidInput(format!("{context} denominator overflowed")))?;
    if accepted_basis_units == 0 {
        return Ok(u64::MAX);
    }
    let scaled = total_cost
        .checked_mul(10_000)
        .ok_or_else(|| SelectionError::InvalidInput(format!("{context} scaling overflowed")))?;
    u128_to_u64(scaled / accepted_basis_units, context)
}

fn proportional_cost_proxy_adjustment(
    cost_proxy_microunits: u64,
    adjustment_weight_percent: u32,
    monetary_baseline_weight_percent: u32,
    context: &str,
) -> Result<u64, SelectionError> {
    if adjustment_weight_percent == 0 {
        return Ok(0);
    }
    if monetary_baseline_weight_percent == 0 {
        return invalid(format!(
            "{context} requires a nonzero monetary baseline weight"
        ));
    }
    let weighted = u128::from(cost_proxy_microunits)
        .checked_mul(u128::from(adjustment_weight_percent))
        .ok_or_else(|| SelectionError::InvalidInput(format!("{context} overflowed")))?;
    u128_to_u64(
        weighted / u128::from(monetary_baseline_weight_percent),
        context,
    )
}

fn sum_cost<F>(records: &[&OutcomeRecord], value: F) -> Result<u64, SelectionError>
where
    F: Fn(&OutcomeRecord) -> u64,
{
    checked_sum_costs(
        records.iter().map(|record| value(record)),
        "outcome ledger cost",
    )
}

fn selection_triggers(input: &SelectionInput, catalogs_digest: &str) -> Vec<SelectionTrigger> {
    let mut triggers = Vec::new();
    if input.signals.retry_count > 0 {
        triggers.push(SelectionTrigger::Retry);
    }
    if input.signals.budget_signal == BudgetSignal::Degrade {
        triggers.push(SelectionTrigger::BudgetDegrade);
    }
    if input
        .signals
        .previous_catalog_digest
        .as_ref()
        .is_some_and(|previous| previous != catalogs_digest)
    {
        triggers.push(SelectionTrigger::CatalogChange);
    }
    if input.debug_override.is_some() {
        triggers.push(SelectionTrigger::DebugOverride);
    }
    if triggers.is_empty() {
        triggers.push(SelectionTrigger::Initial);
    }
    triggers.sort();
    triggers.dedup();
    triggers
}

fn input_digests(
    input: &SelectionInput,
    switch_cost_evidence: &[CandidateSwitchCostEvidence],
) -> Result<InputDigests, SelectionError> {
    Ok(InputDigests {
        normalized_input: digest(input)?,
        switch_cost_evidence: digest(switch_cost_evidence)?,
        task: match &input.assignment_shape_identity {
            Some(identity) => digest(&(&input.task, identity))?,
            None => digest(&input.task)?,
        },
        catalogs: digest(&input.catalogs)?,
        pools: digest(&input.pools)?,
        constraints: digest(&input.constraints)?,
        priors: digest(&input.priors)?,
        resolved_objective_profile: digest(&input.resolved_objective_profile)?,
        outcomes: digest(&input.outcomes)?,
        signals: digest(&input.signals)?,
    })
}

fn validate_resolved_objective_profile(input: &SelectionInput) -> Result<(), SelectionError> {
    let resolved = &input.resolved_objective_profile;
    let binding = &resolved.profile;
    validate_identifier("resolved_objective_profile.profile.id", &binding.id)?;
    validate_positive(
        "resolved_objective_profile.profile.version",
        binding.version,
    )?;
    validate_sha256_digest(
        "resolved_objective_profile.profile.content_hash",
        &binding.content_hash,
    )?;
    let reconstructed = RoutingObjectiveProfile {
        id: binding.id.clone(),
        version: binding.version,
        quality: binding.quality.clone(),
        tradeoffs: binding.tradeoffs.clone(),
        switch_costs: binding.switch_costs.clone(),
        quality_operations_balance: binding.quality_operations_balance.clone(),
    };
    let expected = reconstructed.binding().map_err(|error| {
        SelectionError::InvalidInput(format!(
            "resolved objective profile binding is invalid: {error:#}"
        ))
    })?;
    if expected != *binding {
        return invalid(
            "resolved_objective_profile.profile content_hash does not match its effective weights",
        );
    }
    let weights = &binding.tradeoffs;
    let observations = input.operational_observations.as_ref();
    if weights.quota_consumption_percent != 0
        && observations
            .and_then(|observation| observation.quota.as_ref())
            .is_none()
    {
        return invalid(format!(
            "resolved objective profile requests quota_consumption_percent={} but typed contract-backed per-runtime quota evidence is unavailable",
            weights.quota_consumption_percent
        ));
    }
    if weights.latency_percent != 0
        && observations
            .and_then(|observation| observation.latency.as_ref())
            .is_none()
    {
        return invalid(format!(
            "resolved objective profile requests latency_percent={} but typed per-candidate observed or predicted latency evidence is unavailable",
            weights.latency_percent
        ));
    }
    if weights.monetary_cost_percent == 0 {
        return invalid(
            "resolved objective profile baseline-plus-adjustment scoring requires monetary_cost_percent greater than zero",
        );
    }
    Ok(())
}

fn digest<T: Serialize + ?Sized>(value: &T) -> Result<DigestRecord, SelectionError> {
    let bytes = serde_json::to_vec(value)
        .map_err(|error| SelectionError::Serialization(error.to_string()))?;
    Ok(DigestRecord {
        algorithm: "sha256".to_string(),
        value: crate::artifacts::state_auth::sha256_hex(&bytes),
    })
}

fn reject(reasons: &mut Vec<IneligibilityReason>, code: IneligibilityCode, detail: &str) {
    reasons.push(IneligibilityReason {
        code,
        detail: detail.to_string(),
    });
}

fn invalid<T>(message: impl Into<String>) -> Result<T, SelectionError> {
    Err(SelectionError::InvalidInput(message.into()))
}

fn validate_identifier(name: &str, value: &str) -> Result<(), SelectionError> {
    if value.is_empty() || value.trim() != value {
        return invalid(format!("{name} must be non-empty and trimmed"));
    }
    Ok(())
}

fn validate_positive(name: &str, value: u32) -> Result<(), SelectionError> {
    if value == 0 {
        return invalid(format!("{name} must be greater than zero"));
    }
    Ok(())
}

fn validate_candidate_key(name: &str, candidate: &CandidateKey) -> Result<(), SelectionError> {
    validate_identifier(&format!("{name}.runtime"), &candidate.runtime)?;
    validate_identifier(&format!("{name}.model"), &candidate.model)
}

fn validate_task_profile(name: &str, task: &TaskProfile) -> Result<(), SelectionError> {
    validate_identifier(&format!("{name}.task_class"), &task.task_class)
}

fn validate_sha256_digest(name: &str, value: &str) -> Result<(), SelectionError> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return invalid(format!(
            "{name} must be a lowercase 64-character SHA-256 digest"
        ));
    }
    Ok(())
}

fn validate_calendar_date(name: &str, value: &str) -> Result<(), SelectionError> {
    let bytes = value.as_bytes();
    if bytes.len() != 10
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes
            .iter()
            .enumerate()
            .any(|(index, byte)| index != 4 && index != 7 && !byte.is_ascii_digit())
    {
        return invalid(format!("{name} must be a valid YYYY-MM-DD calendar date"));
    }
    let year = value[0..4]
        .parse::<u16>()
        .map_err(|_| SelectionError::InvalidInput(format!("{name} has an invalid year")))?;
    let month = value[5..7]
        .parse::<u8>()
        .map_err(|_| SelectionError::InvalidInput(format!("{name} has an invalid month")))?;
    let day = value[8..10]
        .parse::<u8>()
        .map_err(|_| SelectionError::InvalidInput(format!("{name} has an invalid day")))?;
    let leap_year =
        year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let maximum_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap_year => 29,
        2 => 28,
        _ => 0,
    };
    if year == 0 || day == 0 || day > maximum_day {
        return invalid(format!("{name} must be a valid YYYY-MM-DD calendar date"));
    }
    Ok(())
}

fn duplicate_by<T, F>(values: &[T], key: F) -> bool
where
    F: Fn(&T) -> &str,
{
    values.windows(2).any(|pair| key(&pair[0]) == key(&pair[1]))
}

fn duplicate_pair<'a, T, F>(values: &'a [T], key: F) -> bool
where
    F: Fn(&'a T) -> (&'a str, &'a str),
{
    values.windows(2).any(|pair| key(&pair[0]) == key(&pair[1]))
}

fn duplicate_semantic_key<T, K, F>(values: &[T], key: F) -> bool
where
    K: Ord,
    F: Fn(&T) -> K,
{
    let mut seen = BTreeSet::new();
    values.iter().any(|value| !seen.insert(key(value)))
}

fn scale_basis_points(full: u64, basis_points: u16, context: &str) -> Result<u64, SelectionError> {
    u128_to_u64(
        u128::from(full) * u128::from(basis_points) / 10_000,
        context,
    )
}

fn normalize_cost_per_accepted(
    cycle_cost_microunits: u64,
    posterior_quality_basis_points: u16,
    context: &str,
) -> Result<u64, SelectionError> {
    if cycle_cost_microunits == 0 {
        return Ok(0);
    }
    if posterior_quality_basis_points == 0 {
        return invalid(format!(
            "{context} cannot be normalized with zero acceptance probability"
        ));
    }
    let denominator = u128::from(posterior_quality_basis_points);
    let scaled = u128::from(cycle_cost_microunits)
        .checked_mul(10_000)
        .and_then(|value| value.checked_add(denominator - 1))
        .ok_or_else(|| SelectionError::InvalidInput(format!("{context} overflowed")))?;
    u128_to_u64(scaled / denominator, context)
}

fn checked_sum_costs(
    values: impl IntoIterator<Item = u64>,
    context: &str,
) -> Result<u64, SelectionError> {
    values.into_iter().try_fold(0u64, |total, value| {
        total
            .checked_add(value)
            .ok_or_else(|| SelectionError::InvalidInput(format!("{context} overflowed u64")))
    })
}

fn u128_to_u64(value: u128, context: &str) -> Result<u64, SelectionError> {
    u64::try_from(value)
        .map_err(|_| SelectionError::InvalidInput(format!("{context} overflowed u64")))
}

fn i64_to_u64(value: i64, context: &str) -> Result<u64, SelectionError> {
    u64::try_from(value)
        .map_err(|_| SelectionError::InvalidInput(format!("{context} was negative")))
}

fn usize_to_u32(value: usize, context: &str) -> Result<u32, SelectionError> {
    u32::try_from(value)
        .map_err(|_| SelectionError::InvalidInput(format!("{context} overflowed u32")))
}
