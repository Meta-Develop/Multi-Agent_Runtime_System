//! Fail-closed quota overlay for selector input (issue #151).
//!
//! The selector already consumes [`RuntimePoolState`]. This module is the
//! only path that may mint those rows from contract entitlements. Missing
//! local observations, provider-reported billing, or a pool that cannot be
//! represented without fabricating capacity fail closed. No network call is
//! made.

use std::collections::{BTreeMap, BTreeSet};

use crate::optimizer::quota_pools::{
    build_quota_selector_input_with_accounting, ConsumptionLedger, EntitlementDescriptor,
    NominalCapacity, PoolAccounting, PoolKey, PoolReference, QuotaSelectorInput,
};

use super::{RuntimePoolState, SelectionError, SelectionInput};

/// Build the fail-closed quota selector input from local observations only.
pub fn fail_closed_quota_selector_input(
    entitlements: &[EntitlementDescriptor],
    ledger: &ConsumptionLedger,
) -> Result<QuotaSelectorInput, SelectionError> {
    fail_closed_quota_selector_input_with_accounting(entitlements, ledger, &BTreeMap::new())
}

/// [`fail_closed_quota_selector_input`] that also enforces per-pool operator
/// thresholds, reserve floors and active reservations.
pub fn fail_closed_quota_selector_input_with_accounting(
    entitlements: &[EntitlementDescriptor],
    ledger: &ConsumptionLedger,
    accounting: &BTreeMap<PoolKey, PoolAccounting>,
) -> Result<QuotaSelectorInput, SelectionError> {
    build_quota_selector_input_with_accounting(entitlements, ledger, accounting)
        .map_err(|error| SelectionError::InvalidInput(error.to_string()))
}

/// Project validated quota rows onto the current selector wire type.
///
/// Bounded and unbounded capacity remain distinct, and all exhaustion/routing
/// authority is copied from the validated operator configuration.
pub fn runtime_pool_states(
    input: &QuotaSelectorInput,
) -> Result<Vec<RuntimePoolState>, SelectionError> {
    let mut pools = Vec::with_capacity(input.pools.len());
    let mut accounts_per_runtime: BTreeMap<&str, usize> = BTreeMap::new();
    for pool in &input.pools {
        *accounts_per_runtime
            .entry(pool.runtime.as_str())
            .or_default() += 1;
    }
    for pool in &input.pools {
        // Legacy single-account runtimes keep `account_id: None` so their wire
        // form and digests are unchanged; only multi-account runtimes name it.
        let account_id = (accounts_per_runtime
            .get(pool.runtime.as_str())
            .copied()
            .unwrap_or(0)
            > 1)
        .then(|| pool.account.as_str().to_string());
        let (entitlement_bounded, capacity, remaining) = match pool.capacity {
            NominalCapacity::Units(capacity) => {
                let remaining = pool.remaining_units.ok_or_else(|| {
                    SelectionError::InvalidInput(format!(
                        "runtime pool '{}' is missing remaining units for a known capacity",
                        pool.runtime
                    ))
                })?;
                if remaining > capacity {
                    return Err(SelectionError::InvalidInput(format!(
                        "runtime pool '{}' remaining entitlement exceeds capacity",
                        pool.runtime
                    )));
                }
                (true, capacity, remaining)
            }
            NominalCapacity::Unknown => {
                if pool.remaining_units.is_some() {
                    return Err(SelectionError::InvalidInput(format!(
                        "runtime pool '{}' supplies remaining units for unknown capacity",
                        pool.runtime
                    )));
                }
                (false, 0, 0)
            }
        };
        pools.push(RuntimePoolState {
            runtime: pool.runtime.to_string(),
            account_id,
            quota_group: None,
            admission_open: pool.admission_open,
            pool_reference: Some(PoolReference {
                runtime: pool.runtime.clone(),
                account: pool.account.clone(),
                window: pool.window,
            }),
            pool_kind: Some(pool.pool_kind),
            entitlement_bounded,
            entitlement_capacity_units: capacity,
            entitlement_remaining_units: remaining,
            pool_pressure_basis_points: pool.pool_pressure_basis_points,
            reset_remaining_basis_points: pool.reset_remaining_basis_points,
            expected_burn_before_reset_basis_points: pool.expected_burn_before_reset_basis_points,
            observed_consumption_units: pool.observed_consumption_units,
            marginal_cost_microunits: pool.marginal_cost_microunits,
            exhausted: pool.exhausted,
            exhaustion_behavior: Some(pool.exhaustion_behavior),
            authorized_alternatives: pool.authorized_alternatives.clone(),
            observation_revision: pool.observation_revision.clone(),
            observation_source: Some(pool.observation_source),
            admission_provenance: pool.admission_provenance.clone(),
            limit_closed: pool
                .limit_state
                .is_some_and(|state| state.closes_admission()),
            soft_reached: pool.limit_state
                == Some(crate::optimizer::quota_pools::PoolLimitState::SoftReached),
            failover_provenance: None,
        });
    }
    Ok(pools)
}

/// Replace `input.pools` with a fail-closed local quota projection.
///
/// Catalog runtimes and quota runtimes must match exactly; several accounts
/// may serve one catalog runtime. The returned
/// [`QuotaSelectorInput`] is the auditable source; fabricated billing is
/// never written into the selector input.
pub fn apply_fail_closed_quota_pools(
    input: &mut SelectionInput,
    entitlements: &[EntitlementDescriptor],
    ledger: &ConsumptionLedger,
) -> Result<QuotaSelectorInput, SelectionError> {
    apply_fail_closed_quota_pools_with_accounting(input, entitlements, ledger, &BTreeMap::new())
}

/// [`apply_fail_closed_quota_pools`] honoring per-pool operator limits.
pub fn apply_fail_closed_quota_pools_with_accounting(
    input: &mut SelectionInput,
    entitlements: &[EntitlementDescriptor],
    ledger: &ConsumptionLedger,
    accounting: &BTreeMap<PoolKey, PoolAccounting>,
) -> Result<QuotaSelectorInput, SelectionError> {
    let quota = fail_closed_quota_selector_input_with_accounting(entitlements, ledger, accounting)?;
    let pools = runtime_pool_states(&quota)?;
    let catalog_runtimes: BTreeSet<&str> = input
        .catalogs
        .iter()
        .map(|catalog| catalog.runtime.as_str())
        .collect();
    let pool_runtimes: BTreeSet<&str> = pools.iter().map(|pool| pool.runtime.as_str()).collect();
    if catalog_runtimes != pool_runtimes {
        return Err(SelectionError::InvalidInput(
            "quota selector input runtimes must match advertised catalogs exactly".to_string(),
        ));
    }
    let mut ordered = Vec::with_capacity(pools.len());
    for catalog in &input.catalogs {
        let before = ordered.len();
        ordered.extend(
            pools
                .iter()
                .filter(|pool| pool.runtime == catalog.runtime)
                .cloned(),
        );
        if ordered.len() == before {
            return Err(SelectionError::InvalidInput(format!(
                "quota selector input is missing catalog runtime '{}'",
                catalog.runtime
            )));
        }
    }
    let requested_source = input.quota_source.clone();
    input.quota_source = match requested_source.as_ref() {
        Some(source) => ordered
            .iter()
            .find(|pool| pool.pool_reference.as_ref() == Some(source))
            .and_then(|pool| pool.pool_reference.clone())
            .map(Some)
            .ok_or_else(|| {
                SelectionError::InvalidInput(
                    "declared quota_source does not match the projected quota pools".to_string(),
                )
            })?,
        None if ordered.len() == 1 => ordered[0].pool_reference.clone(),
        None => {
            return Err(SelectionError::InvalidInput(
                "multiple projected quota pools require an exact quota_source".to_string(),
            ));
        }
    };
    input.pools = ordered;
    Ok(quota)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::optimizer::ids::RuntimeSlug;
    use crate::optimizer::quota_pools::{
        AccountId, ExhaustionBehavior, LedgerEntry, NominalCapacity, PoolKind, RateLimits,
        ResetWindow,
    };
    use crate::selection::{
        AuthorityRole, Boundedness, CandidateCapabilities, CatalogModel, ContextSize,
        OperatorConstraints, ReasoningEffort, RiskLevel, RuntimeCatalog, TaskHorizon, TaskProfile,
    };

    fn account() -> AccountId {
        AccountId::new("operator").expect("account")
    }

    fn runtime(name: &str) -> RuntimeSlug {
        RuntimeSlug::new(name).expect("runtime")
    }

    fn included(name: &str, capacity: u64) -> EntitlementDescriptor {
        EntitlementDescriptor {
            runtime: runtime(name),
            account: account(),
            pool_kind: PoolKind::SubscriptionIncluded,
            window: ResetWindow::CalendarMonth,
            nominal_capacity: NominalCapacity::Units(capacity),
            rate_limits: RateLimits::default(),
            priority_tier: None,
            exhaustion_behavior: ExhaustionBehavior::FailClosed,
            authorized_alternatives: Vec::new(),
            declared_list_price_microunits: None,
        }
    }

    fn metered(name: &str) -> EntitlementDescriptor {
        EntitlementDescriptor {
            runtime: runtime(name),
            account: account(),
            pool_kind: PoolKind::Metered,
            window: ResetWindow::None,
            nominal_capacity: NominalCapacity::Unknown,
            rate_limits: RateLimits::default(),
            priority_tier: None,
            exhaustion_behavior: ExhaustionBehavior::FailClosed,
            authorized_alternatives: Vec::new(),
            declared_list_price_microunits: Some(9_000),
        }
    }

    fn snapshot(
        entitlement: &EntitlementDescriptor,
        tokens: u64,
    ) -> (EntitlementDescriptor, ConsumptionLedger) {
        let mut ledger = ConsumptionLedger::new();
        ledger
            .insert_snapshot(
                entitlement.key(),
                LedgerEntry::local(tokens, 0, format!("{}-obs", entitlement.runtime.as_str())),
            )
            .expect("snapshot");
        (entitlement.clone(), ledger)
    }

    fn catalog(runtime: &str) -> RuntimeCatalog {
        RuntimeCatalog {
            runtime: runtime.to_string(),
            revision: format!("{runtime}-r1"),
            advertised_at: "2026-08-22".to_string(),
            models: vec![CatalogModel {
                model: "fixture-model".to_string(),
                available: true,
                access: None,
                supported_efforts: vec![ReasoningEffort::High],
                capabilities: CandidateCapabilities {
                    task_classes: ["localized_code_change".to_string()].into_iter().collect(),
                    authority_roles: [AuthorityRole::TerminalLeaf].into_iter().collect(),
                    boundedness: [Boundedness::Bounded].into_iter().collect(),
                    maximum_risk: RiskLevel::High,
                    maximum_context: ContextSize::Medium,
                    maximum_horizon: TaskHorizon::Medium,
                    long_context: false,
                },
            }],
        }
    }

    fn dummy_pool(runtime: &str) -> RuntimePoolState {
        RuntimePoolState {
            runtime: runtime.to_string(),
            account_id: None,
            quota_group: None,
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
            observation_revision: format!("{runtime}-dummy"),
            observation_source: None,
            admission_provenance: "placeholder before quota overlay".to_string(),
            limit_closed: false,
            soft_reached: false,
            failover_provenance: None,
        }
    }

    fn selection_shell(runtimes: &[&str]) -> SelectionInput {
        let priors = crate::selection::built_in_prior_dataset().expect("priors");
        let profile = priors.objective_profiles[0].clone();
        SelectionInput {
            assignment_shape_identity: None,
            task: TaskProfile {
                task_class: "localized_code_change".to_string(),
                risk: RiskLevel::Medium,
                boundedness: Boundedness::Bounded,
                context: ContextSize::Medium,
                horizon: TaskHorizon::Medium,
                authority_role: AuthorityRole::TerminalLeaf,
            },
            catalogs: runtimes.iter().copied().map(catalog).collect(),
            pools: runtimes.iter().copied().map(dummy_pool).collect(),
            quota_source: None,
            constraints: OperatorConstraints {
                allowed_runtimes: runtimes
                    .iter()
                    .map(|runtime| (*runtime).to_string())
                    .collect(),
                allowed_models: Default::default(),
                forbidden_runtimes: Default::default(),
                forbidden_models: Default::default(),
                forbidden_candidates: Default::default(),
                allow_debug_override: false,
            },
            priors,
            objective_profile: crate::selection::SelectorCalibrationRef {
                name: profile.name,
                version: profile.version,
                expected_digest: None,
            },
            resolved_objective_profile: crate::objective_profile::ResolvedObjectiveProfile {
                profile: crate::objective_profile::default_objective_profile()
                    .binding()
                    .expect("default objective profile binding"),
                source: crate::objective_profile::ObjectiveProfileSource::BuiltIn,
            },
            outcomes: Vec::new(),
            signals: crate::selection::DynamicSignals {
                retry_count: 0,
                budget_signal: crate::selection::BudgetSignal::Continue,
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
        }
    }

    #[test]
    fn fresh_included_pool_projects_onto_selector_wire() {
        let (entitlement, ledger) = snapshot(&included("codex", 100), 0);
        let quota = fail_closed_quota_selector_input(&[entitlement], &ledger).expect("quota");
        let pools = runtime_pool_states(&quota).expect("wire");
        assert_eq!(pools.len(), 1);
        assert_eq!(pools[0].runtime, "codex");
        assert_eq!(pools[0].entitlement_capacity_units, 100);
        assert_eq!(pools[0].entitlement_remaining_units, 100);
        assert_eq!(pools[0].marginal_cost_microunits, 0);
        assert_eq!(pools[0].pool_pressure_basis_points, 0);
    }

    #[test]
    fn pressured_included_pool_projects_local_consumption() {
        let entitlement = included("codex", 100);
        let mut ledger = ConsumptionLedger::new();
        ledger
            .insert_snapshot(
                entitlement.key(),
                LedgerEntry::local(80, 0, "learned-burn")
                    .with_expected_burn_before_reset_basis_points(Some(1_500)),
            )
            .expect("forecast snapshot");
        let quota = fail_closed_quota_selector_input(&[entitlement], &ledger).expect("quota");
        let pools = runtime_pool_states(&quota).expect("wire");
        assert_eq!(pools[0].observed_consumption_units, 80);
        assert_eq!(pools[0].entitlement_remaining_units, 20);
        assert_eq!(pools[0].pool_pressure_basis_points, 8_000);
        assert_eq!(
            pools[0].expected_burn_before_reset_basis_points,
            Some(1_500)
        );
        assert_eq!(pools[0].marginal_cost_microunits, 0);
    }

    #[test]
    fn unknown_metered_capacity_remains_explicitly_unbounded() {
        let (entitlement, ledger) = snapshot(&metered("grok"), 3);
        let quota = fail_closed_quota_selector_input(&[entitlement], &ledger).expect("quota");
        assert_eq!(quota.pools[0].marginal_cost_microunits, 9_000);
        let pools = runtime_pool_states(&quota).expect("unbounded metered pool");
        assert!(!pools[0].entitlement_bounded);
        assert!(!pools[0].exhausted);
        assert_eq!(pools[0].entitlement_capacity_units, 0);
        assert_eq!(pools[0].entitlement_remaining_units, 0);
    }

    #[test]
    fn missing_observation_fails_closed_before_selector_input() {
        let entitlement = included("codex", 100);
        let error = fail_closed_quota_selector_input(&[entitlement], &ConsumptionLedger::new())
            .expect_err("missing");
        assert!(error.to_string().contains("must match exactly"), "{error}");
    }

    #[test]
    fn apply_replaces_placeholder_pools_from_local_ledger() {
        let (entitlement, ledger) = snapshot(&included("codex", 50), 10);
        let mut input = selection_shell(&["codex"]);
        assert_eq!(input.pools[0].observation_revision, "codex-dummy");
        let quota =
            apply_fail_closed_quota_pools(&mut input, &[entitlement], &ledger).expect("apply");
        assert_eq!(quota.pools[0].observed_consumption_units, 10);
        assert_eq!(input.pools[0].observation_revision, "codex-obs");
        assert_eq!(input.pools[0].entitlement_remaining_units, 40);
        assert_eq!(input.pools[0].observed_consumption_units, 10);
        assert!(input.pools[0]
            .admission_provenance
            .contains("provider billing and rate-limit endpoints were not consulted"));
    }

    #[test]
    fn operator_limit_closure_is_projected_as_limit_closed_not_exhausted() {
        use crate::optimizer::quota_pools::PoolUsageLimits;
        let (entitlement, ledger) = snapshot(&included("codex", 100), 95);
        let accounting = BTreeMap::from([(
            entitlement.key(),
            PoolAccounting {
                limits: PoolUsageLimits {
                    hard_basis_points: Some(9_000),
                    ..PoolUsageLimits::default()
                },
                reserved_units: 0,
                settled_units: 0,
            },
        )]);
        let mut input = selection_shell(&["codex"]);
        apply_fail_closed_quota_pools_with_accounting(
            &mut input,
            &[entitlement],
            &ledger,
            &accounting,
        )
        .expect("apply");
        let pool = &input.pools[0];
        assert!(pool.limit_closed && !pool.admission_open);
        assert!(
            !pool.exhausted,
            "a hard ceiling is not entitlement exhaustion"
        );
        assert!(pool.source_unavailable());
    }

    #[test]
    fn unmeasurable_hard_ceiling_projects_as_limit_closed() {
        use crate::optimizer::quota_pools::PoolUsageLimits;
        let (entitlement, ledger) = snapshot(&metered("grok"), 3);
        let accounting = BTreeMap::from([(
            entitlement.key(),
            PoolAccounting {
                limits: PoolUsageLimits {
                    reserve_floor_basis_points: Some(1_000),
                    ..PoolUsageLimits::default()
                },
                reserved_units: 0,
                settled_units: 0,
            },
        )]);
        let mut input = selection_shell(&["grok"]);
        apply_fail_closed_quota_pools_with_accounting(
            &mut input,
            &[entitlement],
            &ledger,
            &accounting,
        )
        .expect("apply");
        assert!(input.pools[0].limit_closed && !input.pools[0].admission_open);
    }

    #[test]
    fn apply_fails_closed_when_catalog_runtime_is_unobserved() {
        let (entitlement, ledger) = snapshot(&included("codex", 50), 0);
        let mut input = selection_shell(&["codex", "grok"]);
        let error = apply_fail_closed_quota_pools(&mut input, &[entitlement], &ledger)
            .expect_err("unobserved catalog");
        assert!(error.to_string().contains("advertised catalogs"), "{error}");
        assert_eq!(input.pools[0].observation_revision, "codex-dummy");
    }

    #[test]
    fn multiple_configured_pools_require_an_exact_source() {
        let entitlements = vec![included("codex", 50), included("grok", 50)];
        let mut ledger = ConsumptionLedger::new();
        for entitlement in &entitlements {
            ledger
                .insert_snapshot(
                    entitlement.key(),
                    LedgerEntry::local(0, 0, format!("{}-obs", entitlement.runtime.as_str())),
                )
                .expect("snapshot");
        }
        let mut input = selection_shell(&["codex", "grok"]);
        let error = apply_fail_closed_quota_pools(&mut input, &entitlements, &ledger)
            .expect_err("ambiguous source");
        assert!(error.to_string().contains("quota_source"), "{error}");
        assert_eq!(input.pools[0].observation_revision, "codex-dummy");
    }

    fn account_entitlement(name: &str, account: &str, capacity: u64) -> EntitlementDescriptor {
        let mut entitlement = included(name, capacity);
        entitlement.account = AccountId::new(account).expect("account");
        entitlement
    }

    #[test]
    fn single_account_runtime_keeps_legacy_account_id_none() {
        let (entitlement, ledger) = snapshot(&included("codex", 100), 0);
        let quota = fail_closed_quota_selector_input(&[entitlement], &ledger).expect("quota");
        let pools = runtime_pool_states(&quota).expect("wire");
        assert_eq!(pools[0].account_id, None);
        let json = serde_json::to_value(&pools[0]).expect("json");
        assert!(json.get("account_id").is_none());
    }

    #[test]
    fn same_runtime_two_accounts_project_distinct_pools() {
        let entitlements = vec![
            account_entitlement("codex", "work", 100),
            account_entitlement("codex", "personal", 200),
        ];
        let mut ledger = ConsumptionLedger::new();
        for entitlement in &entitlements {
            ledger
                .insert_snapshot(
                    entitlement.key(),
                    LedgerEntry::local(10, 0, format!("{}-obs", entitlement.account.as_str())),
                )
                .expect("snapshot");
        }
        let mut input = selection_shell(&["codex"]);
        input.quota_source = Some(PoolReference {
            runtime: runtime("codex"),
            account: AccountId::new("work").expect("account"),
            window: ResetWindow::CalendarMonth,
        });
        apply_fail_closed_quota_pools(&mut input, &entitlements, &ledger).expect("apply");
        assert_eq!(input.pools.len(), 2);
        let mut accounts: Vec<_> = input
            .pools
            .iter()
            .map(|pool| pool.account_id.clone().expect("account id"))
            .collect();
        accounts.sort();
        assert_eq!(accounts, vec!["personal".to_string(), "work".to_string()]);
        assert_eq!(
            input
                .quota_source
                .as_ref()
                .map(|source| source.account.as_str()),
            Some("work")
        );
    }

    #[test]
    fn same_runtime_two_accounts_without_source_fail_closed() {
        let entitlements = vec![
            account_entitlement("codex", "work", 100),
            account_entitlement("codex", "personal", 100),
        ];
        let mut ledger = ConsumptionLedger::new();
        for entitlement in &entitlements {
            ledger
                .insert_snapshot(entitlement.key(), LedgerEntry::local(0, 0, "obs"))
                .expect("snapshot");
        }
        let mut input = selection_shell(&["codex"]);
        let error = apply_fail_closed_quota_pools(&mut input, &entitlements, &ledger)
            .expect_err("ambiguous source");
        assert!(error.to_string().contains("quota_source"), "{error}");
    }
}
