//! Evaluation of frozen selection inputs without launch or selection authority.

use super::*;

const MAX_PREFLIGHT_ENTRIES: usize = 256;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FrozenRoleSelectionInput {
    pub input: SelectionInput,
    pub routing_policy: Option<crate::selection::routing_policy::RoutingPolicyReceipt>,
    #[serde(default)]
    pub switch_cost_evidence: Vec<CandidateSwitchCostEvidence>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FrozenSupervisorSelectionInputs {
    pub schema_version: u32,
    pub plan_sha256: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub contract_revision: bool,
    pub roles: BTreeMap<AgentRole, FrozenRoleSelectionInput>,
    #[serde(default)]
    pub unavailable: BTreeMap<AgentRole, String>,
    /// Frozen launch account of each runtime (`runtime name -> account id`):
    /// the account the run's binding froze. A custom review lens is evaluated
    /// on its runtime's launch account, never on the quota source's, and the
    /// map travels with the snapshot so file replay binds the same account as
    /// the in-memory evaluation. Absent in older snapshots (empty default).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub launch_accounts: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SelectionPreflightStatus {
    Compatible,
    Rejected,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SelectionPreflightRejection {
    UnavailableInput,
    InvalidInput,
    InvalidContract,
    ModelUnavailable,
    EffortIncompatible,
    Eligibility,
    UnexecutableRuntime,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelectionPreflightRequested {
    pub runtime: String,
    pub model: Option<String>,
    pub effort: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelectionPreflightDiagnostic {
    pub role: AgentRole,
    pub lens_id: Option<String>,
    pub requested: Option<SelectionPreflightRequested>,
    pub task: Option<TaskProfile>,
    pub status: SelectionPreflightStatus,
    pub rejection: Option<SelectionPreflightRejection>,
    pub message: String,
    /// Only efforts for the requested runtime/model that passed every hard gate.
    /// None means the frozen evidence could not establish eligibility.
    pub eligible_efforts: Option<Vec<SelectorEffort>>,
    pub ineligibility_reasons: Vec<selection::IneligibilityReason>,
    pub decision: Option<SelectionProvenance>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SupervisorSelectionPreflightReport {
    pub schema_version: u32,
    pub compatible: bool,
    pub diagnostics: Vec<SelectionPreflightDiagnostic>,
    pub frozen_inputs: FrozenSupervisorSelectionInputs,
}

pub(super) fn plan_digest(plan: &SupervisorPlan) -> Result<String> {
    Ok(crate::artifacts::state_auth::sha256_hex(
        &serde_json::to_vec(plan)?,
    ))
}

pub(super) fn refusal_message(report: &SupervisorSelectionPreflightReport) -> Result<String> {
    let failures: Vec<_> = report
        .diagnostics
        .iter()
        .filter(|entry| entry.status != SelectionPreflightStatus::Compatible)
        .map(|entry| {
            serde_json::json!({
                "role": entry.role, "lens_id": entry.lens_id, "requested": entry.requested,
                "task": entry.task, "status": entry.status, "rejection": entry.rejection,
                "message": entry.message, "eligible_efforts": entry.eligible_efforts,
                "ineligibility_reasons": entry.ineligibility_reasons,
                "input_digests": entry.decision.as_ref().map(|decision| &decision.input_digests),
            })
        })
        .collect();
    Ok(format!(
        "selection preflight refused: {}",
        serde_json::to_string(&failures)?
    ))
}

pub(super) fn freeze_role_input(
    mut input: SelectionInput,
    routing_policy: Option<crate::selection::routing_policy::RoutingPolicyReceipt>,
) -> FrozenRoleSelectionInput {
    selection::runtime_model_policy::constrain(&mut input);
    if super::super::runtime_executables::captured_binding().is_some() {
        super::super::runtime_executables::constrain_selection(&mut input);
    }
    let switch_cost_evidence = live_switch_cost_evidence(&input);
    FrozenRoleSelectionInput {
        input,
        routing_policy,
        switch_cost_evidence,
    }
}

pub(super) fn freeze_quota_ledger(
    context: Option<&LiveQuotaSelectionContext>,
    ledger: Option<&RunBudgetLedger>,
) -> Result<Option<crate::optimizer::quota_pools::ConsumptionLedger>> {
    context
        .map(|context| {
            ledger
                .context(
                    "operator quota selection requires the scheduler's attached run budget ledger",
                )?
                .quota_consumption_ledger(&context.config, crate::budget_ledger::unix_now()?)
                .map_err(|error| {
                    anyhow!("failed to project attached operator quota ledger: {error}")
                })
        })
        .transpose()
}

/// Account identity the selected launch of `runtime` is bound to, when the
/// selection input already names one: the previous choice, an exact debug
/// override, the single observed (pinned) account of that runtime, the account
/// already frozen into `quota_source`, or the only account-named pool of that
/// runtime. `None` leaves a runtime with several
/// pools ambiguous (fail closed).
pub(super) fn selected_source_account(
    input: &SelectionInput,
    runtime: &str,
    observed_account: Option<&str>,
) -> Option<String> {
    let previous = input
        .signals
        .previous_choice
        .as_ref()
        .filter(|choice| choice.runtime == runtime)
        .and_then(|choice| choice.account_id.clone());
    if previous.is_some() {
        return previous;
    }
    let requested = input
        .debug_override
        .as_ref()
        .map(|request| &request.candidate)
        .filter(|candidate| candidate.runtime == runtime)
        .and_then(|candidate| candidate.account_id.clone());
    if requested.is_some() {
        return requested;
    }
    if let Some(observed) = observed_account {
        return Some(observed.to_string());
    }
    // The account already frozen into `quota_source` for this runtime (for
    // example by the assessed run) identifies the launch even when no previous
    // choice exists yet, so a first live launch over several configured pools
    // resolves instead of reporting ambiguity.
    let frozen = input
        .quota_source
        .as_ref()
        .filter(|source| source.runtime.as_str() == runtime)
        .map(|source| source.account.as_str().to_string());
    if frozen.is_some() {
        return frozen;
    }
    let named: BTreeSet<String> = input
        .pools
        .iter()
        .filter(|pool| pool.runtime == runtime)
        .filter_map(|pool| pool.account_id.clone())
        .collect();
    if named.len() == 1 {
        named.into_iter().next()
    } else {
        None
    }
}

/// Bind an authored role override (built without an account) to its runtime's
/// frozen launch account (`launch_accounts`, keyed by runtime name) whenever
/// the runtime has one, exactly as an authored review lens is bound, in both
/// initial role selection and preflight replay. A runtime without a frozen
/// launch account falls back to [`bind_override_to_resolved_account`].
/// `quota_source` is never touched, so exhaustion routing stays independent.
pub(in crate::supervise) fn bind_role_override_to_launch_account(
    input: &mut SelectionInput,
    launch_accounts: &BTreeMap<String, String>,
) -> Result<()> {
    let account = input
        .debug_override
        .as_ref()
        .filter(|request| request.candidate.account_id.is_none())
        .and_then(|request| launch_accounts.get(&request.candidate.runtime))
        .cloned();
    match account {
        Some(account) => {
            super::selection_bridge::bind_override_to_observed_account(input, &account)
        }
        None => {
            bind_override_to_resolved_account(input);
            Ok(())
        }
    }
}

/// Bind an authored `role_models` override (built without an account) to the
/// account the selected launch already resolves to. With named pools the
/// selector matches candidates exactly, so an unnamed override would never
/// match; the resolved account is the frozen quota source when it names one of
/// the runtime's pools, otherwise the runtime's only candidate account. Several
/// unresolved candidates stay unbound (fail closed).
pub(super) fn bind_override_to_resolved_account(input: &mut SelectionInput) {
    let Some(request) = input.debug_override.as_ref() else {
        return;
    };
    if request.candidate.account_id.is_some() {
        return;
    }
    let runtime = request.candidate.runtime.clone();
    let pools = input
        .pools
        .iter()
        .filter(|pool| pool.runtime == runtime)
        .collect::<Vec<_>>();
    let candidates: BTreeSet<String> = match pools.as_slice() {
        [] => return,
        [pool] => pool.account_id.iter().cloned().collect(),
        many => many
            .iter()
            .filter_map(|pool| {
                pool.account_id.clone().or_else(|| {
                    pool.pool_reference
                        .as_ref()
                        .map(|reference| reference.account.as_str().to_string())
                })
            })
            .collect(),
    };
    let resolved = input
        .quota_source
        .as_ref()
        .filter(|source| source.runtime.as_str() == runtime)
        .map(|source| source.account.as_str().to_string())
        .filter(|account| candidates.contains(account))
        .or_else(|| {
            let mut sole = candidates.iter();
            match (sole.next(), sole.next()) {
                (Some(account), None) => Some(account.clone()),
                _ => None,
            }
        });
    if let (Some(account), Some(request)) = (resolved, input.debug_override.as_mut()) {
        request.candidate.account_id = Some(account);
    }
}

#[cfg(all(test, unix))]
pub(super) fn apply_frozen_quota(
    input: &mut SelectionInput,
    runtime: SupervisorRuntime,
    context: Option<&LiveQuotaSelectionContext>,
    ledger: Option<&crate::optimizer::quota_pools::ConsumptionLedger>,
    observed_account: Option<&str>,
) -> Result<()> {
    apply_frozen_quota_choosing_account(input, runtime, context, ledger, |_| {
        observed_account.map(str::to_owned)
    })
}

/// Like [`apply_frozen_quota`], but the observed source account is chosen from
/// the frozen ledger and durable accounting projection of the configured
/// pools. The projection is made before any account is chosen and is the one
/// the overlay applies, so an account that looks open in its observation but is
/// exhausted or limit-closed in its durable pool never decides the source (and
/// never refuses the run) while a healthy sibling remains.
pub(super) fn apply_frozen_quota_choosing_account(
    input: &mut SelectionInput,
    runtime: SupervisorRuntime,
    context: Option<&LiveQuotaSelectionContext>,
    ledger: Option<&crate::optimizer::quota_pools::ConsumptionLedger>,
    choose_account: impl FnOnce(&[RuntimePoolState]) -> Option<String>,
) -> Result<()> {
    if let Some(context) = context {
        let ledger = ledger.context("frozen quota ledger is unavailable")?;
        let accounting = super::selection_bridge::live_pool_accounting(&context.config)?;
        let projected = project_durable_quota_pools(&context.config, ledger, &accounting)
            .map_err(|error| anyhow!("frozen operator quota projection failed closed: {error}"))?;
        let observed_account = choose_account(&projected);
        let account = selected_source_account(input, runtime.as_str(), observed_account.as_deref());
        let source = live_quota_pool_for_runtime(context, runtime.as_str(), account.as_deref())?;
        input.quota_source = Some(crate::optimizer::quota_pools::PoolReference {
            runtime: source.runtime.clone(),
            account: source.account.clone(),
            window: source.window,
        });
        selection::apply_fail_closed_quota_pools_with_accounting(
            input,
            &context.config.pools,
            ledger,
            &accounting,
        )?;
        input.operational_observations = Some(live_operational_observations(input));
    }
    Ok(())
}

fn requested(
    plan: &SupervisorPlan,
    role: AgentRole,
    runtime: SupervisorRuntime,
) -> Option<SelectionPreflightRequested> {
    plan.role_models
        .get(&role)
        .map(|value| SelectionPreflightRequested {
            runtime: authored_override_runtime(plan, role, runtime)
                .unwrap_or(runtime)
                .as_str()
                .to_string(),
            model: value.model.clone(),
            effort: value.reasoning_effort.clone(),
        })
}

fn unavailable_diagnostic(
    role: AgentRole,
    lens_id: Option<String>,
    requested: Option<SelectionPreflightRequested>,
    message: String,
) -> SelectionPreflightDiagnostic {
    SelectionPreflightDiagnostic {
        role,
        lens_id,
        requested,
        task: None,
        status: SelectionPreflightStatus::Unknown,
        rejection: Some(SelectionPreflightRejection::UnavailableInput),
        message,
        eligible_efforts: None,
        ineligibility_reasons: Vec::new(),
        decision: None,
    }
}

pub(in crate::supervise) fn selected_choice_rejection(
    decision: &SelectionProvenance,
) -> Option<SelectionPreflightRejection> {
    match decision.choice.as_ref() {
        None => Some(SelectionPreflightRejection::InvalidContract),
        Some(choice) if runtime_from_name(&choice.candidate.runtime).is_err() => {
            Some(SelectionPreflightRejection::UnexecutableRuntime)
        }
        Some(choice)
            if decision
                .normalized_input
                .debug_override
                .as_ref()
                .is_some_and(|request| request.candidate != choice.candidate) =>
        {
            Some(SelectionPreflightRejection::InvalidContract)
        }
        Some(_) => None,
    }
}

fn evaluate(
    role: AgentRole,
    lens_id: Option<String>,
    requested: Option<SelectionPreflightRequested>,
    frozen: &FrozenRoleSelectionInput,
) -> SelectionPreflightDiagnostic {
    let mut diagnostic = unavailable_diagnostic(role, lens_id, requested, String::new());
    diagnostic.task = Some(frozen.input.task.clone());
    if frozen.input.catalogs.is_empty() {
        diagnostic.message =
            "frozen model catalog is unavailable; eligibility is unknown".to_string();
        return diagnostic;
    }
    let result = selection::select_with_loaded_routing_policy(
        &frozen.input,
        &frozen.switch_cost_evidence,
        frozen.routing_policy.as_ref(),
    );
    let decision = match result {
        Ok(decision) => decision,
        Err(error) => {
            diagnostic.status = SelectionPreflightStatus::Rejected;
            diagnostic.rejection = Some(SelectionPreflightRejection::InvalidInput);
            diagnostic.message = error.to_string();
            return diagnostic;
        }
    };
    let input = &decision.normalized_input;
    let candidate = input
        .debug_override
        .as_ref()
        .map(|request| &request.candidate);
    let model = candidate.and_then(|candidate| {
        input
            .catalogs
            .iter()
            .find(|catalog| catalog.runtime == candidate.runtime)
            .and_then(|catalog| {
                catalog
                    .models
                    .iter()
                    .find(|model| model.model == candidate.model)
            })
    });
    let eligible_efforts = candidate.map(|requested| {
        decision
            .candidate_set
            .iter()
            .filter(|entry| {
                entry.eligible
                    && entry.candidate.runtime == requested.runtime
                    && entry.candidate.model == requested.model
            })
            .map(|entry| entry.candidate.effort)
            .collect()
    });
    diagnostic.eligible_efforts = eligible_efforts;
    diagnostic.ineligibility_reasons = candidate
        .and_then(|requested| {
            decision
                .candidate_set
                .iter()
                .find(|entry| &entry.candidate == requested)
        })
        .map(|entry| entry.ineligibility_reasons.clone())
        .unwrap_or_default();
    if decision.status != DecisionStatus::Selected {
        diagnostic.status = SelectionPreflightStatus::Rejected;
        diagnostic.rejection = Some(
            if candidate.is_some()
                && model.is_none_or(|model| {
                    !model.available
                        || model.access == Some(selection::ModelAccessOutcome::Unavailable)
                })
            {
                SelectionPreflightRejection::ModelUnavailable
            } else if candidate.zip(model).is_some_and(|(candidate, model)| {
                !model.supported_efforts.contains(&candidate.effort)
            }) {
                SelectionPreflightRejection::EffortIncompatible
            } else {
                SelectionPreflightRejection::Eligibility
            },
        );
        diagnostic.message = selection_refusal_message(&decision, role);
    } else if let Some(rejection) = selected_choice_rejection(&decision) {
        diagnostic.status = SelectionPreflightStatus::Rejected;
        diagnostic.rejection = Some(rejection);
        diagnostic.message = match rejection {
            SelectionPreflightRejection::UnexecutableRuntime => {
                "selected choice uses an unexecutable runtime"
            }
            _ => "selected choice is missing or differs from the explicit override",
        }
        .to_string();
    } else {
        diagnostic.status = SelectionPreflightStatus::Compatible;
        diagnostic.rejection = None;
        diagnostic.message = decision.decision_reason.clone();
    }
    diagnostic.decision = Some(decision);
    diagnostic
}

fn append_catalog_diagnostics(
    diagnostic: &mut SelectionPreflightDiagnostic,
    input: &SelectionInput,
    current_version: Option<&str>,
) {
    if let Some((message, _)) = diagnostic.message.split_once("; managed Codex catalog:") {
        diagnostic.message = message.to_string();
    }
    for catalog in input
        .catalogs
        .iter()
        .filter(|catalog| catalog.runtime == "codex")
    {
        if let Some(check) =
            crate::codex_catalog::revision_check(&catalog.revision, current_version)
        {
            diagnostic.message.push_str("; ");
            diagnostic.message.push_str(&check.reason);
        }
    }
}

/// Append diagnostic-only comparison data without changing frozen inputs.
pub(in crate::supervise) fn annotate_current_catalog_version(
    report: &mut SupervisorSelectionPreflightReport,
    version: Option<&str>,
) {
    for diagnostic in &mut report.diagnostics {
        if let Some(entry) = report.frozen_inputs.roles.get(&diagnostic.role) {
            append_catalog_diagnostics(
                diagnostic,
                &entry.input,
                Some(version.unwrap_or("unknown")),
            );
        }
    }
}

/// Evaluate an exact plan and frozen evidence. This function performs no I/O,
/// selection sealing, budget reservation, or workload dispatch.
///
/// A custom review lens is evaluated on its runtime's frozen launch account
/// (`frozen.launch_accounts`), never on the quota source's, exactly as live
/// lens selection binds it; `quota_source` stays untouched. In-memory intake
/// and file replay both consume the map from the snapshot itself.
pub fn evaluate_supervisor_selection_preflight(
    plan: &SupervisorPlan,
    runtime: SupervisorRuntime,
    frozen: FrozenSupervisorSelectionInputs,
) -> Result<SupervisorSelectionPreflightReport> {
    let launch_accounts = frozen.launch_accounts.clone();
    if frozen.schema_version != 1 || frozen.plan_sha256 != plan_digest(plan)? {
        bail!("selection preflight snapshot version or plan digest does not match");
    }
    let roles = required_selector_roles_with_contract_revision(plan, frozen.contract_revision);
    if roles.len().saturating_add(plan.review_lenses.len()) > MAX_PREFLIGHT_ENTRIES {
        bail!("selection preflight exceeds the diagnostic entry limit");
    }
    // A snapshot cannot mix policy, assessment, objective, or prior revisions.
    if let Some((_, first)) = frozen.roles.iter().find(|(role, _)| roles.contains(role)) {
        for (role, entry) in frozen.roles.iter().filter(|(role, _)| roles.contains(role)) {
            if entry.input.priors != first.input.priors
                || entry.input.objective_profile != first.input.objective_profile
                || entry.input.resolved_objective_profile != first.input.resolved_objective_profile
                || entry
                    .routing_policy
                    .as_ref()
                    .map(|receipt| (&receipt.frozen, &receipt.features))
                    != first
                        .routing_policy
                        .as_ref()
                        .map(|receipt| (&receipt.frozen, &receipt.features))
                || role_for_task_profile(&entry.input.task)? != *role
                || entry
                    .routing_policy
                    .as_ref()
                    .is_some_and(|receipt| receipt.role != role.as_str())
            {
                bail!("selection preflight snapshot mixes frozen inputs or role authority");
            }
        }
    }
    let mut diagnostics = Vec::new();
    let mut selected_worker_runtime: Option<String> = None;
    for role in roles {
        let request = requested(plan, role, runtime);
        let Some(entry) = frozen.roles.get(&role) else {
            let mut diagnostic =
                unavailable_diagnostic(
                    role,
                    None,
                    request,
                    frozen.unavailable.get(&role).cloned().unwrap_or_else(|| {
                        "frozen role selection input is unavailable".to_string()
                    }),
                );
            if let Err(error) = authored_role_selection(plan, role, runtime) {
                diagnostic.status = SelectionPreflightStatus::Rejected;
                diagnostic.rejection = Some(SelectionPreflightRejection::InvalidContract);
                diagnostic.message = error.to_string();
            }
            diagnostics.push(diagnostic);
            continue;
        };
        let mut entry = entry.clone();
        // Saved evidence supplies capabilities, never an alternative override.
        match authored_role_selection(plan, role, runtime) {
            Ok((debug_override, model_only)) => {
                entry.input.debug_override = debug_override;
                if let Err(error) =
                    bind_role_override_to_launch_account(&mut entry.input, &launch_accounts)
                {
                    let mut diagnostic =
                        unavailable_diagnostic(role, None, request, format!("{error:#}"));
                    diagnostic.task = Some(entry.input.task.clone());
                    diagnostic.status = SelectionPreflightStatus::Rejected;
                    diagnostic.rejection = Some(SelectionPreflightRejection::InvalidContract);
                    diagnostics.push(diagnostic);
                    continue;
                }
                if let Some(model) = model_only {
                    let gemini = SupervisorRuntime::GeminiCli.as_str();
                    let constraints = &mut entry.input.constraints;
                    if !constraints.allowed_runtimes.is_empty()
                        && !constraints.allowed_runtimes.contains(gemini)
                    {
                        constraints.forbidden_runtimes.insert(gemini.to_string());
                    }
                    if !constraints.allowed_models.is_empty()
                        && !constraints.allowed_models.contains(model)
                    {
                        constraints.forbidden_models.insert(model.to_string());
                    }
                    constraints.allowed_runtimes = BTreeSet::from([gemini.to_string()]);
                    constraints.allowed_models = BTreeSet::from([model.to_string()]);
                }
            }
            Err(error) => {
                let mut diagnostic = unavailable_diagnostic(role, None, request, error.to_string());
                diagnostic.task = Some(entry.input.task.clone());
                diagnostic.status = SelectionPreflightStatus::Rejected;
                diagnostic.rejection = Some(SelectionPreflightRejection::InvalidContract);
                diagnostics.push(diagnostic);
                continue;
            }
        }
        if role == AgentRole::Auditor && entry.input.signals.review_author_runtime.is_none() {
            entry.input.signals.review_author_runtime = selected_worker_runtime.clone();
        }
        let diagnostic = evaluate(role, None, request, &entry);
        if role == AgentRole::Worker {
            if let Some(choice) = diagnostic
                .decision
                .as_ref()
                .and_then(|decision| decision.choice.as_ref())
            {
                selected_worker_runtime = Some(choice.candidate.runtime.clone());
            }
        }
        diagnostics.push(diagnostic);
    }
    if plan.review_lenses != default_supervisor_review_lenses() {
        for lens in &plan.review_lenses {
            let runtime_name = diagnostics
                .iter()
                .find(|entry| entry.role == AgentRole::Auditor && entry.lens_id.is_none())
                .and_then(|entry| entry.decision.as_ref())
                .and_then(|decision| decision.choice.as_ref())
                .map(|choice| choice.candidate.runtime.as_str())
                .unwrap_or(
                    authored_override_runtime(plan, AgentRole::Auditor, runtime)
                        .unwrap_or(runtime)
                        .as_str(),
                )
                .to_string();
            let request = match &lens.backend {
                ReviewLensBackendConfig::Model {
                    model,
                    reasoning_effort,
                    ..
                } => Some(SelectionPreflightRequested {
                    runtime: runtime_name.clone(),
                    model: Some(model.clone()),
                    effort: reasoning_effort.clone(),
                }),
                ReviewLensBackendConfig::Precomputed { .. } => None,
            };
            if runtime_name == SupervisorRuntime::GeminiCli.as_str()
                && request
                    .as_ref()
                    .is_some_and(|request| request.effort.is_some())
            {
                let mut diagnostic = unavailable_diagnostic(
                    AgentRole::Auditor,
                    Some(lens.id.clone()),
                    request,
                    crate::external_agent::gemini_bridge::UNSUPPORTED_EFFORT.to_string(),
                );
                diagnostic.status = SelectionPreflightStatus::Rejected;
                diagnostic.rejection = Some(SelectionPreflightRejection::InvalidContract);
                diagnostics.push(diagnostic);
                continue;
            }
            let Some(baseline) = frozen.roles.get(&AgentRole::Auditor) else {
                diagnostics.push(unavailable_diagnostic(
                    AgentRole::Auditor,
                    Some(lens.id.clone()),
                    request,
                    "custom review lens requires the frozen Auditor selection input".to_string(),
                ));
                continue;
            };
            let mut entry = baseline.clone();
            let contract = request.as_ref().and_then(|request| {
                Some(CandidateKey {
                    account_id: None,
                    runtime: request.runtime.clone(),
                    model: request.model.clone()?,
                    effort: selector_effort_from_str(request.effort.as_deref()?)?,
                })
            });
            let Some(candidate) = contract.filter(|candidate| !candidate.model.is_empty()) else {
                let mut diagnostic = unavailable_diagnostic(AgentRole::Auditor, Some(lens.id.clone()), request,
                    format!("custom review lens '{}' requires an explicit model and supported effort; precomputed lenses have no executable reasoning-effort field", lens.id));
                diagnostic.task = Some(entry.input.task.clone());
                diagnostic.status = SelectionPreflightStatus::Rejected;
                diagnostic.rejection = Some(SelectionPreflightRejection::InvalidContract);
                diagnostics.push(diagnostic);
                continue;
            };
            entry
                .input
                .constraints
                .allowed_runtimes
                .retain(|allowed| allowed == &runtime_name);
            entry.input.constraints.allow_debug_override = true;
            entry.input.debug_override = Some(DebugOverride {
                candidate,
                requested_by: "supervisor_plan.review_lenses".to_string(),
                reason: format!(
                    "exact authored review lens '{}' after all hard eligibility gates",
                    lens.id
                ),
            });
            match launch_accounts.get(&runtime_name) {
                Some(account) => {
                    if let Err(error) = super::selection_bridge::bind_override_to_observed_account(
                        &mut entry.input,
                        account,
                    ) {
                        let mut diagnostic = unavailable_diagnostic(
                            AgentRole::Auditor,
                            Some(lens.id.clone()),
                            request,
                            format!("{error:#}"),
                        );
                        diagnostic.task = Some(entry.input.task.clone());
                        diagnostic.status = SelectionPreflightStatus::Rejected;
                        diagnostic.rejection = Some(SelectionPreflightRejection::InvalidContract);
                        diagnostics.push(diagnostic);
                        continue;
                    }
                }
                None => bind_override_to_resolved_account(&mut entry.input),
            }
            let mut diagnostic =
                evaluate(AgentRole::Auditor, Some(lens.id.clone()), request, &entry);
            if diagnostics.iter().any(|entry| {
                entry.role == AgentRole::Auditor
                    && entry.lens_id.is_none()
                    && entry.status != SelectionPreflightStatus::Compatible
            }) && diagnostic.status == SelectionPreflightStatus::Compatible
            {
                diagnostic.status = SelectionPreflightStatus::Rejected;
                diagnostic.rejection = Some(SelectionPreflightRejection::InvalidContract);
                diagnostic.message =
                    "custom review lens requires a selector-validated Auditor contract".to_string();
            }
            diagnostics.push(diagnostic);
        }
    }
    for diagnostic in &mut diagnostics {
        if let Some(entry) = frozen.roles.get(&diagnostic.role) {
            append_catalog_diagnostics(diagnostic, &entry.input, None);
        }
    }
    Ok(SupervisorSelectionPreflightReport {
        schema_version: 1,
        compatible: diagnostics
            .iter()
            .all(|entry| entry.status == SelectionPreflightStatus::Compatible),
        diagnostics,
        frozen_inputs: frozen,
    })
}

/// Evaluate supplied plan/frozen inputs; current account metadata is diagnostic
/// only and cannot supply missing selection authority. Never refresh or start a turn.
pub fn supervisor_selection_preflight_file(
    plan_file: &Path,
    runtime: SupervisorRuntime,
    frozen_inputs_file: Option<&Path>,
) -> Result<SupervisorSelectionPreflightReport> {
    let plan = super::super::plan_api::load_supervisor_plan_file(plan_file)?;
    let frozen = match frozen_inputs_file {
        Some(path) => serde_json::from_str(&BoundedRegularReader::read_tree_no_follow_utf8(
            path,
            16 * 1024 * 1024,
        )?)?,
        None => FrozenSupervisorSelectionInputs {
            schema_version: 1,
            plan_sha256: plan_digest(&plan)?,
            contract_revision: false,
            roles: BTreeMap::new(),
            unavailable: BTreeMap::new(),
            launch_accounts: BTreeMap::new(),
        },
    };
    let mut report = evaluate_supervisor_selection_preflight(&plan, runtime, frozen)?;
    let has_managed_catalog = report.frozen_inputs.roles.values().any(|entry| {
        entry.input.catalogs.iter().any(|catalog| {
            catalog.runtime == "codex"
                && crate::codex_catalog::revision_check(&catalog.revision, None).is_some()
        })
    });
    let repo = plan_file.parent().unwrap_or(Path::new("."));
    if has_managed_catalog {
        let version = crate::codex_catalog::trusted_version(repo);
        annotate_current_catalog_version(&mut report, version.as_deref());
    } else if runtime == SupervisorRuntime::Codex
        || report.frozen_inputs.roles.values().any(|entry| {
            entry
                .input
                .catalogs
                .iter()
                .any(|catalog| catalog.runtime == "codex")
        })
    {
        let current = crate::doctor::collect_catalog(repo)
            .unwrap_or_else(|| crate::codex_catalog::metadata_check(None, None, None));
        for diagnostic in &mut report.diagnostics {
            diagnostic
                .message
                .push_str("; current account metadata (diagnostic only): ");
            diagnostic.message.push_str(&current.reason);
        }
    }
    Ok(report)
}
