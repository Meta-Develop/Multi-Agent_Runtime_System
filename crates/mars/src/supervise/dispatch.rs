use super::*;

/// Catalog rates and unbound tables are usable only for simulations.
pub(super) fn pricing_for_runtime(
    plan: &SupervisorPlan,
    model: &str,
    runtime: SupervisorRuntime,
) -> Option<ModelPricing> {
    (runtime == SupervisorRuntime::Fake)
        .then(|| crate::llm::provider::resolve_model_pricing(&plan.model_pricing, model))
        .flatten()
        .map(|resolved| resolved.pricing)
}

#[cfg(test)]
pub(super) fn reserve_dispatch_budget<'a>(
    plan: &SupervisorPlan,
    budget_config: &SupervisorBudgetConfig,
    ledger: &'a RunBudgetLedger,
    role_runtime: (AgentRole, SupervisorRuntime),
    command: &ExternalAgentCommand,
) -> Result<DispatchBudgetAdmission<'a>> {
    reserve_dispatch_budget_cancellable(
        plan,
        budget_config,
        ledger,
        role_runtime,
        command,
        &ExecutorSelection::Local,
        &ProcessCancellation::default(),
    )
}

pub(super) fn reserve_dispatch_budget_cancellable<'a>(
    plan: &SupervisorPlan,
    budget_config: &SupervisorBudgetConfig,
    ledger: &'a RunBudgetLedger,
    role_runtime: (AgentRole, SupervisorRuntime),
    command: &ExternalAgentCommand,
    executor: &ExecutorSelection,
    cancellation: &ProcessCancellation,
) -> Result<DispatchBudgetAdmission<'a>> {
    let (role, runtime) = role_runtime;
    // The ONE authoritative launch-account check, ahead of any reservation, for
    // every policy-bound real launch that reaches the shared dispatch boundary:
    // direct assignments, nested Workers and parent review lenses alike.
    validate_policy_bound_launch_account(role, runtime, command)?;
    if ledger.has_depth_budget()?
        && runtime != SupervisorRuntime::Fake
        && (!super::selection_bridge::depth_budget_runtime_supported(role, Some(runtime))
            || executor.ssh_target().is_some())
    {
        bail!("depth allocation requires coordinator-local live token control for this dispatch");
    }
    let live_limit = command
        .agent_lifecycle
        .as_ref()
        .and_then(|identity| {
            budget_config
                .worker_live_token_limits
                .get(&identity.task_id)
        })
        .copied();
    if live_limit.is_some()
        && (role != AgentRole::Worker
            || runtime != SupervisorRuntime::Codex
            || executor != &ExecutorSelection::Local
            || !command.uses_live_app_server_budget())
    {
        bail!("required Worker live token control is unsupported for this dispatch; no provider release");
    }

    let tokens = budget_config.reservation_tokens(role).with_context(|| {
        format!(
            "run_budget has no token reservation for dispatched role '{}'",
            role.as_str()
        )
    })?;
    let pricing = command
        .model
        .as_ref()
        .and_then(|model| {
            if runtime == SupervisorRuntime::Fake {
                pricing_for_runtime(plan, model, runtime)
            } else {
                ledger
                    .operator_pricing
                    .as_ref()
                    .filter(|view| view.matches_prices(&plan.model_pricing))
                    .and_then(|view| view.price_for(runtime, model))
            }
        })
        .filter(|_| runtime != SupervisorRuntime::GeminiCli || !command.uses_gemini_bridge());
    let cost_usd = pricing
        .map(|pricing| {
            const TOKENS_PER_MILLION: f64 = 1_000_000.0;
            let conservative_rate = pricing
                .input_usd_per_million_tokens
                .max(pricing.output_usd_per_million_tokens);
            tokens as f64 * conservative_rate / TOKENS_PER_MILLION
        })
        .filter(|cost| cost.is_finite());
    #[cfg(test)]
    let mut admission_checks = 0;
    match ledger
        .reserve_dispatch_waiting_for_live_grants(
            BudgetReservationRequest {
                role,
                tokens,
                cost_usd,
            },
            command
                .agent_lifecycle
                .as_ref()
                .map(|identity| (identity.task_id.as_str(), identity.parent.as_deref())),
            command.timeout,
            || {
                #[cfg(test)]
                {
                    admission_checks += 1;
                    if admission_checks == 2 {
                        if let Some(identity) = &command.agent_lifecycle {
                            observe_budget_admission_for_test(
                                &identity.run_id,
                                "waiting_for_grant",
                                &identity.task_id,
                            );
                        }
                    }
                }
                cancellation.is_cancelled()
            },
        )
        .context("run budget admission failed")?
    {
        BudgetAdmission::Admitted { reservation, .. } => {
            if let Some(limit) = live_limit {
                if let Err(error) = ledger.configure_live_token_limit(reservation.id, limit) {
                    ledger.release(reservation.id)?;
                    return Err(error.into());
                }
            }
            // The runtime and the launch's own managed account are known here for
            // every dispatch (not only the Codex Workers that bind an account
            // later): the launch account must be the one the runtime's pool is
            // bound to, and the proposed spend is held against that pool's
            // durable ceiling before launch.
            if let Err(error) = ledger.hold_runtime_pool_at_admission(
                reservation.id,
                runtime_name(runtime),
                reservation.tokens,
                &command.budget_account_identity(),
            ) {
                ledger.release(reservation.id)?;
                return Err(error).context("account ceiling refused the dispatch before launch");
            }
            // SSH admits shared allowance only at a new launch, after recovery.
            if executor.ssh_target().is_none() {
                if let Err(error) = ledger
                    .shared_account
                    .reserve(reservation.id.get(), runtime_name(runtime))
                {
                    ledger.release(reservation.id)?;
                    return Err(error).context("shared account admission refused before dispatch");
                }
            }
            Ok(DispatchBudgetAdmission::Admitted(
                DispatchBudgetReservation {
                    ledger,
                    reservation,
                    pricing,
                    pricing_model: command.model.clone(),
                    state: DispatchBudgetReservationState::Reserved(runtime),
                },
            ))
        }
        BudgetAdmission::Refused { refusal, .. } => Ok(DispatchBudgetAdmission::Refused(refusal)),
    }
}

/// A selected candidate that names an account must launch on exactly that
/// account: the command's credential binding (`Option<&str>`) is compared with
/// the role's sealed selector authorization before any budget reservation. An
/// unnamed (sole-account or local-auth) candidate admits any binding, and
/// launches with no frozen routing policy or on the `Fake` runtime are not
/// policy-bound.
pub(super) fn validate_policy_bound_launch_account(
    role: AgentRole,
    runtime: SupervisorRuntime,
    command: &ExternalAgentCommand,
) -> Result<()> {
    validate_launch_account_when_bound(
        role,
        runtime,
        command,
        crate::selection::routing_policy::current_routing_policy().is_some(),
    )
}

fn validate_launch_account_when_bound(
    role: AgentRole,
    runtime: SupervisorRuntime,
    command: &ExternalAgentCommand,
    policy_bound: bool,
) -> Result<()> {
    if runtime == SupervisorRuntime::Fake || !policy_bound {
        return Ok(());
    }
    crate::selection::routing_policy::validate_selected_launch_account(
        role.as_str(),
        runtime.as_str(),
        command.credential_account_id(),
    )
    .with_context(|| {
        format!(
            "launch account refused at the dispatch boundary for role '{}' on '{}'",
            role.as_str(),
            runtime.as_str()
        )
    })
}

pub(super) fn external_dispatch_may_have_started(
    run: &ExternalAgentRun,
    runtime: SupervisorRuntime,
) -> bool {
    runtime == SupervisorRuntime::Fake
        || (!run.source_probe_confirmed_no_provider_release()
            && !run
                .gemini_bridge_evidence()
                .is_some_and(|evidence| evidence.no_release_quiescent)
            && (run.process_tree.is_some() || !run.scratch_quiescence_verified()))
}

#[derive(Debug, thiserror::Error)]
#[error("the assigned depth budget has no remaining capacity for this dispatch")]
pub(super) struct ScopedDepthBudgetStop;

pub(super) fn record_budget_dispatch_refusal(
    outcome: &mut AssignmentExecutionOutcome,
    assignment: &OrchestratorAssignment,
    owner_role: (&str, AgentRole),
    refusal: &BudgetAdmissionRefusal,
    pricing_context: Option<(SupervisorRuntime, &ExternalAgentCommand, &RunBudgetLedger)>,
    artifacts: &Mutex<SharedSupervisorArtifacts<'_>>,
    journal_parent_id: &str,
) -> Result<()> {
    let (owner, role) = owner_role;
    let denial = GateDenial::new(
        outcome
            .gate_tracker
            .as_ref()
            .context("gate correction tracker was not initialized")?
            .correlation_id_for_observation(&assignment.id),
        GateDenialReason::BudgetAdmission {
            denial: match refusal {
                BudgetAdmissionRefusal::NewDispatchStopped => {
                    BudgetAdmissionDenial::NewDispatchStopped
                }
                BudgetAdmissionRefusal::MissingCostEstimate => {
                    BudgetAdmissionDenial::MissingCostEstimate
                }
                BudgetAdmissionRefusal::HardTokenCeiling { .. }
                | BudgetAdmissionRefusal::DepthTokenCeiling { .. } => {
                    BudgetAdmissionDenial::HardTokenCeiling
                }
                BudgetAdmissionRefusal::HardCostCeiling { .. } => {
                    BudgetAdmissionDenial::HardCostCeiling
                }
            },
        },
        VerifiedGateContext::new(
            owner,
            GateCheckSource::BudgetAdmission,
            &assignment.assigned_paths,
        )?,
    )
    .context("failed to construct budget-admission gate denial")?;
    outcome
        .gate_tracker
        .as_mut()
        .context("gate correction tracker was not initialized")?
        .escalate(denial, artifacts, &assignment.id, journal_parent_id)?;
    outcome.assignment_failed = true;
    outcome.budget_dispatch_stopped |=
        !matches!(refusal, BudgetAdmissionRefusal::DepthTokenCeiling { .. });
    let guidance = match refusal {
        BudgetAdmissionRefusal::MissingCostEstimate => {
            let (runtime, command, ledger) =
                pricing_context.context("missing pricing context for cost-estimate refusal")?;
            operator_pricing::missing_cost_estimate_guidance(runtime, command, ledger)
        }
        BudgetAdmissionRefusal::DepthTokenCeiling {
            limit,
            committed,
            requested,
        } => {
            format!("depth allocation has {committed} of {limit} tokens committed and the dispatch requires {requested}")
        }
        _ => "inspect the typed gate denial and run_budget report".to_string(),
    };
    outcome.findings.push(Finding {
        severity: FindingSeverity::Error,
        message: format!(
            "run budget denied new '{}' dispatch for assignment '{}'; {guidance}",
            role.as_str(),
            assignment.id
        ),
        paths: assignment.assigned_paths.clone(),
    });
    Ok(())
}

pub(super) fn record_isolated_assignment_failure(
    outcome: &mut AssignmentExecutionOutcome,
    assignment: &OrchestratorAssignment,
    stage: &str,
    error: &anyhow::Error,
) {
    outcome.assignment_failed = true;
    outcome.findings.push(Finding {
        severity: FindingSeverity::Error,
        message: format!(
            "supervisor assignment '{}' failed during {stage}: {error:#}",
            assignment.id
        ),
        paths: assignment.assigned_paths.clone(),
    });
}

pub(super) fn semantic_resolution_error(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        let message = cause.to_string();
        message.starts_with("unresolved semantic symbol:")
            || message.starts_with("ambiguous semantic symbol ")
            || message.starts_with("unresolved semantic module:")
            || message == "symbol query cannot be empty"
            || message == "module query cannot be empty"
    })
}

pub(super) fn semantic_resolution_finding(
    assignment: &OrchestratorAssignment,
    error: &anyhow::Error,
) -> Finding {
    Finding {
        severity: FindingSeverity::Error,
        message: format!(
            "supervisor assignment '{}' failed during semantic resolution: {error:#}",
            assignment.id
        ),
        paths: assignment.assigned_paths.clone(),
    }
}

#[cfg(test)]
mod launch_account_boundary_tests {
    use super::*;
    use crate::account_authority::FrozenGrokSelectedBinding;
    use crate::external_agent::ExternalAgentInvocation;
    use crate::selection::routing_policy::{
        captured_selected_authorizations, install_selected_authorizations,
    };
    use crate::selection::{CandidateKey, ReasoningEffort};

    fn grok_command(account: Option<&str>) -> ExternalAgentCommand {
        let mut command = ExternalAgentCommand::codex(
            "/usr/local/bin/agent",
            "/tmp",
            "/tmp/prompt.md",
            "/tmp/events.jsonl",
            "/tmp/last-message.raw",
            Duration::from_secs(10),
        );
        command.invocation = ExternalAgentInvocation::Grok;
        command.with_grok_run_account_binding(account.map(|account| FrozenGrokSelectedBinding {
            authority_socket: None,
            authority_id: Some("authority".to_string()),
            provider_id: "grok-cli".to_string(),
            account_id: account.to_string(),
            account_incarnation: "incarnation".to_string(),
            selection_revision: 1,
        }))
    }

    fn authorize(role: AgentRole, account: Option<&str>) {
        install_selected_authorizations(BTreeMap::from([(
            role.as_str().to_string(),
            CandidateKey {
                runtime: SupervisorRuntime::Grok.as_str().to_string(),
                account_id: account.map(str::to_string),
                model: "model".to_string(),
                effort: ReasoningEffort::High,
            },
        )]));
    }

    #[test]
    fn nested_worker_and_parent_lens_launch_accounts_are_checked_at_the_shared_boundary(
    ) -> Result<()> {
        let previous = captured_selected_authorizations();
        // Nested Workers reserve as `worker`, parent review lenses as `auditor`:
        // both reach this one boundary with the credential binding they took.
        for role in [AgentRole::Worker, AgentRole::Auditor] {
            authorize(role, Some("acct-b"));
            let sibling = grok_command(Some("acct-a"));
            let error =
                validate_launch_account_when_bound(role, SupervisorRuntime::Grok, &sibling, true)
                    .expect_err("a sibling's credentials must be refused before reservation");
            assert!(format!("{error:#}").contains("differs from the launch credential binding"));
            let unbound = grok_command(None);
            assert!(validate_launch_account_when_bound(
                role,
                SupervisorRuntime::Grok,
                &unbound,
                true
            )
            .is_err());
            validate_launch_account_when_bound(
                role,
                SupervisorRuntime::Grok,
                &grok_command(Some("acct-b")),
                true,
            )?;
            // An unnamed candidate keeps admitting any binding.
            authorize(role, None);
            validate_launch_account_when_bound(role, SupervisorRuntime::Grok, &sibling, true)?;
            validate_launch_account_when_bound(role, SupervisorRuntime::Grok, &unbound, true)?;
            // Unbound policies and the fake runtime are not policy-bound launches.
            authorize(role, Some("acct-b"));
            validate_launch_account_when_bound(role, SupervisorRuntime::Grok, &sibling, false)?;
            validate_launch_account_when_bound(role, SupervisorRuntime::Fake, &sibling, true)?;
        }
        install_selected_authorizations(previous);
        Ok(())
    }
}
