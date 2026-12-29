use super::*;

#[derive(Default)]
pub(super) struct UsageTotals {
    invocation_count: usize,
    complete_invocations: usize,
    settlements: usize,
    complete_settlements: usize,
    telemetry_cost: Option<f64>,
    usage: Usage,
}

impl UsageTotals {
    pub(super) fn finish(mut self) -> Usage {
        if self.usage.cost_usd.is_none() {
            self.usage.cost_usd = self.telemetry_cost;
        }
        self.usage.completeness = if (self.settlements > 0
            && self.settlements == self.complete_settlements
            && self.invocation_count <= self.settlements)
            || (self.settlements == 0
                && self.invocation_count > 0
                && self.invocation_count == self.complete_invocations)
        {
            Completeness::Complete
        } else if self.invocation_count > 0 || self.settlements > 0 {
            Completeness::Partial
        } else {
            Completeness::Unknown
        };
        self.usage
    }
}

impl Graph<'_> {
    pub(super) fn read_budget(&mut self, path: &Path) {
        let mut source = Source::new(self.repo_path, path);
        let mut reservations = BTreeMap::new();
        for name in source.names("budget") {
            let Some((reservation, suffix)) = name
                .strip_prefix("dispatch-")
                .and_then(|name| name.split_once('.'))
            else {
                continue;
            };
            let Ok(reservation) = reservation.parse::<u64>() else {
                continue;
            };
            if !matches!(suffix, "admitted.json" | "settled.json") {
                continue;
            }
            let Some(value) = source.json(Path::new("budget").join(&name)) else {
                continue;
            };
            let binding = value.get("binding").unwrap_or(&value);
            if number(binding, &["reservation_id"]) != Some(reservation) {
                continue;
            }
            let settled = suffix == "settled.json";
            if reservations
                .get(&reservation)
                .is_none_or(|(prior, _)| settled && !prior)
            {
                reservations.insert(reservation, (settled, value));
            }
        }
        for (reservation, (settled, value)) in reservations {
            let binding = value.get("binding").unwrap_or(&value);
            let invocation = binding.get("invocation").unwrap_or(binding);
            if field(invocation, &["run_id"]).is_some_and(|id| id != self.run) {
                continue;
            }
            let Some(id) =
                field(invocation, &["assignment_id", "task_id"]).and_then(|id| self.id(id))
            else {
                continue;
            };
            let parent = field(invocation, &["parent_id"]).and_then(|id| self.id(id));
            let attempt = number(invocation, &["attempt"]);
            if let Some(node) = self.node(&id) {
                if node.advance_attempt(attempt) {
                    if node.parent_id.is_none() {
                        node.parent_id = parent;
                    }
                    node.selection
                        .merge(invocation, Provenance::LaunchRequested);
                    node.selection
                        .merge(&invocation["account"], Provenance::Selected);
                    if matches!(node.status, Status::Unknown | Status::Planned) {
                        node.set_status(Status::Admitted, None);
                    }
                }
            }
            if !settled || binding["state"] == "not_started" {
                continue;
            }
            // Only the charge for this dispatch belongs to this sidecar.
            // The rest of budget.charges is a cumulative ledger snapshot.
            let charge = array(&value["budget"]["charges"])
                .iter()
                .find(|charge| number(charge, &["reservation_id"]) == Some(reservation));
            let totals = self.usage.entry(id).or_default();
            totals.settlements += 1;
            if binding["usage_complete"]
                .as_bool()
                .or_else(|| charge.and_then(|charge| charge["usage_complete"].as_bool()))
                == Some(true)
            {
                totals.complete_settlements += 1;
            }
            sum(
                &mut totals.usage.charged_tokens,
                number(binding, &["charged_tokens"])
                    .or_else(|| charge.and_then(|charge| number(charge, &["tokens"]))),
            );
            sum_cost(
                &mut totals.usage.cost_usd,
                cost(binding, "cost_usd")
                    .or_else(|| charge.and_then(|charge| cost(charge, "cost_usd"))),
            );
        }
        source.finish(&mut self.coverage, "budget_dispatches");
    }

    pub(super) fn read_telemetry(&mut self, path: &Path) {
        let mut source = Source::new(self.repo_path, path);
        let mut invocations = BTreeMap::new();
        for value in source.journal("switch-cost/invocation-telemetry.jsonl") {
            if let Some(id) =
                field(&value, &["invocation_id"]).filter(|id| !id.is_empty() && id.len() <= 1024)
            {
                invocations.insert(id.to_owned(), value);
            }
        }
        for (invocation_id, value) in invocations {
            if field(&value, &["optimization_run_id", "run_id"]).is_some_and(|id| id != self.run) {
                continue;
            }
            let native = invocation_id
                .strip_prefix(self.run)
                .and_then(|rest| rest.strip_prefix(':'))
                .and_then(|rest| {
                    let mut parts = rest.split(':');
                    Some((
                        parts.next()?,
                        parts.next()?.parse::<u64>().ok()?,
                        parts.next()?,
                    ))
                });
            let Some(id) = field(&value, &["assignment_id", "task_id"])
                .or_else(|| native.map(|(id, _, _)| id))
                .and_then(|id| self.id(id))
            else {
                continue;
            };
            let role = field(&value, &["role"])
                .or_else(|| native.map(|(_, _, role)| role))
                .and_then(Role::from_label);
            let attempt =
                number(&value, &["attempt"]).or_else(|| native.map(|(_, attempt, _)| attempt));
            let began = timestamp(&value["started_at"]);
            let ended = timestamp(&value["finished_at"]);
            if let Some(node) = self.node(&id) {
                node.mark_seen(ended.clone().or_else(|| began.clone()));
                if node.advance_attempt(attempt) {
                    node.selection.merge(&value, Provenance::LaunchRequested);
                    if node.role == Role::Unknown {
                        node.role = role.unwrap_or_default();
                    }
                    if began.is_some() {
                        node.started_at = began;
                    }
                    if ended.is_some() {
                        node.finished_at = ended;
                    }
                    if matches!(
                        node.status,
                        Status::Unknown | Status::Planned | Status::Admitted | Status::Retrying
                    ) && (node.finished_at.is_none() || value["failure_class"].is_string())
                        && node.started_at.is_some()
                    {
                        let status = if node.finished_at.is_some() {
                            Status::Failed
                        } else {
                            Status::Running
                        };
                        node.set_status(status, node.finished_at.clone());
                    }
                    if value["failure_class"].is_string() && node.error_summary.is_none() {
                        node.error_summary = Some("invocation_failed".to_owned());
                    }
                }
            }
            let stats = value.get("usage").unwrap_or(&value);
            let input = number(stats, &["input_tokens"]);
            let output = number(stats, &["output_tokens"]);
            let cached = number(stats, &["cached_input_tokens"]);
            let cost_usd = cost(stats, "cost_usd").or_else(|| {
                number(&value, &["api_cost_micros", "cost_micros"])
                    .map(|micros| micros as f64 / 1_000_000.0)
            });
            let totals = self.usage.entry(id).or_default();
            totals.invocation_count += 1;
            if (stats["usage_complete"] == true || stats["completeness"] == "complete")
                && input.is_some()
                && output.is_some()
            {
                totals.complete_invocations += 1;
            }
            sum(&mut totals.usage.input_tokens, input);
            sum(&mut totals.usage.output_tokens, output);
            sum(&mut totals.usage.cached_input_tokens, cached);
            sum_cost(&mut totals.telemetry_cost, cost_usd);
        }
        source.finish(&mut self.coverage, "invocation_telemetry");
    }
}

fn sum(total: &mut Option<u64>, addition: Option<u64>) {
    if let Some(value) = addition {
        *total = Some(total.unwrap_or_default().saturating_add(value));
    }
}

fn cost(value: &Value, key: &str) -> Option<f64> {
    value[key]
        .as_f64()
        .filter(|cost| cost.is_finite() && *cost >= 0.0)
}

fn sum_cost(total: &mut Option<f64>, addition: Option<f64>) {
    if let Some(value) = addition {
        let value = total.unwrap_or_default() + value;
        *total = value.is_finite().then_some(value);
    }
}
