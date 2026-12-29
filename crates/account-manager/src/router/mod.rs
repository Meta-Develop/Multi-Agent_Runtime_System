//! Ordered, account-aware request routing (FR-7).
//!
//! This module performs no I/O. The relay supplies configured account targets,
//! M4 quota results, the current time, and any observed rate-limit deadline.
//! A request can be served only from the [`RouteSelection`] returned here.
//!
//! A rule names a provider, and every configured account of that provider is a
//! candidate. Candidates are ranked by [`crate::account_selection::rank_accounts`]
//! (live usage, reset-timing burn-down, throttle and exhaustion avoidance);
//! only an exactly duplicated `(provider, account)` pair is ambiguous.

use std::collections::{HashMap, HashSet};
use std::error::Error as StdError;
use std::fmt;
use std::sync::{Arc, PoisonError, RwLock};

use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use crate::account_limits::AccountLimits;
use crate::account_selection::{best_eligible, rank_accounts, AccountCandidateUsage};
use crate::model::{
    ProviderQuotaList, QuotaListOutcome, QuotaSnapshot, ReasoningBudgetConfig, RouteRule,
};
use crate::quota_cache::{snapshot_is_expired_with_reset_boundary, ObservedQuotaCache};
use crate::reset_override::ResetOverrideStore;
use crate::usage_ledger::ThrottleObservation;

pub const MAX_REASONING_BUDGET_TOKENS: u64 = 1_000_000;

/// Non-secret account identity attached to a relay target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteAccount {
    pub provider_id: String,
    pub account_id: String,
}

/// The only router output from which the relay may choose an upstream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteSelection {
    pub rule_index: usize,
    pub provider_id: String,
    pub account_id: String,
    pub target_model: String,
    /// Latest applicable provider-published reset strictly after selection.
    /// The relay may use it when an observed rate-limit response has no usable
    /// `Retry-After` value.
    pub quota_resets_at: Option<OffsetDateTime>,
    /// Optional per-route reasoning override attached to the selected rule (FR-9).
    pub reasoning_budget: Option<ReasoningBudgetConfig>,
}

/// Public rule field names for secret-free validation errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteRuleField {
    MatchModel,
    ProviderId,
    TargetModel,
    MaxUtilization,
    ReasoningBudget,
}

/// Routing failures contain positions and categories, never submitted values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteError {
    InvalidRule {
        rule_index: usize,
        field: RouteRuleField,
    },
    MissingRouteAccount {
        rule_index: usize,
    },
    DuplicateRouteAccounts {
        rule_index: usize,
    },
    InvalidRouteAccount {
        rule_index: usize,
    },
    UnmatchedModel,
    NoEligibleRoute,
}

impl fmt::Display for RouteError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRule { rule_index, field } => write!(
                formatter,
                "routing rule {rule_index} has an invalid {}",
                field.as_str()
            ),
            Self::MissingRouteAccount { rule_index } => {
                write!(
                    formatter,
                    "routing rule {rule_index} has no configured account"
                )
            }
            Self::DuplicateRouteAccounts { rule_index } => write!(
                formatter,
                "routing rule {rule_index} resolves to a duplicated account"
            ),
            Self::InvalidRouteAccount { rule_index } => write!(
                formatter,
                "routing rule {rule_index} resolves to an invalid account"
            ),
            Self::UnmatchedModel => formatter.write_str("no routing rule matches the model"),
            Self::NoEligibleRoute => {
                formatter.write_str("matching routing rules have no eligible account")
            }
        }
    }
}

impl StdError for RouteError {}

impl RouteRuleField {
    fn as_str(self) -> &'static str {
        match self {
            Self::MatchModel => "model pattern",
            Self::ProviderId => "provider id",
            Self::TargetModel => "target model",
            Self::MaxUtilization => "quota ceiling",
            Self::ReasoningBudget => "reasoning budget",
        }
    }
}

/// In-memory account throttle state. It is deliberately not serializable.
#[derive(Debug, Default)]
pub struct RouterState {
    throttled_until: HashMap<(String, String), ThrottleObservation>,
    /// Operator limits per `(provider_id, account_id)`, resolved by the caller
    /// for the live incarnation of each account.
    limits: AccountLimitsHandle,
}

/// Shared, live view of the operator limits enforced during selection. Clones
/// observe every [`Self::replace`], so a running relay picks up an operator's
/// limit change without a restart.
#[derive(Debug, Clone, Default)]
pub struct AccountLimitsHandle {
    inner: Arc<RwLock<HashMap<(String, String), AccountLimits>>>,
}

impl AccountLimitsHandle {
    /// Replace every enforced limit. Accounts without an entry are unrestricted
    /// by this layer.
    pub fn replace(&self, limits: impl IntoIterator<Item = (String, String, AccountLimits)>) {
        let next = limits
            .into_iter()
            .filter(|(_, _, limits)| !limits.is_empty())
            .map(|(provider, account, limits)| ((provider, account), limits))
            .collect();
        *self.inner.write().unwrap_or_else(PoisonError::into_inner) = next;
    }

    pub(crate) fn get(&self, provider_id: &str, account_id: &str) -> Option<AccountLimits> {
        self.inner
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&(provider_id.to_owned(), account_id.to_owned()))
            .copied()
    }
}

impl RouterState {
    /// Replace the operator limits enforced during selection. Accounts without
    /// an entry are unrestricted by this layer.
    pub fn set_account_limits(
        &mut self,
        limits: impl IntoIterator<Item = (String, String, AccountLimits)>,
    ) {
        self.limits.replace(limits);
    }

    /// Handle through which the enforced limits can be refreshed while the
    /// router is live.
    pub fn limits_handle(&self) -> AccountLimitsHandle {
        self.limits.clone()
    }

    /// Select the first eligible matching rule at or after `start_index`.
    ///
    /// Equivalent to [`Self::select_next_excluding`] with no excluded accounts.
    pub fn select_next(
        &mut self,
        rules: &[RouteRule],
        accounts: &[RouteAccount],
        quotas: &[ProviderQuotaList],
        inbound_model: &str,
        start_index: usize,
        now: OffsetDateTime,
    ) -> Result<RouteSelection, RouteError> {
        self.select_next_excluding(
            rules,
            accounts,
            quotas,
            inbound_model,
            start_index,
            now,
            &HashSet::new(),
        )
    }

    /// Select the first matching rule at or after `start_index` that has an
    /// eligible account, skipping every `(provider_id, account_id)` in `tried`.
    ///
    /// Rules are always validated as a complete document before evaluation.
    /// A matching rule must resolve to at least one configured account and no
    /// `(provider, account)` pair may repeat; an absent or ambiguous account
    /// set is a configuration error and cannot cause fallback. Within a rule,
    /// accounts that are throttled, exhausted, untried-excluded, or above the
    /// rule's quota ceiling are skipped and the remaining accounts are ranked
    /// by usage and reset timing. After an upstream 429 the caller adds the
    /// failed account to `tried` and calls again with the same `start_index`
    /// so a sibling account of the same provider is attempted before the next
    /// rule.
    #[allow(clippy::too_many_arguments)]
    pub fn select_next_excluding(
        &mut self,
        rules: &[RouteRule],
        accounts: &[RouteAccount],
        quotas: &[ProviderQuotaList],
        inbound_model: &str,
        start_index: usize,
        now: OffsetDateTime,
        tried: &HashSet<(String, String)>,
    ) -> Result<RouteSelection, RouteError> {
        self.select_next_excluding_with_overrides(
            rules,
            accounts,
            quotas,
            inbound_model,
            start_index,
            now,
            tried,
            None,
            None,
        )
    }

    /// Rank with optional manual reset announcements and learned burn rates.
    /// Passed announcements supersede pre-reset quota and router throttles.
    /// Callers building inputs from the cache can apply reset overrides there
    /// before reading snapshots and throttles.
    #[allow(clippy::too_many_arguments)]
    pub fn select_next_excluding_with_overrides(
        &mut self,
        rules: &[RouteRule],
        accounts: &[RouteAccount],
        quotas: &[ProviderQuotaList],
        inbound_model: &str,
        start_index: usize,
        now: OffsetDateTime,
        tried: &HashSet<(String, String)>,
        overrides: Option<&ResetOverrideStore>,
        cache: Option<&ObservedQuotaCache>,
    ) -> Result<RouteSelection, RouteError> {
        validate_rules(rules)?;
        self.throttled_until
            .retain(|_, observation| observation.until > now);
        if let Some(store) = overrides {
            self.apply_reset_overrides(store, now);
        }

        let any_pattern_matches = rules
            .iter()
            .any(|rule| model_matches(&rule.match_model, inbound_model));

        for (rule_index, rule) in rules.iter().enumerate().skip(start_index) {
            if !model_matches(&rule.match_model, inbound_model) {
                continue;
            }

            let candidates = resolve_accounts(rule_index, &rule.provider_id, accounts)?;
            let mut usages = Vec::with_capacity(candidates.len());
            let mut quota_by_account: HashMap<&str, Option<ApplicableQuota>> = HashMap::new();
            for account in candidates {
                if tried.contains(&(account.provider_id.clone(), account.account_id.clone())) {
                    continue;
                }
                let throttled_until =
                    self.throttle_until(&account.provider_id, &account.account_id);
                let passed_reset = overrides.and_then(|store| {
                    store.latest_passed_reset_at(&account.provider_id, &account.account_id, now)
                });
                let quota = applicable_quota(
                    quotas,
                    &rule.provider_id,
                    &account.account_id,
                    &rule.target_model,
                    now,
                    passed_reset,
                );
                if rule.max_utilization.is_some_and(|ceiling| {
                    quota
                        .as_ref()
                        .is_none_or(|quota| quota.utilization > ceiling)
                }) {
                    continue;
                }
                let window_label = quota.as_ref().and_then(|quota| quota.window_label.clone());
                let burn_rate = quota.as_ref().and_then(|_| {
                    cache?.learned_burn_rate(
                        &account.provider_id,
                        &account.account_id,
                        window_label.as_deref(),
                    )
                });
                let mut usage = AccountCandidateUsage {
                    account_id: account.account_id.clone(),
                    is_selected: false,
                    utilization: quota.as_ref().map(|quota| quota.utilization),
                    window_label,
                    resets_at: quota.as_ref().and_then(|quota| quota.binding_resets_at),
                    manual_resets_at: overrides.and_then(|store| {
                        store.effective_manual_reset_at(
                            &account.provider_id,
                            &account.account_id,
                            now,
                        )
                    }),
                    learned_burn_rate_per_hour: burn_rate.map(|rate| rate.utilization_per_hour),
                    burn_rate_samples: burn_rate.map_or(0, |rate| rate.sample_count),
                    throttled_until,
                    has_overage: false,
                    soft_threshold: None,
                    hard_ceiling: None,
                };
                if let Some(limits) = self.limits.get(&account.provider_id, &account.account_id) {
                    usage = usage.with_limits(&limits);
                }
                usages.push(usage);
                quota_by_account.insert(account.account_id.as_str(), quota);
            }

            let ranked = rank_accounts(&usages, now);
            let Some(best) = best_eligible(&ranked) else {
                continue;
            };
            let quota = quota_by_account
                .get(best.account_id.as_str())
                .and_then(Option::as_ref);

            return Ok(RouteSelection {
                rule_index,
                provider_id: rule.provider_id.clone(),
                account_id: best.account_id.clone(),
                target_model: rule.target_model.trim().to_owned(),
                quota_resets_at: quota.and_then(|quota| quota.resets_at),
                reasoning_budget: rule.reasoning_budget.clone(),
            });
        }

        if any_pattern_matches {
            Err(RouteError::NoEligibleRoute)
        } else {
            Err(RouteError::UnmatchedModel)
        }
    }

    /// Record an externally observed throttle deadline (for example one held by
    /// the shared observed-quota cache) for one account. May extend, never
    /// shorten, an existing deadline.
    pub fn record_account_throttle(
        &mut self,
        provider_id: &str,
        account_id: &str,
        until: OffsetDateTime,
    ) {
        self.record_account_throttle_at(provider_id, account_id, until, OffsetDateTime::now_utc());
    }

    /// Record a deadline with its original observation time.
    pub fn record_account_throttle_at(
        &mut self,
        provider_id: &str,
        account_id: &str,
        until: OffsetDateTime,
        recorded_at: OffsetDateTime,
    ) {
        let observation = ThrottleObservation {
            until,
            recorded_at: Some(recorded_at),
        };
        self.record_throttle_observation(provider_id, account_id, observation);
    }

    pub(crate) fn record_throttle_observation(
        &mut self,
        provider_id: &str,
        account_id: &str,
        observation: ThrottleObservation,
    ) {
        self.throttled_until
            .entry((provider_id.to_owned(), account_id.to_owned()))
            .and_modify(|current| current.extend(observation))
            .or_insert(observation);
    }

    /// Release cooldowns superseded by a passed manual reset.
    pub fn apply_reset_overrides(&mut self, overrides: &ResetOverrideStore, now: OffsetDateTime) {
        for (boundary, entry) in overrides.passed_overrides(now) {
            self.throttled_until
                .retain(|(provider, account), observation| {
                    provider != &entry.provider_id
                        || entry.account_id.as_ref().is_some_and(|id| id != account)
                        || !observation.precedes_reset(boundary)
                });
        }
    }

    /// Record only an observed rate-limit deadline for the selected account.
    /// A repeated observation may extend, but never shorten, the throttle.
    pub fn record_rate_limit(&mut self, selection: &RouteSelection, until: OffsetDateTime) {
        self.record_account_throttle(&selection.provider_id, &selection.account_id, until);
    }

    /// Return the recorded deadline for an account, including an expired one
    /// that has not yet been pruned by a selection call.
    pub fn throttle_until(&self, provider_id: &str, account_id: &str) -> Option<OffsetDateTime> {
        self.throttled_until
            .get(&(provider_id.to_owned(), account_id.to_owned()))
            .map(|observation| observation.until)
    }
}

/// Validate the whole ordered rule document before it can spend any quota.
pub fn validate_rules(rules: &[RouteRule]) -> Result<(), RouteError> {
    for (rule_index, rule) in rules.iter().enumerate() {
        if rule.match_model.trim().is_empty() || !valid_pattern(&rule.match_model) {
            return Err(RouteError::InvalidRule {
                rule_index,
                field: RouteRuleField::MatchModel,
            });
        }
        if rule.provider_id.trim().is_empty() {
            return Err(RouteError::InvalidRule {
                rule_index,
                field: RouteRuleField::ProviderId,
            });
        }
        if rule.target_model.trim().is_empty() {
            return Err(RouteError::InvalidRule {
                rule_index,
                field: RouteRuleField::TargetModel,
            });
        }
        if rule
            .max_utilization
            .is_some_and(|value| !value.is_finite() || !(0.0..=1.0).contains(&value))
        {
            return Err(RouteError::InvalidRule {
                rule_index,
                field: RouteRuleField::MaxUtilization,
            });
        }
        if let Some(budget) = &rule.reasoning_budget {
            if !reasoning_budget_is_valid(budget) {
                return Err(RouteError::InvalidRule {
                    rule_index,
                    field: RouteRuleField::ReasoningBudget,
                });
            }
        }
    }
    Ok(())
}

/// Validate a user-authored reasoning budget configuration (FR-9).
pub fn reasoning_budget_is_valid(config: &ReasoningBudgetConfig) -> bool {
    match config {
        ReasoningBudgetConfig::Effort { .. } => true,
        ReasoningBudgetConfig::BudgetTokens { budget_tokens } => {
            *budget_tokens <= MAX_REASONING_BUDGET_TOKENS
        }
    }
}

fn valid_pattern(pattern: &str) -> bool {
    let stars = pattern.bytes().filter(|byte| *byte == b'*').count();
    stars == 0 || (stars == 1 && pattern.ends_with('*'))
}

fn model_matches(pattern: &str, inbound_model: &str) -> bool {
    pattern.strip_suffix('*').map_or_else(
        || pattern == inbound_model,
        |prefix| inbound_model.starts_with(prefix),
    )
}

/// Every configured account of `provider_id`, rejecting only an exactly
/// duplicated `(provider_id, account_id)` pair or a blank account id.
fn resolve_accounts<'a>(
    rule_index: usize,
    provider_id: &str,
    accounts: &'a [RouteAccount],
) -> Result<Vec<&'a RouteAccount>, RouteError> {
    let matches: Vec<&RouteAccount> = accounts
        .iter()
        .filter(|account| account.provider_id == provider_id)
        .collect();
    if matches.is_empty() {
        return Err(RouteError::MissingRouteAccount { rule_index });
    }
    let mut seen = HashSet::with_capacity(matches.len());
    for account in &matches {
        if account.account_id.trim().is_empty() {
            return Err(RouteError::InvalidRouteAccount { rule_index });
        }
        if !seen.insert(account.account_id.as_str()) {
            return Err(RouteError::DuplicateRouteAccounts { rule_index });
        }
    }
    Ok(matches)
}

#[derive(Clone)]
struct ApplicableQuota {
    utilization: f32,
    /// Latest applicable provider-published reset after `now`.
    resets_at: Option<OffsetDateTime>,
    /// Window label of the most-consumed snapshot, which binds selection.
    window_label: Option<String>,
    /// Reset of the most-consumed snapshot, used for burn-down timing.
    binding_resets_at: Option<OffsetDateTime>,
}

fn applicable_quota(
    quotas: &[ProviderQuotaList],
    provider_id: &str,
    account_id: &str,
    target_model: &str,
    now: OffsetDateTime,
    passed_reset: Option<OffsetDateTime>,
) -> Option<ApplicableQuota> {
    let mut providers = quotas
        .iter()
        .filter(|quota| quota.provider_id == provider_id);
    let provider = providers.next()?;
    if providers.next().is_some() || !matches!(provider.outcome, QuotaListOutcome::Available) {
        return None;
    }
    if provider
        .snapshots
        .iter()
        .any(|snapshot| !valid_snapshot(snapshot))
    {
        return None;
    }

    let target_model = target_model.trim();
    let applicable: Vec<_> = provider
        .snapshots
        .iter()
        .filter(|snapshot| {
            !snapshot_is_expired_with_reset_boundary(snapshot, now, passed_reset)
                && snapshot.account_id == account_id
                && snapshot
                    .model
                    .as_deref()
                    .is_none_or(|model| model.trim() == target_model)
        })
        .collect();
    if applicable.is_empty() {
        return None;
    }

    let utilization = applicable
        .iter()
        .map(|snapshot| snapshot.utilization)
        .fold(0.0_f32, f32::max);
    let binding = applicable
        .iter()
        .filter(|snapshot| snapshot.utilization >= utilization)
        .min_by_key(|snapshot| {
            parse_future_reset(snapshot.resets_at.as_deref(), now)
                .map_or((1_u8, None), |reset| (0_u8, Some(reset)))
        });
    let resets_at = applicable
        .iter()
        .filter_map(|snapshot| snapshot.resets_at.as_deref())
        .filter_map(|value| OffsetDateTime::parse(value, &Rfc3339).ok())
        .filter(|reset| *reset > now)
        .max();
    Some(ApplicableQuota {
        utilization,
        resets_at,
        window_label: binding.and_then(|snapshot| snapshot.window_label.clone()),
        binding_resets_at: binding
            .and_then(|snapshot| parse_future_reset(snapshot.resets_at.as_deref(), now)),
    })
}

fn valid_snapshot(snapshot: &QuotaSnapshot) -> bool {
    snapshot.utilization.is_finite()
        && (0.0..=1.0).contains(&snapshot.utilization)
        && OffsetDateTime::parse(&snapshot.captured_at, &Rfc3339).is_ok()
        && snapshot
            .resets_at
            .as_deref()
            .is_none_or(|value| OffsetDateTime::parse(value, &Rfc3339).is_ok())
}

fn parse_future_reset(value: Option<&str>, now: OffsetDateTime) -> Option<OffsetDateTime> {
    value
        .and_then(|value| OffsetDateTime::parse(value, &Rfc3339).ok())
        .filter(|reset| *reset > now)
}
