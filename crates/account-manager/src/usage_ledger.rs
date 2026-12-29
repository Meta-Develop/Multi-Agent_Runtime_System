//! Durable, secret-free per-account usage ledger.
//!
//! The ledger remembers verified [`QuotaSnapshot`]s and observed HTTP 429
//! throttle deadlines for registered accounts across process restarts. It
//! also learns consumption velocity from successive snapshots in a reset cycle.
//!
//! Entries are keyed by
//! `(provider_id, account_id, account_incarnation, model, window_label)`;
//! throttles by `(provider_id, account_id, account_incarnation)`; and learned
//! rates by `(provider_id, account_id, account_incarnation, window_label)`. Only
//! entries bound to an application-assigned incarnation are persisted: raw
//! runtime relay-target identifiers (which may be emails or vendor ids) never
//! reach disk. The document contains no credentials, tokens, credential
//! fingerprints or other secrets. Expired entries and entries of stale
//! incarnations are pruned on load and save, and the entry count is bounded.

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};

use crate::error::{Error, Result};
use crate::fsx;
use crate::model::{QuotaSnapshot, QuotaSource};
use crate::quota_cache::{snapshot_is_expired_at, snapshot_is_valid, snapshot_precedes_reset};

/// Persisted schema version of `usage-ledger.json`.
pub const USAGE_LEDGER_SCHEMA_VERSION: u32 = 1;

/// Upper bound on each persisted collection of snapshots, throttles, or rates.
pub const MAX_LEDGER_ENTRIES: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct SnapshotKey {
    provider_id: String,
    account_id: String,
    account_incarnation: String,
    model: Option<String>,
    window_label: Option<String>,
}

type ThrottleKey = (String, String, String);

/// A cooldown deadline and the timestamp of the upstream observation, if known.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ThrottleObservation {
    pub until: OffsetDateTime,
    pub recorded_at: Option<OffsetDateTime>,
}

impl ThrottleObservation {
    pub(crate) fn extend(&mut self, observation: Self) {
        if observation.until > self.until {
            *self = observation;
        } else if observation.until == self.until {
            // Copies of the same deadline retain its earliest known observation time.
            self.recorded_at = match (self.recorded_at, observation.recorded_at) {
                (Some(current), Some(incoming)) => Some(current.min(incoming)),
                (current, incoming) => current.or(incoming),
            };
        }
    }

    pub(crate) fn precedes_reset(self, reset_boundary: OffsetDateTime) -> bool {
        // Legacy deadlines carry no proof of a post-reset observation.
        self.recorded_at.is_none_or(|at| at < reset_boundary)
    }
}

/// Observed change in quota utilization per hour and its supporting samples.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LearnedBurnRate {
    pub utilization_per_hour: f64,
    pub sample_count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct BurnRateKey {
    provider_id: String,
    account_id: String,
    account_incarnation: Option<String>,
    window_label: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct BurnRateStat {
    rate: LearnedBurnRate,
    updated_at: OffsetDateTime,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct BurnVelocityTracker(BTreeMap<BurnRateKey, BurnRateStat>);

const MAX_UTILIZATION_PER_HOUR: f64 = 10.0;
const BURN_RATE_ALPHA: f64 = 0.35;

impl BurnVelocityTracker {
    pub(crate) fn observe<'a>(
        &mut self,
        provider_id: &str,
        snapshot: &QuotaSnapshot,
        previous: impl Iterator<Item = &'a QuotaSnapshot>,
    ) {
        let Some(captured) = captured_at(snapshot) else {
            return;
        };
        let predecessor = previous
            .filter(|entry| {
                entry.account_id == snapshot.account_id
                    && entry.account_incarnation == snapshot.account_incarnation
                    && entry.window_label == snapshot.window_label
            })
            .max_by_key(|entry| (captured_at(entry), entry.model == snapshot.model));
        let Some(previous) = predecessor else {
            return;
        };
        let Some(previous_captured) = captured_at(previous) else {
            return;
        };
        let elapsed = captured - previous_captured;
        let delta = f64::from(snapshot.utilization) - f64::from(previous.utilization);
        if !(Duration::minutes(1)..=Duration::days(7)).contains(&elapsed)
            || !delta.is_finite()
            || delta < 0.0
        {
            return;
        }
        let previous_reset = parse_timestamp(previous.resets_at.as_deref());
        let current_reset = parse_timestamp(snapshot.resets_at.as_deref());
        let same_cycle = previous_reset.is_some_and(|reset| {
            current_reset.is_some_and(|current| (current - reset).abs() <= Duration::minutes(1))
                || captured < reset
        });
        if !same_cycle {
            return;
        }
        let sample =
            (delta / (elapsed.as_seconds_f64() / 3600.0)).clamp(0.0, MAX_UTILIZATION_PER_HOUR);
        let key = BurnRateKey {
            provider_id: provider_id.to_owned(),
            account_id: snapshot.account_id.clone(),
            account_incarnation: snapshot.account_incarnation.clone(),
            window_label: snapshot.window_label.clone(),
        };
        self.0
            .entry(key)
            .and_modify(|stat| {
                if captured > stat.updated_at {
                    stat.rate.utilization_per_hour +=
                        BURN_RATE_ALPHA * (sample - stat.rate.utilization_per_hour);
                    stat.rate.sample_count = stat.rate.sample_count.saturating_add(1);
                    stat.updated_at = captured;
                }
            })
            .or_insert(BurnRateStat {
                rate: LearnedBurnRate {
                    utilization_per_hour: sample,
                    sample_count: 1,
                },
                updated_at: captured,
            });
        self.enforce_cap();
    }

    pub(crate) fn learned_burn_rate(
        &self,
        provider_id: &str,
        account_id: &str,
        window_label: Option<&str>,
    ) -> Option<LearnedBurnRate> {
        let provider = self
            .0
            .iter()
            .filter(|(key, _)| key.provider_id == provider_id);
        let window_label = window_label.map(str::trim);
        let window = provider.clone().filter(|(key, _)| match window_label {
            Some(label) => key
                .window_label
                .as_deref()
                .is_some_and(|stored| stored.trim().eq_ignore_ascii_case(label)),
            None => key.window_label.is_none(),
        });
        window
            .clone()
            .filter(|(key, _)| key.account_id == account_id)
            .max_by_key(|(_, stat)| stat.updated_at)
            .map(|(_, stat)| stat.rate)
            .or_else(|| aggregate_rates(window.map(|(_, stat)| stat.rate)))
            .or_else(|| {
                if window_label.is_some() {
                    return None;
                }
                aggregate_rates(provider.map(|(_, stat)| stat.rate))
            })
    }

    pub(crate) fn retain_incarnations(
        &mut self,
        mut keep: impl FnMut(&str, &str, Option<&str>) -> bool,
    ) {
        self.0.retain(|key, _| {
            keep(
                &key.provider_id,
                &key.account_id,
                key.account_incarnation.as_deref(),
            )
        });
    }

    fn enforce_cap(&mut self) {
        while self.0.len() > MAX_LEDGER_ENTRIES {
            let Some(key) = self
                .0
                .iter()
                .min_by_key(|(_, stat)| stat.updated_at)
                .map(|(key, _)| key.clone())
            else {
                break;
            };
            self.0.remove(&key);
        }
    }
}

fn aggregate_rates(rates: impl Iterator<Item = LearnedBurnRate>) -> Option<LearnedBurnRate> {
    let (total, count) = rates.fold((0.0, 0_u64), |(total, count), rate| {
        (
            total + rate.utilization_per_hour * f64::from(rate.sample_count),
            count + u64::from(rate.sample_count),
        )
    });
    (count > 0).then(|| LearnedBurnRate {
        utilization_per_hour: total / count as f64,
        sample_count: count.min(u64::from(u32::MAX)) as u32,
    })
}

/// One live registered account, used to prune stale incarnations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveAccountIncarnation {
    pub provider_id: String,
    pub account_id: String,
    pub account_incarnation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LedgerSnapshotRecord {
    provider_id: String,
    account_id: String,
    account_incarnation: String,
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    window_label: Option<String>,
    utilization: f32,
    source: QuotaSource,
    captured_at: String,
    #[serde(default)]
    resets_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LedgerThrottleRecord {
    provider_id: String,
    account_id: String,
    account_incarnation: String,
    /// RFC 3339 deadline.
    until: String,
    /// RFC 3339 instant the request that observed this 429 was dispatched.
    /// Lets any process that merges the ledger discard a cooldown observed
    /// through a predecessor credential. Absent on older documents.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dispatched_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    recorded_at: Option<String>,
}

/// Durable invalidation watermark of one account incarnation: nothing
/// observed through the credential it replaced (a snapshot captured, or a 429
/// whose request was dispatched, at or before `invalidated_at`) may be loaded
/// from this ledger again, by any process.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LedgerInvalidationRecord {
    provider_id: String,
    account_id: String,
    account_incarnation: String,
    /// RFC 3339 instant of the invalidation.
    invalidated_at: String,
}

/// Durable snapshot-only eviction watermark of one account incarnation (for
/// example after malformed rate-limit headers): a snapshot captured at or
/// before `cleared_at` is never loaded again. Cooldowns are unaffected.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LedgerSnapshotsClearedRecord {
    provider_id: String,
    account_id: String,
    account_incarnation: String,
    /// RFC 3339 instant of the eviction.
    cleared_at: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LedgerBurnRateRecord {
    provider_id: String,
    account_id: String,
    account_incarnation: String,
    window_label: Option<String>,
    utilization_per_hour: f64,
    sample_count: u32,
    updated_at: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LedgerDocument {
    schema_version: u32,
    #[serde(default)]
    entries: Vec<LedgerSnapshotRecord>,
    #[serde(default)]
    throttles: Vec<LedgerThrottleRecord>,
    /// Absent unless an incarnation was invalidated; older documents omit it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    invalidations: Vec<LedgerInvalidationRecord>,
    /// Absent unless an incarnation's snapshots were evicted; older documents
    /// omit it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    snapshots_cleared_at: Vec<LedgerSnapshotsClearedRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    burn_rates: Vec<LedgerBurnRateRecord>,
}

fn ledger_error(reason: impl Into<String>) -> Error {
    Error::ConfigRead {
        provider: "usage-ledger".to_owned(),
        reason: reason.into(),
    }
}

fn clean(value: &str) -> Option<String> {
    let trimmed = value.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

/// In-memory model of the durable usage ledger.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct UsageLedger {
    entries: BTreeMap<SnapshotKey, QuotaSnapshot>,
    throttles: BTreeMap<ThrottleKey, ThrottleObservation>,
    /// Dispatch instant of the request behind each throttle, when known.
    throttle_dispatched: BTreeMap<ThrottleKey, OffsetDateTime>,
    /// Latest invalidation of each incarnation. Observations at or before it
    /// belong to a predecessor credential and are never kept.
    invalidated: BTreeMap<ThrottleKey, OffsetDateTime>,
    /// Latest snapshot-only eviction of each incarnation. Snapshots at or
    /// before it are never kept; cooldowns are unaffected.
    snapshots_cleared: BTreeMap<ThrottleKey, OffsetDateTime>,
    pub(crate) burn_velocity: BurnVelocityTracker,
}

impl UsageLedger {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty() && self.throttles.is_empty() && self.burn_velocity.0.is_empty()
    }

    pub fn snapshot_count(&self) -> usize {
        self.entries.len()
    }

    pub fn throttle_count(&self) -> usize {
        self.throttles.len()
    }

    /// Record a verified snapshot. Returns `false` (without storing) for an
    /// invalid snapshot, one without an account incarnation, or one that is
    /// older than the entry already held for the same key.
    pub fn record_snapshot(&mut self, provider_id: &str, snapshot: QuotaSnapshot) -> bool {
        self.insert_snapshot(provider_id, snapshot, true)
    }

    pub(crate) fn insert_snapshot(
        &mut self,
        provider_id: &str,
        mut snapshot: QuotaSnapshot,
        learn: bool,
    ) -> bool {
        let Some(provider_id) = clean(provider_id) else {
            return false;
        };
        let Some(incarnation) = snapshot.account_incarnation.as_deref().and_then(clean) else {
            return false;
        };
        if !snapshot_is_valid(&snapshot) {
            return false;
        }
        let key = SnapshotKey {
            provider_id,
            account_id: snapshot.account_id.clone(),
            account_incarnation: incarnation.clone(),
            model: snapshot.model.clone(),
            window_label: snapshot.window_label.clone(),
        };
        if let Some(existing) = self.entries.get(&key) {
            if !is_newer(&snapshot, existing) {
                return false;
            }
        }
        snapshot.account_incarnation = Some(incarnation);
        if learn {
            let previous = self
                .entries
                .iter()
                .filter(|(other, _)| other.provider_id == key.provider_id)
                .map(|(_, snapshot)| snapshot);
            self.burn_velocity
                .observe(&key.provider_id, &snapshot, previous);
        }
        self.entries.insert(key, snapshot);
        true
    }

    /// Return the account's rate, then a provider average for the window,
    /// then a provider average across windows.
    pub fn learned_burn_rate(
        &self,
        provider_id: &str,
        account_id: &str,
        window_label: Option<&str>,
    ) -> Option<LearnedBurnRate> {
        self.burn_velocity
            .learned_burn_rate(provider_id, account_id, window_label)
    }

    /// Record a 429 throttle deadline; a repeated observation may extend but
    /// never shorten the deadline.
    pub fn record_throttle(
        &mut self,
        provider_id: &str,
        account_id: &str,
        account_incarnation: &str,
        until: OffsetDateTime,
    ) -> bool {
        self.record_throttle_at(
            provider_id,
            account_id,
            account_incarnation,
            until,
            OffsetDateTime::now_utc(),
        )
    }

    /// Record a throttle with the time of the upstream observation.
    pub fn record_throttle_at(
        &mut self,
        provider_id: &str,
        account_id: &str,
        account_incarnation: &str,
        until: OffsetDateTime,
        recorded_at: OffsetDateTime,
    ) -> bool {
        self.insert_throttle(
            provider_id,
            account_id,
            account_incarnation,
            ThrottleObservation {
                until,
                recorded_at: Some(recorded_at),
            },
        )
    }

    /// [`Self::record_throttle`] that also remembers when the observing request
    /// was dispatched (the latest one wins), so a merging process can tell a
    /// predecessor credential's cooldown from a replacement's.
    pub fn record_throttle_dispatched(
        &mut self,
        provider_id: &str,
        account_id: &str,
        account_incarnation: &str,
        until: OffsetDateTime,
        dispatched_at: Option<OffsetDateTime>,
    ) -> bool {
        self.insert_throttle_dispatched(
            provider_id,
            account_id,
            account_incarnation,
            ThrottleObservation {
                until,
                recorded_at: Some(OffsetDateTime::now_utc()),
            },
            dispatched_at,
        )
    }

    pub(crate) fn insert_throttle(
        &mut self,
        provider_id: &str,
        account_id: &str,
        account_incarnation: &str,
        observation: ThrottleObservation,
    ) -> bool {
        self.insert_throttle_dispatched(
            provider_id,
            account_id,
            account_incarnation,
            observation,
            None,
        )
    }

    /// Store a throttle observation together with the dispatch instant of the
    /// request that observed it, when known (the latest dispatch wins).
    pub(crate) fn insert_throttle_dispatched(
        &mut self,
        provider_id: &str,
        account_id: &str,
        account_incarnation: &str,
        observation: ThrottleObservation,
        dispatched_at: Option<OffsetDateTime>,
    ) -> bool {
        let (Some(provider), Some(account), Some(incarnation)) = (
            clean(provider_id),
            clean(account_id),
            clean(account_incarnation),
        ) else {
            return false;
        };
        let key = (provider, account, incarnation);
        self.throttles
            .entry(key.clone())
            .and_modify(|current| current.extend(observation))
            .or_insert(observation);
        if let Some(dispatched_at) = dispatched_at {
            let slot = self.throttle_dispatched.entry(key).or_insert(dispatched_at);
            if *slot < dispatched_at {
                *slot = dispatched_at;
            }
        }
        true
    }

    /// Record that `(provider, account, incarnation)` was invalidated at `at`
    /// (the latest instant wins) and drop whatever the ledger holds from before
    /// it. The oldest watermark is forgotten once the cap is exceeded.
    pub fn record_invalidation(
        &mut self,
        provider_id: &str,
        account_id: &str,
        account_incarnation: &str,
        at: OffsetDateTime,
    ) {
        let (Some(provider), Some(account), Some(incarnation)) = (
            clean(provider_id),
            clean(account_id),
            clean(account_incarnation),
        ) else {
            return;
        };
        let marked = self
            .invalidated
            .entry((provider, account, incarnation))
            .or_insert(at);
        if *marked < at {
            *marked = at;
        }
        while self.invalidated.len() > MAX_LEDGER_ENTRIES {
            let oldest = self
                .invalidated
                .iter()
                .min_by_key(|(_, at)| **at)
                .map(|(key, _)| key.clone());
            match oldest {
                Some(key) => {
                    self.invalidated.remove(&key);
                }
                None => break,
            }
        }
        self.apply_invalidations();
    }

    /// Record that the snapshots of `(provider, account, incarnation)` were
    /// evicted at `at` (the latest instant wins) and drop every snapshot
    /// captured at or before it. Cooldowns are kept.
    pub fn record_snapshots_cleared(
        &mut self,
        provider_id: &str,
        account_id: &str,
        account_incarnation: &str,
        at: OffsetDateTime,
    ) {
        let (Some(provider), Some(account), Some(incarnation)) = (
            clean(provider_id),
            clean(account_id),
            clean(account_incarnation),
        ) else {
            return;
        };
        let marked = self
            .snapshots_cleared
            .entry((provider, account, incarnation))
            .or_insert(at);
        if *marked < at {
            *marked = at;
        }
        while self.snapshots_cleared.len() > MAX_LEDGER_ENTRIES {
            let oldest = self
                .snapshots_cleared
                .iter()
                .min_by_key(|(_, at)| **at)
                .map(|(key, _)| key.clone());
            match oldest {
                Some(key) => {
                    self.snapshots_cleared.remove(&key);
                }
                None => break,
            }
        }
        self.apply_snapshots_cleared();
    }

    /// Every `(provider_id, account_id, incarnation, cleared_at)` watermark.
    pub fn snapshots_cleared(&self) -> impl Iterator<Item = (&str, &str, &str, OffsetDateTime)> {
        self.snapshots_cleared
            .iter()
            .map(|((provider, account, inc), at)| {
                (provider.as_str(), account.as_str(), inc.as_str(), *at)
            })
    }

    fn apply_snapshots_cleared(&mut self) {
        if self.snapshots_cleared.is_empty() {
            return;
        }
        let cleared = &self.snapshots_cleared;
        self.entries.retain(|key, snapshot| {
            cleared
                .get(&(
                    key.provider_id.clone(),
                    key.account_id.clone(),
                    key.account_incarnation.clone(),
                ))
                .is_none_or(|at| captured_at(snapshot).is_some_and(|captured| captured > *at))
        });
    }

    /// Latest recorded invalidation of one exact incarnation.
    pub fn invalidated_at(
        &self,
        provider_id: &str,
        account_id: &str,
        account_incarnation: &str,
    ) -> Option<OffsetDateTime> {
        self.invalidated
            .get(&(
                provider_id.to_owned(),
                account_id.to_owned(),
                account_incarnation.to_owned(),
            ))
            .copied()
    }

    /// Every `(provider_id, account_id, incarnation, invalidated_at)` watermark.
    pub fn invalidations(&self) -> impl Iterator<Item = (&str, &str, &str, OffsetDateTime)> {
        self.invalidated
            .iter()
            .map(|((provider, account, inc), at)| {
                (provider.as_str(), account.as_str(), inc.as_str(), *at)
            })
    }

    /// Drop every snapshot captured, and every throttle dispatched, at or before
    /// its incarnation's invalidation watermark. A snapshot with an unparsable
    /// capture time proves nothing about being newer and is dropped too; a
    /// throttle without a recorded dispatch instant cannot be dated here (the
    /// invalidating write discards it explicitly).
    fn apply_invalidations(&mut self) {
        if self.invalidated.is_empty() {
            return;
        }
        let invalidated = &self.invalidated;
        self.entries.retain(|key, snapshot| {
            invalidated
                .get(&(
                    key.provider_id.clone(),
                    key.account_id.clone(),
                    key.account_incarnation.clone(),
                ))
                .is_none_or(|at| captured_at(snapshot).is_some_and(|captured| captured > *at))
        });
        let dispatched = &self.throttle_dispatched;
        self.throttles.retain(|key, _| {
            invalidated.get(key).is_none_or(|at| {
                dispatched
                    .get(key)
                    .is_none_or(|dispatched_at| dispatched_at > at)
            })
        });
        self.sync_throttle_dispatched();
    }

    /// Dispatch instant of the request behind a stored throttle, when recorded.
    pub fn throttle_dispatched_at(
        &self,
        provider_id: &str,
        account_id: &str,
        account_incarnation: &str,
    ) -> Option<OffsetDateTime> {
        self.throttle_dispatched
            .get(&(
                provider_id.to_owned(),
                account_id.to_owned(),
                account_incarnation.to_owned(),
            ))
            .copied()
    }

    fn sync_throttle_dispatched(&mut self) {
        let throttles = &self.throttles;
        self.throttle_dispatched
            .retain(|key, _| throttles.contains_key(key));
    }

    /// Non-expired snapshots for one exact account incarnation.
    pub fn snapshots_for(
        &self,
        provider_id: &str,
        account_id: &str,
        account_incarnation: &str,
        now: OffsetDateTime,
    ) -> Vec<QuotaSnapshot> {
        self.entries
            .iter()
            .filter(|(key, snapshot)| {
                key.provider_id == provider_id
                    && key.account_id == account_id
                    && key.account_incarnation == account_incarnation
                    && !snapshot_is_expired_at(snapshot, now)
            })
            .map(|(_, snapshot)| snapshot.clone())
            .collect()
    }

    /// Active throttle deadline for one exact account incarnation.
    pub fn throttle_until(
        &self,
        provider_id: &str,
        account_id: &str,
        account_incarnation: &str,
        now: OffsetDateTime,
    ) -> Option<OffsetDateTime> {
        self.throttles
            .get(&(
                provider_id.to_owned(),
                account_id.to_owned(),
                account_incarnation.to_owned(),
            ))
            .map(|observation| observation.until)
            .filter(|until| *until > now)
    }

    /// Every stored `(provider_id, snapshot)` pair.
    pub fn snapshots(&self) -> impl Iterator<Item = (&str, &QuotaSnapshot)> {
        self.entries
            .iter()
            .map(|(key, snapshot)| (key.provider_id.as_str(), snapshot))
    }

    /// Every stored `(provider_id, account_id, incarnation, deadline)` throttle.
    pub fn throttles(&self) -> impl Iterator<Item = (&str, &str, &str, OffsetDateTime)> {
        self.throttle_observations()
            .map(|(provider, account, inc, observation)| {
                (provider, account, inc, observation.until)
            })
    }

    pub(crate) fn throttle_observations(
        &self,
    ) -> impl Iterator<Item = (&str, &str, &str, ThrottleObservation)> {
        self.throttles
            .iter()
            .map(|((provider, account, inc), observation)| {
                (
                    provider.as_str(),
                    account.as_str(),
                    inc.as_str(),
                    *observation,
                )
            })
    }

    /// Remove snapshots and throttles superseded by a reset, returning whether any were removed.
    pub fn invalidate_before_reset(
        &mut self,
        provider_id: &str,
        account_id: Option<&str>,
        reset_boundary: OffsetDateTime,
    ) -> bool {
        let count = self.entries.len() + self.throttles.len();
        let matches = |provider: &str, account: &str| {
            provider == provider_id && account_id.is_none_or(|id| id == account)
        };
        self.entries.retain(|key, snapshot| {
            !matches(&key.provider_id, &key.account_id)
                || !snapshot_precedes_reset(snapshot, reset_boundary)
        });
        self.throttles
            .retain(|(provider, account, _), observation| {
                !matches(provider, account) || !observation.precedes_reset(reset_boundary)
            });
        self.sync_throttle_dispatched();
        count != self.entries.len() + self.throttles.len()
    }

    /// Drop expired snapshots (`resets_at <= now`, or older than 15 minutes
    /// without a reset) and elapsed throttles.
    pub fn prune_expired(&mut self, now: OffsetDateTime) {
        self.entries
            .retain(|_, snapshot| !snapshot_is_expired_at(snapshot, now));
        self.throttles
            .retain(|_, observation| observation.until > now);
        self.sync_throttle_dispatched();
    }

    /// Drop every entry whose `(provider, account, incarnation)` is not in
    /// `live`, for the providers named in `live_providers`. Entries of other
    /// providers are left untouched so a partial registry view cannot erase
    /// unrelated history.
    pub fn retain_live_incarnations(
        &mut self,
        live_providers: &[&str],
        live: &[LiveAccountIncarnation],
    ) {
        let is_live = |provider: &str, account: &str, incarnation: &str| {
            !live_providers.contains(&provider)
                || live.iter().any(|entry| {
                    entry.provider_id == provider
                        && entry.account_id == account
                        && entry.account_incarnation == incarnation
                })
        };
        self.entries
            .retain(|key, _| is_live(&key.provider_id, &key.account_id, &key.account_incarnation));
        self.throttles
            .retain(|(provider, account, inc), _| is_live(provider, account, inc));
        self.sync_throttle_dispatched();
        self.burn_velocity
            .retain_incarnations(|provider, account, inc| {
                inc.is_some_and(|inc| is_live(provider, account, inc))
            });
    }

    fn enforce_cap(&mut self) {
        while self.entries.len() > MAX_LEDGER_ENTRIES {
            let oldest = self
                .entries
                .iter()
                .min_by_key(|(_, snapshot)| captured_at(snapshot))
                .map(|(key, _)| key.clone());
            match oldest {
                Some(key) => {
                    self.entries.remove(&key);
                }
                None => break,
            }
        }
        while self.throttles.len() > MAX_LEDGER_ENTRIES {
            let soonest = self
                .throttles
                .iter()
                .min_by_key(|(_, observation)| observation.until)
                .map(|(key, _)| key.clone());
            match soonest {
                Some(key) => {
                    self.throttles.remove(&key);
                }
                None => break,
            }
        }
        self.sync_throttle_dispatched();
    }

    /// Serialize the pruned, bounded ledger.
    pub fn encode(&self, now: OffsetDateTime) -> Result<Vec<u8>> {
        let mut pruned = self.clone();
        pruned.prune_expired(now);
        pruned.enforce_cap();
        let document = LedgerDocument {
            schema_version: USAGE_LEDGER_SCHEMA_VERSION,
            entries: pruned
                .entries
                .iter()
                .map(|(key, snapshot)| LedgerSnapshotRecord {
                    provider_id: key.provider_id.clone(),
                    account_id: key.account_id.clone(),
                    account_incarnation: key.account_incarnation.clone(),
                    model: snapshot.model.clone(),
                    window_label: snapshot.window_label.clone(),
                    utilization: snapshot.utilization,
                    source: snapshot.source,
                    captured_at: snapshot.captured_at.clone(),
                    resets_at: snapshot.resets_at.clone(),
                })
                .collect(),
            throttles: pruned
                .throttles
                .iter()
                .filter_map(|((provider, account, inc), observation)| {
                    Some(LedgerThrottleRecord {
                        provider_id: provider.clone(),
                        account_id: account.clone(),
                        account_incarnation: inc.clone(),
                        until: observation.until.format(&Rfc3339).ok()?,
                        dispatched_at: pruned
                            .throttle_dispatched
                            .get(&(provider.clone(), account.clone(), inc.clone()))
                            .and_then(|at| at.format(&Rfc3339).ok()),
                        recorded_at: observation
                            .recorded_at
                            .and_then(|at| at.format(&Rfc3339).ok()),
                    })
                })
                .collect(),
            invalidations: pruned
                .invalidated
                .iter()
                .filter_map(|((provider, account, inc), at)| {
                    Some(LedgerInvalidationRecord {
                        provider_id: provider.clone(),
                        account_id: account.clone(),
                        account_incarnation: inc.clone(),
                        invalidated_at: at.format(&Rfc3339).ok()?,
                    })
                })
                .collect(),
            snapshots_cleared_at: pruned
                .snapshots_cleared
                .iter()
                .filter_map(|((provider, account, inc), at)| {
                    Some(LedgerSnapshotsClearedRecord {
                        provider_id: provider.clone(),
                        account_id: account.clone(),
                        account_incarnation: inc.clone(),
                        cleared_at: at.format(&Rfc3339).ok()?,
                    })
                })
                .collect(),
            burn_rates: pruned
                .burn_velocity
                .0
                .iter()
                .filter_map(|(key, stat)| {
                    Some(LedgerBurnRateRecord {
                        provider_id: key.provider_id.clone(),
                        account_id: key.account_id.clone(),
                        account_incarnation: key.account_incarnation.clone()?,
                        window_label: key.window_label.clone(),
                        utilization_per_hour: stat.rate.utilization_per_hour,
                        sample_count: stat.rate.sample_count,
                        updated_at: stat.updated_at.format(&Rfc3339).ok()?,
                    })
                })
                .collect(),
        };
        Ok(serde_json::to_vec_pretty(&document)?)
    }

    /// Strictly parse a ledger document, keeping only valid, non-expired
    /// entries and enforcing the entry cap.
    pub fn decode(bytes: &[u8], now: OffsetDateTime) -> Result<Self> {
        let document: LedgerDocument = serde_json::from_slice(bytes)
            .map_err(|error| ledger_error(format!("ledger is malformed: {error}")))?;
        if document.schema_version != USAGE_LEDGER_SCHEMA_VERSION {
            return Err(ledger_error(format!(
                "unsupported ledger schema version {}",
                document.schema_version
            )));
        }
        let mut ledger = Self::new();
        for record in document.entries {
            ledger.insert_snapshot(
                &record.provider_id,
                QuotaSnapshot {
                    account_id: record.account_id,
                    model: record.model,
                    utilization: record.utilization,
                    window_label: record.window_label,
                    resets_at: record.resets_at,
                    captured_at: record.captured_at,
                    source: record.source,
                    account_incarnation: Some(record.account_incarnation),
                },
                false,
            );
        }
        for record in document.throttles {
            if let Ok(until) = OffsetDateTime::parse(&record.until, &Rfc3339) {
                ledger.insert_throttle_dispatched(
                    &record.provider_id,
                    &record.account_id,
                    &record.account_incarnation,
                    ThrottleObservation {
                        until,
                        recorded_at: parse_timestamp(record.recorded_at.as_deref()),
                    },
                    record
                        .dispatched_at
                        .as_deref()
                        .and_then(|at| OffsetDateTime::parse(at, &Rfc3339).ok()),
                );
            }
        }
        for record in document.invalidations {
            // An unparsable watermark is dropped: it cannot date anything.
            if let Ok(at) = OffsetDateTime::parse(&record.invalidated_at, &Rfc3339) {
                ledger.record_invalidation(
                    &record.provider_id,
                    &record.account_id,
                    &record.account_incarnation,
                    at,
                );
            }
        }
        for record in document.snapshots_cleared_at {
            if let Ok(at) = OffsetDateTime::parse(&record.cleared_at, &Rfc3339) {
                ledger.record_snapshots_cleared(
                    &record.provider_id,
                    &record.account_id,
                    &record.account_incarnation,
                    at,
                );
            }
        }
        for record in document.burn_rates {
            let (Some(provider_id), Some(account_id), Some(incarnation), Some(updated_at)) = (
                clean(&record.provider_id),
                clean(&record.account_id),
                clean(&record.account_incarnation),
                parse_timestamp(Some(&record.updated_at)),
            ) else {
                continue;
            };
            if record.sample_count == 0
                || !(0.0..=MAX_UTILIZATION_PER_HOUR).contains(&record.utilization_per_hour)
            {
                continue;
            }
            ledger.burn_velocity.0.insert(
                BurnRateKey {
                    provider_id,
                    account_id,
                    account_incarnation: Some(incarnation),
                    window_label: record.window_label,
                },
                BurnRateStat {
                    rate: LearnedBurnRate {
                        utilization_per_hour: record.utilization_per_hour,
                        sample_count: record.sample_count,
                    },
                    updated_at,
                },
            );
        }
        ledger.burn_velocity.enforce_cap();
        ledger.prune_expired(now);
        ledger.enforce_cap();
        Ok(ledger)
    }

    /// Load the ledger at `path`; a missing file is an empty ledger.
    pub fn load(path: &Path, now: OffsetDateTime) -> Result<Self> {
        match std::fs::read(path) {
            Ok(bytes) => Self::decode(&bytes, now),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Self::new()),
            Err(error) => Err(fsx::io_at(path, error)),
        }
    }

    /// Atomically write the pruned, bounded ledger to `path`.
    pub fn save(&self, path: &Path, now: OffsetDateTime) -> Result<()> {
        if let Some(parent) = path.parent() {
            fsx::create_dir_all_private(parent)?;
        }
        fsx::write_atomic(path, &self.encode(now)?)
    }
}

fn captured_at(snapshot: &QuotaSnapshot) -> Option<OffsetDateTime> {
    parse_timestamp(Some(&snapshot.captured_at))
}

fn parse_timestamp(raw: Option<&str>) -> Option<OffsetDateTime> {
    OffsetDateTime::parse(raw?, &Rfc3339).ok()
}

fn is_newer(candidate: &QuotaSnapshot, existing: &QuotaSnapshot) -> bool {
    match (captured_at(candidate), captured_at(existing)) {
        (Some(a), Some(b)) if a > b => true,
        (Some(a), Some(b)) if a == b => candidate.utilization >= existing.utilization,
        _ => false,
    }
}
