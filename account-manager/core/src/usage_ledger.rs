//! Durable, secret-free per-account usage ledger.
//!
//! The ledger remembers verified [`QuotaSnapshot`]s and observed HTTP 429
//! throttle deadlines for registered accounts across process restarts so that
//! automatic account selection does not start blind after a relay restart.
//!
//! Entries are keyed by
//! `(provider_id, account_id, account_incarnation, model, window_label)`;
//! throttles by `(provider_id, account_id, account_incarnation)`. Only
//! entries bound to an application-assigned incarnation are persisted: raw
//! runtime relay-target identifiers (which may be emails or vendor ids) never
//! reach disk. The document contains no credentials, tokens, credential
//! fingerprints or other secrets. Expired entries and entries of stale
//! incarnations are pruned on load and save, and the entry count is bounded.

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use crate::error::{Error, Result};
use crate::fsx;
use crate::model::{QuotaSnapshot, QuotaSource};
use crate::quota_cache::{snapshot_is_expired_at, snapshot_is_valid};

/// Persisted schema version of `usage-ledger.json`.
pub const USAGE_LEDGER_SCHEMA_VERSION: u32 = 1;

/// Upper bound on persisted snapshot entries (and, separately, throttles).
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
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LedgerDocument {
    schema_version: u32,
    #[serde(default)]
    entries: Vec<LedgerSnapshotRecord>,
    #[serde(default)]
    throttles: Vec<LedgerThrottleRecord>,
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
    throttles: BTreeMap<ThrottleKey, OffsetDateTime>,
}

impl UsageLedger {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty() && self.throttles.is_empty()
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
            account_incarnation: incarnation,
            model: snapshot.model.clone(),
            window_label: snapshot.window_label.clone(),
        };
        if let Some(existing) = self.entries.get(&key) {
            if !is_newer(&snapshot, existing) {
                return false;
            }
        }
        self.entries.insert(key, snapshot);
        true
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
        let (Some(provider), Some(account), Some(incarnation)) = (
            clean(provider_id),
            clean(account_id),
            clean(account_incarnation),
        ) else {
            return false;
        };
        let slot = self.throttles.entry((provider, account, incarnation));
        let current = slot.or_insert(until);
        if *current < until {
            *current = until;
        }
        true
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
            .copied()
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
        self.throttles
            .iter()
            .map(|((provider, account, inc), until)| {
                (provider.as_str(), account.as_str(), inc.as_str(), *until)
            })
    }

    /// Drop expired snapshots (`resets_at <= now`, or older than 15 minutes
    /// without a reset) and elapsed throttles.
    pub fn prune_expired(&mut self, now: OffsetDateTime) {
        self.entries
            .retain(|_, snapshot| !snapshot_is_expired_at(snapshot, now));
        self.throttles.retain(|_, until| *until > now);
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
                .min_by_key(|(_, until)| **until)
                .map(|(key, _)| key.clone());
            match soonest {
                Some(key) => {
                    self.throttles.remove(&key);
                }
                None => break,
            }
        }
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
                .filter_map(|((provider, account, inc), until)| {
                    Some(LedgerThrottleRecord {
                        provider_id: provider.clone(),
                        account_id: account.clone(),
                        account_incarnation: inc.clone(),
                        until: until.format(&Rfc3339).ok()?,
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
            ledger.record_snapshot(
                &record.provider_id.clone(),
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
            );
        }
        for record in document.throttles {
            if let Ok(until) = OffsetDateTime::parse(&record.until, &Rfc3339) {
                ledger.record_throttle(
                    &record.provider_id,
                    &record.account_id,
                    &record.account_incarnation,
                    until,
                );
            }
        }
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
    OffsetDateTime::parse(&snapshot.captured_at, &Rfc3339).ok()
}

fn is_newer(candidate: &QuotaSnapshot, existing: &QuotaSnapshot) -> bool {
    match (captured_at(candidate), captured_at(existing)) {
        (Some(a), Some(b)) if a > b => true,
        (Some(a), Some(b)) if a == b => candidate.utilization >= existing.utilization,
        _ => false,
    }
}
