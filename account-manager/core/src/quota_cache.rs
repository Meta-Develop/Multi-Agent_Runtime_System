//! Disposable in-memory quota observation cache and HTTP rate-limit header parser (FR-5).
//!
//! Captures verified vendor rate-limit headers from live relay traffic (`QuotaSource::Header`)
//! and merges them with direct provider adapter observations without ever fabricating numbers.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, OnceLock};

use axum::http::{HeaderMap, StatusCode};
use time::format_description::well_known::Rfc3339;
use time::{Duration as TimeDuration, OffsetDateTime};

use crate::model::{QuotaSnapshot, QuotaSource};

const MAX_CACHED_ENTRIES: usize = 512;
/// Snapshots without an explicit `resets_at` timestamp stay eligible for at most
/// 15 minutes from `captured_at` so stale observations never linger indefinitely.
const MAX_SNAPSHOT_AGE_WITHOUT_RESET: TimeDuration = TimeDuration::minutes(15);

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct CacheKey {
    provider_id: String,
    account_id: String,
    account_incarnation: Option<String>,
    model: Option<String>,
    window_label: Option<String>,
}

type ThrottleKey = (String, String, Option<String>);
type CredentialFingerprintKey = (String, String, String);

/// Process-local, secret-free, disposable cache of observed quota snapshots
/// and explicit upstream HTTP 429 `Retry-After` cooldown deadlines.
#[derive(Debug, Default)]
pub struct ObservedQuotaCache {
    entries: Mutex<BTreeMap<CacheKey, QuotaSnapshot>>,
    throttles: Mutex<BTreeMap<ThrottleKey, OffsetDateTime>>,
    credential_fingerprints: Mutex<BTreeMap<CredentialFingerprintKey, [u8; 32]>>,
}

impl ObservedQuotaCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record validated snapshots for `provider_id` without an authority
    /// incarnation (for example ambient or explicit env-target observations).
    pub fn record_all(
        &self,
        provider_id: &str,
        snapshots: impl IntoIterator<Item = QuotaSnapshot>,
    ) {
        self.record_all_for_incarnation(provider_id, None, snapshots);
    }

    /// Record validated snapshots bound to an optional account incarnation so a
    /// deleted-and-recreated account with the same ID never inherits stale data.
    pub fn record_all_for_incarnation(
        &self,
        provider_id: &str,
        account_incarnation: Option<&str>,
        snapshots: impl IntoIterator<Item = QuotaSnapshot>,
    ) {
        if provider_id.trim().is_empty() {
            return;
        }
        let incarnation = account_incarnation
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned);
        let Ok(mut entries) = self.entries.lock() else {
            return;
        };
        for mut snapshot in snapshots {
            if !snapshot_is_valid(&snapshot) {
                continue;
            }
            snapshot.account_incarnation = incarnation.clone();
            let key = CacheKey {
                provider_id: provider_id.to_owned(),
                account_id: snapshot.account_id.clone(),
                account_incarnation: incarnation.clone(),
                model: snapshot.model.clone(),
                window_label: snapshot.window_label.clone(),
            };
            if let Some(existing) = entries.get(&key) {
                if !is_newer_or_equal(&snapshot.captured_at, &existing.captured_at) {
                    continue;
                }
            } else if entries.len() >= MAX_CACHED_ENTRIES {
                if let Some(oldest_key) = oldest_entry_key(&entries) {
                    entries.remove(&oldest_key);
                }
            }
            entries.insert(key, snapshot);
        }
    }

    /// Record an explicit upstream HTTP 429 `Retry-After` cooldown without
    /// fabricating a numeric utilization snapshot (FR-5, NFR-8).
    pub fn record_throttle_until(
        &self,
        provider_id: &str,
        account_id: &str,
        resets_at: OffsetDateTime,
    ) {
        self.record_throttle_until_for_incarnation(provider_id, account_id, None, resets_at);
    }

    /// Record an explicit upstream HTTP 429 `Retry-After` cooldown bound to an
    /// optional account incarnation.
    pub fn record_throttle_until_for_incarnation(
        &self,
        provider_id: &str,
        account_id: &str,
        account_incarnation: Option<&str>,
        resets_at: OffsetDateTime,
    ) {
        if provider_id.trim().is_empty() || account_id.trim().is_empty() {
            return;
        }
        let incarnation = account_incarnation
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned);
        let Ok(mut throttles) = self.throttles.lock() else {
            return;
        };
        let key = (provider_id.to_owned(), account_id.to_owned(), incarnation);
        if let Some(existing) = throttles.get(&key) {
            if *existing >= resets_at {
                return;
            }
        }
        throttles.insert(key, resets_at);
    }

    /// Return the active cooldown deadline for `(provider_id, account_id)` at `now`,
    /// pruning expired deadlines automatically.
    pub fn throttle_until_at(
        &self,
        provider_id: &str,
        account_id: &str,
        now: OffsetDateTime,
    ) -> Option<OffsetDateTime> {
        self.throttle_until_for_incarnation_at(provider_id, account_id, None, now)
    }

    /// Return the active cooldown deadline for `(provider_id, account_id, incarnation)`
    /// at `now`, pruning expired deadlines automatically.
    pub fn throttle_until_for_incarnation_at(
        &self,
        provider_id: &str,
        account_id: &str,
        account_incarnation: Option<&str>,
        now: OffsetDateTime,
    ) -> Option<OffsetDateTime> {
        let incarnation = account_incarnation
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned);
        let Ok(mut throttles) = self.throttles.lock() else {
            return None;
        };
        let key = (provider_id.to_owned(), account_id.to_owned(), incarnation);
        match throttles.get(&key).copied() {
            Some(deadline) if deadline > now => Some(deadline),
            Some(_) => {
                throttles.remove(&key);
                None
            }
            None => None,
        }
    }

    /// Return whether `(provider_id, account_id)` is currently within an active
    /// upstream HTTP 429 `Retry-After` cooldown window.
    pub fn is_throttled_at(
        &self,
        provider_id: &str,
        account_id: &str,
        now: OffsetDateTime,
    ) -> bool {
        self.throttle_until_at(provider_id, account_id, now)
            .is_some()
    }

    /// Return whether `(provider_id, account_id, incarnation)` is currently
    /// within an active upstream HTTP 429 `Retry-After` cooldown window.
    pub fn is_throttled_for_incarnation_at(
        &self,
        provider_id: &str,
        account_id: &str,
        account_incarnation: Option<&str>,
        now: OffsetDateTime,
    ) -> bool {
        self.throttle_until_for_incarnation_at(provider_id, account_id, account_incarnation, now)
            .is_some()
    }

    /// Evict cached observations and cooldowns for one exact
    /// `(provider_id, account_id, account_incarnation)` so deleting an account
    /// never clears observations recorded for a concurrently recreated incarnation.
    pub fn invalidate_account_incarnation(
        &self,
        provider_id: &str,
        account_id: &str,
        account_incarnation: Option<&str>,
    ) {
        let incarnation = account_incarnation
            .map(str::trim)
            .filter(|value| !value.is_empty());
        if let Ok(mut entries) = self.entries.lock() {
            entries.retain(|key, _| {
                !(key.provider_id == provider_id
                    && key.account_id == account_id
                    && key.account_incarnation.as_deref() == incarnation)
            });
        }
        if let Ok(mut throttles) = self.throttles.lock() {
            throttles.retain(|(provider, account, stored_inc), _| {
                !(provider == provider_id
                    && account == account_id
                    && stored_inc.as_deref() == incarnation)
            });
        }
        if let Some(inc) = incarnation {
            if let Ok(mut fps) = self.credential_fingerprints.lock() {
                fps.remove(&(
                    provider_id.to_owned(),
                    account_id.to_owned(),
                    inc.to_owned(),
                ));
            }
        }
    }

    /// Reconcile the verified backing credential fingerprint for one registered
    /// `(provider_id, account_id, incarnation)`. If the underlying credential
    /// bytes changed since the previous verified observation, evict all cached
    /// snapshots and cooldowns for that incarnation so predecessor quota cannot
    /// resurface under the same registry incarnation.
    pub fn reconcile_credential_fingerprint(
        &self,
        provider_id: &str,
        account_id: &str,
        account_incarnation: &str,
        fingerprint: [u8; 32],
    ) {
        let key = (
            provider_id.to_owned(),
            account_id.to_owned(),
            account_incarnation.to_owned(),
        );
        let changed = match self.credential_fingerprints.lock() {
            Ok(mut fps) => match fps.insert(key, fingerprint) {
                Some(previous) => previous != fingerprint,
                None => false,
            },
            Err(_) => true,
        };
        if changed {
            if let Ok(mut entries) = self.entries.lock() {
                entries.retain(|entry_key, _| {
                    !(entry_key.provider_id == provider_id
                        && entry_key.account_id == account_id
                        && entry_key.account_incarnation.as_deref() == Some(account_incarnation))
                });
            }
            if let Ok(mut throttles) = self.throttles.lock() {
                throttles.retain(|(provider, account, stored_inc), _| {
                    !(provider == provider_id
                        && account == account_id
                        && stored_inc.as_deref() == Some(account_incarnation))
                });
            }
        }
    }

    /// Return non-expired observed snapshots for `(provider_id, account_id)`
    /// matching the exact optional `account_incarnation`.
    pub fn snapshots_for_account_incarnation_at(
        &self,
        provider_id: &str,
        account_id: &str,
        account_incarnation: Option<&str>,
        now: OffsetDateTime,
    ) -> Vec<QuotaSnapshot> {
        let incarnation = account_incarnation
            .map(str::trim)
            .filter(|value| !value.is_empty());
        let Ok(entries) = self.entries.lock() else {
            return Vec::new();
        };
        entries
            .iter()
            .filter(|(key, snapshot)| {
                key.provider_id == provider_id
                    && key.account_id == account_id
                    && key.account_incarnation.as_deref() == incarnation
                    && !snapshot_is_expired_at(snapshot, now)
            })
            .map(|(_, snapshot)| snapshot.clone())
            .collect()
    }

    /// Return non-expired observed snapshots currently held for `provider_id` at `now`.
    pub fn snapshots_for_provider_at(
        &self,
        provider_id: &str,
        now: OffsetDateTime,
    ) -> Vec<QuotaSnapshot> {
        let Ok(entries) = self.entries.lock() else {
            return Vec::new();
        };
        entries
            .iter()
            .filter(|(key, snapshot)| {
                key.provider_id == provider_id && !snapshot_is_expired_at(snapshot, now)
            })
            .map(|(_, snapshot)| snapshot.clone())
            .collect()
    }

    /// Return non-expired observed snapshots for `provider_id` filtered against
    /// the current live registry `(account_id, account_incarnation)` pairs.
    ///
    /// Entries with an incarnation are returned only when that exact
    /// `(account_id, incarnation)` is live; unbound entries (`None`) are
    /// returned only when no live registered account owns `account_id`.
    pub fn snapshots_for_provider_incarnations_at(
        &self,
        provider_id: &str,
        live_incarnations: &[(String, String)],
        now: OffsetDateTime,
    ) -> Vec<QuotaSnapshot> {
        let Ok(entries) = self.entries.lock() else {
            return Vec::new();
        };
        entries
            .iter()
            .filter(|(key, snapshot)| {
                if key.provider_id != provider_id || snapshot_is_expired_at(snapshot, now) {
                    return false;
                }
                match key.account_incarnation.as_deref() {
                    Some(incarnation) => live_incarnations
                        .iter()
                        .any(|(id, live_inc)| id == &key.account_id && live_inc == incarnation),
                    None => !live_incarnations
                        .iter()
                        .any(|(id, _)| id == &key.account_id),
                }
            })
            .map(|(_, snapshot)| snapshot.clone())
            .collect()
    }

    /// Return all non-expired observed snapshots currently held for `provider_id`.
    pub fn snapshots_for_provider(&self, provider_id: &str) -> Vec<QuotaSnapshot> {
        self.snapshots_for_provider_at(provider_id, OffsetDateTime::now_utc())
    }

    /// Return non-expired observed snapshots for `provider_id` matching the live
    /// registry `(account_id, account_incarnation)` pairs.
    pub fn snapshots_for_provider_incarnations(
        &self,
        provider_id: &str,
        live_incarnations: &[(String, String)],
    ) -> Vec<QuotaSnapshot> {
        self.snapshots_for_provider_incarnations_at(
            provider_id,
            live_incarnations,
            OffsetDateTime::now_utc(),
        )
    }

    /// Return non-expired observed snapshots safe to cross webview IPC (NFR-1).
    ///
    /// Registered entries keep their validated application-assigned account IDs;
    /// unbound explicit relay target observations replace raw runtime target
    /// strings with an opaque, non-secret `relay-<hex>` identifier so emails or
    /// vendor IDs configured on runtime targets never leave Rust.
    pub fn snapshots_for_provider_incarnations_for_ipc(
        &self,
        provider_id: &str,
        live_incarnations: &[(String, String)],
    ) -> Vec<QuotaSnapshot> {
        self.snapshots_for_provider_incarnations(provider_id, live_incarnations)
            .into_iter()
            .map(|mut snapshot| {
                if snapshot.account_incarnation.is_none() {
                    snapshot.account_id =
                        opaque_ipc_relay_account_id(provider_id, &snapshot.account_id);
                }
                snapshot
            })
            .collect()
    }

    /// Return all provider IDs currently present in the cache.
    pub fn provider_ids(&self) -> Vec<String> {
        let Ok(entries) = self.entries.lock() else {
            return Vec::new();
        };
        let mut ids: Vec<String> = entries.keys().map(|key| key.provider_id.clone()).collect();
        ids.sort();
        ids.dedup();
        ids
    }

    /// Clear all cached observations and throttle deadlines.
    pub fn clear(&self) {
        if let Ok(mut entries) = self.entries.lock() {
            entries.clear();
        }
        if let Ok(mut throttles) = self.throttles.lock() {
            throttles.clear();
        }
        if let Ok(mut fps) = self.credential_fingerprints.lock() {
            fps.clear();
        }
    }
}

/// Convert an arbitrary runtime relay target `account_id` into an opaque,
/// non-secret identifier safe to cross webview IPC (NFR-1).
pub fn opaque_ipc_relay_account_id(provider_id: &str, raw_account_id: &str) -> String {
    use sha2::{Digest, Sha256};

    let mut hasher = Sha256::new();
    hasher.update(b"cam-relay-ipc-account-v1\0");
    hasher.update(provider_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(raw_account_id.as_bytes());
    let digest = hasher.finalize();
    format!(
        "relay-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5]
    )
}

/// Returns `true` when `snapshot` is expired at `now`:
/// - When `resets_at` is present, expired if unparseable or `resets_at <= now`.
/// - When `resets_at` is absent, expired if `captured_at` is unparseable or
///   older than [`MAX_SNAPSHOT_AGE_WITHOUT_RESET`].
pub fn snapshot_is_expired_at(snapshot: &QuotaSnapshot, now: OffsetDateTime) -> bool {
    if let Some(raw) = snapshot.resets_at.as_deref() {
        return OffsetDateTime::parse(raw, &Rfc3339).map_or(true, |reset| reset <= now);
    }
    let Ok(captured) = OffsetDateTime::parse(&snapshot.captured_at, &Rfc3339) else {
        return true;
    };
    now - captured > MAX_SNAPSHOT_AGE_WITHOUT_RESET
}

/// Extract an explicit upstream HTTP 429 `Retry-After` cooldown deadline.
///
/// Only parses explicit positive `Retry-After` headers on HTTP 429; never
/// fabricates a utilization percentage or an unbounded permanent block.
pub fn parse_retry_after_deadline(
    headers: &HeaderMap,
    status: StatusCode,
    observed_at: OffsetDateTime,
) -> Option<OffsetDateTime> {
    if status != StatusCode::TOO_MANY_REQUESTS {
        return None;
    }
    let raw = header_str(headers, "retry-after")?;
    let trimmed = raw.trim();
    let seconds: u64 = trimmed.parse().ok()?;
    if seconds == 0 || seconds > 7 * 24 * 3600 {
        return None;
    }
    observed_at.checked_add(TimeDuration::seconds(seconds as i64))
}

/// Shared process-wide disposable cache linking the local relay and dashboard.
pub fn global_observed_quota_cache() -> Arc<ObservedQuotaCache> {
    static CACHE: OnceLock<Arc<ObservedQuotaCache>> = OnceLock::new();
    Arc::clone(CACHE.get_or_init(|| Arc::new(ObservedQuotaCache::new())))
}

/// Merge primary adapter snapshots with observed header snapshots, keeping the
/// newest valid, non-expired snapshot per `(account_id, model, window_label)`.
pub fn merge_quota_snapshots(
    primary: Vec<QuotaSnapshot>,
    observed: Vec<QuotaSnapshot>,
) -> Vec<QuotaSnapshot> {
    merge_quota_snapshots_at(primary, observed, OffsetDateTime::now_utc())
}

type MergeKey = (String, Option<String>, Option<String>, Option<String>);

/// Merge primary and observed snapshots evaluated against an explicit clock `now`.
pub fn merge_quota_snapshots_at(
    primary: Vec<QuotaSnapshot>,
    observed: Vec<QuotaSnapshot>,
    now: OffsetDateTime,
) -> Vec<QuotaSnapshot> {
    let mut merged: BTreeMap<MergeKey, QuotaSnapshot> = BTreeMap::new();
    for snapshot in primary.into_iter().chain(observed) {
        if !snapshot_is_valid(&snapshot) || snapshot_is_expired_at(&snapshot, now) {
            continue;
        }
        let key = (
            snapshot.account_id.clone(),
            snapshot.account_incarnation.clone(),
            snapshot.model.clone(),
            snapshot.window_label.clone(),
        );
        match merged.get(&key) {
            Some(existing) if !is_newer_or_equal(&snapshot.captured_at, &existing.captured_at) => {}
            _ => {
                merged.insert(key, snapshot);
            }
        }
    }
    merged.into_values().collect()
}

/// Extract verified vendor rate-limit signals from an upstream HTTP response.
///
/// Absence of headers returns an empty vector; values are never fabricated.
pub fn parse_rate_limit_headers(
    headers: &HeaderMap,
    account_id: &str,
    model: Option<&str>,
    status: StatusCode,
    observed_at: OffsetDateTime,
) -> Vec<QuotaSnapshot> {
    if account_id.trim().is_empty() {
        return Vec::new();
    }
    let Ok(captured_at) = observed_at.format(&Rfc3339) else {
        return Vec::new();
    };
    let model = model
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned);
    let mut snapshots = Vec::new();

    // 1. Anthropic unified subscription windows (direct utilization fraction 0..=1).
    for (util_header, reset_header, window_label) in [
        (
            "anthropic-ratelimit-unified-5h-utilization",
            "anthropic-ratelimit-unified-5h-reset",
            "5h",
        ),
        (
            "anthropic-ratelimit-unified-7d-utilization",
            "anthropic-ratelimit-unified-7d-reset",
            "7d",
        ),
        (
            "anthropic-ratelimit-unified-spend-limit-utilization",
            "anthropic-ratelimit-unified-spend-limit-reset",
            "spend-limit",
        ),
    ] {
        if let Some(utilization) = parse_unit_fraction(header_str(headers, util_header)) {
            let resets_at = header_str(headers, reset_header)
                .and_then(|raw| parse_reset_timestamp(raw, observed_at));
            snapshots.push(QuotaSnapshot {
                account_id: account_id.to_owned(),
                model: None,
                utilization,
                window_label: Some(window_label.to_owned()),
                resets_at,
                captured_at: captured_at.clone(),
                source: QuotaSource::Header,
                account_incarnation: None,
            });
        }
    }

    // 2. Anthropic standard API rate-limit headers (limit + remaining).
    push_ratio_snapshot(
        &mut snapshots,
        headers,
        "anthropic-ratelimit-requests-limit",
        "anthropic-ratelimit-requests-remaining",
        "anthropic-ratelimit-requests-reset",
        "requests",
        account_id,
        model.as_deref(),
        &captured_at,
        observed_at,
    );
    push_ratio_snapshot(
        &mut snapshots,
        headers,
        "anthropic-ratelimit-tokens-limit",
        "anthropic-ratelimit-tokens-remaining",
        "anthropic-ratelimit-tokens-reset",
        "tokens",
        account_id,
        model.as_deref(),
        &captured_at,
        observed_at,
    );

    // 3. OpenAI / Grok / Codex standard API rate-limit headers.
    push_ratio_snapshot(
        &mut snapshots,
        headers,
        "x-ratelimit-limit-requests",
        "x-ratelimit-remaining-requests",
        "x-ratelimit-reset-requests",
        "requests",
        account_id,
        model.as_deref(),
        &captured_at,
        observed_at,
    );
    push_ratio_snapshot(
        &mut snapshots,
        headers,
        "x-ratelimit-limit-tokens",
        "x-ratelimit-remaining-tokens",
        "x-ratelimit-reset-tokens",
        "tokens",
        account_id,
        model.as_deref(),
        &captured_at,
        observed_at,
    );

    let _ = status;
    snapshots
}

/// Extract the latest future rate-limit reset timestamp from vendor reset
/// headers even when utilization or limit/remaining headers are absent
/// (for example reset-only HTTP 429 responses).
pub fn parse_rate_limit_reset_deadline(
    headers: &HeaderMap,
    observed_at: OffsetDateTime,
) -> Option<OffsetDateTime> {
    const RESET_HEADERS: [&str; 8] = [
        "anthropic-ratelimit-unified-5h-reset",
        "anthropic-ratelimit-unified-7d-reset",
        "anthropic-ratelimit-unified-spend-limit-reset",
        "anthropic-ratelimit-requests-reset",
        "anthropic-ratelimit-tokens-reset",
        "x-ratelimit-reset-requests",
        "x-ratelimit-reset-tokens",
        "x-ratelimit-reset",
    ];
    RESET_HEADERS
        .into_iter()
        .filter_map(|name| header_str(headers, name))
        .filter_map(|raw| parse_reset_timestamp(raw, observed_at))
        .filter_map(|rfc3339| OffsetDateTime::parse(&rfc3339, &Rfc3339).ok())
        .filter(|reset| *reset > observed_at)
        .max()
}

#[allow(clippy::too_many_arguments)]
fn push_ratio_snapshot(
    snapshots: &mut Vec<QuotaSnapshot>,
    headers: &HeaderMap,
    limit_header: &str,
    remaining_header: &str,
    reset_header: &str,
    window_label: &str,
    account_id: &str,
    model: Option<&str>,
    captured_at: &str,
    observed_at: OffsetDateTime,
) {
    let Some(limit) = parse_positive_u64(header_str(headers, limit_header)) else {
        return;
    };
    let Some(remaining) = parse_u64(header_str(headers, remaining_header)) else {
        return;
    };
    if remaining > limit {
        return;
    }
    let used = limit - remaining;
    let utilization = (used as f64 / limit as f64) as f32;
    if !utilization.is_finite() || !(0.0..=1.0).contains(&utilization) {
        return;
    }
    let resets_at =
        header_str(headers, reset_header).and_then(|raw| parse_reset_timestamp(raw, observed_at));
    snapshots.push(QuotaSnapshot {
        account_id: account_id.to_owned(),
        model: model.map(str::to_owned),
        utilization,
        window_label: Some(window_label.to_owned()),
        resets_at,
        captured_at: captured_at.to_owned(),
        source: QuotaSource::Header,
        account_incarnation: None,
    });
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

fn parse_unit_fraction(raw: Option<&str>) -> Option<f32> {
    let value = raw?.parse::<f32>().ok()?;
    (value.is_finite() && (0.0..=1.0).contains(&value)).then_some(value)
}

fn parse_u64(raw: Option<&str>) -> Option<u64> {
    let text = raw?;
    if !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse::<u64>().ok()
}

fn parse_positive_u64(raw: Option<&str>) -> Option<u64> {
    parse_u64(raw).filter(|value| *value > 0)
}

/// Parse RFC3339 timestamp, Unix epoch seconds, or OpenAI Go-style relative duration (`1h2m3s`, `500ms`).
fn parse_reset_timestamp(raw: &str, observed_at: OffsetDateTime) -> Option<String> {
    if let Ok(parsed) = OffsetDateTime::parse(raw, &Rfc3339) {
        return parsed.format(&Rfc3339).ok();
    }
    if raw.bytes().all(|byte| byte.is_ascii_digit()) {
        let epoch = raw.parse::<i64>().ok()?;
        let parsed = OffsetDateTime::from_unix_timestamp(epoch).ok()?;
        return parsed.format(&Rfc3339).ok();
    }
    let duration = parse_go_duration(raw)?;
    let reset = observed_at.checked_add(duration)?;
    reset.format(&Rfc3339).ok()
}

fn parse_go_duration(raw: &str) -> Option<TimeDuration> {
    if raw.is_empty() || raw.len() > 64 {
        return None;
    }
    let mut rest = raw;
    let mut total_ms: i64 = 0;
    let mut matched_any = false;
    while !rest.is_empty() {
        let digit_end = rest
            .find(|ch: char| !ch.is_ascii_digit() && ch != '.')
            .unwrap_or(rest.len());
        if digit_end == 0 {
            return None;
        }
        let number_str = &rest[..digit_end];
        let number: f64 = number_str.parse().ok()?;
        if !number.is_finite() || number < 0.0 {
            return None;
        }
        rest = &rest[digit_end..];
        let (unit_ms, consumed) = if let Some(after) = rest.strip_prefix("ms") {
            rest = after;
            (1.0_f64, true)
        } else if let Some(after) = rest.strip_prefix('s') {
            rest = after;
            (1_000.0_f64, true)
        } else if let Some(after) = rest.strip_prefix('m') {
            rest = after;
            (60_000.0_f64, true)
        } else if let Some(after) = rest.strip_prefix('h') {
            rest = after;
            (3_600_000.0_f64, true)
        } else if let Some(after) = rest.strip_prefix('d') {
            rest = after;
            (86_400_000.0_f64, true)
        } else {
            (0.0, false)
        };
        if !consumed {
            return None;
        }
        let delta_ms = (number * unit_ms).round();
        if !delta_ms.is_finite() || delta_ms < 0.0 || delta_ms > i64::MAX as f64 {
            return None;
        }
        total_ms = total_ms.checked_add(delta_ms as i64)?;
        matched_any = true;
    }
    matched_any.then(|| TimeDuration::milliseconds(total_ms))
}

fn snapshot_is_valid(snapshot: &QuotaSnapshot) -> bool {
    !snapshot.account_id.trim().is_empty()
        && snapshot.utilization.is_finite()
        && (0.0..=1.0).contains(&snapshot.utilization)
        && OffsetDateTime::parse(&snapshot.captured_at, &Rfc3339).is_ok()
        && snapshot
            .resets_at
            .as_deref()
            .is_none_or(|ts| OffsetDateTime::parse(ts, &Rfc3339).is_ok())
}

fn is_newer_or_equal(candidate: &str, existing: &str) -> bool {
    match (
        OffsetDateTime::parse(candidate, &Rfc3339),
        OffsetDateTime::parse(existing, &Rfc3339),
    ) {
        (Ok(a), Ok(b)) => a >= b,
        _ => false,
    }
}

fn oldest_entry_key(entries: &BTreeMap<CacheKey, QuotaSnapshot>) -> Option<CacheKey> {
    entries
        .iter()
        .min_by(|(_, a), (_, b)| {
            let ta = OffsetDateTime::parse(&a.captured_at, &Rfc3339).ok();
            let tb = OffsetDateTime::parse(&b.captured_at, &Rfc3339).ok();
            ta.cmp(&tb)
        })
        .map(|(key, _)| key.clone())
}

#[cfg(test)]
mod tests {
    use axum::http::{HeaderMap, HeaderValue, StatusCode};
    use time::OffsetDateTime;

    use super::*;

    fn fixed_time() -> OffsetDateTime {
        OffsetDateTime::parse("2026-12-20T00:00:00Z", &Rfc3339).expect("valid timestamp")
    }

    #[test]
    fn parses_openai_ratelimit_headers_with_go_duration_resets() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-ratelimit-limit-requests",
            HeaderValue::from_static("100"),
        );
        headers.insert(
            "x-ratelimit-remaining-requests",
            HeaderValue::from_static("25"),
        );
        headers.insert(
            "x-ratelimit-reset-requests",
            HeaderValue::from_static("1m30s"),
        );
        headers.insert(
            "x-ratelimit-limit-tokens",
            HeaderValue::from_static("10000"),
        );
        headers.insert(
            "x-ratelimit-remaining-tokens",
            HeaderValue::from_static("6000"),
        );
        headers.insert(
            "x-ratelimit-reset-tokens",
            HeaderValue::from_static("500ms"),
        );

        let snapshots = parse_rate_limit_headers(
            &headers,
            "acct-1",
            Some("gpt-5"),
            StatusCode::OK,
            fixed_time(),
        );
        assert_eq!(snapshots.len(), 2);
        assert_eq!(snapshots[0].window_label.as_deref(), Some("requests"));
        assert!((snapshots[0].utilization - 0.75).abs() < 1e-6);
        assert_eq!(
            snapshots[0].resets_at.as_deref(),
            Some("2026-12-20T00:01:30Z")
        );
        assert_eq!(snapshots[0].model.as_deref(), Some("gpt-5"));
        assert_eq!(snapshots[0].source, QuotaSource::Header);

        assert_eq!(snapshots[1].window_label.as_deref(), Some("tokens"));
        assert!((snapshots[1].utilization - 0.40).abs() < 1e-6);
    }

    #[test]
    fn parses_anthropic_unified_and_standard_headers() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "anthropic-ratelimit-unified-5h-utilization",
            HeaderValue::from_static("0.62"),
        );
        headers.insert(
            "anthropic-ratelimit-unified-5h-reset",
            HeaderValue::from_static("1797732000"),
        );
        headers.insert(
            "anthropic-ratelimit-unified-7d-utilization",
            HeaderValue::from_static("0.31"),
        );
        headers.insert(
            "anthropic-ratelimit-requests-limit",
            HeaderValue::from_static("50"),
        );
        headers.insert(
            "anthropic-ratelimit-requests-remaining",
            HeaderValue::from_static("10"),
        );
        headers.insert(
            "anthropic-ratelimit-requests-reset",
            HeaderValue::from_static("2026-12-20T00:05:00Z"),
        );

        let snapshots = parse_rate_limit_headers(
            &headers,
            "claude-work",
            Some("claude-sonnet-4-6"),
            StatusCode::OK,
            fixed_time(),
        );
        assert_eq!(snapshots.len(), 3);
        assert_eq!(snapshots[0].window_label.as_deref(), Some("5h"));
        assert!((snapshots[0].utilization - 0.62).abs() < 1e-6);
        assert!(snapshots[0].resets_at.is_some());
        assert_eq!(snapshots[1].window_label.as_deref(), Some("7d"));
        assert_eq!(snapshots[2].window_label.as_deref(), Some("requests"));
        assert!((snapshots[2].utilization - 0.80).abs() < 1e-6);
    }

    #[test]
    fn rejects_invalid_ratios_and_keeps_429_throttling_separate_from_numeric_quota() {
        let mut bad = HeaderMap::new();
        bad.insert("x-ratelimit-limit-requests", HeaderValue::from_static("0"));
        bad.insert(
            "x-ratelimit-remaining-requests",
            HeaderValue::from_static("0"),
        );
        bad.insert(
            "anthropic-ratelimit-unified-5h-utilization",
            HeaderValue::from_static("1.5"),
        );
        assert!(
            parse_rate_limit_headers(&bad, "acct-1", None, StatusCode::OK, fixed_time()).is_empty()
        );

        // HTTP 429 without numeric rate-limit headers must never fabricate 1.0 utilization.
        bad.insert("retry-after", HeaderValue::from_static("45"));
        let numeric = parse_rate_limit_headers(
            &bad,
            "acct-1",
            Some("m1"),
            StatusCode::TOO_MANY_REQUESTS,
            fixed_time(),
        );
        assert!(numeric.is_empty());

        let deadline =
            parse_retry_after_deadline(&bad, StatusCode::TOO_MANY_REQUESTS, fixed_time())
                .expect("retry-after deadline");
        assert_eq!(
            deadline.format(&Rfc3339).expect("rfc3339"),
            "2026-12-20T00:00:45Z"
        );

        let cache = ObservedQuotaCache::new();
        cache.record_throttle_until("codex-cli", "acct-1", deadline);
        assert!(cache.is_throttled_at("codex-cli", "acct-1", fixed_time()));
        assert!(!cache.is_throttled_at(
            "codex-cli",
            "acct-1",
            fixed_time() + TimeDuration::seconds(45),
        ));
    }

    #[test]
    fn cache_keeps_newest_observation_filters_expired_and_merges_without_duplicates() {
        let cache = ObservedQuotaCache::new();
        let older = QuotaSnapshot {
            account_id: "acct-1".to_owned(),
            model: Some("m1".to_owned()),
            utilization: 0.25,
            window_label: Some("requests".to_owned()),
            resets_at: Some("2026-12-20T00:05:00Z".to_owned()),
            captured_at: "2026-12-20T00:00:00Z".to_owned(),
            source: QuotaSource::Header,
            account_incarnation: None,
        };
        let newer = QuotaSnapshot {
            utilization: 0.75,
            captured_at: "2026-12-20T00:01:00Z".to_owned(),
            ..older.clone()
        };
        cache.record_all("codex-cli", [newer.clone()]);
        cache.record_all("codex-cli", [older.clone()]);

        let active = cache.snapshots_for_provider_at("codex-cli", fixed_time());
        assert_eq!(active.len(), 1);
        assert!((active[0].utilization - 0.75).abs() < 1e-6);

        let after_reset =
            cache.snapshots_for_provider_at("codex-cli", fixed_time() + TimeDuration::minutes(6));
        assert!(after_reset.is_empty());

        let merged = merge_quota_snapshots_at(vec![older.clone()], active, fixed_time());
        assert_eq!(merged.len(), 1);
        assert!((merged[0].utilization - 0.75).abs() < 1e-6);

        // Expired primary snapshots are filtered out during merge too.
        let expired_primary = merge_quota_snapshots_at(
            vec![older],
            Vec::new(),
            fixed_time() + TimeDuration::minutes(6),
        );
        assert!(expired_primary.is_empty());

        // Snapshots without resets_at expire after MAX_SNAPSHOT_AGE_WITHOUT_RESET.
        let no_reset = QuotaSnapshot {
            resets_at: None,
            ..newer
        };
        assert!(!snapshot_is_expired_at(
            &no_reset,
            fixed_time() + TimeDuration::minutes(10)
        ));
        assert!(snapshot_is_expired_at(
            &no_reset,
            fixed_time() + TimeDuration::minutes(20)
        ));

        // Incarnation isolation prevents a recreated account with the same ID
        // from inheriting predecessor observations or 429 cooldowns.
        let inc_cache = ObservedQuotaCache::new();
        inc_cache.record_all_for_incarnation("codex-cli", Some("inc-1"), [no_reset.clone()]);
        inc_cache.record_throttle_until_for_incarnation(
            "codex-cli",
            "acct-1",
            Some("inc-1"),
            fixed_time() + TimeDuration::minutes(5),
        );
        assert_eq!(
            inc_cache
                .snapshots_for_provider_incarnations_at(
                    "codex-cli",
                    &[("acct-1".to_owned(), "inc-1".to_owned())],
                    fixed_time() + TimeDuration::minutes(1),
                )
                .len(),
            1
        );
        assert!(inc_cache
            .snapshots_for_provider_incarnations_at(
                "codex-cli",
                &[("acct-1".to_owned(), "inc-2".to_owned())],
                fixed_time() + TimeDuration::minutes(1),
            )
            .is_empty());
        assert!(inc_cache.is_throttled_for_incarnation_at(
            "codex-cli",
            "acct-1",
            Some("inc-1"),
            fixed_time() + TimeDuration::minutes(1),
        ));
        assert!(!inc_cache.is_throttled_for_incarnation_at(
            "codex-cli",
            "acct-1",
            Some("inc-2"),
            fixed_time() + TimeDuration::minutes(1),
        ));
    }
}
