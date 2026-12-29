//! Durable, secret-free per-account consumption history, active reservations
//! and unit-grouped cross-account totals.
//!
//! The probe/relay quota snapshots live in [`crate::usage_ledger`]. This
//! module adds the part those snapshots cannot express: what MARS itself
//! observed consuming an account (supervised runs, admission reconciliation)
//! and what is currently reserved against it. Records are keyed by
//! `(provider_id, account_id, account_incarnation, window label, reset
//! boundary, unit)` so a replaced account never inherits its predecessor's
//! history, and each record carries explicit provenance.
//!
//! Honesty rules: a record is never given a number the observer did not see
//! (`consumed` is `None` when nothing was observed), different units are never
//! summed into one scalar, an elapsed reset boundary turns a record into
//! [`UsageProvenance::Stale`] instead of silently reusing it, and a number that
//! contains any conservative estimate or reservation charge is labelled
//! [`UsageProvenance::LocalEstimated`] rather than observed. Consumption is
//! attributed per source (workspace, settlement), so several workspaces sharing
//! an account window add up instead of overwriting each other, and every
//! replay is idempotent. Only strict-grammar, opaque identifiers are persisted
//! (see [`crate::usage_redaction`]) and the document is authenticated with a
//! keyed integrity tag verified on every read (see [`crate::state_integrity`]).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};

use crate::account_authority::lock::RegistryFileLock;
use crate::account_limits::{
    utilization_with_reservations, warnings_for, AccountLimits, ExhaustionWarning, LimitState,
    WarningInput,
};
use crate::account_selection::parse_window_duration_seconds;
use crate::error::{Error, Result};
use crate::fsx;
use crate::model::{QuotaSnapshot, QuotaSource};
use crate::state_integrity::{seal_document, verify_document};
use crate::usage_ledger::LiveAccountIncarnation;
use crate::usage_redaction::{
    is_account_id, is_account_incarnation, is_provider_id, is_reservation_id, is_safe_identifier,
    is_window_label,
};

/// Persisted schema version of `account-usage.json`.
pub const ACCOUNT_USAGE_SCHEMA_VERSION: u32 = 1;

/// Size at which pruning starts evicting *expired* consumption rows (and the
/// bound on reservations). Rows whose window is still active are never evicted
/// by it, so admission cannot understate active consumption.
pub const MAX_USAGE_ENTRIES: usize = 1024;

/// Fail-closed ceiling on consumption rows. Active rows above
/// [`MAX_USAGE_ENTRIES`] are all retained; a new row past this ceiling is
/// refused instead of evicting recorded usage.
pub const MAX_ACTIVE_USAGE_ENTRIES: usize = 16_384;

/// Upper bound on attributed sources (workspaces, settlements) per entry.
pub const MAX_SOURCES_PER_ENTRY: usize = 64;

/// Source id holding the folded total of settlements compacted out of a full
/// entry, so the entry's exact total consumption survives the attribution cap.
pub const ROLLOVER_SOURCE: &str = "settled-rollover";

/// Prefix of the per-reservation settlement sources that may be compacted.
const SETTLEMENT_SOURCE_PREFIX: &str = "settle-";

/// How many of the oldest settlement sources one compaction folds away.
const COMPACT_BATCH: usize = 16;

/// Prefix of the opaque id every caller-supplied attribution label is stored under.
const ATTRIBUTION_SOURCE_PREFIX: &str = "att-";

/// Hex digits of the SHA-256 digest kept in an opaque source id.
const OPAQUE_DIGEST_HEX_LEN: usize = 32;

/// Receipt ids of settlements compacted out of one entry. They are remembered
/// for as long as the row exists (a row expires as a whole, receipts included)
/// so a replayed receipt is never charged a second time. The ceiling is
/// fail-closed: at it, nothing more is compacted and a settlement that could
/// only be folded is refused instead of forgetting an older receipt.
pub const MAX_COMPACTED_RECEIPTS: usize = 16_384;

/// Fail-closed ceiling on the document-level set of settled receipt ids. A
/// receipt outlives the consumption row it was charged to (rows are pruned once
/// their window has elapsed), so a replayed receipt can never recharge a later
/// window. At the ceiling a new settlement is refused instead of forgetting an
/// older receipt; receipts leave the set only with their account (removal or
/// re-enrolment).
pub const MAX_SETTLED_RECEIPTS: usize = 16_384;

/// Local history older than this is dropped.
pub const HISTORY_RETENTION: Duration = Duration::days(30);

/// A consumption record without a reset boundary is stale after this long.
pub const UNBOUNDED_WINDOW_FRESHNESS: Duration = Duration::hours(24);

/// Window label of an entitlement that never resets. Its local consumption is
/// cumulative for the life of the entitlement, so it never goes stale.
pub const UNBOUNDED_ENTITLEMENT_LABEL: &str = "unbounded";

/// Window label used when the observer does not know the provider window.
pub const UNLABELED_WINDOW: &str = "unlabeled";

const USAGE_INTEGRITY_DOMAIN: &str = "account-usage-v1";
const MAX_AMOUNT: f64 = 1.0e15;
const AMOUNT_EPSILON: f64 = 1.0e-6;

/// Unit of a usage amount. Different units are never combined.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsageUnit {
    Tokens,
    AllowanceUnits,
    BasisPoints,
    Usd,
    Unknown,
}

/// Where an observation came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsageProvenance {
    /// Counted by MARS itself from measured provider usage.
    LocalObserved,
    /// Counted by MARS but containing a conservative estimate or a
    /// reservation charge instead of a measured actual.
    LocalEstimated,
    /// Reported by an explicit provider probe or provider-written file.
    ProviderProbe,
    /// Parsed from live relay response headers.
    RelayHeader,
    /// The provider published no usable signal; no number exists.
    Unknown,
    /// Was valid, but its reset boundary has passed or it is too old.
    Stale,
}

/// Quality of one attributed contribution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Measurement {
    /// A measured, reliable actual.
    Observed,
    /// A conservative estimate or reservation amount charged in place of an actual.
    Estimated,
}

/// One reset-boundary slice of a source's contribution to a window.
#[derive(Debug, Clone, PartialEq)]
pub struct SourceSlice {
    /// Window (with the slice's own reset boundary) the slice belongs to.
    pub scope: WindowScope,
    pub amount: f64,
    pub requests: u64,
    pub measurement: Measurement,
}

fn usage_error(reason: impl Into<String>) -> Error {
    Error::ConfigRead {
        provider: "account-usage".to_owned(),
        reason: reason.into(),
    }
}

fn stamp(value: OffsetDateTime) -> String {
    value.format(&Rfc3339).unwrap_or_default()
}

fn parse(value: &str) -> Option<OffsetDateTime> {
    OffsetDateTime::parse(value, &Rfc3339).ok()
}

fn valid_amount(value: f64) -> bool {
    value.is_finite() && (0.0..=MAX_AMOUNT).contains(&value)
}

fn digest_hex(raw: &str) -> String {
    let digest = Sha256::digest(raw.as_bytes());
    let mut hex = String::with_capacity(OPAQUE_DIGEST_HEX_LEN);
    for byte in digest.iter().take(OPAQUE_DIGEST_HEX_LEN / 2) {
        hex.push_str(&format!("{byte:02x}"));
    }
    hex
}

/// Opaque, irreversible id a caller-supplied attribution label is persisted
/// under, so an arbitrary caller string is never written verbatim.
fn opaque_attribution(label: &str) -> String {
    format!("{ATTRIBUTION_SOURCE_PREFIX}{}", digest_hex(label))
}

/// Opaque, irreversible id of the settlement of one reservation.
fn opaque_settlement(reservation_id: &str) -> String {
    format!("{SETTLEMENT_SOURCE_PREFIX}{}", digest_hex(reservation_id))
}

fn is_digest_id(value: &str, prefix: &str) -> bool {
    value.strip_prefix(prefix).is_some_and(|hex| {
        hex.len() == OPAQUE_DIGEST_HEX_LEN
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

fn is_opaque_settlement(value: &str) -> bool {
    is_digest_id(value, SETTLEMENT_SOURCE_PREFIX)
}

/// Whether `value` is an attribution source the ledger itself produced.
fn is_opaque_source(value: &str) -> bool {
    value == ROLLOVER_SOURCE
        || is_digest_id(value, ATTRIBUTION_SOURCE_PREFIX)
        || is_opaque_settlement(value)
}

/// One account incarnation's reset window.
///
/// Fields are private: the only constructor validates every identifier against
/// the strict allowlist grammar, so no value that reaches the persistence layer
/// can carry a raw identity or a secret.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct WindowScope {
    provider_id: String,
    account_id: String,
    account_incarnation: String,
    window_label: String,
    window_resets_at: Option<String>,
}

impl WindowScope {
    /// Build a scope; `None` when any identifier is outside its grammar or the
    /// reset boundary is not RFC 3339.
    pub fn new(
        provider_id: &str,
        account_id: &str,
        account_incarnation: &str,
        window_label: Option<&str>,
        window_resets_at: Option<&str>,
    ) -> Option<Self> {
        let window_label = window_label
            .map(str::trim)
            .filter(|label| !label.is_empty())
            .unwrap_or(UNLABELED_WINDOW);
        let window_resets_at = match window_resets_at {
            Some(raw) => Some(stamp(parse(raw)?)),
            None => None,
        };
        (is_provider_id(provider_id)
            && is_account_id(account_id)
            && is_account_incarnation(account_incarnation)
            && is_window_label(window_label))
        .then(|| Self {
            provider_id: provider_id.to_owned(),
            account_id: account_id.to_owned(),
            account_incarnation: account_incarnation.to_owned(),
            window_label: window_label.to_owned(),
            window_resets_at,
        })
    }

    pub fn provider_id(&self) -> &str {
        &self.provider_id
    }

    pub fn account_id(&self) -> &str {
        &self.account_id
    }

    pub fn account_incarnation(&self) -> &str {
        &self.account_incarnation
    }

    pub fn window_label(&self) -> &str {
        &self.window_label
    }

    pub fn window_resets_at(&self) -> Option<&str> {
        self.window_resets_at.as_deref()
    }

    fn resets_at(&self) -> Option<OffsetDateTime> {
        self.window_resets_at.as_deref().and_then(parse)
    }

    fn same_account(&self, other: &Self) -> bool {
        self.provider_id == other.provider_id
            && self.account_id == other.account_id
            && self.account_incarnation == other.account_incarnation
    }

    /// The window that follows this one once `now` has passed its reset
    /// boundary. Only windows whose label encodes a fixed length have a
    /// computable successor; any other label continues without a boundary.
    fn successor_at(&self, now: OffsetDateTime) -> Self {
        let next_reset = self.resets_at().and_then(|reset| {
            let length =
                parse_window_duration_seconds(&self.window_label).filter(|seconds| *seconds > 0)?;
            let elapsed = (now - reset).whole_seconds().max(0);
            let periods = elapsed / length + 1;
            let boundary = reset.checked_add(Duration::seconds(periods.checked_mul(length)?))?;
            Some(stamp(boundary))
        });
        Self {
            window_resets_at: next_reset,
            ..self.clone()
        }
    }
}

type EntryKey = (WindowScope, UsageUnit);

/// One charged settlement receipt: the account incarnation and window label it
/// was charged to (the scope carries no reset boundary, so the receipt outlives
/// every row of that window family), the unit and the opaque `settle-` id.
type SettledReceipt = (WindowScope, UsageUnit, String);

#[derive(Debug, Clone, PartialEq)]
struct Contribution {
    amount: f64,
    requests: u64,
    estimated: bool,
    observed_at: OffsetDateTime,
}

#[derive(Debug, Clone, PartialEq)]
struct ConsumptionEntry {
    /// Cumulative amount attributed to each source; empty means no signal.
    contributions: BTreeMap<String, Contribution>,
    /// Opaque ids of settlements already folded into the rollover bucket, kept
    /// until the row itself expires (bounded by [`MAX_COMPACTED_RECEIPTS`]). A
    /// replayed receipt among them is recognised as already charged instead of
    /// being charged again.
    compacted: BTreeSet<String>,
    first_observed_at: OffsetDateTime,
    last_observed_at: OffsetDateTime,
}

impl ConsumptionEntry {
    fn new(now: OffsetDateTime) -> Self {
        Self {
            contributions: BTreeMap::new(),
            compacted: BTreeSet::new(),
            first_observed_at: now,
            last_observed_at: now,
        }
    }

    /// Remember a compacted receipt. `false` when it cannot be remembered
    /// without forgetting another one (the fail-closed ceiling), so the caller
    /// must not fold the settlement away.
    fn remember_compacted(&mut self, source: &str) -> bool {
        if !is_opaque_settlement(source) {
            return false;
        }
        if self.compacted.contains(source) {
            return true;
        }
        if self.compacted.len() >= MAX_COMPACTED_RECEIPTS {
            return false;
        }
        self.compacted.insert(source.to_owned());
        true
    }

    fn has_compacted(&self, source: &str) -> bool {
        self.compacted.contains(source)
    }

    fn consumed(&self) -> Option<f64> {
        (!self.contributions.is_empty())
            .then(|| self.contributions.values().map(|part| part.amount).sum())
    }

    /// Fold one contribution into the rollover bucket (total is preserved).
    fn fold_into_rollover(&mut self, part: Contribution) {
        let rollover = self
            .contributions
            .entry(ROLLOVER_SOURCE.to_owned())
            .or_insert(Contribution {
                amount: 0.0,
                requests: 0,
                estimated: false,
                observed_at: part.observed_at,
            });
        rollover.amount += part.amount;
        rollover.requests = rollover.requests.saturating_add(part.requests);
        rollover.estimated |= part.estimated && part.amount > 0.0;
        rollover.observed_at = rollover.observed_at.max(part.observed_at);
    }

    /// Fold the oldest settlement sources into the rollover bucket to free
    /// attribution slots. Workspace sources are cumulative replays and are never
    /// folded. Needs at least two settlements so the entry actually shrinks.
    fn compact_settlements(&mut self) {
        let mut settlements: Vec<(OffsetDateTime, String)> = self
            .contributions
            .iter()
            .filter(|(source, _)| source.starts_with(SETTLEMENT_SOURCE_PREFIX))
            .map(|(source, part)| (part.observed_at, source.clone()))
            .collect();
        if settlements.len() < 2 {
            return;
        }
        settlements.sort();
        for (_, source) in settlements.into_iter().take(COMPACT_BATCH) {
            // A settlement is folded only once its receipt id is remembered.
            if !self.remember_compacted(&source) {
                break;
            }
            if let Some(part) = self.contributions.remove(&source) {
                self.fold_into_rollover(part);
            }
        }
    }

    fn requests(&self) -> u64 {
        self.contributions
            .values()
            .fold(0_u64, |sum, part| sum.saturating_add(part.requests))
    }

    fn provenance(&self) -> UsageProvenance {
        if self.contributions.is_empty() {
            UsageProvenance::Unknown
        } else if self
            .contributions
            .values()
            .any(|part| part.estimated && part.amount > 0.0)
        {
            UsageProvenance::LocalEstimated
        } else {
            UsageProvenance::LocalObserved
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
struct ReservationEntry {
    amount: f64,
    reserved_at: OffsetDateTime,
    expires_at: OffsetDateTime,
}

type ReservationKey = (WindowScope, UsageUnit, String);

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AttributionRecord {
    source: String,
    amount: f64,
    #[serde(default)]
    requests: u64,
    #[serde(default)]
    estimated: bool,
    observed_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ConsumptionRecord {
    provider_id: String,
    account_id: String,
    account_incarnation: String,
    window_label: String,
    #[serde(default)]
    window_resets_at: Option<String>,
    unit: UsageUnit,
    #[serde(default)]
    consumed: Option<f64>,
    #[serde(default)]
    requests: u64,
    provenance: UsageProvenance,
    #[serde(default)]
    attributions: Vec<AttributionRecord>,
    /// Opaque ids of compacted settlements (idempotency memory), kept as long
    /// as the row.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    compacted_settlements: Vec<String>,
    first_observed_at: String,
    last_observed_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ReservationRecord {
    reservation_id: String,
    provider_id: String,
    account_id: String,
    account_incarnation: String,
    window_label: String,
    #[serde(default)]
    window_resets_at: Option<String>,
    unit: UsageUnit,
    amount: f64,
    reserved_at: String,
    expires_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SettledReceiptRecord {
    provider_id: String,
    account_id: String,
    account_incarnation: String,
    window_label: String,
    unit: UsageUnit,
    receipt: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct UsageDocument {
    schema_version: u32,
    #[serde(default)]
    consumption: Vec<ConsumptionRecord>,
    #[serde(default)]
    reservations: Vec<ReservationRecord>,
    /// Opaque ids of settlements already charged, per account window label. They
    /// outlive the consumption rows they were charged to so a replayed receipt
    /// is never charged into a later window (fail-closed ceiling
    /// [`MAX_SETTLED_RECEIPTS`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    settled_receipts: Vec<SettledReceiptRecord>,
    /// Keyed authentication tag over the document without this field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    integrity: Option<String>,
}

/// Result of a checked reservation.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ReserveOutcome {
    /// Every window accepted the hold.
    Reserved,
    /// A window's consumption plus concurrent holds plus this hold would pass its ceiling.
    Refused { projected: f64, ceiling: f64 },
    /// The request itself was malformed; nothing was held.
    Invalid,
    /// Holding it would exceed [`MAX_USAGE_ENTRIES`] unexpired reservations.
    /// Nothing was held and no existing active hold was evicted.
    Full,
}

/// How a settlement found the ledger.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SettleOutcome {
    /// Holds that were present and replaced by the actual.
    pub settled_holds: usize,
    /// Windows charged although no hold remained (it had expired and been dropped).
    pub late_charges: usize,
    /// Charges attributed to a successor window because the hold's window had reset.
    pub reset_crossings: usize,
}

impl SettleOutcome {
    /// Total windows that now carry the actual.
    pub fn charged(self) -> usize {
        self.settled_holds + self.late_charges
    }
}

/// In-memory model of the durable account usage document.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct AccountUsageLedger {
    consumption: BTreeMap<EntryKey, ConsumptionEntry>,
    reservations: BTreeMap<ReservationKey, ReservationEntry>,
    /// Settlements charged so far; independent of row pruning.
    settled_receipts: BTreeSet<SettledReceipt>,
}

impl AccountUsageLedger {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.consumption.is_empty()
            && self.reservations.is_empty()
            && self.settled_receipts.is_empty()
    }

    pub fn consumption_count(&self) -> usize {
        self.consumption.len()
    }

    pub fn reservation_count(&self) -> usize {
        self.reservations.len()
    }

    /// Settlements remembered as charged; independent of consumption pruning.
    pub fn settled_receipt_count(&self) -> usize {
        self.settled_receipts.len()
    }

    /// Record the cumulative amount attributed to `source` (a workspace or a
    /// settlement) in one window. The call replaces only that source's earlier
    /// contribution to the window, so replays are idempotent and other sources
    /// are never overwritten. `measurement` says whether the amount is a
    /// measured actual or a conservative estimate. The caller's label is stored
    /// only as an opaque digest id, never verbatim.
    #[allow(clippy::too_many_arguments)]
    pub fn record_attributed(
        &mut self,
        scope: &WindowScope,
        unit: UsageUnit,
        source: &str,
        amount: f64,
        requests: u64,
        measurement: Measurement,
        now: OffsetDateTime,
    ) -> bool {
        self.record_attributed_slices(
            unit,
            source,
            &[SourceSlice {
                scope: scope.clone(),
                amount,
                requests,
                measurement,
            }],
            now,
        )
    }

    /// Record one source's contribution to a window as several slices, each in
    /// its own reset boundary (a rolling window's events expire one by one, each
    /// at its own `event time + window length`). The slices REPLACE everything
    /// the source contributed to this window and unit before, atomically: either
    /// every slice is recorded or the ledger is left untouched.
    pub fn record_attributed_slices(
        &mut self,
        unit: UsageUnit,
        source: &str,
        slices: &[SourceSlice],
        now: OffsetDateTime,
    ) -> bool {
        if !is_safe_identifier(source) || source == ROLLOVER_SOURCE {
            return false;
        }
        self.replace_source_slices(unit, &opaque_attribution(source), slices, now)
    }

    /// Every row (reset boundary) of one window label and unit of the scope's
    /// account incarnation.
    fn family_keys(&self, scope: &WindowScope, unit: UsageUnit) -> Vec<EntryKey> {
        self.consumption
            .keys()
            .filter(|(held, held_unit)| {
                *held_unit == unit
                    && held.same_account(scope)
                    && held.window_label == scope.window_label
            })
            .cloned()
            .collect()
    }

    /// Replace everything the opaque `source` contributed to the window family
    /// of `slices` by exactly those slices (all-or-nothing).
    fn replace_source_slices(
        &mut self,
        unit: UsageUnit,
        source: &str,
        slices: &[SourceSlice],
        now: OffsetDateTime,
    ) -> bool {
        let Some(first) = slices.first() else {
            return false;
        };
        if unit == UsageUnit::Unknown
            || slices.iter().any(|slice| {
                !valid_amount(slice.amount)
                    || !slice.scope.same_account(&first.scope)
                    || slice.scope.window_label != first.scope.window_label
            })
        {
            return false;
        }
        let family = self.family_keys(&first.scope, unit);
        let receipt: Option<SettledReceipt> = is_opaque_settlement(source).then(|| {
            (
                WindowScope {
                    window_resets_at: None,
                    ..first.scope.clone()
                },
                unit,
                source.to_owned(),
            )
        });
        if let Some(receipt) = &receipt {
            let live = family
                .iter()
                .any(|key| self.consumption[key].contributions.contains_key(source));
            // A receipt already charged whose row has since been pruned (or
            // compacted) was charged before: replaying it must not charge it
            // into a later window.
            if self.settled_receipts.contains(receipt) && !live {
                return true;
            }
            // Fail closed: never forget an older receipt to make room.
            if !self.settled_receipts.contains(receipt)
                && self.settled_receipts.len() >= MAX_SETTLED_RECEIPTS
            {
                return false;
            }
        }
        // A settlement already compacted out of a full row was charged before:
        // replaying its receipt must not charge it a second time.
        if is_opaque_settlement(source)
            && family
                .iter()
                .any(|key| self.consumption[key].has_compacted(source))
        {
            return true;
        }
        // An uncompacted receipt already charged to a window that has since
        // reset is charged exactly once: replaying it must not move that charge
        // into the new window, whatever row it landed in.
        if is_opaque_settlement(source)
            && family.iter().any(|key| {
                self.consumption[key].contributions.contains_key(source)
                    && key.0.resets_at().is_some_and(|reset| reset <= now)
                    && !slices.iter().any(|slice| slice.scope == key.0)
            })
        {
            return true;
        }
        let known = family
            .iter()
            .any(|key| self.consumption[key].contributions.contains_key(source));
        let snapshot: BTreeMap<EntryKey, ConsumptionEntry> = family
            .iter()
            .map(|key| (key.clone(), self.consumption[key].clone()))
            .collect();
        for key in &family {
            if let Some(entry) = self.consumption.get_mut(key) {
                entry.contributions.remove(source);
            }
        }
        let mut accepted = true;
        for slice in slices {
            if !self.insert_contribution(unit, source, slice, known, now) {
                accepted = false;
                break;
            }
        }
        if !accepted {
            // Rows the failed attempt created are dropped with the family.
            for key in self.family_keys(&first.scope, unit) {
                self.consumption.remove(&key);
            }
            for (key, entry) in snapshot {
                self.consumption.insert(key, entry);
            }
            return false;
        }
        for key in family {
            if self
                .consumption
                .get(&key)
                .is_some_and(|entry| entry.contributions.is_empty())
            {
                self.consumption.remove(&key);
            }
        }
        if let Some(receipt) = receipt {
            self.settled_receipts.insert(receipt);
        }
        true
    }

    /// Insert one source's contribution into the row of `slice.scope`.
    fn insert_contribution(
        &mut self,
        unit: UsageUnit,
        source: &str,
        slice: &SourceSlice,
        known_source: bool,
        now: OffsetDateTime,
    ) -> bool {
        // A source that never contributed has nothing to attribute at zero: no
        // empty attribution (or empty row) is created for it, but a source that
        // did contribute is still overwritten so a replay can lower it.
        if slice.amount == 0.0 && !known_source {
            return true;
        }
        let key = (slice.scope.clone(), unit);
        if !self.consumption.contains_key(&key)
            && self.consumption.len() >= MAX_ACTIVE_USAGE_ENTRIES
        {
            // Fail closed: never evict recorded usage to make room.
            return false;
        }
        let entry = self
            .consumption
            .entry(key)
            .or_insert_with(|| ConsumptionEntry::new(now));
        let measured = Contribution {
            amount: slice.amount,
            requests: slice.requests,
            estimated: slice.measurement == Measurement::Estimated,
            observed_at: now,
        };
        if entry.contributions.len() >= MAX_SOURCES_PER_ENTRY {
            // Never drop a nonzero settlement: fold the oldest settlements into
            // the rollover bucket, or fold this one directly when nothing can
            // be compacted. A workspace replay has no safe fold and is refused.
            entry.compact_settlements();
            if entry.contributions.len() >= MAX_SOURCES_PER_ENTRY {
                let foldable = source.starts_with(SETTLEMENT_SOURCE_PREFIX)
                    && entry.contributions.contains_key(ROLLOVER_SOURCE);
                let total: f64 = entry.contributions.values().map(|part| part.amount).sum();
                if !foldable
                    || !valid_amount(total + slice.amount)
                    || !entry.remember_compacted(source)
                {
                    return false;
                }
                entry.fold_into_rollover(measured);
                entry.last_observed_at = entry.last_observed_at.max(now);
                return true;
            }
        }
        entry.contributions.insert(source.to_owned(), measured);
        let total: f64 = entry.contributions.values().map(|part| part.amount).sum();
        if !valid_amount(total) {
            entry.contributions.remove(source);
            return false;
        }
        entry.last_observed_at = entry.last_observed_at.max(now);
        true
    }

    /// Record that the provider published no usable signal for this window.
    /// Never overwrites a numeric observation.
    pub fn record_no_signal(&mut self, scope: &WindowScope, now: OffsetDateTime) -> bool {
        self.consumption
            .entry((scope.clone(), UsageUnit::Unknown))
            .or_insert_with(|| ConsumptionEntry::new(now))
            .last_observed_at = now;
        true
    }

    /// Fresh rows of one window label and unit of the scope's account
    /// incarnation.
    ///
    /// Rolling windows expire event by event, so one source legitimately
    /// contributes to several rows (reset boundaries) of the same window; every
    /// writer replaces a source's whole contribution to the window at once, so
    /// summing the fresh rows never counts a contribution twice.
    fn fresh_rows<'a>(
        &'a self,
        scope: &'a WindowScope,
        unit: UsageUnit,
        now: OffsetDateTime,
    ) -> impl Iterator<Item = (&'a WindowScope, &'a ConsumptionEntry)> + 'a {
        self.consumption
            .iter()
            .filter(move |((held, held_unit), entry)| {
                *held_unit == unit
                    && held.same_account(scope)
                    && held.window_label == scope.window_label
                    && !entry_is_stale(held, entry, now)
            })
            .map(|((held, _), entry)| (held, entry))
    }

    /// Consumption already charged to a window label and unit of the scope's
    /// account incarnation (0 when stale or absent): the sum of every fresh row
    /// across all of its reset boundaries (see [`Self::fresh_rows`]).
    pub fn window_consumed(
        &self,
        scope: &WindowScope,
        unit: UsageUnit,
        now: OffsetDateTime,
    ) -> f64 {
        self.fresh_rows(scope, unit, now)
            .flat_map(|(_, entry)| entry.contributions.values())
            .map(|part| part.amount)
            .sum()
    }

    /// Sum of active holds in one window label and unit, excluding
    /// `excluding_id`. One reservation id counts once even when it is recorded
    /// under several reset boundaries of the same window.
    fn active_holds(
        &self,
        scope: &WindowScope,
        unit: UsageUnit,
        excluding_id: &str,
        now: OffsetDateTime,
    ) -> f64 {
        let mut by_id: BTreeMap<&str, f64> = BTreeMap::new();
        for ((held, held_unit, id), hold) in &self.reservations {
            if held.same_account(scope)
                && held.window_label == scope.window_label
                && *held_unit == unit
                && id != excluding_id
                && hold.expires_at > now
                && held.resets_at().is_none_or(|reset| reset > now)
            {
                let slot = by_id.entry(id.as_str()).or_insert(0.0);
                *slot = slot.max(hold.amount);
            }
        }
        by_id.values().sum()
    }

    /// Hold `amount` against every `(scope, ceiling)` window atomically: the
    /// proposed dispatch, the window's consumption and every other active hold
    /// are checked together, and either all windows are held or none is.
    /// Re-reserving the same id replaces the previous hold.
    pub fn reserve_checked(
        &mut self,
        windows: &[(WindowScope, Option<f64>)],
        unit: UsageUnit,
        reservation_id: &str,
        amount: f64,
        now: OffsetDateTime,
        ttl: Duration,
    ) -> ReserveOutcome {
        if !valid_amount(amount)
            || unit == UsageUnit::Unknown
            || ttl <= Duration::ZERO
            || windows.is_empty()
            || !is_reservation_id(reservation_id)
        {
            return ReserveOutcome::Invalid;
        }
        for (scope, ceiling) in windows {
            let Some(ceiling) = ceiling else {
                continue;
            };
            let projected = self.window_consumed(scope, unit, now)
                + self.active_holds(scope, unit, reservation_id, now)
                + amount;
            if projected > *ceiling + AMOUNT_EPSILON {
                return ReserveOutcome::Refused {
                    projected,
                    ceiling: *ceiling,
                };
            }
        }
        // Only expired holds are ever dropped to make room: an unexpired hold
        // carries capacity admission must keep counting.
        self.reservations.retain(|_, hold| hold.expires_at > now);
        let mut next = self.reservations.clone();
        for (scope, _) in windows {
            // Re-reserving replaces the hold: a copy recorded under another
            // reset boundary of the same window must not survive beside it.
            next.retain(|(held, held_unit, id), _| {
                !(id == reservation_id
                    && *held_unit == unit
                    && held.same_account(scope)
                    && held.window_label == scope.window_label
                    && held != scope)
            });
            next.insert(
                (scope.clone(), unit, reservation_id.to_owned()),
                ReservationEntry {
                    amount,
                    reserved_at: now,
                    expires_at: now + ttl,
                },
            );
        }
        if next.len() > MAX_USAGE_ENTRIES {
            return ReserveOutcome::Full;
        }
        self.reservations = next;
        ReserveOutcome::Reserved
    }

    /// Hold `amount` against a window until settled, released or `ttl` passes,
    /// without a ceiling. Re-reserving the same id replaces the previous hold.
    pub fn reserve(
        &mut self,
        scope: &WindowScope,
        unit: UsageUnit,
        reservation_id: &str,
        amount: f64,
        now: OffsetDateTime,
        ttl: Duration,
    ) -> bool {
        self.reserve_checked(
            &[(scope.clone(), None)],
            unit,
            reservation_id,
            amount,
            now,
            ttl,
        ) == ReserveOutcome::Reserved
    }

    /// Drop every hold with `reservation_id` of one account incarnation
    /// without charging consumption. Returns the number released.
    pub fn release(
        &mut self,
        provider_id: &str,
        account_id: &str,
        account_incarnation: &str,
        reservation_id: &str,
    ) -> usize {
        let before = self.reservations.len();
        self.reservations.retain(|(scope, _, id), _| {
            !(id == reservation_id
                && scope.provider_id == provider_id
                && scope.account_id == account_id
                && scope.account_incarnation == account_incarnation)
        });
        before - self.reservations.len()
    }

    /// Replace every hold with `reservation_id` by the observed consumption.
    ///
    /// `windows` are the windows the dispatch was admitted against; they let a
    /// settlement whose hold already expired and was dropped still record the
    /// actual instead of losing it. A hold whose window reset before settlement
    /// is charged to the window active at settlement (labelled as an estimate,
    /// because the split across the reset is unknown) and never to the elapsed
    /// window. Settling the same id twice is idempotent.
    #[allow(clippy::too_many_arguments)]
    pub fn settle(
        &mut self,
        windows: &[WindowScope],
        unit: UsageUnit,
        reservation_id: &str,
        actual: f64,
        requests: u64,
        measurement: Measurement,
        now: OffsetDateTime,
    ) -> SettleOutcome {
        // Transactional: the holds are removed and the charges recorded on a
        // copy, committed only when every charge was accepted. A rejected
        // replacement charge leaves the ledger (holds included) untouched.
        let mut staged = self.clone();
        match staged.settle_staged(
            windows,
            unit,
            reservation_id,
            actual,
            requests,
            measurement,
            now,
        ) {
            Some(outcome) => {
                *self = staged;
                outcome
            }
            None => SettleOutcome::default(),
        }
    }

    /// The body of [`Self::settle`], mutating in place. `None` when the request
    /// is malformed or any replacement charge was rejected; the caller discards
    /// the (partially mutated) ledger then.
    #[allow(clippy::too_many_arguments)]
    fn settle_staged(
        &mut self,
        windows: &[WindowScope],
        unit: UsageUnit,
        reservation_id: &str,
        actual: f64,
        requests: u64,
        measurement: Measurement,
        now: OffsetDateTime,
    ) -> Option<SettleOutcome> {
        let mut outcome = SettleOutcome::default();
        let identity = windows.first()?;
        if !valid_amount(actual)
            || unit == UsageUnit::Unknown
            || windows.iter().any(|scope| !scope.same_account(identity))
        {
            return None;
        }
        let held: Vec<ReservationKey> = self
            .reservations
            .keys()
            .filter(|(scope, held_unit, id)| {
                id == reservation_id && *held_unit == unit && scope.same_account(identity)
            })
            .cloned()
            .collect();
        let mut targets: BTreeSet<WindowScope> = windows.iter().cloned().collect();
        for key in &held {
            self.reservations.remove(key);
            targets.insert(key.0.clone());
            outcome.settled_holds += 1;
        }
        let held_scopes: BTreeSet<&WindowScope> = held.iter().map(|key| &key.0).collect();
        let source = opaque_settlement(reservation_id);
        // One settlement is charged once per window label, whatever number of
        // reset boundaries its holds were recorded under.
        let mut charged: BTreeSet<String> = BTreeSet::new();
        for scope in targets {
            let crossed = scope.resets_at().is_some_and(|reset| reset <= now);
            let (landing, measurement) = if crossed {
                (scope.successor_at(now), Measurement::Estimated)
            } else {
                (scope.clone(), measurement)
            };
            if !charged.insert(landing.window_label.clone()) {
                continue;
            }
            let slice = SourceSlice {
                scope: landing,
                amount: actual,
                requests,
                measurement,
            };
            if !self.replace_source_slices(unit, &source, &[slice], now) {
                return None;
            }
            if crossed {
                outcome.reset_crossings += 1;
            }
            if !held_scopes.contains(&scope) {
                outcome.late_charges += 1;
            }
        }
        Some(outcome)
    }

    /// Drop expired holds and history past the retention window; bound the size.
    pub fn prune(&mut self, now: OffsetDateTime) {
        self.prune_history(now);
        self.reservations.retain(|_, hold| hold.expires_at > now);
    }

    fn prune_history(&mut self, now: OffsetDateTime) {
        // Only rows whose window has elapsed are ever evicted: a row of a window
        // that is still active carries usage admission must keep counting.
        self.consumption.retain(|(scope, _), entry| {
            !entry_is_stale(scope, entry, now) || entry.last_observed_at + HISTORY_RETENTION > now
        });
        while self.consumption.len() > MAX_USAGE_ENTRIES {
            let oldest_expired = self
                .consumption
                .iter()
                .filter(|((scope, _), entry)| entry_is_stale(scope, entry, now))
                .min_by_key(|(_, entry)| entry.last_observed_at)
                .map(|(key, _)| key.clone());
            match oldest_expired {
                Some(key) => {
                    self.consumption.remove(&key);
                }
                // Every remaining row is active: keep them all (the insert
                // path refuses rows past `MAX_ACTIVE_USAGE_ENTRIES`).
                None => break,
            }
        }
    }

    /// Drop entries of incarnations not in `live` for `live_providers`.
    pub fn retain_live_incarnations(
        &mut self,
        live_providers: &[&str],
        live: &[LiveAccountIncarnation],
    ) {
        let is_live = |scope: &WindowScope| {
            !live_providers.contains(&scope.provider_id.as_str())
                || live.iter().any(|entry| {
                    entry.provider_id == scope.provider_id
                        && entry.account_id == scope.account_id
                        && entry.account_incarnation == scope.account_incarnation
                })
        };
        self.consumption.retain(|(scope, _), _| is_live(scope));
        self.reservations.retain(|(scope, _, _), _| is_live(scope));
        self.settled_receipts.retain(|(scope, _, _)| is_live(scope));
    }

    /// Drop every entry of one account incarnation (account removal).
    pub fn invalidate_account(
        &mut self,
        provider_id: &str,
        account_id: &str,
        account_incarnation: Option<&str>,
    ) {
        let matches = |scope: &WindowScope| {
            scope.provider_id == provider_id
                && scope.account_id == account_id
                && account_incarnation.is_none_or(|inc| inc == scope.account_incarnation)
        };
        self.consumption.retain(|(scope, _), _| !matches(scope));
        self.reservations.retain(|(scope, _, _), _| !matches(scope));
        self.settled_receipts
            .retain(|(scope, _, _)| !matches(scope));
    }

    fn consumption_views(
        &self,
        provider_id: &str,
        account_id: &str,
        account_incarnation: &str,
        now: OffsetDateTime,
    ) -> Vec<WindowUsage> {
        self.consumption
            .iter()
            .filter(|((scope, _), _)| {
                scope.provider_id == provider_id
                    && scope.account_id == account_id
                    && scope.account_incarnation == account_incarnation
            })
            .map(|((scope, unit), entry)| {
                let stale = entry_is_stale(scope, entry, now);
                // Rows of one window (different reset boundaries) partition a
                // source's slices, so they can be summed without counting any
                // contribution twice.
                let parts: Vec<&Contribution> = entry.contributions.values().collect();
                let provenance = if stale {
                    UsageProvenance::Stale
                } else if entry.contributions.is_empty() {
                    UsageProvenance::Unknown
                } else if parts.iter().any(|part| part.estimated && part.amount > 0.0) {
                    UsageProvenance::LocalEstimated
                } else {
                    UsageProvenance::LocalObserved
                };
                WindowUsage {
                    window_label: scope.window_label.clone(),
                    quota_scope: None,
                    resets_at: scope.window_resets_at.clone(),
                    unit: *unit,
                    consumed: (!entry.contributions.is_empty())
                        .then(|| parts.iter().map(|part| part.amount).sum()),
                    requests: Some(
                        parts
                            .iter()
                            .fold(0_u64, |sum, part| sum.saturating_add(part.requests)),
                    ),
                    reserved: 0.0,
                    provenance,
                    observed_at: Some(stamp(entry.last_observed_at)),
                }
            })
            .collect()
    }

    /// Active holds of one account incarnation. One reservation id counts once
    /// per `(window label, unit)` even when it is recorded under several reset
    /// boundaries of that window (the largest amount wins).
    fn reservation_views(
        &self,
        provider_id: &str,
        account_id: &str,
        account_incarnation: &str,
        now: OffsetDateTime,
    ) -> Vec<ReservationView> {
        let mut views: BTreeMap<(String, String, UsageUnit), ReservationView> = BTreeMap::new();
        for ((scope, unit, id), hold) in &self.reservations {
            if scope.provider_id != provider_id
                || scope.account_id != account_id
                || scope.account_incarnation != account_incarnation
                || hold.expires_at <= now
                || scope.resets_at().is_some_and(|reset| reset <= now)
            {
                continue;
            }
            let view = ReservationView {
                reservation_id: id.clone(),
                window_label: scope.window_label.clone(),
                resets_at: scope.window_resets_at.clone(),
                unit: *unit,
                amount: hold.amount,
                reserved_at: stamp(hold.reserved_at),
                expires_at: stamp(hold.expires_at),
            };
            let key = (id.clone(), scope.window_label.clone(), *unit);
            match views.get(&key) {
                Some(kept) if kept.amount >= view.amount => {}
                _ => {
                    views.insert(key, view);
                }
            }
        }
        views.into_values().collect()
    }

    /// Governing window of one account incarnation's verified `snapshots` with
    /// its active holds added per window (see [`governing_window`]).
    pub fn governing_window<'a>(
        &self,
        provider_id: &str,
        account_id: &str,
        account_incarnation: &str,
        snapshots: &'a [QuotaSnapshot],
        now: OffsetDateTime,
    ) -> Option<GoverningWindow<'a>> {
        let reservations =
            self.reservation_views(provider_id, account_id, account_incarnation, now);
        governing_window(snapshots, &reservations, now)
    }

    /// Sum of active holds of one account incarnation in one window and unit.
    pub fn reserved_total(
        &self,
        provider_id: &str,
        account_id: &str,
        account_incarnation: &str,
        window_label: &str,
        unit: UsageUnit,
        now: OffsetDateTime,
    ) -> f64 {
        self.reservation_views(provider_id, account_id, account_incarnation, now)
            .iter()
            .filter(|hold| hold.window_label == window_label && hold.unit == unit)
            .map(|hold| hold.amount)
            .sum()
    }

    fn document(&self, now: OffsetDateTime, keep_expired_holds: bool) -> UsageDocument {
        let mut pruned = self.clone();
        if keep_expired_holds {
            pruned.prune_history(now);
        } else {
            pruned.prune(now);
        }
        UsageDocument {
            schema_version: ACCOUNT_USAGE_SCHEMA_VERSION,
            consumption: pruned
                .consumption
                .iter()
                .map(|((scope, unit), entry)| ConsumptionRecord {
                    provider_id: scope.provider_id.clone(),
                    account_id: scope.account_id.clone(),
                    account_incarnation: scope.account_incarnation.clone(),
                    window_label: scope.window_label.clone(),
                    window_resets_at: scope.window_resets_at.clone(),
                    unit: *unit,
                    consumed: entry.consumed(),
                    requests: entry.requests(),
                    provenance: entry.provenance(),
                    attributions: entry
                        .contributions
                        .iter()
                        .map(|(source, part)| AttributionRecord {
                            source: source.clone(),
                            amount: part.amount,
                            requests: part.requests,
                            estimated: part.estimated,
                            observed_at: stamp(part.observed_at),
                        })
                        .collect(),
                    compacted_settlements: entry.compacted.iter().cloned().collect(),
                    first_observed_at: stamp(entry.first_observed_at),
                    last_observed_at: stamp(entry.last_observed_at),
                })
                .collect(),
            reservations: pruned
                .reservations
                .iter()
                .map(|((scope, unit, id), hold)| ReservationRecord {
                    reservation_id: id.clone(),
                    provider_id: scope.provider_id.clone(),
                    account_id: scope.account_id.clone(),
                    account_incarnation: scope.account_incarnation.clone(),
                    window_label: scope.window_label.clone(),
                    window_resets_at: scope.window_resets_at.clone(),
                    unit: *unit,
                    amount: hold.amount,
                    reserved_at: stamp(hold.reserved_at),
                    expires_at: stamp(hold.expires_at),
                })
                .collect(),
            settled_receipts: pruned
                .settled_receipts
                .iter()
                .map(|(scope, unit, receipt)| SettledReceiptRecord {
                    provider_id: scope.provider_id.clone(),
                    account_id: scope.account_id.clone(),
                    account_incarnation: scope.account_incarnation.clone(),
                    window_label: scope.window_label.clone(),
                    unit: *unit,
                    receipt: receipt.clone(),
                })
                .collect(),
            integrity: None,
        }
    }

    /// Serialize the pruned, bounded document without an integrity tag. The
    /// authenticated document is only ever written through [`UsageRecorder`].
    pub fn encode(&self, now: OffsetDateTime) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec_pretty(&self.document(now, false))?)
    }

    fn sealed(
        &self,
        path: &Path,
        now: OffsetDateTime,
        keep_expired_holds: bool,
    ) -> Result<Vec<u8>> {
        let mut document = self.document(now, keep_expired_holds);
        document.integrity = Some(seal_document(
            path,
            USAGE_INTEGRITY_DOMAIN,
            &serde_json::to_vec(&document)?,
        )?);
        Ok(serde_json::to_vec_pretty(&document)?)
    }

    /// Strictly parse a document without checking an integrity tag. Malformed
    /// values reject the whole file while expired data is dropped. Prefer
    /// [`Self::load`], which authenticates the document first.
    pub fn decode(bytes: &[u8], now: OffsetDateTime) -> Result<Self> {
        Self::decode_inner(bytes, now, true)
    }

    fn decode_inner(bytes: &[u8], now: OffsetDateTime, prune_holds: bool) -> Result<Self> {
        let document: UsageDocument = serde_json::from_slice(bytes)
            .map_err(|error| usage_error(format!("document is malformed: {error}")))?;
        Self::from_document(document, now, prune_holds)
    }

    fn from_document(
        document: UsageDocument,
        now: OffsetDateTime,
        prune_holds: bool,
    ) -> Result<Self> {
        if document.schema_version != ACCOUNT_USAGE_SCHEMA_VERSION {
            return Err(usage_error(format!(
                "unsupported schema version {}",
                document.schema_version
            )));
        }
        let scope_of = |provider: &str,
                        account: &str,
                        incarnation: &str,
                        label: &str,
                        resets: Option<&str>|
         -> Result<WindowScope> {
            WindowScope::new(provider, account, incarnation, Some(label), resets)
                .ok_or_else(|| usage_error("document names a malformed identifier or window"))
        };
        let time_of = |raw: &str| -> Result<OffsetDateTime> {
            parse(raw).ok_or_else(|| usage_error("document holds a malformed timestamp"))
        };
        if document.consumption.len() > MAX_ACTIVE_USAGE_ENTRIES {
            return Err(usage_error("document holds too many consumption records"));
        }
        let mut ledger = Self::new();
        for record in document.consumption {
            let scope = scope_of(
                &record.provider_id,
                &record.account_id,
                &record.account_incarnation,
                &record.window_label,
                record.window_resets_at.as_deref(),
            )?;
            let mut entry = ConsumptionEntry {
                contributions: BTreeMap::new(),
                compacted: BTreeSet::new(),
                first_observed_at: time_of(&record.first_observed_at)?,
                last_observed_at: time_of(&record.last_observed_at)?,
            };
            if record.compacted_settlements.len() > MAX_COMPACTED_RECEIPTS {
                return Err(usage_error("document holds too many compacted receipts"));
            }
            for receipt in record.compacted_settlements {
                if !is_opaque_settlement(&receipt) || !entry.compacted.insert(receipt) {
                    return Err(usage_error("document holds an invalid compacted receipt"));
                }
            }
            for part in record.attributions {
                // Only opaque ids the ledger itself produced are ever persisted.
                if !valid_amount(part.amount) || !is_opaque_source(&part.source) {
                    return Err(usage_error("document holds an invalid attribution"));
                }
                let replaced = entry.contributions.insert(
                    part.source,
                    Contribution {
                        amount: part.amount,
                        requests: part.requests,
                        estimated: part.estimated,
                        observed_at: time_of(&part.observed_at)?,
                    },
                );
                if replaced.is_some() || entry.contributions.len() > MAX_SOURCES_PER_ENTRY {
                    return Err(usage_error(
                        "document holds duplicate or too many attributions",
                    ));
                }
            }
            let consistent = match entry.consumed() {
                Some(sum) => {
                    record.unit != UsageUnit::Unknown
                        && record.consumed.is_some_and(|value| {
                            (value - sum).abs() <= AMOUNT_EPSILON.max(sum * 1.0e-9)
                        })
                        && record.requests == entry.requests()
                        && record.provenance == entry.provenance()
                }
                None => {
                    record.consumed.is_none()
                        && record.requests == 0
                        && record.provenance == UsageProvenance::Unknown
                }
            };
            if !consistent {
                return Err(usage_error(
                    "document holds a number without provenance or a signal-less number",
                ));
            }
            if ledger
                .consumption
                .insert((scope, record.unit), entry)
                .is_some()
            {
                return Err(usage_error("document holds a duplicate consumption record"));
            }
        }
        for record in document.reservations {
            let scope = scope_of(
                &record.provider_id,
                &record.account_id,
                &record.account_incarnation,
                &record.window_label,
                record.window_resets_at.as_deref(),
            )?;
            if !valid_amount(record.amount)
                || record.unit == UsageUnit::Unknown
                || !is_reservation_id(&record.reservation_id)
            {
                return Err(usage_error("document holds an invalid reservation"));
            }
            ledger.reservations.insert(
                (scope, record.unit, record.reservation_id),
                ReservationEntry {
                    amount: record.amount,
                    reserved_at: time_of(&record.reserved_at)?,
                    expires_at: time_of(&record.expires_at)?,
                },
            );
        }
        if document.settled_receipts.len() > MAX_SETTLED_RECEIPTS {
            return Err(usage_error("document holds too many settled receipts"));
        }
        for record in document.settled_receipts {
            let scope = scope_of(
                &record.provider_id,
                &record.account_id,
                &record.account_incarnation,
                &record.window_label,
                None,
            )?;
            if record.unit == UsageUnit::Unknown
                || !is_opaque_settlement(&record.receipt)
                || !ledger
                    .settled_receipts
                    .insert((scope, record.unit, record.receipt))
            {
                return Err(usage_error("document holds an invalid settled receipt"));
            }
        }
        if prune_holds {
            ledger.prune(now);
        } else {
            ledger.prune_history(now);
        }
        Ok(ledger)
    }

    fn load_inner(path: &Path, now: OffsetDateTime, prune_holds: bool) -> Result<Self> {
        let bytes = match std::fs::read(path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::new());
            }
            Err(error) => return Err(fsx::io_at(path, error)),
        };
        let mut document: UsageDocument = serde_json::from_slice(&bytes)
            .map_err(|error| usage_error(format!("document is malformed: {error}")))?;
        let tag = document.integrity.take();
        verify_document(
            path,
            USAGE_INTEGRITY_DOMAIN,
            &serde_json::to_vec(&document)?,
            tag.as_deref(),
        )?;
        Self::from_document(document, now, prune_holds)
    }

    /// Load and authenticate the ledger at `path`; a missing file is an empty
    /// ledger, a tampered, unsigned or malformed file is an error (fail closed).
    pub fn load(path: &Path, now: OffsetDateTime) -> Result<Self> {
        Self::load_inner(path, now, true)
    }

    fn save_inner(&self, path: &Path, now: OffsetDateTime, keep_expired_holds: bool) -> Result<()> {
        if let Some(parent) = path.parent() {
            fsx::create_dir_all_private(parent)?;
        }
        fsx::write_atomic(path, &self.sealed(path, now, keep_expired_holds)?)
    }

    /// Cross-process safe read-modify-write: lock, reload, mutate, save.
    ///
    /// Crate-private: a raw ledger mutation can name any grammar-valid account,
    /// so the durable document is only written through [`UsageRecorder`], which
    /// binds every write to a registered account.
    pub(crate) fn update_locked<T>(
        path: &Path,
        now: OffsetDateTime,
        mutate: impl FnOnce(&mut Self) -> T,
    ) -> Result<T> {
        let _lock = RegistryFileLock::acquire(path)?;
        let mut ledger = Self::load_inner(path, now, true)?;
        let outcome = mutate(&mut ledger);
        ledger.save_inner(path, now, false)?;
        Ok(outcome)
    }

    /// Like [`Self::update_locked`], but expired holds survive the reload so a
    /// late settlement still finds (and replaces) its hold.
    pub(crate) fn update_locked_for_settlement<T>(
        path: &Path,
        now: OffsetDateTime,
        mutate: impl FnOnce(&mut Self) -> T,
    ) -> Result<T> {
        let _lock = RegistryFileLock::acquire(path)?;
        let mut ledger = Self::load_inner(path, now, false)?;
        let outcome = mutate(&mut ledger);
        ledger.prune(now);
        ledger.save_inner(path, now, false)?;
        Ok(outcome)
    }
}

fn entry_is_stale(scope: &WindowScope, entry: &ConsumptionEntry, now: OffsetDateTime) -> bool {
    match scope.resets_at() {
        Some(reset) => reset <= now,
        None if scope.window_label() == UNBOUNDED_ENTITLEMENT_LABEL => false,
        None => entry.last_observed_at + UNBOUNDED_WINDOW_FRESHNESS <= now,
    }
}

/// One unit-tagged window of one account with explicit provenance.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WindowUsage {
    pub window_label: String,
    /// Provider quota scope (for example a model-specific quota); `None` is the
    /// account-wide quota.
    #[serde(default)]
    pub quota_scope: Option<String>,
    pub resets_at: Option<String>,
    pub unit: UsageUnit,
    /// `None` when no number was observed; never fabricated.
    pub consumed: Option<f64>,
    pub requests: Option<u64>,
    /// Active holds in the same window and unit.
    pub reserved: f64,
    pub provenance: UsageProvenance,
    pub observed_at: Option<String>,
}

/// One active reservation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReservationView {
    pub reservation_id: String,
    pub window_label: String,
    pub resets_at: Option<String>,
    pub unit: UsageUnit,
    pub amount: f64,
    pub reserved_at: String,
    pub expires_at: String,
}

/// Everything shown for one account beyond its ranking row.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountUsageDetail {
    pub windows: Vec<WindowUsage>,
    pub reservations: Vec<ReservationView>,
    /// Configured limits; `None` when the operator configured none.
    pub limits: Option<AccountLimits>,
    pub limit_state: LimitState,
    pub warnings: Vec<ExhaustionWarning>,
}

/// Whether the provider window a snapshot describes has already reset.
fn snapshot_window_elapsed(snapshot: &QuotaSnapshot, now: OffsetDateTime) -> bool {
    snapshot
        .resets_at
        .as_deref()
        .and_then(parse)
        .is_some_and(|reset| reset <= now)
}

fn snapshot_provenance(source: QuotaSource) -> UsageProvenance {
    match source {
        QuotaSource::Header => UsageProvenance::RelayHeader,
        QuotaSource::Api | QuotaSource::LocalFile => UsageProvenance::ProviderProbe,
    }
}

/// The window that governs an account's eligibility: a verified snapshot and
/// its utilization once the active same-unit holds of that very window are added.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct GoverningWindow<'a> {
    pub snapshot: &'a QuotaSnapshot,
    /// Verified utilization plus the window's active holds (a fraction; may
    /// exceed 1.0 when holds overshoot the window).
    pub utilization: f32,
}

/// Pick the governing window of `snapshots` AFTER each window's own active
/// holds are added, never before: a window with lower consumption but a large
/// hold can be the binding one. Windows that already reset never govern. Pure.
pub fn governing_window<'a>(
    snapshots: &'a [QuotaSnapshot],
    reservations: &[ReservationView],
    now: OffsetDateTime,
) -> Option<GoverningWindow<'a>> {
    snapshots
        .iter()
        .filter(|snapshot| {
            snapshot.utilization.is_finite() && !snapshot_window_elapsed(snapshot, now)
        })
        .filter_map(|snapshot| {
            let reserved_bp: f64 = reservations
                .iter()
                .filter(|hold| {
                    hold.unit == UsageUnit::BasisPoints
                        && Some(&hold.window_label) == snapshot.window_label.as_ref()
                })
                .map(|hold| hold.amount)
                .sum();
            utilization_with_reservations(Some(snapshot.utilization), reserved_bp).map(
                |utilization| GoverningWindow {
                    snapshot,
                    utilization,
                },
            )
        })
        .max_by(|a, b| a.utilization.total_cmp(&b.utilization))
}

/// Inputs for [`build_account_detail`].
pub struct AccountDetailInput<'a> {
    pub provider_id: &'a str,
    pub account_id: &'a str,
    pub account_incarnation: &'a str,
    /// Verified, non-expired probe/relay snapshots of this incarnation.
    pub snapshots: &'a [QuotaSnapshot],
    pub throttled_until: Option<OffsetDateTime>,
    pub ledger: &'a AccountUsageLedger,
    pub limits: AccountLimits,
    pub now: OffsetDateTime,
}

/// Merge probe/relay snapshots with local consumption and reservations into
/// one account view and derive limit state and warnings. Pure.
pub fn build_account_detail(input: &AccountDetailInput<'_>) -> AccountUsageDetail {
    let AccountDetailInput {
        provider_id,
        account_id,
        account_incarnation,
        snapshots,
        throttled_until,
        ledger,
        limits,
        now,
    } = input;
    let mut windows = ledger.consumption_views(provider_id, account_id, account_incarnation, *now);
    for snapshot in snapshots.iter().filter(|s| s.utilization.is_finite()) {
        // A reading whose window has reset describes consumption that no longer
        // counts: it stays visible but stale, and never governs eligibility.
        let provenance = if snapshot_window_elapsed(snapshot, *now) {
            UsageProvenance::Stale
        } else {
            snapshot_provenance(snapshot.source)
        };
        windows.push(WindowUsage {
            window_label: snapshot
                .window_label
                .clone()
                .unwrap_or_else(|| UNLABELED_WINDOW.to_owned()),
            quota_scope: snapshot.model.clone(),
            resets_at: snapshot.resets_at.clone(),
            unit: UsageUnit::BasisPoints,
            consumed: Some((f64::from(snapshot.utilization.max(0.0)) * 10_000.0).round()),
            requests: None,
            reserved: 0.0,
            provenance,
            observed_at: Some(snapshot.captured_at.clone()),
        });
    }
    let reservations = ledger.reservation_views(provider_id, account_id, account_incarnation, *now);
    for hold in &reservations {
        let slot = windows.iter_mut().find(|w| {
            w.window_label == hold.window_label
                && w.quota_scope.is_none()
                && w.unit == hold.unit
                && w.resets_at == hold.resets_at
                && w.provenance != UsageProvenance::Stale
        });
        match slot {
            Some(window) => window.reserved += hold.amount,
            None => windows.push(WindowUsage {
                window_label: hold.window_label.clone(),
                quota_scope: None,
                resets_at: hold.resets_at.clone(),
                unit: hold.unit,
                consumed: None,
                requests: None,
                reserved: hold.amount,
                provenance: UsageProvenance::Unknown,
                observed_at: None,
            }),
        }
    }
    windows.sort_by(|a, b| {
        (&a.window_label, &a.quota_scope, a.unit, a.provenance).cmp(&(
            &b.window_label,
            &b.quota_scope,
            b.unit,
            b.provenance,
        ))
    });

    // Limits are fractions of a provider window, so only verified
    // basis-point windows can be checked; same-unit holds count against them.
    // Only windows that have not reset yet count: when the window that reached
    // the limit has reset, the state is derived from the remaining fresh ones.
    let governing = governing_window(snapshots, &reservations, *now);
    let utilization = governing.as_ref().map(|window| window.utilization);
    let limit_state = limits.evaluate(utilization);
    let throttled = throttled_until.map(stamp);
    let warnings = warnings_for(&WarningInput {
        provider_id,
        account_id,
        limits,
        utilization,
        window_label: governing
            .as_ref()
            .and_then(|window| window.snapshot.window_label.as_deref()),
        resets_at: governing
            .as_ref()
            .and_then(|window| window.snapshot.resets_at.as_deref()),
        throttled_until: throttled.as_deref(),
    });
    AccountUsageDetail {
        windows,
        reservations,
        limits: (!limits.is_empty()).then_some(*limits),
        limit_state,
        warnings,
    }
}

/// Cross-account total of one compatible bucket: the same unit, the same
/// provider window label and the same quota scope. Units, windows and quota
/// scopes are never combined.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UnitTotal {
    pub unit: UsageUnit,
    /// Provider window label shared by every row in the bucket; `None` for the
    /// `unknown` group.
    #[serde(default)]
    pub window_label: Option<String>,
    /// Provider quota scope (model) shared by every row; `None` is account-wide.
    #[serde(default)]
    pub quota_scope: Option<String>,
    /// Sum over accounts of each account's single fresh row in this bucket
    /// (overlapping rows of one account are never added together); `None` for
    /// [`UsageUnit::Unknown`] or when no account has a fresh number.
    pub consumed: Option<f64>,
    /// Sum of active reservations in this bucket; `None` for `Unknown`.
    pub reserved: Option<f64>,
    /// Accounts contributing to this group.
    pub accounts: u32,
    /// Distinct provenances behind the numbers, sorted.
    pub provenances: Vec<UsageProvenance>,
    /// Windows left out because they are stale.
    pub excluded_stale: u32,
}

#[derive(Default)]
struct AccountBucket {
    /// Sum of local rows: they partition distinct sources across reset boundaries.
    local: Option<f64>,
    /// Largest provider or relay reading of the same window.
    external: Option<f64>,
    reserved: f64,
    provenances: BTreeSet<UsageProvenance>,
    stale: u32,
}

type BucketKey = (UsageUnit, Option<String>, Option<String>);

/// Group fresh windows of many accounts into compatible
/// `(unit, window label, quota scope)` buckets. Within one account a bucket
/// takes the largest provider or relay reading rather than a sum, so
/// overlapping rows (for example a probe and a relay-header reading of the same
/// window) never double-count; local rows already partition distinct sources
/// across reset boundaries and are summed. Stale windows are counted but not summed; windows without a
/// number and accounts with no rows at all join the `unknown` group.
pub fn totals_by_unit<'a>(
    accounts: impl IntoIterator<Item = (&'a str, &'a AccountUsageDetail)>,
) -> Vec<UnitTotal> {
    #[derive(Default)]
    struct Group {
        consumed: Option<f64>,
        reserved: f64,
        accounts: BTreeSet<String>,
        provenances: BTreeSet<UsageProvenance>,
        stale: u32,
    }
    let unknown_key: BucketKey = (UsageUnit::Unknown, None, None);
    let mut groups: BTreeMap<BucketKey, Group> = BTreeMap::new();
    for (account_id, detail) in accounts {
        let mut buckets: BTreeMap<BucketKey, AccountBucket> = BTreeMap::new();
        let mut no_number = false;
        for window in &detail.windows {
            if window.consumed.is_none() && window.reserved == 0.0 {
                if window.provenance != UsageProvenance::Stale {
                    no_number = true;
                }
                continue;
            }
            let key: BucketKey = (
                window.unit,
                Some(window.window_label.clone()),
                window.quota_scope.clone(),
            );
            let bucket = buckets.entry(key).or_default();
            if window.provenance == UsageProvenance::Stale {
                bucket.stale += 1;
                continue;
            }
            if let Some(consumed) = window.consumed {
                let local = matches!(
                    window.provenance,
                    UsageProvenance::LocalObserved | UsageProvenance::LocalEstimated
                );
                let slot = if local {
                    &mut bucket.local
                } else {
                    &mut bucket.external
                };
                *slot = Some(match (*slot, local) {
                    (Some(held), true) => held + consumed,
                    (Some(held), false) => held.max(consumed),
                    (None, _) => consumed,
                });
                bucket.provenances.insert(window.provenance);
            }
            bucket.reserved += window.reserved;
        }
        if buckets.is_empty() || no_number {
            let group = groups.entry(unknown_key.clone()).or_default();
            group.accounts.insert(account_id.to_owned());
            group.provenances.insert(UsageProvenance::Unknown);
        }
        for (key, bucket) in buckets {
            let group = groups.entry(key).or_default();
            group.stale += bucket.stale;
            let consumed = match (bucket.local, bucket.external) {
                (Some(local), Some(external)) => Some(local.max(external)),
                (one, other) => one.or(other),
            };
            if consumed.is_none() && bucket.reserved == 0.0 {
                continue;
            }
            group.accounts.insert(account_id.to_owned());
            if let Some(consumed) = consumed {
                group.consumed = Some(group.consumed.unwrap_or(0.0) + consumed);
            }
            group.provenances.extend(bucket.provenances);
            group.reserved += bucket.reserved;
        }
    }
    groups
        .into_iter()
        .map(|((unit, window_label, quota_scope), group)| {
            let known = unit != UsageUnit::Unknown;
            UnitTotal {
                unit,
                window_label,
                quota_scope,
                consumed: if known { group.consumed } else { None },
                reserved: known.then_some(group.reserved),
                accounts: u32::try_from(group.accounts.len()).unwrap_or(u32::MAX),
                provenances: group.provenances.into_iter().collect(),
                excluded_stale: group.stale,
            }
        })
        .collect()
}

/// One account window addressed with unix-second timestamps, for callers that
/// do not link the `time` crate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowRef<'a> {
    pub provider_id: &'a str,
    pub account_id: &'a str,
    pub account_incarnation: &'a str,
    pub window_label: &'a str,
    pub resets_at_unix: Option<i64>,
}

impl WindowRef<'_> {
    fn scope(&self) -> Option<WindowScope> {
        let resets = match self.resets_at_unix {
            Some(unix) => Some(stamp(OffsetDateTime::from_unix_timestamp(unix).ok()?)),
            None => None,
        };
        WindowScope::new(
            self.provider_id,
            self.account_id,
            self.account_incarnation,
            Some(self.window_label),
            resets.as_deref(),
        )
    }
}

/// Instant type used by the ledger API, re-exported so callers that do not link
/// the `time` crate can still read the ledger.
pub type UsageClock = OffsetDateTime;

/// Convert unix seconds to a [`UsageClock`].
pub fn clock_from_unix(unix: i64) -> Result<UsageClock> {
    OffsetDateTime::from_unix_timestamp(unix)
        .map_err(|_| usage_error("timestamp is outside the supported range"))
}

/// Result of an atomic, ceiling-checked reservation through [`UsageRecorder`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ReserveDecision {
    /// Every window accepted the hold.
    Reserved(usize),
    /// Admission would pass a window's ceiling; nothing was held.
    Refused { projected: f64, ceiling: f64 },
    /// A window or id was malformed; nothing was held.
    Invalid,
}

/// Whether `(provider, account, incarnation)` names a complete account in the
/// stored-account registry at `registry_path`. The registry is the only source
/// of application-assigned account identifiers, so nothing else may be persisted
/// into the durable usage or limits documents.
pub(crate) fn is_registered_account(
    registry_path: &Path,
    provider_id: &str,
    account_id: &str,
    account_incarnation: &str,
) -> bool {
    crate::account_authority::StoredAccountRegistry::new(registry_path)
        .provider_accounts_snapshot(provider_id)
        .is_ok_and(|accounts| {
            accounts.iter().any(|account| {
                account.id == account_id
                    && account.account_incarnation == account_incarnation
                    && account.state == crate::model::StoredAccountState::Complete
            })
        })
}

/// One attributed contribution of a [`UsageRecorder::record_batch`] call.
#[derive(Debug, Clone, PartialEq)]
pub struct AttributedContribution<'a> {
    pub window: WindowRef<'a>,
    pub unit: UsageUnit,
    pub source: &'a str,
    pub amount: f64,
    pub requests: u64,
    pub measurement: Measurement,
}

/// Cross-process safe, unix-second facade over the durable account usage file.
///
/// Every write is bound to a complete account of the stored-account registry:
/// an identifier that is not a registered account's opaque id and incarnation
/// is refused instead of persisted, so a caller can never write an arbitrary
/// string (an e-mail address, a secret) into the durable document.
#[derive(Debug, Clone)]
pub struct UsageRecorder {
    path: std::path::PathBuf,
    registry_path: std::path::PathBuf,
}

impl UsageRecorder {
    pub fn new(data_dir: &Path) -> Self {
        Self {
            path: crate::paths::account_usage_path(data_dir),
            registry_path: crate::paths::stored_accounts_path(data_dir),
        }
    }

    fn now(unix: i64) -> Result<OffsetDateTime> {
        OffsetDateTime::from_unix_timestamp(unix)
            .map_err(|_| usage_error("timestamp is outside the supported range"))
    }

    fn registered(&self, window: &WindowRef<'_>) -> bool {
        is_registered_account(
            &self.registry_path,
            window.provider_id,
            window.account_id,
            window.account_incarnation,
        )
    }

    /// Record the cumulative amount attributed to `source` in one window.
    /// Replaces only that source's earlier contribution (idempotent replay).
    /// `false` when the window is not a registered account's window.
    #[allow(clippy::too_many_arguments)]
    pub fn record_attributed(
        &self,
        window: &WindowRef<'_>,
        unit: UsageUnit,
        source: &str,
        amount: f64,
        requests: u64,
        measurement: Measurement,
        now_unix: i64,
    ) -> Result<bool> {
        let now = Self::now(now_unix)?;
        let Some(scope) = window.scope() else {
            return Ok(false);
        };
        if !self.registered(window) {
            return Ok(false);
        }
        AccountUsageLedger::update_locked(&self.path, now, |ledger| {
            ledger.record_attributed(&scope, unit, source, amount, requests, measurement, now)
        })
    }

    /// Record several attributed contributions and drop one hold in a single
    /// locked, strictly atomic transaction, so a concurrent reader never sees the
    /// hold gone without the charge that replaces it.
    ///
    /// Contributions that share one account, window label, unit and source are
    /// the slices of that source in the window: together they replace the
    /// source's earlier contribution to it. The batch is staged on a copy of the
    /// document and committed only when every contribution is valid, registered
    /// and accepted; otherwise nothing is recorded and the hold is NOT released.
    /// A refused batch is `Ok(0)`, except when a hold is to be released: the
    /// charge that replaces a hold must never be silently dropped (a full ledger
    /// would otherwise let the hold expire uncharged), so that refusal is an
    /// error. Returns the number of contributions recorded.
    pub fn record_batch(
        &self,
        contributions: &[AttributedContribution<'_>],
        release: Option<(&str, &str, &str, &str)>,
        now_unix: i64,
    ) -> Result<usize> {
        let now = Self::now(now_unix)?;
        let refused = || -> Result<usize> {
            if release.is_some() {
                Err(usage_error(
                    "the ledger refused the settlement charge; the hold is kept",
                ))
            } else {
                Ok(0)
            }
        };
        type GroupKey = (String, String, String, String, UsageUnit, String);
        let mut groups: BTreeMap<GroupKey, Vec<SourceSlice>> = BTreeMap::new();
        for item in contributions {
            let Some(scope) = item
                .window
                .scope()
                .filter(|_| self.registered(&item.window))
            else {
                return refused();
            };
            let key = (
                scope.provider_id.clone(),
                scope.account_id.clone(),
                scope.account_incarnation.clone(),
                scope.window_label.clone(),
                item.unit,
                item.source.to_owned(),
            );
            groups.entry(key).or_default().push(SourceSlice {
                scope,
                amount: item.amount,
                requests: item.requests,
                measurement: item.measurement,
            });
        }
        if groups.is_empty() {
            return refused();
        }
        let recorded = AccountUsageLedger::update_locked(&self.path, now, |ledger| {
            let mut staged = ledger.clone();
            let mut accepted = 0;
            for ((.., unit, source), slices) in &groups {
                if !staged.record_attributed_slices(*unit, source, slices, now) {
                    return 0;
                }
                accepted += slices.len();
            }
            if let Some((provider, account, incarnation, reservation_id)) = release {
                staged.release(provider, account, incarnation, reservation_id);
            }
            *ledger = staged;
            accepted
        })?;
        if recorded == 0 {
            return refused();
        }
        Ok(recorded)
    }

    /// Drop every entry of one account incarnation (account removal); every
    /// incarnation of the account when `account_incarnation` is `None`.
    pub fn invalidate_account(
        &self,
        provider_id: &str,
        account_id: &str,
        account_incarnation: Option<&str>,
        now_unix: i64,
    ) -> Result<()> {
        let now = Self::now(now_unix)?;
        AccountUsageLedger::update_locked(&self.path, now, |ledger| {
            ledger.invalidate_account(provider_id, account_id, account_incarnation);
        })
    }

    /// Hold `amount` against every window without a ceiling. Returns the holds
    /// recorded; windows with unsafe identifiers refuse the whole request.
    pub fn reserve(
        &self,
        windows: &[WindowRef<'_>],
        unit: UsageUnit,
        reservation_id: &str,
        amount: f64,
        now_unix: i64,
        ttl_secs: i64,
    ) -> Result<usize> {
        let items: Vec<(&WindowRef<'_>, Option<f64>)> =
            windows.iter().map(|window| (window, None)).collect();
        Ok(
            match self.reserve_checked(&items, unit, reservation_id, amount, now_unix, ttl_secs)? {
                ReserveDecision::Reserved(count) => count,
                ReserveDecision::Refused { .. } | ReserveDecision::Invalid => 0,
            },
        )
    }

    /// Atomically hold `amount` against every window, checking each window's
    /// consumption plus every concurrent active hold plus this hold against its
    /// ceiling under the file lock. Either every window is held or none is.
    pub fn reserve_checked(
        &self,
        windows: &[(&WindowRef<'_>, Option<f64>)],
        unit: UsageUnit,
        reservation_id: &str,
        amount: f64,
        now_unix: i64,
        ttl_secs: i64,
    ) -> Result<ReserveDecision> {
        let now = Self::now(now_unix)?;
        let mut scopes = Vec::with_capacity(windows.len());
        for (window, ceiling) in windows {
            match window.scope() {
                Some(scope) if self.registered(window) => scopes.push((scope, *ceiling)),
                _ => return Ok(ReserveDecision::Invalid),
            }
        }
        let count = scopes.len();
        AccountUsageLedger::update_locked(&self.path, now, |ledger| {
            match ledger.reserve_checked(
                &scopes,
                unit,
                reservation_id,
                amount,
                now,
                Duration::seconds(ttl_secs),
            ) {
                ReserveOutcome::Reserved => Ok(ReserveDecision::Reserved(count)),
                ReserveOutcome::Refused { projected, ceiling } => {
                    Ok(ReserveDecision::Refused { projected, ceiling })
                }
                ReserveOutcome::Invalid => Ok(ReserveDecision::Invalid),
                // Never `Ok`: the caller must not treat a refused hold as taken.
                ReserveOutcome::Full => Err(usage_error(
                    "the active reservation capacity is reached; no unexpired hold was evicted",
                )),
            }
        })?
    }

    /// Replace the holds of `reservation_id` by the observed `actual`. An
    /// expired hold is still found, a vanished hold still records the actual in
    /// every admitted window, and a window that reset in the meantime charges
    /// the window active at settlement.
    #[allow(clippy::too_many_arguments)]
    pub fn settle(
        &self,
        windows: &[WindowRef<'_>],
        unit: UsageUnit,
        reservation_id: &str,
        actual: f64,
        requests: u64,
        measurement: Measurement,
        now_unix: i64,
    ) -> Result<SettleOutcome> {
        let now = Self::now(now_unix)?;
        let scopes: Vec<WindowScope> = windows.iter().filter_map(WindowRef::scope).collect();
        if scopes.len() != windows.len() || !windows.iter().all(|window| self.registered(window)) {
            return Ok(SettleOutcome::default());
        }
        AccountUsageLedger::update_locked_for_settlement(&self.path, now, |ledger| {
            ledger.settle(
                &scopes,
                unit,
                reservation_id,
                actual,
                requests,
                measurement,
                now,
            )
        })
    }

    /// Release holds without charging consumption.
    pub fn release(
        &self,
        provider_id: &str,
        account_id: &str,
        account_incarnation: &str,
        reservation_id: &str,
        now_unix: i64,
    ) -> Result<usize> {
        let now = Self::now(now_unix)?;
        AccountUsageLedger::update_locked(&self.path, now, |ledger| {
            ledger.release(provider_id, account_id, account_incarnation, reservation_id)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_receipt_ceiling_fails_closed_instead_of_forgetting() {
        let mut entry = ConsumptionEntry::new(OffsetDateTime::UNIX_EPOCH);
        for index in 0..MAX_COMPACTED_RECEIPTS {
            assert!(entry.remember_compacted(&opaque_settlement(&format!("adm-{index}"))));
        }
        let first = opaque_settlement("adm-0");
        assert!(entry.remember_compacted(&first), "a known receipt is kept");
        let extra = opaque_settlement("adm-extra");
        assert!(!entry.remember_compacted(&extra), "no room: refused");
        assert!(entry.has_compacted(&first), "no older receipt was dropped");
        assert!(!entry.has_compacted(&extra));
        assert_eq!(entry.compacted.len(), MAX_COMPACTED_RECEIPTS);
    }

    fn tokens_scope(label: &str, resets: Option<OffsetDateTime>) -> WindowScope {
        WindowScope::new(
            "codex-cli",
            "acct-1",
            "0123456789abcdef0123456789abcdef",
            Some(label),
            resets.map(stamp).as_deref(),
        )
        .expect("scope")
    }

    #[test]
    fn unbounded_entitlement_consumption_never_goes_stale_or_is_pruned() {
        let start = OffsetDateTime::UNIX_EPOCH + Duration::days(20_000);
        let window = tokens_scope(UNBOUNDED_ENTITLEMENT_LABEL, None);
        let mut ledger = AccountUsageLedger::new();
        assert!(ledger.record_attributed(
            &window,
            UsageUnit::Tokens,
            "ws-0123456789abcdef",
            90.0,
            1,
            Measurement::Observed,
            start,
        ));
        let later = start + Duration::hours(48);
        assert_eq!(
            ledger.window_consumed(&window, UsageUnit::Tokens, later),
            90.0
        );
        ledger.prune(later);
        assert_eq!(ledger.consumption_count(), 1, "the row is never pruned");
        let refused = ledger.reserve_checked(
            &[(window.clone(), Some(100.0))],
            UsageUnit::Tokens,
            "res-1",
            20.0,
            later,
            Duration::hours(1),
        );
        assert!(matches!(refused, ReserveOutcome::Refused { .. }));
        // An unlabeled window without a reset still goes stale after 24 hours.
        let other = tokens_scope("rolling-5h", None);
        assert!(ledger.record_attributed(
            &other,
            UsageUnit::Tokens,
            "ws-0123456789abcdef",
            5.0,
            1,
            Measurement::Observed,
            start,
        ));
        assert_eq!(
            ledger.window_consumed(&other, UsageUnit::Tokens, later),
            0.0
        );
    }

    #[test]
    fn a_replayed_receipt_never_recharges_after_its_row_was_pruned() {
        let start = OffsetDateTime::UNIX_EPOCH + Duration::days(20_000);
        let window = tokens_scope("rolling-5h", Some(start + Duration::hours(1)));
        let mut ledger = AccountUsageLedger::new();
        assert!(ledger.reserve(
            &window,
            UsageUnit::Tokens,
            "res-1",
            40.0,
            start,
            Duration::hours(2)
        ));
        let settled_at = start + Duration::minutes(10);
        let outcome = ledger.settle(
            std::slice::from_ref(&window),
            UsageUnit::Tokens,
            "res-1",
            35.0,
            1,
            Measurement::Observed,
            settled_at,
        );
        assert_eq!(outcome.charged(), 1);
        assert_eq!(
            ledger.window_consumed(&window, UsageUnit::Tokens, settled_at),
            35.0
        );
        assert_eq!(ledger.settled_receipt_count(), 1);

        // Long after the window elapsed the row is pruned away; the receipt is
        // remembered and survives a persistence round trip.
        let later = start + HISTORY_RETENTION + Duration::days(2);
        ledger.prune(later);
        assert_eq!(ledger.consumption_count(), 0, "the expired row is gone");
        assert_eq!(ledger.settled_receipt_count(), 1, "the receipt outlives it");
        let bytes = ledger.encode(later).expect("encode");
        let mut reloaded = AccountUsageLedger::decode(&bytes, later).expect("decode");
        assert_eq!(reloaded.settled_receipt_count(), 1);

        // Replaying the same receipt neither recharges a new window nor creates a row.
        let successor = window.successor_at(later);
        for ledger in [&mut ledger, &mut reloaded] {
            let replay = ledger.settle(
                std::slice::from_ref(&window),
                UsageUnit::Tokens,
                "res-1",
                35.0,
                1,
                Measurement::Observed,
                later,
            );
            assert!(replay.charged() <= 1);
            assert_eq!(
                ledger.window_consumed(&successor, UsageUnit::Tokens, later),
                0.0
            );
            assert_eq!(ledger.consumption_count(), 0, "no recharge in a new window");
            assert_eq!(ledger.settled_receipt_count(), 1);
        }

        // A different reservation is still charged normally.
        let fresh = reloaded.settle(
            std::slice::from_ref(&window),
            UsageUnit::Tokens,
            "res-2",
            7.0,
            1,
            Measurement::Observed,
            later,
        );
        assert_eq!(fresh.charged(), 1);
        assert_eq!(
            reloaded.window_consumed(&successor, UsageUnit::Tokens, later),
            7.0
        );
        assert_eq!(reloaded.settled_receipt_count(), 2);
    }

    #[test]
    fn the_settled_receipt_ceiling_fails_closed_instead_of_forgetting() {
        let start = OffsetDateTime::UNIX_EPOCH + Duration::days(20_000);
        let window = tokens_scope("rolling-5h", Some(start + Duration::hours(1)));
        let mut ledger = AccountUsageLedger::new();
        let family = WindowScope {
            window_resets_at: None,
            ..window.clone()
        };
        for index in 0..MAX_SETTLED_RECEIPTS {
            ledger.settled_receipts.insert((
                family.clone(),
                UsageUnit::Tokens,
                opaque_settlement(&format!("old-{index}")),
            ));
        }
        let outcome = ledger.settle(
            std::slice::from_ref(&window),
            UsageUnit::Tokens,
            "new-res",
            5.0,
            1,
            Measurement::Observed,
            start,
        );
        assert_eq!(
            outcome.charged(),
            0,
            "a new settlement is refused at the ceiling"
        );
        assert_eq!(ledger.consumption_count(), 0);
        assert_eq!(ledger.settled_receipt_count(), MAX_SETTLED_RECEIPTS);
        // No older receipt was forgotten to make room.
        assert!(ledger.settled_receipts.contains(&(
            family,
            UsageUnit::Tokens,
            opaque_settlement("old-0")
        )));
    }

    #[test]
    fn a_full_ledger_refuses_the_settlement_with_an_error_and_keeps_the_hold() {
        use crate::account_authority::StoredAccountRegistry;
        use crate::model::{AuthKind, StoredAccountMaterial};

        let dir = tempfile::tempdir().expect("temp");
        let inc = StoredAccountRegistry::new(crate::paths::stored_accounts_path(dir.path()))
            .enroll_complete_under_lock(
                "codex-cli",
                "acct-1",
                AuthKind::OAuth,
                StoredAccountMaterial::VendorHome,
                |_| Ok(Some("acct-1".to_owned())),
            )
            .expect("enroll")
            .expect("incarnation");
        let recorder = UsageRecorder::new(dir.path());
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let window = WindowRef {
            provider_id: "codex-cli",
            account_id: "acct-1",
            account_incarnation: &inc,
            window_label: "rolling-5h",
            resets_at_unix: Some(now + 3_600),
        };
        assert_eq!(
            recorder
                .reserve(
                    std::slice::from_ref(&window),
                    UsageUnit::Tokens,
                    "res-1",
                    40.0,
                    now,
                    3_600
                )
                .expect("reserve"),
            1
        );
        // Fill the ledger with active rows of other windows up to the ceiling.
        let at = UsageRecorder::now(now).expect("now");
        let path = crate::paths::account_usage_path(dir.path());
        let mut ledger = AccountUsageLedger::load(&path, at).expect("load");
        for index in 0..MAX_ACTIVE_USAGE_ENTRIES {
            let scope = WindowScope::new(
                "codex-cli",
                "acct-1",
                &inc,
                Some(&format!("fill-{index}")),
                Some(&stamp(at + Duration::days(3))),
            )
            .expect("scope");
            let mut entry = ConsumptionEntry::new(at);
            entry.contributions.insert(
                opaque_attribution("filler"),
                Contribution {
                    amount: 1.0,
                    requests: 1,
                    estimated: false,
                    observed_at: at,
                },
            );
            ledger.consumption.insert((scope, UsageUnit::Tokens), entry);
        }
        ledger.save_inner(&path, at, false).expect("save");
        let refused = recorder.record_batch(
            &[AttributedContribution {
                window: window.clone(),
                unit: UsageUnit::Tokens,
                source: "ws-a",
                amount: 35.0,
                requests: 1,
                measurement: Measurement::Observed,
            }],
            Some(("codex-cli", "acct-1", &inc, "res-1")),
            now + 5,
        );
        assert!(refused.is_err(), "a full ledger is a failure, not Ok(0)");
        let kept = AccountUsageLedger::load(&path, at).expect("reload");
        assert_eq!(kept.reservation_count(), 1, "the hold is kept");
        assert_eq!(kept.consumption_count(), MAX_ACTIVE_USAGE_ENTRIES);
    }
}
