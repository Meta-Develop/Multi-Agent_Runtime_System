//! Disposable in-memory quota observation cache and HTTP rate-limit header parser (FR-5).
//!
//! Captures verified vendor rate-limit headers from live relay traffic (`QuotaSource::Header`)
//! and merges them with direct provider adapter observations without ever fabricating numbers.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::{Deref, DerefMut};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

use axum::http::{HeaderMap, StatusCode};
use time::format_description::well_known::Rfc3339;
use time::{Duration as TimeDuration, OffsetDateTime};

use crate::account_authority::lock::RegistryFileLock;
use crate::error::{Error, Result};
use crate::fsx;
use crate::model::{QuotaSnapshot, QuotaSource};
use crate::paths;
use crate::reset_override::ResetOverrideStore;
use crate::usage_ledger::{BurnVelocityTracker, LearnedBurnRate, ThrottleObservation, UsageLedger};

const MAX_CACHED_ENTRIES: usize = 512;
/// Upper bound on remembered invalidations; the oldest is forgotten first.
const MAX_INVALIDATION_MARKERS: usize = 1024;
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

/// Selected-account credential commit request executed atomically alongside
/// unselected revalidation and IPC snapshot reads under the cache lock.
pub struct SelectedCredentialCommit<'a> {
    pub account_id: &'a str,
    pub account_incarnation: &'a str,
    pub expected_fingerprint: [u8; 32],
    pub snapshots: Vec<QuotaSnapshot>,
}

/// Outcome of an atomic credential-bound observation commit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifiedCredentialCommit {
    /// Backing credential still matched the verified fingerprint; fingerprint
    /// reconciliation and snapshot insertion committed atomically.
    Recorded,
    /// Backing credential changed between probing and commit; predecessor
    /// snapshots were evicted, the new fingerprint was recorded, and stale
    /// snapshots were rejected.
    StaleCredential,
    /// Backing credential vanished or became invalid between probing and
    /// commit; all cached entries and throttles for this incarnation were evicted.
    Invalidated,
}

#[derive(Debug, Default)]
struct CacheState {
    entries: BTreeMap<CacheKey, QuotaSnapshot>,
    throttles: BTreeMap<ThrottleKey, ThrottleObservation>,
    burn_velocity: BurnVelocityTracker,
    credential_fingerprints: BTreeMap<CredentialFingerprintKey, [u8; 32]>,
    /// Last ledger bytes written through, so unchanged state is not rewritten.
    last_persisted: Option<Vec<u8>>,
    /// Durable (incarnation-bound) view this process last loaded or wrote. It is
    /// the common ancestor of the three-way merge with the on-disk document:
    /// what this process removed since is told apart from what another process
    /// added.
    base_entries: BTreeMap<CacheKey, QuotaSnapshot>,
    base_throttles: BTreeMap<ThrottleKey, ThrottleObservation>,
    /// Dispatch instant of the request behind each incarnation-bound cooldown,
    /// when known. It is persisted with the cooldown so a process that merges
    /// the ledger can discard one observed through a predecessor credential.
    throttle_dispatched: BTreeMap<ThrottleKey, OffsetDateTime>,
    /// When this process invalidated each `(provider, account, incarnation)`.
    /// The three-way merge never re-imports an on-disk observation captured at
    /// or before that instant: another process (a relay) may have written the
    /// predecessor credential's observation after this process loaded the ledger
    /// and before it invalidated, and the base alone cannot tell it from a new
    /// one.
    invalidated_at: BTreeMap<ThrottleKey, OffsetDateTime>,
    /// When this process last evicted only the snapshots of each incarnation
    /// (malformed rate-limit headers). The merge never re-imports an on-disk
    /// snapshot captured at or before that instant, so a stale observation
    /// another process wrote after this one loaded the ledger cannot resurface.
    /// Deliberately separate from `invalidated_at`: cooldowns, including the
    /// one carried by the response that triggered the eviction, stay valid.
    snapshots_cleared_at: BTreeMap<ThrottleKey, OffsetDateTime>,
    /// Incarnations whose on-disk cooldowns must be discarded by the next
    /// successful write-through. A cooldown carries no capture time, so every
    /// one on disk when the invalidation is first persisted predates it; the
    /// marker is dropped once that write lands.
    discard_disk_throttles: BTreeSet<ThrottleKey>,
    /// Identity (modified time, length, inode) of the ledger file this process
    /// last loaded or wrote. A different stamp means another process changed
    /// the ledger, which readers reload before routing.
    ledger_stamp: Option<LedgerStamp>,
}

/// Cheap change detector of the ledger file.
#[derive(Debug, Clone, PartialEq, Eq)]
struct LedgerStamp {
    modified: Option<std::time::SystemTime>,
    len: u64,
    inode: Option<u64>,
}

fn ledger_stamp(path: &Path) -> Option<LedgerStamp> {
    let metadata = std::fs::metadata(path).ok()?;
    #[cfg(unix)]
    let inode = {
        use std::os::unix::fs::MetadataExt;
        Some(metadata.ino())
    };
    #[cfg(not(unix))]
    let inode = None;
    Some(LedgerStamp {
        modified: metadata.modified().ok(),
        len: metadata.len(),
        inode,
    })
}

/// Reload the ledger into `state` when its file changed since this process
/// last loaded or wrote it, so a reader never routes on a snapshot another
/// process already invalidated or evicted.
fn refresh_from_disk_locked(state: &mut CacheState, path: &Path) {
    let stamp = ledger_stamp(path);
    if stamp == state.ledger_stamp {
        return;
    }
    if let Ok(disk) = UsageLedger::load(path, OffsetDateTime::now_utc()) {
        absorb_disk_invalidations(state, &disk);
        merge_disk_into_state(state, &disk);
    }
    state.ledger_stamp = stamp;
}

/// Remember that `(provider, account, incarnation)` was invalidated now.
/// `discard_throttles` also marks its on-disk cooldowns for the next write.
fn note_invalidation_locked(
    state: &mut CacheState,
    provider_id: &str,
    account_id: &str,
    incarnation: Option<&str>,
    discard_throttles: bool,
) {
    let Some(incarnation) = incarnation else {
        return;
    };
    let key = (
        provider_id.to_owned(),
        account_id.to_owned(),
        Some(incarnation.to_owned()),
    );
    let now = OffsetDateTime::now_utc();
    let marked = state
        .invalidated_at
        .get(&key)
        .map_or(now, |earlier| (*earlier).max(now));
    state.invalidated_at.insert(key.clone(), marked);
    while state.invalidated_at.len() > MAX_INVALIDATION_MARKERS {
        let oldest = state
            .invalidated_at
            .iter()
            .min_by_key(|(_, at)| **at)
            .map(|(key, _)| key.clone());
        match oldest {
            Some(oldest) => {
                state.invalidated_at.remove(&oldest);
            }
            None => break,
        }
    }
    if discard_throttles {
        state.discard_disk_throttles.insert(key);
    }
}

/// Whether an on-disk `snapshot` of `key` was captured at or before this
/// process invalidated that incarnation (so it must not be re-imported).
fn captured_before_invalidation(
    state: &CacheState,
    key: &CacheKey,
    snapshot: &QuotaSnapshot,
) -> bool {
    let Some(incarnation) = &key.account_incarnation else {
        return false;
    };
    let Some(invalidated_at) = state.invalidated_at.get(&(
        key.provider_id.clone(),
        key.account_id.clone(),
        Some(incarnation.clone()),
    )) else {
        return false;
    };
    // An unparsable capture time proves nothing about being newer: discard.
    OffsetDateTime::parse(&snapshot.captured_at, &Rfc3339)
        .map(|captured| captured <= *invalidated_at)
        .unwrap_or(true)
}

/// Whether an on-disk `snapshot` of `key` was captured at or before this
/// process last evicted that incarnation's snapshots only (see
/// `CacheState::snapshots_cleared_at`), so it must not be re-imported.
fn captured_before_snapshot_clear(
    state: &CacheState,
    key: &CacheKey,
    snapshot: &QuotaSnapshot,
) -> bool {
    let Some(cleared_at) = state.snapshots_cleared_at.get(&(
        key.provider_id.clone(),
        key.account_id.clone(),
        key.account_incarnation.clone(),
    )) else {
        return false;
    };
    // An unparsable capture time proves nothing about being newer: discard.
    OffsetDateTime::parse(&snapshot.captured_at, &Rfc3339)
        .map(|captured| captured <= *cleared_at)
        .unwrap_or(true)
}

/// Whether a request dispatched at `dispatched_at` for `(provider, account,
/// incarnation)` was already in flight when this process invalidated that
/// incarnation. Such a request used the predecessor credential, so nothing it
/// observes may be stored under the replacement, however late it completes.
fn dispatched_before_invalidation(
    state: &CacheState,
    provider_id: &str,
    account_id: &str,
    incarnation: Option<&str>,
    dispatched_at: OffsetDateTime,
) -> bool {
    let Some(incarnation) = incarnation else {
        return false;
    };
    state
        .invalidated_at
        .get(&(
            provider_id.to_owned(),
            account_id.to_owned(),
            Some(incarnation.to_owned()),
        ))
        .is_some_and(|invalidated_at| dispatched_at <= *invalidated_at)
}

/// Whether a request dispatched at `dispatched_at` was already in flight when
/// this process last evicted that incarnation's snapshots only, so the
/// snapshots it observed must not be stored (cooldowns are unaffected).
fn dispatched_before_snapshot_clear(
    state: &CacheState,
    provider_id: &str,
    account_id: &str,
    incarnation: Option<&str>,
    dispatched_at: OffsetDateTime,
) -> bool {
    state
        .snapshots_cleared_at
        .get(&(
            provider_id.to_owned(),
            account_id.to_owned(),
            incarnation.map(str::to_owned),
        ))
        .is_some_and(|cleared_at| dispatched_at <= *cleared_at)
}

/// Process-local, secret-free cache of observed quota snapshots and explicit
/// upstream HTTP 429 `Retry-After` cooldown deadlines.
///
/// [`ObservedQuotaCache::new`] is disposable and purely in-memory.
/// [`ObservedQuotaCache::with_persistence`] additionally writes registered
/// (incarnation-bound) observations through to a secret-free usage ledger and
/// reloads them on startup. Credential fingerprints are never persisted, so a
/// reloaded entry is dropped by the first fingerprint reconciliation of its
/// incarnation, exactly like any other unproven observation.
#[derive(Debug, Default)]
pub struct ObservedQuotaCache {
    state: Mutex<CacheState>,
    persist_path: Option<PathBuf>,
    reset_overrides_dir: Option<PathBuf>,
}

/// Mutable cache lock that writes the usage ledger through when released.
struct PersistingLock<'a> {
    guard: MutexGuard<'a, CacheState>,
    path: Option<&'a Path>,
}

impl Deref for PersistingLock<'_> {
    type Target = CacheState;
    fn deref(&self) -> &CacheState {
        &self.guard
    }
}

impl DerefMut for PersistingLock<'_> {
    fn deref_mut(&mut self) -> &mut CacheState {
        &mut self.guard
    }
}

impl Drop for PersistingLock<'_> {
    fn drop(&mut self) {
        if let Some(path) = self.path {
            persist_state(&mut self.guard, path);
        }
    }
}

/// Cache key of a durable snapshot of `provider_id`.
fn cache_key_of(provider_id: &str, snapshot: &QuotaSnapshot) -> CacheKey {
    CacheKey {
        provider_id: provider_id.to_owned(),
        account_id: snapshot.account_id.clone(),
        account_incarnation: snapshot.account_incarnation.clone(),
        model: snapshot.model.clone(),
        window_label: snapshot.window_label.clone(),
    }
}

/// The incarnation-bound subset of `state`: exactly what the ledger persists.
fn durable_view(
    state: &CacheState,
) -> (
    BTreeMap<CacheKey, QuotaSnapshot>,
    BTreeMap<ThrottleKey, ThrottleObservation>,
) {
    (
        state
            .entries
            .iter()
            .filter(|(key, _)| key.account_incarnation.is_some())
            .map(|(key, snapshot)| (key.clone(), snapshot.clone()))
            .collect(),
        state
            .throttles
            .iter()
            .filter(|((_, _, incarnation), _)| incarnation.is_some())
            .map(|(key, observation)| (key.clone(), *observation))
            .collect(),
    )
}

/// Adopt the invalidation watermarks another process persisted (the latest per
/// incarnation wins) and drop what this process holds from before them: a
/// snapshot captured, or a cooldown whose request was dispatched, at or before
/// the watermark was observed through the predecessor credential, however late
/// this process learned of the invalidation.
fn absorb_disk_invalidations(state: &mut CacheState, disk: &UsageLedger) {
    for (provider, account, incarnation, at) in disk.invalidations() {
        let key = (
            provider.to_owned(),
            account.to_owned(),
            Some(incarnation.to_owned()),
        );
        let marked = state.invalidated_at.entry(key).or_insert(at);
        if *marked < at {
            *marked = at;
        }
    }
    for (provider, account, incarnation, at) in disk.snapshots_cleared() {
        let key = (
            provider.to_owned(),
            account.to_owned(),
            Some(incarnation.to_owned()),
        );
        let marked = state.snapshots_cleared_at.entry(key).or_insert(at);
        if *marked < at {
            *marked = at;
        }
    }
    let cleared_entries: Vec<CacheKey> = state
        .entries
        .iter()
        .filter(|(key, snapshot)| captured_before_snapshot_clear(state, key, snapshot))
        .map(|(key, _)| key.clone())
        .collect();
    for key in cleared_entries {
        state.entries.remove(&key);
    }
    while state.invalidated_at.len() > MAX_INVALIDATION_MARKERS {
        let oldest = state
            .invalidated_at
            .iter()
            .min_by_key(|(_, at)| **at)
            .map(|(key, _)| key.clone());
        match oldest {
            Some(oldest) => {
                state.invalidated_at.remove(&oldest);
            }
            None => break,
        }
    }
    let stale_entries: Vec<CacheKey> = state
        .entries
        .iter()
        .filter(|(key, snapshot)| captured_before_invalidation(state, key, snapshot))
        .map(|(key, _)| key.clone())
        .collect();
    for key in stale_entries {
        state.entries.remove(&key);
    }
    let stale_throttles: Vec<ThrottleKey> = state
        .throttle_dispatched
        .iter()
        .filter(|(key, dispatched_at)| {
            dispatched_before_invalidation(state, &key.0, &key.1, key.2.as_deref(), **dispatched_at)
        })
        .map(|(key, _)| key.clone())
        .collect();
    for key in stale_throttles {
        state.throttles.remove(&key);
        state.throttle_dispatched.remove(&key);
    }
}

/// Three-way merge of the on-disk ledger (`theirs`, written by another process)
/// into this process's state (`ours`) against the view this process last
/// loaded or wrote (the base). A key only on one side is kept unless that side
/// is the stale one: ours-only and unchanged since the base means another
/// process removed it; theirs-only and equal to the base means this process
/// removed it. A key on both sides keeps the freshest observation.
fn merge_disk_into_state(state: &mut CacheState, disk: &UsageLedger) {
    let theirs: BTreeMap<CacheKey, QuotaSnapshot> = disk
        .snapshots()
        .map(|(provider, snapshot)| (cache_key_of(provider, snapshot), snapshot.clone()))
        .collect();
    let keys: BTreeSet<CacheKey> = theirs
        .keys()
        .cloned()
        .chain(
            state
                .entries
                .keys()
                .filter(|key| key.account_incarnation.is_some())
                .cloned(),
        )
        .collect();
    for key in keys {
        // An observation another process captured before this process
        // invalidated the incarnation belongs to the predecessor credential:
        // it is never imported, whatever the base says.
        let theirs_entry = theirs.get(&key).filter(|snapshot| {
            !captured_before_invalidation(state, &key, snapshot)
                && !captured_before_snapshot_clear(state, &key, snapshot)
        });
        match (state.entries.get(&key), theirs_entry) {
            (Some(ours), Some(theirs)) => {
                if should_replace_snapshot(theirs, ours) {
                    state.entries.insert(key, theirs.clone());
                }
            }
            (Some(ours), None) => {
                // Only a key the other process still holds (and this process has
                // not changed) was removed by it; a discarded predecessor
                // observation never counts as a removal of ours.
                if !theirs.contains_key(&key) && state.base_entries.get(&key) == Some(ours) {
                    state.entries.remove(&key);
                }
            }
            (None, Some(theirs)) => {
                if state.base_entries.get(&key) != Some(theirs) {
                    state.entries.insert(key, theirs.clone());
                }
            }
            (None, None) => {}
        }
    }
    while state.entries.len() > MAX_CACHED_ENTRIES {
        match oldest_entry_key(&state.entries) {
            Some(oldest) => {
                state.entries.remove(&oldest);
            }
            None => break,
        }
    }

    let theirs: BTreeMap<ThrottleKey, ThrottleObservation> = disk
        .throttle_observations()
        .map(|(provider, account, incarnation, observation)| {
            (
                (
                    provider.to_owned(),
                    account.to_owned(),
                    Some(incarnation.to_owned()),
                ),
                observation,
            )
        })
        .collect();
    let disk_dispatched: BTreeMap<ThrottleKey, OffsetDateTime> = theirs
        .keys()
        .filter_map(|key| {
            let incarnation = key.2.as_deref()?;
            disk.throttle_dispatched_at(&key.0, &key.1, incarnation)
                .map(|at| (key.clone(), at))
        })
        .collect();
    let keys: BTreeSet<ThrottleKey> = theirs
        .keys()
        .cloned()
        .chain(
            state
                .throttles
                .keys()
                .filter(|(_, _, incarnation)| incarnation.is_some())
                .cloned(),
        )
        .collect();
    for key in keys {
        // Cooldowns carry no capture time: after an invalidation, every one the
        // disk holds when it is first written through predates it.
        let discarded = state.discard_disk_throttles.contains(&key);
        // A cooldown whose request was dispatched at or before this process
        // invalidated the incarnation was observed through the predecessor
        // credential: never import it.
        let predecessor_cooldown = match (&key.2, disk_dispatched.get(&key)) {
            (Some(_), Some(dispatched_at)) => dispatched_before_invalidation(
                state,
                &key.0,
                &key.1,
                key.2.as_deref(),
                *dispatched_at,
            ),
            _ => false,
        };
        match (
            state.throttles.get(&key).copied(),
            theirs
                .get(&key)
                .copied()
                .filter(|_| !discarded && !predecessor_cooldown),
        ) {
            (Some(ours), Some(theirs)) => {
                // A later deadline wins; copies of the same deadline keep the
                // earliest known observation time.
                let mut merged = ours;
                merged.extend(theirs);
                if merged != ours {
                    state.throttles.insert(key.clone(), merged);
                }
                if theirs.until > ours.until {
                    if let Some(dispatched_at) = disk_dispatched.get(&key) {
                        state.throttle_dispatched.insert(key, *dispatched_at);
                    }
                }
            }
            (Some(ours), None) => {
                if !discarded
                    && !theirs.contains_key(&key)
                    && state.base_throttles.get(&key) == Some(&ours)
                {
                    state.throttles.remove(&key);
                }
            }
            (None, Some(theirs)) => {
                if state.base_throttles.get(&key) != Some(&theirs) {
                    state.throttles.insert(key.clone(), theirs);
                    if let Some(dispatched_at) = disk_dispatched.get(&key) {
                        state.throttle_dispatched.insert(key, *dispatched_at);
                    }
                }
            }
            (None, None) => {}
        }
    }
}

/// Best-effort write-through; a failed write never affects live routing.
///
/// Another process (the CLI or the Desktop relay) may have written the same
/// ledger since this process loaded it, so the write is a locked
/// reload-merge-write: it takes the ledger's file lock, reloads the latest
/// on-disk document, merges it into this state (freshest observation per key,
/// keys that only the other process holds are preserved) and only then replaces
/// the file atomically. Without the lock, nothing is written: a writer that
/// cannot exclude others must not clobber them.
fn persist_state(state: &mut CacheState, path: &Path) {
    // Best effort: a failed write never affects live routing.
    let _ = persist_state_checked(state, path);
}

fn ledger_write_error(path: &Path, what: &str, error: impl std::fmt::Display) -> Error {
    Error::ConfigWrite {
        provider: "usage-ledger".to_owned(),
        reason: format!("{what} `{}`: {error}", path.display()),
    }
}

/// [`persist_state`] that reports a lock or write failure, so an invalidation
/// watermark that must be durable is never silently dropped.
fn persist_state_checked(state: &mut CacheState, path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        fsx::create_dir_all_private(parent)?;
    }
    let _lock = RegistryFileLock::acquire(path)
        .map_err(|error| ledger_write_error(path, "cannot lock", error))?;
    let now = OffsetDateTime::now_utc();
    // A missing file is an empty ledger; an unreadable or tampered one is
    // replaced by this process's own state, as before.
    if let Ok(disk) = UsageLedger::load(path, now) {
        absorb_disk_invalidations(state, &disk);
        merge_disk_into_state(state, &disk);
    }
    let mut ledger = UsageLedger::new();
    ledger.burn_velocity = state.burn_velocity.clone();
    for (key, snapshot) in &state.entries {
        if key.account_incarnation.is_some() {
            ledger.insert_snapshot(&key.provider_id, snapshot.clone(), false);
        }
    }
    for ((provider, account, incarnation), observation) in &state.throttles {
        if let Some(incarnation) = incarnation {
            ledger.insert_throttle_dispatched(
                provider,
                account,
                incarnation,
                *observation,
                state
                    .throttle_dispatched
                    .get(&(provider.clone(), account.clone(), Some(incarnation.clone())))
                    .copied(),
            );
        }
    }
    // The invalidation watermarks are written under the same lock as the
    // cleaned entries, so no reader ever sees a pre-invalidation observation
    // without the watermark that retires it. Recorded last: it also drops
    // anything at or before a watermark from the document being written.
    for ((provider, account, incarnation), at) in &state.invalidated_at {
        if let Some(incarnation) = incarnation {
            ledger.record_invalidation(provider, account, incarnation, *at);
        }
    }
    // Snapshot-only eviction watermarks are shared the same way, so a second
    // process cannot persist a snapshot captured before this eviction.
    for ((provider, account, incarnation), at) in &state.snapshots_cleared_at {
        if let Some(incarnation) = incarnation {
            ledger.record_snapshots_cleared(provider, account, incarnation, *at);
        }
    }
    let bytes = ledger
        .encode(now)
        .map_err(|error| ledger_write_error(path, "cannot encode", error))?;
    // Unchanged state is not rewritten, but "unchanged" is judged against the
    // document on disk: another process may have written entries this merge
    // dropped (a predecessor's observation), which must be replaced.
    if state.last_persisted.as_deref() == Some(bytes.as_slice())
        && std::fs::read(path).is_ok_and(|on_disk| on_disk == bytes)
    {
        let (entries, throttles) = durable_view(state);
        state.base_entries = entries;
        state.base_throttles = throttles;
        state.discard_disk_throttles.clear();
        state.ledger_stamp = ledger_stamp(path);
        return Ok(());
    }
    fsx::write_atomic(path, &bytes)?;
    state.last_persisted = Some(bytes);
    let (entries, throttles) = durable_view(state);
    state.base_entries = entries;
    state.base_throttles = throttles;
    // The discarded predecessor cooldowns are gone from disk now.
    state.discard_disk_throttles.clear();
    state.ledger_stamp = ledger_stamp(path);
    Ok(())
}

/// Evict the snapshots of one exact incarnation while preserving any active
/// HTTP 429 cooldown deadline.
fn evict_snapshots_only_locked(
    state: &mut CacheState,
    provider_id: &str,
    account_id: &str,
    incarnation: Option<&str>,
    cleared_at: Option<OffsetDateTime>,
) {
    state.entries.retain(|key, snapshot| {
        let same = key.provider_id == provider_id
            && key.account_id == account_id
            && key.account_incarnation.as_deref() == incarnation;
        // A dispatched eviction never removes a snapshot captured after it.
        !same
            || cleared_at.is_some_and(|cutoff| {
                OffsetDateTime::parse(&snapshot.captured_at, &Rfc3339)
                    .is_ok_and(|captured| captured > cutoff)
            })
    });
    // A dispatched eviction marks only what was observable at dispatch, so a
    // replacement snapshot written later by another process is never erased.
    let now = cleared_at.unwrap_or_else(OffsetDateTime::now_utc);
    let key = (
        provider_id.to_owned(),
        account_id.to_owned(),
        incarnation.map(str::to_owned),
    );
    let marked = state
        .snapshots_cleared_at
        .get(&key)
        .map_or(now, |earlier| (*earlier).max(now));
    state.snapshots_cleared_at.insert(key, marked);
    while state.snapshots_cleared_at.len() > MAX_INVALIDATION_MARKERS {
        let oldest = state
            .snapshots_cleared_at
            .iter()
            .min_by_key(|(_, at)| **at)
            .map(|(key, _)| key.clone());
        match oldest {
            Some(oldest) => {
                state.snapshots_cleared_at.remove(&oldest);
            }
            None => break,
        }
    }
    // Snapshots only: an active cooldown is deliberately preserved, and the
    // incarnation's invalidation marker is NOT advanced. Malformed headers say
    // nothing about the credential, so the cooldown of the very response that
    // carried them (dispatched before this instant) must still be recorded.
}

fn evict_incarnation_locked(
    state: &mut CacheState,
    provider_id: &str,
    account_id: &str,
    incarnation: Option<&str>,
    clear_fingerprint: bool,
) {
    state.entries.retain(|key, _| {
        !(key.provider_id == provider_id
            && key.account_id == account_id
            && key.account_incarnation.as_deref() == incarnation)
    });
    state
        .throttles
        .retain(|(provider, account, stored_inc), _| {
            !(provider == provider_id
                && account == account_id
                && stored_inc.as_deref() == incarnation)
        });
    state
        .throttle_dispatched
        .retain(|(provider, account, stored_inc), _| {
            !(provider == provider_id
                && account == account_id
                && stored_inc.as_deref() == incarnation)
        });
    note_invalidation_locked(state, provider_id, account_id, incarnation, true);
    if clear_fingerprint {
        if let Some(inc) = incarnation {
            state.credential_fingerprints.remove(&(
                provider_id.to_owned(),
                account_id.to_owned(),
                inc.to_owned(),
            ));
        }
    }
}

fn snapshots_for_provider_incarnations_for_ipc_locked(
    entries: &BTreeMap<CacheKey, QuotaSnapshot>,
    provider_id: &str,
    live_incarnations: &[(String, String)],
    now: OffsetDateTime,
) -> Vec<QuotaSnapshot> {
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
        .map(|(_, snapshot)| {
            let mut cloned = snapshot.clone();
            if cloned.account_incarnation.is_none() {
                cloned.account_id = opaque_ipc_relay_account_id(provider_id, &cloned.account_id);
            }
            cloned
        })
        .collect()
}

fn insert_snapshots_locked(
    state: &mut CacheState,
    provider_id: &str,
    incarnation: Option<String>,
    snapshots: impl IntoIterator<Item = QuotaSnapshot>,
) {
    let entries = &mut state.entries;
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
        let existing = entries.get(&key);
        if existing.is_some_and(|existing| !should_replace_snapshot(&snapshot, existing)) {
            continue;
        }
        let previous = entries
            .iter()
            .filter(|(key, _)| key.provider_id == provider_id)
            .map(|(_, snapshot)| snapshot);
        state
            .burn_velocity
            .observe(provider_id, &snapshot, previous);
        if existing.is_none() && entries.len() >= MAX_CACHED_ENTRIES {
            if let Some(oldest_key) = oldest_entry_key(entries) {
                entries.remove(&oldest_key);
            }
        }
        entries.insert(key, snapshot);
    }
}

fn invalidate_before_reset_locked(
    state: &mut CacheState,
    provider_id: &str,
    account_id: Option<&str>,
    reset_boundary: OffsetDateTime,
) -> bool {
    let count = state.entries.len() + state.throttles.len();
    let matches = |provider: &str, account: &str| {
        provider == provider_id && account_id.is_none_or(|id| id == account)
    };
    state.entries.retain(|key, snapshot| {
        !matches(&key.provider_id, &key.account_id)
            || !snapshot_precedes_reset(snapshot, reset_boundary)
    });
    state
        .throttles
        .retain(|(provider, account, _), observation| {
            !matches(provider, account) || !observation.precedes_reset(reset_boundary)
        });
    let throttles = &state.throttles;
    state
        .throttle_dispatched
        .retain(|key, _| throttles.contains_key(key));
    count != state.entries.len() + state.throttles.len()
}

impl ObservedQuotaCache {
    /// Disposable in-memory cache.
    pub fn new() -> Self {
        Self::default()
    }

    /// Cache backed by a durable secret-free usage ledger at `path`.
    ///
    /// Valid, non-expired incarnation-bound entries are loaded at startup; an
    /// unreadable or malformed ledger starts empty and is rewritten on the
    /// next change. Every later mutation writes through atomically.
    pub fn with_persistence(path: PathBuf) -> Self {
        let now = OffsetDateTime::now_utc();
        let mut state = CacheState::default();
        if let Ok(ledger) = UsageLedger::load(&path, now) {
            absorb_disk_invalidations(&mut state, &ledger);
            for (provider_id, snapshot) in ledger.snapshots() {
                let key = CacheKey {
                    provider_id: provider_id.to_owned(),
                    account_id: snapshot.account_id.clone(),
                    account_incarnation: snapshot.account_incarnation.clone(),
                    model: snapshot.model.clone(),
                    window_label: snapshot.window_label.clone(),
                };
                state.entries.insert(key, snapshot.clone());
            }
            for (provider, account, incarnation, observation) in ledger.throttle_observations() {
                state.throttles.insert(
                    (
                        provider.to_owned(),
                        account.to_owned(),
                        Some(incarnation.to_owned()),
                    ),
                    observation,
                );
            }
            state.burn_velocity = ledger.burn_velocity;
        }
        let (base_entries, base_throttles) = durable_view(&state);
        state.base_entries = base_entries;
        state.base_throttles = base_throttles;
        state.ledger_stamp = ledger_stamp(&path);
        Self {
            state: Mutex::new(state),
            persist_path: Some(path),
            reset_overrides_dir: None,
        }
    }

    /// Path to the backing usage ledger, if configured.
    pub fn persistence_path(&self) -> Option<&Path> {
        self.persist_path.as_deref()
    }

    pub(crate) fn reset_overrides_dir(&self) -> Option<&Path> {
        match self.persistence_path() {
            Some(path) => path.parent(),
            None => self.reset_overrides_dir.as_deref(),
        }
    }

    /// Read lock that first reloads the ledger when another process changed it.
    fn lock_reading(&self) -> Option<MutexGuard<'_, CacheState>> {
        let mut guard = self.state.lock().ok()?;
        if let Some(path) = self.persist_path.as_deref() {
            refresh_from_disk_locked(&mut guard, path);
        }
        Some(guard)
    }

    /// Mutating lock that writes the ledger through (when persistent) on release.
    fn lock_persisting(&self) -> Option<PersistingLock<'_>> {
        let guard = self.state.lock().ok()?;
        Some(PersistingLock {
            guard,
            path: self.persist_path.as_deref(),
        })
    }

    /// Evict entries, throttles and fingerprints of `provider_id` whose
    /// `(account_id, incarnation)` is not in `live`. Unbound (incarnation-less)
    /// entries are untouched.
    pub fn prune_stale_incarnations(&self, provider_id: &str, live: &[(String, String)]) {
        let Some(mut state) = self.lock_persisting() else {
            return;
        };
        let is_live = |provider: &str, account: &str, incarnation: Option<&str>| {
            provider != provider_id
                || incarnation.is_none_or(|incarnation| {
                    live.iter()
                        .any(|(id, live_inc)| id == account && live_inc == incarnation)
                })
        };
        state.entries.retain(|key, _| {
            is_live(
                &key.provider_id,
                &key.account_id,
                key.account_incarnation.as_deref(),
            )
        });
        state
            .throttles
            .retain(|(provider, account, incarnation), _| {
                is_live(provider, account, incarnation.as_deref())
            });
        state
            .throttle_dispatched
            .retain(|(provider, account, incarnation), _| {
                is_live(provider, account, incarnation.as_deref())
            });
        state
            .credential_fingerprints
            .retain(|(provider, account, incarnation), _| {
                is_live(provider, account, Some(incarnation))
            });
        state.burn_velocity.retain_incarnations(is_live);
    }

    /// Return the learned account rate, falling back to provider history.
    pub fn learned_burn_rate(
        &self,
        provider_id: &str,
        account_id: &str,
        window_label: Option<&str>,
    ) -> Option<LearnedBurnRate> {
        self.state.lock().ok()?.burn_velocity.learned_burn_rate(
            provider_id,
            account_id,
            window_label,
        )
    }

    /// Drop observations and cooldowns from before a reset and report whether any were removed.
    /// Pass `None` for `account_id` to invalidate the whole provider.
    pub fn invalidate_before_reset(
        &self,
        provider_id: &str,
        account_id: Option<&str>,
        reset_boundary: OffsetDateTime,
    ) -> bool {
        let Some(mut state) = self.lock_persisting() else {
            return false;
        };
        let changed =
            invalidate_before_reset_locked(&mut state, provider_id, account_id, reset_boundary);
        if !changed {
            state.path = None;
        }
        changed
    }

    /// Drop stale observations and cooldowns for all stored, passed resets.
    pub fn apply_reset_overrides(&self, overrides: &ResetOverrideStore, now: OffsetDateTime) {
        let mut passed = overrides.passed_overrides(now).peekable();
        if passed.peek().is_none() {
            return;
        }
        if let Some(mut state) = self.lock_persisting() {
            let mut changed = false;
            for (boundary, entry) in passed {
                changed |= invalidate_before_reset_locked(
                    &mut state,
                    &entry.provider_id,
                    entry.account_id.as_deref(),
                    boundary,
                );
            }
            if !changed {
                state.path = None;
            }
        }
    }

    /// Flush the current state to the ledger (no-op for an in-memory cache).
    pub fn flush(&self) {
        drop(self.lock_persisting());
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
        let Some(mut state) = self.lock_persisting() else {
            return;
        };
        insert_snapshots_locked(&mut state, provider_id, incarnation, snapshots);
    }

    /// [`Self::record_all_for_incarnation`] for snapshots observed on the
    /// response of a request dispatched at `dispatched_at`. A request that was
    /// already in flight when its incarnation was invalidated used the
    /// predecessor credential, so its snapshots are discarded however late the
    /// response arrives. Accepted snapshots are attributed to the dispatch
    /// instant (never later than their own capture time), so every process that
    /// merges the durable ledger applies the same rule.
    pub fn record_all_for_incarnation_dispatched(
        &self,
        provider_id: &str,
        account_incarnation: Option<&str>,
        dispatched_at: OffsetDateTime,
        snapshots: impl IntoIterator<Item = QuotaSnapshot>,
    ) {
        if provider_id.trim().is_empty() {
            return;
        }
        let incarnation = account_incarnation
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned);
        let Some(mut state) = self.lock_persisting() else {
            return;
        };
        let dispatched = dispatched_at.format(&Rfc3339).ok();
        let accepted = snapshots
            .into_iter()
            .filter(|snapshot| {
                !dispatched_before_invalidation(
                    &state,
                    provider_id,
                    &snapshot.account_id,
                    incarnation.as_deref(),
                    dispatched_at,
                ) && !dispatched_before_snapshot_clear(
                    &state,
                    provider_id,
                    &snapshot.account_id,
                    incarnation.as_deref(),
                    dispatched_at,
                )
            })
            .map(|mut snapshot| {
                let captured_later = OffsetDateTime::parse(&snapshot.captured_at, &Rfc3339)
                    .is_ok_and(|captured| captured > dispatched_at);
                if let (true, Some(dispatched)) = (captured_later, dispatched.as_ref()) {
                    snapshot.captured_at.clone_from(dispatched);
                }
                snapshot
            })
            .collect::<Vec<_>>();
        insert_snapshots_locked(&mut state, provider_id, incarnation, accepted);
    }

    /// Record validated snapshots for `(provider_id, account_id, account_incarnation)`
    /// only when the cache's currently reconciled credential fingerprint still equals
    /// `expected_fingerprint`, preventing concurrent refreshes from resurrecting
    /// predecessor observations after a credential rotation or invalidation.
    pub fn record_all_for_credential_fingerprint(
        &self,
        provider_id: &str,
        account_id: &str,
        account_incarnation: &str,
        expected_fingerprint: [u8; 32],
        snapshots: impl IntoIterator<Item = QuotaSnapshot>,
    ) -> bool {
        if provider_id.trim().is_empty()
            || account_id.trim().is_empty()
            || account_incarnation.trim().is_empty()
        {
            return false;
        }
        let Some(mut state) = self.lock_persisting() else {
            return false;
        };
        let key = (
            provider_id.to_owned(),
            account_id.to_owned(),
            account_incarnation.to_owned(),
        );
        if state.credential_fingerprints.get(&key) != Some(&expected_fingerprint) {
            return false;
        }
        let matching = snapshots
            .into_iter()
            .filter(|snapshot| snapshot.account_id == account_id);
        insert_snapshots_locked(
            &mut state,
            provider_id,
            Some(account_incarnation.to_owned()),
            matching,
        );
        true
    }

    /// Atomically re-verify the live backing credential fingerprint under the
    /// cache lock, reconcile fingerprint changes, and insert `snapshots` only if
    /// the live credential still matches `expected_fingerprint`.
    pub fn commit_verified_credential_observation<F>(
        &self,
        provider_id: &str,
        account_id: &str,
        account_incarnation: &str,
        expected_fingerprint: [u8; 32],
        snapshots: impl IntoIterator<Item = QuotaSnapshot>,
        current_fingerprint: F,
    ) -> VerifiedCredentialCommit
    where
        F: FnOnce() -> Option<[u8; 32]>,
    {
        if provider_id.trim().is_empty()
            || account_id.trim().is_empty()
            || account_incarnation.trim().is_empty()
        {
            return VerifiedCredentialCommit::Invalidated;
        }
        let Some(mut state) = self.lock_persisting() else {
            return VerifiedCredentialCommit::Invalidated;
        };
        let key = (
            provider_id.to_owned(),
            account_id.to_owned(),
            account_incarnation.to_owned(),
        );
        let Some(live_fp) = current_fingerprint() else {
            evict_incarnation_locked(
                &mut state,
                provider_id,
                account_id,
                Some(account_incarnation),
                true,
            );
            return VerifiedCredentialCommit::Invalidated;
        };
        let previous = state.credential_fingerprints.insert(key, live_fp);
        if previous != Some(live_fp) {
            evict_incarnation_locked(
                &mut state,
                provider_id,
                account_id,
                Some(account_incarnation),
                false,
            );
        }
        if live_fp != expected_fingerprint {
            return VerifiedCredentialCommit::StaleCredential;
        }
        let matching = snapshots
            .into_iter()
            .filter(|snapshot| snapshot.account_id == account_id);
        insert_snapshots_locked(
            &mut state,
            provider_id,
            Some(account_incarnation.to_owned()),
            matching,
        );
        VerifiedCredentialCommit::Recorded
    }

    /// Atomically re-verify the live backing credential fingerprint for one
    /// registered `(provider_id, account_id, account_incarnation)` under the
    /// cache lock. Returns `true` when the credential is still live (evicting
    /// stale entries if the fingerprint changed or was previously unproven) and
    /// `false` when the credential is missing or invalid (evicting all entries).
    pub fn reconcile_live_credential_fingerprint<F>(
        &self,
        provider_id: &str,
        account_id: &str,
        account_incarnation: &str,
        current_fingerprint: F,
    ) -> bool
    where
        F: FnOnce() -> Option<[u8; 32]>,
    {
        if provider_id.trim().is_empty()
            || account_id.trim().is_empty()
            || account_incarnation.trim().is_empty()
        {
            return false;
        }
        let Some(mut state) = self.lock_persisting() else {
            return false;
        };
        let Some(live_fp) = current_fingerprint() else {
            evict_incarnation_locked(
                &mut state,
                provider_id,
                account_id,
                Some(account_incarnation),
                true,
            );
            return false;
        };
        let key = (
            provider_id.to_owned(),
            account_id.to_owned(),
            account_incarnation.to_owned(),
        );
        let previous = state.credential_fingerprints.insert(key, live_fp);
        if previous != Some(live_fp) {
            evict_incarnation_locked(
                &mut state,
                provider_id,
                account_id,
                Some(account_incarnation),
                false,
            );
        }
        true
    }

    /// Atomically commit (or invalidate) a selected managed account's verified
    /// observation, revalidate every unselected managed account, and read the
    /// resulting IPC-safe provider snapshot list in one single cache lock
    /// acquisition so concurrent refreshes can never return mixed observations
    /// from two different backing credentials.
    #[allow(clippy::too_many_arguments)]
    pub fn commit_verified_and_read_provider_ipc<F, G>(
        &self,
        provider_id: &str,
        selected_commit: Option<SelectedCredentialCommit<'_>>,
        invalidate_selected: Option<(&str, &str)>,
        unselected_accounts: &[(String, String)],
        live_incarnations: &mut Vec<(String, String)>,
        reverify_selected: F,
        mut reverify_unselected: G,
    ) -> (Option<VerifiedCredentialCommit>, Vec<QuotaSnapshot>)
    where
        F: FnOnce() -> Option<[u8; 32]>,
        G: FnMut(&str, &str) -> Option<[u8; 32]>,
    {
        if provider_id.trim().is_empty() {
            return (None, Vec::new());
        }
        let Some(mut state) = self.lock_persisting() else {
            return (Some(VerifiedCredentialCommit::Invalidated), Vec::new());
        };

        let commit_outcome = if let Some(sel) = selected_commit {
            if sel.account_id.trim().is_empty() || sel.account_incarnation.trim().is_empty() {
                Some(VerifiedCredentialCommit::Invalidated)
            } else {
                let key = (
                    provider_id.to_owned(),
                    sel.account_id.to_owned(),
                    sel.account_incarnation.to_owned(),
                );
                match reverify_selected() {
                    None => {
                        evict_incarnation_locked(
                            &mut state,
                            provider_id,
                            sel.account_id,
                            Some(sel.account_incarnation),
                            true,
                        );
                        live_incarnations.retain(|(id, inc)| {
                            !(id == sel.account_id && inc == sel.account_incarnation)
                        });
                        Some(VerifiedCredentialCommit::Invalidated)
                    }
                    Some(live_fp) => {
                        let previous = state.credential_fingerprints.insert(key, live_fp);
                        if previous != Some(live_fp) {
                            evict_incarnation_locked(
                                &mut state,
                                provider_id,
                                sel.account_id,
                                Some(sel.account_incarnation),
                                false,
                            );
                        }
                        if live_fp != sel.expected_fingerprint {
                            Some(VerifiedCredentialCommit::StaleCredential)
                        } else {
                            let matching = sel
                                .snapshots
                                .into_iter()
                                .filter(|snapshot| snapshot.account_id == sel.account_id);
                            insert_snapshots_locked(
                                &mut state,
                                provider_id,
                                Some(sel.account_incarnation.to_owned()),
                                matching,
                            );
                            Some(VerifiedCredentialCommit::Recorded)
                        }
                    }
                }
            }
        } else {
            if let Some((account_id, incarnation)) = invalidate_selected {
                evict_incarnation_locked(
                    &mut state,
                    provider_id,
                    account_id,
                    Some(incarnation),
                    true,
                );
                live_incarnations.retain(|(id, inc)| !(id == account_id && inc == incarnation));
            }
            None
        };

        for (account_id, incarnation) in unselected_accounts {
            if account_id.trim().is_empty() || incarnation.trim().is_empty() {
                continue;
            }
            match reverify_unselected(account_id, incarnation) {
                None => {
                    evict_incarnation_locked(
                        &mut state,
                        provider_id,
                        account_id,
                        Some(incarnation),
                        true,
                    );
                    live_incarnations.retain(|(id, inc)| !(id == account_id && inc == incarnation));
                }
                Some(live_fp) => {
                    let key = (
                        provider_id.to_owned(),
                        account_id.to_owned(),
                        incarnation.to_owned(),
                    );
                    let previous = state.credential_fingerprints.insert(key, live_fp);
                    if previous != Some(live_fp) {
                        evict_incarnation_locked(
                            &mut state,
                            provider_id,
                            account_id,
                            Some(incarnation),
                            false,
                        );
                    }
                }
            }
        }

        let observed = snapshots_for_provider_incarnations_for_ipc_locked(
            &state.entries,
            provider_id,
            live_incarnations,
            OffsetDateTime::now_utc(),
        );
        (commit_outcome, observed)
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
        self.record_throttle_until_for_incarnation_at(
            provider_id,
            account_id,
            account_incarnation,
            resets_at,
            OffsetDateTime::now_utc(),
        );
    }

    /// Record a cooldown together with the timestamp of the 429 observation.
    pub fn record_throttle_until_for_incarnation_at(
        &self,
        provider_id: &str,
        account_id: &str,
        account_incarnation: Option<&str>,
        resets_at: OffsetDateTime,
        recorded_at: OffsetDateTime,
    ) {
        self.record_throttle_observation_for_incarnation(
            provider_id,
            account_id,
            account_incarnation,
            resets_at,
            Some(recorded_at),
        );
    }

    /// Record a cooldown with its original observation timestamp, if known.
    pub fn record_throttle_observation_for_incarnation(
        &self,
        provider_id: &str,
        account_id: &str,
        account_incarnation: Option<&str>,
        resets_at: OffsetDateTime,
        recorded_at: Option<OffsetDateTime>,
    ) {
        if provider_id.trim().is_empty() || account_id.trim().is_empty() {
            return;
        }
        let incarnation = account_incarnation
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned);
        let Some(mut state) = self.lock_persisting() else {
            return;
        };
        let key = (provider_id.to_owned(), account_id.to_owned(), incarnation);
        let observation = ThrottleObservation {
            until: resets_at,
            recorded_at,
        };
        state
            .throttles
            .entry(key)
            .and_modify(|current| current.extend(observation))
            .or_insert(observation);
    }

    /// [`Self::record_throttle_until_for_incarnation`] for a 429 observed on the
    /// response of a request dispatched at `dispatched_at`. A cooldown from a
    /// request that was already in flight when its incarnation was invalidated
    /// belongs to the predecessor credential and is discarded. The dispatch
    /// instant is persisted with the cooldown for other merging processes.
    pub fn record_throttle_until_for_incarnation_dispatched(
        &self,
        provider_id: &str,
        account_id: &str,
        account_incarnation: Option<&str>,
        resets_at: OffsetDateTime,
        dispatched_at: OffsetDateTime,
    ) {
        self.record_throttle_observation_for_incarnation_dispatched(
            provider_id,
            account_id,
            account_incarnation,
            resets_at,
            OffsetDateTime::now_utc(),
            dispatched_at,
        );
    }

    /// [`Self::record_throttle_until_for_incarnation_dispatched`] that also
    /// keeps the timestamp of the 429 observation, so a later manual reset can
    /// tell a pre-reset cooldown from a post-reset one.
    pub fn record_throttle_observation_for_incarnation_dispatched(
        &self,
        provider_id: &str,
        account_id: &str,
        account_incarnation: Option<&str>,
        resets_at: OffsetDateTime,
        recorded_at: OffsetDateTime,
        dispatched_at: OffsetDateTime,
    ) {
        if provider_id.trim().is_empty() || account_id.trim().is_empty() {
            return;
        }
        let incarnation = account_incarnation
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned);
        let Some(mut state) = self.lock_persisting() else {
            return;
        };
        // Merge on-disk invalidations / snapshot clears first so the fence sees
        // watermarks another process wrote while this request was in flight.
        if let Some(path) = self.persist_path.as_deref() {
            refresh_from_disk_locked(&mut state, path);
        }
        if dispatched_before_invalidation(
            &state,
            provider_id,
            account_id,
            incarnation.as_deref(),
            dispatched_at,
        ) {
            return;
        }
        let key = (provider_id.to_owned(), account_id.to_owned(), incarnation);
        let observation = ThrottleObservation {
            until: resets_at,
            recorded_at: Some(recorded_at),
        };
        let extends = state
            .throttles
            .get(&key)
            .is_none_or(|existing| existing.until < resets_at);
        if extends && key.2.is_some() {
            state.throttle_dispatched.insert(key.clone(), dispatched_at);
        }
        state
            .throttles
            .entry(key)
            .and_modify(|current| current.extend(observation))
            .or_insert(observation);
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
        self.throttle_observation_for_incarnation_at(
            provider_id,
            account_id,
            account_incarnation,
            now,
        )
        .map(|observation| observation.until)
    }

    /// Return the active cooldown and its original observation timestamp, if known.
    pub fn throttle_observation_for_incarnation_at(
        &self,
        provider_id: &str,
        account_id: &str,
        account_incarnation: Option<&str>,
        now: OffsetDateTime,
    ) -> Option<ThrottleObservation> {
        let incarnation = account_incarnation
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned);
        let mut state = self.lock_reading()?;
        let key = (provider_id.to_owned(), account_id.to_owned(), incarnation);
        match state.throttles.get(&key).copied() {
            Some(observation) if observation.until > now => Some(observation),
            Some(_) => {
                state.throttles.remove(&key);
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

    /// Evict cached quota snapshots for one exact
    /// `(provider_id, account_id, account_incarnation)` while preserving any
    /// active HTTP 429 cooldown deadline (used when a response carries
    /// malformed/contradictory rate-limit headers).
    pub fn invalidate_snapshots_only(
        &self,
        provider_id: &str,
        account_id: &str,
        account_incarnation: Option<&str>,
    ) {
        let incarnation = account_incarnation
            .map(str::trim)
            .filter(|value| !value.is_empty());
        let Some(mut state) = self.lock_persisting() else {
            return;
        };
        evict_snapshots_only_locked(&mut state, provider_id, account_id, incarnation, None);
    }

    /// [`Self::invalidate_snapshots_only`] for malformed headers on the response
    /// of a request dispatched at `dispatched_at`: a request already in flight
    /// when its incarnation was invalidated used the predecessor credential, so
    /// its verdict never evicts the replacement's snapshots.
    pub fn invalidate_snapshots_only_dispatched(
        &self,
        provider_id: &str,
        account_id: &str,
        account_incarnation: Option<&str>,
        dispatched_at: OffsetDateTime,
    ) {
        let incarnation = account_incarnation
            .map(str::trim)
            .filter(|value| !value.is_empty());
        let Some(mut state) = self.lock_persisting() else {
            return;
        };
        // Merge on-disk invalidations first so the fence sees watermarks
        // another process wrote while this request was in flight.
        if let Some(path) = self.persist_path.as_deref() {
            refresh_from_disk_locked(&mut state, path);
        }
        if dispatched_before_invalidation(
            &state,
            provider_id,
            account_id,
            incarnation,
            dispatched_at,
        ) {
            return;
        }
        evict_snapshots_only_locked(
            &mut state,
            provider_id,
            account_id,
            incarnation,
            Some(dispatched_at),
        );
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
        let Some(mut state) = self.lock_persisting() else {
            return;
        };
        evict_incarnation_locked(&mut state, provider_id, account_id, incarnation, true);
    }

    /// [`Self::invalidate_account_incarnation`] that reports a failure to take
    /// the cache lock or to persist the watermark. Deletion cleanup uses it so
    /// an account can never be removed without a durable invalidation.
    pub fn try_invalidate_account_incarnation(
        &self,
        provider_id: &str,
        account_id: &str,
        account_incarnation: Option<&str>,
    ) -> Result<()> {
        let incarnation = account_incarnation
            .map(str::trim)
            .filter(|value| !value.is_empty());
        let mut state = self.state.lock().map_err(|_| Error::ConfigWrite {
            provider: provider_id.to_owned(),
            reason: "the observed quota cache lock is poisoned".to_owned(),
        })?;
        evict_incarnation_locked(&mut state, provider_id, account_id, incarnation, true);
        match self.persist_path.as_deref() {
            Some(path) => persist_state_checked(&mut state, path),
            None => Ok(()),
        }
    }

    /// Reconcile the verified backing credential fingerprint for one registered
    /// `(provider_id, account_id, incarnation)`. If the underlying credential
    /// bytes changed or were previously unproven, evict all cached snapshots
    /// and cooldowns for that incarnation so predecessor quota cannot resurface
    /// under the same registry incarnation.
    pub fn reconcile_credential_fingerprint(
        &self,
        provider_id: &str,
        account_id: &str,
        account_incarnation: &str,
        fingerprint: [u8; 32],
    ) {
        let Some(mut state) = self.lock_persisting() else {
            return;
        };
        let key = (
            provider_id.to_owned(),
            account_id.to_owned(),
            account_incarnation.to_owned(),
        );
        let previous = state.credential_fingerprints.insert(key, fingerprint);
        if previous != Some(fingerprint) {
            evict_incarnation_locked(
                &mut state,
                provider_id,
                account_id,
                Some(account_incarnation),
                false,
            );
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
        let Some(state) = self.lock_reading() else {
            return Vec::new();
        };
        state
            .entries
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
        let Some(state) = self.lock_reading() else {
            return Vec::new();
        };
        state
            .entries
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
        let Some(state) = self.lock_reading() else {
            return Vec::new();
        };
        state
            .entries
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
        let Some(state) = self.lock_reading() else {
            return Vec::new();
        };
        let mut ids: Vec<String> = state
            .entries
            .keys()
            .map(|key| key.provider_id.clone())
            .collect();
        ids.sort();
        ids.dedup();
        ids
    }

    /// Clear all cached observations, learned rates, and throttle deadlines.
    pub fn clear(&self) {
        if let Some(mut state) = self.lock_persisting() {
            state.entries.clear();
            state.throttles.clear();
            state.burn_velocity = BurnVelocityTracker::default();
            state.credential_fingerprints.clear();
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

/// Treat observations from before a passed manual reset as expired.
pub fn snapshot_is_expired_with_reset_boundary(
    snapshot: &QuotaSnapshot,
    now: OffsetDateTime,
    passed_manual_reset_at: Option<OffsetDateTime>,
) -> bool {
    snapshot_is_expired_at(snapshot, now)
        || passed_manual_reset_at
            .is_some_and(|boundary| boundary <= now && snapshot_precedes_reset(snapshot, boundary))
}

pub(crate) fn snapshot_precedes_reset(snapshot: &QuotaSnapshot, boundary: OffsetDateTime) -> bool {
    OffsetDateTime::parse(&snapshot.captured_at, &Rfc3339)
        .map_or(true, |captured| captured < boundary)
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
    let mut values = headers.get_all("retry-after").iter();
    let first = values.next()?;
    if values.next().is_some() {
        return None;
    }
    let raw = first.to_str().ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let seconds: u64 = trimmed.parse().ok()?;
    if seconds == 0 {
        return None;
    }
    let seconds = i64::try_from(seconds).ok()?;
    observed_at.checked_add(TimeDuration::seconds(seconds))
}

/// Shared process-wide disposable cache linking the local relay and dashboard.
pub fn global_observed_quota_cache() -> Arc<ObservedQuotaCache> {
    static CACHE: OnceLock<Arc<ObservedQuotaCache>> = OnceLock::new();
    Arc::clone(CACHE.get_or_init(|| {
        Arc::new(ObservedQuotaCache {
            reset_overrides_dir: paths::project_dirs().map(|dirs| dirs.data_dir().to_path_buf()),
            ..ObservedQuotaCache::new()
        })
    }))
}

/// The one durable cache of `path` shared by every caller of this process: the
/// relay that records response-header observations and the dashboard that reads
/// them. A single instance per ledger path keeps one writer, so concurrent
/// writers never clobber each other's observations.
pub fn shared_persistent_observed_quota_cache(path: PathBuf) -> Arc<ObservedQuotaCache> {
    static CACHES: OnceLock<Mutex<BTreeMap<PathBuf, Arc<ObservedQuotaCache>>>> = OnceLock::new();
    let caches = CACHES.get_or_init(|| Mutex::new(BTreeMap::new()));
    let Ok(mut caches) = caches.lock() else {
        return Arc::new(ObservedQuotaCache::with_persistence(path));
    };
    Arc::clone(
        caches
            .entry(path.clone())
            .or_insert_with(|| Arc::new(ObservedQuotaCache::with_persistence(path))),
    )
}

/// Cache the relay records its live response-header observations into. It is
/// written through to the durable secret-free usage ledger of the application
/// data directory on receipt (for every registered, incarnation-bound target),
/// so a restart before the dashboard copies the observations never loses them.
/// Falls back to the disposable process-wide cache when the data directory
/// cannot be resolved.
pub fn relay_quota_cache() -> Arc<ObservedQuotaCache> {
    match crate::paths::project_dirs() {
        Some(dirs) => {
            shared_persistent_observed_quota_cache(crate::paths::usage_ledger_path(dirs.data_dir()))
        }
        None => global_observed_quota_cache(),
    }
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
            Some(existing) if !should_replace_snapshot(&snapshot, existing) => {}
            _ => {
                merged.insert(key, snapshot);
            }
        }
    }
    merged.into_values().collect()
}

/// Classification of upstream rate-limit headers on one HTTP response.
#[derive(Debug, Clone, PartialEq)]
pub enum ParsedRateLimitHeaders {
    /// No rate-limit headers were present on the response.
    Absent,
    /// One or more valid, unambiguous rate-limit observations were parsed.
    Observed(Vec<QuotaSnapshot>),
    /// One or more rate-limit headers were malformed, duplicated, incomplete, or
    /// contradicted another header family; callers must invalidate previously
    /// cached quota snapshots for this target while preserving active throttles.
    Malformed,
}

/// Extract verified vendor rate-limit signals from an upstream HTTP response.
///
/// Absence or malformation of headers returns an empty vector; values are never fabricated.
pub fn parse_rate_limit_headers(
    headers: &HeaderMap,
    account_id: &str,
    model: Option<&str>,
    status: StatusCode,
    observed_at: OffsetDateTime,
) -> Vec<QuotaSnapshot> {
    match classify_rate_limit_headers(headers, account_id, model, status, observed_at) {
        ParsedRateLimitHeaders::Observed(snapshots) => snapshots,
        ParsedRateLimitHeaders::Absent | ParsedRateLimitHeaders::Malformed => Vec::new(),
    }
}

/// Classify upstream rate-limit headers, distinguishing absent headers from
/// malformed/conflicting header sets so callers can invalidate stale cached
/// snapshots on malformed responses without clearing existing 429 cooldowns.
pub fn classify_rate_limit_headers(
    headers: &HeaderMap,
    account_id: &str,
    model: Option<&str>,
    status: StatusCode,
    observed_at: OffsetDateTime,
) -> ParsedRateLimitHeaders {
    if account_id.trim().is_empty() {
        return ParsedRateLimitHeaders::Absent;
    }
    let Ok(captured_at) = observed_at.format(&Rfc3339) else {
        return ParsedRateLimitHeaders::Absent;
    };
    let model = model
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned);
    let mut snapshots = Vec::new();

    // 0. Reject the entire response's quota header set when conflicting cross-family
    // headers appear together (for example both Anthropic and OpenAI `requests` or
    // `tokens` headers) so a low-utilization sibling window cannot survive and admit
    // a quota-gated route (ARCHITECTURE.md).
    let has_anthropic_requests = has_any_header(
        headers,
        &[
            "anthropic-ratelimit-requests-limit",
            "anthropic-ratelimit-requests-remaining",
            "anthropic-ratelimit-requests-reset",
        ],
    );
    let has_openai_requests = has_any_header(
        headers,
        &[
            "x-ratelimit-limit-requests",
            "x-ratelimit-remaining-requests",
            "x-ratelimit-reset-requests",
        ],
    );
    let has_anthropic_tokens = has_any_header(
        headers,
        &[
            "anthropic-ratelimit-tokens-limit",
            "anthropic-ratelimit-tokens-remaining",
            "anthropic-ratelimit-tokens-reset",
        ],
    );
    let has_openai_tokens = has_any_header(
        headers,
        &[
            "x-ratelimit-limit-tokens",
            "x-ratelimit-remaining-tokens",
            "x-ratelimit-reset-tokens",
        ],
    );
    if (has_anthropic_requests && has_openai_requests)
        || (has_anthropic_tokens && has_openai_tokens)
    {
        return ParsedRateLimitHeaders::Malformed;
    }

    // 1. Anthropic unified subscription windows (direct utilization fraction 0..=1).
    // Any malformed, duplicated, or out-of-range header invalidates the entire
    // response's rate-limit header set so partial sibling windows cannot under-report
    // utilization (ARCHITECTURE.md).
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
        let Ok(resets_at) = parse_optional_reset_header(headers, reset_header, observed_at) else {
            return ParsedRateLimitHeaders::Malformed;
        };
        if headers.contains_key(util_header) {
            let Some(utilization) = parse_unit_fraction(header_str(headers, util_header)) else {
                return ParsedRateLimitHeaders::Malformed;
            };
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

    // 2. Anthropic and OpenAI/Grok/Codex standard API ratio rate-limit headers.
    for (limit_header, remaining_header, reset_header, window_label) in [
        (
            "anthropic-ratelimit-requests-limit",
            "anthropic-ratelimit-requests-remaining",
            "anthropic-ratelimit-requests-reset",
            "requests",
        ),
        (
            "x-ratelimit-limit-requests",
            "x-ratelimit-remaining-requests",
            "x-ratelimit-reset-requests",
            "requests",
        ),
        (
            "anthropic-ratelimit-tokens-limit",
            "anthropic-ratelimit-tokens-remaining",
            "anthropic-ratelimit-tokens-reset",
            "tokens",
        ),
        (
            "x-ratelimit-limit-tokens",
            "x-ratelimit-remaining-tokens",
            "x-ratelimit-reset-tokens",
            "tokens",
        ),
    ] {
        match parse_ratio_snapshot(
            headers,
            limit_header,
            remaining_header,
            reset_header,
            window_label,
            account_id,
            model.as_deref(),
            &captured_at,
            observed_at,
        ) {
            ParsedWindow::Absent => {}
            ParsedWindow::Valid(snapshot) => snapshots.push(snapshot),
            ParsedWindow::Malformed => return ParsedRateLimitHeaders::Malformed,
        }
    }

    let _ = status;
    if snapshots.is_empty() {
        ParsedRateLimitHeaders::Absent
    } else {
        ParsedRateLimitHeaders::Observed(snapshots)
    }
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
        .filter_map(|name| {
            parse_optional_reset_header(headers, name, observed_at)
                .ok()
                .flatten()
        })
        .filter_map(|rfc3339| OffsetDateTime::parse(&rfc3339, &Rfc3339).ok())
        .filter(|reset| *reset > observed_at)
        .max()
}

enum ParsedWindow {
    Absent,
    Valid(QuotaSnapshot),
    Malformed,
}

#[allow(clippy::too_many_arguments)]
fn parse_ratio_snapshot(
    headers: &HeaderMap,
    limit_header: &str,
    remaining_header: &str,
    reset_header: &str,
    window_label: &str,
    account_id: &str,
    model: Option<&str>,
    captured_at: &str,
    observed_at: OffsetDateTime,
) -> ParsedWindow {
    let Ok(resets_at) = parse_optional_reset_header(headers, reset_header, observed_at) else {
        return ParsedWindow::Malformed;
    };
    let has_limit = headers.contains_key(limit_header);
    let has_remaining = headers.contains_key(remaining_header);
    if !has_limit && !has_remaining {
        return ParsedWindow::Absent;
    }
    if !has_limit || !has_remaining {
        return ParsedWindow::Malformed;
    }
    let Some(limit) = parse_positive_u64(header_str(headers, limit_header)) else {
        return ParsedWindow::Malformed;
    };
    let Some(remaining) = parse_u64(header_str(headers, remaining_header)) else {
        return ParsedWindow::Malformed;
    };
    if remaining > limit {
        return ParsedWindow::Malformed;
    }
    let used = limit - remaining;
    let utilization = (used as f64 / limit as f64) as f32;
    if !utilization.is_finite() || !(0.0..=1.0).contains(&utilization) {
        return ParsedWindow::Malformed;
    }
    ParsedWindow::Valid(QuotaSnapshot {
        account_id: account_id.to_owned(),
        model: model.map(str::to_owned),
        utilization,
        window_label: Some(window_label.to_owned()),
        resets_at,
        captured_at: captured_at.to_owned(),
        source: QuotaSource::Header,
        account_incarnation: None,
    })
}

/// Distinguish an absent reset header (`Ok(None)`) from an explicitly supplied
/// malformed, blank, non-UTF-8, or duplicate reset header (`Err(())`).
fn parse_optional_reset_header(
    headers: &HeaderMap,
    name: &str,
    observed_at: OffsetDateTime,
) -> std::result::Result<Option<String>, ()> {
    let mut values = headers.get_all(name).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(());
    }
    let Ok(raw) = first.to_str() else {
        return Err(());
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(());
    }
    parse_reset_timestamp(trimmed, observed_at)
        .map(Some)
        .ok_or(())
}

fn has_any_header(headers: &HeaderMap, names: &[&str]) -> bool {
    names.iter().any(|name| headers.contains_key(*name))
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let first = values.next()?;
    if values.next().is_some() {
        return None;
    }
    let trimmed = first.to_str().ok()?.trim();
    (!trimmed.is_empty()).then_some(trimmed)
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

pub(crate) fn snapshot_is_valid(snapshot: &QuotaSnapshot) -> bool {
    !snapshot.account_id.trim().is_empty()
        && snapshot.utilization.is_finite()
        && (0.0..=1.0).contains(&snapshot.utilization)
        && OffsetDateTime::parse(&snapshot.captured_at, &Rfc3339).is_ok()
        && snapshot
            .resets_at
            .as_deref()
            .is_none_or(|ts| OffsetDateTime::parse(ts, &Rfc3339).is_ok())
}

fn should_replace_snapshot(candidate: &QuotaSnapshot, existing: &QuotaSnapshot) -> bool {
    match (
        OffsetDateTime::parse(&candidate.captured_at, &Rfc3339),
        OffsetDateTime::parse(&existing.captured_at, &Rfc3339),
    ) {
        (Ok(a), Ok(b)) if a > b => true,
        (Ok(a), Ok(b)) if a == b => candidate.utilization >= existing.utilization,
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
    fn reset_invalidation_writes_only_when_a_retained_override_removes_an_observation() {
        use crate::reset_override::{ManualResetOverride, ResetOverrideSource};

        let dir = tempfile::tempdir().expect("tempdir");
        let path = paths::usage_ledger_path(dir.path());
        let cache = ObservedQuotaCache::with_persistence(path.clone());
        let boundary = OffsetDateTime::now_utc();
        let recorded_at = boundary - TimeDuration::seconds(1);
        let mut overrides = ResetOverrideStore::load(dir.path()).expect("load overrides");
        overrides
            .set_override(
                ManualResetOverride {
                    provider_id: "provider".to_owned(),
                    account_id: None,
                    resets_at: boundary.format(&Rfc3339).expect("reset time"),
                    created_at: recorded_at.format(&Rfc3339).expect("creation time"),
                    source: ResetOverrideSource::Manual,
                    note: None,
                },
                recorded_at,
            )
            .expect("set override");

        assert!(!cache.invalidate_before_reset("provider", None, boundary));
        cache.apply_reset_overrides(&overrides, boundary);
        assert!(!path.exists());

        let last_retained = boundary + TimeDuration::days(7);
        let stale = last_retained + TimeDuration::seconds(1);
        cache.record_throttle_until_for_incarnation_at(
            "provider",
            "account",
            Some("incarnation"),
            stale + TimeDuration::hours(1),
            recorded_at,
        );
        let before = std::fs::read(&path).expect("ledger with throttle");
        cache.apply_reset_overrides(&overrides, stale);
        assert_eq!(std::fs::read(&path).expect("unchanged ledger"), before);
        assert!(cache.is_throttled_for_incarnation_at(
            "provider",
            "account",
            Some("incarnation"),
            stale
        ));

        cache.apply_reset_overrides(&overrides, last_retained);
        let reloaded = ObservedQuotaCache::with_persistence(path);
        assert!(!reloaded.is_throttled_for_incarnation_at(
            "provider",
            "account",
            Some("incarnation"),
            last_retained
        ));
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

    fn durable_snapshot(captured: OffsetDateTime) -> QuotaSnapshot {
        QuotaSnapshot {
            account_id: "acct-1".to_owned(),
            model: Some("m1".to_owned()),
            utilization: 0.5,
            window_label: Some("requests".to_owned()),
            resets_at: Some(
                (captured + TimeDuration::hours(1))
                    .format(&Rfc3339)
                    .expect("format reset"),
            ),
            captured_at: captured.format(&Rfc3339).expect("format capture"),
            source: QuotaSource::Header,
            account_incarnation: Some("inc-1".to_owned()),
        }
    }

    #[test]
    fn running_cache_reloads_invalidations_written_by_another_process() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("usage-ledger.json");
        let now = OffsetDateTime::now_utc();
        let writer = ObservedQuotaCache::with_persistence(path.clone());
        let relay = ObservedQuotaCache::with_persistence(path.clone());
        writer.record_all_for_incarnation(
            "codex-cli",
            Some("inc-1"),
            [durable_snapshot(now - TimeDuration::seconds(5))],
        );
        assert_eq!(
            relay
                .snapshots_for_account_incarnation_at("codex-cli", "acct-1", Some("inc-1"), now)
                .len(),
            1,
            "the running relay picks up the other process's observation"
        );

        writer
            .try_invalidate_account_incarnation("codex-cli", "acct-1", Some("inc-1"))
            .expect("durable invalidation");
        assert!(
            relay
                .snapshots_for_account_incarnation_at("codex-cli", "acct-1", Some("inc-1"), now)
                .is_empty(),
            "the relay drops the invalidated snapshot before routing"
        );
    }

    #[test]
    fn malformed_header_eviction_merges_disk_invalidations_before_the_fence() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("usage-ledger.json");
        let dispatched = OffsetDateTime::now_utc() - TimeDuration::seconds(30);
        let writer = ObservedQuotaCache::with_persistence(path.clone());
        let relay = ObservedQuotaCache::with_persistence(path.clone());
        // Another process invalidates the incarnation after the request was
        // dispatched, then records a newer snapshot for the replacement.
        writer
            .try_invalidate_account_incarnation("codex-cli", "acct-1", Some("inc-1"))
            .expect("durable invalidation");
        let now = OffsetDateTime::now_utc();
        writer.record_all_for_incarnation("codex-cli", Some("inc-1"), [durable_snapshot(now)]);
        // The late malformed response must be fenced out by the on-disk watermark.
        relay.invalidate_snapshots_only_dispatched(
            "codex-cli",
            "acct-1",
            Some("inc-1"),
            dispatched,
        );
        let reader = ObservedQuotaCache::with_persistence(path);
        assert_eq!(
            reader
                .snapshots_for_account_incarnation_at(
                    "codex-cli",
                    "acct-1",
                    Some("inc-1"),
                    now + TimeDuration::seconds(2),
                )
                .len(),
            1,
            "a late malformed response never erases newer snapshots"
        );
    }

    #[test]
    fn late_malformed_eviction_keeps_newer_in_memory_snapshot_on_disk() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("usage-ledger.json");
        let now = OffsetDateTime::now_utc();
        let dispatched = now - TimeDuration::seconds(30);
        let cache = ObservedQuotaCache::with_persistence(path.clone());
        cache.record_all_for_incarnation("codex-cli", Some("inc-1"), [durable_snapshot(now)]);
        cache.invalidate_snapshots_only_dispatched(
            "codex-cli",
            "acct-1",
            Some("inc-1"),
            dispatched,
        );
        assert_eq!(
            cache
                .snapshots_for_account_incarnation_at(
                    "codex-cli",
                    "acct-1",
                    Some("inc-1"),
                    now + TimeDuration::seconds(2),
                )
                .len(),
            1,
            "the newer in-memory snapshot survives"
        );
        let reader = ObservedQuotaCache::with_persistence(path);
        assert_eq!(
            reader
                .snapshots_for_account_incarnation_at(
                    "codex-cli",
                    "acct-1",
                    Some("inc-1"),
                    now + TimeDuration::seconds(2),
                )
                .len(),
            1,
            "and stays on disk"
        );
    }

    #[test]
    fn running_cache_reloads_snapshots_cleared_written_by_another_process() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("usage-ledger.json");
        let now = OffsetDateTime::now_utc();
        let writer = ObservedQuotaCache::with_persistence(path.clone());
        let relay = ObservedQuotaCache::with_persistence(path.clone());
        writer.record_all_for_incarnation(
            "codex-cli",
            Some("inc-1"),
            [durable_snapshot(now - TimeDuration::seconds(5))],
        );
        assert_eq!(relay.snapshots_for_provider_at("codex-cli", now).len(), 1);
        writer.invalidate_snapshots_only("codex-cli", "acct-1", Some("inc-1"));
        assert!(
            relay.snapshots_for_provider_at("codex-cli", now).is_empty(),
            "snapshotsClearedAt from another process evicts the snapshot"
        );
    }

    #[test]
    fn durable_invalidation_reports_a_persist_failure() {
        let dir = tempfile::tempdir().expect("tempdir");
        // The ledger path is a directory, so the atomic replace cannot succeed.
        let path = dir.path().join("usage-ledger.json");
        std::fs::create_dir(&path).expect("mkdir blocking the ledger");
        let cache = ObservedQuotaCache::with_persistence(path);
        assert!(cache
            .try_invalidate_account_incarnation("codex-cli", "acct-1", Some("inc-1"))
            .is_err());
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

    #[test]
    fn stale_credential_fingerprint_cannot_resurrect_evicted_snapshots() {
        let cache = ObservedQuotaCache::new();
        let fp1 = [0x11_u8; 32];
        let fp2 = [0x22_u8; 32];
        let snap_1 = QuotaSnapshot {
            account_id: "work".to_owned(),
            model: None,
            utilization: 0.42,
            window_label: Some("5h".to_owned()),
            resets_at: Some("2026-12-20T05:00:00Z".to_owned()),
            captured_at: "2026-12-20T00:00:00Z".to_owned(),
            source: QuotaSource::Api,
            account_incarnation: Some("inc-1".to_owned()),
        };
        let snap_2 = QuotaSnapshot {
            utilization: 0.15,
            captured_at: "2026-12-20T00:01:00Z".to_owned(),
            ..snap_1.clone()
        };

        // Refresh A reconciles fp1, Refresh B rotates to fp2 and evicts predecessor entries.
        cache.reconcile_credential_fingerprint("codex-cli", "work", "inc-1", fp1);
        cache.reconcile_credential_fingerprint("codex-cli", "work", "inc-1", fp2);

        // Stale Refresh A must be rejected atomically when writing under fp1.
        assert!(!cache.record_all_for_credential_fingerprint(
            "codex-cli",
            "work",
            "inc-1",
            fp1,
            [snap_1.clone()],
        ));
        assert!(cache
            .snapshots_for_provider_incarnations_at(
                "codex-cli",
                &[("work".to_owned(), "inc-1".to_owned())],
                fixed_time() + TimeDuration::minutes(1),
            )
            .is_empty());

        // Refresh B writes under matching fp2 and succeeds.
        assert!(cache.record_all_for_credential_fingerprint(
            "codex-cli",
            "work",
            "inc-1",
            fp2,
            [snap_2.clone()],
        ));

        // Atomic commit_verified_credential_observation rejects stale fp1 when disk holds fp2
        // without evicting fp2's valid snapshot.
        assert_eq!(
            cache.commit_verified_credential_observation(
                "codex-cli",
                "work",
                "inc-1",
                fp1,
                [snap_1.clone()],
                || Some(fp2),
            ),
            VerifiedCredentialCommit::StaleCredential
        );
        let live = cache.snapshots_for_provider_incarnations_at(
            "codex-cli",
            &[("work".to_owned(), "inc-1".to_owned())],
            fixed_time() + TimeDuration::minutes(2),
        );
        assert_eq!(live.len(), 1);
        assert!((live[0].utilization - 0.15).abs() < 1e-6);

        // Invalidation clears fingerprint; subsequent writes with fp2 are also rejected.
        cache.invalidate_account_incarnation("codex-cli", "work", Some("inc-1"));
        assert!(!cache.record_all_for_credential_fingerprint(
            "codex-cli",
            "work",
            "inc-1",
            fp2,
            [snap_2],
        ));
        assert!(cache
            .snapshots_for_provider_incarnations_at(
                "codex-cli",
                &[("work".to_owned(), "inc-1".to_owned())],
                fixed_time() + TimeDuration::minutes(2),
            )
            .is_empty());
    }

    #[test]
    fn malformed_reset_header_rejects_observation_instead_of_becoming_resetless() {
        // 1. Anthropic unified header with malformed reset invalidates the whole response
        // so a low-utilization sibling window (7d) cannot survive and admit a gated route.
        let mut unified = HeaderMap::new();
        unified.insert(
            "anthropic-ratelimit-unified-5h-utilization",
            HeaderValue::from_static("0.95"),
        );
        unified.insert(
            "anthropic-ratelimit-unified-5h-reset",
            HeaderValue::from_static("not-a-timestamp"),
        );
        unified.insert(
            "anthropic-ratelimit-unified-7d-utilization",
            HeaderValue::from_static("0.20"),
        );
        assert!(
            parse_rate_limit_headers(&unified, "claude-a", None, StatusCode::OK, fixed_time())
                .is_empty()
        );

        // Absent reset header (no malformed sibling) still produces a valid reset-less window.
        let mut clean_resetless = HeaderMap::new();
        clean_resetless.insert(
            "anthropic-ratelimit-unified-7d-utilization",
            HeaderValue::from_static("0.20"),
        );
        let parsed_clean = parse_rate_limit_headers(
            &clean_resetless,
            "claude-a",
            None,
            StatusCode::OK,
            fixed_time(),
        );
        assert_eq!(parsed_clean.len(), 1);
        assert_eq!(parsed_clean[0].window_label.as_deref(), Some("7d"));
        assert_eq!(parsed_clean[0].resets_at, None);

        // 2. OpenAI/Anthropic ratio header with malformed, blank, or duplicate reset must be rejected.
        for bad_reset in ["garbage-reset", "   ", "-5s"] {
            let mut ratio = HeaderMap::new();
            ratio.insert(
                "x-ratelimit-limit-requests",
                HeaderValue::from_static("100"),
            );
            ratio.insert(
                "x-ratelimit-remaining-requests",
                HeaderValue::from_static("60"),
            );
            ratio.insert(
                "x-ratelimit-reset-requests",
                HeaderValue::from_str(bad_reset).expect("header"),
            );
            assert!(
                parse_rate_limit_headers(
                    &ratio,
                    "codex-a",
                    Some("gpt-5"),
                    StatusCode::OK,
                    fixed_time()
                )
                .is_empty(),
                "malformed reset `{bad_reset}` must reject ratio observation"
            );
        }

        let mut dup = HeaderMap::new();
        dup.insert("x-ratelimit-limit-tokens", HeaderValue::from_static("1000"));
        dup.insert(
            "x-ratelimit-remaining-tokens",
            HeaderValue::from_static("700"),
        );
        dup.append("x-ratelimit-reset-tokens", HeaderValue::from_static("10s"));
        dup.append("x-ratelimit-reset-tokens", HeaderValue::from_static("20s"));
        assert!(
            parse_rate_limit_headers(&dup, "codex-a", Some("gpt-5"), StatusCode::OK, fixed_time())
                .is_empty(),
            "duplicate reset headers must reject observation"
        );
        assert_eq!(
            parse_rate_limit_reset_deadline(&dup, fixed_time()),
            None,
            "duplicate reset headers must not supply a 429 cooldown deadline"
        );

        let mut dup_retry = HeaderMap::new();
        dup_retry.append("retry-after", HeaderValue::from_static("10"));
        dup_retry.append("retry-after", HeaderValue::from_static("20"));
        assert_eq!(
            parse_retry_after_deadline(&dup_retry, StatusCode::TOO_MANY_REQUESTS, fixed_time()),
            None,
            "duplicate Retry-After headers must be ignored"
        );

        // Long representable Retry-After delays (> 7 days) must be honored rather than shortened.
        let mut long_retry = HeaderMap::new();
        long_retry.insert("retry-after", HeaderValue::from_static("691200"));
        assert_eq!(
            parse_retry_after_deadline(&long_retry, StatusCode::TOO_MANY_REQUESTS, fixed_time()),
            Some(fixed_time() + TimeDuration::seconds(691_200))
        );

        // Duplicate conflicting numeric utilization, limit, or remaining headers must be rejected.
        let mut dup_remaining = HeaderMap::new();
        dup_remaining.insert(
            "x-ratelimit-limit-requests",
            HeaderValue::from_static("100"),
        );
        dup_remaining.append(
            "x-ratelimit-remaining-requests",
            HeaderValue::from_static("90"),
        );
        dup_remaining.append(
            "x-ratelimit-remaining-requests",
            HeaderValue::from_static("0"),
        );
        assert!(
            parse_rate_limit_headers(
                &dup_remaining,
                "codex-a",
                Some("gpt-5"),
                StatusCode::OK,
                fixed_time(),
            )
            .is_empty(),
            "duplicate remaining headers must reject observation"
        );

        let mut dup_util = HeaderMap::new();
        dup_util.append(
            "anthropic-ratelimit-unified-5h-utilization",
            HeaderValue::from_static("0.10"),
        );
        dup_util.append(
            "anthropic-ratelimit-unified-5h-utilization",
            HeaderValue::from_static("0.95"),
        );
        assert!(
            parse_rate_limit_headers(&dup_util, "claude-a", None, StatusCode::OK, fixed_time())
                .is_empty(),
            "duplicate unified utilization headers must reject observation"
        );

        // Conflicting cross-family headers on the same response (Anthropic 100% + OpenAI 10%)
        // must reject the colliding window rather than letting 10% overwrite 100%.
        let mut cross_family = HeaderMap::new();
        cross_family.insert(
            "anthropic-ratelimit-requests-limit",
            HeaderValue::from_static("100"),
        );
        cross_family.insert(
            "anthropic-ratelimit-requests-remaining",
            HeaderValue::from_static("0"),
        );
        cross_family.insert(
            "x-ratelimit-limit-requests",
            HeaderValue::from_static("100"),
        );
        cross_family.insert(
            "x-ratelimit-remaining-requests",
            HeaderValue::from_static("90"),
        );
        assert!(
            parse_rate_limit_headers(
                &cross_family,
                "acct-1",
                Some("claude-sonnet"),
                StatusCode::OK,
                fixed_time(),
            )
            .is_empty(),
            "conflicting Anthropic + OpenAI requests headers must be rejected"
        );

        // At equal timestamps, a lower utilization must never overwrite a higher utilization.
        let high = QuotaSnapshot {
            account_id: "acct-1".to_owned(),
            model: Some("m1".to_owned()),
            utilization: 1.0,
            window_label: Some("requests".to_owned()),
            resets_at: Some("2026-12-20T00:05:00Z".to_owned()),
            captured_at: "2026-12-20T00:00:00Z".to_owned(),
            source: QuotaSource::Header,
            account_incarnation: None,
        };
        let low = QuotaSnapshot {
            utilization: 0.1,
            ..high.clone()
        };
        let eq_cache = ObservedQuotaCache::new();
        eq_cache.record_all("claude-code", [high.clone(), low.clone()]);
        let stored = eq_cache.snapshots_for_provider_at("claude-code", fixed_time());
        assert_eq!(stored.len(), 1);
        assert!((stored[0].utilization - 1.0).abs() < 1e-6);

        let merged = merge_quota_snapshots_at(vec![high], vec![low], fixed_time());
        assert_eq!(merged.len(), 1);
        assert!((merged[0].utilization - 1.0).abs() < 1e-6);
    }

    #[test]
    fn commit_verified_and_read_provider_ipc_never_mixes_rotated_credentials() {
        let cache = ObservedQuotaCache::new();
        let fp_a = [0xAA_u8; 32];
        let fp_b = [0xBB_u8; 32];
        let now = OffsetDateTime::now_utc();
        let captured = now.format(&Rfc3339).expect("captured");
        let reset = (now + TimeDuration::hours(2))
            .format(&Rfc3339)
            .expect("reset");

        let snap_a = QuotaSnapshot {
            account_id: "work".to_owned(),
            model: None,
            utilization: 0.85,
            window_label: Some("5h".to_owned()),
            resets_at: Some(reset.clone()),
            captured_at: captured.clone(),
            source: QuotaSource::Api,
            account_incarnation: Some("inc-1".to_owned()),
        };
        let snap_b = QuotaSnapshot {
            account_id: "work".to_owned(),
            model: None,
            utilization: 0.15,
            window_label: Some("7d".to_owned()),
            resets_at: Some(reset),
            captured_at: captured,
            source: QuotaSource::Api,
            account_incarnation: Some("inc-1".to_owned()),
        };

        // Refresh B commits replacement credential B ("7d", 15%).
        let mut live_b = vec![("work".to_owned(), "inc-1".to_owned())];
        let (outcome_b, read_b) = cache.commit_verified_and_read_provider_ipc(
            "codex-cli",
            Some(SelectedCredentialCommit {
                account_id: "work",
                account_incarnation: "inc-1",
                expected_fingerprint: fp_b,
                snapshots: vec![snap_b],
            }),
            None,
            &[],
            &mut live_b,
            || Some(fp_b),
            |_, _| None,
        );
        assert_eq!(outcome_b, Some(VerifiedCredentialCommit::Recorded));
        assert_eq!(read_b.len(), 1);
        assert_eq!(read_b[0].window_label.as_deref(), Some("7d"));

        // Delayed Refresh A tries to commit predecessor credential A ("5h", 85%).
        // Atomic commit+read must report StaleCredential and return ONLY B's "7d" snapshot
        // without mixing A's "5h" window into the IPC payload.
        let mut live_a = vec![("work".to_owned(), "inc-1".to_owned())];
        let (outcome_a, read_a) = cache.commit_verified_and_read_provider_ipc(
            "codex-cli",
            Some(SelectedCredentialCommit {
                account_id: "work",
                account_incarnation: "inc-1",
                expected_fingerprint: fp_a,
                snapshots: vec![snap_a],
            }),
            None,
            &[],
            &mut live_a,
            || Some(fp_b),
            |_, _| None,
        );
        assert_eq!(outcome_a, Some(VerifiedCredentialCommit::StaleCredential));
        assert_eq!(read_a.len(), 1);
        assert_eq!(read_a[0].window_label.as_deref(), Some("7d"));
        assert!((read_a[0].utilization - 0.15).abs() < 1e-6);
    }
}
