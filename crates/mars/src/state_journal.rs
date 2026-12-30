//! Bounded, repository-authenticated append-only state journals.
//!
//! Published sequence records are immutable. Each record is MAC chained to its
//! predecessor, while an authenticated atomic head detects a missing or
//! truncated published tail. A single identity-bound kernel lock protects one
//! run for its full lifecycle.

// Generic discovery helpers are staged for snapshot/effect consumers while
// checkpoint callers continue to use the compatibility alias.
#![allow(dead_code)]

#[cfg(unix)]
use crate::safe_state::identity_for_path;
use crate::{
    artifacts::state_auth::{
        random_identifier, sha256_bytes, validate_repository_binding, AuthenticationDomain,
        AuthenticationTag, BoundStateLock, RepositoryAuthBinding, RepositoryAuthenticator,
    },
    safe_state::{BoundedRegularReader, FileIdentity, SafeRoot},
};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{value::RawValue, Value};
use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs::{self, File, OpenOptions},
    io::Write,
    marker::PhantomData,
    path::Path,
};

#[cfg(test)]
use std::path::PathBuf;

#[cfg(unix)]
use std::collections::BTreeSet;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
#[cfg(unix)]
use std::time::{SystemTime, UNIX_EPOCH};

const JOURNAL_FORMAT_VERSION: u32 = 3;
pub(crate) const JOURNAL_ROOT_NAME: &str = "orchestration-checkpoints-v3";
const JOURNAL_ROOT_LOCK: &str = ".journals.lock";
const RUN_LOCK_NAME: &str = ".resume.lock";
const HEAD_FILE_NAME: &str = ".head.json";
const RECORD_DOMAIN: AuthenticationDomain =
    AuthenticationDomain::new(b"MACO\0orchestration-checkpoint-record\0v3\0");
const HEAD_DOMAIN: AuthenticationDomain =
    AuthenticationDomain::new(b"MACO\0orchestration-checkpoint-head\0v3\0");
const RECORDS_STAT_DIGEST_DOMAIN: &[u8] = b"MACO\0state-journal-records-stat-digest\0v1\0";
#[cfg(unix)]
const NANOS_PER_SEC: i128 = 1_000_000_000;
#[cfg(unix)]
const COARSE_SECOND_MARGIN_NS: i128 = 1_000_000_000;
#[cfg(unix)]
const COARSE_SUBSEC_MARGIN_NS: i128 = 100_000_000;
const MAX_JOURNAL_RECORDS: usize = 4096;
/// Record bound of journals that do not embed a supervisor final report.
pub(crate) const STANDARD_JOURNAL_RECORD_BYTES: u64 = 4 * 1024 * 1024;
const MAX_PHASE_BYTES: usize = 64;
const MAX_SUBJECT_BYTES: usize = 256;
const MAX_RUN_ID_BYTES: usize = 128;

/// Compile-time contract for one authenticated journal namespace. A spec owns
/// every path, domain, wire-version, and resource bound that can otherwise be
/// confused across durable-state consumers.
pub(crate) trait JournalSpec: Send + Sync + 'static {
    const FORMAT_VERSION: u32;
    const NAMESPACE: &'static str;
    const ROOT_NAME: &'static str;
    const ROOT_LOCK_NAME: &'static str;
    const INSTANCE_LOCK_NAME: &'static str;
    const HEAD_FILE_NAME: &'static str;
    const RECORD_DOMAIN: AuthenticationDomain;
    const HEAD_DOMAIN: AuthenticationDomain;
    const MAX_RECORDS: usize;
    const MAX_RECORD_BYTES: u64;
    const MAX_TOTAL_BYTES: u64;
    const MAX_PHASE_BYTES: usize;
    const MAX_SUBJECT_BYTES: usize;
    const MAX_INSTANCE_ID_BYTES: usize;
}

pub(crate) enum CheckpointJournalSpec {}

impl JournalSpec for CheckpointJournalSpec {
    const FORMAT_VERSION: u32 = JOURNAL_FORMAT_VERSION;
    const NAMESPACE: &'static str = "orchestration_checkpoint";
    const ROOT_NAME: &'static str = JOURNAL_ROOT_NAME;
    const ROOT_LOCK_NAME: &'static str = JOURNAL_ROOT_LOCK;
    const INSTANCE_LOCK_NAME: &'static str = RUN_LOCK_NAME;
    const HEAD_FILE_NAME: &'static str = HEAD_FILE_NAME;
    const RECORD_DOMAIN: AuthenticationDomain = RECORD_DOMAIN;
    const HEAD_DOMAIN: AuthenticationDomain = HEAD_DOMAIN;
    const MAX_RECORDS: usize = MAX_JOURNAL_RECORDS;
    // A final_report_planned record embeds a compact supervisor final report of
    // up to 32 MiB as an escaped JSON string (at most twice its size) plus a
    // small envelope: 65 MiB = 2 * 32 MiB + 1 MiB.
    const MAX_RECORD_BYTES: u64 = 65 * 1024 * 1024;
    const MAX_TOTAL_BYTES: u64 = 256 * 1024 * 1024;
    const MAX_PHASE_BYTES: usize = MAX_PHASE_BYTES;
    const MAX_SUBJECT_BYTES: usize = MAX_SUBJECT_BYTES;
    const MAX_INSTANCE_ID_BYTES: usize = MAX_RUN_ID_BYTES;
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct JournalIdentity {
    pub version: u32,
    pub repository: RepositoryAuthBinding,
    pub run_id: String,
    pub journal_id: String,
    pub run_directory_identity: FileIdentity,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct JournalRecord {
    pub version: u32,
    pub identity: JournalIdentity,
    pub sequence: u64,
    pub previous_mac: AuthenticationTag,
    pub phase: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    pub payload: Value,
    pub mac: AuthenticationTag,
}

/// Authenticated journal contents without source physical or key identities.
/// Only export from a fully verified journal may authorize migration input.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct MigratedJournalRecord {
    pub phase: String,
    pub subject: Option<String>,
    pub payload: Value,
}

/// A checkpoint migration can only be constructed after authenticating its
/// complete source journal and decoding each consumer-specific transition.
/// Keeping the fields private prevents callers from substituting unsigned
/// payloads while retaining the source identity used by signed references.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct MigratedCheckpoint {
    source: JournalIdentity,
    source_reference: Vec<u8>,
    records: Vec<MigratedJournalRecord>,
}

impl MigratedCheckpoint {
    pub(crate) fn source_identity(&self) -> &JournalIdentity {
        &self.source
    }

    pub(crate) fn source_reference(&self) -> &[u8] {
        &self.source_reference
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct JournalHead {
    version: u32,
    identity: JournalIdentity,
    sequence: u64,
    last_record_mac: AuthenticationTag,
    record_bytes: u64,
    mac: AuthenticationTag,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawJournalRecord<'a> {
    version: u32,
    identity: JournalIdentity,
    sequence: u64,
    previous_mac: AuthenticationTag,
    phase: String,
    #[serde(default)]
    subject: Option<String>,
    #[serde(borrow)]
    payload: &'a RawValue,
    mac: AuthenticationTag,
}

pub(crate) struct VerifiedSnapshotRecordRef<'a> {
    pub index: usize,
    pub last_index: usize,
    pub sequence: u64,
    pub phase: &'a str,
    pub subject: Option<&'a str>,
    pub payload_json: &'a str,
    pub mac: &'a AuthenticationTag,
}

/// Content SHA-256 and stat timestamp window for a record that was racily clean
/// (not strictly older than the coarse filesystem timestamp uncertainty margin)
/// when verified or appended. A record remains tracked until a subsequent
/// verification re-hashes its bytes at a wall-clock time strictly after
/// `latest_stat_ns + coarse_margin_ns`, preventing same-tick in-place
/// overwrites from hiding once time later advances.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RacyRecordCheck {
    pub(crate) sequence: u64,
    pub(crate) content_sha256: [u8; 32],
    pub(crate) latest_stat_ns: i128,
    pub(crate) coarse_margin_ns: i128,
}

pub(crate) struct AuthenticatedStateJournal<S: JournalSpec> {
    authenticator: RepositoryAuthenticator,
    journal_root: SafeRoot,
    run_root: SafeRoot,
    run_lock: BoundStateLock,
    identity: JournalIdentity,
    records: Vec<JournalRecord>,
    record_macs: Vec<AuthenticationTag>,
    record_count: usize,
    last_record_mac: Option<AuthenticationTag>,
    records_loaded: bool,
    record_bytes: u64,
    records_stat_digest: [u8; 32],
    tail_captured_at_unix_ns: Option<i128>,
    racy_records: Vec<RacyRecordCheck>,
    head_dirty: bool,
    spec: PhantomData<S>,
}

pub(crate) type StateJournal = AuthenticatedStateJournal<CheckpointJournalSpec>;

impl StateJournal {
    pub(crate) fn checkpoint_migration_export(
        authenticator: RepositoryAuthenticator,
        instance_id: &str,
    ) -> Result<MigratedCheckpoint> {
        let journal = Self::open_instance_read_only(authenticator, instance_id)?;
        let originating_worktree = crate::orchestrator::validate_checkpoint_migration(
            journal.records(),
            instance_id,
            journal.authenticator(),
        )?;
        let export = MigratedCheckpoint {
            source: journal.identity().clone(),
            source_reference: crate::orchestrator::checkpoint_migration_source_reference(
                journal.authenticator(),
                journal.identity(),
                originating_worktree.as_deref(),
            )?,
            records: journal
                .records()
                .iter()
                .map(|record| MigratedJournalRecord {
                    phase: record.phase.clone(),
                    subject: record.subject.clone(),
                    payload: record.payload.clone(),
                })
                .collect(),
        };
        journal.verify_boundaries()?;
        Ok(export)
    }

    pub(crate) fn checkpoint_migration_import(
        authenticator: RepositoryAuthenticator,
        instance_id: &str,
        export: &MigratedCheckpoint,
    ) -> Result<JournalIdentity> {
        if export.source.run_id != instance_id {
            bail!("checkpoint migration source belongs to another instance");
        }
        Self::migration_import_identity(authenticator, instance_id, &export.records)
    }
}

impl<S: JournalSpec> AuthenticatedStateJournal<S> {
    pub(crate) fn existing_root(authenticator: &RepositoryAuthenticator) -> Result<SafeRoot> {
        validate_spec::<S>()?;
        authenticator.verify_epoch()?;
        open_existing_journal_root::<S>(authenticator)
    }

    pub(crate) fn create_root(authenticator: &RepositoryAuthenticator) -> Result<SafeRoot> {
        validate_spec::<S>()?;
        authenticator.verify_epoch()?;
        open_or_create_journal_root::<S>(authenticator)
    }

    pub(crate) fn create(authenticator: RepositoryAuthenticator, run_id: &str) -> Result<Self> {
        validate_spec::<S>()?;
        validate_instance_id::<S>(run_id)?;
        authenticator.verify_epoch()?;
        let journal_root = open_or_create_journal_root::<S>(&authenticator)?;
        let root_lock = BoundStateLock::acquire(&journal_root, S::ROOT_LOCK_NAME)?;
        root_lock.verify(&journal_root)?;
        let reserved = journal_root
            .reserve_direct_child_directory(run_id)
            .with_context(|| {
                format!(
                    "checkpoint run id '{run_id}' already exists or could not be reserved; choose a new run id"
                )
            })?;
        reserved.verify(&journal_root)?;
        let run_root = SafeRoot::open_existing(reserved.path())?;
        let run_lock = BoundStateLock::try_acquire_exclusive(&run_root, S::INSTANCE_LOCK_NAME)
            .with_context(|| format!("{} instance is already active", S::NAMESPACE))?;
        let identity = JournalIdentity {
            version: S::FORMAT_VERSION,
            repository: authenticator.binding().clone(),
            run_id: run_id.to_string(),
            journal_id: random_identifier()?,
            run_directory_identity: run_root.identity().clone(),
        };
        root_lock.verify(&journal_root)?;
        let journal = Self {
            authenticator,
            journal_root,
            run_root,
            run_lock,
            identity,
            records: Vec::new(),
            record_macs: Vec::new(),
            record_count: 0,
            last_record_mac: None,
            records_loaded: true,
            record_bytes: 0,
            records_stat_digest: initial_records_stat_digest(),
            tail_captured_at_unix_ns: current_unix_time_ns(),
            racy_records: Vec::new(),
            head_dirty: false,
            spec: PhantomData,
        };
        journal.verify_boundaries()?;
        Ok(journal)
    }

    /// Opens an existing deterministic instance or initializes its reserved
    /// directory when no durable journal effect exists yet.
    ///
    /// This closes the crash window between reserving an instance directory
    /// and publishing its first record. Recovery never removes or replaces a
    /// directory: an existing instance is initialized only while both locks
    /// are held and its bounded inventory proves that it has no record, head,
    /// or temporary publication residue.
    pub(crate) fn open_or_initialize(
        authenticator: RepositoryAuthenticator,
        run_id: &str,
    ) -> Result<Self> {
        Self::open_or_initialize_for_migration(authenticator, run_id, false)
    }

    fn open_or_initialize_for_migration(
        authenticator: RepositoryAuthenticator,
        run_id: &str,
        discard_unpublished_initial_temp: bool,
    ) -> Result<Self> {
        validate_spec::<S>()?;
        validate_instance_id::<S>(run_id)?;
        authenticator.verify_epoch()?;
        let journal_root = open_or_create_journal_root::<S>(&authenticator)?;
        let root_lock = BoundStateLock::acquire(&journal_root, S::ROOT_LOCK_NAME)?;
        root_lock.verify(&journal_root)?;
        let existed = journal_root.direct_child_exists(run_id)?;
        let reserved = if existed {
            journal_root
                .bind_existing_direct_child_directory(run_id)
                .with_context(|| format!("{} instance is missing or unsafe", S::NAMESPACE))?
        } else {
            journal_root
                .reserve_direct_child_directory(run_id)
                .with_context(|| format!("failed to reserve {} instance", S::NAMESPACE))?
        };
        reserved.verify(&journal_root)?;
        let run_root = SafeRoot::open_existing(reserved.path())?;
        let run_lock = BoundStateLock::try_acquire_exclusive(&run_root, S::INSTANCE_LOCK_NAME)
            .with_context(|| format!("{} instance is active elsewhere", S::NAMESPACE))?;
        let inventory = inventory_run_directory::<S>(&run_root)?;
        let had_records = !inventory.records.is_empty();

        let mut journal = if !had_records {
            // The enclosing authenticated migration intent pins the complete
            // replacement input. A sole unpublished first-record temp has no
            // authoritative effect and can be durably discarded on retry.
            // Ordinary journal opening retains its stricter refusal semantics.
            if discard_unpublished_initial_temp
                && !inventory.head_exists
                && inventory.head_temps.is_empty()
            {
                if let [(1, name)] = inventory.record_temps.as_slice() {
                    run_lock.verify(&run_root)?;
                    remove_bound_temp::<S>(&run_root, name)?;
                    sync_parent_directory(run_root.path())?;
                    run_lock.verify(&run_root)?;
                }
            }
            let inventory = inventory_run_directory::<S>(&run_root)?;
            if inventory.head_exists
                || !inventory.record_temps.is_empty()
                || !inventory.head_temps.is_empty()
            {
                bail!(
                    "{} empty instance has publication residue and cannot be initialized",
                    S::NAMESPACE
                );
            }
            let identity = JournalIdentity {
                version: S::FORMAT_VERSION,
                repository: authenticator.binding().clone(),
                run_id: run_id.to_string(),
                journal_id: random_identifier()?,
                run_directory_identity: run_root.identity().clone(),
            };
            Self {
                authenticator,
                journal_root,
                run_root,
                run_lock,
                identity,
                records: Vec::new(),
                record_macs: Vec::new(),
                record_count: 0,
                last_record_mac: None,
                records_loaded: true,
                record_bytes: 0,
                records_stat_digest: initial_records_stat_digest(),
                tail_captured_at_unix_ns: current_unix_time_ns(),
                racy_records: Vec::new(),
                head_dirty: false,
                spec: PhantomData,
            }
        } else {
            let first = inventory
                .records
                .get(&1)
                .context("authenticated journal has records but no first record")?;
            let bytes =
                BoundedRegularReader::read_direct(&run_root, &first.name, S::MAX_RECORD_BYTES)?;
            let locator: JournalRecord = serde_json::from_slice(&bytes)
                .with_context(|| format!("{} first record locator is malformed", S::NAMESPACE))?;
            validate_identity::<S>(&locator.identity)?;
            authenticator.verify_repository_binding(&locator.identity.repository)?;
            if locator.sequence != 1
                || locator.identity.run_id != run_id
                || locator.identity.run_directory_identity != *run_root.identity()
            {
                bail!(
                    "{} first record locator has the wrong instance binding",
                    S::NAMESPACE
                );
            }
            Self {
                authenticator,
                journal_root,
                run_root,
                run_lock,
                identity: locator.identity,
                records: Vec::new(),
                record_macs: Vec::new(),
                record_count: 0,
                last_record_mac: None,
                records_loaded: true,
                record_bytes: 0,
                records_stat_digest: initial_records_stat_digest(),
                tail_captured_at_unix_ns: None,
                racy_records: Vec::new(),
                head_dirty: false,
                spec: PhantomData,
            }
        };
        if had_records {
            journal.load_and_recover()?;
        }
        root_lock.verify(&journal.journal_root)?;
        journal.verify_boundaries()?;
        Ok(journal)
    }

    pub(crate) fn open(
        authenticator: RepositoryAuthenticator,
        expected: &JournalIdentity,
    ) -> Result<Self> {
        Self::open_for_recovery(authenticator, expected, false, true)
    }

    fn open_for_recovery(
        authenticator: RepositoryAuthenticator,
        expected: &JournalIdentity,
        require_published_head: bool,
        recover: bool,
    ) -> Result<Self> {
        validate_spec::<S>()?;
        validate_identity::<S>(expected)?;
        authenticator.verify_epoch()?;
        authenticator.verify_repository_binding(&expected.repository)?;
        let journal_root = open_existing_journal_root::<S>(&authenticator)?;
        let reserved = journal_root
            .bind_existing_direct_child_directory(&expected.run_id)
            .context("authenticated checkpoint run directory is missing or unsafe")?;
        let run_root = SafeRoot::open_existing(reserved.path())?;
        if run_root.identity() != &expected.run_directory_identity {
            bail!("authenticated checkpoint run directory identity changed");
        }
        let run_lock = if require_published_head {
            BoundStateLock::try_acquire_existing_exclusive(&run_root, S::INSTANCE_LOCK_NAME)?
        } else {
            BoundStateLock::try_acquire_exclusive(&run_root, S::INSTANCE_LOCK_NAME)
                .with_context(|| format!("{} instance is active elsewhere", S::NAMESPACE))?
        };
        let mut journal = Self {
            authenticator,
            journal_root,
            run_root,
            run_lock,
            identity: expected.clone(),
            records: Vec::new(),
            record_macs: Vec::new(),
            record_count: 0,
            last_record_mac: None,
            records_loaded: true,
            record_bytes: 0,
            records_stat_digest: initial_records_stat_digest(),
            tail_captured_at_unix_ns: None,
            racy_records: Vec::new(),
            head_dirty: false,
            spec: PhantomData,
        };
        // The producer may finish its first append. A supervisor reopening an
        // existing run needs a published head before it may recover its tail.
        if require_published_head && !journal.run_root.direct_child_exists(S::HEAD_FILE_NAME)? {
            bail!("authenticated journal head is missing; recovery is required");
        }
        if recover {
            journal.load_and_recover()?;
        } else {
            let _ = journal.load_for_recovery()?;
        }
        journal.verify_boundaries()?;
        Ok(journal)
    }

    /// Opens an existing authenticated journal in streaming snapshot mode:
    /// every published record is read from disk and its full HMAC-SHA256 chain
    /// and head are verified identically to `open`, while avoiding allocating
    /// `serde_json::Value` trees for historical snapshot payloads.
    pub(crate) fn open_for_snapshot(
        authenticator: RepositoryAuthenticator,
        expected: &JournalIdentity,
        mut on_record: impl FnMut(VerifiedSnapshotRecordRef<'_>) -> Result<()>,
    ) -> Result<Self> {
        validate_spec::<S>()?;
        validate_identity::<S>(expected)?;
        authenticator.verify_epoch()?;
        authenticator.verify_repository_binding(&expected.repository)?;
        let journal_root = open_existing_journal_root::<S>(&authenticator)?;
        let reserved = journal_root
            .bind_existing_direct_child_directory(&expected.run_id)
            .context("authenticated checkpoint run directory is missing or unsafe")?;
        let run_root = SafeRoot::open_existing(reserved.path())?;
        if run_root.identity() != &expected.run_directory_identity {
            bail!("authenticated checkpoint run directory identity changed");
        }
        let run_lock = BoundStateLock::try_acquire_exclusive(&run_root, S::INSTANCE_LOCK_NAME)
            .with_context(|| format!("{} instance is active elsewhere", S::NAMESPACE))?;
        let mut journal = Self {
            authenticator,
            journal_root,
            run_root,
            run_lock,
            identity: expected.clone(),
            records: Vec::new(),
            record_macs: Vec::new(),
            record_count: 0,
            last_record_mac: None,
            records_loaded: false,
            record_bytes: 0,
            records_stat_digest: initial_records_stat_digest(),
            tail_captured_at_unix_ns: None,
            racy_records: Vec::new(),
            head_dirty: false,
            spec: PhantomData,
        };
        let (inventory, head_needs_recovery, last_record_sha256) =
            journal.load_snapshot_for_recovery(&mut on_record)?;
        if journal.recover_temporary_files(&inventory)? {
            let refreshed = inventory_run_directory::<S>(&journal.run_root)?;
            journal.refresh_after_temp_recovery(&inventory, &refreshed, last_record_sha256);
        }
        if head_needs_recovery {
            journal.write_head()?;
        }
        journal.head_dirty = false;
        journal.verify_boundaries()?;
        Ok(journal)
    }

    /// Reopens an already-verified snapshot journal in O(1) for append or read
    /// when the caller holds the outer serialization lock. Verifies the journal
    /// directory inventory (exact contiguous record count, no crash residue,
    /// private regular files, and per-record stat metadata digest), re-hashes
    /// any racily clean records against their verified content SHA-256 (settling
    /// them only once verified strictly after their coarse timestamp uncertainty
    /// window), and authenticates `.head.json` against the expected sequence,
    /// terminal MAC, and byte total. Returns `Ok(None)` if anything changed on
    /// disk or the wall clock moved backwards so the caller falls back to full
    /// 1..N verification.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn open_verified_tail_for_snapshot(
        authenticator: RepositoryAuthenticator,
        expected: &JournalIdentity,
        expected_record_count: usize,
        expected_last_mac: &AuthenticationTag,
        expected_record_bytes: u64,
        expected_records_stat_digest: &[u8; 32],
        expected_captured_at_unix_ns: Option<i128>,
        expected_racy_records: &[RacyRecordCheck],
    ) -> Result<Option<Self>> {
        #[cfg(not(unix))]
        {
            let _ = (
                authenticator,
                expected,
                expected_record_count,
                expected_last_mac,
                expected_record_bytes,
                expected_records_stat_digest,
                expected_captured_at_unix_ns,
                expected_racy_records,
            );
            return Ok(None);
        }
        #[cfg(unix)]
        {
            if expected_record_count == 0
                || expected_record_count > S::MAX_RECORDS
                || expected_racy_records.len() > expected_record_count
            {
                return Ok(None);
            }
            let Some(captured_at_unix_ns) = expected_captured_at_unix_ns else {
                return Ok(None);
            };
            validate_spec::<S>()?;
            validate_identity::<S>(expected)?;
            authenticator.verify_epoch()?;
            authenticator.verify_repository_binding(&expected.repository)?;
            let journal_root = open_existing_journal_root::<S>(&authenticator)?;
            let reserved = journal_root
                .bind_existing_direct_child_directory(&expected.run_id)
                .context("authenticated checkpoint run directory is missing or unsafe")?;
            let run_root = SafeRoot::open_existing(reserved.path())?;
            if run_root.identity() != &expected.run_directory_identity {
                return Ok(None);
            }
            let run_lock = BoundStateLock::try_acquire_exclusive(&run_root, S::INSTANCE_LOCK_NAME)
                .with_context(|| format!("{} instance is active elsewhere", S::NAMESPACE))?;
            let mut journal = Self {
                authenticator,
                journal_root,
                run_root,
                run_lock,
                identity: expected.clone(),
                records: Vec::new(),
                record_macs: Vec::new(),
                record_count: expected_record_count,
                last_record_mac: Some(expected_last_mac.clone()),
                records_loaded: false,
                record_bytes: expected_record_bytes,
                records_stat_digest: *expected_records_stat_digest,
                tail_captured_at_unix_ns: None,
                racy_records: Vec::new(),
                head_dirty: false,
                spec: PhantomData,
            };
            journal.verify_boundaries()?;
            let inventory = inventory_run_directory::<S>(&journal.run_root)?;
            if !inventory.head_exists
                || !inventory.record_temps.is_empty()
                || !inventory.head_temps.is_empty()
                || inventory.records.len() != expected_record_count
                || inventory.records_stat_digest != *expected_records_stat_digest
            {
                return Ok(None);
            }
            for (idx, (sequence, record)) in inventory.records.iter().enumerate() {
                let expected_seq = u64::try_from(idx)
                    .ok()
                    .and_then(|value| value.checked_add(1));
                if Some(*sequence) != expected_seq || record.nlink != 1 {
                    return Ok(None);
                }
            }
            if journal.verify_head_exact(true).is_err() {
                return Ok(None);
            }
            let Some((verify_end_ns, remaining_racy_records)) = verify_and_settle_racy_records::<S>(
                &journal.run_root,
                &inventory,
                Some(captured_at_unix_ns),
                expected_racy_records,
            ) else {
                return Ok(None);
            };
            journal.tail_captured_at_unix_ns = Some(verify_end_ns);
            journal.racy_records = remaining_racy_records;
            journal.verify_boundaries()?;
            Ok(Some(journal))
        }
    }

    /// Opens an existing authenticated journal without creating locks,
    /// scavenging crash residue, repairing its head, or publishing state.
    /// Transitional journals are refused instead of recovered.
    pub(crate) fn open_existing_read_only(
        authenticator: RepositoryAuthenticator,
        expected: &JournalIdentity,
    ) -> Result<Self> {
        validate_spec::<S>()?;
        validate_identity::<S>(expected)?;
        authenticator.verify_epoch()?;
        authenticator.verify_repository_binding(&expected.repository)?;
        let journal_root = open_existing_journal_root::<S>(&authenticator)?;
        let reserved = journal_root
            .bind_existing_direct_child_directory(&expected.run_id)
            .context("authenticated checkpoint run directory is missing or unsafe")?;
        let run_root = SafeRoot::open_existing(reserved.path())?;
        if run_root.identity() != &expected.run_directory_identity {
            bail!("authenticated checkpoint run directory identity changed");
        }
        let run_lock =
            BoundStateLock::try_acquire_existing_exclusive(&run_root, S::INSTANCE_LOCK_NAME)?;
        let mut journal = Self {
            authenticator,
            journal_root,
            run_root,
            run_lock,
            identity: expected.clone(),
            records: Vec::new(),
            record_macs: Vec::new(),
            record_count: 0,
            last_record_mac: None,
            records_loaded: true,
            record_bytes: 0,
            records_stat_digest: initial_records_stat_digest(),
            tail_captured_at_unix_ns: None,
            racy_records: Vec::new(),
            head_dirty: false,
            spec: PhantomData,
        };
        journal.load_without_recovery()?;
        journal.verify_boundaries()?;
        Ok(journal)
    }

    /// Read-only streaming snapshot variant of `open_existing_read_only`.
    /// Verifies every record's full HMAC-SHA256 chain and exact head without
    /// allocating `serde_json::Value` trees for historical snapshot payloads.
    pub(crate) fn open_existing_read_only_for_snapshot(
        authenticator: RepositoryAuthenticator,
        expected: &JournalIdentity,
        mut on_record: impl FnMut(VerifiedSnapshotRecordRef<'_>) -> Result<()>,
    ) -> Result<Self> {
        validate_spec::<S>()?;
        validate_identity::<S>(expected)?;
        authenticator.verify_epoch()?;
        authenticator.verify_repository_binding(&expected.repository)?;
        let journal_root = open_existing_journal_root::<S>(&authenticator)?;
        let reserved = journal_root
            .bind_existing_direct_child_directory(&expected.run_id)
            .context("authenticated checkpoint run directory is missing or unsafe")?;
        let run_root = SafeRoot::open_existing(reserved.path())?;
        if run_root.identity() != &expected.run_directory_identity {
            bail!("authenticated checkpoint run directory identity changed");
        }
        let run_lock =
            BoundStateLock::try_acquire_existing_exclusive(&run_root, S::INSTANCE_LOCK_NAME)?;
        let mut journal = Self {
            authenticator,
            journal_root,
            run_root,
            run_lock,
            identity: expected.clone(),
            records: Vec::new(),
            record_macs: Vec::new(),
            record_count: 0,
            last_record_mac: None,
            records_loaded: false,
            record_bytes: 0,
            records_stat_digest: initial_records_stat_digest(),
            tail_captured_at_unix_ns: None,
            racy_records: Vec::new(),
            head_dirty: false,
            spec: PhantomData,
        };
        journal.load_snapshot_without_recovery(&mut on_record)?;
        journal.verify_boundaries()?;
        Ok(journal)
    }

    /// Opens a stable instance when its authenticated identity is not stored by
    /// the caller. The first record is locator material only: its identity is
    /// structurally bounded, then the normal `open` path authenticates the
    /// complete chain before any payload becomes authoritative.
    pub(crate) fn open_instance(
        authenticator: RepositoryAuthenticator,
        instance_id: &str,
    ) -> Result<Self> {
        let identity = Self::locate_instance(&authenticator, instance_id)?;
        Self::open(authenticator, &identity)
    }

    pub(crate) fn open_published_instance(
        authenticator: RepositoryAuthenticator,
        instance_id: &str,
    ) -> Result<Self> {
        let identity = Self::locate_instance(&authenticator, instance_id)?;
        Self::open_for_recovery(authenticator, &identity, true, true)
    }

    /// Prove absence of the instance directory without opening any records or
    /// initializing state. A missing record cannot establish instance absence.
    pub(crate) fn instance_is_absent(
        authenticator: &RepositoryAuthenticator,
        instance_id: &str,
    ) -> Result<bool> {
        validate_spec::<S>()?;
        validate_instance_id::<S>(instance_id)?;
        let state_root = authenticator.state_root();
        if !state_root.direct_child_exists(S::ROOT_NAME)? {
            let registry_lock = BoundStateLock::try_acquire_optional_existing_exclusive(
                state_root,
                S::ROOT_LOCK_NAME,
            )?;
            authenticator.verify_epoch()?;
            state_root.verify()?;
            if state_root.direct_child_exists(S::ROOT_NAME)? {
                bail!("checkpoint journal root appeared during instance inspection");
            }
            match registry_lock {
                Some(lock) => lock.verify(state_root)?,
                None if state_root.direct_child_exists(S::ROOT_LOCK_NAME)? => {
                    bail!("checkpoint journal registry lock appeared during instance inspection");
                }
                None => {}
            }
            return Ok(true);
        }

        let journal_root = open_existing_journal_root::<S>(authenticator)?;
        let root_lock = BoundStateLock::try_acquire_optional_existing_exclusive(
            &journal_root,
            S::ROOT_LOCK_NAME,
        )?;
        let absent = !journal_root.direct_child_exists(instance_id)?;
        authenticator.verify_epoch()?;
        state_root.verify()?;
        journal_root.verify()?;
        match root_lock {
            Some(lock) => lock.verify(&journal_root)?,
            // A publisher may have created the lock after the nonblocking probe.
            None if journal_root.direct_child_exists(S::ROOT_LOCK_NAME)? => {
                bail!("checkpoint journal root lock appeared during instance inspection");
            }
            None => {}
        }
        Ok(absent)
    }

    /// Authenticate a recoverable published instance under its existing lock,
    /// without removing residue or publishing a repaired head.
    pub(crate) fn inspect_published_instance(
        authenticator: RepositoryAuthenticator,
        instance_id: &str,
    ) -> Result<Self> {
        let identity = Self::locate_instance(&authenticator, instance_id)?;
        Self::open_for_recovery(authenticator, &identity, true, false)
    }

    pub(crate) fn open_instance_read_only(
        authenticator: RepositoryAuthenticator,
        instance_id: &str,
    ) -> Result<Self> {
        let identity = Self::locate_instance(&authenticator, instance_id)?;
        Self::open_existing_read_only(authenticator, &identity)
    }

    /// Verify every published source record without recovering or writing it.
    pub(crate) fn migration_export(
        authenticator: RepositoryAuthenticator,
        instance_id: &str,
    ) -> Result<Vec<MigratedJournalRecord>> {
        let journal = Self::open_instance_read_only(authenticator, instance_id)?;
        let records = journal
            .records()
            .iter()
            .map(|record| MigratedJournalRecord {
                phase: record.phase.clone(),
                subject: record.subject.clone(),
                payload: record.payload.clone(),
            })
            .collect();
        journal.verify_boundaries()?;
        Ok(records)
    }

    /// Export a journal whose writer permits initialization without a first
    /// record. The legacy format has no durable identity until publication;
    /// accept that state only under the verified repository epoch and existing
    /// locks, with no head, record, or temporary publication evidence. Published
    /// instances still require the complete authenticated chain and exact head.
    pub(crate) fn migration_export_initialized(
        authenticator: RepositoryAuthenticator,
        instance_id: &str,
    ) -> Result<Vec<MigratedJournalRecord>> {
        validate_spec::<S>()?;
        validate_instance_id::<S>(instance_id)?;
        authenticator.verify_epoch()?;
        {
            let journal_root = open_existing_journal_root::<S>(&authenticator)?;
            let root_lock =
                BoundStateLock::try_acquire_existing_exclusive(&journal_root, S::ROOT_LOCK_NAME)?;
            let reserved = journal_root.bind_existing_direct_child_directory(instance_id)?;
            let run_root = SafeRoot::open_existing(reserved.path())?;
            let run_lock =
                BoundStateLock::try_acquire_existing_exclusive(&run_root, S::INSTANCE_LOCK_NAME)?;
            let inventory = inventory_run_directory::<S>(&run_root)?;
            if inventory.records.is_empty() {
                if inventory.head_exists
                    || !inventory.record_temps.is_empty()
                    || !inventory.head_temps.is_empty()
                {
                    bail!("{} empty instance has publication residue", S::NAMESPACE);
                }
                run_lock.verify(&run_root)?;
                reserved.verify(&journal_root)?;
                root_lock.verify(&journal_root)?;
                authenticator.verify_epoch()?;
                return Ok(Vec::new());
            }
        }
        Self::migration_export(authenticator, instance_id)
    }

    /// Resume a destination journal only if its authenticated contents are an
    /// exact prefix of the source pinned by the enclosing migration journal.
    /// New records receive destination physical identities and authentication.
    pub(crate) fn migration_import(
        authenticator: RepositoryAuthenticator,
        instance_id: &str,
        records: &[MigratedJournalRecord],
    ) -> Result<()> {
        Self::migration_import_identity(authenticator, instance_id, records).map(|_| ())
    }

    fn migration_import_identity(
        authenticator: RepositoryAuthenticator,
        instance_id: &str,
        records: &[MigratedJournalRecord],
    ) -> Result<JournalIdentity> {
        if records.is_empty() || records.len() > S::MAX_RECORDS {
            bail!("migrated journal has an invalid record count");
        }
        for record in records {
            validate_phase::<S>(&record.phase)?;
            if let Some(subject) = &record.subject {
                validate_subject::<S>(subject)?;
            }
        }
        let mut journal = Self::open_or_initialize_for_migration(authenticator, instance_id, true)?;
        if journal.records().len() > records.len() {
            bail!("migrated destination journal exceeds its authenticated source");
        }
        for (actual, expected) in journal.records().iter().zip(records) {
            if actual.phase != expected.phase
                || actual.subject != expected.subject
                || actual.payload != expected.payload
            {
                bail!("migrated destination journal differs from its authenticated source");
            }
        }
        let imported = journal.records().len();
        for record in &records[imported..] {
            journal.append(&record.phase, record.subject.as_deref(), &record.payload)?;
        }
        journal.verify_boundaries()?;
        Ok(journal.identity().clone())
    }

    fn locate_instance(
        authenticator: &RepositoryAuthenticator,
        instance_id: &str,
    ) -> Result<JournalIdentity> {
        validate_spec::<S>()?;
        validate_instance_id::<S>(instance_id)?;
        authenticator.verify_epoch()?;
        let journal_root = open_existing_journal_root::<S>(authenticator)?;
        let reserved = journal_root
            .bind_existing_direct_child_directory(instance_id)
            .with_context(|| format!("{} instance is missing or unsafe", S::NAMESPACE))?;
        let run_root = SafeRoot::open_existing(reserved.path())?;
        let first_name = record_file_name(1);
        let bytes = BoundedRegularReader::read_direct(&run_root, &first_name, S::MAX_RECORD_BYTES)
            .with_context(|| format!("{} instance has no durable first record", S::NAMESPACE))?;
        let locator: JournalRecord = serde_json::from_slice(&bytes)
            .with_context(|| format!("{} first record locator is malformed", S::NAMESPACE))?;
        validate_identity::<S>(&locator.identity)?;
        if locator.sequence != 1
            || locator.identity.run_id != instance_id
            || locator.identity.run_directory_identity != *run_root.identity()
        {
            bail!(
                "{} first record locator has the wrong instance binding",
                S::NAMESPACE
            );
        }
        Ok(locator.identity)
    }

    pub(crate) fn identity(&self) -> &JournalIdentity {
        &self.identity
    }

    pub(crate) fn root(&self) -> &SafeRoot {
        &self.journal_root
    }

    pub(crate) fn authenticator(&self) -> &RepositoryAuthenticator {
        &self.authenticator
    }

    pub(crate) fn records(&self) -> &[JournalRecord] {
        debug_assert!(
            self.records_loaded,
            "records() called on a snapshot-tail journal"
        );
        &self.records
    }

    pub(crate) fn record_count(&self) -> usize {
        self.record_count
    }

    pub(crate) fn record_bytes(&self) -> u64 {
        self.record_bytes
    }

    pub(crate) fn records_stat_digest(&self) -> [u8; 32] {
        self.records_stat_digest
    }

    pub(crate) fn tail_captured_at_unix_ns(&self) -> Option<i128> {
        self.tail_captured_at_unix_ns
    }

    pub(crate) fn racy_records(&self) -> &[RacyRecordCheck] {
        &self.racy_records
    }

    pub(crate) fn last_record_mac(&self) -> Option<&AuthenticationTag> {
        self.last_record_mac.as_ref()
    }

    pub(crate) fn record_mac(&self, index: usize) -> Option<&AuthenticationTag> {
        self.record_macs.get(index)
    }

    pub(crate) fn instance_id(&self) -> &str {
        &self.identity.run_id
    }

    /// Measure the exact destination-authenticated record without publishing
    /// anything. Oversized individual records fail instead of causing repeated
    /// rollover attempts; a full current instance simply requests rollover.
    pub(crate) fn can_append<T: Serialize>(
        &self,
        phase: &str,
        subject: Option<&str>,
        payload: &T,
    ) -> Result<bool> {
        self.verify_boundaries()?;
        let (_, encoded) = self.encode_next_record(phase, subject, payload)?;
        validate_record_size::<S>(encoded.len(), 0)?;
        let encoded_len = u64::try_from(encoded.len()).context("record length overflowed")?;
        let total = self
            .record_bytes
            .checked_add(encoded_len)
            .context("journal byte total overflowed")?;
        Ok(self.record_count < S::MAX_RECORDS && total <= S::MAX_TOTAL_BYTES)
    }

    pub(crate) fn append<T: Serialize>(
        &mut self,
        phase: &str,
        subject: Option<&str>,
        payload: &T,
    ) -> Result<&JournalRecord> {
        if !self.records_loaded {
            bail!("{} snapshot journal must use append_snapshot", S::NAMESPACE);
        }
        let _ = self.append_inner(phase, subject, payload)?;
        self.records
            .last()
            .context("journal append lost its record")
    }

    pub(crate) fn append_snapshot<T: Serialize>(
        &mut self,
        phase: &str,
        subject: Option<&str>,
        payload: &T,
    ) -> Result<AuthenticationTag> {
        self.append_inner(phase, subject, payload)
    }

    fn append_inner<T: Serialize>(
        &mut self,
        phase: &str,
        subject: Option<&str>,
        payload: &T,
    ) -> Result<AuthenticationTag> {
        validate_phase::<S>(phase)?;
        if let Some(subject) = subject {
            validate_subject::<S>(subject)?;
        }
        if self.record_count >= S::MAX_RECORDS {
            bail!("{} journal reached its bounded record count", S::NAMESPACE);
        }
        self.verify_boundaries()?;
        if self.head_dirty {
            self.publish_head().context(
                "checkpoint journal must rewrite a dirty head before appending another record",
            )?;
        }
        let (record, encoded) = self.encode_next_record(phase, subject, payload)?;
        validate_record_size::<S>(encoded.len(), self.record_bytes)?;
        let name = record_file_name(record.sequence);
        let stat = durable_publish_no_replace::<S>(
            &self.run_root,
            &name,
            record.sequence,
            &encoded,
            || self.verify_boundaries(),
        )?;
        let encoded_len = u64::try_from(encoded.len()).context("record length overflowed")?;
        self.record_bytes = self
            .record_bytes
            .checked_add(encoded_len)
            .context("journal byte total overflowed")?;
        self.records_stat_digest =
            extend_records_stat_digest(self.records_stat_digest, record.sequence, stat);
        record_appended_racy_check(
            stat,
            record.sequence,
            &encoded,
            &mut self.racy_records,
            &mut self.tail_captured_at_unix_ns,
        );
        let mac = record.mac.clone();
        if self.record_macs.len() == self.record_count {
            self.record_macs.push(mac.clone());
        }
        self.record_count = self
            .record_count
            .checked_add(1)
            .context("checkpoint sequence overflowed")?;
        self.last_record_mac = Some(mac.clone());
        if self.records_loaded {
            self.records.push(record);
        }
        self.publish_head()?;
        self.verify_boundaries()?;
        Ok(mac)
    }

    fn encode_next_record<T: Serialize>(
        &self,
        phase: &str,
        subject: Option<&str>,
        payload: &T,
    ) -> Result<(JournalRecord, Vec<u8>)> {
        validate_phase::<S>(phase)?;
        if let Some(subject) = subject {
            validate_subject::<S>(subject)?;
        }
        let sequence = u64::try_from(self.record_count)
            .context("checkpoint sequence overflowed")?
            .checked_add(1)
            .context("checkpoint sequence overflowed")?;
        let previous_mac = self
            .last_record_mac
            .clone()
            .unwrap_or_else(AuthenticationTag::zero);
        let payload = serde_json::to_value(payload).context("failed to encode journal payload")?;
        let mut record = JournalRecord {
            version: S::FORMAT_VERSION,
            identity: self.identity.clone(),
            sequence,
            previous_mac,
            phase: phase.to_string(),
            subject: subject.map(ToOwned::to_owned),
            payload,
            mac: AuthenticationTag::zero(),
        };
        record.mac = self
            .authenticator
            .sign(S::RECORD_DOMAIN, &record_mac_payload(&record)?)?;
        let mut encoded =
            serde_json::to_vec(&record).context("failed to serialize journal record")?;
        encoded.push(b'\n');
        Ok((record, encoded))
    }

    pub(crate) fn into_authenticator(self) -> Result<RepositoryAuthenticator> {
        self.verify_boundaries()?;
        Ok(self.authenticator)
    }

    /// Re-authenticate a possibly published tail while retaining the exclusive
    /// instance lock. Callers must withhold effects if this recovery fails.
    pub(crate) fn recover_failed_append(&mut self) -> Result<()> {
        self.load_and_recover()
    }

    fn load_and_recover(&mut self) -> Result<()> {
        let (inventory, head_needs_recovery, last_record_sha256) = self.load_for_recovery()?;
        // Authenticate the head and its crash window before cleanup, but keep
        // cleanup durable before publishing the recovered head.
        if self.recover_temporary_files(&inventory)? {
            let refreshed = inventory_run_directory::<S>(&self.run_root)?;
            self.refresh_after_temp_recovery(&inventory, &refreshed, last_record_sha256);
        }
        if head_needs_recovery {
            self.write_head()?;
        }
        self.head_dirty = false;
        Ok(())
    }

    fn refresh_after_temp_recovery(
        &mut self,
        before: &RunInventory,
        after: &RunInventory,
        last_record_sha256: Option<[u8; 32]>,
    ) {
        self.records_stat_digest = after.records_stat_digest;
        #[cfg(unix)]
        {
            let Some(now_ns) = current_unix_time_ns() else {
                self.tail_captured_at_unix_ns = None;
                self.racy_records.clear();
                return;
            };
            let Some(prev_capture) = self.tail_captured_at_unix_ns else {
                self.racy_records.clear();
                return;
            };
            if now_ns < prev_capture || before.records.len() != after.records.len() {
                self.tail_captured_at_unix_ns = None;
                self.racy_records.clear();
                return;
            }
            let last_sequence = after.records.keys().next_back().copied();
            for (&sequence, after_entry) in &after.records {
                let Some(before_entry) = before.records.get(&sequence) else {
                    self.tail_captured_at_unix_ns = None;
                    self.racy_records.clear();
                    return;
                };
                if before_entry.stat != after_entry.stat {
                    if Some(sequence) != last_sequence {
                        self.tail_captured_at_unix_ns = None;
                        self.racy_records.clear();
                        return;
                    }
                    let Some(content_sha256) = last_record_sha256 else {
                        self.tail_captured_at_unix_ns = None;
                        self.racy_records.clear();
                        return;
                    };
                    let updated = RacyRecordCheck {
                        sequence,
                        content_sha256,
                        latest_stat_ns: after_entry.stat.latest_stat_ns(),
                        coarse_margin_ns: after_entry.stat.coarse_margin_ns(),
                    };
                    if let Some(existing) = self
                        .racy_records
                        .iter_mut()
                        .find(|check| check.sequence == sequence)
                    {
                        *existing = updated;
                    } else {
                        self.racy_records.push(updated);
                    }
                }
            }
            self.tail_captured_at_unix_ns = Some(now_ns);
        }
        #[cfg(not(unix))]
        {
            let _ = (before, last_record_sha256);
        }
    }

    fn load_for_recovery(&mut self) -> Result<(RunInventory, bool, Option<[u8; 32]>)> {
        self.verify_boundaries()?;
        let inventory = inventory_run_directory::<S>(&self.run_root)?;
        let read_start_ns = current_unix_time_ns();
        let last_index = inventory.records.len().saturating_sub(1);
        let mut records = Vec::with_capacity(inventory.records.len());
        let mut record_macs = Vec::with_capacity(inventory.records.len());
        let mut racy_records = Vec::new();
        let mut last_record_sha256 = None;
        let mut total = 0_u64;
        let mut previous = AuthenticationTag::zero();
        for (expected_index, (sequence, entry)) in inventory.records.iter().enumerate() {
            let expected_sequence = u64::try_from(expected_index)
                .context("checkpoint sequence overflowed")?
                .checked_add(1)
                .context("checkpoint sequence overflowed")?;
            if *sequence != expected_sequence {
                bail!("checkpoint journal has a missing, reordered, or duplicate sequence");
            }
            let bytes =
                self.read_record_for_recovery(&inventory, *sequence, &entry.name, entry.nlink)?;
            total = total
                .checked_add(u64::try_from(bytes.len()).context("record length overflowed")?)
                .context("journal byte total overflowed")?;
            if total > S::MAX_TOTAL_BYTES {
                bail!("{} journal exceeds its aggregate byte bound", S::NAMESPACE);
            }
            let record: JournalRecord = serde_json::from_slice(&bytes)
                .context("checkpoint journal contains a truncated or malformed record")?;
            validate_record::<S>(&record, &self.identity, expected_sequence, &previous)?;
            self.authenticator.verify_tag(
                S::RECORD_DOMAIN,
                &record_mac_payload(&record)?,
                &record.mac,
            )?;
            let maybe_sha = collect_racy_record_if_needed(
                entry.stat,
                read_start_ns,
                *sequence,
                &bytes,
                &mut racy_records,
            );
            if expected_index == last_index && !inventory.record_temps.is_empty() {
                last_record_sha256 = maybe_sha.or_else(|| Some(sha256_bytes(&bytes)));
            }
            previous = record.mac.clone();
            record_macs.push(record.mac.clone());
            records.push(record);
        }
        if records.len() > S::MAX_RECORDS {
            bail!("{} journal exceeds its record-count bound", S::NAMESPACE);
        }
        self.record_count = record_macs.len();
        self.last_record_mac = record_macs.last().cloned();
        self.records = records;
        self.record_macs = record_macs;
        self.records_loaded = true;
        self.record_bytes = total;
        self.records_stat_digest = inventory.records_stat_digest;
        self.tail_captured_at_unix_ns = finalize_capture_time(read_start_ns);
        self.racy_records = racy_records;
        let head_needs_recovery = self.validate_recoverable_head(inventory.head_exists)?;
        Ok((inventory, head_needs_recovery, last_record_sha256))
    }

    fn verify_raw_record<'a>(
        &self,
        bytes: &'a [u8],
        expected_sequence: u64,
        previous: &AuthenticationTag,
        scratch: &mut Vec<u8>,
    ) -> Result<RawJournalRecord<'a>> {
        let raw: RawJournalRecord<'a> = serde_json::from_slice(bytes)
            .context("checkpoint journal contains a truncated or malformed record")?;
        validate_raw_record::<S>(&raw, &self.identity, expected_sequence, previous)?;
        scratch.clear();
        write_raw_record_mac_payload(&raw, scratch)?;
        if self
            .authenticator
            .verify_tag(S::RECORD_DOMAIN, scratch, &raw.mac)
            .is_err()
        {
            // Fallback for any non-canonically formatted JSON payload so
            // canonical Value-based MAC verification remains 100% compatible.
            let payload_value: Value = serde_json::from_str(raw.payload.get())
                .context("checkpoint journal contains a truncated or malformed record")?;
            scratch.clear();
            serde_json::to_writer(
                &mut *scratch,
                &(
                    raw.version,
                    &raw.identity,
                    raw.sequence,
                    &raw.previous_mac,
                    &raw.phase,
                    &raw.subject,
                    &payload_value,
                ),
            )
            .context("failed to encode checkpoint record MAC payload")?;
            self.authenticator
                .verify_tag(S::RECORD_DOMAIN, scratch, &raw.mac)?;
        }
        Ok(raw)
    }

    fn load_snapshot_for_recovery(
        &mut self,
        on_record: &mut impl FnMut(VerifiedSnapshotRecordRef<'_>) -> Result<()>,
    ) -> Result<(RunInventory, bool, Option<[u8; 32]>)> {
        self.verify_boundaries()?;
        let inventory = inventory_run_directory::<S>(&self.run_root)?;
        let read_start_ns = current_unix_time_ns();
        let count = inventory.records.len();
        if count > S::MAX_RECORDS {
            bail!("{} journal exceeds its record-count bound", S::NAMESPACE);
        }
        let last_index = count.saturating_sub(1);
        let mut record_macs = Vec::with_capacity(count);
        let mut racy_records = Vec::new();
        let mut last_record_sha256 = None;
        let mut mac_scratch = Vec::new();
        let mut total = 0_u64;
        let mut previous = AuthenticationTag::zero();
        for (expected_index, (sequence, entry)) in inventory.records.iter().enumerate() {
            let expected_sequence = u64::try_from(expected_index)
                .context("checkpoint sequence overflowed")?
                .checked_add(1)
                .context("checkpoint sequence overflowed")?;
            if *sequence != expected_sequence {
                bail!("checkpoint journal has a missing, reordered, or duplicate sequence");
            }
            let bytes =
                self.read_record_for_recovery(&inventory, *sequence, &entry.name, entry.nlink)?;
            total = total
                .checked_add(u64::try_from(bytes.len()).context("record length overflowed")?)
                .context("journal byte total overflowed")?;
            if total > S::MAX_TOTAL_BYTES {
                bail!("{} journal exceeds its aggregate byte bound", S::NAMESPACE);
            }
            let raw =
                self.verify_raw_record(&bytes, expected_sequence, &previous, &mut mac_scratch)?;
            on_record(VerifiedSnapshotRecordRef {
                index: expected_index,
                last_index,
                sequence: raw.sequence,
                phase: &raw.phase,
                subject: raw.subject.as_deref(),
                payload_json: raw.payload.get(),
                mac: &raw.mac,
            })?;
            let maybe_sha = collect_racy_record_if_needed(
                entry.stat,
                read_start_ns,
                *sequence,
                &bytes,
                &mut racy_records,
            );
            if expected_index == last_index && !inventory.record_temps.is_empty() {
                last_record_sha256 = maybe_sha.or_else(|| Some(sha256_bytes(&bytes)));
            }
            previous = raw.mac.clone();
            record_macs.push(raw.mac);
        }
        self.record_count = record_macs.len();
        self.last_record_mac = record_macs.last().cloned();
        self.records.clear();
        self.record_macs = record_macs;
        self.records_loaded = false;
        self.record_bytes = total;
        self.records_stat_digest = inventory.records_stat_digest;
        self.tail_captured_at_unix_ns = finalize_capture_time(read_start_ns);
        self.racy_records = racy_records;
        let head_needs_recovery = self.validate_recoverable_head(inventory.head_exists)?;
        Ok((inventory, head_needs_recovery, last_record_sha256))
    }

    fn load_snapshot_without_recovery(
        &mut self,
        on_record: &mut impl FnMut(VerifiedSnapshotRecordRef<'_>) -> Result<()>,
    ) -> Result<()> {
        self.verify_boundaries()?;
        let inventory = inventory_run_directory::<S>(&self.run_root)?;
        let read_start_ns = current_unix_time_ns();
        if !inventory.record_temps.is_empty() || !inventory.head_temps.is_empty() {
            bail!("authenticated journal has crash residue requiring recovery");
        }
        let count = inventory.records.len();
        if count > S::MAX_RECORDS {
            bail!("{} journal exceeds its record-count bound", S::NAMESPACE);
        }
        let last_index = count.saturating_sub(1);
        let mut record_macs = Vec::with_capacity(count);
        let mut racy_records = Vec::new();
        let mut mac_scratch = Vec::new();
        let mut total = 0_u64;
        let mut previous = AuthenticationTag::zero();
        for (expected_index, (sequence, entry)) in inventory.records.iter().enumerate() {
            let expected_sequence = u64::try_from(expected_index)
                .context("checkpoint sequence overflowed")?
                .checked_add(1)
                .context("checkpoint sequence overflowed")?;
            if *sequence != expected_sequence {
                bail!("checkpoint journal has a missing, reordered, or duplicate sequence");
            }
            let bytes = read_record_direct_pinned::<S>(&self.run_root, &entry.name)?;
            total = total
                .checked_add(u64::try_from(bytes.len()).context("record length overflowed")?)
                .context("journal byte total overflowed")?;
            if total > S::MAX_TOTAL_BYTES {
                bail!("{} journal exceeds its aggregate byte bound", S::NAMESPACE);
            }
            let raw =
                self.verify_raw_record(&bytes, expected_sequence, &previous, &mut mac_scratch)?;
            on_record(VerifiedSnapshotRecordRef {
                index: expected_index,
                last_index,
                sequence: raw.sequence,
                phase: &raw.phase,
                subject: raw.subject.as_deref(),
                payload_json: raw.payload.get(),
                mac: &raw.mac,
            })?;
            let _ = collect_racy_record_if_needed(
                entry.stat,
                read_start_ns,
                *sequence,
                &bytes,
                &mut racy_records,
            );
            previous = raw.mac.clone();
            record_macs.push(raw.mac);
        }
        self.record_count = record_macs.len();
        self.last_record_mac = record_macs.last().cloned();
        self.records.clear();
        self.record_macs = record_macs;
        self.records_loaded = false;
        self.record_bytes = total;
        self.records_stat_digest = inventory.records_stat_digest;
        self.tail_captured_at_unix_ns = finalize_capture_time(read_start_ns);
        self.racy_records = racy_records;
        self.verify_head_exact(inventory.head_exists)
    }

    fn read_record_for_recovery(
        &self,
        inventory: &RunInventory,
        sequence: u64,
        name: &std::ffi::OsStr,
        nlink: u64,
    ) -> Result<Vec<u8>> {
        #[cfg(unix)]
        if nlink == 2 {
            self.verify_boundaries()?;
            // Inventory has proved that only the final published record has
            // two links, both inside this run and bound to its matching temp.
            // Read without unlinking: the complete MAC chain must authenticate
            // before recover_temporary_files may remove the publication temp.
            let [(temp_sequence, temp_name)] = inventory.record_temps.as_slice() else {
                bail!("published checkpoint record has ambiguous crash residue");
            };
            if *temp_sequence != sequence
                || inventory.records.keys().next_back().copied() != Some(sequence)
            {
                bail!("published checkpoint record has no matching final crash temp");
            }
            return BoundedRegularReader::read_direct_published_pair(
                &self.run_root,
                name,
                temp_name,
                S::MAX_RECORD_BYTES,
            );
        }
        #[cfg(not(unix))]
        let _ = (inventory, sequence, nlink);
        read_record_direct_pinned::<S>(&self.run_root, name)
    }

    fn load_without_recovery(&mut self) -> Result<()> {
        self.verify_boundaries()?;
        let inventory = inventory_run_directory::<S>(&self.run_root)?;
        let read_start_ns = current_unix_time_ns();
        if !inventory.record_temps.is_empty() || !inventory.head_temps.is_empty() {
            bail!("authenticated journal has crash residue requiring recovery");
        }
        let mut records = Vec::with_capacity(inventory.records.len());
        let mut record_macs = Vec::with_capacity(inventory.records.len());
        let mut racy_records = Vec::new();
        let mut total = 0_u64;
        let mut previous = AuthenticationTag::zero();
        for (expected_index, (sequence, entry)) in inventory.records.iter().enumerate() {
            let expected_sequence = u64::try_from(expected_index)
                .context("checkpoint sequence overflowed")?
                .checked_add(1)
                .context("checkpoint sequence overflowed")?;
            if *sequence != expected_sequence {
                bail!("checkpoint journal has a missing, reordered, or duplicate sequence");
            }
            let bytes = read_record_direct_pinned::<S>(&self.run_root, &entry.name)?;
            total = total
                .checked_add(u64::try_from(bytes.len()).context("record length overflowed")?)
                .context("journal byte total overflowed")?;
            if total > S::MAX_TOTAL_BYTES {
                bail!("{} journal exceeds its aggregate byte bound", S::NAMESPACE);
            }
            let record: JournalRecord = serde_json::from_slice(&bytes)
                .context("checkpoint journal contains a truncated or malformed record")?;
            validate_record::<S>(&record, &self.identity, expected_sequence, &previous)?;
            self.authenticator.verify_tag(
                S::RECORD_DOMAIN,
                &record_mac_payload(&record)?,
                &record.mac,
            )?;
            let _ = collect_racy_record_if_needed(
                entry.stat,
                read_start_ns,
                *sequence,
                &bytes,
                &mut racy_records,
            );
            previous = record.mac.clone();
            record_macs.push(record.mac.clone());
            records.push(record);
        }
        if records.len() > S::MAX_RECORDS {
            bail!("{} journal exceeds its record-count bound", S::NAMESPACE);
        }
        self.record_count = record_macs.len();
        self.last_record_mac = record_macs.last().cloned();
        self.records = records;
        self.record_macs = record_macs;
        self.records_loaded = true;
        self.record_bytes = total;
        self.records_stat_digest = inventory.records_stat_digest;
        self.tail_captured_at_unix_ns = finalize_capture_time(read_start_ns);
        self.racy_records = racy_records;
        self.verify_head_exact(inventory.head_exists)
    }

    fn verify_head_exact(&self, head_exists: bool) -> Result<()> {
        if !head_exists {
            bail!("authenticated journal head is missing; recovery is required");
        }
        let last_sequence =
            u64::try_from(self.record_count).context("checkpoint count overflowed")?;
        let last_mac = self
            .last_record_mac
            .clone()
            .context("authenticated journal has a head but no durable record")?;
        let bytes = BoundedRegularReader::read_direct(
            &self.run_root,
            S::HEAD_FILE_NAME,
            S::MAX_RECORD_BYTES,
        )?;
        let head: JournalHead = serde_json::from_slice(&bytes)
            .context("checkpoint journal head is truncated or malformed")?;
        validate_head::<S>(&head, &self.identity)?;
        self.authenticator
            .verify_tag(S::HEAD_DOMAIN, &head_mac_payload(&head)?, &head.mac)?;
        if head.sequence != last_sequence
            || head.last_record_mac != last_mac
            || head.record_bytes != self.record_bytes
        {
            bail!("authenticated journal head does not exactly match its published tail; recovery is required");
        }
        Ok(())
    }

    fn recover_temporary_files(&self, inventory: &RunInventory) -> Result<bool> {
        if inventory.head_temps.len() > 1 || inventory.record_temps.len() > 1 {
            bail!("checkpoint journal has ambiguous crash residue");
        }
        let mut modified = false;
        if let Some(name) = inventory.head_temps.first() {
            remove_bound_temp::<S>(&self.run_root, name)?;
            modified = true;
        }
        if let Some((sequence, name)) = inventory.record_temps.first() {
            let last = u64::try_from(self.record_count).context("checkpoint count overflowed")?;
            if *sequence == last {
                let final_name = record_file_name(*sequence);
                remove_published_hardlink_residue::<S>(&self.run_root, name, &final_name)?;
            } else if *sequence == last.saturating_add(1) {
                remove_bound_temp::<S>(&self.run_root, name)?;
            } else {
                bail!("checkpoint journal temp does not belong to the final unpublished tail");
            }
            modified = true;
        }
        if modified {
            sync_parent_directory(self.run_root.path())?;
        }
        Ok(modified)
    }

    fn validate_recoverable_head(&self, head_exists: bool) -> Result<bool> {
        let last_sequence =
            u64::try_from(self.record_count).context("checkpoint count overflowed")?;
        let last_mac = self
            .last_record_mac
            .clone()
            .unwrap_or_else(AuthenticationTag::zero);
        if !head_exists {
            if last_sequence != 1 {
                bail!("checkpoint journal head is missing outside the recoverable first append");
            }
            return Ok(true);
        }
        let bytes = BoundedRegularReader::read_direct(
            &self.run_root,
            S::HEAD_FILE_NAME,
            S::MAX_RECORD_BYTES,
        )?;
        let head: JournalHead = serde_json::from_slice(&bytes)
            .context("checkpoint journal head is truncated or malformed")?;
        validate_head::<S>(&head, &self.identity)?;
        self.authenticator
            .verify_tag(S::HEAD_DOMAIN, &head_mac_payload(&head)?, &head.mac)?;
        if head.sequence > last_sequence {
            bail!("checkpoint journal published tail was truncated");
        }
        if head.sequence == last_sequence {
            if head.last_record_mac != last_mac || head.record_bytes != self.record_bytes {
                bail!("checkpoint journal head does not match its published tail");
            }
            return Ok(false);
        }
        if head.sequence.saturating_add(1) != last_sequence {
            bail!("checkpoint journal head rollback exceeds the single crash window");
        }
        let indexed = usize::try_from(head.sequence).context("head sequence overflowed")?;
        let expected_old_mac = if indexed == 0 {
            AuthenticationTag::zero()
        } else {
            self.record_macs[indexed - 1].clone()
        };
        if head.last_record_mac != expected_old_mac || head.record_bytes >= self.record_bytes {
            bail!("checkpoint journal head rollback evidence is inconsistent");
        }
        Ok(true)
    }

    fn publish_head(&mut self) -> Result<()> {
        match self.write_head() {
            Ok(()) => {
                self.head_dirty = false;
                Ok(())
            }
            Err(error) => {
                self.head_dirty = true;
                Err(error)
            }
        }
    }

    fn write_head(&self) -> Result<()> {
        if self.record_count == 0 {
            bail!("checkpoint journal cannot publish an empty head");
        }
        self.verify_boundaries()?;
        let mut head = JournalHead {
            version: S::FORMAT_VERSION,
            identity: self.identity.clone(),
            sequence: u64::try_from(self.record_count).context("checkpoint count overflowed")?,
            last_record_mac: self
                .last_record_mac
                .clone()
                .context("checkpoint head lost its record")?,
            record_bytes: self.record_bytes,
            mac: AuthenticationTag::zero(),
        };
        head.mac = self
            .authenticator
            .sign(S::HEAD_DOMAIN, &head_mac_payload(&head)?)?;
        let mut encoded = serde_json::to_vec(&head).context("failed to serialize journal head")?;
        encoded.push(b'\n');
        if u64::try_from(encoded.len()).unwrap_or(u64::MAX) > S::MAX_RECORD_BYTES {
            bail!("{} journal head exceeds its byte bound", S::NAMESPACE);
        }
        #[cfg(test)]
        if take_journal_head_write_fault() {
            bail!("injected checkpoint journal head write failure");
        }
        durable_replace::<S>(&self.run_root, S::HEAD_FILE_NAME, &encoded, || {
            self.verify_boundaries()
        })?;
        self.verify_boundaries()
    }

    fn verify_boundaries(&self) -> Result<()> {
        self.authenticator.verify_epoch()?;
        self.authenticator
            .verify_repository_binding(&self.identity.repository)?;
        self.journal_root.verify()?;
        self.run_root.verify()?;
        if self.run_root.identity() != &self.identity.run_directory_identity {
            bail!("checkpoint run directory identity changed");
        }
        self.run_lock.verify(&self.run_root)
    }
}

#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RecordStatMeta {
    dev: u64,
    ino: u64,
    size: u64,
    ctime_sec: i64,
    ctime_nsec: i64,
    mtime_sec: i64,
    mtime_nsec: i64,
}

#[cfg(unix)]
impl RecordStatMeta {
    fn ctime_ns(self) -> i128 {
        i128::from(self.ctime_sec)
            .saturating_mul(NANOS_PER_SEC)
            .saturating_add(i128::from(self.ctime_nsec))
    }

    fn mtime_ns(self) -> i128 {
        i128::from(self.mtime_sec)
            .saturating_mul(NANOS_PER_SEC)
            .saturating_add(i128::from(self.mtime_nsec))
    }

    fn latest_stat_ns(self) -> i128 {
        self.ctime_ns().max(self.mtime_ns())
    }

    fn coarse_margin_ns(self) -> i128 {
        if self.ctime_nsec == 0 && self.mtime_nsec == 0 {
            COARSE_SECOND_MARGIN_NS
        } else {
            COARSE_SUBSEC_MARGIN_NS
        }
    }

    fn is_racy_at(self, now_unix_ns: Option<i128>) -> bool {
        let Some(now_unix_ns) = now_unix_ns else {
            return true;
        };
        let margin = self.coarse_margin_ns();
        self.ctime_ns().saturating_add(margin) >= now_unix_ns
            || self.mtime_ns().saturating_add(margin) >= now_unix_ns
    }
}

#[cfg(not(unix))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RecordStatMeta;

#[cfg(unix)]
fn current_unix_time_ns() -> Option<i128> {
    let duration = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
    i128::try_from(duration.as_nanos()).ok()
}

#[cfg(not(unix))]
fn current_unix_time_ns() -> Option<i128> {
    None
}

fn finalize_capture_time(read_start_ns: Option<i128>) -> Option<i128> {
    match (read_start_ns, current_unix_time_ns()) {
        (Some(start), Some(end)) if end >= start => Some(end),
        _ => None,
    }
}

#[cfg(unix)]
fn collect_racy_record_if_needed(
    stat: RecordStatMeta,
    now_unix_ns: Option<i128>,
    sequence: u64,
    bytes: &[u8],
    racy_records: &mut Vec<RacyRecordCheck>,
) -> Option<[u8; 32]> {
    if stat.is_racy_at(now_unix_ns) {
        let content_sha256 = sha256_bytes(bytes);
        racy_records.push(RacyRecordCheck {
            sequence,
            content_sha256,
            latest_stat_ns: stat.latest_stat_ns(),
            coarse_margin_ns: stat.coarse_margin_ns(),
        });
        Some(content_sha256)
    } else {
        None
    }
}

#[cfg(not(unix))]
fn collect_racy_record_if_needed(
    _stat: RecordStatMeta,
    _now_unix_ns: Option<i128>,
    _sequence: u64,
    _bytes: &[u8],
    _racy_records: &mut Vec<RacyRecordCheck>,
) -> Option<[u8; 32]> {
    None
}

#[cfg(unix)]
fn verify_and_settle_racy_records<S: JournalSpec>(
    run_root: &SafeRoot,
    inventory: &RunInventory,
    expected_captured_at_unix_ns: Option<i128>,
    expected_racy_records: &[RacyRecordCheck],
) -> Option<(i128, Vec<RacyRecordCheck>)> {
    let captured_at_unix_ns = expected_captured_at_unix_ns?;
    if expected_racy_records.len() > inventory.records.len() {
        return None;
    }
    // Capture the wall clock BEFORE reading racy record bytes so a record is
    // settled only if its coarse timestamp window had already strictly elapsed
    // before the verified content read began.
    let verify_start_ns = current_unix_time_ns()?;
    if verify_start_ns < captured_at_unix_ns {
        return None;
    }
    let mut checked_racy_sequences = BTreeSet::new();
    let mut remaining_racy_records = Vec::new();
    for entry in expected_racy_records {
        if !checked_racy_sequences.insert(entry.sequence) {
            return None;
        }
        let record = inventory.records.get(&entry.sequence)?;
        if record.stat.latest_stat_ns() != entry.latest_stat_ns
            || record.stat.coarse_margin_ns() != entry.coarse_margin_ns
        {
            return None;
        }
        let bytes = read_record_direct_pinned::<S>(run_root, &record.name).ok()?;
        if sha256_bytes(&bytes) != entry.content_sha256 {
            return None;
        }
        if verify_start_ns <= entry.latest_stat_ns.saturating_add(entry.coarse_margin_ns) {
            remaining_racy_records.push(entry.clone());
        }
    }
    for (&sequence, record) in &inventory.records {
        if record.stat.is_racy_at(Some(verify_start_ns))
            && !checked_racy_sequences.contains(&sequence)
        {
            return None;
        }
    }
    let verify_end_ns = current_unix_time_ns()?;
    if verify_end_ns < verify_start_ns {
        return None;
    }
    Some((verify_end_ns, remaining_racy_records))
}

#[cfg(unix)]
fn record_appended_racy_check(
    stat: RecordStatMeta,
    sequence: u64,
    encoded: &[u8],
    racy_records: &mut Vec<RacyRecordCheck>,
    tail_captured_at_unix_ns: &mut Option<i128>,
) {
    // Always track newly appended records and never prune older racy records
    // here: an older racy record may only settle once re-hashed strictly after
    // `latest_stat_ns + coarse_margin_ns`.
    racy_records.push(RacyRecordCheck {
        sequence,
        content_sha256: sha256_bytes(encoded),
        latest_stat_ns: stat.latest_stat_ns(),
        coarse_margin_ns: stat.coarse_margin_ns(),
    });
    *tail_captured_at_unix_ns = match (*tail_captured_at_unix_ns, current_unix_time_ns()) {
        (Some(prev), Some(now)) if now >= prev => Some(now),
        _ => None,
    };
}

#[cfg(not(unix))]
fn record_appended_racy_check(
    _stat: RecordStatMeta,
    _sequence: u64,
    _encoded: &[u8],
    _racy_records: &mut Vec<RacyRecordCheck>,
    _tail_captured_at_unix_ns: &mut Option<i128>,
) {
}

fn initial_records_stat_digest() -> [u8; 32] {
    sha256_bytes(RECORDS_STAT_DIGEST_DOMAIN)
}

#[cfg(unix)]
fn extend_records_stat_digest(previous: [u8; 32], sequence: u64, stat: RecordStatMeta) -> [u8; 32] {
    let mut buf = [0u8; 32 + 8 * 8];
    buf[0..32].copy_from_slice(&previous);
    buf[32..40].copy_from_slice(&sequence.to_le_bytes());
    buf[40..48].copy_from_slice(&stat.dev.to_le_bytes());
    buf[48..56].copy_from_slice(&stat.ino.to_le_bytes());
    buf[56..64].copy_from_slice(&stat.size.to_le_bytes());
    buf[64..72].copy_from_slice(&stat.ctime_sec.to_le_bytes());
    buf[72..80].copy_from_slice(&stat.ctime_nsec.to_le_bytes());
    buf[80..88].copy_from_slice(&stat.mtime_sec.to_le_bytes());
    buf[88..96].copy_from_slice(&stat.mtime_nsec.to_le_bytes());
    sha256_bytes(&buf)
}

#[cfg(not(unix))]
fn extend_records_stat_digest(
    previous: [u8; 32],
    _sequence: u64,
    _stat: RecordStatMeta,
) -> [u8; 32] {
    previous
}

struct RunInventoryRecord {
    name: OsString,
    nlink: u64,
    stat: RecordStatMeta,
}

struct RunInventory {
    records: BTreeMap<u64, RunInventoryRecord>,
    record_temps: Vec<(u64, OsString)>,
    head_temps: Vec<OsString>,
    head_exists: bool,
    records_stat_digest: [u8; 32],
}

fn open_or_create_journal_root<S: JournalSpec>(
    authenticator: &RepositoryAuthenticator,
) -> Result<SafeRoot> {
    authenticator.verify()?;
    let state_root = authenticator.state_root();
    let root_lock = BoundStateLock::acquire(state_root, S::ROOT_LOCK_NAME)?;
    root_lock.verify(state_root)?;
    let path = state_root.path().join(S::ROOT_NAME);
    let root = SafeRoot::open_or_create(&path)
        .context("failed to open owner-private checkpoint journal root")?;
    root_lock.verify(state_root)?;
    root.verify()?;
    Ok(root)
}

fn open_existing_journal_root<S: JournalSpec>(
    authenticator: &RepositoryAuthenticator,
) -> Result<SafeRoot> {
    authenticator.verify()?;
    let path = authenticator.state_root().path().join(S::ROOT_NAME);
    let root = SafeRoot::open_existing(&path)
        .context("authenticated checkpoint journal root is missing or unsafe")?;
    root.verify()?;
    Ok(root)
}

fn inventory_run_directory<S: JournalSpec>(root: &SafeRoot) -> Result<RunInventory> {
    root.verify()?;
    let mut inventory = RunInventory {
        records: BTreeMap::new(),
        record_temps: Vec::new(),
        head_temps: Vec::new(),
        head_exists: false,
        records_stat_digest: initial_records_stat_digest(),
    };
    let mut entries = 0_usize;
    for entry in fs::read_dir(root.path()).context("failed to enumerate checkpoint journal")? {
        entries = entries
            .checked_add(1)
            .context("journal entry count overflowed")?;
        if entries > S::MAX_RECORDS.saturating_add(8) {
            bail!("{} journal directory exceeds its entry bound", S::NAMESPACE);
        }
        let entry = entry.context("failed to inspect checkpoint journal entry")?;
        let name = entry.file_name();
        let Some(text) = name.to_str() else {
            bail!("checkpoint journal entry name is not UTF-8");
        };
        if text == S::INSTANCE_LOCK_NAME {
            continue;
        }
        if text == S::HEAD_FILE_NAME {
            if inventory.head_exists {
                bail!("checkpoint journal has a duplicate head");
            }
            inventory.head_exists = true;
            validate_private_state_file::<S>(&entry.path(), false)?;
            continue;
        }
        if is_head_temp_name(text) {
            validate_private_state_file::<S>(&entry.path(), false)?;
            inventory.head_temps.push(name);
            continue;
        }
        if let Some(sequence) = parse_record_temp_name(text) {
            validate_private_state_file::<S>(&entry.path(), true)?;
            inventory.record_temps.push((sequence, name));
            continue;
        }
        let sequence = parse_record_file_name(text)
            .with_context(|| format!("unknown checkpoint journal entry '{text}'"))?;
        let (_, nlink, stat) = validate_private_state_file::<S>(&entry.path(), true)?;
        if inventory
            .records
            .insert(sequence, RunInventoryRecord { name, nlink, stat })
            .is_some()
        {
            bail!("checkpoint journal has a duplicate sequence");
        }
    }
    validate_published_record_linkage(root, &inventory)?;
    let mut records_stat_digest = initial_records_stat_digest();
    for (&sequence, record) in &inventory.records {
        records_stat_digest =
            extend_records_stat_digest(records_stat_digest, sequence, record.stat);
    }
    inventory.records_stat_digest = records_stat_digest;
    root.verify()?;
    Ok(inventory)
}

#[cfg(unix)]
fn validate_published_record_linkage(root: &SafeRoot, inventory: &RunInventory) -> Result<()> {
    let last_sequence = inventory.records.keys().next_back().copied();
    for (sequence, entry) in &inventory.records {
        match entry.nlink {
            1 => {}
            2 => {
                if Some(*sequence) != last_sequence {
                    bail!("non-final published checkpoint record has an extra hard link");
                }
                let matching = inventory
                    .record_temps
                    .iter()
                    .filter(|(temp_sequence, _)| temp_sequence == sequence)
                    .collect::<Vec<_>>();
                if matching.len() != 1 {
                    bail!("published checkpoint record has an unbound extra hard link");
                }
                let final_path = root.direct_child(&entry.name)?;
                let metadata = fs::symlink_metadata(&final_path)?;
                let temp_path = root.direct_child(&matching[0].1)?;
                let temp_metadata = fs::symlink_metadata(&temp_path)?;
                if metadata.nlink() != 2
                    || temp_metadata.nlink() != 2
                    || temp_metadata.dev() != metadata.dev()
                    || temp_metadata.ino() != metadata.ino()
                {
                    bail!("published checkpoint record hard link is not its crash temp");
                }
            }
            _ => bail!("published checkpoint record has an unsafe hard-link count"),
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn validate_published_record_linkage(_root: &SafeRoot, _inventory: &RunInventory) -> Result<()> {
    Ok(())
}

fn read_record_direct_pinned<S: JournalSpec>(
    root: &SafeRoot,
    name: &std::ffi::OsStr,
) -> Result<Vec<u8>> {
    #[cfg(unix)]
    {
        BoundedRegularReader::read_direct_pinned(root, name, S::MAX_RECORD_BYTES)
    }
    #[cfg(not(unix))]
    {
        BoundedRegularReader::read_direct(root, name, S::MAX_RECORD_BYTES)
    }
}

fn write_raw_record_mac_payload(record: &RawJournalRecord<'_>, out: &mut Vec<u8>) -> Result<()> {
    serde_json::to_writer(
        out,
        &(
            record.version,
            &record.identity,
            record.sequence,
            &record.previous_mac,
            &record.phase,
            &record.subject,
            record.payload,
        ),
    )
    .context("failed to encode checkpoint record MAC payload")
}

#[cfg(test)]
fn raw_record_mac_payload(record: &RawJournalRecord<'_>) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    write_raw_record_mac_payload(record, &mut out)?;
    Ok(out)
}

fn record_mac_payload(record: &JournalRecord) -> Result<Vec<u8>> {
    serde_json::to_vec(&(
        record.version,
        &record.identity,
        record.sequence,
        &record.previous_mac,
        &record.phase,
        &record.subject,
        &record.payload,
    ))
    .context("failed to encode checkpoint record MAC payload")
}

fn head_mac_payload(head: &JournalHead) -> Result<Vec<u8>> {
    serde_json::to_vec(&(
        head.version,
        &head.identity,
        head.sequence,
        &head.last_record_mac,
        head.record_bytes,
    ))
    .context("failed to encode checkpoint head MAC payload")
}

fn validate_identity<S: JournalSpec>(identity: &JournalIdentity) -> Result<()> {
    validate_repository_binding(&identity.repository)?;
    if identity.version != S::FORMAT_VERSION
        || identity.run_directory_identity.file == 0
        || identity.journal_id.len() != 64
        || !identity
            .journal_id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        bail!("checkpoint journal identity is malformed or unsupported");
    }
    validate_instance_id::<S>(&identity.run_id)
}

fn validate_spec<S: JournalSpec>() -> Result<()> {
    let canonical_identifier = |value: &str| {
        !value.is_empty()
            && value.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-')
            })
    };
    let safe_component = |value: &str| {
        !value.is_empty()
            && !matches!(value, "." | "..")
            && !value
                .chars()
                .any(|character| matches!(character, '/' | '\\' | '\0'))
    };
    if S::FORMAT_VERSION == 0
        || !canonical_identifier(S::NAMESPACE)
        || !safe_component(S::ROOT_NAME)
        || !safe_component(S::ROOT_LOCK_NAME)
        || !safe_component(S::INSTANCE_LOCK_NAME)
        || !safe_component(S::HEAD_FILE_NAME)
        || S::ROOT_LOCK_NAME == S::INSTANCE_LOCK_NAME
        || S::INSTANCE_LOCK_NAME == S::HEAD_FILE_NAME
        || S::MAX_RECORDS == 0
        || S::MAX_RECORD_BYTES == 0
        || S::MAX_TOTAL_BYTES < S::MAX_RECORD_BYTES
        || S::MAX_PHASE_BYTES == 0
        || S::MAX_SUBJECT_BYTES == 0
        || S::MAX_INSTANCE_ID_BYTES == 0
    {
        bail!("authenticated journal spec is malformed or internally inconsistent");
    }
    Ok(())
}

pub(crate) fn validate_journal_identity(identity: &JournalIdentity) -> Result<()> {
    validate_identity::<CheckpointJournalSpec>(identity)
}

fn validate_raw_record<S: JournalSpec>(
    record: &RawJournalRecord<'_>,
    identity: &JournalIdentity,
    sequence: u64,
    previous: &AuthenticationTag,
) -> Result<()> {
    if record.version != S::FORMAT_VERSION
        || &record.identity != identity
        || record.sequence != sequence
        || &record.previous_mac != previous
    {
        bail!("checkpoint journal record chain or identity is invalid");
    }
    validate_phase::<S>(&record.phase)?;
    if let Some(subject) = &record.subject {
        validate_subject::<S>(subject)?;
    }
    Ok(())
}

fn validate_record<S: JournalSpec>(
    record: &JournalRecord,
    identity: &JournalIdentity,
    sequence: u64,
    previous: &AuthenticationTag,
) -> Result<()> {
    if record.version != S::FORMAT_VERSION
        || &record.identity != identity
        || record.sequence != sequence
        || &record.previous_mac != previous
    {
        bail!("checkpoint journal record chain or identity is invalid");
    }
    validate_phase::<S>(&record.phase)?;
    if let Some(subject) = &record.subject {
        validate_subject::<S>(subject)?;
    }
    Ok(())
}

fn validate_head<S: JournalSpec>(head: &JournalHead, identity: &JournalIdentity) -> Result<()> {
    if head.version != S::FORMAT_VERSION
        || &head.identity != identity
        || head.sequence == 0
        || head.record_bytes > S::MAX_TOTAL_BYTES
    {
        bail!("checkpoint journal head is malformed or bound to another run");
    }
    Ok(())
}

fn validate_instance_id<S: JournalSpec>(run_id: &str) -> Result<()> {
    if run_id.is_empty()
        || run_id.len() > S::MAX_INSTANCE_ID_BYTES
        || matches!(run_id, "." | "..")
        || !run_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        bail!("checkpoint run id is not a bounded safe path component");
    }
    Ok(())
}

fn validate_phase<S: JournalSpec>(phase: &str) -> Result<()> {
    if phase.is_empty()
        || phase.len() > S::MAX_PHASE_BYTES
        || !phase
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
    {
        bail!("checkpoint phase is not a bounded canonical identifier");
    }
    Ok(())
}

fn validate_subject<S: JournalSpec>(subject: &str) -> Result<()> {
    if subject.is_empty()
        || subject.len() > S::MAX_SUBJECT_BYTES
        || !subject
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'/'))
    {
        bail!("checkpoint subject is not a bounded canonical identifier");
    }
    Ok(())
}

fn validate_record_size<S: JournalSpec>(encoded: usize, current_total: u64) -> Result<()> {
    let encoded = u64::try_from(encoded).context("checkpoint record length overflowed")?;
    if encoded == 0 || encoded > S::MAX_RECORD_BYTES {
        bail!("checkpoint record exceeds its byte bound");
    }
    if current_total
        .checked_add(encoded)
        .context("checkpoint journal byte total overflowed")?
        > S::MAX_TOTAL_BYTES
    {
        bail!("checkpoint journal exceeds its aggregate byte bound");
    }
    Ok(())
}

fn record_file_name(sequence: u64) -> OsString {
    OsString::from(format!("{sequence:020}.json"))
}

fn parse_record_file_name(name: &str) -> Result<u64> {
    let digits = name
        .strip_suffix(".json")
        .context("entry is not a canonical checkpoint record")?;
    if digits.len() != 20 || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        bail!("entry is not a canonical checkpoint record");
    }
    let sequence = digits
        .parse::<u64>()
        .context("checkpoint sequence overflowed")?;
    if record_file_name(sequence).to_string_lossy() != name {
        bail!("checkpoint record filename is not canonical");
    }
    Ok(sequence)
}

fn record_temp_name(sequence: u64, nonce: &str) -> OsString {
    OsString::from(format!(".record-{sequence:020}-{nonce}.tmp"))
}

fn parse_record_temp_name(name: &str) -> Option<u64> {
    let body = name.strip_prefix(".record-")?.strip_suffix(".tmp")?;
    let (digits, nonce) = body.split_once('-')?;
    if digits.len() != 20
        || nonce.len() != 64
        || !digits.bytes().all(|byte| byte.is_ascii_digit())
        || !nonce
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return None;
    }
    digits.parse().ok()
}

fn head_temp_name(nonce: &str) -> OsString {
    OsString::from(format!(".head-{nonce}.tmp"))
}

fn is_head_temp_name(name: &str) -> bool {
    name.strip_prefix(".head-")
        .and_then(|value| value.strip_suffix(".tmp"))
        .is_some_and(|nonce| {
            nonce.len() == 64
                && nonce
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        })
}

fn durable_publish_no_replace<S: JournalSpec>(
    root: &SafeRoot,
    final_name: &std::ffi::OsStr,
    sequence: u64,
    contents: &[u8],
    mut fence: impl FnMut() -> Result<()>,
) -> Result<RecordStatMeta> {
    root.verify()?;
    root.ensure_direct_child_absent(final_name)?;
    let nonce = random_identifier()?;
    let temp_name = record_temp_name(sequence, &nonce);
    let temp_path = root.direct_child(&temp_name)?;
    let final_path = root.direct_child(final_name)?;
    let mut file = open_new_private_file(&temp_path)?;
    file.write_all(contents)
        .context("failed to write checkpoint record temp")?;
    file.sync_all()
        .context("failed to persist checkpoint record temp")?;
    drop(file);
    fence()?;
    #[cfg(unix)]
    let publication = publish_no_replace(&temp_path, &final_path)?;
    #[cfg(not(unix))]
    publish_no_replace(&temp_path, &final_path)?;
    sync_parent_directory(root.path())?;
    #[cfg(unix)]
    let cleaned_temp = cleanup_published_temp_if_linked(&temp_path, &final_path, publication)?;
    #[cfg(not(unix))]
    cleanup_published_temp_if_linked(&temp_path, &final_path)?;
    #[cfg(unix)]
    if cleaned_temp {
        sync_parent_directory(root.path())?;
    }
    #[cfg(not(unix))]
    sync_parent_directory(root.path())?;
    fence()?;
    let (_, _, stat) = validate_private_state_file::<S>(&final_path, false)?;
    Ok(stat)
}

fn durable_replace<S: JournalSpec>(
    root: &SafeRoot,
    final_name: &str,
    contents: &[u8],
    mut fence: impl FnMut() -> Result<()>,
) -> Result<()> {
    root.verify()?;
    let nonce = random_identifier()?;
    let temp_name = head_temp_name(&nonce);
    let temp_path = root.direct_child(&temp_name)?;
    let final_path = root.direct_child(final_name)?;
    let mut file = open_new_private_file(&temp_path)?;
    file.write_all(contents)
        .context("failed to write checkpoint head temp")?;
    file.sync_all()
        .context("failed to persist checkpoint head temp")?;
    drop(file);
    fence()?;
    replace_atomic(&temp_path, &final_path)?;
    sync_parent_directory(root.path())?;
    fence()?;
    validate_private_state_file::<S>(&final_path, false)?;
    Ok(())
}

fn open_new_private_file(path: &Path) -> Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    options.open(path).with_context(|| {
        format!(
            "failed to create private checkpoint temp {}",
            path.display()
        )
    })
}

#[cfg(unix)]
enum RecordPublication {
    #[cfg(target_os = "linux")]
    Renamed,
    HardLinked,
}

#[cfg(unix)]
fn publish_no_replace(temp: &Path, final_path: &Path) -> Result<RecordPublication> {
    #[cfg(target_os = "linux")]
    {
        use std::{ffi::CString, os::unix::ffi::OsStrExt};

        let source = CString::new(temp.as_os_str().as_bytes())
            .context("checkpoint temp path contains a NUL byte")?;
        let destination = CString::new(final_path.as_os_str().as_bytes())
            .context("checkpoint record path contains a NUL byte")?;
        if unsafe {
            libc::renameat2(
                libc::AT_FDCWD,
                source.as_ptr(),
                libc::AT_FDCWD,
                destination.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        } == 0
        {
            return Ok(RecordPublication::Renamed);
        }
        let error = std::io::Error::last_os_error();
        if !matches!(error.raw_os_error(), Some(libc::EINVAL | libc::ENOSYS)) {
            return Err(error).with_context(|| {
                format!(
                    "failed to publish checkpoint record without replacement: {}",
                    final_path.display()
                )
            });
        }
    }
    fs::hard_link(temp, final_path).with_context(|| {
        format!(
            "failed to publish checkpoint record without replacement: {}",
            final_path.display()
        )
    })?;
    Ok(RecordPublication::HardLinked)
}

#[cfg(target_os = "windows")]
fn publish_no_replace(temp: &Path, final_path: &Path) -> Result<()> {
    move_file_ex(temp, final_path, false)
}

#[cfg(not(any(unix, target_os = "windows")))]
fn publish_no_replace(_temp: &Path, _final_path: &Path) -> Result<()> {
    bail!("durable no-replace checkpoint publication is unsupported on this platform")
}

#[cfg(unix)]
fn replace_atomic(temp: &Path, final_path: &Path) -> Result<()> {
    fs::rename(temp, final_path)
        .with_context(|| format!("failed to replace checkpoint head {}", final_path.display()))
}

#[cfg(target_os = "windows")]
fn replace_atomic(temp: &Path, final_path: &Path) -> Result<()> {
    move_file_ex(temp, final_path, true)
}

#[cfg(not(any(unix, target_os = "windows")))]
fn replace_atomic(_temp: &Path, _final_path: &Path) -> Result<()> {
    bail!("durable checkpoint head replacement is unsupported on this platform")
}

#[cfg(target_os = "windows")]
fn move_file_ex(temp: &Path, final_path: &Path, replace: bool) -> Result<()> {
    use std::os::windows::ffi::OsStrExt;
    const MOVEFILE_REPLACE_EXISTING: u32 = 0x0000_0001;
    const MOVEFILE_WRITE_THROUGH: u32 = 0x0000_0008;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn MoveFileExW(existing: *const u16, new: *const u16, flags: u32) -> i32;
    }
    let existing = temp
        .as_os_str()
        .encode_wide()
        .chain(Some(0))
        .collect::<Vec<_>>();
    let new = final_path
        .as_os_str()
        .encode_wide()
        .chain(Some(0))
        .collect::<Vec<_>>();
    let mut flags = MOVEFILE_WRITE_THROUGH;
    if replace {
        flags |= MOVEFILE_REPLACE_EXISTING;
    }
    let moved = unsafe { MoveFileExW(existing.as_ptr(), new.as_ptr(), flags) };
    if moved == 0 {
        return Err(std::io::Error::last_os_error()).with_context(|| {
            format!("failed durable checkpoint move to {}", final_path.display())
        });
    }
    Ok(())
}

#[cfg(unix)]
fn sync_parent_directory(directory: &Path) -> Result<()> {
    #[cfg(test)]
    if JOURNAL_DIRECTORY_SYNC_FAULTS.with(|slot| {
        let remaining = slot.get();
        slot.set(remaining.saturating_sub(1));
        remaining > 0
    }) {
        bail!("injected checkpoint journal directory sync failure");
    }
    File::open(directory)
        .with_context(|| {
            format!(
                "failed to open checkpoint directory {}",
                directory.display()
            )
        })?
        .sync_all()
        .with_context(|| {
            format!(
                "failed to persist checkpoint directory {}",
                directory.display()
            )
        })
}

#[cfg(target_os = "windows")]
fn sync_parent_directory(directory: &Path) -> Result<()> {
    use std::os::windows::ffi::OsStrExt;
    const GENERIC_READ: u32 = 0x8000_0000;
    const FILE_SHARE_READ: u32 = 0x0000_0001;
    const FILE_SHARE_WRITE: u32 = 0x0000_0002;
    const FILE_SHARE_DELETE: u32 = 0x0000_0004;
    const OPEN_EXISTING: u32 = 3;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const INVALID_HANDLE_VALUE: *mut core::ffi::c_void = -1_isize as *mut core::ffi::c_void;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateFileW(
            name: *const u16,
            access: u32,
            share: u32,
            security: *mut core::ffi::c_void,
            creation: u32,
            flags: u32,
            template: *mut core::ffi::c_void,
        ) -> *mut core::ffi::c_void;
        fn FlushFileBuffers(handle: *mut core::ffi::c_void) -> i32;
        fn CloseHandle(handle: *mut core::ffi::c_void) -> i32;
    }
    let name = directory
        .as_os_str()
        .encode_wide()
        .chain(Some(0))
        .collect::<Vec<_>>();
    let handle = unsafe {
        CreateFileW(
            name.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null_mut(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(std::io::Error::last_os_error()).context("failed to open checkpoint directory");
    }
    let flushed = unsafe { FlushFileBuffers(handle) };
    let flush_error = (flushed == 0).then(std::io::Error::last_os_error);
    unsafe {
        CloseHandle(handle);
    }
    if let Some(error) = flush_error {
        return Err(error).context("failed to persist checkpoint directory");
    }
    Ok(())
}

#[cfg(not(any(unix, target_os = "windows")))]
fn sync_parent_directory(_directory: &Path) -> Result<()> {
    bail!("checkpoint directory persistence is unsupported on this platform")
}

#[cfg(unix)]
fn cleanup_published_temp_if_linked(
    temp: &Path,
    final_path: &Path,
    publication: RecordPublication,
) -> Result<bool> {
    #[cfg(target_os = "linux")]
    if matches!(publication, RecordPublication::Renamed) {
        return match fs::symlink_metadata(temp) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error).context("failed to inspect checkpoint temp after atomic move"),
            Ok(_) => bail!("checkpoint temp survived an atomic move unexpectedly"),
        };
    }
    #[cfg(not(target_os = "linux"))]
    let RecordPublication::HardLinked = publication;
    let temp_identity = identity_for_path(temp)?;
    let final_identity = identity_for_path(final_path)?;
    if temp_identity != final_identity {
        bail!("published checkpoint record and temp do not share an inode");
    }
    fs::remove_file(temp).context("failed to remove linked checkpoint record temp")?;
    Ok(true)
}

#[cfg(not(unix))]
fn cleanup_published_temp_if_linked(temp: &Path, _final_path: &Path) -> Result<()> {
    if temp.exists() {
        bail!("checkpoint temp survived an atomic move unexpectedly");
    }
    Ok(())
}

fn remove_bound_temp<S: JournalSpec>(root: &SafeRoot, name: &std::ffi::OsStr) -> Result<()> {
    let path = root.direct_child(name)?;
    let (before, _, _) = validate_private_state_file::<S>(&path, false)?;
    let (after, _, _) = validate_private_state_file::<S>(&path, false)?;
    if before != after {
        bail!("checkpoint temp identity changed before recovery cleanup");
    }
    fs::remove_file(&path)
        .with_context(|| format!("failed to remove checkpoint temp {}", path.display()))?;
    root.verify()
}

fn remove_published_hardlink_residue<S: JournalSpec>(
    root: &SafeRoot,
    temp_name: &std::ffi::OsStr,
    final_name: &std::ffi::OsStr,
) -> Result<()> {
    let _temp = root.direct_child(temp_name)?;
    let _final_path = root.direct_child(final_name)?;
    #[cfg(unix)]
    {
        let (temp, final_path) = (_temp, _final_path);
        let temp_metadata = fs::symlink_metadata(&temp)?;
        let final_metadata = fs::symlink_metadata(&final_path)?;
        if temp_metadata.dev() != final_metadata.dev()
            || temp_metadata.ino() != final_metadata.ino()
            || temp_metadata.nlink() != 2
            || final_metadata.nlink() != 2
        {
            bail!("checkpoint hard-link crash residue is not bound to its published record");
        }
        fs::remove_file(&temp).context("failed to remove checkpoint hard-link crash residue")?;
        validate_private_state_file::<S>(&final_path, false)?;
        Ok(())
    }
    #[cfg(not(unix))]
    bail!("checkpoint published-temp residue is unsupported on this platform")
}

#[cfg(unix)]
fn validate_private_state_file<S: JournalSpec>(
    path: &Path,
    allow_two_links: bool,
) -> Result<(FileIdentity, u64, RecordStatMeta)> {
    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("failed to inspect checkpoint state {}", path.display()))?;
    let nlink = metadata.nlink();
    let links_ok = nlink == 1 || (allow_two_links && nlink == 2);
    if metadata.file_type().is_symlink()
        || !metadata.file_type().is_file()
        || !links_ok
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.permissions().mode() & 0o777 != 0o600
        || metadata.len() > S::MAX_RECORD_BYTES
    {
        bail!("checkpoint state file is not a bounded private regular file");
    }
    let dev = metadata.dev();
    let ino = metadata.ino();
    Ok((
        FileIdentity {
            device: dev,
            file: ino,
        },
        nlink,
        RecordStatMeta {
            dev,
            ino,
            size: metadata.len(),
            ctime_sec: metadata.ctime(),
            ctime_nsec: metadata.ctime_nsec(),
            mtime_sec: metadata.mtime(),
            mtime_nsec: metadata.mtime_nsec(),
        },
    ))
}

#[cfg(not(unix))]
fn validate_private_state_file<S: JournalSpec>(
    path: &Path,
    _allow_two_links: bool,
) -> Result<(FileIdentity, u64, RecordStatMeta)> {
    bail!(
        "checkpoint state ACL validation is unsupported on this platform: {}",
        path.display()
    )
}

#[cfg(test)]
thread_local! {
    static JOURNAL_HEAD_WRITE_FAULT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(all(test, unix))]
thread_local! {
    static JOURNAL_DIRECTORY_SYNC_FAULTS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(all(test, unix))]
pub(crate) fn fail_next_journal_directory_syncs(count: usize) {
    JOURNAL_DIRECTORY_SYNC_FAULTS.with(|slot| slot.set(count));
}

#[cfg(test)]
fn set_journal_head_write_fault() {
    JOURNAL_HEAD_WRITE_FAULT.with(|slot| slot.set(true));
}

#[cfg(test)]
fn take_journal_head_write_fault() -> bool {
    JOURNAL_HEAD_WRITE_FAULT.with(|slot| slot.replace(false))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::artifacts::repository_auth_writer;
    use git2::Repository;
    use tempfile::TempDir;

    fn auth_repo() -> (TempDir, PathBuf, RepositoryAuthenticator) {
        let temp = TempDir::new().expect("tempdir");
        let repo_path = temp.path().join("repo");
        Repository::init(&repo_path).expect("init repo");
        let auth = repository_auth_writer(&repo_path)
            .expect("create auth")
            .into_authenticator()
            .expect("release key writer");
        (temp, repo_path, auth)
    }

    fn journal_with_two_records() -> (TempDir, PathBuf, JournalIdentity) {
        let (temp, repo_path, auth) = auth_repo();
        let mut journal = StateJournal::create(auth, "run-a").expect("create journal");
        journal
            .append("planned", None, &serde_json::json!({"v": 1}))
            .expect("planned");
        journal
            .append(
                "command_started",
                Some("agent-a"),
                &serde_json::json!({"v": 2}),
            )
            .expect("started");
        let identity = journal.identity().clone();
        drop(journal);
        (temp, repo_path, identity)
    }

    fn reopen(repo_path: &Path, identity: &JournalIdentity) -> Result<StateJournal> {
        let repo = crate::git_repository::open(repo_path)?;
        let auth = RepositoryAuthenticator::open_existing(repo.commondir())?;
        StateJournal::open(auth, identity)
    }

    #[test]
    fn migration_resumes_unpublished_initial_record_and_rejects_changed_prefix() {
        #[cfg(target_os = "linux")]
        let Some(temp) = crate::repository_state::eligible_control_tempdir() else {
            return;
        };
        #[cfg(not(target_os = "linux"))]
        let temp = TempDir::new().expect("tempdir");
        let repo_path = temp.path().join("repository");
        Repository::init(&repo_path).expect("repository");
        let auth = || {
            repository_auth_writer(&repo_path)
                .expect("auth writer")
                .into_authenticator()
                .expect("authenticator")
        };
        let journal = StateJournal::open_or_initialize(auth(), "transfer").expect("reserve");
        let temp_name = record_temp_name(1, &random_identifier().expect("nonce"));
        let temp_path = journal
            .run_root
            .direct_child(&temp_name)
            .expect("temp path");
        let mut file = open_new_private_file(&temp_path).expect("private temp");
        file.write_all(b"interrupted incomplete record")
            .expect("partial write");
        file.sync_all().expect("persist partial write");
        drop(file);
        drop(journal);
        assert!(StateJournal::open_or_initialize(auth(), "transfer").is_err());
        let mut records = vec![MigratedJournalRecord {
            phase: "planned".to_string(),
            subject: None,
            payload: serde_json::json!({"value": 1}),
        }];
        StateJournal::migration_import(auth(), "transfer", &records).expect("recover import");
        assert!(!temp_path.exists());
        records.push(MigratedJournalRecord {
            phase: "completed".to_string(),
            subject: Some("worker".to_string()),
            payload: serde_json::json!({"value": 2}),
        });
        StateJournal::migration_import(auth(), "transfer", &records).expect("resume import");
        StateJournal::migration_import(auth(), "transfer", &records).expect("idempotent import");
        assert_eq!(
            StateJournal::migration_export(auth(), "transfer").expect("export"),
            records
        );
        records[0].payload = serde_json::json!({"value": "substituted"});
        assert!(StateJournal::migration_import(auth(), "transfer", &records).is_err());
    }

    #[test]
    fn record_publication_preserves_bytes_and_removes_temp() {
        let temp = TempDir::new().expect("tempdir");
        let root = SafeRoot::open_existing(temp.path()).expect("open record directory");
        let final_name = record_file_name(1);
        let contents = b"checkpoint bytes\0with a newline\n";

        durable_publish_no_replace::<CheckpointJournalSpec>(
            &root,
            &final_name,
            1,
            contents,
            || Ok(()),
        )
        .expect("publish record");

        assert_eq!(
            fs::read(temp.path().join(&final_name)).expect("read record"),
            contents
        );
        let entries = fs::read_dir(temp.path())
            .expect("list record directory")
            .map(|entry| entry.expect("directory entry").file_name())
            .collect::<Vec<_>>();
        assert_eq!(entries, vec![final_name]);
    }

    #[test]
    fn record_publication_does_not_replace_existing_record() {
        let temp = TempDir::new().expect("tempdir");
        let root = SafeRoot::open_existing(temp.path()).expect("open record directory");
        let final_name = record_file_name(1);
        let final_path = temp.path().join(&final_name);
        let original = b"existing checkpoint\0bytes\n";

        // Introduce the collision after the initial absence check to exercise
        // the publication operation's no-replace guarantee.
        let error = durable_publish_no_replace::<CheckpointJournalSpec>(
            &root,
            &final_name,
            1,
            b"replacement checkpoint",
            || {
                open_new_private_file(&final_path)?.write_all(original)?;
                Ok(())
            },
        )
        .expect_err("existing record must not be replaced");

        assert!(error.to_string().contains("without replacement"));
        assert_eq!(
            fs::read(&final_path).expect("read original record"),
            original
        );
    }

    #[test]
    fn journal_round_trip_preserves_contiguous_authenticated_chain() {
        let (_temp, repo_path, identity) = journal_with_two_records();
        let journal = reopen(&repo_path, &identity).expect("reopen journal");
        assert_eq!(journal.records().len(), 2);
        assert_eq!(journal.records()[0].sequence, 1);
        assert_eq!(journal.records()[1].previous_mac, journal.records()[0].mac);
    }

    #[test]
    fn concurrent_open_is_excluded_for_full_journal_lifecycle() {
        let (_temp, repo_path, auth) = auth_repo();
        let mut journal = StateJournal::create(auth, "exclusive-run").expect("create journal");
        journal.append("planned", None, &()).expect("planned");
        let identity = journal.identity().clone();
        let repo = crate::git_repository::open(&repo_path).expect("open repo");
        let competing_auth =
            RepositoryAuthenticator::open_existing(repo.commondir()).expect("auth");
        assert!(StateJournal::open(competing_auth, &identity).is_err());
        drop(journal);
        reopen(&repo_path, &identity).expect("lock released");
    }

    #[test]
    fn tampered_record_is_rejected() {
        let (_temp, repo_path, identity) = journal_with_two_records();
        let run = repo_path
            .join(".git/maco/state")
            .join(JOURNAL_ROOT_NAME)
            .join(&identity.run_id);
        fs::write(run.join(record_file_name(1)), b"{}\n").expect("tamper record");
        assert!(reopen(&repo_path, &identity).is_err());
    }

    #[test]
    fn truncated_published_tail_is_rejected_by_authenticated_head() {
        let (_temp, repo_path, identity) = journal_with_two_records();
        let run = repo_path
            .join(".git/maco/state")
            .join(JOURNAL_ROOT_NAME)
            .join(&identity.run_id);
        fs::remove_file(run.join(record_file_name(2))).expect("remove tail");
        let error = reopen(&repo_path, &identity)
            .err()
            .expect("tail truncation must fail");
        assert!(error.to_string().contains("truncated"));
    }

    #[test]
    fn reordered_record_contents_are_rejected() {
        let (_temp, repo_path, identity) = journal_with_two_records();
        let run = repo_path
            .join(".git/maco/state")
            .join(JOURNAL_ROOT_NAME)
            .join(&identity.run_id);
        let first = fs::read(run.join(record_file_name(1))).expect("first");
        let second = fs::read(run.join(record_file_name(2))).expect("second");
        fs::write(run.join(record_file_name(1)), second).expect("swap first");
        fs::write(run.join(record_file_name(2)), first).expect("swap second");
        assert!(reopen(&repo_path, &identity).is_err());
    }

    #[test]
    fn duplicate_or_unknown_sequence_entry_is_rejected() {
        let (_temp, repo_path, identity) = journal_with_two_records();
        let run = repo_path
            .join(".git/maco/state")
            .join(JOURNAL_ROOT_NAME)
            .join(&identity.run_id);
        fs::copy(
            run.join(record_file_name(2)),
            run.join("00000000000000000003.json"),
        )
        .expect("duplicate record");
        assert!(reopen(&repo_path, &identity).is_err());
    }

    #[test]
    fn wrong_repository_authenticator_is_rejected() {
        let (_temp, _repo_path, identity) = journal_with_two_records();
        let (_other_temp, _other_repo, other_auth) = auth_repo();
        let error = StateJournal::open(other_auth, &identity)
            .err()
            .expect("wrong repo");
        assert!(error.to_string().contains("different repository"));
    }

    #[test]
    fn final_unpublished_temp_is_removed_without_touching_records() {
        let (_temp, repo_path, identity) = journal_with_two_records();
        let run = repo_path
            .join(".git/maco/state")
            .join(JOURNAL_ROOT_NAME)
            .join(&identity.run_id);
        let temp_name = record_temp_name(3, &"a".repeat(64));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o600);
        options
            .open(run.join(&temp_name))
            .expect("create crash temp")
            .write_all(b"partial")
            .expect("write partial");
        let journal = reopen(&repo_path, &identity).expect("recover final temp");
        assert_eq!(journal.records().len(), 2);
        assert!(!run.join(temp_name).exists());
        assert!(run.join(record_file_name(2)).exists());
    }

    #[cfg(unix)]
    #[test]
    fn published_hardlink_residue_recovers_under_existing_lock_with_stale_head() {
        for stale_head in [false, true] {
            let (_temp, repo_path, identity) = journal_with_two_records();
            let run = repo_path
                .join(".git/maco/state")
                .join(JOURNAL_ROOT_NAME)
                .join(&identity.run_id);
            let prior_head = fs::read(run.join(HEAD_FILE_NAME)).unwrap();
            let mut journal = reopen(&repo_path, &identity).unwrap();
            journal
                .append("command_finished", None, &serde_json::json!({"v": 3}))
                .unwrap();
            drop(journal);
            if stale_head {
                fs::write(run.join(HEAD_FILE_NAME), prior_head).unwrap();
            }
            let record_name = record_file_name(3);
            let temp_name = record_temp_name(3, &"a".repeat(64));
            let record = run.join(&record_name);
            let temp = run.join(&temp_name);
            fs::hard_link(&record, &temp).unwrap();
            let bytes = fs::read(&record).unwrap();
            let head = fs::read(run.join(HEAD_FILE_NAME)).unwrap();
            let root = SafeRoot::open_existing(&run).unwrap();
            // The generic reader remains single-link, and status cannot scavenge.
            assert!(BoundedRegularReader::read_direct(
                &root,
                &record_name,
                CheckpointJournalSpec::MAX_RECORD_BYTES,
            )
            .is_err());
            let repository = crate::git_repository::open(&repo_path).unwrap();
            let auth = || RepositoryAuthenticator::open_existing(repository.commondir()).unwrap();
            assert!(StateJournal::open_instance_read_only(auth(), &identity.run_id).is_err());
            assert_eq!(fs::read(&record).unwrap(), bytes);
            assert_eq!(fs::read(run.join(HEAD_FILE_NAME)).unwrap(), head);
            assert!(temp.exists());

            let lock =
                BoundStateLock::try_acquire_existing_exclusive(&root, RUN_LOCK_NAME).unwrap();
            assert!(StateJournal::open_published_instance(auth(), &identity.run_id).is_err());
            assert!(temp.exists(), "contending opener must not clean residue");
            assert_eq!(fs::read(run.join(HEAD_FILE_NAME)).unwrap(), head);
            drop(lock);

            let journal = StateJournal::open_published_instance(auth(), &identity.run_id).unwrap();
            assert_eq!(journal.records().len(), 3);
            assert_eq!(fs::read(&record).unwrap(), bytes);
            assert!(!temp.exists());
            assert_eq!(fs::symlink_metadata(&record).unwrap().nlink(), 1);
            assert!(BoundStateLock::try_acquire_existing_exclusive(&root, RUN_LOCK_NAME).is_err());
            drop(journal);
            StateJournal::open_instance_read_only(auth(), &identity.run_id)
                .expect("recovery leaves an authenticated exact head and no residue");
        }
    }

    #[cfg(unix)]
    #[test]
    fn published_residue_is_unchanged_when_head_authentication_or_range_fails() {
        for case in ["malformed", "bad-mac", "ahead", "rollback", "inconsistent"] {
            let (_temp, repo_path, identity) = journal_with_two_records();
            let mut journal = reopen(&repo_path, &identity).unwrap();
            journal
                .append("command_finished", None, &serde_json::json!({"v": 3}))
                .unwrap();
            let run = journal.run_root.path().to_path_buf();
            let head_path = run.join(HEAD_FILE_NAME);
            let mut head: JournalHead =
                serde_json::from_slice(&fs::read(&head_path).unwrap()).unwrap();
            match case {
                "ahead" => head.sequence = 4,
                "rollback" => head.sequence = 1,
                "inconsistent" => head.record_bytes = 1,
                "bad-mac" => head.record_bytes -= 1,
                "malformed" => {}
                _ => unreachable!(),
            }
            if case != "bad-mac" {
                head.mac = journal
                    .authenticator
                    .sign(HEAD_DOMAIN, &head_mac_payload(&head).unwrap())
                    .unwrap();
            }
            let head_bytes = if case == "malformed" {
                b"{}\n".to_vec()
            } else {
                serde_json::to_vec(&head).unwrap()
            };
            fs::write(&head_path, &head_bytes).unwrap();
            drop(journal);
            let record = run.join(record_file_name(3));
            let temp = run.join(record_temp_name(3, &"a".repeat(64)));
            fs::hard_link(&record, &temp).unwrap();
            let record_bytes = fs::read(&record).unwrap();
            let error = reopen(&repo_path, &identity)
                .err()
                .expect("invalid head must refuse");
            let expected = match case {
                "malformed" => "head is truncated or malformed",
                "bad-mac" => "authentication tag verification failed",
                "ahead" => "published tail was truncated",
                "rollback" => "rollback exceeds the single crash window",
                "inconsistent" => "head does not match its published tail",
                _ => unreachable!(),
            };
            assert!(format!("{error:#}").contains(expected), "{case}: {error:#}");
            assert_eq!(fs::read(&head_path).unwrap(), head_bytes, "{case}");
            assert_eq!(fs::read(&record).unwrap(), record_bytes, "{case}");
            assert_eq!(fs::read(&temp).unwrap(), record_bytes, "{case}");
            assert_eq!(fs::symlink_metadata(&record).unwrap().nlink(), 2, "{case}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn authorized_recovery_cleans_residue_before_head_publication() {
        let (_temp, repo_path, identity) = journal_with_two_records();
        let mut journal = reopen(&repo_path, &identity).unwrap();
        let run = journal.run_root.path().to_path_buf();
        let head_path = run.join(HEAD_FILE_NAME);
        let old_head = fs::read(&head_path).unwrap();
        journal
            .append("command_finished", None, &serde_json::json!({"v": 3}))
            .unwrap();
        fs::write(&head_path, &old_head).unwrap();
        let record = run.join(record_file_name(3));
        let temp = run.join(record_temp_name(3, &"a".repeat(64)));
        fs::hard_link(&record, &temp).unwrap();
        set_journal_head_write_fault();
        let error = journal.recover_failed_append().unwrap_err();
        assert!(format!("{error:#}").contains("injected checkpoint journal head write failure"));
        assert!(
            !temp.exists(),
            "cleanup must precede the attempted head write"
        );
        assert_eq!(fs::symlink_metadata(&record).unwrap().nlink(), 1);
        assert_eq!(fs::read(&head_path).unwrap(), old_head);
        journal
            .recover_failed_append()
            .expect("authorized retry repairs the head");
        drop(journal);
        let repository = crate::git_repository::open(&repo_path).unwrap();
        let auth = RepositoryAuthenticator::open_existing(repository.commondir()).unwrap();
        StateJournal::open_instance_read_only(auth, &identity.run_id)
            .expect("authorized recovery leaves an exact authenticated head");
    }

    #[cfg(unix)]
    #[test]
    fn published_hardlink_residue_is_not_removed_before_record_authentication() {
        let (_temp, repo_path, identity) = journal_with_two_records();
        let run = repo_path
            .join(".git/maco/state")
            .join(JOURNAL_ROOT_NAME)
            .join(&identity.run_id);
        let record = run.join(record_file_name(2));
        let temp = run.join(record_temp_name(2, &"a".repeat(64)));
        fs::hard_link(&record, &temp).unwrap();
        let mut forged: JournalRecord =
            serde_json::from_slice(&fs::read(&record).unwrap()).unwrap();
        forged.payload = serde_json::json!({"forged": true});
        let bytes = serde_json::to_vec(&forged).unwrap();
        fs::write(&record, &bytes).unwrap();
        let head = fs::read(run.join(HEAD_FILE_NAME)).unwrap();

        let error = reopen(&repo_path, &identity)
            .err()
            .expect("forged record must fail authentication before cleanup");
        assert!(format!("{error:#}").contains("repository authentication tag verification failed"));
        assert_eq!(fs::read(&record).unwrap(), bytes);
        assert_eq!(fs::read(&temp).unwrap(), bytes);
        assert_eq!(fs::symlink_metadata(&record).unwrap().nlink(), 2);
        assert_eq!(fs::read(run.join(HEAD_FILE_NAME)).unwrap(), head);
    }

    #[test]
    fn head_write_failure_then_retry_rewrites_dirty_head_instead_of_wedging() {
        let (_temp, repo_path, auth) = auth_repo();
        let mut journal = StateJournal::create(auth, "dirty-head").expect("create journal");
        journal
            .append("planned", None, &serde_json::json!({"v": 1}))
            .expect("first append");
        let identity = journal.identity().clone();

        set_journal_head_write_fault();
        let failed = journal
            .append(
                "command_started",
                Some("agent-a"),
                &serde_json::json!({"v": 2}),
            )
            .expect_err("injected head write failure");
        assert!(failed
            .to_string()
            .contains("injected checkpoint journal head write"));
        assert!(journal.head_dirty);
        assert_eq!(journal.records().len(), 2);

        journal
            .append(
                "command_finished",
                Some("agent-a"),
                &serde_json::json!({"v": 3}),
            )
            .expect("retry append after transient head failure");
        assert!(!journal.head_dirty);
        assert_eq!(journal.records().len(), 3);
        drop(journal);

        let reopened = reopen(&repo_path, &identity).expect("reopen after recovered dirty head");
        assert_eq!(reopened.records().len(), 3);
        assert_eq!(reopened.records()[2].phase, "command_finished");
    }

    #[test]
    fn checkpoint_journal_authenticates_payload_over_16_mib_while_unrelated_domain_rejects() {
        let (_temp, repo_path, auth) = auth_repo();
        let mut journal = StateJournal::create(auth, "large-report-run").expect("create journal");
        let large_payload = "r".repeat(17 * 1024 * 1024);
        assert!(large_payload.len() > crate::artifacts::state_auth::MAX_AUTH_PAYLOAD_BYTES);

        journal
            .append(
                "final_report_planned",
                None,
                &serde_json::json!({ "report_json": &large_payload }),
            )
            .expect("append >16 MiB checkpoint record");
        let identity = journal.identity().clone();
        drop(journal);

        let reopened = reopen(&repo_path, &identity)
            .expect("reopen checkpoint journal with full MAC verification");
        assert_eq!(reopened.records().len(), 1);
        assert_eq!(reopened.records()[0].phase, "final_report_planned");
        assert_eq!(
            reopened.records()[0].payload["report_json"].as_str(),
            Some(large_payload.as_str())
        );

        let unrelated_domain = AuthenticationDomain::new(b"MACO\0unrelated-domain\0v1\0");
        let err = reopened
            .authenticator()
            .sign(unrelated_domain, large_payload.as_bytes())
            .expect_err("unrelated authentication domain must still reject >16 MiB payloads");
        assert!(
            err.to_string()
                .contains("authentication domain or payload exceeds its bounded canonical format"),
            "unexpected error: {err:#}"
        );
    }

    #[test]
    fn raw_record_mac_payload_matches_canonical_record_mac_payload() {
        let identity = JournalIdentity {
            version: CheckpointJournalSpec::FORMAT_VERSION,
            repository: RepositoryAuthBinding {
                version: 1,
                repository_id: "c".repeat(64),
                common_dir_path_sha256: "d".repeat(64),
                common_dir_identity: FileIdentity {
                    device: 7,
                    file: 42,
                },
                key_identity: FileIdentity {
                    device: 7,
                    file: 43,
                },
            },
            run_id: "snapshot-run-1".to_string(),
            journal_id: "a".repeat(64),
            run_directory_identity: FileIdentity {
                device: 7,
                file: 44,
            },
        };
        let payload = serde_json::json!({
            "generation": 12,
            "token": 12,
            "value": {
                "incarnations": {
                    "lane-a": { "active": true, "generation": 1, "nonce": "b".repeat(64) }
                },
                "records": {},
                "version": 1
            },
            "version": 1
        });
        let record = JournalRecord {
            version: CheckpointJournalSpec::FORMAT_VERSION,
            identity,
            sequence: 12,
            previous_mac: AuthenticationTag::zero(),
            phase: "snapshot".to_string(),
            subject: None,
            payload,
            mac: AuthenticationTag::zero(),
        };
        let encoded = serde_json::to_vec(&record).expect("encode record");
        let raw: RawJournalRecord<'_> =
            serde_json::from_slice(&encoded).expect("parse raw journal record");
        assert_eq!(
            raw_record_mac_payload(&raw).expect("raw mac payload"),
            record_mac_payload(&record).expect("canonical mac payload"),
            "streaming raw MAC payload must be byte-for-byte identical to canonical Value MAC payload"
        );

        let mut with_unknown: serde_json::Value =
            serde_json::from_slice(&encoded).expect("decode value");
        with_unknown
            .as_object_mut()
            .expect("object")
            .insert("unexpected".to_string(), serde_json::json!(true));
        let tampered = serde_json::to_vec(&with_unknown).expect("encode unknown field");
        assert!(
            serde_json::from_slice::<RawJournalRecord<'_>>(&tampered).is_err(),
            "RawJournalRecord must reject unknown fields"
        );
    }

    #[cfg(unix)]
    #[test]
    fn records_stat_digest_matches_incremental_append_and_detects_same_length_in_place_tamper() {
        let temp = TempDir::new().expect("tempdir");
        let root = SafeRoot::open_existing(temp.path()).expect("open record directory");

        let mut incremental = initial_records_stat_digest();
        for (seq, payload) in [
            (1_u64, b"record-one-payload-alpha\n".as_slice()),
            (2_u64, b"record-two-payload-bravo\n".as_slice()),
            (3_u64, b"record-three-payload-charlie\n".as_slice()),
        ] {
            let name = record_file_name(seq);
            let stat = durable_publish_no_replace::<CheckpointJournalSpec>(
                &root,
                &name,
                seq,
                payload,
                || Ok(()),
            )
            .expect("publish record");
            incremental = extend_records_stat_digest(incremental, seq, stat);
        }

        let inventory =
            inventory_run_directory::<CheckpointJournalSpec>(&root).expect("inventory records");
        assert_eq!(inventory.records.len(), 3);
        assert_eq!(
            inventory.records_stat_digest, incremental,
            "inventory_run_directory stat digest must match incremental durable_publish_no_replace chain"
        );

        // Verify every stat metadata field perturbs the digest deterministically
        // without relying on filesystem tick timing.
        let base_stat = inventory.records[&1].stat;
        let base_digest = extend_records_stat_digest(initial_records_stat_digest(), 1, base_stat);
        for mutated in [
            RecordStatMeta {
                dev: base_stat.dev.wrapping_add(1),
                ..base_stat
            },
            RecordStatMeta {
                ino: base_stat.ino.wrapping_add(1),
                ..base_stat
            },
            RecordStatMeta {
                size: base_stat.size.wrapping_add(1),
                ..base_stat
            },
            RecordStatMeta {
                ctime_sec: base_stat.ctime_sec.wrapping_add(1),
                ..base_stat
            },
            RecordStatMeta {
                ctime_nsec: base_stat.ctime_nsec.wrapping_add(1),
                ..base_stat
            },
            RecordStatMeta {
                mtime_sec: base_stat.mtime_sec.wrapping_add(1),
                ..base_stat
            },
            RecordStatMeta {
                mtime_nsec: base_stat.mtime_nsec.wrapping_add(1),
                ..base_stat
            },
        ] {
            assert_ne!(
                extend_records_stat_digest(initial_records_stat_digest(), 1, mutated),
                base_digest,
                "mutating any stat field must perturb records_stat_digest"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn open_verified_tail_for_snapshot_fast_path_and_same_length_older_record_tamper() {
        let (_temp, repo_path, auth) = auth_repo();
        let mut journal = StateJournal::create(auth, "verified-tail-run").expect("create journal");
        journal
            .append_snapshot("planned", None, &serde_json::json!({"step": "alpha-1"}))
            .expect("append 1");
        journal
            .append_snapshot("planned", None, &serde_json::json!({"step": "beta-2"}))
            .expect("append 2");
        let identity = journal.identity().clone();
        let count = journal.record_count();
        let last_mac = journal.last_record_mac().expect("last mac").clone();
        let bytes = journal.record_bytes();
        let stat_digest = journal.records_stat_digest();
        let captured_at = journal.tail_captured_at_unix_ns();
        let racy_records = journal.racy_records().to_vec();
        assert_eq!(
            racy_records.len(),
            2,
            "freshly appended records must be tracked as racy"
        );
        let run_dir = journal.run_root.path().to_path_buf();
        drop(journal);

        // Fast path succeeds when on-disk inventory, stat digest, racy hashes, and head match.
        let repo = crate::git_repository::open(&repo_path).expect("open repo");
        let reopened_auth =
            RepositoryAuthenticator::open_existing(repo.commondir()).expect("reopen auth");
        let mut reopened = StateJournal::open_verified_tail_for_snapshot(
            reopened_auth,
            &identity,
            count,
            &last_mac,
            bytes,
            &stat_digest,
            captured_at,
            &racy_records,
        )
        .expect("verified tail reopen result")
        .expect("verified tail fast path must succeed when journal is untouched");
        assert_eq!(reopened.record_count(), 2);
        assert_eq!(reopened.records_stat_digest(), stat_digest);

        // Appending on a tail-reopened journal must keep records_stat_digest and racy_records synchronized.
        let third_mac = reopened
            .append_snapshot("planned", None, &serde_json::json!({"step": "gamma-3"}))
            .expect("append 3");
        let count3 = reopened.record_count();
        let bytes3 = reopened.record_bytes();
        let stat_digest3 = reopened.records_stat_digest();
        let captured_at3 = reopened.tail_captured_at_unix_ns();
        let racy_records3 = reopened.racy_records().to_vec();
        assert_ne!(stat_digest3, stat_digest);
        drop(reopened);

        let reopened_auth2 =
            RepositoryAuthenticator::open_existing(repo.commondir()).expect("reopen auth 2");
        let reopened2 = StateJournal::open_verified_tail_for_snapshot(
            reopened_auth2,
            &identity,
            count3,
            &third_mac,
            bytes3,
            &stat_digest3,
            captured_at3,
            &racy_records3,
        )
        .expect("verified tail reopen after append")
        .expect("verified tail fast path must succeed after append_snapshot");
        assert_eq!(reopened2.record_count(), 3);
        let captured_at3_reopened = reopened2.tail_captured_at_unix_ns();
        let racy_records3_reopened = reopened2.racy_records().to_vec();
        drop(reopened2);

        // IMMEDIATELY (no sleep!) tamper with older record #1 in place with the
        // EXACT SAME BYTE LENGTH while leaving .head.json and records 2..3 untouched.
        let first_record_path = run_dir.join(record_file_name(1));
        let original = fs::read(&first_record_path).expect("read record 1");
        let mut tampered = original.clone();
        let needle = b"alpha-1";
        let pos = tampered
            .windows(needle.len())
            .position(|window| window == needle)
            .expect("locate payload token in record 1");
        tampered[pos..pos + needle.len()].copy_from_slice(b"omega-9");
        assert_eq!(
            tampered.len(),
            original.len(),
            "in-place tamper must preserve exact byte length"
        );
        fs::write(&first_record_path, &tampered).expect("write same-length tampered record 1");

        // Fast path MUST reject the cached tail (returns Ok(None)) immediately
        // without sleeping.
        let reopened_auth3 =
            RepositoryAuthenticator::open_existing(repo.commondir()).expect("reopen auth 3");
        let fast = StateJournal::open_verified_tail_for_snapshot(
            reopened_auth3,
            &identity,
            count3,
            &third_mac,
            bytes3,
            &stat_digest3,
            captured_at3_reopened,
            &racy_records3_reopened,
        )
        .expect("verified tail probe must return Ok(None), not panic");
        assert!(
            fast.is_none(),
            "immediate same-tick same-length in-place tamper of older record must invalidate verified tail"
        );

        // Fallback full 1..N verification MUST fail closed on MAC mismatch.
        let reopened_auth4 =
            RepositoryAuthenticator::open_existing(repo.commondir()).expect("reopen auth 4");
        assert!(
            StateJournal::open_for_snapshot(reopened_auth4, &identity, |_| Ok(())).is_err(),
            "fallback full verification must fail closed on tampered older record"
        );
    }

    #[cfg(unix)]
    #[test]
    fn open_verified_tail_racy_stat_catches_unchanged_stat_tamper_even_after_margin_and_settles_clean_records(
    ) {
        let (_temp, repo_path, auth) = auth_repo();
        let mut journal = StateJournal::create(auth, "racy-stat-run").expect("create journal");
        journal
            .append_snapshot("planned", None, &serde_json::json!({"step": "alpha-1"}))
            .expect("append 1");
        journal
            .append_snapshot("planned", None, &serde_json::json!({"step": "beta-2"}))
            .expect("append 2");
        let identity = journal.identity().clone();
        let count = journal.record_count();
        let last_mac = journal.last_record_mac().expect("last mac").clone();
        let bytes = journal.record_bytes();
        let stat_digest = journal.records_stat_digest();
        let captured_at = journal.tail_captured_at_unix_ns().expect("captured time");
        let racy_records = journal.racy_records().to_vec();
        let run_dir = journal.run_root.path().to_path_buf();
        drop(journal);

        let repo = crate::git_repository::open(&repo_path).expect("open repo");
        let auth_fn = || {
            RepositoryAuthenticator::open_existing(repo.commondir()).expect("reopen authenticator")
        };

        // 1. Backwards wall clock (captured_at in the future) must fail closed.
        let backwards = StateJournal::open_verified_tail_for_snapshot(
            auth_fn(),
            &identity,
            count,
            &last_mac,
            bytes,
            &stat_digest,
            Some(captured_at.saturating_add(10_000_000_000)),
            &racy_records,
        )
        .expect("backwards clock probe");
        assert!(
            backwards.is_none(),
            "backwards wall clock must reject verified tail"
        );

        // 2. Omitting a still-racy record from expected_racy_records must fail closed.
        let missing_racy = StateJournal::open_verified_tail_for_snapshot(
            auth_fn(),
            &identity,
            count,
            &last_mac,
            bytes,
            &stat_digest,
            Some(captured_at),
            &[],
        )
        .expect("untracked racy probe");
        assert!(
            missing_racy.is_none(),
            "untracked racy record in inventory must reject verified tail"
        );

        // 3. Wait past the 100ms subsecond margin and verify clean records settle
        //    only upon re-hashing after the window elapses.
        std::thread::sleep(std::time::Duration::from_millis(120));
        let settled = StateJournal::open_verified_tail_for_snapshot(
            auth_fn(),
            &identity,
            count,
            &last_mac,
            bytes,
            &stat_digest,
            Some(captured_at),
            &racy_records,
        )
        .expect("settled tail open")
        .expect("untouched tail must succeed after margin");
        if racy_records
            .iter()
            .all(|entry| entry.coarse_margin_ns == COARSE_SUBSEC_MARGIN_NS)
        {
            assert!(
                settled.racy_records().is_empty(),
                "verified clean records must settle and leave racy_records empty once verified past margin"
            );
        }
        drop(settled);

        // 4. Deterministic same-tick tamper test (even on nanosecond filesystems
        //    like APFS): overwrite record #1 with the same byte length, then feed
        //    the POST-tamper stat digest and stat timestamps alongside the
        //    PRE-tamper content_sha256 — simulating an exact same-tick overwrite
        //    where `ctime`/`mtime` did not advance at all, verified AFTER the
        //    100ms margin has already elapsed!
        let first_record_path = run_dir.join(record_file_name(1));
        let original = fs::read(&first_record_path).expect("read record 1");
        let mut tampered = original.clone();
        let needle = b"alpha-1";
        let pos = tampered
            .windows(needle.len())
            .position(|window| window == needle)
            .expect("locate alpha-1");
        tampered[pos..pos + needle.len()].copy_from_slice(b"omega-9");
        assert_eq!(tampered.len(), original.len());
        fs::write(&first_record_path, &tampered).expect("in-place tamper record 1");

        let run_root = SafeRoot::open_existing(&run_dir).expect("open run root");
        let post_tamper_inv =
            inventory_run_directory::<CheckpointJournalSpec>(&run_root).expect("post-tamper inv");
        let post_stat_1 = post_tamper_inv.records[&1].stat;
        let simulated_same_tick_racy = vec![
            RacyRecordCheck {
                sequence: 1,
                content_sha256: racy_records[0].content_sha256, // original pre-tamper hash
                latest_stat_ns: post_stat_1.latest_stat_ns(),
                coarse_margin_ns: post_stat_1.coarse_margin_ns(),
            },
            racy_records[1].clone(),
        ];

        // Sleep past the 100ms margin after the simulated same-tick tamper to
        // prove the CRITICAL INVARIANT: the unsettled racy record is STILL
        // re-hashed and caught even after time advances past the margin!
        std::thread::sleep(std::time::Duration::from_millis(120));
        let caught_same_tick = StateJournal::open_verified_tail_for_snapshot(
            auth_fn(),
            &identity,
            count,
            &last_mac,
            bytes,
            &post_tamper_inv.records_stat_digest,
            Some(captured_at),
            &simulated_same_tick_racy,
        )
        .expect("same-tick tamper probe");
        assert!(
            caught_same_tick.is_none(),
            "same-tick overwrite with identical stat metadata must be caught by racy_records SHA-256 even after margin elapses"
        );
    }

    #[cfg(unix)]
    #[test]
    fn racy_record_verification_catches_immediate_and_post_margin_same_tick_tamper_on_unix() {
        let temp = TempDir::new().expect("tempdir");
        let root = SafeRoot::open_existing(temp.path()).expect("open record directory");

        let mut captured_at = current_unix_time_ns();
        let mut racy_records = Vec::new();
        let payload1 = b"record-one-payload-alpha\n";
        let payload2 = b"record-two-payload-bravo\n";

        let stat1 = durable_publish_no_replace::<CheckpointJournalSpec>(
            &root,
            &record_file_name(1),
            1,
            payload1,
            || Ok(()),
        )
        .expect("publish record 1");
        record_appended_racy_check(stat1, 1, payload1, &mut racy_records, &mut captured_at);

        let stat2 = durable_publish_no_replace::<CheckpointJournalSpec>(
            &root,
            &record_file_name(2),
            2,
            payload2,
            || Ok(()),
        )
        .expect("publish record 2");
        record_appended_racy_check(stat2, 2, payload2, &mut racy_records, &mut captured_at);
        assert_eq!(racy_records.len(), 2);

        // Coarse-second margin check (1s when both subsecond fields are 0, 100ms otherwise).
        let coarse_sec_stat = RecordStatMeta {
            ctime_nsec: 0,
            mtime_nsec: 0,
            ..stat1
        };
        assert_eq!(coarse_sec_stat.coarse_margin_ns(), COARSE_SECOND_MARGIN_NS);
        let subsec_stat = RecordStatMeta {
            ctime_nsec: 1,
            mtime_nsec: 0,
            ..stat1
        };
        assert_eq!(subsec_stat.coarse_margin_ns(), COARSE_SUBSEC_MARGIN_NS);
        assert!(subsec_stat.is_racy_at(None));

        let inventory =
            inventory_run_directory::<CheckpointJournalSpec>(&root).expect("inventory records");

        // 1. Clean untouched verification immediately succeeds and retains racy records.
        let (verified_at, still_racy) = verify_and_settle_racy_records::<CheckpointJournalSpec>(
            &root,
            &inventory,
            captured_at,
            &racy_records,
        )
        .expect("untouched records must verify");
        assert!(verified_at >= captured_at.expect("captured_at"));
        assert_eq!(
            still_racy.len(),
            2,
            "fresh records within coarse margin must remain in racy_records"
        );

        // 2. Backwards wall clock and untracked racy records fail closed.
        assert!(
            verify_and_settle_racy_records::<CheckpointJournalSpec>(
                &root,
                &inventory,
                Some(verified_at.saturating_add(10_000_000_000)),
                &racy_records,
            )
            .is_none(),
            "backwards wall clock must fail closed"
        );
        assert!(
            verify_and_settle_racy_records::<CheckpointJournalSpec>(
                &root,
                &inventory,
                captured_at,
                &[],
            )
            .is_none(),
            "untracked racy records must fail closed"
        );
        assert!(
            verify_and_settle_racy_records::<CheckpointJournalSpec>(
                &root,
                &inventory,
                captured_at,
                &[racy_records[0].clone(), racy_records[0].clone()],
            )
            .is_none(),
            "duplicate racy_records sequences must fail closed"
        );

        // 3. IMMEDIATELY (no sleep!) overwrite record #1 in-place with the EXACT
        //    SAME BYTE LENGTH.
        let first_path = temp.path().join(record_file_name(1));
        let tampered = b"record-one-payload-omega\n";
        assert_eq!(tampered.len(), payload1.len());
        fs::write(&first_path, tampered).expect("immediate same-length overwrite");

        // Even if the filesystem had a coarse tick where stat timestamps did
        // NOT advance at all, racy_records SHA-256 catches it immediately!
        let post_tamper_inv =
            inventory_run_directory::<CheckpointJournalSpec>(&root).expect("post-tamper inv");
        let post_stat1 = post_tamper_inv.records[&1].stat;
        let same_tick_checks = vec![
            RacyRecordCheck {
                sequence: 1,
                content_sha256: racy_records[0].content_sha256,
                latest_stat_ns: post_stat1.latest_stat_ns(),
                coarse_margin_ns: post_stat1.coarse_margin_ns(),
            },
            racy_records[1].clone(),
        ];
        assert!(
            verify_and_settle_racy_records::<CheckpointJournalSpec>(
                &root,
                &post_tamper_inv,
                captured_at,
                &same_tick_checks,
            )
            .is_none(),
            "immediate same-tick overwrite must be caught by racy_records SHA-256"
        );

        // 4. CRITICAL INVARIANT: wait past the 100ms margin and verify again;
        //    the unsettled racy record MUST STILL be re-hashed and caught!
        std::thread::sleep(std::time::Duration::from_millis(120));
        assert!(
            verify_and_settle_racy_records::<CheckpointJournalSpec>(
                &root,
                &post_tamper_inv,
                captured_at,
                &same_tick_checks,
            )
            .is_none(),
            "unsettled same-tick overwrite must still be caught even after margin elapses"
        );

        // 5. Restore clean content on a fresh file, wait past the 100ms margin,
        //    and verify that clean records settle and drop out of racy_records.
        fs::write(&first_path, payload1).expect("restore clean payload 1");
        let restored_inv =
            inventory_run_directory::<CheckpointJournalSpec>(&root).expect("restored inv");
        let restored_stat1 = restored_inv.records[&1].stat;
        let clean_checks = vec![
            RacyRecordCheck {
                sequence: 1,
                content_sha256: sha256_bytes(payload1),
                latest_stat_ns: restored_stat1.latest_stat_ns(),
                coarse_margin_ns: restored_stat1.coarse_margin_ns(),
            },
            racy_records[1].clone(),
        ];
        std::thread::sleep(std::time::Duration::from_millis(120));
        let (_, settled_remaining) = verify_and_settle_racy_records::<CheckpointJournalSpec>(
            &root,
            &restored_inv,
            captured_at,
            &clean_checks,
        )
        .expect("restored clean records must verify past margin");
        if clean_checks
            .iter()
            .all(|entry| entry.coarse_margin_ns == COARSE_SUBSEC_MARGIN_NS)
        {
            assert!(
                settled_remaining.is_empty(),
                "clean records verified strictly after their coarse margin must settle"
            );
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
#[path = "state_journal/checkpoint_migration_tests.rs"]
mod checkpoint_migration_tests;
