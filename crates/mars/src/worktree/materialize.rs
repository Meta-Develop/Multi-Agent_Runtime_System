//! Fast isolated workspace materialization with CoW/reflink cached-base cloning
//! and transparent fallback to portable Git worktree checkout.
//!
//! Security and isolation invariants:
//! - Never reads or mutates the primary worktree; cached base trees are populated
//!   exclusively from Git's immutable object database (`tree_oid` -> blobs).
//! - Rejects symlinks, submodules, Git filters/attributes, and CRLF conversion
//!   in the fast path, falling back transparently to Git's portable checkout.
//! - Uses strict `O_NOFOLLOW` / `CLONE_NOFOLLOW` file creation so symlink or
//!   hard-link races cannot redirect writes outside the reserved staging tree.
//! - Preserves exact Git worktree metadata (`HEAD`, `commondir`, `gitdir`,
//!   `locked`, `.git`, and stat-populated `index`) so `git status`, `git diff`,
//!   patch recapture, and crash-safe quarantine recovery behave identically.

use crate::safe_state::{KernelStateLock, SafeRoot};
use anyhow::{bail, Context, Result};
use git2::{
    BranchType, Config, ErrorCode, FileMode, IndexEntry, IndexTime, ObjectFormat, ObjectType, Oid,
    Repository, Tree, WorktreeAddOptions,
};
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs::{self, OpenOptions},
    io::{ErrorKind, Read, Write},
    path::{Component, Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Mutex, OnceLock,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[cfg(unix)]
use std::os::unix::{
    ffi::OsStrExt,
    fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
};

#[cfg(target_os = "linux")]
use std::os::unix::io::AsRawFd;

const BASE_CACHE_DIR_NAME: &str = ".mars-base-cache";
const BASE_READY_MARKER: &str = ".mars-base-ready";
#[cfg(unix)]
const REFLINK_PROBE_SRC_PREFIX: &str = "mars-reflink-probe-src";
#[cfg(unix)]
const REFLINK_PROBE_DST_PREFIX: &str = "mars-reflink-probe-dst";
const MAX_CACHED_BASE_TREES: usize = 4;
const MAX_CACHED_BASE_ENTRIES: usize = 32_768;
const MAX_CACHED_BASE_BYTES: u64 = 256 * 1024 * 1024;
const STALE_BUILD_DIR_MAX_AGE_SECS: u64 = 600;
const MATERIALIZATION_MODE_ENV: &str = "MARS_WORKTREE_MATERIALIZATION_MODE";

/// Configured strategy for materializing a newly staged managed worktree.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WorktreeMaterializationMode {
    /// Automatically use CoW/reflink from an ODB-built cached base tree when
    /// supported by the staging filesystem and tree contract, falling back
    /// transparently to portable Git worktree checkout otherwise.
    #[default]
    Auto,
    /// Prefer the CoW/reflink cached-base backend (still falling back
    /// transparently if the filesystem does not support reflink cloning).
    ReflinkCachedBase,
    /// Always use portable libgit2 `repo.worktree(...)` checkout.
    PortableGitWorktree,
}

/// Concrete backend that materialized a staged managed worktree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WorktreeMaterializationBackend {
    ReflinkCachedBase,
    PortableGitWorktree,
}

/// Process-wide counters tracking worktree materialization backend selection.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct WorktreeMaterializationTelemetrySnapshot {
    pub reflink_successes: u64,
    pub portable_successes: u64,
    pub reflink_fallbacks: u64,
    pub cache_hits: u64,
    pub cache_builds: u64,
}

impl WorktreeMaterializationTelemetrySnapshot {
    pub fn delta_since(&self, baseline: &Self) -> Self {
        Self {
            reflink_successes: self
                .reflink_successes
                .saturating_sub(baseline.reflink_successes),
            portable_successes: self
                .portable_successes
                .saturating_sub(baseline.portable_successes),
            reflink_fallbacks: self
                .reflink_fallbacks
                .saturating_sub(baseline.reflink_fallbacks),
            cache_hits: self.cache_hits.saturating_sub(baseline.cache_hits),
            cache_builds: self.cache_builds.saturating_sub(baseline.cache_builds),
        }
    }
}

struct AtomicMaterializationTelemetry {
    reflink_successes: AtomicU64,
    portable_successes: AtomicU64,
    reflink_fallbacks: AtomicU64,
    cache_hits: AtomicU64,
    cache_builds: AtomicU64,
}

impl AtomicMaterializationTelemetry {
    const fn new() -> Self {
        Self {
            reflink_successes: AtomicU64::new(0),
            portable_successes: AtomicU64::new(0),
            reflink_fallbacks: AtomicU64::new(0),
            cache_hits: AtomicU64::new(0),
            cache_builds: AtomicU64::new(0),
        }
    }

    fn snapshot(&self) -> WorktreeMaterializationTelemetrySnapshot {
        WorktreeMaterializationTelemetrySnapshot {
            reflink_successes: self.reflink_successes.load(Ordering::Relaxed),
            portable_successes: self.portable_successes.load(Ordering::Relaxed),
            reflink_fallbacks: self.reflink_fallbacks.load(Ordering::Relaxed),
            cache_hits: self.cache_hits.load(Ordering::Relaxed),
            cache_builds: self.cache_builds.load(Ordering::Relaxed),
        }
    }
}

static MATERIALIZATION_TELEMETRY: AtomicMaterializationTelemetry =
    AtomicMaterializationTelemetry::new();

/// Captures a lock-free snapshot of worktree materialization backend counters.
pub fn worktree_materialization_telemetry_snapshot() -> WorktreeMaterializationTelemetrySnapshot {
    MATERIALIZATION_TELEMETRY.snapshot()
}

/// Devices (`st_dev`) already probed for CoW/reflink support (`true` =
/// supported, `false` = unsupported) so subsequent creations skip re-probing.
fn probed_reflink_devices() -> &'static Mutex<BTreeMap<u64, bool>> {
    static DEVICES: OnceLock<Mutex<BTreeMap<u64, bool>>> = OnceLock::new();
    DEVICES.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn device_reflink_capability(device: u64) -> Option<bool> {
    let guard = match probed_reflink_devices().lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    guard.get(&device).copied()
}

fn record_device_reflink_capability(device: u64, supported: bool) {
    let mut guard = match probed_reflink_devices().lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    guard.insert(device, supported);
}

pub(crate) fn configured_materialization_mode() -> WorktreeMaterializationMode {
    match std::env::var(MATERIALIZATION_MODE_ENV).ok().as_deref() {
        Some("portable") => WorktreeMaterializationMode::PortableGitWorktree,
        Some("reflink") => WorktreeMaterializationMode::ReflinkCachedBase,
        _ => WorktreeMaterializationMode::Auto,
    }
}

/// Materializes a locked linked Git worktree at `staging_path` for `(name, branch_name, branch_oid)`.
///
/// Automatically uses the CoW/reflink cached-base backend when supported and
/// eligible, falling back transparently to portable Git worktree checkout.
#[allow(clippy::too_many_arguments)]
pub(crate) fn materialize_staged_worktree(
    repo: &Repository,
    worktree_root: &SafeRoot,
    name: &str,
    branch_name: &str,
    branch_oid: Oid,
    staging_path: &Path,
    use_relative_paths: bool,
    mode: WorktreeMaterializationMode,
) -> Result<WorktreeMaterializationBackend> {
    // Enforce single-checkout branch isolation before invoking either backend
    // (reflink or portable) so neither path can check out a branch already
    // checked out in primary (`main`, etc.) or another linked worktree.
    super::ensure_branch_not_checked_out_elsewhere(
        repo,
        branch_name,
        None,
        "worktree materialization",
    )?;

    if mode != WorktreeMaterializationMode::PortableGitWorktree && !use_relative_paths {
        let bypass_device_cache = mode == WorktreeMaterializationMode::ReflinkCachedBase;
        match try_materialize_reflink_worktree(
            repo,
            worktree_root,
            name,
            branch_name,
            branch_oid,
            staging_path,
            bypass_device_cache,
        ) {
            Ok(ReflinkAttempt::Materialized) => {
                MATERIALIZATION_TELEMETRY
                    .reflink_successes
                    .fetch_add(1, Ordering::Relaxed);
                return Ok(WorktreeMaterializationBackend::ReflinkCachedBase);
            }
            Ok(ReflinkAttempt::Fallback) => {
                MATERIALIZATION_TELEMETRY
                    .reflink_fallbacks
                    .fetch_add(1, Ordering::Relaxed);
            }
            Err(error) => {
                tracing::debug!(
                    worktree = name,
                    error = %error,
                    "CoW/reflink worktree materialization failed; falling back to portable checkout"
                );
                MATERIALIZATION_TELEMETRY
                    .reflink_fallbacks
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    materialize_portable_git_worktree(repo, name, branch_name, staging_path)?;
    MATERIALIZATION_TELEMETRY
        .portable_successes
        .fetch_add(1, Ordering::Relaxed);
    Ok(WorktreeMaterializationBackend::PortableGitWorktree)
}

fn materialize_portable_git_worktree(
    repo: &Repository,
    name: &str,
    branch_name: &str,
    staging_path: &Path,
) -> Result<()> {
    // Pre-create `.git/worktrees` idempotently before invoking libgit2 so
    // concurrent worktree materializations cannot race on libgit2's internal
    // non-idempotent `mkdir(".git/worktrees")` (`code=Exists`).
    let worktrees_dir = repo.commondir().join("worktrees");
    fs::create_dir_all(&worktrees_dir).with_context(|| {
        format!(
            "failed to prepare Git worktrees metadata root {}",
            worktrees_dir.display()
        )
    })?;
    let branch = repo
        .find_branch(branch_name, BranchType::Local)
        .with_context(|| {
            format!("failed to reopen local branch '{branch_name}' for worktree creation")
        })?;
    let reference = branch.into_reference();
    let mut add_options = WorktreeAddOptions::new();
    add_options.reference(Some(&reference)).lock(true);
    repo.worktree(name, staging_path, Some(&add_options))
        .with_context(|| {
            format!(
                "failed to create worktree '{name}' at {}",
                staging_path.display()
            )
        })?;
    Ok(())
}

enum ReflinkAttempt {
    Materialized,
    Fallback,
}

#[cfg(unix)]
enum ReflinkPopulateOutcome {
    Materialized,
    UnsupportedFilesystem,
    CorruptedCache(String),
}

#[cfg(unix)]
#[derive(Default)]
struct ReflinkRollbackState {
    created_staging_dir: bool,
    created_metadata_dir: bool,
}

#[derive(Debug, Clone)]
struct PlainTreeFile {
    relative_path: PathBuf,
    git_path: Vec<u8>,
    blob_oid: Oid,
    executable: bool,
}

#[cfg(unix)]
fn try_materialize_reflink_worktree(
    repo: &Repository,
    worktree_root: &SafeRoot,
    name: &str,
    branch_name: &str,
    branch_oid: Oid,
    staging_path: &Path,
    bypass_device_cache: bool,
) -> Result<ReflinkAttempt> {
    if !platform_supports_reflink() {
        return Ok(ReflinkAttempt::Fallback);
    }
    let root_device = worktree_root.identity().device;
    let cached_capability = device_reflink_capability(root_device);
    if !bypass_device_cache && cached_capability == Some(false) {
        return Ok(ReflinkAttempt::Fallback);
    }

    if !repository_eligible_for_reflink(repo)? {
        return Ok(ReflinkAttempt::Fallback);
    }
    let commit = repo
        .find_commit(branch_oid)
        .context("failed to resolve branch commit for worktree materialization")?;
    let tree = commit
        .tree()
        .context("failed to resolve commit tree for worktree materialization")?;
    let Some(files) = collect_plain_tree_files(repo, &tree)? else {
        return Ok(ReflinkAttempt::Fallback);
    };
    if files.is_empty() {
        return Ok(ReflinkAttempt::Fallback);
    }

    // Fast 1-byte reflink capability probe on the worktree root filesystem
    // BEFORE building a full base cache so non-reflink filesystems (ext4/tmpfs)
    // skip unnecessary cache construction entirely.
    if bypass_device_cache || cached_capability != Some(true) {
        let supported = probe_reflink_support(worktree_root)?;
        record_device_reflink_capability(root_device, supported);
        if !supported {
            return Ok(ReflinkAttempt::Fallback);
        }
    }

    let tree_hex = tree.id().to_string();
    let cache_dir = ensure_cached_base_tree(repo, worktree_root, tree.id(), &files)?;
    let metadata_root_path = repo.commondir().join("worktrees");
    fs::create_dir_all(&metadata_root_path).with_context(|| {
        format!(
            "failed to prepare Git worktrees metadata root {}",
            metadata_root_path.display()
        )
    })?;
    let canonical_metadata_root = fs::canonicalize(&metadata_root_path).with_context(|| {
        format!(
            "failed to canonicalize Git worktrees metadata root {}",
            metadata_root_path.display()
        )
    })?;
    let metadata_dir = canonical_metadata_root.join(name);
    if path_exists_nofollow(&metadata_dir)? || path_exists_nofollow(staging_path)? {
        return Ok(ReflinkAttempt::Fallback);
    }

    let filemode = effective_core_filemode(repo)?;
    let mut rollback = ReflinkRollbackState::default();
    let result = populate_reflink_worktree_inner(
        repo,
        &cache_dir,
        &metadata_dir,
        staging_path,
        name,
        branch_name,
        &tree,
        &files,
        filemode,
        &mut rollback,
    );
    match result {
        Ok(ReflinkPopulateOutcome::Materialized) => Ok(ReflinkAttempt::Materialized),
        Ok(ReflinkPopulateOutcome::UnsupportedFilesystem) => {
            record_device_reflink_capability(root_device, false);
            cleanup_failed_reflink_attempt(staging_path, &metadata_dir, &rollback);
            Ok(ReflinkAttempt::Fallback)
        }
        Ok(ReflinkPopulateOutcome::CorruptedCache(reason)) => {
            tracing::warn!(
                worktree = name,
                tree = %tree_hex,
                reason = %reason,
                "discarding corrupted base cache and falling back to portable Git checkout"
            );
            invalidate_cached_base_tree(worktree_root, &tree_hex);
            cleanup_failed_reflink_attempt(staging_path, &metadata_dir, &rollback);
            Ok(ReflinkAttempt::Fallback)
        }
        Err(error) => {
            cleanup_failed_reflink_attempt(staging_path, &metadata_dir, &rollback);
            Err(error)
        }
    }
}

#[cfg(not(unix))]
fn try_materialize_reflink_worktree(
    _repo: &Repository,
    _worktree_root: &SafeRoot,
    _name: &str,
    _branch_name: &str,
    _branch_oid: Oid,
    _staging_path: &Path,
    _bypass_device_cache: bool,
) -> Result<ReflinkAttempt> {
    Ok(ReflinkAttempt::Fallback)
}

#[cfg(unix)]
fn cleanup_failed_reflink_attempt(
    staging_path: &Path,
    metadata_dir: &Path,
    rollback: &ReflinkRollbackState,
) {
    if rollback.created_staging_dir {
        let _ = fs::remove_dir_all(staging_path);
    }
    if rollback.created_metadata_dir {
        let _ = fs::remove_dir_all(metadata_dir);
    }
}

#[cfg(unix)]
fn probe_reflink_support(worktree_root: &SafeRoot) -> Result<bool> {
    let src_name = worktree_root.random_direct_child_name(REFLINK_PROBE_SRC_PREFIX)?;
    let dst_name = worktree_root.random_direct_child_name(REFLINK_PROBE_DST_PREFIX)?;
    let src_path = worktree_root.direct_child(&src_name)?;
    let dst_path = worktree_root.direct_child(&dst_name)?;
    let write_res = write_new_private_or_regular_file(&src_path, b"x", 0o600);
    if let Err(error) = write_res {
        let _ = fs::remove_file(&src_path);
        return Err(error);
    }
    let outcome = reflink_regular_file_nofollow(&src_path, &dst_path, 0o600);
    let _ = fs::remove_file(&dst_path);
    let _ = fs::remove_file(&src_path);
    match outcome {
        Ok(ReflinkFileOutcome::Cloned) => Ok(true),
        Ok(ReflinkFileOutcome::Unsupported) => Ok(false),
        Ok(ReflinkFileOutcome::SourceCorrupted(reason)) => {
            bail!("reflink probe source file became unreadable: {reason}")
        }
        Err(error) => Err(error),
    }
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
fn populate_reflink_worktree_inner(
    repo: &Repository,
    cache_dir: &Path,
    metadata_dir: &Path,
    staging_path: &Path,
    name: &str,
    branch_name: &str,
    tree: &Tree<'_>,
    files: &[PlainTreeFile],
    filemode: bool,
    rollback: &mut ReflinkRollbackState,
) -> Result<ReflinkPopulateOutcome> {
    fs::create_dir(staging_path).with_context(|| {
        format!(
            "failed to create staged worktree directory {}",
            staging_path.display()
        )
    })?;
    rollback.created_staging_dir = true;
    fs::create_dir(metadata_dir).with_context(|| {
        format!(
            "failed to create Git worktree metadata directory {}",
            metadata_dir.display()
        )
    })?;
    rollback.created_metadata_dir = true;

    // Write linked worktree Git metadata matching libgit2's `repo.worktree()` layout.
    // Publish each metadata file atomically (temp + rename) and write `HEAD` last
    // so concurrent `repo.worktrees()` enumerators never observe an empty or
    // half-written `HEAD`, `gitdir`, or `commondir`.
    let canonical_staging = fs::canonicalize(staging_path).with_context(|| {
        format!(
            "failed to canonicalize staged worktree directory {}",
            staging_path.display()
        )
    })?;
    let canonical_metadata = fs::canonicalize(metadata_dir).with_context(|| {
        format!(
            "failed to canonicalize Git worktree metadata directory {}",
            metadata_dir.display()
        )
    })?;
    write_new_atomic_file_nofollow(&canonical_metadata, "commondir", b"../..\n", 0o644)?;
    write_new_atomic_file_nofollow(&canonical_metadata, "locked", b"initializing\n", 0o644)?;
    let mut gitdir_bytes = canonical_staging
        .join(".git")
        .as_os_str()
        .as_bytes()
        .to_vec();
    gitdir_bytes.push(b'\n');
    write_new_atomic_file_nofollow(&canonical_metadata, "gitdir", &gitdir_bytes, 0o644)?;
    let mut dot_git_bytes = b"gitdir: ".to_vec();
    dot_git_bytes.extend_from_slice(canonical_metadata.as_os_str().as_bytes());
    dot_git_bytes.push(b'\n');
    write_new_atomic_file_nofollow(&canonical_staging, ".git", &dot_git_bytes, 0o644)?;
    let head_bytes = format!("ref: refs/heads/{branch_name}\n");
    write_new_atomic_file_nofollow(&canonical_metadata, "HEAD", head_bytes.as_bytes(), 0o644)?;

    // Clone all tracked files from the immutable cached base tree via CoW/reflink.
    let mut created_dirs = BTreeSet::<PathBuf>::new();
    for file in files {
        if let Some(parent) = file.relative_path.parent() {
            if !parent.as_os_str().is_empty() && created_dirs.insert(parent.to_path_buf()) {
                create_relative_dir_chain_nofollow(&canonical_staging, parent)?;
            }
        }
        let src = cache_dir.join(&file.relative_path);
        let dst = canonical_staging.join(&file.relative_path);
        let mode = if filemode && file.executable {
            0o755
        } else {
            0o644
        };
        match reflink_regular_file_nofollow(&src, &dst, mode) {
            Ok(ReflinkFileOutcome::Cloned) => {}
            Ok(ReflinkFileOutcome::Unsupported) => {
                return Ok(ReflinkPopulateOutcome::UnsupportedFilesystem);
            }
            Ok(ReflinkFileOutcome::SourceCorrupted(reason)) => {
                return Ok(ReflinkPopulateOutcome::CorruptedCache(format!(
                    "cached base file {} is unreadable or missing: {reason}",
                    file.relative_path.display()
                )));
            }
            Err(error) => {
                return Err(error).with_context(|| {
                    format!(
                        "failed to clone cached base file {} into staged worktree",
                        file.relative_path.display()
                    )
                });
            }
        }
    }

    // Build exact stat-populated Git index matching `tree` and the cloned files,
    // verifying every cloned file's actual bytes against `blob_oid` first so a
    // corrupted or tampered base cache can never be indexed as clean.
    let linked_repo = crate::git_repository::open(&canonical_staging).with_context(|| {
        format!(
            "failed to open reflink-materialized worktree {}",
            canonical_staging.display()
        )
    })?;
    let mut index = linked_repo
        .index()
        .context("failed to open reflink-materialized worktree index")?;
    index.clear()?;
    for file in files {
        let dst = canonical_staging.join(&file.relative_path);
        let metadata = match verify_cloned_file_blob_oid(&dst, file.blob_oid)? {
            ClonedBlobVerification::Verified(metadata) => metadata,
            ClonedBlobVerification::Mismatch(reason) => {
                return Ok(ReflinkPopulateOutcome::CorruptedCache(format!(
                    "{} ({reason})",
                    file.relative_path.display()
                )));
            }
        };
        let entry = IndexEntry {
            ctime: IndexTime::new(
                i32::try_from(metadata.ctime()).unwrap_or(0),
                u32::try_from(metadata.ctime_nsec()).unwrap_or(0),
            ),
            mtime: IndexTime::new(
                i32::try_from(metadata.mtime()).unwrap_or(0),
                u32::try_from(metadata.mtime_nsec()).unwrap_or(0),
            ),
            dev: u32::try_from(metadata.dev()).unwrap_or(0),
            ino: u32::try_from(metadata.ino()).unwrap_or(0),
            mode: if file.executable { 0o100755 } else { 0o100644 },
            uid: metadata.uid(),
            gid: metadata.gid(),
            file_size: u32::try_from(metadata.len()).unwrap_or(0),
            id: file.blob_oid,
            flags: 0,
            flags_extended: 0,
            path: file.git_path.clone(),
        };
        index.add(&entry)?;
    }
    let written_tree = index
        .write_tree_to(repo)
        .context("failed to verify reflink worktree index tree")?;
    if written_tree != tree.id() {
        return Ok(ReflinkPopulateOutcome::CorruptedCache(
            "reflink worktree index tree does not match target commit tree".to_string(),
        ));
    }
    index
        .write()
        .context("failed to persist reflink worktree index")?;

    // Validate the linked worktree registration with libgit2.
    let worktree = repo
        .find_worktree(name)
        .with_context(|| format!("reflink worktree '{name}' was not recognized by Git"))?;
    worktree
        .validate()
        .with_context(|| format!("reflink worktree '{name}' failed Git validation"))?;
    Ok(ReflinkPopulateOutcome::Materialized)
}

#[cfg(unix)]
enum ClonedBlobVerification {
    Verified(fs::Metadata),
    Mismatch(String),
}

#[cfg(unix)]
fn verify_cloned_file_blob_oid(path: &Path, expected_oid: Oid) -> Result<ClonedBlobVerification> {
    let mut file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(file) => file,
        Err(error) => {
            return Ok(ClonedBlobVerification::Mismatch(format!(
                "cannot open cloned file: {error}"
            )));
        }
    };
    let metadata = file
        .metadata()
        .with_context(|| format!("failed to fstat cloned worktree file {}", path.display()))?;
    if !metadata.file_type().is_file() {
        return Ok(ClonedBlobVerification::Mismatch(
            "cloned entry is not a regular file".to_string(),
        ));
    }
    if metadata.len() > MAX_CACHED_BASE_BYTES {
        return Ok(ClonedBlobVerification::Mismatch(format!(
            "cloned file size {} exceeds base cache byte bound",
            metadata.len()
        )));
    }
    let mut bytes = Vec::with_capacity(usize::try_from(metadata.len()).unwrap_or(0));
    file.read_to_end(&mut bytes)
        .with_context(|| format!("failed to read cloned worktree file {}", path.display()))?;
    let observed_oid = Oid::hash_object(ObjectType::Blob, &bytes)
        .with_context(|| format!("failed to hash cloned worktree file {}", path.display()))?;
    if observed_oid != expected_oid {
        return Ok(ClonedBlobVerification::Mismatch(format!(
            "expected blob {expected_oid}, observed {observed_oid}"
        )));
    }
    Ok(ClonedBlobVerification::Verified(metadata))
}

#[cfg(unix)]
fn repository_eligible_for_reflink(repo: &Repository) -> Result<bool> {
    if repo.object_format() != ObjectFormat::Sha1 {
        return Ok(false);
    }
    let config = repo.config()?.snapshot()?;
    if config_bool_opt(&config, "core.autocrlf")? == Some(true) {
        return Ok(false);
    }
    match config.get_str("core.eol") {
        Ok(value) if value.eq_ignore_ascii_case("crlf") => return Ok(false),
        Ok(_) => {}
        Err(error) if error.code() == ErrorCode::NotFound => {}
        Err(error) => return Err(error).context("read Git config core.eol"),
    }
    if config_bool_opt(&config, "core.sparseCheckout")? == Some(true)
        || config_bool_opt(&config, "core.sparseCheckoutCone")? == Some(true)
    {
        return Ok(false);
    }
    if path_exists_nofollow(&repo.commondir().join("info/attributes"))? {
        return Ok(false);
    }
    Ok(true)
}

#[cfg(unix)]
fn effective_core_filemode(repo: &Repository) -> Result<bool> {
    let config = repo.config()?.snapshot()?;
    Ok(config_bool_opt(&config, "core.filemode")?.unwrap_or(true))
}

#[cfg(unix)]
fn config_bool_opt(config: &Config, name: &str) -> Result<Option<bool>> {
    match config.get_bool(name) {
        Ok(value) => Ok(Some(value)),
        Err(error) if error.code() == ErrorCode::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("read Git config {name}")),
    }
}

#[cfg(unix)]
fn is_hfs_ignorable_char(ch: char) -> bool {
    matches!(
        ch as u32,
        0x00AD | 0x200C..=0x200F | 0x202A..=0x202E | 0x2060..=0x2064 | 0x206A..=0x206F | 0xFEFF
    )
}

#[cfg(unix)]
fn is_ntfs_git_short_name(component: &str) -> bool {
    let before_ext = component.split('.').next().unwrap_or(component);
    let Some((stem, suffix)) = before_ext.split_once('~') else {
        return false;
    };
    if suffix.is_empty() || !suffix.bytes().all(|byte| byte.is_ascii_digit()) {
        return false;
    }
    let lower_stem = stem.to_ascii_lowercase();
    lower_stem.starts_with("gi")
}

#[cfg(unix)]
fn is_suspicious_git_component(name: &str) -> bool {
    if name.chars().any(is_hfs_ignorable_char) {
        return true;
    }
    if name.ends_with('.') || name.ends_with(' ') {
        return true;
    }
    // Strip NTFS alternate data stream suffixes and trailing dots/spaces before
    // matching case-insensitive `.git*` and NTFS 8.3 short-name aliases.
    let before_stream = name.split(':').next().unwrap_or(name);
    let trimmed = before_stream.trim_end_matches(['.', ' ']);
    trimmed.eq_ignore_ascii_case(".git")
        || trimmed.eq_ignore_ascii_case(".gitattributes")
        || trimmed.eq_ignore_ascii_case(".gitmodules")
        || is_ntfs_git_short_name(trimmed)
}

#[cfg(unix)]
fn collect_plain_tree_files(
    repo: &Repository,
    root_tree: &Tree<'_>,
) -> Result<Option<Vec<PlainTreeFile>>> {
    let odb = repo.odb()?;
    let mut files = Vec::new();
    let mut total_bytes = 0_u64;
    let mut queue = VecDeque::new();
    queue.push_back((PathBuf::new(), root_tree.id()));

    while let Some((prefix, tree_oid)) = queue.pop_front() {
        let tree = repo.find_tree(tree_oid)?;
        for entry in tree.iter() {
            let name_bytes = entry.name_bytes();
            let Some(name_str) = std::str::from_utf8(name_bytes).ok() else {
                return Ok(None);
            };
            if name_str.is_empty()
                || name_str == "."
                || name_str == ".."
                || is_suspicious_git_component(name_str)
                || name_str.contains('/')
                || name_str.contains('\\')
                || name_str.contains('\0')
            {
                return Ok(None);
            }
            let relative_path = if prefix.as_os_str().is_empty() {
                PathBuf::from(name_str)
            } else {
                prefix.join(name_str)
            };
            match entry.filemode() {
                mode if mode == i32::from(FileMode::Tree) => {
                    queue.push_back((relative_path, entry.id()));
                }
                mode if mode == i32::from(FileMode::Blob)
                    || mode == i32::from(FileMode::BlobExecutable) =>
                {
                    if files.len() >= MAX_CACHED_BASE_ENTRIES {
                        return Ok(None);
                    }
                    let (size, _) = odb.read_header(entry.id())?;
                    total_bytes = total_bytes.saturating_add(size as u64);
                    if total_bytes > MAX_CACHED_BASE_BYTES {
                        return Ok(None);
                    }
                    let git_path = relative_path.as_os_str().as_bytes().to_vec();
                    files.push(PlainTreeFile {
                        relative_path,
                        git_path,
                        blob_oid: entry.id(),
                        executable: mode == i32::from(FileMode::BlobExecutable),
                    });
                }
                _ => {
                    // Symlinks (`FileMode::Link`), submodules (`FileMode::Commit`),
                    // or unknown modes use portable Git checkout.
                    return Ok(None);
                }
            }
        }
    }
    Ok(Some(files))
}

#[cfg(unix)]
fn ensure_cached_base_tree(
    repo: &Repository,
    worktree_root: &SafeRoot,
    tree_oid: Oid,
    files: &[PlainTreeFile],
) -> Result<PathBuf> {
    let cache_root_path = worktree_root.direct_child(BASE_CACHE_DIR_NAME)?;
    let cache_root = SafeRoot::open_or_create_managed(&cache_root_path)?;
    let tree_hex = tree_oid.to_string();
    let target_dir = cache_root.direct_child(&tree_hex)?;
    if cached_base_tree_is_ready(&target_dir, &tree_hex, files.len())? {
        MATERIALIZATION_TELEMETRY
            .cache_hits
            .fetch_add(1, Ordering::Relaxed);
        return Ok(target_dir);
    }

    let lock_name = format!(".build-{tree_hex}.lock");
    let _build_lock = KernelStateLock::acquire_direct(&cache_root, &lock_name)?;
    if cached_base_tree_is_ready(&target_dir, &tree_hex, files.len())? {
        MATERIALIZATION_TELEMETRY
            .cache_hits
            .fetch_add(1, Ordering::Relaxed);
        return Ok(target_dir);
    }

    // Remove any crashed `.build-{tree_hex}.*.tmp` staging remnants now that we
    // exclusively hold `.build-{tree_hex}.lock`.
    cleanup_stale_build_dirs_for_tree(&cache_root, &tree_hex);

    // Build into a private staging sibling before atomic publish so concurrent
    // readers never observe a half-populated cache directory.
    let temp_prefix = format!("build-{tree_hex}");
    let temp_name = cache_root.random_direct_child_name(&temp_prefix)?;
    let temp_reserved = cache_root.reserve_direct_child_directory(&temp_name)?;
    let temp_path = temp_reserved.path().to_path_buf();
    let populate_result = (|| -> Result<()> {
        let mut created_dirs = BTreeSet::<PathBuf>::new();
        for file in files {
            if let Some(parent) = file.relative_path.parent() {
                if !parent.as_os_str().is_empty() && created_dirs.insert(parent.to_path_buf()) {
                    create_relative_dir_chain_nofollow(&temp_path, parent)?;
                }
            }
            let blob = repo.find_blob(file.blob_oid)?;
            let mode = if file.executable { 0o755 } else { 0o644 };
            write_new_durable_file(&temp_path.join(&file.relative_path), blob.content(), mode)?;
        }
        // Fsync all populated subdirectories and the staging root before
        // publishing the ready marker atomically.
        for rel_dir in &created_dirs {
            sync_dir_nofollow(&temp_path.join(rel_dir))?;
        }
        sync_dir_nofollow(&temp_path)?;
        let marker = format!("tree={tree_hex}\nfiles={}\n", files.len());
        let marker_tmp = temp_path.join(format!("{BASE_READY_MARKER}.tmp"));
        let marker_final = temp_path.join(BASE_READY_MARKER);
        write_new_durable_file(&marker_tmp, marker.as_bytes(), 0o644)?;
        fs::rename(&marker_tmp, &marker_final).with_context(|| {
            format!(
                "failed to publish base cache ready marker {}",
                marker_final.display()
            )
        })?;
        sync_dir_nofollow(&temp_path)?;
        Ok(())
    })();
    drop(temp_reserved);
    if let Err(error) = populate_result {
        let _ = fs::remove_dir_all(&temp_path);
        return Err(error);
    }

    if path_exists_nofollow(&target_dir)? {
        let _ = fs::remove_dir_all(&target_dir);
    }
    fs::rename(&temp_path, &target_dir).with_context(|| {
        format!(
            "failed to publish cached base tree {} -> {}",
            temp_path.display(),
            target_dir.display()
        )
    })?;
    sync_dir_nofollow(cache_root.path())?;
    MATERIALIZATION_TELEMETRY
        .cache_builds
        .fetch_add(1, Ordering::Relaxed);
    prune_excess_cached_base_trees(&cache_root, &tree_hex);
    Ok(target_dir)
}

#[cfg(unix)]
fn invalidate_cached_base_tree(worktree_root: &SafeRoot, tree_hex: &str) {
    let Ok(cache_root_path) = worktree_root.direct_child(BASE_CACHE_DIR_NAME) else {
        return;
    };
    let Ok(cache_root) = SafeRoot::open_existing(&cache_root_path) else {
        return;
    };
    let lock_name = format!(".build-{tree_hex}.lock");
    let Ok(_build_lock) =
        KernelStateLock::acquire_direct_with_timeout(&cache_root, &lock_name, Duration::ZERO)
    else {
        return;
    };
    let Ok(target_dir) = cache_root.direct_child(tree_hex) else {
        return;
    };
    let _ = fs::remove_file(target_dir.join(BASE_READY_MARKER));
    let _ = fs::remove_dir_all(&target_dir);
    let _ = sync_dir_nofollow(cache_root.path());
}

#[cfg(unix)]
fn cleanup_stale_build_dirs_for_tree(cache_root: &SafeRoot, tree_hex: &str) {
    let prefix = format!(".build-{tree_hex}.");
    let Ok(entries) = fs::read_dir(cache_root.path()) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.starts_with(&prefix) || !name_str.ends_with(".tmp") {
            continue;
        }
        let path = entry.path();
        if let Ok(meta) = fs::symlink_metadata(&path) {
            if meta.file_type().is_dir() {
                let _ = fs::remove_dir_all(path);
            }
        }
    }
}

#[cfg(unix)]
fn cached_base_tree_is_ready(
    dir: &Path,
    expected_tree_hex: &str,
    expected_files: usize,
) -> Result<bool> {
    let meta = match fs::symlink_metadata(dir) {
        Ok(meta) => meta,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error.into()),
    };
    if !meta.file_type().is_dir() {
        return Ok(false);
    }
    let marker_path = dir.join(BASE_READY_MARKER);
    let marker_meta = match fs::symlink_metadata(&marker_path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error.into()),
    };
    if !marker_meta.file_type().is_file() || marker_meta.len() > 256 {
        return Ok(false);
    }
    let content = fs::read_to_string(&marker_path)?;
    let expected = format!("tree={expected_tree_hex}\nfiles={expected_files}\n");
    Ok(content == expected)
}

#[cfg(unix)]
fn prune_excess_cached_base_trees(cache_root: &SafeRoot, keep_tree_hex: &str) {
    let Ok(entries) = fs::read_dir(cache_root.path()) else {
        return;
    };
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    let mut cached = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let path = entry.path();
        if name_str.starts_with(".build-") && name_str.ends_with(".tmp") {
            if let Ok(meta) = fs::symlink_metadata(&path) {
                if meta.file_type().is_dir() {
                    let mtime_secs = u64::try_from(meta.mtime()).unwrap_or(0);
                    let is_aged =
                        now_secs.saturating_sub(mtime_secs) >= STALE_BUILD_DIR_MAX_AGE_SECS;
                    if is_aged {
                        let _ = fs::remove_dir_all(&path);
                    } else if let Some(rest) = name_str
                        .strip_prefix(".build-")
                        .and_then(|rest| rest.strip_suffix(".tmp"))
                    {
                        if let Some((other_tree, _)) = rest.split_once('.') {
                            if other_tree.len() == 40
                                && other_tree.bytes().all(|byte| byte.is_ascii_hexdigit())
                                && other_tree != keep_tree_hex
                            {
                                let other_lock = format!(".build-{other_tree}.lock");
                                if let Ok(_guard) = KernelStateLock::acquire_direct_with_timeout(
                                    cache_root,
                                    &other_lock,
                                    Duration::ZERO,
                                ) {
                                    let _ = fs::remove_dir_all(&path);
                                }
                            }
                        }
                    }
                }
            }
            continue;
        }
        if name_str.len() != 40 || !name_str.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            continue;
        }
        if name_str == keep_tree_hex {
            continue;
        }
        if let Ok(meta) = fs::symlink_metadata(&path) {
            if meta.file_type().is_dir() {
                cached.push((meta.mtime(), path));
            }
        }
    }
    let max_others = MAX_CACHED_BASE_TREES.saturating_sub(1);
    if cached.len() <= max_others {
        return;
    }
    cached.sort_by_key(|(mtime, _)| *mtime);
    let excess = cached.len().saturating_sub(max_others);
    for (_, path) in cached.into_iter().take(excess) {
        let _ = fs::remove_dir_all(path);
    }
}

#[cfg(unix)]
fn create_relative_dir_chain_nofollow(base: &Path, relative: &Path) -> Result<()> {
    let mut current = base.to_path_buf();
    for component in relative.components() {
        let Component::Normal(segment) = component else {
            bail!(
                "non-normal path component in worktree materialization: {}",
                relative.display()
            );
        };
        current.push(segment);
        match fs::create_dir(&current) {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {
                let meta = fs::symlink_metadata(&current)?;
                if !meta.file_type().is_dir() {
                    bail!(
                        "expected directory during worktree materialization: {}",
                        current.display()
                    );
                }
            }
            Err(error) => {
                return Err(error).with_context(|| {
                    format!(
                        "failed to create directory {} during worktree materialization",
                        current.display()
                    )
                });
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
fn write_new_atomic_file_nofollow(
    dir: &Path,
    file_name: &str,
    bytes: &[u8],
    mode: u32,
) -> Result<()> {
    static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);
    let final_path = dir.join(file_name);
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let temp_name = format!(
        ".mars-wt-meta.{}.{}.{seq}.tmp",
        file_name.trim_start_matches('.'),
        std::process::id()
    );
    let temp_path = dir.join(&temp_name);
    if let Err(error) = write_new_file_with_sync(&temp_path, bytes, mode, false) {
        let _ = fs::remove_file(&temp_path);
        return Err(error);
    }
    if let Err(error) = fs::hard_link(&temp_path, &final_path) {
        let _ = fs::remove_file(&temp_path);
        return Err(error).with_context(|| {
            format!(
                "failed to atomically publish worktree metadata file {}",
                final_path.display()
            )
        });
    }
    fs::remove_file(&temp_path).with_context(|| {
        format!(
            "failed to remove temporary worktree metadata file {}",
            temp_path.display()
        )
    })?;
    Ok(())
}

#[cfg(unix)]
fn write_new_private_or_regular_file(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    write_new_file_with_sync(path, bytes, mode, false)
}

#[cfg(unix)]
fn write_new_durable_file(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    write_new_file_with_sync(path, bytes, mode, true)
}

#[cfg(unix)]
fn write_new_file_with_sync(path: &Path, bytes: &[u8], mode: u32, sync: bool) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .with_context(|| format!("failed to create file {}", path.display()))?;
    file.write_all(bytes)
        .with_context(|| format!("failed to write file {}", path.display()))?;
    file.set_permissions(fs::Permissions::from_mode(mode))
        .with_context(|| format!("failed to set mode on {}", path.display()))?;
    if sync {
        file.sync_all()
            .with_context(|| format!("failed to fsync file {}", path.display()))?;
    }
    Ok(())
}

#[cfg(unix)]
fn sync_dir_nofollow(dir: &Path) -> Result<()> {
    let handle = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(dir)
        .with_context(|| format!("failed to open directory {} for fsync", dir.display()))?;
    handle
        .sync_all()
        .with_context(|| format!("failed to fsync directory {}", dir.display()))
}

#[cfg(unix)]
fn path_exists_nofollow(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

#[cfg(unix)]
enum ReflinkFileOutcome {
    Cloned,
    Unsupported,
    SourceCorrupted(String),
}

#[cfg(unix)]
fn is_source_cache_corruption_io_error(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        ErrorKind::NotFound | ErrorKind::PermissionDenied
    ) || matches!(
        error.raw_os_error(),
        Some(libc::ENOENT)
            | Some(libc::EACCES)
            | Some(libc::EPERM)
            | Some(libc::ELOOP)
            | Some(libc::EISDIR)
            | Some(libc::ENOTDIR)
    )
}

#[cfg(unix)]
fn open_verified_reflink_source(src: &Path) -> Result<std::result::Result<fs::File, String>> {
    let src_file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(src)
    {
        Ok(file) => file,
        Err(error) if is_source_cache_corruption_io_error(&error) => {
            return Ok(Err(format!(
                "cannot open cached base file {}: {error}",
                src.display()
            )));
        }
        Err(error) => {
            return Err(error)
                .with_context(|| format!("failed to open cached base file {}", src.display()));
        }
    };
    let src_meta = src_file
        .metadata()
        .with_context(|| format!("failed to inspect cached base file {}", src.display()))?;
    if !src_meta.file_type().is_file() {
        return Ok(Err(format!(
            "cached base entry is not a regular file: {}",
            src.display()
        )));
    }
    Ok(Ok(src_file))
}

#[cfg(unix)]
fn platform_supports_reflink() -> bool {
    cfg!(any(target_os = "linux", target_os = "macos"))
}

#[cfg(target_os = "linux")]
fn reflink_regular_file_nofollow(src: &Path, dst: &Path, mode: u32) -> Result<ReflinkFileOutcome> {
    // Linux FICLONE ioctl number (`_IOW(0x94, 9, int)` = 0x40049409).
    const FICLONE: libc::c_ulong = 0x4004_9409;

    let src_file = match open_verified_reflink_source(src)? {
        Ok(file) => file,
        Err(reason) => return Ok(ReflinkFileOutcome::SourceCorrupted(reason)),
    };
    let dst_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(dst)
        .with_context(|| format!("failed to create reflink destination {}", dst.display()))?;
    // SAFETY: both descriptors are valid open regular files owned by this function.
    let rc = unsafe { libc::ioctl(dst_file.as_raw_fd(), FICLONE as _, src_file.as_raw_fd()) };
    if rc == 0 {
        dst_file.set_permissions(fs::Permissions::from_mode(mode))?;
        return Ok(ReflinkFileOutcome::Cloned);
    }
    let error = std::io::Error::last_os_error();
    let raw = error.raw_os_error();
    drop(dst_file);
    let _ = fs::remove_file(dst);
    if matches!(
        raw,
        Some(libc::EOPNOTSUPP)
            | Some(libc::EXDEV)
            | Some(libc::EINVAL)
            | Some(libc::ENOSYS)
            | Some(libc::EPERM)
            | Some(libc::EACCES)
            | Some(libc::EBADF)
    ) {
        return Ok(ReflinkFileOutcome::Unsupported);
    }
    Err(error)
        .with_context(|| format!("FICLONE failed from {} to {}", src.display(), dst.display()))
}

#[cfg(target_os = "macos")]
fn reflink_regular_file_nofollow(src: &Path, dst: &Path, mode: u32) -> Result<ReflinkFileOutcome> {
    use std::ffi::CString;

    const CLONE_NOFOLLOW: u32 = 0x0001;

    extern "C" {
        fn clonefile(src: *const libc::c_char, dst: *const libc::c_char, flags: u32)
            -> libc::c_int;
    }

    let _src_file = match open_verified_reflink_source(src)? {
        Ok(file) => file,
        Err(reason) => return Ok(ReflinkFileOutcome::SourceCorrupted(reason)),
    };
    let src_cstr = CString::new(src.as_os_str().as_bytes())
        .context("cached base source path contains interior NUL")?;
    let dst_cstr = CString::new(dst.as_os_str().as_bytes())
        .context("reflink destination path contains interior NUL")?;
    // SAFETY: `src_cstr` and `dst_cstr` are valid NUL-terminated C strings and
    // `CLONE_NOFOLLOW` forbids symlink traversal.
    let rc = unsafe { clonefile(src_cstr.as_ptr(), dst_cstr.as_ptr(), CLONE_NOFOLLOW) };
    if rc == 0 {
        let dst_file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(dst)
            .with_context(|| format!("failed to verify cloned file {}", dst.display()))?;
        let dst_meta = dst_file.metadata()?;
        if !dst_meta.file_type().is_file() {
            bail!(
                "cloned destination is not a regular file: {}",
                dst.display()
            );
        }
        dst_file.set_permissions(fs::Permissions::from_mode(mode))?;
        return Ok(ReflinkFileOutcome::Cloned);
    }
    let error = std::io::Error::last_os_error();
    let raw = error.raw_os_error();
    if matches!(
        raw,
        Some(libc::ENOTSUP)
            | Some(libc::EXDEV)
            | Some(libc::EINVAL)
            | Some(libc::ENOSYS)
            | Some(libc::EPERM)
            | Some(libc::EACCES)
    ) {
        return Ok(ReflinkFileOutcome::Unsupported);
    }
    if matches!(
        raw,
        Some(libc::ENOENT) | Some(libc::ELOOP) | Some(libc::EISDIR)
    ) {
        match fs::symlink_metadata(src) {
            Ok(meta) if !meta.file_type().is_file() => {
                return Ok(ReflinkFileOutcome::SourceCorrupted(format!(
                    "cached base entry is no longer a regular file: {}",
                    src.display()
                )));
            }
            Err(src_err) if is_source_cache_corruption_io_error(&src_err) => {
                return Ok(ReflinkFileOutcome::SourceCorrupted(format!(
                    "cached base file {} disappeared during clone: {src_err}",
                    src.display()
                )));
            }
            _ => {}
        }
    }
    Err(error).with_context(|| {
        format!(
            "clonefile failed from {} to {}",
            src.display(),
            dst.display()
        )
    })
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
fn reflink_regular_file_nofollow(
    _src: &Path,
    _dst: &Path,
    _mode: u32,
) -> Result<ReflinkFileOutcome> {
    Ok(ReflinkFileOutcome::Unsupported)
}

#[cfg(test)]
mod tests {
    use super::*;
    use git2::{IndexAddOption, RepositoryInitOptions, Signature};
    use tempfile::TempDir;

    fn init_fixture_repo(files: &[(&str, &str, bool)]) -> (TempDir, PathBuf, Oid) {
        let temp = TempDir::new().expect("tempdir");
        let repo_path = temp.path().join("repo");
        fs::create_dir_all(&repo_path).expect("create repo dir");
        let mut opts = RepositoryInitOptions::new();
        opts.initial_head("main").expect("initial head");
        let repo = Repository::init_opts(&repo_path, &opts).expect("init repo");
        for (rel, content, exec) in files {
            let full = repo_path.join(rel);
            if let Some(parent) = full.parent() {
                fs::create_dir_all(parent).expect("create parent");
            }
            fs::write(&full, content).expect("write file");
            #[cfg(unix)]
            if *exec {
                fs::set_permissions(&full, fs::Permissions::from_mode(0o755))
                    .expect("set executable bit");
            }
        }
        let mut index = repo.index().expect("open index");
        index
            .add_all(["*"], IndexAddOption::DEFAULT, None)
            .expect("stage files");
        index.write().expect("write index");
        let tree_id = index.write_tree().expect("write tree");
        let tree = repo.find_tree(tree_id).expect("find tree");
        let sig = Signature::now("mars test", "mars-test@example.invalid").expect("sig");
        let commit_oid = repo
            .commit(Some("HEAD"), &sig, &sig, "initial", &tree, &[])
            .expect("commit");
        (temp, repo_path, commit_oid)
    }

    #[cfg(unix)]
    #[test]
    fn materialize_staged_worktree_supports_reflink_and_portable_fallback_with_exact_git_recapture()
    {
        let (temp, repo_path, commit_oid) = init_fixture_repo(&[
            ("README.md", "# Materialize Test\n", false),
            ("src/lib.rs", "pub fn alpha() -> u32 { 1 }\n", false),
            ("scripts/run.sh", "#!/bin/sh\necho ok\n", true),
        ]);
        let repo = Repository::open(&repo_path).expect("open repo");
        let commit = repo.find_commit(commit_oid).expect("find commit");
        let wt_root_path = temp.path().join("worktrees");
        let wt_root = SafeRoot::open_or_create_managed(&wt_root_path).expect("worktree root");

        // 1. Test Auto / ReflinkCachedBase path (uses APFS clonefile on macOS,
        //    FICLONE on Linux btrfs/xfs, or transparent fallback on ext4/tmpfs).
        let before = worktree_materialization_telemetry_snapshot();
        repo.branch("mars/lane-cow", &commit, false)
            .expect("create branch");
        let staging_cow = wt_root_path.join("stage-cow");
        fs::create_dir_all(&staging_cow).expect("create staging parent");
        let cow_path = staging_cow.join("lane-cow");
        let backend_first = materialize_staged_worktree(
            &repo,
            &wt_root,
            "lane-cow",
            "mars/lane-cow",
            commit_oid,
            &cow_path,
            false,
            WorktreeMaterializationMode::ReflinkCachedBase,
        )
        .expect("materialize first lane");

        // Verify cloned worktree is clean, matches exact file bytes + mode, and
        // never mutates primary.
        let linked = Repository::open(&cow_path).expect("open materialized worktree");
        let statuses = linked.statuses(None).expect("git status");
        assert!(
            statuses.is_empty(),
            "newly materialized worktree must be clean, got {} entries",
            statuses.len()
        );
        assert_eq!(
            fs::read_to_string(cow_path.join("src/lib.rs")).expect("read src/lib.rs"),
            "pub fn alpha() -> u32 { 1 }\n"
        );
        let exec_mode = fs::symlink_metadata(cow_path.join("scripts/run.sh"))
            .expect("stat script")
            .permissions()
            .mode();
        assert_ne!(exec_mode & 0o111, 0, "executable bit must be preserved");

        // Mutate the materialized worktree and verify primary is untouched and
        // Git diff/commit recapture works identically.
        fs::write(cow_path.join("src/lib.rs"), "pub fn alpha() -> u32 { 2 }\n")
            .expect("edit lane file");
        assert_eq!(
            fs::read_to_string(repo_path.join("src/lib.rs")).expect("read primary"),
            "pub fn alpha() -> u32 { 1 }\n",
            "primary worktree must remain isolated"
        );
        let mut diff_opts = git2::DiffOptions::new();
        let diff = linked
            .diff_index_to_workdir(None, Some(&mut diff_opts))
            .expect("diff worktree");
        assert_eq!(diff.deltas().len(), 1, "git diff must recapture exact edit");

        // 2. Test explicit PortableGitWorktree fallback mode.
        repo.branch("mars/lane-portable", &commit, false)
            .expect("create portable branch");
        let staging_portable = wt_root_path.join("stage-portable");
        fs::create_dir_all(&staging_portable).expect("create portable parent");
        let portable_path = staging_portable.join("lane-portable");
        let backend_portable = materialize_staged_worktree(
            &repo,
            &wt_root,
            "lane-portable",
            "mars/lane-portable",
            commit_oid,
            &portable_path,
            false,
            WorktreeMaterializationMode::PortableGitWorktree,
        )
        .expect("materialize portable lane");
        assert_eq!(
            backend_portable,
            WorktreeMaterializationBackend::PortableGitWorktree
        );

        let delta = worktree_materialization_telemetry_snapshot().delta_since(&before);
        assert!(delta.portable_successes >= 1);
        if backend_first == WorktreeMaterializationBackend::ReflinkCachedBase {
            assert!(delta.reflink_successes >= 1);
            assert!(delta.cache_builds >= 1);
        } else {
            assert!(delta.reflink_fallbacks >= 1);
        }
    }

    #[cfg(unix)]
    #[test]
    fn materialize_falls_back_to_portable_when_tree_contains_symlink() {
        let temp = TempDir::new().expect("tempdir");
        let repo_path = temp.path().join("repo");
        fs::create_dir_all(&repo_path).expect("create repo dir");
        let mut opts = RepositoryInitOptions::new();
        opts.initial_head("main").expect("initial head");
        let repo = Repository::init_opts(&repo_path, &opts).expect("init repo");
        fs::write(repo_path.join("target.txt"), "hello\n").expect("write target");
        std::os::unix::fs::symlink("target.txt", repo_path.join("link.txt"))
            .expect("create symlink");
        let mut index = repo.index().expect("index");
        index
            .add_all(["*"], IndexAddOption::DEFAULT, None)
            .expect("stage");
        index.write().expect("write index");
        let tree_id = index.write_tree().expect("write tree");
        let tree = repo.find_tree(tree_id).expect("find tree");
        let sig = Signature::now("mars test", "mars-test@example.invalid").expect("sig");
        let commit_oid = repo
            .commit(Some("HEAD"), &sig, &sig, "symlink commit", &tree, &[])
            .expect("commit");
        let commit = repo.find_commit(commit_oid).expect("find commit");
        repo.branch("mars/lane-symlink", &commit, false)
            .expect("branch");

        let wt_root_path = temp.path().join("worktrees");
        let wt_root = SafeRoot::open_or_create_managed(&wt_root_path).expect("wt root");
        let staging_parent = wt_root_path.join("stage-sym");
        fs::create_dir_all(&staging_parent).expect("staging parent");
        let staging_path = staging_parent.join("lane-symlink");

        let backend = materialize_staged_worktree(
            &repo,
            &wt_root,
            "lane-symlink",
            "mars/lane-symlink",
            commit_oid,
            &staging_path,
            false,
            WorktreeMaterializationMode::Auto,
        )
        .expect("symlink tree must fall back cleanly to portable checkout");
        assert_eq!(backend, WorktreeMaterializationBackend::PortableGitWorktree);
        assert!(fs::symlink_metadata(staging_path.join("link.txt"))
            .expect("stat symlink")
            .file_type()
            .is_symlink());
    }

    #[cfg(unix)]
    #[test]
    fn materialize_refuses_branch_already_checked_out_in_primary_or_linked_worktree() {
        let (temp, repo_path, commit_oid) = init_fixture_repo(&[
            ("README.md", "# Branch Guard Test\n", false),
            ("src/lib.rs", "pub fn guarded() -> u32 { 7 }\n", false),
        ]);
        let repo = Repository::open(&repo_path).expect("open repo");
        let commit = repo.find_commit(commit_oid).expect("find commit");
        let wt_root_path = temp.path().join("worktrees");
        let wt_root = SafeRoot::open_or_create_managed(&wt_root_path).expect("worktree root");

        // 1. Both reflink and portable modes must reject checking out `main`
        //    (already checked out in the primary worktree).
        for (label, mode) in [
            (
                "reflink-main",
                WorktreeMaterializationMode::ReflinkCachedBase,
            ),
            (
                "portable-main",
                WorktreeMaterializationMode::PortableGitWorktree,
            ),
        ] {
            let stage_parent = wt_root_path.join(format!("stage-{label}"));
            fs::create_dir_all(&stage_parent).expect("create stage parent");
            let staging_path = stage_parent.join(label);
            let error = materialize_staged_worktree(
                &repo,
                &wt_root,
                label,
                "main",
                commit_oid,
                &staging_path,
                false,
                mode,
            )
            .expect_err("must reject primary checked-out branch 'main'");
            assert!(
                error.to_string().contains("primary worktree"),
                "unexpected error for {label}: {error:#}"
            );
            assert!(
                !staging_path.exists(),
                "staging path must remain absent after rejecting 'main'"
            );
        }

        // 2. Materialize one linked worktree on `mars/occupied`, then verify
        //    both backends refuse checking out `mars/occupied` in a second lane.
        repo.branch("mars/occupied", &commit, false)
            .expect("create occupied branch");
        let stage_first = wt_root_path.join("stage-first");
        fs::create_dir_all(&stage_first).expect("create first stage");
        materialize_staged_worktree(
            &repo,
            &wt_root,
            "lane-first",
            "mars/occupied",
            commit_oid,
            &stage_first.join("lane-first"),
            false,
            WorktreeMaterializationMode::ReflinkCachedBase,
        )
        .expect("first checkout on mars/occupied");

        for (label, mode) in [
            (
                "reflink-dup",
                WorktreeMaterializationMode::ReflinkCachedBase,
            ),
            (
                "portable-dup",
                WorktreeMaterializationMode::PortableGitWorktree,
            ),
        ] {
            let stage_dup = wt_root_path.join(format!("stage-{label}"));
            fs::create_dir_all(&stage_dup).expect("create dup stage");
            let error = materialize_staged_worktree(
                &repo,
                &wt_root,
                label,
                "mars/occupied",
                commit_oid,
                &stage_dup.join(label),
                false,
                mode,
            )
            .expect_err("must reject branch already checked out in linked worktree");
            assert!(
                error.to_string().contains("linked worktree 'lane-first'"),
                "unexpected error for {label}: {error:#}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn materialize_detects_tampered_base_cache_and_recovers_exact_tree_via_portable_fallback() {
        let original_lib = "pub fn integrity() -> u32 { 42 }\n";
        let (temp, repo_path, commit_oid) = init_fixture_repo(&[
            ("README.md", "# Integrity Test\n", false),
            ("src/lib.rs", original_lib, false),
        ]);
        let repo = Repository::open(&repo_path).expect("open repo");
        let commit = repo.find_commit(commit_oid).expect("find commit");
        let tree_hex = commit.tree_id().to_string();
        let wt_root_path = temp.path().join("worktrees");
        let wt_root = SafeRoot::open_or_create_managed(&wt_root_path).expect("worktree root");

        // Directly verify blob SHA-1 validation rejects tampered bytes on all filesystems.
        let expected_blob_oid =
            Oid::hash_object(ObjectType::Blob, original_lib.as_bytes()).expect("hash expected");
        let probe_file = temp.path().join("blob-verify-probe.rs");
        fs::write(&probe_file, original_lib).expect("write original probe");
        assert!(matches!(
            verify_cloned_file_blob_oid(&probe_file, expected_blob_oid).expect("verify ok"),
            ClonedBlobVerification::Verified(_)
        ));
        fs::write(&probe_file, "TAMPERED BYTES\n").expect("tamper probe");
        assert!(matches!(
            verify_cloned_file_blob_oid(&probe_file, expected_blob_oid).expect("verify mismatch"),
            ClonedBlobVerification::Mismatch(_)
        ));

        // Materialize lane 1 to populate `.mars-base-cache/<tree_hex>` when reflink is supported.
        repo.branch("mars/lane-one", &commit, false)
            .expect("create lane-one branch");
        let stage_one = wt_root_path.join("stage-one");
        fs::create_dir_all(&stage_one).expect("stage-one");
        let backend_one = materialize_staged_worktree(
            &repo,
            &wt_root,
            "lane-one",
            "mars/lane-one",
            commit_oid,
            &stage_one.join("lane-one"),
            false,
            WorktreeMaterializationMode::ReflinkCachedBase,
        )
        .expect("materialize lane-one");

        if backend_one == WorktreeMaterializationBackend::ReflinkCachedBase {
            let cache_tree_dir = wt_root_path.join(BASE_CACHE_DIR_NAME).join(&tree_hex);
            let cached_file = cache_tree_dir.join("src/lib.rs");
            assert!(
                cached_file.is_file(),
                "reflink materialization must populate base cache"
            );
            // Tamper with the cached base file without touching the ready marker.
            fs::write(&cached_file, "TAMPERED BASE CACHE CONTENT\n")
                .expect("tamper cached base file");

            repo.branch("mars/lane-two", &commit, false)
                .expect("create lane-two branch");
            let stage_two = wt_root_path.join("stage-two");
            fs::create_dir_all(&stage_two).expect("stage-two");
            let lane_two_path = stage_two.join("lane-two");
            let backend_two = materialize_staged_worktree(
                &repo,
                &wt_root,
                "lane-two",
                "mars/lane-two",
                commit_oid,
                &lane_two_path,
                false,
                WorktreeMaterializationMode::ReflinkCachedBase,
            )
            .expect("tampered base cache must recover cleanly via portable fallback");
            assert_eq!(
                backend_two,
                WorktreeMaterializationBackend::PortableGitWorktree,
                "tampered base cache must trigger portable fallback"
            );
            assert_eq!(
                fs::read_to_string(lane_two_path.join("src/lib.rs")).expect("read lane-two file"),
                original_lib,
                "lane-two must never receive tampered base cache bytes"
            );
            let linked = Repository::open(&lane_two_path).expect("open lane-two");
            assert!(
                linked.statuses(None).expect("lane-two status").is_empty(),
                "recovered lane-two must be clean"
            );
            assert!(
                !cache_tree_dir.join(BASE_READY_MARKER).exists(),
                "corrupted base cache must be invalidated after mismatch"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn materialize_falls_back_on_case_insensitive_hfs_and_ntfs_git_aliases() {
        for suspicious in [
            ".git",
            ".GIT",
            ".Git",
            ".GitModules",
            ".GITATTRIBUTES",
            "GIT~1",
            "git~1",
            "gitmod~1",
            "gitatt~1",
            "gi7eba~1",
            ".git.",
            ".git ",
            ".git::$DATA",
            ".git\u{200c}",
            ".git\u{202e}",
            ".git\u{feff}",
        ] {
            assert!(
                is_suspicious_git_component(suspicious),
                "expected '{suspicious}' to be rejected as a suspicious .git alias"
            );
        }
        for benign in [
            ".gitignore",
            "src",
            "lib.rs",
            "git_repository.rs",
            "Cargo.toml",
        ] {
            assert!(
                !is_suspicious_git_component(benign),
                "normal component '{benign}' must remain eligible"
            );
        }

        // Build trees directly in Git ODB containing `sub/.GIT/config` and
        // `sub/.GitModules` so the test is independent of host FS case-sensitivity.
        let temp = TempDir::new().expect("tempdir");
        let repo_path = temp.path().join("repo");
        fs::create_dir_all(&repo_path).expect("repo dir");
        let mut opts = RepositoryInitOptions::new();
        opts.initial_head("main").expect("initial head");
        let repo = Repository::init_opts(&repo_path, &opts).expect("init repo");
        let sig = Signature::now("mars test", "mars-test@example.invalid").expect("sig");

        let config_blob = repo.blob(b"[core]\n").expect("config blob");
        let modules_blob = repo.blob(b"[submodule \"x\"]\n").expect("modules blob");
        let readme_blob = repo.blob(b"# Alias test\n").expect("readme blob");

        let mut git_dir_builder = repo.treebuilder(None).expect("git dir builder");
        git_dir_builder
            .insert("config", config_blob, i32::from(FileMode::Blob))
            .expect("insert config");
        let git_dir_oid = git_dir_builder.write().expect("write git dir tree");

        // Write the `sub` tree directly to ODB as raw Git tree bytes (just as a
        // crafted fetched commit would) so libgit2's local treebuilder name
        // guard does not block constructing the `sub/.GIT/config` and
        // `sub/.GitModules` test fixture on case-insensitive hosts.
        let mut sub_raw = Vec::new();
        sub_raw.extend_from_slice(b"40000 .GIT\0");
        sub_raw.extend_from_slice(git_dir_oid.as_bytes());
        sub_raw.extend_from_slice(b"100644 .GitModules\0");
        sub_raw.extend_from_slice(modules_blob.as_bytes());
        let sub_oid = repo
            .odb()
            .expect("open odb")
            .write(ObjectType::Tree, &sub_raw)
            .expect("write raw sub tree");

        let mut root_builder = repo.treebuilder(None).expect("root builder");
        root_builder
            .insert("README.md", readme_blob, i32::from(FileMode::Blob))
            .expect("insert README");
        root_builder
            .insert("sub", sub_oid, i32::from(FileMode::Tree))
            .expect("insert sub");
        let root_tree_oid = root_builder.write().expect("write root tree");
        let root_tree = repo.find_tree(root_tree_oid).expect("find root tree");

        assert!(
            collect_plain_tree_files(&repo, &root_tree)
                .expect("collect plain tree files")
                .is_none(),
            "tree containing sub/.GIT/config and sub/.GitModules must fall back to portable checkout"
        );

        let commit_oid = repo
            .commit(Some("HEAD"), &sig, &sig, "alias tree", &root_tree, &[])
            .expect("commit alias tree");
        let commit = repo.find_commit(commit_oid).expect("find commit");
        repo.branch("mars/lane-alias", &commit, false)
            .expect("create alias branch");

        let wt_root_path = temp.path().join("worktrees");
        let wt_root = SafeRoot::open_or_create_managed(&wt_root_path).expect("wt root");
        let stage_dir = wt_root_path.join("stage-alias");
        fs::create_dir_all(&stage_dir).expect("stage dir");
        let staging_path = stage_dir.join("lane-alias");

        let outcome = materialize_staged_worktree(
            &repo,
            &wt_root,
            "lane-alias",
            "mars/lane-alias",
            commit_oid,
            &staging_path,
            false,
            WorktreeMaterializationMode::ReflinkCachedBase,
        );
        // On some libgit2 builds / platforms portable checkout itself may refuse
        // `.GIT`, which is also safe; what is mandatory is that the reflink
        // backend NEVER succeeds on a suspicious `.GIT` tree.
        if let Ok(backend) = outcome {
            assert_eq!(
                backend,
                WorktreeMaterializationBackend::PortableGitWorktree,
                "reflink backend must never materialize trees with .GIT / .GitModules"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn reflink_rollback_preserves_preexisting_metadata_dir_on_already_exists() {
        let (temp, repo_path, commit_oid) =
            init_fixture_repo(&[("README.md", "# Rollback Test\n", false)]);
        let repo = Repository::open(&repo_path).expect("open repo");
        let commit = repo.find_commit(commit_oid).expect("find commit");
        let tree = commit.tree().expect("tree");
        let files = collect_plain_tree_files(&repo, &tree)
            .expect("collect files")
            .expect("plain files");

        let preexisting_meta = temp.path().join("preexisting-meta");
        fs::create_dir_all(&preexisting_meta).expect("create preexisting meta");
        let sentinel = preexisting_meta.join("other-owner-sentinel");
        fs::write(&sentinel, "do not delete\n").expect("write sentinel");

        let staging_path = temp.path().join("rollback-stage");
        let cache_dir = temp.path().join("unused-cache");
        let mut rollback = ReflinkRollbackState::default();
        let err = populate_reflink_worktree_inner(
            &repo,
            &cache_dir,
            &preexisting_meta,
            &staging_path,
            "lane-collision",
            "mars/lane-collision",
            &tree,
            &files,
            true,
            &mut rollback,
        );
        assert!(err.is_err(), "existing metadata dir must fail create_dir");
        assert!(rollback.created_staging_dir);
        assert!(
            !rollback.created_metadata_dir,
            "rollback must record that metadata_dir was NOT created by this attempt"
        );

        cleanup_failed_reflink_attempt(&staging_path, &preexisting_meta, &rollback);
        assert!(
            !staging_path.exists(),
            "staging dir created by this attempt must be cleaned up"
        );
        assert!(
            sentinel.is_file(),
            "pre-existing metadata_dir belonging to another process must NOT be deleted on rollback"
        );
    }

    #[cfg(unix)]
    #[test]
    fn probe_reflink_temp_names_use_single_dot_mars_prefix() {
        let temp = TempDir::new().expect("tempdir");
        let wt_root_path = temp.path().join("worktrees");
        let wt_root = SafeRoot::open_or_create_managed(&wt_root_path).expect("wt root");

        let src_name = wt_root
            .random_direct_child_name(REFLINK_PROBE_SRC_PREFIX)
            .expect("src temp name");
        let dst_name = wt_root
            .random_direct_child_name(REFLINK_PROBE_DST_PREFIX)
            .expect("dst temp name");
        let src_str = src_name.to_str().expect("utf-8 src name");
        let dst_str = dst_name.to_str().expect("utf-8 dst name");

        assert!(
            src_str.starts_with(".mars-reflink-probe-src.") && src_str.ends_with(".tmp"),
            "unexpected src probe name: {src_str}"
        );
        assert!(
            dst_str.starts_with(".mars-reflink-probe-dst.") && dst_str.ends_with(".tmp"),
            "unexpected dst probe name: {dst_str}"
        );
        assert!(
            !src_str.starts_with("..") && !dst_str.starts_with(".."),
            "probe temp names must not have a double leading dot"
        );
        assert!(super::super::is_reserved_worktree_root_child(&src_name));
        assert!(super::super::is_reserved_worktree_root_child(&dst_name));
    }

    #[cfg(unix)]
    #[test]
    fn cleanup_stale_build_dirs_removes_dot_build_tmp_dirs_and_preserves_lock_files() {
        let temp = TempDir::new().expect("tempdir");
        let cache_root_path = temp.path().join(BASE_CACHE_DIR_NAME);
        let cache_root = SafeRoot::open_or_create_managed(&cache_root_path).expect("cache root");

        let tree_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let tree_b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

        let stale_a = cache_root_path.join(format!(".build-{tree_a}.123-456.tmp"));
        fs::create_dir_all(&stale_a).expect("create stale dir A");
        fs::write(stale_a.join("partial.txt"), "partial\n").expect("write partial file A");
        let lock_a_name = format!(".build-{tree_a}.lock");
        drop(KernelStateLock::acquire_direct(&cache_root, &lock_a_name).expect("create lock A"));
        let lock_a = cache_root_path.join(&lock_a_name);

        let stale_b = cache_root_path.join(format!(".build-{tree_b}.789-012.tmp"));
        fs::create_dir_all(&stale_b).expect("create stale dir B");
        fs::write(stale_b.join("partial.txt"), "partial\n").expect("write partial file B");
        let lock_b_name = format!(".build-{tree_b}.lock");
        drop(KernelStateLock::acquire_direct(&cache_root, &lock_b_name).expect("create lock B"));
        let lock_b = cache_root_path.join(&lock_b_name);

        cleanup_stale_build_dirs_for_tree(&cache_root, tree_a);
        assert!(
            !stale_a.exists(),
            "stale .build-<tree_a>.*.tmp directory must be removed"
        );
        assert!(
            lock_a.is_file(),
            ".build-<tree_a>.lock regular lock file must be preserved"
        );
        assert!(
            stale_b.is_dir(),
            "cleanup for tree_a must not delete unrelated tree_b stale directory"
        );

        prune_excess_cached_base_trees(&cache_root, tree_a);
        assert!(
            !stale_b.exists(),
            "prune must remove unlocked stale .build-<tree_b>.*.tmp directory"
        );
        assert!(
            lock_a.is_file() && lock_b.is_file(),
            "prune must preserve .build-<tree>.lock regular lock files"
        );
    }

    #[cfg(unix)]
    #[test]
    fn reflink_source_corruption_classification_and_lock_guarded_invalidation() {
        let temp = TempDir::new().expect("tempdir");
        let wt_root_path = temp.path().join("worktrees");
        let wt_root = SafeRoot::open_or_create_managed(&wt_root_path).expect("wt root");

        // 1. Missing source file is classified as SourceCorrupted.
        let missing_src = temp.path().join("missing-cache-file");
        let dst_missing = temp.path().join("dst-missing");
        let missing_outcome = reflink_regular_file_nofollow(&missing_src, &dst_missing, 0o644)
            .expect("missing src must return SourceCorrupted outcome");
        assert!(matches!(
            missing_outcome,
            ReflinkFileOutcome::SourceCorrupted(_)
        ));

        // 2. Symlink source file is classified as SourceCorrupted.
        let real_src = temp.path().join("real-cache-file");
        fs::write(&real_src, "hello\n").expect("write real src");
        let symlink_src = temp.path().join("symlink-cache-file");
        std::os::unix::fs::symlink(&real_src, &symlink_src).expect("create symlink src");
        let dst_symlink = temp.path().join("dst-symlink");
        let symlink_outcome = reflink_regular_file_nofollow(&symlink_src, &dst_symlink, 0o644)
            .expect("symlink src must return SourceCorrupted outcome");
        assert!(matches!(
            symlink_outcome,
            ReflinkFileOutcome::SourceCorrupted(_)
        ));

        // 3. Destination write errors (e.g., EEXIST / destination failure) must
        //    return Err (NOT SourceCorrupted) so the healthy base cache is NOT discarded.
        let existing_dst = temp.path().join("existing-dst");
        fs::write(&existing_dst, "already here\n").expect("write existing dst");
        let dst_err = reflink_regular_file_nofollow(&real_src, &existing_dst, 0o644);
        assert!(
            !matches!(dst_err, Ok(ReflinkFileOutcome::SourceCorrupted(_))),
            "destination failure must never be classified as SourceCorrupted"
        );
        if cfg!(any(target_os = "linux", target_os = "macos")) {
            assert!(
                dst_err.is_err(),
                "already-existing destination must fail as a destination error"
            );
        }

        // 4. `invalidate_cached_base_tree` must NOT delete the cache if the
        //    per-tree build lock cannot be acquired.
        let tree_hex = "cccccccccccccccccccccccccccccccccccccccc";
        let cache_root_path = wt_root_path.join(BASE_CACHE_DIR_NAME);
        let cache_root = SafeRoot::open_or_create_managed(&cache_root_path).expect("cache root");
        let tree_dir = cache_root_path.join(tree_hex);
        fs::create_dir_all(&tree_dir).expect("create cached tree dir");
        fs::write(tree_dir.join(BASE_READY_MARKER), "tree=ok\n").expect("write ready marker");
        fs::write(tree_dir.join("README.md"), "# cached\n").expect("write cached file");

        let lock_name = format!(".build-{tree_hex}.lock");
        let held_lock =
            KernelStateLock::acquire_direct(&cache_root, &lock_name).expect("acquire build lock");
        invalidate_cached_base_tree(&wt_root, tree_hex);
        assert!(
            tree_dir.join(BASE_READY_MARKER).is_file() && tree_dir.join("README.md").is_file(),
            "invalidate_cached_base_tree must not delete cache while build lock is held"
        );
        drop(held_lock);

        invalidate_cached_base_tree(&wt_root, tree_hex);
        assert!(
            !tree_dir.exists(),
            "invalidate_cached_base_tree must delete cache once build lock is available"
        );
    }

    #[cfg(unix)]
    #[test]
    fn write_new_atomic_file_nofollow_refuses_overwrite_and_cleans_temp_file() {
        let temp = TempDir::new().expect("tempdir");
        let dir = temp.path();

        write_new_atomic_file_nofollow(dir, "HEAD", b"ref: refs/heads/original\n", 0o644)
            .expect("initial atomic publish must succeed");
        assert_eq!(
            fs::read_to_string(dir.join("HEAD")).expect("read initial HEAD"),
            "ref: refs/heads/original\n"
        );
        let entries_after_create: Vec<_> = fs::read_dir(dir)
            .expect("read dir after create")
            .map(|entry| entry.expect("dir entry").file_name())
            .collect();
        assert_eq!(
            entries_after_create,
            vec![std::ffi::OsString::from("HEAD")],
            "successful publish must not leave temporary files behind"
        );

        let err =
            write_new_atomic_file_nofollow(dir, "HEAD", b"ref: refs/heads/overwrite\n", 0o644)
                .expect_err("atomic publish must refuse to overwrite existing target");
        let is_already_exists = err.chain().any(|cause| {
            cause
                .downcast_ref::<std::io::Error>()
                .is_some_and(|io_err| io_err.kind() == std::io::ErrorKind::AlreadyExists)
        });
        assert!(
            is_already_exists,
            "expected AlreadyExists error from no-replace hard_link, got: {err:#}"
        );
        assert_eq!(
            fs::read_to_string(dir.join("HEAD")).expect("read preserved HEAD"),
            "ref: refs/heads/original\n",
            "existing target contents must be preserved"
        );
        let entries_after_conflict: Vec<_> = fs::read_dir(dir)
            .expect("read dir after conflict")
            .map(|entry| entry.expect("dir entry").file_name())
            .collect();
        assert_eq!(
            entries_after_conflict,
            vec![std::ffi::OsString::from("HEAD")],
            "failed publish must remove temporary file"
        );
    }
}
