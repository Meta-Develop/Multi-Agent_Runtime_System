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
    BranchType, Config, ErrorCode, FileMode, IndexEntry, IndexTime, Oid, Repository, Tree,
    WorktreeAddOptions,
};
use serde::Serialize;
use std::{
    collections::{BTreeSet, VecDeque},
    fs::{self, OpenOptions},
    io::{ErrorKind, Write},
    path::{Component, Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Mutex, OnceLock,
    },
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
const MAX_CACHED_BASE_TREES: usize = 4;
const MAX_CACHED_BASE_ENTRIES: usize = 32_768;
const MAX_CACHED_BASE_BYTES: u64 = 256 * 1024 * 1024;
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

/// Devices (`st_dev`) already observed to reject CoW/reflink cloning so
/// subsequent worktree creations skip re-probing and go straight to portable checkout.
fn non_reflink_devices() -> &'static Mutex<BTreeSet<u64>> {
    static DEVICES: OnceLock<Mutex<BTreeSet<u64>>> = OnceLock::new();
    DEVICES.get_or_init(|| Mutex::new(BTreeSet::new()))
}

fn device_known_non_reflink(device: u64) -> bool {
    let guard = match non_reflink_devices().lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    guard.contains(&device)
}

fn mark_device_non_reflink(device: u64) {
    let mut guard = match non_reflink_devices().lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    guard.insert(device);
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
    if !bypass_device_cache && device_known_non_reflink(root_device) {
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
    );
    match result {
        Ok(ReflinkAttempt::Materialized) => Ok(ReflinkAttempt::Materialized),
        Ok(ReflinkAttempt::Fallback) => {
            mark_device_non_reflink(root_device);
            cleanup_failed_reflink_attempt(staging_path, &metadata_dir);
            Ok(ReflinkAttempt::Fallback)
        }
        Err(error) => {
            cleanup_failed_reflink_attempt(staging_path, &metadata_dir);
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
fn cleanup_failed_reflink_attempt(staging_path: &Path, metadata_dir: &Path) {
    let _ = fs::remove_dir_all(staging_path);
    let _ = fs::remove_dir_all(metadata_dir);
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
) -> Result<ReflinkAttempt> {
    fs::create_dir(staging_path).with_context(|| {
        format!(
            "failed to create staged worktree directory {}",
            staging_path.display()
        )
    })?;
    fs::create_dir(metadata_dir).with_context(|| {
        format!(
            "failed to create Git worktree metadata directory {}",
            metadata_dir.display()
        )
    })?;

    // Write linked worktree Git metadata matching libgit2's `repo.worktree()` layout.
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
    write_new_private_or_regular_file(&canonical_metadata.join("commondir"), b"../..\n", 0o644)?;
    let mut gitdir_bytes = canonical_staging
        .join(".git")
        .as_os_str()
        .as_bytes()
        .to_vec();
    gitdir_bytes.push(b'\n');
    write_new_private_or_regular_file(&canonical_metadata.join("gitdir"), &gitdir_bytes, 0o644)?;
    let head_bytes = format!("ref: refs/heads/{branch_name}\n");
    write_new_private_or_regular_file(
        &canonical_metadata.join("HEAD"),
        head_bytes.as_bytes(),
        0o644,
    )?;
    write_new_private_or_regular_file(
        &canonical_metadata.join("locked"),
        b"initializing\n",
        0o644,
    )?;
    let mut dot_git_bytes = b"gitdir: ".to_vec();
    dot_git_bytes.extend_from_slice(canonical_metadata.as_os_str().as_bytes());
    dot_git_bytes.push(b'\n');
    write_new_private_or_regular_file(&canonical_staging.join(".git"), &dot_git_bytes, 0o644)?;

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
        match reflink_regular_file_nofollow(&src, &dst, mode)? {
            ReflinkFileOutcome::Cloned => {}
            ReflinkFileOutcome::Unsupported => return Ok(ReflinkAttempt::Fallback),
        }
    }

    // Build exact stat-populated Git index matching `tree` and the cloned files.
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
        let metadata = fs::symlink_metadata(&dst)
            .with_context(|| format!("failed to stat cloned worktree file {}", dst.display()))?;
        if !metadata.file_type().is_file() {
            bail!(
                "reflink-materialized file is not a regular file: {}",
                dst.display()
            );
        }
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
        bail!("reflink worktree index tree does not match target commit tree");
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
    Ok(ReflinkAttempt::Materialized)
}

#[cfg(unix)]
fn repository_eligible_for_reflink(repo: &Repository) -> Result<bool> {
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
                || name_str == ".git"
                || name_str == ".gitattributes"
                || name_str == ".gitmodules"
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

    // Build into a private staging sibling before atomic publish so concurrent
    // readers never observe a half-populated cache directory.
    let temp_name = cache_root.random_direct_child_name("build")?;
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
            write_new_private_or_regular_file(
                &temp_path.join(&file.relative_path),
                blob.content(),
                mode,
            )?;
        }
        let marker = format!("tree={tree_hex}\nfiles={}\n", files.len());
        write_new_private_or_regular_file(
            &temp_path.join(BASE_READY_MARKER),
            marker.as_bytes(),
            0o644,
        )?;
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
    MATERIALIZATION_TELEMETRY
        .cache_builds
        .fetch_add(1, Ordering::Relaxed);
    prune_excess_cached_base_trees(&cache_root, &tree_hex);
    Ok(target_dir)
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
    let mut cached = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if name_str.len() != 40 || !name_str.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            continue;
        }
        if name_str == keep_tree_hex {
            continue;
        }
        let path = entry.path();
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
fn write_new_private_or_regular_file(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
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
    Ok(())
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
}

#[cfg(unix)]
fn platform_supports_reflink() -> bool {
    cfg!(any(target_os = "linux", target_os = "macos"))
}

#[cfg(target_os = "linux")]
fn reflink_regular_file_nofollow(src: &Path, dst: &Path, mode: u32) -> Result<ReflinkFileOutcome> {
    // Linux FICLONE ioctl number (`_IOW(0x94, 9, int)` = 0x40049409).
    const FICLONE: libc::c_ulong = 0x4004_9409;

    let src_file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(src)
        .with_context(|| format!("failed to open cached base file {}", src.display()))?;
    let src_meta = src_file.metadata()?;
    if !src_meta.file_type().is_file() {
        bail!("cached base entry is not a regular file: {}", src.display());
    }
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

    let src_meta = fs::symlink_metadata(src)
        .with_context(|| format!("failed to inspect cached base file {}", src.display()))?;
    if !src_meta.file_type().is_file() {
        bail!("cached base entry is not a regular file: {}", src.display());
    }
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
}
