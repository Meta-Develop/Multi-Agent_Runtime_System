//! Opt-in capture and materialization of a primary checkout's working files.

use super::{git_path_bytes_to_path_buf, WorktreeManager};
use crate::{artifacts::state_auth::sha256_hex, safe_state::DirectoryBindingGuard};
use anyhow::{bail, ensure, Context, Result};
use git2::{
    build::CheckoutBuilder, ErrorCode, Index, IndexEntry, IndexTime, ObjectFormat, ObjectType, Oid,
    Reference, Repository, Signature, Time,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::ErrorKind,
    path::{Component, Path, PathBuf},
};

const SNAPSHOT_REF_PREFIX: &str = "refs/mars/base-snapshots/";
const MAX_RUN_ID_BYTES: usize = 64;
const DEFAULT_MAX_CAPTURED_ENTRIES: usize = 4096;
const DEFAULT_MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;
const REGULAR_MODE: u32 = 0o100644;
const EXECUTABLE_MODE: u32 = 0o100755;
const GITLINK_MODE: u32 = 0o160000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PrimaryBaseSnapshotOptions {
    pub run_id: String,
    /// The exact working-tree files to add beyond the paths tracked by HEAD.
    pub include_untracked_paths: Vec<PathBuf>,
    pub max_captured_entries: usize,
    pub max_file_bytes: u64,
}

impl Default for PrimaryBaseSnapshotOptions {
    fn default() -> Self {
        Self {
            run_id: String::new(),
            include_untracked_paths: Vec::new(),
            max_captured_entries: DEFAULT_MAX_CAPTURED_ENTRIES,
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotFileFingerprint {
    pub exists: bool,
    pub sha256: Option<String>,
    pub byte_len: u64,
    pub executable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrimaryBaseSnapshotRecord {
    pub run_id: String,
    pub ref_name: String,
    pub snapshot_commit_oid: String,
    pub parent_commit_oid: String,
    pub tree_oid: String,
    pub captured_tracked_paths: Vec<PathBuf>,
    pub captured_untracked_paths: Vec<PathBuf>,
    pub captured_fingerprints: BTreeMap<PathBuf, SnapshotFileFingerprint>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrimarySnapshotDivergence {
    pub parent_head_changed: bool,
    pub observed_head_oid: Option<String>,
    pub diverged_paths: Vec<PathBuf>,
}

impl PrimarySnapshotDivergence {
    pub fn is_diverged(&self) -> bool {
        self.parent_head_changed || !self.diverged_paths.is_empty()
    }
}

/// Capture working-tree bytes for paths tracked by HEAD and explicitly selected
/// untracked files. The primary index is never opened. The caller should keep
/// the checkout quiescent during capture.
pub fn capture_primary_base_snapshot(
    repo_root: &Path,
    options: &PrimaryBaseSnapshotOptions,
) -> Result<PrimaryBaseSnapshotRecord> {
    let ref_name = snapshot_ref_name(&options.run_id)?;
    let repo = crate::git_repository::open(repo_root).context("open primary repository")?;
    let workdir = bind_workdir(&repo)?;
    ensure!(
        repo.object_format() == ObjectFormat::Sha1,
        "primary base snapshots require a SHA-1 Git repository"
    );
    ensure!(
        find_snapshot_ref(&repo, &ref_name)?.is_none(),
        "primary base snapshot ref {ref_name} already exists"
    );
    let head = repo
        .head()
        .context("primary repository has no committed HEAD")?;
    let parent = head
        .peel_to_commit()
        .context("primary HEAD must resolve to a commit")?;
    let mut index = Index::new()?;
    index.read_tree(&parent.tree()?)?;

    let selected_paths = options
        .include_untracked_paths
        .iter()
        .map(|path| validate_snapshot_path(path))
        .collect::<Result<BTreeSet<_>>>()?;
    ensure!(
        selected_paths.len() <= options.max_captured_entries,
        "primary base snapshot exceeds captured entry limit of {}",
        options.max_captured_entries
    );
    for path in &selected_paths {
        require_outside_git_metadata(&repo, &workdir.path().join(path))?;
        ensure!(
            index.get_path(path, 0).is_none(),
            "explicit untracked snapshot path {path:?} is already tracked"
        );
        ensure!(
            !path
                .ancestors()
                .skip(1)
                .take_while(|ancestor| !ancestor.as_os_str().is_empty())
                .any(|ancestor| index
                    .get_path(ancestor, 0)
                    .is_some_and(|entry| entry.mode == GITLINK_MODE)),
            "explicit untracked snapshot path {path:?} is inside a tracked submodule"
        );
        let metadata = snapshot_path_metadata(&workdir, path)?
            .filter(fs::Metadata::is_file)
            .with_context(|| {
                format!(
                    "explicit untracked snapshot path {path:?} must be an existing regular file"
                )
            })?;
        ensure!(
            !repo.status_should_ignore(path)?,
            "explicit untracked snapshot path {path:?} is ignored by Git"
        );
        ensure!(
            metadata.len() <= options.max_file_bytes,
            "snapshot file {path:?} exceeds file byte limit of {}",
            options.max_file_bytes
        );
    }

    let mut fingerprints = BTreeMap::new();
    // Updating the snapshot index after enumeration avoids invalidating its iterator.
    let mut tracked_updates = BTreeMap::new();
    for entry in index.iter() {
        let path = validate_snapshot_path(&git_path_bytes_to_path_buf(&entry.path)?)?;
        require_outside_git_metadata(&repo, &workdir.path().join(&path))?;
        let metadata = snapshot_path_metadata(&workdir, &path)?;
        // An uninitialized submodule may have an empty directory or no path at
        // all. Its gitlink remains opaque to this file snapshot.
        if entry.mode == GITLINK_MODE && metadata.as_ref().is_none_or(fs::Metadata::is_dir) {
            continue;
        }
        let observed = match metadata.filter(fs::Metadata::is_file) {
            Some(metadata) => {
                if unchanged_oversized_file(
                    &repo,
                    &workdir,
                    &path,
                    &metadata,
                    &entry,
                    options.max_file_bytes,
                )? {
                    continue;
                }
                Some(read_snapshot_file(&workdir, &path, options.max_file_bytes)?)
            }
            None => None,
        };
        if let Some((bytes, executable)) = &observed {
            if entry.mode == file_mode(*executable)
                && entry.id == Oid::hash_object(ObjectType::Blob, bytes)?
            {
                continue;
            }
        }
        check_entry_limit(tracked_updates.len() + selected_paths.len(), options)?;
        let update = observed
            .as_ref()
            .map(|(bytes, executable)| -> Result<IndexEntry> {
                let mut entry = entry;
                entry.id = repo.blob(bytes)?;
                entry.mode = file_mode(*executable);
                Ok(entry)
            })
            .transpose()?;
        fingerprints.insert(path.clone(), fingerprint(observed.as_ref()));
        tracked_updates.insert(path, update);
    }
    // Apply deletions first so file/directory replacements are independent of
    // the order in which Git enumerates the entries.
    for (path, update) in &tracked_updates {
        if update.is_none() {
            index.remove_path(path)?;
        }
    }
    for entry in tracked_updates.values().flatten() {
        index.add(entry)?;
    }

    for path in &selected_paths {
        let observed = read_snapshot_file(&workdir, path, options.max_file_bytes)?;
        let (bytes, executable) = &observed;
        index.add(&snapshot_index_entry(path, repo.blob(bytes)?, *executable))?;
        fingerprints.insert(path.clone(), fingerprint(Some(&observed)));
    }

    let tree = repo.find_tree(index.write_tree_to(&repo)?)?;
    let signature = Signature::new("MARS Snapshot", "noreply@localhost", &Time::new(0, 0))?;
    let commit = repo.commit(
        None,
        &signature,
        &signature,
        "Capture primary base snapshot",
        &tree,
        &[&parent],
    )?;
    let record = PrimaryBaseSnapshotRecord {
        run_id: options.run_id.clone(),
        ref_name,
        snapshot_commit_oid: commit.to_string(),
        parent_commit_oid: parent.id().to_string(),
        tree_oid: tree.id().to_string(),
        captured_tracked_paths: tracked_updates.into_keys().collect(),
        captured_untracked_paths: selected_paths.into_iter().collect(),
        captured_fingerprints: fingerprints,
    };
    ensure_primary_snapshot_undiverged_in(&repo, &workdir, &record)?;
    repo.reference(
        &record.ref_name,
        commit,
        false,
        "Anchor primary base snapshot",
    )
    .with_context(|| format!("failed to create snapshot ref {}", record.ref_name))?;
    Ok(record)
}

/// Delete the owned ref only while it still points to the recorded commit.
pub fn cleanup_primary_base_snapshot(
    repo_root: &Path,
    record: &PrimaryBaseSnapshotRecord,
) -> Result<bool> {
    let expected = validate_snapshot_anchor(record)?;
    let repo = crate::git_repository::open(repo_root).context("open snapshot repository")?;
    if find_snapshot_ref(&repo, &record.ref_name)?.is_none() {
        return Ok(false);
    }
    // Take the same ref lock as Git writers before comparing and deleting.
    let mut transaction = repo.transaction()?;
    transaction.lock_ref(&record.ref_name)?;
    let Some(reference) = find_snapshot_ref(&repo, &record.ref_name)? else {
        return Ok(false);
    };
    require_snapshot_target(&reference, expected)?;
    transaction.remove(&record.ref_name)?;
    transaction.commit()?;
    Ok(true)
}

/// Compare the current primary HEAD and captured file states with the record.
pub fn detect_primary_snapshot_divergence(
    repo_root: &Path,
    record: &PrimaryBaseSnapshotRecord,
) -> Result<PrimarySnapshotDivergence> {
    let repo = crate::git_repository::open(repo_root).context("open primary repository")?;
    detect_primary_snapshot_divergence_in(&repo, &bind_workdir(&repo)?, record)
}

/// Require the primary to still match its captured HEAD and files.
pub fn ensure_primary_snapshot_undiverged(
    repo_root: &Path,
    record: &PrimaryBaseSnapshotRecord,
) -> Result<()> {
    let repo = crate::git_repository::open(repo_root).context("open primary repository")?;
    ensure_primary_snapshot_undiverged_in(&repo, &bind_workdir(&repo)?, record)
}

fn detect_primary_snapshot_divergence_in(
    repo: &Repository,
    workdir: &DirectoryBindingGuard,
    record: &PrimaryBaseSnapshotRecord,
) -> Result<PrimarySnapshotDivergence> {
    let mut diverged_paths = Vec::new();
    for (path, expected) in &record.captured_fingerprints {
        validate_snapshot_path(path)?;
        require_outside_git_metadata(repo, &workdir.path().join(path))?;
        let metadata = snapshot_path_metadata(workdir, path)?.filter(fs::Metadata::is_file);
        let matches = match metadata {
            None => !expected.exists,
            Some(metadata) => {
                expected.exists
                    && metadata.len() == expected.byte_len
                    && is_executable(&metadata) == expected.executable
                    && fingerprint(Some(&read_snapshot_file(workdir, path, expected.byte_len)?))
                        == *expected
            }
        };
        if !matches {
            diverged_paths.push(path.clone());
        }
    }
    workdir.verify()?;
    let observed_head_oid = match repo.head() {
        Ok(head) => Some(head.peel_to_commit()?.id().to_string()),
        Err(error) if matches!(error.code(), ErrorCode::UnbornBranch | ErrorCode::NotFound) => None,
        Err(error) => return Err(error).context("read current primary HEAD"),
    };
    Ok(PrimarySnapshotDivergence {
        parent_head_changed: observed_head_oid.as_deref() != Some(&record.parent_commit_oid),
        observed_head_oid,
        diverged_paths,
    })
}

fn ensure_primary_snapshot_undiverged_in(
    repo: &Repository,
    workdir: &DirectoryBindingGuard,
    record: &PrimaryBaseSnapshotRecord,
) -> Result<()> {
    let divergence = detect_primary_snapshot_divergence_in(repo, workdir, record).context(
        "could not verify primary snapshot state. Review the primary checkout and recapture",
    )?;
    if divergence.is_diverged() {
        let mut changes = Vec::new();
        if divergence.parent_head_changed {
            let observed = divergence
                .observed_head_oid
                .as_deref()
                .unwrap_or("no committed HEAD");
            changes.push(format!(
                "HEAD moved from {} to {observed}",
                record.parent_commit_oid
            ));
        }
        if !divergence.diverged_paths.is_empty() {
            changes.push(format!(
                "captured paths changed {:?}",
                divergence.diverged_paths
            ));
        }
        bail!(
            "primary base snapshot diverged ({}). Review the primary changes and capture a new snapshot",
            changes.join(", ")
        );
    }
    Ok(())
}

fn snapshot_ref_name(run_id: &str) -> Result<String> {
    ensure!(
        !run_id.is_empty()
            && run_id.len() <= MAX_RUN_ID_BYTES
            && !run_id.starts_with('-')
            && !run_id.ends_with('-')
            && run_id.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')),
        "invalid snapshot run ID {run_id:?}. Use 1 to {MAX_RUN_ID_BYTES} ASCII letters, digits, hyphens or underscores, with no leading or trailing hyphen"
    );
    Ok(format!("{SNAPSHOT_REF_PREFIX}{run_id}"))
}

fn validate_snapshot_anchor(record: &PrimaryBaseSnapshotRecord) -> Result<Oid> {
    ensure!(
        snapshot_ref_name(&record.run_id)? == record.ref_name,
        "snapshot ref name does not match the owned ref for run {:?}",
        record.run_id
    );
    ensure!(
        record.snapshot_commit_oid.len() == 40
            && record
                .snapshot_commit_oid
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit()),
        "snapshot commit OID must contain 40 hexadecimal characters"
    );
    Oid::from_str(&record.snapshot_commit_oid).context("invalid snapshot commit OID")
}

fn find_snapshot_ref<'repo>(
    repo: &'repo Repository,
    name: &str,
) -> Result<Option<Reference<'repo>>> {
    match repo.find_reference(name) {
        Ok(reference) => Ok(Some(reference)),
        Err(error) if error.code() == ErrorCode::NotFound => Ok(None),
        Err(error) => {
            Err(error).with_context(|| format!("lookup primary base snapshot ref {name}"))
        }
    }
}

fn require_snapshot_target(reference: &Reference<'_>, expected: Oid) -> Result<()> {
    ensure!(
        reference.target() == Some(expected),
        "snapshot ref {:?} no longer points directly to recorded commit {expected}",
        reference.name()
    );
    Ok(())
}

fn bind_workdir(repo: &Repository) -> Result<DirectoryBindingGuard> {
    let path = repo
        .workdir()
        .context("primary base snapshots require a non-bare repository")?;
    DirectoryBindingGuard::bind(path).context("bind primary working directory")
}

fn require_outside_git_metadata(repo: &Repository, path: &Path) -> Result<()> {
    ensure!(
        !path.starts_with(repo.commondir()) && !path.starts_with(repo.path()),
        "snapshot path {path:?} overlaps Git metadata"
    );
    Ok(())
}

fn validate_snapshot_path(path: &Path) -> Result<PathBuf> {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        let Component::Normal(segment) = component else {
            bail!("snapshot path {path:?} must be strictly repository-relative");
        };
        ensure!(
            !segment.eq_ignore_ascii_case(".git") && !segment.as_encoded_bytes().contains(&0),
            "snapshot path {path:?} overlaps Git metadata or contains a NUL"
        );
        normalized.push(segment);
    }
    // Components discards interior '.' and redundant separators. Reject
    // those spellings before using the normalized path.
    ensure!(
        !normalized.as_os_str().is_empty()
            && !path
                .as_os_str()
                .as_encoded_bytes()
                .split(|byte| *byte == b'/' || cfg!(windows) && *byte == b'\\')
                .any(|segment| segment.is_empty() || segment == b"."),
        "snapshot path {path:?} must be strictly repository-relative"
    );
    Ok(normalized)
}

fn snapshot_path_metadata(
    workdir: &DirectoryBindingGuard,
    relative: &Path,
) -> Result<Option<fs::Metadata>> {
    let mut path = workdir.path().to_path_buf();
    let mut components = relative.components().peekable();
    while let Some(component) = components.next() {
        path.push(component);
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(error).with_context(|| format!("inspect snapshot path {relative:?}"));
            }
        };
        ensure!(
            !metadata.file_type().is_symlink(),
            "snapshot path {relative:?} contains a symlink at {path:?}"
        );
        if components.peek().is_none() {
            ensure!(
                metadata.is_file() || metadata.is_dir(),
                "snapshot path {relative:?} is a special file"
            );
            return Ok(Some(metadata));
        }
        if !metadata.is_dir() {
            return Ok(None);
        }
    }
    bail!("snapshot path is empty")
}

fn read_snapshot_file(
    workdir: &DirectoryBindingGuard,
    path: &Path,
    max_file_bytes: u64,
) -> Result<(Vec<u8>, bool)> {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    let result = workdir.read_relative_optional_with_metadata(path, max_file_bytes);
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    let result = workdir
        .read_relative_optional(path, max_file_bytes)
        .and_then(|bytes| {
            let metadata = snapshot_path_metadata(workdir, path)?;
            Ok(bytes.zip(metadata))
        });
    let (bytes, metadata) = result
        .with_context(|| format!("read snapshot file {path:?} within {max_file_bytes} bytes"))?
        .with_context(|| {
            format!("snapshot file {path:?} disappeared or was replaced during capture")
        })?;
    Ok((bytes, is_executable(&metadata)))
}

#[cfg(unix)]
fn is_executable(metadata: &fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    metadata.permissions().mode() & 0o100 != 0
}

#[cfg(not(unix))]
fn is_executable(_metadata: &fs::Metadata) -> bool {
    false
}

fn file_mode(executable: bool) -> u32 {
    if executable {
        EXECUTABLE_MODE
    } else {
        REGULAR_MODE
    }
}

fn unchanged_oversized_file(
    repo: &Repository,
    workdir: &DirectoryBindingGuard,
    path: &Path,
    metadata: &fs::Metadata,
    entry: &IndexEntry,
    max_bytes: u64,
) -> Result<bool> {
    if metadata.len() <= max_bytes {
        return Ok(false);
    }
    let (size, kind) = repo.odb()?.read_header(entry.id)?;
    let same_shape = kind == ObjectType::Blob
        && size as u64 == metadata.len()
        && entry.mode == file_mode(is_executable(metadata));
    #[cfg(unix)]
    if same_shape {
        use std::os::{fd::AsRawFd, unix::fs::MetadataExt};

        // For large unchanged files, hash the held descriptor with libgit2's
        // streaming blob hasher. The worktree pathname is never reopened by Git.
        workdir.verify()?;
        let root = fs::File::open(workdir.path())?;
        let file =
            crate::safe_state::open_relative_regular_no_follow_allow_mounts(&root, path, false)?;
        let generation = |stat: &fs::Metadata| {
            (
                stat.dev(),
                stat.ino(),
                stat.mode(),
                stat.len(),
                stat.mtime(),
                stat.mtime_nsec(),
                stat.ctime(),
                stat.ctime_nsec(),
            )
        };
        let expected_generation = generation(metadata);
        ensure!(
            generation(&file.metadata()?) == expected_generation,
            "snapshot file {path:?} changed during capture"
        );
        let descriptor = format!("/dev/fd/{}", file.as_raw_fd());
        let oid = Oid::hash_file(ObjectType::Blob, descriptor)?;
        let observed = snapshot_path_metadata(workdir, path)?
            .with_context(|| format!("snapshot file {path:?} disappeared during capture"))?;
        ensure!(
            generation(&file.metadata()?) == expected_generation
                && generation(&observed) == expected_generation,
            "snapshot file {path:?} changed during capture"
        );
        workdir.verify()?;
        if oid == entry.id {
            return Ok(true);
        }
    }
    #[cfg(not(unix))]
    let _ = (same_shape, workdir);
    bail!("snapshot file {path:?} exceeds file byte limit of {max_bytes}")
}

fn check_entry_limit(count: usize, options: &PrimaryBaseSnapshotOptions) -> Result<()> {
    ensure!(
        count < options.max_captured_entries,
        "primary base snapshot exceeds captured entry limit of {}",
        options.max_captured_entries
    );
    Ok(())
}

fn snapshot_index_entry(path: &Path, id: Oid, executable: bool) -> IndexEntry {
    let path = path.as_os_str().as_encoded_bytes().to_vec();
    #[cfg(windows)]
    let path = path
        .into_iter()
        .map(|byte| if byte == b'\\' { b'/' } else { byte })
        .collect();
    IndexEntry {
        ctime: IndexTime::new(0, 0),
        mtime: IndexTime::new(0, 0),
        dev: 0,
        ino: 0,
        mode: file_mode(executable),
        uid: 0,
        gid: 0,
        file_size: 0,
        id,
        flags: 0,
        flags_extended: 0,
        path,
    }
}

fn fingerprint(observed: Option<&(Vec<u8>, bool)>) -> SnapshotFileFingerprint {
    SnapshotFileFingerprint {
        exists: observed.is_some(),
        sha256: observed.map(|(bytes, _)| sha256_hex(bytes)),
        byte_len: observed.map_or(0, |(bytes, _)| bytes.len() as u64),
        executable: observed.is_some_and(|(_, executable)| *executable),
    }
}

impl WorktreeManager {
    /// Create a detached linked worktree at a fresh path using the exact
    /// anchored snapshot commit. This is a materialization primitive. Callers
    /// own the checkout's subsequent worker setup and retirement.
    pub fn materialize_snapshot_worktree_for_base(
        &self,
        path: &Path,
        record: &PrimaryBaseSnapshotRecord,
    ) -> Result<Repository> {
        let expected = validate_snapshot_anchor(record)?;
        let repo = self.open_repository()?;
        let workdir = bind_workdir(&repo)?;
        let mut anchor_lock = repo.transaction()?;
        anchor_lock.lock_ref(&record.ref_name)?;
        let anchor = find_snapshot_ref(&repo, &record.ref_name)?.with_context(|| {
            format!(
                "snapshot ref {} is missing. Capture a new snapshot",
                record.ref_name
            )
        })?;
        require_snapshot_target(&anchor, expected)?;
        repo.find_commit(expected)
            .context("snapshot anchor does not point to a Git commit")?;

        let leaf = path
            .file_name()
            .context("snapshot worktree path must name a new directory")?;
        let parent = path
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let path = fs::canonicalize(parent)
            .context("resolve snapshot worktree parent directory")?
            .join(leaf);
        require_outside_git_metadata(&repo, &path)?;
        match fs::symlink_metadata(&path) {
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Ok(_) => bail!("snapshot worktree destination {path:?} already exists"),
            Err(error) => return Err(error).context("inspect snapshot worktree destination"),
        }
        workdir.verify()?;
        add_detached_snapshot_worktree(workdir.path(), &path, expected)?;

        let linked = crate::git_repository::open(&path)?;
        ensure!(
            linked.is_worktree()
                && linked.head_detached()?
                && linked.head()?.target() == Some(expected),
            "linked snapshot worktree {path:?} did not open at recorded commit {expected}"
        );
        let mut checkout = CheckoutBuilder::new();
        checkout
            .safe()
            .recreate_missing(true)
            .overwrite_ignored(false)
            .disable_filters(true);
        linked.checkout_head(Some(&mut checkout)).with_context(|| {
            format!("could not populate linked snapshot worktree {path:?}. Inspect the registered worktree before retrying")
        })?;
        Ok(linked)
    }
}

fn add_detached_snapshot_worktree(workdir: &Path, path: &Path, commit: Oid) -> Result<()> {
    use crate::process_runner::{
        run_process, ContainmentPolicy, EnvironmentMode, ProcessSpec, ProcessTreeEvidence,
        StdinMode,
    };
    use std::ffi::OsStr;

    let git = crate::merge::resolve_trusted_executable("git")?;
    let environment = BTreeMap::from([
        ("GIT_CONFIG_NOSYSTEM".to_string(), "1".to_string()),
        ("GIT_NO_LAZY_FETCH".to_string(), "1".to_string()),
        ("GIT_TERMINAL_PROMPT".to_string(), "0".to_string()),
        ("LC_ALL".to_string(), "C".to_string()),
    ]);
    let commit = commit.to_string();
    let args = [
        OsStr::new("-c"),
        OsStr::new("core.hooksPath=/dev/null"),
        OsStr::new("worktree"),
        OsStr::new("add"),
        OsStr::new("--detach"),
        OsStr::new("--no-checkout"),
        OsStr::new("--"),
        path.as_os_str(),
        OsStr::new(&commit),
    ];
    // Git registers the detached worktree. libgit2 then populates it with
    // filters disabled, so the worktree gets the captured bytes verbatim.
    let output = run_process(
        ProcessSpec::direct("register snapshot worktree", git, args, workdir, 4096)
            .with_environment(EnvironmentMode::ClearAndSet(environment))
            .with_stdin(StdinMode::Null)
            .with_timeout(Some(super::WORKTREE_STATUS_COMMAND_TIMEOUT))
            .with_active_session_low_load()
            .with_containment(ContainmentPolicy::TrustedBestEffort),
    )
    .context("run git worktree add for snapshot")?;
    ensure!(
        !output.timed_out
            && output.process_error.is_none()
            && !matches!(output.process_tree, ProcessTreeEvidence::Unverified(_))
            && output.status.is_some_and(|status| status.success()),
        "could not register snapshot worktree {path:?}. Git reported {:?}",
        String::from_utf8_lossy(output.stderr.as_bytes())
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(target_os = "linux")]
    use crate::worktree::ConfirmedDirtyRepositoryError;
    use crate::worktree::WorktreeCreateOptions;

    struct Fixture {
        temp: tempfile::TempDir,
        root: PathBuf,
        repo: Repository,
        parent: Oid,
    }

    impl Fixture {
        fn new() -> Result<Self> {
            let temp = tempfile::tempdir()?;
            let root = fs::canonicalize(temp.path())?.join("primary");
            let mut init = git2::RepositoryInitOptions::new();
            init.initial_head("main")?.external_template(false);
            let repo = Repository::init_opts(&root, &init)?;
            let mut config = repo.config()?;
            config.set_bool("core.autocrlf", false)?;
            config.set_bool("core.logallrefupdates", false)?;
            let mut index = repo.index()?;
            for (path, bytes) in [
                (".gitignore", b"*.secret\n".as_slice()),
                (".gitattributes", b"modified text eol=crlf\n"),
                ("modified", b"original\n"),
                ("deleted", b"to delete\n"),
                ("nested/original", b"to keep\n"),
            ] {
                let path = Path::new(path);
                fs::create_dir_all(root.join(path).parent().context("test file parent")?)?;
                fs::write(root.join(path), bytes)?;
                index.add_path(path)?;
            }
            index.write()?;
            let parent = {
                let tree = repo.find_tree(index.write_tree()?)?;
                let sig = Signature::new("Fixture", "fixture@localhost", &Time::new(1, 0))?;
                repo.commit(Some("HEAD"), &sig, &sig, "fixture", &tree, &[])?
            };
            Ok(Self {
                temp,
                root,
                repo,
                parent,
            })
        }

        fn options(&self) -> PrimaryBaseSnapshotOptions {
            PrimaryBaseSnapshotOptions {
                run_id: "run_1-test".into(),
                ..PrimaryBaseSnapshotOptions::default()
            }
        }

        fn capture(
            &self,
            options: &PrimaryBaseSnapshotOptions,
        ) -> Result<PrimaryBaseSnapshotRecord> {
            capture_primary_base_snapshot(&self.root, options)
        }

        fn assert_capture_error(&self, options: &PrimaryBaseSnapshotOptions, expected: &str) {
            let error = self.capture(options).expect_err("capture must fail");
            assert!(format!("{error:#}").contains(expected), "{error:#}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn captures_working_bytes_and_materializes_exact_commit() -> Result<()> {
        let fixture = Fixture::new()?;
        let modified = fixture.root.join("modified");
        let deleted = fixture.root.join("deleted");
        let selected = fixture.root.join("selected");
        fs::write(&modified, b"staged\n")?;
        let mut index = fixture.repo.index()?;
        index.add_path(Path::new("modified"))?;
        index.write()?;
        fs::write(&modified, b"working\r\nbytes\n")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&modified, fs::Permissions::from_mode(0o755))?;
        }
        fs::remove_file(&deleted)?;
        fs::write(&selected, b"binary\0new\xff")?;
        fs::write(fixture.root.join("omitted"), b"not selected")?;

        let head_file = fixture.repo.path().join("HEAD");
        let branch_file = fixture.repo.path().join("refs/heads/main");
        let index_file = fixture.repo.path().join("index");
        let head_before = fs::read(&head_file)?;
        let branch_before = fs::read(&branch_file)?;
        let index_before = fs::read(&index_file)?;
        let mut options = fixture.options();
        options.include_untracked_paths = vec!["selected".into(), "selected".into()];
        let record = fixture.capture(&options)?;
        assert_eq!(
            fixture
                .capture(&PrimaryBaseSnapshotOptions {
                    run_id: "same-contents".into(),
                    ..options.clone()
                })?
                .snapshot_commit_oid,
            record.snapshot_commit_oid
        );
        assert_eq!(
            record,
            serde_json::from_str(&serde_json::to_string(&record)?)?
        );
        assert_eq!(record.parent_commit_oid, fixture.parent.to_string());
        assert_eq!(
            record.captured_tracked_paths,
            [Path::new("deleted"), Path::new("modified")]
        );
        assert_eq!(record.captured_untracked_paths, [Path::new("selected")]);
        assert_eq!(
            record.captured_fingerprints[Path::new("deleted")],
            SnapshotFileFingerprint {
                exists: false,
                sha256: None,
                byte_len: 0,
                executable: false
            }
        );
        let recorded = &record.captured_fingerprints[Path::new("modified")];
        assert_eq!(
            recorded.sha256.as_deref(),
            Some(sha256_hex(b"working\r\nbytes\n").as_str())
        );
        assert_eq!(recorded.executable, cfg!(unix));

        let oid = Oid::from_str(&record.snapshot_commit_oid)?;
        let commit = fixture.repo.find_commit(oid)?;
        assert_eq!(commit.author().name()?, "MARS Snapshot");
        assert_eq!(commit.author().email()?, "noreply@localhost");
        assert_eq!(commit.parent_count(), 1);
        assert_eq!(commit.parent_id(0)?, fixture.parent);
        let tree = commit.tree()?;
        assert_eq!(tree.id().to_string(), record.tree_oid);
        let modified_entry = tree.get_path(Path::new("modified"))?;
        assert_eq!(modified_entry.filemode() as u32, file_mode(cfg!(unix)));
        assert_eq!(
            fixture.repo.find_blob(modified_entry.id())?.content(),
            b"working\r\nbytes\n"
        );
        assert_eq!(
            fixture
                .repo
                .find_blob(tree.get_path(Path::new("selected"))?.id())?
                .content(),
            b"binary\0new\xff"
        );
        assert!(tree.get_path(Path::new("deleted")).is_err());
        assert!(tree.get_path(Path::new("omitted")).is_err());

        let manager = WorktreeManager::new(&fixture.root);
        let worker_path = fixture.temp.path().join("worker");
        let worker = manager.materialize_snapshot_worktree_for_base(&worker_path, &record)?;
        assert!(worker.is_worktree());
        assert_eq!(worker.head()?.target(), Some(oid));
        for path in [
            "modified",
            "selected",
            "nested/original",
            ".gitignore",
            ".gitattributes",
        ] {
            assert_eq!(
                fs::read(worker_path.join(path))?,
                fs::read(fixture.root.join(path))?
            );
        }
        assert_eq!(
            is_executable(&fs::metadata(worker_path.join("modified"))?),
            cfg!(unix)
        );
        assert!(!worker_path.join("deleted").exists());
        assert!(!worker_path.join("omitted").exists());

        assert_eq!(fs::read(&head_file)?, head_before);
        assert_eq!(fs::read(&branch_file)?, branch_before);
        assert_eq!(fs::read(&index_file)?, index_before);
        assert_eq!(fs::read(&modified)?, b"working\r\nbytes\n");
        assert_eq!(fs::read(&selected)?, b"binary\0new\xff");
        assert!(!deleted.exists());
        ensure_primary_snapshot_undiverged(&fixture.root, &record)?;
        Ok(())
    }

    #[test]
    fn excludes_ignored_and_other_unselected_files() -> Result<()> {
        let fixture = Fixture::new()?;
        fs::write(fixture.root.join("private.secret"), b"private")?;
        fs::write(fixture.root.join("unselected"), b"unselected")?;
        let mut options = fixture.options();
        options.include_untracked_paths = vec!["private.secret".into()];
        fixture.assert_capture_error(&options, "ignored by Git");
        options.include_untracked_paths = vec!["missing".into()];
        fixture.assert_capture_error(&options, "must be an existing regular file");
        options.include_untracked_paths = vec!["nested".into()];
        fixture.assert_capture_error(&options, "must be an existing regular file");
        options.include_untracked_paths = vec!["modified".into()];
        fixture.assert_capture_error(&options, "already tracked");
        let record = fixture.capture(&fixture.options())?;
        assert!(record.captured_fingerprints.is_empty());
        assert_eq!(
            record.tree_oid,
            fixture
                .repo
                .find_commit(fixture.parent)?
                .tree_id()
                .to_string()
        );
        Ok(())
    }

    #[test]
    fn capture_does_not_depend_on_a_readable_primary_index() -> Result<()> {
        let fixture = Fixture::new()?;
        let index = fixture.repo.path().join("index");
        let corrupt_index = b"this is not a Git index";
        fs::write(&index, corrupt_index)?;
        fs::write(fixture.root.join("modified"), b"changed")?;
        fs::write(fixture.root.join("selected"), b"new")?;
        let mut options = fixture.options();
        options.include_untracked_paths = vec!["selected".into()];
        let record = fixture.capture(&options)?;
        assert_eq!(record.captured_tracked_paths, [Path::new("modified")]);
        assert_eq!(record.captured_untracked_paths, [Path::new("selected")]);
        assert_eq!(fs::read(index)?, corrupt_index);
        Ok(())
    }

    #[test]
    fn validates_run_ids_paths_and_capture_limits() -> Result<()> {
        let fixture = Fixture::new()?;
        let mut options = fixture.options();
        for invalid in [
            "", "bad/name", "bad.lock", "..", "-bad", "bad-", ".bad", "bad.", "日",
        ] {
            options.run_id = invalid.into();
            fixture.assert_capture_error(&options, "invalid snapshot run ID");
        }
        options.run_id = "a".repeat(MAX_RUN_ID_BYTES + 1);
        fixture.assert_capture_error(&options, "invalid snapshot run ID");
        options = fixture.options();
        for (invalid, expected) in [
            ("../escape", "strictly repository-relative"),
            ("nested/../escape", "strictly repository-relative"),
            ("nested/./escape", "strictly repository-relative"),
            ("/outside", "strictly repository-relative"),
            (".git/index", "overlaps Git metadata"),
            ("nested/.GiT/payload", "overlaps Git metadata"),
        ] {
            options.include_untracked_paths = vec![invalid.into()];
            fixture.assert_capture_error(&options, expected);
        }

        fs::write(fixture.root.join("new"), b"x")?;
        options.include_untracked_paths = vec!["new".into()];
        #[cfg(unix)]
        {
            options.max_file_bytes = 1;
            let record = fixture.capture(&options)?;
            assert_eq!(record.captured_untracked_paths, [Path::new("new")]);
            cleanup_primary_base_snapshot(&fixture.root, &record)?;
        }
        options.max_file_bytes = 1;
        fs::write(fixture.root.join("new"), b"too large")?;
        fixture.assert_capture_error(&options, "snapshot file \"new\" exceeds file byte limit");
        options.include_untracked_paths.clear();
        fs::write(fixture.root.join("modified"), b"too large")?;
        fixture.assert_capture_error(&options, "exceeds file byte limit");
        options.max_file_bytes = DEFAULT_MAX_FILE_BYTES;
        options.max_captured_entries = 1;
        options.include_untracked_paths = vec!["new".into()];
        fixture.assert_capture_error(&options, "captured entry limit");
        assert!(find_snapshot_ref(&fixture.repo, &snapshot_ref_name(&options.run_id)?)?.is_none());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlink_leaves_and_ancestors() -> Result<()> {
        use std::os::unix::fs::symlink;
        let fixture = Fixture::new()?;
        let outside = fixture.temp.path().join("outside");
        fs::create_dir(&outside)?;
        fs::write(outside.join("original"), b"outside")?;
        symlink(outside.join("original"), fixture.root.join("link"))?;
        symlink(&outside, fixture.root.join("linked-dir"))?;
        let mut options = fixture.options();
        for path in ["link", "linked-dir/original"] {
            options.include_untracked_paths = vec![path.into()];
            fixture.assert_capture_error(&options, "contains a symlink");
        }

        options.include_untracked_paths.clear();
        fs::remove_file(fixture.root.join("modified"))?;
        symlink(outside.join("original"), fixture.root.join("modified"))?;
        fixture.assert_capture_error(&options, "contains a symlink");
        fs::remove_file(fixture.root.join("modified"))?;
        fs::rename(fixture.root.join("nested"), fixture.root.join("moved"))?;
        symlink(&outside, fixture.root.join("nested"))?;
        fixture.assert_capture_error(&options, "contains a symlink");
        Ok(())
    }

    #[test]
    fn anchors_once_and_checks_ownership_on_materialization_and_cleanup() -> Result<()> {
        let fixture = Fixture::new()?;
        let options = fixture.options();
        let record = fixture.capture(&options)?;
        let oid = Oid::from_str(&record.snapshot_commit_oid)?;
        assert_eq!(record.ref_name, "refs/mars/base-snapshots/run_1-test");
        assert_eq!(
            fixture.repo.find_reference(&record.ref_name)?.target(),
            Some(oid)
        );
        fixture.assert_capture_error(&options, "already exists");

        let mut foreign = record.clone();
        foreign.ref_name = "refs/heads/main".into();
        assert!(cleanup_primary_base_snapshot(&fixture.root, &foreign).is_err());

        fixture
            .repo
            .reference(&record.ref_name, fixture.parent, true, "retarget fixture")?;
        assert!(cleanup_primary_base_snapshot(&fixture.root, &record).is_err());
        let destination = fixture.temp.path().join("worker");
        let manager = WorktreeManager::new(&fixture.root);
        assert!(manager
            .materialize_snapshot_worktree_for_base(&destination, &record)
            .is_err());
        assert!(!destination.exists());
        assert_eq!(
            fixture.repo.find_reference(&record.ref_name)?.target(),
            Some(fixture.parent)
        );

        fixture.repo.reference_symbolic(
            &record.ref_name,
            "refs/heads/main",
            true,
            "symbolic fixture",
        )?;
        assert!(cleanup_primary_base_snapshot(&fixture.root, &record).is_err());
        fixture
            .repo
            .reference(&record.ref_name, oid, true, "restore fixture anchor")?;
        assert!(cleanup_primary_base_snapshot(&fixture.root, &record)?);
        assert!(!cleanup_primary_base_snapshot(&fixture.root, &record)?);
        assert!(manager
            .materialize_snapshot_worktree_for_base(&destination, &record)
            .is_err());
        assert!(!destination.exists());
        Ok(())
    }

    #[test]
    fn detects_content_existence_mode_and_head_divergence() -> Result<()> {
        let fixture = Fixture::new()?;
        fs::write(fixture.root.join("modified"), b"changed")?;
        fs::remove_file(fixture.root.join("deleted"))?;
        fs::write(fixture.root.join("selected"), b"selected")?;
        let mut options = fixture.options();
        options.include_untracked_paths = vec!["selected".into()];
        let record = fixture.capture(&options)?;
        assert!(!detect_primary_snapshot_divergence(&fixture.root, &record)?.is_diverged());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let path = fixture.root.join("modified");
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755))?;
            assert_eq!(
                detect_primary_snapshot_divergence(&fixture.root, &record)?.diverged_paths,
                [Path::new("modified")]
            );
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
        }
        fs::write(fixture.root.join("modified"), b"CHANGED")?;
        fs::remove_file(fixture.root.join("selected"))?;
        fs::write(fixture.root.join("deleted"), b"recreated")?;
        let observed = detect_primary_snapshot_divergence(&fixture.root, &record)?;
        assert!(!observed.parent_head_changed);
        assert_eq!(
            observed.observed_head_oid,
            Some(record.parent_commit_oid.clone())
        );
        assert_eq!(
            observed.diverged_paths,
            [
                Path::new("deleted"),
                Path::new("modified"),
                Path::new("selected")
            ]
        );

        let moved = Oid::from_str(&record.snapshot_commit_oid)?;
        fixture.repo.set_head_detached(moved)?;
        let observed = detect_primary_snapshot_divergence(&fixture.root, &record)?;
        assert!(observed.parent_head_changed);
        assert_eq!(observed.observed_head_oid, Some(moved.to_string()));
        let error = ensure_primary_snapshot_undiverged(&fixture.root, &record)
            .expect_err("divergent primary checkout must be refused")
            .to_string();
        for expected in [
            "HEAD moved",
            "\"deleted\"",
            "\"modified\"",
            "\"selected\"",
            "capture a new snapshot",
        ] {
            assert!(error.contains(expected), "{error}");
        }
        Ok(())
    }

    #[test]
    fn default_create_still_refuses_dirty_primary() -> Result<()> {
        #[cfg(target_os = "linux")]
        skip_without_containment!(ok);

        let fixture = Fixture::new()?;
        fs::write(fixture.root.join("modified"), b"dirty")?;
        let record = fixture.capture(&fixture.options())?;
        let worktree_root = fixture.temp.path().join("normal-worktrees");
        let error = WorktreeManager::new(&fixture.root)
            .create(WorktreeCreateOptions {
                agent_id: "ordinary-worker".into(),
                branch: None,
                base: Some(record.snapshot_commit_oid),
                worktree_root: Some(worktree_root.clone()),
            })
            .expect_err("default creation must require a clean primary");
        #[cfg(target_os = "linux")]
        assert!(
            error
                .downcast_ref::<ConfirmedDirtyRepositoryError>()
                .is_some(),
            "{error:#}"
        );
        #[cfg(not(target_os = "linux"))]
        assert!(
            format!("{error:#}").contains(
                "bounded worktree status requires the verified Linux containment boundary"
            ),
            "{error:#}"
        );
        assert!(!worktree_root.exists());
        Ok(())
    }
}
