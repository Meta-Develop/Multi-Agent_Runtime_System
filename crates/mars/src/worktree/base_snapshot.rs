//! Opt-in capture and materialization of a primary checkout's working files.

use super::{git_path_bytes_to_path_buf, WorktreeManager};
use crate::{
    artifacts::state_auth::sha256_hex,
    safe_state::{BoundedRegularReader, DirectoryBindingGuard},
};
use anyhow::{bail, ensure, Context, Result};
use git2::{
    build::CheckoutBuilder, AttrCheckFlags, AttrValue, Config, ConfigLevel, ErrorCode, FileMode,
    Index, IndexEntry, IndexEntryExtendedFlag, IndexTime, ObjectFormat, ObjectType, Oid, Reference,
    Repository, Signature, Time,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    ffi::OsStr,
    fs,
    io::ErrorKind,
    path::{Component, Path, PathBuf},
};

const SNAPSHOT_REF_PREFIX: &str = "refs/mars/base-snapshots/";
const MAX_RUN_ID_BYTES: usize = 64;
const DEFAULT_MAX_CAPTURED_ENTRIES: usize = 4096;
const DEFAULT_MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_ATTRIBUTES_BYTES: u64 = 1024 * 1024;
const MAX_PRIMARY_INDEX_BYTES: usize = 64 * 1024 * 1024;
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
    #[serde(rename = "snapshot_oid", alias = "snapshot_commit_oid")]
    pub snapshot_commit_oid: String,
    #[serde(rename = "parent_oid", alias = "parent_commit_oid")]
    pub parent_commit_oid: String,
    pub tree_oid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_index_sha256: Option<String>,
    #[serde(rename = "captured_paths", alias = "captured_tracked_paths")]
    pub captured_tracked_paths: Vec<PathBuf>,
    #[serde(
        rename = "included_untracked_paths",
        alias = "captured_untracked_paths"
    )]
    pub captured_untracked_paths: Vec<PathBuf>,
    pub captured_fingerprints: BTreeMap<PathBuf, SnapshotFileFingerprint>,
}

impl PrimaryBaseSnapshotRecord {
    pub(crate) fn commit_oid(&self) -> Result<Oid> {
        validate_snapshot_anchor(self)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrimarySnapshotDivergence {
    pub parent_head_changed: bool,
    #[serde(default)]
    pub primary_index_changed: bool,
    pub observed_head_oid: Option<String>,
    pub diverged_paths: Vec<PathBuf>,
}

impl PrimarySnapshotDivergence {
    pub fn is_diverged(&self) -> bool {
        self.parent_head_changed || self.primary_index_changed || !self.diverged_paths.is_empty()
    }
}

/// Capture working-tree bytes for paths tracked by HEAD and explicitly selected
/// untracked files. Sparse checkouts and skip-worktree entries are refused
/// because missing paths there could be mistaken for deletions. The primary
/// index is read-only, and the caller must keep the checkout quiescent.
pub fn capture_primary_base_snapshot(
    repo_root: &Path,
    options: &PrimaryBaseSnapshotOptions,
) -> Result<PrimaryBaseSnapshotRecord> {
    let ref_name = snapshot_ref_name(&options.run_id)?;
    let repo = crate::git_repository::open(repo_root).context("open primary repository")?;
    let workdir = bind_workdir(&repo)?;
    let git_dirs = canonical_git_dirs(&repo)?;
    let workdir_path =
        fs::canonicalize(workdir.path()).context("resolve primary working directory")?;
    ensure!(
        repo.object_format() == ObjectFormat::Sha1,
        "primary base snapshots require a SHA-1 Git repository"
    );
    ensure!(
        find_snapshot_ref(&repo, &ref_name)?.is_none(),
        "primary base snapshot ref {ref_name} already exists"
    );
    let config = repo.config()?.snapshot()?;
    let primary_index_sha256 = primary_index_sha256(&repo)?;
    let primary_index = checked_snapshot_index(&repo, &config)?;
    let filemode = effective_filemode(&config)?;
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

    let mut attribute_dirs = BTreeSet::from([Path::new("")]);
    let mut tracked_paths = Vec::with_capacity(index.len());
    for entry in index.iter() {
        let path = validate_snapshot_path(&git_path_bytes_to_path_buf(&entry.path)?)?;
        ensure!(
            entry.mode != u32::from(FileMode::Link),
            "tracked symlinks are not supported by opt-in primary base snapshots: {path:?}"
        );
        tracked_paths.push(path);
    }
    for path in tracked_paths.iter().chain(&selected_paths) {
        require_outside_git_metadata(&git_dirs, &workdir_path.join(path))?;
        attribute_dirs.extend(path.ancestors().skip(1));
    }
    check_snapshot_attribute_sources(
        &repo,
        &workdir,
        &config,
        &index,
        &primary_index,
        attribute_dirs,
    )?;

    let mut fingerprints = BTreeMap::new();
    let mut selected_entries = Vec::new();
    for path in &selected_paths {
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
        let normalize_text = snapshot_text_conversion(&repo, path)?;
        let (bytes, executable) = read_snapshot_file(&workdir, path, options.max_file_bytes)?;
        let observed = (bytes, filemode && executable);
        check_snapshot_text(path, normalize_text && contains_crlf(&observed.0))?;
        let id = Oid::hash_object(ObjectType::Blob, &observed.0)?;
        selected_entries.push(snapshot_index_entry(path, id, observed.1));
        fingerprints.insert(path.clone(), fingerprint(Some(&observed)));
    }

    // Updating the snapshot index after enumeration avoids invalidating its iterator.
    let mut tracked_updates = BTreeMap::new();
    for (entry, path) in index.iter().zip(tracked_paths) {
        let metadata = snapshot_path_metadata(&workdir, &path)?;
        let normalize_text = snapshot_text_conversion(&repo, &path)?;
        // An uninitialized submodule may have an empty directory or no path at
        // all. Its gitlink remains opaque to this file snapshot.
        if entry.mode == GITLINK_MODE && metadata.as_ref().is_none_or(fs::Metadata::is_dir) {
            continue;
        }
        let observed = match metadata {
            Some(metadata) => {
                ensure!(
                    metadata.is_file(),
                    "tracked snapshot file {path:?} was replaced by a directory"
                );
                if metadata.len() > options.max_file_bytes {
                    ensure!(
                        cfg!(unix)
                            && snapshot_entry_matches(
                                &repo,
                                &workdir,
                                &path,
                                &metadata,
                                &entry,
                                filemode,
                                normalize_text,
                            )?,
                        "snapshot file {path:?} exceeds file byte limit of {}",
                        options.max_file_bytes
                    );
                    continue;
                }
                let (bytes, executable) =
                    read_snapshot_file(&workdir, &path, options.max_file_bytes)?;
                check_snapshot_text(&path, normalize_text && contains_crlf(&bytes))?;
                let mode = observed_file_mode(filemode, entry.mode, executable);
                Some((bytes, mode == EXECUTABLE_MODE))
            }
            None => None,
        };
        let update = observed
            .as_ref()
            .map(|(bytes, executable)| {
                Oid::hash_object(ObjectType::Blob, bytes).map(|id| (id, file_mode(*executable)))
            })
            .transpose()?;
        if update == Some((entry.id, entry.mode)) {
            continue;
        }
        check_entry_limit(tracked_updates.len() + selected_paths.len(), options)?;
        fingerprints.insert(path.clone(), fingerprint(observed.as_ref()));
        tracked_updates.insert(
            path,
            update.map(|(id, mode)| IndexEntry { id, mode, ..entry }),
        );
    }
    // Resolve all conversion checks before any raw bytes enter the ODB. Read
    // changed files again to keep memory bounded by the per-file limit.
    let odb = repo.odb()?;
    for entry in tracked_updates.values().flatten().chain(&selected_entries) {
        if !odb.exists(entry.id) {
            let path = git_path_bytes_to_path_buf(&entry.path)?;
            let expected = fingerprints
                .get(&path)
                .context("missing snapshot fingerprint")?;
            let (bytes, _) = read_snapshot_file(&workdir, &path, expected.byte_len)?;
            ensure!(
                bytes.len() as u64 == expected.byte_len
                    && expected.sha256.as_deref() == Some(sha256_hex(&bytes).as_str()),
                "snapshot file {path:?} changed during capture"
            );
            repo.blob(&bytes)?;
        }
    }
    for (path, update) in &tracked_updates {
        if update.is_none() {
            index.remove_path(path)?;
        }
    }
    for entry in tracked_updates.values().flatten().chain(&selected_entries) {
        index.add(entry)?;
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
        primary_index_sha256: Some(primary_index_sha256),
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
    let git_dirs = canonical_git_dirs(repo)?;
    let workdir_path =
        fs::canonicalize(workdir.path()).context("resolve primary working directory")?;
    let filemode = effective_filemode(&repo.config()?.snapshot()?)?;
    let commit = repo.find_commit(validate_snapshot_anchor(record)?)?;
    let mut index = Index::new()?;
    index.read_tree(&commit.tree()?)?;
    let mut diverged_paths = BTreeSet::new();
    for entry in index.iter() {
        let path = validate_snapshot_path(&git_path_bytes_to_path_buf(&entry.path)?)?;
        require_outside_git_metadata(&git_dirs, &workdir_path.join(&path))?;
        let metadata = nofollow_snapshot_metadata(workdir, &path)?;
        let matches = if entry.mode == GITLINK_MODE {
            // Gitlinks are opaque: both initialized and uninitialized
            // submodules are represented by the recorded commit OID.
            metadata.as_ref().is_none_or(fs::Metadata::is_dir)
        } else if let Some(metadata) = metadata.filter(fs::Metadata::is_file) {
            if let Some(expected) = record.captured_fingerprints.get(&path) {
                let mode = observed_file_mode(filemode, entry.mode, is_executable(&metadata));
                if !expected.exists || metadata.len() != expected.byte_len || mode != entry.mode {
                    false
                } else {
                    let (bytes, executable) =
                        read_snapshot_file(workdir, &path, expected.byte_len)?;
                    let mode = observed_file_mode(filemode, entry.mode, executable);
                    mode == entry.mode
                        && Oid::hash_object(ObjectType::Blob, &bytes)? == entry.id
                        && fingerprint(Some(&(bytes, mode == EXECUTABLE_MODE))) == *expected
                }
            } else {
                snapshot_entry_matches(repo, workdir, &path, &metadata, &entry, filemode, false)?
            }
        } else {
            false
        };
        if !matches {
            diverged_paths.insert(path);
        }
    }
    for (path, expected) in &record.captured_fingerprints {
        validate_snapshot_path(path)?;
        require_outside_git_metadata(&git_dirs, &workdir_path.join(path))?;
        if expected.exists {
            if index.get_path(path, 0).is_none() {
                diverged_paths.insert(path.clone());
            }
        } else if nofollow_snapshot_metadata(workdir, path)?.is_some() {
            diverged_paths.insert(path.clone());
        }
    }
    let primary_index_changed = match &record.primary_index_sha256 {
        Some(expected) => primary_index_sha256(repo)? != *expected,
        None => false,
    };
    workdir.verify()?;
    let observed_head_oid = match repo.head() {
        Ok(head) => Some(head.peel_to_commit()?.id().to_string()),
        Err(error) if matches!(error.code(), ErrorCode::UnbornBranch | ErrorCode::NotFound) => None,
        Err(error) => return Err(error).context("read current primary HEAD"),
    };
    Ok(PrimarySnapshotDivergence {
        parent_head_changed: observed_head_oid.as_deref() != Some(&record.parent_commit_oid),
        primary_index_changed,
        observed_head_oid,
        diverged_paths: diverged_paths.into_iter().collect(),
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
        if divergence.primary_index_changed {
            changes.push("primary index changed".into());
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

pub(super) fn verify_snapshot_ref(repo: &Repository, name: &str, expected: Oid) -> Result<()> {
    let anchor = find_snapshot_ref(repo, name)?
        .with_context(|| format!("snapshot ref {name} is missing. Capture a new snapshot"))?;
    require_snapshot_target(&anchor, expected)
}

fn bind_workdir(repo: &Repository) -> Result<DirectoryBindingGuard> {
    let path = repo
        .workdir()
        .context("primary base snapshots require a non-bare repository")?;
    DirectoryBindingGuard::bind(path).context("bind primary working directory")
}

fn canonical_git_dirs(repo: &Repository) -> Result<[PathBuf; 2]> {
    Ok([
        fs::canonicalize(repo.commondir()).context("resolve common Git directory")?,
        fs::canonicalize(repo.path()).context("resolve worktree Git directory")?,
    ])
}

fn require_outside_git_metadata(git_dirs: &[PathBuf; 2], path: &Path) -> Result<()> {
    ensure!(
        !git_dirs.iter().any(|dir| path.starts_with(dir)),
        "snapshot path {path:?} overlaps Git metadata"
    );
    Ok(())
}

fn config_bool(config: &Config, name: &str, default: bool) -> Result<bool> {
    match config.get_bool(name) {
        Ok(value) => Ok(value),
        Err(error) if error.code() == ErrorCode::NotFound => Ok(default),
        Err(error) => Err(error).with_context(|| format!("read Git config {name}")),
    }
}

fn effective_filemode(config: &Config) -> Result<bool> {
    Ok(cfg!(unix) && config_bool(config, "core.filemode", true)?)
}

fn checked_snapshot_index(repo: &Repository, config: &Config) -> Result<Index> {
    let autocrlf_message =
        "opt-in primary base snapshots require core.autocrlf to be unset or false";
    ensure!(
        !config_bool(config, "core.autocrlf", false).context(autocrlf_message)?,
        "{autocrlf_message}"
    );
    match config.get_str("core.eol") {
        Ok(value) => ensure!(
            !value.eq_ignore_ascii_case("crlf"),
            "opt-in primary base snapshots do not support core.eol=crlf"
        ),
        Err(error) if error.code() == ErrorCode::NotFound => {}
        Err(error) => return Err(error).context("read Git config core.eol"),
    }

    let sparse_message = "sparse checkouts are not supported by opt-in primary base snapshots";
    ensure!(
        !config_bool(config, "core.sparseCheckout", false)?
            && !config_bool(config, "core.sparseCheckoutCone", false)?,
        "{sparse_message}"
    );
    for dir in [repo.path(), repo.commondir()] {
        match fs::symlink_metadata(dir.join("info/sparse-checkout")) {
            Ok(_) => bail!("{sparse_message}"),
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(error).context("inspect Git sparse checkout patterns"),
        }
    }
    let index = repo
        .index()
        .context("read primary index to check for skip-worktree entries")?;
    ensure!(
        !index.iter().any(
            |entry| IndexEntryExtendedFlag::from_bits_truncate(entry.flags_extended)
                .is_skip_worktree()
        ),
        "{sparse_message} (primary index contains skip-worktree entries)"
    );
    Ok(index)
}

fn primary_index_sha256(repo: &Repository) -> Result<String> {
    let path = repo.path().join("index");
    match crate::process_runner::read_bounded_regular_file_nofollow(&path, MAX_PRIMARY_INDEX_BYTES)
    {
        Ok(bytes) => Ok(sha256_hex(&bytes)),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok("missing".into()),
        Err(error) => Err(error).context("read primary index for snapshot integrity"),
    }
}

fn check_snapshot_attribute_sources(
    repo: &Repository,
    workdir: &DirectoryBindingGuard,
    config: &Config,
    head_index: &Index,
    primary_index: &Index,
    directories: BTreeSet<&Path>,
) -> Result<()> {
    let odb = repo.odb()?;
    for directory in directories {
        let path = directory.join(".gitattributes");
        if let Some(metadata) = snapshot_path_metadata(workdir, &path)? {
            ensure!(
                metadata.is_file(),
                "Git attributes source {path:?} is not a regular file"
            );
            let bytes = workdir
                .read_relative(&path, MAX_ATTRIBUTES_BYTES)
                .with_context(|| {
                    format!(
                        "read worktree Git attributes {path:?} within {MAX_ATTRIBUTES_BYTES} bytes"
                    )
                })?;
            check_snapshot_attribute_patterns(&bytes, &format!("worktree {path:?}"))?;
        }
        let head_entry = head_index.get_path(&path, 0).map(|entry| ("HEAD", entry));
        let index_entries = (0..=3).filter_map(|stage| {
            primary_index
                .get_path(&path, stage)
                .map(|entry| ("index", entry))
        });
        for (source, entry) in head_entry.into_iter().chain(index_entries) {
            let description = format!("{source} {path:?}");
            ensure!(
                matches!(entry.mode, REGULAR_MODE | EXECUTABLE_MODE),
                "Git attributes source {description} is not a regular file"
            );
            let (size, kind) = odb
                .read_header(entry.id)
                .with_context(|| format!("read Git attributes header from {description}"))?;
            ensure!(
                kind == ObjectType::Blob,
                "Git attributes source {description} is not a blob"
            );
            ensure!(
                size as u64 <= MAX_ATTRIBUTES_BYTES,
                "Git attributes source {description} exceeds {MAX_ATTRIBUTES_BYTES} bytes"
            );
            let object = odb
                .read(entry.id)
                .with_context(|| format!("read Git attributes blob from {description}"))?;
            check_snapshot_attribute_patterns(object.data(), &description)?;
        }
    }

    check_snapshot_attribute_file(&repo.commondir().join("info/attributes"))?;
    match config.get_entry("core.attributesFile") {
        Ok(_) => {
            let path = config
                .get_path("core.attributesFile")
                .context("resolve Git config core.attributesFile")?;
            if !path.as_os_str().is_empty() {
                check_snapshot_attribute_file(&path)?;
                // Also check the repository workdir, where libgit2 resolves
                // relative core.attributesFile paths.
                if path.is_relative() {
                    check_snapshot_attribute_file(&workdir.path().join(path))?;
                }
            }
        }
        Err(error) if error.code() == ErrorCode::NotFound => {
            let xdg = env::var_os("XDG_CONFIG_HOME")
                .filter(|path| !path.is_empty())
                .map(PathBuf::from)
                .or_else(|| {
                    env::var_os("HOME")
                        .filter(|path| !path.is_empty())
                        .map(|home| PathBuf::from(home).join(".config"))
                });
            if let Some(xdg) = xdg {
                check_snapshot_attribute_file(&xdg.join("git/attributes"))?;
            }
            check_snapshot_attribute_search_path(ConfigLevel::XDG, "attributes")?;
        }
        Err(error) => return Err(error).context("read Git config core.attributesFile"),
    }
    #[cfg(unix)]
    check_snapshot_attribute_file(Path::new("/etc/gitattributes"))?;
    check_snapshot_attribute_search_path(ConfigLevel::System, "gitattributes")
}

fn check_snapshot_attribute_search_path(level: ConfigLevel, name: &str) -> Result<()> {
    // SAFETY: This reads the libgit2 search path. MARS never mutates it, and
    // libgit2 callers that change it must synchronize with readers.
    let search_path = unsafe { git2::opts::get_search_path(level) }
        .with_context(|| format!("read libgit2 {level:?} attributes search path"))?;
    let bytes = search_path.as_bytes();
    let separator = if cfg!(windows) { b';' } else { b':' };
    let mut start = 0;
    // libgit2 ignores separators preceded by a backslash and skips empty entries.
    for end in (0..bytes.len())
        .filter(|&i| bytes[i] == separator && (i == 0 || bytes[i - 1] != b'\\'))
        .chain(std::iter::once(bytes.len()))
    {
        if start < end {
            let directory = git_path_bytes_to_path_buf(&bytes[start..end])?;
            if check_snapshot_attribute_file(&directory.join(name))? {
                break;
            }
        }
        start = end + 1;
    }
    Ok(())
}

fn check_snapshot_attribute_file(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(false),
        result => result.with_context(|| format!("inspect Git attributes source {path:?}"))?,
    };
    let bytes = BoundedRegularReader::read(path, MAX_ATTRIBUTES_BYTES).with_context(|| {
        format!("read Git attributes source {path:?} within {MAX_ATTRIBUTES_BYTES} bytes")
    })?;
    check_snapshot_attribute_patterns(&bytes, &format!("{path:?}"))?;
    Ok(true)
}

fn check_snapshot_attribute_patterns(bytes: &[u8], source: &str) -> Result<()> {
    // libgit2 2.0 does not unquote C-style patterns as Git does. Reject them
    // before querying attributes so no clean filter or EOL rule can be missed.
    let bytes = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
    for (line_number, line) in bytes.split(|&byte| byte == b'\n').enumerate() {
        ensure!(
            !line.contains(&0),
            "NUL byte in .gitattributes ({source}, line {})",
            line_number + 1
        );
        let first = line.iter().find(|&&byte| !byte.is_ascii_whitespace());
        if first == Some(&b'#') {
            continue;
        }
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let backslashes = line.iter().rev().take_while(|&&byte| byte == b'\\').count();
        ensure!(
            backslashes % 2 == 0,
            "odd number of trailing backslashes in .gitattributes ({source}, line {})",
            line_number + 1
        );
        ensure!(
            first != Some(&b'"'),
            "quoted .gitattributes patterns are not supported by opt-in primary base snapshots \
             ({source}, line {})",
            line_number + 1
        );
    }
    Ok(())
}

fn snapshot_text_conversion(repo: &Repository, path: &Path) -> Result<bool> {
    let attr = |name| {
        repo.get_attr_bytes(path, name, AttrCheckFlags::FILE_THEN_INDEX)
            .map(AttrValue::from_bytes)
            .with_context(|| format!("read Git attribute {name} for snapshot path {path:?}"))
    };
    let is_set = |value| !matches!(value, AttrValue::Unspecified | AttrValue::False);
    for name in ["filter", "working-tree-encoding", "ident"] {
        ensure!(
            !is_set(attr(name)?),
            "snapshot path {path:?} uses an unsupported Git {name} attribute"
        );
    }
    let eol = attr("eol")?;
    ensure!(
        !matches!(eol, AttrValue::String(value) if value.eq_ignore_ascii_case("crlf")),
        "snapshot path {path:?} uses unsupported Git eol=crlf conversion"
    );
    // LF checkout attributes are safe for bytes already in LF form. Inspect
    // the bytes when Git could normalize CRLF on a clean operation.
    let text = attr("text")?;
    Ok(text != AttrValue::False && (is_set(eol) || is_set(text) || is_set(attr("crlf")?)))
}

fn contains_crlf(bytes: &[u8]) -> bool {
    bytes.windows(2).any(|pair| pair == b"\r\n")
}

fn check_snapshot_text(path: &Path, converts: bool) -> Result<()> {
    ensure!(
        !converts,
        "snapshot path {path:?} contains CRLF bytes subject to Git text conversion"
    );
    Ok(())
}

fn validate_snapshot_path(path: &Path) -> Result<PathBuf> {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        let Component::Normal(segment) = component else {
            bail!("snapshot path {path:?} must be strictly repository-relative");
        };
        #[cfg(windows)]
        ensure!(
            !segment.as_encoded_bytes().contains(&b':'),
            "snapshot path {path:?} contains a colon"
        );
        let git_alias = segment.to_str().is_some_and(|segment| {
            let trimmed = segment.trim_end_matches(['.', ' ']);
            trimmed.eq_ignore_ascii_case(".git") || trimmed.eq_ignore_ascii_case("git~1")
        });
        ensure!(
            !git_alias && !segment.as_encoded_bytes().contains(&0),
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
    let metadata = nofollow_snapshot_metadata(workdir, relative)?;
    if let Some(metadata) = &metadata {
        ensure!(
            !metadata.file_type().is_symlink(),
            "snapshot path {relative:?} contains a symlink"
        );
        ensure!(
            metadata.is_file() || metadata.is_dir(),
            "snapshot path {relative:?} is a special file"
        );
    }
    Ok(metadata)
}

fn nofollow_snapshot_metadata(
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
        // A symlink or special ancestor blocks inspection. Return its type
        // so neither capture nor divergence treats it as a missing file.
        if components.peek().is_none() || (!metadata.is_file() && !metadata.is_dir()) {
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

fn observed_file_mode(effective_filemode: bool, recorded_mode: u32, executable: bool) -> u32 {
    if !effective_filemode && matches!(recorded_mode, REGULAR_MODE | EXECUTABLE_MODE) {
        recorded_mode
    } else {
        file_mode(executable)
    }
}

fn snapshot_entry_matches(
    repo: &Repository,
    workdir: &DirectoryBindingGuard,
    path: &Path,
    metadata: &fs::Metadata,
    entry: &IndexEntry,
    filemode: bool,
    normalize_text: bool,
) -> Result<bool> {
    if observed_file_mode(filemode, entry.mode, is_executable(metadata)) != entry.mode {
        return Ok(false);
    }
    let (size, kind) = repo.odb()?.read_header(entry.id)?;
    if kind != ObjectType::Blob || size as u64 != metadata.len() {
        return Ok(false);
    }
    #[cfg(unix)]
    let oid = {
        use std::io::{BufRead, BufReader, Seek};
        use std::os::{fd::AsRawFd, unix::fs::MetadataExt};

        // Stream the hash through the held descriptor, including for files
        // above the capture limit. Git never reopens the worktree pathname.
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
        if normalize_text {
            let mut reader = BufReader::new(&file);
            let mut trailing_cr = false;
            loop {
                let bytes = reader.fill_buf()?;
                if bytes.is_empty() {
                    break;
                }
                check_snapshot_text(
                    path,
                    (trailing_cr && bytes[0] == b'\n') || contains_crlf(bytes),
                )?;
                trailing_cr = bytes.last() == Some(&b'\r');
                let len = bytes.len();
                reader.consume(len);
            }
            reader.rewind()?;
        }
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
        oid
    };
    #[cfg(not(unix))]
    let oid = {
        let (bytes, _) = read_snapshot_file(workdir, path, size as u64)?;
        check_snapshot_text(path, normalize_text && contains_crlf(&bytes))?;
        Oid::hash_object(ObjectType::Blob, &bytes)?
    };
    Ok(oid == entry.id)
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
        self.materialize_snapshot_worktree(path, record, None)
    }

    pub(super) fn materialize_snapshot_worktree(
        &self,
        path: &Path,
        record: &PrimaryBaseSnapshotRecord,
        managed_branch: Option<&str>,
    ) -> Result<Repository> {
        let expected = validate_snapshot_anchor(record)?;
        let repo = self.open_repository()?;
        let workdir = bind_workdir(&repo)?;
        // Workers share the anchor, so leave it unlocked during checkout.
        verify_snapshot_ref(&repo, &record.ref_name, expected)?;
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
        let git_dirs = canonical_git_dirs(&repo)?;
        require_outside_git_metadata(&git_dirs, &path)?;
        let common_dir = &git_dirs[0];
        // Git scans sibling registrations while adding a worktree. Serialize
        // metadata changes only, leaving file checkout parallel.
        {
            let _admin = lock_snapshot_worktree_admin(common_dir)?;
            match fs::symlink_metadata(&path) {
                Err(error) if error.kind() == ErrorKind::NotFound => {}
                Ok(_) => bail!("snapshot worktree destination {path:?} already exists"),
                Err(error) => return Err(error).context("inspect snapshot worktree destination"),
            }
            workdir.verify()?;
            register_snapshot_worktree(workdir.path(), &path, expected, managed_branch)?;
        }

        let checkout_dir = DirectoryBindingGuard::bind(&path)?;
        let materialized: Result<Repository> = (|| {
            let linked = crate::git_repository::open(&path)?;
            let expected_branch = managed_branch.map(|branch| format!("refs/heads/{branch}"));
            verify_snapshot_worktree_head(&linked, &path, expected, expected_branch.as_deref())?;
            let mut checkout = CheckoutBuilder::new();
            checkout
                .safe()
                .recreate_missing(true)
                .overwrite_ignored(false)
                .disable_filters(true);
            let commit = linked.find_commit(expected)?;
            linked
                .checkout_tree(commit.as_object(), Some(&mut checkout))
                .with_context(|| format!("could not populate linked snapshot worktree {path:?}"))?;
            drop(commit);
            verify_snapshot_ref(&repo, &record.ref_name, expected)?;
            verify_snapshot_worktree_head(&linked, &path, expected, expected_branch.as_deref())?;
            checkout_dir.verify()?;
            Ok(linked)
        })();
        let Err(error) = materialized else {
            return materialized;
        };

        // Remove the staging checkout before managed create recovery can
        // publish it. Recovery still owns its branch and reservations.
        let cleanup = (|| {
            let _admin = lock_snapshot_worktree_admin(common_dir)?;
            workdir.verify()?;
            checkout_dir.verify()?;
            drop(checkout_dir);
            run_snapshot_worktree_git(
                workdir.path(),
                &path,
                &[
                    OsStr::new("remove"),
                    // A managed staging worktree is registered locked.
                    OsStr::new("-ff"),
                    OsStr::new("--"),
                    path.as_os_str(),
                ],
                "remove",
            )
        })();
        match cleanup {
            Ok(()) => Err(error),
            Err(cleanup) => Err(error.context(format!(
                "could not remove the rejected snapshot worktree: {cleanup:#}"
            ))),
        }
    }
}

fn verify_snapshot_worktree_head(
    linked: &Repository,
    path: &Path,
    expected: Oid,
    expected_branch: Option<&str>,
) -> Result<()> {
    let head = linked.head()?;
    let correct_head = match expected_branch {
        Some(branch) => head.is_branch() && head.name()? == branch,
        None => linked.head_detached()?,
    };
    ensure!(
        linked.is_worktree() && correct_head && head.target() == Some(expected),
        "linked snapshot worktree {path:?} is not at recorded commit {expected}"
    );
    Ok(())
}

// Keep this file in place so every waiter locks the same inode. Each
// acquisition opens a separate handle, including callers in the same process.
const SNAPSHOT_ADMIN_LOCK: &str = "mars-snapshot-worktree.lock";

#[cfg(any(unix, windows))]
fn lock_snapshot_worktree_admin(common_dir: &Path) -> Result<fs::File> {
    #[cfg(unix)]
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    #[cfg(windows)]
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    #[cfg(windows)]
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
        FILE_SHARE_WRITE,
    };

    // Git metadata can be group-writable even when managed state cannot.
    let binding = DirectoryBindingGuard::bind(common_dir)?;
    let path = binding.path().join(SNAPSHOT_ADMIN_LOCK);
    let mut options = fs::OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    options
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
    #[cfg(windows)]
    options
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    let file = options.open(&path)?;
    binding.verify()?;
    let metadata = file.metadata()?;
    #[cfg(unix)]
    ensure!(
        metadata.is_file() && metadata.nlink() == 1,
        "unsafe snapshot worktree lock {path:?}"
    );
    #[cfg(windows)]
    ensure!(
        metadata.is_file()
            && metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0
            && crate::file_identity::windows_file_link_count(&file)? == 1,
        "unsafe snapshot worktree lock {path:?}"
    );
    let started = std::time::Instant::now();
    loop {
        match file.try_lock() {
            Ok(()) => {
                // A waiter may still hold an unlinked or replaced file.
                #[cfg(unix)]
                {
                    let current = fs::symlink_metadata(&path)?;
                    ensure!(
                        current.dev() == metadata.dev()
                            && current.ino() == metadata.ino()
                            && current.nlink() == 1,
                        "snapshot worktree lock changed while waiting: {path:?}"
                    );
                }
                binding.verify()?;
                return Ok(file);
            }
            Err(fs::TryLockError::WouldBlock) => {
                ensure!(
                    started.elapsed() < super::WORKTREE_STATUS_COMMAND_TIMEOUT,
                    "timed out waiting for snapshot worktree lock {path:?}"
                );
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(fs::TryLockError::Error(error)) => return Err(error.into()),
        }
    }
}

#[cfg(not(any(unix, windows)))]
fn lock_snapshot_worktree_admin(_common_dir: &Path) -> Result<fs::File> {
    bail!("snapshot worktree locking is unsupported on this platform")
}

fn register_snapshot_worktree(
    workdir: &Path,
    path: &Path,
    commit: Oid,
    managed_branch: Option<&str>,
) -> Result<()> {
    let commit = commit.to_string();
    let (mode, base) = match managed_branch {
        Some(branch) => ("--lock", branch),
        None => ("--detach", commit.as_str()),
    };
    // Git registers the worktree. libgit2 then populates it with
    // filters disabled, so the worktree gets the captured bytes verbatim.
    run_snapshot_worktree_git(
        workdir,
        path,
        &[
            OsStr::new("add"),
            OsStr::new("--no-checkout"),
            OsStr::new(mode),
            OsStr::new("--"),
            path.as_os_str(),
            OsStr::new(base),
        ],
        "register",
    )
}

fn run_snapshot_worktree_git(
    workdir: &Path,
    path: &Path,
    args: &[&OsStr],
    action: &str,
) -> Result<()> {
    use crate::process_runner::{
        run_process, ContainmentPolicy, EnvironmentMode, ProcessSpec, ProcessTreeEvidence,
        StdinMode,
    };
    let git = crate::merge::resolve_trusted_executable("git")?;
    let environment = BTreeMap::from([
        ("GIT_CONFIG_NOSYSTEM".to_string(), "1".to_string()),
        ("GIT_NO_LAZY_FETCH".to_string(), "1".to_string()),
        ("GIT_TERMINAL_PROMPT".to_string(), "0".to_string()),
        ("LC_ALL".to_string(), "C".to_string()),
    ]);
    let prefix = [
        OsStr::new("-c"),
        OsStr::new("core.hooksPath=/dev/null"),
        OsStr::new("worktree"),
    ];
    let output = run_process(
        ProcessSpec::direct(
            "git snapshot worktree",
            git,
            prefix.into_iter().chain(args.iter().copied()),
            workdir,
            4096,
        )
        .with_environment(EnvironmentMode::ClearAndSet(environment))
        .with_stdin(StdinMode::Null)
        .with_timeout(Some(super::WORKTREE_STATUS_COMMAND_TIMEOUT))
        .with_active_session_low_load()
        .with_containment(ContainmentPolicy::TrustedBestEffort),
    )
    .with_context(|| format!("run Git to {action} snapshot worktree"))?;
    ensure!(
        !output.timed_out
            && output.process_error.is_none()
            && !matches!(output.process_tree, ProcessTreeEvidence::Unverified(_))
            && output.status.is_some_and(|status| status.success()),
        "could not {action} snapshot worktree {path:?}. Git reported {:?}",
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

    #[test]
    fn rejects_nul_bytes_even_in_attribute_comments() {
        assert!(check_snapshot_attribute_patterns(b"* text\0", "test").is_err());
        assert!(check_snapshot_attribute_patterns(b"# comment\0\n", "test").is_err());
    }

    #[test]
    fn rejects_odd_trailing_backslashes_in_attribute_rules() {
        assert!(check_snapshot_attribute_patterns(b"* text\\\n", "test").is_err());
        assert!(check_snapshot_attribute_patterns(b"* text\\\\\\\r\n", "test").is_err());
        assert!(check_snapshot_attribute_patterns(b"* text\\", "test").is_err());
        assert!(check_snapshot_attribute_patterns(b"* text\\\\\n  # comment\\\n", "test").is_ok());
    }

    #[cfg(windows)]
    #[test]
    fn rejects_colons_in_snapshot_components() {
        assert!(validate_snapshot_path(Path::new("nested/file:stream")).is_err());
    }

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
                (
                    ".gitattributes",
                    b"modified -text\nnested/original text eol=lf\n",
                ),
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

        fn assert_capture_refused(&self, expected: &str) -> Result<()> {
            let options = self.options();
            self.assert_capture_error(&options, expected);
            assert!(find_snapshot_ref(&self.repo, &snapshot_ref_name(&options.run_id)?)?.is_none());
            Ok(())
        }

        fn commit_index(&self, index: &mut Index) -> Result<Oid> {
            index.write()?;
            let tree = self.repo.find_tree(index.write_tree()?)?;
            let sig = Signature::new("Fixture", "fixture@localhost", &Time::new(2, 0))?;
            let parent = self.repo.find_commit(self.parent)?;
            Ok(self.repo.commit(
                Some("HEAD"),
                &sig,
                &sig,
                "update fixture",
                &tree,
                &[&parent],
            )?)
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
    fn materializes_worktrees_concurrently_from_one_snapshot() -> Result<()> {
        use std::sync::Barrier;

        let fixture = Fixture::new()?;
        fs::write(fixture.root.join("modified"), b"captured bytes\n")?;
        let snapshot = fixture.capture(&fixture.options())?;
        let expected = snapshot.commit_oid()?;
        let expected_tree = fixture.repo.find_commit(expected)?.tree_id();
        const WORKERS: usize = 8;
        let barrier = Barrier::new(WORKERS);
        let root = &fixture.root;
        let snapshot = &snapshot;
        let barrier = &barrier;

        std::thread::scope(|scope| -> Result<()> {
            let materialize = move |path: PathBuf| -> Result<()> {
                let manager = WorktreeManager::new(root);
                barrier.wait();
                let worker = manager.materialize_snapshot_worktree_for_base(&path, snapshot)?;
                assert!(worker.head_detached()?);
                assert_eq!(worker.head()?.target(), Some(expected));
                assert_eq!(worker.index()?.write_tree()?, expected_tree);
                assert_eq!(fs::read(path.join("modified"))?, b"captured bytes\n");
                Ok(())
            };
            let workers: Vec<_> = (0..WORKERS)
                .map(|i| {
                    let path = fixture.temp.path().join(format!("worker-{i}"));
                    scope.spawn(move || materialize(path))
                })
                .collect();
            for worker in workers {
                worker.join().expect("materialization thread panicked")?;
            }
            Ok(())
        })
    }

    #[test]
    fn snapshot_admin_lock_is_exclusive_and_released_on_drop() -> Result<()> {
        let fixture = Fixture::new()?;
        let common_dir = fs::canonicalize(fixture.repo.commondir())?;
        let guard = lock_snapshot_worktree_admin(&common_dir)?;
        let peer = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(common_dir.join(SNAPSHOT_ADMIN_LOCK))?;
        assert!(matches!(peer.try_lock(), Err(fs::TryLockError::WouldBlock)));
        drop(guard);
        peer.try_lock()?;
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn materializes_snapshot_with_group_writable_git_directory() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let fixture = Fixture::new()?;
        let snapshot = fixture.capture(&fixture.options())?;
        fs::set_permissions(fixture.repo.commondir(), fs::Permissions::from_mode(0o775))?;
        let path = fixture.temp.path().join("worker");
        let worker = WorktreeManager::new(&fixture.root)
            .materialize_snapshot_worktree_for_base(&path, &snapshot)?;
        assert_eq!(worker.head()?.target(), Some(snapshot.commit_oid()?));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlinked_snapshot_worktree_lock() -> Result<()> {
        let fixture = Fixture::new()?;
        let snapshot = fixture.capture(&fixture.options())?;
        let path = fixture.temp.path().join("worker");
        let target = fixture.temp.path().join("missing");
        std::os::unix::fs::symlink(&target, fixture.repo.commondir().join(SNAPSHOT_ADMIN_LOCK))?;
        let manager = WorktreeManager::new(&fixture.root);
        assert!(manager
            .materialize_snapshot_worktree_for_base(&path, &snapshot)
            .is_err());
        assert!(!target.try_exists()?);
        assert!(!path.try_exists()?);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn registers_locked_snapshot_worktree_on_exact_worker_branch() -> Result<()> {
        let fixture = Fixture::new()?;
        fs::write(fixture.root.join("modified"), b"captured\r\n")?;
        let snapshot = fixture.capture(&fixture.options())?;
        let base = fixture.repo.find_commit(snapshot.commit_oid()?)?;
        let branch = "mars/snapshot-worker";
        fixture.repo.branch(branch, &base, false)?;
        let destination = fixture.temp.path().join("snapshot-worker");
        let worker = WorktreeManager::new(&fixture.root).materialize_snapshot_worktree(
            &destination,
            &snapshot,
            Some(branch),
        )?;
        assert_eq!(worker.head()?.target(), Some(base.id()));
        assert_eq!(worker.head()?.name()?, "refs/heads/mars/snapshot-worker");
        assert_eq!(worker.index()?.write_tree()?, base.tree_id());
        assert_eq!(fs::read(destination.join("modified"))?, b"captured\r\n");
        let registered = fixture.repo.find_worktree("snapshot-worker")?;
        assert!(matches!(
            registered.is_locked()?,
            git2::WorktreeLockStatus::Locked(_)
        ));
        assert_eq!(fixture.repo.head()?.target(), Some(fixture.parent));
        Ok(())
    }

    #[test]
    fn detects_index_only_divergence() -> Result<()> {
        let fixture = Fixture::new()?;
        let path = Path::new("modified");
        fs::write(fixture.root.join(path), b"working\n")?;
        let snapshot = fixture.capture(&fixture.options())?;
        let mut index = fixture.repo.index()?;
        index.add_path(path)?;
        index.write()?;
        let divergence = detect_primary_snapshot_divergence(&fixture.root, &snapshot)?;
        assert!(divergence.is_diverged());
        assert!(divergence.primary_index_changed);
        assert!(!divergence.parent_head_changed);
        assert!(divergence.diverged_paths.is_empty());
        Ok(())
    }

    #[test]
    fn refuses_an_unreadable_primary_index_without_rewriting_it() -> Result<()> {
        let fixture = Fixture::new()?;
        let index = fixture.repo.path().join("index");
        let corrupt_index = b"this is not a Git index";
        fs::write(&index, corrupt_index)?;
        fs::write(fixture.root.join("modified"), b"changed")?;
        fs::write(fixture.root.join("selected"), b"new")?;
        fixture.assert_capture_refused("read primary index to check for skip-worktree entries")?;
        assert_eq!(fs::read(index)?, corrupt_index);
        Ok(())
    }

    #[test]
    fn preserves_head_executable_mode_when_filemode_is_disabled() -> Result<()> {
        let fixture = Fixture::new()?;
        let path = Path::new("modified");
        let mut index = fixture.repo.index()?;
        let mut entry = index.get_path(path, 0).context("fixture index entry")?;
        entry.mode = EXECUTABLE_MODE;
        index.add(&entry)?;
        fixture.commit_index(&mut index)?;
        fixture.repo.config()?.set_bool("core.filemode", false)?;
        assert!(!is_executable(&fs::metadata(fixture.root.join(path))?));

        let record = fixture.capture(&fixture.options())?;
        assert!(!record.captured_tracked_paths.contains(&path.to_path_buf()));
        assert!(!record.captured_fingerprints.contains_key(path));
        let commit = fixture
            .repo
            .find_commit(Oid::from_str(&record.snapshot_commit_oid)?)?;
        assert_eq!(
            commit.tree()?.get_path(path)?.filemode() as u32,
            EXECUTABLE_MODE
        );
        ensure_primary_snapshot_undiverged(&fixture.root, &record)?;

        fs::write(
            fixture.root.join(path),
            b"changed despite mode being ignored\n",
        )?;
        let record = fixture.capture(&PrimaryBaseSnapshotOptions {
            run_id: "changed-executable".into(),
            ..fixture.options()
        })?;
        let commit = fixture
            .repo
            .find_commit(Oid::from_str(&record.snapshot_commit_oid)?)?;
        assert_eq!(
            commit.tree()?.get_path(path)?.filemode() as u32,
            EXECUTABLE_MODE
        );
        assert!(record.captured_fingerprints[path].executable);
        ensure_primary_snapshot_undiverged(&fixture.root, &record)?;
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn records_selected_untracked_files_as_nonexecutable_when_filemode_is_disabled() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let fixture = Fixture::new()?;
        let path = Path::new("selected");
        let selected = fixture.root.join(path);
        fs::write(&selected, b"selected file\n")?;
        fs::set_permissions(&selected, fs::Permissions::from_mode(0o755))?;
        fixture.repo.config()?.set_bool("core.filemode", false)?;

        let mut options = fixture.options();
        options.include_untracked_paths = vec![path.into()];
        let record = fixture.capture(&options)?;
        let commit = fixture
            .repo
            .find_commit(Oid::from_str(&record.snapshot_commit_oid)?)?;
        assert_eq!(
            commit.tree()?.get_path(path)?.filemode() as u32,
            REGULAR_MODE
        );
        assert!(!record.captured_fingerprints[path].executable);
        ensure_primary_snapshot_undiverged(&fixture.root, &record)
    }

    #[test]
    fn refuses_tracked_symlinks_even_when_checked_out_as_regular_files() -> Result<()> {
        let fixture = Fixture::new()?;
        let path = Path::new("link");
        let bytes = b"nested/original";
        let mut index = fixture.repo.index()?;
        let mut entry = snapshot_index_entry(path, fixture.repo.blob(bytes)?, false);
        entry.mode = FileMode::Link.into();
        index.add(&entry)?;
        let parent = fixture.commit_index(&mut index)?;
        fixture.repo.config()?.set_bool("core.symlinks", false)?;
        fs::write(fixture.root.join(path), bytes)?;

        fixture.assert_capture_refused("tracked symlinks are not supported")?;
        assert_eq!(fixture.repo.head()?.target(), Some(parent));
        let tree = fixture.repo.find_commit(parent)?.tree()?;
        assert_eq!(tree.get_path(path)?.filemode(), i32::from(FileMode::Link));
        Ok(())
    }

    #[test]
    fn refuses_unsupported_eol_config() -> Result<()> {
        let fixture = Fixture::new()?;
        let mut config = fixture.repo.config()?;
        config.set_bool("core.autocrlf", true)?;
        fixture.assert_capture_refused("core.autocrlf")?;
        config.set_str("core.autocrlf", "input")?;
        fixture.assert_capture_refused("core.autocrlf")?;
        config.set_bool("core.autocrlf", false)?;
        config.set_str("core.eol", "crlf")?;
        fixture.assert_capture_refused("core.eol=crlf")
    }

    #[test]
    fn refuses_tracked_and_selected_filters_before_writing_blobs() -> Result<()> {
        let fixture = Fixture::new()?;
        let tracked = Path::new("nested/original");
        let plaintext = b"synthetic plaintext\n";
        let unrelated = b"unrelated change\n";
        fs::write(fixture.root.join("modified"), unrelated)?;
        fs::rename(
            fixture.root.join(tracked),
            fixture.root.join("nested/tracked.secret"),
        )?;
        let mut index = fixture.repo.index()?;
        index.remove_path(tracked)?;
        index.add_path(Path::new("nested/tracked.secret"))?;
        fixture.commit_index(&mut index)?;
        fs::write(fixture.root.join("nested/tracked.secret"), plaintext)?;
        let attrs = fixture.root.join(".gitattributes");
        fs::write(&attrs, b"*.secret filter=git-crypt\n*.bin filter=lfs\n")?;
        fixture.assert_capture_refused("unsupported Git filter")?;

        // Also exercise the index fallback if the worktree attributes file
        // goes missing while its filter rule is still staged.
        index.add_path(Path::new(".gitattributes"))?;
        index.write()?;
        fs::remove_file(&attrs)?;
        fixture.assert_capture_refused("unsupported Git filter")?;

        fs::write(&attrs, b"*.secret -filter\n*.bin filter=lfs\n")?;
        let payload = b"synthetic large-file payload\0";
        fs::write(fixture.root.join("selected.bin"), payload)?;
        let mut options = fixture.options();
        options.include_untracked_paths = vec!["selected.bin".into()];
        fixture.assert_capture_error(&options, "unsupported Git filter");
        assert!(find_snapshot_ref(&fixture.repo, &snapshot_ref_name(&options.run_id)?)?.is_none());

        let odb = fixture.repo.odb()?;
        for bytes in [plaintext.as_slice(), unrelated, payload] {
            assert!(!odb.exists(Oid::hash_object(ObjectType::Blob, bytes)?));
        }
        Ok(())
    }

    #[test]
    fn refuses_quoted_worktree_attributes_before_writing_blobs_or_refs() -> Result<()> {
        let fixture = Fixture::new()?;
        fs::write(
            fixture.root.join(".gitattributes"),
            b"\"modified\" filter=git-crypt\n",
        )?;
        fs::write(fixture.root.join("modified"), b"synthetic plaintext\n")?;

        fixture.assert_capture_refused("quoted .gitattributes patterns are not supported")?;
        let plaintext = Oid::hash_object(ObjectType::Blob, b"synthetic plaintext\n")?;
        assert!(!fixture.repo.odb()?.exists(plaintext));
        assert!(fixture
            .repo
            .references_glob("refs/mars/base-snapshots/*")?
            .next()
            .is_none());
        Ok(())
    }

    #[test]
    fn refuses_quoted_common_info_attributes_before_writing_blobs_or_refs() -> Result<()> {
        let fixture = Fixture::new()?;
        let info = fixture.repo.commondir().join("info");
        fs::create_dir_all(&info)?;
        fs::write(
            info.join("attributes"),
            b"\xef\xbb\xbf \t\"modified\" filter=git-crypt\n",
        )?;
        fs::write(fixture.root.join("modified"), b"synthetic plaintext\n")?;

        fixture.assert_capture_refused("quoted .gitattributes patterns are not supported")?;
        let plaintext = Oid::hash_object(ObjectType::Blob, b"synthetic plaintext\n")?;
        assert!(!fixture.repo.odb()?.exists(plaintext));
        assert!(fixture
            .repo
            .references_glob("refs/mars/base-snapshots/*")?
            .next()
            .is_none());
        Ok(())
    }

    #[test]
    fn refuses_quoted_nested_attributes_from_index_and_head() -> Result<()> {
        let fixture = Fixture::new()?;
        let path = Path::new("nested").join(".gitattributes");
        let attrs = fixture.root.join(&path);
        fs::write(&attrs, b" \t# \"comment\"\n\t\"original\" filter=lfs\n")?;
        let mut index = fixture.repo.index()?;
        index.add_path(&path)?;
        index.write()?;
        fs::remove_file(&attrs)?;
        fixture.assert_capture_refused(&format!("index {path:?}, line 2"))?;

        fixture.commit_index(&mut index)?;
        index.remove_path(&path)?;
        index.write()?;
        fixture.assert_capture_refused(&format!("HEAD {path:?}, line 2"))
    }

    #[test]
    fn refuses_unsafe_attributes_for_selected_paths_and_configured_sources() -> Result<()> {
        let fixture = Fixture::new()?;
        let selected_dir = fixture.root.join("untracked");
        fs::create_dir(&selected_dir)?;
        fs::write(selected_dir.join("selected"), b"selected file\n")?;
        let nested_attrs = selected_dir.join(".gitattributes");
        fs::write(&nested_attrs, b"\"selected\" filter=lfs\n")?;
        let mut options = fixture.options();
        options.include_untracked_paths = vec!["untracked/selected".into()];
        fixture.assert_capture_error(&options, "quoted .gitattributes patterns are not supported");
        fs::remove_file(nested_attrs)?;

        let attrs = fixture.temp.path().join("configured-attributes");
        fixture
            .repo
            .config()?
            .set_str("core.attributesFile", attrs.to_str().context("test path")?)?;
        let file = fs::File::create(&attrs)?;
        file.set_len(MAX_ATTRIBUTES_BYTES + 1)?;
        drop(file);
        fixture.assert_capture_error(&options, &format!("within {MAX_ATTRIBUTES_BYTES} bytes"));
        fs::write(&attrs, b"\"selected\" filter=lfs\n")?;
        fixture.assert_capture_error(&options, "quoted .gitattributes patterns are not supported");
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlinked_worktree_attributes() -> Result<()> {
        let fixture = Fixture::new()?;
        fs::write(
            fixture.root.join(".gitattributes"),
            b"nested/original filter=lfs\n",
        )?;
        let overrides = fixture.temp.path().join("attributes");
        fs::write(&overrides, b"original -filter\n")?;
        std::os::unix::fs::symlink(overrides, fixture.root.join("nested/.gitattributes"))?;
        fixture.assert_capture_refused("contains a symlink")
    }

    #[test]
    fn refuses_eol_attributes_that_would_convert_bytes() -> Result<()> {
        let fixture = Fixture::new()?;
        let attrs = fixture.root.join(".gitattributes");
        fs::write(&attrs, b"modified eol=crlf\n")?;
        fixture.assert_capture_refused("eol=crlf")?;
        fs::write(&attrs, b"modified text eol=lf\n")?;
        let raw = b"synthetic CRLF\r\n";
        fs::write(fixture.root.join("modified"), raw)?;
        fixture.assert_capture_refused("Git text conversion")?;
        assert!(!fixture
            .repo
            .odb()?
            .exists(Oid::hash_object(ObjectType::Blob, raw)?));
        Ok(())
    }

    #[test]
    fn refuses_working_tree_encoding_and_ident_attributes() -> Result<()> {
        let fixture = Fixture::new()?;
        let attrs = fixture.root.join(".gitattributes");
        fs::write(&attrs, b"modified working-tree-encoding=UTF-16\n")?;
        fixture.assert_capture_refused("unsupported Git working-tree-encoding attribute")?;
        fs::write(&attrs, b"modified ident\n")?;
        fixture.assert_capture_refused("unsupported Git ident attribute")?;

        fs::write(&attrs, b"modified -working-tree-encoding -ident\n")?;
        fixture.capture(&fixture.options())?;
        Ok(())
    }

    #[test]
    fn refuses_sparse_checkout_before_recording_deletions() -> Result<()> {
        let fixture = Fixture::new()?;
        let path = Path::new("nested/original");
        fs::remove_file(fixture.root.join(path))?;
        let mut config = fixture.repo.config()?;
        for key in ["core.sparseCheckout", "core.sparseCheckoutCone"] {
            config.set_bool(key, true)?;
            fixture.assert_capture_refused("sparse checkouts are not supported")?;
            config.set_bool(key, false)?;
        }

        let patterns = fixture.repo.path().join("info/sparse-checkout");
        fs::create_dir_all(patterns.parent().context("fixture sparse file parent")?)?;
        fs::write(&patterns, b"/modified\n")?;
        fixture.assert_capture_refused("sparse checkouts are not supported")?;
        fs::remove_file(patterns)?;

        let mut index = fixture.repo.index()?;
        let mut entry = index.get_path(path, 0).context("fixture index entry")?;
        entry.flags_extended |= IndexEntryExtendedFlag::SKIP_WORKTREE.bits();
        index.add(&entry)?;
        index.write()?;
        let index = fixture.repo.path().join("index");
        let before = fs::read(&index)?;
        fixture.assert_capture_refused("skip-worktree entries")?;
        assert_eq!(fs::read(index)?, before);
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
            ("nested/.GiT./payload", "overlaps Git metadata"),
            ("nested/.GiT /payload", "overlaps Git metadata"),
            ("nested/GiT~1/payload", "overlaps Git metadata"),
            ("nested/git~1./payload", "overlaps Git metadata"),
            ("nested/git~1 /payload", "overlaps Git metadata"),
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

        let metadata_target = fs::canonicalize(fixture.repo.commondir())?.join("worker");
        let error = WorktreeManager::new(&fixture.root)
            .materialize_snapshot_worktree_for_base(&metadata_target, &record)
            .err()
            .context("a snapshot worktree cannot be created in Git metadata")?;
        assert!(format!("{error:#}").contains("overlaps Git metadata"));
        assert!(!metadata_target.exists());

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
    fn detects_edits_and_deletions_of_previously_clean_tracked_files() -> Result<()> {
        let fixture = Fixture::new()?;
        let path = Path::new("nested/original");
        fs::write(fixture.root.join("modified"), b"changed\n")?;
        let record = fixture.capture(&fixture.options())?;
        assert!(!record.captured_fingerprints.contains_key(path));

        fs::write(fixture.root.join(path), b"to edit\n")?;
        let edited = detect_primary_snapshot_divergence(&fixture.root, &record)?;
        assert!(edited.is_diverged());
        assert_eq!(edited.diverged_paths, [path]);

        fs::remove_file(fixture.root.join(path))?;
        let deleted = detect_primary_snapshot_divergence(&fixture.root, &record)?;
        assert!(deleted.is_diverged());
        assert_eq!(deleted.diverged_paths, [path]);
        Ok(())
    }

    #[test]
    fn detects_replacements_for_captured_deletions() -> Result<()> {
        let fixture = Fixture::new()?;
        let path = Path::new("deleted");
        let absolute = fixture.root.join(path);
        fs::remove_file(&absolute)?;
        let record = fixture.capture(&fixture.options())?;
        assert!(!record.captured_fingerprints[path].exists);

        fs::create_dir(&absolute)?;
        let replaced = detect_primary_snapshot_divergence(&fixture.root, &record)?;
        assert!(replaced.is_diverged());
        assert_eq!(replaced.diverged_paths, [path]);

        #[cfg(unix)]
        {
            fs::remove_dir(&absolute)?;
            std::os::unix::fs::symlink("nonexistent", &absolute)?;
            let replaced = detect_primary_snapshot_divergence(&fixture.root, &record)?;
            assert!(replaced.is_diverged());
            assert_eq!(replaced.diverged_paths, [path]);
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
