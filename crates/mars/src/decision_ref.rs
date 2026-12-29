//! Merge-time, plan-time, and source-code checked citations of resolved design decisions.
//!
//! Dependent plans, merges, and source files cite a resolved
//! [`DecisionRecord::question_key`]. Missing, malformed, or stale references
//! fail closed. Open or superseded claims are not valid [`DecisionRef`]
//! targets. This module does not persist registry state; load an existing store
//! with [`DecisionStore::open_existing`] when a repository-bound check is
//! required.

use crate::{
    decision_claim::{
        DecisionClaimError, DecisionClaimStatus, DecisionInputField, DecisionRecord,
        DecisionRegistry, MAX_DECISION_QUESTION_KEY_BYTES, MAX_DECISION_RESOLUTION_BYTES,
    },
    decision_store::DecisionStore,
};
use serde::{Deserialize, Serialize};
#[cfg(any(not(unix), test))]
use std::fs;
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{OsStr, OsString},
    fs::File,
    io::{BufRead, BufReader},
    path::{Component, Path, PathBuf},
};
#[cfg(unix)]
use std::{
    ffi::CString,
    os::unix::{
        ffi::{OsStrExt, OsStringExt},
        io::{AsRawFd, FromRawFd, RawFd},
    },
};
use thiserror::Error;

/// Canonical source comment citation marker.
pub const SOURCE_CITATION_MARKER: &str = "MARS_DECISION_REF";
/// Maximum byte length of one scanned source line (64 KiB).
pub const MAX_SOURCE_CITATION_LINE_BYTES: usize = 64 * 1024;
/// Maximum byte length of one scanned text source file (16 MiB).
pub const MAX_SOURCE_CITATION_FILE_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum total text bytes read across one repository citation scan (256 MiB).
pub const MAX_SOURCE_CITATION_TOTAL_BYTES: u64 = 256 * 1024 * 1024;
/// Maximum number of source files read in one citation scan.
pub const MAX_SOURCE_CITATION_FILES: usize = 32_768;
/// Maximum number of parsed citations collected in one scan.
pub const MAX_SOURCE_CITATIONS: usize = 4_096;
/// Maximum directory traversal depth during a bounded no-follow scan.
pub const MAX_SOURCE_SCAN_DEPTH: usize = 64;
/// Maximum stale citation sites retained in one invalidation report.
pub const MAX_DECISION_INVALIDATION_SITES: usize = 512;
/// Maximum grouped target paths retained in one invalidation report.
pub const MAX_DECISION_INVALIDATION_TARGET_PATHS: usize = 128;

/// Directories always skipped during working-tree walks or path filters at any depth.
const ALWAYS_IGNORED_SOURCE_DIRS: &[&str] = &[
    ".git",
    ".maco",
    ".mars",
    ".agents",
    ".worktrees",
    "node_modules",
    "__pycache__",
    ".venv",
    ".tox",
    ".mypy_cache",
    ".pytest_cache",
    ".next",
];

/// Directories skipped only at repository root during working-tree walks or
/// path filters so legitimate nested paths such as `src/target/` remain scanned.
const ROOT_ONLY_IGNORED_SOURCE_DIRS: &[&str] = &["target", "venv", ".cache"];

/// Internal VCS/control directories skipped even if present in a Git index.
const TRACKED_INTERNAL_IGNORED_DIRS: &[&str] = &[".git", ".maco", ".mars", ".agents", ".worktrees"];

/// Policy controlling how explicit `paths_filter` entries are validated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanFilterPolicy {
    /// Strict CLI/operator mode: every explicit filter path must exist, must
    /// not target an ignored directory, and must not name or traverse a symlink.
    Strict,
    /// Post-work candidate diff mode: deleted (`NotFound`) paths, symlinks,
    /// and ignored entries from a diff are skipped without following links.
    AllowDeleted,
}

/// Checked citation of one resolved [`DecisionRecord`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecisionRef {
    question_key: String,
    expected_resolution: Option<String>,
}

#[derive(Debug, Deserialize, Serialize)]
struct DecisionRefDto {
    question_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expected_resolution: Option<String>,
}

impl Serialize for DecisionRef {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        DecisionRefDto {
            question_key: self.question_key.clone(),
            expected_resolution: self.expected_resolution.clone(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for DecisionRef {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let dto = DecisionRefDto::deserialize(deserializer)?;
        let reference = DecisionRef::new(dto.question_key).map_err(serde::de::Error::custom)?;
        match dto.expected_resolution {
            Some(resolution) => reference
                .with_expected_resolution(resolution)
                .map_err(serde::de::Error::custom),
            None => Ok(reference),
        }
    }
}

impl DecisionRef {
    /// Builds a citation of `question_key` using the same stable-key rules as
    /// [`DecisionRecord`]. Empty or invalid keys fail closed.
    pub fn new(question_key: impl AsRef<str>) -> Result<Self> {
        Ok(Self {
            question_key: normalize_question_key(question_key.as_ref())?,
            expected_resolution: None,
        })
    }

    /// Requires the persisted resolved record to still carry this resolution.
    pub fn with_expected_resolution(mut self, resolution: impl AsRef<str>) -> Result<Self> {
        self.expected_resolution = Some(normalize_resolution(resolution.as_ref())?);
        Ok(self)
    }

    pub fn question_key(&self) -> &str {
        &self.question_key
    }

    pub fn expected_resolution(&self) -> Option<&str> {
        self.expected_resolution.as_deref()
    }
}

/// Parses a CLI citation of the form `question_key[=resolution]`.
pub fn parse_decision_ref_cli(value: &str) -> Result<DecisionRef> {
    let value = value.trim();
    match value.split_once('=') {
        Some((question_key, resolution)) => {
            DecisionRef::new(question_key)?.with_expected_resolution(resolution)
        }
        None => DecisionRef::new(value),
    }
}

/// Why a cited [`DecisionRef`] no longer matches a resolved record.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum StaleDecisionRefReason {
    #[error("cited resolution {expected} does not match resolved record {actual}")]
    ResolutionMismatch { expected: String, actual: String },
    #[error("claim status is {status:?}, not a resolved DecisionRecord")]
    ClaimNotResolved { status: DecisionClaimStatus },
    #[error("question was never resolved to a DecisionRecord")]
    NeverResolved,
}

/// Fail-closed DecisionRef verification errors.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum DecisionRefError {
    #[error(transparent)]
    InvalidCitation(#[from] DecisionClaimError),
    #[error("a decision reference is required")]
    MissingRef,
    #[error("decision reference question key is not registered: {question_key}")]
    MissingQuestionKey { question_key: String },
    #[error("decision reference {question_key} is stale: {reason}")]
    StaleRef {
        question_key: String,
        reason: StaleDecisionRefReason,
    },
    #[error("decision store is missing while a decision reference is required")]
    StoreMissing,
    #[error("decision store query failed: {message}")]
    StoreQueryFailed { message: String },
    #[error("source decision citation scan path is invalid: {path}")]
    InvalidScanPath { path: String },
    #[error("source decision citation scan exceeded its {bound} bound ({limit})")]
    ScanBoundExceeded { bound: &'static str, limit: u64 },
    #[error("source decision citation scan failed: {message}")]
    SourceScanFailed { message: String },
}

pub type Result<T> = std::result::Result<T, DecisionRefError>;

/// Verifies that `reference` cites a current resolved [`DecisionRecord`].
pub fn check_decision_ref(
    registry: &DecisionRegistry,
    reference: &DecisionRef,
) -> Result<DecisionRecord> {
    let reference = DecisionRef {
        question_key: normalize_question_key(reference.question_key())?,
        expected_resolution: reference
            .expected_resolution()
            .map(normalize_resolution)
            .transpose()?,
    };
    let snapshot = registry.snapshot()?;
    let claim = snapshot
        .claims
        .iter()
        .find(|claim| claim.question_key() == reference.question_key());

    if let Some(claim) = claim {
        match claim.status() {
            DecisionClaimStatus::Open | DecisionClaimStatus::Superseded => {
                return Err(DecisionRefError::StaleRef {
                    question_key: reference.question_key.clone(),
                    reason: StaleDecisionRefReason::ClaimNotResolved {
                        status: claim.status(),
                    },
                });
            }
            DecisionClaimStatus::Resolved => {}
        }
    }

    let matching_records: Vec<&DecisionRecord> = snapshot
        .records
        .iter()
        .filter(|record| record.question_key() == reference.question_key())
        .collect();
    let record = current_resolved_record(
        claim.and_then(|claim| claim.resolution()),
        &matching_records,
    )
    .cloned()
    .ok_or_else(|| {
        if claim.is_none() && matching_records.is_empty() {
            DecisionRefError::MissingQuestionKey {
                question_key: reference.question_key.clone(),
            }
        } else {
            DecisionRefError::StaleRef {
                question_key: reference.question_key.clone(),
                reason: StaleDecisionRefReason::NeverResolved,
            }
        }
    })?;

    if let Some(expected) = reference.expected_resolution() {
        if record.resolution() != expected {
            return Err(DecisionRefError::StaleRef {
                question_key: reference.question_key.clone(),
                reason: StaleDecisionRefReason::ResolutionMismatch {
                    expected: expected.to_string(),
                    actual: record.resolution().to_string(),
                },
            });
        }
    }

    Ok(record)
}

/// Fails closed when a dependent artifact omitted its required [`DecisionRef`].
pub fn check_required_decision_ref(
    registry: &DecisionRegistry,
    reference: Option<&DecisionRef>,
) -> Result<DecisionRecord> {
    let reference = reference.ok_or(DecisionRefError::MissingRef)?;
    check_decision_ref(registry, reference)
}

/// Loads an existing [`DecisionStore`] and checks a required citation.
///
/// Missing store state fails closed when a reference is required. This helper
/// does not create a store.
pub fn check_required_decision_ref_in_store(
    repo_path: impl AsRef<Path>,
    reference: Option<&DecisionRef>,
) -> Result<DecisionRecord> {
    let reference = reference.ok_or(DecisionRefError::MissingRef)?;
    let store = DecisionStore::open_existing(repo_path.as_ref())
        .map_err(|error| DecisionRefError::StoreQueryFailed {
            message: format!("{error:#}"),
        })?
        .ok_or(DecisionRefError::StoreMissing)?;
    let registry = store
        .load_registry()
        .map_err(|error| DecisionRefError::StoreQueryFailed {
            message: format!("{error:#}"),
        })?;
    check_decision_ref(&registry, reference)
}

fn current_resolved_record<'a>(
    claim_resolution: Option<&str>,
    matching_records: &[&'a DecisionRecord],
) -> Option<&'a DecisionRecord> {
    if let Some(resolution) = claim_resolution {
        return matching_records
            .iter()
            .rev()
            .find(|record| record.resolution() == resolution)
            .copied();
    }
    matching_records.last().copied()
}

fn normalize_question_key(value: &str) -> Result<String> {
    normalize_stable_key(
        value,
        DecisionInputField::QuestionKey,
        MAX_DECISION_QUESTION_KEY_BYTES,
    )
}

fn normalize_resolution(value: &str) -> Result<String> {
    normalize_text(
        value,
        DecisionInputField::Resolution,
        MAX_DECISION_RESOLUTION_BYTES,
    )
}

fn normalize_text(value: &str, field: DecisionInputField, max_bytes: usize) -> Result<String> {
    let normalized = value.trim();
    if normalized.is_empty() {
        return Err(DecisionClaimError::EmptyInput { field }.into());
    }
    if normalized.len() > max_bytes {
        return Err(DecisionClaimError::InputTooLong {
            field,
            max_bytes,
            actual_bytes: normalized.len(),
        }
        .into());
    }
    if normalized.chars().any(char::is_control) {
        return Err(DecisionClaimError::InvalidInput { field }.into());
    }
    Ok(normalized.to_string())
}

fn normalize_stable_key(
    value: &str,
    field: DecisionInputField,
    max_bytes: usize,
) -> Result<String> {
    let normalized = normalize_text(value, field, max_bytes)?;
    if !normalized.chars().all(|character| {
        character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.' | '/' | ':' | '#')
    }) {
        return Err(DecisionClaimError::InvalidInput { field }.into());
    }
    Ok(normalized)
}

/// One parsed source-code decision citation located at a repo-relative path.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SourceDecisionCitation {
    /// Normalized repository-relative path using `/` separators.
    pub path: String,
    /// 1-based line number within `path`.
    pub line: usize,
    /// 1-based byte column offset of the citation marker within the line.
    pub column: usize,
    pub question_key: String,
    pub resolution: String,
}

impl SourceDecisionCitation {
    pub fn to_decision_ref(&self) -> Result<DecisionRef> {
        DecisionRef::new(&self.question_key)?.with_expected_resolution(&self.resolution)
    }
}

/// One malformed citation directive rejected fail-closed by the source scanner.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MalformedSourceCitation {
    pub path: String,
    pub line: usize,
    pub column: usize,
    pub reason: String,
}

/// Bounded scan accounting emitted alongside source citation results.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SourceCitationScanSummary {
    pub scanned_files: usize,
    pub scanned_bytes: u64,
    pub skipped_symlinks: usize,
    pub skipped_binary_files: usize,
    pub skipped_ignored_entries: usize,
}

/// Complete output of a bounded, no-follow source citation scan.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SourceCitationScanReport {
    pub citations: Vec<SourceDecisionCitation>,
    pub malformed: Vec<MalformedSourceCitation>,
    pub summary: SourceCitationScanSummary,
}

/// Typed reason why a source-code decision citation failed verification.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SourceCitationFailureKind {
    MalformedSyntax { reason: String },
    StoreMissing,
    MissingQuestionKey,
    ClaimNotResolved { status: DecisionClaimStatus },
    NeverResolved,
    ResolutionMismatch { current_resolution: String },
}

/// Deterministic failure record for one malformed, unresolved, or stale citation.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SourceCitationFailure {
    pub path: String,
    pub line: usize,
    pub column: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub question_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cited_resolution: Option<String>,
    pub kind: SourceCitationFailureKind,
    pub message: String,
}

/// Verification report returned by [`verify_source_decision_citations`].
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SourceCitationVerificationReport {
    pub verified: bool,
    pub store_present: bool,
    pub total_citations: usize,
    pub valid_citations: usize,
    pub failures: Vec<SourceCitationFailure>,
    pub summary: SourceCitationScanSummary,
}

/// One stale citation site affected by a reconciled or superseded decision.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StaleDecisionCitationSite {
    pub path: String,
    pub line: usize,
    pub column: usize,
    pub cited_resolution: String,
}

/// Grouped stale citations for one repository-relative source file.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionInvalidationTarget {
    pub path: String,
    pub lines: Vec<usize>,
    pub cited_resolutions: Vec<String>,
}

/// Structured downstream invalidation report emitted when a decision changes.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionInvalidationReport {
    pub question_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_resolution: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_resolution: Option<String>,
    pub deciding_assignment: String,
    pub total_stale_citations: usize,
    pub truncated: bool,
    pub stale_sites: Vec<StaleDecisionCitationSite>,
    pub targets: Vec<DecisionInvalidationTarget>,
    pub target_paths: Vec<String>,
}

/// Scans source files under `repo_path` without following symlinks and within
/// MARS's streaming per-line, per-file, and total byte/file bounds.
///
/// Explicit `paths_filter` entries are validated strictly (missing, ignored, or
/// symlinked targets fail closed). Use [`scan_source_decision_citations_with_policy`]
/// with [`ScanFilterPolicy::AllowDeleted`] for post-work diff verification.
pub fn scan_source_decision_citations(
    repo_path: impl AsRef<Path>,
    paths_filter: Option<&[PathBuf]>,
) -> Result<SourceCitationScanReport> {
    scan_source_decision_citations_with_policy(repo_path, paths_filter, ScanFilterPolicy::Strict)
}

/// Scans source files under `repo_path` using the requested [`ScanFilterPolicy`].
pub fn scan_source_decision_citations_with_policy(
    repo_path: impl AsRef<Path>,
    paths_filter: Option<&[PathBuf]>,
    filter_policy: ScanFilterPolicy,
) -> Result<SourceCitationScanReport> {
    let root = repo_path.as_ref();
    let root_dir = open_root_dir_no_follow(root)?;

    let mut report = SourceCitationScanReport::default();
    let mut visited_files = BTreeSet::new();

    match paths_filter {
        Some(paths) => {
            for raw_path in paths {
                let normalized = match normalize_scan_filter_path_checked(raw_path)? {
                    NormalizedFilterPath::Active(rel_path) => rel_path,
                    NormalizedFilterPath::Ignored(rel_path) => match filter_policy {
                        ScanFilterPolicy::Strict => {
                            return Err(DecisionRefError::InvalidScanPath {
                                path: format_repo_rel_path(&rel_path),
                            });
                        }
                        ScanFilterPolicy::AllowDeleted => {
                            report.summary.skipped_ignored_entries =
                                report.summary.skipped_ignored_entries.saturating_add(1);
                            continue;
                        }
                    },
                };
                if normalized.as_os_str().is_empty() {
                    scan_repository_root(&root_dir, root, &mut visited_files, &mut report)?;
                    continue;
                }
                match open_relative_entry_no_follow(&root_dir, root, &normalized) {
                    Ok(OpenedRelativeEntry::Directory(dir)) => {
                        let initial_depth = normalized.components().count();
                        walk_source_directory_no_follow(
                            &dir,
                            root,
                            &normalized,
                            initial_depth,
                            &mut visited_files,
                            &mut report,
                        )?;
                    }
                    Ok(OpenedRelativeEntry::File(file)) => {
                        scan_opened_source_file(
                            file,
                            &normalized,
                            &mut visited_files,
                            &mut report,
                        )?;
                    }
                    Err(RelativeOpenError::NotFound) => match filter_policy {
                        ScanFilterPolicy::Strict => {
                            return Err(DecisionRefError::InvalidScanPath {
                                path: format_repo_rel_path(&normalized),
                            });
                        }
                        ScanFilterPolicy::AllowDeleted => continue,
                    },
                    Err(RelativeOpenError::Symlink) => match filter_policy {
                        ScanFilterPolicy::Strict => {
                            return Err(DecisionRefError::InvalidScanPath {
                                path: format_repo_rel_path(&normalized),
                            });
                        }
                        ScanFilterPolicy::AllowDeleted => {
                            report.summary.skipped_symlinks =
                                report.summary.skipped_symlinks.saturating_add(1);
                            continue;
                        }
                    },
                    Err(RelativeOpenError::NotDirectory)
                    | Err(RelativeOpenError::UnsupportedEntryType)
                    | Err(RelativeOpenError::InvalidComponent) => match filter_policy {
                        ScanFilterPolicy::Strict => {
                            return Err(DecisionRefError::InvalidScanPath {
                                path: format_repo_rel_path(&normalized),
                            });
                        }
                        ScanFilterPolicy::AllowDeleted => continue,
                    },
                    Err(RelativeOpenError::Io) => {
                        return Err(DecisionRefError::SourceScanFailed {
                            message: format!(
                                "failed to inspect repository-relative path '{}'",
                                format_repo_rel_path(&normalized)
                            ),
                        });
                    }
                }
            }
        }
        None => {
            scan_repository_root(&root_dir, root, &mut visited_files, &mut report)?;
        }
    }

    report.citations.sort();
    report.malformed.sort();
    Ok(report)
}

fn scan_repository_root(
    root_dir: &OpenedDirHandle,
    root_path: &Path,
    visited_files: &mut BTreeSet<String>,
    report: &mut SourceCitationScanReport,
) -> Result<()> {
    if let Ok(repository) = git2::Repository::open(root_path) {
        if repository.workdir().is_some() {
            if let Ok(index) = repository.index() {
                if !index.is_empty() {
                    return scan_git_index_files(
                        root_dir,
                        root_path,
                        &index,
                        visited_files,
                        report,
                    );
                }
            }
        }
    }
    walk_source_directory_no_follow(root_dir, root_path, Path::new(""), 0, visited_files, report)
}

fn scan_git_index_files(
    root_dir: &OpenedDirHandle,
    root_path: &Path,
    index: &git2::Index,
    visited_files: &mut BTreeSet<String>,
    report: &mut SourceCitationScanReport,
) -> Result<()> {
    let mut tracked_paths = BTreeSet::new();
    for entry in index.iter() {
        // Only scan regular file mode entries (0o100644 / 0o100755); skip symlinks and gitlinks.
        if entry.mode & 0o170_000 != 0o100_000 {
            continue;
        }
        let Ok(path_str) = std::str::from_utf8(&entry.path) else {
            continue;
        };
        tracked_paths.insert(PathBuf::from(path_str));
    }

    for raw_path in tracked_paths {
        let Some(rel_path) = normalize_tracked_index_path(&raw_path)? else {
            report.summary.skipped_ignored_entries =
                report.summary.skipped_ignored_entries.saturating_add(1);
            continue;
        };
        if rel_path.as_os_str().is_empty() {
            continue;
        }
        match open_relative_entry_no_follow(root_dir, root_path, &rel_path) {
            Ok(OpenedRelativeEntry::File(file)) => {
                scan_opened_source_file(file, &rel_path, visited_files, report)?;
            }
            Ok(OpenedRelativeEntry::Directory(_))
            | Err(RelativeOpenError::NotFound)
            | Err(RelativeOpenError::NotDirectory)
            | Err(RelativeOpenError::UnsupportedEntryType) => continue,
            Err(RelativeOpenError::Symlink) => {
                report.summary.skipped_symlinks = report.summary.skipped_symlinks.saturating_add(1);
                continue;
            }
            Err(RelativeOpenError::InvalidComponent) | Err(RelativeOpenError::Io) => {
                return Err(DecisionRefError::SourceScanFailed {
                    message: format!(
                        "failed to inspect tracked path '{}'",
                        format_repo_rel_path(&rel_path)
                    ),
                });
            }
        }
    }

    Ok(())
}

/// Scans tracked regular files listed in the repository's Git index using
/// bounded, no-follow streaming worktree reads.
pub fn scan_tracked_source_decision_citations(
    repo_path: impl AsRef<Path>,
) -> Result<SourceCitationScanReport> {
    let repository = crate::git_repository::discover(repo_path.as_ref()).map_err(|_| {
        DecisionRefError::SourceScanFailed {
            message: "failed to discover Git repository for tracked citation scan".to_string(),
        }
    })?;
    let Some(workdir) = repository.workdir() else {
        return Ok(SourceCitationScanReport::default());
    };
    let root_dir = open_root_dir_no_follow(workdir)?;
    let index = repository
        .index()
        .map_err(|_| DecisionRefError::SourceScanFailed {
            message: "failed to open Git index for tracked citation scan".to_string(),
        })?;

    let mut report = SourceCitationScanReport::default();
    let mut visited_files = BTreeSet::new();
    scan_git_index_files(&root_dir, workdir, &index, &mut visited_files, &mut report)?;

    report.citations.sort();
    report.malformed.sort();
    Ok(report)
}

/// Scans `repo_path` (or the filtered subset `paths_filter`) and verifies every
/// discovered `MARS_DECISION_REF(question_key=resolution)` against the
/// repository's authenticated [`DecisionStore`].
///
/// Zero citations in a repository without a store returns a clean passing report
/// without creating a store. Missing store state when citations exist fails
/// closed. Explicit `paths_filter` entries are checked strictly.
pub fn verify_source_decision_citations(
    repo_path: impl AsRef<Path>,
    paths_filter: Option<&[PathBuf]>,
) -> Result<SourceCitationVerificationReport> {
    verify_source_decision_citations_in_worktree(
        repo_path.as_ref(),
        repo_path.as_ref(),
        paths_filter,
        ScanFilterPolicy::Strict,
    )
}

/// Verifies source-code decision citations located inside `worktree_path`
/// against the authenticated [`DecisionStore`] owned by `store_repo_path`.
pub fn verify_source_decision_citations_in_worktree(
    worktree_path: impl AsRef<Path>,
    store_repo_path: impl AsRef<Path>,
    paths_filter: Option<&[PathBuf]>,
    filter_policy: ScanFilterPolicy,
) -> Result<SourceCitationVerificationReport> {
    let scan =
        scan_source_decision_citations_with_policy(worktree_path, paths_filter, filter_policy)?;
    if scan.citations.is_empty() && scan.malformed.is_empty() {
        return Ok(SourceCitationVerificationReport {
            verified: true,
            store_present: false,
            total_citations: 0,
            valid_citations: 0,
            failures: Vec::new(),
            summary: scan.summary,
        });
    }

    let registry = if scan.citations.is_empty() {
        None
    } else {
        match DecisionStore::open_existing(store_repo_path.as_ref()) {
            Ok(Some(store)) => {
                let loaded =
                    store
                        .load_registry()
                        .map_err(|_| DecisionRefError::StoreQueryFailed {
                            message: "failed to load authenticated decision registry".to_string(),
                        })?;
                Some(loaded)
            }
            Ok(None) => None,
            Err(_) => {
                return Err(DecisionRefError::StoreQueryFailed {
                    message: "failed to open existing authenticated decision store".to_string(),
                });
            }
        }
    };

    Ok(verify_source_decision_citations_against_registry(
        &scan,
        registry.as_ref(),
    ))
}

/// Pure verifier comparing a completed [`SourceCitationScanReport`] against an
/// optional loaded [`DecisionRegistry`].
pub fn verify_source_decision_citations_against_registry(
    scan: &SourceCitationScanReport,
    registry: Option<&DecisionRegistry>,
) -> SourceCitationVerificationReport {
    let mut failures = Vec::new();
    for malformed in &scan.malformed {
        failures.push(SourceCitationFailure {
            path: malformed.path.clone(),
            line: malformed.line,
            column: malformed.column,
            question_key: None,
            cited_resolution: None,
            kind: SourceCitationFailureKind::MalformedSyntax {
                reason: malformed.reason.clone(),
            },
            message: format!(
                "{}:{}: malformed decision citation: {}",
                malformed.path, malformed.line, malformed.reason
            ),
        });
    }

    let mut valid_citations = 0usize;
    let store_present = registry.is_some();

    for citation in &scan.citations {
        let Some(registry) = registry else {
            failures.push(SourceCitationFailure {
                path: citation.path.clone(),
                line: citation.line,
                column: citation.column,
                question_key: Some(citation.question_key.clone()),
                cited_resolution: Some(citation.resolution.clone()),
                kind: SourceCitationFailureKind::StoreMissing,
                message: format!(
                    "{}:{}: decision citation '{}={}' cannot be verified because no authenticated DecisionStore exists",
                    citation.path, citation.line, citation.question_key, citation.resolution
                ),
            });
            continue;
        };

        let reference = match citation.to_decision_ref() {
            Ok(reference) => reference,
            Err(error) => {
                failures.push(SourceCitationFailure {
                    path: citation.path.clone(),
                    line: citation.line,
                    column: citation.column,
                    question_key: Some(citation.question_key.clone()),
                    cited_resolution: Some(citation.resolution.clone()),
                    kind: SourceCitationFailureKind::MalformedSyntax {
                        reason: error.to_string(),
                    },
                    message: format!(
                        "{}:{}: invalid decision citation '{}={}': {error}",
                        citation.path, citation.line, citation.question_key, citation.resolution
                    ),
                });
                continue;
            }
        };

        match check_decision_ref(registry, &reference) {
            Ok(_) => {
                valid_citations = valid_citations.saturating_add(1);
            }
            Err(DecisionRefError::MissingQuestionKey { .. }) => {
                failures.push(SourceCitationFailure {
                    path: citation.path.clone(),
                    line: citation.line,
                    column: citation.column,
                    question_key: Some(citation.question_key.clone()),
                    cited_resolution: Some(citation.resolution.clone()),
                    kind: SourceCitationFailureKind::MissingQuestionKey,
                    message: format!(
                        "{}:{}: unknown decision question key '{}' (cited resolution '{}')",
                        citation.path, citation.line, citation.question_key, citation.resolution
                    ),
                });
            }
            Err(DecisionRefError::StaleRef {
                reason: StaleDecisionRefReason::ClaimNotResolved { status },
                ..
            }) => {
                failures.push(SourceCitationFailure {
                    path: citation.path.clone(),
                    line: citation.line,
                    column: citation.column,
                    question_key: Some(citation.question_key.clone()),
                    cited_resolution: Some(citation.resolution.clone()),
                    kind: SourceCitationFailureKind::ClaimNotResolved { status },
                    message: format!(
                        "{}:{}: decision '{}' is {:?}, not resolved (cited resolution '{}')",
                        citation.path,
                        citation.line,
                        citation.question_key,
                        status,
                        citation.resolution
                    ),
                });
            }
            Err(DecisionRefError::StaleRef {
                reason: StaleDecisionRefReason::NeverResolved,
                ..
            }) => {
                failures.push(SourceCitationFailure {
                    path: citation.path.clone(),
                    line: citation.line,
                    column: citation.column,
                    question_key: Some(citation.question_key.clone()),
                    cited_resolution: Some(citation.resolution.clone()),
                    kind: SourceCitationFailureKind::NeverResolved,
                    message: format!(
                        "{}:{}: decision '{}' was never resolved (cited resolution '{}')",
                        citation.path, citation.line, citation.question_key, citation.resolution
                    ),
                });
            }
            Err(DecisionRefError::StaleRef {
                reason: StaleDecisionRefReason::ResolutionMismatch { actual, .. },
                ..
            }) => {
                failures.push(SourceCitationFailure {
                    path: citation.path.clone(),
                    line: citation.line,
                    column: citation.column,
                    question_key: Some(citation.question_key.clone()),
                    cited_resolution: Some(citation.resolution.clone()),
                    kind: SourceCitationFailureKind::ResolutionMismatch {
                        current_resolution: actual.clone(),
                    },
                    message: format!(
                        "{}:{}: stale decision citation for '{}': cited '{}', current store resolution is '{}'",
                        citation.path,
                        citation.line,
                        citation.question_key,
                        citation.resolution,
                        actual
                    ),
                });
            }
            Err(error) => {
                failures.push(SourceCitationFailure {
                    path: citation.path.clone(),
                    line: citation.line,
                    column: citation.column,
                    question_key: Some(citation.question_key.clone()),
                    cited_resolution: Some(citation.resolution.clone()),
                    kind: SourceCitationFailureKind::MalformedSyntax {
                        reason: error.to_string(),
                    },
                    message: format!(
                        "{}:{}: decision citation verification failed for '{}': {error}",
                        citation.path, citation.line, citation.question_key
                    ),
                });
            }
        }
    }

    failures.sort_by(|left, right| {
        left.path
            .cmp(&right.path)
            .then_with(|| left.line.cmp(&right.line))
            .then_with(|| left.column.cmp(&right.column))
            .then_with(|| left.message.cmp(&right.message))
    });

    SourceCitationVerificationReport {
        verified: failures.is_empty(),
        store_present,
        total_citations: scan.citations.len(),
        valid_citations,
        failures,
        summary: scan.summary.clone(),
    }
}

/// Builds a bounded, deterministic downstream invalidation report for all
/// citations of `question_key` whose cited resolution no longer matches
/// `new_resolution` (or all citations when `new_resolution` is `None`).
pub fn build_decision_invalidation_report(
    question_key: &str,
    previous_resolution: Option<&str>,
    new_resolution: Option<&str>,
    deciding_assignment: &str,
    citations: &[SourceDecisionCitation],
) -> DecisionInvalidationReport {
    let mut matching: Vec<StaleDecisionCitationSite> = citations
        .iter()
        .filter(|citation| {
            citation.question_key == question_key
                && new_resolution.is_none_or(|current| citation.resolution != current)
        })
        .map(|citation| StaleDecisionCitationSite {
            path: citation.path.clone(),
            line: citation.line,
            column: citation.column,
            cited_resolution: citation.resolution.clone(),
        })
        .collect();
    matching.sort();

    let total_stale_citations = matching.len();
    let mut truncated = total_stale_citations > MAX_DECISION_INVALIDATION_SITES;
    matching.truncate(MAX_DECISION_INVALIDATION_SITES);

    let mut grouped: BTreeMap<String, (BTreeSet<usize>, BTreeSet<String>)> = BTreeMap::new();
    for site in &matching {
        let entry = grouped.entry(site.path.clone()).or_default();
        entry.0.insert(site.line);
        entry.1.insert(site.cited_resolution.clone());
    }

    if grouped.len() > MAX_DECISION_INVALIDATION_TARGET_PATHS {
        truncated = true;
    }

    let targets: Vec<DecisionInvalidationTarget> = grouped
        .into_iter()
        .take(MAX_DECISION_INVALIDATION_TARGET_PATHS)
        .map(|(path, (lines, resolutions))| DecisionInvalidationTarget {
            path,
            lines: lines.into_iter().collect(),
            cited_resolutions: resolutions.into_iter().collect(),
        })
        .collect();
    let target_paths = targets.iter().map(|target| target.path.clone()).collect();

    DecisionInvalidationReport {
        question_key: question_key.to_string(),
        previous_resolution: previous_resolution.map(str::to_string),
        new_resolution: new_resolution.map(str::to_string),
        deciding_assignment: deciding_assignment.to_string(),
        total_stale_citations,
        truncated,
        stale_sites: matching,
        targets,
        target_paths,
    }
}

/// Scans tracked source files in `repo_path` and computes the downstream
/// invalidation report for `question_key`.
pub fn collect_tracked_decision_invalidation_report(
    repo_path: impl AsRef<Path>,
    question_key: &str,
    previous_resolution: Option<&str>,
    new_resolution: Option<&str>,
    deciding_assignment: &str,
) -> Result<DecisionInvalidationReport> {
    let scan = scan_tracked_source_decision_citations(repo_path)?;
    Ok(build_decision_invalidation_report(
        question_key,
        previous_resolution,
        new_resolution,
        deciding_assignment,
        &scan.citations,
    ))
}

/// Parses all valid and malformed `MARS_DECISION_REF(question_key=resolution)`
/// directives from comment segments of `content` at repository-relative `path`.
pub fn parse_source_decision_citations_in_str(
    repo_relative_path: &str,
    content: &str,
) -> (Vec<SourceDecisionCitation>, Vec<MalformedSourceCitation>) {
    let mut citations = Vec::new();
    let mut malformed = Vec::new();
    let mut lexer = FileCitationLexer::new(repo_relative_path);

    for (line_idx, raw_line) in content.lines().enumerate() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let line_number = line_idx.saturating_add(1);
        lexer.scan_line(
            repo_relative_path,
            line_number,
            line,
            &mut citations,
            &mut malformed,
        );
    }

    (citations, malformed)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SourceLanguage {
    Markdown,
    Rust,
    JsTs,
    Python,
    CStyle,
    HtmlXml,
    Yaml,
    HashConfig,
    DashComment,
    Generic,
}

impl SourceLanguage {
    fn from_path(path: &str) -> Self {
        let lower = path.to_ascii_lowercase();
        let file_name = lower.rsplit('/').next().unwrap_or(lower.as_str());
        if matches!(
            file_name,
            "dockerfile" | "makefile" | "gnumakefile" | "justfile" | "cmakelists.txt"
        ) {
            return Self::HashConfig;
        }
        let ext = file_name.rsplit_once('.').map(|(_, ext)| ext).unwrap_or("");
        match ext {
            "md" | "markdown" => Self::Markdown,
            "rs" => Self::Rust,
            "js" | "mjs" | "cjs" | "jsx" | "ts" | "mts" | "cts" | "tsx" => Self::JsTs,
            "py" | "pyi" | "pyw" => Self::Python,
            "c" | "h" | "cc" | "cpp" | "cxx" | "hpp" | "hh" | "go" | "java" | "kt" | "kts"
            | "swift" | "cs" | "scala" | "zig" | "dart" | "proto" | "css" | "scss" | "less"
            | "jsonc" => Self::CStyle,
            "html" | "htm" | "xml" | "svg" | "xhtml" | "vue" | "svelte" => Self::HtmlXml,
            "yaml" | "yml" => Self::Yaml,
            "toml" | "sh" | "bash" | "zsh" | "fish" | "rb" | "pl" | "pm" | "r" | "nix" | "mk"
            | "cmake" | "tf" | "hcl" | "ini" | "cfg" | "conf" | "env" | "dockerfile" => {
                Self::HashConfig
            }
            "sql" | "lua" | "hs" | "lhs" => Self::DashComment,
            _ => Self::Generic,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LineLexerState {
    Normal,
    BlockComment { depth: usize, skip_backticks: bool },
    HtmlBlockComment,
    HaskellBlockComment { depth: usize },
    RustDoubleString,
    RustRawString { hashes: usize },
    JsTemplateLiteral,
    RawBacktickString,
    PythonTripleString { quote: u8 },
}

struct FileCitationLexer {
    language: SourceLanguage,
    state: LineLexerState,
    markdown_fence: Option<(u8, usize)>,
    markdown_in_html_comment: bool,
}

impl FileCitationLexer {
    fn new(path: &str) -> Self {
        Self {
            language: SourceLanguage::from_path(path),
            state: LineLexerState::Normal,
            markdown_fence: None,
            markdown_in_html_comment: false,
        }
    }

    fn scan_line(
        &mut self,
        path: &str,
        line_number: usize,
        line: &str,
        citations: &mut Vec<SourceDecisionCitation>,
        malformed: &mut Vec<MalformedSourceCitation>,
    ) {
        if self.language == SourceLanguage::Markdown {
            self.scan_markdown_line(path, line_number, line, citations, malformed);
            return;
        }
        let segments = extract_comment_segments(line, self.language, &mut self.state);
        for segment in segments {
            extract_citations_from_comment(
                path,
                line_number,
                segment.text,
                segment.col_start_1based,
                segment.skip_backticks,
                citations,
                malformed,
            );
        }
    }

    fn scan_markdown_line(
        &mut self,
        path: &str,
        line_number: usize,
        line: &str,
        citations: &mut Vec<SourceDecisionCitation>,
        malformed: &mut Vec<MalformedSourceCitation>,
    ) {
        if !self.markdown_in_html_comment {
            if let Some((fence_char, fence_len)) = parse_markdown_fence(line) {
                match self.markdown_fence {
                    None => {
                        self.markdown_fence = Some((fence_char, fence_len));
                        return;
                    }
                    Some((open_char, open_len))
                        if open_char == fence_char
                            && fence_len >= open_len
                            && line.trim().bytes().all(|byte| byte == fence_char) =>
                    {
                        self.markdown_fence = None;
                        return;
                    }
                    Some(_) => return,
                }
            }
            if self.markdown_fence.is_some() {
                return;
            }
        }

        let mut cursor = 0usize;
        while cursor < line.len() {
            let Some(rest) = line.get(cursor..) else {
                break;
            };
            if self.markdown_in_html_comment {
                if let Some(end_offset) = rest.find("-->") {
                    if let Some(seg) = rest.get(..end_offset) {
                        extract_citations_from_comment(
                            path,
                            line_number,
                            seg,
                            cursor.saturating_add(1),
                            false,
                            citations,
                            malformed,
                        );
                    }
                    cursor = cursor.saturating_add(end_offset).saturating_add(3);
                    self.markdown_in_html_comment = false;
                } else {
                    extract_citations_from_comment(
                        path,
                        line_number,
                        rest,
                        cursor.saturating_add(1),
                        false,
                        citations,
                        malformed,
                    );
                    break;
                }
            } else if let Some(start_offset) = rest.find("<!--") {
                cursor = cursor.saturating_add(start_offset).saturating_add(4);
                self.markdown_in_html_comment = true;
            } else {
                break;
            }
        }
    }
}

struct CommentSegment<'a> {
    text: &'a str,
    col_start_1based: usize,
    skip_backticks: bool,
}

fn parse_markdown_fence(line: &str) -> Option<(u8, usize)> {
    let trimmed = line.trim_start_matches(' ');
    let first = *trimmed.as_bytes().first()?;
    if first != b'`' && first != b'~' {
        return None;
    }
    let count = trimmed.bytes().take_while(|byte| *byte == first).count();
    (count >= 3).then_some((first, count))
}

fn extract_comment_segments<'a>(
    line: &'a str,
    language: SourceLanguage,
    state: &mut LineLexerState,
) -> Vec<CommentSegment<'a>> {
    let mut segments = Vec::new();
    let bytes = line.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        match *state {
            LineLexerState::RustDoubleString => {
                let mut closed = false;
                while i < bytes.len() {
                    match bytes.get(i) {
                        Some(&b'\\') => {
                            if i.saturating_add(1) < bytes.len() {
                                i = i.saturating_add(2);
                            } else {
                                i = bytes.len();
                            }
                        }
                        Some(&b'"') => {
                            i = i.saturating_add(1);
                            *state = LineLexerState::Normal;
                            closed = true;
                            break;
                        }
                        _ => {
                            i = i.saturating_add(1);
                        }
                    }
                }
                if !closed {
                    break;
                }
            }
            LineLexerState::RustRawString { hashes } => {
                if let Some(end_idx) = find_rust_raw_string_end(bytes, i, hashes) {
                    *state = LineLexerState::Normal;
                    i = end_idx;
                } else {
                    break;
                }
            }
            LineLexerState::JsTemplateLiteral => {
                let mut closed = false;
                while i < bytes.len() {
                    match bytes.get(i) {
                        Some(&b'\\') => {
                            i = i.saturating_add(2);
                        }
                        Some(&b'`') => {
                            i = i.saturating_add(1);
                            *state = LineLexerState::Normal;
                            closed = true;
                            break;
                        }
                        _ => {
                            i = i.saturating_add(1);
                        }
                    }
                }
                if !closed {
                    break;
                }
            }
            LineLexerState::RawBacktickString => {
                let mut closed = false;
                while i < bytes.len() {
                    if bytes.get(i) == Some(&b'`') {
                        i = i.saturating_add(1);
                        *state = LineLexerState::Normal;
                        closed = true;
                        break;
                    }
                    i = i.saturating_add(1);
                }
                if !closed {
                    break;
                }
            }
            LineLexerState::PythonTripleString { quote } => {
                let mut closed = false;
                while i < bytes.len() {
                    if bytes.get(i) == Some(&b'\\') {
                        i = i.saturating_add(2);
                        continue;
                    }
                    if bytes.get(i) == Some(&quote)
                        && bytes.get(i.saturating_add(1)) == Some(&quote)
                        && bytes.get(i.saturating_add(2)) == Some(&quote)
                    {
                        i = i.saturating_add(3);
                        *state = LineLexerState::Normal;
                        closed = true;
                        break;
                    }
                    i = i.saturating_add(1);
                }
                if !closed {
                    break;
                }
            }
            LineLexerState::BlockComment {
                mut depth,
                skip_backticks,
            } => {
                let seg_start = i;
                if language == SourceLanguage::Rust {
                    let mut closed = false;
                    while i < bytes.len() {
                        if bytes.get(i) == Some(&b'/')
                            && bytes.get(i.saturating_add(1)) == Some(&b'*')
                        {
                            depth = depth.saturating_add(1);
                            i = i.saturating_add(2);
                            continue;
                        }
                        if bytes.get(i) == Some(&b'*')
                            && bytes.get(i.saturating_add(1)) == Some(&b'/')
                        {
                            depth = depth.saturating_sub(1);
                            if depth == 0 {
                                if let Some(seg) = line.get(seg_start..i) {
                                    segments.push(CommentSegment {
                                        text: seg,
                                        col_start_1based: seg_start.saturating_add(1),
                                        skip_backticks,
                                    });
                                }
                                i = i.saturating_add(2);
                                *state = LineLexerState::Normal;
                                closed = true;
                                break;
                            }
                            i = i.saturating_add(2);
                            continue;
                        }
                        i = i.saturating_add(1);
                    }
                    if !closed {
                        *state = LineLexerState::BlockComment {
                            depth,
                            skip_backticks,
                        };
                        if let Some(rest) = line.get(seg_start..) {
                            segments.push(CommentSegment {
                                text: rest,
                                col_start_1based: seg_start.saturating_add(1),
                                skip_backticks,
                            });
                        }
                        break;
                    }
                } else {
                    let Some(rest) = line.get(i..) else {
                        break;
                    };
                    if let Some(end_offset) = rest.find("*/") {
                        if let Some(seg) = rest.get(..end_offset) {
                            segments.push(CommentSegment {
                                text: seg,
                                col_start_1based: i.saturating_add(1),
                                skip_backticks,
                            });
                        }
                        i = i.saturating_add(end_offset).saturating_add(2);
                        *state = LineLexerState::Normal;
                    } else {
                        segments.push(CommentSegment {
                            text: rest,
                            col_start_1based: i.saturating_add(1),
                            skip_backticks,
                        });
                        break;
                    }
                }
            }
            LineLexerState::HaskellBlockComment { mut depth } => {
                let seg_start = i;
                let mut closed = false;
                while i < bytes.len() {
                    if bytes.get(i) == Some(&b'{') && bytes.get(i.saturating_add(1)) == Some(&b'-')
                    {
                        depth = depth.saturating_add(1);
                        i = i.saturating_add(2);
                        continue;
                    }
                    if bytes.get(i) == Some(&b'-') && bytes.get(i.saturating_add(1)) == Some(&b'}')
                    {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            if let Some(seg) = line.get(seg_start..i) {
                                segments.push(CommentSegment {
                                    text: seg,
                                    col_start_1based: seg_start.saturating_add(1),
                                    skip_backticks: false,
                                });
                            }
                            i = i.saturating_add(2);
                            *state = LineLexerState::Normal;
                            closed = true;
                            break;
                        }
                        i = i.saturating_add(2);
                        continue;
                    }
                    i = i.saturating_add(1);
                }
                if !closed {
                    *state = LineLexerState::HaskellBlockComment { depth };
                    if let Some(rest) = line.get(seg_start..) {
                        segments.push(CommentSegment {
                            text: rest,
                            col_start_1based: seg_start.saturating_add(1),
                            skip_backticks: false,
                        });
                    }
                    break;
                }
            }
            LineLexerState::HtmlBlockComment => {
                let Some(rest) = line.get(i..) else {
                    break;
                };
                if let Some(end_offset) = rest.find("-->") {
                    if let Some(seg) = rest.get(..end_offset) {
                        segments.push(CommentSegment {
                            text: seg,
                            col_start_1based: i.saturating_add(1),
                            skip_backticks: false,
                        });
                    }
                    i = i.saturating_add(end_offset).saturating_add(3);
                    *state = LineLexerState::Normal;
                } else {
                    segments.push(CommentSegment {
                        text: rest,
                        col_start_1based: i.saturating_add(1),
                        skip_backticks: false,
                    });
                    break;
                }
            }
            LineLexerState::Normal => match language {
                SourceLanguage::HtmlXml => {
                    let Some(rest) = line.get(i..) else {
                        break;
                    };
                    if let Some(start_offset) = rest.find("<!--") {
                        i = i.saturating_add(start_offset).saturating_add(4);
                        *state = LineLexerState::HtmlBlockComment;
                    } else {
                        break;
                    }
                }
                SourceLanguage::Rust => {
                    let Some(&byte) = bytes.get(i) else {
                        break;
                    };
                    if let Some((after_open, hashes)) = match_rust_raw_string_start(bytes, i) {
                        *state = LineLexerState::RustRawString { hashes };
                        i = after_open;
                        continue;
                    }
                    if byte == b'"' {
                        *state = LineLexerState::RustDoubleString;
                        i = i.saturating_add(1);
                        continue;
                    }
                    if byte == b'\'' {
                        i = skip_rust_char_literal_or_lifetime(line, i);
                        continue;
                    }
                    if byte == b'/' && bytes.get(i.saturating_add(1)) == Some(&b'/') {
                        let is_doc =
                            matches!(bytes.get(i.saturating_add(2)), Some(&b'/') | Some(&b'!'));
                        let start = i.saturating_add(2);
                        if let Some(rest) = line.get(start..) {
                            segments.push(CommentSegment {
                                text: rest,
                                col_start_1based: start.saturating_add(1),
                                skip_backticks: is_doc,
                            });
                        }
                        break;
                    }
                    if byte == b'/' && bytes.get(i.saturating_add(1)) == Some(&b'*') {
                        let is_doc = matches!(bytes.get(i.saturating_add(2)), Some(&b'!'))
                            || (bytes.get(i.saturating_add(2)) == Some(&b'*')
                                && !matches!(
                                    bytes.get(i.saturating_add(3)),
                                    Some(&b'/') | Some(&b'*')
                                ));
                        *state = LineLexerState::BlockComment {
                            depth: 1,
                            skip_backticks: is_doc,
                        };
                        i = i.saturating_add(2);
                        continue;
                    }
                    i = i.saturating_add(1);
                }
                SourceLanguage::JsTs => {
                    let Some(&byte) = bytes.get(i) else {
                        break;
                    };
                    if byte == b'`' {
                        *state = LineLexerState::JsTemplateLiteral;
                        i = i.saturating_add(1);
                        continue;
                    }
                    if byte == b'"' || byte == b'\'' {
                        i = skip_quoted_literal(bytes, i, byte, true);
                        continue;
                    }
                    if byte == b'/' && bytes.get(i.saturating_add(1)) == Some(&b'/') {
                        let start = i.saturating_add(2);
                        if let Some(rest) = line.get(start..) {
                            segments.push(CommentSegment {
                                text: rest,
                                col_start_1based: start.saturating_add(1),
                                skip_backticks: false,
                            });
                        }
                        break;
                    }
                    if byte == b'/' && bytes.get(i.saturating_add(1)) == Some(&b'*') {
                        *state = LineLexerState::BlockComment {
                            depth: 1,
                            skip_backticks: false,
                        };
                        i = i.saturating_add(2);
                        continue;
                    }
                    i = i.saturating_add(1);
                }
                SourceLanguage::Python => {
                    let Some(&byte) = bytes.get(i) else {
                        break;
                    };
                    if (byte == b'"' || byte == b'\'')
                        && bytes.get(i.saturating_add(1)) == Some(&byte)
                        && bytes.get(i.saturating_add(2)) == Some(&byte)
                    {
                        *state = LineLexerState::PythonTripleString { quote: byte };
                        i = i.saturating_add(3);
                        continue;
                    }
                    if byte == b'"' || byte == b'\'' {
                        i = skip_quoted_literal(bytes, i, byte, true);
                        continue;
                    }
                    if byte == b'#' {
                        let start = i.saturating_add(1);
                        if let Some(rest) = line.get(start..) {
                            segments.push(CommentSegment {
                                text: rest,
                                col_start_1based: start.saturating_add(1),
                                skip_backticks: false,
                            });
                        }
                        break;
                    }
                    i = i.saturating_add(1);
                }
                SourceLanguage::CStyle => {
                    let Some(&byte) = bytes.get(i) else {
                        break;
                    };
                    if byte == b'`' {
                        *state = LineLexerState::RawBacktickString;
                        i = i.saturating_add(1);
                        continue;
                    }
                    if byte == b'"' || byte == b'\'' {
                        i = skip_quoted_literal(bytes, i, byte, true);
                        continue;
                    }
                    if byte == b'/' && bytes.get(i.saturating_add(1)) == Some(&b'/') {
                        let start = i.saturating_add(2);
                        if let Some(rest) = line.get(start..) {
                            segments.push(CommentSegment {
                                text: rest,
                                col_start_1based: start.saturating_add(1),
                                skip_backticks: false,
                            });
                        }
                        break;
                    }
                    if byte == b'/' && bytes.get(i.saturating_add(1)) == Some(&b'*') {
                        *state = LineLexerState::BlockComment {
                            depth: 1,
                            skip_backticks: false,
                        };
                        i = i.saturating_add(2);
                        continue;
                    }
                    i = i.saturating_add(1);
                }
                SourceLanguage::Yaml | SourceLanguage::HashConfig => {
                    let Some(&byte) = bytes.get(i) else {
                        break;
                    };
                    if byte == b'"' {
                        i = skip_closed_single_line_quote(bytes, i, b'"', true);
                        continue;
                    }
                    if byte == b'\'' {
                        if is_apostrophe_or_prime(bytes, i) {
                            i = i.saturating_add(1);
                        } else {
                            let allow_escape = language == SourceLanguage::HashConfig;
                            i = skip_closed_single_line_quote(bytes, i, b'\'', allow_escape);
                        }
                        continue;
                    }
                    if byte == b'#' {
                        let start = i.saturating_add(1);
                        if let Some(rest) = line.get(start..) {
                            segments.push(CommentSegment {
                                text: rest,
                                col_start_1based: start.saturating_add(1),
                                skip_backticks: false,
                            });
                        }
                        break;
                    }
                    i = i.saturating_add(1);
                }
                SourceLanguage::DashComment => {
                    let Some(&byte) = bytes.get(i) else {
                        break;
                    };
                    if byte == b'"' {
                        i = skip_closed_single_line_quote(bytes, i, b'"', true);
                        continue;
                    }
                    if byte == b'\'' {
                        if is_apostrophe_or_prime(bytes, i) {
                            i = i.saturating_add(1);
                        } else {
                            i = skip_closed_single_line_quote(bytes, i, b'\'', true);
                        }
                        continue;
                    }
                    if byte == b'/' && bytes.get(i.saturating_add(1)) == Some(&b'*') {
                        *state = LineLexerState::BlockComment {
                            depth: 1,
                            skip_backticks: false,
                        };
                        i = i.saturating_add(2);
                        continue;
                    }
                    if byte == b'{' && bytes.get(i.saturating_add(1)) == Some(&b'-') {
                        *state = LineLexerState::HaskellBlockComment { depth: 1 };
                        i = i.saturating_add(2);
                        continue;
                    }
                    if byte == b'-'
                        && bytes.get(i.saturating_add(1)) == Some(&b'-')
                        && matches!(
                            bytes.get(i.saturating_add(2)),
                            None | Some(&b' ') | Some(&b'\t') | Some(&b'-')
                        )
                    {
                        let start = i.saturating_add(2);
                        if let Some(rest) = line.get(start..) {
                            segments.push(CommentSegment {
                                text: rest,
                                col_start_1based: start.saturating_add(1),
                                skip_backticks: false,
                            });
                        }
                        break;
                    }
                    i = i.saturating_add(1);
                }
                SourceLanguage::Generic | SourceLanguage::Markdown => {
                    let Some(&byte) = bytes.get(i) else {
                        break;
                    };
                    if byte == b'"' {
                        i = skip_closed_single_line_quote(bytes, i, b'"', true);
                        continue;
                    }
                    if byte == b'`' {
                        i = skip_closed_single_line_quote(bytes, i, b'`', false);
                        continue;
                    }
                    if byte == b'\'' {
                        if is_apostrophe_or_prime(bytes, i) {
                            i = i.saturating_add(1);
                        } else {
                            i = skip_closed_single_line_quote(bytes, i, b'\'', true);
                        }
                        continue;
                    }
                    if byte == b'/' && bytes.get(i.saturating_add(1)) == Some(&b'/') {
                        let start = i.saturating_add(2);
                        if let Some(rest) = line.get(start..) {
                            segments.push(CommentSegment {
                                text: rest,
                                col_start_1based: start.saturating_add(1),
                                skip_backticks: false,
                            });
                        }
                        break;
                    }
                    if byte == b'/' && bytes.get(i.saturating_add(1)) == Some(&b'*') {
                        *state = LineLexerState::BlockComment {
                            depth: 1,
                            skip_backticks: false,
                        };
                        i = i.saturating_add(2);
                        continue;
                    }
                    if bytes.get(i..i.saturating_add(4)) == Some(b"<!--") {
                        *state = LineLexerState::HtmlBlockComment;
                        i = i.saturating_add(4);
                        continue;
                    }
                    if byte == b'-'
                        && bytes.get(i.saturating_add(1)) == Some(&b'-')
                        && matches!(
                            bytes.get(i.saturating_add(2)),
                            None | Some(&b' ') | Some(&b'\t') | Some(&b'-')
                        )
                    {
                        let start = i.saturating_add(2);
                        if let Some(rest) = line.get(start..) {
                            segments.push(CommentSegment {
                                text: rest,
                                col_start_1based: start.saturating_add(1),
                                skip_backticks: false,
                            });
                        }
                        break;
                    }
                    if byte == b'#' {
                        let start = i.saturating_add(1);
                        if let Some(rest) = line.get(start..) {
                            segments.push(CommentSegment {
                                text: rest,
                                col_start_1based: start.saturating_add(1),
                                skip_backticks: false,
                            });
                        }
                        break;
                    }
                    i = i.saturating_add(1);
                }
            },
        }
    }

    segments
}

fn is_apostrophe_or_prime(bytes: &[u8], i: usize) -> bool {
    i.checked_sub(1)
        .and_then(|idx| bytes.get(idx))
        .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
}

fn match_rust_raw_string_start(bytes: &[u8], i: usize) -> Option<(usize, usize)> {
    let prev_is_ident = i
        .checked_sub(1)
        .and_then(|idx| bytes.get(idx))
        .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_');
    if prev_is_ident {
        return None;
    }
    let r_pos = match bytes.get(i) {
        Some(&b'r') => i,
        Some(&b'b') | Some(&b'c') if bytes.get(i.saturating_add(1)) == Some(&b'r') => {
            i.saturating_add(1)
        }
        _ => return None,
    };
    let mut cursor = r_pos.saturating_add(1);
    let mut hashes = 0usize;
    while bytes.get(cursor) == Some(&b'#') {
        hashes = hashes.saturating_add(1);
        cursor = cursor.saturating_add(1);
    }
    if bytes.get(cursor) == Some(&b'"') {
        Some((cursor.saturating_add(1), hashes))
    } else {
        None
    }
}

fn find_rust_raw_string_end(bytes: &[u8], start: usize, hashes: usize) -> Option<usize> {
    let mut i = start;
    while i < bytes.len() {
        if bytes.get(i) == Some(&b'"') {
            let mut matched = 0usize;
            while matched < hashes
                && bytes.get(i.saturating_add(1).saturating_add(matched)) == Some(&b'#')
            {
                matched = matched.saturating_add(1);
            }
            if matched == hashes {
                return Some(i.saturating_add(1).saturating_add(hashes));
            }
        }
        i = i.saturating_add(1);
    }
    None
}

fn skip_quoted_literal(
    bytes: &[u8],
    start: usize,
    quote: u8,
    allow_backslash_escape: bool,
) -> usize {
    let mut i = start.saturating_add(1);
    while i < bytes.len() {
        let Some(&byte) = bytes.get(i) else {
            break;
        };
        if allow_backslash_escape && byte == b'\\' {
            i = i.saturating_add(2);
            continue;
        }
        if byte == quote {
            return i.saturating_add(1);
        }
        i = i.saturating_add(1);
    }
    bytes.len()
}

/// Skips a single-line quoted literal only when a matching closing quote
/// appears on the same line; otherwise treats the opening quote as prose text
/// (e.g. an English apostrophe) so trailing comments are never swallowed.
fn skip_closed_single_line_quote(
    bytes: &[u8],
    start: usize,
    quote: u8,
    allow_backslash_escape: bool,
) -> usize {
    let mut i = start.saturating_add(1);
    while i < bytes.len() {
        let Some(&byte) = bytes.get(i) else {
            break;
        };
        if allow_backslash_escape && byte == b'\\' {
            i = i.saturating_add(2);
            continue;
        }
        if byte == quote {
            // In YAML single-quoted strings, `''` escapes a literal single quote.
            if !allow_backslash_escape
                && quote == b'\''
                && bytes.get(i.saturating_add(1)) == Some(&b'\'')
            {
                i = i.saturating_add(2);
                continue;
            }
            return i.saturating_add(1);
        }
        i = i.saturating_add(1);
    }
    start.saturating_add(1)
}

fn skip_rust_char_literal_or_lifetime(line: &str, start: usize) -> usize {
    let bytes = line.as_bytes();
    let next = start.saturating_add(1);
    if bytes.get(next) == Some(&b'\\') {
        // Escaped char literal like `'\''`, `'\\'`, `'\n'`, `'\x7f'`, `'\u{1f600}'`.
        let mut cursor = next.saturating_add(2);
        while cursor < bytes.len() && cursor <= start.saturating_add(14) {
            if bytes.get(cursor) == Some(&b'\'') {
                return cursor.saturating_add(1);
            }
            cursor = cursor.saturating_add(1);
        }
        return start.saturating_add(1);
    }
    // Single-character literal `'x'`: exactly one UTF-8 scalar followed by `'`.
    if let Some(ch) = line.get(next..).and_then(|rest| rest.chars().next()) {
        if ch != '\'' && ch != '\n' && ch != '\r' {
            let close = next.saturating_add(ch.len_utf8());
            if bytes.get(close) == Some(&b'\'') {
                return close.saturating_add(1);
            }
        }
    }
    // Lifetime such as `'a` or `'static`: advance past the leading `'`.
    start.saturating_add(1)
}

fn extract_citations_from_comment(
    path: &str,
    line_number: usize,
    segment: &str,
    col_start_1based: usize,
    skip_backticks: bool,
    citations: &mut Vec<SourceDecisionCitation>,
    malformed: &mut Vec<MalformedSourceCitation>,
) {
    let bytes = segment.as_bytes();
    let marker = SOURCE_CITATION_MARKER.as_bytes();
    let mut cursor = 0usize;
    let mut in_backticks = false;

    while cursor < bytes.len() {
        if skip_backticks && bytes.get(cursor) == Some(&b'`') {
            in_backticks = !in_backticks;
            cursor = cursor.saturating_add(1);
            continue;
        }
        if in_backticks {
            cursor = cursor.saturating_add(1);
            continue;
        }
        if bytes.get(cursor..cursor.saturating_add(marker.len())) != Some(marker) {
            cursor = cursor.saturating_add(1);
            continue;
        }
        let prev_is_ident = cursor
            .checked_sub(1)
            .and_then(|idx| bytes.get(idx))
            .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_');
        let after_marker = cursor.saturating_add(marker.len());
        let next_is_ident = bytes
            .get(after_marker)
            .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_');
        if prev_is_ident || next_is_ident {
            cursor = after_marker;
            continue;
        }

        let column = col_start_1based.saturating_add(cursor);
        let Some(rest) = segment.get(after_marker..) else {
            malformed.push(MalformedSourceCitation {
                path: path.to_string(),
                line: line_number,
                column,
                reason: "expected '(' immediately after MARS_DECISION_REF".to_string(),
            });
            break;
        };

        let Some(after_open) = rest.strip_prefix('(') else {
            malformed.push(MalformedSourceCitation {
                path: path.to_string(),
                line: line_number,
                column,
                reason: "expected '(' immediately after MARS_DECISION_REF".to_string(),
            });
            cursor = after_marker;
            continue;
        };

        let Some(close_offset) = after_open.find(')') else {
            malformed.push(MalformedSourceCitation {
                path: path.to_string(),
                line: line_number,
                column,
                reason: "unclosed '(' in MARS_DECISION_REF citation".to_string(),
            });
            cursor = after_marker.saturating_add(1);
            continue;
        };

        let inner = after_open.get(..close_offset).unwrap_or("");
        cursor = after_marker
            .saturating_add(1)
            .saturating_add(close_offset)
            .saturating_add(1);

        if inner.contains('(') {
            malformed.push(MalformedSourceCitation {
                path: path.to_string(),
                line: line_number,
                column,
                reason: "nested '(' is not allowed inside MARS_DECISION_REF(...)".to_string(),
            });
            continue;
        }

        let Some((raw_key, raw_resolution)) = inner.split_once('=') else {
            malformed.push(MalformedSourceCitation {
                path: path.to_string(),
                line: line_number,
                column,
                reason: "citation must have the form MARS_DECISION_REF(question_key=resolution)"
                    .to_string(),
            });
            continue;
        };

        if raw_key.is_empty() {
            malformed.push(MalformedSourceCitation {
                path: path.to_string(),
                line: line_number,
                column,
                reason: "question_key cannot be empty".to_string(),
            });
            continue;
        }
        if raw_resolution.is_empty() {
            malformed.push(MalformedSourceCitation {
                path: path.to_string(),
                line: line_number,
                column,
                reason: "resolution cannot be empty".to_string(),
            });
            continue;
        }
        if raw_key != raw_key.trim() || raw_resolution != raw_resolution.trim() {
            malformed.push(MalformedSourceCitation {
                path: path.to_string(),
                line: line_number,
                column,
                reason: "question_key and resolution must not have leading or trailing whitespace"
                    .to_string(),
            });
            continue;
        }
        if raw_resolution.contains('=') {
            malformed.push(MalformedSourceCitation {
                path: path.to_string(),
                line: line_number,
                column,
                reason: "resolution must not contain '='".to_string(),
            });
            continue;
        }

        let question_key = match normalize_question_key(raw_key) {
            Ok(key) => key,
            Err(error) => {
                malformed.push(MalformedSourceCitation {
                    path: path.to_string(),
                    line: line_number,
                    column,
                    reason: format!("invalid question_key: {error}"),
                });
                continue;
            }
        };
        let resolution = match normalize_resolution(raw_resolution) {
            Ok(res) => res,
            Err(error) => {
                malformed.push(MalformedSourceCitation {
                    path: path.to_string(),
                    line: line_number,
                    column,
                    reason: format!("invalid resolution: {error}"),
                });
                continue;
            }
        };

        citations.push(SourceDecisionCitation {
            path: path.to_string(),
            line: line_number,
            column,
            question_key,
            resolution,
        });
    }
}

#[cfg(unix)]
type OpenedDirHandle = File;

#[cfg(not(unix))]
type OpenedDirHandle = PathBuf;

enum OpenedRelativeEntry {
    File(File),
    Directory(OpenedDirHandle),
}

#[derive(Debug)]
enum RelativeOpenError {
    NotFound,
    Symlink,
    NotDirectory,
    UnsupportedEntryType,
    InvalidComponent,
    Io,
}

enum NormalizedFilterPath {
    Active(PathBuf),
    Ignored(PathBuf),
}

fn is_ignored_dir_component(name: &str, is_root_component: bool) -> bool {
    ALWAYS_IGNORED_SOURCE_DIRS.contains(&name)
        || (is_root_component && ROOT_ONLY_IGNORED_SOURCE_DIRS.contains(&name))
}

#[cfg(unix)]
fn open_root_dir_no_follow(root: &Path) -> Result<OpenedDirHandle> {
    let c_root = CString::new(root.as_os_str().as_bytes()).map_err(|_| {
        DecisionRefError::SourceScanFailed {
            message: "repository scan root contains an invalid NUL byte".to_string(),
        }
    })?;
    // SAFETY: `c_root` is NUL-terminated and flags open an existing directory without following a leaf symlink.
    let fd = unsafe {
        libc::open(
            c_root.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        let message = if err.raw_os_error() == Some(libc::ELOOP)
            || err.raw_os_error() == Some(libc::ENOTDIR)
        {
            "repository scan root must be a real directory, not a symlink".to_string()
        } else {
            "repository scan root is not reachable".to_string()
        };
        return Err(DecisionRefError::SourceScanFailed { message });
    }
    // SAFETY: `fd` is a newly opened owned descriptor.
    let file = unsafe { File::from_raw_fd(fd) };
    let mut stat = unsafe { std::mem::zeroed::<libc::stat>() };
    // SAFETY: `file` is valid and `stat` is initialized.
    if unsafe { libc::fstat(file.as_raw_fd(), &mut stat) } != 0
        || (stat.st_mode & libc::S_IFMT) != libc::S_IFDIR
    {
        return Err(DecisionRefError::SourceScanFailed {
            message: "repository scan root must be a real directory, not a symlink".to_string(),
        });
    }
    Ok(file)
}

#[cfg(not(unix))]
fn open_root_dir_no_follow(root: &Path) -> Result<OpenedDirHandle> {
    let root_meta = fs::symlink_metadata(root).map_err(|_| DecisionRefError::SourceScanFailed {
        message: "repository scan root is not reachable".to_string(),
    })?;
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return Err(DecisionRefError::SourceScanFailed {
            message: "repository scan root must be a real directory, not a symlink".to_string(),
        });
    }
    Ok(root.to_path_buf())
}

#[cfg(unix)]
fn open_direct_child_entry_no_follow(
    parent_fd: RawFd,
    name: &OsStr,
) -> std::result::Result<OpenedRelativeEntry, RelativeOpenError> {
    let c_name = CString::new(name.as_bytes()).map_err(|_| RelativeOpenError::InvalidComponent)?;
    // SAFETY: `stat` is zero-initialized and `c_name` is a valid NUL-terminated component name.
    let mut stat = unsafe { std::mem::zeroed::<libc::stat>() };
    if unsafe {
        libc::fstatat(
            parent_fd,
            c_name.as_ptr(),
            &mut stat,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        let err = std::io::Error::last_os_error();
        return Err(classify_unix_open_error(err));
    }

    match stat.st_mode & libc::S_IFMT {
        libc::S_IFLNK => Err(RelativeOpenError::Symlink),
        libc::S_IFDIR => {
            // SAFETY: `parent_fd` is held; `c_name` is a single component; `O_NOFOLLOW | O_DIRECTORY` refuses symlinks and non-dirs.
            let fd = unsafe {
                libc::openat(
                    parent_fd,
                    c_name.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                return Err(classify_unix_open_error(std::io::Error::last_os_error()));
            }
            // SAFETY: `fd` is a newly opened owned descriptor.
            let dir = unsafe { File::from_raw_fd(fd) };
            let mut opened_stat = unsafe { std::mem::zeroed::<libc::stat>() };
            if unsafe { libc::fstat(dir.as_raw_fd(), &mut opened_stat) } != 0 {
                return Err(RelativeOpenError::Io);
            }
            if (opened_stat.st_mode & libc::S_IFMT) != libc::S_IFDIR
                || opened_stat.st_dev != stat.st_dev
                || opened_stat.st_ino != stat.st_ino
            {
                return Err(RelativeOpenError::UnsupportedEntryType);
            }
            Ok(OpenedRelativeEntry::Directory(dir))
        }
        libc::S_IFREG => {
            // SAFETY: `parent_fd` is held; `c_name` is a single component; `O_NOFOLLOW | O_NONBLOCK` refuses symlinks and FIFO hangs.
            let fd = unsafe {
                libc::openat(
                    parent_fd,
                    c_name.as_ptr(),
                    libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
                )
            };
            if fd < 0 {
                return Err(classify_unix_open_error(std::io::Error::last_os_error()));
            }
            // SAFETY: `fd` is a newly opened owned descriptor.
            let file = unsafe { File::from_raw_fd(fd) };
            let mut opened_stat = unsafe { std::mem::zeroed::<libc::stat>() };
            if unsafe { libc::fstat(file.as_raw_fd(), &mut opened_stat) } != 0 {
                return Err(RelativeOpenError::Io);
            }
            if (opened_stat.st_mode & libc::S_IFMT) != libc::S_IFREG
                || opened_stat.st_dev != stat.st_dev
                || opened_stat.st_ino != stat.st_ino
            {
                return Err(RelativeOpenError::UnsupportedEntryType);
            }
            Ok(OpenedRelativeEntry::File(file))
        }
        _ => Err(RelativeOpenError::UnsupportedEntryType),
    }
}

#[cfg(unix)]
fn classify_unix_open_error(error: std::io::Error) -> RelativeOpenError {
    match error.raw_os_error() {
        Some(libc::ENOENT) => RelativeOpenError::NotFound,
        Some(libc::ELOOP) => RelativeOpenError::Symlink,
        Some(libc::ENOTDIR) => RelativeOpenError::NotDirectory,
        _ => RelativeOpenError::Io,
    }
}

#[cfg(unix)]
fn open_relative_entry_no_follow(
    root_dir: &OpenedDirHandle,
    _root_path: &Path,
    rel_path: &Path,
) -> std::result::Result<OpenedRelativeEntry, RelativeOpenError> {
    let mut parts = Vec::new();
    for component in rel_path.components() {
        match component {
            Component::Normal(part) => parts.push(part),
            _ => return Err(RelativeOpenError::InvalidComponent),
        }
    }
    if parts.is_empty() {
        return Err(RelativeOpenError::InvalidComponent);
    }

    let mut current_dir: Option<File> = None;
    for (idx, part) in parts.iter().enumerate() {
        let parent_fd = current_dir
            .as_ref()
            .map_or(root_dir.as_raw_fd(), AsRawFd::as_raw_fd);
        let entry = open_direct_child_entry_no_follow(parent_fd, part)?;
        let is_final = idx.saturating_add(1) == parts.len();
        if is_final {
            return Ok(entry);
        }
        match entry {
            OpenedRelativeEntry::Directory(next_dir) => {
                current_dir = Some(next_dir);
            }
            OpenedRelativeEntry::File(_) => return Err(RelativeOpenError::NotDirectory),
        }
    }
    Err(RelativeOpenError::InvalidComponent)
}

#[cfg(not(unix))]
fn open_relative_entry_no_follow(
    _root_dir: &OpenedDirHandle,
    root_path: &Path,
    rel_path: &Path,
) -> std::result::Result<OpenedRelativeEntry, RelativeOpenError> {
    let mut current = root_path.to_path_buf();
    let mut parts = Vec::new();
    for component in rel_path.components() {
        match component {
            Component::Normal(part) => parts.push(part),
            _ => return Err(RelativeOpenError::InvalidComponent),
        }
    }
    if parts.is_empty() {
        return Err(RelativeOpenError::InvalidComponent);
    }
    for (idx, part) in parts.iter().enumerate() {
        current.push(part);
        let meta = match fs::symlink_metadata(&current) {
            Ok(meta) => meta,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(RelativeOpenError::NotFound);
            }
            Err(_) => return Err(RelativeOpenError::Io),
        };
        if meta.file_type().is_symlink() {
            return Err(RelativeOpenError::Symlink);
        }
        let is_final = idx.saturating_add(1) == parts.len();
        if !is_final {
            if !meta.is_dir() {
                return Err(RelativeOpenError::NotDirectory);
            }
            continue;
        }
        if meta.is_dir() {
            return Ok(OpenedRelativeEntry::Directory(current));
        }
        if meta.is_file() {
            let file = File::open(&current).map_err(|_| RelativeOpenError::Io)?;
            let opened_meta = file.metadata().map_err(|_| RelativeOpenError::Io)?;
            if !opened_meta.is_file() {
                return Err(RelativeOpenError::UnsupportedEntryType);
            }
            return Ok(OpenedRelativeEntry::File(file));
        }
        return Err(RelativeOpenError::UnsupportedEntryType);
    }
    Err(RelativeOpenError::InvalidComponent)
}

#[cfg(unix)]
struct OwnedDirStream(*mut libc::DIR);

#[cfg(unix)]
impl Drop for OwnedDirStream {
    fn drop(&mut self) {
        // SAFETY: stream was opened by `fdopendir` and is closed once on drop.
        unsafe { libc::closedir(self.0) };
    }
}

#[cfg(target_os = "linux")]
fn clear_scan_errno() -> std::io::Result<()> {
    // SAFETY: `__errno_location` returns the calling thread's errno slot.
    unsafe { *libc::__errno_location() = 0 };
    Ok(())
}

#[cfg(target_os = "macos")]
fn clear_scan_errno() -> std::io::Result<()> {
    // SAFETY: `__error` returns the calling thread's errno slot.
    unsafe { *libc::__error() = 0 };
    Ok(())
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
fn clear_scan_errno() -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "directory iteration errno reset is unsupported on this platform",
    ))
}

#[cfg(unix)]
fn list_dir_entry_names_no_follow(dir: &OpenedDirHandle) -> std::io::Result<Vec<OsString>> {
    // SAFETY: `dir` is held and `c"."` is NUL-terminated.
    let stream_fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            c".".as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if stream_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `fdopendir` takes ownership of `stream_fd` on success.
    let raw_stream = unsafe { libc::fdopendir(stream_fd) };
    if raw_stream.is_null() {
        let err = std::io::Error::last_os_error();
        // SAFETY: `fdopendir` failed, so we still own `stream_fd`.
        unsafe { libc::close(stream_fd) };
        return Err(err);
    }
    let stream = OwnedDirStream(raw_stream);
    let mut entries = Vec::new();
    loop {
        clear_scan_errno()?;
        // SAFETY: `stream.0` remains open until `stream` drops.
        let raw = unsafe { libc::readdir(stream.0) };
        if raw.is_null() {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error().unwrap_or(0) != 0 {
                return Err(err);
            }
            break;
        }
        // SAFETY: `d_name` is a NUL-terminated C string inside the returned dirent.
        let name = unsafe { std::ffi::CStr::from_ptr((*raw).d_name.as_ptr()) };
        let name_bytes = name.to_bytes();
        if name_bytes == b"." || name_bytes == b".." {
            continue;
        }
        entries.push(OsString::from_vec(name_bytes.to_vec()));
    }
    entries.sort();
    Ok(entries)
}

#[cfg(not(unix))]
fn list_dir_entry_names_no_follow(dir: &OpenedDirHandle) -> std::io::Result<Vec<OsString>> {
    let mut entries = Vec::new();
    for entry_result in fs::read_dir(dir)? {
        let entry = entry_result?;
        entries.push(entry.file_name());
    }
    entries.sort();
    Ok(entries)
}

fn walk_source_directory_no_follow(
    dir: &OpenedDirHandle,
    _root_path: &Path,
    rel_dir: &Path,
    depth: usize,
    visited_files: &mut BTreeSet<String>,
    report: &mut SourceCitationScanReport,
) -> Result<()> {
    if depth > MAX_SOURCE_SCAN_DEPTH {
        return Err(DecisionRefError::ScanBoundExceeded {
            bound: "directory depth",
            limit: MAX_SOURCE_SCAN_DEPTH as u64,
        });
    }
    let entries =
        list_dir_entry_names_no_follow(dir).map_err(|_| DecisionRefError::SourceScanFailed {
            message: format!(
                "failed to read repository directory '{}'",
                format_repo_rel_path(rel_dir)
            ),
        })?;

    for name in entries {
        if let Some(name_str) = name.to_str() {
            if is_ignored_dir_component(name_str, depth == 0) {
                report.summary.skipped_ignored_entries =
                    report.summary.skipped_ignored_entries.saturating_add(1);
                continue;
            }
        }
        let child_rel = if rel_dir.as_os_str().is_empty() {
            PathBuf::from(&name)
        } else {
            rel_dir.join(&name)
        };
        #[cfg(unix)]
        let opened = open_direct_child_entry_no_follow(dir.as_raw_fd(), &name);
        #[cfg(not(unix))]
        let opened = open_relative_entry_no_follow(dir, _root_path, &child_rel);

        match opened {
            Ok(OpenedRelativeEntry::Directory(child_dir)) => {
                walk_source_directory_no_follow(
                    &child_dir,
                    _root_path,
                    &child_rel,
                    depth.saturating_add(1),
                    visited_files,
                    report,
                )?;
            }
            Ok(OpenedRelativeEntry::File(child_file)) => {
                scan_opened_source_file(child_file, &child_rel, visited_files, report)?;
            }
            Err(RelativeOpenError::Symlink) => {
                report.summary.skipped_symlinks = report.summary.skipped_symlinks.saturating_add(1);
            }
            Err(RelativeOpenError::NotFound)
            | Err(RelativeOpenError::NotDirectory)
            | Err(RelativeOpenError::UnsupportedEntryType) => {}
            Err(RelativeOpenError::InvalidComponent) | Err(RelativeOpenError::Io) => {
                return Err(DecisionRefError::SourceScanFailed {
                    message: format!("failed to inspect '{}'", format_repo_rel_path(&child_rel)),
                });
            }
        }
    }
    Ok(())
}

enum BoundedLineRead {
    Eof,
    Line { bytes_consumed: usize },
    LineTooLong,
    BinaryNul,
}

fn read_bounded_line(
    reader: &mut BufReader<File>,
    line_buf: &mut Vec<u8>,
    max_line_bytes: usize,
) -> std::io::Result<BoundedLineRead> {
    line_buf.clear();
    let mut bytes_consumed = 0usize;
    loop {
        let chunk = reader.fill_buf()?;
        if chunk.is_empty() {
            if bytes_consumed == 0 {
                return Ok(BoundedLineRead::Eof);
            }
            if line_buf.last() == Some(&b'\r') {
                line_buf.pop();
            }
            if line_buf.len() > max_line_bytes {
                return Ok(BoundedLineRead::LineTooLong);
            }
            return Ok(BoundedLineRead::Line { bytes_consumed });
        }
        let nl_pos = chunk.iter().position(|byte| *byte == b'\n');
        let take_len = nl_pos.map_or(chunk.len(), |pos| pos.saturating_add(1));
        let Some(slice) = chunk.get(..take_len) else {
            return Ok(BoundedLineRead::Eof);
        };
        if slice.contains(&0) {
            reader.consume(take_len);
            return Ok(BoundedLineRead::BinaryNul);
        }
        let payload_len = match nl_pos {
            Some(pos) => pos,
            None => slice.len(),
        };
        if line_buf.len().saturating_add(payload_len) > max_line_bytes.saturating_add(1) {
            reader.consume(take_len);
            return Ok(BoundedLineRead::LineTooLong);
        }
        line_buf.extend_from_slice(&slice[..payload_len]);
        reader.consume(take_len);
        bytes_consumed = bytes_consumed.saturating_add(take_len);
        if nl_pos.is_some() {
            if line_buf.last() == Some(&b'\r') {
                line_buf.pop();
            }
            if line_buf.len() > max_line_bytes {
                return Ok(BoundedLineRead::LineTooLong);
            }
            return Ok(BoundedLineRead::Line { bytes_consumed });
        }
    }
}

fn scan_opened_source_file(
    file: File,
    rel_path: &Path,
    visited_files: &mut BTreeSet<String>,
    report: &mut SourceCitationScanReport,
) -> Result<()> {
    let normalized = format_repo_rel_path(rel_path);
    if !visited_files.insert(normalized.clone()) {
        return Ok(());
    }
    if report.summary.scanned_files >= MAX_SOURCE_CITATION_FILES {
        return Err(DecisionRefError::ScanBoundExceeded {
            bound: "scanned file count",
            limit: MAX_SOURCE_CITATION_FILES as u64,
        });
    }

    let mut reader = BufReader::with_capacity(8 * 1024, file);
    let initial = reader
        .fill_buf()
        .map_err(|_| DecisionRefError::SourceScanFailed {
            message: format!("failed to read repository-relative file '{normalized}'"),
        })?;
    if initial.is_empty() {
        report.summary.scanned_files = report.summary.scanned_files.saturating_add(1);
        return Ok(());
    }
    if initial.contains(&0) {
        report.summary.skipped_binary_files = report.summary.skipped_binary_files.saturating_add(1);
        return Ok(());
    }

    let mut lexer = FileCitationLexer::new(&normalized);
    let mut line_buf = Vec::with_capacity(1024);
    let mut file_bytes: u64 = 0;
    let mut line_number: usize = 0;
    let mut file_citations = Vec::new();
    let mut file_malformed = Vec::new();

    loop {
        let step = read_bounded_line(&mut reader, &mut line_buf, MAX_SOURCE_CITATION_LINE_BYTES)
            .map_err(|_| DecisionRefError::SourceScanFailed {
                message: format!("failed to read repository-relative file '{normalized}'"),
            })?;
        match step {
            BoundedLineRead::Eof => break,
            BoundedLineRead::BinaryNul => {
                report.summary.skipped_binary_files =
                    report.summary.skipped_binary_files.saturating_add(1);
                return Ok(());
            }
            BoundedLineRead::LineTooLong => {
                return Err(DecisionRefError::ScanBoundExceeded {
                    bound: "source line bytes",
                    limit: MAX_SOURCE_CITATION_LINE_BYTES as u64,
                });
            }
            BoundedLineRead::Line { bytes_consumed } => {
                file_bytes =
                    file_bytes.saturating_add(u64::try_from(bytes_consumed).unwrap_or(u64::MAX));
                if file_bytes > MAX_SOURCE_CITATION_FILE_BYTES {
                    return Err(DecisionRefError::ScanBoundExceeded {
                        bound: "source file bytes",
                        limit: MAX_SOURCE_CITATION_FILE_BYTES,
                    });
                }
                if report.summary.scanned_bytes.saturating_add(file_bytes)
                    > MAX_SOURCE_CITATION_TOTAL_BYTES
                {
                    return Err(DecisionRefError::ScanBoundExceeded {
                        bound: "scanned total bytes",
                        limit: MAX_SOURCE_CITATION_TOTAL_BYTES,
                    });
                }
                let Ok(line_str) = std::str::from_utf8(&line_buf) else {
                    report.summary.skipped_binary_files =
                        report.summary.skipped_binary_files.saturating_add(1);
                    return Ok(());
                };
                line_number = line_number.saturating_add(1);
                lexer.scan_line(
                    &normalized,
                    line_number,
                    line_str,
                    &mut file_citations,
                    &mut file_malformed,
                );
                let next_count = report
                    .citations
                    .len()
                    .saturating_add(report.malformed.len())
                    .saturating_add(file_citations.len())
                    .saturating_add(file_malformed.len());
                if next_count > MAX_SOURCE_CITATIONS {
                    return Err(DecisionRefError::ScanBoundExceeded {
                        bound: "citation count",
                        limit: MAX_SOURCE_CITATIONS as u64,
                    });
                }
            }
        }
    }

    report.summary.scanned_files = report.summary.scanned_files.saturating_add(1);
    report.summary.scanned_bytes = report.summary.scanned_bytes.saturating_add(file_bytes);
    report.citations.extend(file_citations);
    report.malformed.extend(file_malformed);
    Ok(())
}

fn normalize_scan_filter_path_checked(path: &Path) -> Result<NormalizedFilterPath> {
    if path.is_absolute() {
        return Err(DecisionRefError::InvalidScanPath {
            path: "<absolute-path-rejected>".to_string(),
        });
    }
    let mut normalized = PathBuf::new();
    let mut ignored = false;
    let mut component_idx = 0usize;
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(part) => {
                if let Some(part_str) = part.to_str() {
                    if is_ignored_dir_component(part_str, component_idx == 0) {
                        ignored = true;
                    }
                }
                normalized.push(part);
                component_idx = component_idx.saturating_add(1);
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(DecisionRefError::InvalidScanPath {
                    path: "<non-repo-relative-path-rejected>".to_string(),
                });
            }
        }
    }
    if ignored {
        Ok(NormalizedFilterPath::Ignored(normalized))
    } else {
        Ok(NormalizedFilterPath::Active(normalized))
    }
}

fn normalize_tracked_index_path(path: &Path) -> Result<Option<PathBuf>> {
    if path.is_absolute() {
        return Err(DecisionRefError::InvalidScanPath {
            path: "<absolute-path-rejected>".to_string(),
        });
    }
    let mut normalized = PathBuf::new();
    let mut component_idx = 0usize;
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(part) => {
                if component_idx == 0 {
                    if let Some(part_str) = part.to_str() {
                        if TRACKED_INTERNAL_IGNORED_DIRS.contains(&part_str) {
                            return Ok(None);
                        }
                    }
                }
                normalized.push(part);
                component_idx = component_idx.saturating_add(1);
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(DecisionRefError::InvalidScanPath {
                    path: "<non-repo-relative-path-rejected>".to_string(),
                });
            }
        }
    }
    Ok(Some(normalized))
}

fn format_repo_rel_path(path: &Path) -> String {
    path.components()
        .filter_map(|component| match component {
            Component::Normal(part) => Some(part.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decision_claim::DecisionScope;
    use git2::Repository;

    fn test_scope() -> DecisionScope {
        DecisionScope::new(
            ["api".to_string()],
            Vec::<String>::new(),
            ["transport".to_string()],
        )
        .expect("valid scope")
    }

    fn init_repo() -> (tempfile::TempDir, PathBuf) {
        let temp = tempfile::tempdir().expect("temp dir");
        Repository::init(temp.path()).expect("git init");
        let path = temp.path().to_path_buf();
        (temp, path)
    }

    #[test]
    fn parser_extracts_valid_citations_across_languages() {
        let samples = [
            (
                "src/lib.rs",
                "let url = \"https://example.com\"; // MARS_DECISION_REF(api.transport=http_v2)\n/* MARS_DECISION_REF(auth.mode=mtls_strict) */\n",
                vec![
                    ("api.transport", "http_v2", 1usize),
                    ("auth.mode", "mtls_strict", 2usize),
                ],
            ),
            (
                "scripts/worker.py",
                "endpoint = 'https://example.com'  # MARS_DECISION_REF(api.transport=http_v2)\n",
                vec![("api.transport", "http_v2", 1usize)],
            ),
            (
                "web/client.ts",
                "const mode = `// MARS_DECISION_REF(ignored=in_template)`;\n// MARS_DECISION_REF(ui.router=hash_v1)\n",
                vec![("ui.router", "hash_v1", 2usize)],
            ),
            (
                "cmd/server.go",
                "// MARS_DECISION_REF(rpc.codec=protobuf_v3)\nfunc main() {}\n",
                vec![("rpc.codec", "protobuf_v3", 1usize)],
            ),
            (
                "deploy/config.yaml",
                "transport: http # MARS_DECISION_REF(api.transport=Use HTTP)\n",
                vec![("api.transport", "Use HTTP", 1usize)],
            ),
            (
                "scripts/deploy.sh",
                "#!/usr/bin/env bash\n# MARS_DECISION_REF(deploy.channel=canary_v2)\n",
                vec![("deploy.channel", "canary_v2", 2usize)],
            ),
        ];

        for (path, content, expected) in samples {
            let (citations, malformed) = parse_source_decision_citations_in_str(path, content);
            assert!(
                malformed.is_empty(),
                "expected no malformed citations for {path}, got {malformed:?}"
            );
            let actual: Vec<(&str, &str, usize)> = citations
                .iter()
                .map(|c| (c.question_key.as_str(), c.resolution.as_str(), c.line))
                .collect();
            assert_eq!(actual, expected, "mismatch for {path}");
        }
    }

    #[test]
    fn parser_rejects_malformed_citations_fail_closed() {
        let bad_lines = [
            "// MARS_DECISION_REF(api.transport)",
            "// MARS_DECISION_REF(api.transport=)",
            "// MARS_DECISION_REF(=http_v2)",
            "// MARS_DECISION_REF(api.transport=http_v2",
            "// MARS_DECISION_REF(api bad=http_v2)",
            "// MARS_DECISION_REF( api.transport=http_v2 )",
            "// MARS_DECISION_REF(api.transport=a=b)",
            "// MARS_DECISION_REF (api.transport=http_v2)",
            "// MARS_DECISION_REF",
            "// MARS_DECISION_REF(api.transport=http(v2))",
        ];

        for line in bad_lines {
            let (citations, malformed) = parse_source_decision_citations_in_str("src/bad.rs", line);
            assert!(
                citations.is_empty(),
                "malformed line '{line}' must not parse as valid citation"
            );
            assert_eq!(
                malformed.len(),
                1,
                "malformed line '{line}' must fail closed with exactly one error"
            );
        }
    }

    #[test]
    fn parser_ignores_rust_string_literals_and_markdown_fenced_examples() {
        let rust_code = concat!(
            "/// Parses `MARS_DECISION_REF(question_key=resolution)` syntax.\n",
            "const EX: &str = \"// MARS_DECISION_REF(not_a_citation)\";\n",
            "const RAW: &str = r#\"\n// MARS_DECISION_REF(also_not_a_citation)\n\"#;\n",
        );
        let (citations, malformed) = parse_source_decision_citations_in_str("src/a.rs", rust_code);
        assert!(citations.is_empty());
        assert!(malformed.is_empty());

        let md = concat!(
            "# Docs\n",
            "Use `MARS_DECISION_REF(question_key=resolution)` in comments:\n",
            "```rust\n",
            "// MARS_DECISION_REF(example.key=v1)\n",
            "```\n",
            "<!-- MARS_DECISION_REF(doc.contract=active_v2) -->\n",
        );
        let (md_citations, md_malformed) =
            parse_source_decision_citations_in_str("docs/guide.md", md);
        assert!(md_malformed.is_empty());
        assert_eq!(md_citations.len(), 1);
        assert_eq!(md_citations[0].question_key, "doc.contract");
        assert_eq!(md_citations[0].resolution, "active_v2");
    }

    #[test]
    fn parser_tracks_multiline_strings_nested_comments_and_apostrophes() {
        // 1. Rust multi-line normal string: citation inside ignored, trailing comment after close IS parsed.
        let rust_multiline = concat!(
            "let msg = \"line 1\n",
            "// MARS_DECISION_REF(ignored=inside_rust_multiline)\n",
            "end\"; // MARS_DECISION_REF(k=v)\n",
            "let escaped = \"quote \\\"\n",
            "// MARS_DECISION_REF(ignored=after_escaped_quote)\n",
            "done\"; // MARS_DECISION_REF(k2=v2)\n",
            "/* outer /* inner */ still comment MARS_DECISION_REF(nested=ok) */\n",
            "fn lifetimes<'a, 'b>(x: &'a str, y: &'b str) -> char { '\"' } // MARS_DECISION_REF(lt=ok)\n",
        );
        let (rust_citations, rust_malformed) =
            parse_source_decision_citations_in_str("src/multiline.rs", rust_multiline);
        assert!(rust_malformed.is_empty(), "{rust_malformed:?}");
        let rust_pairs: Vec<(&str, &str, usize)> = rust_citations
            .iter()
            .map(|c| (c.question_key.as_str(), c.resolution.as_str(), c.line))
            .collect();
        assert_eq!(
            rust_pairs,
            vec![
                ("k", "v", 3),
                ("k2", "v2", 6),
                ("nested", "ok", 7),
                ("lt", "ok", 8),
            ]
        );

        // 2. Python triple-quoted strings (""" and '''): citations inside ignored, trailing comment parsed.
        let py_multiline = concat!(
            "doc = \"\"\"\n",
            "# MARS_DECISION_REF(ignored=in_triple_double)\n",
            "\"\"\"  # MARS_DECISION_REF(py.double=ok)\n",
            "doc2 = '''\n",
            "# MARS_DECISION_REF(ignored=in_triple_single)\n",
            "'''  # MARS_DECISION_REF(py.single=ok)\n",
        );
        let (py_citations, py_malformed) =
            parse_source_decision_citations_in_str("scripts/app.py", py_multiline);
        assert!(py_malformed.is_empty(), "{py_malformed:?}");
        let py_pairs: Vec<(&str, &str, usize)> = py_citations
            .iter()
            .map(|c| (c.question_key.as_str(), c.resolution.as_str(), c.line))
            .collect();
        assert_eq!(
            py_pairs,
            vec![("py.double", "ok", 3), ("py.single", "ok", 6)]
        );

        // 3. JS/TS multi-line template literals: citations inside ignored, trailing comment parsed.
        let ts_multiline = concat!(
            "const tmpl = `line 1\n",
            "// MARS_DECISION_REF(ignored=in_js_template)\n",
            "end`; // MARS_DECISION_REF(ts.template=ok)\n",
        );
        let (ts_citations, ts_malformed) =
            parse_source_decision_citations_in_str("web/app.ts", ts_multiline);
        assert!(ts_malformed.is_empty(), "{ts_malformed:?}");
        assert_eq!(ts_citations.len(), 1);
        assert_eq!(ts_citations[0].question_key, "ts.template");
        assert_eq!(ts_citations[0].resolution, "ok");
        assert_eq!(ts_citations[0].line, 3);

        // 4. YAML / HTML / Haskell apostrophes do NOT swallow trailing citations.
        let yaml = concat!(
            "msg: don't  # MARS_DECISION_REF(k=old)\n",
            "note: it's fine # MARS_DECISION_REF(k2=v2)\n",
            "quoted: 'keep # MARS_DECISION_REF(ignored=in_yaml_str)' # MARS_DECISION_REF(k3=v3)\n",
        );
        let (yaml_citations, yaml_malformed) =
            parse_source_decision_citations_in_str("deploy/config.yaml", yaml);
        assert!(yaml_malformed.is_empty(), "{yaml_malformed:?}");
        let yaml_pairs: Vec<(&str, &str, usize)> = yaml_citations
            .iter()
            .map(|c| (c.question_key.as_str(), c.resolution.as_str(), c.line))
            .collect();
        assert_eq!(
            yaml_pairs,
            vec![("k", "old", 1), ("k2", "v2", 2), ("k3", "v3", 3)]
        );

        let html = "<p>It's working and don't break</p> <!-- MARS_DECISION_REF(html.ok=v1) -->\n";
        let (html_citations, html_malformed) =
            parse_source_decision_citations_in_str("web/index.html", html);
        assert!(html_malformed.is_empty(), "{html_malformed:?}");
        assert_eq!(html_citations.len(), 1);
        assert_eq!(html_citations[0].question_key, "html.ok");
        assert_eq!(html_citations[0].resolution, "v1");

        let haskell = "let x' = don't -- MARS_DECISION_REF(hs.ok=v1)\n";
        let (hs_citations, hs_malformed) =
            parse_source_decision_citations_in_str("src/Main.hs", haskell);
        assert!(hs_malformed.is_empty(), "{hs_malformed:?}");
        assert_eq!(hs_citations.len(), 1);
        assert_eq!(hs_citations[0].question_key, "hs.ok");
        assert_eq!(hs_citations[0].resolution, "v1");
    }

    #[cfg(unix)]
    #[test]
    fn scanner_ignores_symlinks_binary_and_root_ignored_dirs_but_scans_nested_target() {
        use std::os::unix::fs::symlink;

        let (_temp, repo) = init_repo();
        let outside = tempfile::tempdir().expect("outside dir");
        let secret_file = outside.path().join("outside.rs");
        fs::write(&secret_file, "// MARS_DECISION_REF(secret.key=leaked)\n").expect("write secret");

        fs::create_dir_all(repo.join("src/target")).expect("mkdir src/target");
        fs::write(
            repo.join("src/good.rs"),
            "// MARS_DECISION_REF(api.transport=http_v2)\n",
        )
        .expect("write good");
        fs::write(
            repo.join("src/target/nested.rs"),
            "// MARS_DECISION_REF(nested.target=scanned)\n",
        )
        .expect("write nested target");
        symlink(&secret_file, repo.join("src/link.rs")).expect("symlink file");
        symlink(outside.path(), repo.join("src/link_dir")).expect("symlink dir");

        // Binary file containing NUL byte
        fs::write(
            repo.join("src/blob.bin"),
            b"\x00\x01// MARS_DECISION_REF(bin.key=bad)\n",
        )
        .expect("write binary");

        // Root-level ignored directories
        for dir in [".maco", ".agents", "target", "venv", ".cache"] {
            fs::create_dir_all(repo.join(dir)).expect("mkdir ignored");
            fs::write(
                repo.join(dir).join("ignored.rs"),
                "// MARS_DECISION_REF(ignored.key=nope)\n",
            )
            .expect("write ignored");
        }

        let scan = scan_source_decision_citations(&repo, None).expect("scan repo");
        assert!(scan.malformed.is_empty());
        let found: Vec<(&str, &str)> = scan
            .citations
            .iter()
            .map(|c| (c.path.as_str(), c.question_key.as_str()))
            .collect();
        assert_eq!(
            found,
            vec![
                ("src/good.rs", "api.transport"),
                ("src/target/nested.rs", "nested.target"),
            ]
        );
        assert_eq!(scan.summary.skipped_symlinks, 2);
        assert_eq!(scan.summary.skipped_binary_files, 1);
        assert!(scan.summary.skipped_ignored_entries >= 5);

        // Strict --paths must reject missing paths, root-ignored paths, and symlink parents.
        assert!(matches!(
            scan_source_decision_citations(&repo, Some(&[PathBuf::from("nonexistent.rs")])),
            Err(DecisionRefError::InvalidScanPath { .. })
        ));
        assert!(matches!(
            scan_source_decision_citations(&repo, Some(&[PathBuf::from("target/ignored.rs")])),
            Err(DecisionRefError::InvalidScanPath { .. })
        ));
        assert!(matches!(
            scan_source_decision_citations(
                &repo,
                Some(&[PathBuf::from("src/link_dir/outside.rs")])
            ),
            Err(DecisionRefError::InvalidScanPath { .. })
        ));
        assert!(matches!(
            scan_source_decision_citations(&repo, Some(&[PathBuf::from("src/link.rs")])),
            Err(DecisionRefError::InvalidScanPath { .. })
        ));
        // Strict --paths allows legitimate nested src/target/nested.rs.
        let nested_scan =
            scan_source_decision_citations(&repo, Some(&[PathBuf::from("src/target/nested.rs")]))
                .expect("nested src/target path must be accepted");
        assert_eq!(nested_scan.citations.len(), 1);
        assert_eq!(nested_scan.citations[0].question_key, "nested.target");

        // Post-work AllowDeleted policy skips deleted paths and symlinks without following them.
        let diff_scan = scan_source_decision_citations_with_policy(
            &repo,
            Some(&[
                PathBuf::from("deleted_in_diff.rs"),
                PathBuf::from("src/link_dir/outside.rs"),
                PathBuf::from("src/good.rs"),
            ]),
            ScanFilterPolicy::AllowDeleted,
        )
        .expect("allow-deleted scan must succeed");
        assert_eq!(diff_scan.citations.len(), 1);
        assert_eq!(diff_scan.citations[0].path, "src/good.rs");
        assert_eq!(diff_scan.summary.skipped_symlinks, 1);
    }

    #[test]
    fn scanner_scans_multi_mib_source_files_and_fails_closed_on_bounds() {
        let (_temp, repo) = init_repo();
        fs::create_dir_all(repo.join("src")).expect("mkdir src");

        // > 1 MiB source file (1.5+ MiB) MUST be scanned, never silently skipped.
        let mut large_source = String::with_capacity(1_800_000);
        for idx in 0..45_000usize {
            large_source.push_str(&format!("pub const LINE_{idx}: usize = {idx};\n"));
        }
        large_source.push_str("// MARS_DECISION_REF(large.file=scanned_v1)\n");
        assert!(large_source.len() > 1_500_000);
        fs::write(repo.join("src/large.rs"), &large_source).expect("write large file");

        let scan = scan_source_decision_citations(&repo, None).expect("scan >1 MiB source file");
        assert!(scan.malformed.is_empty());
        assert_eq!(scan.citations.len(), 1);
        assert_eq!(scan.citations[0].path, "src/large.rs");
        assert_eq!(scan.citations[0].question_key, "large.file");
        assert_eq!(scan.citations[0].resolution, "scanned_v1");

        // A text line exceeding MAX_SOURCE_CITATION_LINE_BYTES fails closed.
        let long_line = "a".repeat(MAX_SOURCE_CITATION_LINE_BYTES + 128);
        fs::write(repo.join("src/long_line.rs"), long_line).expect("write long line");
        assert!(matches!(
            scan_source_decision_citations(&repo, Some(&[PathBuf::from("src/long_line.rs")])),
            Err(DecisionRefError::ScanBoundExceeded {
                bound: "source line bytes",
                ..
            })
        ));
        fs::remove_file(repo.join("src/long_line.rs")).expect("cleanup long_line");

        // A text source file exceeding MAX_SOURCE_CITATION_FILE_BYTES fails closed (not skipped).
        let line_chunk = "pub const PAD: &str = \"0123456789abcdef0123456789abcdef\";\n";
        let repeat_count = (MAX_SOURCE_CITATION_FILE_BYTES as usize / line_chunk.len()) + 32;
        let oversized_text = line_chunk.repeat(repeat_count);
        fs::write(repo.join("src/oversized.rs"), oversized_text).expect("write oversized text");
        assert!(matches!(
            scan_source_decision_citations(&repo, Some(&[PathBuf::from("src/oversized.rs")])),
            Err(DecisionRefError::ScanBoundExceeded {
                bound: "source file bytes",
                ..
            })
        ));
    }

    #[test]
    fn mars_repository_self_verifies_source_citations_including_large_files() {
        let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let repo_root = crate_dir
            .parent()
            .and_then(Path::parent)
            .expect("mars workspace root");

        // Verify cli.rs, decision_ref.rs, and the full crates/mars/src tree (including >1 MiB files).
        let src_report = verify_source_decision_citations(
            repo_root,
            Some(&[
                PathBuf::from("crates/mars/src/cli.rs"),
                PathBuf::from("crates/mars/src/decision_ref.rs"),
                PathBuf::from("crates/mars/src"),
            ]),
        )
        .expect("self-verify crates/mars/src");
        assert!(
            src_report.verified,
            "unexpected citation failures in crates/mars/src: {:?}",
            src_report.failures
        );
        assert!(
            src_report.summary.scanned_files >= 20,
            "expected crates/mars/src scan to traverse real source files"
        );

        // Also verify full tracked repository scan fits comfortably within bounds.
        let full_report =
            verify_source_decision_citations(repo_root, None).expect("self-verify full repo");
        assert!(
            full_report.verified,
            "unexpected citation failures in MARS repo: {:?}",
            full_report.failures
        );
        assert!(
            full_report.summary.scanned_bytes > 32 * 1024 * 1024,
            "expected full repo scan to cover MARS's >32 MiB tracked tree (scanned {} bytes)",
            full_report.summary.scanned_bytes
        );
    }

    #[test]
    fn verify_source_citations_against_registry_covers_all_states() {
        let scan = SourceCitationScanReport {
            citations: vec![SourceDecisionCitation {
                path: "src/api.rs".to_string(),
                line: 2,
                column: 4,
                question_key: "api.transport".to_string(),
                resolution: "http_v2".to_string(),
            }],
            malformed: Vec::new(),
            summary: SourceCitationScanSummary::default(),
        };

        // 1. Missing store fails closed.
        let missing = verify_source_decision_citations_against_registry(&scan, None);
        assert!(!missing.verified);
        assert_eq!(
            missing.failures[0].kind,
            SourceCitationFailureKind::StoreMissing
        );

        // 2. Open claim fails closed.
        let registry = DecisionRegistry::new();
        registry
            .claim_open("api.transport", "Which transport?", "planner-a")
            .expect("claim open");
        let open = verify_source_decision_citations_against_registry(&scan, Some(&registry));
        assert!(!open.verified);
        assert_eq!(
            open.failures[0].kind,
            SourceCitationFailureKind::ClaimNotResolved {
                status: DecisionClaimStatus::Open
            }
        );

        // 3. Matching resolved record passes.
        registry
            .resolve_claim("api.transport", "planner-a", "http_v2", test_scope())
            .expect("resolve");
        let pass = verify_source_decision_citations_against_registry(&scan, Some(&registry));
        assert!(pass.verified);
        assert_eq!(pass.valid_citations, 1);

        // 4. Stale resolution fails closed.
        let mut stale_scan = scan.clone();
        stale_scan.citations[0].resolution = "http_v1".to_string();
        let stale = verify_source_decision_citations_against_registry(&stale_scan, Some(&registry));
        assert!(!stale.verified);
        assert_eq!(
            stale.failures[0].kind,
            SourceCitationFailureKind::ResolutionMismatch {
                current_resolution: "http_v2".to_string()
            }
        );
    }

    #[cfg(unix)]
    #[test]
    #[cfg_attr(
        not(target_os = "linux"),
        ignore = "creating the repository key needs Linux"
    )]
    fn verify_source_citations_handles_zero_missing_pass_stale_and_open_cases() {
        let (_temp, repo) = init_repo();
        fs::create_dir_all(repo.join("src")).expect("mkdir src");
        fs::write(repo.join("src/plain.rs"), "pub fn ok() {}\n").expect("write plain");

        // 1. Zero citations + no store -> clean pass and no store created.
        let clean = verify_source_decision_citations(&repo, None).expect("verify zero citations");
        assert!(clean.verified);
        assert!(!clean.store_present);
        assert_eq!(clean.total_citations, 0);
        assert!(DecisionStore::open_existing(&repo)
            .expect("query store")
            .is_none());

        // 2. Citations exist + no store -> fail closed without leaking host absolute paths.
        fs::write(
            repo.join("src/api.rs"),
            "// MARS_DECISION_REF(api.transport=http_v2)\n",
        )
        .expect("write cited file");
        let missing_store =
            verify_source_decision_citations(&repo, None).expect("verify missing store");
        assert!(!missing_store.verified);
        assert!(!missing_store.store_present);
        assert_eq!(missing_store.failures.len(), 1);
        assert_eq!(
            missing_store.failures[0].kind,
            SourceCitationFailureKind::StoreMissing
        );
        assert_eq!(missing_store.failures[0].path, "src/api.rs");
        assert!(!missing_store.failures[0]
            .message
            .contains(&repo.display().to_string()));

        // 3. Open (unresolved) claim -> fail closed with ClaimNotResolved.
        let store = DecisionStore::open(&repo).expect("open store");
        store
            .claim_open("api.transport", "Which transport?", "planner-a")
            .expect("claim open");
        let open_report = verify_source_decision_citations(&repo, None).expect("verify open claim");
        assert!(!open_report.verified);
        assert!(open_report.store_present);
        assert_eq!(
            open_report.failures[0].kind,
            SourceCitationFailureKind::ClaimNotResolved {
                status: DecisionClaimStatus::Open
            }
        );

        // 4. Resolved with matching resolution -> pass!
        store
            .resolve_claim("api.transport", "planner-a", "http_v2", test_scope())
            .expect("resolve claim");
        let pass_report =
            verify_source_decision_citations(&repo, None).expect("verify resolved match");
        assert!(pass_report.verified);
        assert_eq!(pass_report.valid_citations, 1);
        assert!(pass_report.failures.is_empty());

        // 5. Stale resolution mismatch -> fail closed with exact file/line/resolutions.
        fs::write(
            repo.join("src/api.rs"),
            "fn a() {}\n// MARS_DECISION_REF(api.transport=http_v1)\n",
        )
        .expect("write stale citation");
        let stale_report =
            verify_source_decision_citations(&repo, None).expect("verify stale citation");
        assert!(!stale_report.verified);
        assert_eq!(stale_report.failures.len(), 1);
        assert_eq!(stale_report.failures[0].path, "src/api.rs");
        assert_eq!(stale_report.failures[0].line, 2);
        assert_eq!(
            stale_report.failures[0].question_key.as_deref(),
            Some("api.transport")
        );
        assert_eq!(
            stale_report.failures[0].cited_resolution.as_deref(),
            Some("http_v1")
        );
        assert_eq!(
            stale_report.failures[0].kind,
            SourceCitationFailureKind::ResolutionMismatch {
                current_resolution: "http_v2".to_string()
            }
        );
    }

    #[test]
    fn filter_paths_reject_absolute_and_parent_traversal() {
        let (_temp, repo) = init_repo();
        let abs = vec![PathBuf::from("/etc/passwd")];
        assert!(matches!(
            scan_source_decision_citations(&repo, Some(&abs)),
            Err(DecisionRefError::InvalidScanPath { .. })
        ));
        let traversal = vec![PathBuf::from("../outside.rs")];
        assert!(matches!(
            scan_source_decision_citations(&repo, Some(&traversal)),
            Err(DecisionRefError::InvalidScanPath { .. })
        ));
    }
}
