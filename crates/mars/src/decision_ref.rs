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
    safe_state::BoundedRegularReader,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Component, Path, PathBuf},
};
use thiserror::Error;

/// Canonical source comment citation marker.
pub const SOURCE_CITATION_MARKER: &str = "MARS_DECISION_REF";
/// Maximum byte length of one scanned source file (1 MiB).
pub const MAX_SOURCE_CITATION_FILE_BYTES: u64 = 1024 * 1024;
/// Maximum total bytes read across one repository citation scan (32 MiB).
pub const MAX_SOURCE_CITATION_TOTAL_BYTES: u64 = 32 * 1024 * 1024;
/// Maximum number of source files read in one citation scan.
pub const MAX_SOURCE_CITATION_FILES: usize = 8_192;
/// Maximum number of parsed citations collected in one scan.
pub const MAX_SOURCE_CITATIONS: usize = 4_096;
/// Maximum directory traversal depth during a bounded no-follow scan.
pub const MAX_SOURCE_SCAN_DEPTH: usize = 64;
/// Maximum stale citation sites retained in one invalidation report.
pub const MAX_DECISION_INVALIDATION_SITES: usize = 512;
/// Maximum grouped target paths retained in one invalidation report.
pub const MAX_DECISION_INVALIDATION_TARGET_PATHS: usize = 128;

const IGNORED_SOURCE_DIRS: &[&str] = &[
    ".git",
    ".maco",
    ".mars",
    ".agents",
    ".worktrees",
    "target",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    ".tox",
    ".mypy_cache",
    ".pytest_cache",
    ".next",
    ".cache",
];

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
    pub skipped_oversized_files: usize,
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
/// MARS's per-file and total byte/file bounds.
pub fn scan_source_decision_citations(
    repo_path: impl AsRef<Path>,
    paths_filter: Option<&[PathBuf]>,
) -> Result<SourceCitationScanReport> {
    let root = repo_path.as_ref();
    let root_meta = fs::symlink_metadata(root).map_err(|_| DecisionRefError::SourceScanFailed {
        message: "repository scan root is not reachable".to_string(),
    })?;
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return Err(DecisionRefError::SourceScanFailed {
            message: "repository scan root must be a real directory, not a symlink".to_string(),
        });
    }

    let mut report = SourceCitationScanReport::default();
    let mut visited_files = BTreeSet::new();

    match paths_filter {
        Some(paths) => {
            for raw_path in paths {
                let Some(rel_path) = normalize_scan_filter_path(raw_path)? else {
                    report.summary.skipped_ignored_entries =
                        report.summary.skipped_ignored_entries.saturating_add(1);
                    continue;
                };
                if rel_path.as_os_str().is_empty() {
                    walk_source_directory(root, Path::new(""), 0, &mut visited_files, &mut report)?;
                    continue;
                }
                let full_path = root.join(&rel_path);
                let metadata = match fs::symlink_metadata(&full_path) {
                    Ok(meta) => meta,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(_) => {
                        return Err(DecisionRefError::SourceScanFailed {
                            message: format!(
                                "failed to inspect repository-relative path '{}'",
                                format_repo_rel_path(&rel_path)
                            ),
                        });
                    }
                };
                if metadata.file_type().is_symlink() {
                    report.summary.skipped_symlinks =
                        report.summary.skipped_symlinks.saturating_add(1);
                    continue;
                }
                if metadata.is_dir() {
                    walk_source_directory(root, &rel_path, 0, &mut visited_files, &mut report)?;
                } else if metadata.is_file() {
                    scan_single_source_file(
                        root,
                        &rel_path,
                        &metadata,
                        &mut visited_files,
                        &mut report,
                    )?;
                }
            }
        }
        None => {
            walk_source_directory(root, Path::new(""), 0, &mut visited_files, &mut report)?;
        }
    }

    report.citations.sort();
    report.malformed.sort();
    Ok(report)
}

/// Scans tracked regular files listed in the repository's Git index using
/// bounded, no-follow worktree reads.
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
    let index = repository
        .index()
        .map_err(|_| DecisionRefError::SourceScanFailed {
            message: "failed to open Git index for tracked citation scan".to_string(),
        })?;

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

    let mut report = SourceCitationScanReport::default();
    let mut visited_files = BTreeSet::new();
    for raw_path in tracked_paths {
        let Some(rel_path) = normalize_scan_filter_path(&raw_path)? else {
            report.summary.skipped_ignored_entries =
                report.summary.skipped_ignored_entries.saturating_add(1);
            continue;
        };
        let full_path = workdir.join(&rel_path);
        let metadata = match fs::symlink_metadata(&full_path) {
            Ok(meta) => meta,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => {
                return Err(DecisionRefError::SourceScanFailed {
                    message: format!(
                        "failed to inspect tracked path '{}'",
                        format_repo_rel_path(&rel_path)
                    ),
                });
            }
        };
        if metadata.file_type().is_symlink() {
            report.summary.skipped_symlinks = report.summary.skipped_symlinks.saturating_add(1);
            continue;
        }
        if metadata.is_file() {
            scan_single_source_file(
                workdir,
                &rel_path,
                &metadata,
                &mut visited_files,
                &mut report,
            )?;
        }
    }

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
/// closed.
pub fn verify_source_decision_citations(
    repo_path: impl AsRef<Path>,
    paths_filter: Option<&[PathBuf]>,
) -> Result<SourceCitationVerificationReport> {
    verify_source_decision_citations_in_worktree(
        repo_path.as_ref(),
        repo_path.as_ref(),
        paths_filter,
    )
}

/// Verifies source-code decision citations located inside `worktree_path`
/// against the authenticated [`DecisionStore`] owned by `store_repo_path`.
pub fn verify_source_decision_citations_in_worktree(
    worktree_path: impl AsRef<Path>,
    store_repo_path: impl AsRef<Path>,
    paths_filter: Option<&[PathBuf]>,
) -> Result<SourceCitationVerificationReport> {
    let scan = scan_source_decision_citations(worktree_path, paths_filter)?;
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

    if is_markdown_path(repo_relative_path) {
        scan_markdown_comments(repo_relative_path, content, &mut citations, &mut malformed);
        return (citations, malformed);
    }

    let is_rust = is_rust_path(repo_relative_path);
    let mut state = LineLexerState::Normal;
    for (line_idx, raw_line) in content.lines().enumerate() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let line_number = line_idx.saturating_add(1);
        let segments = extract_comment_segments(line, is_rust, &mut state);
        for segment in segments {
            extract_citations_from_comment(
                repo_relative_path,
                line_number,
                segment.text,
                segment.col_start_1based,
                segment.skip_backticks,
                &mut citations,
                &mut malformed,
            );
        }
    }

    (citations, malformed)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LineLexerState {
    Normal,
    CBlockComment,
    HtmlBlockComment,
    RustRawString { hashes: usize },
}

struct CommentSegment<'a> {
    text: &'a str,
    col_start_1based: usize,
    skip_backticks: bool,
}

fn is_markdown_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.ends_with(".md") || lower.ends_with(".markdown")
}

fn is_rust_path(path: &str) -> bool {
    path.to_ascii_lowercase().ends_with(".rs")
}

fn scan_markdown_comments(
    path: &str,
    content: &str,
    citations: &mut Vec<SourceDecisionCitation>,
    malformed: &mut Vec<MalformedSourceCitation>,
) {
    let mut active_fence: Option<(u8, usize)> = None;
    let mut in_html_comment = false;

    for (line_idx, raw_line) in content.lines().enumerate() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let line_number = line_idx.saturating_add(1);

        if !in_html_comment {
            if let Some((fence_char, fence_len)) = parse_markdown_fence(line) {
                match active_fence {
                    None => {
                        active_fence = Some((fence_char, fence_len));
                        continue;
                    }
                    Some((open_char, open_len))
                        if open_char == fence_char
                            && fence_len >= open_len
                            && line.trim().bytes().all(|byte| byte == fence_char) =>
                    {
                        active_fence = None;
                        continue;
                    }
                    Some(_) => continue,
                }
            }
            if active_fence.is_some() {
                continue;
            }
        }

        let mut cursor = 0usize;
        while cursor < line.len() {
            let Some(rest) = line.get(cursor..) else {
                break;
            };
            if in_html_comment {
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
                    in_html_comment = false;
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
                in_html_comment = true;
            } else {
                break;
            }
        }
    }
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
    is_rust: bool,
    state: &mut LineLexerState,
) -> Vec<CommentSegment<'a>> {
    let mut segments = Vec::new();
    let bytes = line.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        match *state {
            LineLexerState::RustRawString { hashes } => {
                if let Some(end_idx) = find_rust_raw_string_end(bytes, i, hashes) {
                    *state = LineLexerState::Normal;
                    i = end_idx;
                } else {
                    break;
                }
            }
            LineLexerState::CBlockComment => {
                let Some(rest) = line.get(i..) else {
                    break;
                };
                if let Some(end_offset) = rest.find("*/") {
                    if let Some(seg) = rest.get(..end_offset) {
                        segments.push(CommentSegment {
                            text: seg,
                            col_start_1based: i.saturating_add(1),
                            skip_backticks: false,
                        });
                    }
                    i = i.saturating_add(end_offset).saturating_add(2);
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
            LineLexerState::Normal => {
                let Some(&byte) = bytes.get(i) else {
                    break;
                };
                // Rust raw string literal: r"...", r#"..."#, br#"..."#, cr#"..."#
                if is_rust {
                    if let Some((after_open, hashes)) = match_rust_raw_string_start(bytes, i) {
                        *state = LineLexerState::RustRawString { hashes };
                        i = after_open;
                        continue;
                    }
                }
                // Double-quoted string literal
                if byte == b'"' {
                    i = skip_quoted_literal(bytes, i, b'"');
                    continue;
                }
                // Backtick-quoted string / template literal
                if byte == b'`' {
                    i = skip_quoted_literal(bytes, i, b'`');
                    continue;
                }
                // Single-quoted string or Rust char literal
                if byte == b'\'' {
                    if is_rust {
                        i = skip_rust_char_literal_or_lifetime(bytes, i);
                    } else {
                        i = skip_quoted_literal(bytes, i, b'\'');
                    }
                    continue;
                }
                // `//` line comment
                if byte == b'/' && bytes.get(i.saturating_add(1)) == Some(&b'/') {
                    let is_doc = is_rust
                        && matches!(bytes.get(i.saturating_add(2)), Some(&b'/') | Some(&b'!'));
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
                // `/*` block comment
                if byte == b'/' && bytes.get(i.saturating_add(1)) == Some(&b'*') {
                    *state = LineLexerState::CBlockComment;
                    i = i.saturating_add(2);
                    continue;
                }
                // `<!--` HTML/XML comment
                if bytes.get(i..i.saturating_add(4)) == Some(b"<!--") {
                    *state = LineLexerState::HtmlBlockComment;
                    i = i.saturating_add(4);
                    continue;
                }
                // `--` SQL / Lua / Haskell line comment (must be followed by whitespace, '-', or EOL)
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
                // `#` line comment (Python, Shell, YAML, TOML, Ruby, Nix, Makefile, etc.)
                if !is_rust && byte == b'#' {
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
        }
    }

    segments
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

fn skip_quoted_literal(bytes: &[u8], start: usize, quote: u8) -> usize {
    let mut i = start.saturating_add(1);
    while i < bytes.len() {
        let Some(&byte) = bytes.get(i) else {
            break;
        };
        if byte == b'\\' && quote != b'`' {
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

fn skip_rust_char_literal_or_lifetime(bytes: &[u8], start: usize) -> usize {
    let next = start.saturating_add(1);
    if bytes.get(next) == Some(&b'\\') {
        // Escaped char literal like `'\''`, `'\n'`, `'\x7f'`, `'\u{1f600}'`.
        let mut cursor = next.saturating_add(2);
        while cursor < bytes.len() && cursor <= start.saturating_add(14) {
            if bytes.get(cursor) == Some(&b'\'') {
                return cursor.saturating_add(1);
            }
            cursor = cursor.saturating_add(1);
        }
        return start.saturating_add(1);
    }
    // Single-character literal `'x'` (up to 4 UTF-8 bytes)
    let mut cursor = next.saturating_add(1);
    while cursor <= start.saturating_add(5) && cursor < bytes.len() {
        if bytes.get(cursor) == Some(&b'\'') {
            return cursor.saturating_add(1);
        }
        cursor = cursor.saturating_add(1);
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

fn walk_source_directory(
    root: &Path,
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
    let dir_path = if rel_dir.as_os_str().is_empty() {
        root.to_path_buf()
    } else {
        root.join(rel_dir)
    };
    let read_dir = fs::read_dir(&dir_path).map_err(|_| DecisionRefError::SourceScanFailed {
        message: format!(
            "failed to read repository directory '{}'",
            format_repo_rel_path(rel_dir)
        ),
    })?;

    let mut entries = Vec::new();
    for entry_result in read_dir {
        let entry = entry_result.map_err(|_| DecisionRefError::SourceScanFailed {
            message: format!(
                "failed to read directory entry under '{}'",
                format_repo_rel_path(rel_dir)
            ),
        })?;
        entries.push(entry.file_name());
    }
    entries.sort();

    for name in entries {
        if let Some(name_str) = name.to_str() {
            if IGNORED_SOURCE_DIRS.contains(&name_str) {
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
        let child_full = root.join(&child_rel);
        let metadata = match fs::symlink_metadata(&child_full) {
            Ok(meta) => meta,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => {
                return Err(DecisionRefError::SourceScanFailed {
                    message: format!("failed to inspect '{}'", format_repo_rel_path(&child_rel)),
                });
            }
        };
        if metadata.file_type().is_symlink() {
            report.summary.skipped_symlinks = report.summary.skipped_symlinks.saturating_add(1);
            continue;
        }
        if metadata.is_dir() {
            walk_source_directory(
                root,
                &child_rel,
                depth.saturating_add(1),
                visited_files,
                report,
            )?;
        } else if metadata.is_file() {
            scan_single_source_file(root, &child_rel, &metadata, visited_files, report)?;
        }
    }
    Ok(())
}

fn scan_single_source_file(
    root: &Path,
    rel_path: &Path,
    metadata: &fs::Metadata,
    visited_files: &mut BTreeSet<String>,
    report: &mut SourceCitationScanReport,
) -> Result<()> {
    let normalized = format_repo_rel_path(rel_path);
    if !visited_files.insert(normalized.clone()) {
        return Ok(());
    }
    if metadata.len() > MAX_SOURCE_CITATION_FILE_BYTES {
        report.summary.skipped_oversized_files =
            report.summary.skipped_oversized_files.saturating_add(1);
        return Ok(());
    }
    if report.summary.scanned_files >= MAX_SOURCE_CITATION_FILES {
        return Err(DecisionRefError::ScanBoundExceeded {
            bound: "scanned file count",
            limit: MAX_SOURCE_CITATION_FILES as u64,
        });
    }

    let bytes = match BoundedRegularReader::read_relative_optional(
        root,
        rel_path,
        MAX_SOURCE_CITATION_FILE_BYTES,
    ) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => return Ok(()),
        Err(error) => {
            let rendered = format!("{error:#}");
            if rendered.contains("exceeds") || rendered.contains("too large") {
                report.summary.skipped_oversized_files =
                    report.summary.skipped_oversized_files.saturating_add(1);
                return Ok(());
            }
            if rendered.contains("symbolic link") || rendered.contains("symlink") {
                report.summary.skipped_symlinks = report.summary.skipped_symlinks.saturating_add(1);
                return Ok(());
            }
            return Err(DecisionRefError::SourceScanFailed {
                message: format!("failed to read repository-relative file '{normalized}'"),
            });
        }
    };

    let byte_len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    let new_total = report.summary.scanned_bytes.saturating_add(byte_len);
    if new_total > MAX_SOURCE_CITATION_TOTAL_BYTES {
        return Err(DecisionRefError::ScanBoundExceeded {
            bound: "scanned total bytes",
            limit: MAX_SOURCE_CITATION_TOTAL_BYTES,
        });
    }

    report.summary.scanned_files = report.summary.scanned_files.saturating_add(1);
    report.summary.scanned_bytes = new_total;

    if bytes.contains(&0) {
        report.summary.skipped_binary_files = report.summary.skipped_binary_files.saturating_add(1);
        return Ok(());
    }
    let Ok(text) = std::str::from_utf8(&bytes) else {
        report.summary.skipped_binary_files = report.summary.skipped_binary_files.saturating_add(1);
        return Ok(());
    };

    let (parsed, bad) = parse_source_decision_citations_in_str(&normalized, text);
    let next_count = report
        .citations
        .len()
        .saturating_add(parsed.len())
        .saturating_add(report.malformed.len())
        .saturating_add(bad.len());
    if next_count > MAX_SOURCE_CITATIONS {
        return Err(DecisionRefError::ScanBoundExceeded {
            bound: "citation count",
            limit: MAX_SOURCE_CITATIONS as u64,
        });
    }
    report.citations.extend(parsed);
    report.malformed.extend(bad);
    Ok(())
}

fn normalize_scan_filter_path(path: &Path) -> Result<Option<PathBuf>> {
    if path.is_absolute() {
        return Err(DecisionRefError::InvalidScanPath {
            path: "<absolute-path-rejected>".to_string(),
        });
    }
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(part) => {
                if let Some(part_str) = part.to_str() {
                    if IGNORED_SOURCE_DIRS.contains(&part_str) {
                        return Ok(None);
                    }
                }
                normalized.push(part);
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

    #[cfg(unix)]
    #[test]
    fn scanner_ignores_symlinks_binary_oversized_and_protected_dirs() {
        use std::os::unix::fs::symlink;

        let (_temp, repo) = init_repo();
        let outside = tempfile::tempdir().expect("outside dir");
        let secret_file = outside.path().join("outside.rs");
        fs::write(&secret_file, "// MARS_DECISION_REF(secret.key=leaked)\n").expect("write secret");

        fs::create_dir_all(repo.join("src")).expect("mkdir src");
        fs::write(
            repo.join("src/good.rs"),
            "// MARS_DECISION_REF(api.transport=http_v2)\n",
        )
        .expect("write good");
        symlink(&secret_file, repo.join("src/link.rs")).expect("symlink file");
        symlink(outside.path(), repo.join("src/link_dir")).expect("symlink dir");

        // Binary file containing NUL byte
        fs::write(
            repo.join("src/blob.bin"),
            b"\x00\x01// MARS_DECISION_REF(bin.key=bad)\n",
        )
        .expect("write binary");

        // Oversized file > MAX_SOURCE_CITATION_FILE_BYTES
        let mut oversized = vec![b'a'; (MAX_SOURCE_CITATION_FILE_BYTES as usize) + 64];
        oversized.extend_from_slice(b"\n// MARS_DECISION_REF(big.key=ignored)\n");
        fs::write(repo.join("src/huge.rs"), oversized).expect("write oversized");

        // Ignored directories
        for dir in [".maco", ".agents", "target"] {
            fs::create_dir_all(repo.join(dir)).expect("mkdir ignored");
            fs::write(
                repo.join(dir).join("ignored.rs"),
                "// MARS_DECISION_REF(ignored.key=nope)\n",
            )
            .expect("write ignored");
        }

        let scan = scan_source_decision_citations(&repo, None).expect("scan repo");
        assert!(scan.malformed.is_empty());
        assert_eq!(scan.citations.len(), 1);
        assert_eq!(scan.citations[0].path, "src/good.rs");
        assert_eq!(scan.citations[0].question_key, "api.transport");
        assert_eq!(scan.summary.skipped_symlinks, 2);
        assert_eq!(scan.summary.skipped_binary_files, 1);
        assert_eq!(scan.summary.skipped_oversized_files, 1);
        assert!(scan.summary.skipped_ignored_entries >= 4);
    }

    #[cfg(unix)]
    #[test]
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
