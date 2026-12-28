//! Offline planning for a dedicated WSL2 runtime.
//!
//! A single managed base distro hosts ephemeral tasks. The existing
//! [guest launcher](super::ROUTE_SCRIPT) runs each task in a uniquely named
//! `systemd-run --user --scope` unit with `Delegate=yes` and confirms its
//! cgroup is empty at teardown. Each task needs only a transient scope,
//! avoiding a VHDX import or export for every run.
//!
//! The native caller must resolve the current user's LocalAppData known
//! folder, verify owner-private ACLs, reject reparse points, and hold the
//! lifecycle lock while observing and acting on registrations. Read markers
//! only from private storage and import into a fresh or verified empty
//! directory. WSL lifecycle commands address names, so recheck live
//! registration identity immediately before executing a plan.

use super::{
    distributions::{distributions, Distribution},
    repo_path, strings, valid_distro, PathKind,
};
use crate::darwin_vm::manifest::stream_hash_bounded;
use serde::{Deserialize, Serialize};
use std::{fs, path::Path};
use thiserror::Error;

pub const MARS_MANAGED_WSL_DISTRO_NAME: &str = "mars-runtime";
pub const MANAGED_DISTRO_MARKER_SCHEMA: u32 = 1;
pub const MANAGED_DISTRO_MARKER_CREATOR: &str = "mars-managed-wsl-distro";
pub const MAX_ROOTFS_ARCHIVE_BYTES: u64 = 5 * 1024 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum ManagedDistroError {
    #[error("use a distro name beginning with an ASCII letter or digit and containing at most 128 ASCII letters, digits, hyphens or underscores")]
    InvalidDistroName,
    #[error(r"use %LOCALAPPDATA%\MARS\wsl-runtime\<distro> for the managed distro")]
    InvalidInstallDir,
    #[error("use an absolute local Windows drive path naming a rootfs archive file")]
    InvalidRootfsPath,
    #[error("the rootfs spec requires an exact version tag, a lowercase SHA-256 digest, and a size between 1 byte and 5 GiB (exclusive)")]
    InvalidRootfsSpec,
    #[error("the managed distro marker needs a MARS version and a WSL registration GUID")]
    InvalidMarker,
    #[error("the rootfs archive must be a regular file")]
    RootfsNotRegular,
    #[error("could not read the rootfs archive: {0}")]
    RootfsIo(#[source] anyhow::Error),
    #[error("rootfs archive size differs from the release spec (expected {expected} bytes, observed {observed})")]
    RootfsSizeMismatch { expected: u64, observed: u64 },
    #[error("rootfs archive SHA-256 differs from the release spec")]
    RootfsSha256Mismatch,
    #[error("could not read the WSL distribution list: {0}")]
    InvalidDistributionList(String),
    #[error("the WSL name is already in use and MARS cannot verify ownership")]
    UnmanagedDistroCollision,
    #[error("the WSL distribution uses WSL{found}; WSL2 is required")]
    WslVersionMismatch { found: u8 },
    #[error("the managed WSL distro is already registered")]
    AlreadyRegistered,
    #[error("the managed WSL distro is not registered")]
    NotRegistered,
}

type Result<T> = std::result::Result<T, ManagedDistroError>;

pub fn validate_managed_distro_name(name: &str) -> Result<()> {
    // WSL reserves `Legacy` (`LxssUserSession.cpp`).
    if valid_distro(name) && !name.contains('.') && !name.eq_ignore_ascii_case("legacy") {
        Ok(())
    } else {
        Err(ManagedDistroError::InvalidDistroName)
    }
}

/// Lexically validated paths. The native executor is responsible for the
/// filesystem checks described in the module contract.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedDistroLayout {
    distro_name: String,
    install_dir: String,
}

impl ManagedDistroLayout {
    /// `local_app_data` is the trusted current user's LocalAppData path.
    /// The install directory must be the named distro's exact child path.
    pub fn new(local_app_data: &str, distro_name: &str, install_dir: &str) -> Result<Self> {
        validate_managed_distro_name(distro_name)?;
        let invalid = || ManagedDistroError::InvalidInstallDir;
        let base = local_drive_path(local_app_data).ok_or_else(invalid)?;
        let first = base[3..].split('\\').next().unwrap_or_default();
        if first.is_empty()
            || [
                "Windows",
                "Program Files",
                "Program Files (x86)",
                "ProgramData",
            ]
            .iter()
            .any(|system| first.eq_ignore_ascii_case(system))
        {
            return Err(invalid());
        }
        let expected = format!("{base}\\MARS\\wsl-runtime\\{distro_name}");
        let install_dir = local_drive_path(install_dir)
            .filter(|path| path.eq_ignore_ascii_case(&expected))
            .ok_or_else(invalid)?;
        Ok(Self {
            distro_name: distro_name.into(),
            install_dir,
        })
    }

    pub fn distro_name(&self) -> &str {
        &self.distro_name
    }

    pub fn install_dir(&self) -> &str {
        &self.install_dir
    }
}

fn local_drive_path(path: &str) -> Option<String> {
    let (kind, normalized) = repo_path(path).ok()?;
    if kind != PathKind::Windows {
        return None;
    }
    // Windows also reserves COM¹/²/³, LPT¹/²/³, CONIN$ and CONOUT$.
    let device_alias = normalized[3..].split('\\').any(|part| {
        let stem = part.split('.').next().unwrap_or_default().trim_end();
        let stem = stem.to_ascii_lowercase();
        super::is_reserved_windows_name(&stem)
            || matches!(stem.as_str(), "conin$" | "conout$")
            || ((stem.starts_with("com") || stem.starts_with("lpt"))
                && matches!(stem.get(3..), Some("¹" | "²" | "³")))
    });
    (!device_alias).then_some(normalized)
}

/// Release-pinned archive identity. The version tag has no range syntax.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedDistroRootfsSpec {
    pub version_tag: String,
    pub expected_sha256: String,
    pub expected_size_bytes: u64,
}

impl ManagedDistroRootfsSpec {
    pub fn validate(&self) -> Result<()> {
        if !self.version_tag.is_empty()
            && self.version_tag.as_bytes()[0].is_ascii_alphanumeric()
            && self.version_tag.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b'+')
            })
            && valid_sha256(&self.expected_sha256)
            && (1..MAX_ROOTFS_ARCHIVE_BYTES).contains(&self.expected_size_bytes)
        {
            Ok(())
        } else {
            Err(ManagedDistroError::InvalidRootfsSpec)
        }
    }
}

fn valid_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn verify_size(spec: &ManagedDistroRootfsSpec, observed: u64) -> Result<()> {
    if observed == spec.expected_size_bytes {
        Ok(())
    } else {
        Err(ManagedDistroError::RootfsSizeMismatch {
            expected: spec.expected_size_bytes,
            observed,
        })
    }
}

/// Proof that the archive at this path matched the pinned release spec.
/// The executor must keep the verified file pinned through import.
#[derive(Debug)]
pub struct VerifiedRootfsArchive<'a> {
    verified_source_path: &'a Path,
    spec: &'a ManagedDistroRootfsSpec,
}

impl<'a> VerifiedRootfsArchive<'a> {
    pub fn spec(&self) -> &'a ManagedDistroRootfsSpec {
        self.spec
    }
}

/// Reads the archive at an absolute path with constant memory and a strict
/// release size bound.
pub fn verify_rootfs_archive_sha256<'a>(
    path: &'a Path,
    spec: &'a ManagedDistroRootfsSpec,
) -> Result<VerifiedRootfsArchive<'a>> {
    spec.validate()?;
    if !path.is_absolute() {
        return Err(ManagedDistroError::InvalidRootfsPath);
    }
    let metadata =
        fs::symlink_metadata(path).map_err(|error| ManagedDistroError::RootfsIo(error.into()))?;
    if !metadata.is_file() {
        return Err(ManagedDistroError::RootfsNotRegular);
    }
    verify_size(spec, metadata.len())?;
    let file = fs::File::open(path).map_err(|error| ManagedDistroError::RootfsIo(error.into()))?;
    let metadata = file
        .metadata()
        .map_err(|error| ManagedDistroError::RootfsIo(error.into()))?;
    if !metadata.is_file() {
        return Err(ManagedDistroError::RootfsNotRegular);
    }
    verify_size(spec, metadata.len())?;
    let (size, sha256) = stream_hash_bounded(file, spec.expected_size_bytes)
        .map_err(ManagedDistroError::RootfsIo)?;
    verify_size(spec, size)?;
    if sha256 != spec.expected_sha256 {
        return Err(ManagedDistroError::RootfsSha256Mismatch);
    }
    Ok(VerifiedRootfsArchive {
        verified_source_path: path,
        spec,
    })
}

/// Persist only after a successful import and confirmation of its registration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedDistroMetadata {
    pub schema_version: u32,
    pub distro_name: String,
    pub install_dir: String,
    pub rootfs_sha256: String,
    pub mars_version: String,
    pub created_by: String,
    /// The registered distro's GUID distinguishes successive uses of a name.
    pub registration_id: String,
}

impl ManagedDistroMetadata {
    pub fn new(
        layout: &ManagedDistroLayout,
        spec: &ManagedDistroRootfsSpec,
        mars_version: &str,
        registration: &ManagedDistroRegistration<'_>,
    ) -> Result<Self> {
        spec.validate()?;
        if !valid_mars_version(mars_version) || !registration_matches(layout, registration) {
            return Err(ManagedDistroError::InvalidMarker);
        }
        Ok(Self {
            schema_version: MANAGED_DISTRO_MARKER_SCHEMA,
            distro_name: layout.distro_name.clone(),
            install_dir: layout.install_dir.clone(),
            rootfs_sha256: spec.expected_sha256.clone(),
            mars_version: mars_version.into(),
            created_by: MANAGED_DISTRO_MARKER_CREATOR.into(),
            registration_id: registration.id.into(),
        })
    }
}

fn valid_mars_version(value: &str) -> bool {
    !value.is_empty() && value == value.trim() && !value.chars().any(char::is_control)
}

/// Independent native observation of the named distro's current registration.
/// Resolve the registration's actual local base path, including registry
/// prefix normalization, before passing it to the planner.
#[derive(Debug, Clone, Copy)]
pub struct ManagedDistroRegistration<'a> {
    pub distro_name: &'a str,
    pub id: &'a str,
    pub install_dir: &'a str,
}

fn path_matches(path: &str, expected: &str) -> bool {
    local_drive_path(path).is_some_and(|normalized| normalized.eq_ignore_ascii_case(expected))
}

fn guid(id: &str) -> Option<&str> {
    let id = id
        .strip_prefix('{')
        .and_then(|id| id.strip_suffix('}'))
        .unwrap_or(id);
    (id.len() == 36
        && id.bytes().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
        && id != "00000000-0000-0000-0000-000000000000")
        .then_some(id)
}

fn registration_matches(
    layout: &ManagedDistroLayout,
    registration: &ManagedDistroRegistration<'_>,
) -> bool {
    guid(registration.id).is_some()
        && registration
            .distro_name
            .eq_ignore_ascii_case(layout.distro_name())
        && path_matches(registration.install_dir, layout.install_dir())
}

#[derive(Debug)]
pub struct ManagedDistroInventory {
    installed: Vec<Distribution>,
}

pub(crate) fn valid_inventory_distro_name(name: &str) -> bool {
    // Path separators, wildcards and list delimiters are refused so a malformed
    // entry such as `mars-runtime,Ubuntu` cannot slip past collision checks.
    // `*` also covers WSL's default-distribution marker.
    !name.is_empty()
        && name.encode_utf16().count() <= 256
        && !matches!(name, "." | "..")
        && name.trim() == name
        && !name.contains("  ")
        && !name.chars().any(|ch| {
            ch.is_control()
                || (ch.is_whitespace() && ch != ' ')
                || matches!(
                    ch,
                    '/' | '\\' | ',' | ';' | ':' | '*' | '?' | '"' | '<' | '>' | '|'
                )
        })
}

fn valid_inventory_wsl_version(version: u8) -> bool {
    matches!(version, 1 | 2)
}

fn strip_probe_exit_prefix(normalized: &str) -> &str {
    let trimmed = normalized.trim();
    if let Some(rest) = trimmed.strip_prefix("wsl probe exited with status ") {
        let digits = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
        if digits > 0 {
            if let Some(after_code) = rest[digits..].strip_prefix(':') {
                return after_code.trim();
            }
        }
    }
    trimmed
}

/// Classifies a complete, untruncated diagnostic. The probe formatter calls
/// this before it bounds the detail.
pub(crate) fn is_complete_no_distributions_diagnostic(raw: &str) -> bool {
    is_no_distributions_diagnostic(&raw.to_lowercase())
}

fn is_no_distributions_diagnostic(normalized: &str) -> bool {
    let body = strip_probe_exit_prefix(normalized);

    // Strip a single terminal symbolic error-code suffix when present.
    let (prefix_body, had_code) = if let Some(prefix) = body
        .strip_suffix("error code: wsl/wsl_e_default_distro_not_found")
        .or_else(|| body.strip_suffix("error code: wsl/service/wsl_e_default_distro_not_found"))
        .or_else(|| body.strip_suffix("error code: wsl_e_default_distro_not_found"))
        .or_else(|| body.strip_suffix("エラー コード: wsl/wsl_e_default_distro_not_found"))
        .or_else(|| body.strip_suffix("エラー コード: wsl/service/wsl_e_default_distro_not_found"))
        .or_else(|| body.strip_suffix("エラー コード: wsl_e_default_distro_not_found"))
    {
        (prefix.trim(), true)
    } else {
        (body, false)
    };

    // Reject any remaining or conflicting error codes anywhere in the text.
    if prefix_body.contains("error code:")
        || prefix_body.contains("エラー コード:")
        || prefix_body.contains("0x")
    {
        return false;
    }

    if had_code {
        return prefix_body.is_empty()
            || matches_known_no_distributions_body(prefix_body)
            || prefix_body == "既定のディストリビューションが見つかりません。";
    }

    matches!(
        prefix_body,
        "no installed distributions"
            | "wsl/wsl_e_default_distro_not_found"
            | "wsl_e_default_distro_not_found"
    ) || matches_known_no_distributions_body(prefix_body)
}

fn matches_known_no_distributions_body(text: &str) -> bool {
    const EN_SENTENCE: &str = "windowssubsystemforlinuxhasnoinstalleddistributions";
    const JA_SENTENCE: &str =
        "linux用windowsサブシステムにインストールされているディストリビューションはありません";
    // Exact official en-US and ja-JP WSL MessageNoDefaultDistro strings with
    // whitespace/linebreaks removed so both raw output and `format_probe_failure_detail`
    // (which strips CR/LF) match strictly without admitting any trailing
    // non-canonical error text.
    const CANONICAL_BODIES: &[(&str, &str)] = &[
        (
            EN_SENTENCE,
            "windowssubsystemforlinuxhasnoinstalleddistributions.youcanresolvethisbyinstallingadistributionwiththeinstructionsbelow:use'wsl.exe--list--online'tolistavailabledistributionsand'wsl.exe--install<distro>'toinstall.",
        ),
        (
            EN_SENTENCE,
            "windowssubsystemforlinuxhasnoinstalleddistributions.distributionscanbeinstalledbyvisitingthemicrosoftstore:https://aka.ms/wslstore",
        ),
        (
            JA_SENTENCE,
            "linux用windowsサブシステムにインストールされているディストリビューションはありません。この問題を解決するには、以下の手順に従ってディストリビューションをインストールしてください:'wsl.exe--list--online'を使用して利用可能な配布を一覧表示するおよび'wsl.exe--install<distro>'を使用してインストールしてください。",
        ),
    ];

    let compact: String = text
        .chars()
        .filter(|c| !c.is_whitespace() && !c.is_control())
        .collect();
    CANONICAL_BODIES.iter().any(|(min_sentence, canonical)| {
        let min_with_punct = canonical
            .get(..min_sentence.len() + 1)
            .filter(|s| s.ends_with('.'))
            .or_else(|| {
                canonical
                    .get(..min_sentence.len() + '。'.len_utf8())
                    .filter(|s| s.ends_with('。'))
            });
        compact == *min_sentence
            || min_with_punct.is_some_and(|punct| compact == punct)
            || compact == *canonical
    })
}

impl ManagedDistroInventory {
    /// Parse a complete `wsl.exe --list --verbose` table with at least one row.
    pub fn from_wsl_list(output: &str) -> Result<Self> {
        let mut lines = output
            .trim_start_matches('\u{feff}')
            .lines()
            .filter(|line| !line.trim().is_empty());
        let invalid = || {
            ManagedDistroError::InvalidDistributionList(
                "unrecognized WSL distribution table".into(),
            )
        };
        let first = lines.next().ok_or_else(invalid)?;
        let first_cols: Vec<&str> = first.split_whitespace().collect();
        // Require an explicit known `wsl --list --verbose` header and matching
        // row structure so malformed prose (e.g. `Error code 2`) can never be
        // misparsed as a distribution row.
        let allowed_states: &[&str] = if first.starts_with("  ")
            && first_cols.as_slice() == ["NAME", "STATE", "VERSION"]
        {
            &[
                "Running",
                "Stopped",
                "Installing",
                "Uninstalling",
                "Converting",
                "Exporting",
                "Compacting",
            ]
        } else if first.starts_with("  ") && first_cols.as_slice() == ["名前", "状態", "バージョン"]
        {
            &[
                "実行中",
                "停止",
                "インストール中",
                "アンインストール中",
                "変換中",
                "エクスポート中",
                "圧縮中",
            ]
        } else {
            return Err(invalid());
        };
        let data_lines: Vec<&str> = lines.collect();
        // Require the two-character default-marker prefix (`* ` or `  `), a
        // known WSL state for the header locale, and a canonical version token.
        let valid_rows = data_lines.iter().all(|row| {
            let has_prefix = row.starts_with("* ") || row.starts_with("  ");
            let mut tokens = row.split_whitespace().rev();
            let valid_version = matches!(tokens.next(), Some("1" | "2"));
            let valid_state = tokens
                .next()
                .is_some_and(|state| allowed_states.contains(&state));
            has_prefix && valid_version && valid_state
        });
        if !valid_rows {
            return Err(invalid());
        }
        let row_count = data_lines.len();
        let installed =
            distributions(output).map_err(ManagedDistroError::InvalidDistributionList)?;
        if installed.is_empty()
            || installed.len() != row_count
            || installed.iter().any(|distro| distro.name.contains("  "))
        {
            return Err(invalid());
        }
        Self::from_distributions(installed)
    }

    /// Construct a confirmed-empty inventory from a recognized
    /// no-distributions `wsl.exe` diagnostic so first-time callers can plan an
    /// import without treating arbitrary blank output as vacant.
    pub fn from_no_distributions_diagnostic(detail: &str) -> Result<Self> {
        if WslOnboardingStatus::for_wsl(WslPrerequisiteProbe::Failed(detail))
            == WslOnboardingStatus::WslInstalled
        {
            Ok(Self {
                installed: Vec::new(),
            })
        } else {
            Err(ManagedDistroError::InvalidDistributionList(
                "unrecognized no-distributions diagnostic".into(),
            ))
        }
    }

    /// For live observations, an empty list requires a recognized
    /// no-distributions diagnostic.
    pub(crate) fn from_distributions(installed: Vec<Distribution>) -> Result<Self> {
        if installed
            .iter()
            .any(|distro| !valid_inventory_distro_name(&distro.name))
        {
            return Err(ManagedDistroError::InvalidDistributionList(
                "invalid WSL distribution name".into(),
            ));
        }
        if installed
            .iter()
            .any(|distro| !valid_inventory_wsl_version(distro.version))
        {
            return Err(ManagedDistroError::InvalidDistributionList(
                "WSL distribution version must be 1 or 2".into(),
            ));
        }
        Ok(Self { installed })
    }

    #[cfg(any(windows, test))]
    pub(crate) fn contains_name(&self, name: &str) -> bool {
        self.installed
            .iter()
            .any(|distro| distro.name.eq_ignore_ascii_case(name))
    }

    pub fn verify_ownership<'a>(
        &'a self,
        layout: &ManagedDistroLayout,
        marker: Option<&'a ManagedDistroMetadata>,
        registration: Option<&ManagedDistroRegistration<'_>>,
    ) -> Result<VerifiedManagedDistro<'a>> {
        let mut matching = self
            .installed
            .iter()
            .filter(|distro| distro.name.eq_ignore_ascii_case(layout.distro_name()));
        let (distro, marker, registration) = match (matching.next(), marker, registration) {
            (None, _, None) => return Err(ManagedDistroError::NotRegistered),
            (Some(distro), Some(marker), Some(registration)) if matching.next().is_none() => {
                (distro, marker, registration)
            }
            _ => return Err(ManagedDistroError::UnmanagedDistroCollision),
        };
        if marker.schema_version != MANAGED_DISTRO_MARKER_SCHEMA
            || marker.created_by != MANAGED_DISTRO_MARKER_CREATOR
            || !marker
                .distro_name
                .eq_ignore_ascii_case(layout.distro_name())
            || !path_matches(&marker.install_dir, layout.install_dir())
            || !valid_sha256(&marker.rootfs_sha256)
            || !valid_mars_version(&marker.mars_version)
            || !registration_matches(layout, registration)
            || !guid(&marker.registration_id)
                .zip(guid(registration.id))
                .is_some_and(|(marker_id, live_id)| marker_id.eq_ignore_ascii_case(live_id))
        {
            return Err(ManagedDistroError::UnmanagedDistroCollision);
        }
        if distro.version != 2 {
            return Err(ManagedDistroError::WslVersionMismatch {
                found: distro.version,
            });
        }
        Ok(VerifiedManagedDistro {
            name: &distro.name,
            marker,
        })
    }
}

/// Snapshot of one unambiguous WSL2 registration with a matching marker.
/// Holding this value does not keep the native registration from changing.
#[derive(Debug)]
pub struct VerifiedManagedDistro<'a> {
    name: &'a str,
    marker: &'a ManagedDistroMetadata,
}

impl VerifiedManagedDistro<'_> {
    /// Readiness probe for an already registered, owned distro.
    pub fn readiness_probe_argv(&self) -> Vec<String> {
        readiness_probe_argv(self.name)
    }
}

/// Planned arguments for the resolved system `wsl.exe`, excluding the executable.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct ManagedDistroImportPlan {
    pub argv: Vec<String>,
    pub readiness_probe_argv: Vec<String>,
}

/// Cross-host or staged import plan keeping the verified source archive path
/// distinct from the Windows import destination path.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct StagedManagedDistroImportPlan {
    pub verified_source_path: String,
    pub staged_import_path: String,
    pub staged_copy_requires_verification: bool,
    #[serde(flatten)]
    pub plan: ManagedDistroImportPlan,
}

/// Only a vacant name can be imported. An existing owned registration also
/// requires an explicit lifecycle operation before a new import can proceed.
pub fn plan_managed_distro_import(
    layout: &ManagedDistroLayout,
    archive: &VerifiedRootfsArchive<'_>,
    inventory: &ManagedDistroInventory,
    marker: Option<&ManagedDistroMetadata>,
    registration: Option<&ManagedDistroRegistration<'_>>,
) -> Result<ManagedDistroImportPlan> {
    Ok(
        plan_managed_distro_staged_import(layout, archive, None, inventory, marker, registration)?
            .plan,
    )
}

pub(crate) fn validate_windows_rootfs_path(path: &str) -> Result<String> {
    if path.ends_with(['\\', '/']) {
        return Err(ManagedDistroError::InvalidRootfsPath);
    }
    local_drive_path(path)
        .filter(|validated| validated.len() > 3 && !is_virtual_disk(validated))
        .ok_or(ManagedDistroError::InvalidRootfsPath)
}

/// The import plan omits `--vhd`, so WSL refuses virtual disk files.
fn is_virtual_disk(path: &str) -> bool {
    let name = path.rsplit('\\').next().unwrap_or_default();
    let name = name.to_ascii_lowercase();
    name.ends_with(".vhd") || name.ends_with(".vhdx")
}

/// Unicode-aware case-insensitive comparison of one Windows path component.
fn windows_segment_eq(left: &str, right: &str) -> bool {
    left.eq_ignore_ascii_case(right)
        || left.to_uppercase() == right.to_uppercase()
        || left.to_lowercase() == right.to_lowercase()
}

/// Whether normalized Windows paths are equal or one contains the other,
/// ignoring Unicode case and matching only whole components.
fn paths_overlap(left: &str, right: &str) -> bool {
    left.split('\\')
        .zip(right.split('\\'))
        .all(|(left, right)| windows_segment_eq(left, right))
}

/// Plan an import when the archive is verified locally and optionally staged
/// to a separate Windows path. A separate destination must be re-verified on
/// Windows before running `wsl --import`.
pub fn plan_managed_distro_staged_import(
    layout: &ManagedDistroLayout,
    archive: &VerifiedRootfsArchive<'_>,
    windows_staging_path: Option<&str>,
    inventory: &ManagedDistroInventory,
    marker: Option<&ManagedDistroMetadata>,
    registration: Option<&ManagedDistroRegistration<'_>>,
) -> Result<StagedManagedDistroImportPlan> {
    let verified_source_path = archive
        .verified_source_path
        .to_str()
        .ok_or(ManagedDistroError::InvalidRootfsPath)?;
    let import_path = windows_staging_path.unwrap_or(verified_source_path);
    let staged_import_path = validate_windows_rootfs_path(import_path)?;
    if paths_overlap(&staged_import_path, layout.install_dir()) {
        return Err(ManagedDistroError::InvalidRootfsPath);
    }
    match inventory.verify_ownership(layout, marker, registration) {
        Ok(_) => return Err(ManagedDistroError::AlreadyRegistered),
        Err(ManagedDistroError::NotRegistered) => {}
        Err(error) => return Err(error),
    }
    let plan = ManagedDistroImportPlan {
        argv: strings(&[
            "--import",
            layout.distro_name(),
            layout.install_dir(),
            &staged_import_path,
            "--version",
            "2",
        ]),
        readiness_probe_argv: readiness_probe_argv(layout.distro_name()),
    };
    Ok(StagedManagedDistroImportPlan {
        verified_source_path: verified_source_path.to_owned(),
        staged_import_path,
        staged_copy_requires_verification: import_path != verified_source_path,
        plan,
    })
}

pub fn plan_managed_distro_terminate(distro: &VerifiedManagedDistro<'_>) -> Vec<String> {
    strings(&["--terminate", distro.name])
}

pub fn plan_managed_distro_unregister(distro: &VerifiedManagedDistro<'_>) -> Vec<String> {
    strings(&["--unregister", distro.name])
}

// Set the same user-manager environment as the guest route before entering the
// scope. Noninteractive WSL invocations can lack the session bus variables.
const START_READINESS_SCOPE: &str = r#"
import os
import sys
uid = os.getuid()
if uid == 0:
    raise SystemExit('Managed WSL requires a non-root default user')
runtime = f'/run/user/{uid}'
os.environ['XDG_RUNTIME_DIR'] = runtime
os.environ['DBUS_SESSION_BUS_ADDRESS'] = f'unix:path={runtime}/bus'
program = '/usr/bin/systemd-run'
os.execv(program, [program, '--user', '--scope', '--quiet', '--collect', '-p',
                   'Delegate=yes', '--', '/usr/bin/python3', '-I', '-c', sys.argv[1]])
"#;

const CHECK_READINESS_SCOPE: &str = r#"
import os
from pathlib import Path
entries = Path('/proc/self/cgroup').read_text().splitlines()
if len(entries) != 1 or not entries[0].startswith('0::/'):
    raise SystemExit('Managed WSL requires unified cgroup v2')
scope = Path('/sys/fs/cgroup') / entries[0][4:]
if not scope.name.endswith('.scope') or not os.access(scope / 'cgroup.subtree_control', os.W_OK):
    raise SystemExit('Managed WSL requires writable cgroup v2 scope delegation')
"#;

fn readiness_probe_argv(name: &str) -> Vec<String> {
    strings(&[
        "--distribution",
        name,
        "--cd",
        "/",
        "--exec",
        "/usr/bin/python3",
        "-I",
        "-c",
        START_READINESS_SCOPE,
        CHECK_READINESS_SCOPE,
    ])
}

/// Source of the host result. A missing system executable must be observed
/// separately from a failed invocation.
#[derive(Debug, Clone, Copy)]
pub enum WslPrerequisiteProbe<'a> {
    Succeeded,
    MissingExecutable,
    Failed(&'a str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WslOnboardingStatus {
    WslInstalled,
    WslMissing,
    VirtualizationBlocked,
    WslUpdateRequired,
    WslProbeFailed,
    ManagedDistroReady,
    ManagedDistroNotProvisioned,
    ManagedDistroUpgradeNeeded,
    ManagedDistroReadinessUnverified,
    UnmanagedDistroCollision,
    WslVersionMismatch,
}

impl WslOnboardingStatus {
    pub fn for_wsl(probe: WslPrerequisiteProbe<'_>) -> Self {
        let detail = match probe {
            WslPrerequisiteProbe::Succeeded => return Self::WslInstalled,
            WslPrerequisiteProbe::MissingExecutable => return Self::WslMissing,
            WslPrerequisiteProbe::Failed(detail) => detail,
        };
        // Preserve the whole retained payload, including codes after the exit-status prefix.
        let detail: String = detail
            .chars()
            .filter(|c| !c.is_control())
            .map(|c| c.to_ascii_lowercase())
            .collect();
        let contains = |needles: &[&str]| needles.iter().any(|needle| detail.contains(needle));
        if contains(&[
            "0x8007019e",
            "wsl_e_wsl_optional_component_required",
            "wsl optional component",
            "subsystem for linux optional component",
            "windows subsystem for linux is not installed",
        ]) {
            Self::WslMissing
        } else if contains(&[
            "0x80370102",
            "hcs_e_hyperv_not_installed",
            "virtualization is disabled",
            "enable virtualization",
            "virtual machine platform",
            "required feature is not installed",
        ]) {
            Self::VirtualizationBlocked
        } else if contains(&[
            "0x800701bc",
            "wsl_e_kernel_update_required",
            "kernel component update",
            "requires an update to its kernel",
            "wsl --update",
            "wsl.exe --update",
            "wsl needs to be updated",
        ]) {
            Self::WslUpdateRequired
        } else if is_no_distributions_diagnostic(&detail) {
            Self::WslInstalled
        } else {
            Self::WslProbeFailed
        }
    }

    /// Evaluate an ownership observation against the desired release. A
    /// current marker alone cannot establish guest readiness.
    pub fn for_managed_distro(
        ownership: Result<VerifiedManagedDistro<'_>>,
        spec: &ManagedDistroRootfsSpec,
        mars_version: &str,
        readiness_probe_passed: bool,
    ) -> Result<Self> {
        spec.validate()?;
        if !valid_mars_version(mars_version) {
            return Err(ManagedDistroError::InvalidMarker);
        }
        Ok(match ownership {
            Ok(distro)
                if distro.marker.rootfs_sha256 != spec.expected_sha256
                    || distro.marker.mars_version != mars_version =>
            {
                Self::ManagedDistroUpgradeNeeded
            }
            Ok(_) if readiness_probe_passed => Self::ManagedDistroReady,
            Ok(_) => Self::ManagedDistroReadinessUnverified,
            Err(ManagedDistroError::NotRegistered) => Self::ManagedDistroNotProvisioned,
            Err(ManagedDistroError::UnmanagedDistroCollision) => Self::UnmanagedDistroCollision,
            Err(ManagedDistroError::WslVersionMismatch { .. }) => Self::WslVersionMismatch,
            Err(error) => return Err(error),
        })
    }

    pub fn remediation(self) -> Option<&'static str> {
        Some(match self {
            Self::WslInstalled | Self::ManagedDistroReady => return None,
            Self::WslMissing => "Run wsl --install --no-distribution in an elevated terminal. Restart Windows when prompted, then check again.",
            Self::VirtualizationBlocked => "Enable hardware virtualization in UEFI and turn on Virtual Machine Platform in Windows Features. Restart Windows and check again.",
            Self::WslUpdateRequired => "Run wsl --update, then check again.",
            Self::WslProbeFailed => "Check the WSL error in Windows and retry setup.",
            Self::ManagedDistroNotProvisioned => "Provision the dedicated MARS WSL2 distro in setup.",
            Self::ManagedDistroUpgradeNeeded => "The dedicated distro's version or rootfs does not match this MARS release. Re-provisioning it in MARS setup discards ephemeral data inside the managed distro (mars-runtime by default); copy out anything you need first.",
            Self::ManagedDistroReadinessUnverified => "Retry the readiness check for the dedicated MARS distro in setup.",
            Self::UnmanagedDistroCollision => "Choose a vacant name for the dedicated MARS distro. Keep the existing distribution intact.",
            Self::WslVersionMismatch => "Run wsl --set-version <distro> 2 with the dedicated distro's name to convert it back to WSL2, then check again.",
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WslOnboardingCheck {
    pub status: WslOnboardingStatus,
    pub remediation: Option<String>,
}

impl From<WslOnboardingStatus> for WslOnboardingCheck {
    fn from(status: WslOnboardingStatus) -> Self {
        Self {
            status,
            remediation: status.remediation().map(str::to_owned),
        }
    }
}

/// A missing `wsl.exe` cannot run `wsl --install`, so it needs its own advice.
const MISSING_EXECUTABLE_REMEDIATION: &str = "wsl.exe was not found. Install or enable the Windows Subsystem for Linux feature in Windows Features, or update Windows. Restart Windows when prompted, then check again.";

/// Separate checklist rows let setup show the host prerequisite even when
/// the managed distro cannot yet be assessed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WslOnboardingChecklist {
    pub wsl: WslOnboardingCheck,
    pub managed_distro: Option<WslOnboardingCheck>,
}

impl WslOnboardingChecklist {
    pub fn new(
        probe: WslPrerequisiteProbe<'_>,
        distro_status: Option<WslOnboardingStatus>,
    ) -> Self {
        let status = WslOnboardingStatus::for_wsl(probe);
        let mut wsl = WslOnboardingCheck::from(status);
        if matches!(probe, WslPrerequisiteProbe::MissingExecutable) {
            wsl.remediation = Some(MISSING_EXECUTABLE_REMEDIATION.to_owned());
        }
        Self {
            wsl,
            managed_distro: distro_status
                .filter(|_| status == WslOnboardingStatus::WslInstalled)
                .map(Into::into),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOCAL_APP_DATA: &str = r"C:\Users\Example User\AppData\Local";
    const INSTALL_DIR: &str = r"C:\Users\Example User\AppData\Local\MARS\wsl-runtime\mars-runtime";
    const ROOTFS_PATH: &str = r"C:\MARS Downloads\rootfs.tar";
    const ROOTFS_SHA: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    const MARS_VERSION: &str = "0.4.0";
    const REGISTRATION_ID: &str = "{4ae61eef-23cb-4362-b23d-e3f1cdb5ade1}";
    const DISTRO: &str = MARS_MANAGED_WSL_DISTRO_NAME;

    fn layout() -> ManagedDistroLayout {
        ManagedDistroLayout::new(LOCAL_APP_DATA, DISTRO, INSTALL_DIR).unwrap()
    }

    fn spec() -> ManagedDistroRootfsSpec {
        ManagedDistroRootfsSpec {
            version_tag: "v1.0.0+build.1".into(),
            expected_sha256: ROOTFS_SHA.into(),
            expected_size_bytes: 3,
        }
    }

    fn archive_for_planning<'a>(
        path: &'a str,
        spec: &'a ManagedDistroRootfsSpec,
    ) -> VerifiedRootfsArchive<'a> {
        // Exercise Windows argv planning on any host. The verifier is tested
        // separately against real files in the host's native path syntax.
        VerifiedRootfsArchive {
            verified_source_path: Path::new(path),
            spec,
        }
    }

    fn registration() -> ManagedDistroRegistration<'static> {
        ManagedDistroRegistration {
            distro_name: DISTRO,
            id: REGISTRATION_ID,
            install_dir: INSTALL_DIR,
        }
    }

    fn inventory(rows: &str) -> ManagedDistroInventory {
        ManagedDistroInventory::from_wsl_list(&format!("  NAME   STATE   VERSION\n{rows}")).unwrap()
    }

    #[test]
    fn safe_distro_names_are_bounded_and_cannot_be_options() {
        for name in [DISTRO, "MARS_Runtime-2", &"a".repeat(128)] {
            assert!(validate_managed_distro_name(name).is_ok(), "{name}");
        }
        for name in [
            "",
            "--shutdown",
            "_name",
            "name with a space",
            "name\t",
            "name\0",
            "name\n",
            "name.exe",
            "name/path",
            "名前",
            "Legacy",
            "legacy",
            "LEGACY",
            &"a".repeat(129),
        ] {
            assert!(
                matches!(
                    validate_managed_distro_name(name),
                    Err(ManagedDistroError::InvalidDistroName)
                ),
                "{name:?}"
            );
        }
    }

    #[test]
    fn install_dir_is_the_exact_private_layout() {
        let layout = ManagedDistroLayout::new(
            LOCAL_APP_DATA,
            DISTRO,
            "c:/users/Example User/AppData/Local/MARS/wsl-runtime/MARS-RUNTIME",
        )
        .unwrap();
        assert_eq!(
            layout.install_dir(),
            r"c:\users\Example User\AppData\Local\MARS\wsl-runtime\MARS-RUNTIME"
        );
        for path in [
            r"C:\",
            r"C:\Windows",
            r"C:\Program Files",
            r"C:\Users\Example User",
            r"\\server\share\MARS\wsl-runtime\mars-runtime",
            r"\\?\C:\Users\Example User\AppData\Local\MARS\wsl-runtime\mars-runtime",
            r"C:\Users\Example User\AppData\Local\MARS\wsl-runtime",
            r"C:\Users\Example User\AppData\Local\MARS\wsl-runtime\..\wsl-runtime\mars-runtime",
            r"C:\Users\Example User\AppData\Local\MARS\wsl-runtime\mars-runtime.",
            r"C:\Users\Example User\AppData\Local\MARS\wsl-runtime\mars-runtime:stream",
            r"C:\Users\Example User\AppData\Local\MARS\wsl-runtime\mars-runtime\nested",
            r"C:\Users\Example User\AppData\Local2\MARS\wsl-runtime\mars-runtime",
            r"C:\Users\Example User\AppData\Local\MARS\wsl-runtime\ubuntu",
        ] {
            assert!(
                matches!(
                    ManagedDistroLayout::new(LOCAL_APP_DATA, DISTRO, path),
                    Err(ManagedDistroError::InvalidInstallDir)
                ),
                "{path}"
            );
        }
        for base in [r"C:\Windows", r"D:\Program Files (x86)", r"\\server\share"] {
            let candidate = format!(r"{base}\MARS\wsl-runtime\{DISTRO}");
            assert!(ManagedDistroLayout::new(base, DISTRO, &candidate).is_err());
        }
    }

    #[test]
    fn rootfs_spec_requires_exact_tag_digest_and_strict_size() {
        assert!(spec().validate().is_ok());
        for version_tag in ["", ">=1.0", "1.0.*", "version two", "v1\n"] {
            assert!(ManagedDistroRootfsSpec {
                version_tag: version_tag.into(),
                ..spec()
            }
            .validate()
            .is_err());
        }
        for expected_sha256 in ["a".repeat(63), "G".repeat(64), ROOTFS_SHA.to_uppercase()] {
            assert!(ManagedDistroRootfsSpec {
                expected_sha256,
                ..spec()
            }
            .validate()
            .is_err());
        }
        for expected_size_bytes in [0, MAX_ROOTFS_ARCHIVE_BYTES] {
            assert!(ManagedDistroRootfsSpec {
                expected_size_bytes,
                ..spec()
            }
            .validate()
            .is_err());
        }
    }

    #[test]
    fn archive_verifier_checks_sha256_and_refuses_size_mismatch() {
        let temp = tempfile::tempdir().unwrap();
        let archive = temp.path().join("rootfs.tar");
        fs::write(&archive, b"abc").unwrap();
        let spec = spec();
        let verified = verify_rootfs_archive_sha256(&archive, &spec).unwrap();
        assert_eq!(verified.verified_source_path, archive);
        assert_eq!(verified.spec(), &spec);
        fs::write(&archive, b"abd").unwrap();
        assert!(matches!(
            verify_rootfs_archive_sha256(&archive, &spec),
            Err(ManagedDistroError::RootfsSha256Mismatch)
        ));
        fs::write(&archive, b"abcd").unwrap();
        assert!(matches!(
            verify_rootfs_archive_sha256(&archive, &spec),
            Err(ManagedDistroError::RootfsSizeMismatch {
                expected: 3,
                observed: 4
            })
        ));
        assert!(matches!(
            verify_rootfs_archive_sha256(temp.path(), &spec),
            Err(ManagedDistroError::RootfsNotRegular)
        ));
    }

    #[test]
    fn import_only_targets_a_vacant_name_and_preserves_literal_paths() {
        let install = layout();
        let inventory = inventory("* Ubuntu 24.04  Running  2\n");
        let archive_spec = spec();
        let archive = archive_for_planning(ROOTFS_PATH, &archive_spec);
        let plan = plan_managed_distro_import(&install, &archive, &inventory, None, None).unwrap();
        let staged =
            plan_managed_distro_staged_import(&install, &archive, None, &inventory, None, None)
                .unwrap();
        assert_eq!(staged.verified_source_path, ROOTFS_PATH);
        assert_eq!(staged.staged_import_path, ROOTFS_PATH);
        assert!(!staged.staged_copy_requires_verification);
        assert_eq!(staged.plan, plan);
        assert_eq!(
            plan.argv,
            [
                "--import",
                DISTRO,
                INSTALL_DIR,
                ROOTFS_PATH,
                "--version",
                "2"
            ]
        );
        assert_eq!(
            &plan.readiness_probe_argv[..5],
            ["--distribution", DISTRO, "--cd", "/", "--exec"]
        );
        assert_eq!(
            &plan.readiness_probe_argv[5..],
            [
                "/usr/bin/python3",
                "-I",
                "-c",
                START_READINESS_SCOPE,
                CHECK_READINESS_SCOPE,
            ]
        );
        for path in ["--help", r"C:\", "C:/"] {
            let archive = archive_for_planning(path, &archive_spec);
            assert!(matches!(
                plan_managed_distro_import(&install, &archive, &inventory, None, None),
                Err(ManagedDistroError::InvalidRootfsPath)
            ));
        }
    }

    fn staged_import(path: &str) -> Result<StagedManagedDistroImportPlan> {
        let archive_spec = spec();
        let archive = archive_for_planning(ROOTFS_PATH, &archive_spec);
        plan_managed_distro_staged_import(
            &layout(),
            &archive,
            Some(path),
            &other_distro_inventory(),
            None,
            None,
        )
    }

    fn other_distro_inventory() -> ManagedDistroInventory {
        inventory("* Ubuntu  Running  2\n")
    }

    #[test]
    fn archive_only_import_refuses_virtual_disks() {
        for path in [
            r"C:\staging\rootfs.vhd",
            r"C:\staging\rootfs.VHD",
            r"C:\staging\rootfs.vhdx",
            r"C:\staging\rootfs.VHDX",
            "C:/staging/rootfs.VhDx",
        ] {
            assert!(
                matches!(
                    validate_windows_rootfs_path(path),
                    Err(ManagedDistroError::InvalidRootfsPath)
                ),
                "{path}"
            );
            assert!(
                matches!(
                    staged_import(path),
                    Err(ManagedDistroError::InvalidRootfsPath)
                ),
                "{path}"
            );
        }
        for path in [r"C:\staging.vhdx\rootfs.tar", r"C:\staging\rootfs.vhd.tar"] {
            assert!(staged_import(path).is_ok(), "{path}");
        }
    }

    #[test]
    fn import_refuses_archives_overlapping_the_install_dir() {
        for path in [
            INSTALL_DIR.to_owned(),
            INSTALL_DIR.to_ascii_uppercase(),
            format!(r"{INSTALL_DIR}\rootfs.tar.gz"),
            r"c:\users\example user\appdata\local\mars\wsl-runtime\MARS-RUNTIME\rootfs.tar.gz"
                .to_owned(),
            format!("{}/nested/rootfs.tar", INSTALL_DIR.replace('\\', "/")),
            r"C:\Users\Example User\AppData\Local\MARS\wsl-runtime".to_owned(),
            r"c:\USERS".to_owned(),
        ] {
            // Both the direct source path and a separately staged one.
            let archive_spec = spec();
            let direct = archive_for_planning(&path, &archive_spec);
            assert!(
                matches!(
                    plan_managed_distro_import(
                        &layout(),
                        &direct,
                        &other_distro_inventory(),
                        None,
                        None,
                    ),
                    Err(ManagedDistroError::InvalidRootfsPath)
                ),
                "{path}"
            );
            assert!(
                matches!(
                    staged_import(&path),
                    Err(ManagedDistroError::InvalidRootfsPath)
                ),
                "{path}"
            );
        }
        for path in [
            format!(r"{INSTALL_DIR}-staging\rootfs.tar.gz"),
            format!("{INSTALL_DIR}.tar.gz"),
            r"C:\Users\Example User\AppData\Local\MARS\wsl".to_owned(),
        ] {
            assert!(staged_import(&path).is_ok(), "{path}");
        }
    }

    #[test]
    fn import_overlap_ignores_unicode_case() {
        const BASE: &str = r"C:\Users\Élodie\AppData\Local";
        let install_dir = format!(r"{BASE}\MARS\wsl-runtime\{DISTRO}");
        let layout = ManagedDistroLayout::new(BASE, DISTRO, &install_dir).unwrap();
        let archive_spec = spec();
        let archive = archive_for_planning(ROOTFS_PATH, &archive_spec);
        let staged = |path: &str| {
            plan_managed_distro_staged_import(
                &layout,
                &archive,
                Some(path),
                &other_distro_inventory(),
                None,
                None,
            )
        };
        assert!(matches!(
            staged(r"C:\Users\élodie\AppData\Local\MARS\wsl-runtime\mars-runtime\rootfs.tar.gz"),
            Err(ManagedDistroError::InvalidRootfsPath)
        ));
        assert!(staged(r"C:\Users\élodie\staging\rootfs.tar.gz").is_ok());
    }

    #[test]
    fn inventory_refuses_malformed_names() {
        let entry = |name: &str| {
            ManagedDistroInventory::from_distributions(vec![Distribution {
                name: name.into(),
                version: 2,
                default: false,
            }])
        };
        let max_valid = "a".repeat(256);
        assert!(entry(&max_valid).is_ok());
        assert!(matches!(
            validate_windows_rootfs_path(r"C:\staging\"),
            Err(ManagedDistroError::InvalidRootfsPath)
        ));
        assert!(matches!(
            validate_windows_rootfs_path("C:/staging/"),
            Err(ManagedDistroError::InvalidRootfsPath)
        ));
        let too_long = "a".repeat(257);
        for name in [
            "",
            ".",
            "..",
            "mars-runtime,Ubuntu",
            "foo/bar",
            r"foo\bar",
            "foo;bar",
            "foo:bar",
            "foo*",
            "foo?",
            "foo\"bar",
            "foo<bar",
            "foo>bar",
            "foo|bar",
            "Ubuntu  24.04",
            "Ubuntu\t24.04",
            "Ubuntu\r24.04",
            "Ubuntu\n24.04",
            "Ubuntu\u{00a0}24.04",
            "Ubuntu\u{3000}24.04",
            "Ubuntu\0",
            "Ubuntu\u{0085}",
            &too_long,
        ] {
            assert!(
                matches!(
                    entry(name),
                    Err(ManagedDistroError::InvalidDistributionList(_))
                ),
                "{name:?}"
            );
        }
        for name in ["Ubuntu 24.04", &"a".repeat(255)] {
            assert!(entry(name).is_ok(), "{name}");
        }
    }

    #[test]
    fn inventory_refuses_padded_names_before_matching() {
        for name in ["mars-runtime ", " mars-runtime", "   "] {
            assert!(matches!(
                ManagedDistroInventory::from_distributions(vec![Distribution {
                    name: name.into(),
                    version: 2,
                    default: false,
                }]),
                Err(ManagedDistroError::InvalidDistributionList(_))
            ));
        }
    }

    #[test]
    fn inventory_refuses_default_marker_names_and_unknown_versions() {
        for (name, version) in [
            ("* mars-runtime", 2),
            ("*mars-runtime", 2),
            ("Ubuntu", 0),
            ("Ubuntu", 3),
            ("Ubuntu", 255),
        ] {
            assert!(
                matches!(
                    ManagedDistroInventory::from_distributions(vec![Distribution {
                        name: name.into(),
                        version,
                        default: false,
                    }]),
                    Err(ManagedDistroError::InvalidDistributionList(_))
                ),
                "{name}:{version}"
            );
        }
        for row in [
            "* * mars-runtime  Stopped  2",
            "  Ubuntu  Stopped  0",
            "  Ubuntu  Stopped  3",
            "  Ubuntu  Stopped  255",
        ] {
            let table = format!("  NAME   STATE   VERSION\n{row}\n");
            assert!(
                ManagedDistroInventory::from_wsl_list(&table).is_err(),
                "{row}"
            );
        }
    }

    #[test]
    fn collision_refuses_unmanaged_replaced_and_ambiguous_registrations() {
        let install = layout();
        let list = inventory("* Ubuntu  Running  2\n  MARS-RUNTIME  Stopped  2\n");
        let registration = registration();
        let marker =
            ManagedDistroMetadata::new(&install, &spec(), MARS_VERSION, &registration).unwrap();
        assert!(matches!(
            plan_managed_distro_import(
                &install,
                &archive_for_planning(ROOTFS_PATH, &spec()),
                &list,
                None,
                Some(&registration)
            ),
            Err(ManagedDistroError::UnmanagedDistroCollision)
        ));
        assert!(matches!(
            list.verify_ownership(&install, Some(&marker), None),
            Err(ManagedDistroError::UnmanagedDistroCollision)
        ));
        for observation in [
            ManagedDistroRegistration {
                id: "4ae61eef-23cb-4362-b23d-e3f1cdb5ade2",
                ..registration
            },
            ManagedDistroRegistration {
                install_dir: r"C:\Users\Example User\Ubuntu",
                ..registration
            },
            ManagedDistroRegistration {
                distro_name: "Ubuntu",
                ..registration
            },
        ] {
            assert!(matches!(
                list.verify_ownership(&install, Some(&marker), Some(&observation)),
                Err(ManagedDistroError::UnmanagedDistroCollision)
            ));
        }
        for unexpected_marker in [
            ManagedDistroMetadata {
                schema_version: 2,
                ..marker.clone()
            },
            ManagedDistroMetadata {
                created_by: "other".into(),
                ..marker.clone()
            },
            ManagedDistroMetadata {
                distro_name: "Ubuntu".into(),
                ..marker.clone()
            },
            ManagedDistroMetadata {
                install_dir: r"C:\Windows".into(),
                ..marker.clone()
            },
            ManagedDistroMetadata {
                rootfs_sha256: "bad".into(),
                ..marker.clone()
            },
        ] {
            assert!(matches!(
                list.verify_ownership(&install, Some(&unexpected_marker), Some(&registration)),
                Err(ManagedDistroError::UnmanagedDistroCollision)
            ));
        }
        let ambiguous = inventory("  mars-runtime  Running  2\n  MARS-runtime  Stopped  2\n");
        assert!(matches!(
            ambiguous.verify_ownership(&install, Some(&marker), Some(&registration)),
            Err(ManagedDistroError::UnmanagedDistroCollision)
        ));
        assert!(matches!(
            ManagedDistroInventory::from_distributions(vec![])
                .unwrap()
                .verify_ownership(&install, Some(&marker), Some(&registration)),
            Err(ManagedDistroError::UnmanagedDistroCollision)
        ));
    }

    #[test]
    fn matching_marker_allows_exact_lifecycle_argv_but_no_overwrite() {
        let install = layout();
        let list = inventory("  MARS-RUNTIME  Stopped  2\n");
        let registration = registration();
        let marker =
            ManagedDistroMetadata::new(&install, &spec(), MARS_VERSION, &registration).unwrap();
        let json = serde_json::to_string(&marker).unwrap();
        let marker: ManagedDistroMetadata = serde_json::from_str(&json).unwrap();
        assert_eq!(marker.created_by, "mars-managed-wsl-distro");
        let observed = ManagedDistroRegistration {
            id: "4AE61EEF-23CB-4362-B23D-E3F1CDB5ADE1",
            ..registration
        };
        let owned = list
            .verify_ownership(&install, Some(&marker), Some(&observed))
            .unwrap();
        assert_eq!(
            plan_managed_distro_terminate(&owned),
            ["--terminate", "MARS-RUNTIME"]
        );
        assert_eq!(
            plan_managed_distro_unregister(&owned),
            ["--unregister", "MARS-RUNTIME"]
        );
        assert!(matches!(
            plan_managed_distro_import(
                &install,
                &archive_for_planning(ROOTFS_PATH, &spec()),
                &list,
                Some(&marker),
                Some(&observed)
            ),
            Err(ManagedDistroError::AlreadyRegistered)
        ));
    }

    #[test]
    fn onboarding_classifies_host_observations() {
        use WslOnboardingStatus::*;
        use WslPrerequisiteProbe::*;
        for (probe, expected) in [
            (Succeeded, WslInstalled),
            (MissingExecutable, WslMissing),
            (
                Failed("Wsl/WSL_E_WSL_OPTIONAL_COMPONENT_REQUIRED"),
                WslMissing,
            ),
            (
                Failed("The Windows Subsystem for Linux is not installed"),
                WslMissing,
            ),
            (
                Failed("Wsl/Service/CreateInstance/CreateVm/HCS_E_HYPERV_NOT_INSTALLED"),
                VirtualizationBlocked,
            ),
            (
                Failed("Enable the Virtual Machine Platform optional component and enable virtualization in the BIOS."),
                VirtualizationBlocked,
            ),
            (
                Failed("WSL 2 requires an update to its kernel component. 0x800701bc"),
                WslUpdateRequired,
            ),
            (
                Failed("Windows Subsystem for Linux has no installed distributions."),
                WslInstalled,
            ),
            (Failed("access denied"), WslProbeFailed),
        ] {
            assert_eq!(WslOnboardingStatus::for_wsl(probe), expected);
        }
        let checklist =
            WslOnboardingChecklist::new(MissingExecutable, Some(ManagedDistroNotProvisioned));
        assert!(checklist.managed_distro.is_none());
    }

    #[test]
    fn missing_executable_remediation_does_not_ask_to_run_wsl() {
        let checklist = WslOnboardingChecklist::new(WslPrerequisiteProbe::MissingExecutable, None);
        assert_eq!(checklist.wsl.status, WslOnboardingStatus::WslMissing);
        let remediation = checklist.wsl.remediation.unwrap();
        assert!(!remediation.contains("wsl --install"), "{remediation}");
        assert!(remediation.contains("Windows Subsystem for Linux feature"));
        assert!(remediation.contains("update Windows"));
    }

    #[test]
    fn wsl1_remediation_converts_the_owned_distro_in_place() {
        let remediation = WslOnboardingStatus::WslVersionMismatch
            .remediation()
            .unwrap();
        assert!(remediation.contains("wsl --set-version <distro> 2"));
    }

    #[test]
    fn release_mismatch_remediation_warns_about_data_loss() {
        let remediation = WslOnboardingStatus::ManagedDistroUpgradeNeeded
            .remediation()
            .unwrap();
        assert!(remediation.contains("version or rootfs does not match"));
        assert!(remediation.contains("discards ephemeral data"));
        assert!(remediation.contains("mars-runtime"));
    }

    #[test]
    fn onboarding_classifies_formatted_missing_component_diagnostics() {
        use crate::wsl_route::distributions::format_probe_failure_detail;

        let upstream = "This application requires the Windows Subsystem for Linux Optional Component.\n\
                        To install, please run: wsl.exe --install --no-distribution\n\
                        For information on key differences with WSL 2 please visit https://aka.ms/wsl2\n\
                        Error code: Wsl/WSL_E_WSL_OPTIONAL_COMPONENT_REQUIRED";
        let code = "Wsl/WSL_E_WSL_OPTIONAL_COMPONENT_REQUIRED";
        let trailing_code = format!("{}{code}", "x".repeat(256 - code.len()));
        for message in [upstream, &trailing_code] {
            let detail = format_probe_failure_detail(1, b"", message.as_bytes());
            let checklist =
                WslOnboardingChecklist::new(WslPrerequisiteProbe::Failed(&detail), None);
            assert_eq!(checklist.wsl.status, WslOnboardingStatus::WslMissing);
            assert!(checklist
                .wsl
                .remediation
                .as_deref()
                .unwrap()
                .contains("wsl --install --no-distribution"));
        }
    }

    #[test]
    fn onboarding_rejects_incomplete_no_distributions_evidence() {
        use crate::wsl_route::distributions::format_probe_failure_detail;

        const SHORT: &str = "Windows Subsystem for Linux has no installed distributions.";
        const LONG: &str = "Windows Subsystem for Linux has no installed distributions.\r\n\
            You can resolve this by installing a distribution with the instructions below:\r\n\r\n\
            Use 'wsl.exe --list --online' to list available distributions\r\n\
            and 'wsl.exe --install <Distro>' to install.\r\n\
            Error code: Wsl/WSL_E_DEFAULT_DISTRO_NOT_FOUND\r\n";

        let mut details = Vec::new();
        for message in [SHORT, LONG] {
            details.push(format_probe_failure_detail(1, message.as_bytes(), &[0xff]));
            details.push(format_probe_failure_detail(1, &[0xff], message.as_bytes()));
        }
        details.extend(
            [
                "WSL probe exited with status 1 (cannot read WSL probe output)",
                "WSL probe exited with status 1 (WSL probe exceeded the output limit)",
            ]
            .map(str::to_owned),
        );

        for detail in details {
            let checklist = WslOnboardingChecklist::new(
                WslPrerequisiteProbe::Failed(&detail),
                Some(WslOnboardingStatus::ManagedDistroNotProvisioned),
            );
            assert_eq!(
                checklist.wsl.status,
                WslOnboardingStatus::WslProbeFailed,
                "{detail}"
            );
            assert!(checklist.managed_distro.is_none(), "{detail}");
        }
    }

    #[test]
    fn onboarding_keeps_error_codes_of_long_no_distributions_diagnostics() {
        use crate::wsl_route::distributions::format_probe_failure_detail;

        const EN: &str = "Windows Subsystem for Linux has no installed distributions.\r\n\
            You can resolve this by installing a distribution with the instructions below:\r\n\r\n\
            Use 'wsl.exe --list --online' to list available distributions\r\n\
            and 'wsl.exe --install <Distro>' to install.";
        const JA: &str =
            "Linux 用 Windows サブシステムにインストールされているディストリビューションはありません。\r\n\
            この問題を解決するには、以下の手順に従ってディストリビューションをインストールしてください:\r\n\r\n\
            'wsl.exe --list --online' を使用して利用可能な配布を一覧表示する\r\n\
            および 'wsl.exe --install <Distro>' を使用してインストールしてください。";

        let classify = |message: &str, codes: &str| {
            let message = format!("{message}\r\n{codes}\r\n");
            let detail = format_probe_failure_detail(1, b"", message.as_bytes());
            let payload = detail
                .strip_prefix("WSL probe exited with status 1: ")
                .unwrap();
            assert!(payload.chars().count() <= 256, "{detail}");
            WslOnboardingChecklist::new(
                WslPrerequisiteProbe::Failed(&detail),
                Some(WslOnboardingStatus::ManagedDistroNotProvisioned),
            )
        };

        for (message, code) in [
            (EN, "Error code: Wsl/WSL_E_DEFAULT_DISTRO_NOT_FOUND"),
            (EN, "Error code: Wsl/Service/WSL_E_DEFAULT_DISTRO_NOT_FOUND"),
            (JA, "エラー コード: Wsl/WSL_E_DEFAULT_DISTRO_NOT_FOUND"),
            (
                JA,
                "エラー コード: Wsl/Service/WSL_E_DEFAULT_DISTRO_NOT_FOUND",
            ),
        ] {
            let checklist = classify(message, code);
            assert_eq!(
                checklist.wsl.status,
                WslOnboardingStatus::WslInstalled,
                "{code}"
            );
            assert_eq!(
                checklist.managed_distro.map(|item| item.status),
                Some(WslOnboardingStatus::ManagedDistroNotProvisioned),
                "{code}"
            );
        }

        for codes in [
            "Error code: Wsl/E_ACCESSDENIED",
            "Error code: 0x80070005\r\nError code: Wsl/WSL_E_DEFAULT_DISTRO_NOT_FOUND",
            "Error code: Wsl/E_ACCESSDENIED\r\nError code: Wsl/WSL_E_DEFAULT_DISTRO_NOT_FOUND",
        ] {
            let checklist = classify(EN, codes);
            assert_eq!(
                checklist.wsl.status,
                WslOnboardingStatus::WslProbeFailed,
                "{codes}"
            );
            assert!(checklist.managed_distro.is_none(), "{codes}");
        }

        // R21: contradictory text must survive classification, not be dropped
        // to make room for the trailing error code.
        let code = "Error code: Wsl/WSL_E_DEFAULT_DISTRO_NOT_FOUND";
        let before_code = format!("{EN}\r\n0x8007019e");
        let after_sentence = EN.replacen(
            "distributions.",
            &format!("distributions.{}0x8007019e", " ".repeat(200)),
            1,
        );
        // Just before the code, `0x8007019e` stays inside the cap and takes
        // the optional-component path; pushed past the cap, the probe fails.
        for (message, expected) in [
            (before_code, WslOnboardingStatus::WslMissing),
            (after_sentence, WslOnboardingStatus::WslProbeFailed),
        ] {
            let checklist = classify(&message, code);
            assert_eq!(checklist.wsl.status, expected, "{message}");
            assert!(checklist.managed_distro.is_none(), "{message}");
        }
    }

    #[test]
    fn onboarding_reports_registration_release_and_readiness_separately() {
        use WslOnboardingStatus::*;
        let layout = layout();
        let spec = spec();
        let registration = registration();
        let marker =
            ManagedDistroMetadata::new(&layout, &spec, MARS_VERSION, &registration).unwrap();
        let absent = inventory("* Ubuntu  Running  2\n");
        let installed = inventory("  mars-runtime  Stopped  2\n");
        let wsl1 = inventory("  mars-runtime  Stopped  1\n");
        for (list, marker, version, probe_passed, expected) in [
            (
                &absent,
                None,
                MARS_VERSION,
                false,
                ManagedDistroNotProvisioned,
            ),
            (
                &installed,
                None,
                MARS_VERSION,
                false,
                UnmanagedDistroCollision,
            ),
            (
                &installed,
                Some(&marker),
                "0.5.0",
                true,
                ManagedDistroUpgradeNeeded,
            ),
            (
                &installed,
                Some(&marker),
                MARS_VERSION,
                false,
                ManagedDistroReadinessUnverified,
            ),
            (
                &installed,
                Some(&marker),
                MARS_VERSION,
                true,
                ManagedDistroReady,
            ),
            (&wsl1, Some(&marker), MARS_VERSION, true, WslVersionMismatch),
        ] {
            let registered = (expected != ManagedDistroNotProvisioned).then_some(&registration);
            let ownership = list.verify_ownership(&layout, marker, registered);
            let status =
                WslOnboardingStatus::for_managed_distro(ownership, &spec, version, probe_passed)
                    .unwrap();
            assert_eq!(status, expected);
            let checklist =
                WslOnboardingChecklist::new(WslPrerequisiteProbe::Succeeded, Some(status));
            let json = serde_json::to_string(&checklist).unwrap();
            assert_eq!(
                serde_json::from_str::<WslOnboardingChecklist>(&json).unwrap(),
                checklist
            );
        }
        let desired = ManagedDistroRootfsSpec {
            expected_sha256: "a".repeat(64),
            ..spec.clone()
        };
        assert_eq!(
            WslOnboardingStatus::for_managed_distro(
                installed.verify_ownership(&layout, Some(&marker), Some(&registration)),
                &desired,
                MARS_VERSION,
                true
            )
            .unwrap(),
            ManagedDistroUpgradeNeeded
        );
        assert!(matches!(
            plan_managed_distro_import(
                &layout,
                &archive_for_planning(ROOTFS_PATH, &spec),
                &wsl1,
                Some(&marker),
                Some(&registration)
            ),
            Err(ManagedDistroError::WslVersionMismatch { found: 1 })
        ));
    }

    #[test]
    fn localized_japanese_wsl_inventory_header_is_accepted_while_malformed_is_refused() {
        let jp =
            "  名前                状態       バージョン\r\n* Ubuntu 日本語       実行中     2\r\n";
        let inv = ManagedDistroInventory::from_wsl_list(jp).unwrap();
        assert_eq!(inv.installed.len(), 1);
        assert_eq!(inv.installed[0].name, "Ubuntu 日本語");
        assert!(ManagedDistroInventory::from_wsl_list("").is_err());
        assert!(ManagedDistroInventory::from_wsl_list(
            "  名前                状態       バージョン\r\n"
        )
        .is_err());
        assert!(ManagedDistroInventory::from_wsl_list(
            "garbage prefix\n  名前                状態       バージョン\r\n* Ubuntu 日本語       実行中     2\r\n"
        )
        .is_err());
        assert!(ManagedDistroInventory::from_wsl_list(
            "mars-runtime Stopped unknown\n  Ubuntu  Running  2\n"
        )
        .is_err());
        assert!(ManagedDistroInventory::from_wsl_list(
            "  mars-runtime  Stopped  unknown\n  Ubuntu  Running  2\n"
        )
        .is_err());
        assert!(ManagedDistroInventory::from_wsl_list(
            "  Alpine  Stopped  unknown\n  Ubuntu  Running  2\n"
        )
        .is_err());
        assert!(ManagedDistroInventory::from_wsl_list(
            "  NAME   STATE   VERSION\n  mars-runtime  Stopped  02\n"
        )
        .is_err());
        assert!(ManagedDistroInventory::from_wsl_list(
            "  NAME   STATE   VERSION\n  mars-runtime  Stopped  2  2\n"
        )
        .is_err());
        assert!(ManagedDistroInventory::from_wsl_list("Error code 2\n").is_err());
        assert!(
            ManagedDistroInventory::from_wsl_list("  NAME   STATE   VERSION\nError code 2\n")
                .is_err()
        );
        assert!(ManagedDistroInventory::from_wsl_list(
            "  NAME   STATE   VERSION\n  Error  code  2\n"
        )
        .is_err());
        let empty = ManagedDistroInventory::from_no_distributions_diagnostic(
            "Windows Subsystem for Linux has no installed distributions.\nYou can resolve this by installing a distribution with the instructions below:\n\nUse 'wsl.exe --list --online' to list available distributions\nand 'wsl.exe --install <Distro>' to install.",
        )
        .unwrap();
        assert!(empty.installed.is_empty());
        assert_eq!(
            WslOnboardingStatus::for_wsl(WslPrerequisiteProbe::Failed(
                "Windows Subsystem for Linux has no installed distributions.\nYou can resolve this by installing a distribution with the instructions below:\n\nUse 'wsl.exe --list --online' to list available distributions\nand 'wsl.exe --install <Distro>' to install."
            )),
            WslOnboardingStatus::WslInstalled
        );
        assert!(ManagedDistroInventory::from_no_distributions_diagnostic("access denied").is_err());
        assert!(ManagedDistroInventory::from_no_distributions_diagnostic(
            "0x8007019e: no installed distributions"
        )
        .is_err());
        assert!(ManagedDistroInventory::from_no_distributions_diagnostic(
            "Access denied; cannot confirm no installed distributions"
        )
        .is_err());
        assert!(ManagedDistroInventory::from_no_distributions_diagnostic(
            "no installed distributions could be enumerated: access denied"
        )
        .is_err());
        assert!(ManagedDistroInventory::from_no_distributions_diagnostic(
            "Error code: Wsl/WSL_E_DEFAULT_DISTRO_NOT_FOUND"
        )
        .is_ok());
        assert!(ManagedDistroInventory::from_no_distributions_diagnostic(
            "既定のディストリビューションが見つかりません。 Error code: Wsl/WSL_E_DEFAULT_DISTRO_NOT_FOUND"
        )
        .is_ok());
        assert!(ManagedDistroInventory::from_no_distributions_diagnostic(
            "Windows Subsystem for Linux has no installed distributions. Error code: Wsl/E_ACCESSDENIED"
        )
        .is_err());
        assert!(ManagedDistroInventory::from_no_distributions_diagnostic(
            "Windows Subsystem for Linux has no installed distributions. Access is denied."
        )
        .is_err());
        assert!(ManagedDistroInventory::from_no_distributions_diagnostic(
            "Windows Subsystem for Linux has no installed distributions. Y"
        )
        .is_err());
        assert!(ManagedDistroInventory::from_no_distributions_diagnostic(
            "Windows Subsystem for Linux has no installed distributions.\nTo resolve this issue, contact your administrator. Access denied."
        )
        .is_err());
        assert!(ManagedDistroInventory::from_no_distributions_diagnostic(
            "Linux 用 Windows サブシステムにインストールされているディストリビューションはありません。 この問題を解決するには管理者に連絡してください。"
        )
        .is_err());
        assert!(ManagedDistroInventory::from_no_distributions_diagnostic(
            "Linux 用 Windows サブシステムにインストールされているディストリビューションはありません。\nこの問題を解決するには、以下の手順に従ってディストリビューションをインストールしてください:\n\n'wsl.exe --list --online' を使用して利用可能な配布を一覧表示する\nおよび 'wsl.exe --install <Distro>' を使用してインストールしてください。"
        )
        .is_ok());
        assert_eq!(
            WslOnboardingStatus::for_wsl(WslPrerequisiteProbe::Failed(
                "Windows Subsystem for Linux has no installed distributions. Access is denied."
            )),
            WslOnboardingStatus::WslProbeFailed
        );
        assert_eq!(
            WslOnboardingStatus::for_wsl(WslPrerequisiteProbe::Failed(
                "既定のディストリビューションが見つかりません。 Error code: Wsl/WSL_E_DEFAULT_DISTRO_NOT_FOUND"
            )),
            WslOnboardingStatus::WslInstalled
        );
        assert_eq!(
            WslOnboardingStatus::for_wsl(WslPrerequisiteProbe::Failed(
                "Windows Subsystem for Linux has no installed distributions. Error code: Wsl/E_ACCESSDENIED"
            )),
            WslOnboardingStatus::WslProbeFailed
        );
        assert_eq!(
            WslOnboardingStatus::for_wsl(WslPrerequisiteProbe::Failed(
                "Error code: Wsl/WSL_E_DEFAULT_DISTRO_NOT_FOUND"
            )),
            WslOnboardingStatus::WslInstalled
        );
        assert_eq!(
            WslOnboardingStatus::for_wsl(WslPrerequisiteProbe::Failed(
                "no installed distributions could be enumerated: access denied"
            )),
            WslOnboardingStatus::WslProbeFailed
        );
        let jp_empty = ManagedDistroInventory::from_no_distributions_diagnostic(
            "Linux 用 Windows サブシステムにインストールされているディストリビューションはありません。\n",
        )
        .unwrap();
        assert!(jp_empty.installed.is_empty());
        assert_eq!(
            WslOnboardingStatus::for_wsl(WslPrerequisiteProbe::Failed(
                "Linux 用 Windows サブシステムにインストールされているディストリビューションはありません。"
            )),
            WslOnboardingStatus::WslInstalled
        );
        assert_eq!(
            WslOnboardingStatus::for_wsl(WslPrerequisiteProbe::Failed(
                "Access denied; cannot confirm no installed distributions"
            )),
            WslOnboardingStatus::WslProbeFailed
        );
        for state in ["Exporting", "Compacting"] {
            let table = format!("  NAME   STATE   VERSION\n  Ubuntu  {state}  2\n");
            assert_eq!(
                ManagedDistroInventory::from_wsl_list(&table)
                    .unwrap()
                    .installed
                    .len(),
                1
            );
        }
    }
}
