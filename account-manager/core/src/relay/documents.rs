//! Strict loaders for the durable, non-secret relay documents.
//!
//! `route-rules.json` and `relay-settings.json` are schema-version-1 documents
//! shared by the desktop application and the headless relay. Both loaders
//! reject unknown fields and unsupported versions, repeat rule validation, and
//! never put file content or filesystem paths into an error.

use std::collections::VecDeque;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

use serde::Deserialize;

use crate::backup;
use crate::error::{Error, Result};
use crate::model::{RelaySettings, RouteRule};
use crate::paths;
use crate::providers;
use crate::router::{self, RouteError, RouteRuleField};
use crate::storage::encrypted_file::{self, EncryptedFileStore};

/// File name of the route-rule document inside the application data directory.
pub const ROUTE_RULES_FILE: &str = "route-rules.json";
/// File name of the relay-settings document inside the application data directory.
pub const RELAY_SETTINGS_FILE: &str = "relay-settings.json";

const ROUTE_RULES_SCHEMA_VERSION: u32 = 1;
const RELAY_SETTINGS_SCHEMA_VERSION: u32 = 1;
/// Both documents are small, non-secret metadata; anything larger is refused.
const MAX_DOCUMENT_BYTES: u64 = 1024 * 1024;
/// Maximum symlink hops followed during step-by-step path resolution.
const MAX_SYMLINK_HOPS: usize = 40;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RouteRulesDocument {
    schema_version: u32,
    rules: Vec<RouteRule>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RelaySettingsDocument {
    schema_version: u32,
    settings: RelaySettings,
}

/// Load the ordered rule list. A missing file is the valid empty list.
pub fn load_route_rules(path: &Path) -> Result<Vec<RouteRule>> {
    match read_document(path, "router")? {
        Some(bytes) => parse_route_rules(&bytes),
        None => Ok(Vec::new()),
    }
}

/// Load the ordered rule list from an explicitly requested file.
/// A missing file is an error rather than the empty list.
pub fn require_route_rules(path: &Path) -> Result<Vec<RouteRule>> {
    match read_document(path, "router")? {
        Some(bytes) => parse_route_rules(&bytes),
        None => Err(read_error("router", "the file does not exist")),
    }
}

/// Load FR-9 relay defaults. A missing file is the default (empty) settings.
pub fn load_relay_settings(path: &Path) -> Result<RelaySettings> {
    match read_document(path, "relay")? {
        Some(bytes) => parse_relay_settings(&bytes),
        None => Ok(RelaySettings::default()),
    }
}

/// Load FR-9 relay defaults from an explicitly requested file.
/// A missing file is an error rather than the default settings.
pub fn require_relay_settings(path: &Path) -> Result<RelaySettings> {
    match read_document(path, "relay")? {
        Some(bytes) => parse_relay_settings(&bytes),
        None => Err(read_error("relay", "the file does not exist")),
    }
}

fn parse_route_rules(bytes: &[u8]) -> Result<Vec<RouteRule>> {
    let document: RouteRulesDocument = serde_json::from_slice(bytes)
        .map_err(|_| read_error("router", "invalid or unsupported document"))?;
    if document.schema_version != ROUTE_RULES_SCHEMA_VERSION {
        return Err(read_error("router", "invalid or unsupported document"));
    }
    validate_route_rules(&document.rules)?;
    Ok(document.rules)
}

fn parse_relay_settings(bytes: &[u8]) -> Result<RelaySettings> {
    let document: RelaySettingsDocument = serde_json::from_slice(bytes)
        .map_err(|_| read_error("relay", "invalid or unsupported relay settings"))?;
    if document.schema_version != RELAY_SETTINGS_SCHEMA_VERSION {
        return Err(read_error("relay", "unsupported relay settings version"));
    }
    if document
        .settings
        .default_reasoning_budget
        .as_ref()
        .is_some_and(|budget| !router::reasoning_budget_is_valid(budget))
    {
        return Err(read_error("relay", "invalid default reasoning budget"));
    }
    Ok(document.settings)
}

fn validate_route_rules(rules: &[RouteRule]) -> Result<()> {
    if let Err(error) = router::validate_rules(rules) {
        let (position, category) = match error {
            RouteError::InvalidRule { rule_index, field } => {
                (rule_index + 1, field_category(field))
            }
            _ => (1, "invalid rule"),
        };
        return Err(read_error(
            "router",
            &format!("rule {position}: {category}"),
        ));
    }
    for (index, rule) in rules.iter().enumerate() {
        if providers::find(&rule.provider_id).is_none() {
            return Err(read_error(
                "router",
                &format!("rule {}: unregistered provider id", index + 1),
            ));
        }
    }
    Ok(())
}

fn field_category(field: RouteRuleField) -> &'static str {
    match field {
        RouteRuleField::MatchModel => "invalid model pattern",
        RouteRuleField::ProviderId => "invalid provider id",
        RouteRuleField::TargetModel => "invalid target model",
        RouteRuleField::MaxUtilization => "invalid quota ceiling",
        RouteRuleField::ReasoningBudget => "invalid reasoning budget",
    }
}

/// Read a bounded regular file. `Ok(None)` means the path does not exist.
///
/// Symlinks are followed (container config mounts commonly are links), but the
/// resolved target must never point into a managed vendor home, backup tree,
/// credential store, or standard vendor home directory, and must be a regular
/// file opened nonblocking on Unix so a FIFO can never stall the loader.
fn read_document(path: &Path, provider: &str) -> Result<Option<Vec<u8>>> {
    let Some(canonical) = resolve_document_path(path, provider)? else {
        return Ok(None);
    };
    let metadata = match fs::metadata(&canonical) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(read_error(provider, "the file could not be read")),
    };
    if !metadata.is_file() {
        return Err(read_error(provider, "the path is not a regular file"));
    }
    if metadata.len() > MAX_DOCUMENT_BYTES {
        return Err(read_error(provider, "the file is too large"));
    }
    let file = open_canonical_nonblocking(&canonical).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            read_error(provider, "the file does not exist")
        } else {
            read_error(provider, "the file could not be read")
        }
    })?;
    let opened = file
        .metadata()
        .map_err(|_| read_error(provider, "the file could not be read"))?;
    if !opened.is_file() {
        return Err(read_error(provider, "the path is not a regular file"));
    }
    if opened.len() > MAX_DOCUMENT_BYTES {
        return Err(read_error(provider, "the file is too large"));
    }
    // Bind protected-path validation to the opened file handle before reading
    // any bytes so a concurrent swap between path resolution and open cannot
    // smuggle a forbidden file into the loader.
    verify_open_document_handle(&file, path, &opened, provider)?;
    let mut bytes = Vec::new();
    file.take(MAX_DOCUMENT_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| read_error(provider, "the file could not be read"))?;
    if bytes.len() as u64 > MAX_DOCUMENT_BYTES {
        return Err(read_error(provider, "the file is too large"));
    }
    Ok(Some(bytes))
}

fn open_canonical_nonblocking(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // `path` is already canonicalized, so `O_NOFOLLOW` prevents a symlink
        // swap on the leaf while `O_NONBLOCK` prevents blocking on a FIFO.
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_FLAG_OPEN_REPARSE_POINT: refuse to follow a swapped reparse point.
        options.custom_flags(0x0020_0000);
    }
    options.open(path)
}

fn verify_open_document_handle(
    file: &File,
    requested_path: &Path,
    opened: &fs::Metadata,
    provider: &str,
) -> Result<()> {
    verify_open_document_handle_with(
        file,
        requested_path,
        opened,
        provider,
        open_handle_live_path,
    )
}

fn verify_open_document_handle_with(
    file: &File,
    requested_path: &Path,
    opened: &fs::Metadata,
    provider: &str,
    live_path_lookup: impl FnOnce(&File) -> io::Result<PathBuf>,
) -> Result<()> {
    let links = open_handle_link_count(file, opened)
        .map_err(|_| read_error(provider, "the file could not be read"))?;
    if links != 1 {
        return Err(read_error(
            provider,
            "multiply linked files are not accepted as relay documents",
        ));
    }
    let handle_path =
        live_path_lookup(file).map_err(|_| read_error(provider, "the file could not be read"))?;
    if is_forbidden_document_path(&handle_path) {
        return Err(read_error(
            provider,
            "relay documents may not resolve into managed vendor or credential paths",
        ));
    }
    let Some(rechecked) = resolve_document_path(requested_path, provider)? else {
        return Err(read_error(provider, "the file could not be read"));
    };
    if !open_handle_matches_canonical_path(file, opened, &rechecked)
        .map_err(|_| read_error(provider, "the file could not be read"))?
    {
        return Err(read_error(provider, "the file changed while being opened"));
    }
    Ok(())
}

fn open_handle_link_count(file: &File, opened: &fs::Metadata) -> io::Result<u64> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let _ = file;
        Ok(opened.nlink())
    }
    #[cfg(windows)]
    {
        let _ = opened;
        windows_handle::link_count(file)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (file, opened);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "link count inspection is unsupported on this platform",
        ))
    }
}

#[cfg(target_os = "macos")]
fn open_handle_live_path(file: &File) -> io::Result<PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::AsRawFd;
    let mut buf = [0u8; libc::PATH_MAX as usize];
    // SAFETY: `buf` is valid for `libc::PATH_MAX` bytes as required by macOS `F_GETPATH`.
    let rc = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETPATH, buf.as_mut_ptr()) };
    if rc == -1 {
        return Err(io::Error::last_os_error());
    }
    let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    Ok(PathBuf::from(OsStr::from_bytes(&buf[..len])))
}

#[cfg(target_os = "linux")]
fn open_handle_live_path(file: &File) -> io::Result<PathBuf> {
    use std::os::unix::io::AsRawFd;
    fs::canonicalize(format!("/proc/self/fd/{}", file.as_raw_fd()))
}

#[cfg(windows)]
fn open_handle_live_path(file: &File) -> io::Result<PathBuf> {
    windows_handle::live_path(file)
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
fn open_handle_live_path(_file: &File) -> io::Result<PathBuf> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "handle path resolution is unsupported on this platform",
    ))
}

#[cfg(windows)]
mod windows_handle {
    use std::ffi::OsString;
    use std::fs::File;
    use std::io;
    use std::os::windows::ffi::OsStringExt;
    use std::os::windows::io::AsRawHandle;
    use std::path::PathBuf;

    #[repr(C)]
    #[allow(dead_code)]
    struct FileTime {
        low_date_time: u32,
        high_date_time: u32,
    }

    #[repr(C)]
    #[allow(dead_code)]
    struct ByHandleFileInformation {
        file_attributes: u32,
        creation_time: FileTime,
        last_access_time: FileTime,
        last_write_time: FileTime,
        volume_serial_number: u32,
        file_size_high: u32,
        file_size_low: u32,
        number_of_links: u32,
        file_index_high: u32,
        file_index_low: u32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetFileInformationByHandle(
            hfile: *mut std::ffi::c_void,
            lpfileinformation: *mut ByHandleFileInformation,
        ) -> i32;
        fn GetFinalPathNameByHandleW(
            hfile: *mut std::ffi::c_void,
            lpszfilepath: *mut u16,
            cchfilepath: u32,
            dwflags: u32,
        ) -> u32;
    }

    pub(super) fn link_count(file: &File) -> io::Result<u64> {
        let mut info = std::mem::MaybeUninit::<ByHandleFileInformation>::zeroed();
        // SAFETY: `file` holds a live OS handle and `info` points to writable storage.
        let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle(), info.as_mut_ptr()) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `GetFileInformationByHandle` succeeded and initialized `info`.
        let info = unsafe { info.assume_init() };
        Ok(u64::from(info.number_of_links))
    }

    pub(super) fn live_path(file: &File) -> io::Result<PathBuf> {
        let handle = file.as_raw_handle();
        // SAFETY: passing null with length 0 queries the required UTF-16 buffer length.
        let required = unsafe { GetFinalPathNameByHandleW(handle, std::ptr::null_mut(), 0, 0) };
        if required == 0 {
            return Err(io::Error::last_os_error());
        }
        let capacity = usize::try_from(required)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "path length overflow"))?;
        let mut buf = vec![0u16; capacity];
        // SAFETY: `buf` has capacity `required` UTF-16 code units.
        let written = unsafe { GetFinalPathNameByHandleW(handle, buf.as_mut_ptr(), required, 0) };
        if written == 0 || written >= required {
            return Err(io::Error::last_os_error());
        }
        let len = usize::try_from(written)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "path length overflow"))?;
        Ok(PathBuf::from(OsString::from_wide(&buf[..len])))
    }
}

fn open_handle_matches_canonical_path(
    file: &File,
    opened: &fs::Metadata,
    canonical: &Path,
) -> io::Result<bool> {
    let path_meta = fs::symlink_metadata(canonical)?;
    if path_meta.file_type().is_symlink() || !path_meta.is_file() {
        return Ok(false);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let _ = file;
        Ok((opened.dev(), opened.ino()) == (path_meta.dev(), path_meta.ino()))
    }
    #[cfg(windows)]
    {
        let _ = opened;
        let handle_id = same_file::Handle::from_file(file.try_clone()?)?;
        let path_id = same_file::Handle::from_path(canonical)?;
        Ok(handle_id == path_id)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (file, opened);
        Ok(false)
    }
}

#[derive(Clone)]
enum OwnedComponent {
    Prefix(OsString),
    RootDir,
    ParentDir,
    Normal(OsString),
    RequireDir,
}

fn has_trailing_dir_indicator(path: &Path) -> bool {
    let bytes = path.as_os_str().as_encoded_bytes();
    if bytes.ends_with(b"/") || bytes.ends_with(b"/.") || bytes == b"." {
        return true;
    }
    #[cfg(windows)]
    {
        if bytes.ends_with(b"\\") || bytes.ends_with(b"\\.") {
            return true;
        }
    }
    false
}

fn owned_components(path: &Path) -> Vec<OwnedComponent> {
    let mut out = Vec::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => {
                out.push(OwnedComponent::Prefix(prefix.as_os_str().into()))
            }
            Component::RootDir => out.push(OwnedComponent::RootDir),
            Component::CurDir => {}
            Component::ParentDir => out.push(OwnedComponent::ParentDir),
            Component::Normal(part) => out.push(OwnedComponent::Normal(part.into())),
        }
    }
    if has_trailing_dir_indicator(path) {
        out.push(OwnedComponent::RequireDir);
    }
    out
}

fn is_windows_verbatim_path(path: &Path) -> bool {
    let raw = path.as_os_str().to_string_lossy();
    raw.starts_with(r"\\?\") || raw.starts_with(r"\\.\")
}

/// Native Win32 file APIs do not collapse `.` or `..` in verbatim (`\\?\` /
/// `\\.\`) paths. Reject such segments rather than rewriting them.
fn verbatim_path_contains_relative_segments(path: &Path) -> bool {
    if !is_windows_verbatim_path(path) {
        return false;
    }
    let raw = path.as_os_str().to_string_lossy();
    let rest = raw
        .strip_prefix(r"\\?\")
        .or_else(|| raw.strip_prefix(r"\\.\"))
        .unwrap_or(&raw);
    rest.split(['\\', '/'])
        .any(|segment| segment == "." || segment == "..")
}

/// Apply Win32 non-verbatim relative-component evaluation (`GetFullPathNameW`
/// semantics) to an already-rooted path: `.` and `..` are collapsed lexically
/// before filesystem lookup unless the path uses a verbatim (`\\?\` or `\\.\`)
/// prefix. Drive-relative paths are resolved natively by `std::path::absolute`
/// before reaching this helper on Windows; unrooted `..` segments are preserved.
fn normalize_lexical_parent_components(path: &Path) -> Vec<OwnedComponent> {
    if is_windows_verbatim_path(path) {
        return owned_components(path);
    }
    let trailing_dir = has_trailing_dir_indicator(path);
    let mut out: Vec<OwnedComponent> = Vec::new();
    for component in owned_components(path) {
        match component {
            OwnedComponent::RequireDir => {}
            OwnedComponent::ParentDir => {
                if matches!(out.last(), Some(OwnedComponent::Normal(_))) {
                    out.pop();
                } else if !matches!(out.last(), Some(OwnedComponent::RootDir)) {
                    out.push(OwnedComponent::ParentDir);
                }
            }
            other => out.push(other),
        }
    }
    if trailing_dir {
        out.push(OwnedComponent::RequireDir);
    }
    out
}

fn resolve_document_path(path: &Path, provider: &str) -> Result<Option<PathBuf>> {
    // Reject `.` and `..` in Windows verbatim (`\\?\`) and device (`\\.\`)
    // inputs BEFORE calling `std::path::absolute` (`GetFullPathNameW`), which
    // otherwise normalizes `\\.\` relative components before we inspect them.
    if verbatim_path_contains_relative_segments(path) {
        return Err(read_error(provider, "the file could not be read"));
    }
    let resolved_roots = resolve_forbidden_roots(forbidden_document_roots());
    #[cfg(windows)]
    {
        // Use native Win32 `GetFullPathNameW` (`std::path::absolute`) so
        // drive-relative paths (`C:..\rules.json`), rooted paths, and ordinary
        // non-verbatim `..` segments match the OS loader exactly.
        let trailing_dir = has_trailing_dir_indicator(path);
        let mut absolute = std::path::absolute(path)
            .map_err(|_| read_error(provider, "the file could not be read"))?;
        if trailing_dir && !has_trailing_dir_indicator(&absolute) {
            let mut raw = absolute.into_os_string();
            raw.push("\\");
            absolute = PathBuf::from(raw);
        }
        resolve_document_path_with(&absolute, None, &resolved_roots, true, provider)
    }
    #[cfg(not(windows))]
    {
        let cwd = std::env::current_dir().ok();
        resolve_document_path_with(path, cwd.as_deref(), &resolved_roots, false, provider)
    }
}

/// Resolve `path` one component and one symlink hop at a time, checking every
/// traversed directory, every intermediate symlink expansion hop, and the final
/// canonical target against `resolved_roots`, while preserving OS directory
/// requirements on trailing separators and `..` segments.
///
/// The exact same resolved path is used for opening and post-open verification,
/// so validation and file opening never diverge. When `lexical_parent_collapse`
/// is true (Windows), ordinary non-verbatim `..` segments are normalized
/// lexically before lookup to match Win32 path normalization; when false
/// (POSIX), symlinks are expanded before stepping to `..` and non-directory
/// intermediate segments fail with a read error.
fn resolve_document_path_with(
    path: &Path,
    cwd: Option<&Path>,
    resolved_roots: &[PathBuf],
    lexical_parent_collapse: bool,
    provider: &str,
) -> Result<Option<PathBuf>> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else if let Some(cwd) = cwd {
        cwd.join(path)
    } else {
        path.to_path_buf()
    };
    if verbatim_path_contains_relative_segments(&absolute) {
        return Err(read_error(provider, "the file could not be read"));
    }
    let initial = if lexical_parent_collapse {
        normalize_lexical_parent_components(&absolute)
    } else {
        owned_components(&absolute)
    };
    let mut queue: VecDeque<OwnedComponent> = initial.into();
    let mut current = PathBuf::new();
    let mut hops = 0usize;

    while let Some(component) = queue.pop_front() {
        match component {
            OwnedComponent::Prefix(prefix) => current.push(prefix),
            OwnedComponent::RootDir => current.push(Component::RootDir.as_os_str()),
            OwnedComponent::RequireDir => {
                if current.as_os_str().is_empty() {
                    return Err(read_error(provider, "the path is not a regular file"));
                }
                let metadata = match fs::metadata(&current) {
                    Ok(metadata) => metadata,
                    Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
                    Err(_) => return Err(read_error(provider, "the file could not be read")),
                };
                if !metadata.is_dir() {
                    return Err(read_error(provider, "the file could not be read"));
                }
            }
            OwnedComponent::ParentDir => {
                if path_matches_resolved_roots(&current, resolved_roots) {
                    return Err(forbidden_path_error(provider));
                }
                if !current.as_os_str().is_empty() {
                    let metadata = match fs::metadata(&current) {
                        Ok(metadata) => metadata,
                        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
                        Err(_) => return Err(read_error(provider, "the file could not be read")),
                    };
                    if !metadata.is_dir() {
                        return Err(read_error(provider, "the file could not be read"));
                    }
                    current.pop();
                }
                if path_matches_resolved_roots(&current, resolved_roots) {
                    return Err(forbidden_path_error(provider));
                }
            }
            OwnedComponent::Normal(part) => {
                current.push(part);
                if path_matches_resolved_roots(&current, resolved_roots) {
                    return Err(forbidden_path_error(provider));
                }
                let metadata = match fs::symlink_metadata(&current) {
                    Ok(metadata) => metadata,
                    Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
                    Err(_) => return Err(read_error(provider, "the file could not be read")),
                };
                if let Some(target) = read_link_target(&current, &metadata, provider)? {
                    if verbatim_path_contains_relative_segments(&target) {
                        return Err(read_error(provider, "the file could not be read"));
                    }
                    hops += 1;
                    if hops > MAX_SYMLINK_HOPS {
                        return Err(read_error(provider, "the file could not be read"));
                    }
                    let target_components = if target.is_absolute() {
                        current = PathBuf::new();
                        if lexical_parent_collapse {
                            normalize_lexical_parent_components(&target)
                        } else {
                            owned_components(&target)
                        }
                    } else if target.has_root() {
                        let prefix = current.components().find_map(|c| match c {
                            Component::Prefix(p) => Some(PathBuf::from(p.as_os_str())),
                            _ => None,
                        });
                        current = prefix.unwrap_or_default();
                        if lexical_parent_collapse {
                            normalize_lexical_parent_components(&target)
                        } else {
                            owned_components(&target)
                        }
                    } else {
                        current.pop();
                        owned_components(&target)
                    };
                    for item in target_components.into_iter().rev() {
                        queue.push_front(item);
                    }
                    continue;
                }
                if !queue.is_empty() && !metadata.is_dir() {
                    return Err(read_error(provider, "the file could not be read"));
                }
                if let Ok(canonical_step) = fs::canonicalize(&current) {
                    current = canonical_step;
                }
                if path_matches_resolved_roots(&current, resolved_roots) {
                    return Err(forbidden_path_error(provider));
                }
            }
        }
    }

    let canonical = match fs::canonicalize(&current) {
        Ok(canonical) => canonical,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(read_error(provider, "the file could not be read")),
    };
    if path_matches_resolved_roots(&canonical, resolved_roots) {
        return Err(forbidden_path_error(provider));
    }
    Ok(Some(canonical))
}

fn read_link_target(
    path: &Path,
    metadata: &fs::Metadata,
    provider: &str,
) -> Result<Option<PathBuf>> {
    if metadata.file_type().is_symlink() {
        return fs::read_link(path)
            .map(Some)
            .map_err(|_| read_error(provider, "the file could not be read"));
    }
    #[cfg(windows)]
    {
        // NTFS directory junctions report `is_symlink() == false` in `std`,
        // yet `fs::read_link` resolves them directly.
        if let Ok(target) = fs::read_link(path) {
            return Ok(Some(target));
        }
    }
    Ok(None)
}

fn forbidden_path_error(provider: &str) -> Error {
    read_error(
        provider,
        "relay documents may not resolve into managed vendor or credential paths",
    )
}

fn path_matches_resolved_roots(candidate: &Path, resolved_roots: &[PathBuf]) -> bool {
    if candidate.as_os_str().is_empty() {
        return false;
    }
    #[cfg(not(windows))]
    {
        resolved_roots
            .iter()
            .any(|root| candidate.starts_with(root))
    }
    #[cfg(windows)]
    {
        let candidate_norm = normalize_windows_for_compare(candidate);
        resolved_roots.iter().any(|root| {
            let root_norm = normalize_windows_for_compare(root);
            windows_components_start_with(&candidate_norm, &root_norm)
        })
    }
}

#[cfg(windows)]
fn normalize_windows_for_compare(path: &Path) -> PathBuf {
    let raw = path.as_os_str().to_string_lossy();
    if let Some(rest) = raw.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{rest}"))
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        path.to_path_buf()
    }
}

#[cfg(windows)]
fn windows_components_start_with(candidate: &Path, root: &Path) -> bool {
    let mut cand_iter = candidate.components();
    for root_comp in root.components() {
        let Some(cand_comp) = cand_iter.next() else {
            return false;
        };
        if !cand_comp
            .as_os_str()
            .to_string_lossy()
            .eq_ignore_ascii_case(&root_comp.as_os_str().to_string_lossy())
        {
            return false;
        }
    }
    true
}

fn forbidden_document_roots() -> Vec<PathBuf> {
    let data_dir = paths::project_dirs().map(|dirs| dirs.data_dir().to_path_buf());
    let base_dirs = directories::BaseDirs::new();
    let home_dir = base_dirs.as_ref().map(|base| base.home_dir().to_path_buf());
    let config_dir = base_dirs
        .as_ref()
        .map(|base| base.config_dir().to_path_buf());
    let cwd = std::env::current_dir().ok();
    let mut roots = forbidden_document_roots_with(
        data_dir.as_deref(),
        home_dir.as_deref(),
        config_dir.as_deref(),
        cwd.as_deref(),
        |name| std::env::var_os(name),
    );
    if let Some(backups) = backup::default_root() {
        roots.push(backups);
    }
    if let Ok(encrypted_store) = EncryptedFileStore::default_path() {
        roots.push(encrypted_store);
    }
    roots
}

fn resolve_forbidden_roots(roots: Vec<PathBuf>) -> Vec<PathBuf> {
    roots
        .into_iter()
        .map(|root| fs::canonicalize(&root).unwrap_or(root))
        .collect()
}

fn is_forbidden_document_path(canonical: &Path) -> bool {
    let resolved = resolve_forbidden_roots(forbidden_document_roots());
    path_matches_resolved_roots(canonical, &resolved)
}

fn push_dir_and_files(roots: &mut Vec<PathBuf>, dir: PathBuf, files: &[&str]) {
    for file in files {
        roots.push(dir.join(file));
    }
    roots.push(dir);
}

fn forbidden_document_roots_with(
    data_dir: Option<&Path>,
    home_dir: Option<&Path>,
    config_dir: Option<&Path>,
    cwd: Option<&Path>,
    env_lookup: impl Fn(&str) -> Option<OsString>,
) -> Vec<PathBuf> {
    const CODEX_FILES: &[&str] = &["auth.json", "config.toml", "models_cache.json"];
    const CLAUDE_FILES: &[&str] = &[".credentials.json", "settings.json", ".claude.json"];
    const GROK_FILES: &[&str] = &[
        "auth.json",
        "auth.json.lock",
        "config.toml",
        "models_cache.json",
        "active_sessions.json",
        "active_sessions.lock",
        "grok.db",
    ];
    const GEMINI_FILES: &[&str] = &[
        "settings.json",
        "oauth_creds.json",
        "google_accounts.json",
        "projects.json",
    ];
    const CURSOR_FILES: &[&str] = &["auth.json", "cli-config.json", "argv.json", "ai-tracking"];
    const COPILOT_FILES: &[&str] = &[
        "config.json",
        "settings.json",
        "providers.json",
        "permissions-config.json",
    ];

    let mut roots: Vec<PathBuf> = Vec::new();
    if let Some(data_dir) = data_dir {
        roots.push(data_dir.join("accounts"));
        roots.push(data_dir.join("backups"));
        roots.push(data_dir.join(encrypted_file::FILE_NAME));
        roots.push(paths::stored_accounts_path(data_dir));
        roots.push(data_dir.join("claude-code"));
    }
    if let Some(home) = home_dir {
        push_dir_and_files(&mut roots, home.join(".codex"), CODEX_FILES);
        push_dir_and_files(&mut roots, home.join(".claude"), CLAUDE_FILES);
        roots.push(home.join(".claude.json"));
        push_dir_and_files(&mut roots, home.join(".grok"), GROK_FILES);
        push_dir_and_files(&mut roots, home.join(".gemini"), GEMINI_FILES);
        push_dir_and_files(&mut roots, home.join(".cursor"), CURSOR_FILES);
        push_dir_and_files(&mut roots, home.join(".copilot"), COPILOT_FILES);
        push_dir_and_files(
            &mut roots,
            home.join(".config").join("cursor"),
            CURSOR_FILES,
        );
    }
    if let Some(config) = config_dir {
        push_dir_and_files(&mut roots, config.join("cursor"), CURSOR_FILES);
    }
    for (env_name, files) in [
        ("CLAUDE_CONFIG_DIR", CLAUDE_FILES),
        ("CLAUDE_SECURESTORAGE_CONFIG_DIR", CLAUDE_FILES),
        ("GROK_HOME", GROK_FILES),
        ("CURSOR_CONFIG_DIR", CURSOR_FILES),
        ("COPILOT_HOME", COPILOT_FILES),
    ] {
        if let Some(value) = env_lookup(env_name) {
            if !value.is_empty() {
                push_dir_and_files(&mut roots, PathBuf::from(value), files);
            }
        }
    }
    for env_name in ["GROK_AUTH_PATH", "COPILOT_PROVIDERS_CONFIG"] {
        if let Some(value) = env_lookup(env_name) {
            if !value.is_empty() {
                roots.push(PathBuf::from(value));
            }
        }
    }
    let base_cwd = cwd.unwrap_or_else(|| Path::new(""));
    // `CodexCliAdapter` treats an empty `CODEX_HOME=""` as present and resolves
    // `auth.json` and `config.toml` directly under `cwd`. Protect those active
    // files without blocking unrelated relay documents in `cwd`.
    if let Some(value) = env_lookup("CODEX_HOME") {
        if value.is_empty() {
            for file in CODEX_FILES {
                roots.push(base_cwd.join(file));
            }
        } else {
            push_dir_and_files(&mut roots, PathBuf::from(value), CODEX_FILES);
        }
    }
    if let Some(value) = env_lookup("XDG_CONFIG_HOME") {
        if !value.is_empty() {
            push_dir_and_files(
                &mut roots,
                PathBuf::from(value).join("cursor"),
                CURSOR_FILES,
            );
        }
    }
    // `GEMINI_CLI_HOME` relocates the parent home of `.gemini/`, not `.gemini/` itself.
    if let Some(value) = env_lookup("GEMINI_CLI_HOME") {
        if !value.is_empty() {
            push_dir_and_files(
                &mut roots,
                PathBuf::from(value).join(".gemini"),
                GEMINI_FILES,
            );
        }
    }
    // Protect Gemini CLI workspace settings (`<cwd>/.gemini/settings.json`),
    // including when `settings.json` is itself a symlink pointing outside
    // `.gemini/`, without blocking unrelated documents in `cwd`.
    if let Some(cwd) = cwd {
        push_dir_and_files(&mut roots, cwd.join(".gemini"), &["settings.json"]);
    }
    // Reuse Gemini CLI's canonical system-settings resolution so platform
    // defaults, explicit overrides, and derived sibling `system-defaults.json`
    // (including when `GEMINI_CLI_SYSTEM_SETTINGS_PATH` is explicitly empty)
    // are all refused without blocking unrelated files in `cwd`.
    let (default_system, default_system_defaults) =
        providers::gemini_cli::resolve_system_settings_paths(base_cwd, None, None);
    roots.push(default_system);
    roots.push(default_system_defaults);
    let gemini_settings_override = env_lookup("GEMINI_CLI_SYSTEM_SETTINGS_PATH");
    let gemini_defaults_override = env_lookup("GEMINI_CLI_SYSTEM_DEFAULTS_PATH");
    let (resolved_system, resolved_system_defaults) =
        providers::gemini_cli::resolve_system_settings_paths(
            base_cwd,
            gemini_settings_override.as_deref(),
            gemini_defaults_override.as_deref(),
        );
    if gemini_settings_override.as_deref() != Some(OsStr::new("")) {
        roots.push(resolved_system);
    }
    if gemini_defaults_override.as_deref() != Some(OsStr::new("")) {
        roots.push(resolved_system_defaults);
    }
    roots
}

#[cfg(test)]
fn matches_any_forbidden_root(canonical: &Path, roots: Vec<PathBuf>) -> bool {
    let resolved = resolve_forbidden_roots(roots);
    path_matches_resolved_roots(canonical, &resolved)
}

fn read_error(provider: &str, reason: &str) -> Error {
    Error::ConfigRead {
        provider: provider.to_owned(),
        reason: reason.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(dir: &Path, name: &str, body: &str) -> std::path::PathBuf {
        let path = dir.join(name);
        fs::write(&path, body).expect("write fixture");
        path
    }

    #[test]
    fn missing_default_is_empty_but_required_fails() {
        let dir = tempfile::tempdir().expect("dir");
        let rules = dir.path().join(ROUTE_RULES_FILE);
        let settings = dir.path().join(RELAY_SETTINGS_FILE);
        assert!(load_route_rules(&rules).expect("empty").is_empty());
        assert_eq!(
            load_relay_settings(&settings).expect("default"),
            RelaySettings::default()
        );
        assert!(require_route_rules(&rules).is_err());
        assert!(require_relay_settings(&settings).is_err());
    }

    #[test]
    fn rules_are_strict() {
        let dir = tempfile::tempdir().expect("dir");
        let ok = write(
            dir.path(),
            "ok.json",
            r#"{"schemaVersion":1,"rules":[{"matchModel":"gpt-*","providerId":"codex-cli","targetModel":"m"}]}"#,
        );
        assert_eq!(require_route_rules(&ok).expect("valid").len(), 1);
        for (name, body) in [
            ("unknown", r#"{"schemaVersion":1,"rules":[],"x":1}"#),
            ("version", r#"{"schemaVersion":2,"rules":[]}"#),
            (
                "provider",
                r#"{"schemaVersion":1,"rules":[{"matchModel":"a","providerId":"nope","targetModel":"m"}]}"#,
            ),
            (
                "padded-target-model",
                r#"{"schemaVersion":1,"rules":[{"matchModel":"a","providerId":"codex-cli","targetModel":" m "}]}"#,
            ),
            ("garbage", "not json"),
        ] {
            let path = write(dir.path(), name, body);
            assert!(require_route_rules(&path).is_err(), "{name}");
        }
    }

    #[test]
    fn settings_are_strict_and_errors_hide_paths_and_content() {
        let dir = tempfile::tempdir().expect("dir");
        let bad = write(
            dir.path(),
            "bad.json",
            r#"{"schemaVersion":1,"settings":{"secretField":"hunter2"}}"#,
        );
        let error = require_relay_settings(&bad)
            .expect_err("unknown field")
            .to_string();
        assert!(!error.contains("hunter2"));
        assert!(!error.contains(dir.path().to_string_lossy().as_ref()));
        let big = write(
            dir.path(),
            "big.json",
            &" ".repeat(MAX_DOCUMENT_BYTES as usize + 1),
        );
        assert!(require_relay_settings(&big).is_err());
        assert!(require_relay_settings(dir.path()).is_err());
        let ok = write(
            dir.path(),
            "ok.json",
            r#"{"schemaVersion":1,"settings":{}}"#,
        );
        assert_eq!(
            require_relay_settings(&ok).expect("valid"),
            RelaySettings::default()
        );
    }

    #[test]
    fn forbidden_document_roots_cover_canonical_storage_and_provider_paths() {
        let dir = tempfile::tempdir().expect("dir");
        let data_dir = dir.path().join("app-data");
        let home_dir = dir.path().join("home");
        let config_dir = dir.path().join("platform-config");
        let xdg_config_override = dir.path().join("custom-xdg-config");
        let cursor_override = dir.path().join("custom-cursor");
        let copilot_override = dir.path().join("custom-copilot");
        let copilot_providers_override = dir.path().join("custom-copilot-providers.json");
        let grok_auth_override = dir.path().join("standalone-grok-auth.json");
        let codex_override = dir.path().join("custom-codex");
        let gemini_home_override = dir.path().join("custom-gemini-home");
        let gemini_system_dir = dir.path().join("gemini-system");
        let gemini_system_override = gemini_system_dir.join("settings.json");
        let gemini_derived_defaults = gemini_system_dir.join("system-defaults.json");

        for subdir in [
            data_dir.join("accounts/codex-cli/acct-1"),
            data_dir.join("backups/2026"),
            data_dir.join("claude-code"),
            home_dir.join(".codex"),
            home_dir.join(".claude"),
            home_dir.join(".grok"),
            home_dir.join(".gemini"),
            home_dir.join(".cursor"),
            home_dir.join(".config/cursor"),
            home_dir.join(".copilot"),
            config_dir.join("cursor"),
            xdg_config_override.join("cursor"),
            cursor_override.clone(),
            copilot_override.clone(),
            codex_override.clone(),
            gemini_home_override.join(".gemini"),
            gemini_system_dir.clone(),
        ] {
            fs::create_dir_all(&subdir).expect("mkdir");
        }

        let protected_files = [
            data_dir.join(encrypted_file::FILE_NAME),
            data_dir.join("accounts/codex-cli/acct-1/auth.json"),
            data_dir.join("backups/2026/snap.json"),
            paths::stored_accounts_path(&data_dir),
            data_dir.join("claude-code/switch-journal.json"),
            home_dir.join(".codex/auth.json"),
            home_dir.join(".claude/.credentials.json"),
            home_dir.join(".claude.json"),
            home_dir.join(".grok/auth.json"),
            home_dir.join(".gemini/settings.json"),
            home_dir.join(".cursor/auth.json"),
            home_dir.join(".config/cursor/cli-config.json"),
            config_dir.join("cursor/cli-config.json"),
            xdg_config_override.join("cursor/cli-config.json"),
            home_dir.join(".copilot/config.json"),
            cursor_override.join("cli-config.json"),
            copilot_override.join("config.json"),
            copilot_providers_override.clone(),
            grok_auth_override.clone(),
            codex_override.join("auth.json"),
            gemini_home_override.join(".gemini/settings.json"),
            gemini_system_override.clone(),
            gemini_derived_defaults.clone(),
        ];
        for file in &protected_files {
            fs::write(file, r#"{"schemaVersion":1,"rules":[]}"#).expect("write");
        }

        let allowed_files = [
            data_dir.join(ROUTE_RULES_FILE),
            data_dir.join(RELAY_SETTINGS_FILE),
            gemini_home_override.join(ROUTE_RULES_FILE),
        ];
        for file in &allowed_files {
            fs::write(file, r#"{"schemaVersion":1,"rules":[]}"#).expect("write");
        }

        let lookup = |name: &str| match name {
            "CODEX_HOME" => Some(codex_override.as_os_str().to_os_string()),
            "CURSOR_CONFIG_DIR" => Some(cursor_override.as_os_str().to_os_string()),
            "XDG_CONFIG_HOME" => Some(xdg_config_override.as_os_str().to_os_string()),
            "COPILOT_HOME" => Some(copilot_override.as_os_str().to_os_string()),
            "COPILOT_PROVIDERS_CONFIG" => {
                Some(copilot_providers_override.as_os_str().to_os_string())
            }
            "GROK_AUTH_PATH" => Some(grok_auth_override.as_os_str().to_os_string()),
            "GEMINI_CLI_HOME" => Some(gemini_home_override.as_os_str().to_os_string()),
            "GEMINI_CLI_SYSTEM_SETTINGS_PATH" => {
                Some(gemini_system_override.as_os_str().to_os_string())
            }
            _ => None,
        };

        for file in &protected_files {
            let canonical = fs::canonicalize(file).expect("canonicalize");
            let roots = forbidden_document_roots_with(
                Some(&data_dir),
                Some(&home_dir),
                Some(&config_dir),
                Some(dir.path()),
                lookup,
            );
            assert!(
                matches_any_forbidden_root(&canonical, roots),
                "expected protected path to be refused: {}",
                file.display()
            );
        }

        // Platform-default Gemini system paths are always included even when
        // no Gemini environment override is set.
        let (platform_system, platform_defaults) =
            providers::gemini_cli::resolve_system_settings_paths(dir.path(), None, None);
        let default_roots = forbidden_document_roots_with(
            Some(&data_dir),
            Some(&home_dir),
            Some(&config_dir),
            Some(dir.path()),
            |_| None,
        );
        assert!(default_roots.contains(&platform_system));
        assert!(default_roots.contains(&platform_defaults));

        // Explicitly empty `GEMINI_CLI_SYSTEM_SETTINGS_PATH=""` causes Gemini CLI
        // to derive `<cwd>/system-defaults.json`: refuse that file while still
        // allowing unrelated relay documents in `<cwd>`.
        let cwd_defaults = write(
            dir.path(),
            "system-defaults.json",
            r#"{"schemaVersion":1,"rules":[]}"#,
        );
        let cwd_rules = write(
            dir.path(),
            ROUTE_RULES_FILE,
            r#"{"schemaVersion":1,"rules":[]}"#,
        );
        let empty_override_lookup = |name: &str| match name {
            "GEMINI_CLI_SYSTEM_SETTINGS_PATH" => Some(OsString::new()),
            _ => None,
        };
        let empty_override_roots = forbidden_document_roots_with(
            Some(&data_dir),
            Some(&home_dir),
            Some(&config_dir),
            Some(dir.path()),
            empty_override_lookup,
        );
        assert!(matches_any_forbidden_root(
            &fs::canonicalize(&cwd_defaults).expect("canonicalize"),
            empty_override_roots.clone(),
        ));
        assert!(!matches_any_forbidden_root(
            &fs::canonicalize(&cwd_rules).expect("canonicalize"),
            empty_override_roots,
        ));

        // Explicitly empty `CODEX_HOME=""` causes Codex CLI to resolve
        // `<cwd>/auth.json` and `<cwd>/config.toml`: refuse both while still
        // allowing unrelated relay documents in `<cwd>`.
        let cwd_codex_auth = write(dir.path(), "auth.json", r#"{"schemaVersion":1,"rules":[]}"#);
        let cwd_codex_config = write(
            dir.path(),
            "config.toml",
            r#"{"schemaVersion":1,"rules":[]}"#,
        );
        let cwd_gemini_dir = dir.path().join(".gemini");
        fs::create_dir_all(&cwd_gemini_dir).expect("mkdir .gemini");
        let cwd_gemini_settings = write(
            &cwd_gemini_dir,
            "settings.json",
            r#"{"schemaVersion":1,"rules":[]}"#,
        );
        assert!(matches_any_forbidden_root(
            &fs::canonicalize(&cwd_gemini_settings).expect("canonicalize"),
            default_roots.clone(),
        ));
        assert!(!matches_any_forbidden_root(
            &fs::canonicalize(&cwd_rules).expect("canonicalize"),
            default_roots,
        ));

        #[cfg(unix)]
        {
            let symlinked_ws = dir.path().join("symlinked-ws");
            let symlinked_ws_gemini = symlinked_ws.join(".gemini");
            fs::create_dir_all(&symlinked_ws_gemini).expect("mkdir");
            let external_target = write(
                dir.path(),
                "external-gemini-settings.json",
                r#"{"schemaVersion":1,"rules":[]}"#,
            );
            let ws_sibling = write(
                &symlinked_ws,
                ROUTE_RULES_FILE,
                r#"{"schemaVersion":1,"rules":[]}"#,
            );
            let ws_settings_link = symlinked_ws_gemini.join("settings.json");
            std::os::unix::fs::symlink(&external_target, &ws_settings_link).expect("symlink");
            let ws_roots = forbidden_document_roots_with(
                Some(&data_dir),
                Some(&home_dir),
                Some(&config_dir),
                Some(&symlinked_ws),
                |_| None,
            );
            assert!(matches_any_forbidden_root(
                &fs::canonicalize(&ws_settings_link).expect("canonicalize"),
                ws_roots.clone(),
            ));
            assert!(matches_any_forbidden_root(
                &fs::canonicalize(&external_target).expect("canonicalize"),
                ws_roots.clone(),
            ));
            assert!(!matches_any_forbidden_root(
                &fs::canonicalize(&ws_sibling).expect("canonicalize"),
                ws_roots,
            ));

            // Relocated Claude `.claude.json` and Grok `models_cache.json`
            // symlinks pointing outside their vendor directories must refuse
            // both the symlink path and the external target.
            let claude_override = dir.path().join("custom-claude");
            let grok_override = dir.path().join("custom-grok");
            fs::create_dir_all(&claude_override).expect("mkdir claude");
            fs::create_dir_all(&grok_override).expect("mkdir grok");
            let ext_claude = write(
                dir.path(),
                "external-claude.json",
                r#"{"schemaVersion":1,"rules":[]}"#,
            );
            let ext_grok = write(
                dir.path(),
                "external-grok-models.json",
                r#"{"schemaVersion":1,"rules":[]}"#,
            );
            let claude_link = claude_override.join(".claude.json");
            let grok_link = grok_override.join("models_cache.json");
            std::os::unix::fs::symlink(&ext_claude, &claude_link).expect("symlink claude");
            std::os::unix::fs::symlink(&ext_grok, &grok_link).expect("symlink grok");
            let vendor_leaf_roots = forbidden_document_roots_with(
                Some(&data_dir),
                Some(&home_dir),
                Some(&config_dir),
                Some(dir.path()),
                |name| match name {
                    "CLAUDE_CONFIG_DIR" => Some(claude_override.as_os_str().to_os_string()),
                    "GROK_HOME" => Some(grok_override.as_os_str().to_os_string()),
                    _ => None,
                },
            );
            for protected in [&claude_link, &ext_claude, &grok_link, &ext_grok] {
                assert!(
                    matches_any_forbidden_root(
                        &fs::canonicalize(protected).expect("canonicalize"),
                        vendor_leaf_roots.clone(),
                    ),
                    "expected symlinked vendor leaf or external target to be refused: {}",
                    protected.display()
                );
            }
            assert!(!matches_any_forbidden_root(
                &fs::canonicalize(&cwd_rules).expect("canonicalize"),
                vendor_leaf_roots.clone(),
            ));

            // An intermediate directory symlink below a protected vendor home
            // pointing outside that vendor home must still be refused when the
            // requested path traverses the protected subtree.
            let outside_dir = dir.path().join("outside-via-dir-link");
            fs::create_dir_all(&outside_dir).expect("mkdir outside");
            let outside_rules = write(
                &outside_dir,
                ROUTE_RULES_FILE,
                r#"{"schemaVersion":1,"rules":[]}"#,
            );
            let dir_link = claude_override.join("linked-subdir");
            std::os::unix::fs::symlink(&outside_dir, &dir_link).expect("symlink dir");
            let via_protected_dir_link = dir_link.join(ROUTE_RULES_FILE);
            let resolved_vendor_roots = resolve_forbidden_roots(vendor_leaf_roots);
            assert!(resolve_document_path_with(
                &via_protected_dir_link,
                Some(dir.path()),
                &resolved_vendor_roots,
                false,
                "router",
            )
            .is_err());
            assert_eq!(
                resolve_document_path_with(
                    &outside_rules,
                    Some(dir.path()),
                    &resolved_vendor_roots,
                    false,
                    "router",
                )
                .expect("outside direct"),
                Some(fs::canonicalize(&outside_rules).expect("canon outside"))
            );

            // A symlink chain whose intermediate hop crosses a protected root
            // and ends outside it must still be refused during hop-by-hop
            // expansion (`chain_entry -> protected/escape -> outside/rules.json`).
            let chain_entry = dir.path().join("chain-entry.json");
            let mid_escape = claude_override.join("mid-escape.json");
            std::os::unix::fs::symlink(&outside_rules, &mid_escape).expect("symlink mid");
            std::os::unix::fs::symlink(&mid_escape, &chain_entry).expect("symlink chain");
            assert!(resolve_document_path_with(
                &chain_entry,
                Some(dir.path()),
                &resolved_vendor_roots,
                false,
                "router",
            )
            .is_err());

            // `<symlink>/..` must step from the symlink target's parent under
            // POSIX semantics (`lexical_parent_collapse = false`), and collapse
            // lexically before lookup under Windows Win32 semantics
            // (`lexical_parent_collapse = true`).
            let sibling_root = dir.path().join("dotdot-tree");
            let safe_sibling = sibling_root.join("safe-sibling");
            let protected_sibling = sibling_root.join("protected-vendor");
            let protected_sub = protected_sibling.join("sub");
            let allowed_sibling = sibling_root.join("allowed-sibling");
            fs::create_dir_all(&safe_sibling).expect("mkdir safe");
            fs::create_dir_all(&protected_sub).expect("mkdir protected/sub");
            fs::create_dir_all(&allowed_sibling).expect("mkdir allowed");
            let allowed_sibling_rules = write(
                &allowed_sibling,
                ROUTE_RULES_FILE,
                r#"{"schemaVersion":1,"rules":[]}"#,
            );
            let escape_link = protected_sibling.join("escape");
            std::os::unix::fs::symlink(&outside_dir, &escape_link).expect("symlink escape");
            let entry_link = dir.path().join("entry-to-safe-sibling");
            std::os::unix::fs::symlink(&safe_sibling, &entry_link).expect("symlink entry");
            let via_symlink_dotdot = entry_link
                .join("..")
                .join("protected-vendor")
                .join("escape")
                .join(ROUTE_RULES_FILE);
            let allowed_via_symlink_dotdot = entry_link
                .join("..")
                .join("allowed-sibling")
                .join(ROUTE_RULES_FILE);
            let dotdot_roots = resolve_forbidden_roots(vec![protected_sibling.clone()]);
            assert!(resolve_document_path_with(
                &via_symlink_dotdot,
                Some(dir.path()),
                &dotdot_roots,
                false,
                "router",
            )
            .is_err());
            assert_eq!(
                resolve_document_path_with(
                    &allowed_via_symlink_dotdot,
                    Some(dir.path()),
                    &dotdot_roots,
                    false,
                    "router",
                )
                .expect("posix allowed"),
                Some(fs::canonicalize(&allowed_sibling_rules).expect("canon target"))
            );

            // Win32 lexical `..` semantics (`lexical_parent_collapse = true`):
            // `<link-to-protected/sub>/../allowed/rules.json` collapses to
            // `<sibling_root>/allowed-sibling/rules.json` (allowed), while
            // `<link-to-safe>/../protected-vendor/rules.json` collapses to
            // `<sibling_root>/protected-vendor/rules.json` (refused).
            let link_into_protected = sibling_root.join("link-into-protected");
            std::os::unix::fs::symlink(&protected_sub, &link_into_protected)
                .expect("symlink protected/sub");
            let win_allowed_path = link_into_protected
                .join("..")
                .join("allowed-sibling")
                .join(ROUTE_RULES_FILE);
            assert_eq!(
                resolve_document_path_with(
                    &win_allowed_path,
                    Some(dir.path()),
                    &dotdot_roots,
                    true,
                    "router",
                )
                .expect("win32 lexical collapse avoids protected target"),
                Some(fs::canonicalize(&allowed_sibling_rules).expect("canon allowed"))
            );
            let link_to_safe_in_root = sibling_root.join("link-to-safe");
            std::os::unix::fs::symlink(&safe_sibling, &link_to_safe_in_root).expect("symlink safe");
            let _protected_direct_file = write(
                &protected_sibling,
                ROUTE_RULES_FILE,
                r#"{"schemaVersion":1,"rules":[]}"#,
            );
            let win_refused_path = link_to_safe_in_root
                .join("..")
                .join("protected-vendor")
                .join(ROUTE_RULES_FILE);
            assert!(resolve_document_path_with(
                &win_refused_path,
                Some(dir.path()),
                &dotdot_roots,
                true,
                "router",
            )
            .is_err());
        }

        #[cfg(windows)]
        {
            // Native Windows coverage using NTFS directory junctions (which work
            // without administrator or Developer Mode privileges).
            let win_root = dir.path().join("win-junction-tree");
            let protected_vendor = win_root.join("protected-vendor");
            let protected_sub = protected_vendor.join("sub");
            let safe_sibling = win_root.join("safe-sibling");
            let allowed_sibling = win_root.join("allowed-sibling");
            fs::create_dir_all(&protected_sub).expect("mkdir protected/sub");
            fs::create_dir_all(&safe_sibling).expect("mkdir safe");
            fs::create_dir_all(&allowed_sibling).expect("mkdir allowed");
            let _protected_rules = write(
                &protected_vendor,
                ROUTE_RULES_FILE,
                r#"{"schemaVersion":1,"rules":[]}"#,
            );
            let allowed_rules = write(
                &allowed_sibling,
                ROUTE_RULES_FILE,
                r#"{"schemaVersion":1,"rules":[]}"#,
            );
            let junction_to_protected = win_root.join("junction-to-protected");
            let junction_to_safe = win_root.join("junction-to-safe");
            for (link, target) in [
                (&junction_to_protected, &protected_sub),
                (&junction_to_safe, &safe_sibling),
            ] {
                let status = std::process::Command::new("cmd")
                    .args(["/C", "mklink", "/J"])
                    .arg(link)
                    .arg(target)
                    .status()
                    .expect("mklink /J");
                assert!(status.success(), "mklink /J failed for {}", link.display());
            }
            let win_roots = resolve_forbidden_roots(vec![protected_vendor]);
            let win_allowed = junction_to_protected
                .join("..")
                .join("allowed-sibling")
                .join(ROUTE_RULES_FILE);
            assert_eq!(
                resolve_document_path_with(
                    &win_allowed,
                    Some(dir.path()),
                    &win_roots,
                    true,
                    "router"
                )
                .expect("win32 lexical collapse allows sibling"),
                Some(fs::canonicalize(&allowed_rules).expect("canon allowed"))
            );
            let win_refused = junction_to_safe
                .join("..")
                .join("protected-vendor")
                .join(ROUTE_RULES_FILE);
            assert!(resolve_document_path_with(
                &win_refused,
                Some(dir.path()),
                &win_roots,
                true,
                "router"
            )
            .is_err());

            // Traverse directly through the NTFS directory junction without `..`
            // so `read_link_target` expands the junction into `protected-vendor\sub`.
            let _protected_sub_rules = write(
                &protected_sub,
                ROUTE_RULES_FILE,
                r#"{"schemaVersion":1,"rules":[]}"#,
            );
            let through_junction = junction_to_protected.join(ROUTE_RULES_FILE);
            assert!(resolve_document_path_with(
                &through_junction,
                Some(dir.path()),
                &win_roots,
                true,
                "router"
            )
            .is_err());
        }
        let empty_codex_roots = forbidden_document_roots_with(
            Some(&data_dir),
            Some(&home_dir),
            Some(&config_dir),
            Some(dir.path()),
            |name| match name {
                "CODEX_HOME" => Some(OsString::new()),
                _ => None,
            },
        );
        assert!(matches_any_forbidden_root(
            &fs::canonicalize(&cwd_codex_auth).expect("canonicalize"),
            empty_codex_roots.clone(),
        ));
        assert!(matches_any_forbidden_root(
            &fs::canonicalize(&cwd_codex_config).expect("canonicalize"),
            empty_codex_roots.clone(),
        ));
        assert!(!matches_any_forbidden_root(
            &fs::canonicalize(&cwd_rules).expect("canonicalize"),
            empty_codex_roots,
        ));

        for file in &allowed_files {
            let canonical = fs::canonicalize(file).expect("canonicalize");
            let roots = forbidden_document_roots_with(
                Some(&data_dir),
                Some(&home_dir),
                Some(&config_dir),
                Some(dir.path()),
                lookup,
            );
            assert!(
                !matches_any_forbidden_root(&canonical, roots),
                "expected relay document path to be allowed: {}",
                file.display()
            );
        }
    }

    #[test]
    fn open_handle_verification_rejects_mismatched_file_identity() {
        let dir = tempfile::tempdir().expect("dir");
        let first = write(
            dir.path(),
            "first.json",
            r#"{"schemaVersion":1,"rules":[]}"#,
        );
        let second = write(
            dir.path(),
            "second.json",
            r#"{"schemaVersion":1,"rules":[]}"#,
        );
        let file = open_canonical_nonblocking(&fs::canonicalize(&first).expect("canon"))
            .expect("open first");
        let opened = file.metadata().expect("meta");
        assert!(verify_open_document_handle(&file, &first, &opened, "router").is_ok());
        assert!(verify_open_document_handle(&file, &second, &opened, "router").is_err());
    }

    #[test]
    fn hard_linked_documents_are_refused() {
        let dir = tempfile::tempdir().expect("dir");
        let original = write(
            dir.path(),
            "original.json",
            r#"{"schemaVersion":1,"rules":[]}"#,
        );
        let alias = dir.path().join("alias.json");
        fs::hard_link(&original, &alias).expect("hard_link");
        for path in [&original, &alias] {
            let error = require_route_rules(path)
                .expect_err("hard-linked document must fail")
                .to_string();
            assert!(
                error.contains("multiply linked files are not accepted"),
                "unexpected error: {error}"
            );
        }
    }

    #[test]
    fn live_path_lookup_failure_is_refused_for_singly_linked_file() {
        let dir = tempfile::tempdir().expect("dir");
        let single = write(
            dir.path(),
            "single.json",
            r#"{"schemaVersion":1,"rules":[]}"#,
        );
        let file = open_canonical_nonblocking(&fs::canonicalize(&single).expect("canon"))
            .expect("open single");
        let opened = file.metadata().expect("meta");
        assert_eq!(
            open_handle_link_count(&file, &opened).expect("link count"),
            1
        );
        let error = verify_open_document_handle_with(&file, &single, &opened, "router", |_| {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "kernel path lookup failed",
            ))
        })
        .expect_err("live-path lookup failure must fail closed")
        .to_string();
        assert_eq!(
            error,
            "configuration for `router` could not be read: the file could not be read"
        );
    }

    #[test]
    fn trailing_separator_and_non_directory_parent_traversal_are_refused() {
        let dir = tempfile::tempdir().expect("dir");
        let rules = write(
            dir.path(),
            ROUTE_RULES_FILE,
            r#"{"schemaVersion":1,"rules":[]}"#,
        );
        let trailing_slash = PathBuf::from(format!("{}/", rules.display()));
        let trailing_dot = rules.join(".");
        let through_file = rules.join("..").join(ROUTE_RULES_FILE);
        assert!(require_route_rules(&trailing_slash).is_err());
        assert!(require_route_rules(&trailing_dot).is_err());
        #[cfg(not(windows))]
        assert!(require_route_rules(&through_file).is_err());
        #[cfg(windows)]
        let _ = through_file;

        // Windows verbatim (`\\?\...`) and device (`\\.\...`) paths must reject
        // `.` and `..` segments rather than rewriting them, both as direct
        // inputs and as symlink targets.
        for bad_verbatim in [
            r"\\?\C:\dir\.\route-rules.json",
            r"\\?\C:\dir\sub\..\route-rules.json",
            r"\\.\C:\dir\.\route-rules.json",
            r"\\.\C:\dir\sub\..\route-rules.json",
        ] {
            assert!(
                verbatim_path_contains_relative_segments(Path::new(bad_verbatim)),
                "expected relative verbatim path to be rejected: {bad_verbatim}"
            );
            assert!(
                resolve_document_path(Path::new(bad_verbatim), "router").is_err(),
                "expected resolve_document_path to reject: {bad_verbatim}"
            );
        }
        assert!(!verbatim_path_contains_relative_segments(Path::new(
            r"\\?\C:\dir\route-rules.json"
        )));
        assert!(!verbatim_path_contains_relative_segments(Path::new(
            r"\\.\C:\dir\route-rules.json"
        )));

        #[cfg(unix)]
        {
            // On Unix, `\` is a valid filename byte, so we can materialize
            // valid JSON files with the exact verbatim/device target names.
            // Without the symlink-target guard, `load_route_rules` and
            // `require_route_rules` would both succeed instead of failing with
            // `"the file could not be read"`.
            for (name, target) in [
                ("verbatim-dot-link", r"\\?\C:\dir\.\route-rules.json"),
                ("device-dotdot-link", r"\\.\C:\dir\sub\..\route-rules.json"),
            ] {
                let _real_target = write(dir.path(), target, r#"{"schemaVersion":1,"rules":[]}"#);
                let link = dir.path().join(name);
                std::os::unix::fs::symlink(target, &link).expect("symlink verbatim target");
                assert_eq!(
                    load_route_rules(&link)
                        .expect_err("load_route_rules must reject verbatim relative symlink target")
                        .to_string(),
                    "configuration for `router` could not be read: the file could not be read",
                );
                assert_eq!(
                    require_route_rules(&link)
                        .expect_err(
                            "require_route_rules must reject verbatim relative symlink target"
                        )
                        .to_string(),
                    "configuration for `router` could not be read: the file could not be read",
                );
            }
        }

        #[cfg(windows)]
        {
            let canonical_dir = fs::canonicalize(dir.path()).expect("canon dir");
            let sub = dir.path().join("sub");
            fs::create_dir_all(&sub).expect("mkdir sub");
            let stripped = canonical_dir
                .to_string_lossy()
                .strip_prefix(r"\\?\")
                .unwrap_or(&canonical_dir.to_string_lossy())
                .to_owned();
            for bad in [
                format!(r"{}\.\{}", canonical_dir.display(), ROUTE_RULES_FILE),
                format!(r"{}\sub\..\{}", canonical_dir.display(), ROUTE_RULES_FILE),
                format!(r"\\.\{}\.\{}", stripped, ROUTE_RULES_FILE),
                format!(r"\\.\{}\sub\..\{}", stripped, ROUTE_RULES_FILE),
            ] {
                assert!(require_route_rules(Path::new(&bad)).is_err(), "{bad}");
            }
            let trailing_backslash = PathBuf::from(format!(r"{}\", rules.display()));
            assert!(require_route_rules(&trailing_backslash).is_err());
        }
    }
}
