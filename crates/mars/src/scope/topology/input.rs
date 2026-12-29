use std::{fs, path::Path};

use serde_json::Value;

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
use crate::safe_state::BoundedRegularReader;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use crate::safe_state::DirectoryBindingGuard;
#[cfg(unix)]
use crate::safe_state::SafeRoot;

use super::{
    normalize::{
        MAX_ARTIFACT_BYTES, MAX_DIRECTORY_ENTRIES, MAX_DISCOVERY_ENTRIES, MAX_JOURNAL_BYTES,
        MAX_JOURNAL_LINE_BYTES, MAX_JOURNAL_RECORDS,
    },
    Coverage,
};

/// A bounded, read-only view. Each source has its own read budget so a large
/// journal or a directory of sidecars cannot starve the other sources.
pub(super) struct Source<'a> {
    root: &'a Path,
    prefix: Option<&'a Path>,
    remaining: u64,
    remaining_entries: usize,
    pub(super) modified: Option<std::time::SystemTime>,
    unavailable: bool,
    seen: bool,
}

impl<'a> Source<'a> {
    pub(super) fn new(root: &'a Path, base: &'a Path) -> Self {
        Self {
            root,
            prefix: base.strip_prefix(root).ok(),
            remaining: MAX_JOURNAL_BYTES,
            remaining_entries: MAX_DISCOVERY_ENTRIES,
            modified: None,
            unavailable: false,
            seen: false,
        }
    }

    fn read(&mut self, path: &Path, limit: u64) -> Option<Vec<u8>> {
        let path = self.prefix?.join(path);
        if self.remaining == 0 {
            self.unavailable = true;
            return None;
        }
        #[cfg(not(unix))]
        {
            let parent = path.parent()?;
            let components: Vec<_> = parent
                .iter()
                .map(|part| part.to_str())
                .collect::<Option<_>>()?;
            match super::normalize::validate_directory_chain(self.root, &components) {
                Ok(Some(_)) => {}
                Ok(None) => return None,
                Err(_) => {
                    self.unavailable = true;
                    return None;
                }
            }
        }
        let limit = limit.min(self.remaining);
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let result = DirectoryBindingGuard::bind(self.root)
            .and_then(|root| root.read_relative_optional_with_metadata(&path, limit))
            .map(|result| result.map(|(bytes, metadata)| (bytes, metadata.modified().ok())));
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let result = BoundedRegularReader::read_relative_optional(self.root, path, limit)
            .map(|result| result.map(|bytes| (bytes, None)));
        self.modified = None;
        match result {
            Ok(Some((bytes, modified))) => {
                self.remaining = self.remaining.saturating_sub(bytes.len() as u64);
                self.modified = modified;
                self.seen = true;
                Some(bytes)
            }
            Ok(None) => None,
            Err(_) => {
                self.unavailable = true;
                None
            }
        }
    }

    pub(super) fn json(&mut self, path: impl AsRef<Path>) -> Option<Value> {
        let bytes = self.read(path.as_ref(), MAX_ARTIFACT_BYTES)?;
        match serde_json::from_slice::<Value>(&bytes) {
            Ok(value) if value.is_object() || value.is_array() => Some(value),
            _ => {
                self.unavailable = true;
                None
            }
        }
    }

    pub(super) fn journal(&mut self, path: &str) -> Vec<Value> {
        let bytes = self
            .read(Path::new(path), MAX_JOURNAL_BYTES)
            .unwrap_or_default();
        let mut values = Vec::new();
        for line in bytes.split_inclusive(|byte| *byte == b'\n') {
            let Some(line) = line.strip_suffix(b"\n") else {
                // The writer can still be appending this record.
                break;
            };
            if line.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            if values.len() == MAX_JOURNAL_RECORDS {
                self.unavailable = true;
                break;
            }
            if line.len() <= MAX_JOURNAL_LINE_BYTES {
                if let Ok(value @ Value::Object(_)) = serde_json::from_slice(line) {
                    values.push(value);
                    continue;
                }
            }
            self.unavailable = true;
        }
        values
    }

    pub(super) fn names(&mut self, directory: impl AsRef<Path>) -> Vec<String> {
        if self.remaining_entries == 0 {
            self.unavailable = true;
            return Vec::new();
        }
        let Some(prefix) = self.prefix else {
            return Vec::new();
        };
        let directory = prefix.join(directory);
        let mut names = match directory_names(self.root, &directory) {
            Ok(names) => names,
            Err(_) => {
                self.unavailable = true;
                return Vec::new();
            }
        };
        names.sort_unstable();
        if names.len() > self.remaining_entries {
            self.unavailable = true;
            names.truncate(self.remaining_entries);
        }
        self.remaining_entries -= names.len();
        names
    }

    pub(super) fn finish(self, coverage: &mut Coverage, label: &'static str) {
        if !self.seen || self.unavailable {
            coverage.unavailable_sources.push(label);
        }
    }

    pub(super) fn missing(&self) -> bool {
        !self.seen && !self.unavailable
    }
}

#[cfg(unix)]
pub(super) fn directory_names(root: &Path, relative: &Path) -> anyhow::Result<Vec<String>> {
    let mut directory = SafeRoot::open_existing(root)?;
    for name in relative {
        match directory.open_direct_child_directory(name) {
            Ok(next) => directory = next,
            Err(error)
                if error
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound) =>
            {
                return Ok(Vec::new())
            }
            Err(error) => return Err(error),
        }
    }
    Ok(directory
        .direct_child_names_bounded(MAX_DIRECTORY_ENTRIES)?
        .into_iter()
        .filter_map(|name| name.into_string().ok())
        .collect())
}

#[cfg(not(unix))]
pub(super) fn directory_names(root: &Path, relative: &Path) -> anyhow::Result<Vec<String>> {
    let components: Vec<_> = relative
        .iter()
        .map(|part| {
            part.to_str()
                .ok_or_else(|| anyhow::anyhow!("invalid directory name"))
        })
        .collect::<anyhow::Result<_>>()?;
    let Some(directory) = super::normalize::validate_directory_chain(root, &components)? else {
        return Ok(Vec::new());
    };
    let mut names = Vec::new();
    for (index, entry) in fs::read_dir(directory)?.enumerate() {
        anyhow::ensure!(
            index < MAX_DIRECTORY_ENTRIES,
            "topology directory exceeds the entry limit"
        );
        if let Ok(name) = entry?.file_name().into_string() {
            names.push(name);
        }
    }
    Ok(names)
}

pub(super) fn run_directory(
    repo: &Path,
    family_dir: &str,
    run: &str,
) -> Option<std::path::PathBuf> {
    if !super::valid_id(run) {
        return None;
    }
    let path =
        super::normalize::validate_directory_chain(repo, &[".mars", family_dir, "runs", run])
            .ok()
            .flatten()?;
    fs::symlink_metadata(&path).ok()?.is_dir().then_some(path)
}
