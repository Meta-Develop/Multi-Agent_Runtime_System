//! Owner-private, atomic persistence for the first-run checkpoint.
//!
//! The checkpoint lives in persistent per-user state, never in a repository
//! or temporary directory, so setup resumes after a reboot, sign-in or crash.

use super::{FirstRunCheckpoint, HostPlatform};
use anyhow::{bail, Context, Result};
use std::{
    ffi::OsString,
    io::{Read, Write},
    path::{Path, PathBuf},
};

/// Checkpoints are small; anything larger is not a checkpoint.
const MAX_CHECKPOINT_BYTES: u64 = 64 * 1024;
const FILE_NAME: &str = "first-run.json";

impl HostPlatform {
    /// The first-run platform of the running executable, when supported.
    pub fn current() -> Option<Self> {
        if cfg!(target_os = "windows") {
            Some(Self::WindowsWsl2)
        } else if cfg!(target_os = "linux") {
            Some(Self::Linux)
        } else if cfg!(target_os = "macos") {
            Some(Self::MacOsInterim)
        } else {
            None
        }
    }
}

/// Default per-user checkpoint path for `platform`, from environment lookups.
///
/// Windows uses `%LOCALAPPDATA%\MARS`, macOS `~/Library/Application Support/MARS`,
/// and Linux `$XDG_STATE_HOME/mars` or `~/.local/state/mars`. Relative values
/// are ignored, as the XDG specification requires.
pub fn default_checkpoint_path(
    platform: HostPlatform,
    env: impl Fn(&str) -> Option<OsString>,
) -> Option<PathBuf> {
    let absolute = |name: &str| {
        env(name)
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
    };
    let directory = match platform {
        HostPlatform::WindowsWsl2 => absolute("LOCALAPPDATA")?.join("MARS"),
        HostPlatform::MacOsInterim => absolute("HOME")?
            .join("Library")
            .join("Application Support")
            .join("MARS"),
        HostPlatform::Linux => match absolute("XDG_STATE_HOME") {
            Some(state) => state.join("mars"),
            None => absolute("HOME")?.join(".local").join("state").join("mars"),
        },
    };
    Some(directory.join(FILE_NAME))
}

fn refuse_link(path: &Path, metadata: &std::fs::Metadata) -> Result<()> {
    if metadata.file_type().is_symlink() {
        bail!(
            "refusing symbolic link at first-run checkpoint path {}",
            path.display()
        );
    }
    Ok(())
}

#[cfg(unix)]
fn require_owner_private(path: &Path, metadata: &std::fs::Metadata) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: geteuid has no preconditions and cannot fail.
    let euid = unsafe { libc::geteuid() };
    if metadata.uid() != euid || metadata.mode() & 0o077 != 0 {
        bail!(
            "first-run checkpoint storage {} must be owned by the current user and not accessible to group or others",
            path.display()
        );
    }
    Ok(())
}

#[cfg(not(unix))]
fn require_owner_private(_path: &Path, _metadata: &std::fs::Metadata) -> Result<()> {
    // No POSIX mode exists; require_per_user_tree confines the location instead.
    Ok(())
}

/// Is `candidate` strictly inside `base` (component-wise)?
#[cfg(any(windows, test))]
fn strictly_within(base: &Path, candidate: &Path) -> bool {
    candidate != base && candidate.starts_with(base)
}

/// Windows has no POSIX mode to check. Confine checkpoints to the per-user
/// `%LOCALAPPDATA%` tree, whose inherited ACL grants only the user and the
/// system, instead of trusting an arbitrary (possibly shared) directory.
#[cfg(windows)]
fn require_per_user_tree(directory: &Path) -> Result<()> {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .filter(|base| base.is_absolute())
        .context("LOCALAPPDATA is unavailable; cannot verify per-user checkpoint storage")?;
    let base = std::fs::canonicalize(&base)
        .with_context(|| format!("cannot resolve {}", base.display()))?;
    let resolved = std::fs::canonicalize(directory)
        .with_context(|| format!("cannot resolve {}", directory.display()))?;
    if !strictly_within(&base, &resolved) {
        bail!(
            "first-run checkpoint storage {} must be inside the per-user {}",
            directory.display(),
            base.display()
        );
    }
    Ok(())
}

#[cfg(not(windows))]
fn require_per_user_tree(_directory: &Path) -> Result<()> {
    Ok(())
}

fn parent_directory(path: &Path) -> Result<&Path> {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .context("first-run checkpoint path needs a parent directory")
}

/// Loads and validates a checkpoint. A missing file is `Ok(None)`; anything
/// else unexpected fails closed rather than silently restarting setup.
pub fn load(path: &Path) -> Result<Option<FirstRunCheckpoint>> {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error)
                .with_context(|| format!("cannot inspect first-run checkpoint {}", path.display()))
        }
    };
    refuse_link(path, &metadata)?;
    if !metadata.is_file() {
        bail!(
            "first-run checkpoint {} is not a regular file",
            path.display()
        );
    }
    require_owner_private(path, &metadata)?;
    require_per_user_tree(parent_directory(path)?)?;
    let mut text = String::new();
    std::fs::File::open(path)
        .with_context(|| format!("cannot open first-run checkpoint {}", path.display()))?
        .take(MAX_CHECKPOINT_BYTES + 1)
        .read_to_string(&mut text)
        .with_context(|| format!("cannot read first-run checkpoint {}", path.display()))?;
    if text.len() as u64 > MAX_CHECKPOINT_BYTES {
        bail!("first-run checkpoint {} is too large", path.display());
    }
    FirstRunCheckpoint::from_json(&text)
        .map(Some)
        .with_context(|| {
            format!(
                "first-run checkpoint {} is invalid; inspect it rather than recreating it to skip a failure",
                path.display()
            )
        })
}

fn create_private_directory(directory: &Path) -> Result<()> {
    if let Ok(metadata) = std::fs::symlink_metadata(directory) {
        refuse_link(directory, &metadata)?;
        if !metadata.is_dir() {
            bail!("{} is not a directory", directory.display());
        }
        return require_owner_private(directory, &metadata);
    }
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(directory)
        .with_context(|| format!("cannot create checkpoint directory {}", directory.display()))
}

/// Atomically replaces the checkpoint with a validated, owner-private file.
pub fn save(path: &Path, checkpoint: &FirstRunCheckpoint) -> Result<()> {
    let json = checkpoint.to_json()?;
    // Never publish a checkpoint that load would refuse.
    if json.len() as u64 + 1 > MAX_CHECKPOINT_BYTES {
        bail!(
            "first-run checkpoint would exceed {MAX_CHECKPOINT_BYTES} bytes; shorten the recorded summary, instructions or reason"
        );
    }
    let directory = parent_directory(path)?;
    create_private_directory(directory)?;
    require_per_user_tree(directory)?;
    if let Ok(metadata) = std::fs::symlink_metadata(path) {
        refuse_link(path, &metadata)?;
    }
    // NamedTempFile creates 0600 files on Unix in the destination directory.
    let mut temporary = tempfile::NamedTempFile::new_in(directory)
        .with_context(|| format!("cannot stage checkpoint in {}", directory.display()))?;
    temporary.write_all(json.as_bytes())?;
    temporary.write_all(b"\n")?;
    temporary.as_file().sync_all()?;
    temporary
        .persist(path)
        .map_err(|error| error.error)
        .with_context(|| format!("cannot publish first-run checkpoint {}", path.display()))?;
    // Make the rename itself durable so a crash cannot resurrect old progress.
    #[cfg(unix)]
    std::fs::File::open(directory)
        .and_then(|handle| handle.sync_all())
        .with_context(|| format!("cannot sync checkpoint directory {}", directory.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::first_run::{SetupStep, StepStatus};

    fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<OsString> {
        let pairs: Vec<(String, String)> = pairs
            .iter()
            .map(|(key, value)| (key.to_string(), value.to_string()))
            .collect();
        move |name| {
            pairs
                .iter()
                .find(|(key, _)| key == name)
                .map(|(_, value)| OsString::from(value))
        }
    }

    #[test]
    fn default_paths_follow_platform_conventions() {
        let linux = default_checkpoint_path(HostPlatform::Linux, env(&[("HOME", "/home/u")]));
        assert_eq!(
            linux,
            Some(PathBuf::from("/home/u/.local/state/mars/first-run.json"))
        );
        let xdg = default_checkpoint_path(
            HostPlatform::Linux,
            env(&[("HOME", "/home/u"), ("XDG_STATE_HOME", "/srv/state")]),
        );
        assert_eq!(xdg, Some(PathBuf::from("/srv/state/mars/first-run.json")));
        let relative = default_checkpoint_path(
            HostPlatform::Linux,
            env(&[("HOME", "/home/u"), ("XDG_STATE_HOME", "state")]),
        );
        assert_eq!(relative, linux);
        let mac = default_checkpoint_path(HostPlatform::MacOsInterim, env(&[("HOME", "/Users/u")]));
        assert_eq!(
            mac,
            Some(PathBuf::from(
                "/Users/u/Library/Application Support/MARS/first-run.json"
            ))
        );
        assert_eq!(default_checkpoint_path(HostPlatform::Linux, env(&[])), None);
        assert_eq!(
            default_checkpoint_path(HostPlatform::WindowsWsl2, env(&[("HOME", "/home/u")])),
            None
        );
    }

    #[test]
    fn save_and_resume_round_trip_through_private_storage() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("state/mars/first-run.json");
        assert!(load(&path).unwrap().is_none());
        let mut checkpoint = FirstRunCheckpoint::new(HostPlatform::Linux);
        checkpoint
            .record_step_outcome(
                SetupStep::DetectPrerequisites,
                StepStatus::Completed {
                    summary: "observed".into(),
                },
            )
            .unwrap();
        save(&path, &checkpoint).unwrap();
        assert_eq!(load(&path).unwrap(), Some(checkpoint.clone()));
        checkpoint
            .record_step_outcome(
                SetupStep::PrepareExecutionBackend,
                StepStatus::Blocked {
                    reason: "cgroup v2 delegation missing".into(),
                },
            )
            .unwrap();
        save(&path, &checkpoint).unwrap();
        let resumed = load(&path).unwrap().unwrap();
        assert_eq!(
            resumed.next_resumable_step().map(|step| step.step),
            Some(SetupStep::PrepareExecutionBackend)
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&path), 0o600);
            assert_eq!(mode(path.parent().unwrap()), 0o700);
        }
        assert_eq!(
            std::fs::read_dir(path.parent().unwrap()).unwrap().count(),
            1
        );
    }

    #[test]
    fn oversized_records_are_refused_before_replacing_the_checkpoint() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("state/first-run.json");
        let mut checkpoint = FirstRunCheckpoint::new(HostPlatform::Linux);
        save(&path, &checkpoint).unwrap();
        checkpoint
            .record_step_outcome(
                SetupStep::DetectPrerequisites,
                StepStatus::Blocked {
                    reason: "x".repeat(MAX_CHECKPOINT_BYTES as usize),
                },
            )
            .unwrap();
        assert!(format!("{:#}", save(&path, &checkpoint).unwrap_err()).contains("exceed"));
        let kept = load(&path).unwrap().unwrap();
        assert_eq!(kept, FirstRunCheckpoint::new(HostPlatform::Linux));
    }

    #[test]
    fn per_user_containment_is_strict_and_component_wise() {
        let base = Path::new("/home/u/AppData/Local");
        assert!(strictly_within(base, &base.join("MARS")));
        assert!(!strictly_within(base, base));
        assert!(!strictly_within(
            base,
            Path::new("/home/u/AppData/LocalShared/MARS")
        ));
        assert!(!strictly_within(base, Path::new("/srv/shared/MARS")));
    }

    #[test]
    fn invalid_or_oversized_checkpoints_fail_closed() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("first-run.json");
        std::fs::write(&path, "{}").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert!(format!("{:#}", load(&path).unwrap_err()).contains("invalid"));
        std::fs::write(&path, " ".repeat(MAX_CHECKPOINT_BYTES as usize + 1)).unwrap();
        assert!(format!("{:#}", load(&path).unwrap_err()).contains("too large"));
    }

    #[cfg(unix)]
    #[test]
    fn shared_modes_and_links_are_refused() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = root.path().join("first-run.json");
        let checkpoint = FirstRunCheckpoint::new(HostPlatform::Linux);
        save(&path, &checkpoint).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(format!("{:#}", load(&path).unwrap_err()).contains("not accessible"));
        let link = root.path().join("link.json");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(format!("{:#}", load(&link).unwrap_err()).contains("symbolic link"));
        assert!(format!("{:#}", save(&link, &checkpoint).unwrap_err()).contains("symbolic link"));
        let shared = root.path().join("shared");
        std::fs::create_dir(&shared).unwrap();
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(save(&shared.join("first-run.json"), &checkpoint).is_err());
    }
}
