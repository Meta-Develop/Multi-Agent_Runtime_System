//! Owner-private, atomic, serialized persistence for the first-run checkpoint.
//!
//! The checkpoint lives in persistent per-user state, never in a repository
//! or temporary directory, so setup resumes after a reboot, sign-in or crash.
//!
//! Every check runs on opened handles rather than on paths: Unix requires the
//! current owner and no group/other access on the directory, the lock and the
//! checkpoint; Windows requires the current user as owner and a DACL that
//! grants access only to that user, `SYSTEM`, `Administrators` or
//! `OWNER RIGHTS`. The storage boundary (`%LOCALAPPDATA%` on Windows) is
//! verified through existing ancestors before anything is created.
//!
//! Each transaction is anchored to the verified directory: it is opened
//! along its canonical path without following links, then Unix uses only
//! descriptor-relative calls (`mkdirat`, `openat`, `renameat`) and Windows
//! keeps every directory of the chain open without delete sharing, so a
//! swapped ancestor cannot redirect creation, locking, reading or
//! publication. Directories, the lock and staged files are created private
//! (mode `0700`/`0600`, or a protected owner-only DACL), and new directory
//! entries and the final rename are flushed to disk. Updates hold an
//! exclusive lock for load-change-save and can require that the checkpoint
//! is unchanged since a snapshot, so a delayed writer never overwrites a
//! newer transition. Every write stores a fresh random transition token, so
//! transitions that return to identical content still count as a change.
//!
//! On macOS, mode bits do not bound access: an extended ACL can grant other
//! principals access regardless of them. Every opened directory and file
//! must carry no ACL allow entry, and a directory is created only beneath a
//! parent without inheritable allow entries, so no grant is inherited at
//! creation.

use super::{FirstRunCheckpoint, HostPlatform};
use anyhow::{bail, Context, Result};
#[cfg(windows)]
use std::fs::OpenOptions;
#[cfg(unix)]
use std::os::fd::{AsRawFd, FromRawFd};
use std::{
    ffi::{OsStr, OsString},
    fs::File,
    io::{Read, Write},
    path::{Component, Path, PathBuf},
};

/// Checkpoints are small; anything larger is not a checkpoint.
const MAX_CHECKPOINT_BYTES: u64 = 64 * 1024;
const FILE_NAME: &str = "first-run.json";
const LOCK_SUFFIX: &str = ".lock";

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

/// A checkpoint file, its lock and the boundary that must contain them.
#[derive(Debug, Clone)]
pub struct CheckpointStore {
    path: PathBuf,
    directory: PathBuf,
    /// Base directory the checkpoint directory must be strictly inside.
    boundary: Option<PathBuf>,
}

impl CheckpointStore {
    /// Opens the store for `path` with the platform boundary: the per-user
    /// `%LOCALAPPDATA%` tree on Windows, owner-private modes on Unix.
    pub fn new(path: &Path) -> Result<Self> {
        #[cfg(windows)]
        let boundary = Some(
            std::env::var_os("LOCALAPPDATA")
                .map(PathBuf::from)
                .filter(|base| base.is_absolute())
                .context(
                    "LOCALAPPDATA is unavailable; cannot verify per-user checkpoint storage",
                )?,
        );
        #[cfg(not(windows))]
        let boundary = None;
        Self::with_boundary(path, boundary)
    }

    /// Like [`Self::new`] with an explicit boundary (any platform).
    pub fn with_boundary(path: &Path, boundary: Option<PathBuf>) -> Result<Self> {
        if !path.is_absolute() {
            bail!(
                "first-run checkpoint path {} must be absolute",
                path.display()
            );
        }
        if path
            .components()
            .any(|component| matches!(component, Component::CurDir | Component::ParentDir))
        {
            bail!(
                "first-run checkpoint path {} must not contain . or .. components",
                path.display()
            );
        }
        let directory = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty() && path.file_name().is_some())
            .context("first-run checkpoint path needs a parent directory and a file name")?
            .to_path_buf();
        Ok(Self {
            path: path.to_path_buf(),
            directory,
            boundary,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    #[cfg(test)]
    fn lock_path(&self) -> PathBuf {
        self.directory.join(self.lock_name())
    }

    fn file_name(&self) -> &OsStr {
        self.path.file_name().unwrap_or_default()
    }

    fn lock_name(&self) -> OsString {
        let mut name = self.file_name().to_os_string();
        name.push(LOCK_SUFFIX);
        name
    }

    /// Resolves the checkpoint directory to a canonical path, checks the
    /// boundary using only existing ancestors (so nothing is created outside
    /// it), and returns the path and how many trailing components are
    /// missing. Ancestor links resolve; the directory itself must not be one.
    /// `None` means the directory does not exist and `create` is false.
    fn resolve(&self, create: bool) -> Result<Option<(PathBuf, usize)>> {
        let mut existing = self.directory.as_path();
        let mut missing = Vec::new();
        let metadata = loop {
            match std::fs::symlink_metadata(existing) {
                Ok(metadata) => break metadata,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    missing.push(
                        existing
                            .file_name()
                            .context("checkpoint path has no name")?,
                    );
                    existing = existing
                        .parent()
                        .context("no existing ancestor of the checkpoint directory")?;
                }
                Err(error) => {
                    return Err(error)
                        .with_context(|| format!("cannot inspect {}", existing.display()))
                }
            }
        };
        let resolve = |path: &Path| {
            std::fs::canonicalize(path)
                .with_context(|| format!("cannot resolve {}", path.display()))
        };
        let mut target = if missing.is_empty() {
            if metadata.file_type().is_symlink() {
                bail!(
                    "checkpoint directory {} is a symbolic link; symbolic links are refused",
                    self.directory.display()
                );
            }
            let parent = existing
                .parent()
                .context("the checkpoint directory has no parent")?;
            let name = existing
                .file_name()
                .context("the checkpoint directory has no name")?;
            resolve(parent)?.join(name)
        } else {
            resolve(existing)?
        };
        for name in missing.iter().rev() {
            target.push(name);
        }
        if let Some(base) = &self.boundary {
            if !strictly_within(&resolve(base)?, &target) {
                bail!(
                    "first-run checkpoint storage {} must be inside the per-user {}",
                    self.directory.display(),
                    base.display()
                );
            }
        }
        if !missing.is_empty() && !create {
            return Ok(None);
        }
        Ok(Some((target, missing.len())))
    }

    /// Opens (and with `create`, privately creates) the checkpoint directory
    /// along its canonical path and anchors every later operation to it.
    fn anchor(&self, create: bool) -> Result<Option<Anchored>> {
        let Some((target, missing)) = self.resolve(create)? else {
            return Ok(None);
        };
        let anchored = Anchored::open(&target, missing).with_context(|| {
            format!(
                "cannot open checkpoint directory {} without following links",
                self.directory.display()
            )
        })?;
        if !anchored.directory.metadata()?.is_dir() {
            bail!("{} is not a directory", self.directory.display());
        }
        require_private(&self.directory, &anchored.directory)?;
        Ok(Some(anchored))
    }

    /// Loads and validates a checkpoint. A missing file is `Ok(None)`; anything
    /// else unexpected fails closed rather than silently restarting setup.
    pub fn load(&self) -> Result<Option<FirstRunCheckpoint>> {
        match self.anchor(false)? {
            Some(directory) => self.load_file(&directory),
            None => Ok(None),
        }
    }

    fn load_file(&self, directory: &Anchored) -> Result<Option<FirstRunCheckpoint>> {
        let file = match directory.open_existing(self.file_name()) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(error).with_context(|| {
                    format!(
                        "cannot open first-run checkpoint {} (symbolic links are refused)",
                        self.path.display()
                    )
                })
            }
        };
        let metadata = file.metadata()?;
        if !metadata.is_file() {
            bail!(
                "first-run checkpoint {} is not a regular file",
                self.path.display()
            );
        }
        require_private(&self.path, &file)?;
        let mut text = String::new();
        file.take(MAX_CHECKPOINT_BYTES + 1)
            .read_to_string(&mut text)
            .with_context(|| format!("cannot read first-run checkpoint {}", self.path.display()))?;
        if text.len() as u64 > MAX_CHECKPOINT_BYTES {
            bail!("first-run checkpoint {} is too large", self.path.display());
        }
        FirstRunCheckpoint::from_json(&text)
            .map(Some)
            .with_context(|| {
                format!(
                    "first-run checkpoint {} is invalid; inspect it rather than recreating it to skip a failure",
                    self.path.display()
                )
            })
    }

    /// Runs `body` while holding the exclusive checkpoint lock.
    fn locked<T>(&self, body: impl FnOnce(&Anchored) -> Result<T>) -> Result<T> {
        let directory = self
            .anchor(true)?
            .context("checkpoint directory disappeared")?;
        let lock_path = self.directory.join(self.lock_name());
        let lock = directory.open_lock(&self.lock_name()).with_context(|| {
            format!(
                "cannot open checkpoint lock {} (symbolic links are refused)",
                lock_path.display()
            )
        })?;
        if !lock.metadata()?.is_file() {
            bail!("{} is not a regular file", lock_path.display());
        }
        require_private(&lock_path, &lock)?;
        lock.lock()
            .with_context(|| format!("cannot lock {}", lock_path.display()))?;
        let result = body(&directory);
        let _ = lock.unlock();
        result
    }

    /// Creates the checkpoint unless one exists; returns the stored checkpoint.
    pub fn create(&self, checkpoint: &FirstRunCheckpoint) -> Result<FirstRunCheckpoint> {
        self.locked(|directory| match self.load_file(directory)? {
            Some(existing) => Ok(existing),
            None => self.write(directory, checkpoint),
        })
    }

    /// Serialized load-change-save. With `expected`, the stored checkpoint
    /// must still equal that snapshot, including its transition token, so a
    /// writer whose observation took a long time (for example doctor) never
    /// overwrites a newer transition, even one that restored identical
    /// content. Returns the checkpoint as stored, with its new token.
    pub fn update(
        &self,
        expected: Option<&FirstRunCheckpoint>,
        change: impl FnOnce(&mut FirstRunCheckpoint) -> Result<()>,
    ) -> Result<FirstRunCheckpoint> {
        self.locked(|directory| {
            let mut checkpoint = self.load_file(directory)?.with_context(|| {
                format!(
                    "no first-run checkpoint at {}; run mars setup start",
                    self.path.display()
                )
            })?;
            if expected.is_some_and(|expected| *expected != checkpoint) {
                bail!(
                    "first-run checkpoint {} changed while this command ran; nothing was recorded; review mars setup status and rerun",
                    self.path.display()
                );
            }
            change(&mut checkpoint)?;
            self.write(directory, &checkpoint)
        })
    }

    /// Atomically and durably replaces the checkpoint inside the anchored
    /// directory with a fresh transition token; the caller holds the lock.
    /// Returns the checkpoint as written.
    fn write(
        &self,
        directory: &Anchored,
        checkpoint: &FirstRunCheckpoint,
    ) -> Result<FirstRunCheckpoint> {
        let mut written = checkpoint.clone();
        let token = crate::artifacts::state_auth::random_identifier()?;
        written.transition = Some(token[..token.len().min(32)].to_string());
        let mut bytes = written.to_json()?.into_bytes();
        bytes.push(b'\n');
        // Never publish a checkpoint that load would refuse.
        if bytes.len() as u64 > MAX_CHECKPOINT_BYTES {
            bail!(
                "first-run checkpoint would exceed {MAX_CHECKPOINT_BYTES} bytes; shorten the recorded summary, instructions or reason"
            );
        }
        directory
            .publish(self.file_name(), &bytes)
            .with_context(|| {
                format!(
                    "cannot publish first-run checkpoint {}",
                    self.path.display()
                )
            })?;
        Ok(written)
    }
}

/// The checkpoint directory opened along its canonical path without
/// following links. On Unix every later operation is relative to this
/// descriptor (`openat`, `renameat`). On Windows every directory from the
/// volume root down stays open without delete sharing, so no ancestor can be
/// renamed or replaced while the transaction uses paths inside it.
struct Anchored {
    directory: File,
    /// Canonical path; on Unix for messages only.
    path: PathBuf,
    #[cfg(windows)]
    _pins: Vec<File>,
}

/// A fresh staging name next to `name`.
fn staging_name(name: &OsStr) -> Result<OsString> {
    let id = crate::artifacts::state_auth::random_identifier()?;
    let mut staged = OsString::from(".");
    staged.push(name);
    staged.push(".");
    staged.push(&id[..id.len().min(16)]);
    staged.push(".tmp");
    Ok(staged)
}

#[cfg(unix)]
impl Anchored {
    fn open(target: &Path, missing: usize) -> Result<Self> {
        // SAFETY: the constant is NUL-terminated; the descriptor is owned on success.
        let root = unsafe {
            libc::open(
                c"/".as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            )
        };
        if root < 0 {
            return Err(std::io::Error::last_os_error()).context("cannot open the filesystem root");
        }
        // SAFETY: open returned an owned descriptor.
        let mut current = unsafe { File::from_raw_fd(root) };
        let names: Vec<&OsStr> = target
            .components()
            .filter_map(|component| match component {
                Component::Normal(name) => Some(name),
                _ => None,
            })
            .collect();
        let first_missing = names.len().saturating_sub(missing);
        for (index, name) in names.into_iter().enumerate() {
            let name = c_name(name)?;
            if index >= first_missing {
                // Never create a directory that would inherit an ACL grant.
                #[cfg(target_os = "macos")]
                macos_acl::refuse_inheritable_grants(&current).with_context(|| {
                    format!(
                        "cannot create the checkpoint directory {} without inheriting an ACL grant",
                        target.display()
                    )
                })?;
                // SAFETY: descriptor and NUL-terminated name are valid.
                if unsafe { libc::mkdirat(current.as_raw_fd(), name.as_ptr(), 0o700) } == 0 {
                    // Make the new entry durable before using it.
                    current
                        .sync_all()
                        .context("cannot sync a parent of the checkpoint directory")?;
                } else {
                    let error = std::io::Error::last_os_error();
                    if error.raw_os_error() != Some(libc::EEXIST) {
                        return Err(error).context("cannot create the checkpoint directory");
                    }
                }
            }
            current = open_at(
                &current,
                &name,
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0,
            )?;
        }
        Ok(Self {
            directory: current,
            path: target.to_path_buf(),
        })
    }

    fn open_existing(&self, name: &OsStr) -> std::io::Result<File> {
        open_at(
            &self.directory,
            &c_name(name).map_err(std::io::Error::other)?,
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0,
        )
    }

    /// Opens the lock, creating it owner-private and durable when missing.
    fn open_lock(&self, name: &OsStr) -> Result<File> {
        let name = c_name(name)?;
        let flags = libc::O_RDWR | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        match open_at(
            &self.directory,
            &name,
            flags | libc::O_CREAT | libc::O_EXCL,
            0o600,
        ) {
            Ok(lock) => {
                self.directory
                    .sync_all()
                    .context("cannot sync the checkpoint directory")?;
                Ok(lock)
            }
            Err(error) if error.raw_os_error() == Some(libc::EEXIST) => {
                Ok(open_at(&self.directory, &name, flags, 0)?)
            }
            Err(error) => Err(error.into()),
        }
    }

    fn publish(&self, name: &OsStr, bytes: &[u8]) -> Result<()> {
        let staged_name = staging_name(name)?;
        let staged = c_name(&staged_name)?;
        let target = c_name(name)?;
        let mut file = open_at(
            &self.directory,
            &staged,
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
        .context("cannot stage the checkpoint")?;
        let result = (|| -> Result<()> {
            require_private(&self.path.join(&staged_name), &file)?;
            file.write_all(bytes)?;
            file.sync_all()?;
            // SAFETY: both names are NUL-terminated and relative to the live descriptor.
            if unsafe {
                libc::renameat(
                    self.directory.as_raw_fd(),
                    staged.as_ptr(),
                    self.directory.as_raw_fd(),
                    target.as_ptr(),
                )
            } != 0
            {
                return Err(std::io::Error::last_os_error().into());
            }
            Ok(())
        })();
        if result.is_err() {
            // SAFETY: as above; a failed removal leaves only a private staging file.
            unsafe { libc::unlinkat(self.directory.as_raw_fd(), staged.as_ptr(), 0) };
        }
        result?;
        // Make the rename itself durable so a crash cannot resurrect old progress.
        self.directory
            .sync_all()
            .context("cannot sync the checkpoint directory")
    }
}

#[cfg(unix)]
fn c_name(name: &OsStr) -> Result<std::ffi::CString> {
    use std::os::unix::ffi::OsStrExt;
    std::ffi::CString::new(name.as_bytes()).context("checkpoint path names must not contain NUL")
}

#[cfg(unix)]
fn open_at(
    parent: &File,
    name: &std::ffi::CStr,
    flags: libc::c_int,
    mode: libc::c_uint,
) -> std::io::Result<File> {
    // SAFETY: the descriptor and NUL-terminated name are valid for the call.
    let fd = unsafe { libc::openat(parent.as_raw_fd(), name.as_ptr(), flags, mode) };
    if fd < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        // SAFETY: openat returned an owned descriptor.
        Ok(unsafe { File::from_raw_fd(fd) })
    }
}

#[cfg(windows)]
impl Anchored {
    fn open(target: &Path, missing: usize) -> Result<Self> {
        let names = target
            .components()
            .filter(|component| matches!(component, Component::Normal(_)))
            .count();
        let first_missing = names.saturating_sub(missing);
        let mut current = PathBuf::new();
        let mut pins: Vec<File> = Vec::new();
        let mut index = 0;
        for component in target.components() {
            current.push(component.as_os_str());
            match component {
                Component::Prefix(_) | Component::RootDir => continue,
                Component::Normal(_) => {}
                _ => bail!("checkpoint directory path is not canonical"),
            }
            if index >= first_missing && windows_private::create_directory(&current)? {
                if let Some(parent) = current.parent() {
                    windows_private::flush_directory(parent)?;
                }
            }
            pins.push(windows_private::pin_directory(&current)?);
            index += 1;
        }
        let directory = pins.pop().context("checkpoint directory has no name")?;
        Ok(Self {
            directory,
            path: target.to_path_buf(),
            _pins: pins,
        })
    }

    fn open_existing(&self, name: &OsStr) -> std::io::Result<File> {
        open_no_follow(&self.path.join(name))
    }

    /// Opens the lock, creating it with a private DACL and durable when missing.
    fn open_lock(&self, name: &OsStr) -> Result<File> {
        let (lock, created) = windows_private::create_file(&self.path.join(name), false)?;
        if created {
            windows_private::flush_directory(&self.path)?;
        }
        Ok(lock)
    }

    fn publish(&self, name: &OsStr, bytes: &[u8]) -> Result<()> {
        let staged = self.path.join(staging_name(name)?);
        let (mut file, _) = windows_private::create_file(&staged, true)?;
        let written = (|| -> Result<()> {
            require_private(&staged, &file)?;
            file.write_all(bytes)?;
            file.sync_all()?;
            Ok(())
        })();
        drop(file);
        let result =
            written.and_then(|()| windows_private::replace_durably(&staged, &self.path.join(name)));
        if result.is_err() {
            let _ = std::fs::remove_file(&staged);
        }
        result
    }
}

#[cfg(not(any(unix, windows)))]
impl Anchored {
    fn open(_target: &Path, _missing: usize) -> Result<Self> {
        bail!("cannot anchor owner-private checkpoint storage on this platform")
    }

    fn open_existing(&self, _name: &OsStr) -> std::io::Result<File> {
        Err(std::io::Error::other("unsupported platform"))
    }

    fn open_lock(&self, _name: &OsStr) -> Result<File> {
        bail!("unsupported platform")
    }

    fn publish(&self, _name: &OsStr, _bytes: &[u8]) -> Result<()> {
        bail!("unsupported platform")
    }
}

/// Loads the checkpoint at `path` with the platform boundary.
pub fn load(path: &Path) -> Result<Option<FirstRunCheckpoint>> {
    CheckpointStore::new(path)?.load()
}

/// Atomically replaces the checkpoint at `path` under the store lock.
pub fn save(path: &Path, checkpoint: &FirstRunCheckpoint) -> Result<()> {
    let store = CheckpointStore::new(path)?;
    store.locked(|directory| store.write(directory, checkpoint).map(drop))
}

/// Is `candidate` strictly inside `base` (component-wise)?
fn strictly_within(base: &Path, candidate: &Path) -> bool {
    candidate != base && candidate.starts_with(base)
}

#[cfg(unix)]
fn require_private(path: &Path, handle: &File) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let metadata = handle.metadata()?;
    // SAFETY: geteuid has no preconditions and cannot fail.
    let euid = unsafe { libc::geteuid() };
    if metadata.uid() != euid || metadata.mode() & 0o077 != 0 {
        bail!(
            "first-run checkpoint storage {} must be owned by the current user and not accessible to group or others",
            path.display()
        );
    }
    #[cfg(target_os = "macos")]
    macos_acl::require_no_grants(handle).with_context(|| {
        format!(
            "first-run checkpoint storage {} must not grant access through an extended ACL; remove it with chmod -N",
            path.display()
        )
    })?;
    Ok(())
}

/// Extended ACL inspection for opened macOS objects. Mode bits do not bound
/// access there: an ACL allow entry grants its principal access regardless
/// of them, and a directory's inheritable entries are copied to new objects.
#[cfg(target_os = "macos")]
mod macos_acl {
    use anyhow::{bail, Context, Result};
    use std::{ffi::c_void, fs::File, os::fd::AsRawFd, ptr::null_mut};

    const ACL_TYPE_EXTENDED: libc::c_int = 0x0000_0100;
    const ACL_FIRST_ENTRY: libc::c_int = 0;
    const ACL_NEXT_ENTRY: libc::c_int = -1;
    const ACL_EXTENDED_ALLOW: libc::c_int = 1;
    const ACL_ENTRY_FILE_INHERIT: libc::c_int = 1 << 5;
    const ACL_ENTRY_DIRECTORY_INHERIT: libc::c_int = 1 << 6;

    unsafe extern "C" {
        fn acl_get_fd_np(fd: libc::c_int, kind: libc::c_int) -> *mut c_void;
        fn acl_get_entry(
            acl: *mut c_void,
            entry_id: libc::c_int,
            entry: *mut *mut c_void,
        ) -> libc::c_int;
        fn acl_get_tag_type(entry: *mut c_void, tag: *mut libc::c_int) -> libc::c_int;
        fn acl_get_flagset_np(object: *mut c_void, flagset: *mut *mut c_void) -> libc::c_int;
        fn acl_get_flag_np(flagset: *mut c_void, flag: libc::c_int) -> libc::c_int;
        fn acl_free(object: *mut c_void) -> libc::c_int;
    }

    /// An ACL returned by `acl_get_fd_np`, freed on drop.
    struct Acl(*mut c_void);

    impl Drop for Acl {
        fn drop(&mut self) {
            // SAFETY: allocated by acl_get_fd_np and freed exactly once.
            unsafe { acl_free(self.0) };
        }
    }

    /// Allow entries of the object's effective extended ACL:
    /// (any allow entry, any allow entry inherited by new children).
    fn allow_entries(object: &File) -> Result<(bool, bool)> {
        // SAFETY: the descriptor is live for the call.
        let raw = unsafe { acl_get_fd_np(object.as_raw_fd(), ACL_TYPE_EXTENDED) };
        if raw.is_null() {
            let error = std::io::Error::last_os_error();
            return match error.raw_os_error() {
                // No extended ACL, or a filesystem that cannot store one.
                Some(libc::ENOENT | libc::ENOTSUP | libc::EOPNOTSUPP) => Ok((false, false)),
                _ => Err(error).context("cannot read the extended ACL"),
            };
        }
        let acl = Acl(raw);
        let (mut any, mut inheritable) = (false, false);
        let mut which = ACL_FIRST_ENTRY;
        loop {
            let mut entry = null_mut();
            // SAFETY: the ACL is live; entry receives a pointer into it.
            if unsafe { acl_get_entry(acl.0, which, &mut entry) } != 0 {
                break;
            }
            which = ACL_NEXT_ENTRY;
            let mut tag = 0;
            // SAFETY: entry points into the live ACL.
            if unsafe { acl_get_tag_type(entry, &mut tag) } != 0 {
                bail!("cannot read an extended ACL entry");
            }
            if tag != ACL_EXTENDED_ALLOW {
                continue;
            }
            any = true;
            let mut flags = null_mut();
            // SAFETY: entry points into the live ACL.
            if unsafe { acl_get_flagset_np(entry, &mut flags) } != 0 {
                bail!("cannot read extended ACL entry flags");
            }
            // SAFETY: flags points into the live ACL.
            let has = |flag| unsafe { acl_get_flag_np(flags, flag) } == 1;
            inheritable |= has(ACL_ENTRY_FILE_INHERIT) || has(ACL_ENTRY_DIRECTORY_INHERIT);
        }
        Ok((any, inheritable))
    }

    /// Refuses an object whose extended ACL grants any principal access.
    pub(super) fn require_no_grants(object: &File) -> Result<()> {
        if allow_entries(object)?.0 {
            bail!("an extended ACL allow entry grants access");
        }
        Ok(())
    }

    /// Refuses a parent directory whose new children would inherit a grant.
    pub(super) fn refuse_inheritable_grants(directory: &File) -> Result<()> {
        if allow_entries(directory)?.1 {
            bail!("the parent directory has an inheritable ACL allow entry; remove it with chmod -N or pass --checkpoint FILE elsewhere");
        }
        Ok(())
    }
}

#[cfg(windows)]
fn open_no_follow(path: &Path) -> std::io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    refuse_reparse_point(&file)?;
    Ok(file)
}

#[cfg(windows)]
fn refuse_reparse_point(file: &File) -> std::io::Result<()> {
    use std::os::windows::fs::MetadataExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
    if file.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(std::io::Error::other(
            "symbolic links, junctions and other reparse points are refused",
        ));
    }
    Ok(())
}

#[cfg(windows)]
fn require_private(path: &Path, handle: &File) -> Result<()> {
    windows_acl::require_private(handle).with_context(|| {
        format!(
            "first-run checkpoint storage {} must be owned by the current user and grant access only to that user, SYSTEM and Administrators",
            path.display()
        )
    })
}

#[cfg(not(any(unix, windows)))]
fn require_private(path: &Path, _handle: &File) -> Result<()> {
    bail!(
        "cannot verify owner-private storage for {} on this platform",
        path.display()
    )
}

/// Owner and DACL verification for an opened Windows handle.
#[cfg(windows)]
mod windows_acl {
    use anyhow::{bail, Result};
    use std::{
        ffi::c_void,
        fs::File,
        os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
        ptr::{null_mut, NonNull},
    };
    use windows_sys::Win32::{
        Foundation::{LocalFree, ERROR_SUCCESS},
        Security::{
            Authorization::{GetSecurityInfo, SE_FILE_OBJECT},
            CreateWellKnownSid, EqualSid, GetAce, GetLengthSid, GetTokenInformation, IsValidSid,
            TokenUser, WinBuiltinAdministratorsSid, WinCreatorOwnerRightsSid, WinLocalSystemSid,
            ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, INHERIT_ONLY_ACE,
            OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_MAX_SID_SIZE,
            TOKEN_QUERY, TOKEN_USER, WELL_KNOWN_SID_TYPE,
        },
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    };

    const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
    const ACCESS_DENIED_ACE_TYPE: u8 = 1;

    /// Frees a security descriptor returned by GetSecurityInfo.
    struct Descriptor(PSECURITY_DESCRIPTOR);

    impl Drop for Descriptor {
        fn drop(&mut self) {
            // SAFETY: allocated by GetSecurityInfo with LocalAlloc.
            unsafe { LocalFree(self.0 as _) };
        }
    }

    fn well_known(kind: WELL_KNOWN_SID_TYPE) -> Result<Vec<u8>> {
        let mut size = SECURITY_MAX_SID_SIZE;
        let mut sid = vec![0u8; size as usize];
        // SAFETY: sid is writable for size bytes.
        if unsafe { CreateWellKnownSid(kind, null_mut(), sid.as_mut_ptr().cast(), &mut size) } == 0
        {
            bail!("cannot construct a well-known SID");
        }
        Ok(sid)
    }

    pub(super) fn current_user() -> Result<Vec<u8>> {
        let mut token = null_mut();
        // SAFETY: the pseudo-handle is valid; token receives a fresh handle.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            bail!("cannot open the process token");
        }
        // SAFETY: the handle is fresh and owned here.
        let token = unsafe { OwnedHandle::from_raw_handle(token) };
        let mut length = 0;
        // SAFETY: a null buffer queries the required length.
        unsafe {
            GetTokenInformation(token.as_raw_handle(), TokenUser, null_mut(), 0, &mut length)
        };
        if length == 0 {
            bail!("cannot size the token user");
        }
        let mut buffer = vec![0usize; (length as usize).div_ceil(size_of::<usize>())];
        // SAFETY: the aligned buffer holds at least length bytes.
        if unsafe {
            GetTokenInformation(
                token.as_raw_handle(),
                TokenUser,
                buffer.as_mut_ptr().cast(),
                length,
                &mut length,
            )
        } == 0
        {
            bail!("cannot read the token user");
        }
        // SAFETY: the buffer now holds a TOKEN_USER whose SID points inside it.
        let user = unsafe { &*buffer.as_ptr().cast::<TOKEN_USER>() };
        let sid = user.User.Sid;
        // SAFETY: sid points into buffer, which is live.
        if unsafe { IsValidSid(sid) } == 0 {
            bail!("invalid token user SID");
        }
        // SAFETY: sid is valid.
        let length = unsafe { GetLengthSid(sid) } as usize;
        if length == 0 || length > SECURITY_MAX_SID_SIZE as usize {
            bail!("invalid token user SID length");
        }
        // SAFETY: the SID occupies length bytes inside the live buffer.
        Ok(unsafe { std::slice::from_raw_parts(sid.cast::<u8>(), length) }.to_vec())
    }

    fn equal(left: PSID, right: &[u8]) -> bool {
        // SAFETY: both point to valid SIDs that outlive this call.
        unsafe { EqualSid(left, right.as_ptr() as PSID) != 0 }
    }

    pub(super) fn require_private(handle: &File) -> Result<()> {
        let user = current_user()?;
        let allowed = [
            user.clone(),
            well_known(WinLocalSystemSid)?,
            well_known(WinBuiltinAdministratorsSid)?,
            well_known(WinCreatorOwnerRightsSid)?,
        ];
        let mut owner: PSID = null_mut();
        let mut dacl: *mut ACL = null_mut();
        let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: the handle is live with READ_CONTROL; outputs are writable.
        let status = unsafe {
            GetSecurityInfo(
                handle.as_raw_handle(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                null_mut(),
                &mut dacl,
                null_mut(),
                &mut descriptor,
            )
        };
        if status != ERROR_SUCCESS {
            bail!("cannot read the security descriptor (error {status})");
        }
        let _descriptor = Descriptor(descriptor);
        if owner.is_null() || !equal(owner, &user) {
            bail!("the owner is not the current user");
        }
        // A null DACL grants everyone full access.
        let Some(dacl) = NonNull::new(dacl) else {
            bail!("the object has no DACL");
        };
        // SAFETY: dacl points into the live descriptor.
        let count = unsafe { dacl.as_ref().AceCount };
        for index in 0..u32::from(count) {
            let mut ace: *mut c_void = null_mut();
            // SAFETY: index is below AceCount of the live ACL.
            if unsafe { GetAce(dacl.as_ptr(), index, &mut ace) } == 0 || ace.is_null() {
                bail!("cannot read an ACE");
            }
            // SAFETY: every ACE starts with an ACE_HEADER.
            let header = unsafe { *ace.cast::<ACE_HEADER>() };
            if u32::from(header.AceFlags) & INHERIT_ONLY_ACE != 0
                || header.AceType == ACCESS_DENIED_ACE_TYPE
            {
                continue;
            }
            if header.AceType != ACCESS_ALLOWED_ACE_TYPE {
                bail!("unsupported ACE type {}", header.AceType);
            }
            // SAFETY: an ACCESS_ALLOWED_ACE stores its SID at SidStart.
            let sid =
                unsafe { std::ptr::addr_of_mut!((*ace.cast::<ACCESS_ALLOWED_ACE>()).SidStart) }
                    as PSID;
            if !allowed.iter().any(|candidate| equal(sid, candidate)) {
                bail!("an access-allowed ACE grants another principal");
            }
        }
        Ok(())
    }
}

/// Private creation, pinning and durable replacement on Windows.
#[cfg(windows)]
mod windows_private {
    use super::refuse_reparse_point;
    use anyhow::{bail, Context, Result};
    use std::{
        ffi::OsStr,
        fs::{File, OpenOptions},
        os::windows::{
            ffi::OsStrExt,
            fs::OpenOptionsExt,
            io::{FromRawHandle, OwnedHandle},
        },
        path::Path,
        ptr::null_mut,
    };
    use windows_sys::Win32::{
        Foundation::{
            GetLastError, LocalFree, ERROR_ALREADY_EXISTS, GENERIC_READ, GENERIC_WRITE,
            INVALID_HANDLE_VALUE,
        },
        Security::{
            Authorization::{
                ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
                SDDL_REVISION_1,
            },
            PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES,
        },
        Storage::FileSystem::{
            CreateDirectoryW, CreateFileW, MoveFileExW, CREATE_NEW, FILE_ATTRIBUTE_NORMAL,
            FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
            FILE_SHARE_WRITE, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, OPEN_ALWAYS,
        },
    };

    fn wide(path: &Path) -> Result<Vec<u16>> {
        let mut encoded: Vec<u16> = path.as_os_str().encode_wide().collect();
        if encoded.contains(&0) {
            bail!("checkpoint paths must not contain NUL");
        }
        encoded.push(0);
        Ok(encoded)
    }

    /// A self-relative descriptor owned by the current user whose protected
    /// DACL grants only that user, `SYSTEM` and `Administrators`.
    struct PrivateDescriptor(PSECURITY_DESCRIPTOR);

    impl Drop for PrivateDescriptor {
        fn drop(&mut self) {
            // SAFETY: allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW.
            unsafe { LocalFree(self.0 as _) };
        }
    }

    impl PrivateDescriptor {
        fn new(container: bool) -> Result<Self> {
            let user = super::windows_acl::current_user()?;
            let mut text = null_mut();
            // SAFETY: user holds a valid SID; text receives a LocalAlloc string.
            if unsafe { ConvertSidToStringSidW(user.as_ptr() as _, &mut text) } == 0 {
                bail!("cannot format the current user SID");
            }
            // SAFETY: text is a NUL-terminated wide string until freed below.
            let sid = unsafe {
                let length = (0..).take_while(|&index| *text.add(index) != 0).count();
                String::from_utf16_lossy(std::slice::from_raw_parts(text, length))
            };
            // SAFETY: allocated by ConvertSidToStringSidW.
            unsafe { LocalFree(text as _) };
            let inherit = if container { "OICI" } else { "" };
            let sddl = format!(
                "O:{sid}D:P(A;{inherit};FA;;;{sid})(A;{inherit};FA;;;SY)(A;{inherit};FA;;;BA)"
            );
            let sddl: Vec<u16> = OsStr::new(&sddl).encode_wide().chain([0]).collect();
            let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
            // SAFETY: sddl is NUL-terminated; descriptor receives a LocalAlloc block.
            if unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl.as_ptr(),
                    SDDL_REVISION_1,
                    &mut descriptor,
                    null_mut(),
                )
            } == 0
            {
                bail!(
                    "cannot build a private security descriptor: {}",
                    std::io::Error::last_os_error()
                );
            }
            Ok(Self(descriptor))
        }

        fn attributes(&self) -> SECURITY_ATTRIBUTES {
            SECURITY_ATTRIBUTES {
                nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: self.0,
                bInheritHandle: 0,
            }
        }
    }

    /// Creates a private directory; `false` when it already existed.
    pub(super) fn create_directory(path: &Path) -> Result<bool> {
        let descriptor = PrivateDescriptor::new(true)?;
        let attributes = descriptor.attributes();
        // SAFETY: the path is NUL-terminated and the attributes are live.
        if unsafe { CreateDirectoryW(wide(path)?.as_ptr(), &attributes) } != 0 {
            return Ok(true);
        }
        // SAFETY: GetLastError has no preconditions.
        if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
            return Ok(false);
        }
        Err(std::io::Error::last_os_error())
            .with_context(|| format!("cannot create {}", path.display()))
    }

    /// Opens a directory without following reparse points and without
    /// delete sharing, which blocks its rename or removal while open.
    pub(super) fn pin_directory(path: &Path) -> Result<File> {
        let directory = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
            .with_context(|| format!("cannot open {}", path.display()))?;
        refuse_reparse_point(&directory)
            .with_context(|| format!("cannot use {}", path.display()))?;
        if !directory.metadata()?.is_dir() {
            bail!("{} is not a directory", path.display());
        }
        Ok(directory)
    }

    /// Flushes a directory so a newly created entry in it is durable.
    pub(super) fn flush_directory(path: &Path) -> Result<()> {
        OpenOptions::new()
            .write(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
            .and_then(|directory| directory.sync_all())
            .with_context(|| format!("cannot flush directory {}", path.display()))
    }

    /// Creates (`new`) or opens-or-creates a file whose DACL is private from
    /// creation; returns whether it was created.
    pub(super) fn create_file(path: &Path, new: bool) -> Result<(File, bool)> {
        let descriptor = PrivateDescriptor::new(false)?;
        let attributes = descriptor.attributes();
        // SAFETY: the path is NUL-terminated and the attributes are live.
        let raw = unsafe {
            CreateFileW(
                wide(path)?.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                &attributes,
                if new { CREATE_NEW } else { OPEN_ALWAYS },
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                null_mut(),
            )
        };
        if raw == INVALID_HANDLE_VALUE {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("cannot create {}", path.display()));
        }
        // SAFETY: GetLastError reports whether OPEN_ALWAYS found the file.
        let created = new || unsafe { GetLastError() } != ERROR_ALREADY_EXISTS;
        // SAFETY: the handle is fresh and owned here.
        let file = File::from(unsafe { OwnedHandle::from_raw_handle(raw) });
        refuse_reparse_point(&file).with_context(|| format!("cannot use {}", path.display()))?;
        Ok((file, created))
    }

    /// Replaces `target` with `staged` and returns only once the move is on disk.
    pub(super) fn replace_durably(staged: &Path, target: &Path) -> Result<()> {
        // SAFETY: both paths are NUL-terminated.
        if unsafe {
            MoveFileExW(
                wide(staged)?.as_ptr(),
                wide(target)?.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        } == 0
        {
            return Err(std::io::Error::last_os_error()).context("cannot replace the checkpoint");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
