//! Owner-private, atomic, serialized persistence for the first-run checkpoint.
//!
//! The checkpoint lives in persistent per-user state, never in a repository
//! or temporary directory, so setup resumes after a reboot, sign-in or crash.
//!
//! Every check runs on opened handles rather than on paths: Unix requires the
//! current owner and no group/other access on the directory, the lock and the
//! checkpoint; Windows requires the current user as owner and a DACL that
//! grants access only to that user, `SYSTEM`, `Administrators` or
//! `OWNER RIGHTS`. On Windows the storage boundary (`%LOCALAPPDATA%`) is
//! verified before anything is created. Updates hold an exclusive lock for
//! load-change-save and can require that the checkpoint is unchanged since a
//! snapshot, so a delayed writer never overwrites a newer transition.

use super::{FirstRunCheckpoint, HostPlatform};
use anyhow::{bail, Context, Result};
use std::{
    ffi::OsString,
    fs::{File, OpenOptions},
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

    fn lock_path(&self) -> PathBuf {
        let mut name = self.path.file_name().unwrap_or_default().to_os_string();
        name.push(LOCK_SUFFIX);
        self.directory.join(name)
    }

    /// Verifies the boundary using only existing ancestors, so nothing is
    /// created outside it.
    fn check_boundary(&self) -> Result<()> {
        let Some(base) = &self.boundary else {
            return Ok(());
        };
        let base = std::fs::canonicalize(base)
            .with_context(|| format!("cannot resolve {}", base.display()))?;
        let mut existing = self.directory.as_path();
        let mut missing = Vec::new();
        loop {
            match std::fs::symlink_metadata(existing) {
                Ok(_) => break,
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
        }
        let resolved = std::fs::canonicalize(existing)
            .with_context(|| format!("cannot resolve {}", existing.display()))?;
        let mut target = resolved;
        for name in missing.iter().rev() {
            target.push(name);
        }
        if !strictly_within(&base, &target) {
            bail!(
                "first-run checkpoint storage {} must be inside the per-user {}",
                self.directory.display(),
                base.display()
            );
        }
        Ok(())
    }

    fn open_directory(&self, create: bool) -> Result<Option<File>> {
        self.check_boundary()?;
        if create {
            create_directory(&self.directory)?;
        }
        let directory = match open_directory_handle(&self.directory) {
            Ok(handle) => handle,
            Err(error) if !create && error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(None)
            }
            Err(error) => {
                return Err(error).with_context(|| {
                    format!(
                        "cannot open checkpoint directory {} without following links",
                        self.directory.display()
                    )
                })
            }
        };
        let metadata = directory.metadata()?;
        if !metadata.is_dir() {
            bail!("{} is not a directory", self.directory.display());
        }
        require_private(&self.directory, &directory)?;
        // Recheck after opening: a swapped ancestor cannot escape the boundary.
        self.check_boundary()?;
        Ok(Some(directory))
    }

    /// Loads and validates a checkpoint. A missing file is `Ok(None)`; anything
    /// else unexpected fails closed rather than silently restarting setup.
    pub fn load(&self) -> Result<Option<FirstRunCheckpoint>> {
        if self.open_directory(false)?.is_none() {
            return Ok(None);
        }
        self.load_file()
    }

    fn load_file(&self) -> Result<Option<FirstRunCheckpoint>> {
        let file = match open_no_follow(&self.path, false) {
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
    fn locked<T>(&self, body: impl FnOnce(&File) -> Result<T>) -> Result<T> {
        let directory = self
            .open_directory(true)?
            .context("checkpoint directory disappeared")?;
        let lock_path = self.lock_path();
        let lock = open_no_follow(&lock_path, true).with_context(|| {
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
        self.locked(|directory| match self.load_file()? {
            Some(existing) => Ok(existing),
            None => {
                self.write(directory, checkpoint)?;
                Ok(checkpoint.clone())
            }
        })
    }

    /// Serialized load-change-save. With `expected`, the stored checkpoint
    /// must still equal that snapshot, so a writer whose observation took a
    /// long time (for example doctor) never overwrites a newer transition.
    pub fn update(
        &self,
        expected: Option<&FirstRunCheckpoint>,
        change: impl FnOnce(&mut FirstRunCheckpoint) -> Result<()>,
    ) -> Result<FirstRunCheckpoint> {
        self.locked(|directory| {
            let mut checkpoint = self.load_file()?.with_context(|| {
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
            self.write(directory, &checkpoint)?;
            Ok(checkpoint)
        })
    }

    /// Atomically replaces the checkpoint; the caller holds the lock.
    fn write(&self, directory: &File, checkpoint: &FirstRunCheckpoint) -> Result<()> {
        let json = checkpoint.to_json()?;
        // Never publish a checkpoint that load would refuse.
        if json.len() as u64 + 1 > MAX_CHECKPOINT_BYTES {
            bail!(
                "first-run checkpoint would exceed {MAX_CHECKPOINT_BYTES} bytes; shorten the recorded summary, instructions or reason"
            );
        }
        // NamedTempFile creates 0600 files on Unix in the destination directory.
        let mut temporary = tempfile::NamedTempFile::new_in(&self.directory)
            .with_context(|| format!("cannot stage checkpoint in {}", self.directory.display()))?;
        require_private(temporary.path(), temporary.as_file())?;
        temporary.write_all(json.as_bytes())?;
        temporary.write_all(b"\n")?;
        temporary.as_file().sync_all()?;
        temporary
            .persist(&self.path)
            .map_err(|error| error.error)
            .with_context(|| {
                format!(
                    "cannot publish first-run checkpoint {}",
                    self.path.display()
                )
            })?;
        // Make the rename itself durable so a crash cannot resurrect old progress.
        #[cfg(unix)]
        directory.sync_all().with_context(|| {
            format!(
                "cannot sync checkpoint directory {}",
                self.directory.display()
            )
        })?;
        #[cfg(not(unix))]
        let _ = directory;
        Ok(())
    }
}

/// Loads the checkpoint at `path` with the platform boundary.
pub fn load(path: &Path) -> Result<Option<FirstRunCheckpoint>> {
    CheckpointStore::new(path)?.load()
}

/// Atomically replaces the checkpoint at `path` under the store lock.
pub fn save(path: &Path, checkpoint: &FirstRunCheckpoint) -> Result<()> {
    let store = CheckpointStore::new(path)?;
    store.locked(|directory| store.write(directory, checkpoint))
}

/// Is `candidate` strictly inside `base` (component-wise)?
fn strictly_within(base: &Path, candidate: &Path) -> bool {
    candidate != base && candidate.starts_with(base)
}

fn create_directory(directory: &Path) -> Result<()> {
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

#[cfg(unix)]
fn open_directory_handle(path: &Path) -> std::io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
}

#[cfg(unix)]
fn open_no_follow(path: &Path, create: bool) -> std::io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    if create {
        options.write(true).create(true).mode(0o600);
    }
    options.open(path)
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
    Ok(())
}

#[cfg(windows)]
fn open_directory_handle(path: &Path) -> std::io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    };
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    refuse_reparse_point(&file)?;
    Ok(file)
}

#[cfg(windows)]
fn open_no_follow(path: &Path, create: bool) -> std::io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    if create {
        options.write(true).create(true);
    }
    let file = options.open(path)?;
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
fn open_directory_handle(path: &Path) -> std::io::Result<File> {
    File::open(path)
}

#[cfg(not(any(unix, windows)))]
fn open_no_follow(path: &Path, create: bool) -> std::io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(create)
        .create(create)
        .open(path)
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

    fn current_user() -> Result<Vec<u8>> {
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

#[cfg(test)]
mod tests;
