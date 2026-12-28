//! Private endpoint verification happens before connecting to tmux, including
//! reads. A label alone never grants permission to contact a server.
use super::*;

#[cfg(unix)]
use std::{
    fs::{File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
};

#[cfg(unix)]
fn private_directory(path: &Path) -> Result<PathBuf> {
    ensure!(
        path.is_absolute(),
        "tmux runtime directory must be absolute"
    );
    match std::fs::DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error).context("failed to create private tmux runtime directory"),
    }
    let metadata = std::fs::symlink_metadata(path)?;
    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { libc::geteuid() };
    ensure!(
        metadata.is_dir() && metadata.uid() == uid && metadata.permissions().mode() & 0o077 == 0,
        "tmux runtime directory must be an owner-only directory owned by the current user"
    );
    path.canonicalize()
        .context("failed to resolve tmux runtime directory")
}

#[cfg(unix)]
fn verified_path(path: &Path) -> Result<PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    ensure!(path.is_absolute(), "tmux socket path must be absolute");
    let name = path
        .file_name()
        .and_then(OsStr::to_str)
        .context("invalid tmux socket filename")?;
    ensure!(
        name.strip_suffix(".sock").is_some_and(
            |digest| digest.len() == 32 && digest.bytes().all(|byte| byte.is_ascii_hexdigit())
        ),
        "refusing a socket outside the MARS private endpoint namespace"
    );
    let base = private_directory(path.parent().context("tmux socket has no parent")?)?;
    let path = base.join(name);
    ensure!(
        path.as_os_str().as_bytes().len() < 104,
        "tmux socket path is too long; use a short private runtime directory"
    );
    Ok(path)
}

impl TmuxConfig {
    /// Select a short private runtime base without changing process-wide env.
    pub fn with_runtime_dir(self, _directory: &Path) -> Result<Self> {
        #[cfg(unix)]
        {
            let mut config = self;
            let base = private_directory(_directory)?;
            config.endpoint = Some(base.join(format!(
                "{}.sock",
                endpoint_digest(config.socket.as_bytes())
            )));
            config.socket_path()?;
            Ok(config)
        }
        #[cfg(not(unix))]
        bail!("the tmux execution backend requires a Unix host")
    }

    /// Reopen exactly a persisted endpoint, ignoring ambient socket defaults.
    /// An occupied path is authenticated before any IPC can occur.
    pub fn discover_at(_path: &Path) -> Result<Self> {
        #[cfg(unix)]
        {
            let path = verified_path(_path)?;
            let binary = resolve_binary(
                std::env::var_os(ENV_BINARY).as_deref(),
                std::env::var_os("PATH").as_deref(),
            )?;
            validate_binary(&binary)?;
            let config = Self {
                binary,
                socket: "mars-recovered".to_owned(),
                shim: std::env::current_exe().context("failed to locate the session shim")?,
                terminate_grace: DEFAULT_TERMINATE_GRACE,
                endpoint: Some(path),
            };
            Endpoint::lock(&config)?.verify()?;
            Ok(config)
        }
        #[cfg(not(unix))]
        bail!("the tmux execution backend requires a Unix host")
    }

    /// The verified private endpoint, shared by backend commands and attach
    /// clients. The override is a private, existing-parent directory, not a
    /// tmux socket or a legacy `-L` namespace.
    pub fn socket_path(&self) -> Result<PathBuf> {
        #[cfg(unix)]
        {
            validate_socket(&self.socket)?;
            if let Some(path) = &self.endpoint {
                return verified_path(path);
            }
            // SAFETY: geteuid has no preconditions.
            let uid = unsafe { libc::geteuid() };
            let base = std::env::var_os("MARS_TMUX_RUNTIME_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(format!("/tmp/mars-tmux-{uid}")));
            let base = private_directory(&base)?;
            let digest = endpoint_digest(self.socket.as_bytes());
            let path = base.join(format!("{digest}.sock"));
            // Darwin's sockaddr_un is the limiting supported Unix address.
            use std::os::unix::ffi::OsStrExt;
            ensure!(path.as_os_str().as_bytes().len() < 104, "tmux socket path is too long; set MARS_TMUX_RUNTIME_DIR to a short private directory");
            Ok(path)
        }
        #[cfg(not(unix))]
        bail!("the tmux execution backend requires a Unix host")
    }
}

pub(super) fn endpoint_digest(bytes: &[u8]) -> String {
    crate::safe_state::stable_checksum(bytes)
        .split('-')
        .nth(2)
        .unwrap_or_default()
        .to_owned()
}

/// The held lock serializes startup and receipt updates across processes.
#[cfg(unix)]
pub(super) struct Endpoint {
    pub path: PathBuf,
    receipt: File,
}

#[cfg(unix)]
impl Endpoint {
    pub fn lock(config: &TmuxConfig) -> Result<Self> {
        let path = config.socket_path()?;
        let receipt_path = path.with_extension("owner");
        let receipt = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(receipt_path)
            .context("failed to open private tmux endpoint receipt")?;
        let metadata = receipt.metadata()?;
        // SAFETY: geteuid has no preconditions.
        let uid = unsafe { libc::geteuid() };
        ensure!(
            metadata.is_file()
                && metadata.uid() == uid
                && metadata.mode() & 0o077 == 0
                && metadata.nlink() == 1,
            "tmux endpoint receipt must be a private owner-only regular file"
        );
        // SAFETY: flock operates on the live file descriptor held by receipt.
        use std::os::fd::AsRawFd;
        ensure!(
            unsafe { libc::flock(receipt.as_raw_fd(), libc::LOCK_EX) } == 0,
            "failed to lock tmux endpoint receipt"
        );
        Ok(Self { path, receipt })
    }

    fn identity(&self) -> Result<Option<String>> {
        let metadata = match std::fs::symlink_metadata(&self.path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error).context("failed to inspect tmux endpoint"),
        };
        // SAFETY: geteuid has no preconditions.
        let uid = unsafe { libc::geteuid() };
        ensure!(metadata.file_type().is_socket() && metadata.uid() == uid && metadata.mode() & 0o077 == 0,
            "refusing an unverified tmux endpoint: socket must be private and owned by the current user");
        Ok(Some(format!(
            "MARS-TMUX-1 {} {} {} {} {}\n",
            endpoint_digest(self.path.as_os_str().as_encoded_bytes()),
            metadata.dev(),
            metadata.ino(),
            metadata.mtime(),
            metadata.mtime_nsec()
        )))
    }

    /// Refuse an occupied endpoint without dialing it unless its exact inode
    /// was recorded by a MARS startup in this private namespace.
    pub fn verify(&mut self) -> Result<bool> {
        let Some(identity) = self.identity()? else {
            return Ok(false);
        };
        self.receipt.seek(SeekFrom::Start(0))?;
        let mut recorded = String::new();
        Read::by_ref(&mut self.receipt)
            .take(512)
            .read_to_string(&mut recorded)?;
        ensure!(
            recorded == identity,
            "refusing an unverified or replaced tmux endpoint"
        );
        Ok(true)
    }

    /// Startup rollback may inspect the just-created socket while the same
    /// private startup lock is held, even if persisting its receipt failed.
    pub fn startup_socket_present(&self) -> Result<bool> {
        Ok(self.identity()?.is_some())
    }

    /// Only called while holding the startup lock, after a command authorized
    /// to create a server at a previously absent endpoint.
    pub fn record_startup(&mut self) -> Result<()> {
        if let Ok(metadata) = std::fs::symlink_metadata(&self.path) {
            // tmux may create 0660 sockets. The private parent already prevents
            // access; tighten the socket before recording its final identity.
            // SAFETY: geteuid has no preconditions.
            ensure!(
                metadata.file_type().is_socket() && metadata.uid() == unsafe { libc::geteuid() },
                "refusing to record an unowned tmux startup endpoint"
            );
            std::fs::set_permissions(&self.path, std::fs::Permissions::from_mode(0o600))?;
        }
        if let Some(identity) = self.identity()? {
            self.receipt.seek(SeekFrom::Start(0))?;
            self.receipt.set_len(0)?;
            self.receipt.write_all(identity.as_bytes())?;
            self.receipt.sync_all()?;
        }
        Ok(())
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    fn fixture() -> (tempfile::TempDir, TmuxConfig) {
        let directory = tempfile::Builder::new()
            .prefix("mt-")
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in("/tmp")
            .unwrap();
        let executable = std::env::current_exe().unwrap();
        let config = TmuxConfig::new(executable, "mars-unit-endpoint")
            .unwrap()
            .with_runtime_dir(directory.path())
            .unwrap();
        (directory, config)
    }

    #[test]
    fn private_endpoint_rejects_a_foreign_socket_before_running_any_command() {
        let (directory, mut config) = fixture();
        let invoked = directory.path().join("invoked");
        let binary = directory.path().join("fake-tmux");
        std::fs::write(
            &binary,
            format!("#!/bin/sh\ntouch '{}'\n", invoked.display()),
        )
        .unwrap();
        std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o700)).unwrap();
        config.binary = binary;
        let path = config.socket_path().unwrap();
        let listener = UnixListener::bind(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let backend = TmuxBackend::new(config, "proj").unwrap();
        assert!(backend
            .list()
            .unwrap_err()
            .to_string()
            .contains("unverified"));
        assert!(!invoked.exists());
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn receipt_accepts_attach_chmod_but_rejects_a_replaced_socket() {
        let (_directory, config) = fixture();
        let path = config.socket_path().unwrap();
        let listener = UnixListener::bind(&path).unwrap();
        let mut endpoint = Endpoint::lock(&config).unwrap();
        assert!(endpoint.verify().is_err());
        endpoint.record_startup().unwrap();
        assert!(endpoint.verify().unwrap());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(endpoint.verify().unwrap());
        std::fs::remove_file(&path).unwrap();
        let replacement = UnixListener::bind(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(endpoint.verify().is_err());
        drop((listener, replacement));
    }

    #[test]
    fn private_directory_rejects_public_permissions_and_symlinks() {
        use std::os::unix::fs::symlink;
        let (directory, _) = fixture();
        let public = directory.path().join("public");
        std::fs::create_dir(&public).unwrap();
        std::fs::set_permissions(&public, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(private_directory(&public).is_err());
        let link = directory.path().join("link");
        symlink(directory.path(), &link).unwrap();
        assert!(private_directory(&link).is_err());
    }

    #[test]
    fn recovery_and_backend_identity_use_the_pinned_endpoint_path() {
        let (_directory, config) = fixture();
        let backend = TmuxBackend::new(config.clone(), "proj").unwrap();
        let path = config.socket_path().unwrap();
        let other = TmuxBackend::new(
            TmuxConfig {
                socket: "mars-recovered".to_owned(),
                endpoint: Some(path.clone()),
                ..config
            },
            "other-project",
        )
        .unwrap();
        assert_eq!(backend.instance_id().unwrap(), other.instance_id().unwrap());
        assert!(backend.instance_id().unwrap().starts_with("tmux-"));
        assert_eq!(backend.tmux_socket_path().unwrap(), Some(path));
    }
}
