//! Private input bytes are materialized per launch, mounted read-only, then unlinked
//! before target release. No mutable operator pathname backs the target's input.
use super::*;

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct ReadOnlyInputSnapshot {
    pub(super) path: PathBuf,
    sha256: String,
    bytes: Arc<[u8]>,
    kind: InputSnapshotKind,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum InputSnapshotKind {
    Source,
    LaunchPatch,
    #[cfg(target_os = "linux")]
    SshRecapture,
}

impl fmt::Debug for ReadOnlyInputSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReadOnlyInputSnapshot")
            .field("path", &self.path)
            .field("sha256", &self.sha256)
            .finish_non_exhaustive()
    }
}
impl ReadOnlyInputSnapshot {
    pub(crate) fn capture(path: &Path, expected_hash: &str) -> io::Result<Self> {
        let bytes = read_bounded_regular_file_nofollow(path, 1024 * 1024)?;
        if bytes.is_empty() || crate::artifacts::state_auth::sha256_hex(&bytes) != expected_hash {
            return Err(io::Error::other("source input changed before snapshot"));
        }
        Ok(Self {
            path: path.to_path_buf(),
            sha256: expected_hash.to_owned(),
            bytes: bytes.into(),
            kind: InputSnapshotKind::Source,
        })
    }

    /// One parent-owned launch patch may live beside the assignment prompt, outside the
    /// source workspace. It still needs an exact read-only file mount and verified containment.
    pub(crate) fn capture_launch_patch(path: &Path, expected_hash: &str) -> io::Result<Self> {
        if !path.is_absolute()
            || !path
                .file_name()
                .is_some_and(|name| name.to_string_lossy().ends_with(".dsh-launch.patch"))
            || fs::canonicalize(path)? != path
        {
            return Err(io::Error::other(
                "launch patch snapshot path is not an exact canonical patch file",
            ));
        }
        let mut snapshot = Self::capture(path, expected_hash)?;
        snapshot.kind = InputSnapshotKind::LaunchPatch;
        Ok(snapshot)
    }

    /// Only an original private SSH payload seal can authorize this snapshot.
    /// The destination remains the exact, already-declared native input path.
    #[cfg(target_os = "linux")]
    pub(crate) fn from_ssh_held(
        command: &crate::external_agent::ExternalAgentCommand,
        path: &Path,
    ) -> io::Result<Self> {
        if command.output_schema.as_deref() != Some(path)
            && !command
                .read_only_input_files
                .iter()
                .any(|input| input == path)
        {
            return Err(io::Error::other(
                "SSH snapshot target is not a declared read-only input",
            ));
        }
        if !path.is_absolute() || fs::canonicalize(path)? != path {
            return Err(io::Error::other(
                "SSH snapshot target is not an exact canonical input",
            ));
        }
        let bytes = command
            .ssh_held_input_bytes(path)
            .map_err(io::Error::other)?
            .ok_or_else(|| io::Error::other("SSH snapshot lacks held original payload bytes"))?;
        if bytes.len() > 1024 * 1024 {
            return Err(io::Error::other(
                "SSH snapshot exceeds the source input byte bound",
            ));
        }
        Ok(Self {
            path: path.to_path_buf(),
            sha256: crate::artifacts::state_auth::sha256_hex(bytes),
            bytes: Arc::from(bytes),
            kind: InputSnapshotKind::SshRecapture,
        })
    }

    #[cfg(target_os = "linux")]
    pub(super) fn kind(&self) -> InputSnapshotKind {
        self.kind
    }

    #[cfg(target_os = "linux")]
    pub(super) fn materialize(&self) -> io::Result<MountedInputSnapshot> {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        // An owned 0700 directory outside every child-visible workspace. Only the
        // exact file is mounted. Close its only writable descriptor before launch.
        let root = tempfile::Builder::new()
            .prefix("mars-source-input-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()?;
        let source = root.path().join("input");
        {
            let mut writer = OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&source)?;
            writer.write_all(&self.bytes)?;
            writer.set_permissions(fs::Permissions::from_mode(0o400))?;
        }
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&source)?;
        let mounted = MountedInputSnapshot {
            path: self.path.clone(),
            sha256: self.sha256.clone(),
            root,
            file,
            unlinked: AtomicBool::new(false),
            kind: self.kind,
        };
        mounted.verify()?;
        Ok(mounted)
    }
}

#[cfg(target_os = "linux")]
pub(super) struct MountedInputSnapshot {
    pub(super) path: PathBuf,
    sha256: String,
    root: tempfile::TempDir,
    file: File,
    unlinked: AtomicBool,
    pub(super) kind: InputSnapshotKind,
}
#[cfg(target_os = "linux")]
impl MountedInputSnapshot {
    pub(super) fn source(&self) -> PathBuf {
        self.root.path().join("input")
    }
    pub(super) fn identity(&self) -> io::Result<(u64, u64)> {
        use std::os::unix::fs::MetadataExt;
        let metadata = self.file.metadata()?;
        Ok((metadata.dev(), metadata.ino()))
    }
    pub(super) fn verify(&self) -> io::Result<()> {
        use std::os::unix::fs::{FileExt, MetadataExt};
        let metadata = self.file.metadata()?;
        if !metadata.is_file() || metadata.mode() & 0o777 != 0o400 || metadata.len() > 1024 * 1024 {
            return Err(io::Error::other("private source snapshot metadata changed"));
        }
        if self.unlinked.load(Ordering::Acquire) {
            if metadata.nlink() != 0 {
                return Err(io::Error::other(
                    "released source snapshot retained a mutable alias",
                ));
            }
        } else {
            let current = fs::symlink_metadata(self.source())?;
            if current.file_type().is_symlink()
                || current.dev() != metadata.dev()
                || current.ino() != metadata.ino()
                || metadata.nlink() != 1
            {
                return Err(io::Error::other("private source snapshot identity changed"));
            }
        }
        let mut bytes = vec![0; metadata.len() as usize];
        self.file.read_exact_at(&mut bytes, 0)?;
        if crate::artifacts::state_auth::sha256_hex(&bytes) != self.sha256 {
            return Err(io::Error::other("private source snapshot content changed"));
        }
        Ok(())
    }
    pub(super) fn unlink_before_release(&self) -> io::Result<()> {
        self.verify()?;
        if !self.unlinked.load(Ordering::Acquire) {
            fs::remove_file(self.source())?;
            self.unlinked.store(true, Ordering::Release);
        }
        self.verify()
    }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn source_inputs_snapshot_unlinks_backing_and_outlives_source_mutation() -> io::Result<()> {
    let root = tempfile::tempdir()?;
    let path = root.path().join("source.diff");
    let content = b"-unchecked(value)\n+checked(value)?\n";
    fs::write(&path, content)?;
    let snapshot =
        ReadOnlyInputSnapshot::capture(&path, &crate::artifacts::state_auth::sha256_hex(content))?;
    fs::write(&path, b"different same-inode bytes")?;
    let mounted = snapshot.materialize()?;
    assert_eq!(fs::read(mounted.source())?, content);
    assert!(mounted.file.try_clone()?.write_all(b"unverified").is_err());
    mounted.unlink_before_release()?;
    assert!(!mounted.source().exists());
    mounted.verify()?;
    let tampered = snapshot.materialize()?;
    fs::set_permissions(
        tampered.source(),
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )?;
    fs::write(tampered.source(), b"unverified")?;
    assert!(tampered.unlink_before_release().is_err());
    let mut direct = ProcessSpec::direct(
        "uncontained snapshot",
        "/usr/bin/true",
        std::iter::empty::<&str>(),
        root.path(),
        1024,
    )
    .with_containment(ContainmentPolicy::TrustedBestEffort);
    direct.read_only_input_snapshots = vec![snapshot];
    assert!(validate_process_spec_bounds(&direct).is_err());
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn writable_ssh_schema_mount_uses_original_bytes_and_exact_read_only_destination() -> io::Result<()>
{
    let temp = tempfile::tempdir()?;
    let root = fs::canonicalize(temp.path())?;
    let workspace = root.join("worktree");
    fs::create_dir(&workspace)?;
    let prompt = root.join("prompt");
    let schema = root.join("out.schema.json");
    let inside = workspace.join("inside.schema.json");
    let original = br#"{"title":"held schema","type":"object"}"#;
    fs::write(&prompt, b"assignment prompt")?;
    fs::write(&schema, original)?;
    fs::write(&inside, original)?;
    let mut command = crate::external_agent::ExternalAgentCommand::codex(
        "/bin/true",
        &workspace,
        &prompt,
        root.join("events"),
        root.join("result"),
        Duration::from_secs(30),
    );
    command.output_schema = Some(schema.clone());
    command.read_only_input_files = vec![inside.clone()];
    assert!(ReadOnlyInputSnapshot::from_ssh_held(&command, &schema).is_err());
    command
        .freeze_ssh_recapture_inputs()
        .map_err(io::Error::other)?;
    assert!(ReadOnlyInputSnapshot::from_ssh_held(&command, &prompt).is_err());
    fs::write(&schema, br#"{"type":"string"}"#)?;
    let snapshot = ReadOnlyInputSnapshot::from_ssh_held(&command, &schema)?;
    assert!(!format!("{snapshot:?}").contains("held schema"));
    let make_spec = |file: &Path, snapshot| {
        let profile =
            ExternalCodexProfile::read_write(&workspace).with_visible_read_only_file(file);
        let mut spec = ProcessSpec::direct(
            "SSH schema mount",
            "/bin/true",
            std::iter::empty::<&str>(),
            &workspace,
            1024,
        )
        .with_containment(ContainmentPolicy::Required)
        .with_side_effect_confinement(SideEffectConfinementProfile::ExternalCodex(profile));
        spec.read_only_input_snapshots.push(snapshot);
        spec
    };
    let spec = make_spec(&schema, snapshot);
    validate_process_spec_bounds(&spec)?;
    let sandbox =
        resolve_systemd_sandbox(&spec)?.ok_or_else(|| io::Error::other("missing sandbox"))?;
    fs::write(&schema, original)?;
    command
        .verify_ssh_recapture_inputs()
        .map_err(io::Error::other)?;
    let mounted = &sandbox.read_only_input_snapshots[0];
    assert_eq!(fs::read(sandbox.read_only_file_source(&schema))?, original);
    let (device, inode) = mounted.identity()?;
    assert!(sandbox.mount_checks.iter().any(|check| check.path == schema
        && check.device == device
        && check.inode == inode
        && check.access == SandboxMountAccess::ReadOnly));
    mounted.unlink_before_release()?;
    assert!(!mounted.source().exists());
    mounted.verify()?;
    let overlap = make_spec(
        &inside,
        ReadOnlyInputSnapshot::from_ssh_held(&command, &inside)?,
    );
    assert!(resolve_systemd_sandbox(&overlap).is_err());
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn input_snapshot_root_directory_is_private() -> io::Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let path = std::path::PathBuf::from("/dev/null");
    let content = b"";
    let snap = ReadOnlyInputSnapshot {
        path,
        sha256: crate::artifacts::state_auth::sha256_hex(content),
        bytes: Arc::from(content.as_slice()),
        kind: InputSnapshotKind::Source,
    };
    let mounted = snap.materialize()?;
    let meta = std::fs::symlink_metadata(mounted.root.path())?;
    // SAFETY: geteuid has no prerequisites or side effects.
    assert_eq!(meta.uid(), unsafe { libc::geteuid() }, "owner mismatch");
    assert_eq!(
        meta.permissions().mode() & 0o777,
        0o700,
        "snapshot root mode must be 0700, not {:o}",
        meta.permissions().mode() & 0o777
    );
    Ok(())
}
