//! Signed build provenance, clean-source parity, and descriptor-bound
//! generation layout verification for the embedded Darwin Linux micro-VM.

use crate::build_identity::{ExecutableBuildIdentity, SourceState};
use crate::darwin_vm::{
    canonical_json_bytes, validate_cdhash_hex, validate_git_revision_hex,
    validate_macos_version_floor, validate_non_empty_token, validate_safe_relative_path,
    validate_sha256_hex, verify_domain_signature, DarwinArch, HelperSigningMode,
    SignatureEnvelopeV1, StreamingSha256, TrustRootPurpose, TrustedEd25519Key,
    DARWIN_VM_GENERATIONS_SUBDIR, DARWIN_VM_MAX_ROOTFS_BYTES, DARWIN_VM_SCHEMA_VERSION,
    DOMAIN_RELEASE_MANIFEST_V1,
};
use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Component, Path, PathBuf};

const STREAM_CHUNK_BYTES: usize = 64 * 1024;

/// Digest and byte-size binding for one file artifact inside a generation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileArtifactBinding {
    pub relative_path: String,
    pub sha256: String,
    pub size_bytes: u64,
}

impl FileArtifactBinding {
    pub fn validate(&self, field: &str) -> Result<()> {
        validate_safe_relative_path(&self.relative_path, &format!("{field}.relative_path"))?;
        validate_sha256_hex(&self.sha256, &format!("{field}.sha256"))?;
        ensure!(self.size_bytes > 0, "{field}.size_bytes must be non-zero");
        Ok(())
    }
}

/// Post-signing metadata and source provenance for the dedicated Swift helper.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelperArtifactBinding {
    pub relative_path: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub source_sha256: String,
    pub entitlements_sha256: String,
    pub min_macos_version: String,
    pub signing_mode: HelperSigningMode,
    pub cdhash_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub team_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub designated_requirement: Option<String>,
    pub virtualization_entitlement: bool,
}

impl HelperArtifactBinding {
    pub fn validate(&self) -> Result<()> {
        validate_safe_relative_path(&self.relative_path, "helper.relative_path")?;
        validate_sha256_hex(&self.sha256, "helper.sha256")?;
        ensure!(self.size_bytes > 0, "helper.size_bytes must be non-zero");
        validate_sha256_hex(&self.source_sha256, "helper.source_sha256")?;
        validate_sha256_hex(&self.entitlements_sha256, "helper.entitlements_sha256")?;
        validate_macos_version_floor(&self.min_macos_version, "helper.min_macos_version")?;
        validate_cdhash_hex(&self.cdhash_hex, "helper.cdhash_hex")?;
        ensure!(
            self.virtualization_entitlement,
            "helper must declare com.apple.security.virtualization=true"
        );
        match self.signing_mode {
            HelperSigningMode::AdHoc => {
                ensure!(
                    self.team_id.is_none(),
                    "ad-hoc helper manifest must not claim a Developer ID team_id"
                );
            }
            HelperSigningMode::DeveloperId => {
                let team = self
                    .team_id
                    .as_deref()
                    .context("Developer ID helper manifest requires team_id")?;
                validate_non_empty_token(team, "helper.team_id")?;
                let req = self
                    .designated_requirement
                    .as_deref()
                    .context("Developer ID helper manifest requires designated_requirement")?;
                validate_non_empty_token(req, "helper.designated_requirement")?;
            }
        }
        Ok(())
    }
}

/// Optional post-notarization and stapling binding for a distributed macOS installer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallerArtifactBinding {
    pub filename: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub notarized: bool,
    pub stapled: bool,
}

impl InstallerArtifactBinding {
    pub fn validate(&self) -> Result<()> {
        validate_safe_relative_path(&self.filename, "installer.filename")?;
        ensure!(
            !self.filename.contains('/'),
            "installer.filename must be a single filename"
        );
        validate_sha256_hex(&self.sha256, "installer.sha256")?;
        ensure!(self.size_bytes > 0, "installer.size_bytes must be non-zero");
        ensure!(
            self.notarized && self.stapled,
            "distributed installer must be notarized and stapled before hashing"
        );
        Ok(())
    }
}

/// Immutable ext4 root filesystem binding strictly capped below 5 GiB.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootfsImageBinding {
    pub relative_path: String,
    pub encoded_sha256: String,
    pub encoded_bytes: u64,
    pub expanded_sha256: String,
    pub expanded_bytes: u64,
    pub filesystem: String,
    pub read_only: bool,
}

impl RootfsImageBinding {
    pub fn validate(&self) -> Result<()> {
        validate_safe_relative_path(&self.relative_path, "guest_image.rootfs.relative_path")?;
        validate_sha256_hex(&self.encoded_sha256, "guest_image.rootfs.encoded_sha256")?;
        validate_sha256_hex(&self.expanded_sha256, "guest_image.rootfs.expanded_sha256")?;
        ensure!(
            self.encoded_bytes > 0 && self.expanded_bytes > 0,
            "guest_image.rootfs byte sizes must be non-zero"
        );
        ensure!(
            self.expanded_bytes < DARWIN_VM_MAX_ROOTFS_BYTES,
            "guest_image.rootfs expanded size {} meets or exceeds the strict 5 GiB ceiling ({})",
            self.expanded_bytes,
            DARWIN_VM_MAX_ROOTFS_BYTES
        );
        ensure!(
            self.encoded_bytes <= self.expanded_bytes,
            "guest_image.rootfs encoded_bytes {} exceeds expanded_bytes {}",
            self.encoded_bytes,
            self.expanded_bytes
        );
        ensure!(
            self.filesystem == "ext4",
            "guest_image.rootfs filesystem must be 'ext4', got '{}'",
            self.filesystem
        );
        ensure!(
            self.read_only,
            "guest_image.rootfs must be marked read_only=true"
        );
        Ok(())
    }
}

/// Native Linux guest image provenance produced from the pinned flake closure.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestImageProvenance {
    pub nix_system: String,
    pub kernel: FileArtifactBinding,
    pub initrd: FileArtifactBinding,
    pub rootfs: RootfsImageBinding,
    pub guest_mars_sha256: String,
    pub guest_source_manifest_sha256: String,
    pub nix_closure_sha256: String,
    pub kernel_config_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_init_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_unit_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub firewall_source_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub firewall_policy_sha256: Option<String>,
    pub executable_inventory: Vec<FileArtifactBinding>,
    pub license_provenance_sha256: String,
    pub builder_receipt_sha256: String,
}

impl GuestImageProvenance {
    pub fn validate(&self, arch: DarwinArch) -> Result<()> {
        ensure!(
            self.nix_system == arch.nix_linux_system(),
            "guest_image.nix_system '{}' does not match host architecture '{}' (expected '{}')",
            self.nix_system,
            arch.as_str(),
            arch.nix_linux_system()
        );
        self.kernel.validate("guest_image.kernel")?;
        let kernel_name = self
            .kernel
            .relative_path
            .rsplit('/')
            .next()
            .unwrap_or_default();
        ensure!(
            kernel_name == arch.expected_kernel_filename(),
            "guest_image.kernel filename '{}' does not match architecture '{}' (expected '{}')",
            kernel_name,
            arch.as_str(),
            arch.expected_kernel_filename()
        );
        self.initrd.validate("guest_image.initrd")?;
        self.rootfs.validate()?;
        validate_sha256_hex(&self.guest_mars_sha256, "guest_image.guest_mars_sha256")?;
        validate_sha256_hex(
            &self.guest_source_manifest_sha256,
            "guest_image.guest_source_manifest_sha256",
        )?;
        validate_sha256_hex(&self.nix_closure_sha256, "guest_image.nix_closure_sha256")?;
        validate_sha256_hex(
            &self.kernel_config_sha256,
            "guest_image.kernel_config_sha256",
        )?;
        for (opt, name) in [
            (&self.boot_init_sha256, "guest_image.boot_init_sha256"),
            (&self.guest_unit_sha256, "guest_image.guest_unit_sha256"),
            (
                &self.firewall_source_sha256,
                "guest_image.firewall_source_sha256",
            ),
            (
                &self.firewall_policy_sha256,
                "guest_image.firewall_policy_sha256",
            ),
        ] {
            if let Some(digest) = opt {
                validate_sha256_hex(digest, name)?;
            }
        }
        ensure!(
            !self.executable_inventory.is_empty(),
            "guest_image.executable_inventory must list at least the guest mars binary"
        );
        let mut seen_paths = BTreeSet::new();
        for (index, item) in self.executable_inventory.iter().enumerate() {
            item.validate(&format!("guest_image.executable_inventory[{index}]"))?;
            ensure!(
                seen_paths.insert(item.relative_path.as_str()),
                "duplicate executable_inventory path '{}'",
                item.relative_path
            );
        }
        validate_sha256_hex(
            &self.license_provenance_sha256,
            "guest_image.license_provenance_sha256",
        )?;
        validate_sha256_hex(
            &self.builder_receipt_sha256,
            "guest_image.builder_receipt_sha256",
        )?;
        Ok(())
    }
}

/// Pinned toolchain versions captured on the clean native builders.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolchainProvenance {
    pub rust_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nix_version: Option<String>,
    pub xcode_version: String,
    pub macos_sdk_version: String,
    pub swift_version: String,
}

impl ToolchainProvenance {
    pub fn validate(&self) -> Result<()> {
        validate_non_empty_token(&self.rust_version, "toolchain.rust_version")?;
        if let Some(nix) = &self.nix_version {
            validate_non_empty_token(nix, "toolchain.nix_version")?;
        }
        validate_non_empty_token(&self.xcode_version, "toolchain.xcode_version")?;
        validate_non_empty_token(&self.macos_sdk_version, "toolchain.macos_sdk_version")?;
        validate_non_empty_token(&self.swift_version, "toolchain.swift_version")?;
        Ok(())
    }
}

/// Release provenance manifest binding host, helper, and guest Linux image artifacts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DarwinVmReleaseManifestV1 {
    pub schema_version: u32,
    pub architecture: DarwinArch,
    pub package_version: String,
    pub source_revision: String,
    pub source_state: SourceState,
    pub flake_lock_sha256: String,
    pub cargo_lock_sha256: String,
    pub toolchain: ToolchainProvenance,
    pub host_mars: FileArtifactBinding,
    pub helper: HelperArtifactBinding,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installer: Option<InstallerArtifactBinding>,
    pub guest_image: GuestImageProvenance,
}

impl DarwinVmReleaseManifestV1 {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.schema_version == DARWIN_VM_SCHEMA_VERSION,
            "unsupported manifest schema_version {}; expected {DARWIN_VM_SCHEMA_VERSION}",
            self.schema_version
        );
        validate_non_empty_token(&self.package_version, "package_version")?;
        validate_git_revision_hex(&self.source_revision, "source_revision")?;
        ensure!(
            self.source_state == SourceState::Clean,
            "release manifest requires source_state=clean, got {:?}",
            self.source_state
        );
        validate_sha256_hex(&self.flake_lock_sha256, "flake_lock_sha256")?;
        validate_sha256_hex(&self.cargo_lock_sha256, "cargo_lock_sha256")?;
        self.toolchain.validate()?;
        self.host_mars.validate("host_mars")?;
        self.helper.validate()?;
        if let Some(installer) = &self.installer {
            installer.validate()?;
        }
        self.guest_image.validate(self.architecture)?;

        let mut generation_paths = BTreeSet::new();
        for path in [
            self.host_mars.relative_path.as_str(),
            self.helper.relative_path.as_str(),
            self.guest_image.kernel.relative_path.as_str(),
            self.guest_image.initrd.relative_path.as_str(),
            self.guest_image.rootfs.relative_path.as_str(),
        ] {
            ensure!(
                generation_paths.insert(path),
                "release manifest maps multiple artifacts to the same path '{path}'"
            );
        }
        Ok(())
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        canonical_json_bytes(self)
    }

    pub fn manifest_sha256(&self) -> Result<String> {
        Ok(crate::artifacts::state_auth::sha256_hex(
            &self.canonical_bytes()?,
        ))
    }
}

/// Signed envelope around [`DarwinVmReleaseManifestV1`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedDarwinVmReleaseManifestV1 {
    pub manifest: DarwinVmReleaseManifestV1,
    pub signature: SignatureEnvelopeV1,
}

/// Authenticated identity reported by the exact immutable guest `mars` binary.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestIdentityReport {
    pub identity: ExecutableBuildIdentity,
    pub guest_mars_sha256: String,
    pub guest_source_manifest_sha256: String,
}

/// Manifest proven valid and cryptographically verified against the manifest trust root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedManifest {
    manifest: DarwinVmReleaseManifestV1,
    manifest_sha256: String,
}

impl VerifiedManifest {
    pub fn manifest(&self) -> &DarwinVmReleaseManifestV1 {
        &self.manifest
    }

    pub fn manifest_sha256(&self) -> &str {
        &self.manifest_sha256
    }

    /// Enforces exact clean-source parity across the host compiled identity,
    /// signed manifest, and optional authenticated guest identity report.
    pub fn verify_source_parity(
        &self,
        host_identity: &ExecutableBuildIdentity,
        guest_report: Option<&GuestIdentityReport>,
    ) -> Result<()> {
        ensure!(
            host_identity.source_state == SourceState::Clean,
            "host mars build identity is not clean ({:?})",
            host_identity.source_state
        );
        let host_rev = host_identity
            .source_revision
            .as_deref()
            .context("host mars build identity lacks a 40-hex source_revision")?;
        validate_git_revision_hex(host_rev, "host.source_revision")?;
        ensure!(
            host_identity.package_version == self.manifest.package_version,
            "host package_version '{}' does not match manifest '{}'",
            host_identity.package_version,
            self.manifest.package_version
        );
        ensure!(
            host_rev == self.manifest.source_revision,
            "host source_revision '{}' does not match manifest '{}'",
            host_rev,
            self.manifest.source_revision
        );
        if let Some(guest) = guest_report {
            ensure!(
                guest.identity.source_state == SourceState::Clean,
                "guest mars identity is not clean ({:?})",
                guest.identity.source_state
            );
            let guest_rev = guest
                .identity
                .source_revision
                .as_deref()
                .context("guest mars identity lacks a 40-hex source_revision")?;
            validate_git_revision_hex(guest_rev, "guest.source_revision")?;
            ensure!(
                guest.identity.package_version == self.manifest.package_version,
                "guest package_version '{}' does not match manifest '{}'",
                guest.identity.package_version,
                self.manifest.package_version
            );
            ensure!(
                guest_rev == self.manifest.source_revision,
                "guest source_revision '{}' does not match manifest '{}'",
                guest_rev,
                self.manifest.source_revision
            );
            validate_sha256_hex(&guest.guest_mars_sha256, "guest.guest_mars_sha256")?;
            ensure!(
                guest.guest_mars_sha256 == self.manifest.guest_image.guest_mars_sha256,
                "guest mars binary digest mismatch"
            );
            ensure!(
                guest.guest_source_manifest_sha256
                    == self.manifest.guest_image.guest_source_manifest_sha256,
                "guest source-manifest digest mismatch"
            );
        }
        Ok(())
    }
}

impl SignedDarwinVmReleaseManifestV1 {
    pub fn verify(&self, trusted_keys: &[TrustedEd25519Key]) -> Result<VerifiedManifest> {
        self.manifest.validate()?;
        let canonical = self.manifest.canonical_bytes()?;
        verify_domain_signature(
            DOMAIN_RELEASE_MANIFEST_V1,
            &canonical,
            &self.signature,
            trusted_keys,
            TrustRootPurpose::ReleaseManifest,
        )?;
        let manifest_sha256 = crate::artifacts::state_auth::sha256_hex(&canonical);
        Ok(VerifiedManifest {
            manifest: self.manifest.clone(),
            manifest_sha256,
        })
    }
}

/// Builds `<install_root>/generations/<manifest-sha256>` after validating the digest.
pub fn generation_directory(install_root: &Path, manifest_sha256: &str) -> Result<PathBuf> {
    validate_sha256_hex(manifest_sha256, "manifest_sha256")?;
    Ok(install_root
        .join(DARWIN_VM_GENERATIONS_SUBDIR)
        .join(manifest_sha256))
}

/// Measured file attributes returned by a descriptor-bound streaming file inspector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InspectedArtifactFile {
    pub regular_file: bool,
    pub symlink: bool,
    pub size_bytes: u64,
    pub sha256: String,
    pub protected_ancestry: bool,
    pub single_link: bool,
    pub dev: u64,
    pub ino: u64,
}

/// Abstraction for verifying installed generation files without booting a VM.
pub trait GenerationFileInspector {
    fn inspect_artifact(
        &self,
        install_root: &Path,
        manifest_sha256: &str,
        relative_path: &str,
        max_bytes: u64,
    ) -> Result<InspectedArtifactFile>;
}

/// Resolved file path paired with its verified file-incarnation identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedArtifactLocation {
    pub path: PathBuf,
    pub size_bytes: u64,
    pub sha256: String,
    pub dev: u64,
    pub ino: u64,
}

/// Resolved file paths and file identities proven to match a verified manifest on disk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedGenerationLayout {
    pub generation_dir: PathBuf,
    pub host_mars: VerifiedArtifactLocation,
    pub helper: VerifiedArtifactLocation,
    pub kernel: VerifiedArtifactLocation,
    pub initrd: VerifiedArtifactLocation,
    pub rootfs: VerifiedArtifactLocation,
}

/// Verifies every installed artifact in `<install_root>/generations/<manifest-sha256>/`
/// against the verified manifest, rejecting substituted, symlinked, multi-linked,
/// unprotected-ancestor, or size/hash-mismatched files.
pub fn verify_installed_generation(
    install_root: &Path,
    verified: &VerifiedManifest,
    inspector: &dyn GenerationFileInspector,
) -> Result<VerifiedGenerationLayout> {
    let manifest = verified.manifest();
    let manifest_sha = verified.manifest_sha256();
    let generation_dir = generation_directory(install_root, manifest_sha)?;

    let check = |label: &str,
                 rel: &str,
                 expected_sha: &str,
                 expected_size: u64|
     -> Result<VerifiedArtifactLocation> {
        validate_safe_relative_path(rel, label)?;
        let inspected = inspector
            .inspect_artifact(install_root, manifest_sha, rel, expected_size)
            .with_context(|| format!("failed to inspect generation artifact {label} ({rel})"))?;
        ensure!(
            inspected.protected_ancestry,
            "generation artifact {label} ({rel}) failed protected ancestor/ownership checks"
        );
        ensure!(
            !inspected.symlink && inspected.regular_file,
            "generation artifact {label} ({rel}) must be a regular non-symlink file"
        );
        ensure!(
            inspected.single_link,
            "generation artifact {label} ({rel}) must have a single hard link"
        );
        ensure!(
            inspected.size_bytes == expected_size,
            "generation artifact {label} ({rel}) size {} does not match manifest {}",
            inspected.size_bytes,
            expected_size
        );
        ensure!(
            inspected.sha256 == expected_sha,
            "generation artifact {label} ({rel}) SHA-256 mismatch (possible substitution)"
        );
        Ok(VerifiedArtifactLocation {
            path: generation_dir.join(rel),
            size_bytes: inspected.size_bytes,
            sha256: inspected.sha256,
            dev: inspected.dev,
            ino: inspected.ino,
        })
    };

    let host_mars = check(
        "host_mars",
        &manifest.host_mars.relative_path,
        &manifest.host_mars.sha256,
        manifest.host_mars.size_bytes,
    )?;
    let helper = check(
        "helper",
        &manifest.helper.relative_path,
        &manifest.helper.sha256,
        manifest.helper.size_bytes,
    )?;
    let kernel = check(
        "guest_image.kernel",
        &manifest.guest_image.kernel.relative_path,
        &manifest.guest_image.kernel.sha256,
        manifest.guest_image.kernel.size_bytes,
    )?;
    let initrd = check(
        "guest_image.initrd",
        &manifest.guest_image.initrd.relative_path,
        &manifest.guest_image.initrd.sha256,
        manifest.guest_image.initrd.size_bytes,
    )?;
    let rootfs = check(
        "guest_image.rootfs",
        &manifest.guest_image.rootfs.relative_path,
        &manifest.guest_image.rootfs.expanded_sha256,
        manifest.guest_image.rootfs.expanded_bytes,
    )?;

    Ok(VerifiedGenerationLayout {
        generation_dir,
        host_mars,
        helper,
        kernel,
        initrd,
        rootfs,
    })
}

/// Concrete local filesystem inspector enforcing full ancestor protection,
/// descriptor-relative traversal (`openat(..., O_NOFOLLOW | O_CLOEXEC)` on Unix),
/// and constant-memory streaming SHA-256 hashing.
pub struct LocalGenerationFileInspector {
    /// Require root-owned (`uid == 0`) ancestry and non-group/world-writable modes on Unix.
    pub require_root_owned: bool,
}

impl LocalGenerationFileInspector {
    pub fn production() -> Self {
        Self {
            require_root_owned: true,
        }
    }
}

/// Verifies every ancestor directory from filesystem root through `target_dir`
/// has zero symlink components and satisfies ownership/mode protections.
pub(crate) fn verify_directory_ancestry_protected(
    target_dir: &Path,
    require_root_owned: bool,
) -> Result<bool> {
    ensure!(
        target_dir.is_absolute(),
        "protected root {} must be an absolute path",
        target_dir.display()
    );
    let mut cursor = PathBuf::new();
    for component in target_dir.components() {
        match component {
            Component::ParentDir | Component::CurDir => {
                bail!(
                    "protected root {} must be canonical without '.' or '..'",
                    target_dir.display()
                );
            }
            Component::Prefix(prefix) => {
                cursor.push(prefix.as_os_str());
                continue;
            }
            Component::RootDir => cursor.push(Component::RootDir.as_os_str()),
            Component::Normal(part) => cursor.push(part),
        }
        let meta = fs::symlink_metadata(&cursor)
            .with_context(|| format!("lstat ancestor {}", cursor.display()))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Ok(false);
        }
        if !check_ancestor_metadata(&meta, cursor == target_dir, require_root_owned) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Streams a regular file through [`StreamingSha256`] using fixed 64 KiB buffers
/// while enforcing a strict upper byte limit.
pub(crate) fn stream_hash_bounded(mut file: File, max_bytes: u64) -> Result<(u64, String)> {
    let mut hasher = StreamingSha256::new();
    let mut buf = [0u8; STREAM_CHUNK_BYTES];
    let mut total: u64 = 0;
    let hard_cap = max_bytes.saturating_add(1);
    loop {
        let remaining = hard_cap.saturating_sub(total);
        if remaining == 0 {
            break;
        }
        let want = usize::try_from(remaining)
            .unwrap_or(STREAM_CHUNK_BYTES)
            .min(STREAM_CHUNK_BYTES);
        let n = file
            .read(&mut buf[..want])
            .context("stream-read artifact")?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
    }
    Ok((total, hasher.finalize_hex()))
}

impl GenerationFileInspector for LocalGenerationFileInspector {
    fn inspect_artifact(
        &self,
        install_root: &Path,
        manifest_sha256: &str,
        relative_path: &str,
        max_bytes: u64,
    ) -> Result<InspectedArtifactFile> {
        validate_sha256_hex(manifest_sha256, "manifest_sha256")?;
        validate_safe_relative_path(relative_path, "relative_path")?;

        let ancestry_ok =
            verify_directory_ancestry_protected(install_root, self.require_root_owned)?;
        if !ancestry_ok {
            return Ok(InspectedArtifactFile {
                regular_file: false,
                symlink: false,
                size_bytes: 0,
                sha256: String::new(),
                protected_ancestry: false,
                single_link: false,
                dev: 0,
                ino: 0,
            });
        }

        let mut parts: Vec<&str> = Vec::with_capacity(4);
        parts.push(DARWIN_VM_GENERATIONS_SUBDIR);
        parts.push(manifest_sha256);
        parts.extend(relative_path.split('/'));

        inspect_relative_under_root(install_root, &parts, max_bytes, self.require_root_owned)
    }
}

/// Descriptor-relative traversal on Unix using `openat(..., O_NOFOLLOW | O_CLOEXEC)`
/// at every directory and leaf component so no intermediate symlink race can occur.
#[cfg(unix)]
pub(crate) fn inspect_relative_under_root(
    root: &Path,
    components: &[&str],
    max_bytes: u64,
    require_root_owned: bool,
) -> Result<InspectedArtifactFile> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;

    ensure!(!components.is_empty(), "relative path must not be empty");
    let root_c = CString::new(root.as_os_str().as_bytes()).context("NUL in root path")?;
    // SAFETY: `root_c` is NUL-terminated; O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC opens only a real dir.
    let raw_root_fd = unsafe {
        libc::open(
            root_c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw_root_fd < 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("open protected root {}", root.display()));
    }
    // SAFETY: `raw_root_fd` is a newly opened valid file descriptor.
    let mut dir_fd = unsafe { OwnedFd::from_raw_fd(raw_root_fd) };

    let mut protected_ancestry = check_fd_metadata(&dir_fd, true, require_root_owned)?;

    for dir_name in &components[..components.len() - 1] {
        let name_c = CString::new(*dir_name).context("NUL in directory component")?;
        // SAFETY: `dir_fd` is a valid directory fd and `name_c` is a single relative component.
        let next_raw = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                name_c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if next_raw < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ELOOP) || err.raw_os_error() == Some(libc::ENOTDIR)
            {
                return Ok(InspectedArtifactFile {
                    regular_file: false,
                    symlink: err.raw_os_error() == Some(libc::ELOOP),
                    size_bytes: 0,
                    sha256: String::new(),
                    protected_ancestry: false,
                    single_link: false,
                    dev: 0,
                    ino: 0,
                });
            }
            return Err(err).with_context(|| format!("openat directory '{dir_name}'"));
        }
        // SAFETY: `next_raw` is a newly opened valid directory fd.
        dir_fd = unsafe { OwnedFd::from_raw_fd(next_raw) };
        protected_ancestry &= check_fd_metadata(&dir_fd, true, require_root_owned)?;
    }

    let leaf_c = CString::new(components[components.len() - 1]).context("NUL in leaf name")?;
    // SAFETY: `dir_fd` is a verified directory fd; O_NOFOLLOW rejects symlinks and
    // O_NONBLOCK prevents blocking indefinitely on FIFOs/devices before fstat validation.
    let leaf_raw = unsafe {
        libc::openat(
            dir_fd.as_raw_fd(),
            leaf_c.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if leaf_raw < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ELOOP) {
            return Ok(InspectedArtifactFile {
                regular_file: false,
                symlink: true,
                size_bytes: 0,
                sha256: String::new(),
                protected_ancestry: false,
                single_link: false,
                dev: 0,
                ino: 0,
            });
        }
        return Err(err).with_context(|| format!("openat artifact '{}'", components.join("/")));
    }
    // SAFETY: `leaf_raw` is a newly opened valid file descriptor.
    let file = unsafe { File::from_raw_fd(leaf_raw) };
    let fmeta = file.metadata().context("fstat opened artifact")?;
    if !fmeta.file_type().is_file() {
        return Ok(InspectedArtifactFile {
            regular_file: false,
            symlink: false,
            size_bytes: 0,
            sha256: String::new(),
            protected_ancestry: false,
            single_link: false,
            dev: 0,
            ino: 0,
        });
    }
    protected_ancestry &= check_metadata_protection(&fmeta, require_root_owned);
    let single_link = fmeta.nlink() == 1;
    let dev = fmeta.dev();
    let ino = fmeta.ino();
    let declared_size = fmeta.len();
    if declared_size > max_bytes.saturating_add(1) {
        return Ok(InspectedArtifactFile {
            regular_file: true,
            symlink: false,
            size_bytes: declared_size,
            sha256: String::new(),
            protected_ancestry,
            single_link,
            dev,
            ino,
        });
    }
    let (actual_size, sha256) = stream_hash_bounded(file, max_bytes)?;
    Ok(InspectedArtifactFile {
        regular_file: true,
        symlink: false,
        size_bytes: actual_size,
        sha256,
        protected_ancestry,
        single_link,
        dev,
        ino,
    })
}

#[cfg(unix)]
fn check_fd_metadata(
    fd: &std::os::fd::OwnedFd,
    expect_dir: bool,
    require_root_owned: bool,
) -> Result<bool> {
    use std::os::fd::AsRawFd;
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `fd` is an open file descriptor and `st` is writable.
    let rc = unsafe { libc::fstat(fd.as_raw_fd(), &mut st) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error()).context("fstat descriptor");
    }
    let ftype = st.st_mode & libc::S_IFMT;
    if expect_dir && ftype != libc::S_IFDIR {
        return Ok(false);
    }
    let owner_ok = !require_root_owned || st.st_uid == 0;
    let mode_ok = (st.st_mode & 0o022) == 0;
    Ok(owner_ok && mode_ok)
}

#[cfg(not(unix))]
pub(crate) fn inspect_relative_under_root(
    root: &Path,
    components: &[&str],
    max_bytes: u64,
    require_root_owned: bool,
) -> Result<InspectedArtifactFile> {
    ensure!(
        !require_root_owned,
        "root-owned Darwin VM artifact inspection requires Unix/macOS"
    );
    ensure!(!components.is_empty(), "relative path must not be empty");
    let mut cursor = root.to_path_buf();
    for dir_name in &components[..components.len() - 1] {
        cursor.push(dir_name);
        let meta = fs::symlink_metadata(&cursor)
            .with_context(|| format!("lstat directory {}", cursor.display()))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Ok(InspectedArtifactFile {
                regular_file: false,
                symlink: meta.file_type().is_symlink(),
                size_bytes: 0,
                sha256: String::new(),
                protected_ancestry: false,
                single_link: false,
                dev: 0,
                ino: 0,
            });
        }
    }
    cursor.push(components[components.len() - 1]);
    let lmeta = fs::symlink_metadata(&cursor)
        .with_context(|| format!("lstat artifact {}", cursor.display()))?;
    if lmeta.file_type().is_symlink() || !lmeta.file_type().is_file() {
        return Ok(InspectedArtifactFile {
            regular_file: false,
            symlink: lmeta.file_type().is_symlink(),
            size_bytes: 0,
            sha256: String::new(),
            protected_ancestry: false,
            single_link: false,
            dev: 0,
            ino: 0,
        });
    }
    let file = File::open(&cursor).with_context(|| format!("open {}", cursor.display()))?;
    let fmeta = file.metadata()?;
    if !fmeta.file_type().is_file() {
        bail!("opened {} is not a regular file", cursor.display());
    }
    let declared_size = fmeta.len();
    if declared_size > max_bytes.saturating_add(1) {
        return Ok(InspectedArtifactFile {
            regular_file: true,
            symlink: false,
            size_bytes: declared_size,
            sha256: String::new(),
            protected_ancestry: true,
            single_link: true,
            dev: 0,
            ino: 0,
        });
    }
    let (actual_size, sha256) = stream_hash_bounded(file, max_bytes)?;
    Ok(InspectedArtifactFile {
        regular_file: true,
        symlink: false,
        size_bytes: actual_size,
        sha256,
        protected_ancestry: true,
        single_link: true,
        dev: 0,
        ino: 0,
    })
}

/// Descriptor-relative bounded file reader enforcing protected directory
/// ancestry from `root` through every intermediate component and the leaf file.
///
/// Returns `Ok(None)` if any component along `components` does not exist.
/// Rejects symlinks (`O_NOFOLLOW`), non-regular leaves, group/world-writable
/// directories/files, and files exceeding `max_bytes`.
#[cfg(unix)]
pub(crate) fn read_relative_bounded_under_root(
    root: &Path,
    components: &[&str],
    max_bytes: u64,
    require_root_owned: bool,
) -> Result<Option<Vec<u8>>> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;

    ensure!(!components.is_empty(), "relative path must not be empty");
    let root_c = CString::new(root.as_os_str().as_bytes()).context("NUL in root path")?;
    // SAFETY: `root_c` is NUL-terminated; O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC pins a real dir.
    let raw_root_fd = unsafe {
        libc::open(
            root_c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw_root_fd < 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::NotFound {
            return Ok(None);
        }
        return Err(err).with_context(|| format!("open protected root {}", root.display()));
    }
    // SAFETY: `raw_root_fd` is a newly opened valid directory descriptor.
    let mut dir_fd = unsafe { OwnedFd::from_raw_fd(raw_root_fd) };
    ensure!(
        check_fd_metadata(&dir_fd, true, require_root_owned)?,
        "protected root {} failed ownership/mode checks",
        root.display()
    );

    for dir_name in &components[..components.len() - 1] {
        let name_c = CString::new(*dir_name).context("NUL in directory component")?;
        // SAFETY: `dir_fd` is a valid directory fd and `name_c` is a single component.
        let next_raw = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                name_c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if next_raw < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::NotFound {
                return Ok(None);
            }
            return Err(err).with_context(|| {
                format!(
                    "openat protected directory '{dir_name}' under {}",
                    root.display()
                )
            });
        }
        // SAFETY: `next_raw` is a newly opened valid directory descriptor.
        dir_fd = unsafe { OwnedFd::from_raw_fd(next_raw) };
        ensure!(
            check_fd_metadata(&dir_fd, true, require_root_owned)?,
            "directory '{dir_name}' under {} failed ownership/mode checks",
            root.display()
        );
    }

    let leaf_name = components[components.len() - 1];
    let leaf_c = CString::new(leaf_name).context("NUL in leaf component")?;
    // SAFETY: `dir_fd` is a verified directory fd; O_NOFOLLOW rejects symlink leaves and
    // O_NONBLOCK prevents blocking indefinitely on FIFOs/devices before fstat validation.
    let leaf_raw = unsafe {
        libc::openat(
            dir_fd.as_raw_fd(),
            leaf_c.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if leaf_raw < 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::NotFound {
            return Ok(None);
        }
        return Err(err).with_context(|| {
            format!(
                "openat file '{}' under {}",
                components.join("/"),
                root.display()
            )
        });
    }
    // SAFETY: `leaf_raw` is a newly opened valid file descriptor.
    let file = unsafe { File::from_raw_fd(leaf_raw) };
    let fmeta = file.metadata().context("fstat opened file")?;
    ensure!(
        fmeta.file_type().is_file(),
        "{} under {} must be a regular non-symlink file",
        components.join("/"),
        root.display()
    );
    ensure!(
        check_metadata_protection(&fmeta, require_root_owned),
        "{} under {} failed ownership/mode checks",
        components.join("/"),
        root.display()
    );
    ensure!(
        fmeta.len() <= max_bytes,
        "{} exceeds maximum offline read size of {max_bytes} bytes",
        components.join("/")
    );
    let mut out = Vec::with_capacity(usize::try_from(fmeta.len()).unwrap_or(0));
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut out)
        .with_context(|| format!("read {}", components.join("/")))?;
    ensure!(
        u64::try_from(out.len()).unwrap_or(u64::MAX) <= max_bytes,
        "{} grew past offline read cap of {max_bytes} bytes",
        components.join("/")
    );
    Ok(Some(out))
}

#[cfg(not(unix))]
pub(crate) fn read_relative_bounded_under_root(
    root: &Path,
    components: &[&str],
    max_bytes: u64,
    require_root_owned: bool,
) -> Result<Option<Vec<u8>>> {
    ensure!(
        !require_root_owned,
        "root-owned Darwin VM offline reads require Unix/macOS"
    );
    ensure!(!components.is_empty(), "relative path must not be empty");
    let mut cursor = root.to_path_buf();
    for dir_name in &components[..components.len() - 1] {
        cursor.push(dir_name);
        match fs::symlink_metadata(&cursor) {
            Ok(meta) => ensure!(
                !meta.file_type().is_symlink() && meta.file_type().is_dir(),
                "{} must be a real non-symlink directory",
                cursor.display()
            ),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err).with_context(|| format!("lstat {}", cursor.display())),
        }
    }
    cursor.push(components[components.len() - 1]);
    let lmeta = match fs::symlink_metadata(&cursor) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err).with_context(|| format!("lstat {}", cursor.display())),
    };
    ensure!(
        !lmeta.file_type().is_symlink() && lmeta.file_type().is_file(),
        "{} must be a regular non-symlink file",
        cursor.display()
    );
    ensure!(
        lmeta.len() <= max_bytes,
        "{} exceeds maximum offline read size of {max_bytes} bytes",
        cursor.display()
    );
    let file = File::open(&cursor).with_context(|| format!("open {}", cursor.display()))?;
    let fmeta = file.metadata()?;
    ensure!(
        fmeta.file_type().is_file(),
        "{} descriptor is not a regular file",
        cursor.display()
    );
    let mut out = Vec::with_capacity(usize::try_from(fmeta.len()).unwrap_or(0));
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut out)
        .with_context(|| format!("read {}", cursor.display()))?;
    ensure!(
        u64::try_from(out.len()).unwrap_or(u64::MAX) <= max_bytes,
        "{} grew past offline read cap of {max_bytes} bytes",
        cursor.display()
    );
    Ok(Some(out))
}

#[cfg(unix)]
fn check_ancestor_metadata(
    meta: &fs::Metadata,
    is_target_root: bool,
    require_root_owned: bool,
) -> bool {
    use std::os::unix::fs::MetadataExt;
    let mode = meta.mode();
    let owner_ok = !require_root_owned || meta.uid() == 0;
    if is_target_root || require_root_owned {
        owner_ok && (mode & 0o022) == 0
    } else {
        // Non-root test roots under /tmp or /var/folders may traverse a sticky temp directory.
        (mode & 0o022) == 0 || (mode & 0o1000) != 0
    }
}

#[cfg(not(unix))]
fn check_ancestor_metadata(
    _meta: &fs::Metadata,
    _is_target_root: bool,
    _require_root_owned: bool,
) -> bool {
    true
}

#[cfg(unix)]
fn check_metadata_protection(meta: &fs::Metadata, require_root_owned: bool) -> bool {
    use std::os::unix::fs::MetadataExt;
    let owner_ok = !require_root_owned || meta.uid() == 0;
    owner_ok && (meta.mode() & 0o022) == 0
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::darwin_vm::test_keys::TestSigningKey;

    pub(crate) const CLEAN_REV: &str = "4af8729f47eacee3126756b6bd3d020a92f66921";
    pub(crate) const OTHER_REV: &str = "1111111111111111111111111111111111111111";

    pub(crate) fn sha(bytes: &[u8]) -> String {
        crate::artifacts::state_auth::sha256_hex(bytes)
    }

    pub(crate) fn sample_manifest(
        arch: DarwinArch,
        signing_mode: HelperSigningMode,
    ) -> DarwinVmReleaseManifestV1 {
        let kernel_rel = format!("guest/{}", arch.expected_kernel_filename());
        let (team_id, designated_requirement) = match signing_mode {
            HelperSigningMode::AdHoc => (None, None),
            HelperSigningMode::DeveloperId => (
                Some("TEAM123456".to_owned()),
                Some(
                    "anchor apple generic and certificate leaf[subject.OU] = \"TEAM123456\""
                        .to_owned(),
                ),
            ),
        };
        DarwinVmReleaseManifestV1 {
            schema_version: DARWIN_VM_SCHEMA_VERSION,
            architecture: arch,
            package_version: "0.3.0".to_owned(),
            source_revision: CLEAN_REV.to_owned(),
            source_state: SourceState::Clean,
            flake_lock_sha256: sha(b"flake.lock"),
            cargo_lock_sha256: sha(b"Cargo.lock"),
            toolchain: ToolchainProvenance {
                rust_version: "1.94.1".to_owned(),
                nix_version: Some("2.35.2".to_owned()),
                xcode_version: "16.2".to_owned(),
                macos_sdk_version: "15.2".to_owned(),
                swift_version: "6.0.3".to_owned(),
            },
            host_mars: FileArtifactBinding {
                relative_path: "bin/mars".to_owned(),
                sha256: sha(b"host-mars-binary"),
                size_bytes: 16,
            },
            helper: HelperArtifactBinding {
                relative_path: "libexec/mars-darwin-vm".to_owned(),
                sha256: sha(b"helper-binary"),
                size_bytes: 13,
                source_sha256: sha(b"Helper.swift"),
                entitlements_sha256: sha(b"Virtualization.entitlements"),
                min_macos_version: "12.0".to_owned(),
                signing_mode,
                cdhash_hex: sha(b"helper-cdhash"),
                team_id,
                designated_requirement,
                virtualization_entitlement: true,
            },
            installer: None,
            guest_image: GuestImageProvenance {
                nix_system: arch.nix_linux_system().to_owned(),
                kernel: FileArtifactBinding {
                    relative_path: kernel_rel,
                    sha256: sha(b"linux-kernel"),
                    size_bytes: 12,
                },
                initrd: FileArtifactBinding {
                    relative_path: "guest/initrd.img".to_owned(),
                    sha256: sha(b"linux-initrd"),
                    size_bytes: 12,
                },
                rootfs: RootfsImageBinding {
                    relative_path: "guest/rootfs.ext4".to_owned(),
                    encoded_sha256: sha(b"linux-rootfs"),
                    encoded_bytes: 12,
                    expanded_sha256: sha(b"linux-rootfs"),
                    expanded_bytes: 12,
                    filesystem: "ext4".to_owned(),
                    read_only: true,
                },
                guest_mars_sha256: sha(b"guest-linux-mars"),
                guest_source_manifest_sha256: sha(b"guest-source-manifest"),
                nix_closure_sha256: sha(b"nix-closure"),
                kernel_config_sha256: sha(b"kernel-config"),
                boot_init_sha256: None,
                guest_unit_sha256: None,
                firewall_source_sha256: None,
                firewall_policy_sha256: None,
                executable_inventory: vec![FileArtifactBinding {
                    relative_path: "bin/mars".to_owned(),
                    sha256: sha(b"guest-linux-mars"),
                    size_bytes: 16,
                }],
                license_provenance_sha256: sha(b"licenses"),
                builder_receipt_sha256: sha(b"builder-receipt"),
            },
        }
    }

    pub(crate) fn sign_manifest(
        manifest: DarwinVmReleaseManifestV1,
        key: &TestSigningKey,
    ) -> SignedDarwinVmReleaseManifestV1 {
        let bytes = manifest.canonical_bytes().unwrap();
        let signature = key.sign_domain(DOMAIN_RELEASE_MANIFEST_V1, &bytes);
        SignedDarwinVmReleaseManifestV1 {
            manifest,
            signature,
        }
    }

    #[test]
    fn signed_manifest_verifies_clean_source_parity_for_arm64_and_x86_64() {
        let key =
            TestSigningKey::from_seed_byte("manifest-1", TrustRootPurpose::ReleaseManifest, 0x31);
        let trusted = [key.trusted()];
        let host = ExecutableBuildIdentity {
            package_version: "0.3.0".to_owned(),
            source_revision: Some(CLEAN_REV.to_owned()),
            source_state: SourceState::Clean,
            executable_sha256: Some(sha(b"host-mars-binary")),
        };

        for arch in [DarwinArch::Aarch64, DarwinArch::X86_64] {
            let signed = sign_manifest(sample_manifest(arch, HelperSigningMode::DeveloperId), &key);
            let verified = signed.verify(&trusted).unwrap();
            let guest = GuestIdentityReport {
                identity: ExecutableBuildIdentity {
                    package_version: "0.3.0".to_owned(),
                    source_revision: Some(CLEAN_REV.to_owned()),
                    source_state: SourceState::Clean,
                    executable_sha256: Some(sha(b"guest-linux-mars")),
                },
                guest_mars_sha256: sha(b"guest-linux-mars"),
                guest_source_manifest_sha256: sha(b"guest-source-manifest"),
            };
            verified.verify_source_parity(&host, Some(&guest)).unwrap();
        }
    }

    #[test]
    fn manifest_rejects_dirty_source_oversized_rootfs_and_arch_kernel_mismatch() {
        let key =
            TestSigningKey::from_seed_byte("manifest-1", TrustRootPurpose::ReleaseManifest, 0x31);
        let trusted = [key.trusted()];

        let mut dirty = sample_manifest(DarwinArch::Aarch64, HelperSigningMode::AdHoc);
        dirty.source_state = SourceState::Dirty;
        assert!(sign_manifest(dirty, &key).verify(&trusted).is_err());

        let mut too_big = sample_manifest(DarwinArch::Aarch64, HelperSigningMode::AdHoc);
        too_big.guest_image.rootfs.expanded_bytes = DARWIN_VM_MAX_ROOTFS_BYTES;
        assert!(sign_manifest(too_big, &key).verify(&trusted).is_err());

        let mut wrong_kernel = sample_manifest(DarwinArch::Aarch64, HelperSigningMode::AdHoc);
        wrong_kernel.guest_image.kernel.relative_path = "guest/vmlinuz".to_owned();
        assert!(sign_manifest(wrong_kernel, &key).verify(&trusted).is_err());

        let mut wrong_rev_host = ExecutableBuildIdentity {
            package_version: "0.3.0".to_owned(),
            source_revision: Some(OTHER_REV.to_owned()),
            source_state: SourceState::Clean,
            executable_sha256: None,
        };
        let verified = sign_manifest(
            sample_manifest(DarwinArch::Aarch64, HelperSigningMode::AdHoc),
            &key,
        )
        .verify(&trusted)
        .unwrap();
        assert!(verified
            .verify_source_parity(&wrong_rev_host, None)
            .is_err());
        wrong_rev_host.source_revision = Some(CLEAN_REV.to_owned());
        wrong_rev_host.source_state = SourceState::Dirty;
        assert!(verified
            .verify_source_parity(&wrong_rev_host, None)
            .is_err());
    }

    #[cfg(unix)]
    pub(crate) fn harden_temp_root(dir: &Path) {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[cfg(not(unix))]
    pub(crate) fn harden_temp_root(_dir: &Path) {}

    #[cfg(unix)]
    pub(crate) fn harden_test_tree(root: &Path) {
        use std::os::unix::fs::PermissionsExt;
        let meta = fs::symlink_metadata(root).unwrap();
        if meta.file_type().is_symlink() {
            return;
        }
        if meta.file_type().is_dir() {
            fs::set_permissions(root, fs::Permissions::from_mode(0o755)).unwrap();
            for entry in fs::read_dir(root).unwrap() {
                harden_test_tree(&entry.unwrap().path());
            }
        } else if meta.file_type().is_file() {
            fs::set_permissions(root, fs::Permissions::from_mode(0o644)).unwrap();
        }
    }

    #[cfg(not(unix))]
    pub(crate) fn harden_test_tree(_root: &Path) {}

    /// Creates a temporary directory and returns its canonicalized, hardened
    /// physical path so macOS default `TMPDIR` (`/var/folders` -> `/private/var/folders`)
    /// does not trigger symlink-ancestor rejections in strict `O_NOFOLLOW` tests.
    pub(crate) fn canonical_temp_dir() -> (tempfile::TempDir, PathBuf) {
        let temp = tempfile::tempdir().unwrap();
        let canonical = fs::canonicalize(temp.path()).unwrap();
        harden_temp_root(&canonical);
        (temp, canonical)
    }

    #[test]
    fn installed_generation_verification_detects_substitution_and_symlink_ancestors() {
        let key =
            TestSigningKey::from_seed_byte("manifest-1", TrustRootPurpose::ReleaseManifest, 0x31);
        let manifest = sample_manifest(DarwinArch::Aarch64, HelperSigningMode::AdHoc);
        let verified = sign_manifest(manifest, &key)
            .verify(&[key.trusted()])
            .unwrap();

        let (_temp, temp_root) = canonical_temp_dir();
        let real_root = temp_root.join("vm-root");
        let gen_dir = generation_directory(&real_root, verified.manifest_sha256()).unwrap();
        fs::create_dir_all(gen_dir.join("bin")).unwrap();
        fs::create_dir_all(gen_dir.join("libexec")).unwrap();
        fs::create_dir_all(gen_dir.join("guest")).unwrap();

        let files = [
            ("bin/mars", b"host-mars-binary".as_slice()),
            ("libexec/mars-darwin-vm", b"helper-binary".as_slice()),
            ("guest/Image", b"linux-kernel".as_slice()),
            ("guest/initrd.img", b"linux-initrd".as_slice()),
            ("guest/rootfs.ext4", b"linux-rootfs".as_slice()),
        ];
        for (rel, body) in files {
            fs::write(gen_dir.join(rel), body).unwrap();
        }
        harden_test_tree(&real_root);
        let inspector = LocalGenerationFileInspector {
            require_root_owned: false,
        };
        let layout = verify_installed_generation(&real_root, &verified, &inspector).unwrap();
        assert_eq!(layout.helper.sha256, sha(b"helper-binary"));

        // Substitute helper with same length but different bytes -> refused.
        fs::write(gen_dir.join("libexec/mars-darwin-vm"), b"helper-tamper").unwrap();
        harden_test_tree(&real_root);
        let err = verify_installed_generation(&real_root, &verified, &inspector)
            .unwrap_err()
            .to_string();
        assert!(err.contains("SHA-256 mismatch"), "{err}");

        // Restore and test symlink ancestor refusal on Unix.
        fs::write(gen_dir.join("libexec/mars-darwin-vm"), b"helper-binary").unwrap();
        harden_test_tree(&real_root);
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let link_root = temp_root.join("symlink-root");
            symlink(&real_root, &link_root).unwrap();
            let err = verify_installed_generation(&link_root, &verified, &inspector)
                .unwrap_err()
                .to_string();
            assert!(err.contains("protected ancestor"), "{err}");
        }
    }

    #[cfg(not(unix))]
    #[test]
    fn root_owned_inspection_and_reads_fail_closed_on_non_unix() {
        let (_temp, temp_root) = canonical_temp_dir();
        fs::write(temp_root.join("artifact.bin"), b"payload").unwrap();
        assert!(inspect_relative_under_root(&temp_root, &["artifact.bin"], 64, true).is_err());
        assert!(read_relative_bounded_under_root(&temp_root, &["artifact.bin"], 64, true).is_err());
    }
}
