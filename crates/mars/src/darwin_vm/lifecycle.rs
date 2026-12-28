//! Host custodian launch, device-graph validation, and post-spawn incarnation
//! verification contract for the macOS `Virtualization.framework` helper
//! (`Slice 5-VM Phase 5v-b`).
//!
//! Security invariants enforced before any VM boot config is materialized:
//! - Authorization is sealed behind either a durably consumed single-use
//!   qualification permit ([`ConsumedQualificationPermit`] +
//!   [`QualificationHelperIdentity`]) or a cryptographically verified detached
//!   production release policy ([`VerifiedProductionPolicy`] +
//!   [`ProductionHelperIdentity`]).
//! - Every immutable guest artifact (`kernel`, `initrd`, `rootfs`) and helper
//!   executable is bound to an exact hash-verified [`VerifiedGenerationLayout`]
//!   under `generations/<manifest_sha256>/` by path, byte size, SHA-256, and
//!   `(dev, ino)` incarnation identity.
//! - Immutable `rootfs` is always `read_only = true` and strictly `< 5 GiB`.
//! - Forbidden host-coupling surfaces (`directory_sharing_devices`,
//!   `console_devices`, `usb_devices`, `shared_clipboard`) are hardcoded to zero.
//! - Offline `DarwinVmNetworkProfile::None` strictly refuses any `credential_disk`.
//! - Ephemeral files scheduled for exit shredding must reside strictly inside
//!   an explicit non-system per-run `ephemeral_shred_root` and may never alias
//!   immutable `kernel`, `initrd`, `rootfs`, `helper`, or generation artifacts.
//! - [`DarwinVmHelperLaunchPlan::verify_spawned_incarnation`] consumes `self`,
//!   ensuring one consumed qualification permit binds at most one helper launch.

use crate::darwin_vm::manifest::{
    VerifiedArtifactLocation, VerifiedGenerationLayout, VerifiedManifest,
};
use crate::darwin_vm::permit::ConsumedQualificationPermit;
use crate::darwin_vm::preflight::{
    BoundHelperFileIdentity, ExpectedHelperProcess, ProductionHelperIdentity,
    QualificationHelperIdentity, RunningHelperIncarnation, VerifiedOnDiskHelper,
};
use crate::darwin_vm::release_policy::VerifiedProductionPolicy;
use crate::darwin_vm::{
    canonical_json_bytes, DarwinArch, HelperSigningMode, DARWIN_VM_GENERATIONS_SUBDIR,
    DARWIN_VM_MAX_ROOTFS_BYTES, DARWIN_VM_SCHEMA_VERSION,
};
use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

/// Minimum allowed guest CPU count.
pub const DARWIN_VM_MIN_CPU_COUNT: u32 = 1;
/// Maximum allowed guest CPU count.
pub const DARWIN_VM_MAX_CPU_COUNT: u32 = 64;
/// Minimum allowed guest RAM (256 MiB).
pub const DARWIN_VM_MIN_MEMORY_BYTES: u64 = 256 * 1024 * 1024;
/// Maximum allowed guest RAM (128 GiB).
pub const DARWIN_VM_MAX_MEMORY_BYTES: u64 = 128 * 1024 * 1024 * 1024;
/// Minimum graceful shutdown wait window before destructive `VZVirtualMachine.stop()`.
pub const DARWIN_VM_MIN_GRACEFUL_SHUTDOWN_SECS: u64 = 1;
/// Maximum graceful shutdown wait window before destructive `VZVirtualMachine.stop()`.
pub const DARWIN_VM_MAX_GRACEFUL_SHUTDOWN_SECS: u64 = 30;
/// Maximum bounded runtime deadline for a supervised helper VM session (24 hours).
pub const DARWIN_VM_MAX_RUNTIME_SECS: u64 = 86_400;
/// Maximum number of ephemeral files that may be registered for exit shredding.
pub const DARWIN_VM_MAX_EPHEMERAL_SHRED_FILES: usize = 32;

const FORBIDDEN_SHRED_ROOT_PREFIXES: &[&str] = &[
    "/etc",
    "/private/etc",
    "/System",
    "/Library",
    "/usr",
    "/bin",
    "/sbin",
];

/// Network attachment profile admitted by the helper device graph.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DarwinVmNetworkProfile {
    /// Zero network interfaces attached; zero credential disks permitted.
    None,
    /// Unprivileged Apple `VZNATNetworkDeviceAttachment` without `com.apple.vm.networking`.
    AppleNat,
}

impl DarwinVmNetworkProfile {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::AppleNat => "apple_nat",
        }
    }
}

/// Incarnation-pinned immutable file input (`kernel` or `initrd`) serialized to
/// `Helper.swift`'s `PinnedFileInput`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinnedArtifactInput {
    pub path: String,
    pub expected_size_bytes: u64,
    pub expected_dev: u64,
    pub expected_ino: u64,
}

impl PinnedArtifactInput {
    pub fn validate(&self, label: &str) -> Result<()> {
        validate_canonical_absolute_path(&self.path, label)?;
        ensure!(
            self.expected_size_bytes > 0,
            "{label}.expected_size_bytes must be non-zero"
        );
        Ok(())
    }

    fn verify_matches_location(
        &self,
        expected: &VerifiedArtifactLocation,
        label: &str,
    ) -> Result<()> {
        let expected_path = expected
            .path
            .to_str()
            .with_context(|| format!("verified {label} path must be valid UTF-8"))?;
        ensure!(
            self.path == expected_path,
            "boot config {label}.path '{}' does not match hash-verified layout path '{expected_path}'",
            self.path
        );
        ensure!(
            self.expected_size_bytes == expected.size_bytes,
            "boot config {label}.expected_size_bytes {} does not match hash-verified layout {}",
            self.expected_size_bytes,
            expected.size_bytes
        );
        ensure!(
            self.expected_dev == expected.dev && self.expected_ino == expected.ino,
            "boot config {label} (dev={}, ino={}) does not match hash-verified layout (dev={}, ino={})",
            self.expected_dev,
            self.expected_ino,
            expected.dev,
            expected.ino
        );
        Ok(())
    }
}

/// Incarnation-pinned Virtio block attachment serialized to `Helper.swift`'s
/// `AttachmentInput`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlockAttachmentInput {
    pub path: String,
    pub read_only: bool,
    pub expected_size_bytes: u64,
    pub expected_dev: u64,
    pub expected_ino: u64,
}

impl BlockAttachmentInput {
    pub fn validate(&self, label: &str, max_bytes_exclusive: Option<u64>) -> Result<()> {
        validate_canonical_absolute_path(&self.path, label)?;
        ensure!(
            self.expected_size_bytes > 0,
            "{label}.expected_size_bytes must be non-zero"
        );
        if let Some(ceiling) = max_bytes_exclusive {
            ensure!(
                self.expected_size_bytes < ceiling,
                "{label}.expected_size_bytes ({}) must be strictly below {ceiling}",
                self.expected_size_bytes
            );
        }
        Ok(())
    }

    fn verify_matches_location(
        &self,
        expected: &VerifiedArtifactLocation,
        label: &str,
    ) -> Result<()> {
        let expected_path = expected
            .path
            .to_str()
            .with_context(|| format!("verified {label} path must be valid UTF-8"))?;
        ensure!(
            self.path == expected_path,
            "boot config {label}.path '{}' does not match hash-verified layout path '{expected_path}'",
            self.path
        );
        ensure!(
            self.expected_size_bytes == expected.size_bytes,
            "boot config {label}.expected_size_bytes {} does not match hash-verified layout {}",
            self.expected_size_bytes,
            expected.size_bytes
        );
        ensure!(
            self.expected_dev == expected.dev && self.expected_ino == expected.ino,
            "boot config {label} (dev={}, ino={}) does not match hash-verified layout (dev={}, ino={})",
            self.expected_dev,
            self.expected_ino,
            expected.dev,
            expected.ino
        );
        Ok(())
    }
}

/// Complete JSON boot configuration consumed by `mars-darwin-vm --boot-config <PATH>`.
///
/// Mirrors `Helper.swift`'s `DeviceGraphConfigInput` wire schema with all
/// forbidden host-coupling surfaces explicitly pinned to zero.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DarwinVmBootConfigV1 {
    pub schema_version: u32,
    pub architecture: DarwinArch,
    pub cpu_count: u32,
    pub memory_bytes: u64,
    pub kernel: PinnedArtifactInput,
    pub initrd: PinnedArtifactInput,
    pub kernel_cmdline: String,
    pub rootfs: BlockAttachmentInput,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scratch: Option<BlockAttachmentInput>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_disk: Option<BlockAttachmentInput>,
    /// Optional single-use read-only ephemeral seed disk (`<= 1 MiB`) carrying
    /// session nonce, vsock port, firewall policy, and cgroup defaults. Must be
    /// registered in `ephemeral_files_to_shred` under `ephemeral_shred_root`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seed_disk: Option<BlockAttachmentInput>,
    pub network_profile: DarwinVmNetworkProfile,
    pub require_root_owned_immutable: bool,
    pub directory_sharing_devices: u32,
    pub console_devices: u32,
    pub usb_devices: u32,
    pub shared_clipboard: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vsock_port: Option<u32>,
    /// Host-only Unix listener for the guest agent. Never mounted in the VM.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vsock_bridge_socket_path: Option<String>,
    pub graceful_shutdown_timeout_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_runtime_secs: Option<u64>,
    /// Optional bounded freeze deadline (`1..=3600` seconds) before automatic
    /// `freeze_abandoned` teardown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_freeze_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial_output_path: Option<String>,
    /// Dedicated per-run owner-private directory scoping `ephemeral_files_to_shred`.
    /// Required whenever `ephemeral_files_to_shred` is non-empty.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ephemeral_shred_root: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ephemeral_files_to_shred: Vec<String>,
}

impl DarwinVmBootConfigV1 {
    /// Validates every structural, bounds, device-graph, path, and scoped
    /// shredding invariant fail-closed.
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.schema_version == DARWIN_VM_SCHEMA_VERSION,
            "unsupported boot config schema_version {}",
            self.schema_version
        );
        ensure!(
            (DARWIN_VM_MIN_CPU_COUNT..=DARWIN_VM_MAX_CPU_COUNT).contains(&self.cpu_count),
            "cpu_count {} outside supported range ({DARWIN_VM_MIN_CPU_COUNT}..={DARWIN_VM_MAX_CPU_COUNT})",
            self.cpu_count
        );
        ensure!(
            (DARWIN_VM_MIN_MEMORY_BYTES..=DARWIN_VM_MAX_MEMORY_BYTES).contains(&self.memory_bytes),
            "memory_bytes {} outside supported range ({DARWIN_VM_MIN_MEMORY_BYTES}..={DARWIN_VM_MAX_MEMORY_BYTES})",
            self.memory_bytes
        );
        ensure!(
            self.memory_bytes.is_multiple_of(1024 * 1024),
            "memory_bytes must be a whole multiple of 1 MiB"
        );
        self.kernel.validate("kernel")?;
        self.initrd.validate("initrd")?;
        ensure!(
            !self.kernel_cmdline.is_empty()
                && self.kernel_cmdline.trim() == self.kernel_cmdline
                && self.kernel_cmdline.len() <= 2048,
            "kernel_cmdline must be 1..=2048 trimmed bytes"
        );
        ensure!(
            self.kernel_cmdline
                .bytes()
                .all(|b| b == b' ' || b.is_ascii_graphic()),
            "kernel_cmdline must contain only printable ASCII characters without control characters"
        );
        self.rootfs
            .validate("rootfs", Some(DARWIN_VM_MAX_ROOTFS_BYTES))?;
        ensure!(
            self.rootfs.read_only,
            "immutable rootfs attachment must be read_only=true"
        );
        ensure!(
            self.directory_sharing_devices == 0,
            "VirtioFS and directory_sharing_devices are strictly forbidden"
        );
        ensure!(
            self.console_devices == 0,
            "interactive console_devices are strictly forbidden"
        );
        ensure!(
            self.usb_devices == 0,
            "usb_devices passthrough is strictly forbidden"
        );
        ensure!(
            !self.shared_clipboard,
            "shared_clipboard is strictly forbidden"
        );
        if self.network_profile == DarwinVmNetworkProfile::None {
            ensure!(
                self.credential_disk.is_none(),
                "offline network_profile='none' forbids attaching credential_disk"
            );
        }

        let mut attached_paths = BTreeSet::new();
        for (label, path) in [
            ("kernel", self.kernel.path.as_str()),
            ("initrd", self.initrd.path.as_str()),
            ("rootfs", self.rootfs.path.as_str()),
        ] {
            ensure!(
                attached_paths.insert(path),
                "duplicate attachment path '{path}' on {label}"
            );
        }
        if let Some(scratch) = &self.scratch {
            scratch.validate("scratch", None)?;
            ensure!(
                attached_paths.insert(scratch.path.as_str()),
                "scratch path '{}' collides with another VM attachment",
                scratch.path
            );
        }
        if let Some(cred) = &self.credential_disk {
            cred.validate("credential_disk", None)?;
            ensure!(
                attached_paths.insert(cred.path.as_str()),
                "credential_disk path '{}' collides with another VM attachment",
                cred.path
            );
        }
        if let Some(seed) = &self.seed_disk {
            seed.validate(
                "seed_disk",
                Some(crate::darwin_vm::seed::DARWIN_VM_MAX_SEED_DISK_BYTES + 1),
            )?;
            ensure!(
                seed.read_only,
                "ephemeral seed_disk attachment must be read_only=true"
            );
            ensure!(
                attached_paths.insert(seed.path.as_str()),
                "seed_disk path '{}' collides with another VM attachment",
                seed.path
            );
            ensure!(
                self.ephemeral_files_to_shred
                    .iter()
                    .any(|p| p == &seed.path),
                "seed_disk '{}' must be registered in ephemeral_files_to_shred",
                seed.path
            );
        }
        if let Some(port) = self.vsock_port {
            ensure!(port > 0, "vsock_port must be positive when configured");
        }
        ensure!(
            (DARWIN_VM_MIN_GRACEFUL_SHUTDOWN_SECS..=DARWIN_VM_MAX_GRACEFUL_SHUTDOWN_SECS)
                .contains(&self.graceful_shutdown_timeout_secs),
            "graceful_shutdown_timeout_secs {} outside bounds ({DARWIN_VM_MIN_GRACEFUL_SHUTDOWN_SECS}..={DARWIN_VM_MAX_GRACEFUL_SHUTDOWN_SECS})",
            self.graceful_shutdown_timeout_secs
        );
        if let Some(max_rt) = self.max_runtime_secs {
            ensure!(
                (1..=DARWIN_VM_MAX_RUNTIME_SECS).contains(&max_rt),
                "max_runtime_secs {max_rt} outside bounds (1..={DARWIN_VM_MAX_RUNTIME_SECS})"
            );
        }
        if let Some(max_freeze) = self.max_freeze_secs {
            ensure!(
                (1..=crate::darwin_vm::session::DARWIN_VM_MAX_FREEZE_DURATION_SECS)
                    .contains(&max_freeze),
                "max_freeze_secs {max_freeze} outside bounds (1..={})",
                crate::darwin_vm::session::DARWIN_VM_MAX_FREEZE_DURATION_SECS
            );
        }
        if let Some(serial_path) = &self.serial_output_path {
            validate_canonical_absolute_path(serial_path, "serial_output_path")?;
            ensure!(
                !attached_paths.contains(serial_path.as_str()),
                "serial_output_path '{}' must not alias any VM artifact attachment",
                serial_path
            );
        }
        ensure!(
            self.ephemeral_files_to_shred.len() <= DARWIN_VM_MAX_EPHEMERAL_SHRED_FILES,
            "ephemeral_files_to_shred count exceeds maximum ({DARWIN_VM_MAX_EPHEMERAL_SHRED_FILES})"
        );

        let immutable_paths = [
            self.kernel.path.as_str(),
            self.initrd.path.as_str(),
            self.rootfs.path.as_str(),
        ];
        let normalized_shred_root = match &self.ephemeral_shred_root {
            Some(raw_root) => {
                let root = validate_shred_root(raw_root)?;
                for imm in immutable_paths {
                    ensure!(
                        imm != root && !imm.starts_with(&format!("{root}/")),
                        "ephemeral_shred_root '{root}' must not enclose immutable artifact '{imm}'"
                    );
                }
                Some(root)
            }
            None => None,
        };
        if let Some(path) = &self.vsock_bridge_socket_path {
            ensure!(
                self.vsock_port.is_some(),
                "vsock bridge requires vsock_port"
            );
            validate_canonical_absolute_path(path, "vsock_bridge_socket_path")?;
            ensure!(
                path.len() <= 100,
                "vsock bridge path exceeds 100 UTF-8 bytes"
            );
            ensure!(
                !attached_paths.contains(path.as_str())
                    && self.serial_output_path.as_ref() != Some(path),
                "vsock bridge must not alias a VM attachment or serial output"
            );
            ensure!(
                normalized_shred_root.is_some_and(|root| path.starts_with(&format!("{root}/"))),
                "vsock bridge must be strictly inside ephemeral_shred_root"
            );
        }
        if !self.ephemeral_files_to_shred.is_empty() {
            ensure!(
                normalized_shred_root.is_some(),
                "ephemeral_shred_root is required whenever ephemeral_files_to_shred is non-empty"
            );
        }
        let mut seen_shred = BTreeSet::new();
        for (idx, shred_path) in self.ephemeral_files_to_shred.iter().enumerate() {
            validate_canonical_absolute_path(
                shred_path,
                &format!("ephemeral_files_to_shred[{idx}]"),
            )?;
            if let Some(root) = normalized_shred_root {
                ensure!(
                    shred_path.starts_with(&format!("{root}/")),
                    "ephemeral_files_to_shred[{idx}] '{shred_path}' escapes ephemeral_shred_root '{root}'"
                );
            }
            ensure!(
                !immutable_paths.contains(&shred_path.as_str()),
                "ephemeral_files_to_shred must never target immutable artifact '{shred_path}'"
            );
            ensure!(
                seen_shred.insert(shred_path.as_str()),
                "duplicate path '{shred_path}' in ephemeral_files_to_shred"
            );
        }
        Ok(())
    }

    pub fn canonical_json(&self) -> Result<Vec<u8>> {
        self.validate()?;
        canonical_json_bytes(self)
    }
}

/// Structured NDJSON lifecycle event emitted by `mars-darwin-vm --boot-config`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DarwinVmLifecycleEvent {
    pub schema_version: u32,
    pub event: String,
    pub architecture: String,
    pub network_profile: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shredded_files: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub teardown_class: Option<String>,
}

/// Sealed launch authorization proving the helper binary passed either a
/// durably consumed qualification permit or a cryptographically verified
/// detached production release policy.
#[derive(Debug)]
pub enum DarwinVmLaunchAuthorization {
    Qualification {
        permit: Box<ConsumedQualificationPermit>,
        identity: QualificationHelperIdentity,
        verified_on_disk: VerifiedOnDiskHelper,
    },
    Production {
        policy: Box<VerifiedProductionPolicy>,
        identity: ProductionHelperIdentity,
        verified_on_disk: VerifiedOnDiskHelper,
    },
}

impl DarwinVmLaunchAuthorization {
    /// Binds a durably consumed qualification permit, its derived helper
    /// identity predicate, and its verified on-disk helper, rejecting mismatched
    /// invocation IDs, helper digests, or CDHashes immediately at construction.
    pub fn from_qualification(
        permit: ConsumedQualificationPermit,
        identity: QualificationHelperIdentity,
        verified_on_disk: VerifiedOnDiskHelper,
    ) -> Result<Self> {
        ensure!(
            permit.invocation_id() == identity.invocation_id(),
            "qualification permit invocation_id does not match helper identity invocation_id"
        );
        let tuple = &permit.permit().artifact_tuple;
        ensure!(
            identity.expected_sha256() == tuple.helper_sha256
                && identity.expected_cdhash_hex() == tuple.helper_cdhash_hex,
            "qualification helper identity does not match consumed permit artifact tuple"
        );
        ensure!(
            verified_on_disk.file_identity().sha256 == identity.expected_sha256()
                && verified_on_disk.cdhash_hex() == identity.expected_cdhash_hex(),
            "verified_on_disk helper does not match qualification helper identity"
        );
        Ok(Self::Qualification {
            permit: Box::new(permit),
            identity,
            verified_on_disk,
        })
    }

    /// Binds a verified detached production policy, its derived helper identity
    /// predicate, and its verified on-disk helper, rejecting mismatched digests
    /// or CDHashes immediately at construction.
    pub fn from_production(
        policy: VerifiedProductionPolicy,
        identity: ProductionHelperIdentity,
        verified_on_disk: VerifiedOnDiskHelper,
    ) -> Result<Self> {
        let p = policy.policy();
        ensure!(
            identity.expected_sha256() == p.helper_sha256
                && identity.expected_cdhash_hex() == p.helper_cdhash_hex,
            "production helper identity does not match verified production policy"
        );
        ensure!(
            verified_on_disk.file_identity().sha256 == identity.expected_sha256()
                && verified_on_disk.cdhash_hex() == identity.expected_cdhash_hex(),
            "verified_on_disk helper does not match production helper identity"
        );
        Ok(Self::Production {
            policy: Box::new(policy),
            identity,
            verified_on_disk,
        })
    }

    pub fn verified_on_disk(&self) -> &VerifiedOnDiskHelper {
        match self {
            Self::Qualification {
                verified_on_disk, ..
            }
            | Self::Production {
                verified_on_disk, ..
            } => verified_on_disk,
        }
    }

    pub fn is_production(&self) -> bool {
        matches!(self, Self::Production { .. })
    }
}

/// Verified, single-use spawn-ready helper launch plan produced by the Rust
/// host custodian.
#[derive(Debug)]
pub struct DarwinVmHelperLaunchPlan {
    helper_path: PathBuf,
    boot_config_path: PathBuf,
    boot_config: DarwinVmBootConfigV1,
    boot_config_json: Vec<u8>,
    authorization: DarwinVmLaunchAuthorization,
}

impl DarwinVmHelperLaunchPlan {
    /// Prepares a verified single-use helper launch plan, binding the boot
    /// configuration against:
    /// - the signed [`VerifiedManifest`],
    /// - the hash-verified [`VerifiedGenerationLayout`] (`generations/<manifest_sha256>/`,
    ///   exact paths, sizes, SHA-256 digests, and `(dev, ino)` incarnations for
    ///   `kernel`, `initrd`, `rootfs`, and `helper`),
    /// - the sealed [`DarwinVmLaunchAuthorization`] (`Qualification` permit
    ///   resource/network bounds or `Production` policy expiry/network/runtime
    ///   bounds at `now_unix_secs`).
    pub fn prepare(
        verified_manifest: &VerifiedManifest,
        verified_layout: &VerifiedGenerationLayout,
        authorization: DarwinVmLaunchAuthorization,
        boot_config_path: PathBuf,
        boot_config: DarwinVmBootConfigV1,
        now_unix_secs: u64,
    ) -> Result<Self> {
        boot_config.validate()?;
        let manifest = verified_manifest.manifest();
        let manifest_sha = verified_manifest.manifest_sha256();

        // Bind verified_layout strictly to generations/<manifest_sha256> and manifest digests.
        let layout_dir_str = verified_layout
            .generation_dir
            .to_str()
            .context("verified_layout.generation_dir must be valid UTF-8")?;
        validate_canonical_absolute_path(layout_dir_str, "verified_layout.generation_dir")?;
        ensure!(
            verified_layout
                .generation_dir
                .file_name()
                .and_then(|s| s.to_str())
                == Some(manifest_sha)
                && verified_layout
                    .generation_dir
                    .parent()
                    .and_then(|p| p.file_name())
                    .and_then(|s| s.to_str())
                    == Some(DARWIN_VM_GENERATIONS_SUBDIR),
            "verified_layout.generation_dir '{}' does not match generations/{manifest_sha}",
            verified_layout.generation_dir.display()
        );
        verify_layout_matches_manifest(verified_layout, verified_manifest)?;

        ensure!(
            boot_config.architecture == manifest.architecture,
            "boot config architecture '{}' does not match verified manifest '{}'",
            boot_config.architecture.as_str(),
            manifest.architecture.as_str()
        );
        boot_config
            .kernel
            .verify_matches_location(&verified_layout.kernel, "kernel")?;
        boot_config
            .initrd
            .verify_matches_location(&verified_layout.initrd, "initrd")?;
        boot_config
            .rootfs
            .verify_matches_location(&verified_layout.rootfs, "rootfs")?;

        let config_path_str = boot_config_path
            .to_str()
            .context("boot_config_path must be valid UTF-8")?;
        validate_canonical_absolute_path(config_path_str, "boot_config_path")?;

        let helper_file: &BoundHelperFileIdentity =
            authorization.verified_on_disk().file_identity();
        let helper_path_str = helper_file
            .path
            .to_str()
            .context("helper executable path must be valid UTF-8")?;
        validate_canonical_absolute_path(helper_path_str, "helper_file.path")?;
        ensure!(
            helper_file.regular_file
                && !helper_file.symlink
                && helper_file.single_link
                && helper_file.protected_ancestry
                && helper_file.path == verified_layout.helper.path
                && helper_file.sha256 == verified_layout.helper.sha256
                && helper_file.size_bytes == verified_layout.helper.size_bytes
                && helper_file.dev == verified_layout.helper.dev
                && helper_file.ino == verified_layout.helper.ino,
            "authorized helper file identity does not match hash-verified generation layout helper"
        );
        ensure!(
            authorization.verified_on_disk().cdhash_hex() == manifest.helper.cdhash_hex,
            "authorized helper CDHash does not match verified manifest helper CDHash"
        );
        if let Some(raw_shred_root) = &boot_config.ephemeral_shred_root {
            let root = validate_shred_root(raw_shred_root)?;
            let root_prefix = format!("{root}/");
            ensure!(
                helper_path_str != root
                    && !helper_path_str.starts_with(&root_prefix)
                    && layout_dir_str != root
                    && !layout_dir_str.starts_with(&root_prefix)
                    && !root.starts_with(&format!("{layout_dir_str}/")),
                "ephemeral_shred_root '{root}' must be strictly disjoint from helper and generation layout"
            );
        }
        ensure!(
            !boot_config
                .ephemeral_files_to_shred
                .iter()
                .any(|p| p == helper_path_str),
            "ephemeral_files_to_shred must never target helper executable '{helper_path_str}'"
        );

        match &authorization {
            DarwinVmLaunchAuthorization::Qualification {
                permit, identity, ..
            } => {
                ensure!(
                    permit.invocation_id() == identity.invocation_id(),
                    "qualification permit invocation_id does not match helper identity invocation_id"
                );
                let p = permit.permit();
                ensure!(
                    now_unix_secs >= p.issued_at_unix_secs && now_unix_secs < p.expires_at_unix_secs,
                    "qualification permit '{}' is expired or not yet valid at launch time {now_unix_secs}",
                    p.permit_id
                );
                ensure!(
                    p.architecture == boot_config.architecture,
                    "qualification permit architecture '{}' does not match boot config '{}'",
                    p.architecture.as_str(),
                    boot_config.architecture.as_str()
                );
                ensure!(
                    p.artifact_tuple.manifest_sha256 == manifest_sha
                        && p.artifact_tuple.host_mars_sha256 == manifest.host_mars.sha256
                        && p.artifact_tuple.helper_sha256 == manifest.helper.sha256
                        && p.artifact_tuple.helper_cdhash_hex == manifest.helper.cdhash_hex
                        && p.artifact_tuple.helper_signing_mode == manifest.helper.signing_mode
                        && p.artifact_tuple.kernel_sha256 == manifest.guest_image.kernel.sha256
                        && p.artifact_tuple.initrd_sha256 == manifest.guest_image.initrd.sha256
                        && p.artifact_tuple.rootfs_sha256
                            == manifest.guest_image.rootfs.expanded_sha256,
                    "qualification permit artifact_tuple does not match verified manifest"
                );
                if boot_config.network_profile != DarwinVmNetworkProfile::None {
                    ensure!(
                        p.allowed_operations.iter().any(|op| op == "apple_nat"),
                        "qualification permit '{}' does not authorize network_profile='{}'",
                        p.permit_id,
                        boot_config.network_profile.as_str()
                    );
                }
                ensure!(
                    boot_config.cpu_count <= p.bounds.max_vcpus,
                    "boot config cpu_count {} exceeds qualification permit max_vcpus {}",
                    boot_config.cpu_count,
                    p.bounds.max_vcpus
                );
                ensure!(
                    boot_config.memory_bytes <= p.bounds.max_memory_bytes,
                    "boot config memory_bytes {} exceeds qualification permit max_memory_bytes {}",
                    boot_config.memory_bytes,
                    p.bounds.max_memory_bytes
                );
                ensure!(
                    boot_config.graceful_shutdown_timeout_secs <= p.bounds.max_stop_seconds,
                    "boot config graceful_shutdown_timeout_secs {} exceeds qualification permit max_stop_seconds {}",
                    boot_config.graceful_shutdown_timeout_secs,
                    p.bounds.max_stop_seconds
                );
                let max_allowed_runtime = p
                    .bounds
                    .max_execution_seconds
                    .min(p.bounds.max_absolute_lifetime_seconds);
                let requested_runtime = boot_config.max_runtime_secs.context(
                    "qualification launch requires explicit max_runtime_secs within permit bounds",
                )?;
                ensure!(
                    requested_runtime <= max_allowed_runtime,
                    "boot config max_runtime_secs {requested_runtime} exceeds qualification permit ceiling {max_allowed_runtime}"
                );
                let attached_ephemeral_disk_bytes = boot_config
                    .scratch
                    .as_ref()
                    .map_or(0, |d| d.expected_size_bytes)
                    .saturating_add(
                        boot_config
                            .credential_disk
                            .as_ref()
                            .map_or(0, |d| d.expected_size_bytes),
                    )
                    .saturating_add(
                        boot_config
                            .seed_disk
                            .as_ref()
                            .map_or(0, |d| d.expected_size_bytes),
                    );
                ensure!(
                    attached_ephemeral_disk_bytes <= p.bounds.max_disk_bytes,
                    "attached ephemeral disks ({attached_ephemeral_disk_bytes} bytes) exceed qualification permit max_disk_bytes {}",
                    p.bounds.max_disk_bytes
                );
            }
            DarwinVmLaunchAuthorization::Production { policy, .. } => {
                let p = policy.policy();
                ensure!(
                    now_unix_secs >= p.issued_at_unix_secs && now_unix_secs < p.expires_at_unix_secs,
                    "production policy generation {} is expired or not yet valid at launch time {now_unix_secs}",
                    p.generation
                );
                ensure!(
                    boot_config.max_runtime_secs.is_some(),
                    "production launch requires an explicit bounded max_runtime_secs"
                );
                ensure!(
                    manifest.helper.signing_mode == HelperSigningMode::DeveloperId,
                    "production launch requires Developer ID helper signing_mode"
                );
                ensure!(
                    p.hardware_arch == boot_config.architecture,
                    "production policy architecture '{}' does not match boot config '{}'",
                    p.hardware_arch.as_str(),
                    boot_config.architecture.as_str()
                );
                ensure!(
                    p.manifest_sha256 == manifest_sha
                        && p.host_mars_sha256 == manifest.host_mars.sha256
                        && p.helper_sha256 == manifest.helper.sha256
                        && p.helper_cdhash_hex == manifest.helper.cdhash_hex
                        && p.guest_kernel_sha256 == manifest.guest_image.kernel.sha256
                        && p.guest_initrd_sha256 == manifest.guest_image.initrd.sha256
                        && p.guest_rootfs_sha256 == manifest.guest_image.rootfs.expanded_sha256
                        && p.guest_closure_sha256 == manifest.guest_image.nix_closure_sha256,
                    "production policy tuple does not match verified manifest"
                );
                ensure!(
                    p.network_profile == boot_config.network_profile.as_str(),
                    "boot config network_profile '{}' is not authorized by production policy '{}'",
                    boot_config.network_profile.as_str(),
                    p.network_profile
                );
                ensure!(
                    boot_config.require_root_owned_immutable,
                    "production launch requires require_root_owned_immutable=true"
                );
            }
        }

        let boot_config_json = boot_config.canonical_json()?;
        Ok(Self {
            helper_path: helper_file.path.clone(),
            boot_config_path,
            boot_config,
            boot_config_json,
            authorization,
        })
    }

    pub fn helper_path(&self) -> &Path {
        &self.helper_path
    }

    pub fn boot_config_path(&self) -> &Path {
        &self.boot_config_path
    }

    pub fn boot_config(&self) -> &DarwinVmBootConfigV1 {
        &self.boot_config
    }

    pub fn boot_config_json(&self) -> &[u8] {
        &self.boot_config_json
    }

    /// Exact helper argument vector (never places secrets or credentials in argv).
    pub fn helper_argv(&self) -> Vec<String> {
        vec![
            "--boot-config".to_owned(),
            self.boot_config_path.to_string_lossy().into_owned(),
        ]
    }

    /// Consumes this single-use launch plan to verify the live spawned helper
    /// process incarnation immediately after spawn, enforcing PID, start
    /// timestamp, `(dev, ino)`, CDHash, entitlements, and signing mode.
    ///
    /// Taking `self` by value prevents a single consumed qualification permit
    /// from authorizing multiple helper process spawns.
    pub fn verify_spawned_incarnation(
        self,
        expected_process: &ExpectedHelperProcess,
        running: &RunningHelperIncarnation,
    ) -> Result<()> {
        match &self.authorization {
            DarwinVmLaunchAuthorization::Qualification {
                identity,
                verified_on_disk,
                ..
            } => identity.verify_running(verified_on_disk, expected_process, running),
            DarwinVmLaunchAuthorization::Production {
                identity,
                verified_on_disk,
                ..
            } => identity.verify_running(verified_on_disk, expected_process, running),
        }
    }
}

fn verify_layout_matches_manifest(
    layout: &VerifiedGenerationLayout,
    verified_manifest: &VerifiedManifest,
) -> Result<()> {
    let m = verified_manifest.manifest();
    let check = |label: &str,
                 loc: &VerifiedArtifactLocation,
                 rel: &str,
                 expected_sha: &str,
                 expected_size: u64|
     -> Result<()> {
        let expected_path = layout.generation_dir.join(rel);
        ensure!(
            loc.path == expected_path,
            "verified_layout.{label}.path '{}' does not match '{}'",
            loc.path.display(),
            expected_path.display()
        );
        ensure!(
            loc.sha256 == expected_sha && loc.size_bytes == expected_size,
            "verified_layout.{label} digest/size does not match verified manifest"
        );
        Ok(())
    };
    check(
        "host_mars",
        &layout.host_mars,
        &m.host_mars.relative_path,
        &m.host_mars.sha256,
        m.host_mars.size_bytes,
    )?;
    check(
        "helper",
        &layout.helper,
        &m.helper.relative_path,
        &m.helper.sha256,
        m.helper.size_bytes,
    )?;
    check(
        "kernel",
        &layout.kernel,
        &m.guest_image.kernel.relative_path,
        &m.guest_image.kernel.sha256,
        m.guest_image.kernel.size_bytes,
    )?;
    check(
        "initrd",
        &layout.initrd,
        &m.guest_image.initrd.relative_path,
        &m.guest_image.initrd.sha256,
        m.guest_image.initrd.size_bytes,
    )?;
    check(
        "rootfs",
        &layout.rootfs,
        &m.guest_image.rootfs.relative_path,
        &m.guest_image.rootfs.expanded_sha256,
        m.guest_image.rootfs.expanded_bytes,
    )?;
    Ok(())
}

fn validate_shred_root(raw: &str) -> Result<&str> {
    let trimmed = if raw.len() > 1 {
        raw.strip_suffix('/').unwrap_or(raw)
    } else {
        raw
    };
    validate_canonical_absolute_path(trimmed, "ephemeral_shred_root")?;
    let normal_count = Path::new(trimmed)
        .components()
        .filter(|c| matches!(c, Component::Normal(_)))
        .count();
    ensure!(
        normal_count >= 2,
        "ephemeral_shred_root '{trimmed}' must be a dedicated non-top-level directory"
    );
    for forbidden in FORBIDDEN_SHRED_ROOT_PREFIXES {
        ensure!(
            trimmed != *forbidden && !trimmed.starts_with(&format!("{forbidden}/")),
            "ephemeral_shred_root '{trimmed}' must not lie inside system prefix '{forbidden}'"
        );
    }
    Ok(trimmed)
}

fn validate_canonical_absolute_path(path: &str, label: &str) -> Result<()> {
    ensure!(
        !path.is_empty() && path.starts_with('/'),
        "{label} must be a non-empty absolute path"
    );
    ensure!(
        !path.contains('\0') && !path.chars().any(|c| c.is_control()),
        "{label} must not contain NUL or control characters"
    );
    // Path::components silently normalizes repeated separators and interior dots.
    ensure!(
        !path
            .split('/')
            .skip(1)
            .any(|part| matches!(part, "" | "." | "..")),
        "{label} contains a non-canonical component"
    );
    let parsed = Path::new(path);
    let mut saw_normal = false;
    for comp in parsed.components() {
        match comp {
            Component::RootDir => {}
            Component::Normal(_) => saw_normal = true,
            Component::CurDir | Component::ParentDir | Component::Prefix(_) => {
                bail!("{label} contains non-canonical path component in '{path}'");
            }
        }
    }
    ensure!(saw_normal, "{label} must name a path below '/'");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::darwin_vm::manifest::tests::{
        canonical_temp_dir, sample_manifest, sha, sign_manifest,
    };
    use crate::darwin_vm::manifest::{
        generation_directory, verify_installed_generation, LocalGenerationFileInspector,
        SignedDarwinVmReleaseManifestV1,
    };
    use crate::darwin_vm::permit::tests::{sample_context, sample_permit, sign_permit};
    use crate::darwin_vm::permit::{
        ConsumedPermitStore, QualificationReceiptV1, SignedQualificationReceiptV1,
    };
    use crate::darwin_vm::preflight::{
        EntitlementValue, StaticCodeSignatureInfo, SEC_CODE_SIGNATURE_FLAG_ADHOC,
        SEC_CODE_SIGNATURE_FLAG_HARDENED_RUNTIME,
    };
    use crate::darwin_vm::release_policy::tests::{
        sample_eval_context, sample_policy, sample_verified_qualification_receipt, sign_policy,
    };
    use crate::darwin_vm::release_policy::{evaluate_production_policy, ProductionPolicyDecision};
    use crate::darwin_vm::test_keys::TestSigningKey;
    use crate::darwin_vm::{
        TrustRootPurpose, TrustedEd25519Key, DARWIN_VM_FORBIDDEN_NETWORK_ENTITLEMENT,
        DARWIN_VM_HELPER_ENTITLEMENT, DOMAIN_QUALIFICATION_RECEIPT_V1,
    };
    use std::collections::BTreeMap;

    const TEST_NOW_SECS: u64 = 1_765_001_000;
    const PROD_NOW_SECS: u64 = 1_765_100_000;

    fn sample_verified_manifest(signing_mode: HelperSigningMode) -> VerifiedManifest {
        let m_key = TestSigningKey::from_seed_byte(
            "manifest-lifecycle-v1",
            TrustRootPurpose::ReleaseManifest,
            0x51,
        );
        let manifest = sample_manifest(DarwinArch::Aarch64, signing_mode);
        let signed = sign_manifest(manifest, &m_key);
        signed.verify(&[m_key.trusted()]).unwrap()
    }

    fn sample_verified_layout(verified: &VerifiedManifest) -> VerifiedGenerationLayout {
        let m = verified.manifest();
        let gen_dir = generation_directory(
            Path::new("/Library/Application Support/MARS/VM"),
            verified.manifest_sha256(),
        )
        .unwrap();
        VerifiedGenerationLayout {
            host_mars: VerifiedArtifactLocation {
                path: gen_dir.join(&m.host_mars.relative_path),
                size_bytes: m.host_mars.size_bytes,
                sha256: m.host_mars.sha256.clone(),
                dev: 1,
                ino: 98,
            },
            helper: VerifiedArtifactLocation {
                path: gen_dir.join(&m.helper.relative_path),
                size_bytes: m.helper.size_bytes,
                sha256: m.helper.sha256.clone(),
                dev: 1,
                ino: 99,
            },
            kernel: VerifiedArtifactLocation {
                path: gen_dir.join(&m.guest_image.kernel.relative_path),
                size_bytes: m.guest_image.kernel.size_bytes,
                sha256: m.guest_image.kernel.sha256.clone(),
                dev: 1,
                ino: 101,
            },
            initrd: VerifiedArtifactLocation {
                path: gen_dir.join(&m.guest_image.initrd.relative_path),
                size_bytes: m.guest_image.initrd.size_bytes,
                sha256: m.guest_image.initrd.sha256.clone(),
                dev: 1,
                ino: 102,
            },
            rootfs: VerifiedArtifactLocation {
                path: gen_dir.join(&m.guest_image.rootfs.relative_path),
                size_bytes: m.guest_image.rootfs.expanded_bytes,
                sha256: m.guest_image.rootfs.expanded_sha256.clone(),
                dev: 1,
                ino: 103,
            },
            generation_dir: gen_dir,
        }
    }

    fn sample_boot_config(layout: &VerifiedGenerationLayout) -> DarwinVmBootConfigV1 {
        DarwinVmBootConfigV1 {
            schema_version: DARWIN_VM_SCHEMA_VERSION,
            architecture: DarwinArch::Aarch64,
            cpu_count: 2,
            memory_bytes: 2 * 1024 * 1024 * 1024,
            kernel: PinnedArtifactInput {
                path: layout.kernel.path.to_string_lossy().into_owned(),
                expected_size_bytes: layout.kernel.size_bytes,
                expected_dev: layout.kernel.dev,
                expected_ino: layout.kernel.ino,
            },
            initrd: PinnedArtifactInput {
                path: layout.initrd.path.to_string_lossy().into_owned(),
                expected_size_bytes: layout.initrd.size_bytes,
                expected_dev: layout.initrd.dev,
                expected_ino: layout.initrd.ino,
            },
            kernel_cmdline: "console=hvc0 root=/dev/vda ro".to_owned(),
            rootfs: BlockAttachmentInput {
                path: layout.rootfs.path.to_string_lossy().into_owned(),
                read_only: true,
                expected_size_bytes: layout.rootfs.size_bytes,
                expected_dev: layout.rootfs.dev,
                expected_ino: layout.rootfs.ino,
            },
            scratch: Some(BlockAttachmentInput {
                path: "/private/var/tmp/mars-vm/run-1/scratch.img".to_owned(),
                read_only: false,
                expected_size_bytes: 16 * 1024 * 1024,
                expected_dev: 1,
                expected_ino: 201,
            }),
            credential_disk: None,
            seed_disk: None,
            network_profile: DarwinVmNetworkProfile::None,
            require_root_owned_immutable: true,
            directory_sharing_devices: 0,
            console_devices: 0,
            usb_devices: 0,
            shared_clipboard: false,
            vsock_port: Some(5000),
            vsock_bridge_socket_path: None,
            graceful_shutdown_timeout_secs: 10,
            max_runtime_secs: Some(300),
            max_freeze_secs: Some(300),
            serial_output_path: None,
            ephemeral_shred_root: Some("/private/var/tmp/mars-vm/run-1".to_owned()),
            ephemeral_files_to_shred: vec!["/private/var/tmp/mars-vm/run-1/seed.bin".to_owned()],
        }
    }

    fn helper_file_identity(layout: &VerifiedGenerationLayout) -> BoundHelperFileIdentity {
        BoundHelperFileIdentity {
            path: layout.helper.path.clone(),
            regular_file: true,
            symlink: false,
            single_link: true,
            protected_ancestry: true,
            size_bytes: layout.helper.size_bytes,
            sha256: layout.helper.sha256.clone(),
            dev: layout.helper.dev,
            ino: layout.helper.ino,
        }
    }

    fn adhoc_sig() -> StaticCodeSignatureInfo {
        StaticCodeSignatureInfo {
            valid: true,
            flags: SEC_CODE_SIGNATURE_FLAG_ADHOC,
            cdhash_hex: Some(sha(b"helper-cdhash")),
            team_id: None,
            designated_requirement: None,
            entitlements: BTreeMap::from([(
                DARWIN_VM_HELPER_ENTITLEMENT.to_owned(),
                EntitlementValue::Bool(true),
            )]),
            error: None,
        }
    }

    fn dev_id_sig() -> StaticCodeSignatureInfo {
        StaticCodeSignatureInfo {
            valid: true,
            flags: SEC_CODE_SIGNATURE_FLAG_HARDENED_RUNTIME,
            cdhash_hex: Some(sha(b"helper-cdhash")),
            team_id: Some("TEAM123456".to_owned()),
            designated_requirement: Some(
                "anchor apple generic and certificate leaf[subject.OU] = \"TEAM123456\"".to_owned(),
            ),
            entitlements: BTreeMap::from([(
                DARWIN_VM_HELPER_ENTITLEMENT.to_owned(),
                EntitlementValue::Bool(true),
            )]),
            error: None,
        }
    }

    #[test]
    fn vsock_bridge_requires_private_scoped_path_and_positive_port() {
        let verified = sample_verified_manifest(HelperSigningMode::AdHoc);
        let mut cfg = sample_boot_config(&sample_verified_layout(&verified));
        let legacy = cfg.canonical_json().unwrap();
        assert!(!String::from_utf8_lossy(&legacy).contains("vsock_bridge_socket_path"));
        assert_eq!(
            serde_json::from_slice::<DarwinVmBootConfigV1>(&legacy).unwrap(),
            cfg
        );

        let root = "/private/var/tmp/mars-vm/run-1";
        let socket = format!("{root}/agent.sock");
        cfg.vsock_bridge_socket_path = Some(socket.clone());
        assert_eq!(cfg.vsock_port, Some(5000));
        assert!(cfg.validate().is_ok());
        for port in [None, Some(0)] {
            let mut invalid = cfg.clone();
            invalid.vsock_port = port;
            assert!(invalid.validate().is_err());
        }
        cfg.ephemeral_files_to_shred.clear();
        for path in [
            root,
            "/private/var/tmp/mars-vm/run-10/a",
            "/etc/a",
            "relative",
            &format!("{root}/../a"),
            &format!("{root}//a"),
            &format!("{root}/./a"),
        ] {
            cfg.vsock_bridge_socket_path = Some(path.to_owned());
            assert!(cfg.validate().is_err(), "{path}");
        }
        for prefix in FORBIDDEN_SHRED_ROOT_PREFIXES {
            cfg.ephemeral_shred_root = Some(format!("{prefix}/run"));
            cfg.vsock_bridge_socket_path = Some(format!("{prefix}/run/a"));
            assert!(cfg.validate().is_err());
        }
        cfg.ephemeral_shred_root = None;
        cfg.vsock_bridge_socket_path = Some(socket);
        assert!(cfg.validate().is_err());
        cfg.ephemeral_shred_root = Some(root.to_owned());
        let limit = format!("{root}/{}é", "x".repeat(97 - root.len()));
        assert_eq!(limit.len(), 100);
        cfg.vsock_bridge_socket_path = Some(limit.clone());
        assert!(cfg.validate().is_ok());
        cfg.vsock_bridge_socket_path = Some(format!("{limit}a"));
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn vsock_bridge_rejects_attachment_and_serial_aliases() {
        let verified = sample_verified_manifest(HelperSigningMode::AdHoc);
        let mut cfg = sample_boot_config(&sample_verified_layout(&verified));
        let seed = cfg.ephemeral_files_to_shred[0].clone();
        cfg.seed_disk = Some(BlockAttachmentInput {
            path: seed.clone(),
            read_only: true,
            expected_size_bytes: 4096,
            expected_dev: 1,
            expected_ino: 209,
        });
        let serial = "/private/var/tmp/mars-vm/run-1/serial".to_owned();
        cfg.serial_output_path = Some(serial.clone());
        assert!(cfg.validate().is_ok());
        for path in [
            seed,
            serial,
            cfg.rootfs.path.clone(),
            cfg.scratch.as_ref().unwrap().path.clone(),
        ] {
            cfg.vsock_bridge_socket_path = Some(path);
            assert!(cfg.validate().is_err());
        }
    }

    #[test]
    fn boot_config_rejects_forbidden_devices_writable_rootfs_offline_creds_and_unscoped_shred() {
        let verified = sample_verified_manifest(HelperSigningMode::DeveloperId);
        let layout = sample_verified_layout(&verified);
        let base = sample_boot_config(&layout);
        base.validate().expect("valid baseline boot config");

        // Long valid kernel_cmdline (> 256 bytes, <= 2048 bytes) is accepted.
        let mut long_cmd = base.clone();
        long_cmd.kernel_cmdline = format!(
            "console=hvc0 root=/dev/vda ro {}",
            "mars.opt=1 ".repeat(30).trim()
        );
        assert!(long_cmd.kernel_cmdline.len() > 256);
        long_cmd.validate().expect("long printable cmdline allowed");

        let mut writable_rootfs = base.clone();
        writable_rootfs.rootfs.read_only = false;
        assert!(writable_rootfs.validate().is_err());

        let mut oversize_rootfs = base.clone();
        oversize_rootfs.rootfs.expected_size_bytes = DARWIN_VM_MAX_ROOTFS_BYTES;
        assert!(oversize_rootfs.validate().is_err());

        let mut dir_share = base.clone();
        dir_share.directory_sharing_devices = 1;
        assert!(dir_share.validate().is_err());

        let mut console = base.clone();
        console.console_devices = 1;
        assert!(console.validate().is_err());

        let mut usb = base.clone();
        usb.usb_devices = 1;
        assert!(usb.validate().is_err());

        let mut clipboard = base.clone();
        clipboard.shared_clipboard = true;
        assert!(clipboard.validate().is_err());

        let mut offline_cred = base.clone();
        offline_cred.credential_disk = Some(BlockAttachmentInput {
            path: "/private/var/tmp/mars-vm/run-1/cred.img".to_owned(),
            read_only: true,
            expected_size_bytes: 4096,
            expected_dev: 1,
            expected_ino: 202,
        });
        assert!(offline_cred.validate().is_err());

        // Shredding without ephemeral_shred_root, outside shred root, or targeting system prefix fails closed.
        let mut missing_shred_root = base.clone();
        missing_shred_root.ephemeral_shred_root = None;
        assert!(missing_shred_root.validate().is_err());

        let mut escaping_shred = base.clone();
        escaping_shred.ephemeral_files_to_shred =
            vec!["/private/var/tmp/mars-vm/other-run/seed.bin".to_owned()];
        assert!(escaping_shred.validate().is_err());

        let mut system_shred_root = base.clone();
        system_shred_root.ephemeral_shred_root = Some("/private/etc/mars".to_owned());
        system_shred_root.ephemeral_files_to_shred = vec!["/private/etc/mars/seed.bin".to_owned()];
        assert!(system_shred_root.validate().is_err());

        let mut shred_rootfs = base.clone();
        shred_rootfs
            .ephemeral_files_to_shred
            .push(base.rootfs.path.clone());
        assert!(shred_rootfs.validate().is_err());

        let mut bad_timeout = base.clone();
        bad_timeout.graceful_shutdown_timeout_secs = 0;
        assert!(bad_timeout.validate().is_err());

        let mut traversal = base;
        traversal.ephemeral_files_to_shred =
            vec!["/private/var/tmp/mars-vm/run-1/../etc/passwd".to_owned()];
        assert!(traversal.validate().is_err());
    }

    #[test]
    fn qualification_and_production_launch_plans_enforce_layout_bounds_and_post_spawn_binding() {
        // 1. Qualification launch plan backed by a durably consumed single-use permit.
        let verified_adhoc_manifest = sample_verified_manifest(HelperSigningMode::AdHoc);
        let adhoc_layout = sample_verified_layout(&verified_adhoc_manifest);
        let qual_key = TestSigningKey::from_seed_byte(
            "qual-lifecycle-v1",
            TrustRootPurpose::Qualification,
            0x52,
        );
        let (_temp, temp_root) = canonical_temp_dir();
        let store = ConsumedPermitStore::init(temp_root.join("permits"), [0x33; 32]).unwrap();
        let file = helper_file_identity(&adhoc_layout);
        let consume_qual = |permit_id: &str, inv_id: &str| {
            let mut permit = sample_permit(permit_id, HelperSigningMode::AdHoc);
            permit.artifact_tuple.manifest_sha256 =
                verified_adhoc_manifest.manifest_sha256().to_owned();
            let mut permit_ctx = sample_context(HelperSigningMode::AdHoc);
            permit_ctx.artifact_tuple.manifest_sha256 =
                verified_adhoc_manifest.manifest_sha256().to_owned();
            let verified_permit = sign_permit(permit, &qual_key)
                .verify(&[qual_key.trusted()], &permit_ctx)
                .unwrap();
            let consumed = store
                .consume_once_with_clock(verified_permit, inv_id, || Ok(TEST_NOW_SECS))
                .unwrap();
            let q_id =
                QualificationHelperIdentity::from_consumed_permit(&consumed, None, None).unwrap();
            let verified_on_disk = q_id.verify_on_disk(&file, &adhoc_sig()).unwrap();
            DarwinVmLaunchAuthorization::from_qualification(consumed, q_id, verified_on_disk)
                .unwrap()
        };

        // Refuses wrong generation directory name (not generations/<manifest_sha256>).
        let mut wrong_gen_layout = adhoc_layout.clone();
        wrong_gen_layout.generation_dir =
            PathBuf::from("/Library/Application Support/MARS/VM/generations/gen");
        assert!(DarwinVmHelperLaunchPlan::prepare(
            &verified_adhoc_manifest,
            &wrong_gen_layout,
            consume_qual("permit-lifecycle-01", "inv-001"),
            PathBuf::from("/private/var/tmp/mars-vm/run-1/boot.json"),
            sample_boot_config(&adhoc_layout),
            TEST_NOW_SECS,
        )
        .is_err());

        // Refuses spoofed kernel inode/dev even with matching path and byte size.
        let mut spoofed_kernel_ino = sample_boot_config(&adhoc_layout);
        spoofed_kernel_ino.kernel.expected_ino = 999_999;
        assert!(DarwinVmHelperLaunchPlan::prepare(
            &verified_adhoc_manifest,
            &adhoc_layout,
            consume_qual("permit-lifecycle-02", "inv-002"),
            PathBuf::from("/private/var/tmp/mars-vm/run-1/boot.json"),
            spoofed_kernel_ino,
            TEST_NOW_SECS,
        )
        .is_err());

        // Refuses exceeding permit resource bounds, omitting max_runtime_secs, or unapproved apple_nat.
        let mut over_vcpu = sample_boot_config(&adhoc_layout);
        over_vcpu.cpu_count = 8; // permit max_vcpus == 4
        assert!(DarwinVmHelperLaunchPlan::prepare(
            &verified_adhoc_manifest,
            &adhoc_layout,
            consume_qual("permit-lifecycle-03", "inv-003"),
            PathBuf::from("/private/var/tmp/mars-vm/run-1/boot.json"),
            over_vcpu,
            TEST_NOW_SECS,
        )
        .is_err());

        let mut unbounded_runtime = sample_boot_config(&adhoc_layout);
        unbounded_runtime.max_runtime_secs = None;
        assert!(DarwinVmHelperLaunchPlan::prepare(
            &verified_adhoc_manifest,
            &adhoc_layout,
            consume_qual("permit-lifecycle-04", "inv-004"),
            PathBuf::from("/private/var/tmp/mars-vm/run-1/boot.json"),
            unbounded_runtime,
            TEST_NOW_SECS,
        )
        .is_err());

        let mut unapproved_nat = sample_boot_config(&adhoc_layout);
        unapproved_nat.network_profile = DarwinVmNetworkProfile::AppleNat;
        assert!(DarwinVmHelperLaunchPlan::prepare(
            &verified_adhoc_manifest,
            &adhoc_layout,
            consume_qual("permit-lifecycle-05", "inv-005"),
            PathBuf::from("/private/var/tmp/mars-vm/run-1/boot.json"),
            unapproved_nat,
            TEST_NOW_SECS,
        )
        .is_err());

        let plan = DarwinVmHelperLaunchPlan::prepare(
            &verified_adhoc_manifest,
            &adhoc_layout,
            consume_qual("permit-lifecycle-06", "inv-006"),
            PathBuf::from("/private/var/tmp/mars-vm/run-1/boot.json"),
            sample_boot_config(&adhoc_layout),
            TEST_NOW_SECS,
        )
        .expect("qualification launch plan");
        assert_eq!(
            plan.helper_argv(),
            vec![
                "--boot-config".to_owned(),
                "/private/var/tmp/mars-vm/run-1/boot.json".to_owned()
            ]
        );
        let expected_proc = ExpectedHelperProcess {
            pid: 4242,
            start_time_nanos: 99_000,
        };
        let running_ok = RunningHelperIncarnation {
            pid: 4242,
            start_time_nanos: 99_000,
            file_identity: file.clone(),
            cdhash_hex: sha(b"helper-cdhash"),
            signature: adhoc_sig(),
        };
        plan.verify_spawned_incarnation(&expected_proc, &running_ok)
            .expect("matching spawned qualification helper");

        // Wrong PID fails post-spawn incarnation check.
        let plan_bad_pid = DarwinVmHelperLaunchPlan::prepare(
            &verified_adhoc_manifest,
            &adhoc_layout,
            consume_qual("permit-lifecycle-07", "inv-007"),
            PathBuf::from("/private/var/tmp/mars-vm/run-1/boot.json"),
            sample_boot_config(&adhoc_layout),
            TEST_NOW_SECS,
        )
        .unwrap();
        let mut wrong_pid = running_ok;
        wrong_pid.pid = 4243;
        assert!(plan_bad_pid
            .verify_spawned_incarnation(&expected_proc, &wrong_pid)
            .is_err());

        // 2. Production launch plan requires verified policy + Developer ID + matching layout + unexpired policy.
        let verified_prod_manifest = sample_verified_manifest(HelperSigningMode::DeveloperId);
        let prod_layout = sample_verified_layout(&verified_prod_manifest);
        let prod_key =
            TestSigningKey::from_seed_byte("prod-lifecycle-v1", TrustRootPurpose::Production, 0x53);
        let base_receipt = sample_verified_qualification_receipt(&qual_key);
        let mut receipt: QualificationReceiptV1 = base_receipt.receipt().clone();
        receipt.artifact_tuple.manifest_sha256 =
            verified_prod_manifest.manifest_sha256().to_owned();
        let receipt_bytes = receipt.canonical_bytes().unwrap();
        let verified_receipt = SignedQualificationReceiptV1 {
            receipt,
            signature: qual_key.sign_domain(DOMAIN_QUALIFICATION_RECEIPT_V1, &receipt_bytes),
        }
        .verify_passed_evidence(&[qual_key.trusted()])
        .unwrap();

        let mut policy = sample_policy(2, &verified_receipt);
        policy.manifest_sha256 = verified_prod_manifest.manifest_sha256().to_owned();
        let policy_expires = policy.expires_at_unix_secs;
        let signed_policy = sign_policy(policy, &prod_key);
        let mut eval_ctx = sample_eval_context(verified_receipt);
        eval_ctx.manifest_sha256 = verified_prod_manifest.manifest_sha256().to_owned();
        let verified_policy = match evaluate_production_policy(
            Some(&signed_policy),
            &[prod_key.trusted()],
            &eval_ctx,
        ) {
            ProductionPolicyDecision::Admitted(v) => *v,
            other => panic!("expected admitted production policy, got {other:?}"),
        };
        let p_id = ProductionHelperIdentity::from_verified_policy(&verified_policy).unwrap();
        let prod_file = helper_file_identity(&prod_layout);

        // Ad-hoc helper signature is strictly rejected under Production identity.
        assert!(p_id.verify_on_disk(&prod_file, &adhoc_sig()).is_err());
        // Forbidden networking entitlement is strictly rejected.
        let mut bad_ent = dev_id_sig();
        bad_ent.entitlements.insert(
            DARWIN_VM_FORBIDDEN_NETWORK_ENTITLEMENT.to_owned(),
            EntitlementValue::Bool(true),
        );
        assert!(p_id.verify_on_disk(&prod_file, &bad_ent).is_err());

        let prod_on_disk = p_id.verify_on_disk(&prod_file, &dev_id_sig()).unwrap();
        let make_prod_auth = || {
            DarwinVmLaunchAuthorization::from_production(
                verified_policy.clone(),
                p_id.clone(),
                prod_on_disk.clone(),
            )
            .unwrap()
        };

        // Expired policy at prepare time fails closed.
        assert!(DarwinVmHelperLaunchPlan::prepare(
            &verified_prod_manifest,
            &prod_layout,
            make_prod_auth(),
            PathBuf::from("/private/var/tmp/mars-vm/run-1/boot.json"),
            sample_boot_config(&prod_layout),
            policy_expires,
        )
        .is_err());

        // Production requires explicit max_runtime_secs.
        let mut prod_no_rt = sample_boot_config(&prod_layout);
        prod_no_rt.max_runtime_secs = None;
        assert!(DarwinVmHelperLaunchPlan::prepare(
            &verified_prod_manifest,
            &prod_layout,
            make_prod_auth(),
            PathBuf::from("/private/var/tmp/mars-vm/run-1/boot.json"),
            prod_no_rt,
            PROD_NOW_SECS,
        )
        .is_err());

        // Production refuses unapproved network_profile escalation (apple_nat vs policy none).
        let mut escalated_cfg = sample_boot_config(&prod_layout);
        escalated_cfg.network_profile = DarwinVmNetworkProfile::AppleNat;
        assert!(DarwinVmHelperLaunchPlan::prepare(
            &verified_prod_manifest,
            &prod_layout,
            make_prod_auth(),
            PathBuf::from("/private/var/tmp/mars-vm/run-1/boot.json"),
            escalated_cfg,
            PROD_NOW_SECS,
        )
        .is_err());

        // Production refuses require_root_owned_immutable=false.
        let mut non_root_cfg = sample_boot_config(&prod_layout);
        non_root_cfg.require_root_owned_immutable = false;
        assert!(DarwinVmHelperLaunchPlan::prepare(
            &verified_prod_manifest,
            &prod_layout,
            make_prod_auth(),
            PathBuf::from("/private/var/tmp/mars-vm/run-1/boot.json"),
            non_root_cfg,
            PROD_NOW_SECS,
        )
        .is_err());

        // Production refuses kernel path outside verified generation layout.
        let mut wrong_kernel_path = sample_boot_config(&prod_layout);
        wrong_kernel_path.kernel.path = "/private/var/tmp/other/guest/Image".to_owned();
        assert!(DarwinVmHelperLaunchPlan::prepare(
            &verified_prod_manifest,
            &prod_layout,
            make_prod_auth(),
            PathBuf::from("/private/var/tmp/mars-vm/run-1/boot.json"),
            wrong_kernel_path,
            PROD_NOW_SECS,
        )
        .is_err());

        let prod_plan = DarwinVmHelperLaunchPlan::prepare(
            &verified_prod_manifest,
            &prod_layout,
            make_prod_auth(),
            PathBuf::from("/private/var/tmp/mars-vm/run-1/boot.json"),
            sample_boot_config(&prod_layout),
            PROD_NOW_SECS,
        )
        .expect("production launch plan");
        let prod_running = RunningHelperIncarnation {
            pid: 5150,
            start_time_nanos: 123_456,
            file_identity: prod_file,
            cdhash_hex: sha(b"helper-cdhash"),
            signature: dev_id_sig(),
        };
        prod_plan
            .verify_spawned_incarnation(
                &ExpectedHelperProcess {
                    pid: 5150,
                    start_time_nanos: 123_456,
                },
                &prod_running,
            )
            .expect("matching production helper incarnation");
    }

    #[cfg(unix)]
    #[test]
    fn python_signer_output_verifies_in_rust_and_binds_generation_layout() {
        use std::fs;
        use std::os::unix::fs::PermissionsExt;
        use std::process::Command;

        let script_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../scripts")
            .join("darwin-vm")
            .join("sign-darwin-vm-manifest.sh");
        assert!(script_path.is_file(), "missing {}", script_path.display());

        let (_temp, temp_root) = canonical_temp_dir();
        let install_root = temp_root.join("install-root");
        fs::create_dir(&install_root).unwrap();
        fs::set_permissions(&install_root, fs::Permissions::from_mode(0o755)).unwrap();
        let gens_dir = install_root.join(DARWIN_VM_GENERATIONS_SUBDIR);
        fs::create_dir(&gens_dir).unwrap();
        fs::set_permissions(&gens_dir, fs::Permissions::from_mode(0o755)).unwrap();

        let manifest = sample_manifest(DarwinArch::Aarch64, HelperSigningMode::AdHoc);
        let manifest_bytes = manifest.canonical_bytes().unwrap();
        let manifest_sha = manifest.manifest_sha256().unwrap();
        let gen_dir = gens_dir.join(&manifest_sha);
        for sub in ["bin", "libexec", "guest"] {
            let d = gen_dir.join(sub);
            fs::create_dir_all(&d).unwrap();
            fs::set_permissions(&d, fs::Permissions::from_mode(0o755)).unwrap();
        }
        fs::set_permissions(&gen_dir, fs::Permissions::from_mode(0o755)).unwrap();

        // Populate exact artifact bytes matching sample_manifest.
        let write_art = |rel: &str, data: &[u8]| {
            let p = gen_dir.join(rel);
            fs::write(&p, data).unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
        };
        write_art(&manifest.host_mars.relative_path, b"host-mars-binary");
        write_art(&manifest.helper.relative_path, b"helper-binary");
        write_art(&manifest.guest_image.kernel.relative_path, b"linux-kernel");
        write_art(&manifest.guest_image.initrd.relative_path, b"linux-initrd");
        write_art(&manifest.guest_image.rootfs.relative_path, b"linux-rootfs");
        write_art("darwin-vm-manifest.unsigned.json", &manifest_bytes);
        write_art("manifest.sha256", format!("{manifest_sha}\n").as_bytes());

        let seed_file = temp_root.join("signing.seed");
        fs::write(
            &seed_file,
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60\n",
        )
        .unwrap();
        fs::set_permissions(&seed_file, fs::Permissions::from_mode(0o600)).unwrap();
        let trust_out = temp_root.join("trust-root.json");

        let out = Command::new("bash")
            .arg(&script_path)
            .args([
                "--install-root",
                install_root.to_str().unwrap(),
                "--generation",
                &manifest_sha,
                "--key-id",
                "manifest-cross-lang-v1",
                "--signing-key-file",
                seed_file.to_str().unwrap(),
                "--publish-current-generation",
                "--emit-trust-root",
                trust_out.to_str().unwrap(),
            ])
            .output()
            .expect("invoke sign-darwin-vm-manifest.sh");
        assert!(
            out.status.success(),
            "signer failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );

        let trust_key: TrustedEd25519Key =
            serde_json::from_slice(&fs::read(&trust_out).unwrap()).unwrap();
        let signed: SignedDarwinVmReleaseManifestV1 =
            serde_json::from_slice(&fs::read(gen_dir.join("darwin-vm-manifest.json")).unwrap())
                .unwrap();

        // Rust cryptographically verifies the exact Python-produced signature!
        let verified_manifest = signed
            .verify(std::slice::from_ref(&trust_key))
            .expect("Rust verifier must accept Python-signed manifest");
        assert_eq!(verified_manifest.manifest_sha256(), manifest_sha);

        // Descriptor-bound filesystem verification produces real (dev, ino) bindings.
        let inspector = LocalGenerationFileInspector {
            require_root_owned: false,
        };
        let verified_layout =
            verify_installed_generation(&install_root, &verified_manifest, &inspector)
                .expect("descriptor-bound generation layout verification");

        // Launch plan binds directly to the real disk layout verified above.
        let qual_key =
            TestSigningKey::from_seed_byte("qual-cross-v1", TrustRootPurpose::Qualification, 0x54);
        let mut permit = sample_permit("permit-cross-01", HelperSigningMode::AdHoc);
        permit.artifact_tuple.manifest_sha256 = manifest_sha.clone();
        let mut permit_ctx = sample_context(HelperSigningMode::AdHoc);
        permit_ctx.artifact_tuple.manifest_sha256 = manifest_sha;
        let verified_permit = sign_permit(permit, &qual_key)
            .verify(&[qual_key.trusted()], &permit_ctx)
            .unwrap();
        let store = ConsumedPermitStore::init(temp_root.join("permits"), [0x44; 32]).unwrap();
        let consumed = store
            .consume_once_with_clock(verified_permit, "inv-cross-1", || Ok(TEST_NOW_SECS))
            .unwrap();
        let q_id =
            QualificationHelperIdentity::from_consumed_permit(&consumed, None, None).unwrap();
        let helper_id = helper_file_identity(&verified_layout);
        let verified_on_disk = q_id.verify_on_disk(&helper_id, &adhoc_sig()).unwrap();
        let auth =
            DarwinVmLaunchAuthorization::from_qualification(consumed, q_id, verified_on_disk)
                .unwrap();
        let mut boot_cfg = sample_boot_config(&verified_layout);
        boot_cfg.require_root_owned_immutable = false;
        let plan = DarwinVmHelperLaunchPlan::prepare(
            &verified_manifest,
            &verified_layout,
            auth,
            temp_root.join("boot.json"),
            boot_cfg,
            TEST_NOW_SECS,
        )
        .expect("cross-language verified launch plan");
        assert_eq!(plan.helper_path(), verified_layout.helper.path.as_path());
    }

    #[test]
    fn boot_config_enforces_seed_disk_readonly_shred_registration_and_freeze_bounds() {
        let verified = sample_verified_manifest(HelperSigningMode::AdHoc);
        let layout = sample_verified_layout(&verified);
        let mut cfg = sample_boot_config(&layout);
        cfg.seed_disk = Some(BlockAttachmentInput {
            path: "/private/var/tmp/mars-vm/run-1/seed.bin".to_owned(),
            read_only: true,
            expected_size_bytes: 4096,
            expected_dev: 1,
            expected_ino: 209,
        });
        assert!(cfg.validate().is_ok());

        // Writable seed_disk must fail closed.
        let mut writable_seed = cfg.clone();
        writable_seed.seed_disk.as_mut().unwrap().read_only = false;
        assert!(writable_seed.validate().is_err());

        // Oversize seed_disk (> 1 MiB) must fail closed.
        let mut huge_seed = cfg.clone();
        huge_seed.seed_disk.as_mut().unwrap().expected_size_bytes =
            crate::darwin_vm::seed::DARWIN_VM_MAX_SEED_DISK_BYTES + 1;
        assert!(huge_seed.validate().is_err());

        // Unregistered seed_disk (missing from ephemeral_files_to_shred) must fail closed.
        let mut unshredded_seed = cfg.clone();
        unshredded_seed.ephemeral_files_to_shred.clear();
        assert!(unshredded_seed.validate().is_err());

        // Out-of-range max_freeze_secs must fail closed.
        let mut bad_freeze = cfg;
        bad_freeze.max_freeze_secs = Some(0);
        assert!(bad_freeze.validate().is_err());
        bad_freeze.max_freeze_secs = Some(3601);
        assert!(bad_freeze.validate().is_err());
    }
}
