//! Host custodian launch, device-graph validation, and post-spawn incarnation
//! verification contract for the macOS `Virtualization.framework` helper
//! (`Slice 5-VM Phase 5v-b`).
//!
//! Security invariants enforced before any VM boot config is materialized:
//! - Authorization is sealed behind either a durably consumed single-use
//!   qualification permit ([`QualificationHelperIdentity`]) or a cryptographically
//!   verified detached production release policy ([`ProductionHelperIdentity`]).
//! - Immutable `rootfs` is always `read_only = true` and strictly `< 5 GiB`.
//! - Forbidden host-coupling surfaces (`directory_sharing_devices`,
//!   `console_devices`, `usb_devices`, `shared_clipboard`) are hardcoded to zero.
//! - Offline `DarwinVmNetworkProfile::None` strictly refuses any `credential_disk`.
//! - Ephemeral files scheduled for zero-overwrite shredding on exit may never
//!   alias immutable `kernel`, `initrd`, or `rootfs` artifacts.

use crate::darwin_vm::manifest::VerifiedManifest;
use crate::darwin_vm::permit::ConsumedQualificationPermit;
use crate::darwin_vm::preflight::{
    BoundHelperFileIdentity, ExpectedHelperProcess, ProductionHelperIdentity,
    QualificationHelperIdentity, RunningHelperIncarnation, VerifiedOnDiskHelper,
};
use crate::darwin_vm::release_policy::VerifiedProductionPolicy;
use crate::darwin_vm::{
    canonical_json_bytes, DarwinArch, HelperSigningMode, DARWIN_VM_MAX_ROOTFS_BYTES,
    DARWIN_VM_SCHEMA_VERSION,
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
}

/// Complete JSON boot configuration consumed by `mars-darwin-vm --boot-config <PATH>`.
///
/// Mirrors `Helper.swift`'s `DeviceGraphConfigInput` / `BootConfigInput` wire
/// schema with all forbidden host-coupling surfaces explicitly pinned to zero.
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
    pub network_profile: DarwinVmNetworkProfile,
    pub require_root_owned_immutable: bool,
    pub directory_sharing_devices: u32,
    pub console_devices: u32,
    pub usb_devices: u32,
    pub shared_clipboard: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vsock_port: Option<u32>,
    pub graceful_shutdown_timeout_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_runtime_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial_output_path: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ephemeral_files_to_shred: Vec<String>,
}

impl DarwinVmBootConfigV1 {
    /// Validates every structural, bounds, device-graph, path, and shredding
    /// invariant fail-closed.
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
        let mut seen_shred = BTreeSet::new();
        for (idx, shred_path) in self.ephemeral_files_to_shred.iter().enumerate() {
            validate_canonical_absolute_path(
                shred_path,
                &format!("ephemeral_files_to_shred[{idx}]"),
            )?;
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
    pub fn from_qualification(
        permit: ConsumedQualificationPermit,
        identity: QualificationHelperIdentity,
        verified_on_disk: VerifiedOnDiskHelper,
    ) -> Self {
        Self::Qualification {
            permit: Box::new(permit),
            identity,
            verified_on_disk,
        }
    }

    pub fn from_production(
        policy: VerifiedProductionPolicy,
        identity: ProductionHelperIdentity,
        verified_on_disk: VerifiedOnDiskHelper,
    ) -> Self {
        Self::Production {
            policy: Box::new(policy),
            identity,
            verified_on_disk,
        }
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

/// Verified, spawn-ready helper launch plan produced by the Rust host custodian.
#[derive(Debug)]
pub struct DarwinVmHelperLaunchPlan {
    helper_path: PathBuf,
    boot_config_path: PathBuf,
    boot_config: DarwinVmBootConfigV1,
    boot_config_json: Vec<u8>,
    authorization: DarwinVmLaunchAuthorization,
}

impl DarwinVmHelperLaunchPlan {
    /// Prepares a verified helper launch plan, binding the boot configuration
    /// against the verified release manifest, authorization scope, helper file
    /// identity, artifact relative paths, and qualification/production bounds.
    pub fn prepare(
        verified_manifest: &VerifiedManifest,
        authorization: DarwinVmLaunchAuthorization,
        boot_config_path: PathBuf,
        boot_config: DarwinVmBootConfigV1,
    ) -> Result<Self> {
        boot_config.validate()?;
        let manifest = verified_manifest.manifest();
        ensure!(
            boot_config.architecture == manifest.architecture,
            "boot config architecture '{}' does not match verified manifest '{}'",
            boot_config.architecture.as_str(),
            manifest.architecture.as_str()
        );
        ensure!(
            boot_config.kernel.expected_size_bytes == manifest.guest_image.kernel.size_bytes,
            "boot config kernel size {} does not match verified manifest {}",
            boot_config.kernel.expected_size_bytes,
            manifest.guest_image.kernel.size_bytes
        );
        ensure!(
            boot_config.initrd.expected_size_bytes == manifest.guest_image.initrd.size_bytes,
            "boot config initrd size {} does not match verified manifest {}",
            boot_config.initrd.expected_size_bytes,
            manifest.guest_image.initrd.size_bytes
        );
        ensure!(
            boot_config.rootfs.expected_size_bytes == manifest.guest_image.rootfs.expanded_bytes,
            "boot config rootfs size {} does not match verified manifest {}",
            boot_config.rootfs.expected_size_bytes,
            manifest.guest_image.rootfs.expanded_bytes
        );
        ensure_path_ends_with_relative(
            &boot_config.kernel.path,
            &manifest.guest_image.kernel.relative_path,
            "kernel.path",
        )?;
        ensure_path_ends_with_relative(
            &boot_config.initrd.path,
            &manifest.guest_image.initrd.relative_path,
            "initrd.path",
        )?;
        ensure_path_ends_with_relative(
            &boot_config.rootfs.path,
            &manifest.guest_image.rootfs.relative_path,
            "rootfs.path",
        )?;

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
        ensure_path_ends_with_relative(
            helper_path_str,
            &manifest.helper.relative_path,
            "helper_file.path",
        )?;
        ensure!(
            !boot_config
                .ephemeral_files_to_shred
                .iter()
                .any(|p| p == helper_path_str),
            "ephemeral_files_to_shred must never target helper executable '{helper_path_str}'"
        );
        ensure!(
            helper_file.regular_file
                && !helper_file.symlink
                && helper_file.single_link
                && helper_file.protected_ancestry
                && helper_file.sha256 == manifest.helper.sha256
                && helper_file.size_bytes == manifest.helper.size_bytes,
            "authorized helper file identity does not match verified manifest helper binding"
        );
        ensure!(
            authorization.verified_on_disk().cdhash_hex() == manifest.helper.cdhash_hex,
            "authorized helper CDHash does not match verified manifest helper CDHash"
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
                    p.architecture == boot_config.architecture,
                    "qualification permit architecture '{}' does not match boot config '{}'",
                    p.architecture.as_str(),
                    boot_config.architecture.as_str()
                );
                ensure!(
                    p.artifact_tuple.manifest_sha256 == verified_manifest.manifest_sha256()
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
                    p.manifest_sha256 == verified_manifest.manifest_sha256()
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

    /// Verifies the live spawned helper process incarnation immediately after
    /// spawn, enforcing PID, start timestamp, `(dev, ino)`, CDHash, entitlements,
    /// and signing mode (`Qualification` vs `Production`).
    pub fn verify_spawned_incarnation(
        &self,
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

fn ensure_path_ends_with_relative(abs_path: &str, relative: &str, label: &str) -> Result<()> {
    let suffix = format!("/{relative}");
    ensure!(
        abs_path.ends_with(&suffix),
        "{label} '{abs_path}' does not end with manifest relative path '{relative}'"
    );
    Ok(())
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
        TrustRootPurpose, DARWIN_VM_FORBIDDEN_NETWORK_ENTITLEMENT, DARWIN_VM_HELPER_ENTITLEMENT,
        DOMAIN_QUALIFICATION_RECEIPT_V1,
    };
    use std::collections::BTreeMap;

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

    fn sample_boot_config(manifest: &VerifiedManifest) -> DarwinVmBootConfigV1 {
        let m = manifest.manifest();
        DarwinVmBootConfigV1 {
            schema_version: DARWIN_VM_SCHEMA_VERSION,
            architecture: DarwinArch::Aarch64,
            cpu_count: 2,
            memory_bytes: 2 * 1024 * 1024 * 1024,
            kernel: PinnedArtifactInput {
                path: format!(
                    "/Library/Application Support/MARS/VM/generations/gen/{}",
                    m.guest_image.kernel.relative_path
                ),
                expected_size_bytes: m.guest_image.kernel.size_bytes,
                expected_dev: 1,
                expected_ino: 101,
            },
            initrd: PinnedArtifactInput {
                path: format!(
                    "/Library/Application Support/MARS/VM/generations/gen/{}",
                    m.guest_image.initrd.relative_path
                ),
                expected_size_bytes: m.guest_image.initrd.size_bytes,
                expected_dev: 1,
                expected_ino: 102,
            },
            kernel_cmdline: "console=hvc0 root=/dev/vda ro".to_owned(),
            rootfs: BlockAttachmentInput {
                path: format!(
                    "/Library/Application Support/MARS/VM/generations/gen/{}",
                    m.guest_image.rootfs.relative_path
                ),
                read_only: true,
                expected_size_bytes: m.guest_image.rootfs.expanded_bytes,
                expected_dev: 1,
                expected_ino: 103,
            },
            scratch: Some(BlockAttachmentInput {
                path: "/private/var/tmp/mars-vm/scratch.img".to_owned(),
                read_only: false,
                expected_size_bytes: 16 * 1024 * 1024,
                expected_dev: 1,
                expected_ino: 201,
            }),
            credential_disk: None,
            network_profile: DarwinVmNetworkProfile::None,
            require_root_owned_immutable: true,
            directory_sharing_devices: 0,
            console_devices: 0,
            usb_devices: 0,
            shared_clipboard: false,
            vsock_port: Some(5000),
            graceful_shutdown_timeout_secs: 10,
            max_runtime_secs: Some(300),
            serial_output_path: None,
            ephemeral_files_to_shred: vec!["/private/var/tmp/mars-vm/seed.bin".to_owned()],
        }
    }

    fn helper_file_identity(manifest: &VerifiedManifest) -> BoundHelperFileIdentity {
        let h = &manifest.manifest().helper;
        BoundHelperFileIdentity {
            path: PathBuf::from(format!(
                "/Library/Application Support/MARS/VM/generations/gen/{}",
                h.relative_path
            )),
            regular_file: true,
            symlink: false,
            single_link: true,
            protected_ancestry: true,
            size_bytes: h.size_bytes,
            sha256: h.sha256.clone(),
            dev: 1,
            ino: 99,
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
    fn boot_config_rejects_forbidden_devices_writable_rootfs_offline_creds_and_immutable_shred() {
        let verified = sample_verified_manifest(HelperSigningMode::DeveloperId);
        let base = sample_boot_config(&verified);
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
            path: "/private/var/tmp/mars-vm/cred.img".to_owned(),
            read_only: true,
            expected_size_bytes: 4096,
            expected_dev: 1,
            expected_ino: 202,
        });
        assert!(offline_cred.validate().is_err());

        let mut shred_rootfs = base.clone();
        shred_rootfs
            .ephemeral_files_to_shred
            .push(base.rootfs.path.clone());
        assert!(shred_rootfs.validate().is_err());

        let mut bad_timeout = base.clone();
        bad_timeout.graceful_shutdown_timeout_secs = 0;
        assert!(bad_timeout.validate().is_err());

        let mut traversal = base;
        traversal.ephemeral_files_to_shred = vec!["/tmp/../etc/passwd".to_owned()];
        assert!(traversal.validate().is_err());
    }

    #[test]
    fn qualification_and_production_launch_plans_enforce_authorization_bounds_and_post_spawn_binding(
    ) {
        // 1. Qualification launch plan backed by a durably consumed single-use permit.
        let verified_adhoc_manifest = sample_verified_manifest(HelperSigningMode::AdHoc);
        let qual_key = TestSigningKey::from_seed_byte(
            "qual-lifecycle-v1",
            TrustRootPurpose::Qualification,
            0x52,
        );
        let (_temp, temp_root) = canonical_temp_dir();
        let store = ConsumedPermitStore::init(temp_root.join("permits"), [0x33; 32]).unwrap();
        let file = helper_file_identity(&verified_adhoc_manifest);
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
                .consume_once_with_clock(verified_permit, inv_id, || Ok(1_765_001_000))
                .unwrap();
            let q_id =
                QualificationHelperIdentity::from_consumed_permit(&consumed, None, None).unwrap();
            let verified_on_disk = q_id.verify_on_disk(&file, &adhoc_sig()).unwrap();
            DarwinVmLaunchAuthorization::from_qualification(consumed, q_id, verified_on_disk)
        };

        // Qualification refuses exceeding permit resource bounds or omitting max_runtime_secs.
        let mut over_vcpu = sample_boot_config(&verified_adhoc_manifest);
        over_vcpu.cpu_count = 8; // permit max_vcpus == 4
        assert!(DarwinVmHelperLaunchPlan::prepare(
            &verified_adhoc_manifest,
            consume_qual("permit-lifecycle-01", "inv-001"),
            PathBuf::from("/private/var/tmp/mars-vm/boot.json"),
            over_vcpu,
        )
        .is_err());

        let mut unbounded_runtime = sample_boot_config(&verified_adhoc_manifest);
        unbounded_runtime.max_runtime_secs = None;
        assert!(DarwinVmHelperLaunchPlan::prepare(
            &verified_adhoc_manifest,
            consume_qual("permit-lifecycle-02", "inv-002"),
            PathBuf::from("/private/var/tmp/mars-vm/boot.json"),
            unbounded_runtime,
        )
        .is_err());

        let mut shred_helper = sample_boot_config(&verified_adhoc_manifest);
        shred_helper
            .ephemeral_files_to_shred
            .push(file.path.to_string_lossy().into_owned());
        assert!(DarwinVmHelperLaunchPlan::prepare(
            &verified_adhoc_manifest,
            consume_qual("permit-lifecycle-03", "inv-003"),
            PathBuf::from("/private/var/tmp/mars-vm/boot.json"),
            shred_helper,
        )
        .is_err());

        let auth = consume_qual("permit-lifecycle-04", "inv-004");
        let plan = DarwinVmHelperLaunchPlan::prepare(
            &verified_adhoc_manifest,
            auth,
            PathBuf::from("/private/var/tmp/mars-vm/boot.json"),
            sample_boot_config(&verified_adhoc_manifest),
        )
        .expect("qualification launch plan");
        assert_eq!(
            plan.helper_argv(),
            vec![
                "--boot-config".to_owned(),
                "/private/var/tmp/mars-vm/boot.json".to_owned()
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
        let mut wrong_pid = running_ok;
        wrong_pid.pid = 4243;
        assert!(plan
            .verify_spawned_incarnation(&expected_proc, &wrong_pid)
            .is_err());

        // 2. Production launch plan requires verified policy + Developer ID + matching network profile.
        let verified_prod_manifest = sample_verified_manifest(HelperSigningMode::DeveloperId);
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
        let prod_file = helper_file_identity(&verified_prod_manifest);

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
        // Production refuses unapproved network_profile escalation (apple_nat vs policy none).
        let mut escalated_cfg = sample_boot_config(&verified_prod_manifest);
        escalated_cfg.network_profile = DarwinVmNetworkProfile::AppleNat;
        assert!(DarwinVmHelperLaunchPlan::prepare(
            &verified_prod_manifest,
            DarwinVmLaunchAuthorization::from_production(
                verified_policy.clone(),
                p_id.clone(),
                prod_on_disk.clone()
            ),
            PathBuf::from("/private/var/tmp/mars-vm/boot.json"),
            escalated_cfg,
        )
        .is_err());

        // Production refuses require_root_owned_immutable=false.
        let mut non_root_cfg = sample_boot_config(&verified_prod_manifest);
        non_root_cfg.require_root_owned_immutable = false;
        assert!(DarwinVmHelperLaunchPlan::prepare(
            &verified_prod_manifest,
            DarwinVmLaunchAuthorization::from_production(
                verified_policy.clone(),
                p_id.clone(),
                prod_on_disk.clone()
            ),
            PathBuf::from("/private/var/tmp/mars-vm/boot.json"),
            non_root_cfg,
        )
        .is_err());

        // Production refuses kernel path outside manifest relative path.
        let mut wrong_kernel_path = sample_boot_config(&verified_prod_manifest);
        wrong_kernel_path.kernel.path = "/private/var/tmp/other/Image".to_owned();
        assert!(DarwinVmHelperLaunchPlan::prepare(
            &verified_prod_manifest,
            DarwinVmLaunchAuthorization::from_production(
                verified_policy.clone(),
                p_id.clone(),
                prod_on_disk.clone()
            ),
            PathBuf::from("/private/var/tmp/mars-vm/boot.json"),
            wrong_kernel_path,
        )
        .is_err());

        let prod_plan = DarwinVmHelperLaunchPlan::prepare(
            &verified_prod_manifest,
            DarwinVmLaunchAuthorization::from_production(verified_policy, p_id, prod_on_disk),
            PathBuf::from("/private/var/tmp/mars-vm/boot.json"),
            sample_boot_config(&verified_prod_manifest),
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
}
