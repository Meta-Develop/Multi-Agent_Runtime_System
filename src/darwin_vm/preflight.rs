//! Helper identity predicates (`QualificationHelperIdentity` vs
//! `ProductionHelperIdentity`), device-graph preflight, and strictly offline
//! in-process macOS observation for `mars doctor` (`plan-v6.md` §2 & §3).

use crate::build_identity::{ExecutableBuildIdentity, SourceState};
use crate::darwin_vm::manifest::{
    generation_directory, DarwinVmReleaseManifestV1, SignedDarwinVmReleaseManifestV1,
};
use crate::darwin_vm::permit::VerifiedQualificationPermit;
use crate::darwin_vm::release_policy::{
    verify_detached_policy_signature, SignedProductionReleasePolicyV1, VerifiedProductionPolicy,
};
#[cfg(any(target_os = "macos", test))]
use crate::darwin_vm::DARWIN_VM_INSTALL_ROOT;
use crate::darwin_vm::{
    validate_cdhash_hex, validate_non_empty_token, validate_sha256_hex, DarwinArch,
    HelperSigningMode, TrustedEd25519Key, DARWIN_VM_FORBIDDEN_NETWORK_ENTITLEMENT,
    DARWIN_VM_HELPER_ENTITLEMENT, DARWIN_VM_MAX_ROOTFS_BYTES,
};
#[cfg(any(target_os = "macos", test))]
use crate::host_storage::EmbeddedVmObservation;
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

/// Apple `SecCodeSignatureFlags::adhoc` (`kSecCodeSignatureAdhoc`).
pub const SEC_CODE_SIGNATURE_FLAG_ADHOC: u32 = 0x0002;

/// Apple `SecCodeSignatureFlags::runtime` (`kSecCodeSignatureRuntime`, Hardened Runtime).
pub const SEC_CODE_SIGNATURE_FLAG_HARDENED_RUNTIME: u32 = 0x0001_0000;

const MAX_OFFLINE_JSON_BYTES: u64 = 1024 * 1024;
const MAX_SELECTOR_BYTES: u64 = 256;
#[cfg(any(target_os = "macos", test))]
const MAX_OBSERVATION_DETAIL_CHARS: usize = 384;

/// Typed value extracted offline from a binary's embedded entitlements dictionary.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntitlementValue {
    Bool(bool),
    String(String),
    Other,
}

/// Offline static code-signing metadata observed via local trust material only.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StaticCodeSignatureInfo {
    pub valid: bool,
    pub flags: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cdhash_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub team_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub designated_requirement: Option<String>,
    #[serde(default)]
    pub entitlements: BTreeMap<String, EntitlementValue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl StaticCodeSignatureInfo {
    pub fn is_adhoc(&self) -> bool {
        (self.flags & SEC_CODE_SIGNATURE_FLAG_ADHOC) != 0
    }

    pub fn has_hardened_runtime(&self) -> bool {
        (self.flags & SEC_CODE_SIGNATURE_FLAG_HARDENED_RUNTIME) != 0
    }

    pub fn has_virtualization_entitlement(&self) -> bool {
        matches!(
            self.entitlements.get(DARWIN_VM_HELPER_ENTITLEMENT),
            Some(EntitlementValue::Bool(true))
        )
    }

    pub fn has_forbidden_networking_entitlement(&self) -> bool {
        matches!(
            self.entitlements
                .get(DARWIN_VM_FORBIDDEN_NETWORK_ENTITLEMENT),
            Some(EntitlementValue::Bool(true))
        )
    }
}

/// Bound regular-file identity measured from an open non-symlink descriptor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoundHelperFileIdentity {
    pub path: PathBuf,
    pub regular_file: bool,
    pub symlink: bool,
    pub single_link: bool,
    pub protected_ancestry: bool,
    pub size_bytes: u64,
    pub sha256: String,
    pub dev: u64,
    pub ino: u64,
}

/// Live running helper incarnation bound to the verified on-disk executable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunningHelperIncarnation {
    pub pid: u32,
    pub start_time_secs: u64,
    pub file_identity: BoundHelperFileIdentity,
    pub cdhash_hex: String,
    pub signature: StaticCodeSignatureInfo,
}

/// Helper identity predicate usable ONLY for an active invocation backed by a
/// verified single-use qualification permit (`plan-v6.md` §2).
///
/// Accepts valid local `SecCodeSignatureFlags::adhoc` (with no Team ID) OR a
/// verified Developer ID signature strictly as specified by the permit.
#[derive(Clone, Debug)]
pub struct QualificationHelperIdentity {
    expected_sha256: String,
    expected_cdhash_hex: String,
    signing_mode: HelperSigningMode,
    expected_team_id: Option<String>,
    expected_designated_requirement: Option<String>,
}

impl QualificationHelperIdentity {
    pub fn from_verified_permit(
        permit: &VerifiedQualificationPermit,
        expected_team_id: Option<String>,
        expected_designated_requirement: Option<String>,
    ) -> Result<Self> {
        let tuple = &permit.permit().artifact_tuple;
        if tuple.helper_signing_mode == HelperSigningMode::AdHoc {
            ensure!(
                expected_team_id.is_none(),
                "ad-hoc qualification predicate must not bind a Developer ID team_id"
            );
        }
        Ok(Self {
            expected_sha256: tuple.helper_sha256.clone(),
            expected_cdhash_hex: tuple.helper_cdhash_hex.clone(),
            signing_mode: tuple.helper_signing_mode,
            expected_team_id,
            expected_designated_requirement,
        })
    }

    pub fn verify_on_disk(
        &self,
        file: &BoundHelperFileIdentity,
        signature: &StaticCodeSignatureInfo,
    ) -> Result<()> {
        verify_common_helper_file_and_entitlements(
            file,
            signature,
            &self.expected_sha256,
            &self.expected_cdhash_hex,
        )?;
        match self.signing_mode {
            HelperSigningMode::AdHoc => {
                ensure!(
                    signature.is_adhoc(),
                    "qualification permit requires SecCodeSignatureFlags::adhoc signature"
                );
                ensure!(
                    signature.team_id.is_none(),
                    "ad-hoc helper signature must not report a Developer ID Team ID"
                );
            }
            HelperSigningMode::DeveloperId => {
                verify_developer_id_signature(
                    signature,
                    self.expected_team_id.as_deref(),
                    self.expected_designated_requirement.as_deref(),
                )?;
            }
        }
        Ok(())
    }

    pub fn verify_running(
        &self,
        on_disk: &BoundHelperFileIdentity,
        running: &RunningHelperIncarnation,
    ) -> Result<()> {
        verify_common_running_binding(on_disk, running, &self.expected_cdhash_hex)?;
        self.verify_on_disk(&running.file_identity, &running.signature)
    }
}

/// Mandatory helper identity predicate for production admission (`plan-v6.md` §2).
///
/// Requires pinned Developer ID Team ID, pinned designated requirement, and
/// Hardened Runtime on BOTH disk and the running process, and explicitly rejects
/// `SecCodeSignatureFlags::adhoc` and any qualification-only identity.
#[derive(Clone, Debug)]
pub struct ProductionHelperIdentity {
    expected_sha256: String,
    expected_cdhash_hex: String,
    pinned_team_id: String,
    pinned_designated_requirement: String,
}

impl ProductionHelperIdentity {
    pub fn from_verified_policy(policy: &VerifiedProductionPolicy) -> Result<Self> {
        let p = policy.policy();
        validate_sha256_hex(&p.helper_sha256, "policy.helper_sha256")?;
        validate_cdhash_hex(&p.helper_cdhash_hex, "policy.helper_cdhash_hex")?;
        validate_non_empty_token(&p.helper_team_id, "policy.helper_team_id")?;
        validate_non_empty_token(
            &p.helper_designated_requirement,
            "policy.helper_designated_requirement",
        )?;
        Ok(Self {
            expected_sha256: p.helper_sha256.clone(),
            expected_cdhash_hex: p.helper_cdhash_hex.clone(),
            pinned_team_id: p.helper_team_id.clone(),
            pinned_designated_requirement: p.helper_designated_requirement.clone(),
        })
    }

    pub fn verify_on_disk(
        &self,
        file: &BoundHelperFileIdentity,
        signature: &StaticCodeSignatureInfo,
    ) -> Result<()> {
        ensure!(
            !signature.is_adhoc(),
            "production helper admission refuses SecCodeSignatureFlags::adhoc signatures"
        );
        verify_common_helper_file_and_entitlements(
            file,
            signature,
            &self.expected_sha256,
            &self.expected_cdhash_hex,
        )?;
        verify_developer_id_signature(
            signature,
            Some(&self.pinned_team_id),
            Some(&self.pinned_designated_requirement),
        )
    }

    pub fn verify_running(
        &self,
        on_disk: &BoundHelperFileIdentity,
        running: &RunningHelperIncarnation,
    ) -> Result<()> {
        verify_common_running_binding(on_disk, running, &self.expected_cdhash_hex)?;
        self.verify_on_disk(&running.file_identity, &running.signature)
    }
}

fn verify_common_helper_file_and_entitlements(
    file: &BoundHelperFileIdentity,
    signature: &StaticCodeSignatureInfo,
    expected_sha256: &str,
    expected_cdhash_hex: &str,
) -> Result<()> {
    ensure!(
        !file.symlink && file.regular_file,
        "helper executable must be a regular non-symlink file"
    );
    ensure!(
        file.single_link,
        "helper executable must have a single hard link"
    );
    ensure!(
        file.protected_ancestry,
        "helper executable and install root ancestors failed protected ownership/permission checks"
    );
    ensure!(file.size_bytes > 0, "helper executable must be non-empty");
    ensure!(
        file.sha256 == expected_sha256,
        "helper post-signing SHA-256 mismatch (possible artifact substitution)"
    );
    ensure!(
        signature.valid,
        "helper code signature is invalid: {}",
        signature.error.as_deref().unwrap_or("unspecified failure")
    );
    ensure!(
        signature.has_virtualization_entitlement(),
        "helper lacks effective entitlement {DARWIN_VM_HELPER_ENTITLEMENT}=true"
    );
    ensure!(
        !signature.has_forbidden_networking_entitlement(),
        "helper carries restricted entitlement {DARWIN_VM_FORBIDDEN_NETWORK_ENTITLEMENT}"
    );
    let cdhash = signature
        .cdhash_hex
        .as_deref()
        .context("helper signature did not report a CDHash")?;
    ensure!(
        cdhash == expected_cdhash_hex,
        "helper CDHash mismatch against pinned manifest/policy"
    );
    Ok(())
}

fn verify_developer_id_signature(
    signature: &StaticCodeSignatureInfo,
    pinned_team_id: Option<&str>,
    pinned_designated_requirement: Option<&str>,
) -> Result<()> {
    ensure!(
        !signature.is_adhoc(),
        "Developer ID verification explicitly rejects SecCodeSignatureFlags::adhoc"
    );
    ensure!(
        signature.has_hardened_runtime(),
        "Developer ID helper must enable Hardened Runtime (SecCodeSignatureFlags::runtime)"
    );
    let team_id = signature
        .team_id
        .as_deref()
        .context("Developer ID helper signature lacks a Team ID")?;
    validate_non_empty_token(team_id, "signature.team_id")?;
    if let Some(expected_team) = pinned_team_id {
        ensure!(
            team_id == expected_team,
            "helper Team ID '{team_id}' does not match pinned '{expected_team}'"
        );
    }
    let req = signature
        .designated_requirement
        .as_deref()
        .context("Developer ID helper signature lacks a designated requirement")?;
    if let Some(expected_req) = pinned_designated_requirement {
        ensure!(
            req == expected_req,
            "helper designated requirement does not match pinned requirement"
        );
    }
    Ok(())
}

fn verify_common_running_binding(
    on_disk: &BoundHelperFileIdentity,
    running: &RunningHelperIncarnation,
    expected_cdhash_hex: &str,
) -> Result<()> {
    ensure!(running.pid > 0, "running helper PID must be non-zero");
    ensure!(
        running.start_time_secs > 0,
        "running helper start_time_secs must be non-zero"
    );
    ensure!(
        running.cdhash_hex == expected_cdhash_hex,
        "running helper process CDHash does not match pinned CDHash"
    );
    ensure!(
        running.file_identity.dev == on_disk.dev
            && running.file_identity.ino == on_disk.ino
            && running.file_identity.sha256 == on_disk.sha256,
        "running helper executable identity diverged from verified on-disk executable"
    );
    Ok(())
}

/// Network attachment profile allowed for the VM device graph.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VmNetworkProfile {
    /// Offline mode: zero NICs and no credential disk.
    None,
    /// Controlled online mode: Apple `VZNATNetworkDeviceAttachment` only.
    AppleNat,
}

/// Candidate VM device graph validated before helper invocation (`plan-v6.md` §2 & §3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmDeviceGraphSpec {
    pub host_arch: DarwinArch,
    pub guest_arch: DarwinArch,
    pub rootfs_read_only: bool,
    pub rootfs_bytes: u64,
    pub has_scratch_disk: bool,
    pub has_credential_disk: bool,
    pub vsock_devices: u32,
    pub entropy_devices: u32,
    pub directory_sharing_devices: u32,
    pub shared_clipboard: bool,
    pub usb_devices: u32,
    pub interactive_consoles: u32,
    pub forwarded_agents: u32,
    pub host_socket_mounts: u32,
    pub network_profile: VmNetworkProfile,
}

/// Verifies the candidate VM device graph strictly excludes forbidden host sharing.
pub fn validate_device_graph(spec: &VmDeviceGraphSpec) -> Result<()> {
    ensure!(
        spec.host_arch == spec.guest_arch,
        "native architecture parity required (host={}, guest={})",
        spec.host_arch.as_str(),
        spec.guest_arch.as_str()
    );
    ensure!(
        spec.rootfs_read_only,
        "guest rootfs must be attached read-only"
    );
    ensure!(
        spec.rootfs_bytes > 0 && spec.rootfs_bytes < DARWIN_VM_MAX_ROOTFS_BYTES,
        "guest rootfs bytes {} must be strictly in (0, 5 GiB)",
        spec.rootfs_bytes
    );
    ensure!(
        spec.vsock_devices == 1,
        "device graph must expose exactly one virtio-vsock device"
    );
    ensure!(
        spec.entropy_devices == 1,
        "device graph must expose exactly one virtio-entropy device"
    );
    ensure!(
        spec.directory_sharing_devices == 0,
        "VirtioFS and directory sharing devices are strictly forbidden"
    );
    ensure!(
        !spec.shared_clipboard,
        "shared clipboard is strictly forbidden"
    );
    ensure!(
        spec.usb_devices == 0,
        "USB passthrough is strictly forbidden"
    );
    ensure!(
        spec.interactive_consoles == 0,
        "interactive consoles are strictly forbidden"
    );
    ensure!(
        spec.forwarded_agents == 0,
        "forwarded SSH/GPG agents are strictly forbidden"
    );
    ensure!(
        spec.host_socket_mounts == 0,
        "host socket mounts are strictly forbidden"
    );
    if spec.network_profile == VmNetworkProfile::None {
        ensure!(
            !spec.has_credential_disk,
            "offline mode must attach zero NICs and zero CAM credential disk"
        );
    }
    Ok(())
}

/// Hardware hypervisor availability reported by `kern.hv_support`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostVirtualizationSupport {
    Supported,
    Unsupported,
    Unknown(String),
}

/// Whether the process runs natively or under Rosetta translation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostExecutionTranslation {
    Native,
    TranslatedRosetta,
    Unknown(String),
}

/// Protection state of `/Library/Application Support/MARS/VM`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InstallRootState {
    PresentProtected,
    Absent,
    Untrusted(String),
    Unknown(String),
}

/// Offline inspection status of an installed generation manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OfflineManifestState {
    Absent,
    VerifiedCleanMatch,
    VerifiedParityMismatch(String),
    Invalid(String),
    Unknown(String),
}

/// Offline inspection status of the detached production release policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OfflineProductionPolicyState {
    AbsentDenied,
    InstalledValid { generation: u64 },
    InvalidDenied(String),
    Unknown(String),
}

/// Pure, injectable snapshot consumed by offline preflight and `mars doctor`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostPreflightSnapshot {
    pub arch: String,
    pub macos_build: Option<String>,
    pub translation: HostExecutionTranslation,
    pub hv_support: HostVirtualizationSupport,
    pub install_root: InstallRootState,
    pub manifest: OfflineManifestState,
    pub helper_signature: Option<StaticCodeSignatureInfo>,
    pub production_policy: OfflineProductionPolicyState,
}

/// Evaluates an injectable offline host snapshot into the bounded, sanitized
/// `storage.observations.macos_route.embedded_vm` observation (`plan-v6.md` §2).
///
/// Performs zero I/O, zero subprocesses, zero network calls, and never mutates state.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn evaluate_offline_observation(
    snapshot: &HostPreflightSnapshot,
) -> EmbeddedVmObservation {
    let arch = sanitize_bounded(&snapshot.arch);
    let translation = match &snapshot.translation {
        HostExecutionTranslation::Native => "native",
        HostExecutionTranslation::TranslatedRosetta => "rosetta_translated",
        HostExecutionTranslation::Unknown(_) => "unknown",
    };
    let hv_support = match &snapshot.hv_support {
        HostVirtualizationSupport::Supported => "supported",
        HostVirtualizationSupport::Unsupported => "unsupported",
        HostVirtualizationSupport::Unknown(_) => "unknown",
    };
    let install_root = match &snapshot.install_root {
        InstallRootState::PresentProtected => "present_protected",
        InstallRootState::Absent => "absent",
        InstallRootState::Untrusted(_) => "untrusted",
        InstallRootState::Unknown(_) => "unknown",
    };
    let helper_identity = match &snapshot.helper_signature {
        None => match &snapshot.install_root {
            InstallRootState::Absent => "absent",
            _ => "unknown",
        },
        Some(sig) if !sig.valid => "invalid",
        Some(sig)
            if !sig.has_virtualization_entitlement()
                || sig.has_forbidden_networking_entitlement() =>
        {
            "invalid"
        }
        Some(sig) if sig.is_adhoc() => "adhoc_only",
        Some(sig) if sig.has_hardened_runtime() && sig.team_id.is_some() => "production_valid",
        Some(_) => "invalid",
    };
    let production_policy = match &snapshot.production_policy {
        OfflineProductionPolicyState::AbsentDenied => "absent_denied",
        OfflineProductionPolicyState::InstalledValid { .. } => "installed_valid",
        OfflineProductionPolicyState::InvalidDenied(_) => "invalid_denied",
        OfflineProductionPolicyState::Unknown(_) => "unknown",
    };
    let source_parity = match &snapshot.manifest {
        OfflineManifestState::VerifiedCleanMatch => "matched_clean",
        OfflineManifestState::VerifiedParityMismatch(_) => "mismatch",
        OfflineManifestState::Invalid(_) => "invalid",
        OfflineManifestState::Absent | OfflineManifestState::Unknown(_) => "unknown",
    };

    let (route_state, detail) = classify_route_state(snapshot, helper_identity);

    EmbeddedVmObservation {
        route_state,
        native_arch: arch,
        translation,
        hv_support,
        install_root,
        helper_identity,
        production_policy,
        source_parity,
        detail: sanitize_bounded(&detail),
    }
}

#[cfg(any(target_os = "macos", test))]
fn classify_route_state(
    snapshot: &HostPreflightSnapshot,
    helper_identity: &str,
) -> (&'static str, String) {
    if DarwinArch::from_arch_str(&snapshot.arch).is_err() {
        return (
            "unavailable",
            format!("unsupported host architecture '{}'", snapshot.arch),
        );
    }
    match &snapshot.translation {
        HostExecutionTranslation::TranslatedRosetta => {
            return (
                "unavailable",
                "Rosetta translation detected; native execution is required".to_owned(),
            );
        }
        HostExecutionTranslation::Unknown(reason) => {
            return (
                "unknown",
                format!("execution translation state unknown ({reason})"),
            );
        }
        HostExecutionTranslation::Native => {}
    }
    match &snapshot.hv_support {
        HostVirtualizationSupport::Unsupported => {
            return (
                "unavailable",
                "kern.hv_support=0; hardware virtualization is unavailable on this host".to_owned(),
            );
        }
        HostVirtualizationSupport::Unknown(reason) => {
            return ("unknown", format!("kern.hv_support unavailable ({reason})"));
        }
        HostVirtualizationSupport::Supported => {}
    }
    match &snapshot.install_root {
        InstallRootState::Absent => {
            return (
                "not_provisioned",
                format!(
                    "embedded VM root {} is not provisioned; explicit mars vm setup and detached production policy are required",
                    DARWIN_VM_INSTALL_ROOT
                ),
            );
        }
        InstallRootState::Untrusted(reason) => {
            return (
                "refused",
                format!("embedded VM install root failed protection checks: {reason}"),
            );
        }
        InstallRootState::Unknown(reason) => {
            return (
                "unknown",
                format!("embedded VM install root unreadable: {reason}"),
            );
        }
        InstallRootState::PresentProtected => {}
    }
    if helper_identity == "adhoc_only" {
        return (
            "policy_denied",
            "helper has ad-hoc signature only; production requires Developer ID, Hardened Runtime, and detached production policy".to_owned(),
        );
    }
    if helper_identity == "invalid" {
        return (
            "refused",
            "helper static signature or virtualization entitlement failed offline verification"
                .to_owned(),
        );
    }
    match &snapshot.manifest {
        OfflineManifestState::VerifiedParityMismatch(reason) => {
            return ("refused", format!("clean-source parity mismatch: {reason}"));
        }
        OfflineManifestState::Invalid(reason) => {
            return (
                "refused",
                format!("installed VM manifest invalid: {reason}"),
            );
        }
        OfflineManifestState::Absent | OfflineManifestState::Unknown(_) => {
            return (
                "policy_denied",
                "no verified embedded VM generation manifest installed; offline inspection only"
                    .to_owned(),
            );
        }
        OfflineManifestState::VerifiedCleanMatch => {}
    }
    match &snapshot.production_policy {
        OfflineProductionPolicyState::AbsentDenied => (
            "policy_denied",
            "offline prerequisites observed; no detached production policy installed (deny-by-default; VM not booted or qualified)"
                .to_owned(),
        ),
        OfflineProductionPolicyState::InvalidDenied(reason) => (
            "policy_denied",
            format!("installed production policy rejected offline: {reason}"),
        ),
        OfflineProductionPolicyState::Unknown(reason) => (
            "unknown",
            format!("detached production policy unreadable: {reason}"),
        ),
        OfflineProductionPolicyState::InstalledValid { generation } => (
            "offline_verified_unbooted",
            format!(
                "offline static verification passed for policy generation {generation}; doctor never boots or qualifies the VM"
            ),
        ),
    }
}

/// Strictly read-only, bounded, in-process inspection of an install root.
///
/// Creates zero files/directories, launches zero subprocesses/helpers, opens no
/// disks, boots no VM, and performs zero network or trust-server lookups.
pub fn inspect_install_root_offline(
    install_root: &Path,
    host_identity: &ExecutableBuildIdentity,
    trusted_keys: &[TrustedEd25519Key],
    require_root_owned: bool,
    inspect_helper_sig: impl FnOnce(&Path) -> Option<StaticCodeSignatureInfo>,
) -> (
    InstallRootState,
    OfflineManifestState,
    Option<StaticCodeSignatureInfo>,
    OfflineProductionPolicyState,
) {
    let root_state = match fs::symlink_metadata(install_root) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return (
                InstallRootState::Absent,
                OfflineManifestState::Absent,
                None,
                OfflineProductionPolicyState::AbsentDenied,
            );
        }
        Err(err) => {
            return (
                InstallRootState::Unknown(err.to_string()),
                OfflineManifestState::Unknown("install root unavailable".to_owned()),
                None,
                OfflineProductionPolicyState::Unknown("install root unavailable".to_owned()),
            );
        }
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return (
                    InstallRootState::Untrusted("install root is not a real directory".to_owned()),
                    OfflineManifestState::Invalid("install root untrusted".to_owned()),
                    None,
                    OfflineProductionPolicyState::InvalidDenied(
                        "install root untrusted".to_owned(),
                    ),
                );
            }
            if !is_protected_metadata(&meta, require_root_owned) {
                return (
                    InstallRootState::Untrusted(
                        "install root ownership or permissions are unsafe".to_owned(),
                    ),
                    OfflineManifestState::Invalid("install root untrusted".to_owned()),
                    None,
                    OfflineProductionPolicyState::InvalidDenied(
                        "install root untrusted".to_owned(),
                    ),
                );
            }
            InstallRootState::PresentProtected
        }
    };

    let policy_state = inspect_policy_file_offline(&install_root.join("policy.json"), trusted_keys);
    let selector_path = install_root.join("current-generation");
    let selector = match read_bounded_regular_file(&selector_path, MAX_SELECTOR_BYTES) {
        Ok(Some(bytes)) => match String::from_utf8(bytes) {
            Ok(text) => text.trim().to_owned(),
            Err(_) => {
                return (
                    root_state,
                    OfflineManifestState::Invalid("generation selector is not UTF-8".to_owned()),
                    None,
                    policy_state,
                );
            }
        },
        Ok(None) => {
            return (root_state, OfflineManifestState::Absent, None, policy_state);
        }
        Err(err) => {
            return (
                root_state,
                OfflineManifestState::Invalid(err.to_string()),
                None,
                policy_state,
            );
        }
    };

    let gen_dir = match generation_directory(install_root, &selector) {
        Ok(dir) => dir,
        Err(err) => {
            return (
                root_state,
                OfflineManifestState::Invalid(err.to_string()),
                None,
                policy_state,
            );
        }
    };
    let manifest_path = gen_dir.join("darwin-vm-manifest.json");
    let manifest_bytes = match read_bounded_regular_file(&manifest_path, MAX_OFFLINE_JSON_BYTES) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => {
            return (root_state, OfflineManifestState::Absent, None, policy_state);
        }
        Err(err) => {
            return (
                root_state,
                OfflineManifestState::Invalid(err.to_string()),
                None,
                policy_state,
            );
        }
    };

    let signed_manifest: SignedDarwinVmReleaseManifestV1 =
        match serde_json::from_slice(&manifest_bytes) {
            Ok(parsed) => parsed,
            Err(err) => {
                return (
                    root_state,
                    OfflineManifestState::Invalid(format!("manifest parse failed: {err}")),
                    None,
                    policy_state,
                );
            }
        };

    let (manifest_state, helper_rel) = match signed_manifest.verify(trusted_keys) {
        Ok(verified) => {
            let rel = verified.manifest().helper.relative_path.clone();
            if verified.manifest_sha256() != selector {
                (
                    OfflineManifestState::Invalid(
                        "generation selector does not match verified manifest SHA-256".to_owned(),
                    ),
                    Some(rel),
                )
            } else if let Err(err) = verified.verify_source_parity(host_identity, None) {
                (
                    OfflineManifestState::VerifiedParityMismatch(err.to_string()),
                    Some(rel),
                )
            } else {
                (OfflineManifestState::VerifiedCleanMatch, Some(rel))
            }
        }
        Err(err) => {
            let rel = signed_manifest
                .manifest
                .validate()
                .ok()
                .map(|()| signed_manifest.manifest.helper.relative_path.clone());
            // When no local trust material is pinned yet, treat signature verification failure
            // distinctly from structural invalidity while staying strictly fail-closed.
            let msg = if trusted_keys.is_empty() {
                format!("no local manifest trust root configured ({err})")
            } else {
                err.to_string()
            };
            let state = if trusted_keys.is_empty() {
                OfflineManifestState::Unknown(msg)
            } else {
                OfflineManifestState::Invalid(msg)
            };
            (state, rel)
        }
    };

    let helper_sig = helper_rel.and_then(|rel| {
        let helper_path = gen_dir.join(rel);
        inspect_helper_sig(&helper_path)
    });

    (root_state, manifest_state, helper_sig, policy_state)
}

fn inspect_policy_file_offline(
    policy_path: &Path,
    trusted_keys: &[TrustedEd25519Key],
) -> OfflineProductionPolicyState {
    match read_bounded_regular_file(policy_path, MAX_OFFLINE_JSON_BYTES) {
        Ok(None) => OfflineProductionPolicyState::AbsentDenied,
        Err(err) => OfflineProductionPolicyState::InvalidDenied(err.to_string()),
        Ok(Some(bytes)) => {
            match serde_json::from_slice::<SignedProductionReleasePolicyV1>(&bytes) {
                Err(err) => OfflineProductionPolicyState::InvalidDenied(format!(
                    "policy parse failed: {err}"
                )),
                Ok(signed) => match verify_detached_policy_signature(&signed, trusted_keys) {
                    Ok(_) => OfflineProductionPolicyState::InstalledValid {
                        generation: signed.policy.generation,
                    },
                    Err(err) => OfflineProductionPolicyState::InvalidDenied(err.to_string()),
                },
            }
        }
    }
}

fn read_bounded_regular_file(path: &Path, max_bytes: u64) -> Result<Option<Vec<u8>>> {
    let lmeta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err).with_context(|| format!("lstat {}", path.display())),
    };
    ensure!(
        !lmeta.file_type().is_symlink() && lmeta.file_type().is_file(),
        "{} must be a regular non-symlink file",
        path.display()
    );
    ensure!(
        lmeta.len() <= max_bytes,
        "{} exceeds maximum offline read size of {max_bytes} bytes",
        path.display()
    );
    let file = open_read_no_follow(path)?;
    let fmeta = file.metadata()?;
    ensure!(
        fmeta.file_type().is_file(),
        "{} descriptor is not a regular file",
        path.display()
    );
    let mut out = Vec::with_capacity(usize::try_from(fmeta.len()).unwrap_or(0));
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut out)
        .with_context(|| format!("read {}", path.display()))?;
    ensure!(
        u64::try_from(out.len()).unwrap_or(u64::MAX) <= max_bytes,
        "{} grew past offline read cap of {max_bytes} bytes",
        path.display()
    );
    Ok(Some(out))
}

#[cfg(unix)]
fn open_read_no_follow(path: &Path) -> Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .with_context(|| format!("open {} without following symlinks", path.display()))
}

#[cfg(not(unix))]
fn open_read_no_follow(path: &Path) -> Result<File> {
    File::open(path).with_context(|| format!("open {}", path.display()))
}

#[cfg(unix)]
fn is_protected_metadata(meta: &fs::Metadata, require_root_owned: bool) -> bool {
    use std::os::unix::fs::MetadataExt;
    let owner_ok = !require_root_owned || meta.uid() == 0;
    owner_ok && (meta.mode() & 0o022) == 0
}

#[cfg(not(unix))]
fn is_protected_metadata(_meta: &fs::Metadata, _require_root_owned: bool) -> bool {
    true
}

#[cfg(any(target_os = "macos", test))]
fn sanitize_bounded(value: &str) -> String {
    let mut out = String::new();
    for ch in value.chars().take(MAX_OBSERVATION_DETAIL_CHARS) {
        match ch {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{2028}' => out.push_str("\\u{2028}"),
            '\u{2029}' => out.push_str("\\u{2029}"),
            c if c.is_control() => out.push_str(&format!("\\u{{{:x}}}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Native macOS offline collector used by `src/doctor/macos.rs`.
///
/// Runs strictly in-process: queries `sysctlbyname` and static `Security.framework`
/// code signatures with zero subprocesses, zero network calls, zero disk writes,
/// and zero VM boot.
#[cfg(target_os = "macos")]
pub(crate) fn collect_offline_observation_native() -> EmbeddedVmObservation {
    let host_identity = ExecutableBuildIdentity::compiled();
    let (install_root, manifest, helper_signature, production_policy) =
        inspect_install_root_offline(
            Path::new(DARWIN_VM_INSTALL_ROOT),
            &host_identity,
            &[],
            true,
            |helper_path| {
                Some(macos_native::inspect_static_code_signature_offline(
                    helper_path,
                ))
            },
        );
    let snapshot = HostPreflightSnapshot {
        arch: std::env::consts::ARCH.to_owned(),
        macos_build: macos_native::read_macos_build(),
        translation: macos_native::probe_translation(),
        hv_support: macos_native::probe_hv_support(),
        install_root,
        manifest,
        helper_signature,
        production_policy,
    };
    evaluate_offline_observation(&snapshot)
}

/// Validates a manifest file path and builds a non-boot preflight summary.
/// Useful for tooling and tests checking helper + manifest compatibility.
pub fn check_manifest_host_compatibility(
    manifest: &DarwinVmReleaseManifestV1,
    host_arch: DarwinArch,
    host_identity: &ExecutableBuildIdentity,
) -> Result<()> {
    manifest.validate()?;
    ensure!(
        manifest.architecture == host_arch,
        "manifest architecture '{}' does not match host '{}'",
        manifest.architecture.as_str(),
        host_arch.as_str()
    );
    ensure!(
        host_identity.source_state == SourceState::Clean,
        "host build identity must be clean, got {:?}",
        host_identity.source_state
    );
    ensure!(
        host_identity.source_revision.as_deref() == Some(manifest.source_revision.as_str())
            && host_identity.package_version == manifest.package_version,
        "host build identity does not match manifest revision/version"
    );
    Ok(())
}

#[cfg(target_os = "macos")]
mod macos_native {
    use super::{
        EntitlementValue, HostExecutionTranslation, HostVirtualizationSupport,
        StaticCodeSignatureInfo,
    };
    use crate::darwin_vm::{
        hex_encode, DARWIN_VM_FORBIDDEN_NETWORK_ENTITLEMENT, DARWIN_VM_HELPER_ENTITLEMENT,
    };
    use std::collections::BTreeMap;
    use std::ffi::{c_char, c_int, c_void, CString};
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;
    use std::ptr;

    const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
    const K_CF_NUMBER_SINT64_TYPE: isize = 4;
    const K_SEC_CS_DEFAULT_FLAGS: u32 = 0;
    const K_SEC_CS_SIGNING_INFORMATION: u32 = 1 << 1;
    const K_SEC_CS_REQUIREMENT_INFORMATION: u32 = 1 << 2;
    const ERR_SEC_SUCCESS: i32 = 0;

    #[link(name = "CoreFoundation", kind = "framework")]
    extern "C" {
        fn CFRelease(cf: *const c_void);
        fn CFURLCreateFromFileSystemRepresentation(
            allocator: *const c_void,
            buffer: *const u8,
            buf_len: isize,
            is_directory: u8,
        ) -> *const c_void;
        fn CFDictionaryGetValue(the_dict: *const c_void, key: *const c_void) -> *const c_void;
        fn CFGetTypeID(cf: *const c_void) -> usize;
        fn CFStringGetTypeID() -> usize;
        fn CFBooleanGetTypeID() -> usize;
        fn CFBooleanGetValue(boolean: *const c_void) -> u8;
        fn CFNumberGetTypeID() -> usize;
        fn CFNumberGetValue(number: *const c_void, the_type: isize, value_ptr: *mut c_void) -> u8;
        fn CFDataGetTypeID() -> usize;
        fn CFDataGetLength(the_data: *const c_void) -> isize;
        fn CFDataGetBytePtr(the_data: *const c_void) -> *const u8;
        fn CFStringCreateWithBytes(
            alloc: *const c_void,
            bytes: *const u8,
            num_bytes: isize,
            encoding: u32,
            is_external_representation: u8,
        ) -> *const c_void;
        fn CFStringGetLength(the_string: *const c_void) -> isize;
        fn CFStringGetMaximumSizeForEncoding(length: isize, encoding: u32) -> isize;
        fn CFStringGetCString(
            the_string: *const c_void,
            buffer: *mut c_char,
            buffer_size: isize,
            encoding: u32,
        ) -> u8;
    }

    #[link(name = "Security", kind = "framework")]
    extern "C" {
        static kSecCodeInfoFlags: *const c_void;
        static kSecCodeInfoTeamIdentifier: *const c_void;
        static kSecCodeInfoUnique: *const c_void;
        static kSecCodeInfoEntitlementsDict: *const c_void;
        static kSecCodeInfoDesignatedRequirement: *const c_void;

        fn SecStaticCodeCreateWithPath(
            path: *const c_void,
            flags: u32,
            static_code: *mut *const c_void,
        ) -> i32;
        fn SecStaticCodeCheckValidity(
            static_code: *const c_void,
            flags: u32,
            requirement: *const c_void,
        ) -> i32;
        fn SecCodeCopySigningInformation(
            code: *const c_void,
            flags: u32,
            information: *mut *const c_void,
        ) -> i32;
        fn SecRequirementCopyString(
            requirement: *const c_void,
            flags: u32,
            text: *mut *const c_void,
        ) -> i32;
    }

    struct CfOwned(*const c_void);

    impl CfOwned {
        fn new(ptr: *const c_void) -> Option<Self> {
            if ptr.is_null() {
                None
            } else {
                Some(Self(ptr))
            }
        }

        fn as_ptr(&self) -> *const c_void {
            self.0
        }
    }

    impl Drop for CfOwned {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` is an owned CoreFoundation/Security reference.
                unsafe { CFRelease(self.0) };
            }
        }
    }

    fn sysctl_i32(name: &str) -> std::io::Result<i32> {
        let c_name = CString::new(name)
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in sysctl"))?;
        let mut value: c_int = 0;
        let mut size = std::mem::size_of::<c_int>();
        // SAFETY: `c_name` is NUL-terminated and `value`/`size` match a writable `c_int`.
        let rc = unsafe {
            libc::sysctlbyname(
                c_name.as_ptr(),
                (&mut value as *mut c_int).cast::<c_void>(),
                &mut size,
                ptr::null_mut(),
                0,
            )
        };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(value)
    }

    pub(super) fn read_macos_build() -> Option<String> {
        let c_name = CString::new("kern.osversion").ok()?;
        let mut buf = [0u8; 64];
        let mut size = buf.len();
        // SAFETY: `buf` is a fixed writable byte array of length `size`.
        let rc = unsafe {
            libc::sysctlbyname(
                c_name.as_ptr(),
                buf.as_mut_ptr().cast::<c_void>(),
                &mut size,
                ptr::null_mut(),
                0,
            )
        };
        if rc != 0 || size == 0 {
            return None;
        }
        let end = buf[..size.min(buf.len())]
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(size.min(buf.len()));
        String::from_utf8(buf[..end].to_vec()).ok()
    }

    pub(super) fn probe_hv_support() -> HostVirtualizationSupport {
        match sysctl_i32("kern.hv_support") {
            Ok(1) => HostVirtualizationSupport::Supported,
            Ok(0) => HostVirtualizationSupport::Unsupported,
            Ok(other) => {
                HostVirtualizationSupport::Unknown(format!("unexpected kern.hv_support={other}"))
            }
            Err(err) => HostVirtualizationSupport::Unknown(err.to_string()),
        }
    }

    pub(super) fn probe_translation() -> HostExecutionTranslation {
        match sysctl_i32("sysctl.proc_translated") {
            Ok(0) => HostExecutionTranslation::Native,
            Ok(1) => HostExecutionTranslation::TranslatedRosetta,
            Ok(other) => HostExecutionTranslation::Unknown(format!(
                "unexpected sysctl.proc_translated={other}"
            )),
            Err(err) if err.raw_os_error() == Some(libc::ENOENT) => {
                HostExecutionTranslation::Native
            }
            Err(err) => HostExecutionTranslation::Unknown(err.to_string()),
        }
    }

    unsafe fn cf_string_to_rust(cf_str: *const c_void) -> Option<String> {
        if cf_str.is_null() {
            return None;
        }
        // SAFETY: Caller passes a valid non-null CFTypeRef.
        if unsafe { CFGetTypeID(cf_str) != CFStringGetTypeID() } {
            return None;
        }
        // SAFETY: Confirmed CFStringRef.
        let len = unsafe { CFStringGetLength(cf_str) };
        let max_bytes =
            unsafe { CFStringGetMaximumSizeForEncoding(len, K_CF_STRING_ENCODING_UTF8) };
        if max_bytes < 0 {
            return None;
        }
        let cap = usize::try_from(max_bytes).ok()?.checked_add(1)?;
        let mut buf = vec![0u8; cap];
        // SAFETY: `buf` has length `cap` >= required UTF-8 bytes + NUL.
        let ok = unsafe {
            CFStringGetCString(
                cf_str,
                buf.as_mut_ptr().cast::<c_char>(),
                isize::try_from(cap).ok()?,
                K_CF_STRING_ENCODING_UTF8,
            )
        };
        if ok == 0 {
            return None;
        }
        let nul = buf.iter().position(|&b| b == 0)?;
        String::from_utf8(buf[..nul].to_vec()).ok()
    }

    unsafe fn cf_data_to_hex(cf_data: *const c_void) -> Option<String> {
        if cf_data.is_null() {
            return None;
        }
        // SAFETY: Caller passes a valid non-null CFTypeRef.
        if unsafe { CFGetTypeID(cf_data) != CFDataGetTypeID() } {
            return None;
        }
        let len = unsafe { CFDataGetLength(cf_data) };
        if len <= 0 || len > 128 {
            return None;
        }
        let ptr = unsafe { CFDataGetBytePtr(cf_data) };
        if ptr.is_null() {
            return None;
        }
        // SAFETY: `ptr` points to `len` readable bytes owned by `cf_data`.
        let slice = unsafe { std::slice::from_raw_parts(ptr, len as usize) };
        Some(hex_encode(slice))
    }

    unsafe fn cf_number_to_u32(cf_num: *const c_void) -> Option<u32> {
        if cf_num.is_null() {
            return None;
        }
        if unsafe { CFGetTypeID(cf_num) != CFNumberGetTypeID() } {
            return None;
        }
        let mut raw: i64 = 0;
        let ok = unsafe {
            CFNumberGetValue(
                cf_num,
                K_CF_NUMBER_SINT64_TYPE,
                (&mut raw as *mut i64).cast::<c_void>(),
            )
        };
        if ok == 0 {
            return None;
        }
        u32::try_from(raw).ok()
    }

    unsafe fn lookup_entitlement(dict: *const c_void, key: &str) -> Option<EntitlementValue> {
        if dict.is_null() {
            return None;
        }
        let key_bytes = key.as_bytes();
        let cf_key = CfOwned::new(unsafe {
            CFStringCreateWithBytes(
                ptr::null(),
                key_bytes.as_ptr(),
                isize::try_from(key_bytes.len()).ok()?,
                K_CF_STRING_ENCODING_UTF8,
                0,
            )
        })?;
        let val = unsafe { CFDictionaryGetValue(dict, cf_key.as_ptr()) };
        if val.is_null() {
            return None;
        }
        let ty = unsafe { CFGetTypeID(val) };
        if ty == unsafe { CFBooleanGetTypeID() } {
            let b = unsafe { CFBooleanGetValue(val) != 0 };
            Some(EntitlementValue::Bool(b))
        } else if ty == unsafe { CFStringGetTypeID() } {
            let s = unsafe { cf_string_to_rust(val) }.unwrap_or_default();
            Some(EntitlementValue::String(s))
        } else {
            Some(EntitlementValue::Other)
        }
    }

    /// Offline in-process static Mach-O signature inspection via `Security.framework`.
    /// Never launches a subprocess, never queries network revocation/OCSP services.
    pub(super) fn inspect_static_code_signature_offline(path: &Path) -> StaticCodeSignatureInfo {
        let mut info = StaticCodeSignatureInfo {
            valid: false,
            flags: 0,
            cdhash_hex: None,
            team_id: None,
            designated_requirement: None,
            entitlements: BTreeMap::new(),
            error: None,
        };
        let raw_bytes = path.as_os_str().as_bytes();
        let Ok(byte_len) = isize::try_from(raw_bytes.len()) else {
            info.error = Some("helper path length overflow".to_owned());
            return info;
        };
        // SAFETY: `raw_bytes` is a valid byte slice for the duration of the call.
        let Some(url) = CfOwned::new(unsafe {
            CFURLCreateFromFileSystemRepresentation(ptr::null(), raw_bytes.as_ptr(), byte_len, 0)
        }) else {
            info.error = Some("failed to construct CFURL for helper path".to_owned());
            return info;
        };

        let mut static_code_raw: *const c_void = ptr::null();
        // SAFETY: `url` is a valid CFURLRef and `static_code_raw` is an out-pointer.
        let status = unsafe {
            SecStaticCodeCreateWithPath(url.as_ptr(), K_SEC_CS_DEFAULT_FLAGS, &mut static_code_raw)
        };
        let Some(static_code) = CfOwned::new(static_code_raw) else {
            info.error = Some(format!(
                "SecStaticCodeCreateWithPath failed (OSStatus {status})"
            ));
            return info;
        };
        if status != ERR_SEC_SUCCESS {
            info.error = Some(format!(
                "SecStaticCodeCreateWithPath failed (OSStatus {status})"
            ));
            return info;
        }

        // Static cryptographic/Mach-O validation only (no network/OCSP lookup).
        // SAFETY: `static_code` is a valid SecStaticCodeRef.
        let validity = unsafe {
            SecStaticCodeCheckValidity(static_code.as_ptr(), K_SEC_CS_DEFAULT_FLAGS, ptr::null())
        };
        if validity == ERR_SEC_SUCCESS {
            info.valid = true;
        } else {
            info.error = Some(format!(
                "SecStaticCodeCheckValidity failed (OSStatus {validity})"
            ));
        }

        let mut dict_raw: *const c_void = ptr::null();
        // SAFETY: `static_code` is valid; `dict_raw` receives an owned CFDictionaryRef.
        let copy_status = unsafe {
            SecCodeCopySigningInformation(
                static_code.as_ptr(),
                K_SEC_CS_SIGNING_INFORMATION | K_SEC_CS_REQUIREMENT_INFORMATION,
                &mut dict_raw,
            )
        };
        let Some(dict) = CfOwned::new(dict_raw) else {
            if info.error.is_none() {
                info.error = Some(format!(
                    "SecCodeCopySigningInformation failed (OSStatus {copy_status})"
                ));
            }
            return info;
        };
        if copy_status != ERR_SEC_SUCCESS {
            if info.error.is_none() {
                info.error = Some(format!(
                    "SecCodeCopySigningInformation failed (OSStatus {copy_status})"
                ));
            }
            return info;
        }

        // SAFETY: All Security.framework key constants and `dict` are valid CF refs.
        unsafe {
            let flags_ref = CFDictionaryGetValue(dict.as_ptr(), kSecCodeInfoFlags);
            if let Some(flags) = cf_number_to_u32(flags_ref) {
                info.flags = flags;
            }
            let team_ref = CFDictionaryGetValue(dict.as_ptr(), kSecCodeInfoTeamIdentifier);
            info.team_id = cf_string_to_rust(team_ref);

            let unique_ref = CFDictionaryGetValue(dict.as_ptr(), kSecCodeInfoUnique);
            info.cdhash_hex = cf_data_to_hex(unique_ref);

            let req_ref = CFDictionaryGetValue(dict.as_ptr(), kSecCodeInfoDesignatedRequirement);
            if !req_ref.is_null() {
                let mut req_str_raw: *const c_void = ptr::null();
                if SecRequirementCopyString(req_ref, K_SEC_CS_DEFAULT_FLAGS, &mut req_str_raw)
                    == ERR_SEC_SUCCESS
                {
                    if let Some(req_str) = CfOwned::new(req_str_raw) {
                        info.designated_requirement = cf_string_to_rust(req_str.as_ptr());
                    }
                }
            }

            let ent_dict = CFDictionaryGetValue(dict.as_ptr(), kSecCodeInfoEntitlementsDict);
            for key in [
                DARWIN_VM_HELPER_ENTITLEMENT,
                DARWIN_VM_FORBIDDEN_NETWORK_ENTITLEMENT,
            ] {
                if let Some(val) = lookup_entitlement(ent_dict, key) {
                    info.entitlements.insert(key.to_owned(), val);
                }
            }
        }
        info
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::darwin_vm::manifest::tests::{sample_manifest, sha, sign_manifest, CLEAN_REV};
    use crate::darwin_vm::permit::tests::{sample_context, sample_permit, sign_permit};
    use crate::darwin_vm::release_policy::tests::{
        sample_eval_context, sample_policy, sign_policy,
    };
    use crate::darwin_vm::release_policy::{evaluate_production_policy, ProductionPolicyDecision};
    use crate::darwin_vm::test_keys::TestSigningKey;
    use crate::darwin_vm::TrustRootPurpose;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn bound_helper_file() -> BoundHelperFileIdentity {
        BoundHelperFileIdentity {
            path: PathBuf::from(
                "/Library/Application Support/MARS/VM/generations/deadbeef/libexec/mars-darwin-vm",
            ),
            regular_file: true,
            symlink: false,
            single_link: true,
            protected_ancestry: true,
            size_bytes: 13,
            sha256: sha(b"helper-binary"),
            dev: 10,
            ino: 4242,
        }
    }

    fn adhoc_signature() -> StaticCodeSignatureInfo {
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

    fn dev_id_signature() -> StaticCodeSignatureInfo {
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
    fn qualification_and_production_helper_predicates_stay_strictly_separated() {
        let qual_key =
            TestSigningKey::from_seed_byte("qual-1", TrustRootPurpose::Qualification, 0x61);
        let prod_key = TestSigningKey::from_seed_byte("prod-1", TrustRootPurpose::Production, 0x62);

        let permit_adhoc = sign_permit(
            sample_permit("permit-adhoc", HelperSigningMode::AdHoc),
            &qual_key,
        )
        .verify(
            &[qual_key.trusted()],
            &sample_context(HelperSigningMode::AdHoc),
        )
        .unwrap();
        let qual_pred =
            QualificationHelperIdentity::from_verified_permit(&permit_adhoc, None, None).unwrap();

        let disk = bound_helper_file();
        let adhoc_sig = adhoc_signature();
        let dev_sig = dev_id_signature();

        // Qualification predicate accepts permitted ad-hoc signature on disk and running process.
        qual_pred.verify_on_disk(&disk, &adhoc_sig).unwrap();
        let running_adhoc = RunningHelperIncarnation {
            pid: 999,
            start_time_secs: 1_765_001_000,
            file_identity: disk.clone(),
            cdhash_hex: sha(b"helper-cdhash"),
            signature: adhoc_sig.clone(),
        };
        qual_pred.verify_running(&disk, &running_adhoc).unwrap();

        // Production predicate rejects ad-hoc signature both on disk and in running process.
        let prod_policy = sign_policy(sample_policy(1), &prod_key);
        let verified_policy = match evaluate_production_policy(
            Some(&prod_policy),
            &[prod_key.trusted()],
            &sample_eval_context(),
        ) {
            ProductionPolicyDecision::Admitted(p) => *p,
            other => panic!("expected admitted policy, got {other:?}"),
        };
        let prod_pred = ProductionHelperIdentity::from_verified_policy(&verified_policy).unwrap();
        assert!(prod_pred.verify_on_disk(&disk, &adhoc_sig).is_err());
        assert!(prod_pred.verify_running(&disk, &running_adhoc).is_err());

        // Production predicate accepts matching Developer ID + Hardened Runtime.
        prod_pred.verify_on_disk(&disk, &dev_sig).unwrap();
        let running_prod = RunningHelperIncarnation {
            pid: 1001,
            start_time_secs: 1_765_001_100,
            file_identity: disk.clone(),
            cdhash_hex: sha(b"helper-cdhash"),
            signature: dev_sig.clone(),
        };
        prod_pred.verify_running(&disk, &running_prod).unwrap();

        // Missing Hardened Runtime or wrong Team ID or restricted vm.networking entitlement fails.
        let mut no_runtime = dev_sig.clone();
        no_runtime.flags = 0;
        assert!(prod_pred.verify_on_disk(&disk, &no_runtime).is_err());

        let mut wrong_team = dev_sig.clone();
        wrong_team.team_id = Some("OTHER99999".to_owned());
        assert!(prod_pred.verify_on_disk(&disk, &wrong_team).is_err());

        let mut forbidden_net = dev_sig.clone();
        forbidden_net.entitlements.insert(
            DARWIN_VM_FORBIDDEN_NETWORK_ENTITLEMENT.to_owned(),
            EntitlementValue::Bool(true),
        );
        assert!(prod_pred.verify_on_disk(&disk, &forbidden_net).is_err());

        // Substituted on-disk inode / hash fails running-process binding.
        let mut swapped = running_prod.clone();
        swapped.file_identity.ino += 1;
        assert!(prod_pred.verify_running(&disk, &swapped).is_err());
    }

    #[test]
    fn device_graph_rejects_shared_folders_and_offline_credential_disks() {
        let valid_offline = VmDeviceGraphSpec {
            host_arch: DarwinArch::Aarch64,
            guest_arch: DarwinArch::Aarch64,
            rootfs_read_only: true,
            rootfs_bytes: 512 * 1024 * 1024,
            has_scratch_disk: true,
            has_credential_disk: false,
            vsock_devices: 1,
            entropy_devices: 1,
            directory_sharing_devices: 0,
            shared_clipboard: false,
            usb_devices: 0,
            interactive_consoles: 0,
            forwarded_agents: 0,
            host_socket_mounts: 0,
            network_profile: VmNetworkProfile::None,
        };
        validate_device_graph(&valid_offline).unwrap();

        let mut with_virtiofs = valid_offline.clone();
        with_virtiofs.directory_sharing_devices = 1;
        assert!(validate_device_graph(&with_virtiofs).is_err());

        let mut offline_with_cred = valid_offline.clone();
        offline_with_cred.has_credential_disk = true;
        assert!(validate_device_graph(&offline_with_cred).is_err());

        let mut online_with_cred = valid_offline.clone();
        online_with_cred.network_profile = VmNetworkProfile::AppleNat;
        online_with_cred.has_credential_disk = true;
        validate_device_graph(&online_with_cred).unwrap();

        let mut writable_root = valid_offline;
        writable_root.rootfs_read_only = false;
        assert!(validate_device_graph(&writable_root).is_err());
    }

    #[test]
    fn offline_observation_reports_unknown_hv_rosetta_and_zero_side_effects() {
        // 1. Unknown / unsupported hv_support and Rosetta translation fail closed cleanly.
        let base = HostPreflightSnapshot {
            arch: "aarch64".to_owned(),
            macos_build: Some("24D70".to_owned()),
            translation: HostExecutionTranslation::Native,
            hv_support: HostVirtualizationSupport::Unsupported,
            install_root: InstallRootState::Absent,
            manifest: OfflineManifestState::Absent,
            helper_signature: None,
            production_policy: OfflineProductionPolicyState::AbsentDenied,
        };
        let obs = evaluate_offline_observation(&base);
        assert_eq!(obs.route_state, "unavailable");
        assert_eq!(obs.hv_support, "unsupported");

        let mut unknown_hv = base.clone();
        unknown_hv.hv_support = HostVirtualizationSupport::Unknown("sysctl error".to_owned());
        let obs_unknown = evaluate_offline_observation(&unknown_hv);
        assert_eq!(obs_unknown.route_state, "unknown");
        assert_eq!(obs_unknown.hv_support, "unknown");

        let mut rosetta = base;
        rosetta.hv_support = HostVirtualizationSupport::Supported;
        rosetta.translation = HostExecutionTranslation::TranslatedRosetta;
        let obs_rosetta = evaluate_offline_observation(&rosetta);
        assert_eq!(obs_rosetta.route_state, "unavailable");
        assert_eq!(obs_rosetta.translation, "rosetta_translated");

        // 2. Side-effect instrumentation: inspecting an absent or populated root creates zero files
        // and calls the signature callback only when a verified/present helper path exists.
        let temp = tempfile::tempdir().unwrap();
        let absent_root = temp.path().join("absent-vm-root");
        let sig_calls = AtomicUsize::new(0);
        let host = ExecutableBuildIdentity {
            package_version: "0.3.0".to_owned(),
            source_revision: Some(CLEAN_REV.to_owned()),
            source_state: SourceState::Clean,
            executable_sha256: None,
        };
        let (root_state, manifest_state, helper_sig, policy_state) =
            inspect_install_root_offline(&absent_root, &host, &[], false, |_| {
                sig_calls.fetch_add(1, Ordering::SeqCst);
                None
            });
        assert_eq!(root_state, InstallRootState::Absent);
        assert_eq!(manifest_state, OfflineManifestState::Absent);
        assert!(helper_sig.is_none());
        assert_eq!(policy_state, OfflineProductionPolicyState::AbsentDenied);
        assert_eq!(sig_calls.load(Ordering::SeqCst), 0);
        assert!(
            !absent_root.exists(),
            "offline inspection must create no state"
        );

        // 3. Populated generation root verifies clean manifest offline without mutating disk.
        let m_key =
            TestSigningKey::from_seed_byte("manifest-1", TrustRootPurpose::ReleaseManifest, 0x71);
        let manifest = sample_manifest(DarwinArch::Aarch64, HelperSigningMode::DeveloperId);
        let signed = sign_manifest(manifest.clone(), &m_key);
        let m_sha = manifest.manifest_sha256().unwrap();
        let pop_root = temp.path().join("vm-root");
        let gen_dir = generation_directory(&pop_root, &m_sha).unwrap();
        fs::create_dir_all(&gen_dir).unwrap();
        fs::write(pop_root.join("current-generation"), format!("{m_sha}\n")).unwrap();
        fs::write(
            gen_dir.join("darwin-vm-manifest.json"),
            serde_json::to_vec(&signed).unwrap(),
        )
        .unwrap();
        let before_entries: Vec<_> = fs::read_dir(&pop_root)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        let (root_state, manifest_state, helper_sig, policy_state) =
            inspect_install_root_offline(&pop_root, &host, &[m_key.trusted()], false, |_| {
                sig_calls.fetch_add(1, Ordering::SeqCst);
                Some(dev_id_signature())
            });
        let after_entries: Vec<_> = fs::read_dir(&pop_root)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(before_entries, after_entries);
        assert_eq!(root_state, InstallRootState::PresentProtected);
        assert_eq!(manifest_state, OfflineManifestState::VerifiedCleanMatch);
        assert!(helper_sig.is_some());
        assert_eq!(policy_state, OfflineProductionPolicyState::AbsentDenied);
        assert_eq!(sig_calls.load(Ordering::SeqCst), 1);
    }
}
