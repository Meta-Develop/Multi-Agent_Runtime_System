//! Helper identity predicates (`QualificationHelperIdentity` vs
//! `ProductionHelperIdentity`), device-graph preflight, and strictly offline
//! in-process macOS observation for `mars doctor` (`plan-v6.md` §2 & §3).

use crate::build_identity::{ExecutableBuildIdentity, SourceState};
use crate::darwin_vm::manifest::{
    generation_directory, read_relative_bounded_under_root, verify_directory_ancestry_protected,
    DarwinVmReleaseManifestV1, GenerationFileInspector, LocalGenerationFileInspector,
    SignedDarwinVmReleaseManifestV1,
};
use crate::darwin_vm::permit::ConsumedQualificationPermit;
use crate::darwin_vm::release_policy::{
    verify_detached_policy_signature_only, ProductionReleasePolicyV1, SignedPolicyRevocationV1,
    SignedProductionReleasePolicyV1, VerifiedProductionPolicy,
};
#[cfg(any(target_os = "macos", test))]
use crate::darwin_vm::DARWIN_VM_INSTALL_ROOT;
use crate::darwin_vm::{
    validate_cdhash_hex, validate_non_empty_token, validate_sha256_hex, validate_trust_root_set,
    DarwinArch, HelperSigningMode, TrustRootPurpose, TrustedEd25519Key,
    DARWIN_VM_FORBIDDEN_NETWORK_ENTITLEMENT, DARWIN_VM_GENERATIONS_SUBDIR,
    DARWIN_VM_HELPER_ENTITLEMENT, DARWIN_VM_MAX_ROOTFS_BYTES, DARWIN_VM_REVOCATION_FILENAME,
};
#[cfg(any(target_os = "macos", test))]
use crate::host_storage::EmbeddedVmObservation;
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

/// Apple `SecCodeSignatureFlags::adhoc` (`kSecCodeSignatureAdhoc`).
pub const SEC_CODE_SIGNATURE_FLAG_ADHOC: u32 = 0x0002;

/// Apple `SecCodeSignatureFlags::runtime` (`kSecCodeSignatureRuntime`, Hardened Runtime).
pub const SEC_CODE_SIGNATURE_FLAG_HARDENED_RUNTIME: u32 = 0x0001_0000;

/// Apple `kSecCSNoNetworkAccess` (`1 << 29` in `<Security/CSCommon.h>`).
/// Mandatory on offline `SecStaticCodeCheckValidity` so certificate validation
/// never triggers OCSP/CRL or trust-network lookups.
pub const SEC_CS_NO_NETWORK_ACCESS_FLAG: u32 = 1 << 29;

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

    /// Rejects ANY presence of `com.apple.vm.networking` regardless of value type.
    pub fn has_forbidden_networking_entitlement(&self) -> bool {
        self.entitlements
            .contains_key(DARWIN_VM_FORBIDDEN_NETWORK_ENTITLEMENT)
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

/// Opaque witness proving that a specific on-disk helper file passed either
/// [`QualificationHelperIdentity::verify_on_disk`] or [`ProductionHelperIdentity::verify_on_disk`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedOnDiskHelper {
    file_identity: BoundHelperFileIdentity,
    cdhash_hex: String,
}

impl VerifiedOnDiskHelper {
    pub fn file_identity(&self) -> &BoundHelperFileIdentity {
        &self.file_identity
    }

    pub fn cdhash_hex(&self) -> &str {
        &self.cdhash_hex
    }
}

/// Expected supervised helper process identity captured directly from the
/// host custodian's child spawn (PID + high-resolution creation timestamp).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExpectedHelperProcess {
    pub pid: u32,
    pub start_time_nanos: u64,
}

/// Live running helper incarnation observed from the OS process table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunningHelperIncarnation {
    pub pid: u32,
    pub start_time_nanos: u64,
    pub file_identity: BoundHelperFileIdentity,
    pub cdhash_hex: String,
    pub signature: StaticCodeSignatureInfo,
}

/// Helper identity predicate usable ONLY for an active invocation backed by a
/// durably consumed single-use qualification permit (`plan-v6.md` §1 & §2).
///
/// Accepts valid local `SecCodeSignatureFlags::adhoc` (with no Team ID) OR a
/// pinned Developer ID signature strictly as specified by the consumed permit.
#[derive(Clone, Debug)]
pub struct QualificationHelperIdentity {
    invocation_id: String,
    expected_sha256: String,
    expected_cdhash_hex: String,
    signing_mode: HelperSigningMode,
    expected_team_id: Option<String>,
    expected_designated_requirement: Option<String>,
}

impl QualificationHelperIdentity {
    /// Constructs a qualification predicate ONLY from a durably consumed permit.
    ///
    /// When the permit specifies `HelperSigningMode::DeveloperId`, BOTH
    /// `expected_team_id` and `expected_designated_requirement` are mandatory.
    pub fn from_consumed_permit(
        consumed: &ConsumedQualificationPermit,
        expected_team_id: Option<String>,
        expected_designated_requirement: Option<String>,
    ) -> Result<Self> {
        let tuple = &consumed.permit().artifact_tuple;
        match tuple.helper_signing_mode {
            HelperSigningMode::AdHoc => {
                ensure!(
                    expected_team_id.is_none() && expected_designated_requirement.is_none(),
                    "ad-hoc qualification predicate must not bind Developer ID team_id or designated requirement"
                );
            }
            HelperSigningMode::DeveloperId => {
                let team = expected_team_id.as_deref().context(
                    "Developer ID qualification predicate requires pinned expected_team_id",
                )?;
                validate_non_empty_token(team, "expected_team_id")?;
                let req = expected_designated_requirement.as_deref().context(
                    "Developer ID qualification predicate requires pinned expected_designated_requirement",
                )?;
                validate_non_empty_token(req, "expected_designated_requirement")?;
            }
        }
        Ok(Self {
            invocation_id: consumed.invocation_id().to_owned(),
            expected_sha256: tuple.helper_sha256.clone(),
            expected_cdhash_hex: tuple.helper_cdhash_hex.clone(),
            signing_mode: tuple.helper_signing_mode,
            expected_team_id,
            expected_designated_requirement,
        })
    }

    pub fn invocation_id(&self) -> &str {
        &self.invocation_id
    }

    pub(crate) fn expected_sha256(&self) -> &str {
        &self.expected_sha256
    }

    pub(crate) fn expected_cdhash_hex(&self) -> &str {
        &self.expected_cdhash_hex
    }

    pub fn verify_on_disk(
        &self,
        file: &BoundHelperFileIdentity,
        signature: &StaticCodeSignatureInfo,
    ) -> Result<VerifiedOnDiskHelper> {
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
        Ok(VerifiedOnDiskHelper {
            file_identity: file.clone(),
            cdhash_hex: self.expected_cdhash_hex.clone(),
        })
    }

    pub fn verify_running(
        &self,
        verified_on_disk: &VerifiedOnDiskHelper,
        expected_process: &ExpectedHelperProcess,
        running: &RunningHelperIncarnation,
    ) -> Result<()> {
        verify_common_running_binding(
            verified_on_disk,
            expected_process,
            running,
            &self.expected_cdhash_hex,
        )?;
        let _ = self.verify_on_disk(&running.file_identity, &running.signature)?;
        Ok(())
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

    pub(crate) fn expected_sha256(&self) -> &str {
        &self.expected_sha256
    }

    pub(crate) fn expected_cdhash_hex(&self) -> &str {
        &self.expected_cdhash_hex
    }

    pub fn verify_on_disk(
        &self,
        file: &BoundHelperFileIdentity,
        signature: &StaticCodeSignatureInfo,
    ) -> Result<VerifiedOnDiskHelper> {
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
        )?;
        Ok(VerifiedOnDiskHelper {
            file_identity: file.clone(),
            cdhash_hex: self.expected_cdhash_hex.clone(),
        })
    }

    pub fn verify_running(
        &self,
        verified_on_disk: &VerifiedOnDiskHelper,
        expected_process: &ExpectedHelperProcess,
        running: &RunningHelperIncarnation,
    ) -> Result<()> {
        verify_common_running_binding(
            verified_on_disk,
            expected_process,
            running,
            &self.expected_cdhash_hex,
        )?;
        let _ = self.verify_on_disk(&running.file_identity, &running.signature)?;
        Ok(())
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
    verified_on_disk: &VerifiedOnDiskHelper,
    expected_process: &ExpectedHelperProcess,
    running: &RunningHelperIncarnation,
    expected_cdhash_hex: &str,
) -> Result<()> {
    ensure!(
        expected_process.pid > 0,
        "expected helper PID must be non-zero"
    );
    ensure!(
        expected_process.start_time_nanos > 0,
        "expected helper start_time_nanos must be non-zero"
    );
    ensure!(
        running.pid == expected_process.pid,
        "running helper PID {} does not match expected supervised PID {}",
        running.pid,
        expected_process.pid
    );
    ensure!(
        running.start_time_nanos == expected_process.start_time_nanos,
        "running helper start_time_nanos {} does not match expected {} (possible PID reuse)",
        running.start_time_nanos,
        expected_process.start_time_nanos
    );
    ensure!(
        verified_on_disk.cdhash_hex == expected_cdhash_hex
            && running.cdhash_hex == expected_cdhash_hex,
        "running helper process CDHash does not match verified on-disk/pinned CDHash"
    );
    let on_disk = &verified_on_disk.file_identity;
    ensure!(
        running.file_identity.dev == on_disk.dev
            && running.file_identity.ino == on_disk.ino
            && running.file_identity.size_bytes == on_disk.size_bytes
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

/// Offline inspection status of the detached production release policy,
/// separating signature-only checks from tuple/host/expiry/floor-verified eligibility.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OfflineProductionPolicyState {
    AbsentDenied,
    /// Policy signature, validity window, monotonic floor, host identity, and
    /// manifest/helper pins all matched offline.
    VerifiedForTuple {
        generation: u64,
        policy_arch: DarwinArch,
        policy_macos_build: String,
        policy_hardware_model: String,
        pinned_team_id: String,
        pinned_designated_requirement: String,
        pinned_cdhash_hex: String,
    },
    /// Policy signature checked, but expiry, revocation floor, or tuple/host bindings are unverified or mismatched.
    SignatureOnlyUnmatched(String),
    InvalidDenied(String),
    Unknown(String),
}

/// Pure, injectable snapshot consumed by offline preflight and `mars doctor`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostPreflightSnapshot {
    pub arch: String,
    pub macos_build: Option<String>,
    pub hardware_model: Option<String>,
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
/// Separates structural observations from policy-pinned eligibility and never
/// claims verified offline readiness without matching manifest, helper pins,
/// and non-expired/non-revoked detached production policy.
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
    let helper_identity = classify_helper_identity(snapshot);
    let production_policy = match &snapshot.production_policy {
        OfflineProductionPolicyState::AbsentDenied => "absent_denied",
        OfflineProductionPolicyState::VerifiedForTuple { .. } => "installed_valid",
        OfflineProductionPolicyState::SignatureOnlyUnmatched(_) => "signature_only_unmatched",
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
fn classify_helper_identity(snapshot: &HostPreflightSnapshot) -> &'static str {
    let Some(sig) = &snapshot.helper_signature else {
        return match &snapshot.install_root {
            InstallRootState::Absent => "absent",
            _ => "unknown",
        };
    };
    if !sig.valid
        || !sig.has_virtualization_entitlement()
        || sig.has_forbidden_networking_entitlement()
    {
        return "invalid";
    }
    if sig.is_adhoc() {
        return "adhoc_only";
    }
    if !sig.has_hardened_runtime() || sig.team_id.is_none() || sig.designated_requirement.is_none()
    {
        return "invalid";
    }
    match &snapshot.production_policy {
        OfflineProductionPolicyState::VerifiedForTuple {
            pinned_team_id,
            pinned_designated_requirement,
            pinned_cdhash_hex,
            ..
        } => {
            if sig.team_id.as_deref() == Some(pinned_team_id.as_str())
                && sig.designated_requirement.as_deref()
                    == Some(pinned_designated_requirement.as_str())
                && sig.cdhash_hex.as_deref() == Some(pinned_cdhash_hex.as_str())
            {
                "production_pinned_valid"
            } else {
                "invalid"
            }
        }
        _ => "developer_id_unpinned",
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
        OfflineManifestState::Unknown(reason) => {
            return (
                "unknown",
                format!("installed VM manifest could not be verified offline: {reason}"),
            );
        }
        OfflineManifestState::Absent => {
            return (
                "policy_denied",
                "no verified embedded VM generation manifest installed; offline inspection only"
                    .to_owned(),
            );
        }
        OfflineManifestState::VerifiedCleanMatch => {}
    }
    match helper_identity {
        "adhoc_only" => {
            return (
                "policy_denied",
                "helper has ad-hoc signature only; production requires Developer ID, Hardened Runtime, and detached production policy".to_owned(),
            );
        }
        "invalid" => {
            return (
                "refused",
                "helper static signature, entitlement, or production pin failed offline verification"
                    .to_owned(),
            );
        }
        "absent" | "unknown" => {
            return (
                "unknown",
                "helper static signature evidence unavailable; offline readiness cannot be established"
                    .to_owned(),
            );
        }
        "developer_id_unpinned" => {
            return (
                "policy_denied",
                "helper carries Developer ID signature without a verified matching detached production policy"
                    .to_owned(),
            );
        }
        "production_pinned_valid" => {}
        _ => {
            return ("unknown", "unclassified helper identity state".to_owned());
        }
    }
    match &snapshot.production_policy {
        OfflineProductionPolicyState::AbsentDenied => (
            "policy_denied",
            "offline prerequisites observed; no detached production policy installed (deny-by-default; VM not booted or qualified)"
                .to_owned(),
        ),
        OfflineProductionPolicyState::SignatureOnlyUnmatched(reason) => (
            "policy_denied",
            format!("detached production policy did not match current tuple/window offline: {reason}"),
        ),
        OfflineProductionPolicyState::InvalidDenied(reason) => (
            "policy_denied",
            format!("installed production policy rejected offline: {reason}"),
        ),
        OfflineProductionPolicyState::Unknown(reason) => (
            "unknown",
            format!("detached production policy unreadable: {reason}"),
        ),
        OfflineProductionPolicyState::VerifiedForTuple {
            generation,
            policy_arch,
            policy_macos_build,
            policy_hardware_model,
            ..
        } => {
            let Ok(host_arch) = DarwinArch::from_arch_str(&snapshot.arch) else {
                return (
                    "unavailable",
                    format!("unsupported host architecture '{}'", snapshot.arch),
                );
            };
            if host_arch != *policy_arch {
                return (
                    "policy_denied",
                    format!(
                        "host architecture '{}' does not match policy '{}'",
                        host_arch.as_str(),
                        policy_arch.as_str()
                    ),
                );
            }
            let Some(host_build) = snapshot.macos_build.as_deref() else {
                return (
                    "unknown",
                    "host macOS build unavailable; cannot establish offline policy eligibility"
                        .to_owned(),
                );
            };
            if host_build != policy_macos_build {
                return (
                    "policy_denied",
                    format!(
                        "host macOS build '{host_build}' does not match policy '{policy_macos_build}'"
                    ),
                );
            }
            let Some(host_model) = snapshot.hardware_model.as_deref() else {
                return (
                    "unknown",
                    "host hardware model unavailable; cannot establish offline policy eligibility"
                        .to_owned(),
                );
            };
            if host_model != policy_hardware_model {
                return (
                    "policy_denied",
                    format!(
                        "host hardware model '{host_model}' does not match policy '{policy_hardware_model}'"
                    ),
                );
            }
            (
                "offline_verified_unbooted",
                format!(
                    "offline static verification passed for policy generation {generation}; doctor never boots or qualifies the VM"
                ),
            )
        }
    }
}

/// Strictly read-only, bounded, in-process inspection of an install root.
///
/// Verifies full protected ancestry before reading anything, refuses to inspect
/// Host hardware/OS identity facts bound during offline install-root inspection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OfflineHostEvidence<'a> {
    pub arch: Option<DarwinArch>,
    pub macos_build: Option<&'a str>,
    pub hardware_model: Option<&'a str>,
}

/// Strictly read-only, bounded, in-process inspection of an install root using
/// a single combined trust-root slice.
///
/// Validates cross-purpose key-material isolation first, separates keys by
/// [`TrustRootPurpose::ReleaseManifest`] vs [`TrustRootPurpose::Production`],
/// and delegates to [`inspect_install_root_offline_separated`].
#[allow(clippy::too_many_arguments)]
pub fn inspect_install_root_offline(
    install_root: &Path,
    host_identity: &ExecutableBuildIdentity,
    host_evidence: &OfflineHostEvidence<'_>,
    trusted_keys: &[TrustedEd25519Key],
    local_generation_floor: u64,
    now_unix_secs: Option<u64>,
    require_root_owned: bool,
    inspect_helper_sig: impl FnOnce(&Path) -> Option<StaticCodeSignatureInfo>,
) -> (
    InstallRootState,
    OfflineManifestState,
    Option<StaticCodeSignatureInfo>,
    OfflineProductionPolicyState,
) {
    if let Err(err) = validate_trust_root_set(trusted_keys) {
        return (
            InstallRootState::Unknown(format!("invalid trust-root configuration: {err}")),
            OfflineManifestState::Invalid(format!("trust-root isolation check failed: {err}")),
            None,
            OfflineProductionPolicyState::InvalidDenied(format!(
                "trust-root isolation check failed: {err}"
            )),
        );
    }
    let manifest_keys: Vec<TrustedEd25519Key> = trusted_keys
        .iter()
        .filter(|k| k.purpose == TrustRootPurpose::ReleaseManifest)
        .cloned()
        .collect();
    let production_keys: Vec<TrustedEd25519Key> = trusted_keys
        .iter()
        .filter(|k| k.purpose == TrustRootPurpose::Production)
        .cloned()
        .collect();
    inspect_install_root_offline_separated(
        install_root,
        host_identity,
        host_evidence,
        &manifest_keys,
        &production_keys,
        local_generation_floor,
        now_unix_secs,
        require_root_owned,
        inspect_helper_sig,
    )
}

/// Strictly read-only, bounded, in-process inspection of an install root with
/// explicitly separated `ReleaseManifest` and `Production` trust roots and
/// signed monotonic revocation-floor loading (`revocation.json`).
///
/// Enforces:
/// - Global key-ID and Ed25519 public-key uniqueness across both trust-root slices,
///   plus strict purpose pinning (`ReleaseManifest` only in `manifest_trust_roots`,
///   `Production` only in `production_trust_roots`).
/// - Descriptor-relative `openat(..., O_NOFOLLOW | O_CLOEXEC)` reads for
///   `current-generation`, `generations/<sha>/darwin-vm-manifest.json`,
///   `revocation.json`, `policy.json`, and helper executable artifacts.
/// - Fail-closed handling of tampered, unreadable, or untrusted `revocation.json`
///   (never silently falling back to `local_generation_floor`).
/// - Pre- and post-`Security.framework` `(size, sha256, dev, ino)` helper binding.
/// - Zero disk mutations, zero subprocesses, and zero network lookups.
#[allow(clippy::too_many_arguments)]
pub fn inspect_install_root_offline_separated(
    install_root: &Path,
    host_identity: &ExecutableBuildIdentity,
    host_evidence: &OfflineHostEvidence<'_>,
    manifest_trust_roots: &[TrustedEd25519Key],
    production_trust_roots: &[TrustedEd25519Key],
    local_generation_floor: u64,
    now_unix_secs: Option<u64>,
    require_root_owned: bool,
    inspect_helper_sig: impl FnOnce(&Path) -> Option<StaticCodeSignatureInfo>,
) -> (
    InstallRootState,
    OfflineManifestState,
    Option<StaticCodeSignatureInfo>,
    OfflineProductionPolicyState,
) {
    if let Err(err) = validate_separated_trust_roots(manifest_trust_roots, production_trust_roots) {
        return (
            InstallRootState::Unknown(format!("invalid separated trust roots: {err}")),
            OfflineManifestState::Invalid(format!("trust-root separation check failed: {err}")),
            None,
            OfflineProductionPolicyState::InvalidDenied(format!(
                "trust-root separation check failed: {err}"
            )),
        );
    }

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
        Ok(_) => match verify_directory_ancestry_protected(install_root, require_root_owned) {
            Ok(true) => InstallRootState::PresentProtected,
            Ok(false) => {
                return (
                    InstallRootState::Untrusted(
                        "install root or an ancestor directory failed symlink/ownership/mode protection checks"
                            .to_owned(),
                    ),
                    OfflineManifestState::Invalid("install root untrusted".to_owned()),
                    None,
                    OfflineProductionPolicyState::InvalidDenied(
                        "install root untrusted".to_owned(),
                    ),
                );
            }
            Err(err) => {
                return (
                    InstallRootState::Unknown(err.to_string()),
                    OfflineManifestState::Unknown("install root ancestry unreadable".to_owned()),
                    None,
                    OfflineProductionPolicyState::Unknown(
                        "install root ancestry unreadable".to_owned(),
                    ),
                );
            }
        },
    };

    let revocation_floor = inspect_revocation_floor_offline(
        install_root,
        production_trust_roots,
        local_generation_floor,
        require_root_owned,
    );

    let inspect_policy =
        |verified_manifest: Option<(&str, &DarwinVmReleaseManifestV1)>| match &revocation_floor {
            RevocationFloorState::InvalidDenied(reason) => {
                OfflineProductionPolicyState::InvalidDenied(reason.clone())
            }
            RevocationFloorState::Unknown(reason) => {
                OfflineProductionPolicyState::Unknown(reason.clone())
            }
            RevocationFloorState::Effective(effective_floor) => inspect_policy_file_offline(
                install_root,
                production_trust_roots,
                host_evidence,
                verified_manifest,
                *effective_floor,
                now_unix_secs,
                require_root_owned,
            ),
        };

    let selector = match read_relative_bounded_under_root(
        install_root,
        &["current-generation"],
        MAX_SELECTOR_BYTES,
        require_root_owned,
    ) {
        Ok(Some(bytes)) => match String::from_utf8(bytes) {
            Ok(text) => text.trim().to_owned(),
            Err(_) => {
                return (
                    root_state,
                    OfflineManifestState::Invalid("generation selector is not UTF-8".to_owned()),
                    None,
                    inspect_policy(None),
                );
            }
        },
        Ok(None) => {
            return (
                root_state,
                OfflineManifestState::Absent,
                None,
                inspect_policy(None),
            );
        }
        Err(err) => {
            return (
                root_state,
                OfflineManifestState::Invalid(err.to_string()),
                None,
                inspect_policy(None),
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
                inspect_policy(None),
            );
        }
    };

    // Traverse generations/<selector>/darwin-vm-manifest.json relative to install_root
    // via descriptor-relative openat(..., O_NOFOLLOW | O_CLOEXEC) on Unix.
    let manifest_bytes = match read_relative_bounded_under_root(
        install_root,
        &[
            DARWIN_VM_GENERATIONS_SUBDIR,
            &selector,
            "darwin-vm-manifest.json",
        ],
        MAX_OFFLINE_JSON_BYTES,
        require_root_owned,
    ) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => {
            return (
                root_state,
                OfflineManifestState::Absent,
                None,
                inspect_policy(None),
            );
        }
        Err(err) => {
            return (
                root_state,
                OfflineManifestState::Invalid(err.to_string()),
                None,
                inspect_policy(None),
            );
        }
    };

    if manifest_trust_roots.is_empty() {
        // Without pinned local manifest trust roots we never pass manifest-supplied
        // paths to Security.framework and report offline trust verification as unknown.
        let policy_state = if production_trust_roots.is_empty() {
            match &revocation_floor {
                RevocationFloorState::InvalidDenied(reason) => {
                    OfflineProductionPolicyState::InvalidDenied(reason.clone())
                }
                _ => OfflineProductionPolicyState::Unknown(
                    "no pinned local production trust root configured".to_owned(),
                ),
            }
        } else {
            inspect_policy(None)
        };
        return (
            root_state,
            OfflineManifestState::Unknown(
                "no pinned local manifest trust root configured".to_owned(),
            ),
            None,
            policy_state,
        );
    }

    let signed_manifest: SignedDarwinVmReleaseManifestV1 =
        match serde_json::from_slice(&manifest_bytes) {
            Ok(parsed) => parsed,
            Err(err) => {
                return (
                    root_state,
                    OfflineManifestState::Invalid(format!("manifest parse failed: {err}")),
                    None,
                    inspect_policy(None),
                );
            }
        };

    let verified = match signed_manifest.verify(manifest_trust_roots) {
        Ok(verified) => verified,
        Err(err) => {
            // Unverified manifest: strictly refuse to pass its helper path to Security.framework.
            return (
                root_state,
                OfflineManifestState::Invalid(err.to_string()),
                None,
                inspect_policy(None),
            );
        }
    };

    if verified.manifest_sha256() != selector {
        return (
            root_state,
            OfflineManifestState::Invalid(
                "generation selector does not match verified manifest SHA-256".to_owned(),
            ),
            None,
            inspect_policy(None),
        );
    }

    let manifest_state = match verified.verify_source_parity(host_identity, None) {
        Ok(()) => OfflineManifestState::VerifiedCleanMatch,
        Err(err) => OfflineManifestState::VerifiedParityMismatch(err.to_string()),
    };

    let policy_state = inspect_policy(Some((&selector, verified.manifest())));

    // Verify helper artifact identity (protected ancestry, single-link regular file,
    // exact size, exact SHA-256, and dev/ino) BEFORE invoking Security.framework,
    // and re-check dev/ino/size afterward to detect intervening substitution.
    let helper_binding = &verified.manifest().helper;
    let inspector = LocalGenerationFileInspector { require_root_owned };
    let helper_sig = match inspector.inspect_artifact(
        install_root,
        &selector,
        &helper_binding.relative_path,
        helper_binding.size_bytes,
    ) {
        Ok(inspected)
            if inspected.protected_ancestry
                && inspected.regular_file
                && !inspected.symlink
                && inspected.single_link
                && inspected.size_bytes == helper_binding.size_bytes
                && inspected.sha256 == helper_binding.sha256 =>
        {
            let helper_path = gen_dir.join(&helper_binding.relative_path);
            let sig_opt = inspect_helper_sig(&helper_path);
            if let Some(sig) = sig_opt {
                if verify_helper_incarnation_unchanged(&helper_path, &inspected) {
                    Some(sig)
                } else {
                    Some(invalid_helper_sig(
                        "helper file incarnation changed around static signature inspection",
                    ))
                }
            } else {
                None
            }
        }
        Ok(_) => Some(invalid_helper_sig(
            "helper executable failed offline ancestry, size, link, or SHA-256 binding against verified manifest",
        )),
        Err(err) => Some(invalid_helper_sig(&format!(
            "helper executable inspection failed: {err}"
        ))),
    };

    (root_state, manifest_state, helper_sig, policy_state)
}

fn validate_separated_trust_roots(
    manifest_trust_roots: &[TrustedEd25519Key],
    production_trust_roots: &[TrustedEd25519Key],
) -> Result<()> {
    for key in manifest_trust_roots {
        ensure!(
            key.purpose == TrustRootPurpose::ReleaseManifest,
            "manifest trust root '{}' has wrong purpose {:?}; expected ReleaseManifest",
            key.key_id,
            key.purpose
        );
    }
    for key in production_trust_roots {
        ensure!(
            key.purpose == TrustRootPurpose::Production,
            "production trust root '{}' has wrong purpose {:?}; expected Production",
            key.key_id,
            key.purpose
        );
    }
    let mut combined =
        Vec::with_capacity(manifest_trust_roots.len() + production_trust_roots.len());
    combined.extend_from_slice(manifest_trust_roots);
    combined.extend_from_slice(production_trust_roots);
    validate_trust_root_set(&combined)
}

enum RevocationFloorState {
    Effective(u64),
    Unknown(String),
    InvalidDenied(String),
}

fn inspect_revocation_floor_offline(
    install_root: &Path,
    production_trust_roots: &[TrustedEd25519Key],
    base_generation_floor: u64,
    require_root_owned: bool,
) -> RevocationFloorState {
    // Evaluate BOTH the persisted high-water watermark (`revocation-floor.json`)
    // and any newly staged `revocation.json`, taking the maximum floor and
    // failing closed if either file is corrupt, symlinked, or untrusted.
    let mut effective = base_generation_floor;
    for filename in [
        crate::darwin_vm::release_policy::DARWIN_VM_REVOCATION_FLOOR_STATE_FILE,
        DARWIN_VM_REVOCATION_FILENAME,
    ] {
        match read_relative_bounded_under_root(
            install_root,
            &[filename],
            MAX_OFFLINE_JSON_BYTES,
            require_root_owned,
        ) {
            Ok(None) => {}
            Err(err) => {
                return RevocationFloorState::InvalidDenied(format!(
                    "{filename} inspection failed: {err}"
                ));
            }
            Ok(Some(bytes)) => {
                if production_trust_roots.is_empty() {
                    return RevocationFloorState::Unknown(format!(
                        "no pinned local production trust root configured to verify {filename}"
                    ));
                }
                let signed: SignedPolicyRevocationV1 = match serde_json::from_slice(&bytes) {
                    Ok(parsed) => parsed,
                    Err(err) => {
                        return RevocationFloorState::InvalidDenied(format!(
                            "{filename} parse failed: {err}"
                        ));
                    }
                };
                match signed.verify_floor(production_trust_roots, effective) {
                    Ok(raised) => effective = effective.max(raised),
                    Err(err) => {
                        return RevocationFloorState::InvalidDenied(format!(
                            "{filename} verification failed: {err}"
                        ));
                    }
                }
            }
        }
    }
    RevocationFloorState::Effective(effective)
}

fn invalid_helper_sig(reason: &str) -> StaticCodeSignatureInfo {
    StaticCodeSignatureInfo {
        valid: false,
        flags: 0,
        cdhash_hex: None,
        team_id: None,
        designated_requirement: None,
        entitlements: BTreeMap::new(),
        error: Some(reason.to_owned()),
    }
}

fn verify_helper_incarnation_unchanged(
    helper_path: &Path,
    expected: &crate::darwin_vm::manifest::InspectedArtifactFile,
) -> bool {
    let Ok(meta) = fs::symlink_metadata(helper_path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return false;
    }
    if meta.len() != expected.size_bytes {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.nlink() != 1 || meta.dev() != expected.dev || meta.ino() != expected.ino {
            return false;
        }
    }
    true
}

fn inspect_policy_file_offline(
    install_root: &Path,
    trusted_keys: &[TrustedEd25519Key],
    host_evidence: &OfflineHostEvidence<'_>,
    verified_manifest: Option<(&str, &DarwinVmReleaseManifestV1)>,
    local_generation_floor: u64,
    now_unix_secs: Option<u64>,
    require_root_owned: bool,
) -> OfflineProductionPolicyState {
    match read_relative_bounded_under_root(
        install_root,
        &["policy.json"],
        MAX_OFFLINE_JSON_BYTES,
        require_root_owned,
    ) {
        Ok(None) => OfflineProductionPolicyState::AbsentDenied,
        Err(err) => OfflineProductionPolicyState::InvalidDenied(err.to_string()),
        Ok(Some(bytes)) => {
            if trusted_keys.is_empty() {
                return OfflineProductionPolicyState::Unknown(
                    "no pinned local production trust root configured".to_owned(),
                );
            }
            match serde_json::from_slice::<SignedProductionReleasePolicyV1>(&bytes) {
                Err(err) => OfflineProductionPolicyState::InvalidDenied(format!(
                    "policy parse failed: {err}"
                )),
                Ok(signed) => {
                    if let Err(err) = verify_detached_policy_signature_only(&signed, trusted_keys) {
                        return OfflineProductionPolicyState::InvalidDenied(err.to_string());
                    }
                    match match_policy_offline_bounds(
                        &signed.policy,
                        host_evidence,
                        verified_manifest,
                        local_generation_floor,
                        now_unix_secs,
                    ) {
                        PolicyOfflineMatch::Matched => {
                            OfflineProductionPolicyState::VerifiedForTuple {
                                generation: signed.policy.generation,
                                policy_arch: signed.policy.hardware_arch,
                                policy_macos_build: signed.policy.macos_build.clone(),
                                policy_hardware_model: signed.policy.hardware_model.clone(),
                                pinned_team_id: signed.policy.helper_team_id.clone(),
                                pinned_designated_requirement: signed
                                    .policy
                                    .helper_designated_requirement
                                    .clone(),
                                pinned_cdhash_hex: signed.policy.helper_cdhash_hex.clone(),
                            }
                        }
                        PolicyOfflineMatch::Unknown(reason) => {
                            OfflineProductionPolicyState::Unknown(reason)
                        }
                        PolicyOfflineMatch::Unmatched(reason) => {
                            OfflineProductionPolicyState::SignatureOnlyUnmatched(reason)
                        }
                    }
                }
            }
        }
    }
}

enum PolicyOfflineMatch {
    Matched,
    Unknown(String),
    Unmatched(String),
}

fn match_policy_offline_bounds(
    policy: &ProductionReleasePolicyV1,
    host_evidence: &OfflineHostEvidence<'_>,
    verified_manifest: Option<(&str, &DarwinVmReleaseManifestV1)>,
    local_generation_floor: u64,
    now_unix_secs: Option<u64>,
) -> PolicyOfflineMatch {
    if policy.generation < local_generation_floor {
        return PolicyOfflineMatch::Unmatched(format!(
            "policy generation {} is below local floor {}",
            policy.generation, local_generation_floor
        ));
    }
    let Some(now) = now_unix_secs else {
        return PolicyOfflineMatch::Unknown(
            "current wall clock unavailable to verify policy validity window".to_owned(),
        );
    };
    if now < policy.issued_at_unix_secs || now >= policy.expires_at_unix_secs {
        return PolicyOfflineMatch::Unmatched("policy is expired or not yet valid".to_owned());
    }
    let Some(host_arch) = host_evidence.arch else {
        return PolicyOfflineMatch::Unknown("host architecture unavailable".to_owned());
    };
    if policy.hardware_arch != host_arch {
        return PolicyOfflineMatch::Unmatched(format!(
            "policy architecture '{}' does not match host '{}'",
            policy.hardware_arch.as_str(),
            host_arch.as_str()
        ));
    }
    let Some(host_build) = host_evidence.macos_build else {
        return PolicyOfflineMatch::Unknown("host macOS build unavailable".to_owned());
    };
    if policy.macos_build != host_build {
        return PolicyOfflineMatch::Unmatched(format!(
            "policy macOS build '{}' does not match host '{host_build}'",
            policy.macos_build
        ));
    }
    let Some(host_model) = host_evidence.hardware_model else {
        return PolicyOfflineMatch::Unknown("host hardware model unavailable".to_owned());
    };
    if policy.hardware_model != host_model {
        return PolicyOfflineMatch::Unmatched(format!(
            "policy hardware model '{}' does not match host '{host_model}'",
            policy.hardware_model
        ));
    }
    let Some((manifest_sha, manifest)) = verified_manifest else {
        return PolicyOfflineMatch::Unmatched("no verified manifest matched to policy".to_owned());
    };
    if policy.manifest_sha256 != manifest_sha
        || policy.source_revision != manifest.source_revision
        || policy.package_version != manifest.package_version
        || policy.hardware_arch != manifest.architecture
        || policy.host_mars_sha256 != manifest.host_mars.sha256
        || policy.helper_sha256 != manifest.helper.sha256
        || policy.helper_cdhash_hex != manifest.helper.cdhash_hex
        || policy.guest_kernel_sha256 != manifest.guest_image.kernel.sha256
        || policy.guest_initrd_sha256 != manifest.guest_image.initrd.sha256
        || policy.guest_rootfs_sha256 != manifest.guest_image.rootfs.expanded_sha256
        || policy.guest_closure_sha256 != manifest.guest_image.nix_closure_sha256
    {
        return PolicyOfflineMatch::Unmatched(
            "detached production policy does not match installed generation tuple".to_owned(),
        );
    }
    PolicyOfflineMatch::Matched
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

/// Compiled-in pinned release-manifest trust roots for offline verification
/// (`TrustRootPurpose::ReleaseManifest`).
///
/// Intentionally ships empty until offline release-manifest signing roots are
/// pinned in the 5v-e release ceremony; strictly separated from
/// [`PINNED_PRODUCTION_TRUST_ROOTS`].
#[cfg(any(target_os = "macos", test))]
pub const PINNED_RELEASE_MANIFEST_TRUST_ROOTS: &[TrustedEd25519Key] = &[];

/// Compiled-in pinned production trust roots for offline detached release
/// policies and monotonic revocations (`TrustRootPurpose::Production`).
///
/// Intentionally ships empty so embedded VM admission remains
/// deny-by-default/unknown until physical Mac qualification completes and an
/// offline production key ceremony pins release roots in 5v-e.
#[cfg(any(target_os = "macos", test))]
pub const PINNED_PRODUCTION_TRUST_ROOTS: &[TrustedEd25519Key] = &[];

/// Compiled-in minimum production policy generation floor.
///
/// Raised monotonically in release binaries and paired with the persisted
/// high-water `revocation-floor.json` + `revocation.json` files so removing
/// or downgrading `revocation.json` cannot roll back an enforced floor.
#[cfg(any(target_os = "macos", test))]
pub const PINNED_MINIMUM_POLICY_GENERATION_FLOOR: u64 = 1;

/// Native macOS offline collector used by `src/doctor/macos.rs`.
///
/// Runs strictly in-process with `kSecCSNoNetworkAccess`: zero subprocesses,
/// zero network/OCSP lookups, zero disk writes, and zero VM boot.
#[cfg(target_os = "macos")]
pub(crate) fn collect_offline_observation_native() -> EmbeddedVmObservation {
    let host_identity = ExecutableBuildIdentity::compiled();
    let macos_build = macos_native::read_macos_build();
    let hardware_model = macos_native::read_hardware_model();
    let host_arch = DarwinArch::from_arch_str(std::env::consts::ARCH).ok();
    let host_evidence = OfflineHostEvidence {
        arch: host_arch,
        macos_build: macos_build.as_deref(),
        hardware_model: hardware_model.as_deref(),
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs());
    let (install_root, manifest, helper_signature, production_policy) =
        inspect_install_root_offline_separated(
            Path::new(DARWIN_VM_INSTALL_ROOT),
            &host_identity,
            &host_evidence,
            PINNED_RELEASE_MANIFEST_TRUST_ROOTS,
            PINNED_PRODUCTION_TRUST_ROOTS,
            PINNED_MINIMUM_POLICY_GENERATION_FLOOR,
            now,
            true,
            |helper_path| {
                Some(macos_native::inspect_static_code_signature_offline(
                    helper_path,
                ))
            },
        );
    let snapshot = HostPreflightSnapshot {
        arch: std::env::consts::ARCH.to_owned(),
        macos_build,
        hardware_model,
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

/// Verifies a static Mach-O binary on disk against an explicit Apple code
/// signing requirement string strictly offline (`kSecCSNoNetworkAccess` |
/// `kSecCSStrictValidate` | `kSecCSCheckAllArchitectures`).
///
/// # Security Note (Path-Based Inspection)
/// `SecStaticCodeCreateWithPath` resolves `path` at call time and follows
/// symlinks, so a path-only check cannot prevent TOCTOU substitution before
/// execution. Production or qualification launch paths MUST NOT gate execution
/// on this helper alone: pair it with `O_NOFOLLOW` descriptor-verified
/// `(dev, ino)` + manifest/cdhash checks (`verify_installed_generation` /
/// `BoundHelperFileIdentity`) and post-spawn running-process identity checks.
#[cfg(target_os = "macos")]
pub fn verify_static_code_requirement_offline(path: &Path, requirement: &str) -> Result<()> {
    macos_native::verify_static_code_requirement_offline(path, requirement)
}

#[cfg(not(target_os = "macos"))]
pub fn verify_static_code_requirement_offline(_path: &Path, _requirement: &str) -> Result<()> {
    anyhow::bail!(
        "native macOS Security.framework requirement verification is only available on macOS"
    )
}

#[cfg(target_os = "macos")]
mod macos_native {
    use super::{
        EntitlementValue, HostExecutionTranslation, HostVirtualizationSupport,
        StaticCodeSignatureInfo, SEC_CS_NO_NETWORK_ACCESS_FLAG,
    };
    use crate::darwin_vm::{
        hex_encode, DARWIN_VM_FORBIDDEN_NETWORK_ENTITLEMENT, DARWIN_VM_HELPER_ENTITLEMENT,
    };
    use anyhow::{bail, ensure, Result};
    use std::collections::BTreeMap;
    use std::ffi::{c_char, c_int, c_void, CString};
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;
    use std::ptr;

    const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
    const K_CF_NUMBER_SINT64_TYPE: isize = 4;
    const K_SEC_CS_DEFAULT_FLAGS: u32 = 0;
    const K_SEC_CS_CHECK_ALL_ARCHITECTURES: u32 = 1 << 0;
    const K_SEC_CS_SIGNING_INFORMATION: u32 = 1 << 1;
    const K_SEC_CS_REQUIREMENT_INFORMATION: u32 = 1 << 2;
    const K_SEC_CS_STRICT_VALIDATE: u32 = 1 << 4;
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
        fn SecRequirementCreateWithString(
            text: *const c_void,
            flags: u32,
            requirement: *mut *const c_void,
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

    fn sysctl_string(name: &str) -> Option<String> {
        let c_name = CString::new(name).ok()?;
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

    pub(super) fn read_macos_build() -> Option<String> {
        sysctl_string("kern.osversion")
    }

    pub(super) fn read_hardware_model() -> Option<String> {
        sysctl_string("hw.model")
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
        let len = unsafe { CFStringGetLength(cf_str) };
        let max_bytes =
            unsafe { CFStringGetMaximumSizeForEncoding(len, K_CF_STRING_ENCODING_UTF8) };
        if max_bytes < 0 {
            return None;
        }
        let cap = usize::try_from(max_bytes).ok()?.checked_add(1)?;
        let mut buf = vec![0u8; cap];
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
    ///
    /// Explicitly passes `kSecCSNoNetworkAccess` (`1 << 29`) to prevent certificate
    /// revocation/OCSP network traffic, and extracts signing metadata strictly from
    /// local code-signature structures without spawning subprocesses.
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
        let Some(url) = CfOwned::new(unsafe {
            CFURLCreateFromFileSystemRepresentation(ptr::null(), raw_bytes.as_ptr(), byte_len, 0)
        }) else {
            info.error = Some("failed to construct CFURL for helper path".to_owned());
            return info;
        };

        let mut static_code_raw: *const c_void = ptr::null();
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

        // Prohibit all network access (OCSP/CRL/notarization lookups) explicitly
        // and enforce strict multi-architecture static validation.
        let validity = unsafe {
            SecStaticCodeCheckValidity(
                static_code.as_ptr(),
                SEC_CS_NO_NETWORK_ACCESS_FLAG
                    | K_SEC_CS_STRICT_VALIDATE
                    | K_SEC_CS_CHECK_ALL_ARCHITECTURES,
                ptr::null(),
            )
        };
        if validity != ERR_SEC_SUCCESS {
            info.error = Some(format!(
                "SecStaticCodeCheckValidity(kSecCSNoNetworkAccess) failed (OSStatus {validity})"
            ));
            // Do not invoke SecCodeCopySigningInformation(kSecCSSigningInformation) after
            // failed offline validation, preserving the strict no-network guarantee.
            return info;
        }
        info.valid = true;

        let mut dict_raw: *const c_void = ptr::null();
        // Offline validity already populated cached trust state under kSecCSNoNetworkAccess.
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

    pub(super) fn verify_static_code_requirement_offline(
        path: &Path,
        requirement_str: &str,
    ) -> Result<()> {
        ensure!(
            !requirement_str.trim().is_empty(),
            "code signing requirement string must not be empty"
        );
        let raw_bytes = path.as_os_str().as_bytes();
        let byte_len = isize::try_from(raw_bytes.len())
            .map_err(|_| anyhow::anyhow!("path length overflow"))?;
        let url = CfOwned::new(unsafe {
            CFURLCreateFromFileSystemRepresentation(ptr::null(), raw_bytes.as_ptr(), byte_len, 0)
        })
        .ok_or_else(|| anyhow::anyhow!("failed to construct CFURL for {}", path.display()))?;

        let mut static_code_raw: *const c_void = ptr::null();
        let status = unsafe {
            SecStaticCodeCreateWithPath(url.as_ptr(), K_SEC_CS_DEFAULT_FLAGS, &mut static_code_raw)
        };
        let static_code = CfOwned::new(static_code_raw).ok_or_else(|| {
            anyhow::anyhow!("SecStaticCodeCreateWithPath failed (OSStatus {status})")
        })?;
        ensure!(
            status == ERR_SEC_SUCCESS,
            "SecStaticCodeCreateWithPath failed (OSStatus {status})"
        );

        let req_bytes = requirement_str.as_bytes();
        let req_len = isize::try_from(req_bytes.len())
            .map_err(|_| anyhow::anyhow!("requirement string length overflow"))?;
        let cf_req_str = CfOwned::new(unsafe {
            CFStringCreateWithBytes(
                ptr::null(),
                req_bytes.as_ptr(),
                req_len,
                K_CF_STRING_ENCODING_UTF8,
                0,
            )
        })
        .ok_or_else(|| anyhow::anyhow!("failed to allocate CFString for requirement"))?;

        let mut req_raw: *const c_void = ptr::null();
        let req_status = unsafe {
            SecRequirementCreateWithString(
                cf_req_str.as_ptr(),
                K_SEC_CS_DEFAULT_FLAGS,
                &mut req_raw,
            )
        };
        let req = CfOwned::new(req_raw).ok_or_else(|| {
            anyhow::anyhow!("SecRequirementCreateWithString failed (OSStatus {req_status})")
        })?;
        ensure!(
            req_status == ERR_SEC_SUCCESS,
            "SecRequirementCreateWithString failed (OSStatus {req_status})"
        );

        let validity = unsafe {
            SecStaticCodeCheckValidity(
                static_code.as_ptr(),
                SEC_CS_NO_NETWORK_ACCESS_FLAG
                    | K_SEC_CS_STRICT_VALIDATE
                    | K_SEC_CS_CHECK_ALL_ARCHITECTURES,
                req.as_ptr(),
            )
        };
        if validity != ERR_SEC_SUCCESS {
            bail!(
                "SecStaticCodeCheckValidity failed offline requirement check for {} (OSStatus {validity})",
                path.display()
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::darwin_vm::manifest::tests::{
        harden_test_tree, sample_manifest, sha, sign_manifest, CLEAN_REV,
    };
    use crate::darwin_vm::permit::tests::{sample_context, sample_permit, sign_permit};
    use crate::darwin_vm::permit::ConsumedPermitStore;
    use crate::darwin_vm::release_policy::tests::{
        sample_eval_context, sample_policy, sample_verified_qualification_receipt, sign_policy,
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
    fn no_network_access_flag_matches_apple_cscommon_constant() {
        assert_eq!(SEC_CS_NO_NETWORK_ACCESS_FLAG, 1u32 << 29);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn native_macos_static_signature_inspection_works_offline_on_system_binary() {
        let sig = macos_native::inspect_static_code_signature_offline(Path::new("/bin/sh"));
        assert!(sig.valid, "expected /bin/sh valid offline: {:?}", sig.error);
        assert!(sig.cdhash_hex.is_some());
        let dr = sig
            .designated_requirement
            .as_deref()
            .expect("/bin/sh must carry a designated requirement");
        verify_static_code_requirement_offline(Path::new("/bin/sh"), dr)
            .expect("/bin/sh must satisfy its own designated requirement offline");
        assert!(
            verify_static_code_requirement_offline(
                Path::new("/bin/sh"),
                "identifier \"com.example.definitely-not-sh\" and anchor apple generic"
            )
            .is_err(),
            "mismatched designated requirement must fail closed offline"
        );
    }

    #[test]
    fn qualification_and_production_predicates_bind_consumed_permit_and_expected_process() {
        let qual_key =
            TestSigningKey::from_seed_byte("qual-1", TrustRootPurpose::Qualification, 0x61);
        let prod_key = TestSigningKey::from_seed_byte("prod-1", TrustRootPurpose::Production, 0x62);

        let (_temp, temp_root) = crate::darwin_vm::manifest::tests::canonical_temp_dir();
        let store = ConsumedPermitStore::init(temp_root.join("permits"), [0x88; 32]).unwrap();
        let verified_adhoc = sign_permit(
            sample_permit("permit-adhoc", HelperSigningMode::AdHoc),
            &qual_key,
        )
        .verify(
            &[qual_key.trusted()],
            &sample_context(HelperSigningMode::AdHoc),
        )
        .unwrap();
        let consumed_adhoc = store
            .consume_once_with_clock(verified_adhoc, "inv-adhoc-1", || Ok(1_765_001_000))
            .unwrap();
        let qual_pred =
            QualificationHelperIdentity::from_consumed_permit(&consumed_adhoc, None, None).unwrap();

        // Developer ID qualification predicate refuses missing Team ID / designated requirement.
        let verified_dev = sign_permit(
            sample_permit("permit-devid", HelperSigningMode::DeveloperId),
            &qual_key,
        )
        .verify(
            &[qual_key.trusted()],
            &sample_context(HelperSigningMode::DeveloperId),
        )
        .unwrap();
        let consumed_dev = store
            .consume_once_with_clock(verified_dev, "inv-dev-1", || Ok(1_765_001_000))
            .unwrap();
        assert!(
            QualificationHelperIdentity::from_consumed_permit(&consumed_dev, None, None).is_err()
        );

        let disk = bound_helper_file();
        let adhoc_sig = adhoc_signature();
        let dev_sig = dev_id_signature();

        let verified_disk_adhoc = qual_pred.verify_on_disk(&disk, &adhoc_sig).unwrap();
        let expected_proc = ExpectedHelperProcess {
            pid: 999,
            start_time_nanos: 1_765_001_000_123_456_789,
        };
        let running_adhoc = RunningHelperIncarnation {
            pid: 999,
            start_time_nanos: 1_765_001_000_123_456_789,
            file_identity: disk.clone(),
            cdhash_hex: sha(b"helper-cdhash"),
            signature: adhoc_sig.clone(),
        };
        qual_pred
            .verify_running(&verified_disk_adhoc, &expected_proc, &running_adhoc)
            .unwrap();

        // Wrong PID fails closed.
        let mut wrong_pid = running_adhoc.clone();
        wrong_pid.pid = 1000;
        assert!(qual_pred
            .verify_running(&verified_disk_adhoc, &expected_proc, &wrong_pid)
            .is_err());

        // Reused PID with changed start_time_nanos fails closed.
        let mut reused_pid = running_adhoc.clone();
        reused_pid.start_time_nanos += 1;
        assert!(qual_pred
            .verify_running(&verified_disk_adhoc, &expected_proc, &reused_pid)
            .is_err());

        // Production predicate rejects ad-hoc signature on disk and running process.
        let verified_receipt = sample_verified_qualification_receipt(&qual_key);
        let prod_policy = sign_policy(sample_policy(1, &verified_receipt), &prod_key);
        let verified_policy = match evaluate_production_policy(
            Some(&prod_policy),
            &[prod_key.trusted()],
            &sample_eval_context(verified_receipt),
        ) {
            ProductionPolicyDecision::Admitted(p) => *p,
            other => panic!("expected admitted policy, got {other:?}"),
        };
        let prod_pred = ProductionHelperIdentity::from_verified_policy(&verified_policy).unwrap();
        assert!(prod_pred.verify_on_disk(&disk, &adhoc_sig).is_err());

        let verified_disk_prod = prod_pred.verify_on_disk(&disk, &dev_sig).unwrap();
        let expected_prod_proc = ExpectedHelperProcess {
            pid: 1001,
            start_time_nanos: 1_765_001_100_987_654_321,
        };
        let running_prod = RunningHelperIncarnation {
            pid: 1001,
            start_time_nanos: 1_765_001_100_987_654_321,
            file_identity: disk.clone(),
            cdhash_hex: sha(b"helper-cdhash"),
            signature: dev_sig.clone(),
        };
        prod_pred
            .verify_running(&verified_disk_prod, &expected_prod_proc, &running_prod)
            .unwrap();

        // Any presence of com.apple.vm.networking (even Bool(false) or String) fails closed.
        for val in [
            EntitlementValue::Bool(true),
            EntitlementValue::Bool(false),
            EntitlementValue::String("denied".to_owned()),
            EntitlementValue::Other,
        ] {
            let mut forbidden_net = dev_sig.clone();
            forbidden_net
                .entitlements
                .insert(DARWIN_VM_FORBIDDEN_NETWORK_ENTITLEMENT.to_owned(), val);
            assert!(prod_pred.verify_on_disk(&disk, &forbidden_net).is_err());
        }

        // Swapped inode fails running-process binding.
        let mut swapped = running_prod;
        swapped.file_identity.ino += 1;
        assert!(prod_pred
            .verify_running(&verified_disk_prod, &expected_prod_proc, &swapped)
            .is_err());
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
    fn offline_observation_refuses_unpinned_helper_unverified_paths_and_side_effects() {
        // 1. Missing helper NEVER reaches offline_verified_unbooted even if manifest+policy pass.
        let missing_helper_snapshot = HostPreflightSnapshot {
            arch: "aarch64".to_owned(),
            macos_build: Some("24D70".to_owned()),
            hardware_model: Some("Mac15,12".to_owned()),
            translation: HostExecutionTranslation::Native,
            hv_support: HostVirtualizationSupport::Supported,
            install_root: InstallRootState::PresentProtected,
            manifest: OfflineManifestState::VerifiedCleanMatch,
            helper_signature: None,
            production_policy: OfflineProductionPolicyState::VerifiedForTuple {
                generation: 2,
                policy_arch: DarwinArch::Aarch64,
                policy_macos_build: "24D70".to_owned(),
                policy_hardware_model: "Mac15,12".to_owned(),
                pinned_team_id: "TEAM123456".to_owned(),
                pinned_designated_requirement:
                    "anchor apple generic and certificate leaf[subject.OU] = \"TEAM123456\""
                        .to_owned(),
                pinned_cdhash_hex: sha(b"helper-cdhash"),
            },
        };
        let obs = evaluate_offline_observation(&missing_helper_snapshot);
        assert_eq!(obs.route_state, "unknown");
        assert_eq!(obs.helper_identity, "unknown");

        // 2. Developer ID helper without matching policy is classified as unpinned (policy_denied).
        let unpinned = HostPreflightSnapshot {
            helper_signature: Some(dev_id_signature()),
            production_policy: OfflineProductionPolicyState::AbsentDenied,
            ..missing_helper_snapshot.clone()
        };
        let obs_unpinned = evaluate_offline_observation(&unpinned);
        assert_eq!(obs_unpinned.helper_identity, "developer_id_unpinned");
        assert_eq!(obs_unpinned.route_state, "policy_denied");

        // 3. Matching host arch/build/model + policy + Developer ID pins reaches offline_verified_unbooted.
        let pinned_ok = HostPreflightSnapshot {
            helper_signature: Some(dev_id_signature()),
            ..missing_helper_snapshot
        };
        let obs_ok = evaluate_offline_observation(&pinned_ok);
        assert_eq!(obs_ok.helper_identity, "production_pinned_valid");
        assert_eq!(obs_ok.route_state, "offline_verified_unbooted");

        // 3b. Incompatible host macOS build, hardware model, or missing host facts refuse offline_verified_unbooted.
        let wrong_build = HostPreflightSnapshot {
            macos_build: Some("24E999".to_owned()),
            ..pinned_ok.clone()
        };
        assert_eq!(
            evaluate_offline_observation(&wrong_build).route_state,
            "policy_denied"
        );
        let wrong_model = HostPreflightSnapshot {
            hardware_model: Some("Mac14,2".to_owned()),
            ..pinned_ok.clone()
        };
        assert_eq!(
            evaluate_offline_observation(&wrong_model).route_state,
            "policy_denied"
        );
        let missing_build = HostPreflightSnapshot {
            macos_build: None,
            ..pinned_ok.clone()
        };
        assert_eq!(
            evaluate_offline_observation(&missing_build).route_state,
            "unknown"
        );
        let missing_model = HostPreflightSnapshot {
            hardware_model: None,
            ..pinned_ok
        };
        assert_eq!(
            evaluate_offline_observation(&missing_model).route_state,
            "unknown"
        );

        // 4. Empty trust-root list NEVER passes manifest-supplied helper path to Security.framework.
        let (_temp, temp_root) = crate::darwin_vm::manifest::tests::canonical_temp_dir();
        let m_key =
            TestSigningKey::from_seed_byte("manifest-1", TrustRootPurpose::ReleaseManifest, 0x71);
        let manifest = sample_manifest(DarwinArch::Aarch64, HelperSigningMode::DeveloperId);
        let signed = sign_manifest(manifest.clone(), &m_key);
        let m_sha = manifest.manifest_sha256().unwrap();
        let pop_root = temp_root.join("vm-root");
        let gen_dir = generation_directory(&pop_root, &m_sha).unwrap();
        fs::create_dir_all(gen_dir.join("libexec")).unwrap();
        fs::write(gen_dir.join("libexec/mars-darwin-vm"), b"helper-binary").unwrap();
        fs::write(pop_root.join("current-generation"), format!("{m_sha}\n")).unwrap();
        fs::write(
            gen_dir.join("darwin-vm-manifest.json"),
            serde_json::to_vec(&signed).unwrap(),
        )
        .unwrap();
        harden_test_tree(&pop_root);

        let host = ExecutableBuildIdentity {
            package_version: "0.3.0".to_owned(),
            source_revision: Some(CLEAN_REV.to_owned()),
            source_state: SourceState::Clean,
            executable_sha256: None,
        };
        let host_evidence = OfflineHostEvidence {
            arch: Some(DarwinArch::Aarch64),
            macos_build: Some("24D70"),
            hardware_model: Some("Mac15,12"),
        };
        let sig_calls = AtomicUsize::new(0);
        let (_, m_state_untrusted, sig_untrusted, p_state_untrusted) = inspect_install_root_offline(
            &pop_root,
            &host,
            &host_evidence,
            &[],
            1,
            Some(1_765_100_000),
            false,
            |_| {
                sig_calls.fetch_add(1, Ordering::SeqCst);
                Some(dev_id_signature())
            },
        );
        assert_eq!(
            sig_calls.load(Ordering::SeqCst),
            0,
            "unverified manifest must never invoke helper signature inspection"
        );
        assert!(matches!(
            m_state_untrusted,
            OfflineManifestState::Unknown(_)
        ));
        assert!(sig_untrusted.is_none());
        assert!(matches!(
            p_state_untrusted,
            OfflineProductionPolicyState::Unknown(_)
        ));

        // 5. With verified trust root + matching helper bytes, helper inspection runs once with zero disk mutations.
        let before_entries: Vec<_> = fs::read_dir(&pop_root)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        let (root_state, m_state, helper_sig, p_state) = inspect_install_root_offline(
            &pop_root,
            &host,
            &host_evidence,
            &[m_key.trusted()],
            1,
            Some(1_765_100_000),
            false,
            |_| {
                sig_calls.fetch_add(1, Ordering::SeqCst);
                Some(dev_id_signature())
            },
        );
        let after_entries: Vec<_> = fs::read_dir(&pop_root)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(before_entries, after_entries);
        assert_eq!(root_state, InstallRootState::PresentProtected);
        assert_eq!(m_state, OfflineManifestState::VerifiedCleanMatch);
        assert!(helper_sig.as_ref().is_some_and(|s| s.valid));
        assert_eq!(p_state, OfflineProductionPolicyState::AbsentDenied);
        assert_eq!(sig_calls.load(Ordering::SeqCst), 1);

        // 6. Tampered helper bytes are rejected BEFORE invoking Security.framework.
        fs::write(gen_dir.join("libexec/mars-darwin-vm"), b"helper-tamper").unwrap();
        harden_test_tree(&pop_root);
        let (_, _, tampered_sig, _) = inspect_install_root_offline(
            &pop_root,
            &host,
            &host_evidence,
            &[m_key.trusted()],
            1,
            Some(1_765_100_000),
            false,
            |_| {
                sig_calls.fetch_add(1, Ordering::SeqCst);
                Some(dev_id_signature())
            },
        );
        assert_eq!(
            sig_calls.load(Ordering::SeqCst),
            1,
            "tampered helper binary must never be passed to Security.framework"
        );
        assert!(tampered_sig.is_some_and(|s| !s.valid));

        // 7. On Unix, a FIFO at current-generation fails immediately without blocking (O_NONBLOCK).
        #[cfg(unix)]
        {
            use std::ffi::CString;
            use std::os::unix::ffi::OsStrExt;
            let fifo_root = temp_root.join("fifo-root");
            fs::create_dir(&fifo_root).unwrap();
            harden_test_tree(&fifo_root);
            let fifo_path = fifo_root.join("current-generation");
            let c_fifo = CString::new(fifo_path.as_os_str().as_bytes()).unwrap();
            assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
            let (_, fifo_m_state, fifo_sig, _) = inspect_install_root_offline(
                &fifo_root,
                &host,
                &host_evidence,
                &[],
                1,
                Some(1_765_100_000),
                false,
                |_| Some(dev_id_signature()),
            );
            assert!(matches!(fifo_m_state, OfflineManifestState::Invalid(_)));
            assert!(fifo_sig.is_none());
        }
    }

    #[test]
    fn separated_trust_roots_and_signed_revocation_floor_enforce_strict_isolation_and_fail_closed()
    {
        use crate::darwin_vm::release_policy::PolicyRevocationV1;
        use crate::darwin_vm::{
            canonical_json_bytes, domain_separated_message, hex_encode, SignatureEnvelopeV1,
            DOMAIN_POLICY_REVOCATION_V1, DOMAIN_PRODUCTION_POLICY_V1, DOMAIN_RELEASE_MANIFEST_V1,
        };
        use ed25519_compact::Seed;

        let m_seed = Seed::new([0x41; 32]);
        let m_kp = ed25519_compact::KeyPair::from_seed(m_seed);
        let m_trust = TrustedEd25519Key {
            key_id: "manifest-root-v1".to_owned(),
            purpose: TrustRootPurpose::ReleaseManifest,
            public_key_hex: hex_encode(m_kp.pk.as_ref()),
        };

        let p_seed = Seed::new([0x42; 32]);
        let p_kp = ed25519_compact::KeyPair::from_seed(p_seed);
        let p_trust = TrustedEd25519Key {
            key_id: "prod-root-v1".to_owned(),
            purpose: TrustRootPurpose::Production,
            public_key_hex: hex_encode(p_kp.pk.as_ref()),
        };

        // Reusing the same Ed25519 public key across manifest and production roots fails closed.
        let dup_prod = TrustedEd25519Key {
            key_id: "prod-reused-pk".to_owned(),
            purpose: TrustRootPurpose::Production,
            public_key_hex: m_trust.public_key_hex.clone(),
        };
        let (_temp, temp_root) = crate::darwin_vm::manifest::tests::canonical_temp_dir();
        let root = temp_root.join("vm-root");
        fs::create_dir(&root).unwrap();
        harden_test_tree(&root);

        let host = ExecutableBuildIdentity {
            package_version: "0.3.0".to_owned(),
            source_revision: Some(CLEAN_REV.to_owned()),
            source_state: SourceState::Clean,
            executable_sha256: Some(sha(b"host-mars-binary")),
        };
        let host_evidence = OfflineHostEvidence {
            arch: Some(DarwinArch::Aarch64),
            macos_build: Some("24E263"),
            hardware_model: Some("MacTest,1"),
        };

        let (_, dup_m, _, dup_p) = inspect_install_root_offline_separated(
            &root,
            &host,
            &host_evidence,
            std::slice::from_ref(&m_trust),
            &[dup_prod],
            1,
            Some(1_765_100_000),
            false,
            |_| Some(dev_id_signature()),
        );
        assert!(matches!(dup_m, OfflineManifestState::Invalid(_)));
        assert!(matches!(
            dup_p,
            OfflineProductionPolicyState::InvalidDenied(_)
        ));

        // Wrong-purpose key in manifest slice fails closed.
        let (_, wrong_m, _, wrong_p) = inspect_install_root_offline_separated(
            &root,
            &host,
            &host_evidence,
            std::slice::from_ref(&p_trust),
            &[],
            1,
            Some(1_765_100_000),
            false,
            |_| Some(dev_id_signature()),
        );
        assert!(matches!(wrong_m, OfflineManifestState::Invalid(_)));
        assert!(matches!(
            wrong_p,
            OfflineProductionPolicyState::InvalidDenied(_)
        ));

        // Build a complete generation + signed manifest + generation-3 production policy.
        let helper_bytes = b"helper-bin-phase5vb";
        let helper_sha = crate::artifacts::state_auth::sha256_hex(helper_bytes);
        let mut manifest = sample_manifest(DarwinArch::Aarch64, HelperSigningMode::DeveloperId);
        manifest.helper.sha256 = helper_sha.clone();
        manifest.helper.size_bytes = helper_bytes.len() as u64;
        let m_canon = canonical_json_bytes(&manifest).unwrap();
        let manifest_sha = crate::artifacts::state_auth::sha256_hex(&m_canon);
        let m_msg = domain_separated_message(DOMAIN_RELEASE_MANIFEST_V1, &m_canon);
        let m_sig = m_kp.sk.sign(&m_msg, None);
        let signed_manifest = SignedDarwinVmReleaseManifestV1 {
            manifest: manifest.clone(),
            signature: SignatureEnvelopeV1 {
                algorithm: "ed25519".to_owned(),
                key_id: m_trust.key_id.clone(),
                signature_hex: hex_encode(m_sig.as_ref()),
            },
        };

        let gen_dir = root.join("generations").join(&manifest_sha);
        fs::create_dir_all(gen_dir.join("libexec")).unwrap();
        fs::write(gen_dir.join("libexec/mars-darwin-vm"), helper_bytes).unwrap();
        fs::write(
            gen_dir.join("darwin-vm-manifest.json"),
            serde_json::to_vec(&signed_manifest).unwrap(),
        )
        .unwrap();
        fs::write(root.join("current-generation"), format!("{manifest_sha}\n")).unwrap();

        let sign_policy = |generation: u64| {
            let policy = ProductionReleasePolicyV1 {
                schema_version: 1,
                generation,
                issued_at_unix_secs: 1_765_000_000,
                expires_at_unix_secs: 1_766_000_000,
                revoked_before_generation: 1,
                macos_build: "24E263".to_owned(),
                hardware_model: "MacTest,1".to_owned(),
                hardware_arch: DarwinArch::Aarch64,
                package_version: manifest.package_version.clone(),
                source_revision: manifest.source_revision.clone(),
                host_mars_sha256: manifest.host_mars.sha256.clone(),
                helper_sha256: manifest.helper.sha256.clone(),
                helper_cdhash_hex: manifest.helper.cdhash_hex.clone(),
                helper_team_id: "TEAM123456".to_owned(),
                helper_designated_requirement:
                    "anchor apple generic and certificate leaf[subject.OU] = \"TEAM123456\""
                        .to_owned(),
                manifest_sha256: manifest_sha.clone(),
                guest_kernel_sha256: manifest.guest_image.kernel.sha256.clone(),
                guest_initrd_sha256: manifest.guest_image.initrd.sha256.clone(),
                guest_rootfs_sha256: manifest.guest_image.rootfs.expanded_sha256.clone(),
                guest_closure_sha256: manifest.guest_image.nix_closure_sha256.clone(),
                protocol_version: 1,
                storage_schema_version: 1,
                runtime_profile: "default".to_owned(),
                network_profile: "none".to_owned(),
                approved_capabilities: vec!["offline_sandbox".to_owned()],
                physical_qualification_receipt_digests: vec!["d".repeat(64)],
            };
            let p_canon = canonical_json_bytes(&policy).unwrap();
            let p_msg = domain_separated_message(DOMAIN_PRODUCTION_POLICY_V1, &p_canon);
            let p_sig = p_kp.sk.sign(&p_msg, None);
            SignedProductionReleasePolicyV1 {
                policy,
                signature: SignatureEnvelopeV1 {
                    algorithm: "ed25519".to_owned(),
                    key_id: p_trust.key_id.clone(),
                    signature_hex: hex_encode(p_sig.as_ref()),
                },
            }
        };

        // Install generation-3 policy (valid before revocation).
        fs::write(
            root.join("policy.json"),
            serde_json::to_vec(&sign_policy(3)).unwrap(),
        )
        .unwrap();
        harden_test_tree(&root);
        let (_, m_ok, _, p_ok) = inspect_install_root_offline_separated(
            &root,
            &host,
            &host_evidence,
            std::slice::from_ref(&m_trust),
            std::slice::from_ref(&p_trust),
            1,
            Some(1_765_100_000),
            false,
            |_| Some(dev_id_signature()),
        );
        assert_eq!(m_ok, OfflineManifestState::VerifiedCleanMatch);
        assert!(matches!(
            p_ok,
            OfflineProductionPolicyState::VerifiedForTuple { generation: 3, .. }
        ));

        // Install signed revocation.json raising floor to 5 -> generation-3 policy must be refused.
        let rev = PolicyRevocationV1 {
            schema_version: 1,
            generation_floor: 5,
            issued_at_unix_secs: 1_765_050_000,
            reason: "revoke generations < 5".to_owned(),
        };
        let r_canon = canonical_json_bytes(&rev).unwrap();
        let r_msg = domain_separated_message(DOMAIN_POLICY_REVOCATION_V1, &r_canon);
        let r_sig = p_kp.sk.sign(&r_msg, None);
        let signed_rev = SignedPolicyRevocationV1 {
            revocation: rev,
            signature: SignatureEnvelopeV1 {
                algorithm: "ed25519".to_owned(),
                key_id: p_trust.key_id.clone(),
                signature_hex: hex_encode(r_sig.as_ref()),
            },
        };
        fs::write(
            root.join(DARWIN_VM_REVOCATION_FILENAME),
            serde_json::to_vec(&signed_rev).unwrap(),
        )
        .unwrap();
        harden_test_tree(&root);
        let (_, _, _, p_revoked) = inspect_install_root_offline_separated(
            &root,
            &host,
            &host_evidence,
            std::slice::from_ref(&m_trust),
            std::slice::from_ref(&p_trust),
            1,
            Some(1_765_100_000),
            false,
            |_| Some(dev_id_signature()),
        );
        assert!(matches!(
            p_revoked,
            OfflineProductionPolicyState::SignatureOnlyUnmatched(_)
        ));

        // Generation-5 policy meets raised revocation floor 5 -> verified!
        fs::write(
            root.join("policy.json"),
            serde_json::to_vec(&sign_policy(5)).unwrap(),
        )
        .unwrap();
        harden_test_tree(&root);
        let (_, _, _, p_gen5) = inspect_install_root_offline_separated(
            &root,
            &host,
            &host_evidence,
            std::slice::from_ref(&m_trust),
            std::slice::from_ref(&p_trust),
            1,
            Some(1_765_100_000),
            false,
            |_| Some(dev_id_signature()),
        );
        assert!(matches!(
            p_gen5,
            OfflineProductionPolicyState::VerifiedForTuple { generation: 5, .. }
        ));

        // Revocation signed by wrong-purpose manifest key fails closed (InvalidDenied).
        let wrong_rev = PolicyRevocationV1 {
            schema_version: 1,
            generation_floor: 9,
            issued_at_unix_secs: 1_765_060_000,
            reason: "wrong purpose key".to_owned(),
        };
        let wr_canon = canonical_json_bytes(&wrong_rev).unwrap();
        let wr_msg = domain_separated_message(DOMAIN_POLICY_REVOCATION_V1, &wr_canon);
        let wr_sig = m_kp.sk.sign(&wr_msg, None);
        let signed_wrong_rev = SignedPolicyRevocationV1 {
            revocation: wrong_rev,
            signature: SignatureEnvelopeV1 {
                algorithm: "ed25519".to_owned(),
                key_id: m_trust.key_id.clone(),
                signature_hex: hex_encode(wr_sig.as_ref()),
            },
        };
        fs::write(
            root.join(DARWIN_VM_REVOCATION_FILENAME),
            serde_json::to_vec(&signed_wrong_rev).unwrap(),
        )
        .unwrap();
        harden_test_tree(&root);
        let (_, _, _, p_wrong_key_rev) = inspect_install_root_offline_separated(
            &root,
            &host,
            &host_evidence,
            std::slice::from_ref(&m_trust),
            std::slice::from_ref(&p_trust),
            1,
            Some(1_765_100_000),
            false,
            |_| Some(dev_id_signature()),
        );
        assert!(matches!(
            p_wrong_key_rev,
            OfflineProductionPolicyState::InvalidDenied(_)
        ));

        // Tampered revocation.json fails closed (InvalidDenied), never silently falling back to floor 1.
        fs::write(
            root.join(DARWIN_VM_REVOCATION_FILENAME),
            b"{\"corrupt\":true}",
        )
        .unwrap();
        harden_test_tree(&root);
        let (_, _, _, p_tampered_rev) = inspect_install_root_offline_separated(
            &root,
            &host,
            &host_evidence,
            &[m_trust],
            &[p_trust],
            1,
            Some(1_765_100_000),
            false,
            |_| Some(dev_id_signature()),
        );
        assert!(matches!(
            p_tampered_rev,
            OfflineProductionPolicyState::InvalidDenied(_)
        ));
    }
}
