//! Deny-by-default detached production release policy and monotonic revocation
//! floor (`plan-v6.md` §1 & §8 5v-e).

use crate::build_identity::{ExecutableBuildIdentity, SourceState};
use crate::darwin_vm::manifest::read_relative_bounded_under_root;
use crate::darwin_vm::permit::{QualificationOutcome, VerifiedQualificationReceipt};
use crate::darwin_vm::{
    canonical_json_bytes, validate_cdhash_hex, validate_git_revision_hex, validate_non_empty_token,
    validate_sha256_hex, verify_domain_signature, DarwinArch, HelperSigningMode,
    SignatureEnvelopeV1, TrustRootPurpose, TrustedEd25519Key, DARWIN_VM_PROTOCOL_VERSION,
    DARWIN_VM_SCHEMA_VERSION, DARWIN_VM_STORAGE_SCHEMA_VERSION, DOMAIN_POLICY_REVOCATION_V1,
    DOMAIN_PRODUCTION_POLICY_V1,
};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

/// Persisted high-water signed revocation watermark filename preventing rollback
/// if a transient `revocation.json` is removed or replaced with an older signed file.
pub const DARWIN_VM_REVOCATION_FLOOR_STATE_FILE: &str = "revocation-floor.json";
const MAX_REVOCATION_STATE_BYTES: u64 = 64 * 1024;

/// Offline-signed detached production policy binding one exact qualified tuple.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProductionReleasePolicyV1 {
    pub schema_version: u32,
    pub generation: u64,
    pub issued_at_unix_secs: u64,
    pub expires_at_unix_secs: u64,
    pub revoked_before_generation: u64,
    pub macos_build: String,
    pub hardware_model: String,
    pub hardware_arch: DarwinArch,
    pub package_version: String,
    pub source_revision: String,
    pub host_mars_sha256: String,
    pub helper_sha256: String,
    pub helper_cdhash_hex: String,
    pub helper_team_id: String,
    pub helper_designated_requirement: String,
    pub manifest_sha256: String,
    pub guest_kernel_sha256: String,
    pub guest_initrd_sha256: String,
    pub guest_rootfs_sha256: String,
    pub guest_closure_sha256: String,
    pub protocol_version: u32,
    pub storage_schema_version: u32,
    pub runtime_profile: String,
    pub network_profile: String,
    pub approved_capabilities: Vec<String>,
    pub physical_qualification_receipt_digests: Vec<String>,
}

impl ProductionReleasePolicyV1 {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.schema_version == DARWIN_VM_SCHEMA_VERSION,
            "unsupported production policy schema_version {}",
            self.schema_version
        );
        ensure!(self.generation > 0, "policy.generation must be positive");
        ensure!(
            self.issued_at_unix_secs > 0 && self.expires_at_unix_secs > self.issued_at_unix_secs,
            "policy validity window must have 0 < issued_at_unix_secs < expires_at_unix_secs"
        );
        ensure!(
            self.generation >= self.revoked_before_generation,
            "policy generation {} is below its own revoked_before_generation {}",
            self.generation,
            self.revoked_before_generation
        );
        validate_non_empty_token(&self.macos_build, "policy.macos_build")?;
        validate_non_empty_token(&self.hardware_model, "policy.hardware_model")?;
        validate_non_empty_token(&self.package_version, "policy.package_version")?;
        validate_git_revision_hex(&self.source_revision, "policy.source_revision")?;
        validate_sha256_hex(&self.host_mars_sha256, "policy.host_mars_sha256")?;
        validate_sha256_hex(&self.helper_sha256, "policy.helper_sha256")?;
        validate_cdhash_hex(&self.helper_cdhash_hex, "policy.helper_cdhash_hex")?;
        validate_non_empty_token(&self.helper_team_id, "policy.helper_team_id")?;
        validate_non_empty_token(
            &self.helper_designated_requirement,
            "policy.helper_designated_requirement",
        )?;
        validate_sha256_hex(&self.manifest_sha256, "policy.manifest_sha256")?;
        validate_sha256_hex(&self.guest_kernel_sha256, "policy.guest_kernel_sha256")?;
        validate_sha256_hex(&self.guest_initrd_sha256, "policy.guest_initrd_sha256")?;
        validate_sha256_hex(&self.guest_rootfs_sha256, "policy.guest_rootfs_sha256")?;
        validate_sha256_hex(&self.guest_closure_sha256, "policy.guest_closure_sha256")?;
        ensure!(
            self.protocol_version == DARWIN_VM_PROTOCOL_VERSION,
            "policy.protocol_version {} does not match supported {}",
            self.protocol_version,
            DARWIN_VM_PROTOCOL_VERSION
        );
        ensure!(
            self.storage_schema_version == DARWIN_VM_STORAGE_SCHEMA_VERSION,
            "policy.storage_schema_version {} does not match supported {}",
            self.storage_schema_version,
            DARWIN_VM_STORAGE_SCHEMA_VERSION
        );
        validate_non_empty_token(&self.runtime_profile, "policy.runtime_profile")?;
        validate_non_empty_token(&self.network_profile, "policy.network_profile")?;
        ensure!(
            !self.approved_capabilities.is_empty(),
            "policy.approved_capabilities must not be empty"
        );
        let mut caps = BTreeSet::new();
        for (idx, cap) in self.approved_capabilities.iter().enumerate() {
            validate_non_empty_token(cap, &format!("policy.approved_capabilities[{idx}]"))?;
            ensure!(
                caps.insert(cap.as_str()),
                "duplicate capability '{cap}' in policy.approved_capabilities"
            );
        }
        ensure!(
            !self.physical_qualification_receipt_digests.is_empty(),
            "production policy requires at least one physical qualification receipt digest"
        );
        let mut receipts = BTreeSet::new();
        for (idx, digest) in self
            .physical_qualification_receipt_digests
            .iter()
            .enumerate()
        {
            validate_sha256_hex(
                digest,
                &format!("policy.physical_qualification_receipt_digests[{idx}]"),
            )?;
            ensure!(
                receipts.insert(digest.as_str()),
                "duplicate physical qualification receipt digest '{digest}'"
            );
        }
        Ok(())
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        canonical_json_bytes(self)
    }

    pub fn policy_sha256(&self) -> Result<String> {
        Ok(crate::artifacts::state_auth::sha256_hex(
            &self.canonical_bytes()?,
        ))
    }
}

/// Signed envelope around [`ProductionReleasePolicyV1`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedProductionReleasePolicyV1 {
    pub policy: ProductionReleasePolicyV1,
    pub signature: SignatureEnvelopeV1,
}

/// Signed higher-generation revocation raising the local monotonic floor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyRevocationV1 {
    pub schema_version: u32,
    pub generation_floor: u64,
    pub issued_at_unix_secs: u64,
    pub reason: String,
}

impl PolicyRevocationV1 {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.schema_version == DARWIN_VM_SCHEMA_VERSION,
            "unsupported revocation schema_version {}",
            self.schema_version
        );
        ensure!(
            self.generation_floor > 0,
            "revocation.generation_floor must be positive"
        );
        ensure!(
            self.issued_at_unix_secs > 0,
            "revocation.issued_at_unix_secs must be positive"
        );
        validate_non_empty_token(&self.reason, "revocation.reason")?;
        Ok(())
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        canonical_json_bytes(self)
    }
}

/// Signed envelope around [`PolicyRevocationV1`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedPolicyRevocationV1 {
    pub revocation: PolicyRevocationV1,
    pub signature: SignatureEnvelopeV1,
}

impl SignedPolicyRevocationV1 {
    /// Verifies a signed revocation under the production-only trust root and
    /// returns the effective monotonic generation floor (`max(base_floor,
    /// revocation.generation_floor)`), suitable for offline boot/doctor loads.
    pub fn verify_floor(&self, trusted_keys: &[TrustedEd25519Key], base_floor: u64) -> Result<u64> {
        self.revocation.validate()?;
        let canonical = self.revocation.canonical_bytes()?;
        verify_domain_signature(
            DOMAIN_POLICY_REVOCATION_V1,
            &canonical,
            &self.signature,
            trusted_keys,
            TrustRootPurpose::Production,
        )?;
        Ok(base_floor.max(self.revocation.generation_floor))
    }

    /// Verifies a signed revocation under the production-only trust root and
    /// returns the strictly raised monotonic generation floor.
    pub fn verify_and_raise_floor(
        &self,
        trusted_keys: &[TrustedEd25519Key],
        current_floor: u64,
    ) -> Result<u64> {
        let effective = self.verify_floor(trusted_keys, current_floor)?;
        ensure!(
            self.revocation.generation_floor > current_floor,
            "revocation generation_floor {} must strictly exceed current floor {}",
            self.revocation.generation_floor,
            current_floor
        );
        Ok(effective)
    }
}

/// Protected local high-water store for verified [`SignedPolicyRevocationV1`]
/// watermarks, preventing policy rollback even if a transient `revocation.json`
/// is deleted or replaced with an older validly signed revocation.
#[derive(Clone, Debug)]
pub struct MonotonicRevocationFloorStore {
    state_dir: PathBuf,
    require_root_owned: bool,
}

impl MonotonicRevocationFloorStore {
    pub fn new(state_dir: impl Into<PathBuf>, require_root_owned: bool) -> Self {
        Self {
            state_dir: state_dir.into(),
            require_root_owned,
        }
    }

    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    /// Reads and cryptographically verifies the persisted high-water revocation
    /// watermark (if present), returning `max(compiled_floor, persisted_floor)`.
    /// Fails closed on tampering, symlink redirection, wrong key, or unreadable file.
    pub fn load_floor(
        &self,
        trusted_keys: &[TrustedEd25519Key],
        compiled_floor: u64,
    ) -> Result<u64> {
        let Some(bytes) = read_relative_bounded_under_root(
            &self.state_dir,
            &[DARWIN_VM_REVOCATION_FLOOR_STATE_FILE],
            MAX_REVOCATION_STATE_BYTES,
            self.require_root_owned,
        )?
        else {
            return Ok(compiled_floor);
        };
        let signed: SignedPolicyRevocationV1 = serde_json::from_slice(&bytes)
            .context("parse persisted revocation-floor.json watermark")?;
        signed.verify_floor(trusted_keys, compiled_floor)
    }

    /// Verifies `candidate` against `trusted_keys`, refuses any rollback below
    /// the persisted/compiled floor, and atomically persists the raised
    /// [`SignedPolicyRevocationV1`] watermark when it exceeds the current floor.
    pub fn advance_with_revocation(
        &self,
        candidate: &SignedPolicyRevocationV1,
        trusted_keys: &[TrustedEd25519Key],
        compiled_floor: u64,
    ) -> Result<u64> {
        let current = self.load_floor(trusted_keys, compiled_floor)?;
        let candidate_floor = candidate.verify_floor(trusted_keys, 0)?;
        ensure!(
            candidate_floor >= current,
            "refusing revocation floor rollback from {} to {}",
            current,
            candidate_floor
        );
        if candidate_floor > current {
            let encoded = canonical_json_bytes(candidate)?;
            self.write_watermark_atomic(&encoded)?;
        }
        Ok(candidate_floor)
    }

    #[cfg(unix)]
    fn write_watermark_atomic(&self, encoded: &[u8]) -> Result<()> {
        use std::ffi::CString;
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        use std::os::unix::ffi::OsStrExt;

        let ancestry_ok = crate::darwin_vm::manifest::verify_directory_ancestry_protected(
            &self.state_dir,
            self.require_root_owned,
        )?;
        ensure!(
            ancestry_ok,
            "revocation floor store {} failed protected ancestry/ownership checks",
            self.state_dir.display()
        );
        let dir_c = CString::new(self.state_dir.as_os_str().as_bytes())
            .context("NUL in revocation floor state_dir")?;
        // SAFETY: `dir_c` is NUL-terminated; O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC pins a real dir.
        let dir_raw = unsafe {
            libc::open(
                dir_c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if dir_raw < 0 {
            return Err(std::io::Error::last_os_error()).with_context(|| {
                format!(
                    "open revocation floor store dir {}",
                    self.state_dir.display()
                )
            });
        }
        // SAFETY: `dir_raw` is a newly opened valid directory fd.
        let dir_fd = unsafe { OwnedFd::from_raw_fd(dir_raw) };
        let tmp_name = format!(
            ".revocation-floor.tmp-{}-{}",
            std::process::id(),
            crate::artifacts::state_auth::sha256_hex(encoded)
                .get(..12)
                .unwrap_or("0")
        );
        let tmp_c = CString::new(tmp_name.as_str()).context("NUL in temp watermark name")?;
        let target_c =
            CString::new(DARWIN_VM_REVOCATION_FLOOR_STATE_FILE).context("NUL in watermark name")?;
        // SAFETY: `dir_fd` is valid; O_CREAT|O_EXCL|O_NOFOLLOW prevents clobbering or symlink follows.
        let tmp_raw = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                tmp_c.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o644 as libc::c_uint,
            )
        };
        if tmp_raw < 0 {
            return Err(std::io::Error::last_os_error())
                .context("create temporary revocation-floor watermark");
        }
        // SAFETY: `tmp_raw` is a newly opened valid file descriptor.
        let mut tmp_file = unsafe { fs::File::from_raw_fd(tmp_raw) };
        let write_res = (|| -> Result<()> {
            tmp_file
                .write_all(encoded)
                .context("write revocation-floor watermark")?;
            tmp_file
                .sync_all()
                .context("fsync revocation-floor watermark")?;
            Ok(())
        })();
        drop(tmp_file);
        if let Err(err) = write_res {
            // SAFETY: best-effort cleanup of the temp file we just created.
            unsafe { libc::unlinkat(dir_fd.as_raw_fd(), tmp_c.as_ptr(), 0) };
            return Err(err);
        }
        // SAFETY: atomic rename within the verified retained directory fd.
        if unsafe {
            libc::renameat(
                dir_fd.as_raw_fd(),
                tmp_c.as_ptr(),
                dir_fd.as_raw_fd(),
                target_c.as_ptr(),
            )
        } != 0
        {
            let err = std::io::Error::last_os_error();
            unsafe { libc::unlinkat(dir_fd.as_raw_fd(), tmp_c.as_ptr(), 0) };
            return Err(err).context("rename revocation-floor watermark atomically");
        }
        // SAFETY: `dir_fd` is a valid directory fd.
        if unsafe { libc::fsync(dir_fd.as_raw_fd()) } != 0 {
            return Err(std::io::Error::last_os_error())
                .context("fsync revocation-floor store directory");
        }
        Ok(())
    }

    #[cfg(not(unix))]
    fn write_watermark_atomic(&self, encoded: &[u8]) -> Result<()> {
        ensure!(
            !self.require_root_owned,
            "root-owned revocation floor store requires Unix/macOS"
        );
        let target = self.state_dir.join(DARWIN_VM_REVOCATION_FLOOR_STATE_FILE);
        let tmp = self
            .state_dir
            .join(format!(".revocation-floor.tmp-{}", std::process::id()));
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .context("create temporary revocation-floor watermark")?;
        file.write_all(encoded)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, &target).context("rename revocation-floor watermark")?;
        Ok(())
    }
}

/// Complete live host, tuple, profile, capability, and receipt context required
/// for full production admission.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProductionPolicyEvaluationContext {
    pub macos_build: String,
    pub hardware_model: String,
    pub hardware_arch: DarwinArch,
    pub host_identity: ExecutableBuildIdentity,
    pub host_mars_sha256: String,
    pub helper_sha256: String,
    pub helper_cdhash_hex: String,
    pub manifest_sha256: String,
    pub guest_kernel_sha256: String,
    pub guest_initrd_sha256: String,
    pub guest_rootfs_sha256: String,
    pub guest_closure_sha256: String,
    pub requested_runtime_profile: String,
    pub requested_network_profile: String,
    pub requested_capabilities: Vec<String>,
    /// Authenticated physical qualification receipts independently verified via
    /// [`crate::darwin_vm::permit::SignedQualificationReceiptV1::verify_passed_evidence`]
    /// against the separate `Qualification` trust root.
    pub verified_qualification_receipts: Vec<VerifiedQualificationReceipt>,
    pub local_generation_floor: u64,
    pub now_unix_secs: u64,
}

/// Cryptographically verified production policy admitted for the complete scope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedProductionPolicy {
    policy: ProductionReleasePolicyV1,
    policy_sha256: String,
}

impl VerifiedProductionPolicy {
    pub fn policy(&self) -> &ProductionReleasePolicyV1 {
        &self.policy
    }

    pub fn policy_sha256(&self) -> &str {
        &self.policy_sha256
    }
}

/// Deny-by-default admission outcome for production embedded-VM execution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProductionPolicyDecision {
    Admitted(Box<VerifiedProductionPolicy>),
    Denied { code: &'static str, detail: String },
}

/// Evaluates an optional detached production policy under strict deny-by-default rules.
///
/// Missing policy, qualification-only keys, expired/revoked generations, dirty host
/// builds, missing physical receipts, unapproved capabilities/profiles, or any mismatch
/// in macOS build, hardware model/architecture, or artifact digests all deny.
pub fn evaluate_production_policy(
    installed_policy: Option<&SignedProductionReleasePolicyV1>,
    trusted_keys: &[TrustedEd25519Key],
    ctx: &ProductionPolicyEvaluationContext,
) -> ProductionPolicyDecision {
    let Some(signed) = installed_policy else {
        return ProductionPolicyDecision::Denied {
            code: "no_installed_production_policy",
            detail: "embedded Darwin VM admission is denied by default until a signed detached production policy is installed".to_owned(),
        };
    };

    match verify_production_policy_inner(signed, trusted_keys, ctx) {
        Ok(verified) => ProductionPolicyDecision::Admitted(Box::new(verified)),
        Err((code, detail)) => ProductionPolicyDecision::Denied { code, detail },
    }
}

fn verify_production_policy_inner(
    signed: &SignedProductionReleasePolicyV1,
    trusted_keys: &[TrustedEd25519Key],
    ctx: &ProductionPolicyEvaluationContext,
) -> std::result::Result<VerifiedProductionPolicy, (&'static str, String)> {
    signed
        .policy
        .validate()
        .map_err(|e| ("invalid_policy_schema", e.to_string()))?;
    let canonical = signed
        .policy
        .canonical_bytes()
        .map_err(|e| ("canonicalization_failed", e.to_string()))?;
    verify_domain_signature(
        DOMAIN_PRODUCTION_POLICY_V1,
        &canonical,
        &signed.signature,
        trusted_keys,
        TrustRootPurpose::Production,
    )
    .map_err(|e| ("signature_verification_failed", e.to_string()))?;

    let p = &signed.policy;
    if p.generation < ctx.local_generation_floor {
        return Err((
            "policy_revoked_by_floor",
            format!(
                "policy generation {} is below local monotonic revocation floor {}",
                p.generation, ctx.local_generation_floor
            ),
        ));
    }
    if ctx.now_unix_secs < p.issued_at_unix_secs || ctx.now_unix_secs >= p.expires_at_unix_secs {
        return Err((
            "policy_outside_validity_window",
            format!(
                "current timestamp {} is outside policy validity [{}..{})",
                ctx.now_unix_secs, p.issued_at_unix_secs, p.expires_at_unix_secs
            ),
        ));
    }
    if ctx.host_identity.source_state != SourceState::Clean {
        return Err((
            "host_source_not_clean",
            format!(
                "host build identity must be clean, got {:?}",
                ctx.host_identity.source_state
            ),
        ));
    }
    let host_rev = ctx.host_identity.source_revision.as_deref().ok_or((
        "host_revision_missing",
        "host source_revision is absent".to_owned(),
    ))?;
    if host_rev != p.source_revision || ctx.host_identity.package_version != p.package_version {
        return Err((
            "source_identity_mismatch",
            "host package version or source revision does not match production policy".to_owned(),
        ));
    }
    if p.macos_build != ctx.macos_build {
        return Err((
            "macos_build_mismatch",
            format!(
                "host macOS build '{}' does not match policy '{}'",
                ctx.macos_build, p.macos_build
            ),
        ));
    }
    if p.hardware_model != ctx.hardware_model {
        return Err((
            "hardware_model_mismatch",
            format!(
                "host hardware model '{}' does not match policy '{}'",
                ctx.hardware_model, p.hardware_model
            ),
        ));
    }
    if p.hardware_arch != ctx.hardware_arch {
        return Err((
            "hardware_arch_mismatch",
            format!(
                "host arch '{}' does not match policy '{}'",
                ctx.hardware_arch.as_str(),
                p.hardware_arch.as_str()
            ),
        ));
    }
    if p.runtime_profile != ctx.requested_runtime_profile {
        return Err((
            "runtime_profile_mismatch",
            format!(
                "requested runtime_profile '{}' does not match policy '{}'",
                ctx.requested_runtime_profile, p.runtime_profile
            ),
        ));
    }
    if p.network_profile != ctx.requested_network_profile {
        return Err((
            "network_profile_mismatch",
            format!(
                "requested network_profile '{}' does not match policy '{}'",
                ctx.requested_network_profile, p.network_profile
            ),
        ));
    }
    if ctx.requested_capabilities.is_empty() {
        return Err((
            "requested_capabilities_empty",
            "at least one requested capability must be declared".to_owned(),
        ));
    }
    let approved_caps: BTreeSet<&str> =
        p.approved_capabilities.iter().map(String::as_str).collect();
    for cap in &ctx.requested_capabilities {
        if !approved_caps.contains(cap.as_str()) {
            return Err((
                "capability_not_approved",
                format!("capability '{cap}' is not approved by production policy"),
            ));
        }
    }
    for required_digest in &p.physical_qualification_receipt_digests {
        let Some(matched) = ctx
            .verified_qualification_receipts
            .iter()
            .find(|verified| verified.receipt_sha256() == required_digest.as_str())
        else {
            return Err((
                "missing_verified_physical_receipt",
                format!(
                    "required physical qualification receipt digest '{required_digest}' is unverified or absent"
                ),
            ));
        };
        let r = matched.receipt();
        if r.outcome != QualificationOutcome::Passed
            || r.artifact_tuple.helper_signing_mode != HelperSigningMode::DeveloperId
            || r.architecture != p.hardware_arch
            || r.macos_build != p.macos_build
            || r.artifact_tuple.manifest_sha256 != p.manifest_sha256
            || r.artifact_tuple.host_mars_sha256 != p.host_mars_sha256
            || r.artifact_tuple.helper_sha256 != p.helper_sha256
            || r.artifact_tuple.helper_cdhash_hex != p.helper_cdhash_hex
            || r.artifact_tuple.kernel_sha256 != p.guest_kernel_sha256
            || r.artifact_tuple.initrd_sha256 != p.guest_initrd_sha256
            || r.artifact_tuple.rootfs_sha256 != p.guest_rootfs_sha256
        {
            return Err((
                "physical_receipt_scope_mismatch",
                format!(
                    "verified qualification receipt '{required_digest}' does not match production policy scope, Developer ID signing mode, or artifact tuple"
                ),
            ));
        }
    }
    for (label, expected, actual) in [
        (
            "host_mars_sha256",
            p.host_mars_sha256.as_str(),
            ctx.host_mars_sha256.as_str(),
        ),
        (
            "helper_sha256",
            p.helper_sha256.as_str(),
            ctx.helper_sha256.as_str(),
        ),
        (
            "helper_cdhash_hex",
            p.helper_cdhash_hex.as_str(),
            ctx.helper_cdhash_hex.as_str(),
        ),
        (
            "manifest_sha256",
            p.manifest_sha256.as_str(),
            ctx.manifest_sha256.as_str(),
        ),
        (
            "guest_kernel_sha256",
            p.guest_kernel_sha256.as_str(),
            ctx.guest_kernel_sha256.as_str(),
        ),
        (
            "guest_initrd_sha256",
            p.guest_initrd_sha256.as_str(),
            ctx.guest_initrd_sha256.as_str(),
        ),
        (
            "guest_rootfs_sha256",
            p.guest_rootfs_sha256.as_str(),
            ctx.guest_rootfs_sha256.as_str(),
        ),
        (
            "guest_closure_sha256",
            p.guest_closure_sha256.as_str(),
            ctx.guest_closure_sha256.as_str(),
        ),
    ] {
        if expected != actual {
            return Err((
                "artifact_tuple_mismatch",
                format!("production policy {label} mismatch"),
            ));
        }
    }

    let policy_sha256 = crate::artifacts::state_auth::sha256_hex(&canonical);
    Ok(VerifiedProductionPolicy {
        policy: p.clone(),
        policy_sha256,
    })
}

/// Structural and signature-only verification of a detached production policy
/// against the pinned production trust root.
///
/// Does NOT establish runtime admission, expiry, revocation floor, hardware match,
/// tuple match, or physical receipt presence; callers must never treat this result
/// as admission eligibility.
pub fn verify_detached_policy_signature_only(
    signed: &SignedProductionReleasePolicyV1,
    trusted_keys: &[TrustedEd25519Key],
) -> Result<String> {
    signed.policy.validate()?;
    let canonical = signed
        .policy
        .canonical_bytes()
        .context("encode production policy")?;
    verify_domain_signature(
        DOMAIN_PRODUCTION_POLICY_V1,
        &canonical,
        &signed.signature,
        trusted_keys,
        TrustRootPurpose::Production,
    )?;
    Ok(crate::artifacts::state_auth::sha256_hex(&canonical))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::darwin_vm::manifest::tests::{sha, CLEAN_REV};
    use crate::darwin_vm::permit::{
        QualificationArtifactTuple, QualificationPhase, QualificationReceiptV1,
        SignedQualificationReceiptV1,
    };
    use crate::darwin_vm::test_keys::TestSigningKey;
    use crate::darwin_vm::DOMAIN_QUALIFICATION_RECEIPT_V1;
    use std::collections::BTreeMap;

    pub(crate) fn sample_verified_qualification_receipt(
        qual_key: &TestSigningKey,
    ) -> VerifiedQualificationReceipt {
        let receipt = QualificationReceiptV1 {
            schema_version: DARWIN_VM_SCHEMA_VERSION,
            permit_id: "permit-5ve-001".to_owned(),
            permit_sha256: sha(b"permit-5ve-001"),
            invocation_id: "inv-qual-5ve-1".to_owned(),
            physical_host_id: "mac-studio-m4-01".to_owned(),
            host_boot_uuid: "8a9b3c4d-1234-4567-89ab-cdef01234567".to_owned(),
            macos_build: "24D70".to_owned(),
            architecture: DarwinArch::Aarch64,
            phase: QualificationPhase::Phase5vE,
            artifact_tuple: QualificationArtifactTuple {
                manifest_sha256: sha(b"manifest"),
                host_mars_sha256: sha(b"host-mars-binary"),
                helper_sha256: sha(b"helper-binary"),
                helper_cdhash_hex: sha(b"helper-cdhash"),
                helper_signing_mode: HelperSigningMode::DeveloperId,
                kernel_sha256: sha(b"linux-kernel"),
                initrd_sha256: sha(b"linux-initrd"),
                rootfs_sha256: sha(b"linux-rootfs"),
            },
            fixtures_executed: vec!["phase-5ve-matrix".to_owned()],
            outcome: QualificationOutcome::Passed,
            evidence_digests: BTreeMap::from([("matrix.json".to_owned(), sha(b"matrix"))]),
            recorded_at_unix_secs: 1_765_050_000,
        };
        let bytes = receipt.canonical_bytes().unwrap();
        let signed = SignedQualificationReceiptV1 {
            receipt,
            signature: qual_key.sign_domain(DOMAIN_QUALIFICATION_RECEIPT_V1, &bytes),
        };
        signed
            .verify_passed_evidence(&[qual_key.trusted()])
            .unwrap()
    }

    pub(crate) fn sample_policy(
        generation: u64,
        verified_receipt: &VerifiedQualificationReceipt,
    ) -> ProductionReleasePolicyV1 {
        ProductionReleasePolicyV1 {
            schema_version: DARWIN_VM_SCHEMA_VERSION,
            generation,
            issued_at_unix_secs: 1_765_000_000,
            expires_at_unix_secs: 1_767_592_000,
            revoked_before_generation: 1,
            macos_build: "24D70".to_owned(),
            hardware_model: "Mac15,12".to_owned(),
            hardware_arch: DarwinArch::Aarch64,
            package_version: "0.3.0".to_owned(),
            source_revision: CLEAN_REV.to_owned(),
            host_mars_sha256: sha(b"host-mars-binary"),
            helper_sha256: sha(b"helper-binary"),
            helper_cdhash_hex: sha(b"helper-cdhash"),
            helper_team_id: "TEAM123456".to_owned(),
            helper_designated_requirement:
                "anchor apple generic and certificate leaf[subject.OU] = \"TEAM123456\"".to_owned(),
            manifest_sha256: sha(b"manifest"),
            guest_kernel_sha256: sha(b"linux-kernel"),
            guest_initrd_sha256: sha(b"linux-initrd"),
            guest_rootfs_sha256: sha(b"linux-rootfs"),
            guest_closure_sha256: sha(b"nix-closure"),
            protocol_version: DARWIN_VM_PROTOCOL_VERSION,
            storage_schema_version: DARWIN_VM_STORAGE_SCHEMA_VERSION,
            runtime_profile: "strict_offline_v1".to_owned(),
            network_profile: "none".to_owned(),
            approved_capabilities: vec!["offline_run".to_owned()],
            physical_qualification_receipt_digests: vec![verified_receipt
                .receipt_sha256()
                .to_owned()],
        }
    }

    pub(crate) fn sample_eval_context(
        verified_receipt: VerifiedQualificationReceipt,
    ) -> ProductionPolicyEvaluationContext {
        ProductionPolicyEvaluationContext {
            macos_build: "24D70".to_owned(),
            hardware_model: "Mac15,12".to_owned(),
            hardware_arch: DarwinArch::Aarch64,
            host_identity: ExecutableBuildIdentity {
                package_version: "0.3.0".to_owned(),
                source_revision: Some(CLEAN_REV.to_owned()),
                source_state: SourceState::Clean,
                executable_sha256: Some(sha(b"host-mars-binary")),
            },
            host_mars_sha256: sha(b"host-mars-binary"),
            helper_sha256: sha(b"helper-binary"),
            helper_cdhash_hex: sha(b"helper-cdhash"),
            manifest_sha256: sha(b"manifest"),
            guest_kernel_sha256: sha(b"linux-kernel"),
            guest_initrd_sha256: sha(b"linux-initrd"),
            guest_rootfs_sha256: sha(b"linux-rootfs"),
            guest_closure_sha256: sha(b"nix-closure"),
            requested_runtime_profile: "strict_offline_v1".to_owned(),
            requested_network_profile: "none".to_owned(),
            requested_capabilities: vec!["offline_run".to_owned()],
            verified_qualification_receipts: vec![verified_receipt],
            local_generation_floor: 1,
            now_unix_secs: 1_765_100_000,
        }
    }

    pub(crate) fn sign_policy(
        policy: ProductionReleasePolicyV1,
        key: &TestSigningKey,
    ) -> SignedProductionReleasePolicyV1 {
        let bytes = policy.canonical_bytes().unwrap();
        let signature = key.sign_domain(DOMAIN_PRODUCTION_POLICY_V1, &bytes);
        SignedProductionReleasePolicyV1 { policy, signature }
    }

    #[test]
    fn production_policy_is_deny_by_default_and_enforces_complete_scope() {
        let prod_key = TestSigningKey::from_seed_byte("prod-1", TrustRootPurpose::Production, 0x51);
        let qual_key =
            TestSigningKey::from_seed_byte("qual-1", TrustRootPurpose::Qualification, 0x52);
        let keys = [prod_key.trusted(), qual_key.trusted()];
        let verified_receipt = sample_verified_qualification_receipt(&qual_key);
        let ctx = sample_eval_context(verified_receipt.clone());

        assert!(matches!(
            evaluate_production_policy(None, &keys, &ctx),
            ProductionPolicyDecision::Denied {
                code: "no_installed_production_policy",
                ..
            }
        ));

        let qual_signed = sign_policy(sample_policy(2, &verified_receipt), &qual_key);
        assert!(matches!(
            evaluate_production_policy(Some(&qual_signed), &keys, &ctx),
            ProductionPolicyDecision::Denied {
                code: "signature_verification_failed",
                ..
            }
        ));

        let prod_signed = sign_policy(sample_policy(2, &verified_receipt), &prod_key);
        assert!(matches!(
            evaluate_production_policy(Some(&prod_signed), &keys, &ctx),
            ProductionPolicyDecision::Admitted(_)
        ));

        // Hardware model mismatch denies.
        let mut wrong_model = ctx.clone();
        wrong_model.hardware_model = "Mac14,2".to_owned();
        assert!(matches!(
            evaluate_production_policy(Some(&prod_signed), &keys, &wrong_model),
            ProductionPolicyDecision::Denied {
                code: "hardware_model_mismatch",
                ..
            }
        ));

        // Unapproved capability denies.
        let mut extra_cap = ctx.clone();
        extra_cap
            .requested_capabilities
            .push("online_publish".to_owned());
        assert!(matches!(
            evaluate_production_policy(Some(&prod_signed), &keys, &extra_cap),
            ProductionPolicyDecision::Denied {
                code: "capability_not_approved",
                ..
            }
        ));

        // Missing verified physical qualification receipt denies.
        let mut missing_receipt = ctx;
        missing_receipt.verified_qualification_receipts.clear();
        assert!(matches!(
            evaluate_production_policy(Some(&prod_signed), &keys, &missing_receipt),
            ProductionPolicyDecision::Denied {
                code: "missing_verified_physical_receipt",
                ..
            }
        ));

        // Non-passing qualification receipt cannot produce VerifiedQualificationReceipt.
        let mut failed_raw = verified_receipt.receipt().clone();
        failed_raw.outcome = QualificationOutcome::Failed;
        let failed_bytes = failed_raw.canonical_bytes().unwrap();
        let failed_signed = SignedQualificationReceiptV1 {
            receipt: failed_raw,
            signature: qual_key.sign_domain(DOMAIN_QUALIFICATION_RECEIPT_V1, &failed_bytes),
        };
        assert!(failed_signed
            .verify_passed_evidence(&[qual_key.trusted()])
            .is_err());

        // Mismatched-tuple verified receipt (e.g. different manifest) denies admission.
        let mut other_raw = verified_receipt.receipt().clone();
        other_raw.artifact_tuple.manifest_sha256 = sha(b"different-manifest");
        let other_bytes = other_raw.canonical_bytes().unwrap();
        let other_verified = SignedQualificationReceiptV1 {
            receipt: other_raw,
            signature: qual_key.sign_domain(DOMAIN_QUALIFICATION_RECEIPT_V1, &other_bytes),
        }
        .verify_passed_evidence(&[qual_key.trusted()])
        .unwrap();
        let mut policy_with_other = sample_policy(2, &other_verified);
        policy_with_other.manifest_sha256 = sha(b"manifest");
        let signed_mismatch = sign_policy(policy_with_other, &prod_key);
        let ctx_other = sample_eval_context(other_verified);
        assert!(matches!(
            evaluate_production_policy(Some(&signed_mismatch), &keys, &ctx_other),
            ProductionPolicyDecision::Denied {
                code: "physical_receipt_scope_mismatch",
                ..
            }
        ));

        // Passing receipt using AdHoc helper signing mode is rejected for production admission.
        let mut adhoc_raw = verified_receipt.receipt().clone();
        adhoc_raw.artifact_tuple.helper_signing_mode = HelperSigningMode::AdHoc;
        let adhoc_bytes = adhoc_raw.canonical_bytes().unwrap();
        let adhoc_verified = SignedQualificationReceiptV1 {
            receipt: adhoc_raw,
            signature: qual_key.sign_domain(DOMAIN_QUALIFICATION_RECEIPT_V1, &adhoc_bytes),
        }
        .verify_passed_evidence(&[qual_key.trusted()])
        .unwrap();
        let policy_with_adhoc = sample_policy(2, &adhoc_verified);
        let signed_adhoc = sign_policy(policy_with_adhoc, &prod_key);
        let ctx_adhoc = sample_eval_context(adhoc_verified);
        assert!(matches!(
            evaluate_production_policy(Some(&signed_adhoc), &keys, &ctx_adhoc),
            ProductionPolicyDecision::Denied {
                code: "physical_receipt_scope_mismatch",
                ..
            }
        ));
    }

    #[test]
    fn monotonic_revocation_blocks_older_policy_reactivation_and_drift_denies() {
        let prod_key = TestSigningKey::from_seed_byte("prod-1", TrustRootPurpose::Production, 0x51);
        let qual_key =
            TestSigningKey::from_seed_byte("qual-1", TrustRootPurpose::Qualification, 0x52);
        let keys = [prod_key.trusted()];
        let verified_receipt = sample_verified_qualification_receipt(&qual_key);
        let signed = sign_policy(sample_policy(2, &verified_receipt), &prod_key);
        let mut ctx = sample_eval_context(verified_receipt);

        let revocation = PolicyRevocationV1 {
            schema_version: DARWIN_VM_SCHEMA_VERSION,
            generation_floor: 3,
            issued_at_unix_secs: 1_765_100_000,
            reason: "supersede generation 2 after security update".to_owned(),
        };
        let rev_bytes = revocation.canonical_bytes().unwrap();
        let signed_rev = SignedPolicyRevocationV1 {
            revocation,
            signature: prod_key.sign_domain(DOMAIN_POLICY_REVOCATION_V1, &rev_bytes),
        };
        let raised_floor = signed_rev
            .verify_and_raise_floor(&keys, ctx.local_generation_floor)
            .unwrap();
        assert_eq!(raised_floor, 3);
        assert!(signed_rev
            .verify_and_raise_floor(&keys, raised_floor)
            .is_err());

        ctx.local_generation_floor = raised_floor;
        assert!(matches!(
            evaluate_production_policy(Some(&signed), &keys, &ctx),
            ProductionPolicyDecision::Denied {
                code: "policy_revoked_by_floor",
                ..
            }
        ));

        ctx.local_generation_floor = 1;
        ctx.macos_build = "24E100".to_owned();
        assert!(matches!(
            evaluate_production_policy(Some(&signed), &keys, &ctx),
            ProductionPolicyDecision::Denied {
                code: "macos_build_mismatch",
                ..
            }
        ));

        ctx.macos_build = "24D70".to_owned();
        ctx.helper_sha256 = sha(b"substituted-helper");
        assert!(matches!(
            evaluate_production_policy(Some(&signed), &keys, &ctx),
            ProductionPolicyDecision::Denied {
                code: "artifact_tuple_mismatch",
                ..
            }
        ));

        // Durable MonotonicRevocationFloorStore persists high-water mark and blocks rollback.
        let (_temp, temp_root) = crate::darwin_vm::manifest::tests::canonical_temp_dir();
        let store_dir = temp_root.join("floor-store");
        fs::create_dir(&store_dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&store_dir, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let store = MonotonicRevocationFloorStore::new(&store_dir, false);
        assert_eq!(store.load_floor(&keys, 1).unwrap(), 1);
        assert_eq!(
            store
                .advance_with_revocation(&signed_rev, &keys, 1)
                .unwrap(),
            3
        );
        assert_eq!(store.load_floor(&keys, 1).unwrap(), 3);

        // Older validly signed revocation with lower floor (2 < 3) is refused.
        let older_rev = PolicyRevocationV1 {
            schema_version: DARWIN_VM_SCHEMA_VERSION,
            generation_floor: 2,
            issued_at_unix_secs: 1_765_050_000,
            reason: "older lower floor".to_owned(),
        };
        let older_bytes = older_rev.canonical_bytes().unwrap();
        let signed_older = SignedPolicyRevocationV1 {
            revocation: older_rev,
            signature: prod_key.sign_domain(DOMAIN_POLICY_REVOCATION_V1, &older_bytes),
        };
        assert!(store
            .advance_with_revocation(&signed_older, &keys, 1)
            .is_err());
        assert_eq!(store.load_floor(&keys, 1).unwrap(), 3);

        // Tampering with persisted revocation-floor.json fails closed.
        fs::write(
            store_dir.join(DARWIN_VM_REVOCATION_FLOOR_STATE_FILE),
            b"{\"tampered\":true}",
        )
        .unwrap();
        assert!(store.load_floor(&keys, 1).is_err());
    }
}
