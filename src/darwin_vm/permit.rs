//! Signed qualification permits, durable single-use permit consumption, and
//! domain-separated qualification outcome receipts (`plan-v6.md` §1 & §8).

use crate::darwin_vm::{
    canonical_json_bytes, validate_cdhash_hex, validate_non_empty_token, validate_sha256_hex,
    verify_domain_signature, DarwinArch, HelperSigningMode, SignatureEnvelopeV1, TrustRootPurpose,
    TrustedEd25519Key, DARWIN_VM_MAX_ROOTFS_BYTES, DARWIN_VM_SCHEMA_VERSION,
    DOMAIN_CONSUMED_PERMIT_V1, DOMAIN_QUALIFICATION_PERMIT_V1, DOMAIN_QUALIFICATION_RECEIPT_V1,
};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;

/// Qualification phase explicitly authorized by a single-use permit.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QualificationPhase {
    Phase5vB,
    Phase5vC,
    Phase5vD,
    Phase5vE,
}

/// Resource and timing ceilings bound into a qualification permit.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QualificationBounds {
    pub max_vcpus: u32,
    pub max_memory_bytes: u64,
    pub max_disk_bytes: u64,
    pub max_transfer_bytes: u64,
    pub max_execution_seconds: u64,
    pub max_hold_seconds: u64,
    pub max_stop_seconds: u64,
    pub max_absolute_lifetime_seconds: u64,
}

impl QualificationBounds {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.max_vcpus > 0 && self.max_vcpus <= 64,
            "bounds.max_vcpus must be in 1..=64"
        );
        ensure!(
            self.max_memory_bytes >= 256 * 1024 * 1024,
            "bounds.max_memory_bytes must be at least 256 MiB"
        );
        ensure!(
            self.max_disk_bytes > 0 && self.max_disk_bytes <= 64 * 1024 * 1024 * 1024,
            "bounds.max_disk_bytes must be in (0, 64 GiB]"
        );
        ensure!(
            self.max_transfer_bytes > 0 && self.max_transfer_bytes <= DARWIN_VM_MAX_ROOTFS_BYTES,
            "bounds.max_transfer_bytes must be positive and below 5 GiB"
        );
        ensure!(
            self.max_execution_seconds > 0,
            "bounds.max_execution_seconds must be positive"
        );
        ensure!(
            self.max_hold_seconds > 0,
            "bounds.max_hold_seconds must be positive"
        );
        ensure!(
            self.max_stop_seconds > 0,
            "bounds.max_stop_seconds must be positive"
        );
        ensure!(
            self.max_absolute_lifetime_seconds >= self.max_execution_seconds,
            "bounds.max_absolute_lifetime_seconds must be >= max_execution_seconds"
        );
        Ok(())
    }
}

/// Exact artifact tuple bound into a qualification permit and receipt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QualificationArtifactTuple {
    pub manifest_sha256: String,
    pub host_mars_sha256: String,
    pub helper_sha256: String,
    pub helper_cdhash_hex: String,
    pub helper_signing_mode: HelperSigningMode,
    pub kernel_sha256: String,
    pub initrd_sha256: String,
    pub rootfs_sha256: String,
}

impl QualificationArtifactTuple {
    pub fn validate(&self) -> Result<()> {
        validate_sha256_hex(&self.manifest_sha256, "artifact_tuple.manifest_sha256")?;
        validate_sha256_hex(&self.host_mars_sha256, "artifact_tuple.host_mars_sha256")?;
        validate_sha256_hex(&self.helper_sha256, "artifact_tuple.helper_sha256")?;
        validate_cdhash_hex(&self.helper_cdhash_hex, "artifact_tuple.helper_cdhash_hex")?;
        validate_sha256_hex(&self.kernel_sha256, "artifact_tuple.kernel_sha256")?;
        validate_sha256_hex(&self.initrd_sha256, "artifact_tuple.initrd_sha256")?;
        validate_sha256_hex(&self.rootfs_sha256, "artifact_tuple.rootfs_sha256")?;
        Ok(())
    }
}

/// Canonical single-use, expiring qualification permit payload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QualificationPermitV1 {
    pub schema_version: u32,
    pub permit_id: String,
    pub owner_authorization: String,
    pub physical_host_id: String,
    pub host_boot_uuid: String,
    pub architecture: DarwinArch,
    pub phase: QualificationPhase,
    pub artifact_tuple: QualificationArtifactTuple,
    pub allowed_fixtures: Vec<String>,
    pub allowed_operations: Vec<String>,
    pub bounds: QualificationBounds,
    pub issued_at_unix_secs: u64,
    pub expires_at_unix_secs: u64,
}

impl QualificationPermitV1 {
    /// Maximum qualification permit lifetime (24 hours) to enforce short-lived bounds.
    pub const MAX_LIFETIME_SECS: u64 = 24 * 60 * 60;

    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.schema_version == DARWIN_VM_SCHEMA_VERSION,
            "unsupported permit schema_version {}; expected {DARWIN_VM_SCHEMA_VERSION}",
            self.schema_version
        );
        validate_non_empty_token(&self.permit_id, "permit.permit_id")?;
        validate_non_empty_token(&self.owner_authorization, "permit.owner_authorization")?;
        validate_non_empty_token(&self.physical_host_id, "permit.physical_host_id")?;
        validate_non_empty_token(&self.host_boot_uuid, "permit.host_boot_uuid")?;
        self.artifact_tuple.validate()?;
        ensure!(
            !self.allowed_fixtures.is_empty(),
            "permit.allowed_fixtures must not be empty"
        );
        validate_unique_tokens(&self.allowed_fixtures, "permit.allowed_fixtures")?;
        ensure!(
            !self.allowed_operations.is_empty(),
            "permit.allowed_operations must not be empty"
        );
        validate_unique_tokens(&self.allowed_operations, "permit.allowed_operations")?;
        self.bounds.validate()?;
        ensure!(
            self.issued_at_unix_secs > 0 && self.expires_at_unix_secs > self.issued_at_unix_secs,
            "permit validity window must have 0 < issued_at_unix_secs < expires_at_unix_secs"
        );
        ensure!(
            self.expires_at_unix_secs - self.issued_at_unix_secs <= Self::MAX_LIFETIME_SECS,
            "permit lifetime exceeds maximum of {} seconds",
            Self::MAX_LIFETIME_SECS
        );
        Ok(())
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        canonical_json_bytes(self)
    }

    pub fn permit_sha256(&self) -> Result<String> {
        Ok(crate::artifacts::state_auth::sha256_hex(
            &self.canonical_bytes()?,
        ))
    }
}

/// Signed envelope around [`QualificationPermitV1`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedQualificationPermitV1 {
    pub permit: QualificationPermitV1,
    pub signature: SignatureEnvelopeV1,
}

/// Current host/boot/tuple context required to admit a qualification permit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PermitAdmissionContext {
    pub physical_host_id: String,
    pub host_boot_uuid: String,
    pub architecture: DarwinArch,
    pub phase: QualificationPhase,
    pub artifact_tuple: QualificationArtifactTuple,
    pub requested_fixture: String,
    pub requested_operation: String,
    pub now_unix_secs: u64,
}

/// Verified qualification permit bound to one exact host, boot, phase, and tuple.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedQualificationPermit {
    permit: QualificationPermitV1,
    permit_sha256: String,
}

impl VerifiedQualificationPermit {
    pub fn permit(&self) -> &QualificationPermitV1 {
        &self.permit
    }

    pub fn permit_sha256(&self) -> &str {
        &self.permit_sha256
    }
}

impl SignedQualificationPermitV1 {
    /// Verifies the permit signature under the separate qualification trust root
    /// and binds it strictly to the exact host, boot, architecture, phase, tuple,
    /// fixture, operation, and current time.
    pub fn verify(
        &self,
        trusted_keys: &[TrustedEd25519Key],
        context: &PermitAdmissionContext,
    ) -> Result<VerifiedQualificationPermit> {
        self.permit.validate()?;
        let canonical = self.permit.canonical_bytes()?;
        verify_domain_signature(
            DOMAIN_QUALIFICATION_PERMIT_V1,
            &canonical,
            &self.signature,
            trusted_keys,
            TrustRootPurpose::Qualification,
        )?;
        ensure!(
            context.now_unix_secs >= self.permit.issued_at_unix_secs,
            "qualification permit is not yet valid"
        );
        ensure!(
            context.now_unix_secs < self.permit.expires_at_unix_secs,
            "qualification permit has expired"
        );
        ensure!(
            self.permit.physical_host_id == context.physical_host_id,
            "qualification permit physical_host_id mismatch"
        );
        ensure!(
            self.permit.host_boot_uuid == context.host_boot_uuid,
            "qualification permit host_boot_uuid mismatch"
        );
        ensure!(
            self.permit.architecture == context.architecture,
            "qualification permit architecture mismatch"
        );
        ensure!(
            self.permit.phase == context.phase,
            "qualification permit phase mismatch"
        );
        ensure!(
            self.permit.artifact_tuple == context.artifact_tuple,
            "qualification permit artifact_tuple mismatch"
        );
        ensure!(
            self.permit
                .allowed_fixtures
                .iter()
                .any(|f| f == &context.requested_fixture),
            "fixture '{}' is not authorized by qualification permit",
            context.requested_fixture
        );
        ensure!(
            self.permit
                .allowed_operations
                .iter()
                .any(|op| op == &context.requested_operation),
            "operation '{}' is not authorized by qualification permit",
            context.requested_operation
        );
        let permit_sha256 = crate::artifacts::state_auth::sha256_hex(&canonical);
        Ok(VerifiedQualificationPermit {
            permit: self.permit.clone(),
            permit_sha256,
        })
    }
}

/// Durable consumption record installed atomically under the host-wide consumed-permit
/// lock before any authorized side effect (helper spawn, `HelperBound`, seed creation).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsumedPermitRecordV1 {
    pub schema_version: u32,
    pub permit_id: String,
    pub permit_sha256: String,
    pub invocation_id: String,
    pub host_boot_uuid: String,
    pub phase: QualificationPhase,
    pub manifest_sha256: String,
    pub helper_sha256: String,
    pub consumed_at_unix_secs: u64,
    pub record_mac_hex: String,
}

impl ConsumedPermitRecordV1 {
    pub fn canonical_body_bytes(&self) -> Result<Vec<u8>> {
        #[derive(Serialize)]
        struct Body<'a> {
            schema_version: u32,
            permit_id: &'a str,
            permit_sha256: &'a str,
            invocation_id: &'a str,
            host_boot_uuid: &'a str,
            phase: QualificationPhase,
            manifest_sha256: &'a str,
            helper_sha256: &'a str,
            consumed_at_unix_secs: u64,
        }
        canonical_json_bytes(&Body {
            schema_version: self.schema_version,
            permit_id: &self.permit_id,
            permit_sha256: &self.permit_sha256,
            invocation_id: &self.invocation_id,
            host_boot_uuid: &self.host_boot_uuid,
            phase: self.phase,
            manifest_sha256: &self.manifest_sha256,
            helper_sha256: &self.helper_sha256,
            consumed_at_unix_secs: self.consumed_at_unix_secs,
        })
    }

    fn compute_mac(key: &[u8; 32], body: &[u8]) -> String {
        let mut msg = Vec::with_capacity(DOMAIN_CONSUMED_PERMIT_V1.len() + body.len());
        msg.extend_from_slice(DOMAIN_CONSUMED_PERMIT_V1);
        msg.extend_from_slice(body);
        // Keyed SHA-256 HMAC construction using the repository's SHA-256 primitive.
        hmac_sha256_hex(key, &msg)
    }

    pub fn new_authenticated(
        verified: &VerifiedQualificationPermit,
        invocation_id: &str,
        consumed_at_unix_secs: u64,
        store_key: &[u8; 32],
    ) -> Result<Self> {
        validate_non_empty_token(invocation_id, "invocation_id")?;
        let permit = verified.permit();
        let mut record = Self {
            schema_version: DARWIN_VM_SCHEMA_VERSION,
            permit_id: permit.permit_id.clone(),
            permit_sha256: verified.permit_sha256().to_owned(),
            invocation_id: invocation_id.to_owned(),
            host_boot_uuid: permit.host_boot_uuid.clone(),
            phase: permit.phase,
            manifest_sha256: permit.artifact_tuple.manifest_sha256.clone(),
            helper_sha256: permit.artifact_tuple.helper_sha256.clone(),
            consumed_at_unix_secs,
            record_mac_hex: String::new(),
        };
        let body = record.canonical_body_bytes()?;
        record.record_mac_hex = Self::compute_mac(store_key, &body);
        Ok(record)
    }

    pub fn verify_authenticated(&self, store_key: &[u8; 32]) -> Result<()> {
        ensure!(
            self.schema_version == DARWIN_VM_SCHEMA_VERSION,
            "unsupported consumed permit schema_version {}",
            self.schema_version
        );
        validate_non_empty_token(&self.permit_id, "consumed.permit_id")?;
        validate_sha256_hex(&self.permit_sha256, "consumed.permit_sha256")?;
        validate_non_empty_token(&self.invocation_id, "consumed.invocation_id")?;
        validate_non_empty_token(&self.host_boot_uuid, "consumed.host_boot_uuid")?;
        validate_sha256_hex(&self.manifest_sha256, "consumed.manifest_sha256")?;
        validate_sha256_hex(&self.helper_sha256, "consumed.helper_sha256")?;
        validate_sha256_hex(&self.record_mac_hex, "consumed.record_mac_hex")?;
        let expected = Self::compute_mac(store_key, &self.canonical_body_bytes()?);
        ensure!(
            constant_time_eq(expected.as_bytes(), self.record_mac_hex.as_bytes()),
            "consumed permit record authentication failed (possible tampering or corruption)"
        );
        Ok(())
    }
}

/// Host-wide durable consumed-permit store enforcing upfront single-use consumption
/// by BOTH `permit_id` and `permit_sha256`.
///
/// Any duplicate ID, duplicate digest, malformed/unauthenticated entry, or
/// uncertain durability fails closed and refuses admission.
pub struct ConsumedPermitStore {
    root: PathBuf,
    store_key: [u8; 32],
}

impl ConsumedPermitStore {
    const RECORDS_DIR: &'static str = "records";

    /// Opens an existing store directory without creating it.
    pub fn open_existing(root: impl Into<PathBuf>, store_key: [u8; 32]) -> Result<Self> {
        let root = root.into();
        let meta = fs::symlink_metadata(&root)
            .with_context(|| format!("consumed permit store {} missing", root.display()))?;
        ensure!(
            !meta.file_type().is_symlink() && meta.file_type().is_dir(),
            "consumed permit store {} must be a real directory",
            root.display()
        );
        let records = root.join(Self::RECORDS_DIR);
        let rmeta = fs::symlink_metadata(&records).with_context(|| {
            format!("consumed permit records dir {} missing", records.display())
        })?;
        ensure!(
            !rmeta.file_type().is_symlink() && rmeta.file_type().is_dir(),
            "consumed permit records dir {} must be a real directory",
            records.display()
        );
        Ok(Self { root, store_key })
    }

    /// Initializes a new store directory with owner-private permissions (for setup/tests).
    pub fn init(root: impl Into<PathBuf>, store_key: [u8; 32]) -> Result<Self> {
        let root = root.into();
        fs::create_dir_all(root.join(Self::RECORDS_DIR))
            .with_context(|| format!("create consumed permit store {}", root.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&root, fs::Permissions::from_mode(0o700))?;
            fs::set_permissions(
                root.join(Self::RECORDS_DIR),
                fs::Permissions::from_mode(0o700),
            )?;
        }
        Self::open_existing(root, store_key)
    }

    /// Loads and authenticates every existing consumed-permit record.
    /// Any unreadable, non-regular, or unauthenticated entry fails closed.
    pub fn load_all_authenticated(&self) -> Result<Vec<ConsumedPermitRecordV1>> {
        let records_dir = self.root.join(Self::RECORDS_DIR);
        let mut records = Vec::new();
        for entry in fs::read_dir(&records_dir)
            .with_context(|| format!("list consumed permit store {}", records_dir.display()))?
        {
            let entry = entry.context("read consumed permit store entry")?;
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)
                .with_context(|| format!("lstat consumed permit record {}", path.display()))?;
            ensure!(
                !meta.file_type().is_symlink() && meta.file_type().is_file(),
                "ambiguous non-regular entry in consumed permit store: {}",
                path.display()
            );
            ensure!(
                meta.len() > 0 && meta.len() <= 64 * 1024,
                "consumed permit record {} has invalid size {}",
                path.display(),
                meta.len()
            );
            let bytes = fs::read(&path)
                .with_context(|| format!("read consumed permit record {}", path.display()))?;
            let record: ConsumedPermitRecordV1 = serde_json::from_slice(&bytes)
                .with_context(|| format!("parse consumed permit record {}", path.display()))?;
            record.verify_authenticated(&self.store_key)?;
            records.push(record);
        }
        Ok(records)
    }

    /// Atomically checks BOTH `permit_id` and `permit_sha256` against all prior records,
    /// writes and fsyncs one authenticated consumption record, and fsyncs the directory.
    ///
    /// Callers in 5v-b must hold the host-wide exclusive consumed-permit kernel lock
    /// across this entire call.
    pub fn consume_once(
        &self,
        verified: &VerifiedQualificationPermit,
        invocation_id: &str,
        consumed_at_unix_secs: u64,
    ) -> Result<ConsumedPermitRecordV1> {
        let existing = self.load_all_authenticated()?;
        let permit = verified.permit();
        let digest = verified.permit_sha256();
        for prior in &existing {
            ensure!(
                prior.permit_id != permit.permit_id,
                "qualification permit_id '{}' was already consumed by invocation '{}'",
                permit.permit_id,
                prior.invocation_id
            );
            ensure!(
                prior.permit_sha256 != digest,
                "qualification permit digest '{}' was already consumed by invocation '{}'",
                digest,
                prior.invocation_id
            );
        }
        let record = ConsumedPermitRecordV1::new_authenticated(
            verified,
            invocation_id,
            consumed_at_unix_secs,
            &self.store_key,
        )?;
        let encoded = canonical_json_bytes(&record)?;
        let records_dir = self.root.join(Self::RECORDS_DIR);
        let file_name = format!("{digest}.json");
        let target_path = records_dir.join(&file_name);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&target_path)
            .with_context(|| {
                format!(
                    "create single-use consumed permit record {} (possible concurrent replay)",
                    target_path.display()
                )
            })?;
        file.write_all(&encoded)
            .context("write consumed permit record")?;
        file.sync_all().context("fsync consumed permit record")?;
        drop(file);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&target_path, fs::Permissions::from_mode(0o600))?;
            sync_directory(&records_dir)?;
        }
        Ok(record)
    }
}

/// Outcome recorded in a domain-separated qualification receipt.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QualificationOutcome {
    Passed,
    Failed,
    Aborted,
}

/// Signed qualification outcome receipt (separate signing domain from permits & policies).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QualificationReceiptV1 {
    pub schema_version: u32,
    pub permit_id: String,
    pub permit_sha256: String,
    pub invocation_id: String,
    pub physical_host_id: String,
    pub host_boot_uuid: String,
    pub macos_build: String,
    pub architecture: DarwinArch,
    pub phase: QualificationPhase,
    pub artifact_tuple: QualificationArtifactTuple,
    pub fixtures_executed: Vec<String>,
    pub outcome: QualificationOutcome,
    pub evidence_digests: BTreeMap<String, String>,
    pub recorded_at_unix_secs: u64,
}

impl QualificationReceiptV1 {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.schema_version == DARWIN_VM_SCHEMA_VERSION,
            "unsupported qualification receipt schema_version {}",
            self.schema_version
        );
        validate_non_empty_token(&self.permit_id, "receipt.permit_id")?;
        validate_sha256_hex(&self.permit_sha256, "receipt.permit_sha256")?;
        validate_non_empty_token(&self.invocation_id, "receipt.invocation_id")?;
        validate_non_empty_token(&self.physical_host_id, "receipt.physical_host_id")?;
        validate_non_empty_token(&self.host_boot_uuid, "receipt.host_boot_uuid")?;
        validate_non_empty_token(&self.macos_build, "receipt.macos_build")?;
        self.artifact_tuple.validate()?;
        ensure!(
            !self.fixtures_executed.is_empty(),
            "receipt.fixtures_executed must not be empty"
        );
        validate_unique_tokens(&self.fixtures_executed, "receipt.fixtures_executed")?;
        ensure!(
            !self.evidence_digests.is_empty(),
            "receipt.evidence_digests must not be empty"
        );
        for (name, digest) in &self.evidence_digests {
            validate_non_empty_token(name, "receipt.evidence_digests.key")?;
            validate_sha256_hex(digest, &format!("receipt.evidence_digests[{name}]"))?;
        }
        ensure!(
            self.recorded_at_unix_secs > 0,
            "receipt.recorded_at_unix_secs must be positive"
        );
        Ok(())
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        canonical_json_bytes(self)
    }

    pub fn receipt_sha256(&self) -> Result<String> {
        Ok(crate::artifacts::state_auth::sha256_hex(
            &self.canonical_bytes()?,
        ))
    }
}

/// Signed envelope around [`QualificationReceiptV1`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedQualificationReceiptV1 {
    pub receipt: QualificationReceiptV1,
    pub signature: SignatureEnvelopeV1,
}

impl SignedQualificationReceiptV1 {
    pub fn verify(&self, trusted_keys: &[TrustedEd25519Key]) -> Result<String> {
        self.receipt.validate()?;
        let canonical = self.receipt.canonical_bytes()?;
        verify_domain_signature(
            DOMAIN_QUALIFICATION_RECEIPT_V1,
            &canonical,
            &self.signature,
            trusted_keys,
            TrustRootPurpose::Qualification,
        )?;
        Ok(crate::artifacts::state_auth::sha256_hex(&canonical))
    }
}

fn validate_unique_tokens(values: &[String], field: &str) -> Result<()> {
    let mut seen = BTreeSet::new();
    for (idx, value) in values.iter().enumerate() {
        validate_non_empty_token(value, &format!("{field}[{idx}]"))?;
        ensure!(
            seen.insert(value.as_str()),
            "duplicate entry '{value}' in {field}"
        );
    }
    Ok(())
}

fn hmac_sha256_hex(key: &[u8; 32], message: &[u8]) -> String {
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..32 {
        ipad[i] ^= key[i];
        opad[i] ^= key[i];
    }
    let mut inner = Vec::with_capacity(64 + message.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(message);
    let inner_hash = crate::artifacts::state_auth::sha256_bytes(&inner);

    let mut outer = [0u8; 96];
    outer[..64].copy_from_slice(&opad);
    outer[64..].copy_from_slice(&inner_hash);
    crate::artifacts::state_auth::sha256_hex(&outer)
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&a, &b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

#[cfg(unix)]
fn sync_directory(path: &std::path::Path) -> Result<()> {
    let dir = std::fs::File::open(path)
        .with_context(|| format!("open dir {} for fsync", path.display()))?;
    dir.sync_all()
        .with_context(|| format!("fsync dir {}", path.display()))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::darwin_vm::manifest::tests::sha;
    use crate::darwin_vm::test_keys::TestSigningKey;

    pub(crate) fn sample_tuple(signing_mode: HelperSigningMode) -> QualificationArtifactTuple {
        QualificationArtifactTuple {
            manifest_sha256: sha(b"manifest"),
            host_mars_sha256: sha(b"host-mars-binary"),
            helper_sha256: sha(b"helper-binary"),
            helper_cdhash_hex: sha(b"helper-cdhash"),
            helper_signing_mode: signing_mode,
            kernel_sha256: sha(b"linux-kernel"),
            initrd_sha256: sha(b"linux-initrd"),
            rootfs_sha256: sha(b"linux-rootfs"),
        }
    }

    pub(crate) fn sample_permit(
        permit_id: &str,
        signing_mode: HelperSigningMode,
    ) -> QualificationPermitV1 {
        QualificationPermitV1 {
            schema_version: DARWIN_VM_SCHEMA_VERSION,
            permit_id: permit_id.to_owned(),
            owner_authorization: "owner-approval-2026-12-16-issue-1117".to_owned(),
            physical_host_id: "mac-studio-m4-01".to_owned(),
            host_boot_uuid: "8a9b3c4d-1234-4567-89ab-cdef01234567".to_owned(),
            architecture: DarwinArch::Aarch64,
            phase: QualificationPhase::Phase5vB,
            artifact_tuple: sample_tuple(signing_mode),
            allowed_fixtures: vec!["boot-teardown".to_owned()],
            allowed_operations: vec!["boot_only".to_owned()],
            bounds: QualificationBounds {
                max_vcpus: 4,
                max_memory_bytes: 4 * 1024 * 1024 * 1024,
                max_disk_bytes: 8 * 1024 * 1024 * 1024,
                max_transfer_bytes: 64 * 1024 * 1024,
                max_execution_seconds: 300,
                max_hold_seconds: 120,
                max_stop_seconds: 30,
                max_absolute_lifetime_seconds: 600,
            },
            issued_at_unix_secs: 1_765_000_000,
            expires_at_unix_secs: 1_765_003_600,
        }
    }

    pub(crate) fn sample_context(signing_mode: HelperSigningMode) -> PermitAdmissionContext {
        PermitAdmissionContext {
            physical_host_id: "mac-studio-m4-01".to_owned(),
            host_boot_uuid: "8a9b3c4d-1234-4567-89ab-cdef01234567".to_owned(),
            architecture: DarwinArch::Aarch64,
            phase: QualificationPhase::Phase5vB,
            artifact_tuple: sample_tuple(signing_mode),
            requested_fixture: "boot-teardown".to_owned(),
            requested_operation: "boot_only".to_owned(),
            now_unix_secs: 1_765_001_000,
        }
    }

    pub(crate) fn sign_permit(
        permit: QualificationPermitV1,
        key: &TestSigningKey,
    ) -> SignedQualificationPermitV1 {
        let bytes = permit.canonical_bytes().unwrap();
        let signature = key.sign_domain(DOMAIN_QUALIFICATION_PERMIT_V1, &bytes);
        SignedQualificationPermitV1 { permit, signature }
    }

    #[test]
    fn qualification_permit_verifies_and_enforces_single_use_by_id_and_digest() {
        let qual_key =
            TestSigningKey::from_seed_byte("qual-1", TrustRootPurpose::Qualification, 0x41);
        let prod_key = TestSigningKey::from_seed_byte("prod-1", TrustRootPurpose::Production, 0x42);
        let keys = [qual_key.trusted(), prod_key.trusted()];

        let permit = sample_permit("permit-001", HelperSigningMode::AdHoc);
        let signed = sign_permit(permit.clone(), &qual_key);
        let ctx = sample_context(HelperSigningMode::AdHoc);
        let verified = signed.verify(&keys, &ctx).unwrap();

        // Production key cannot sign qualification permits.
        let bad_key_signed = sign_permit(permit.clone(), &prod_key);
        assert!(bad_key_signed.verify(&keys, &ctx).is_err());

        // Expired permit fails closed.
        let mut expired_ctx = ctx.clone();
        expired_ctx.now_unix_secs = permit.expires_at_unix_secs;
        assert!(signed.verify(&keys, &expired_ctx).is_err());

        // Different boot UUID fails closed.
        let mut rebooted_ctx = ctx.clone();
        rebooted_ctx.host_boot_uuid = "different-boot-uuid".to_owned();
        assert!(signed.verify(&keys, &rebooted_ctx).is_err());

        // Single-use durable consumption rejects replay by same digest AND by same permit_id.
        let temp = tempfile::tempdir().unwrap();
        let store = ConsumedPermitStore::init(temp.path().join("permits"), [0x77; 32]).unwrap();
        let rec = store
            .consume_once(&verified, "inv-1", 1_765_001_000)
            .unwrap();
        assert_eq!(rec.permit_id, "permit-001");

        // Same permit replayed -> refused.
        assert!(store
            .consume_once(&verified, "inv-2", 1_765_001_005)
            .is_err());

        // Different payload reusing the same permit_id -> refused.
        let mut same_id = sample_permit("permit-001", HelperSigningMode::AdHoc);
        same_id.owner_authorization = "owner-approval-second".to_owned();
        let verified_same_id = sign_permit(same_id, &qual_key).verify(&keys, &ctx).unwrap();
        assert_ne!(verified_same_id.permit_sha256(), verified.permit_sha256());
        assert!(store
            .consume_once(&verified_same_id, "inv-3", 1_765_001_010)
            .is_err());

        // Tampered/ambiguous record in store fails closed for unrelated permits too.
        fs::write(temp.path().join("permits/records/stray.json"), b"corrupt").unwrap();
        let fresh = sign_permit(
            sample_permit("permit-002", HelperSigningMode::AdHoc),
            &qual_key,
        )
        .verify(&keys, &ctx)
        .unwrap();
        assert!(store.consume_once(&fresh, "inv-4", 1_765_001_020).is_err());
    }

    #[test]
    fn qualification_receipt_uses_distinct_signing_domain() {
        let qual_key =
            TestSigningKey::from_seed_byte("qual-1", TrustRootPurpose::Qualification, 0x41);
        let receipt = QualificationReceiptV1 {
            schema_version: DARWIN_VM_SCHEMA_VERSION,
            permit_id: "permit-001".to_owned(),
            permit_sha256: sha(b"permit-001"),
            invocation_id: "inv-1".to_owned(),
            physical_host_id: "mac-studio-m4-01".to_owned(),
            host_boot_uuid: "8a9b3c4d-1234-4567-89ab-cdef01234567".to_owned(),
            macos_build: "24D70".to_owned(),
            architecture: DarwinArch::Aarch64,
            phase: QualificationPhase::Phase5vB,
            artifact_tuple: sample_tuple(HelperSigningMode::DeveloperId),
            fixtures_executed: vec!["boot-teardown".to_owned()],
            outcome: QualificationOutcome::Passed,
            evidence_digests: BTreeMap::from([("teardown.json".to_owned(), sha(b"teardown"))]),
            recorded_at_unix_secs: 1_765_001_500,
        };
        let bytes = receipt.canonical_bytes().unwrap();
        let signed = SignedQualificationReceiptV1 {
            receipt: receipt.clone(),
            signature: qual_key.sign_domain(DOMAIN_QUALIFICATION_RECEIPT_V1, &bytes),
        };
        let digest = signed.verify(&[qual_key.trusted()]).unwrap();
        assert_eq!(digest, receipt.receipt_sha256().unwrap());

        // Permit-domain signature cannot verify as a qualification receipt.
        let wrong_domain = SignedQualificationReceiptV1 {
            receipt,
            signature: qual_key.sign_domain(DOMAIN_QUALIFICATION_PERMIT_V1, &bytes),
        };
        assert!(wrong_domain.verify(&[qual_key.trusted()]).is_err());
    }
}
