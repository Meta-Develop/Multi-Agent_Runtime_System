//! Signed qualification permits, locked durable single-use permit consumption,
//! and domain-separated qualification outcome receipts (`plan-v6.md` §1 & §8).

use crate::darwin_vm::manifest::verify_directory_ancestry_protected;
use crate::darwin_vm::{
    canonical_json_bytes, validate_cdhash_hex, validate_non_empty_token, validate_sha256_hex,
    verify_domain_signature, DarwinArch, HelperSigningMode, SignatureEnvelopeV1, TrustRootPurpose,
    TrustedEd25519Key, DARWIN_VM_MAX_ROOTFS_BYTES, DARWIN_VM_SCHEMA_VERSION,
    DOMAIN_CONSUMED_PERMIT_V1, DOMAIN_QUALIFICATION_PERMIT_V1, DOMAIN_QUALIFICATION_RECEIPT_V1,
};
#[cfg(unix)]
use crate::safe_state::{KernelStateLock, SafeRoot};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::time::Duration;

const CONSUMED_PERMIT_LOCK_FILE: &str = "consumed_permits.lock";
const CONSUMED_PERMIT_STORE_BINDING_FILE: &str = "store-binding.json";
const DOMAIN_CONSUMED_PERMIT_STORE_BINDING_V1: &str =
    "mars.darwin-vm.consumed-permit-store-binding.v1";
const CONSUMED_PERMIT_LOCK_TIMEOUT: Duration = Duration::from_secs(10);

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

/// Cryptographically verified qualification permit (NOT YET CONSUMED).
///
/// Cannot construct a [`crate::darwin_vm::preflight::QualificationHelperIdentity`]
/// until durably consumed via [`ConsumedPermitStore::consume_once`].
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

/// Invocation-bound capability proving durable upfront single-use consumption
/// of one verified qualification permit under the host-wide exclusive permit lock.
#[derive(Debug, PartialEq, Eq)]
pub struct ConsumedQualificationPermit {
    verified: VerifiedQualificationPermit,
    record: ConsumedPermitRecordV1,
}

impl ConsumedQualificationPermit {
    pub fn permit(&self) -> &QualificationPermitV1 {
        self.verified.permit()
    }

    pub fn permit_sha256(&self) -> &str {
        self.verified.permit_sha256()
    }

    pub fn invocation_id(&self) -> &str {
        &self.record.invocation_id
    }

    pub fn record(&self) -> &ConsumedPermitRecordV1 {
        &self.record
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
    pub store_namespace_sha256: String,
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
            store_namespace_sha256: &'a str,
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
            store_namespace_sha256: &self.store_namespace_sha256,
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
        hmac_sha256_hex(key, &msg)
    }

    fn new_authenticated(
        verified: &VerifiedQualificationPermit,
        store_namespace_sha256: &str,
        invocation_id: &str,
        consumed_at_unix_secs: u64,
        store_key: &[u8; 32],
    ) -> Result<Self> {
        validate_non_empty_token(invocation_id, "invocation_id")?;
        validate_sha256_hex(store_namespace_sha256, "store_namespace_sha256")?;
        let permit = verified.permit();
        let mut record = Self {
            schema_version: DARWIN_VM_SCHEMA_VERSION,
            store_namespace_sha256: store_namespace_sha256.to_owned(),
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

    pub fn verify_authenticated(
        &self,
        expected_store_namespace_sha256: &str,
        store_key: &[u8; 32],
    ) -> Result<()> {
        ensure!(
            self.schema_version == DARWIN_VM_SCHEMA_VERSION,
            "unsupported consumed permit schema_version {}",
            self.schema_version
        );
        validate_sha256_hex(
            &self.store_namespace_sha256,
            "consumed.store_namespace_sha256",
        )?;
        ensure!(
            self.store_namespace_sha256 == expected_store_namespace_sha256,
            "consumed permit record belongs to a different store namespace"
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

#[cfg(unix)]
struct PermitStoreLockGuard(KernelStateLock);

#[cfg(not(unix))]
struct PermitStoreLockGuard {
    _file: fs::File,
    path: PathBuf,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct ConsumedPermitStoreBindingV1 {
    schema_version: u32,
    store_namespace_sha256: String,
    records_dev: u64,
    records_ino: u64,
    binding_mac_hex: String,
}

impl ConsumedPermitStoreBindingV1 {
    fn canonical_body_bytes(&self) -> Result<Vec<u8>> {
        #[derive(Serialize)]
        struct Body<'a> {
            schema_version: u32,
            store_namespace_sha256: &'a str,
            records_dev: u64,
            records_ino: u64,
        }
        canonical_json_bytes(&Body {
            schema_version: self.schema_version,
            store_namespace_sha256: &self.store_namespace_sha256,
            records_dev: self.records_dev,
            records_ino: self.records_ino,
        })
    }

    fn compute_mac(store_key: &[u8; 32], body: &[u8]) -> String {
        let mut msg =
            Vec::with_capacity(DOMAIN_CONSUMED_PERMIT_STORE_BINDING_V1.len() + 1 + body.len());
        msg.extend_from_slice(DOMAIN_CONSUMED_PERMIT_STORE_BINDING_V1.as_bytes());
        msg.push(0);
        msg.extend_from_slice(body);
        hmac_sha256_hex(store_key, &msg)
    }

    fn new_authenticated(
        store_namespace_sha256: &str,
        records_dev: u64,
        records_ino: u64,
        store_key: &[u8; 32],
    ) -> Result<Self> {
        let mut binding = Self {
            schema_version: DARWIN_VM_SCHEMA_VERSION,
            store_namespace_sha256: store_namespace_sha256.to_owned(),
            records_dev,
            records_ino,
            binding_mac_hex: String::new(),
        };
        let body = binding.canonical_body_bytes()?;
        binding.binding_mac_hex = Self::compute_mac(store_key, &body);
        Ok(binding)
    }

    fn verify_authenticated(
        &self,
        expected_namespace_sha256: &str,
        expected_dev: u64,
        expected_ino: u64,
        store_key: &[u8; 32],
    ) -> Result<()> {
        ensure!(
            self.schema_version == DARWIN_VM_SCHEMA_VERSION,
            "unsupported consumed permit store binding schema_version {}",
            self.schema_version
        );
        validate_sha256_hex(
            &self.store_namespace_sha256,
            "store_binding.store_namespace_sha256",
        )?;
        validate_sha256_hex(&self.binding_mac_hex, "store_binding.binding_mac_hex")?;
        let expected_mac = Self::compute_mac(store_key, &self.canonical_body_bytes()?);
        ensure!(
            constant_time_eq(expected_mac.as_bytes(), self.binding_mac_hex.as_bytes()),
            "consumed permit store binding MAC verification failed"
        );
        ensure!(
            self.store_namespace_sha256 == expected_namespace_sha256,
            "consumed permit store binding namespace mismatch"
        );
        #[cfg(unix)]
        ensure!(
            self.records_dev == expected_dev && self.records_ino == expected_ino,
            "consumed permit records directory identity ({}, {}) does not match authenticated store binding ({}, {}); refusing replay after store substitution",
            expected_dev,
            expected_ino,
            self.records_dev,
            self.records_ino
        );
        #[cfg(not(unix))]
        let _ = (expected_dev, expected_ino);
        Ok(())
    }
}

/// Host-wide durable consumed-permit store enforcing exclusive kernel locking,
/// protected ancestry, persistent authenticated `records/` identity binding
/// across restarts, descriptor-relative record I/O on Unix, namespace
/// authentication, uniqueness, in-lock expiry checks, and upfront single-use
/// consumption by BOTH `permit_id` and `permit_sha256`.
pub struct ConsumedPermitStore {
    root: PathBuf,
    #[cfg(unix)]
    safe_root: SafeRoot,
    #[cfg(unix)]
    records_safe_root: SafeRoot,
    #[cfg(unix)]
    records_dir_fd: std::os::fd::OwnedFd,
    namespace_sha256: String,
    store_key: [u8; 32],
    require_root_owned: bool,
}

impl ConsumedPermitStore {
    const RECORDS_DIR: &'static str = "records";

    /// Opens an existing store directory without creating it, enforcing protected
    /// ancestry, persistent authenticated `store-binding.json` verification of
    /// `records/` `(dev, ino)` across restarts, and retained descriptor bindings.
    pub fn open_existing(
        root: impl Into<PathBuf>,
        store_key: [u8; 32],
        require_root_owned: bool,
    ) -> Result<Self> {
        let root = root.into();
        #[cfg(not(unix))]
        ensure!(
            !require_root_owned,
            "root-owned host-wide consumed permit store requires Unix (macOS/Linux)"
        );
        ensure!(
            verify_directory_ancestry_protected(&root, require_root_owned)?,
            "consumed permit store {} failed protected ancestry checks",
            root.display()
        );
        #[cfg(unix)]
        let safe_root = SafeRoot::open_existing(&root)
            .with_context(|| format!("open safe consumed permit store {}", root.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let meta = fs::symlink_metadata(&root)?;
            ensure!(
                (meta.mode() & 0o077) == 0,
                "consumed permit store {} must be owner-private (mode 0700)",
                root.display()
            );
        }
        let records = root.join(Self::RECORDS_DIR);
        let rmeta = fs::symlink_metadata(&records).with_context(|| {
            format!("consumed permit records dir {} missing", records.display())
        })?;
        ensure!(
            !rmeta.file_type().is_symlink() && rmeta.file_type().is_dir(),
            "consumed permit records dir {} must be a real directory",
            records.display()
        );
        #[cfg(unix)]
        let (records_safe_root, records_dir_fd, records_dev, records_ino) = {
            use std::os::unix::fs::MetadataExt;
            ensure!(
                (rmeta.mode() & 0o077) == 0,
                "consumed permit records dir {} must be owner-private (mode 0700)",
                records.display()
            );
            let records_safe_root = SafeRoot::open_existing(&records).with_context(|| {
                format!(
                    "open safe consumed permit records dir {}",
                    records.display()
                )
            })?;
            let (fd, dev, ino) = open_owner_private_dir_fd(&records)?;
            ensure!(
                dev == rmeta.dev() && ino == rmeta.ino(),
                "consumed permit records dir identity drifted during open"
            );
            (records_safe_root, fd, dev, ino)
        };
        #[cfg(not(unix))]
        let (records_dev, records_ino) = (0u64, 0u64);

        #[cfg(unix)]
        let canonical_ns_path = safe_root.path().to_path_buf();
        #[cfg(not(unix))]
        let canonical_ns_path = root.clone();
        let namespace_sha256 = crate::artifacts::state_auth::sha256_hex(
            canonical_ns_path.to_string_lossy().as_bytes(),
        );

        let binding_bytes = read_store_binding_file(&root)?;
        let binding: ConsumedPermitStoreBindingV1 = serde_json::from_slice(&binding_bytes)
            .context("parse consumed permit store-binding.json")?;
        binding.verify_authenticated(&namespace_sha256, records_dev, records_ino, &store_key)?;

        Ok(Self {
            root,
            #[cfg(unix)]
            safe_root,
            #[cfg(unix)]
            records_safe_root,
            #[cfg(unix)]
            records_dir_fd,
            namespace_sha256,
            store_key,
            require_root_owned,
        })
    }

    /// Initializes a brand-new store directory with owner-private permissions and an
    /// authenticated `store-binding.json` anchoring `records/` identity across restarts,
    /// after verifying safe ancestry on all pre-existing components (zero symlinks).
    ///
    /// Strictly refuses any pre-existing directory, symlink, or ambiguous partial
    /// store at `root` so missing authentication metadata can never be silently
    /// regenerated for an existing consumed-permit store.
    pub fn init(root: impl Into<PathBuf>, store_key: [u8; 32]) -> Result<Self> {
        Self::init_with_ownership(root, store_key, false)
    }

    /// Initializes a brand-new store directory with explicit root-ownership enforcement.
    ///
    /// Production callers MUST pass `require_root_owned = true` so both parent
    /// ancestry and the reopened handle enforce root ownership.
    pub fn init_with_ownership(
        root: impl Into<PathBuf>,
        store_key: [u8; 32],
        require_root_owned: bool,
    ) -> Result<Self> {
        let root = root.into();
        #[cfg(not(unix))]
        ensure!(
            !require_root_owned,
            "root-owned host-wide consumed permit store requires Unix (macOS/Linux)"
        );
        ensure!(
            root.is_absolute(),
            "consumed permit store {} must be an absolute path",
            root.display()
        );
        match fs::symlink_metadata(&root) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Ok(_) => {
                anyhow::bail!(
                    "refusing to initialize consumed permit store at pre-existing path {}; use open_existing or explicit reconciliation",
                    root.display()
                );
            }
            Err(err) => {
                return Err(err).with_context(|| format!("lstat store root {}", root.display()));
            }
        }
        let parent = root.parent().ok_or_else(|| {
            anyhow::anyhow!(
                "consumed permit store {} must have a parent directory",
                root.display()
            )
        })?;
        ensure!(
            verify_directory_ancestry_protected(parent, require_root_owned)?,
            "consumed permit store parent {} failed protected ancestry checks",
            parent.display()
        );

        #[allow(unused_mut)]
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder
            .create(&root)
            .with_context(|| format!("create consumed permit store root {}", root.display()))?;
        let records = root.join(Self::RECORDS_DIR);
        builder
            .create(&records)
            .with_context(|| format!("create consumed permit records dir {}", records.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for dir in [&root, &records] {
                let meta = fs::symlink_metadata(dir)?;
                ensure!(
                    !meta.file_type().is_symlink() && meta.file_type().is_dir(),
                    "{} ceased to be a real directory during init",
                    dir.display()
                );
                fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
            }
        }

        // Persist authenticated store-binding.json exclusively for this new store.
        let binding_path = root.join(CONSUMED_PERMIT_STORE_BINDING_FILE);
        #[cfg(unix)]
        let (canonical_ns_path, records_dev, records_ino) = {
            let sr = SafeRoot::open_existing(&root)?;
            let (_fd, dev, ino) = open_owner_private_dir_fd(&records)?;
            (sr.path().to_path_buf(), dev, ino)
        };
        #[cfg(not(unix))]
        let (canonical_ns_path, records_dev, records_ino) = (root.clone(), 0u64, 0u64);
        let namespace_sha256 = crate::artifacts::state_auth::sha256_hex(
            canonical_ns_path.to_string_lossy().as_bytes(),
        );
        let binding = ConsumedPermitStoreBindingV1::new_authenticated(
            &namespace_sha256,
            records_dev,
            records_ino,
            &store_key,
        )?;
        let encoded = canonical_json_bytes(&binding)?;
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        }
        let mut file = opts
            .open(&binding_path)
            .with_context(|| format!("create {}", binding_path.display()))?;
        file.write_all(&encoded)
            .context("write store-binding.json")?;
        file.sync_all().context("fsync store-binding.json")?;
        drop(file);
        #[cfg(unix)]
        {
            sync_directory(&root)?;
        }
        Self::open_existing(root, store_key, require_root_owned)
    }

    fn acquire_exclusive_lock(&self) -> Result<PermitStoreLockGuard> {
        ensure!(
            verify_directory_ancestry_protected(&self.root, self.require_root_owned)?,
            "consumed permit store ancestry changed before lock acquisition"
        );
        #[cfg(unix)]
        {
            self.safe_root.verify()?;
            let lock = KernelStateLock::acquire_direct_with_timeout(
                &self.safe_root,
                CONSUMED_PERMIT_LOCK_FILE,
                CONSUMED_PERMIT_LOCK_TIMEOUT,
            )
            .context("acquire host-wide exclusive consumed-permit lock")?;
            lock.verify_direct_binding(&self.safe_root)?;
            Ok(PermitStoreLockGuard(lock))
        }
        #[cfg(not(unix))]
        {
            let lock_path = self.root.join(CONSUMED_PERMIT_LOCK_FILE);
            if let Ok(meta) = fs::symlink_metadata(&lock_path) {
                ensure!(
                    !meta.file_type().is_symlink() && meta.file_type().is_file(),
                    "consumed permit lock {} must be a regular non-symlink file",
                    lock_path.display()
                );
            }
            let deadline = std::time::Instant::now() + CONSUMED_PERMIT_LOCK_TIMEOUT;
            loop {
                let mut opts = OpenOptions::new();
                opts.read(true).write(true).create(true);
                #[cfg(windows)]
                {
                    use std::os::windows::fs::OpenOptionsExt;
                    // Exclusive kernel sharing mode (dwShareMode = 0) prevents concurrent access.
                    opts.share_mode(0);
                }
                match opts.open(&lock_path) {
                    Ok(file) => {
                        let guard = PermitStoreLockGuard {
                            _file: file,
                            path: lock_path,
                        };
                        self.verify_lock_binding(&guard)?;
                        return Ok(guard);
                    }
                    Err(err) if std::time::Instant::now() < deadline => {
                        if err.raw_os_error() == Some(32)
                            || err.kind() == std::io::ErrorKind::PermissionDenied
                        {
                            std::thread::sleep(Duration::from_millis(10));
                            continue;
                        }
                        return Err(err).with_context(|| {
                            format!(
                                "acquire exclusive consumed-permit lock {}",
                                lock_path.display()
                            )
                        });
                    }
                    Err(err) => {
                        return Err(err).with_context(|| {
                            format!(
                                "timed out acquiring exclusive consumed-permit lock {}",
                                lock_path.display()
                            )
                        });
                    }
                }
            }
        }
    }

    fn verify_lock_binding(&self, lock: &PermitStoreLockGuard) -> Result<()> {
        #[cfg(unix)]
        {
            lock.0.verify_direct_binding(&self.safe_root)?;
            Ok(())
        }
        #[cfg(not(unix))]
        {
            let meta = fs::symlink_metadata(&lock.path)
                .with_context(|| format!("verify consumed-permit lock {}", lock.path.display()))?;
            ensure!(
                !meta.file_type().is_symlink() && meta.file_type().is_file(),
                "consumed-permit lock {} was replaced",
                lock.path.display()
            );
            Ok(())
        }
    }

    fn verify_records_binding(&self) -> Result<()> {
        #[cfg(unix)]
        {
            self.records_safe_root
                .verify()
                .context("consumed permit records directory identity changed")?;
        }
        let records_dir = self.root.join(Self::RECORDS_DIR);
        let rmeta = fs::symlink_metadata(&records_dir)?;
        ensure!(
            !rmeta.file_type().is_symlink() && rmeta.file_type().is_dir(),
            "consumed permit records directory was replaced"
        );
        Ok(())
    }

    /// Loads, authenticates, and checks uniqueness and filename binding of every
    /// record while the caller holds the exclusive host-wide consumed-permit lock.
    /// On Unix, enumerates and opens every record strictly relative to the
    /// retained `records_dir_fd`.
    fn load_all_authenticated_locked(
        &self,
        lock: &PermitStoreLockGuard,
    ) -> Result<Vec<ConsumedPermitRecordV1>> {
        self.verify_lock_binding(lock)?;
        self.verify_records_binding()?;
        let entries = self.read_raw_record_entries()?;
        let mut records = Vec::new();
        let mut seen_ids = BTreeSet::new();
        let mut seen_digests = BTreeSet::new();
        for (file_name, bytes) in entries {
            let record: ConsumedPermitRecordV1 = serde_json::from_slice(&bytes)
                .with_context(|| format!("parse consumed permit record '{file_name}'"))?;
            record.verify_authenticated(&self.namespace_sha256, &self.store_key)?;
            let expected_name = format!("{}.json", record.permit_sha256);
            ensure!(
                file_name == expected_name,
                "ambiguous misnamed consumed permit record '{}' (expected '{}')",
                file_name,
                expected_name
            );
            ensure!(
                seen_ids.insert(record.permit_id.clone()),
                "corrupt consumed permit store contains duplicate permit_id '{}'",
                record.permit_id
            );
            ensure!(
                seen_digests.insert(record.permit_sha256.clone()),
                "corrupt consumed permit store contains duplicate permit_sha256 '{}'",
                record.permit_sha256
            );
            records.push(record);
        }
        Ok(records)
    }

    #[cfg(unix)]
    fn read_raw_record_entries(&self) -> Result<Vec<(String, Vec<u8>)>> {
        use std::ffi::{CStr, CString};
        use std::io::Read;
        use std::os::fd::{AsRawFd, FromRawFd};
        use std::os::unix::fs::MetadataExt;

        // Open a fresh independent directory file description relative to the retained
        // `records_dir_fd` so every enumeration starts at directory offset 0 without
        // sharing stream position across repeated scans.
        // SAFETY: `records_dir_fd` is a valid retained directory descriptor and `c"."` is NUL-terminated.
        let list_fd = unsafe {
            libc::openat(
                self.records_dir_fd.as_raw_fd(),
                c".".as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if list_fd < 0 {
            return Err(std::io::Error::last_os_error())
                .context("open fresh directory stream relative to retained records_dir_fd");
        }
        let mut retained_st: libc::stat = unsafe { std::mem::zeroed() };
        let mut list_st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(self.records_dir_fd.as_raw_fd(), &mut retained_st) } != 0
            || unsafe { libc::fstat(list_fd, &mut list_st) } != 0
            || retained_st.st_dev != list_st.st_dev
            || retained_st.st_ino != list_st.st_ino
        {
            unsafe { libc::close(list_fd) };
            anyhow::bail!(
                "fresh records listing fd did not match retained records_dir_fd identity"
            );
        }
        // SAFETY: `list_fd` is a newly opened independent directory descriptor; `fdopendir` takes ownership.
        let dir_ptr = unsafe { libc::fdopendir(list_fd) };
        if dir_ptr.is_null() {
            let err = std::io::Error::last_os_error();
            unsafe { libc::close(list_fd) };
            return Err(err).context("fdopendir on retained records directory");
        }
        // SAFETY: `dir_ptr` is a valid open DIR*.
        unsafe { libc::rewinddir(dir_ptr) };
        struct DirGuard(*mut libc::DIR);
        impl Drop for DirGuard {
            fn drop(&mut self) {
                if !self.0.is_null() {
                    // SAFETY: `self.0` is an open DIR* returned by `fdopendir`.
                    unsafe { libc::closedir(self.0) };
                }
            }
        }
        let guard = DirGuard(dir_ptr);
        let mut out = Vec::new();
        loop {
            clear_errno();
            // SAFETY: `guard.0` is a valid open DIR*.
            let entry = unsafe { libc::readdir(guard.0) };
            if entry.is_null() {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error().unwrap_or(0) != 0 {
                    return Err(err).context("readdir on retained records directory");
                }
                break;
            }
            // SAFETY: `d_name` is a NUL-terminated C string inside `dirent`.
            let c_name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
            let name_str = c_name
                .to_str()
                .map_err(|_| anyhow::anyhow!("non-UTF-8 entry in consumed permit store"))?;
            if name_str == "." || name_str == ".." {
                continue;
            }
            let leaf_c = CString::new(name_str).context("NUL in record filename")?;
            // SAFETY: `records_dir_fd` is a retained verified directory fd; O_NOFOLLOW + O_NONBLOCK.
            let raw_fd = unsafe {
                libc::openat(
                    self.records_dir_fd.as_raw_fd(),
                    leaf_c.as_ptr(),
                    libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
                )
            };
            if raw_fd < 0 {
                return Err(std::io::Error::last_os_error())
                    .with_context(|| format!("openat consumed permit record '{name_str}'"));
            }
            // SAFETY: `raw_fd` is a newly opened valid file descriptor.
            let file = unsafe { fs::File::from_raw_fd(raw_fd) };
            let meta = file.metadata().context("fstat consumed permit record")?;
            ensure!(
                meta.file_type().is_file(),
                "ambiguous non-regular entry in consumed permit store: '{name_str}'"
            );
            ensure!(
                meta.nlink() == 1,
                "consumed permit record '{name_str}' must have a single hard link"
            );
            ensure!(
                (meta.mode() & 0o077) == 0,
                "consumed permit record '{name_str}' must be owner-private"
            );
            ensure!(
                meta.len() > 0 && meta.len() <= 64 * 1024,
                "consumed permit record '{name_str}' has invalid size {}",
                meta.len()
            );
            let mut bytes = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
            file.take(64 * 1024 + 1)
                .read_to_end(&mut bytes)
                .with_context(|| format!("read consumed permit record '{name_str}'"))?;
            ensure!(
                !bytes.is_empty() && bytes.len() <= 64 * 1024,
                "consumed permit record '{name_str}' grew past 64 KiB cap"
            );
            out.push((name_str.to_owned(), bytes));
        }
        Ok(out)
    }

    #[cfg(not(unix))]
    fn read_raw_record_entries(&self) -> Result<Vec<(String, Vec<u8>)>> {
        let records_dir = self.root.join(Self::RECORDS_DIR);
        let mut out = Vec::new();
        for entry in fs::read_dir(&records_dir)
            .with_context(|| format!("list consumed permit store {}", records_dir.display()))?
        {
            let entry = entry.context("read consumed permit store entry")?;
            let path = entry.path();
            let file_name = entry
                .file_name()
                .into_string()
                .map_err(|_| anyhow::anyhow!("non-UTF-8 entry in consumed permit store"))?;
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
            out.push((file_name, bytes));
        }
        Ok(out)
    }

    #[cfg(unix)]
    fn create_and_sync_record(&self, file_name: &str, encoded: &[u8]) -> Result<()> {
        use std::ffi::CString;
        use std::os::fd::{AsRawFd, FromRawFd};

        let name_c = CString::new(file_name).context("NUL in record filename")?;
        // SAFETY: `records_dir_fd` is retained and verified; mode promoted to c_uint for variadic openat.
        let raw_fd = unsafe {
            libc::openat(
                self.records_dir_fd.as_raw_fd(),
                name_c.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600 as libc::c_uint,
            )
        };
        if raw_fd < 0 {
            return Err(std::io::Error::last_os_error()).with_context(|| {
                format!(
                    "create single-use consumed permit record '{file_name}' (possible concurrent replay)"
                )
            });
        }
        // SAFETY: `raw_fd` is a newly created valid file descriptor.
        let mut file = unsafe { fs::File::from_raw_fd(raw_fd) };
        file.write_all(encoded)
            .context("write consumed permit record")?;
        file.sync_all().context("fsync consumed permit record")?;
        drop(file);
        // SAFETY: `records_dir_fd` is a valid retained open directory descriptor.
        if unsafe { libc::fsync(self.records_dir_fd.as_raw_fd()) } != 0 {
            return Err(std::io::Error::last_os_error())
                .context("fsync retained consumed-permit records directory");
        }
        Ok(())
    }

    #[cfg(not(unix))]
    fn create_and_sync_record(&self, file_name: &str, encoded: &[u8]) -> Result<()> {
        let target_path = self.root.join(Self::RECORDS_DIR).join(file_name);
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
        file.write_all(encoded)
            .context("write consumed permit record")?;
        file.sync_all().context("fsync consumed permit record")?;
        Ok(())
    }

    /// Acquires the host-wide exclusive kernel lock, samples trusted system wall
    /// clock inside the critical section, validates the entire consumed-permit
    /// store and `records/` binding, checks BOTH `permit_id` and `permit_sha256`,
    /// atomically installs and fsyncs one authenticated consumption record +
    /// retained directory fd, re-verifies BOTH the records directory and held
    /// lock, and returns the invocation-bound [`ConsumedQualificationPermit`].
    pub fn consume_once(
        &self,
        verified: VerifiedQualificationPermit,
        invocation_id: &str,
    ) -> Result<ConsumedQualificationPermit> {
        self.consume_once_inner(verified, invocation_id, system_unix_secs)
    }

    #[cfg(test)]
    pub(crate) fn consume_once_with_clock<F>(
        &self,
        verified: VerifiedQualificationPermit,
        invocation_id: &str,
        now_fn: F,
    ) -> Result<ConsumedQualificationPermit>
    where
        F: FnOnce() -> Result<u64>,
    {
        self.consume_once_inner(verified, invocation_id, now_fn)
    }

    fn consume_once_inner<F>(
        &self,
        verified: VerifiedQualificationPermit,
        invocation_id: &str,
        now_fn: F,
    ) -> Result<ConsumedQualificationPermit>
    where
        F: FnOnce() -> Result<u64>,
    {
        let lock = self.acquire_exclusive_lock()?;
        let existing = self.load_all_authenticated_locked(&lock)?;
        let consumed_at_unix_secs =
            now_fn().context("read trusted clock inside consumed-permit critical section")?;
        let permit = verified.permit();
        ensure!(
            consumed_at_unix_secs >= permit.issued_at_unix_secs
                && consumed_at_unix_secs < permit.expires_at_unix_secs,
            "qualification permit '{}' is expired or not yet valid at consumption time {}",
            permit.permit_id,
            consumed_at_unix_secs
        );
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
            &verified,
            &self.namespace_sha256,
            invocation_id,
            consumed_at_unix_secs,
            &self.store_key,
        )?;
        let encoded = canonical_json_bytes(&record)?;
        self.verify_records_binding()?;
        self.create_and_sync_record(&format!("{digest}.json"), &encoded)?;
        self.verify_records_binding()
            .context("consumed-permit records binding failed after install; fencing admission")?;
        self.verify_lock_binding(&lock)
            .context("consumed-permit lock verification failed after install; fencing admission")?;
        Ok(ConsumedQualificationPermit { verified, record })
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

/// Cryptographically verified, passed qualification receipt capability required
/// as physical-qualification evidence for production release admission.
///
/// Constructible only by [`SignedQualificationReceiptV1::verify_passed_evidence`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedQualificationReceipt {
    receipt: QualificationReceiptV1,
    receipt_sha256: String,
}

impl VerifiedQualificationReceipt {
    pub fn receipt(&self) -> &QualificationReceiptV1 {
        &self.receipt
    }

    pub fn receipt_sha256(&self) -> &str {
        &self.receipt_sha256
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

    /// Verifies the qualification receipt signature under `TrustRootPurpose::Qualification`
    /// and requires `outcome == QualificationOutcome::Passed`, returning an opaque
    /// capability accepted by production policy evaluation.
    pub fn verify_passed_evidence(
        &self,
        trusted_keys: &[TrustedEd25519Key],
    ) -> Result<VerifiedQualificationReceipt> {
        let receipt_sha256 = self.verify(trusted_keys)?;
        ensure!(
            self.receipt.outcome == QualificationOutcome::Passed,
            "qualification receipt '{}' has non-passing outcome {:?}",
            self.receipt.permit_id,
            self.receipt.outcome
        );
        Ok(VerifiedQualificationReceipt {
            receipt: self.receipt.clone(),
            receipt_sha256,
        })
    }
}

fn system_unix_secs() -> Result<u64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .context("system clock precedes UNIX_EPOCH")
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
fn open_owner_private_dir_fd(path: &std::path::Path) -> Result<(std::os::fd::OwnedFd, u64, u64)> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;

    let c_path = CString::new(path.as_os_str().as_bytes()).context("NUL in directory path")?;
    // SAFETY: `c_path` is NUL-terminated; O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC pins a real dir.
    let raw_fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw_fd < 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("open owner-private dir {}", path.display()));
    }
    // SAFETY: `raw_fd` is a newly opened valid directory fd.
    let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `fd` is open and `st` is writable.
    if unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } != 0 {
        return Err(std::io::Error::last_os_error()).context("fstat owner-private dir");
    }
    ensure!(
        (st.st_mode & libc::S_IFMT) == libc::S_IFDIR,
        "{} is not a real directory",
        path.display()
    );
    ensure!(
        (st.st_mode & 0o077) == 0,
        "{} must be owner-private (mode 0700)",
        path.display()
    );
    #[allow(clippy::unnecessary_cast)]
    Ok((fd, st.st_dev as u64, st.st_ino as u64))
}

fn read_store_binding_file(root: &std::path::Path) -> Result<Vec<u8>> {
    use std::io::Read;
    let binding_path = root.join(CONSUMED_PERMIT_STORE_BINDING_FILE);
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(&binding_path)
            .with_context(|| format!("open {}", binding_path.display()))?
    };
    #[cfg(not(unix))]
    let file = {
        let lmeta = fs::symlink_metadata(&binding_path)
            .with_context(|| format!("lstat {}", binding_path.display()))?;
        ensure!(
            !lmeta.file_type().is_symlink() && lmeta.file_type().is_file(),
            "{} must be a regular non-symlink file",
            binding_path.display()
        );
        fs::File::open(&binding_path).with_context(|| format!("open {}", binding_path.display()))?
    };
    let meta = file.metadata().context("fstat store-binding.json")?;
    ensure!(
        meta.file_type().is_file() && meta.len() > 0 && meta.len() <= 16 * 1024,
        "store-binding.json must be a non-empty regular file <= 16 KiB"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(
            meta.nlink() == 1 && (meta.mode() & 0o077) == 0,
            "store-binding.json must be single-link and owner-private"
        );
    }
    let mut bytes = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    file.take(16 * 1024 + 1)
        .read_to_end(&mut bytes)
        .context("read store-binding.json")?;
    ensure!(bytes.len() <= 16 * 1024, "store-binding.json exceeded cap");
    Ok(bytes)
}

#[cfg(target_os = "macos")]
fn clear_errno() {
    // SAFETY: `__error()` returns the thread-local errno pointer on Darwin.
    unsafe { *libc::__error() = 0 };
}

#[cfg(target_os = "linux")]
fn clear_errno() {
    // SAFETY: `__errno_location()` returns the thread-local errno pointer on Linux.
    unsafe { *libc::__errno_location() = 0 };
}

#[cfg(all(unix, not(any(target_os = "macos", target_os = "linux"))))]
fn clear_errno() {}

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
    fn qualification_permit_locked_consumption_blocks_replay_expiry_and_misnamed_records() {
        let qual_key =
            TestSigningKey::from_seed_byte("qual-1", TrustRootPurpose::Qualification, 0x41);
        let prod_key = TestSigningKey::from_seed_byte("prod-1", TrustRootPurpose::Production, 0x42);
        let keys = [qual_key.trusted(), prod_key.trusted()];

        let permit = sample_permit("permit-001", HelperSigningMode::AdHoc);
        let signed = sign_permit(permit.clone(), &qual_key);
        let ctx = sample_context(HelperSigningMode::AdHoc);
        let verified = signed.verify(&keys, &ctx).unwrap();

        // Production key cannot sign qualification permits.
        assert!(sign_permit(permit.clone(), &prod_key)
            .verify(&keys, &ctx)
            .is_err());

        let (_temp, temp_root) = crate::darwin_vm::manifest::tests::canonical_temp_dir();
        let store_path = temp_root.join("permits");
        let store = ConsumedPermitStore::init(&store_path, [0x77; 32]).unwrap();

        // Expiry is sampled and enforced inside the exclusive lock critical section.
        assert!(store
            .consume_once_with_clock(verified.clone(), "inv-late", || Ok(
                permit.expires_at_unix_secs
            ))
            .is_err());

        // Single-use locked consumption succeeds once and produces capability token.
        let consumed = store
            .consume_once_with_clock(verified.clone(), "inv-1", || Ok(1_765_001_000))
            .unwrap();
        assert_eq!(consumed.invocation_id(), "inv-1");
        assert_eq!(consumed.permit().permit_id, "permit-001");

        // Same permit replayed -> refused.
        assert!(store
            .consume_once_with_clock(verified.clone(), "inv-2", || Ok(1_765_001_005))
            .is_err());

        // Different payload reusing the same permit_id -> refused.
        let mut same_id = sample_permit("permit-001", HelperSigningMode::AdHoc);
        same_id.owner_authorization = "owner-approval-second".to_owned();
        let verified_same_id = sign_permit(same_id, &qual_key).verify(&keys, &ctx).unwrap();
        assert_ne!(verified_same_id.permit_sha256(), verified.permit_sha256());
        assert!(store
            .consume_once_with_clock(verified_same_id, "inv-3", || Ok(1_765_001_010))
            .is_err());

        // Renaming an authenticated record file makes store ambiguous and fences admission.
        let orig_file = store_path
            .join("records")
            .join(format!("{}.json", verified.permit_sha256()));
        let wrong_file = store_path.join("records").join("wrong-name.json");
        fs::rename(&orig_file, &wrong_file).unwrap();
        let fresh = sign_permit(
            sample_permit("permit-002", HelperSigningMode::AdHoc),
            &qual_key,
        )
        .verify(&keys, &ctx)
        .unwrap();
        let err = store
            .consume_once_with_clock(fresh.clone(), "inv-4", || Ok(1_765_001_020))
            .unwrap_err()
            .to_string();
        assert!(err.contains("misnamed"), "{err}");

        // Calling init() on an already existing store (even if store-binding.json was deleted)
        // must fail closed rather than silently regenerating a fresh store binding.
        assert!(ConsumedPermitStore::init(&store_path, [0x77; 32]).is_err());

        // On Unix, replacing the records/ directory with a fresh empty directory is detected
        // BOTH while live (retained records_safe_root) AND after reopening across restart
        // (persistent authenticated store-binding.json), and symlinked init targets fail.
        #[cfg(unix)]
        {
            use std::os::unix::fs::{symlink, PermissionsExt};
            let swapped_records = store_path.join("records-old");
            fs::rename(store_path.join("records"), &swapped_records).unwrap();
            fs::create_dir(store_path.join("records")).unwrap();
            fs::set_permissions(
                store_path.join("records"),
                fs::Permissions::from_mode(0o700),
            )
            .unwrap();
            assert!(store
                .consume_once_with_clock(fresh, "inv-5", || Ok(1_765_001_025))
                .is_err());
            let reopen_err = ConsumedPermitStore::open_existing(&store_path, [0x77; 32], false)
                .err()
                .expect("expected open_existing to reject replaced records/ directory")
                .to_string();
            assert!(
                reopen_err.contains("authenticated store binding"),
                "{reopen_err}"
            );

            // Deleting store-binding.json and calling init() must still fail closed.
            fs::remove_file(store_path.join(CONSUMED_PERMIT_STORE_BINDING_FILE)).unwrap();
            assert!(ConsumedPermitStore::init(&store_path, [0x77; 32]).is_err());

            let link_store = temp_root.join("link-permits");
            symlink(&store_path, &link_store).unwrap();
            assert!(ConsumedPermitStore::init(&link_store, [0x77; 32]).is_err());
        }
    }

    #[cfg(unix)]
    #[test]
    fn init_with_ownership_root_owned_refuses_non_root_parent_without_creating_dir() {
        // SAFETY: `geteuid()` is a standard POSIX read-only syscall with no preconditions.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let (_temp, temp_root) = crate::darwin_vm::manifest::tests::canonical_temp_dir();
        let store_path = temp_root.join("root-only-permits");
        let err = match ConsumedPermitStore::init_with_ownership(&store_path, [0x77; 32], true) {
            Ok(_) => panic!("root-owned init must refuse user-owned parent directory"),
            Err(err) => err.to_string(),
        };
        assert!(err.contains("protected ancestry"), "{err}");
        assert!(
            !store_path.exists(),
            "failed root-owned init must not create the target store directory"
        );
    }

    #[cfg(not(unix))]
    #[test]
    fn init_with_ownership_root_owned_fails_closed_on_non_unix() {
        let (_temp, temp_root) = crate::darwin_vm::manifest::tests::canonical_temp_dir();
        let store_path = temp_root.join("root-only-permits");
        assert!(ConsumedPermitStore::init_with_ownership(&store_path, [0x77; 32], true).is_err());
        assert!(!store_path.exists());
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

        let wrong_domain = SignedQualificationReceiptV1 {
            receipt,
            signature: qual_key.sign_domain(DOMAIN_QUALIFICATION_PERMIT_V1, &bytes),
        };
        assert!(wrong_domain.verify(&[qual_key.trusted()]).is_err());
    }
}
