//! Guest firewall policy, ephemeral seed disk materialization, and verified
//! post-exit destruction proofs for the macOS Embedded Linux micro-VM
//! (`Slice 5-VM Phase 5v-c`).
//!
//! Security invariants:
//! - Guest firewall policies are strictly default-deny (`input`, `forward`, and
//!   `output` all `drop`) and always block RFC1918, link-local, CGNAT, and
//!   IPv6 private/link-local host-LAN CIDRs.
//! - Offline `DarwinVmNetworkProfile::None` strictly forbids any egress ports
//!   and forbids `credential_disk_expected = true`.
//! - Ephemeral seed disks are materialized strictly inside an owner-private
//!   `ephemeral_shred_root` via `O_CREAT | O_EXCL | O_NOFOLLOW` (`0o600`),
//!   pinned by `(size, dev, ino)`, attached `read_only = true`, and bounded to
//!   [`DARWIN_VM_MAX_SEED_DISK_BYTES`] (1 MiB).
//! - Post-exit destruction verification requires BOTH helper lifecycle
//!   confirmation (`event == "stopped"` with `shredded_files >= expected`) AND
//!   independent host-side `lstat` absence checks for every registered ephemeral
//!   artifact under `ephemeral_shred_root`.

use crate::darwin_vm::lifecycle::{
    BlockAttachmentInput, DarwinVmLifecycleEvent, DarwinVmNetworkProfile,
};
use crate::darwin_vm::vsock_protocol::GuestCgroupLimits;
use crate::darwin_vm::{
    canonical_json_bytes, canonical_json_sha256, validate_non_empty_token, validate_sha256_hex,
    DARWIN_VM_PROTOCOL_VERSION, DARWIN_VM_SCHEMA_VERSION,
};
use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
#[cfg(unix)]
use std::path::Component;
use std::path::Path;

/// Strict maximum byte size of an ephemeral VM seed disk image (1 MiB).
pub const DARWIN_VM_MAX_SEED_DISK_BYTES: u64 = 1024 * 1024;
/// Strict maximum byte size of the serialized canonical JSON seed payload (256 KiB).
pub const DARWIN_VM_MAX_SEED_PAYLOAD_BYTES: usize = 256 * 1024;
/// Maximum allowed outbound TCP ports in an `apple_nat` guest firewall policy.
pub const DARWIN_VM_MAX_FIREWALL_EGRESS_PORTS: usize = 8;

#[cfg(test)]
const SHA256_HEX_LEN: usize = 64;

/// Mandatory host/LAN isolation CIDRs that MUST remain blocked from guest egress
/// under every network profile (including `apple_nat`).
pub const MANDATORY_BLOCKED_EGRESS_CIDRS: &[&str] = &[
    "10.0.0.0/8",
    "100.64.0.0/10",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "fc00::/7",
    "fe80::/10",
];

/// TCP ports that may NEVER be opened for guest egress even under `apple_nat`.
const FORBIDDEN_EGRESS_TCP_PORTS: &[u16] = &[
    22,   // SSH
    23,   // Telnet
    135,  // RPC
    139,  // NetBIOS
    445,  // SMB
    2375, // Docker plaintext
    5353, // mDNS
    5900, // VNC
];

/// Fail-closed default chain policy for guest `nftables`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuestFirewallChainPolicy {
    Drop,
}

/// Canonical machine-readable guest firewall policy enforced by
/// `mars-guest-firewall.service` inside the immutable Linux micro-VM.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuestFirewallPolicyV1 {
    pub schema_version: u32,
    pub network_profile: DarwinVmNetworkProfile,
    pub default_input: GuestFirewallChainPolicy,
    pub default_forward: GuestFirewallChainPolicy,
    pub default_output: GuestFirewallChainPolicy,
    pub allow_loopback: bool,
    pub allow_established_related: bool,
    pub allowed_egress_tcp_ports: Vec<u16>,
    pub blocked_egress_cidrs: Vec<String>,
    pub forbid_dns_except_nat_resolver: bool,
}

impl GuestFirewallPolicyV1 {
    /// Strict offline policy for `DarwinVmNetworkProfile::None` (zero egress).
    pub fn for_offline_none() -> Self {
        Self {
            schema_version: DARWIN_VM_SCHEMA_VERSION,
            network_profile: DarwinVmNetworkProfile::None,
            default_input: GuestFirewallChainPolicy::Drop,
            default_forward: GuestFirewallChainPolicy::Drop,
            default_output: GuestFirewallChainPolicy::Drop,
            allow_loopback: true,
            allow_established_related: true,
            allowed_egress_tcp_ports: Vec::new(),
            blocked_egress_cidrs: MANDATORY_BLOCKED_EGRESS_CIDRS
                .iter()
                .map(|cidr| (*cidr).to_owned())
                .collect(),
            forbid_dns_except_nat_resolver: true,
        }
    }

    /// Bounded controlled-NAT policy for `DarwinVmNetworkProfile::AppleNat`
    /// (default-deny egress with explicit sorted TCP ports and all host-LAN
    /// private CIDRs blocked).
    pub fn for_apple_nat(allowed_tcp_ports: &[u16]) -> Result<Self> {
        let mut ports: Vec<u16> = allowed_tcp_ports.to_vec();
        ports.sort_unstable();
        ports.dedup();
        let policy = Self {
            schema_version: DARWIN_VM_SCHEMA_VERSION,
            network_profile: DarwinVmNetworkProfile::AppleNat,
            default_input: GuestFirewallChainPolicy::Drop,
            default_forward: GuestFirewallChainPolicy::Drop,
            default_output: GuestFirewallChainPolicy::Drop,
            allow_loopback: true,
            allow_established_related: true,
            allowed_egress_tcp_ports: ports,
            blocked_egress_cidrs: MANDATORY_BLOCKED_EGRESS_CIDRS
                .iter()
                .map(|cidr| (*cidr).to_owned())
                .collect(),
            forbid_dns_except_nat_resolver: true,
        };
        policy.validate()?;
        Ok(policy)
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.schema_version == DARWIN_VM_SCHEMA_VERSION,
            "unsupported firewall policy schema_version {}",
            self.schema_version
        );
        ensure!(
            self.default_input == GuestFirewallChainPolicy::Drop
                && self.default_forward == GuestFirewallChainPolicy::Drop
                && self.default_output == GuestFirewallChainPolicy::Drop,
            "guest firewall policy must keep input/forward/output default drop"
        );
        ensure!(
            self.forbid_dns_except_nat_resolver,
            "guest firewall policy must restrict DNS strictly to the NAT resolver"
        );
        let blocked_set: BTreeSet<&str> = self
            .blocked_egress_cidrs
            .iter()
            .map(String::as_str)
            .collect();
        ensure!(
            blocked_set.len() == self.blocked_egress_cidrs.len(),
            "guest firewall blocked_egress_cidrs must not contain duplicates"
        );
        for required in MANDATORY_BLOCKED_EGRESS_CIDRS {
            ensure!(
                blocked_set.contains(required),
                "guest firewall policy is missing mandatory private/host-isolation CIDR '{required}'"
            );
        }
        match self.network_profile {
            DarwinVmNetworkProfile::None => {
                ensure!(
                    self.allowed_egress_tcp_ports.is_empty(),
                    "offline network_profile='none' must have empty allowed_egress_tcp_ports"
                );
            }
            DarwinVmNetworkProfile::AppleNat => {
                ensure!(
                    !self.allowed_egress_tcp_ports.is_empty()
                        && self.allowed_egress_tcp_ports.len()
                            <= DARWIN_VM_MAX_FIREWALL_EGRESS_PORTS,
                    "apple_nat allowed_egress_tcp_ports count {} outside bounds (1..={DARWIN_VM_MAX_FIREWALL_EGRESS_PORTS})",
                    self.allowed_egress_tcp_ports.len()
                );
                let mut prev = 0u16;
                for &port in &self.allowed_egress_tcp_ports {
                    ensure!(
                        port > prev,
                        "allowed_egress_tcp_ports must be strictly sorted positive unique ports"
                    );
                    ensure!(
                        !FORBIDDEN_EGRESS_TCP_PORTS.contains(&port),
                        "guest firewall refuses forbidden egress TCP port {port}"
                    );
                    prev = port;
                }
            }
        }
        Ok(())
    }

    pub fn canonical_sha256(&self) -> Result<String> {
        self.validate()?;
        canonical_json_sha256(self)
    }
}

/// Deterministic ephemeral seed payload written to a single-use read-only seed
/// disk attached to one VM incarnation and shredded on helper exit.
///
/// Contains zero raw provider API keys or OAuth tokens; carries only the
/// session binding nonce, vsock port, firewall policy, and cgroup defaults.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DarwinVmSeedPayloadV1 {
    pub schema_version: u32,
    pub protocol_version: u32,
    pub incarnation_id: String,
    pub session_nonce_hex: String,
    pub vsock_port: u32,
    pub network_profile: DarwinVmNetworkProfile,
    pub firewall_policy: GuestFirewallPolicyV1,
    pub default_cgroup_limits: GuestCgroupLimits,
    pub credential_disk_expected: bool,
}

impl DarwinVmSeedPayloadV1 {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.schema_version == DARWIN_VM_SCHEMA_VERSION,
            "unsupported seed payload schema_version {}",
            self.schema_version
        );
        ensure!(
            self.protocol_version == DARWIN_VM_PROTOCOL_VERSION,
            "unsupported seed payload protocol_version {}",
            self.protocol_version
        );
        validate_non_empty_token(&self.incarnation_id, "seed.incarnation_id")?;
        validate_sha256_hex(&self.session_nonce_hex, "seed.session_nonce_hex")?;
        ensure!(
            self.vsock_port > 0,
            "seed.vsock_port must be positive (got 0)"
        );
        self.firewall_policy.validate()?;
        ensure!(
            self.firewall_policy.network_profile == self.network_profile,
            "seed.firewall_policy.network_profile '{}' does not match seed.network_profile '{}'",
            self.firewall_policy.network_profile.as_str(),
            self.network_profile.as_str()
        );
        self.default_cgroup_limits.validate()?;
        if self.network_profile == DarwinVmNetworkProfile::None {
            ensure!(
                !self.credential_disk_expected,
                "offline seed payload forbids credential_disk_expected=true"
            );
        }
        let encoded = canonical_json_bytes(self)?;
        ensure!(
            encoded.len() <= DARWIN_VM_MAX_SEED_PAYLOAD_BYTES,
            "serialized seed payload ({} bytes) exceeds {DARWIN_VM_MAX_SEED_PAYLOAD_BYTES} byte limit",
            encoded.len()
        );
        Ok(())
    }

    pub fn canonical_json(&self) -> Result<Vec<u8>> {
        self.validate()?;
        canonical_json_bytes(self)
    }

    pub fn canonical_sha256(&self) -> Result<String> {
        self.validate()?;
        canonical_json_sha256(self)
    }
}

/// Pinned ephemeral seed disk artifact ready to attach as `seed_disk` and
/// register in `ephemeral_files_to_shred`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MaterializedSeedDisk {
    pub attachment: BlockAttachmentInput,
    pub payload_sha256: String,
    pub firewall_policy_sha256: String,
}

/// Materializes an owner-private (`0o600`), non-symlink, incarnation-pinned
/// seed disk file strictly inside `shred_root` via `O_CREAT | O_EXCL | O_NOFOLLOW`.
#[cfg(unix)]
pub fn materialize_ephemeral_seed_file(
    shred_root: &Path,
    filename: &str,
    payload: &DarwinVmSeedPayloadV1,
) -> Result<MaterializedSeedDisk> {
    use std::fs::OpenOptions;
    use std::io::Write;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    validate_single_segment_filename(filename)?;
    let bytes = payload.canonical_json()?;
    let payload_sha256 = crate::artifacts::state_auth::sha256_hex(&bytes);
    let firewall_policy_sha256 = payload.firewall_policy.canonical_sha256()?;

    let root_meta = std::fs::symlink_metadata(shred_root).with_context(|| {
        format!(
            "ephemeral shred root '{}' must already exist",
            shred_root.display()
        )
    })?;
    ensure!(
        root_meta.file_type().is_dir() && !root_meta.file_type().is_symlink(),
        "ephemeral shred root '{}' must be a real non-symlink directory",
        shred_root.display()
    );
    ensure!(
        (root_meta.mode() & 0o022) == 0,
        "ephemeral shred root '{}' must not be group- or world-writable (mode {:o})",
        shred_root.display(),
        root_meta.mode() & 0o777
    );
    let canonical_root = std::fs::canonicalize(shred_root).with_context(|| {
        format!(
            "failed to canonicalize ephemeral shred root '{}'",
            shred_root.display()
        )
    })?;
    let canonical_root_meta = std::fs::symlink_metadata(&canonical_root)?;
    ensure!(
        canonical_root_meta.dev() == root_meta.dev()
            && canonical_root_meta.ino() == root_meta.ino(),
        "ephemeral shred root '{}' drifted during canonicalization",
        shred_root.display()
    );

    let seed_path = canonical_root.join(filename);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&seed_path)
        .with_context(|| {
            format!(
                "failed to create exclusive ephemeral seed file '{}'",
                seed_path.display()
            )
        })?;
    file.write_all(&bytes)
        .context("failed to write canonical seed payload bytes")?;
    file.sync_all()
        .context("failed to fsync ephemeral seed file")?;
    let st = file.metadata().context("fstat materialized seed file")?;
    ensure!(
        st.is_file() && st.nlink() == 1 && (st.mode() & 0o077) == 0,
        "materialized seed file '{}' failed owner-private single-link invariants",
        seed_path.display()
    );
    ensure!(
        st.len() == bytes.len() as u64 && st.len() <= DARWIN_VM_MAX_SEED_DISK_BYTES,
        "materialized seed file size {} exceeds limit",
        st.len()
    );
    let path_str = seed_path
        .to_str()
        .context("materialized seed path must be valid UTF-8")?
        .to_owned();
    Ok(MaterializedSeedDisk {
        attachment: BlockAttachmentInput {
            path: path_str,
            read_only: true,
            expected_size_bytes: st.len(),
            expected_dev: st.dev(),
            expected_ino: st.ino(),
        },
        payload_sha256,
        firewall_policy_sha256,
    })
}

/// Verified host-side receipt proving all ephemeral seed / credential files
/// scheduled for a VM incarnation have been shredded and are absent on disk.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeedDestructionProof {
    pub expected_count: usize,
    pub reported_shredded_count: usize,
    pub verified_absent_paths: Vec<String>,
}

/// Verifies BOTH the helper's `stopped` lifecycle event (`shredded_files >=
/// expected_shred_paths.len()`) AND independent host-side `lstat` absence for
/// every expected ephemeral path strictly scoped under `shred_root`.
pub fn verify_ephemeral_seed_destruction(
    shred_root: &Path,
    expected_shred_paths: &[String],
    stopped_event: &DarwinVmLifecycleEvent,
) -> Result<SeedDestructionProof> {
    ensure!(
        !expected_shred_paths.is_empty(),
        "ephemeral seed destruction verification requires at least one expected path"
    );
    ensure!(
        stopped_event.schema_version == DARWIN_VM_SCHEMA_VERSION
            && stopped_event.event == "stopped",
        "seed destruction proof requires a schema v1 'stopped' lifecycle event (got '{}')",
        stopped_event.event
    );
    let reported = stopped_event
        .shredded_files
        .context("helper 'stopped' lifecycle event is missing required shredded_files count")?;
    ensure!(
        reported >= expected_shred_paths.len(),
        "helper reported only {reported} shredded file(s), fewer than required {}",
        expected_shred_paths.len()
    );

    let normalized_root = shred_root
        .to_str()
        .context("shred_root must be valid UTF-8")?
        .trim_end_matches('/');
    ensure!(
        normalized_root.starts_with('/') && normalized_root.len() > 1,
        "shred_root must be a canonical non-root absolute path"
    );
    let root_prefix = format!("{normalized_root}/");

    // If shred_root still exists, verify it was not swapped for a symlink.
    match std::fs::symlink_metadata(shred_root) {
        Ok(meta) => {
            ensure!(
                meta.file_type().is_dir() && !meta.file_type().is_symlink(),
                "ephemeral shred root '{}' is not a real directory",
                shred_root.display()
            );
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(err).with_context(|| {
                format!("failed to inspect shred_root '{}'", shred_root.display())
            });
        }
    }

    let mut seen = BTreeSet::new();
    let mut verified_absent_paths = Vec::with_capacity(expected_shred_paths.len());
    for raw in expected_shred_paths {
        ensure!(
            raw.starts_with(&root_prefix),
            "ephemeral shred path '{raw}' is outside shred_root '{normalized_root}'"
        );
        ensure!(
            seen.insert(raw.as_str()),
            "duplicate expected ephemeral shred path '{raw}'"
        );
        match std::fs::symlink_metadata(Path::new(raw)) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                verified_absent_paths.push(raw.clone());
            }
            Ok(_) => {
                bail!("ephemeral artifact '{raw}' still exists on disk after VM teardown");
            }
            Err(err) => {
                return Err(err).with_context(|| {
                    format!("failed to verify absence of '{raw}' after teardown")
                });
            }
        }
    }

    Ok(SeedDestructionProof {
        expected_count: expected_shred_paths.len(),
        reported_shredded_count: reported,
        verified_absent_paths,
    })
}

#[cfg(unix)]
fn validate_single_segment_filename(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty() && name.len() <= 128,
        "ephemeral seed filename must be 1..=128 bytes"
    );
    let mut components = Path::new(name).components();
    match (components.next(), components.next()) {
        (Some(Component::Normal(_)), None) => {}
        _ => bail!("ephemeral seed filename '{name}' must be a single normal path segment"),
    }
    ensure!(
        name.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')),
        "ephemeral seed filename '{name}' contains disallowed characters"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::darwin_vm::vsock_protocol::DARWIN_VM_VSOCK_DEFAULT_PORT;

    fn sample_limits() -> GuestCgroupLimits {
        GuestCgroupLimits {
            cpu_quota_percent: 200,
            memory_max_bytes: 512 * 1024 * 1024,
            pids_max: 256,
            runtime_timeout_secs: 120,
        }
    }

    fn sample_seed(network_profile: DarwinVmNetworkProfile) -> Result<DarwinVmSeedPayloadV1> {
        let firewall_policy = match network_profile {
            DarwinVmNetworkProfile::None => GuestFirewallPolicyV1::for_offline_none(),
            DarwinVmNetworkProfile::AppleNat => GuestFirewallPolicyV1::for_apple_nat(&[443])?,
        };
        Ok(DarwinVmSeedPayloadV1 {
            schema_version: DARWIN_VM_SCHEMA_VERSION,
            protocol_version: DARWIN_VM_PROTOCOL_VERSION,
            incarnation_id: "inc-seed-1".to_owned(),
            session_nonce_hex: "a".repeat(SHA256_HEX_LEN),
            vsock_port: DARWIN_VM_VSOCK_DEFAULT_PORT,
            network_profile,
            firewall_policy,
            default_cgroup_limits: sample_limits(),
            credential_disk_expected: network_profile == DarwinVmNetworkProfile::AppleNat,
        })
    }

    #[test]
    fn firewall_policy_enforces_default_drop_private_cidr_blocks_and_port_rules() -> Result<()> {
        let offline = GuestFirewallPolicyV1::for_offline_none();
        offline.validate()?;
        assert_eq!(offline.canonical_sha256()?.len(), 64);

        let nat = GuestFirewallPolicyV1::for_apple_nat(&[443])?;
        nat.validate()?;

        // Forbidden SSH/SMB ports fail closed under apple_nat.
        assert!(GuestFirewallPolicyV1::for_apple_nat(&[22]).is_err());
        assert!(GuestFirewallPolicyV1::for_apple_nat(&[445]).is_err());
        assert!(GuestFirewallPolicyV1::for_apple_nat(&[]).is_err());

        // Removing any mandatory RFC1918 / link-local / CGNAT CIDR fails closed.
        let mut weakened = nat.clone();
        weakened.blocked_egress_cidrs.retain(|c| c != "10.0.0.0/8");
        assert!(weakened.validate().is_err());

        // Offline policy with egress ports fails closed.
        let mut leaky_offline = offline;
        leaky_offline.allowed_egress_tcp_ports = vec![443];
        assert!(leaky_offline.validate().is_err());
        Ok(())
    }

    #[test]
    fn seed_payload_refuses_offline_credential_disk_and_mismatched_firewall() -> Result<()> {
        let mut offline = sample_seed(DarwinVmNetworkProfile::None)?;
        offline.validate()?;

        offline.credential_disk_expected = true;
        assert!(offline.validate().is_err());

        let mut mismatch = sample_seed(DarwinVmNetworkProfile::None)?;
        mismatch.firewall_policy = GuestFirewallPolicyV1::for_apple_nat(&[443])?;
        assert!(mismatch.validate().is_err());

        let mut zero_port = sample_seed(DarwinVmNetworkProfile::None)?;
        zero_port.vsock_port = 0;
        assert!(zero_port.validate().is_err());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn materialize_seed_and_verify_destruction_enforce_ownership_absence_and_counts() -> Result<()>
    {
        use std::os::unix::fs::PermissionsExt;

        let temp = tempfile::tempdir()?;
        let shred_root = temp.path().join("run-seed-root");
        std::fs::create_dir(&shred_root)?;
        std::fs::set_permissions(&shred_root, std::fs::Permissions::from_mode(0o700))?;
        let canonical_root = std::fs::canonicalize(&shred_root)?;

        let seed = sample_seed(DarwinVmNetworkProfile::None)?;
        let materialized = materialize_ephemeral_seed_file(&canonical_root, "seed.json", &seed)?;
        assert!(materialized.attachment.read_only);
        assert!(materialized.attachment.expected_size_bytes > 0);
        // Exclusive creation refuses overwriting an existing seed file.
        assert!(materialize_ephemeral_seed_file(&canonical_root, "seed.json", &seed).is_err());

        let stopped_ok = DarwinVmLifecycleEvent {
            schema_version: DARWIN_VM_SCHEMA_VERSION,
            event: "stopped".to_owned(),
            architecture: "arm64".to_owned(),
            network_profile: "none".to_owned(),
            reason: Some("guest_stopped".to_owned()),
            shredded_files: Some(1),
            teardown_class: Some("normal_exit".to_owned()),
        };
        let expected_paths = vec![materialized.attachment.path.clone()];

        // While seed file still exists on disk, verification MUST fail closed.
        assert!(
            verify_ephemeral_seed_destruction(&canonical_root, &expected_paths, &stopped_ok)
                .is_err()
        );

        // Remove the seed file to simulate helper exit shredding.
        std::fs::remove_file(&materialized.attachment.path)?;

        // Insufficient helper shredded_files count MUST fail closed even if absent.
        let mut under_reported = stopped_ok.clone();
        under_reported.shredded_files = Some(0);
        assert!(verify_ephemeral_seed_destruction(
            &canonical_root,
            &expected_paths,
            &under_reported
        )
        .is_err());

        // Matching helper report + verified host absence succeeds.
        let proof =
            verify_ephemeral_seed_destruction(&canonical_root, &expected_paths, &stopped_ok)?;
        assert_eq!(proof.expected_count, 1);
        assert_eq!(proof.reported_shredded_count, 1);
        assert_eq!(proof.verified_absent_paths, expected_paths);
        Ok(())
    }
}
