//! Guest firewall policy, sector-aligned ephemeral seed disk materialization,
//! and verified post-exit destruction proofs for the macOS Embedded Linux
//! micro-VM (`Slice 5-VM Phase 5v-c`).
//!
//! Security invariants:
//! - Guest firewall policies are strictly default-deny (`input`, `forward`, and
//!   `output` all `drop`) and always block RFC1918, CGNAT, link-local,
//!   multicast, IPv4-mapped IPv6, and IPv6 ULA/link-local/multicast CIDRs.
//! - Offline `DarwinVmNetworkProfile::None` strictly forbids any egress ports,
//!   forbids NAT resolver DNS, and forbids `credential_disk_expected = true`.
//! - Controlled `DarwinVmNetworkProfile::AppleNat` renders an explicit
//!   `nftables` ruleset allowing DNS (UDP/TCP 53) strictly to the single
//!   configured Apple NAT gateway IPv4 address *before* the private-CIDR drop
//!   rules, plus only the allowlisted public TCP ports.
//! - An optional host credential relay opens exactly one unprivileged TCP port
//!   on that gateway, also ahead of the private-CIDR drop rules.
//! - Credential disks (`MARSCRED`) reuse the seed framing and carry only
//!   ephemeral relay tokens bound to one incarnation, nonce, gateway and port;
//!   they never carry provider credentials.
//! - Ephemeral seed disk images are encoded with a self-describing 48-byte
//!   binary framing header (`MARSSEED` magic, version, length, SHA-256) padded
//!   with zero bytes to an exact 4 KiB (`virtio-blk` sector-aligned) multiple
//!   (`<= 1 MiB`), materialized exclusively (`O_CREAT | O_EXCL | O_NOFOLLOW`,
//!   `0o600`) inside `ephemeral_shred_root`, and attached `read_only = true`.
//! - [`SeedDestructionProof`] has private fields and no public `Deserialize`
//!   or public constructor outside [`verify_ephemeral_seed_destruction`], so
//!   callers cannot fabricate a proof without running host-side `lstat` absence
//!   verification reconciled against the helper's `stopped` lifecycle event.

use crate::credential_relay::{constant_time_eq, RelayProviderKind};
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
use std::fmt;
use std::net::{Ipv4Addr, SocketAddrV4};
#[cfg(unix)]
use std::path::Component;
use std::path::Path;

/// Strict maximum byte size of an ephemeral VM seed disk image (1 MiB).
pub const DARWIN_VM_MAX_SEED_DISK_BYTES: u64 = 1024 * 1024;
/// Strict maximum byte size of the serialized canonical JSON seed payload (256 KiB).
pub const DARWIN_VM_MAX_SEED_PAYLOAD_BYTES: usize = 256 * 1024;
/// Sector alignment of ephemeral seed disk images (4 KiB, multiple of 512 B virtio-blk sectors).
pub const DARWIN_VM_SEED_BLOCK_ALIGN: usize = 4096;
/// Fixed 8-byte magic prefix for framed ephemeral seed disk images.
pub const DARWIN_VM_SEED_IMAGE_MAGIC: &[u8; 8] = b"MARSSEED";
/// Framing header size: 8-byte magic + 4-byte version + 4-byte payload_len + 32-byte SHA-256.
pub const DARWIN_VM_SEED_HEADER_BYTES: usize = 48;
/// Maximum allowed outbound TCP ports in an `apple_nat` guest firewall policy.
pub const DARWIN_VM_MAX_FIREWALL_EGRESS_PORTS: usize = 8;
/// Fixed 8-byte magic prefix for framed ephemeral credential disk images.
pub const DARWIN_VM_CRED_DISK_MAGIC: [u8; 8] = *b"MARSCRED";
/// Maximum credential handles carried by one guest credential bundle.
pub const DARWIN_VM_MAX_CRED_HANDLES: usize = 16;
/// Strict maximum byte size of the serialized credential bundle (32 KiB).
pub const DARWIN_VM_MAX_CRED_PAYLOAD_BYTES: usize = 32 * 1024;
/// Strict maximum byte size of an ephemeral credential disk image (64 KiB).
pub const DARWIN_VM_MAX_CRED_DISK_BYTES: u64 = 64 * 1024;
const MAX_CRED_HANDLE_REF_BYTES: usize = 128;
/// The host relay must listen on an unprivileged port.
const MIN_HOST_RELAY_TCP_PORT: u16 = 1024;

#[cfg(test)]
const SHA256_HEX_LEN: usize = 64;

/// Mandatory host/LAN/multicast/IPv4-mapped isolation CIDRs that MUST remain
/// blocked from guest egress under every network profile (sorted lexicographically).
pub const MANDATORY_BLOCKED_EGRESS_CIDRS: &[&str] = &[
    "10.0.0.0/8",
    "100.64.0.0/10",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/4",
    "::ffff:0:0/96",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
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
    /// Explicitly permits UDP/TCP port 53 ONLY to the Apple NAT gateway
    /// resolver (ordered strictly before private-CIDR egress drops). Must be
    /// `false` for offline `DarwinVmNetworkProfile::None`.
    pub allow_nat_resolver_dns: bool,
    pub allowed_egress_tcp_ports: Vec<u16>,
    pub blocked_egress_cidrs: Vec<String>,
    /// TCP port of the host credential relay, reachable ONLY on the NAT
    /// gateway address. Omitted from canonical JSON when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_relay_tcp_port: Option<u16>,
}

impl GuestFirewallPolicyV1 {
    /// Strict offline policy for `DarwinVmNetworkProfile::None` (zero egress,
    /// zero DNS). Matches `packaging/darwin-vm/image.nix`'s
    /// `/etc/mars/firewall-policy.json` byte-for-byte.
    pub fn for_offline_none() -> Self {
        Self {
            schema_version: DARWIN_VM_SCHEMA_VERSION,
            network_profile: DarwinVmNetworkProfile::None,
            default_input: GuestFirewallChainPolicy::Drop,
            default_forward: GuestFirewallChainPolicy::Drop,
            default_output: GuestFirewallChainPolicy::Drop,
            allow_loopback: true,
            allow_established_related: true,
            allow_nat_resolver_dns: false,
            allowed_egress_tcp_ports: Vec::new(),
            blocked_egress_cidrs: MANDATORY_BLOCKED_EGRESS_CIDRS
                .iter()
                .map(|cidr| (*cidr).to_owned())
                .collect(),
            host_relay_tcp_port: None,
        }
    }

    /// Bounded controlled-NAT policy for `DarwinVmNetworkProfile::AppleNat`
    /// (default-deny egress, DNS permitted strictly to the NAT resolver before
    /// private-CIDR drops, explicit sorted TCP allowlist).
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
            allow_nat_resolver_dns: true,
            allowed_egress_tcp_ports: ports,
            blocked_egress_cidrs: MANDATORY_BLOCKED_EGRESS_CIDRS
                .iter()
                .map(|cidr| (*cidr).to_owned())
                .collect(),
            host_relay_tcp_port: None,
        };
        policy.validate()?;
        Ok(policy)
    }

    /// [`Self::for_apple_nat`] plus one pinned host credential relay port on
    /// the NAT gateway.
    pub fn for_apple_nat_with_relay(
        allowed_egress_tcp_ports: Vec<u16>,
        host_relay_tcp_port: u16,
    ) -> Result<Self> {
        let mut policy = Self::for_apple_nat(&allowed_egress_tcp_ports)?;
        policy.host_relay_tcp_port = Some(host_relay_tcp_port);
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
                    !self.allow_nat_resolver_dns,
                    "offline network_profile='none' must have allow_nat_resolver_dns=false"
                );
                ensure!(
                    self.allowed_egress_tcp_ports.is_empty(),
                    "offline network_profile='none' must have empty allowed_egress_tcp_ports"
                );
                ensure!(
                    self.host_relay_tcp_port.is_none(),
                    "offline network_profile='none' must not set host_relay_tcp_port"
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
                if let Some(port) = self.host_relay_tcp_port {
                    ensure!(
                        port >= MIN_HOST_RELAY_TCP_PORT,
                        "host_relay_tcp_port {port} must be an unprivileged port (>= {MIN_HOST_RELAY_TCP_PORT})"
                    );
                    ensure!(
                        !FORBIDDEN_EGRESS_TCP_PORTS.contains(&port),
                        "guest firewall refuses forbidden host relay TCP port {port}"
                    );
                }
            }
        }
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

    /// Deterministically renders a complete fail-closed `nftables` ruleset for
    /// this policy.
    ///
    /// For `DarwinVmNetworkProfile::None`, `nat_resolver_ipv4` must be `None`
    /// and the output matches `packaging/darwin-vm/image.nix`'s
    /// `/etc/mars/firewall.nft` byte-for-byte.
    ///
    /// For `DarwinVmNetworkProfile::AppleNat`, `nat_resolver_ipv4` is required
    /// when `allow_nat_resolver_dns == true` and its port-53 allow rule is
    /// emitted strictly BEFORE the `@blocked_ipv4` drop rule so Apple's
    /// `192.168.64.1` NAT DNS resolver works while all other RFC1918/host
    /// traffic remains dropped. A `host_relay_tcp_port` likewise requires the
    /// gateway address and adds one TCP allow rule for that address and port.
    pub fn render_nftables_ruleset(&self, nat_resolver_ipv4: Option<Ipv4Addr>) -> Result<String> {
        self.validate()?;
        let mut ipv4_cidrs: Vec<&str> = Vec::new();
        let mut ipv6_cidrs: Vec<&str> = Vec::new();
        for cidr in &self.blocked_egress_cidrs {
            if cidr.contains(':') {
                ipv6_cidrs.push(cidr.as_str());
            } else {
                ipv4_cidrs.push(cidr.as_str());
            }
        }
        let mut output_rules = Vec::new();
        if self.allow_loopback {
            output_rules.push("    oifname \"lo\" accept".to_owned());
        }
        if self.network_profile == DarwinVmNetworkProfile::None {
            ensure!(
                nat_resolver_ipv4.is_none(),
                "offline firewall ruleset forbids nat_resolver_ipv4"
            );
        } else {
            // Apple NAT guests require DHCPv4 lease acquisition/renewal (scoped strictly
            // to broadcast and the NAT gateway) and ICMPv6 neighbor discovery before the
            // private-range drop rules.
            if let Some(resolver) = nat_resolver_ipv4 {
                ensure!(
                    !resolver.is_unspecified()
                        && !resolver.is_broadcast()
                        && !resolver.is_multicast(),
                    "invalid nat_resolver_ipv4 '{resolver}'"
                );
                output_rules.push(format!(
                    "    ip daddr {{ 255.255.255.255, {resolver} }} udp sport 68 udp dport 67 accept"
                ));
                if self.allow_nat_resolver_dns {
                    output_rules.push(format!("    ip daddr {resolver} udp dport 53 accept"));
                    output_rules.push(format!("    ip daddr {resolver} tcp dport 53 accept"));
                }
            } else {
                ensure!(
                    !self.allow_nat_resolver_dns,
                    "apple_nat firewall ruleset with allow_nat_resolver_dns=true requires nat_resolver_ipv4"
                );
                output_rules.push(
                    "    ip daddr 255.255.255.255 udp sport 68 udp dport 67 accept".to_owned(),
                );
            }
            output_rules.push(
                "    icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } accept"
                    .to_owned(),
            );
        }
        if let Some(relay_port) = self.host_relay_tcp_port {
            let gateway = nat_resolver_ipv4
                .context("host relay firewall rule requires the NAT gateway IPv4")?;
            output_rules.push(format!(
                "    ip daddr {gateway} tcp dport {relay_port} accept"
            ));
        }
        output_rules.push("    ip daddr @blocked_ipv4 drop".to_owned());
        output_rules.push("    ip6 daddr @blocked_ipv6 drop".to_owned());
        if self.allow_established_related {
            output_rules.push("    ct state established,related accept".to_owned());
        }
        if !self.allowed_egress_tcp_ports.is_empty() {
            let ports = self
                .allowed_egress_tcp_ports
                .iter()
                .map(u16::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            output_rules.push(format!("    tcp dport {{ {ports} }} accept"));
        }

        let mut input_rules = Vec::new();
        if self.allow_loopback {
            input_rules.push("    iifname \"lo\" accept".to_owned());
        }
        if self.network_profile == DarwinVmNetworkProfile::AppleNat {
            input_rules.push("    udp sport 67 udp dport 68 accept".to_owned());
            input_rules.push(
                "    icmpv6 type { nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept"
                    .to_owned(),
            );
        }
        if self.allow_established_related {
            input_rules.push("    ct state established,related accept".to_owned());
        }

        let input_body = if input_rules.is_empty() {
            String::new()
        } else {
            format!("{}\n", input_rules.join("\n"))
        };
        let output_body = if output_rules.is_empty() {
            String::new()
        } else {
            format!("{}\n", output_rules.join("\n"))
        };

        Ok(format!(
            concat!(
                "flush ruleset\n",
                "table inet mars_guest {{\n",
                "  set blocked_ipv4 {{\n",
                "    type ipv4_addr\n",
                "    flags interval\n",
                "    elements = {{ {ipv4} }}\n",
                "  }}\n",
                "  set blocked_ipv6 {{\n",
                "    type ipv6_addr\n",
                "    flags interval\n",
                "    elements = {{ {ipv6} }}\n",
                "  }}\n",
                "  chain input {{\n",
                "    type filter hook input priority 0; policy drop;\n",
                "{input_body}",
                "  }}\n",
                "  chain forward {{\n",
                "    type filter hook forward priority 0; policy drop;\n",
                "  }}\n",
                "  chain output {{\n",
                "    type filter hook output priority 0; policy drop;\n",
                "{output_body}",
                "  }}\n",
                "}}\n",
            ),
            ipv4 = ipv4_cidrs.join(", "),
            ipv6 = ipv6_cidrs.join(", "),
            input_body = input_body,
            output_body = output_body,
        ))
    }
}

/// Deterministic ephemeral seed payload written into a sector-aligned
/// read-only seed disk attached to one VM incarnation and shredded on exit.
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
            ensure!(
                self.firewall_policy.host_relay_tcp_port.is_none(),
                "offline seed payload forbids host_relay_tcp_port"
            );
        }
        if self.credential_disk_expected {
            ensure!(
                self.network_profile == DarwinVmNetworkProfile::AppleNat
                    && self.firewall_policy.host_relay_tcp_port.is_some(),
                "credential_disk_expected=true requires apple_nat with a pinned host_relay_tcp_port"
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

/// Encodes a validated seed payload into a 4 KiB sector-aligned binary block
/// device image (`MARSSEED` magic + version + length + SHA-256 + canonical
/// JSON + zero padding) suitable for direct `virtio-blk` attachment.
pub fn encode_seed_disk_image(payload: &DarwinVmSeedPayloadV1) -> Result<Vec<u8>> {
    let json_bytes = payload.canonical_json()?;
    frame_disk_image(
        DARWIN_VM_SEED_IMAGE_MAGIC,
        &json_bytes,
        DARWIN_VM_MAX_SEED_DISK_BYTES,
        "seed",
    )
}

/// Decodes and verifies a 4 KiB sector-aligned seed disk image, checking
/// alignment, magic, schema version, length bounds, SHA-256 integrity,
/// zero-filled trailing padding, and strict payload schema validation.
pub fn decode_seed_disk_image(image: &[u8]) -> Result<DarwinVmSeedPayloadV1> {
    let json_bytes = unframe_disk_image(
        image,
        DARWIN_VM_SEED_IMAGE_MAGIC,
        DARWIN_VM_MAX_SEED_DISK_BYTES,
        DARWIN_VM_MAX_SEED_PAYLOAD_BYTES,
        "seed",
    )?;
    let payload: DarwinVmSeedPayloadV1 =
        serde_json::from_slice(json_bytes).context("seed disk payload JSON failed strict parse")?;
    payload.validate()?;
    let canonical = payload.canonical_json()?;
    ensure!(
        json_bytes == canonical.as_slice(),
        "seed disk payload JSON must be encoded in canonical form"
    );
    Ok(payload)
}

/// Frames `json_bytes` behind a 48-byte header into a zero-padded,
/// sector-aligned disk image.
fn frame_disk_image(
    magic: &[u8; 8],
    json_bytes: &[u8],
    max_disk_bytes: u64,
    label: &str,
) -> Result<Vec<u8>> {
    let digest_hex = crate::artifacts::state_auth::sha256_hex(json_bytes);
    let digest_bytes = decode_sha256_bytes(&digest_hex)?;
    let raw_len = DARWIN_VM_SEED_HEADER_BYTES
        .checked_add(json_bytes.len())
        .with_context(|| format!("{label} disk image length overflow"))?;
    let aligned_len = raw_len.div_ceil(DARWIN_VM_SEED_BLOCK_ALIGN) * DARWIN_VM_SEED_BLOCK_ALIGN;
    ensure!(
        (aligned_len as u64) <= max_disk_bytes,
        "aligned {label} disk image size {aligned_len} exceeds {max_disk_bytes} bytes"
    );
    let payload_len_u32 = u32::try_from(json_bytes.len())
        .with_context(|| format!("{label} payload length overflow"))?;

    let mut image = vec![0u8; aligned_len];
    image[0..8].copy_from_slice(magic);
    image[8..12].copy_from_slice(&DARWIN_VM_SCHEMA_VERSION.to_be_bytes());
    image[12..16].copy_from_slice(&payload_len_u32.to_be_bytes());
    image[16..48].copy_from_slice(&digest_bytes);
    image[48..48 + json_bytes.len()].copy_from_slice(json_bytes);
    Ok(image)
}

/// Verifies alignment, magic, version, length bounds, zero-filled padding and
/// SHA-256, returning the framed payload bytes.
fn unframe_disk_image<'a>(
    image: &'a [u8],
    magic: &[u8; 8],
    max_disk_bytes: u64,
    max_payload_bytes: usize,
    label: &str,
) -> Result<&'a [u8]> {
    ensure!(
        !image.is_empty()
            && image.len().is_multiple_of(DARWIN_VM_SEED_BLOCK_ALIGN)
            && (image.len() as u64) <= max_disk_bytes,
        "{label} disk image size {} must be a positive multiple of {DARWIN_VM_SEED_BLOCK_ALIGN} <= {max_disk_bytes}",
        image.len()
    );
    ensure!(
        &image[0..8] == magic,
        "{label} disk image magic header mismatch"
    );
    let version = u32::from_be_bytes([image[8], image[9], image[10], image[11]]);
    ensure!(
        version == DARWIN_VM_SCHEMA_VERSION,
        "unsupported {label} disk image format version {version}"
    );
    let payload_len = u32::from_be_bytes([image[12], image[13], image[14], image[15]]) as usize;
    ensure!(
        (1..=max_payload_bytes).contains(&payload_len),
        "{label} disk payload length {payload_len} outside bounds (1..={max_payload_bytes})"
    );
    let end = DARWIN_VM_SEED_HEADER_BYTES
        .checked_add(payload_len)
        .with_context(|| format!("{label} payload offset overflow"))?;
    ensure!(
        end <= image.len(),
        "{label} disk payload end {end} exceeds image length {}",
        image.len()
    );
    ensure!(
        image[end..].iter().all(|&b| b == 0),
        "{label} disk trailing sector padding contains non-zero bytes"
    );
    let json_bytes = &image[DARWIN_VM_SEED_HEADER_BYTES..end];
    let actual_digest = decode_sha256_bytes(&crate::artifacts::state_auth::sha256_hex(json_bytes))?;
    ensure!(
        actual_digest.as_slice() == &image[16..48],
        "{label} disk payload SHA-256 does not match framing header digest"
    );
    Ok(json_bytes)
}

#[cfg(unix)]
pub(super) fn wipe_bytes(buffer: &mut Vec<u8>) {
    zeroize::Zeroize::zeroize(buffer);
}

#[cfg(not(unix))]
pub(super) fn wipe_bytes(buffer: &mut Vec<u8>) {
    for byte in buffer.iter_mut() {
        // SAFETY: `byte` is a valid, aligned, exclusively borrowed `u8`.
        unsafe { std::ptr::write_volatile(byte, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    buffer.clear();
}

fn wipe_string(value: &mut String) {
    // `into_bytes` keeps the allocation, so the original buffer is wiped.
    wipe_bytes(&mut std::mem::take(value).into_bytes());
}

/// Accepts only a canonical `http://<ipv4>:<port>` origin on an unprivileged
/// port. The rejected value is never echoed.
pub(super) fn validate_relay_origin(url: &str) -> Result<()> {
    let address: SocketAddrV4 = url
        .strip_prefix("http://")
        .and_then(|authority| authority.parse().ok())
        .context("relay_base_url must be a bare http://<ipv4>:<port> origin")?;
    ensure!(
        url == format!("http://{address}"),
        "relay_base_url must be in canonical form"
    );
    ensure!(
        address.port() >= MIN_HOST_RELAY_TCP_PORT,
        "relay_base_url port must be >= {MIN_HOST_RELAY_TCP_PORT}"
    );
    Ok(())
}

/// Provider whose client environment a relay token is scoped to.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuestRelayProvider {
    OpenAi,
    Anthropic,
    Gemini,
    Xai,
}

impl GuestRelayProvider {
    pub fn to_relay_provider_kind(self) -> RelayProviderKind {
        match self {
            Self::OpenAi => RelayProviderKind::OpenAi,
            Self::Anthropic => RelayProviderKind::Anthropic,
            Self::Gemini => RelayProviderKind::Gemini,
            Self::Xai => RelayProviderKind::Xai,
        }
    }
}

impl From<RelayProviderKind> for GuestRelayProvider {
    fn from(kind: RelayProviderKind) -> Self {
        match kind {
            RelayProviderKind::OpenAi => Self::OpenAi,
            RelayProviderKind::Anthropic => Self::Anthropic,
            RelayProviderKind::Gemini => Self::Gemini,
            RelayProviderKind::Xai => Self::Xai,
        }
    }
}

/// One credential handle and its ephemeral relay token.
///
/// Fields are declared in key order so serialization is canonical JSON.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuestCredentialHandleEntryV1 {
    pub ephemeral_token_hex: String,
    pub handle_ref: String,
    pub provider: GuestRelayProvider,
    pub relay_base_url: String,
}

impl GuestCredentialHandleEntryV1 {
    fn validate(&self) -> Result<()> {
        validate_non_empty_token(&self.handle_ref, "credential.handle_ref")?;
        ensure!(
            self.handle_ref.len() <= MAX_CRED_HANDLE_REF_BYTES,
            "credential.handle_ref exceeds {MAX_CRED_HANDLE_REF_BYTES} bytes"
        );
        validate_sha256_hex(&self.ephemeral_token_hex, "credential.ephemeral_token_hex")?;
        validate_relay_origin(&self.relay_base_url)
    }
}

impl fmt::Debug for GuestCredentialHandleEntryV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GuestCredentialHandleEntryV1")
            .field("handle_ref", &self.handle_ref)
            .field("provider", &self.provider)
            .field("relay_base_url", &self.relay_base_url)
            .field("ephemeral_token_hex", &"[REDACTED]")
            .finish()
    }
}

impl Drop for GuestCredentialHandleEntryV1 {
    fn drop(&mut self) {
        wipe_string(&mut self.ephemeral_token_hex);
    }
}

/// Sealed credential disk payload for one VM incarnation.
///
/// Fields are declared in key order so serialization is canonical JSON.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuestCredentialBundleV1 {
    pub entries: Vec<GuestCredentialHandleEntryV1>,
    pub incarnation_id: String,
    pub schema_version: u32,
    pub session_nonce_hex: String,
}

impl GuestCredentialBundleV1 {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.schema_version == DARWIN_VM_SCHEMA_VERSION,
            "unsupported credential bundle schema_version {}",
            self.schema_version
        );
        validate_non_empty_token(&self.incarnation_id, "credential.incarnation_id")?;
        validate_sha256_hex(&self.session_nonce_hex, "credential.session_nonce_hex")?;
        ensure!(
            !self.entries.is_empty() && self.entries.len() <= DARWIN_VM_MAX_CRED_HANDLES,
            "credential bundle entry count {} outside bounds (1..={DARWIN_VM_MAX_CRED_HANDLES})",
            self.entries.len()
        );
        let mut handles = BTreeSet::new();
        for entry in &self.entries {
            entry.validate()?;
            ensure!(
                handles.insert(entry.handle_ref.as_str()),
                "duplicate credential handle_ref"
            );
        }
        Ok(())
    }

    /// Binds the bundle to one seed and NAT gateway: same incarnation and
    /// nonce, and every entry pointing exactly at the pinned host relay.
    pub fn validate_for_seed(
        &self,
        seed: &DarwinVmSeedPayloadV1,
        nat_gateway_ipv4: Ipv4Addr,
    ) -> Result<()> {
        self.validate()?;
        seed.validate()?;
        ensure!(
            seed.network_profile == DarwinVmNetworkProfile::AppleNat
                && seed.credential_disk_expected,
            "seed does not expect a guest credential disk"
        );
        let relay_port = seed
            .firewall_policy
            .host_relay_tcp_port
            .context("seed firewall policy has no host_relay_tcp_port")?;
        ensure!(
            !nat_gateway_ipv4.is_unspecified()
                && !nat_gateway_ipv4.is_broadcast()
                && !nat_gateway_ipv4.is_multicast()
                && !nat_gateway_ipv4.is_loopback(),
            "invalid NAT gateway IPv4 '{nat_gateway_ipv4}'"
        );
        ensure!(
            self.incarnation_id == seed.incarnation_id,
            "credential bundle incarnation mismatch"
        );
        ensure!(
            constant_time_eq(
                self.session_nonce_hex.as_bytes(),
                seed.session_nonce_hex.as_bytes()
            ),
            "credential bundle session nonce mismatch"
        );
        let relay_base_url = format!("http://{nat_gateway_ipv4}:{relay_port}");
        ensure!(
            self.entries
                .iter()
                .all(|entry| entry.relay_base_url == relay_base_url),
            "credential bundle relay_base_url does not match the pinned host relay"
        );
        Ok(())
    }
}

impl fmt::Debug for GuestCredentialBundleV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GuestCredentialBundleV1")
            .field("schema_version", &self.schema_version)
            .field("incarnation_id", &self.incarnation_id)
            .field("session_nonce_hex", &"[REDACTED]")
            .field("entries", &self.entries)
            .finish()
    }
}

impl Drop for GuestCredentialBundleV1 {
    fn drop(&mut self) {
        wipe_string(&mut self.session_nonce_hex);
    }
}

/// Serialized secrets that are wiped on every exit path.
struct WipedBytes(Vec<u8>);

impl Drop for WipedBytes {
    fn drop(&mut self) {
        wipe_bytes(&mut self.0);
    }
}

fn credential_bundle_json(bundle: &GuestCredentialBundleV1) -> Result<WipedBytes> {
    // Serialize directly: an intermediate value tree would leave unwiped copies
    // of the secrets, as would reallocation of an undersized buffer.
    let mut json = WipedBytes(Vec::with_capacity(DARWIN_VM_MAX_CRED_PAYLOAD_BYTES));
    serde_json::to_writer(&mut json.0, bundle).context("encode credential bundle")?;
    ensure!(
        json.0.len() <= DARWIN_VM_MAX_CRED_PAYLOAD_BYTES,
        "serialized credential bundle exceeds {DARWIN_VM_MAX_CRED_PAYLOAD_BYTES} bytes"
    );
    Ok(json)
}

/// Encodes a validated bundle into a sector-aligned `MARSCRED` disk image.
/// The returned image holds live tokens; the caller must wipe it after use.
pub fn encode_credential_disk_image(bundle: &GuestCredentialBundleV1) -> Result<Vec<u8>> {
    bundle.validate()?;
    let json = credential_bundle_json(bundle)?;
    frame_disk_image(
        &DARWIN_VM_CRED_DISK_MAGIC,
        &json.0,
        DARWIN_VM_MAX_CRED_DISK_BYTES,
        "credential",
    )
}

/// Decodes a `MARSCRED` disk image with the same framing checks as the seed
/// disk. Seed binding is checked separately by
/// [`GuestCredentialBundleV1::validate_for_seed`].
pub fn decode_credential_disk_image(image: &[u8]) -> Result<GuestCredentialBundleV1> {
    let json_bytes = unframe_disk_image(
        image,
        &DARWIN_VM_CRED_DISK_MAGIC,
        DARWIN_VM_MAX_CRED_DISK_BYTES,
        DARWIN_VM_MAX_CRED_PAYLOAD_BYTES,
        "credential",
    )?;
    // Parser errors can quote input values, so they are deliberately discarded.
    let bundle: GuestCredentialBundleV1 = serde_json::from_slice(json_bytes)
        .ok()
        .context("credential disk payload JSON failed strict parse")?;
    bundle.validate()?;
    ensure!(
        credential_bundle_json(&bundle)?.0 == json_bytes,
        "credential disk payload JSON must be encoded in canonical form"
    );
    Ok(bundle)
}

fn decode_sha256_bytes(hex_str: &str) -> Result<[u8; 32]> {
    validate_sha256_hex(hex_str, "sha256")?;
    let mut out = [0u8; 32];
    let bytes = hex_str.as_bytes();
    for i in 0..32 {
        let hi = hex_nibble(bytes[2 * i])?;
        let lo = hex_nibble(bytes[2 * i + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        _ => bail!("invalid lowercase hex nibble byte {b}"),
    }
}

/// Pinned ephemeral seed disk artifact ready to attach as `seed_disk` and
/// register in `ephemeral_files_to_shred`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MaterializedSeedDisk {
    pub attachment: BlockAttachmentInput,
    pub payload_sha256: String,
    pub image_sha256: String,
    pub firewall_policy_sha256: String,
}

/// Materializes an owner-private (`0o600`), non-symlink, 4 KiB sector-aligned,
/// incarnation-pinned seed disk image strictly inside `shred_root` via
/// `O_CREAT | O_EXCL | O_NOFOLLOW`.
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
    let payload_sha256 = payload.canonical_sha256()?;
    let firewall_policy_sha256 = payload.firewall_policy.canonical_sha256()?;
    let image_bytes = encode_seed_disk_image(payload)?;
    let image_sha256 = crate::artifacts::state_auth::sha256_hex(&image_bytes);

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
    file.write_all(&image_bytes)
        .context("failed to write sector-aligned seed disk image bytes")?;
    file.sync_all()
        .context("failed to fsync ephemeral seed file")?;
    let st = file.metadata().context("fstat materialized seed file")?;
    ensure!(
        st.is_file() && st.nlink() == 1 && (st.mode() & 0o077) == 0,
        "materialized seed file '{}' failed owner-private single-link invariants",
        seed_path.display()
    );
    ensure!(
        st.len() == image_bytes.len() as u64
            && st.len().is_multiple_of(DARWIN_VM_SEED_BLOCK_ALIGN as u64)
            && st.len() <= DARWIN_VM_MAX_SEED_DISK_BYTES,
        "materialized seed file size {} failed sector-alignment/size bounds",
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
        image_sha256,
        firewall_policy_sha256,
    })
}

/// Sealed host-side proof constructed ONLY by [`verify_ephemeral_seed_destruction`]
/// or [`verify_ephemeral_seed_destruction_after_helper_loss`] confirming all
/// ephemeral seed/credential files scheduled for a specific VM incarnation and
/// shred root are verified absent on disk via `lstat` (and confirmed shredded by
/// the helper when a `stopped` event was received).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SeedDestructionProof {
    incarnation_id: String,
    shred_root: String,
    expected_count: usize,
    reported_shredded_count: usize,
    helper_confirmed_shred: bool,
    verified_absent_paths: Vec<String>,
}

impl SeedDestructionProof {
    pub fn incarnation_id(&self) -> &str {
        &self.incarnation_id
    }

    pub fn shred_root(&self) -> &str {
        &self.shred_root
    }

    pub fn expected_count(&self) -> usize {
        self.expected_count
    }

    pub fn reported_shredded_count(&self) -> usize {
        self.reported_shredded_count
    }

    pub fn helper_confirmed_shred(&self) -> bool {
        self.helper_confirmed_shred
    }

    pub fn verified_absent_paths(&self) -> &[String] {
        &self.verified_absent_paths
    }

    #[cfg(test)]
    pub(crate) fn for_test(
        incarnation_id: &str,
        shred_root: &str,
        paths: Vec<String>,
        reported: usize,
        helper_confirmed_shred: bool,
    ) -> Self {
        Self {
            incarnation_id: incarnation_id.to_owned(),
            shred_root: shred_root.trim_end_matches('/').to_owned(),
            expected_count: paths.len(),
            reported_shredded_count: reported,
            helper_confirmed_shred,
            verified_absent_paths: paths,
        }
    }
}

/// Verifies BOTH the helper's `stopped` lifecycle event (`shredded_files >=
/// expected_shred_paths.len()`) AND independent host-side `lstat` absence for
/// every expected ephemeral path strictly scoped under `shred_root` for
/// `incarnation_id`.
pub fn verify_ephemeral_seed_destruction(
    incarnation_id: &str,
    shred_root: &Path,
    expected_shred_paths: &[String],
    stopped_event: &DarwinVmLifecycleEvent,
) -> Result<SeedDestructionProof> {
    validate_non_empty_token(incarnation_id, "seed_destruction.incarnation_id")?;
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

    let (normalized_root, verified_absent_paths) =
        verify_absent_paths_under_shred_root(shred_root, expected_shred_paths)?;

    Ok(SeedDestructionProof {
        incarnation_id: incarnation_id.to_owned(),
        shred_root: normalized_root,
        expected_count: expected_shred_paths.len(),
        reported_shredded_count: reported,
        helper_confirmed_shred: true,
        verified_absent_paths,
    })
}

/// Host-side fallback verification used ONLY when the helper terminated without
/// emitting a `stopped` lifecycle event (e.g., hard-exit watchdog `_exit` or
/// `SIGKILL`, classified as `HelperLost`). Independently verifies via `lstat`
/// that every expected ephemeral path under `shred_root` is absent on disk.
pub fn verify_ephemeral_seed_destruction_after_helper_loss(
    incarnation_id: &str,
    shred_root: &Path,
    expected_shred_paths: &[String],
) -> Result<SeedDestructionProof> {
    validate_non_empty_token(incarnation_id, "seed_destruction.incarnation_id")?;
    ensure!(
        !expected_shred_paths.is_empty(),
        "ephemeral seed destruction verification requires at least one expected path"
    );
    let (normalized_root, verified_absent_paths) =
        verify_absent_paths_under_shred_root(shred_root, expected_shred_paths)?;
    Ok(SeedDestructionProof {
        incarnation_id: incarnation_id.to_owned(),
        shred_root: normalized_root,
        expected_count: expected_shred_paths.len(),
        reported_shredded_count: 0,
        helper_confirmed_shred: false,
        verified_absent_paths,
    })
}

fn verify_absent_paths_under_shred_root(
    shred_root: &Path,
    expected_shred_paths: &[String],
) -> Result<(String, Vec<String>)> {
    let normalized_root = shred_root
        .to_str()
        .context("shred_root must be valid UTF-8")?
        .trim_end_matches('/');
    ensure!(
        normalized_root.starts_with('/') && normalized_root.len() > 1,
        "shred_root must be a canonical non-root absolute path"
    );
    let root_prefix = format!("{normalized_root}/");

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

    Ok((normalized_root.to_owned(), verified_absent_paths))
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

    const GATEWAY: Ipv4Addr = Ipv4Addr::new(192, 168, 64, 1);
    const RELAY_PORT: u16 = 48123;

    fn sample_bundle() -> GuestCredentialBundleV1 {
        GuestCredentialBundleV1 {
            entries: vec![GuestCredentialHandleEntryV1 {
                ephemeral_token_hex: "1".repeat(SHA256_HEX_LEN),
                handle_ref: "primary".to_owned(),
                provider: GuestRelayProvider::OpenAi,
                relay_base_url: format!("http://{GATEWAY}:{RELAY_PORT}"),
            }],
            incarnation_id: "inc-seed-1".to_owned(),
            schema_version: DARWIN_VM_SCHEMA_VERSION,
            session_nonce_hex: "a".repeat(SHA256_HEX_LEN),
        }
    }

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
            DarwinVmNetworkProfile::AppleNat => {
                GuestFirewallPolicyV1::for_apple_nat_with_relay(vec![443], RELAY_PORT)?
            }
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
    fn firewall_policy_enforces_default_drop_private_multicast_cidrs_and_nft_order() -> Result<()> {
        let offline = GuestFirewallPolicyV1::for_offline_none();
        offline.validate()?;
        assert_eq!(offline.canonical_sha256()?.len(), 64);
        assert!(offline
            .render_nftables_ruleset(Some(Ipv4Addr::new(192, 168, 64, 1)))
            .is_err());

        let nat = GuestFirewallPolicyV1::for_apple_nat(&[443])?;
        nat.validate()?;
        assert!(nat.render_nftables_ruleset(None).is_err());
        let nat_nft = nat.render_nftables_ruleset(Some(Ipv4Addr::new(192, 168, 64, 1)))?;
        let dhcp_pos = nat_nft
            .find("ip daddr { 255.255.255.255, 192.168.64.1 } udp sport 68 udp dport 67 accept")
            .expect("Apple NAT scoped DHCPv4 client rule must be rendered");
        let dns_pos = nat_nft
            .find("ip daddr 192.168.64.1 udp dport 53 accept")
            .expect("NAT DNS allow rule must be rendered");
        let drop_pos = nat_nft
            .find("ip daddr @blocked_ipv4 drop")
            .expect("blocked_ipv4 drop rule must be rendered");
        assert!(
            dhcp_pos < drop_pos && dns_pos < drop_pos,
            "Apple NAT DHCP and DNS rules must appear strictly before @blocked_ipv4 drop"
        );
        assert!(nat_nft.contains("udp sport 67 udp dport 68 accept"));
        assert!(nat_nft.contains("nd-router-solicit"));
        assert!(nat_nft.contains("tcp dport { 443 } accept"));

        // Forbidden SSH/SMB ports fail closed under apple_nat.
        assert!(GuestFirewallPolicyV1::for_apple_nat(&[22]).is_err());
        assert!(GuestFirewallPolicyV1::for_apple_nat(&[445]).is_err());
        assert!(GuestFirewallPolicyV1::for_apple_nat(&[]).is_err());

        // Removing any mandatory private, multicast, or IPv4-mapped IPv6 CIDR fails closed.
        for required in ["10.0.0.0/8", "224.0.0.0/4", "::ffff:0:0/96", "ff00::/8"] {
            let mut weakened = nat.clone();
            weakened.blocked_egress_cidrs.retain(|c| c != required);
            assert!(
                weakened.validate().is_err(),
                "removing mandatory CIDR {required} must fail closed"
            );
        }

        // Offline policy with egress ports or NAT DNS fails closed.
        let mut leaky_offline = offline.clone();
        leaky_offline.allowed_egress_tcp_ports = vec![443];
        assert!(leaky_offline.validate().is_err());
        let mut dns_offline = offline;
        dns_offline.allow_nat_resolver_dns = true;
        assert!(dns_offline.validate().is_err());
        Ok(())
    }

    #[test]
    fn image_nix_firewall_policy_and_ruleset_match_rust_canonical_contract() -> Result<()> {
        let image_nix =
            include_str!("../../../../packaging/darwin-vm/image.nix").replace("\r\n", "\n");

        // 1. Verify /etc/mars/firewall-policy.json is emitted without a trailing newline
        //    and matches GuestFirewallPolicyV1::for_offline_none() byte-for-byte & SHA-256.
        let expected_json =
            String::from_utf8(GuestFirewallPolicyV1::for_offline_none().canonical_json()?)?;
        let needle = format!(
            "printf '%s' '{expected_json}' > \"$rootfs_dir/etc/mars/firewall-policy.json\""
        );
        assert!(
            image_nix.contains(&needle),
            "packaging/darwin-vm/image.nix firewall-policy.json must match canonical Rust JSON with zero trailing newline.\nExpected snippet:\n{needle}"
        );

        // 2. Verify /etc/mars/firewall.nft matches render_nftables_ruleset(None) byte-for-byte.
        let start_marker = "cat > \"$rootfs_dir/etc/mars/firewall.nft\" <<'EOF'\n";
        let start_idx = image_nix
            .find(start_marker)
            .context("firewall.nft heredoc not found in image.nix")?
            + start_marker.len();
        let tail = &image_nix[start_idx..];
        let end_idx = tail
            .find("\n    EOF\n")
            .context("firewall.nft heredoc terminator not found")?;
        let raw_block = &tail[..end_idx];
        let dedented: String = raw_block
            .lines()
            .map(|line| line.strip_prefix("    ").unwrap_or(line))
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";
        let expected_nft =
            GuestFirewallPolicyV1::for_offline_none().render_nftables_ruleset(None)?;
        assert_eq!(
            dedented, expected_nft,
            "packaging/darwin-vm/image.nix firewall.nft drifted from GuestFirewallPolicyV1::for_offline_none()"
        );
        Ok(())
    }

    #[test]
    fn seed_disk_image_codec_enforces_4k_alignment_digest_and_zero_padding() -> Result<()> {
        let seed = sample_seed(DarwinVmNetworkProfile::None)?;
        let image = encode_seed_disk_image(&seed)?;
        assert_eq!(image.len() % DARWIN_VM_SEED_BLOCK_ALIGN, 0);
        assert!(image.len() >= DARWIN_VM_SEED_BLOCK_ALIGN);
        let decoded = decode_seed_disk_image(&image)?;
        assert_eq!(decoded, seed);

        // Unaligned truncation, bad magic, tampered payload byte, and non-zero padding all fail closed.
        assert!(decode_seed_disk_image(&image[..image.len() - 1]).is_err());
        let mut bad_magic = image.clone();
        bad_magic[0] = b'X';
        assert!(decode_seed_disk_image(&bad_magic).is_err());
        let mut tampered_body = image.clone();
        tampered_body[DARWIN_VM_SEED_HEADER_BYTES + 2] ^= 0x01;
        assert!(decode_seed_disk_image(&tampered_body).is_err());
        let mut dirty_padding = image.clone();
        let last = dirty_padding.len() - 1;
        dirty_padding[last] = 0xFF;
        assert!(decode_seed_disk_image(&dirty_padding).is_err());

        // Non-canonical JSON (even with matching SHA-256 header) fails closed.
        let pretty_json = serde_json::to_vec_pretty(&seed)?;
        let pretty_digest =
            decode_sha256_bytes(&crate::artifacts::state_auth::sha256_hex(&pretty_json))?;
        let pretty_aligned = (DARWIN_VM_SEED_HEADER_BYTES + pretty_json.len())
            .div_ceil(DARWIN_VM_SEED_BLOCK_ALIGN)
            * DARWIN_VM_SEED_BLOCK_ALIGN;
        let mut non_canonical = vec![0u8; pretty_aligned];
        non_canonical[0..8].copy_from_slice(DARWIN_VM_SEED_IMAGE_MAGIC);
        non_canonical[8..12].copy_from_slice(&DARWIN_VM_SCHEMA_VERSION.to_be_bytes());
        non_canonical[12..16].copy_from_slice(&(pretty_json.len() as u32).to_be_bytes());
        non_canonical[16..48].copy_from_slice(&pretty_digest);
        non_canonical[48..48 + pretty_json.len()].copy_from_slice(&pretty_json);
        assert!(decode_seed_disk_image(&non_canonical).is_err());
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
    fn materialize_seed_and_verify_destruction_enforce_4k_alignment_absence_and_counts(
    ) -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let temp = tempfile::tempdir()?;
        let shred_root = temp.path().join("run-seed-root");
        std::fs::create_dir(&shred_root)?;
        std::fs::set_permissions(&shred_root, std::fs::Permissions::from_mode(0o700))?;
        let canonical_root = std::fs::canonicalize(&shred_root)?;

        let seed = sample_seed(DarwinVmNetworkProfile::None)?;
        let materialized = materialize_ephemeral_seed_file(&canonical_root, "seed.img", &seed)?;
        assert!(materialized.attachment.read_only);
        assert_eq!(
            materialized.attachment.expected_size_bytes % (DARWIN_VM_SEED_BLOCK_ALIGN as u64),
            0
        );
        // On-disk image decodes back to the exact seed payload.
        let disk_bytes = std::fs::read(&materialized.attachment.path)?;
        assert_eq!(decode_seed_disk_image(&disk_bytes)?, seed);
        // Exclusive creation refuses overwriting an existing seed file.
        assert!(materialize_ephemeral_seed_file(&canonical_root, "seed.img", &seed).is_err());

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
        assert!(verify_ephemeral_seed_destruction(
            "inc-seed-1",
            &canonical_root,
            &expected_paths,
            &stopped_ok
        )
        .is_err());
        assert!(verify_ephemeral_seed_destruction_after_helper_loss(
            "inc-seed-1",
            &canonical_root,
            &expected_paths,
        )
        .is_err());

        // Remove the seed file to simulate helper exit shredding.
        std::fs::remove_file(&materialized.attachment.path)?;

        // Insufficient helper shredded_files count MUST fail closed even if absent.
        let mut under_reported = stopped_ok.clone();
        under_reported.shredded_files = Some(0);
        assert!(verify_ephemeral_seed_destruction(
            "inc-seed-1",
            &canonical_root,
            &expected_paths,
            &under_reported
        )
        .is_err());

        // Matching helper report + verified host absence succeeds and binds incarnation & shred_root.
        let proof = verify_ephemeral_seed_destruction(
            "inc-seed-1",
            &canonical_root,
            &expected_paths,
            &stopped_ok,
        )?;
        assert_eq!(proof.incarnation_id(), "inc-seed-1");
        assert_eq!(proof.shred_root(), canonical_root.to_str().unwrap());
        assert_eq!(proof.expected_count(), 1);
        assert_eq!(proof.reported_shredded_count(), 1);
        assert!(proof.helper_confirmed_shred());
        assert_eq!(proof.verified_absent_paths(), expected_paths.as_slice());

        // Helper-loss fallback proof verifies on-disk absence without a stopped event.
        let loss_proof = verify_ephemeral_seed_destruction_after_helper_loss(
            "inc-seed-1",
            &canonical_root,
            &expected_paths,
        )?;
        assert!(!loss_proof.helper_confirmed_shred());
        assert_eq!(loss_proof.reported_shredded_count(), 0);
        assert_eq!(
            loss_proof.verified_absent_paths(),
            expected_paths.as_slice()
        );
        Ok(())
    }

    #[test]
    fn host_relay_rule_is_narrow_and_precedes_private_drop() -> Result<()> {
        let plain = GuestFirewallPolicyV1::for_apple_nat(&[443])?;
        let relay = GuestFirewallPolicyV1::for_apple_nat_with_relay(vec![443], RELAY_PORT)?;
        let relay_nft = relay.render_nftables_ruleset(Some(GATEWAY))?;
        let rule = "    ip daddr 192.168.64.1 tcp dport 48123 accept\n";
        let rule_pos = relay_nft.find(rule).context("relay rule missing")?;
        let drop_pos = relay_nft
            .find("ip daddr @blocked_ipv4 drop")
            .context("private drop rule missing")?;
        assert!(rule_pos < drop_pos);
        // The relay adds exactly that line; every other rule and CIDR is unchanged.
        assert_eq!(
            relay_nft.replacen(rule, "", 1),
            plain.render_nftables_ruleset(Some(GATEWAY))?
        );
        assert_eq!(relay.blocked_egress_cidrs, MANDATORY_BLOCKED_EGRESS_CIDRS);
        assert!(relay.render_nftables_ruleset(None).is_err());
        let mut no_dns = relay.clone();
        no_dns.allow_nat_resolver_dns = false;
        assert!(no_dns.render_nftables_ruleset(None).is_err());

        for port in [0, 22, 53, 80, 443, 1023, 2375, 5353, 5900] {
            assert!(
                GuestFirewallPolicyV1::for_apple_nat_with_relay(vec![443], port).is_err(),
                "relay port {port} must be refused"
            );
        }
        GuestFirewallPolicyV1::for_apple_nat_with_relay(vec![443], 1024)?;
        let mut offline = GuestFirewallPolicyV1::for_offline_none();
        offline.host_relay_tcp_port = Some(RELAY_PORT);
        assert!(offline.validate().is_err());

        // Policies without a relay keep their canonical bytes.
        assert_eq!(
            String::from_utf8(plain.canonical_json()?)?,
            concat!(
                r#"{"allow_established_related":true,"allow_loopback":true,"#,
                r#""allow_nat_resolver_dns":true,"allowed_egress_tcp_ports":[443],"#,
                r#""blocked_egress_cidrs":["10.0.0.0/8","100.64.0.0/10","169.254.0.0/16","#,
                r#""172.16.0.0/12","192.168.0.0/16","224.0.0.0/4","::ffff:0:0/96","#,
                r#""fc00::/7","fe80::/10","ff00::/8"],"default_forward":"drop","#,
                r#""default_input":"drop","default_output":"drop","#,
                r#""network_profile":"apple_nat","schema_version":1}"#,
            )
        );
        assert!(
            !String::from_utf8(GuestFirewallPolicyV1::for_offline_none().canonical_json()?)?
                .contains("host_relay_tcp_port")
        );
        let decoded: GuestFirewallPolicyV1 = serde_json::from_slice(&relay.canonical_json()?)?;
        assert_eq!(decoded, relay);
        Ok(())
    }

    #[test]
    fn seed_payload_requires_pinned_relay_for_credential_disk() -> Result<()> {
        let relay = sample_seed(DarwinVmNetworkProfile::AppleNat)?;
        relay.validate()?;

        let mut unpinned = relay.clone();
        unpinned.firewall_policy = GuestFirewallPolicyV1::for_apple_nat(&[443])?;
        assert!(unpinned.validate().is_err());
        unpinned.credential_disk_expected = false;
        unpinned.validate()?;

        let mut offline = sample_seed(DarwinVmNetworkProfile::None)?;
        offline.firewall_policy.host_relay_tcp_port = Some(RELAY_PORT);
        assert!(offline.validate().is_err());
        offline.credential_disk_expected = true;
        assert!(offline.validate().is_err());
        Ok(())
    }

    #[test]
    fn credential_disk_codec_round_trips_and_fails_closed() -> Result<()> {
        let bundle = sample_bundle();
        let image = encode_credential_disk_image(&bundle)?;
        assert_eq!(&image[..8], b"MARSCRED");
        assert_eq!(image.len() % DARWIN_VM_SEED_BLOCK_ALIGN, 0);
        assert_eq!(decode_credential_disk_image(&image)?, bundle);
        assert_eq!(
            credential_bundle_json(&bundle)?.0,
            canonical_json_bytes(&bundle)?
        );

        // Magic, version, length, digest, body and padding corruption.
        for index in [
            0,
            11,
            15,
            16,
            DARWIN_VM_SEED_HEADER_BYTES + 2,
            image.len() - 1,
        ] {
            let mut corrupt = image.clone();
            corrupt[index] ^= 1;
            assert!(
                decode_credential_disk_image(&corrupt).is_err(),
                "offset {index}"
            );
        }
        assert!(decode_credential_disk_image(&image[..image.len() - 1]).is_err());
        assert!(decode_credential_disk_image(&[]).is_err());
        assert!(decode_seed_disk_image(&image).is_err());

        let framed = |json: &[u8]| {
            frame_disk_image(
                &DARWIN_VM_CRED_DISK_MAGIC,
                json,
                DARWIN_VM_MAX_CRED_DISK_BYTES,
                "credential",
            )
        };
        let pretty = framed(&serde_json::to_vec_pretty(&bundle)?)?;
        assert!(decode_credential_disk_image(&pretty).is_err());

        // A strict parse failure must not quote secret input back.
        let secret = "f".repeat(SHA256_HEX_LEN);
        let misplaced = framed(format!(r#"{{"schema_version":"{secret}"}}"#).as_bytes())?;
        let Err(error) = decode_credential_disk_image(&misplaced) else {
            bail!("misplaced secret must be rejected");
        };
        assert!(!format!("{error:?}").contains(&secret));
        Ok(())
    }

    #[test]
    fn credential_bundle_is_bound_to_seed_gateway_and_port() -> Result<()> {
        let seed = sample_seed(DarwinVmNetworkProfile::AppleNat)?;
        let bundle = sample_bundle();
        bundle.validate_for_seed(&seed, GATEWAY)?;

        let rendered = format!("{bundle:?} {bundle:#?}");
        assert!(rendered.contains("[REDACTED]"));
        assert!(!rendered.contains(&bundle.entries[0].ephemeral_token_hex));
        assert!(!rendered.contains(&bundle.session_nonce_hex));

        for gateway in [
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::BROADCAST,
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::new(224, 0, 0, 1),
            Ipv4Addr::new(192, 168, 64, 2),
        ] {
            assert!(bundle.validate_for_seed(&seed, gateway).is_err());
        }
        let mut other_port = seed.clone();
        other_port.firewall_policy.host_relay_tcp_port = Some(RELAY_PORT + 1);
        assert!(bundle.validate_for_seed(&other_port, GATEWAY).is_err());
        let mut no_disk = seed.clone();
        no_disk.credential_disk_expected = false;
        assert!(bundle.validate_for_seed(&no_disk, GATEWAY).is_err());

        let mut other = bundle.clone();
        other.incarnation_id = "inc-seed-2".to_owned();
        assert!(other.validate_for_seed(&seed, GATEWAY).is_err());
        let mut other = bundle.clone();
        other.session_nonce_hex = "b".repeat(SHA256_HEX_LEN);
        assert!(other.validate_for_seed(&seed, GATEWAY).is_err());

        for url in [
            "http://192.168.64.2:48123",
            "http://192.168.64.1:48124",
            "https://192.168.64.1:48123",
            "http://192.168.64.1:48123/",
            "http://192.168.64.1:48123/v1",
            "http://192.168.64.1:48123?q=1",
            "http://192.168.64.1:48123#f",
            "http://user@192.168.64.1:48123",
            "http://192.168.64.1:048123",
            "http://192.168.64.1:80",
            "http://192.168.64.1",
            "http://relay.example:48123",
        ] {
            let mut other = bundle.clone();
            other.entries[0].relay_base_url = url.to_owned();
            assert!(other.validate_for_seed(&seed, GATEWAY).is_err(), "{url}");
        }

        for token in [
            String::new(),
            "1".repeat(SHA256_HEX_LEN - 1),
            "1".repeat(SHA256_HEX_LEN + 1),
            "A".repeat(SHA256_HEX_LEN),
            "g".repeat(SHA256_HEX_LEN),
        ] {
            let mut other = bundle.clone();
            other.entries[0].ephemeral_token_hex = token;
            assert!(other.validate().is_err());
            assert!(encode_credential_disk_image(&other).is_err());
        }
        for handle in [String::new(), " padded".to_owned(), "h".repeat(129)] {
            let mut other = bundle.clone();
            other.entries[0].handle_ref = handle;
            assert!(other.validate().is_err());
        }

        let mut duplicate = bundle.clone();
        duplicate.entries.push(bundle.entries[0].clone());
        assert!(duplicate.validate().is_err());
        let mut empty = bundle.clone();
        empty.entries.clear();
        assert!(empty.validate().is_err());

        let mut full = bundle.clone();
        full.entries = (0..DARWIN_VM_MAX_CRED_HANDLES)
            .map(|index| {
                let mut entry = bundle.entries[0].clone();
                entry.handle_ref = format!("{index:\\>128}");
                entry
            })
            .collect();
        assert_eq!(
            decode_credential_disk_image(&encode_credential_disk_image(&full)?)?,
            full
        );
        let mut extra = bundle.entries[0].clone();
        extra.handle_ref = "one-too-many".to_owned();
        full.entries.push(extra);
        assert!(full.validate().is_err());

        for kind in [
            RelayProviderKind::OpenAi,
            RelayProviderKind::Anthropic,
            RelayProviderKind::Gemini,
            RelayProviderKind::Xai,
        ] {
            assert_eq!(
                GuestRelayProvider::from(kind).to_relay_provider_kind(),
                kind
            );
        }
        Ok(())
    }
}
