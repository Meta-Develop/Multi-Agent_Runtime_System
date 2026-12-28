//! Embedded Linux micro-VM contracts for macOS (`Virtualization.framework`).
//!
//! Covers Phases 5v-a through 5v-e guest runtime building blocks:
//! - 5v-a: portable build, provenance, permit, helper identity, release-policy,
//!   and offline preflight contracts.
//! - 5v-b: host custodian boot configuration, `(dev, ino)` incarnation binding,
//!   bounded stop lifecycle, and scoped ephemeral exit shredding.
//! - 5v-c: versioned length-prefixed `AF_VSOCK` control protocol, guest cgroup
//!   v2 limits, default-deny guest `nftables` firewall policy, and ephemeral
//!   seed disk materialization + destruction proofs.
//! - 5v-d: six-class teardown taxonomy, protected-session freeze/thaw state
//!   machine, and strictly ordered teardown receipt sealing.
//! - 5v-e: guest seed reader, firewall loading, scoped execution and vsock server.
//!
//! Native Darwin paths continue to refuse writable containment with
//! `MacOsHasNoReviewedProfile` until Phase 5v-e signed physical qualification.

pub mod guest_agent;
#[cfg(unix)]
pub mod helper_process;
pub mod lifecycle;
pub mod manifest;
pub mod permit;
pub mod preflight;
pub mod release_policy;
pub mod runner;
pub mod seed;
pub mod session;
pub mod vsock_client;
pub mod vsock_protocol;

use anyhow::{anyhow, bail, ensure, Context, Result};
use ed25519_compact::{PublicKey, Signature};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};

/// Schema version for Slice 5-VM manifests, permits, receipts, and policies.
pub const DARWIN_VM_SCHEMA_VERSION: u32 = 1;

/// Minimum macOS major deployment version (`VZGenericPlatformConfiguration` + stop).
pub const DARWIN_VM_MIN_MACOS_MAJOR: u32 = 12;

/// Minimum macOS version string recorded in helper manifests and build scripts.
pub const DARWIN_VM_MIN_MACOS_VERSION: &str = "12.0";

/// Strict upper bound on immutable ext4 rootfs size (`< 5 GiB`).
pub const DARWIN_VM_MAX_ROOTFS_BYTES: u64 = 5 * 1024 * 1024 * 1024;

/// Protected macOS installation root for versioned VM generations.
pub const DARWIN_VM_INSTALL_ROOT: &str = "/Library/Application Support/MARS/VM";

/// Subdirectory holding immutable `<manifest-sha256>` generation directories.
pub const DARWIN_VM_GENERATIONS_SUBDIR: &str = "generations";

/// Filename of the optional offline-signed monotonic policy revocation file
/// stored directly under [`DARWIN_VM_INSTALL_ROOT`].
pub const DARWIN_VM_REVOCATION_FILENAME: &str = "revocation.json";

/// Required macOS entitlement for `Virtualization.framework` helper execution.
pub const DARWIN_VM_HELPER_ENTITLEMENT: &str = "com.apple.security.virtualization";

/// Restricted Apple entitlement excluded from the controlled NAT profile.
pub const DARWIN_VM_FORBIDDEN_NETWORK_ENTITLEMENT: &str = "com.apple.vm.networking";

/// Control transport protocol version bound by release policies.
pub const DARWIN_VM_PROTOCOL_VERSION: u32 = 1;

/// Storage layout schema version bound by release policies.
pub const DARWIN_VM_STORAGE_SCHEMA_VERSION: u32 = 1;

/// Domain separation label for signed release manifests.
pub const DOMAIN_RELEASE_MANIFEST_V1: &[u8] = b"mars.darwin_vm.release_manifest.v1\0";

/// Domain separation label for signed single-use qualification permits.
pub const DOMAIN_QUALIFICATION_PERMIT_V1: &[u8] = b"mars.darwin_vm.qualification_permit.v1\0";

/// Domain separation label for signed qualification outcome receipts.
pub const DOMAIN_QUALIFICATION_RECEIPT_V1: &[u8] = b"mars.darwin_vm.qualification_receipt.v1\0";

/// Domain separation label for signed detached production release policies.
pub const DOMAIN_PRODUCTION_POLICY_V1: &[u8] = b"mars.darwin_vm.production_policy.v1\0";

/// Domain separation label for signed monotonic policy revocations.
pub const DOMAIN_POLICY_REVOCATION_V1: &[u8] = b"mars.darwin_vm.policy_revocation.v1\0";

/// Domain separation label for authenticated durable consumed-permit records.
pub const DOMAIN_CONSUMED_PERMIT_V1: &[u8] = b"mars.darwin_vm.consumed_permit.v1\0";

const ED25519_ALGORITHM: &str = "ed25519";
const SHA256_HEX_LEN: usize = 64;
const GIT_REV_HEX_LEN: usize = 40;
const ED25519_PUBKEY_BYTES: usize = 32;
const ED25519_SIGNATURE_BYTES: usize = 64;

/// Native macOS / Linux guest CPU architecture pairing.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DarwinArch {
    Aarch64,
    X86_64,
}

impl DarwinArch {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Aarch64 => "aarch64",
            Self::X86_64 => "x86_64",
        }
    }

    pub fn from_arch_str(value: &str) -> Result<Self> {
        match value {
            "aarch64" | "arm64" => Ok(Self::Aarch64),
            "x86_64" => Ok(Self::X86_64),
            other => bail!("unsupported Darwin VM architecture '{other}'"),
        }
    }

    /// Expected native Linux kernel filename for this architecture.
    pub fn expected_kernel_filename(self) -> &'static str {
        match self {
            Self::Aarch64 => "Image",
            Self::X86_64 => "vmlinuz",
        }
    }

    /// Matching Nix Linux system identifier for the guest image derivation.
    pub fn nix_linux_system(self) -> &'static str {
        match self {
            Self::Aarch64 => "aarch64-linux",
            Self::X86_64 => "x86_64-linux",
        }
    }

    /// Matching Swift deployment target triple for the macOS 12.0 floor.
    pub fn swift_target_triple(self) -> &'static str {
        match self {
            Self::Aarch64 => "arm64-apple-macos12.0",
            Self::X86_64 => "x86_64-apple-macos12.0",
        }
    }
}

/// Code-signing identity mode for the dedicated Swift helper.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HelperSigningMode {
    /// Local ad-hoc signature (`SecCodeSignatureFlags::adhoc`, no Team ID).
    /// Admissible ONLY under a matching consumed qualification permit; refused in production.
    AdHoc,
    /// Developer ID Application signature with pinned Team ID, designated requirement,
    /// and Hardened Runtime (`SecCodeSignatureFlags::runtime`).
    DeveloperId,
}

/// Strict trust-root domain separating qualification, manifest, and production keys.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustRootPurpose {
    /// Separate trust root for qualification permits and qualification receipts.
    Qualification,
    /// Trust root for signed build/release provenance manifests.
    ReleaseManifest,
    /// Production-only offline trust root for detached release policies and revocations.
    Production,
}

/// Pinned Ed25519 verification key bound to a single trust-root purpose.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedEd25519Key {
    pub key_id: String,
    pub purpose: TrustRootPurpose,
    pub public_key_hex: String,
}

impl TrustedEd25519Key {
    pub fn validate(&self) -> Result<PublicKey> {
        validate_non_empty_token(&self.key_id, "key_id")?;
        let raw = decode_exact_hex::<ED25519_PUBKEY_BYTES>(&self.public_key_hex, "public_key_hex")?;
        PublicKey::from_slice(&raw)
            .map_err(|err| anyhow!("invalid Ed25519 public key bytes: {err}"))
    }
}

/// Detached Ed25519 signature envelope over canonical UTF-8 JSON bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureEnvelopeV1 {
    pub algorithm: String,
    pub key_id: String,
    pub signature_hex: String,
}

impl SignatureEnvelopeV1 {
    pub fn validate(&self) -> Result<Signature> {
        ensure!(
            self.algorithm == ED25519_ALGORITHM,
            "unsupported signature algorithm '{}'; expected '{ED25519_ALGORITHM}'",
            self.algorithm
        );
        validate_non_empty_token(&self.key_id, "signature.key_id")?;
        let raw =
            decode_exact_hex::<ED25519_SIGNATURE_BYTES>(&self.signature_hex, "signature_hex")?;
        Signature::from_slice(&raw).map_err(|err| anyhow!("invalid Ed25519 signature bytes: {err}"))
    }
}

/// Serializes any `Serialize` value into deterministic compact canonical UTF-8 JSON
/// bytes with all object keys recursively sorted in lexicographical order and non-ASCII
/// UTF-8 characters emitted directly (matching Python `json.dumps(..., sort_keys=True,
/// separators=(",", ":"), ensure_ascii=False)`).
pub fn canonical_json_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let raw = serde_json::to_value(value).context("serialize value to JSON")?;
    let canonical = canonicalize_json_value(raw);
    serde_json::to_vec(&canonical).context("encode canonical JSON bytes")
}

fn canonicalize_json_value(value: Value) -> Value {
    match value {
        Value::Object(map) => {
            let sorted: BTreeMap<String, Value> = map
                .into_iter()
                .map(|(k, v)| (k, canonicalize_json_value(v)))
                .collect();
            let mut out = Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k, v);
            }
            Value::Object(out)
        }
        Value::Array(items) => {
            Value::Array(items.into_iter().map(canonicalize_json_value).collect())
        }
        other => other,
    }
}

/// Computes the lowercase 64-hex SHA-256 of canonical UTF-8 JSON bytes.
pub fn canonical_json_sha256<T: Serialize>(value: &T) -> Result<String> {
    let bytes = canonical_json_bytes(value)?;
    Ok(crate::artifacts::state_auth::sha256_hex(&bytes))
}

/// Builds the domain-separated signed message `domain || len_u64_be || payload_bytes`.
pub fn domain_separated_message(domain: &[u8], payload_bytes: &[u8]) -> Vec<u8> {
    let len = u64::try_from(payload_bytes.len()).unwrap_or(u64::MAX);
    let mut message = Vec::with_capacity(domain.len() + 8 + payload_bytes.len());
    message.extend_from_slice(domain);
    message.extend_from_slice(&len.to_be_bytes());
    message.extend_from_slice(payload_bytes);
    message
}

/// Validates a complete trust-root key set, ensuring every `key_id` AND every
/// Ed25519 public key byte sequence is globally unique across all purposes.
///
/// Reusing the same public key material across qualification, manifest, and
/// production trust roots fails closed even under distinct `key_id` labels.
pub fn validate_trust_root_set(trusted_keys: &[TrustedEd25519Key]) -> Result<()> {
    let mut seen_ids = BTreeSet::new();
    let mut seen_pubkeys = BTreeSet::new();
    for key in trusted_keys {
        let pk = key.validate()?;
        ensure!(
            seen_ids.insert(key.key_id.as_str()),
            "duplicate trusted key_id '{}' in trust-root set",
            key.key_id
        );
        let pk_bytes: [u8; ED25519_PUBKEY_BYTES] = pk
            .as_ref()
            .try_into()
            .map_err(|_| anyhow!("unexpected Ed25519 public key byte length"))?;
        ensure!(
            seen_pubkeys.insert(pk_bytes),
            "duplicate Ed25519 public key material registered across trust roots (key_id '{}')",
            key.key_id
        );
    }
    Ok(())
}

/// Verifies an Ed25519 signature under a required domain tag and trust-root purpose.
///
/// Validates trust-root key-material isolation first, then rejects any key whose
/// purpose differs from `required_purpose`.
pub fn verify_domain_signature(
    domain: &[u8],
    payload_bytes: &[u8],
    envelope: &SignatureEnvelopeV1,
    trusted_keys: &[TrustedEd25519Key],
    required_purpose: TrustRootPurpose,
) -> Result<()> {
    validate_trust_root_set(trusted_keys)?;
    let signature = envelope.validate()?;
    let mut matched: Option<&TrustedEd25519Key> = None;
    for key in trusted_keys {
        if key.key_id != envelope.key_id {
            continue;
        }
        ensure!(
            key.purpose == required_purpose,
            "signing key '{}' has trust-root purpose {:?}, refusing for required purpose {:?}",
            key.key_id,
            key.purpose,
            required_purpose
        );
        matched = Some(key);
    }
    let key = matched.with_context(|| {
        format!(
            "untrusted or unknown signing key_id '{}' for purpose {:?}",
            envelope.key_id, required_purpose
        )
    })?;
    let public_key = key.validate()?;
    let message = domain_separated_message(domain, payload_bytes);
    public_key
        .verify(&message, &signature)
        .map_err(|err| anyhow!("Ed25519 signature verification failed: {err}"))
}

/// Incremental constant-memory FIPS 180-4 SHA-256 hasher for large image files
/// (such as immutable ext4 rootfs images up to 5 GiB).
#[derive(Clone, Debug)]
pub struct StreamingSha256 {
    state: [u32; 8],
    buffer: [u8; 64],
    buffer_len: usize,
    total_bytes: u64,
}

impl Default for StreamingSha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl StreamingSha256 {
    const INITIAL: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    pub fn new() -> Self {
        Self {
            state: Self::INITIAL,
            buffer: [0u8; 64],
            buffer_len: 0,
            total_bytes: 0,
        }
    }

    pub fn update(&mut self, mut input: &[u8]) {
        self.total_bytes = self
            .total_bytes
            .wrapping_add(u64::try_from(input.len()).unwrap_or(u64::MAX));
        if self.buffer_len > 0 {
            let take = (64 - self.buffer_len).min(input.len());
            self.buffer[self.buffer_len..self.buffer_len + take].copy_from_slice(&input[..take]);
            self.buffer_len += take;
            input = &input[take..];
            if self.buffer_len == 64 {
                let block = self.buffer;
                Self::compress(&mut self.state, &block);
                self.buffer_len = 0;
            }
        }
        while input.len() >= 64 {
            let block: &[u8; 64] = input[..64].try_into().expect("64-byte chunk");
            Self::compress(&mut self.state, block);
            input = &input[64..];
        }
        if !input.is_empty() {
            self.buffer[..input.len()].copy_from_slice(input);
            self.buffer_len = input.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_bytes.wrapping_mul(8);
        self.buffer[self.buffer_len] = 0x80;
        self.buffer_len += 1;
        if self.buffer_len > 56 {
            self.buffer[self.buffer_len..64].fill(0);
            let block = self.buffer;
            Self::compress(&mut self.state, &block);
            self.buffer = [0u8; 64];
            self.buffer_len = 0;
        }
        self.buffer[self.buffer_len..56].fill(0);
        self.buffer[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buffer;
        Self::compress(&mut self.state, &block);

        let mut out = [0u8; 32];
        for (idx, word) in self.state.iter().enumerate() {
            out[idx * 4..(idx + 1) * 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    pub fn finalize_hex(self) -> String {
        hex_encode(&self.finalize())
    }

    fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        for (&ki, &wi) in Self::K.iter().zip(w.iter()) {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(ki)
                .wrapping_add(wi);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }
}

/// Validates a lowercase 64-hex SHA-256 string.
pub fn validate_sha256_hex(value: &str, field: &str) -> Result<()> {
    ensure!(
        value.len() == SHA256_HEX_LEN && value.bytes().all(is_lower_hex_byte),
        "{field} must be 64 lowercase hexadecimal characters"
    );
    Ok(())
}

/// Validates a lowercase 40-hex Git commit revision string.
pub fn validate_git_revision_hex(value: &str, field: &str) -> Result<()> {
    ensure!(
        value.len() == GIT_REV_HEX_LEN && value.bytes().all(is_lower_hex_byte),
        "{field} must be 40 lowercase hexadecimal characters"
    );
    Ok(())
}

/// Validates a lowercase Apple CDHash (40-hex SHA-1 or 64-hex SHA-256).
pub fn validate_cdhash_hex(value: &str, field: &str) -> Result<()> {
    ensure!(
        (value.len() == 40 || value.len() == 64) && value.bytes().all(is_lower_hex_byte),
        "{field} must be 40 or 64 lowercase hexadecimal characters"
    );
    Ok(())
}

/// Validates a safe non-empty single-line identifier without control characters.
pub fn validate_non_empty_token(value: &str, field: &str) -> Result<()> {
    ensure!(!value.is_empty(), "{field} must not be empty");
    ensure!(
        value.len() <= 256,
        "{field} exceeds maximum length of 256 bytes"
    );
    ensure!(
        !value
            .chars()
            .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}')),
        "{field} contains forbidden control characters"
    );
    ensure!(
        value.trim() == value,
        "{field} must not have leading or trailing whitespace"
    );
    Ok(())
}

/// Validates a safe relative POSIX path with no traversal, absolute prefix, or backslashes.
pub fn validate_safe_relative_path(value: &str, field: &str) -> Result<()> {
    ensure!(!value.is_empty(), "{field} must not be empty");
    ensure!(
        !value.starts_with('/') && !value.contains('\\') && !value.contains('\0'),
        "{field} must be a relative POSIX path without backslashes or NUL bytes"
    );
    ensure!(
        !value
            .chars()
            .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}')),
        "{field} contains control characters"
    );
    for component in value.split('/') {
        ensure!(
            !component.is_empty() && component != "." && component != "..",
            "{field} contains invalid path component '{component}'"
        );
    }
    Ok(())
}

/// Validates a macOS deployment version string (`<major>.<minor>[.<patch>]`) against the macOS 12 floor.
pub fn validate_macos_version_floor(version: &str, field: &str) -> Result<(u32, u32)> {
    validate_non_empty_token(version, field)?;
    let mut parts = version.split('.');
    let major: u32 = parts
        .next()
        .context("missing macOS major version")?
        .parse()
        .with_context(|| format!("{field} has invalid major version '{version}'"))?;
    let minor: u32 = parts
        .next()
        .context("missing macOS minor version")?
        .parse()
        .with_context(|| format!("{field} has invalid minor version '{version}'"))?;
    if let Some(patch) = parts.next() {
        let _: u32 = patch
            .parse()
            .with_context(|| format!("{field} has invalid patch version '{version}'"))?;
    }
    ensure!(
        parts.next().is_none(),
        "{field} has too many version components: '{version}'"
    );
    ensure!(
        major >= DARWIN_VM_MIN_MACOS_MAJOR,
        "{field} '{version}' is below the required macOS {DARWIN_VM_MIN_MACOS_VERSION} deployment floor"
    );
    Ok((major, minor))
}

fn is_lower_hex_byte(byte: u8) -> bool {
    matches!(byte, b'0'..=b'9' | b'a'..=b'f')
}

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

pub(crate) fn decode_exact_hex<const N: usize>(value: &str, field: &str) -> Result<[u8; N]> {
    ensure!(
        value.len() == N * 2 && value.bytes().all(is_lower_hex_byte),
        "{field} must be {} lowercase hexadecimal characters",
        N * 2
    );
    let mut out = [0u8; N];
    let bytes = value.as_bytes();
    for i in 0..N {
        out[i] = (hex_nibble(bytes[2 * i]) << 4) | hex_nibble(bytes[2 * i + 1]);
    }
    Ok(out)
}

fn hex_nibble(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        _ => 0,
    }
}

#[cfg(test)]
pub(crate) mod test_keys {
    use super::*;
    use ed25519_compact::{KeyPair, Seed};

    pub(crate) struct TestSigningKey {
        pub(crate) key_id: String,
        pub(crate) purpose: TrustRootPurpose,
        pub(crate) keypair: KeyPair,
    }

    impl TestSigningKey {
        pub(crate) fn from_seed_byte(
            key_id: &str,
            purpose: TrustRootPurpose,
            seed_byte: u8,
        ) -> Self {
            let seed = Seed::from_slice(&[seed_byte; 32]).expect("valid 32-byte Ed25519 seed");
            let keypair = KeyPair::from_seed(seed);
            Self {
                key_id: key_id.to_owned(),
                purpose,
                keypair,
            }
        }

        pub(crate) fn trusted(&self) -> TrustedEd25519Key {
            TrustedEd25519Key {
                key_id: self.key_id.clone(),
                purpose: self.purpose,
                public_key_hex: hex_encode(self.keypair.pk.as_ref()),
            }
        }

        pub(crate) fn sign_domain(
            &self,
            domain: &[u8],
            payload_bytes: &[u8],
        ) -> SignatureEnvelopeV1 {
            let message = domain_separated_message(domain, payload_bytes);
            let signature = self.keypair.sk.sign(&message, None);
            SignatureEnvelopeV1 {
                algorithm: ED25519_ALGORITHM.to_owned(),
                key_id: self.key_id.clone(),
                signature_hex: hex_encode(signature.as_ref()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_keys::TestSigningKey;
    use super::*;
    use ed25519_compact::{KeyPair, Seed};

    #[test]
    fn ed25519_matches_rfc_8032_vector_1() {
        let seed_bytes = decode_exact_hex::<32>(
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "seed",
        )
        .unwrap();
        let expected_pk = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
        let expected_sig = concat!(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155",
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        );
        let kp = KeyPair::from_seed(Seed::from_slice(&seed_bytes).unwrap());
        assert_eq!(hex_encode(kp.pk.as_ref()), expected_pk);
        let sig = kp.sk.sign(b"", None);
        assert_eq!(hex_encode(sig.as_ref()), expected_sig);
        kp.pk.verify(b"", &sig).unwrap();
    }

    #[test]
    fn streaming_sha256_matches_one_shot_across_chunk_boundaries() {
        let empty = StreamingSha256::new().finalize_hex();
        assert_eq!(
            empty,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        let mut payload = Vec::new();
        for i in 0..500u32 {
            payload.extend_from_slice(&i.to_le_bytes());
        }
        let expected = crate::artifacts::state_auth::sha256_hex(&payload);
        for chunk_size in [1usize, 7, 55, 56, 63, 64, 65, 257] {
            let mut hasher = StreamingSha256::new();
            for chunk in payload.chunks(chunk_size) {
                hasher.update(chunk);
            }
            assert_eq!(hasher.finalize_hex(), expected, "chunk_size={chunk_size}");
        }
    }

    #[test]
    fn domain_separation_and_trust_root_key_material_isolation_fail_closed() {
        let qual_key =
            TestSigningKey::from_seed_byte("qual-root-1", TrustRootPurpose::Qualification, 0x11);
        let prod_key =
            TestSigningKey::from_seed_byte("prod-root-1", TrustRootPurpose::Production, 0x22);
        let payload = b"{\"ok\":true}";
        let sig = qual_key.sign_domain(DOMAIN_QUALIFICATION_PERMIT_V1, payload);

        let keys = [qual_key.trusted(), prod_key.trusted()];
        verify_domain_signature(
            DOMAIN_QUALIFICATION_PERMIT_V1,
            payload,
            &sig,
            &keys,
            TrustRootPurpose::Qualification,
        )
        .unwrap();

        // Cross-domain reuse fails closed.
        assert!(verify_domain_signature(
            DOMAIN_PRODUCTION_POLICY_V1,
            payload,
            &sig,
            &keys,
            TrustRootPurpose::Qualification,
        )
        .is_err());

        // Wrong trust-root purpose fails closed even with same domain.
        assert!(verify_domain_signature(
            DOMAIN_QUALIFICATION_PERMIT_V1,
            payload,
            &sig,
            &keys,
            TrustRootPurpose::Production,
        )
        .is_err());

        // Identical public key material registered under two key_ids/purposes fails closed.
        let duplicated_material = TrustedEd25519Key {
            key_id: "prod-alias-of-qual".to_owned(),
            purpose: TrustRootPurpose::Production,
            public_key_hex: qual_key.trusted().public_key_hex,
        };
        let poisoned_keys = [qual_key.trusted(), duplicated_material];
        assert!(verify_domain_signature(
            DOMAIN_QUALIFICATION_PERMIT_V1,
            payload,
            &sig,
            &poisoned_keys,
            TrustRootPurpose::Qualification,
        )
        .is_err());

        // Single-bit payload tamper fails closed.
        assert!(verify_domain_signature(
            DOMAIN_QUALIFICATION_PERMIT_V1,
            b"{\"ok\":falsf}",
            &sig,
            &keys,
            TrustRootPurpose::Qualification,
        )
        .is_err());
    }

    #[test]
    fn canonical_json_uses_raw_utf8_and_sorted_keys_matching_python() {
        let a = serde_json::json!({
            "z": 1,
            "installer": "MARS-é.pkg",
            "a": { "β": 2, "α": 1 }
        });
        let b = serde_json::json!({
            "a": { "α": 1, "β": 2 },
            "installer": "MARS-é.pkg",
            "z": 1
        });
        let bytes = canonical_json_bytes(&a).unwrap();
        assert_eq!(bytes, canonical_json_bytes(&b).unwrap());
        let expected_utf8 = "{\"a\":{\"α\":1,\"β\":2},\"installer\":\"MARS-é.pkg\",\"z\":1}";
        assert_eq!(String::from_utf8(bytes.clone()).unwrap(), expected_utf8);
        assert_eq!(
            canonical_json_sha256(&a).unwrap(),
            crate::artifacts::state_auth::sha256_hex(expected_utf8.as_bytes())
        );
    }

    #[test]
    fn macos_version_floor_rejects_pre_macos_12() {
        assert_eq!(
            validate_macos_version_floor("12.0", "min").unwrap(),
            (12, 0)
        );
        assert_eq!(
            validate_macos_version_floor("15.3.1", "min").unwrap(),
            (15, 3)
        );
        assert!(validate_macos_version_floor("11.7", "min").is_err());
        assert!(validate_macos_version_floor("10.15", "min").is_err());
        assert!(validate_macos_version_floor("12", "min").is_err());
    }
}
