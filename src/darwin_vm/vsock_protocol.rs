//! Host-guest `AF_VSOCK` control protocol and canonical frame codec for the
//! macOS Embedded Linux micro-VM (`Slice 5-VM Phase 5v-c` host contract).
//!
//! Security invariants:
//! - Every frame is length-prefixed (`u32` big-endian) canonical UTF-8 JSON
//!   bounded to [`DARWIN_VM_VSOCK_MAX_FRAME_BYTES`] (1 MiB) and parsed with
//!   `#[serde(deny_unknown_fields)]`.
//! - Every envelope is session-bound via `protocol_version ==
//!   DARWIN_VM_PROTOCOL_VERSION`, a 256-bit per-incarnation `session_nonce_hex`
//!   (bearer session token; this framing layer does not provide a separate MAC),
//!   and strictly contiguous per-direction sequence numbers (`seq == last + 1`,
//!   starting at `1`) so replays and dropped frames both fail closed.
//! - Execution requests refuse macOS host-mount paths, NUL bytes, dynamic
//!   linker / interpreter injection env vars (`LD_*`, `DYLD_*`, `PYTHON*`,
//!   `NODE_OPTIONS`, `PERL5*`, `RUBY*`, etc.), and pattern-matched credential /
//!   token / secret env names (`*_API_KEY`, `*_TOKEN`, `*_SECRET*`,
//!   `*_PASSWORD`, `*_PRIVATE_KEY`, `*_CREDENTIAL*`). Offline
//!   `DarwinVmNetworkProfile::None` strictly refuses any
//!   `credential_handle_ref`.
//! - [`VsockSessionTracker`] refuses `Exec`, `Freeze`, or `Thaw` until the
//!   guest completes `HelloAck` reporting matching `incarnation_id`,
//!   `guest_mars_sha256`, expected `firewall_policy_sha256`, and
//!   `cgroup_v2_delegated == true`. Any rejected `HelloAck` permanently poisons
//!   the session tracker so a misbehaving guest cannot retry guesses.

use crate::darwin_vm::lifecycle::DarwinVmNetworkProfile;
use crate::darwin_vm::{
    canonical_json_bytes, validate_non_empty_token, validate_sha256_hex, DARWIN_VM_PROTOCOL_VERSION,
};
use anyhow::{bail, ensure, Context, Result};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Component, Path};

/// Maximum wire size (in bytes) of a single canonical JSON vsock payload.
pub const DARWIN_VM_VSOCK_MAX_FRAME_BYTES: usize = 1024 * 1024;
/// Default guest agent AF_VSOCK listening port.
pub const DARWIN_VM_VSOCK_DEFAULT_PORT: u32 = 5000;
/// Maximum argv entries permitted in a single guest `Exec` request.
pub const DARWIN_VM_VSOCK_MAX_ARGV: usize = 128;
/// Maximum environment variables permitted in a single guest `Exec` request.
pub const DARWIN_VM_VSOCK_MAX_ENV_ENTRIES: usize = 64;
/// Maximum byte size of a single argv element or environment value.
pub const DARWIN_VM_VSOCK_MAX_ARG_BYTES: usize = 4096;
/// Maximum captured stdout or stderr bytes carried in a single `ExecCompleted` frame.
pub const DARWIN_VM_VSOCK_MAX_OUTPUT_BYTES: usize = 256 * 1024;

/// Minimum guest cgroup memory ceiling (32 MiB).
pub const GUEST_CGROUP_MIN_MEMORY_BYTES: u64 = 32 * 1024 * 1024;
/// Maximum guest cgroup memory ceiling (128 GiB).
pub const GUEST_CGROUP_MAX_MEMORY_BYTES: u64 = 128 * 1024 * 1024 * 1024;
/// Minimum guest cgroup pids ceiling.
pub const GUEST_CGROUP_MIN_PIDS: u32 = 8;
/// Maximum guest cgroup pids ceiling.
pub const GUEST_CGROUP_MAX_PIDS: u32 = 65_536;
/// Maximum guest cgroup CPU quota percentage (64 vCPUs * 100%).
pub const GUEST_CGROUP_MAX_CPU_QUOTA_PERCENT: u32 = 6400;
/// Maximum guest execution timeout (24 hours).
pub const GUEST_CGROUP_MAX_TIMEOUT_SECS: u64 = 86_400;

#[cfg(test)]
const SHA256_HEX_LEN: usize = 64;

const FORBIDDEN_GUEST_WORKDIR_PREFIXES: &[&str] = &[
    "/Users", "/Volumes", "/System", "/Library", "/mnt/mac", "/proc", "/sys", "/dev",
];

const FORBIDDEN_EXACT_ENV_KEYS: &[&str] = &[
    "BASH_ENV",
    "ENV",
    "IFS",
    "PROMPT_COMMAND",
    "GCONV_PATH",
    "HOSTALIASES",
    "LOCALDOMAIN",
    "RES_OPTIONS",
    "NODE_OPTIONS",
    "NODE_PATH",
    "NODE_EXTRA_CA_CERTS",
    "JAVA_TOOL_OPTIONS",
    "_JAVA_OPTIONS",
    "GIT_SSH_COMMAND",
    "SSLKEYLOGFILE",
    "PERL5OPT",
    "PERL5LIB",
    "PERLLIB",
    "RUBYOPT",
    "RUBYLIB",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "PYTHONHOME",
    "PYTHONUSERBASE",
];

const FORBIDDEN_ENV_PREFIXES: &[&str] = &["LD_", "DYLD_", "BASH_FUNC_", "PYTHON", "GIT_CONFIG_"];

const FORBIDDEN_SECRET_SUFFIXES: &[&str] = &[
    "_API_KEY",
    "_APIKEY",
    "_TOKEN",
    "_SECRET",
    "_PASSWORD",
    "_PASSWD",
    "_PRIVATE_KEY",
    "_CREDENTIAL",
    "_CREDENTIALS",
    "_COOKIE",
    "_AUTH",
];

const FORBIDDEN_SECRET_INFIXES: &[&str] = &[
    "_API_KEY_",
    "_TOKEN_",
    "_SECRET_",
    "_PASSWORD_",
    "_PRIVATE_KEY_",
    "_CREDENTIAL_",
];

/// Delegated Linux cgroup v2 resource ceilings enforced inside the guest
/// `user@1000.service` manager for each supervised unit.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuestCgroupLimits {
    /// CPU quota in percent (`100` = 1 full vCPU, bounded to `1..=6400`).
    pub cpu_quota_percent: u32,
    /// Hard memory ceiling (`MemoryMax` in bytes, `32 MiB..=128 GiB`).
    pub memory_max_bytes: u64,
    /// Hard process/thread ceiling (`TasksMax`, `8..=65536`).
    pub pids_max: u32,
    /// Hard wall-clock runtime ceiling for this execution unit (`1..=86400`).
    pub runtime_timeout_secs: u64,
}

impl GuestCgroupLimits {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            (1..=GUEST_CGROUP_MAX_CPU_QUOTA_PERCENT).contains(&self.cpu_quota_percent),
            "cgroup cpu_quota_percent {} outside supported range (1..={GUEST_CGROUP_MAX_CPU_QUOTA_PERCENT})",
            self.cpu_quota_percent
        );
        ensure!(
            (GUEST_CGROUP_MIN_MEMORY_BYTES..=GUEST_CGROUP_MAX_MEMORY_BYTES)
                .contains(&self.memory_max_bytes),
            "cgroup memory_max_bytes {} outside supported range ({GUEST_CGROUP_MIN_MEMORY_BYTES}..={GUEST_CGROUP_MAX_MEMORY_BYTES})",
            self.memory_max_bytes
        );
        ensure!(
            (GUEST_CGROUP_MIN_PIDS..=GUEST_CGROUP_MAX_PIDS).contains(&self.pids_max),
            "cgroup pids_max {} outside supported range ({GUEST_CGROUP_MIN_PIDS}..={GUEST_CGROUP_MAX_PIDS})",
            self.pids_max
        );
        ensure!(
            (1..=GUEST_CGROUP_MAX_TIMEOUT_SECS).contains(&self.runtime_timeout_secs),
            "cgroup runtime_timeout_secs {} outside supported range (1..={GUEST_CGROUP_MAX_TIMEOUT_SECS})",
            self.runtime_timeout_secs
        );
        Ok(())
    }
}

/// Bounded command execution request dispatched from the macOS host custodian
/// to the Linux guest agent over `AF_VSOCK`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuestExecRequest {
    pub request_id: String,
    pub argv: Vec<String>,
    pub working_dir: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    pub limits: GuestCgroupLimits,
    pub network_profile: DarwinVmNetworkProfile,
    /// Opaque guest-side handle referencing a mounted read-only credential disk
    /// entry. Forbidden whenever `network_profile == DarwinVmNetworkProfile::None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_handle_ref: Option<String>,
}

impl GuestExecRequest {
    pub fn validate(&self) -> Result<()> {
        validate_non_empty_token(&self.request_id, "exec.request_id")?;
        ensure!(
            !self.argv.is_empty() && self.argv.len() <= DARWIN_VM_VSOCK_MAX_ARGV,
            "exec.argv length {} outside bounds (1..={DARWIN_VM_VSOCK_MAX_ARGV})",
            self.argv.len()
        );
        ensure!(
            !self.argv[0].trim().is_empty(),
            "exec.argv[0] executable path must not be empty"
        );
        for (idx, arg) in self.argv.iter().enumerate() {
            ensure!(
                arg.len() <= DARWIN_VM_VSOCK_MAX_ARG_BYTES,
                "exec.argv[{idx}] exceeds {DARWIN_VM_VSOCK_MAX_ARG_BYTES} bytes"
            );
            ensure!(
                !arg.bytes().any(|b| b == 0),
                "exec.argv[{idx}] contains forbidden NUL byte"
            );
        }
        validate_guest_working_dir(&self.working_dir)?;
        ensure!(
            self.env.len() <= DARWIN_VM_VSOCK_MAX_ENV_ENTRIES,
            "exec.env count {} exceeds maximum ({DARWIN_VM_VSOCK_MAX_ENV_ENTRIES})",
            self.env.len()
        );
        for (key, value) in &self.env {
            validate_guest_env_entry(key, value)?;
        }
        self.limits.validate()?;
        if self.network_profile == DarwinVmNetworkProfile::None {
            ensure!(
                self.credential_handle_ref.is_none(),
                "offline network_profile='none' forbids exec.credential_handle_ref"
            );
        } else if let Some(handle) = &self.credential_handle_ref {
            validate_non_empty_token(handle, "exec.credential_handle_ref")?;
        }
        Ok(())
    }
}

/// Host-to-guest control plane commands sent over `AF_VSOCK`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum HostToGuestCommand {
    Hello {
        incarnation_id: String,
        expected_guest_protocol_version: u32,
    },
    Health,
    Exec {
        request: GuestExecRequest,
    },
    Cancel {
        request_id: String,
        reason: String,
    },
    Freeze {
        freeze_nonce_hex: String,
        max_freeze_secs: u64,
    },
    Thaw {
        freeze_nonce_hex: String,
    },
    Shutdown {
        graceful_timeout_secs: u64,
        reason: String,
    },
}

impl HostToGuestCommand {
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Hello {
                incarnation_id,
                expected_guest_protocol_version,
            } => {
                validate_non_empty_token(incarnation_id, "hello.incarnation_id")?;
                ensure!(
                    *expected_guest_protocol_version == DARWIN_VM_PROTOCOL_VERSION,
                    "unsupported expected_guest_protocol_version {expected_guest_protocol_version}"
                );
            }
            Self::Health => {}
            Self::Exec { request } => request.validate()?,
            Self::Cancel { request_id, reason } => {
                validate_non_empty_token(request_id, "cancel.request_id")?;
                validate_bounded_reason(reason, "cancel.reason")?;
            }
            Self::Freeze {
                freeze_nonce_hex,
                max_freeze_secs,
            } => {
                validate_sha256_hex(freeze_nonce_hex, "freeze.freeze_nonce_hex")?;
                ensure!(
                    (1..=3600).contains(max_freeze_secs),
                    "freeze.max_freeze_secs {max_freeze_secs} outside bounds (1..=3600)"
                );
            }
            Self::Thaw { freeze_nonce_hex } => {
                validate_sha256_hex(freeze_nonce_hex, "thaw.freeze_nonce_hex")?;
            }
            Self::Shutdown {
                graceful_timeout_secs,
                reason,
            } => {
                ensure!(
                    (1..=30).contains(graceful_timeout_secs),
                    "shutdown.graceful_timeout_secs {graceful_timeout_secs} outside bounds (1..=30)"
                );
                validate_bounded_reason(reason, "shutdown.reason")?;
            }
        }
        Ok(())
    }
}

/// Guest-to-host control plane responses sent over `AF_VSOCK`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum GuestToHostMessage {
    /// Guest handshake report echoing the expected incarnation, guest `mars`
    /// binary digest, active firewall policy digest, and delegated cgroup v2
    /// status. Note: these fields are self-reported by the immutable guest
    /// image and provide consistency/drift detection rather than remote
    /// hardware attestation.
    HelloAck {
        incarnation_id: String,
        guest_mars_sha256: String,
        firewall_policy_sha256: String,
        cgroup_v2_delegated: bool,
    },
    HealthStatus {
        uptime_secs: u64,
        cgroup_v2_delegated: bool,
        active_exec_count: u32,
        firewall_active: bool,
    },
    ExecStarted {
        request_id: String,
        guest_unit_name: String,
    },
    ExecCompleted {
        request_id: String,
        exit_code: i32,
        timed_out: bool,
        cancelled: bool,
        stdout_utf8: String,
        stderr_utf8: String,
    },
    Cancelled {
        request_id: String,
        terminated_cleanly: bool,
    },
    Frozen {
        freeze_nonce_hex: String,
        state_digest_hex: String,
    },
    Thawed {
        freeze_nonce_hex: String,
    },
    ShutdownAck {
        draining_units: u32,
    },
    Error {
        code: String,
        message: String,
    },
}

impl GuestToHostMessage {
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::HelloAck {
                incarnation_id,
                guest_mars_sha256,
                firewall_policy_sha256,
                ..
            } => {
                validate_non_empty_token(incarnation_id, "hello_ack.incarnation_id")?;
                validate_sha256_hex(guest_mars_sha256, "hello_ack.guest_mars_sha256")?;
                validate_sha256_hex(firewall_policy_sha256, "hello_ack.firewall_policy_sha256")?;
            }
            Self::HealthStatus { .. } => {}
            Self::ExecStarted {
                request_id,
                guest_unit_name,
            } => {
                validate_non_empty_token(request_id, "exec_started.request_id")?;
                validate_non_empty_token(guest_unit_name, "exec_started.guest_unit_name")?;
            }
            Self::ExecCompleted {
                request_id,
                stdout_utf8,
                stderr_utf8,
                ..
            } => {
                validate_non_empty_token(request_id, "exec_completed.request_id")?;
                ensure!(
                    stdout_utf8.len() <= DARWIN_VM_VSOCK_MAX_OUTPUT_BYTES,
                    "exec_completed.stdout_utf8 exceeds {DARWIN_VM_VSOCK_MAX_OUTPUT_BYTES} bytes"
                );
                ensure!(
                    stderr_utf8.len() <= DARWIN_VM_VSOCK_MAX_OUTPUT_BYTES,
                    "exec_completed.stderr_utf8 exceeds {DARWIN_VM_VSOCK_MAX_OUTPUT_BYTES} bytes"
                );
            }
            Self::Cancelled { request_id, .. } => {
                validate_non_empty_token(request_id, "cancelled.request_id")?;
            }
            Self::Frozen {
                freeze_nonce_hex,
                state_digest_hex,
            } => {
                validate_sha256_hex(freeze_nonce_hex, "frozen.freeze_nonce_hex")?;
                validate_sha256_hex(state_digest_hex, "frozen.state_digest_hex")?;
            }
            Self::Thawed { freeze_nonce_hex } => {
                validate_sha256_hex(freeze_nonce_hex, "thawed.freeze_nonce_hex")?;
            }
            Self::ShutdownAck { .. } => {}
            Self::Error { code, message } => {
                validate_non_empty_token(code, "error.code")?;
                validate_bounded_reason(message, "error.message")?;
            }
        }
        Ok(())
    }
}

/// Session-bound, strictly sequence-numbered wire envelope sent in either
/// direction over `AF_VSOCK`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VsockEnvelope<T> {
    pub protocol_version: u32,
    pub session_nonce_hex: String,
    pub seq: u64,
    pub payload: T,
}

impl<T> VsockEnvelope<T> {
    pub fn validate_header(&self) -> Result<()> {
        ensure!(
            self.protocol_version == DARWIN_VM_PROTOCOL_VERSION,
            "unsupported vsock protocol_version {} (expected {DARWIN_VM_PROTOCOL_VERSION})",
            self.protocol_version
        );
        validate_sha256_hex(&self.session_nonce_hex, "vsock.session_nonce_hex")?;
        ensure!(self.seq >= 1, "vsock envelope seq must start at 1 (got 0)");
        Ok(())
    }
}

/// Encodes one vsock envelope as `u32_be(len) || canonical_utf8_json`.
pub fn encode_vsock_frame<T: Serialize>(envelope: &VsockEnvelope<T>) -> Result<Vec<u8>> {
    envelope.validate_header()?;
    let body = canonical_json_bytes(envelope)?;
    ensure!(
        !body.is_empty() && body.len() <= DARWIN_VM_VSOCK_MAX_FRAME_BYTES,
        "vsock frame payload size {} outside bounds (1..={DARWIN_VM_VSOCK_MAX_FRAME_BYTES})",
        body.len()
    );
    let len = u32::try_from(body.len()).context("vsock frame length overflow")?;
    let mut framed = Vec::with_capacity(4 + body.len());
    framed.extend_from_slice(&len.to_be_bytes());
    framed.extend_from_slice(&body);
    Ok(framed)
}

/// Decodes one complete length-prefixed frame from an exact byte buffer,
/// failing closed on truncation, oversize lengths, or trailing bytes.
pub fn decode_vsock_frame<T: DeserializeOwned>(frame: &[u8]) -> Result<VsockEnvelope<T>> {
    ensure!(
        frame.len() >= 4,
        "vsock frame truncated before 4-byte length prefix ({} bytes)",
        frame.len()
    );
    let declared_len = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize;
    ensure!(
        (1..=DARWIN_VM_VSOCK_MAX_FRAME_BYTES).contains(&declared_len),
        "vsock frame length {declared_len} outside bounds (1..={DARWIN_VM_VSOCK_MAX_FRAME_BYTES})"
    );
    let body = &frame[4..];
    ensure!(
        body.len() == declared_len,
        "vsock frame body length {} does not match declared length {declared_len}",
        body.len()
    );
    let _ = std::str::from_utf8(body).context("vsock frame payload is not valid UTF-8")?;
    let envelope: VsockEnvelope<T> =
        serde_json::from_slice(body).context("vsock frame JSON failed strict schema decoding")?;
    envelope.validate_header()?;
    Ok(envelope)
}

/// Writes one length-prefixed vsock frame to any blocking writer.
pub fn write_vsock_frame<W: Write, T: Serialize>(
    writer: &mut W,
    envelope: &VsockEnvelope<T>,
) -> Result<()> {
    let bytes = encode_vsock_frame(envelope)?;
    writer.write_all(&bytes).context("write vsock frame")?;
    writer.flush().context("flush vsock frame")?;
    Ok(())
}

/// Reads one length-prefixed vsock frame from any blocking reader, refusing
/// zero-length or oversized frames before allocating payload memory.
pub fn read_vsock_frame<R: Read, T: DeserializeOwned>(reader: &mut R) -> Result<VsockEnvelope<T>> {
    let mut header = [0u8; 4];
    reader
        .read_exact(&mut header)
        .context("read 4-byte vsock frame length prefix")?;
    let declared_len = u32::from_be_bytes(header) as usize;
    ensure!(
        (1..=DARWIN_VM_VSOCK_MAX_FRAME_BYTES).contains(&declared_len),
        "vsock stream frame length {declared_len} outside bounds (1..={DARWIN_VM_VSOCK_MAX_FRAME_BYTES})"
    );
    let mut body = vec![0u8; declared_len];
    reader
        .read_exact(&mut body)
        .context("read vsock frame payload")?;
    let _ = std::str::from_utf8(&body).context("vsock stream frame is not valid UTF-8")?;
    let envelope: VsockEnvelope<T> = serde_json::from_slice(&body)
        .context("vsock stream frame JSON failed strict schema decoding")?;
    envelope.validate_header()?;
    Ok(envelope)
}

/// Stateful host-side vsock session tracker enforcing per-session nonce
/// binding, strictly contiguous sequence numbers (`seq == last + 1`),
/// mandatory `HelloAck` verification, permanent fail-closed poisoning on
/// handshake failure, and network-profile consistency.
#[derive(Clone, Debug)]
pub struct VsockSessionTracker {
    incarnation_id: String,
    session_nonce_hex: String,
    network_profile: DarwinVmNetworkProfile,
    expected_guest_mars_sha256: String,
    expected_firewall_policy_sha256: String,
    last_host_seq: u64,
    last_guest_seq: u64,
    hello_sent: bool,
    hello_acked: bool,
    poisoned: bool,
}

impl VsockSessionTracker {
    pub fn new(
        incarnation_id: String,
        session_nonce_hex: String,
        network_profile: DarwinVmNetworkProfile,
        expected_guest_mars_sha256: String,
        expected_firewall_policy_sha256: String,
    ) -> Result<Self> {
        validate_non_empty_token(&incarnation_id, "vsock.incarnation_id")?;
        validate_sha256_hex(&session_nonce_hex, "vsock.session_nonce_hex")?;
        validate_sha256_hex(
            &expected_guest_mars_sha256,
            "vsock.expected_guest_mars_sha256",
        )?;
        validate_sha256_hex(
            &expected_firewall_policy_sha256,
            "vsock.expected_firewall_policy_sha256",
        )?;
        Ok(Self {
            incarnation_id,
            session_nonce_hex,
            network_profile,
            expected_guest_mars_sha256,
            expected_firewall_policy_sha256,
            last_host_seq: 0,
            last_guest_seq: 0,
            hello_sent: false,
            hello_acked: false,
            poisoned: false,
        })
    }

    pub fn last_host_seq(&self) -> u64 {
        self.last_host_seq
    }

    pub fn last_guest_seq(&self) -> u64 {
        self.last_guest_seq
    }

    pub fn is_handshaked(&self) -> bool {
        self.hello_acked && !self.poisoned
    }

    pub fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    /// Wraps and validates an outbound host command with the next strictly
    /// contiguous sequence number and session nonce.
    pub fn prepare_host_command(
        &mut self,
        command: HostToGuestCommand,
    ) -> Result<VsockEnvelope<HostToGuestCommand>> {
        command.validate()?;
        if self.poisoned && !matches!(command, HostToGuestCommand::Shutdown { .. }) {
            bail!("vsock session is poisoned after handshake/protocol violation; only Shutdown is permitted");
        }
        match &command {
            HostToGuestCommand::Hello { incarnation_id, .. } => {
                ensure!(
                    !self.hello_sent,
                    "vsock Hello may only be sent once per session"
                );
                ensure!(
                    incarnation_id == &self.incarnation_id,
                    "vsock Hello incarnation_id '{}' does not match session '{}'",
                    incarnation_id,
                    self.incarnation_id
                );
            }
            HostToGuestCommand::Shutdown { .. } => {}
            HostToGuestCommand::Exec { request } => {
                ensure!(
                    self.hello_acked,
                    "refusing vsock Exec before verified guest HelloAck"
                );
                ensure!(
                    request.network_profile == self.network_profile,
                    "exec request network_profile '{}' does not match VM session '{}'",
                    request.network_profile.as_str(),
                    self.network_profile.as_str()
                );
            }
            HostToGuestCommand::Health
            | HostToGuestCommand::Cancel { .. }
            | HostToGuestCommand::Freeze { .. }
            | HostToGuestCommand::Thaw { .. } => {
                ensure!(
                    self.hello_acked,
                    "refusing vsock command before verified guest HelloAck"
                );
            }
        }
        let next_seq = self
            .last_host_seq
            .checked_add(1)
            .context("vsock host sequence number overflow")?;
        if matches!(command, HostToGuestCommand::Hello { .. }) {
            self.hello_sent = true;
        }
        self.last_host_seq = next_seq;
        Ok(VsockEnvelope {
            protocol_version: DARWIN_VM_PROTOCOL_VERSION,
            session_nonce_hex: self.session_nonce_hex.clone(),
            seq: next_seq,
            payload: command,
        })
    }

    /// Validates an inbound guest envelope, enforcing session nonce, strictly
    /// contiguous `seq == last_guest_seq + 1` (rejecting both replays and gaps),
    /// and mandatory `HelloAck` verification. Any rejected `HelloAck`
    /// permanently poisons the session so the guest cannot retry.
    pub fn accept_guest_message(
        &mut self,
        envelope: VsockEnvelope<GuestToHostMessage>,
    ) -> Result<GuestToHostMessage> {
        ensure!(
            !self.poisoned,
            "vsock session is poisoned; refusing further guest frames"
        );
        envelope.validate_header()?;
        ensure!(
            envelope.session_nonce_hex == self.session_nonce_hex,
            "guest vsock frame session_nonce_hex does not match active VM session"
        );
        let expected_seq = self
            .last_guest_seq
            .checked_add(1)
            .context("vsock guest sequence number overflow")?;
        ensure!(
            envelope.seq == expected_seq,
            "guest vsock frame seq {} does not match expected contiguous seq {expected_seq}",
            envelope.seq
        );
        envelope.payload.validate()?;
        match &envelope.payload {
            GuestToHostMessage::HelloAck {
                incarnation_id,
                guest_mars_sha256,
                firewall_policy_sha256,
                cgroup_v2_delegated,
            } => {
                let valid = self.hello_sent
                    && !self.hello_acked
                    && incarnation_id == &self.incarnation_id
                    && guest_mars_sha256 == &self.expected_guest_mars_sha256
                    && firewall_policy_sha256 == &self.expected_firewall_policy_sha256
                    && *cgroup_v2_delegated;
                if !valid {
                    self.poisoned = true;
                    bail!(
                        "guest HelloAck failed session verification (incarnation/mars/firewall/cgroup_v2); session permanently poisoned"
                    );
                }
                self.hello_acked = true;
            }
            GuestToHostMessage::ShutdownAck { .. } | GuestToHostMessage::Error { .. } => {}
            _ => {
                ensure!(
                    self.hello_acked,
                    "guest sent post-handshake message before completing HelloAck"
                );
            }
        }
        self.last_guest_seq = expected_seq;
        Ok(envelope.payload)
    }
}

fn validate_guest_working_dir(raw: &str) -> Result<()> {
    ensure!(
        raw.starts_with('/') && raw.len() <= 512,
        "exec.working_dir must be an absolute path <= 512 bytes"
    );
    ensure!(
        !raw.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r'),
        "exec.working_dir contains forbidden control characters"
    );
    ensure!(
        !raw.contains("//"),
        "exec.working_dir must be canonical without repeated slashes"
    );
    if raw.len() > 1 {
        ensure!(
            !raw.ends_with('/'),
            "exec.working_dir must not end with trailing slash"
        );
    }
    for component in Path::new(raw).components() {
        match component {
            Component::RootDir | Component::Normal(_) => {}
            _ => bail!("exec.working_dir '{raw}' contains non-canonical component"),
        }
    }
    for forbidden in FORBIDDEN_GUEST_WORKDIR_PREFIXES {
        ensure!(
            raw != *forbidden && !raw.starts_with(&format!("{forbidden}/")),
            "exec.working_dir '{raw}' targets forbidden host-share or pseudo-fs prefix '{forbidden}'"
        );
    }
    Ok(())
}

fn validate_guest_env_entry(key: &str, value: &str) -> Result<()> {
    ensure!(
        !key.is_empty() && key.len() <= 128,
        "exec.env key '{key}' length outside bounds (1..=128)"
    );
    let mut chars = key.chars();
    let first = chars.next().expect("checked non-empty");
    ensure!(
        first.is_ascii_alphabetic() || first == '_',
        "exec.env key '{key}' must start with ASCII letter or '_'"
    );
    ensure!(
        chars.all(|c| c.is_ascii_alphanumeric() || c == '_'),
        "exec.env key '{key}' may contain only ASCII letters, digits, and '_'"
    );
    let upper = key.to_ascii_uppercase();
    ensure!(
        !FORBIDDEN_EXACT_ENV_KEYS.contains(&upper.as_str())
            && !FORBIDDEN_ENV_PREFIXES
                .iter()
                .any(|prefix| upper.starts_with(prefix))
            && !FORBIDDEN_SECRET_SUFFIXES
                .iter()
                .any(|suffix| upper.ends_with(suffix))
            && !FORBIDDEN_SECRET_INFIXES
                .iter()
                .any(|infix| upper.contains(infix)),
        "exec.env key '{key}' is forbidden over vsock control channel"
    );
    ensure!(
        value.len() <= DARWIN_VM_VSOCK_MAX_ARG_BYTES,
        "exec.env['{key}'] exceeds {DARWIN_VM_VSOCK_MAX_ARG_BYTES} bytes"
    );
    ensure!(
        !value.bytes().any(|b| b == 0),
        "exec.env['{key}'] contains forbidden NUL byte"
    );
    Ok(())
}

fn validate_bounded_reason(reason: &str, label: &str) -> Result<()> {
    ensure!(
        !reason.trim().is_empty() && reason.len() <= 512,
        "{label} must be 1..=512 non-blank bytes"
    );
    ensure!(
        !reason.bytes().any(|b| b == 0),
        "{label} contains forbidden NUL byte"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn sample_hex(ch: char) -> String {
        std::iter::repeat_n(ch, SHA256_HEX_LEN).collect()
    }

    fn sample_limits() -> GuestCgroupLimits {
        GuestCgroupLimits {
            cpu_quota_percent: 200,
            memory_max_bytes: 512 * 1024 * 1024,
            pids_max: 256,
            runtime_timeout_secs: 120,
        }
    }

    fn sample_exec(network_profile: DarwinVmNetworkProfile) -> GuestExecRequest {
        GuestExecRequest {
            request_id: "exec-1".to_owned(),
            argv: vec![
                "/usr/bin/mars".to_owned(),
                "doctor".to_owned(),
                "--json".to_owned(),
            ],
            working_dir: "/workspace/repo".to_owned(),
            env: BTreeMap::from([("RUST_LOG".to_owned(), "info".to_owned())]),
            limits: sample_limits(),
            network_profile,
            credential_handle_ref: None,
        }
    }

    #[test]
    fn vsock_frame_codec_round_trips_and_fails_closed_on_malformed_frames() -> Result<()> {
        let env = VsockEnvelope {
            protocol_version: DARWIN_VM_PROTOCOL_VERSION,
            session_nonce_hex: sample_hex('a'),
            seq: 1,
            payload: HostToGuestCommand::Health,
        };
        let encoded = encode_vsock_frame(&env)?;
        let decoded: VsockEnvelope<HostToGuestCommand> = decode_vsock_frame(&encoded)?;
        assert_eq!(decoded, env);

        let mut buf = Vec::new();
        write_vsock_frame(&mut buf, &env)?;
        let mut cursor = Cursor::new(buf);
        let streamed: VsockEnvelope<HostToGuestCommand> = read_vsock_frame(&mut cursor)?;
        assert_eq!(streamed, env);

        assert!(decode_vsock_frame::<HostToGuestCommand>(&[0, 0]).is_err());
        assert!(decode_vsock_frame::<HostToGuestCommand>(&[0, 0, 0, 0]).is_err());
        let oversize = ((DARWIN_VM_VSOCK_MAX_FRAME_BYTES as u32) + 1).to_be_bytes();
        assert!(read_vsock_frame::<_, HostToGuestCommand>(&mut Cursor::new(oversize)).is_err());
        let mut with_trailing = encoded.clone();
        with_trailing.push(b' ');
        assert!(decode_vsock_frame::<HostToGuestCommand>(&with_trailing).is_err());

        let bad_json = br#"{"protocol_version":1,"session_nonce_hex":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","seq":1,"payload":{"type":"health"},"extra":true}"#;
        let mut bad_frame = (bad_json.len() as u32).to_be_bytes().to_vec();
        bad_frame.extend_from_slice(bad_json);
        assert!(decode_vsock_frame::<HostToGuestCommand>(&bad_frame).is_err());
        Ok(())
    }

    #[test]
    fn vsock_exec_request_rejects_host_mounts_pattern_secrets_and_offline_credentials() {
        let mut host_mount = sample_exec(DarwinVmNetworkProfile::None);
        host_mount.working_dir = "/Users/owner/project".to_owned();
        assert!(host_mount.validate().is_err());

        for forbidden_key in [
            "LD_PRELOAD",
            "LD_PROFILE",
            "DYLD_INSERT_LIBRARIES",
            "NODE_OPTIONS",
            "NODE_PATH",
            "GCONV_PATH",
            "JAVA_TOOL_OPTIONS",
            "_JAVA_OPTIONS",
            "GIT_SSH_COMMAND",
            "GIT_CONFIG_PARAMETERS",
            "PYTHONPATH",
            "PERL5OPT",
            "ANTHROPIC_AUTH_TOKEN",
            "CLAUDE_CODE_OAUTH_TOKEN",
            "OPENROUTER_API_KEY",
            "AZURE_OPENAI_API_KEY",
            "NPM_TOKEN",
            "GITLAB_TOKEN",
            "MY_SERVICE_SECRET_KEY",
            "DB_PASSWORD",
        ] {
            let mut bad_env = sample_exec(DarwinVmNetworkProfile::None);
            bad_env
                .env
                .insert(forbidden_key.to_owned(), "evil".to_owned());
            assert!(
                bad_env.validate().is_err(),
                "forbidden env key {forbidden_key} must fail closed"
            );
        }

        let mut offline_cred = sample_exec(DarwinVmNetworkProfile::None);
        offline_cred.credential_handle_ref = Some("cred-1".to_owned());
        assert!(offline_cred.validate().is_err());

        let mut nat_cred = sample_exec(DarwinVmNetworkProfile::AppleNat);
        nat_cred.credential_handle_ref = Some("cred-1".to_owned());
        assert!(nat_cred.validate().is_ok());
    }

    #[test]
    fn vsock_session_tracker_enforces_contiguous_seq_and_poisons_on_bad_hello_ack() -> Result<()> {
        let nonce = sample_hex('b');
        let mars_sha = sample_hex('c');
        let fw_sha = sample_hex('d');

        // 1. Rejected HelloAck permanently poisons the session (no retries allowed).
        let mut poisoned_tracker = VsockSessionTracker::new(
            "inc-1".to_owned(),
            nonce.clone(),
            DarwinVmNetworkProfile::None,
            mars_sha.clone(),
            fw_sha.clone(),
        )?;
        poisoned_tracker.prepare_host_command(HostToGuestCommand::Hello {
            incarnation_id: "inc-1".to_owned(),
            expected_guest_protocol_version: DARWIN_VM_PROTOCOL_VERSION,
        })?;
        assert!(poisoned_tracker
            .accept_guest_message(VsockEnvelope {
                protocol_version: DARWIN_VM_PROTOCOL_VERSION,
                session_nonce_hex: nonce.clone(),
                seq: 1,
                payload: GuestToHostMessage::HelloAck {
                    incarnation_id: "inc-1".to_owned(),
                    guest_mars_sha256: mars_sha.clone(),
                    firewall_policy_sha256: fw_sha.clone(),
                    cgroup_v2_delegated: false,
                },
            })
            .is_err());
        assert!(poisoned_tracker.is_poisoned());
        // Retrying with valid HelloAck MUST still fail closed!
        assert!(poisoned_tracker
            .accept_guest_message(VsockEnvelope {
                protocol_version: DARWIN_VM_PROTOCOL_VERSION,
                session_nonce_hex: nonce.clone(),
                seq: 1,
                payload: GuestToHostMessage::HelloAck {
                    incarnation_id: "inc-1".to_owned(),
                    guest_mars_sha256: mars_sha.clone(),
                    firewall_policy_sha256: fw_sha.clone(),
                    cgroup_v2_delegated: true,
                },
            })
            .is_err());
        // Only Shutdown is permitted after poisoning.
        assert!(poisoned_tracker
            .prepare_host_command(HostToGuestCommand::Health)
            .is_err());
        assert!(poisoned_tracker
            .prepare_host_command(HostToGuestCommand::Shutdown {
                graceful_timeout_secs: 5,
                reason: "handshake_failed".to_owned(),
            })
            .is_ok());

        // 2. Valid handshake enforces strict contiguous sequence numbers (rejects replays & gaps).
        let mut tracker = VsockSessionTracker::new(
            "inc-1".to_owned(),
            nonce.clone(),
            DarwinVmNetworkProfile::None,
            mars_sha.clone(),
            fw_sha.clone(),
        )?;
        assert!(tracker
            .prepare_host_command(HostToGuestCommand::Exec {
                request: sample_exec(DarwinVmNetworkProfile::None),
            })
            .is_err());

        let hello = tracker.prepare_host_command(HostToGuestCommand::Hello {
            incarnation_id: "inc-1".to_owned(),
            expected_guest_protocol_version: DARWIN_VM_PROTOCOL_VERSION,
        })?;
        assert_eq!(hello.seq, 1);

        tracker.accept_guest_message(VsockEnvelope {
            protocol_version: DARWIN_VM_PROTOCOL_VERSION,
            session_nonce_hex: nonce.clone(),
            seq: 1,
            payload: GuestToHostMessage::HelloAck {
                incarnation_id: "inc-1".to_owned(),
                guest_mars_sha256: mars_sha,
                firewall_policy_sha256: fw_sha,
                cgroup_v2_delegated: true,
            },
        })?;
        assert!(tracker.is_handshaked());

        // Replay seq 1 fails closed.
        assert!(tracker
            .accept_guest_message(VsockEnvelope {
                protocol_version: DARWIN_VM_PROTOCOL_VERSION,
                session_nonce_hex: nonce.clone(),
                seq: 1,
                payload: GuestToHostMessage::HealthStatus {
                    uptime_secs: 5,
                    cgroup_v2_delegated: true,
                    active_exec_count: 0,
                    firewall_active: true,
                },
            })
            .is_err());
        // Gap seq 3 (skipping seq 2) fails closed.
        assert!(tracker
            .accept_guest_message(VsockEnvelope {
                protocol_version: DARWIN_VM_PROTOCOL_VERSION,
                session_nonce_hex: nonce.clone(),
                seq: 3,
                payload: GuestToHostMessage::HealthStatus {
                    uptime_secs: 6,
                    cgroup_v2_delegated: true,
                    active_exec_count: 0,
                    firewall_active: true,
                },
            })
            .is_err());
        // Exact contiguous seq 2 succeeds.
        tracker.accept_guest_message(VsockEnvelope {
            protocol_version: DARWIN_VM_PROTOCOL_VERSION,
            session_nonce_hex: nonce,
            seq: 2,
            payload: GuestToHostMessage::HealthStatus {
                uptime_secs: 6,
                cgroup_v2_delegated: true,
                active_exec_count: 0,
                firewall_active: true,
            },
        })?;
        assert_eq!(tracker.last_guest_seq(), 2);

        // Exec with mismatched network profile fails closed; matching succeeds with seq=2.
        assert!(tracker
            .prepare_host_command(HostToGuestCommand::Exec {
                request: sample_exec(DarwinVmNetworkProfile::AppleNat),
            })
            .is_err());
        let exec_env = tracker.prepare_host_command(HostToGuestCommand::Exec {
            request: sample_exec(DarwinVmNetworkProfile::None),
        })?;
        assert_eq!(exec_env.seq, 2);
        Ok(())
    }
}
