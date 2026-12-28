//! Single-incarnation guest control plane. The host remains responsible for
//! VM pause/resume, abandonment deadlines, and teardown on transport failure.

use super::lifecycle::DarwinVmNetworkProfile;
use super::seed::{
    decode_seed_disk_image, DarwinVmSeedPayloadV1, GuestFirewallPolicyV1,
    DARWIN_VM_MAX_SEED_DISK_BYTES,
};
use super::session::DARWIN_VM_MAX_FREEZE_CYCLES;
use super::vsock_protocol::{
    read_vsock_frame, write_vsock_frame, GuestExecRequest, GuestToHostMessage as Reply,
    HostToGuestCommand as Command, VsockEnvelope, DARWIN_VM_VSOCK_MAX_OUTPUT_BYTES,
};
use super::{canonical_json_sha256, validate_sha256_hex};
use anyhow::{bail, ensure, Context, Result};
use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Read the whole block device, including padding. One extra byte detects
/// oversized devices without trusting metadata or the payload length.
pub fn read_framed_seed_disk(reader: impl Read) -> Result<DarwinVmSeedPayloadV1> {
    let mut image = Vec::new();
    reader
        .take(DARWIN_VM_MAX_SEED_DISK_BYTES + 1)
        .read_to_end(&mut image)
        .context("read guest seed disk")?;
    decode_seed_disk_image(&image)
}

#[cfg(unix)]
fn open_guest_input(path: &Path) -> Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .with_context(|| format!("open guest input {}", path.display()))
}

#[cfg(unix)]
pub fn read_framed_seed_disk_path(path: &Path) -> Result<DarwinVmSeedPayloadV1> {
    use std::os::unix::fs::FileTypeExt;
    let file = open_guest_input(path)?;
    let kind = file.metadata()?.file_type();
    ensure!(
        kind.is_file() || kind.is_block_device(),
        "expected a regular seed file or block device"
    );
    read_framed_seed_disk(file)
}

#[cfg(not(unix))]
pub fn read_framed_seed_disk_path(_: &Path) -> Result<DarwinVmSeedPayloadV1> {
    bail!("safe guest seed disk access requires Unix")
}

pub fn sha256_reader(mut reader: impl Read) -> Result<String> {
    let mut digest = super::StreamingSha256::new();
    let mut buffer = [0; 16384];
    loop {
        let count = reader.read(&mut buffer)?;
        if count == 0 {
            return Ok(digest.finalize_hex());
        }
        digest.update(&buffer[..count]);
    }
}

#[cfg(target_os = "linux")]
pub fn measure_current_executable_sha256() -> Result<String> {
    let file = std::fs::File::open("/proc/self/exe").context("open running executable")?;
    ensure!(
        file.metadata()?.is_file(),
        "running executable is not a regular file"
    );
    sha256_reader(file)
}

#[cfg(not(target_os = "linux"))]
pub fn run_guest_agent_entrypoint(_: &Path) -> Result<()> {
    bail!("darwin-vm-guest is only supported inside the Linux micro-VM guest")
}

#[cfg(target_os = "linux")]
pub fn run_guest_agent_entrypoint(seed_disk_path: &Path) -> Result<()> {
    let seed = read_framed_seed_disk_path(seed_disk_path)?;
    ensure!(
        seed.network_profile == DarwinVmNetworkProfile::None,
        "dynamic AppleNat guest firewall is not yet enabled for unprivileged darwin-vm-guest"
    );
    let mut verifier = PreAppliedFirewallVerifier::for_guest_defaults(seed.firewall_policy.clone());
    let guest_mars_sha256 = measure_current_executable_sha256()?;
    let server = GuestAgentServer::new(
        seed,
        guest_mars_sha256,
        None,
        &mut verifier,
        linux::SystemdExecutor,
    )?;
    server.serve_vsock()
}

pub trait GuestFirewallApplier {
    /// Return success only after the complete transaction has committed.
    fn apply(&mut self, ruleset: &str) -> Result<()>;
}

pub struct PreAppliedFirewallVerifier {
    expected_policy: GuestFirewallPolicyV1,
    policy_path: PathBuf,
    ruleset_path: PathBuf,
    require_root_owned_readonly: bool,
}

impl PreAppliedFirewallVerifier {
    pub fn for_guest_defaults(expected_policy: GuestFirewallPolicyV1) -> Self {
        Self::new(
            expected_policy,
            "/etc/mars/firewall-policy.json".into(),
            "/etc/mars/firewall.nft".into(),
            true,
        )
    }

    pub fn new(
        expected_policy: GuestFirewallPolicyV1,
        policy_path: PathBuf,
        ruleset_path: PathBuf,
        require_root_owned_readonly: bool,
    ) -> Self {
        Self {
            expected_policy,
            policy_path,
            ruleset_path,
            require_root_owned_readonly,
        }
    }

    #[cfg(unix)]
    fn read_config(&self, path: &Path) -> Result<Vec<u8>> {
        use std::os::unix::fs::MetadataExt;
        const LIMIT: u64 = 64 * 1024;
        let file = open_guest_input(path)?;
        let metadata = file.metadata()?;
        ensure!(
            metadata.is_file(),
            "expected a regular firewall file at {}",
            path.display()
        );
        if self.require_root_owned_readonly {
            ensure!(
                metadata.uid() == 0 && metadata.mode() & 0o022 == 0,
                "unsafe firewall ownership or permissions at {}",
                path.display()
            );
        }
        let mut bytes = Vec::new();
        file.take(LIMIT + 1)
            .read_to_end(&mut bytes)
            .with_context(|| format!("read {}", path.display()))?;
        ensure!(
            bytes.len() as u64 <= LIMIT,
            "firewall file exceeds 64 KiB at {}",
            path.display()
        );
        Ok(bytes)
    }

    #[cfg(not(unix))]
    fn read_config(&self, _: &Path) -> Result<Vec<u8>> {
        bail!(
            "safe firewall file access requires Unix (root ownership required: {})",
            self.require_root_owned_readonly
        )
    }
}

impl GuestFirewallApplier for PreAppliedFirewallVerifier {
    fn apply(&mut self, expected_ruleset: &str) -> Result<()> {
        let applied_policy: GuestFirewallPolicyV1 =
            serde_json::from_slice(&self.read_config(&self.policy_path)?)
                .context("parse pre-applied firewall policy")?;
        applied_policy.validate()?;
        ensure!(
            applied_policy == self.expected_policy,
            "pre-applied firewall policy mismatch"
        );
        ensure!(
            applied_policy.canonical_sha256()? == self.expected_policy.canonical_sha256()?,
            "pre-applied firewall digest mismatch"
        );
        let rules = self.read_config(&self.ruleset_path)?;
        ensure!(
            std::str::from_utf8(&rules).context("invalid firewall ruleset UTF-8")?
                == expected_ruleset,
            "pre-applied firewall ruleset mismatch"
        );
        Ok(())
    }
}

/// The resolver must come from trusted guest gateway discovery. It is never
/// taken from an Exec request. Return the policy digest only after installation.
pub fn load_guest_firewall(
    policy: &GuestFirewallPolicyV1,
    gateway: Option<Ipv4Addr>,
    applier: &mut impl GuestFirewallApplier,
) -> Result<String> {
    let digest = policy.canonical_sha256()?;
    match policy.network_profile {
        DarwinVmNetworkProfile::None => ensure!(
            *policy == GuestFirewallPolicyV1::for_offline_none(),
            "unexpected offline firewall policy"
        ),
        DarwinVmNetworkProfile::AppleNat => {
            let ip = gateway.context("missing Apple NAT gateway")?;
            ensure!(ip.is_private(), "expected a private IPv4 NAT gateway");
            // The renderer interpolates these strings directly into nft syntax.
            for cidr in &policy.blocked_egress_cidrs {
                let (raw_addr, bits) = cidr.split_once('/').context("missing CIDR prefix")?;
                let addr: std::net::IpAddr = raw_addr.parse()?;
                let bits: u8 = bits.parse()?;
                ensure!(
                    bits <= if addr.is_ipv4() { 32 } else { 128 }
                        && *cidr == format!("{raw_addr}/{bits}"),
                    "invalid firewall CIDR"
                );
            }
        }
    }
    applier.apply(&policy.render_nftables_ruleset(gateway)?)?;
    Ok(digest)
}

/// Arguments after /usr/bin/systemd-run. Keep request environment out of the
/// launcher and user bus client. Only the inner command receives these values.
pub fn systemd_run_args(request: &GuestExecRequest) -> Result<Vec<String>> {
    request.validate()?;
    let limits = &request.limits;
    let mut args = vec![
        "--user".into(),
        "--scope".into(),
        "--quiet".into(),
        "--collect".into(),
        "--expand-environment=no".into(),
        format!("--property=MemoryMax={}", limits.memory_max_bytes),
        format!("--property=TasksMax={}", limits.pids_max),
        format!("--property=CPUQuota={}%", limits.cpu_quota_percent),
        format!("--property=RuntimeMaxSec={}s", limits.runtime_timeout_secs),
        "--property=KillMode=control-group".into(),
        "--property=KillSignal=SIGKILL".into(),
        "--".into(),
        "/usr/bin/env".into(),
        "-i".into(),
        format!("--chdir={}", request.working_dir),
        "--".into(),
    ];
    args.extend(request.env.iter().map(|(k, v)| format!("{k}={v}")));
    ensure!(
        request.argv[0] != "-" && !request.argv[0].contains('='),
        "ambiguous env executable"
    );
    args.extend_from_slice(&request.argv);
    Ok(args)
}

#[derive(Default)]
pub struct GuestCommandOutput {
    pub exit_code: i32,
    pub timed_out: bool,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// A synchronous executor must quiesce the unit before returning success.
pub trait GuestCommandExecutor {
    fn cgroup_v2_delegated(&self) -> bool;
    fn execute(&mut self, request: &GuestExecRequest) -> Result<GuestCommandOutput>;
}

// Reserve space for the envelope and request metadata even with two full streams.
const DARWIN_VM_VSOCK_MAX_ENCODED_OUTPUT_BYTES: usize = 450 * 1024;

fn bounded_utf8(bytes: &[u8]) -> String {
    let mut text =
        String::from_utf8_lossy(&bytes[..bytes.len().min(DARWIN_VM_VSOCK_MAX_OUTPUT_BYTES)])
            .into_owned();
    let mut encoded = 2; // JSON string delimiters.
    let mut end = 0;
    for ch in text.chars() {
        let escaped = match ch {
            '"' | '\\' | '\u{08}' | '\u{0c}' | '\n' | '\r' | '\t' => 2,
            '\0'..='\u{1f}' => 6,
            _ => ch.len_utf8(),
        };
        if end + ch.len_utf8() > DARWIN_VM_VSOCK_MAX_OUTPUT_BYTES
            || encoded + escaped > DARWIN_VM_VSOCK_MAX_ENCODED_OUTPUT_BYTES
        {
            break;
        }
        end += ch.len_utf8();
        encoded += escaped;
    }
    text.truncate(end);
    text
}

enum State {
    AwaitHello,
    Ready,
    Frozen { nonce: String, deadline: Instant },
    Stopped,
    Poisoned,
}

/// Requires Hello first, except that Shutdown may terminate the session
/// before the handshake, matching VsockSessionTracker.
pub struct GuestAgentServer<E> {
    seed: DarwinVmSeedPayloadV1,
    guest_mars_sha256: String,
    firewall_policy_sha256: String,
    executor: E,
    started: Instant,
    state: State,
    freeze_nonces: BTreeSet<String>,
    // The synchronous protocol emits exactly one reply per accepted command.
    next_seq: u64,
}

impl<E: GuestCommandExecutor> GuestAgentServer<E> {
    /// Supply the measured guest executable digest from trusted boot code.
    pub fn new(
        seed: DarwinVmSeedPayloadV1,
        guest_mars_sha256: String,
        gateway: Option<Ipv4Addr>,
        applier: &mut impl GuestFirewallApplier,
        executor: E,
    ) -> Result<Self> {
        seed.validate()?;
        validate_sha256_hex(&guest_mars_sha256, "guest_mars_sha256")?;
        let firewall_policy_sha256 = load_guest_firewall(&seed.firewall_policy, gateway, applier)?;
        Ok(Self {
            seed,
            guest_mars_sha256,
            firewall_policy_sha256,
            executor,
            started: Instant::now(),
            state: State::AwaitHello,
            freeze_nonces: BTreeSet::new(),
            next_seq: 1,
        })
    }

    pub fn is_poisoned(&self) -> bool {
        matches!(self.state, State::Poisoned)
    }

    pub fn serve(&mut self, stream: &mut (impl Read + Write)) -> Result<()> {
        loop {
            self.serve_one(stream)?;
            if matches!(self.state, State::Stopped) {
                return Ok(());
            }
        }
    }

    /// A partial read or write is terminal, including after Exec side effects.
    pub fn serve_one(&mut self, stream: &mut (impl Read + Write)) -> Result<()> {
        ensure!(
            !matches!(self.state, State::Stopped | State::Poisoned),
            "guest session closed"
        );
        let result = self.exchange(stream);
        if result.is_err() {
            self.state = State::Poisoned;
        }
        result
    }

    fn exchange(&mut self, stream: &mut (impl Read + Write)) -> Result<()> {
        let frame: VsockEnvelope<Command> = read_vsock_frame(stream)?;
        ensure!(
            frame.session_nonce_hex == self.seed.session_nonce_hex,
            "guest session nonce mismatch"
        );
        ensure!(frame.seq == self.next_seq, "noncontiguous host sequence");
        frame.payload.validate()?;
        let seq = self.next_seq;
        self.next_seq = seq.checked_add(1).context("guest sequence overflow")?;
        let payload = self.dispatch(frame.payload)?;
        payload.validate()?;
        write_vsock_frame(
            stream,
            &VsockEnvelope {
                protocol_version: self.seed.protocol_version,
                session_nonce_hex: self.seed.session_nonce_hex.clone(),
                seq,
                payload,
            },
        )
    }

    fn dispatch(&mut self, command: Command) -> Result<Reply> {
        match command {
            Command::Shutdown { .. } => {
                self.state = State::Stopped;
                Ok(Reply::ShutdownAck { draining_units: 0 })
            }
            Command::Hello { incarnation_id, .. } => {
                ensure!(
                    matches!(self.state, State::AwaitHello)
                        && incarnation_id == self.seed.incarnation_id,
                    "unexpected guest Hello"
                );
                let delegated = self.executor.cgroup_v2_delegated();
                self.state = if delegated {
                    State::Ready
                } else {
                    State::Poisoned
                };
                Ok(Reply::HelloAck {
                    incarnation_id,
                    guest_mars_sha256: self.guest_mars_sha256.clone(),
                    firewall_policy_sha256: self.firewall_policy_sha256.clone(),
                    cgroup_v2_delegated: delegated,
                })
            }
            _ if matches!(self.state, State::AwaitHello) => bail!("guest requires Hello"),
            Command::Thaw { freeze_nonce_hex } => {
                let State::Frozen { nonce, deadline } = &self.state else {
                    bail!("guest is not frozen")
                };
                ensure!(
                    nonce == &freeze_nonce_hex && Instant::now() < *deadline,
                    "invalid or expired thaw"
                );
                self.state = State::Ready;
                Ok(Reply::Thawed { freeze_nonce_hex })
            }
            _ if !matches!(self.state, State::Ready) => bail!("guest is not ready"),
            Command::Health => Ok(Reply::HealthStatus {
                uptime_secs: self.started.elapsed().as_secs(),
                cgroup_v2_delegated: self.executor.cgroup_v2_delegated(),
                active_exec_count: 0,
                firewall_active: true,
            }),
            Command::Freeze {
                freeze_nonce_hex,
                max_freeze_secs,
            } => {
                ensure!(
                    self.freeze_nonces.len() < DARWIN_VM_MAX_FREEZE_CYCLES as usize
                        && self.freeze_nonces.insert(freeze_nonce_hex.clone()),
                    "duplicate or excessive freeze"
                );
                let state_digest_hex = canonical_json_sha256(&(
                    &self.seed.incarnation_id,
                    &self.firewall_policy_sha256,
                    &freeze_nonce_hex,
                    self.next_seq,
                ))?;
                self.state = State::Frozen {
                    nonce: freeze_nonce_hex.clone(),
                    deadline: Instant::now() + Duration::from_secs(max_freeze_secs),
                };
                Ok(Reply::Frozen {
                    freeze_nonce_hex,
                    state_digest_hex,
                })
            }
            // A queued cancellation can only arrive after synchronous completion.
            Command::Cancel { request_id, .. } => Ok(Reply::Cancelled {
                request_id,
                terminated_cleanly: false,
            }),
            Command::Exec { request } => {
                ensure!(
                    self.executor.cgroup_v2_delegated(),
                    "guest cgroup delegation lost"
                );
                ensure!(
                    request.network_profile == self.seed.network_profile,
                    "guest network mismatch"
                );
                ensure!(
                    request.credential_handle_ref.is_none() || self.seed.credential_disk_expected,
                    "unexpected guest credential handle"
                );
                let ceiling = &self.seed.default_cgroup_limits;
                let limits = &request.limits;
                ensure!(
                    limits.memory_max_bytes <= ceiling.memory_max_bytes
                        && limits.pids_max <= ceiling.pids_max
                        && limits.cpu_quota_percent <= ceiling.cpu_quota_percent
                        && limits.runtime_timeout_secs <= ceiling.runtime_timeout_secs,
                    "exec exceeds seeded cgroup limits"
                );
                let output = self.executor.execute(&request)?;
                Ok(Reply::ExecCompleted {
                    request_id: request.request_id,
                    exit_code: output.exit_code,
                    timed_out: output.timed_out,
                    cancelled: false,
                    stdout_utf8: bounded_utf8(&output.stdout),
                    stderr_utf8: bounded_utf8(&output.stderr),
                })
            }
        }
    }
}

#[cfg(any(target_os = "linux", test))]
fn capture(mut pipe: impl Read) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    pipe.by_ref()
        .take(DARWIN_VM_VSOCK_MAX_OUTPUT_BYTES as u64)
        .read_to_end(&mut bytes)?;
    // Continue draining so a verbose child cannot block on a full pipe.
    std::io::copy(&mut pipe, &mut std::io::sink())?;
    Ok(bytes)
}

#[cfg(any(target_os = "linux", all(test, target_os = "macos")))]
pub mod linux {
    use super::*;
    use std::process::{Command as Process, Stdio};
    use std::sync::atomic::{AtomicU64, Ordering};

    /// Run during privileged setup, before dropping to the guest runner.
    pub struct NftFirewall;

    impl GuestFirewallApplier for NftFirewall {
        fn apply(&mut self, ruleset: &str) -> Result<()> {
            let mut child = Process::new("/usr/sbin/nft")
                .args(["-f", "-"])
                .env_clear()
                .stdin(Stdio::piped())
                .spawn()?;
            let written = child
                .stdin
                .take()
                .context("missing nft stdin")
                .and_then(|mut input| Ok(input.write_all(ruleset.as_bytes())?));
            let status = child.wait()?;
            written?;
            ensure!(status.success(), "nft rejected guest firewall");
            Ok(())
        }
    }

    /// Invoke as the image's unprivileged mars user with its user bus available.
    /// `systemd-run --user --scope` limits cooperative workloads only. The
    /// same UID can still access the user bus and delegated cgroup filesystem.
    /// Before Phase 5v-e live qualification, isolate uncooperative workloads
    /// in a hardened transient service with a distinct security boundary,
    /// masking /run/user and D-Bus and restricting cgroup filesystem access.
    pub struct SystemdExecutor;

    impl GuestCommandExecutor for SystemdExecutor {
        fn cgroup_v2_delegated(&self) -> bool {
            // SAFETY: geteuid takes no arguments and cannot fail.
            if unsafe { libc::geteuid() } != 1000 {
                return false;
            }
            std::fs::read_to_string(
                "/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/cgroup.controllers",
            )
            .is_ok_and(|list| {
                ["cpu", "memory", "pids"]
                    .iter()
                    .all(|required| list.split_ascii_whitespace().any(|name| name == *required))
            })
        }

        fn execute(&mut self, request: &GuestExecRequest) -> Result<GuestCommandOutput> {
            ensure!(
                self.cgroup_v2_delegated(),
                "missing delegated guest controllers"
            );
            ensure!(
                request.credential_handle_ref.is_none(),
                "credential resolution unavailable"
            );
            static UNIT: AtomicU64 = AtomicU64::new(1);
            let unit = format!(
                "mars-guest-{}-{}.scope",
                std::process::id(),
                UNIT.fetch_add(1, Ordering::Relaxed)
            );
            let started = Instant::now();
            let mut child = Process::new("/usr/bin/systemd-run")
                .arg(format!("--unit={unit}"))
                .args(systemd_run_args(request)?)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()?;
            let stdout = child.stdout.take().context("missing scope stdout")?;
            let stderr = child.stderr.take().context("missing scope stderr")?;
            // On wait or cleanup failure, drop the handles without waiting
            // for EOF from descendants that may still hold the pipes open.
            let out = std::thread::spawn(move || capture(stdout));
            let err = std::thread::spawn(move || capture(stderr));
            let status = child.wait();
            let elapsed = started.elapsed();
            // A scope leader can exit before its descendants. Stop any
            // remaining members before joining readers or replying.
            let stopped = Process::new("/usr/bin/systemctl")
                .args(["--user", "stop", &unit])
                .stderr(Stdio::null())
                .status()?;
            if !stopped.success() {
                // Collected scopes may have disappeared before stop.
                let state = Process::new("/usr/bin/systemctl")
                    .args(["--user", "show", "--property=LoadState", "--value", &unit])
                    .output()?;
                ensure!(
                    state.status.success() && state.stdout == b"not-found\n",
                    "guest scope cleanup failed"
                );
            }
            let status = status?;
            Ok(GuestCommandOutput {
                exit_code: status.code().unwrap_or(-1),
                timed_out: !status.success()
                    && elapsed >= Duration::from_secs(request.limits.runtime_timeout_secs),
                stdout: out
                    .join()
                    .map_err(|_| anyhow::anyhow!("stdout reader failed"))??,
                stderr: err
                    .join()
                    .map_err(|_| anyhow::anyhow!("stderr reader failed"))??,
            })
        }
    }

    #[cfg(target_os = "linux")]
    impl<E: GuestCommandExecutor> GuestAgentServer<E> {
        /// Accept one host connection and never rebind this incarnation.
        pub fn serve_vsock(mut self) -> Result<()> {
            use std::fs::File;
            use std::io::Error;
            use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
            ensure!(
                self.seed.vsock_port != libc::VMADDR_PORT_ANY,
                "wildcard guest port"
            );
            let mut addr = libc::sockaddr_vm {
                svm_family: libc::AF_VSOCK as _,
                svm_reserved1: 0,
                svm_port: self.seed.vsock_port,
                svm_cid: libc::VMADDR_CID_ANY,
                svm_zero: [0; 4],
            };
            let size = std::mem::size_of_val(&addr) as libc::socklen_t;
            let mut len = size;
            // SAFETY: socket and accept4 return fresh owned descriptors on
            // success. addr is initialized and valid for size bytes, and len
            // bounds the kernel write. Both descriptors are close-on-exec.
            let mut stream = unsafe {
                let fd = libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
                if fd < 0 {
                    return Err(Error::last_os_error().into());
                }
                let listener = OwnedFd::from_raw_fd(fd);
                if libc::bind(listener.as_raw_fd(), std::ptr::from_ref(&addr).cast(), size) < 0
                    || libc::listen(listener.as_raw_fd(), 1) < 0
                {
                    return Err(Error::last_os_error().into());
                }
                let peer = libc::accept4(
                    listener.as_raw_fd(),
                    std::ptr::from_mut(&mut addr).cast(),
                    &mut len,
                    libc::SOCK_CLOEXEC,
                );
                if peer < 0 {
                    return Err(Error::last_os_error().into());
                }
                File::from_raw_fd(peer)
            };
            ensure!(
                len == size
                    && addr.svm_family as i32 == libc::AF_VSOCK
                    && addr.svm_cid == libc::VMADDR_CID_HOST,
                "unexpected vsock peer"
            );
            self.serve(&mut stream)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::{
        seed::{encode_seed_disk_image, DARWIN_VM_MAX_SEED_PAYLOAD_BYTES},
        vsock_protocol::{
            GuestCgroupLimits, VsockSessionTracker, DARWIN_VM_VSOCK_DEFAULT_PORT,
            DARWIN_VM_VSOCK_MAX_FRAME_BYTES,
        },
        DARWIN_VM_PROTOCOL_VERSION, DARWIN_VM_SCHEMA_VERSION,
    };
    use super::*;
    use std::io::{self, Cursor};

    fn seed() -> DarwinVmSeedPayloadV1 {
        DarwinVmSeedPayloadV1 {
            schema_version: DARWIN_VM_SCHEMA_VERSION,
            protocol_version: DARWIN_VM_PROTOCOL_VERSION,
            incarnation_id: "vm-test".into(),
            session_nonce_hex: "a".repeat(64),
            vsock_port: DARWIN_VM_VSOCK_DEFAULT_PORT,
            network_profile: DarwinVmNetworkProfile::None,
            firewall_policy: GuestFirewallPolicyV1::for_offline_none(),
            default_cgroup_limits: GuestCgroupLimits {
                cpu_quota_percent: 150,
                memory_max_bytes: 134217728,
                pids_max: 128,
                runtime_timeout_secs: 30,
            },
            credential_disk_expected: false,
        }
    }

    #[test]
    fn sha256_known_bytes() -> Result<()> {
        assert_eq!(
            sha256_reader(b"a".as_slice().chain(b"bc".as_slice()))?,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn rejects_non_linux_before_opening_seed() {
        assert_eq!(
            run_guest_agent_entrypoint(Path::new("missing"))
                .unwrap_err()
                .to_string(),
            "darwin-vm-guest is only supported inside the Linux micro-VM guest"
        );
    }

    #[cfg(unix)]
    mod paths {
        use super::*;
        use std::fs;
        use std::os::unix::fs::{symlink, PermissionsExt};

        #[test]
        fn seed_requires_safe_path_and_valid_framing() -> Result<()> {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("seed");
            let link = dir.path().join("link");
            let mut image = encode_seed_disk_image(&seed())?;
            fs::write(&path, &image)?;
            assert_eq!(read_framed_seed_disk_path(&path)?, seed());
            symlink(&path, &link)?;
            assert!(read_framed_seed_disk_path(&link).is_err());
            assert!(read_framed_seed_disk_path(dir.path()).is_err());
            assert!(read_framed_seed_disk_path(Path::new("/dev/null")).is_err());
            fs::File::options()
                .write(true)
                .open(&path)?
                .set_len(DARWIN_VM_MAX_SEED_DISK_BYTES + 1)?;
            assert!(read_framed_seed_disk_path(&path).is_err());
            image[0] ^= 1;
            fs::write(&path, image)?;
            assert!(read_framed_seed_disk_path(&path).is_err());
            Ok(())
        }

        #[cfg(target_os = "linux")]
        #[test]
        fn rejects_dynamic_firewall_before_startup() -> Result<()> {
            let mut payload = seed();
            payload.network_profile = DarwinVmNetworkProfile::AppleNat;
            payload.firewall_policy = GuestFirewallPolicyV1::for_apple_nat(&[443])?;
            let file = tempfile::NamedTempFile::new()?;
            fs::write(file.path(), encode_seed_disk_image(&payload)?)?;
            assert!(run_guest_agent_entrypoint(file.path())
                .unwrap_err()
                .to_string()
                .contains("dynamic AppleNat"));
            Ok(())
        }

        fn fixture(dir: &Path) -> Result<(PreAppliedFirewallVerifier, String)> {
            let policy = GuestFirewallPolicyV1::for_offline_none();
            let rules = policy.render_nftables_ruleset(None)?;
            let policy_path = dir.join("firewall-policy.json");
            let ruleset_path = dir.join("firewall.nft");
            fs::write(&policy_path, policy.canonical_json()?)?;
            fs::write(&ruleset_path, &rules)?;
            Ok((
                PreAppliedFirewallVerifier::new(policy, policy_path, ruleset_path, false),
                rules,
            ))
        }

        #[test]
        fn checks_exact_rules_and_policy() -> Result<()> {
            let dir = tempfile::tempdir()?;
            let (mut verifier, rules) = fixture(dir.path())?;
            verifier.apply(&rules)?;
            fs::write(&verifier.ruleset_path, format!("{rules}\n"))?;
            assert!(verifier.apply(&rules).is_err());
            fs::write(&verifier.ruleset_path, &rules)?;
            let mut changed = verifier.expected_policy.clone();
            changed.allow_loopback = false;
            for policy in [changed, GuestFirewallPolicyV1::for_apple_nat(&[443])?] {
                fs::write(&verifier.policy_path, policy.canonical_json()?)?;
                assert!(verifier.apply(&rules).is_err());
            }
            Ok(())
        }

        #[test]
        fn rejects_unsafe_firewall_files() -> Result<()> {
            for policy in [true, false] {
                let dir = tempfile::tempdir()?;
                let (mut verifier, rules) = fixture(dir.path())?;
                let path = if policy {
                    verifier.policy_path.clone()
                } else {
                    verifier.ruleset_path.clone()
                };
                fs::set_permissions(&path, fs::Permissions::from_mode(0o666))?;
                assert!(verifier.read_config(&path).is_ok());
                verifier.require_root_owned_readonly = true;
                assert!(verifier.read_config(&path).is_err());
                verifier.require_root_owned_readonly = false;
                let target = dir.path().join("target");
                fs::rename(&path, &target)?;
                symlink(&target, &path)?;
                assert!(verifier.apply(&rules).is_err());
            }
            Ok(())
        }

        #[test]
        fn caps_both_firewall_files_at_64_kib() -> Result<()> {
            let dir = tempfile::tempdir()?;
            let (mut verifier, _) = fixture(dir.path())?;
            let mut json = fs::read(&verifier.policy_path)?;
            json.resize(65536, b' ');
            let rules = "x".repeat(65536);
            fs::write(&verifier.policy_path, &json)?;
            fs::write(&verifier.ruleset_path, &rules)?;
            verifier.apply(&rules)?;
            json.push(b' ');
            fs::write(&verifier.policy_path, &json)?;
            assert!(verifier.apply(&rules).is_err());
            fs::write(&verifier.policy_path, &json[..65536])?;
            let oversized = rules + "x";
            fs::write(&verifier.ruleset_path, &oversized)?;
            assert!(verifier.apply(&oversized).is_err());
            Ok(())
        }
    }

    #[test]
    fn seed_round_trip_and_framing_rejections() -> Result<()> {
        let image = encode_seed_disk_image(&seed())?;
        assert_eq!(read_framed_seed_disk(image.as_slice())?, seed());
        for idx in [0, 11, 15, 16, 48, image.len() - 1] {
            let mut corrupt = image.clone();
            corrupt[idx] ^= 1;
            assert!(
                read_framed_seed_disk(corrupt.as_slice()).is_err(),
                "offset {idx}"
            );
        }
        for len in [0, DARWIN_VM_MAX_SEED_PAYLOAD_BYTES as u32 + 1, u32::MAX] {
            let mut corrupt = image.clone();
            corrupt[12..16].copy_from_slice(&len.to_be_bytes());
            assert!(read_framed_seed_disk(corrupt.as_slice()).is_err());
        }
        assert!(read_framed_seed_disk(&image[..image.len() - 1]).is_err());
        let mut large = image.as_slice().chain(io::repeat(0));
        assert!(read_framed_seed_disk(&mut large).is_err());
        Ok(())
    }

    #[derive(Default)]
    struct Firewall(String);
    impl GuestFirewallApplier for Firewall {
        fn apply(&mut self, ruleset: &str) -> Result<()> {
            self.0 = ruleset.into();
            Ok(())
        }
    }

    #[test]
    fn firewall_binds_gateway_and_attests_only_after_apply() -> Result<()> {
        let mut firewall = Firewall::default();
        let mut offline = seed().firewall_policy;
        let gateway = Some(Ipv4Addr::new(192, 168, 64, 1));
        assert_eq!(
            load_guest_firewall(&offline, None, &mut firewall)?,
            canonical_json_sha256(&offline)?
        );
        assert_eq!(firewall.0, offline.render_nftables_ruleset(None)?);
        assert!(!firewall.0.contains("dport"));
        assert!(load_guest_firewall(&offline, gateway, &mut firewall).is_err());
        offline.allow_loopback = false;
        assert!(load_guest_firewall(&offline, None, &mut firewall).is_err());
        let mut nat = GuestFirewallPolicyV1::for_apple_nat(&[443, 80])?;
        assert!(load_guest_firewall(&nat, None, &mut firewall).is_err());
        for ip in [
            "0.0.0.0",
            "127.0.0.1",
            "255.255.255.255",
            "224.0.0.1",
            "8.8.8.8",
            "169.254.0.1",
        ] {
            assert!(load_guest_firewall(&nat, Some(ip.parse()?), &mut firewall).is_err());
        }
        assert_eq!(
            load_guest_firewall(&nat, gateway, &mut firewall)?,
            canonical_json_sha256(&nat)?
        );
        assert_eq!(firewall.0, nat.render_nftables_ruleset(gateway)?);
        assert!(firewall
            .0
            .contains("ip daddr 192.168.64.1 udp dport 53 accept"));
        assert!(firewall.0.contains("tcp dport { 80, 443 } accept"));
        struct Failing;
        impl GuestFirewallApplier for Failing {
            fn apply(&mut self, _: &str) -> Result<()> {
                bail!("nft failed")
            }
        }
        assert!(load_guest_firewall(&nat, gateway, &mut Failing).is_err());
        nat.blocked_egress_cidrs.push("invalid\n".into());
        assert!(load_guest_firewall(&nat, gateway, &mut firewall).is_err());
        Ok(())
    }

    fn request() -> GuestExecRequest {
        GuestExecRequest {
            request_id: "x".into(),
            argv: vec!["/usr/bin/mars".into(), "--help".into()],
            working_dir: "/workspace".into(),
            env: [("LANG".into(), "C".into())].into(),
            limits: seed().default_cgroup_limits,
            network_profile: DarwinVmNetworkProfile::None,
            credential_handle_ref: None,
        }
    }

    #[test]
    fn scope_rejects_env_dash_before_assignments() {
        let mut req = request();
        req.env.clear();
        req.argv = vec!["-".into(), "LD_PRELOAD=x".into(), "/bin/sh".into()];
        assert!(systemd_run_args(&req).is_err());
    }

    #[test]
    fn scope_properties_and_limits() -> Result<()> {
        let mut req = request();
        let args = systemd_run_args(&req)?;
        assert_eq!(&args[..2], ["--user", "--scope"]);
        for property in [
            "MemoryMax=134217728",
            "CPUQuota=150%",
            "TasksMax=128",
            "RuntimeMaxSec=30s",
        ] {
            assert!(args.contains(&format!("--property={property}")));
        }
        assert!(args.ends_with(&["LANG=C".into(), "/usr/bin/mars".into(), "--help".into()]));
        let valid = req.limits.clone();
        for limits in [
            GuestCgroupLimits {
                pids_max: 1,
                ..valid
            },
            GuestCgroupLimits {
                memory_max_bytes: u64::MAX,
                ..valid
            },
            GuestCgroupLimits {
                cpu_quota_percent: 0,
                ..valid
            },
            GuestCgroupLimits {
                runtime_timeout_secs: 86401,
                ..valid
            },
        ] {
            req.limits = limits;
            assert!(systemd_run_args(&req).is_err());
        }
        Ok(())
    }

    #[derive(Default)]
    struct Mock {
        calls: usize,
        undelegated: bool,
        output_byte: Option<u8>,
    }
    impl GuestCommandExecutor for Mock {
        fn cgroup_v2_delegated(&self) -> bool {
            !self.undelegated
        }
        fn execute(&mut self, req: &GuestExecRequest) -> Result<GuestCommandOutput> {
            assert_eq!(req, &request());
            self.calls += 1;
            if let Some(byte) = self.output_byte {
                return Ok(GuestCommandOutput {
                    stdout: vec![byte; DARWIN_VM_VSOCK_MAX_OUTPUT_BYTES],
                    stderr: vec![byte; DARWIN_VM_VSOCK_MAX_OUTPUT_BYTES],
                    ..Default::default()
                });
            }
            Ok(GuestCommandOutput {
                exit_code: 7,
                timed_out: false,
                stdout: vec![b'x'; DARWIN_VM_VSOCK_MAX_OUTPUT_BYTES + 10],
                stderr: vec![0xff; DARWIN_VM_VSOCK_MAX_OUTPUT_BYTES + 10],
            })
        }
    }

    #[derive(Default)]
    struct Duplex {
        input: Cursor<Vec<u8>>,
        output: Vec<u8>,
    }
    impl Read for Duplex {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.input.read(buf)
        }
    }
    impl Write for Duplex {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.output.write(buf)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn server() -> Result<GuestAgentServer<Mock>> {
        GuestAgentServer::new(
            seed(),
            "b".repeat(64),
            None,
            &mut Firewall::default(),
            Mock::default(),
        )
    }

    fn hello() -> Command {
        Command::Hello {
            incarnation_id: seed().incarnation_id,
            expected_guest_protocol_version: DARWIN_VM_PROTOCOL_VERSION,
        }
    }

    fn send(server: &mut GuestAgentServer<Mock>, seq: u64, command: Command) -> Result<Reply> {
        let mut io = Duplex::default();
        write_vsock_frame(
            io.input.get_mut(),
            &VsockEnvelope {
                protocol_version: DARWIN_VM_PROTOCOL_VERSION,
                session_nonce_hex: seed().session_nonce_hex,
                seq,
                payload: command,
            },
        )?;
        server.serve_one(&mut io)?;
        assert!(io.output.len() < DARWIN_VM_VSOCK_MAX_FRAME_BYTES);
        Ok(read_vsock_frame(&mut io.output.as_slice())?.payload)
    }

    #[test]
    fn escaped_output_fits_frame_and_keeps_session_ready() -> Result<()> {
        let mut guest = server()?;
        send(&mut guest, 1, hello())?;
        for (seq, byte, width) in [(2, b'\0', 6), (3, b'\n', 2)] {
            guest.executor.output_byte = Some(byte);
            let Reply::ExecCompleted {
                stdout_utf8,
                stderr_utf8,
                ..
            } = send(&mut guest, seq, Command::Exec { request: request() })?
            else {
                bail!("missing ExecCompleted");
            };
            let expected = (DARWIN_VM_VSOCK_MAX_ENCODED_OUTPUT_BYTES - 2) / width;
            for stream in [stdout_utf8, stderr_utf8] {
                assert_eq!(stream.len(), expected);
                assert!(stream.bytes().all(|b| b == byte));
            }
            assert!(!guest.is_poisoned());
        }
        assert!(matches!(
            send(&mut guest, 4, Command::Health)?,
            Reply::HealthStatus { .. }
        ));
        Ok(())
    }

    #[test]
    fn tracker_round_trip_and_clean_shutdown() -> Result<()> {
        let seed = seed();
        let mut host = VsockSessionTracker::new(
            seed.incarnation_id,
            seed.session_nonce_hex,
            seed.network_profile,
            "b".repeat(64),
            seed.firewall_policy.canonical_sha256()?,
        )?;
        let mut guest = server()?;
        let mut io = Duplex::default();
        let nonce = "c".repeat(64);
        for command in [
            hello(),
            Command::Health,
            Command::Exec { request: request() },
            Command::Freeze {
                freeze_nonce_hex: nonce.clone(),
                max_freeze_secs: 30,
            },
            Command::Thaw {
                freeze_nonce_hex: nonce.clone(),
            },
            Command::Cancel {
                request_id: "x".into(),
                reason: "late".into(),
            },
            Command::Shutdown {
                graceful_timeout_secs: 5,
                reason: "done".into(),
            },
        ] {
            let shutdown = matches!(command, Command::Shutdown { .. });
            write_vsock_frame(io.input.get_mut(), &host.prepare_host_command(command)?)?;
            if shutdown {
                guest.serve(&mut io)?;
            } else {
                guest.serve_one(&mut io)?;
            }
            let reply = host.accept_guest_message(read_vsock_frame(&mut io.output.as_slice())?)?;
            io.output.clear();
            match (host.last_guest_seq(), reply) {
                (1, Reply::HelloAck { .. }) => assert!(host.is_handshaked()),
                (
                    2,
                    Reply::HealthStatus {
                        firewall_active: true,
                        ..
                    },
                ) => (),
                (
                    3,
                    Reply::ExecCompleted {
                        stdout_utf8,
                        stderr_utf8,
                        exit_code: 7,
                        ..
                    },
                ) => {
                    assert_eq!(stdout_utf8.len(), DARWIN_VM_VSOCK_MAX_OUTPUT_BYTES);
                    assert_eq!(stderr_utf8.len(), DARWIN_VM_VSOCK_MAX_OUTPUT_BYTES / 3 * 3);
                }
                (
                    4,
                    Reply::Frozen {
                        freeze_nonce_hex, ..
                    },
                )
                | (5, Reply::Thawed { freeze_nonce_hex }) => assert_eq!(freeze_nonce_hex, nonce),
                (
                    6,
                    Reply::Cancelled {
                        terminated_cleanly: false,
                        ..
                    },
                )
                | (7, Reply::ShutdownAck { draining_units: 0 }) => (),
                other => panic!("unexpected reply {other:?}"),
            }
        }
        assert_eq!(guest.executor.calls, 1);
        assert!(!guest.is_poisoned());
        assert!(guest.serve_one(&mut io).is_err());
        Ok(())
    }

    #[test]
    fn handshake_and_transport_violations_poison_permanently() -> Result<()> {
        for (seq, payload, nonce) in [
            (1, hello(), "d".repeat(64)),
            (2, hello(), seed().session_nonce_hex),
            (
                1,
                Command::Hello {
                    incarnation_id: "wrong".into(),
                    expected_guest_protocol_version: 1,
                },
                seed().session_nonce_hex,
            ),
            (
                1,
                Command::Hello {
                    incarnation_id: seed().incarnation_id,
                    expected_guest_protocol_version: 2,
                },
                seed().session_nonce_hex,
            ),
            (
                1,
                Command::Exec { request: request() },
                seed().session_nonce_hex,
            ),
            (
                1,
                Command::Freeze {
                    freeze_nonce_hex: "c".repeat(64),
                    max_freeze_secs: 5,
                },
                seed().session_nonce_hex,
            ),
            (
                1,
                Command::Thaw {
                    freeze_nonce_hex: "c".repeat(64),
                },
                seed().session_nonce_hex,
            ),
            (
                1,
                Command::Cancel {
                    request_id: "x".into(),
                    reason: "stop".into(),
                },
                seed().session_nonce_hex,
            ),
        ] {
            let mut guest = server()?;
            let mut io = Duplex::default();
            write_vsock_frame(
                io.input.get_mut(),
                &VsockEnvelope {
                    seq,
                    payload,
                    session_nonce_hex: nonce,
                    protocol_version: DARWIN_VM_PROTOCOL_VERSION,
                },
            )?;
            assert!(guest.serve_one(&mut io).is_err());
            assert!(io.output.is_empty());
            assert!(guest.is_poisoned());
            assert!(send(&mut guest, 1, hello()).is_err());
            assert_eq!(guest.executor.calls, 0);
        }
        let mut guest = server()?;
        assert!(guest.serve(&mut Duplex::default()).is_err());
        assert!(guest.is_poisoned());
        Ok(())
    }

    #[test]
    fn exec_rejects_each_seed_ceiling_violation() -> Result<()> {
        let ceiling = seed().default_cgroup_limits;
        for limits in [
            GuestCgroupLimits {
                memory_max_bytes: ceiling.memory_max_bytes + 1,
                ..ceiling
            },
            GuestCgroupLimits {
                pids_max: ceiling.pids_max + 1,
                ..ceiling
            },
            GuestCgroupLimits {
                cpu_quota_percent: ceiling.cpu_quota_percent + 1,
                ..ceiling
            },
            GuestCgroupLimits {
                runtime_timeout_secs: ceiling.runtime_timeout_secs + 1,
                ..ceiling
            },
        ] {
            let mut guest = server()?;
            send(&mut guest, 1, hello())?;
            let request = GuestExecRequest {
                limits,
                ..request()
            };
            request.validate()?;
            let error = send(&mut guest, 2, Command::Exec { request }).unwrap_err();
            assert_eq!(error.to_string(), "exec exceeds seeded cgroup limits");
            assert!(guest.is_poisoned());
            assert_eq!(guest.executor.calls, 0);
        }
        Ok(())
    }

    #[test]
    fn ready_session_rejects_replay_drift_and_invalid_thaw() -> Result<()> {
        let mut network = request();
        network.network_profile = DarwinVmNetworkProfile::AppleNat;
        for (seq, command) in [
            (1, Command::Health),
            (3, Command::Health),
            (2, hello()),
            (2, Command::Exec { request: network }),
        ] {
            let mut guest = server()?;
            send(&mut guest, 1, hello())?;
            assert!(send(&mut guest, seq, command).is_err());
            assert!(guest.is_poisoned());
            assert_eq!(guest.executor.calls, 0);
        }
        for command in [
            Command::Thaw {
                freeze_nonce_hex: "d".repeat(64),
            },
            Command::Exec { request: request() },
        ] {
            let mut guest = server()?;
            send(&mut guest, 1, hello())?;
            send(
                &mut guest,
                2,
                Command::Freeze {
                    freeze_nonce_hex: "c".repeat(64),
                    max_freeze_secs: 30,
                },
            )?;
            assert!(send(&mut guest, 3, command).is_err());
            assert!(guest.is_poisoned());
            assert_eq!(guest.executor.calls, 0);
        }
        let mut guest = server()?;
        guest.executor.undelegated = true;
        assert!(matches!(
            send(&mut guest, 1, hello())?,
            Reply::HelloAck {
                cgroup_v2_delegated: false,
                ..
            }
        ));
        assert!(guest.is_poisoned());
        Ok(())
    }

    #[test]
    fn bounded_capture_drains_pipe() -> Result<()> {
        let mut pipe = io::repeat(1).take(2 * DARWIN_VM_VSOCK_MAX_OUTPUT_BYTES as u64);
        assert_eq!(capture(&mut pipe)?.len(), DARWIN_VM_VSOCK_MAX_OUTPUT_BYTES);
        assert_eq!(pipe.limit(), 0);
        Ok(())
    }
}
