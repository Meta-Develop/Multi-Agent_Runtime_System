//! Host ownership of one ephemeral VM, from seed creation through verified teardown.
//! The transport and helper must enforce bounded I/O and process waits. A synchronous
//! call cannot be interrupted here, so transitions also check elapsed time on return.

use super::{
    lifecycle::DarwinVmLifecycleEvent,
    seed::{
        verify_ephemeral_seed_destruction, verify_ephemeral_seed_destruction_after_helper_loss,
        MaterializedSeedDisk,
    },
    session::{
        DarwinVmFreezePolicy, DarwinVmSessionMachine, DarwinVmSessionState as State,
        DarwinVmTeardownClass as Class, DarwinVmTeardownReceipt,
    },
    vsock_client::{
        ExpectedGuestHello, GuestHelloAck, VsockClient, VsockExecCompleted, VsockExecRequest,
        VsockHealthStatus,
    },
};
use anyhow::{ensure, Context, Result};
use std::{
    fs,
    io::{ErrorKind, Read, Write},
    path::{Path, PathBuf},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

pub struct HelperStopOutcome {
    pub stopped_event: Option<DarwinVmLifecycleEvent>,
    pub exit_code: i32,
    pub helper_reaped: bool,
}

/// Operations must target the same pinned helper throughout the session.
/// Pause and resume return only after the hypervisor confirms the transition.
pub trait DarwinVmHypervisorControl {
    fn pause_vm(&mut self) -> Result<()>;
    fn resume_vm(&mut self) -> Result<()>;
    /// For NormalExit, wait for or gently nudge graceful shutdown. Never send
    /// SIGTERM to a guest already shutting down cleanly. For every other class,
    /// actively terminate the live helper. Report a missed signal as an error
    /// so the runner can distinguish an independent cancellation.
    fn request_stop(&mut self, class: Class) -> Result<()>;
    fn wait_stopped(&mut self) -> Result<HelperStopOutcome>;
    fn destroy_ephemeral_seed(&mut self, seed_path: &Path) -> Result<()> {
        match fs::remove_file(seed_path) {
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            result => Ok(result?),
        }
    }
}

pub struct EphemeralSessionConfig {
    pub incarnation_id: String,
    pub expected_guest_mars_sha256: String,
    pub expected_firewall_policy_sha256: String,
    pub freeze_policy: DarwinVmFreezePolicy,
    pub seed_record: MaterializedSeedDisk,
    pub seed_path: PathBuf,
    pub ephemeral_shred_root: PathBuf,
    pub helper_pid: u32,
}

impl EphemeralSessionConfig {
    fn unlink_verified_seed(&self) {
        if self.check_seed(true).is_ok() {
            let _ = fs::remove_file(&self.seed_path);
        }
    }

    // Validate before unlink as well as before hello. Never delete a replacement
    // file or follow a redirected shred root, even during failed establishment.
    fn check_seed(&self, allow_absent: bool) -> Result<()> {
        let root = &self.ephemeral_shred_root;
        let pin = &self.seed_record.attachment;
        ensure!(
            root.parent().is_some()
                && self.seed_path.parent() == Some(root)
                && self.seed_path.to_str() == Some(&pin.path),
            "seed path does not match pinned attachment and shred root"
        );
        match fs::symlink_metadata(&self.seed_path) {
            Err(e) if allow_absent && e.kind() == ErrorKind::NotFound => return Ok(()),
            result => {
                let meta = result?;
                ensure!(
                    fs::symlink_metadata(root)?.is_dir()
                        && meta.is_file()
                        && meta.len() == pin.expected_size_bytes,
                    "invalid seed file or shred root"
                );
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    ensure!(
                        fs::canonicalize(root)? == *root
                            && meta.dev() == pin.expected_dev
                            && meta.ino() == pin.expected_ino
                            && meta.nlink() == 1,
                        "seed identity changed"
                    );
                }
            }
        }
        Ok(())
    }
}

#[cfg(unix)]
struct LaunchGuard<'a>(&'a EphemeralSessionConfig);

#[cfg(unix)]
impl Drop for LaunchGuard<'_> {
    fn drop(&mut self) {
        self.0.unlink_verified_seed();
    }
}

// Arm cleanup before any fallible boot or attestation work. Track each resource
// separately so proof errors never cause signals to an already reaped PID.
struct Resources<H: DarwinVmHypervisorControl> {
    config: EphemeralSessionConfig,
    helper: H,
    reaped: bool,
    destroyed: bool,
}

impl<H: DarwinVmHypervisorControl> Resources<H> {
    fn destroy(&mut self) -> Result<()> {
        self.config.check_seed(true)?;
        self.helper.destroy_ephemeral_seed(&self.config.seed_path)
    }
}

impl<H: DarwinVmHypervisorControl> Drop for Resources<H> {
    fn drop(&mut self) {
        if !self.reaped {
            let _ = self.helper.request_stop(Class::HelperLost);
            let _ = self.helper.wait_stopped();
        }
        if !self.destroyed {
            let _ = self.destroy();
            self.config.unlink_verified_seed();
        }
    }
}

pub struct DarwinVmEphemeralSession<S: Read + Write, H: DarwinVmHypervisorControl> {
    client: VsockClient<S>,
    resources: Resources<H>,
    machine: DarwinVmSessionMachine,
    ack: GuestHelloAck,
    // Align whole-second machine deadlines to the start of each freeze.
    freeze_offset_ms: u64,
    frozen_since: Option<Instant>,
}

impl<S: Read + Write, H: DarwinVmHypervisorControl> DarwinVmEphemeralSession<S, H> {
    /// Materialize the seed and start an authorized helper. The launcher must
    /// return ownership immediately after spawn or clean up any partial spawn.
    #[cfg(unix)]
    pub fn start(
        root: &Path,
        filename: &str,
        seed: &super::seed::DarwinVmSeedPayloadV1,
        expected_guest_mars_sha256: String,
        freeze_policy: DarwinVmFreezePolicy,
        launch: impl FnOnce(&MaterializedSeedDisk) -> Result<(H, u32)>,
        connect: impl FnOnce(
            &mut H,
            super::vsock_protocol::VsockSessionTracker,
        ) -> Result<VsockClient<S>>,
    ) -> Result<Self> {
        freeze_policy.validate()?;
        let tracker = super::vsock_protocol::VsockSessionTracker::new(
            seed.incarnation_id.clone(),
            seed.session_nonce_hex.clone(),
            seed.network_profile,
            expected_guest_mars_sha256.clone(),
            seed.firewall_policy.canonical_sha256()?,
        )?;
        let record = super::seed::materialize_ephemeral_seed_file(root, filename, seed)?;
        let seed_path = PathBuf::from(&record.attachment.path);
        let mut config = EphemeralSessionConfig {
            incarnation_id: seed.incarnation_id.clone(),
            expected_guest_mars_sha256,
            expected_firewall_policy_sha256: record.firewall_policy_sha256.clone(),
            freeze_policy,
            ephemeral_shred_root: seed_path.parent().context("missing shred root")?.into(),
            seed_path,
            seed_record: record,
            helper_pid: 0,
        };
        let guard = LaunchGuard(&config);
        let (helper, pid) = launch(&config.seed_record)?;
        // Transfer cleanup to Resources before connecting.
        std::mem::forget(guard);
        config.helper_pid = pid;
        let mut resources = Resources {
            config,
            helper,
            reaped: false,
            destroyed: false,
        };
        let client = connect(&mut resources.helper, tracker)?;
        Self::attest(resources, client)
    }

    pub fn establish(
        config: EphemeralSessionConfig,
        client: VsockClient<S>,
        hypervisor: H,
    ) -> Result<Self> {
        Self::attest(
            Resources {
                config,
                helper: hypervisor,
                reaped: false,
                destroyed: false,
            },
            client,
        )
    }

    fn attest(resources: Resources<H>, mut client: VsockClient<S>) -> Result<Self> {
        let config = &resources.config;
        config.check_seed(false)?;
        ensure!(
            config.helper_pid > 0 && config.seed_record.attachment.read_only,
            "invalid helper or writable seed"
        );
        ensure!(
            config.seed_record.firewall_policy_sha256 == config.expected_firewall_policy_sha256,
            "seed firewall policy mismatch"
        );
        let mut machine = DarwinVmSessionMachine::new(
            config.incarnation_id.clone(),
            config.expected_firewall_policy_sha256.clone(),
            config
                .ephemeral_shred_root
                .to_str()
                .context("non-UTF8 shred root")?
                .into(),
            config.freeze_policy,
        )?;
        machine.mark_booting()?;
        let ack = client.hello(&ExpectedGuestHello {
            incarnation_id: config.incarnation_id.clone(),
        })?;
        ensure!(
            ack.incarnation_id == config.incarnation_id
                && ack.guest_mars_sha256 == config.expected_guest_mars_sha256
                && ack.firewall_policy_sha256 == config.expected_firewall_policy_sha256
                && ack.cgroup_v2_delegated,
            "guest attestation failed"
        );
        machine.mark_running()?;
        Ok(Self {
            client,
            resources,
            machine,
            ack,
            freeze_offset_ms: 0,
            frozen_since: None,
        })
    }

    pub fn guest_hello(&self) -> &GuestHelloAck {
        &self.ack
    }

    fn require_running(&self) -> Result<()> {
        ensure!(self.machine.state() == &State::Running, "VM is not running");
        Ok(())
    }

    pub fn health(&mut self) -> Result<VsockHealthStatus> {
        self.require_running()?;
        self.client.health()
    }

    pub fn exec(&mut self, request: VsockExecRequest) -> Result<VsockExecCompleted> {
        self.require_running()?;
        self.client.exec(request)
    }

    fn transition(&mut self, operation: impl FnOnce(&mut Self) -> Result<()>) -> Result<()> {
        let result = operation(self);
        if result.is_err() && !matches!(self.machine.state(), State::TearingDown { .. }) {
            self.machine.begin_teardown(Class::FreezeAbandoned)?;
        }
        result
    }

    pub fn freeze(&mut self, freeze_nonce_hex: String, now_ms: u64) -> Result<()> {
        self.require_running()?;
        self.transition(|session| {
            let start = Instant::now();
            session.freeze_offset_ms = now_ms % 1000;
            let now = now_ms / 1000;
            session
                .machine
                .request_freeze(freeze_nonce_hex.clone(), now)?;
            let ack = session.client.freeze(
                &freeze_nonce_hex,
                session
                    .resources
                    .config
                    .freeze_policy
                    .max_freeze_duration_secs,
            )?;
            ensure!(
                !session
                    .machine
                    .enforce_freeze_deadline(now + start.elapsed().as_secs())?,
                "freeze acknowledgement expired"
            );
            session.resources.helper.pause_vm()?;
            session.machine.confirm_frozen(
                &ack.freeze_nonce_hex,
                ack.state_digest_hex,
                now + start.elapsed().as_secs(),
            )?;
            session.frozen_since = Some(Instant::now());
            Ok(())
        })
    }

    fn effective_freeze_now_ms(&self, caller_now_ms: Option<u64>) -> u64 {
        let caller = caller_now_ms.unwrap_or_default();
        let State::Frozen {
            frozen_at_unix_secs,
            ..
        } = self.machine.state()
        else {
            return caller;
        };
        let Some(since) = self.frozen_since else {
            return u64::MAX; // Fail closed if the freeze clock is missing.
        };
        let frozen_at_ms = frozen_at_unix_secs
            .saturating_mul(1000)
            .saturating_add(self.freeze_offset_ms);
        let elapsed_ms = since.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
        frozen_at_ms.saturating_add(elapsed_ms).max(caller)
    }

    pub fn thaw(&mut self, freeze_nonce_hex: &str, now_ms: u64) -> Result<()> {
        ensure!(
            matches!(self.machine.state(), State::Frozen { .. }),
            "VM is not frozen"
        );
        self.transition(|session| {
            let start = Instant::now();
            let now_ms = session.effective_freeze_now_ms(Some(now_ms));
            let now = now_ms.saturating_sub(session.freeze_offset_ms) / 1000;
            session.machine.request_thaw(freeze_nonce_hex, now)?;
            session.resources.helper.resume_vm()?;
            ensure!(
                !session
                    .machine
                    .enforce_freeze_deadline(now + start.elapsed().as_secs())?,
                "resume expired"
            );
            let ack = session.client.thaw(freeze_nonce_hex)?;
            session
                .machine
                .confirm_thawed(&ack.freeze_nonce_hex, now + start.elapsed().as_secs())?;
            session.frozen_since = None;
            Ok(())
        })
    }

    pub fn check_freeze_deadline(&mut self, now_ms: u64) -> Option<Class> {
        let now_ms = self.effective_freeze_now_ms(Some(now_ms));
        if self
            .machine
            .enforce_freeze_deadline(now_ms.saturating_sub(self.freeze_offset_ms) / 1000)
            .unwrap_or(true)
        {
            return Some(Class::FreezeAbandoned);
        }
        match self.machine.state() {
            State::TearingDown { class } => Some(*class),
            _ => None,
        }
    }

    pub fn teardown(self, requested_class: Class) -> Result<DarwinVmTeardownReceipt> {
        self.teardown_at(requested_class, 0)
    }

    /// Use the same clock as freeze. A stale timestamp cannot extend a freeze
    /// beyond its monotonic deadline.
    pub fn teardown_at(
        mut self,
        requested_class: Class,
        now_ms: u64,
    ) -> Result<DarwinVmTeardownReceipt> {
        if matches!(self.machine.state(), State::Frozen { .. }) {
            let now_ms = self.effective_freeze_now_ms(Some(now_ms));
            let now = now_ms.saturating_sub(self.freeze_offset_ms) / 1000;
            self.machine.enforce_freeze_deadline(now)?;
        }
        let mut shutdown_failed = false;
        let class = match self.machine.state() {
            State::TearingDown { class } => *class,
            state if requested_class == Class::NormalExit && state != &State::Running => {
                Class::FreezeAbandoned
            }
            _ if requested_class == Class::NormalExit && self.client.shutdown().is_err() => {
                shutdown_failed = true;
                Class::GuestCrash
            }
            _ => requested_class,
        };
        let resources = &mut self.resources;
        let stop = resources.helper.request_stop(class);
        let outcome = match resources.helper.wait_stopped() {
            Ok(outcome) if outcome.helper_reaped => outcome,
            result => {
                stop?;
                result?;
                anyhow::bail!("helper was not reaped");
            }
        };
        resources.reaped = true;
        let event = outcome.stopped_event.as_ref();
        let observed = Class::classify_helper_outcome(event, outcome.exit_code)?;
        // Independent helper deadlines can race even a successful shutdown.
        let abandoned = matches!(
            self.machine.state(),
            State::TearingDown {
                class: Class::FreezeAbandoned
            }
        );
        if !matches!(self.machine.state(), State::TearingDown { .. }) {
            let requested = match observed {
                Class::RuntimeTimeout | Class::FreezeAbandoned => observed,
                Class::HelperLost | Class::GuestCrash if shutdown_failed => observed,
                _ => class,
            };
            self.machine.begin_teardown(requested)?;
        }
        // A live helper reports SIGTERM as cancellation. A later runtime
        // timeout also cannot supersede an already committed abandonment.
        // Keep the original event for the proof and receipt.
        let normalized;
        let signalled = matches!(class, Class::GuestCrash | Class::HelperLost)
            && stop.is_ok()
            && observed == Class::OperatorCancellation;
        let machine_event = if signalled || (abandoned && observed == Class::RuntimeTimeout) {
            normalized = DarwinVmLifecycleEvent {
                teardown_class: Some(class.as_str().into()),
                ..event.context("missing helper stop event")?.clone()
            };
            Some(&normalized)
        } else {
            event
        };
        self.machine
            .record_vm_stopped(machine_event, outcome.exit_code)?;
        self.machine
            .record_helper_reaped(resources.config.helper_pid)?;
        resources.destroy()?;
        let config = &resources.config;
        let paths = std::slice::from_ref(&config.seed_record.attachment.path);
        let proof = match event {
            Some(event) => verify_ephemeral_seed_destruction(
                &config.incarnation_id,
                &config.ephemeral_shred_root,
                paths,
                event,
            )?,
            None => verify_ephemeral_seed_destruction_after_helper_loss(
                &config.incarnation_id,
                &config.ephemeral_shred_root,
                paths,
            )?,
        };
        resources.destroyed = true;
        self.machine.record_seed_destroyed(proof)?;
        let receipt = self
            .machine
            .seal_teardown_receipt(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())?;
        Ok(DarwinVmTeardownReceipt {
            teardown_class: if abandoned {
                Class::FreezeAbandoned
            } else {
                receipt.teardown_class
            },
            observed_helper_class: observed,
            ..receipt
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::darwin_vm::{
        guest_agent::{
            GuestAgentServer, GuestCommandExecutor, GuestCommandOutput, GuestFirewallApplier,
        },
        lifecycle::DarwinVmNetworkProfile,
        seed::{DarwinVmSeedPayloadV1, GuestFirewallPolicyV1},
        vsock_protocol::{GuestCgroupLimits, VsockSessionTracker, DARWIN_VM_VSOCK_DEFAULT_PORT},
        DARWIN_VM_PROTOCOL_VERSION, DARWIN_VM_SCHEMA_VERSION,
    };
    use std::{
        cell::RefCell,
        io::{self, Cursor},
        rc::Rc,
    };

    fn request(id: &str) -> VsockExecRequest {
        VsockExecRequest {
            request_id: id.into(),
            argv: vec!["/bin/true".into()],
            working_dir: "/workspace".into(),
            env: Default::default(),
            limits: GuestCgroupLimits {
                cpu_quota_percent: 100,
                memory_max_bytes: 134217728,
                pids_max: 128,
                runtime_timeout_secs: 30,
            },
            network_profile: DarwinVmNetworkProfile::None,
            credential_handle_ref: None,
        }
    }

    fn seed() -> DarwinVmSeedPayloadV1 {
        DarwinVmSeedPayloadV1 {
            schema_version: DARWIN_VM_SCHEMA_VERSION,
            protocol_version: DARWIN_VM_PROTOCOL_VERSION,
            incarnation_id: "vm-test".into(),
            session_nonce_hex: "a".repeat(64),
            vsock_port: DARWIN_VM_VSOCK_DEFAULT_PORT,
            network_profile: DarwinVmNetworkProfile::None,
            firewall_policy: GuestFirewallPolicyV1::for_offline_none(),
            default_cgroup_limits: request("job").limits,
            credential_disk_expected: false,
        }
    }

    struct Guest(bool);
    impl GuestFirewallApplier for Guest {
        fn apply(&mut self, _: &str) -> Result<()> {
            Ok(())
        }
    }
    impl GuestCommandExecutor for Guest {
        fn cgroup_v2_delegated(&self) -> bool {
            self.0
        }
        fn execute(&mut self, req: &VsockExecRequest) -> Result<GuestCommandOutput> {
            Ok(GuestCommandOutput {
                stdout: req.request_id.as_bytes().to_vec(),
                ..Default::default()
            })
        }
    }

    // A flush hands one complete request to the real guest dispatcher. Its
    // response is appended behind the consumed request in the same buffer.
    struct Duplex {
        server: GuestAgentServer<Guest>,
        buffer: Cursor<Vec<u8>>,
    }
    impl Write for Duplex {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.buffer.write(bytes)
        }
        fn flush(&mut self) -> io::Result<()> {
            let end = self.buffer.position();
            self.buffer.set_position(0);
            self.server
                .serve_one(&mut self.buffer)
                .map_err(io::Error::other)?;
            self.buffer.set_position(end);
            Ok(())
        }
    }
    impl Read for Duplex {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = self.buffer.read(buf)?;
            if self.buffer.position() == self.buffer.get_ref().len() as u64 {
                self.buffer = Cursor::default();
            }
            Ok(n)
        }
    }

    #[derive(Debug, PartialEq)]
    enum Action {
        Pause,
        Resume,
        Stop(Class),
        Wait,
    }
    type Log = Rc<RefCell<Vec<Action>>>;
    struct Helper {
        log: Log,
        observed: Option<Class>,
        reaped: bool,
        fail_pause: bool,
        fail_stop: bool,
        destroy: fn(&Path) -> Result<()>,
        shredded: usize,
    }
    impl Helper {
        fn new(log: &Log, observed: Option<Class>) -> Self {
            Self {
                log: log.clone(),
                observed,
                reaped: true,
                fail_pause: false,
                fail_stop: false,
                destroy: |path| Ok(fs::remove_file(path)?),
                shredded: 1,
            }
        }
    }
    impl DarwinVmHypervisorControl for Helper {
        fn pause_vm(&mut self) -> Result<()> {
            self.log.borrow_mut().push(Action::Pause);
            ensure!(!self.fail_pause, "pause failed");
            Ok(())
        }
        fn resume_vm(&mut self) -> Result<()> {
            self.log.borrow_mut().push(Action::Resume);
            Ok(())
        }
        fn request_stop(&mut self, class: Class) -> Result<()> {
            self.log.borrow_mut().push(Action::Stop(class));
            ensure!(!self.fail_stop, "stop failed");
            Ok(())
        }
        fn destroy_ephemeral_seed(&mut self, path: &Path) -> Result<()> {
            (self.destroy)(path)
        }
        fn wait_stopped(&mut self) -> Result<HelperStopOutcome> {
            self.log.borrow_mut().push(Action::Wait);
            Ok(HelperStopOutcome {
                helper_reaped: self.reaped,
                exit_code: if self.observed.is_none() { 137 } else { 0 },
                stopped_event: self.observed.map(|class| DarwinVmLifecycleEvent {
                    schema_version: DARWIN_VM_SCHEMA_VERSION,
                    event: "stopped".into(),
                    architecture: "arm64".into(),
                    network_profile: "none".into(),
                    reason: (class == Class::RuntimeTimeout).then(|| "max_runtime_exceeded".into()),
                    shredded_files: Some(self.shredded),
                    teardown_class: (class != Class::RuntimeTimeout).then(|| class.as_str().into()),
                }),
            })
        }
    }

    #[cfg(unix)]
    fn materialize(dir: &Path, payload: &DarwinVmSeedPayloadV1) -> Result<MaterializedSeedDisk> {
        crate::darwin_vm::seed::materialize_ephemeral_seed_file(dir, "seed.img", payload)
    }

    #[cfg(not(unix))]
    fn materialize(dir: &Path, payload: &DarwinVmSeedPayloadV1) -> Result<MaterializedSeedDisk> {
        use crate::darwin_vm::{lifecycle::BlockAttachmentInput, seed::encode_seed_disk_image};
        // The proof API expects slash-rooted paths. The fixture lives on the
        // current drive so the same path resolves in both the host and proof.
        let file = dir.join("seed.img");
        let image = encode_seed_disk_image(payload)?;
        fs::write(&file, &image)?;
        let path = file
            .to_str()
            .unwrap()
            .split_once(':')
            .unwrap()
            .1
            .replace('\\', "/");
        assert_eq!(fs::canonicalize(&path)?, fs::canonicalize(file)?);
        Ok(MaterializedSeedDisk {
            attachment: BlockAttachmentInput {
                path,
                read_only: true,
                expected_size_bytes: image.len() as u64,
                expected_dev: 0,
                expected_ino: 0,
            },
            payload_sha256: payload.canonical_sha256()?,
            image_sha256: crate::artifacts::state_auth::sha256_hex(&image),
            firewall_policy_sha256: payload.firewall_policy.canonical_sha256()?,
        })
    }

    type Session = DarwinVmEphemeralSession<Duplex, Helper>;
    fn establish(dir: &Path, helper: Helper, delegated: bool, digest: &str) -> Result<Session> {
        establish_with(dir, helper, delegated, digest, |_| {})
    }

    fn establish_with(
        dir: &Path,
        helper: Helper,
        delegated: bool,
        digest: &str,
        configure: impl FnOnce(&mut EphemeralSessionConfig),
    ) -> Result<Session> {
        let payload = seed();
        let record = materialize(dir, &payload)?;
        let path = PathBuf::from(&record.attachment.path);
        let mut config = EphemeralSessionConfig {
            incarnation_id: payload.incarnation_id.clone(),
            expected_guest_mars_sha256: digest.into(),
            expected_firewall_policy_sha256: record.firewall_policy_sha256.clone(),
            freeze_policy: DarwinVmFreezePolicy {
                max_freeze_duration_secs: 5,
                ..Default::default()
            },
            ephemeral_shred_root: path.parent().unwrap().into(),
            seed_path: path,
            seed_record: record,
            helper_pid: 42,
        };
        configure(&mut config);
        let tracker = VsockSessionTracker::new(
            payload.incarnation_id.clone(),
            payload.session_nonce_hex.clone(),
            payload.network_profile,
            "b".repeat(64),
            config.expected_firewall_policy_sha256.clone(),
        )?;
        let server = GuestAgentServer::new(
            payload,
            "b".repeat(64),
            None,
            &mut Guest(true),
            Guest(delegated),
        )?;
        Session::establish(
            config,
            VsockClient::from_stream(
                Duplex {
                    server,
                    buffer: Cursor::default(),
                },
                tracker,
            ),
            helper,
        )
    }

    fn directory() -> Result<tempfile::TempDir> {
        #[cfg(unix)]
        {
            Ok(tempfile::tempdir()?)
        }
        #[cfg(not(unix))]
        {
            Ok(tempfile::tempdir_in(std::env::current_dir()?)?)
        }
    }

    #[test]
    fn rejection_and_drop_force_cleanup() -> Result<()> {
        for (delegated, digest, accepted) in
            [(true, "c", false), (false, "b", false), (true, "b", true)]
        {
            let dir = directory()?;
            let log = Log::default();
            let session = establish(
                dir.path(),
                Helper::new(&log, None),
                delegated,
                &digest.repeat(64),
            );
            assert_eq!(session.is_ok(), accepted);
            drop(session);
            assert_eq!(
                *log.borrow(),
                [Action::Stop(Class::HelperLost), Action::Wait]
            );
            assert!(!dir.path().join("seed.img").try_exists()?);
        }
        Ok(())
    }

    #[test]
    fn mismatched_hello_cleans_up() -> Result<()> {
        for firewall in [false, true] {
            let dir = directory()?;
            let result = establish_with(
                dir.path(),
                Helper::new(&Log::default(), None),
                true,
                &"b".repeat(64),
                |config| {
                    if firewall {
                        // Keep the host pins consistent so the guest reply is checked.
                        config.expected_firewall_policy_sha256 = "c".repeat(64);
                        config.seed_record.firewall_policy_sha256 = "c".repeat(64);
                    } else {
                        config.incarnation_id = "vm-other".into();
                    }
                },
            );
            assert!(result.is_err());
            assert!(!dir.path().join("seed.img").try_exists()?);
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn startup_guard_preserves_errors_and_handles_unwind() -> Result<()> {
        for stage in ["launch", "replacement", "panic", "connect"] {
            let dir = directory()?;
            let path = dir.path().join("seed.img");
            let log = Log::default();
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                Session::start(
                    dir.path(),
                    "seed.img",
                    &seed(),
                    "b".repeat(64),
                    Default::default(),
                    |_| {
                        match stage {
                            "connect" => return Ok((Helper::new(&log, None), 42)),
                            "panic" => panic!("launch panic"),
                            "replacement" => fs::write(&path, b"replacement")?,
                            _ => {}
                        }
                        anyhow::bail!("launch failed")
                    },
                    |_, _| anyhow::bail!("connect failed"),
                )
            }));
            if stage == "panic" {
                assert!(result.is_err());
            } else {
                let error = result
                    .unwrap()
                    .err()
                    .context("unexpected startup success")?;
                if stage == "connect" {
                    assert_eq!(error.to_string(), "connect failed");
                    assert_eq!(
                        *log.borrow(),
                        [Action::Stop(Class::HelperLost), Action::Wait]
                    );
                } else {
                    assert_eq!(error.to_string(), "launch failed");
                }
            }
            if stage == "replacement" {
                assert_eq!(fs::read(path)?, b"replacement");
            } else {
                assert!(!path.try_exists()?);
            }
        }
        Ok(())
    }

    #[test]
    fn crash_stop_preserves_observation_and_adopts_prior_failures() -> Result<()> {
        for (requested, observed, expected) in [
            (
                Class::NormalExit,
                Class::OperatorCancellation,
                Class::GuestCrash,
            ),
            (
                Class::GuestCrash,
                Class::OperatorCancellation,
                Class::GuestCrash,
            ),
            (
                Class::NormalExit,
                Class::RuntimeTimeout,
                Class::RuntimeTimeout,
            ),
            (
                Class::NormalExit,
                Class::FreezeAbandoned,
                Class::FreezeAbandoned,
            ),
            (Class::NormalExit, Class::HelperLost, Class::HelperLost),
            (Class::NormalExit, Class::GuestCrash, Class::GuestCrash),
        ] {
            let dir = directory()?;
            let log = Log::default();
            let mut helper = Helper::new(&log, Some(observed));
            helper.fail_stop = observed != Class::OperatorCancellation;
            let mut session = establish(dir.path(), helper, true, &"b".repeat(64))?;
            // Close the client so the runner's graceful shutdown fails.
            session.client.shutdown()?;
            let receipt = session.teardown(requested)?;
            assert_eq!(receipt.teardown_class, expected);
            assert_eq!(receipt.observed_helper_class, observed);
            assert_eq!(
                *log.borrow(),
                [Action::Stop(Class::GuestCrash), Action::Wait]
            );
        }
        Ok(())
    }

    #[test]
    fn stop_error_requires_reaping_and_consistent_evidence() -> Result<()> {
        for class in [
            Class::NormalExit,
            Class::RuntimeTimeout,
            Class::FreezeAbandoned,
            Class::HelperLost,
        ] {
            let dir = directory()?;
            let mut helper = Helper::new(
                &Log::default(),
                (class != Class::HelperLost).then_some(class),
            );
            helper.fail_stop = true;
            let session = establish(dir.path(), helper, true, &"b".repeat(64))?;
            assert_eq!(session.teardown(class)?.teardown_class, class);
        }
        for reaped in [true, false] {
            let dir = directory()?;
            let mut helper = Helper::new(&Log::default(), Some(Class::OperatorCancellation));
            helper.fail_stop = true;
            helper.reaped = reaped;
            let session = establish(dir.path(), helper, true, &"b".repeat(64))?;
            let error = session.teardown(Class::GuestCrash).unwrap_err();
            assert_eq!(error.to_string() == "stop failed", !reaped);
        }
        Ok(())
    }

    #[test]
    fn failed_destruction_cannot_seal_and_drop_unlinks_original() -> Result<()> {
        for fail in [false, true] {
            let dir = directory()?;
            let mut helper = Helper::new(&Log::default(), Some(Class::NormalExit));
            helper.destroy = if fail {
                |_| anyhow::bail!("destroy failed")
            } else {
                |_| Ok(())
            };
            let session = establish(dir.path(), helper, true, &"b".repeat(64))?;
            assert!(session.teardown(Class::NormalExit).is_err());
            assert!(!dir.path().join("seed.img").try_exists()?);
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn drop_leaves_symlink_replacement_untouched() -> Result<()> {
        let dir = directory()?;
        let mut helper = Helper::new(&Log::default(), Some(Class::NormalExit));
        helper.destroy = |path| {
            fs::rename(path, path.with_extension("original"))?;
            std::os::unix::fs::symlink("seed.original", path)?;
            Ok(())
        };
        let session = establish(dir.path(), helper, true, &"b".repeat(64))?;
        assert!(session.teardown(Class::NormalExit).is_err());
        assert!(dir.path().join("seed.img").is_symlink());
        assert!(dir.path().join("seed.original").is_file());
        Ok(())
    }

    #[test]
    fn stale_clock_cannot_extend_a_freeze() -> Result<()> {
        for thaw in [true, false] {
            let dir = directory()?;
            let log = Log::default();
            let helper = Helper::new(&log, Some(Class::RuntimeTimeout));
            let mut session = establish(dir.path(), helper, true, &"b".repeat(64))?;
            let nonce = "d".repeat(64);
            session.freeze(nonce.clone(), 1_000)?;
            session.frozen_since = Instant::now().checked_sub(std::time::Duration::from_secs(6));
            if thaw {
                assert!(session.thaw(&nonce, 2_000).is_err());
            }
            assert_eq!(
                session.check_freeze_deadline(2_000),
                Some(Class::FreezeAbandoned)
            );
            assert_eq!(*log.borrow(), [Action::Pause]);
            let receipt = session.teardown(Class::OperatorCancellation)?;
            assert_eq!(receipt.teardown_class, Class::FreezeAbandoned);
            assert_eq!(receipt.observed_helper_class, Class::RuntimeTimeout);
        }
        Ok(())
    }

    #[test]
    fn independent_helper_deadlines_win_teardown_races() -> Result<()> {
        for requested in [Class::OperatorCancellation, Class::NormalExit] {
            for observed in [Class::RuntimeTimeout, Class::FreezeAbandoned] {
                let dir = directory()?;
                let helper = Helper::new(&Log::default(), Some(observed));
                let session = establish(dir.path(), helper, true, &"b".repeat(64))?;
                let receipt = session.teardown(requested)?;
                assert_eq!(receipt.teardown_class, observed);
                assert_eq!(receipt.observed_helper_class, observed);
            }
        }
        Ok(())
    }

    #[test]
    fn helper_lost_stop_preserves_sigterm_observation() -> Result<()> {
        let dir = directory()?;
        let log = Log::default();
        let helper = Helper::new(&log, Some(Class::OperatorCancellation));
        let session = establish(dir.path(), helper, true, &"b".repeat(64))?;
        let receipt = session.teardown(Class::HelperLost)?;
        assert_eq!(
            *log.borrow(),
            [Action::Stop(Class::HelperLost), Action::Wait]
        );
        assert_eq!(receipt.teardown_class, Class::HelperLost);
        assert_eq!(receipt.observed_helper_class, Class::OperatorCancellation);
        Ok(())
    }

    #[test]
    fn teardown_checks_both_freeze_clocks() -> Result<()> {
        for now in [Some(6499), Some(6500), None] {
            let dir = directory()?;
            let helper = Helper::new(&Log::default(), Some(Class::OperatorCancellation));
            let mut session = establish(dir.path(), helper, true, &"b".repeat(64))?;
            session.freeze("d".repeat(64), 1500)?;
            let receipt = if let Some(ms) = now {
                session.teardown_at(Class::OperatorCancellation, ms)?
            } else {
                session.frozen_since =
                    Instant::now().checked_sub(std::time::Duration::from_secs(5));
                session.teardown(Class::OperatorCancellation)?
            };
            assert_eq!(
                receipt.teardown_class,
                if now == Some(6499) {
                    Class::OperatorCancellation
                } else {
                    Class::FreezeAbandoned
                }
            );
        }
        Ok(())
    }

    #[test]
    fn abandonment_is_terminal_and_cannot_be_downgraded() -> Result<()> {
        for failure in ["pause", "nonce", "expiry", "late thaw"] {
            let dir = directory()?;
            let log = Log::default();
            let mut helper = Helper::new(&log, Some(Class::OperatorCancellation));
            helper.fail_pause = failure == "pause";
            let mut session = establish(dir.path(), helper, true, &"b".repeat(64))?;
            let nonce = "d".repeat(64);
            let freeze = session.freeze(nonce.clone(), 1500);
            if failure == "pause" {
                assert!(freeze.is_err());
            } else {
                freeze?;
                assert!(session.health().is_err());
                assert!(session.exec(request("blocked")).is_err());
                assert!(session.freeze("e".repeat(64), 1001).is_err());
                assert_eq!(session.check_freeze_deadline(6499), None);
                match failure {
                    "nonce" => assert!(session.thaw(&"e".repeat(64), 6499).is_err()),
                    "late thaw" => assert!(session.thaw(&nonce, 6500).is_err()),
                    _ => assert_eq!(
                        session.check_freeze_deadline(6500),
                        Some(Class::FreezeAbandoned)
                    ),
                }
            }
            assert!(session.thaw(&nonce, 6501).is_err());
            let receipt = session.teardown(Class::NormalExit)?;
            assert_eq!(receipt.teardown_class, Class::FreezeAbandoned);
            assert_eq!(
                *log.borrow(),
                [
                    Action::Pause,
                    Action::Stop(Class::FreezeAbandoned),
                    Action::Wait
                ]
            );
            assert!(!dir.path().join("seed.img").try_exists()?);
        }
        Ok(())
    }

    #[test]
    fn cancellation_reconciles_helper_loss_and_crash() -> Result<()> {
        for observed in [
            Some(Class::OperatorCancellation),
            Some(Class::GuestCrash),
            None,
        ] {
            let dir = directory()?;
            let log = Log::default();
            let session = establish(
                dir.path(),
                Helper::new(&log, observed),
                true,
                &"b".repeat(64),
            )?;
            let receipt = session.teardown(Class::OperatorCancellation)?;
            assert_eq!(
                receipt.teardown_class,
                observed.unwrap_or(Class::HelperLost)
            );
            assert_eq!(
                receipt.seed_destruction.helper_confirmed_shred(),
                observed.is_some()
            );
            assert!(!dir.path().join("seed.img").try_exists()?);
            assert_eq!(
                *log.borrow(),
                [Action::Stop(Class::OperatorCancellation), Action::Wait]
            );
        }
        Ok(())
    }

    #[test]
    fn missing_barriers_prevent_sealing_but_still_clean_up() -> Result<()> {
        for (reaped, shredded) in [(false, 1), (true, 0)] {
            let dir = directory()?;
            let mut helper = Helper::new(&Log::default(), Some(Class::NormalExit));
            helper.reaped = reaped;
            helper.shredded = shredded;
            let session = establish(dir.path(), helper, true, &"b".repeat(64))?;
            assert!(session.teardown(Class::NormalExit).is_err());
            assert!(!dir.path().join("seed.img").try_exists()?);
        }
        Ok(())
    }

    fn happy_path<S: Read + Write>(
        mut session: DarwinVmEphemeralSession<S, Helper>,
        dir: &Path,
        log: &Log,
    ) -> Result<()> {
        assert!(session.guest_hello().cgroup_v2_delegated);
        assert!(session.health()?.firewall_active);
        assert_eq!(session.exec(request("first"))?.stdout_utf8, "first");
        let nonce = "d".repeat(64);
        session.freeze(nonce.clone(), 1000)?;
        session.thaw(&nonce, 2000)?;
        assert_eq!(session.exec(request("second"))?.stdout_utf8, "second");
        let receipt = session.teardown(Class::NormalExit)?;
        assert_eq!(receipt.teardown_class, Class::NormalExit);
        assert_eq!(receipt.freeze_cycles_completed, 1);
        assert_eq!(receipt.helper_pid, 42);
        assert!(receipt.seed_destruction.helper_confirmed_shred());
        assert!(!dir.join("seed.img").try_exists()?);
        assert_eq!(
            *log.borrow(),
            [
                Action::Pause,
                Action::Resume,
                Action::Stop(Class::NormalExit),
                Action::Wait
            ]
        );
        Ok(())
    }

    #[test]
    fn duplex_lifecycle() -> Result<()> {
        let dir = directory()?;
        let log = Log::default();
        let session = establish(
            dir.path(),
            Helper::new(&log, Some(Class::NormalExit)),
            true,
            &"b".repeat(64),
        )?;
        happy_path(session, dir.path(), &log)
    }

    #[cfg(unix)]
    #[test]
    fn unix_bridge_lifecycle() -> Result<()> {
        use std::{
            os::unix::{
                fs::PermissionsExt,
                net::{UnixListener, UnixStream},
            },
            time::Duration,
        };
        let dir = directory()?;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
        let socket = dir.path().join("bridge");
        let listener = UnixListener::bind(&socket)?;
        fs::set_permissions(&socket, fs::Permissions::from_mode(0o600))?;
        let log = Log::default();
        let timeout = Duration::from_secs(5);
        std::thread::scope(|scope| -> Result<()> {
            let mut worker = None;
            let session = DarwinVmEphemeralSession::start(
                dir.path(),
                "seed.img",
                &seed(),
                "b".repeat(64),
                Default::default(),
                |record| {
                    let bytes = fs::read(&record.attachment.path)?;
                    assert_eq!(&bytes[..8], b"MARSSEED");
                    Ok((Helper::new(&log, Some(Class::NormalExit)), 42))
                },
                |_, tracker| {
                    let client = VsockClient::connect_unix(&socket, tracker, timeout)?;
                    let (mut peer, _): (UnixStream, _) = listener.accept()?;
                    peer.set_read_timeout(Some(timeout))?;
                    peer.set_write_timeout(Some(timeout))?;
                    let payload = crate::darwin_vm::guest_agent::read_framed_seed_disk(
                        fs::File::open(dir.path().join("seed.img"))?,
                    )?;
                    let mut server = GuestAgentServer::new(
                        payload,
                        "b".repeat(64),
                        None,
                        &mut Guest(true),
                        Guest(true),
                    )?;
                    worker = Some(scope.spawn(move || server.serve(&mut peer)));
                    Ok(client)
                },
            )?;
            happy_path(session, dir.path(), &log)?;
            worker.unwrap().join().unwrap()?;
            Ok(())
        })
    }
}
