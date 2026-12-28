//! Synchronous host RPCs over the helper's vsock bridge.

pub use super::vsock_protocol::GuestExecRequest as VsockExecRequest;
use super::vsock_protocol::{
    read_vsock_frame, write_vsock_frame, GuestToHostMessage as Reply,
    HostToGuestCommand as Command, VsockSessionTracker,
};
use super::DARWIN_VM_PROTOCOL_VERSION;
use anyhow::{ensure, Context, Result};
use std::io::{Read, Write};
use std::time::Duration;
#[cfg(unix)]
use std::{os::unix::net::UnixStream, path::Path};

/// The tracker holds the pinned guest and firewall digests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpectedGuestHello {
    pub incarnation_id: String,
}

// Typed views of the validated reply variants. Only the protocol enums go on the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestHelloAck {
    pub incarnation_id: String,
    pub guest_mars_sha256: String,
    pub firewall_policy_sha256: String,
    pub cgroup_v2_delegated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VsockExecCompleted {
    pub request_id: String,
    pub exit_code: i32,
    pub timed_out: bool,
    pub cancelled: bool,
    pub stdout_utf8: String,
    pub stderr_utf8: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VsockFrozenAck {
    pub freeze_nonce_hex: String,
    pub state_digest_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VsockThawedAck {
    pub freeze_nonce_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VsockCancelAck {
    pub request_id: String,
    pub terminated_cleanly: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VsockHealthStatus {
    pub uptime_secs: u64,
    pub cgroup_v2_delegated: bool,
    pub active_exec_count: u32,
    pub firewall_active: bool,
}

trait ReadTimeoutControl {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> std::io::Result<()>;
}

#[cfg(unix)]
impl ReadTimeoutControl for UnixStream {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> std::io::Result<()> {
        UnixStream::set_read_timeout(self, timeout)
    }
}

struct NoTimeout;

impl ReadTimeoutControl for NoTimeout {
    fn set_read_timeout(&self, _: Option<Duration>) -> std::io::Result<()> {
        Ok(())
    }
}

pub struct VsockClient<S: Read + Write> {
    stream: S,
    io_timeout: Option<Duration>,
    timeout_control: fn(&S) -> &dyn ReadTimeoutControl,
    tracker: VsockSessionTracker,
    closed: bool,
}

#[cfg(unix)]
impl VsockClient<UnixStream> {
    pub fn connect_unix(
        socket_path: &Path,
        tracker: VsockSessionTracker,
        io_timeout: Duration,
    ) -> Result<Self> {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};

        ensure!(!io_timeout.is_zero(), "zero vsock I/O timeout");
        let parent = socket_path.parent().context("missing bridge parent")?;
        let parent = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        // SAFETY: geteuid has no arguments or preconditions.
        let uid = unsafe { libc::geteuid() };
        let private_metadata = |path: &Path| -> Result<_> {
            let meta = std::fs::symlink_metadata(path).context("inspect vsock bridge path")?;
            ensure!(
                !meta.file_type().is_symlink(),
                "symlink in vsock bridge path"
            );
            ensure!(
                meta.uid() == uid && meta.mode() & 0o077 == 0,
                "vsock bridge path must be owner-private"
            );
            Ok(meta)
        };
        ensure!(
            private_metadata(parent)?.is_dir(),
            "invalid vsock bridge directory"
        );
        ensure!(
            private_metadata(socket_path)?.file_type().is_socket(),
            "expected Unix socket"
        );
        let stream = UnixStream::connect(socket_path).context("connect vsock bridge")?;
        stream.set_read_timeout(Some(io_timeout))?;
        stream.set_write_timeout(Some(io_timeout))?;
        Ok(Self {
            io_timeout: Some(io_timeout),
            timeout_control: |stream| stream,
            ..Self::from_stream(stream, tracker)
        })
    }
}

impl<S: Read + Write> VsockClient<S> {
    pub fn from_stream(stream: S, tracker: VsockSessionTracker) -> Self {
        Self {
            stream,
            io_timeout: None,
            timeout_control: |_| &NoTimeout,
            tracker,
            closed: false,
        }
    }

    fn exchange<T>(
        &mut self,
        command: Command,
        decode: impl FnOnce(Reply) -> Option<T>,
    ) -> Result<T> {
        ensure!(
            !self.closed && !self.tracker.is_poisoned(),
            "vsock session closed or poisoned"
        );
        ensure!(
            self.tracker.last_host_seq() == self.tracker.last_guest_seq(),
            "unpaired vsock request"
        );
        let frame = self.tracker.prepare_host_command(command)?;
        // Once the sequence advances, even a partial write makes retry unsafe.
        self.closed = true;
        write_vsock_frame(&mut self.stream, &frame)?;
        let reply = self
            .tracker
            .accept_guest_message(read_vsock_frame(&mut self.stream)?)?;
        let value = decode(reply).context("unexpected or mismatched vsock reply")?;
        self.closed = matches!(frame.payload, Command::Shutdown { .. });
        Ok(value)
    }

    pub fn hello(&mut self, expected: &ExpectedGuestHello) -> Result<GuestHelloAck> {
        self.exchange(
            Command::Hello {
                incarnation_id: expected.incarnation_id.clone(),
                expected_guest_protocol_version: DARWIN_VM_PROTOCOL_VERSION,
            },
            |reply| match reply {
                Reply::HelloAck {
                    incarnation_id,
                    guest_mars_sha256,
                    firewall_policy_sha256,
                    cgroup_v2_delegated,
                } => Some(GuestHelloAck {
                    incarnation_id,
                    guest_mars_sha256,
                    firewall_policy_sha256,
                    cgroup_v2_delegated,
                }),
                _ => None,
            },
        )
    }

    pub fn exec(&mut self, request: VsockExecRequest) -> Result<VsockExecCompleted> {
        let expected = request.request_id.clone();
        // The guest replies only after the command finishes or reaches its limit.
        if let Some(base) = self.io_timeout {
            let runtime = Duration::from_secs(request.limits.runtime_timeout_secs);
            (self.timeout_control)(&self.stream)
                .set_read_timeout(Some(base.saturating_add(runtime)))?;
        }
        let result = self.exchange(Command::Exec { request }, |reply| match reply {
            Reply::ExecCompleted {
                request_id,
                exit_code,
                timed_out,
                cancelled,
                stdout_utf8,
                stderr_utf8,
            } if request_id == expected => Some(VsockExecCompleted {
                request_id,
                exit_code,
                timed_out,
                cancelled,
                stdout_utf8,
                stderr_utf8,
            }),
            _ => None,
        });
        if let Some(base) = self.io_timeout {
            if let Err(error) = (self.timeout_control)(&self.stream).set_read_timeout(Some(base)) {
                self.closed = true;
                return Err(error).context("restore vsock read timeout");
            }
        }
        result
    }

    pub fn freeze(
        &mut self,
        freeze_nonce_hex: &str,
        max_freeze_secs: u64,
    ) -> Result<VsockFrozenAck> {
        self.exchange(
            Command::Freeze {
                freeze_nonce_hex: freeze_nonce_hex.into(),
                max_freeze_secs,
            },
            |reply| match reply {
                Reply::Frozen {
                    freeze_nonce_hex: nonce,
                    state_digest_hex,
                } if nonce == freeze_nonce_hex => Some(VsockFrozenAck {
                    freeze_nonce_hex: nonce,
                    state_digest_hex,
                }),
                _ => None,
            },
        )
    }

    pub fn thaw(&mut self, freeze_nonce_hex: &str) -> Result<VsockThawedAck> {
        self.exchange(
            Command::Thaw {
                freeze_nonce_hex: freeze_nonce_hex.into(),
            },
            |reply| match reply {
                Reply::Thawed {
                    freeze_nonce_hex: nonce,
                } if nonce == freeze_nonce_hex => Some(VsockThawedAck {
                    freeze_nonce_hex: nonce,
                }),
                _ => None,
            },
        )
    }

    pub fn cancel(&mut self, execution_id: &str) -> Result<VsockCancelAck> {
        self.exchange(
            Command::Cancel {
                request_id: execution_id.into(),
                reason: "host cancellation".into(),
            },
            |reply| match reply {
                Reply::Cancelled {
                    request_id,
                    terminated_cleanly,
                } if request_id == execution_id => Some(VsockCancelAck {
                    request_id,
                    terminated_cleanly,
                }),
                _ => None,
            },
        )
    }

    pub fn health(&mut self) -> Result<VsockHealthStatus> {
        self.exchange(Command::Health, |reply| match reply {
            Reply::HealthStatus {
                uptime_secs,
                cgroup_v2_delegated,
                active_exec_count,
                firewall_active,
            } => Some(VsockHealthStatus {
                uptime_secs,
                cgroup_v2_delegated,
                active_exec_count,
                firewall_active,
            }),
            _ => None,
        })
    }

    pub fn shutdown(&mut self) -> Result<()> {
        self.exchange(
            Command::Shutdown {
                graceful_timeout_secs: 5,
                reason: "host shutdown".into(),
            },
            |reply| matches!(reply, Reply::ShutdownAck { .. }).then_some(()),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::darwin_vm::{
        lifecycle::DarwinVmNetworkProfile,
        seed::GuestFirewallPolicyV1,
        vsock_protocol::{GuestCgroupLimits, VsockEnvelope},
    };
    use std::io::{self, Cursor};

    fn expected() -> ExpectedGuestHello {
        ExpectedGuestHello {
            incarnation_id: "vm-test".into(),
        }
    }

    fn tracker() -> Result<VsockSessionTracker> {
        VsockSessionTracker::new(
            expected().incarnation_id,
            "a".repeat(64),
            DarwinVmNetworkProfile::None,
            "b".repeat(64),
            GuestFirewallPolicyV1::for_offline_none().canonical_sha256()?,
        )
    }

    fn request() -> VsockExecRequest {
        VsockExecRequest {
            request_id: "job".into(),
            argv: vec!["/bin/true".into()],
            working_dir: "/workspace".into(),
            env: Default::default(),
            limits: GuestCgroupLimits {
                cpu_quota_percent: 150,
                memory_max_bytes: 134217728,
                pids_max: 128,
                runtime_timeout_secs: 30,
            },
            network_profile: DarwinVmNetworkProfile::None,
            credential_handle_ref: None,
        }
    }

    #[derive(Default)]
    struct Script {
        replies: Cursor<Vec<u8>>,
        written: Vec<u8>,
    }

    impl Read for Script {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.replies.read(buf)
        }
    }

    impl Write for Script {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.written.write(buf)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Script {
        fn push(&mut self, seq: u64, nonce: &str, payload: Reply) -> Result<()> {
            write_vsock_frame(
                self.replies.get_mut(),
                &VsockEnvelope {
                    protocol_version: DARWIN_VM_PROTOCOL_VERSION,
                    session_nonce_hex: nonce.repeat(64),
                    seq,
                    payload,
                },
            )
        }
    }

    fn hello_ack(digest: &str) -> Result<Reply> {
        Ok(Reply::HelloAck {
            incarnation_id: expected().incarnation_id,
            guest_mars_sha256: digest.repeat(64),
            firewall_policy_sha256: GuestFirewallPolicyV1::for_offline_none().canonical_sha256()?,
            cgroup_v2_delegated: true,
        })
    }

    #[test]
    fn failed_timeout_restore_closes_session() -> Result<()> {
        struct FailRestore;
        impl ReadTimeoutControl for FailRestore {
            fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
                if timeout == Some(Duration::from_secs(1)) {
                    return Err(io::Error::other("restore failed"));
                }
                Ok(())
            }
        }

        let mut client = VsockClient::from_stream(Script::default(), tracker()?);
        client.io_timeout = Some(Duration::from_secs(1));
        client.timeout_control = |_| &FailRestore;
        // A pre-hello rejection alone would still allow the handshake.
        let error = client.exec(request()).unwrap_err();
        assert_eq!(error.to_string(), "restore vsock read timeout");
        assert!(client.hello(&expected()).is_err());
        assert!(client.stream.written.is_empty());
        Ok(())
    }

    #[test]
    fn digest_mismatch_poisons_and_blocks_exec() -> Result<()> {
        let mut script = Script::default();
        script.push(1, "a", hello_ack("c")?)?;
        let mut client = VsockClient::from_stream(script, tracker()?);
        assert!(client.hello(&expected()).is_err());
        assert!(client.tracker.is_poisoned());
        let sent = client.stream.written.len();
        assert!(client.exec(request()).is_err());
        assert_eq!(client.stream.written.len(), sent);
        Ok(())
    }

    #[test]
    fn bad_cancel_reply_or_eof_prevents_further_io() -> Result<()> {
        let cancelled = |id: &str| Reply::Cancelled {
            request_id: id.into(),
            terminated_cleanly: false,
        };
        for response in [
            Some((2, "f", cancelled("job"))),
            Some((3, "a", cancelled("job"))),
            Some((2, "a", cancelled("other"))),
            Some((2, "a", Reply::ShutdownAck { draining_units: 0 })),
            None,
        ] {
            let mut script = Script::default();
            script.push(1, "a", hello_ack("b")?)?;
            if let Some((seq, nonce, reply)) = response {
                script.push(seq, nonce, reply)?;
            }
            let mut client = VsockClient::from_stream(script, tracker()?);
            client.hello(&expected())?;
            assert!(client.cancel("job").is_err());
            let sent = client.stream.written.len();
            assert!(client.health().is_err());
            assert_eq!(client.stream.written.len(), sent);
        }
        Ok(())
    }

    #[cfg(unix)]
    mod unix {
        use super::*;
        use crate::darwin_vm::{
            guest_agent::{
                GuestAgentServer, GuestCommandExecutor, GuestCommandOutput, GuestFirewallApplier,
            },
            seed::DarwinVmSeedPayloadV1,
            vsock_protocol::DARWIN_VM_VSOCK_DEFAULT_PORT,
            DARWIN_VM_SCHEMA_VERSION,
        };
        use std::{
            fs,
            os::unix::{
                fs::{symlink, PermissionsExt},
                net::UnixListener,
            },
        };

        const TIMEOUT: Duration = Duration::from_secs(5);

        struct Mock;
        impl GuestFirewallApplier for Mock {
            fn apply(&mut self, _: &str) -> Result<()> {
                Ok(())
            }
        }
        struct Executor {
            expected: VsockExecRequest,
            delay: Duration,
        }
        impl GuestCommandExecutor for Executor {
            fn cgroup_v2_delegated(&self) -> bool {
                true
            }
            fn execute(&mut self, req: &VsockExecRequest) -> Result<GuestCommandOutput> {
                assert_eq!(req, &self.expected);
                std::thread::sleep(self.delay);
                Ok(GuestCommandOutput {
                    stdout: b"done".to_vec(),
                    ..Default::default()
                })
            }
        }

        fn listener() -> Result<(tempfile::TempDir, UnixListener)> {
            let dir = tempfile::tempdir()?;
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
            let path = dir.path().join("bridge");
            let listener = UnixListener::bind(&path)?;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
            Ok((dir, listener))
        }

        #[test]
        fn private_bridge_lifecycle() -> Result<()> {
            bridge_lifecycle(request(), TIMEOUT, Duration::ZERO)
        }

        #[test]
        fn exec_outlasts_io_timeout() -> Result<()> {
            let mut req = request();
            req.limits.runtime_timeout_secs = 2;
            bridge_lifecycle(req, Duration::from_millis(120), Duration::from_millis(300))
        }

        fn bridge_lifecycle(req: VsockExecRequest, base: Duration, delay: Duration) -> Result<()> {
            let (dir, listener) = listener()?;
            let seed = DarwinVmSeedPayloadV1 {
                schema_version: DARWIN_VM_SCHEMA_VERSION,
                protocol_version: DARWIN_VM_PROTOCOL_VERSION,
                incarnation_id: expected().incarnation_id,
                session_nonce_hex: "a".repeat(64),
                vsock_port: DARWIN_VM_VSOCK_DEFAULT_PORT,
                network_profile: DarwinVmNetworkProfile::None,
                firewall_policy: GuestFirewallPolicyV1::for_offline_none(),
                default_cgroup_limits: req.limits.clone(),
                credential_disk_expected: false,
            };
            let executor = Executor {
                expected: req.clone(),
                delay,
            };
            let mut server =
                GuestAgentServer::new(seed, "b".repeat(64), None, &mut Mock, executor)?;
            let mut client =
                VsockClient::connect_unix(&dir.path().join("bridge"), tracker()?, base)?;
            assert_eq!(client.stream.read_timeout()?, Some(base));
            assert_eq!(client.stream.write_timeout()?, Some(base));
            assert!(client.exec(req.clone()).is_err());
            assert_eq!(client.stream.read_timeout()?, Some(base));
            let (mut peer, _) = listener.accept()?;
            peer.set_read_timeout(Some(TIMEOUT))?;
            peer.set_write_timeout(Some(TIMEOUT))?;
            std::thread::scope(|scope| -> Result<()> {
                let worker = scope.spawn(move || server.serve(&mut peer));
                assert!(client.hello(&expected())?.cgroup_v2_delegated);
                let completed = client.exec(req)?;
                assert_eq!(completed.stdout_utf8, "done");
                assert_eq!(completed.exit_code, 0);
                assert!(!completed.timed_out);
                assert_eq!(client.stream.read_timeout()?, Some(base));
                assert!(client.health()?.firewall_active);
                let nonce = "c".repeat(64);
                assert_eq!(client.freeze(&nonce, 30)?.freeze_nonce_hex, nonce);
                assert_eq!(client.thaw(&nonce)?.freeze_nonce_hex, nonce);
                assert!(client.health()?.firewall_active);
                assert!(!client.cancel("job")?.terminated_cleanly);
                client.shutdown()?;
                assert!(client.health().is_err());
                worker.join().unwrap()
            })
        }

        #[test]
        fn unsafe_bridge_paths_never_connect() -> Result<()> {
            let (dir, listener) = listener()?;
            listener.set_nonblocking(true)?;
            let reject = |path: &Path| -> Result<()> {
                assert!(VsockClient::connect_unix(path, tracker()?, TIMEOUT).is_err());
                assert_eq!(
                    listener.accept().unwrap_err().kind(),
                    io::ErrorKind::WouldBlock
                );
                Ok(())
            };
            let path = dir.path().join("bridge");
            let link = dir.path().join("link");
            symlink(&path, &link)?;
            reject(&link)?;
            let alias = dir.path().join("alias");
            symlink(dir.path(), &alias)?;
            reject(&alias.join("bridge"))?;
            let file = dir.path().join("file");
            fs::write(&file, [])?;
            fs::set_permissions(&file, fs::Permissions::from_mode(0o600))?;
            let err = VsockClient::connect_unix(&file, tracker()?, TIMEOUT)
                .err()
                .context("accepted file")?;
            assert!(err.to_string().contains("expected Unix socket"));
            for mode in [0o644, 0o660] {
                fs::set_permissions(&path, fs::Permissions::from_mode(mode))?;
                reject(&path)?;
            }
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o750))?;
            reject(&path)
        }
    }
}
