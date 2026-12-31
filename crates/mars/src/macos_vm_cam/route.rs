use super::{VmCamCatalog, VmCamReadiness};
#[cfg(target_os = "macos")]
use anyhow::Context;
use anyhow::{ensure, Result};
#[cfg(target_os = "linux")]
use coding_agent_manager_lib::account_authority::vm_relay::VmRunPacket as RunPacket;
use coding_agent_manager_lib::account_authority::vm_relay::{
    vm_binding_sha256, VmExecutionState, VmHostBrokerState,
};
use serde::{Deserialize, Serialize};

const MAX_PACKET_BYTES: usize = coding_agent_manager_lib::account_authority::MAX_RESPONSE_BYTES;

#[cfg(target_os = "macos")]
pub(crate) struct BridgeAttachment {
    pub(crate) flag: &'static str,
    pub(crate) packet: Vec<u8>,
    _relay: Option<coding_agent_manager_lib::account_authority::vm_relay::VmHostRelay>,
    _session: std::sync::Arc<super::VmCamSession>,
}

#[cfg(target_os = "macos")]
impl Drop for BridgeAttachment {
    fn drop(&mut self) {
        self.packet.fill(0);
    }
}

/// Secret-free host relay custody result. No relay listener or capability is
/// created for diagnostics; each run re-verifies custody at admission.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HostBrokerDoctor {
    state: VmHostBrokerState,
    relay_deadline_unix_millis: Option<u64>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DoctorPacket {
    readiness: VmCamReadiness,
    catalog: Option<VmCamCatalog>,
    host_broker: Option<HostBrokerDoctor>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct DoctorObservation {
    pub(crate) provider_id: String,
    pub(crate) selection_revision: u64,
    pub(crate) binding_sha256: String,
    pub(crate) catalog_sha256: Option<String>,
    pub(crate) catalog_observed: bool,
    pub(crate) metadata_bridge_ready: bool,
    pub(crate) execution_support: super::VmCamExecutionSupport,
    /// Host sign-in custody verified for the selected brokered account.
    pub(crate) host_signed_in: bool,
    /// Provider requires a separately authenticated, CAM-managed guest account.
    pub(crate) guest_login_required: bool,
    /// Host sign-in custody for the relay (brokered providers only).
    pub(crate) host_broker_state: Option<VmHostBrokerState>,
    /// Unified VM execution state matching MARS Desktop readiness semantics.
    pub(crate) execution_state: VmExecutionState,
    pub(crate) relay_deadline_unix_millis: Option<u64>,
    /// The guest resolves `host.lima.internal` to one private IPv4 relay route.
    pub(crate) relay_route_ready: bool,
    /// Host custody, catalog and guest relay route are verified. Each run still
    /// starts its own expiring relay and re-verifies custody at admission.
    pub(crate) vm_execution_ready: bool,
}

impl DoctorPacket {
    fn observation(&self, relay_route_ready: bool) -> Result<DoctorObservation> {
        use super::VmCamExecutionSupport;
        let ready = &self.readiness;
        let support = super::execution_support(&ready.binding.provider_id);
        ensure!(
            !ready.authority_id.is_empty()
                && ready.metadata_bridge_ready
                && ready.execution_support == support
                && support != VmCamExecutionSupport::UnsupportedProvider
                && !ready.vm_execution_ready
                && ready.catalog_observed == self.catalog.is_some(),
            "invalid Lima CAM diagnostic readiness"
        );
        if let Some(catalog) = &self.catalog {
            catalog.validate(&ready.authority_id, &ready.binding)?;
        }
        let brokered = support == VmCamExecutionSupport::HostBrokerRequired;
        let guest_login_required = support == VmCamExecutionSupport::GuestLoginRequired;
        ensure!(
            self.host_broker.is_some() == brokered,
            "invalid Lima CAM host broker diagnostic"
        );
        let (host_signed_in, host_ready, execution_state) = match &self.host_broker {
            Some(broker) => {
                ensure!(
                    matches!(
                        broker.state,
                        VmHostBrokerState::HostReady
                            | VmHostBrokerState::CatalogUnobserved
                            | VmHostBrokerState::HostSignInRequired
                    ),
                    "invalid Lima CAM host broker diagnostic"
                );
                let ready = broker.state == VmHostBrokerState::HostReady;
                ensure!(
                    ready == broker.relay_deadline_unix_millis.is_some()
                        && (!ready || self.catalog.is_some()),
                    "invalid Lima CAM host broker diagnostic"
                );
                let host_signed_in = matches!(
                    broker.state,
                    VmHostBrokerState::HostReady | VmHostBrokerState::CatalogUnobserved
                );
                let state = match broker.state {
                    VmHostBrokerState::HostReady if relay_route_ready => {
                        VmExecutionState::VmExecutionReady
                    }
                    VmHostBrokerState::HostReady => VmExecutionState::HostSignedIn,
                    VmHostBrokerState::CatalogUnobserved => VmExecutionState::CatalogUnobserved,
                    VmHostBrokerState::HostSignInRequired => VmExecutionState::HostSignInRequired,
                    _ => unreachable!("validated host broker state"),
                };
                (host_signed_in, ready, state)
            }
            None => (false, false, VmExecutionState::GuestLoginRequired),
        };
        let relay_route_ready = brokered && relay_route_ready;
        Ok(DoctorObservation {
            provider_id: ready.binding.provider_id.clone(),
            selection_revision: ready.binding.selection_revision,
            binding_sha256: vm_binding_sha256(&ready.authority_id, &ready.binding),
            catalog_sha256: self.catalog.as_ref().map(|catalog| catalog.sha256.clone()),
            catalog_observed: self.catalog.is_some(),
            metadata_bridge_ready: true,
            execution_support: support,
            host_signed_in,
            guest_login_required,
            host_broker_state: self.host_broker.as_ref().map(|broker| broker.state),
            execution_state,
            relay_deadline_unix_millis: self
                .host_broker
                .as_ref()
                .and_then(|broker| broker.relay_deadline_unix_millis),
            relay_route_ready,
            vm_execution_ready: host_ready && relay_route_ready,
        })
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn read_doctor_observation(input: impl std::io::Read) -> Result<DoctorObservation> {
    read_doctor_observation_with_route(input, || guest::host_relay_route(0).is_ok())
}

#[cfg(any(target_os = "linux", test))]
fn read_doctor_observation_with_route(
    input: impl std::io::Read,
    relay_route_ready: impl FnOnce() -> bool,
) -> Result<DoctorObservation> {
    let packet = read_packet::<DoctorPacket>(input)?;
    let brokered = packet.host_broker.is_some();
    packet.observation(brokered && relay_route_ready())
}

#[cfg(any(target_os = "linux", test))]
fn read_packet<T: serde::de::DeserializeOwned>(input: impl std::io::Read) -> Result<T> {
    use std::io::Read;

    let mut bytes = Vec::new();
    input
        .take(MAX_PACKET_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= MAX_PACKET_BYTES,
        "Lima CAM packet exceeded its bounded input size"
    );
    let decoded = serde_json::from_slice(&bytes);
    bytes.fill(0);
    decoded.map_err(|_| anyhow::anyhow!("invalid Lima CAM envelope"))
}

#[cfg(any(target_os = "macos", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BridgeAction {
    Doctor,
    RunBroker,
    Passthrough,
}

#[cfg(any(target_os = "macos", test))]
fn plan_bridge_action(subcommand: &str, provider: &str) -> Result<BridgeAction> {
    use super::VmCamExecutionSupport;

    let support = super::execution_support(provider);
    ensure!(
        support != VmCamExecutionSupport::UnsupportedProvider,
        "MARS_LIMA_CAM_PROVIDER must select a supported Desktop provider"
    );
    match subcommand {
        "doctor" => Ok(BridgeAction::Doctor),
        "run" if support == VmCamExecutionSupport::HostBrokerRequired => {
            Ok(BridgeAction::RunBroker)
        }
        "run" if support == VmCamExecutionSupport::GuestLoginRequired => anyhow::bail!(
            "{provider} is not host-brokered into Lima; sign in to a separately authenticated, CAM-managed guest account and unset MARS_LIMA_CAM_PROVIDER"
        ),
        // These commands read state or queue input for an already owned run.
        "plan" | "status" | "steer" | "feedback" | "collect" => Ok(BridgeAction::Passthrough),
        // A fresh broker session is currently scoped to one `run` invocation.
        _ => anyhow::bail!(
            "Lima CAM has no host execution attachment for this provider and command. For guest-local authentication, unset MARS_LIMA_CAM_PROVIDER"
        ),
    }
}

#[cfg(target_os = "macos")]
fn validate_network_profile(profile: Option<&str>) -> Result<&str> {
    let profile = profile.unwrap_or("egress");
    ensure!(
        matches!(profile, "egress" | "apple_nat"),
        "Lima CAM needs an egress profile. Offline and unknown profiles refuse host CAM attachments"
    );
    Ok(profile)
}

#[cfg(target_os = "macos")]
fn env_network_profile() -> Result<String> {
    match std::env::var("MARS_LIMA_CAM_NETWORK_PROFILE") {
        Ok(profile) => {
            validate_network_profile(Some(&profile))?;
            Ok(profile)
        }
        Err(std::env::VarError::NotPresent) => Ok("egress".to_owned()),
        Err(_) => anyhow::bail!(
            "Lima CAM needs an egress profile. Offline and unknown profiles refuse host CAM attachments"
        ),
    }
}

#[cfg(target_os = "macos")]
pub(crate) fn prepare_bridge_observation(subcommand: &str) -> Result<Option<BridgeAttachment>> {
    let provider = match std::env::var("MARS_LIMA_CAM_PROVIDER") {
        Ok(provider) => Some(provider),
        Err(std::env::VarError::NotPresent) => None,
        Err(error) => return Err(error).context("invalid MARS_LIMA_CAM_PROVIDER"),
    };
    let Some(provider) = provider else {
        if subcommand != "run" {
            return Ok(None);
        }
        return Ok(try_prepare_additive_run_packet());
    };
    let network_profile = env_network_profile()?;
    match plan_bridge_action(subcommand, &provider)? {
        BridgeAction::Doctor => prepare_doctor_packet(&provider, &network_profile).map(Some),
        BridgeAction::RunBroker => prepare_run_packet(&provider, &network_profile, true).map(Some),
        BridgeAction::Passthrough => Ok(None),
    }
}

#[cfg(target_os = "macos")]
fn open_host_session_from_registry(
    registry: &coding_agent_manager_lib::account_authority::StoredAccountRegistry,
    provider_id: &str,
    network_profile: &str,
) -> Result<std::sync::Arc<super::VmCamSession>> {
    validate_network_profile(Some(network_profile))?;
    ensure!(
        std::fs::symlink_metadata(registry.metadata_path()).is_ok_and(|entry| entry.is_file()),
        "host Desktop CAM has no local account metadata"
    );
    let (session, _) = coding_agent_manager_lib::account_authority::vm_relay::open_host_session(
        registry,
        provider_id,
        network_profile,
    )?;
    Ok(session)
}

#[cfg(target_os = "macos")]
fn open_host_session(
    provider_id: &str,
    network_profile: &str,
) -> Result<(
    std::sync::Arc<super::VmCamSession>,
    coding_agent_manager_lib::account_authority::StoredAccountRegistry,
)> {
    use coding_agent_manager_lib::{account_authority::StoredAccountRegistry, paths};

    validate_network_profile(Some(network_profile))?;
    ensure!(
        std::env::var_os("CAM_ACCOUNT_AUTHORITY_SOCKET").is_none()
            && std::env::var_os("MARS_CAM_AUTHORITY_SOCKET").is_none(),
        "Lima CAM cannot attach an external host authority. Use the Desktop-managed local store"
    );
    let dirs = paths::project_dirs().context("cannot resolve the Desktop CAM data directory")?;
    let metadata = paths::stored_accounts_path(dirs.data_dir());
    let registry = StoredAccountRegistry::new(metadata);
    let session = open_host_session_from_registry(&registry, provider_id, network_profile)?;
    Ok((session, registry))
}

#[cfg(target_os = "macos")]
fn prepare_doctor_packet(provider_id: &str, network_profile: &str) -> Result<BridgeAttachment> {
    let (session, registry) = open_host_session(provider_id, network_profile)?;
    prepare_doctor_packet_for_session(session, &registry)
}

#[cfg(all(test, target_os = "macos"))]
fn prepare_doctor_packet_from_registry(
    registry: &coding_agent_manager_lib::account_authority::StoredAccountRegistry,
    provider_id: &str,
    network_profile: &str,
) -> Result<BridgeAttachment> {
    let session = open_host_session_from_registry(registry, provider_id, network_profile)?;
    prepare_doctor_packet_for_session(session, registry)
}

#[cfg(target_os = "macos")]
fn prepare_doctor_packet_for_session(
    session: std::sync::Arc<super::VmCamSession>,
    registry: &coding_agent_manager_lib::account_authority::StoredAccountRegistry,
) -> Result<BridgeAttachment> {
    use coding_agent_manager_lib::account_authority::vm_relay::assess_session;

    let (readiness, catalog) = session.observe_readiness()?;
    let host_broker = (readiness.execution_support
        == super::VmCamExecutionSupport::HostBrokerRequired)
        .then(|| {
            let mut assessment = assess_session(&session, registry);
            // The packet's own catalog observation is authoritative for the guest.
            if catalog.is_none() && assessment.state == VmHostBrokerState::HostReady {
                assessment.state = VmHostBrokerState::CatalogUnobserved;
                assessment.relay_deadline_unix_millis = None;
            }
            HostBrokerDoctor {
                state: assessment.state,
                relay_deadline_unix_millis: assessment.relay_deadline_unix_millis,
            }
        });
    let packet = DoctorPacket {
        readiness,
        catalog,
        host_broker,
    };
    packet.observation(false)?;
    Ok(BridgeAttachment {
        flag: "--lima-cam-observation-stdin",
        packet: encode_packet(&packet)?,
        _relay: None,
        _session: session,
    })
}

#[cfg(target_os = "macos")]
fn prepare_run_packet(
    provider_id: &str,
    network_profile: &str,
    exclusive: bool,
) -> Result<BridgeAttachment> {
    let (session, registry) = open_host_session(provider_id, network_profile)?;
    prepare_run_packet_for_session(session, &registry, exclusive)
}

#[cfg(target_os = "macos")]
fn prepare_run_packet_for_session(
    session: std::sync::Arc<super::VmCamSession>,
    registry: &coding_agent_manager_lib::account_authority::StoredAccountRegistry,
    exclusive: bool,
) -> Result<BridgeAttachment> {
    let catalog = session.catalog()?;
    let (relay, mut packet) =
        coding_agent_manager_lib::account_authority::vm_relay::VmHostRelay::start(
            &session, registry, catalog,
        )?;
    packet.exclusive = exclusive;
    Ok(BridgeAttachment {
        flag: "--lima-cam-run-stdin",
        packet: encode_packet(&packet)?,
        _relay: Some(relay),
        _session: session,
    })
}

#[cfg(target_os = "macos")]
fn try_prepare_additive_run_packet_from_registry(
    registry: &coding_agent_manager_lib::account_authority::StoredAccountRegistry,
    network_profile: &str,
) -> Option<BridgeAttachment> {
    if validate_network_profile(Some(network_profile)).is_err() {
        return None;
    }
    if !std::fs::symlink_metadata(registry.metadata_path()).is_ok_and(|entry| entry.is_file()) {
        return None;
    }
    let session = open_host_session_from_registry(
        registry,
        crate::account_authority::CLAUDE_CODE_PROVIDER_ID,
        network_profile,
    )
    .ok()?;
    prepare_run_packet_for_session(session, registry, false).ok()
}

#[cfg(target_os = "macos")]
fn try_prepare_additive_run_packet() -> Option<BridgeAttachment> {
    use coding_agent_manager_lib::{account_authority::StoredAccountRegistry, paths};

    let network_profile = env_network_profile().ok()?;
    if std::env::var_os("CAM_ACCOUNT_AUTHORITY_SOCKET").is_some()
        || std::env::var_os("MARS_CAM_AUTHORITY_SOCKET").is_some()
    {
        return None;
    }
    let dirs = paths::project_dirs()?;
    let registry = StoredAccountRegistry::new(paths::stored_accounts_path(dirs.data_dir()));
    try_prepare_additive_run_packet_from_registry(&registry, &network_profile)
}

#[cfg(target_os = "macos")]
fn encode_packet(packet: &impl Serialize) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(packet).context("encode Lima CAM packet")?;
    ensure!(
        bytes.len() <= MAX_PACKET_BYTES,
        "Lima CAM packet exceeds its size limit"
    );
    Ok(bytes)
}

#[cfg(target_os = "linux")]
mod guest {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use anyhow::{ensure, Context, Result};
    use coding_agent_manager_lib::storage::Secret;

    use super::{read_packet, RunPacket, VmCamCatalog};

    pub(crate) struct GuestRelay {
        pub(crate) catalog: VmCamCatalog,
        pub(crate) address: SocketAddr,
        pub(crate) token: Secret,
        pub(crate) deadline_unix_millis: u64,
        pub(crate) exclusive: bool,
    }

    impl GuestRelay {
        pub(crate) fn verify_ready(&self) -> Result<()> {
            ensure!(
                crate::account_authority::claude_credential::now_unix_millis()?
                    < self.deadline_unix_millis,
                "Lima host Claude relay has expired (at most one hour from bridge startup, bounded by OAuth expiry)"
            );
            let timeout = Duration::from_secs(2);
            let mut stream = TcpStream::connect_timeout(&self.address, timeout)
                .context("Lima host CAM broker is unreachable")?;
            stream.set_read_timeout(Some(timeout))?;
            stream.set_write_timeout(Some(timeout))?;
            let token = std::str::from_utf8(self.token.expose())?;
            write!(stream, "GET /mars-vm/ready HTTP/1.1\r\nHost: host.lima.internal\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n")?;
            let mut line = Vec::new();
            BufReader::new(stream.take(128)).read_until(b'\n', &mut line)?;
            ensure!(
                line == b"HTTP/1.1 204 No Content\r\n",
                "Lima host CAM broker refused admission"
            );
            Ok(())
        }
    }

    /// Resolve the only private IPv4 Lima host route. Never falls back to a
    /// public or loopback address.
    pub(super) fn host_relay_route(port: u16) -> Result<SocketAddr> {
        let mut addresses = ("host.lima.internal", port)
            .to_socket_addrs()?
            .filter(|address| matches!(address, SocketAddr::V4(v4) if v4.ip().is_private()));
        let address = addresses
            .next()
            .context("Lima host CAM broker requires a private IPv4 host route")?;
        ensure!(
            addresses.all(|candidate| candidate == address),
            "Lima host route is ambiguous"
        );
        Ok(address)
    }

    static RUN_BINDING: Mutex<Option<Arc<GuestRelay>>> = Mutex::new(None);

    pub(crate) struct RunBindingGuard;

    impl Drop for RunBindingGuard {
        fn drop(&mut self) {
            if let Ok(mut binding) = RUN_BINDING.lock() {
                binding.take();
            }
        }
    }

    pub(crate) fn bind_run_from_stdin() -> Result<RunBindingGuard> {
        use std::os::fd::AsRawFd;

        let packet: RunPacket = read_packet(std::io::stdin().lock())?;
        let null = std::fs::File::open("/dev/null")?;
        // SAFETY: both file descriptors are valid for dup2. This internal
        // entry consumes stdin so no later process can inherit the packet.
        if unsafe { libc::dup2(null.as_raw_fd(), libc::STDIN_FILENO) } < 0 {
            return Err(std::io::Error::last_os_error()).context("close private Lima packet input");
        }
        ensure!(
            packet.catalog.binding.provider_id == crate::account_authority::CLAUDE_CODE_PROVIDER_ID,
            "Lima host CAM run has no supported broker binding"
        );
        packet
            .catalog
            .validate(&packet.catalog.authority_id, &packet.catalog.binding)?;
        ensure!(
            packet.relay_port != 0
                && packet.relay_token.len() == 64
                && packet
                    .relay_token
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit()),
            "Lima host CAM run has an invalid relay capability"
        );
        let address = host_relay_route(packet.relay_port)?;
        let relay = GuestRelay {
            catalog: packet.catalog,
            address,
            token: Secret::new(packet.relay_token.into_bytes()),
            deadline_unix_millis: packet.relay_deadline_unix_millis,
            exclusive: packet.exclusive,
        };
        relay.verify_ready()?;
        let mut binding = RUN_BINDING
            .lock()
            .map_err(|_| anyhow::anyhow!("Lima CAM run binding is unavailable"))?;
        ensure!(binding.is_none(), "Lima CAM run binding is already active");
        *binding = Some(Arc::new(relay));
        Ok(RunBindingGuard)
    }

    pub(crate) fn active_relay() -> Option<Arc<GuestRelay>> {
        RUN_BINDING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub(crate) fn active_catalog() -> Option<VmCamCatalog> {
        active_relay().map(|relay| relay.catalog.clone())
    }

    pub(crate) fn active_catalog_is_exclusive() -> bool {
        active_relay().is_some_and(|relay| relay.exclusive)
    }
}

#[cfg(target_os = "linux")]
pub(crate) use guest::{
    active_catalog, active_catalog_is_exclusive, active_relay, bind_run_from_stdin, GuestRelay,
};

#[cfg(test)]
mod tests {
    use super::*;
    use coding_agent_manager_lib::account_authority::SelectedAccountBinding;

    fn diagnostic_packet() -> DoctorPacket {
        DoctorPacket {
            readiness: VmCamReadiness {
                authority_id: "fixture-authority".into(),
                binding: SelectedAccountBinding {
                    provider_id: "claude-code".into(),
                    account_id: "fixture-private-account".into(),
                    account_incarnation: "fixture-incarnation".into(),
                    selection_revision: 1,
                },
                metadata_bridge_ready: true,
                catalog_observed: false,
                execution_support: super::super::VmCamExecutionSupport::HostBrokerRequired,
                vm_execution_ready: false,
            },
            catalog: None,
            host_broker: Some(HostBrokerDoctor {
                state: VmHostBrokerState::CatalogUnobserved,
                relay_deadline_unix_millis: None,
            }),
        }
    }

    fn observe(packet: &DoctorPacket, route_ready: bool) -> Result<DoctorObservation> {
        read_doctor_observation_with_route(serde_json::to_vec(packet)?.as_slice(), || route_ready)
    }

    #[test]
    fn lima_cam_doctor_reports_binding_without_account_identifiers() -> Result<()> {
        let packet = diagnostic_packet();
        let serialized = serde_json::to_vec(&packet)?;
        let observation = read_doctor_observation_with_route(serialized.as_slice(), || true)?;
        let report = serde_json::to_string(&observation)?;
        assert_eq!(observation.provider_id, "claude-code");
        assert!(observation.metadata_bridge_ready);
        assert!(!observation.catalog_observed);
        assert!(observation.host_signed_in);
        assert!(!observation.guest_login_required);
        assert!(!observation.vm_execution_ready);
        assert!(observation.catalog_sha256.is_none());
        assert_eq!(
            observation.host_broker_state,
            Some(VmHostBrokerState::CatalogUnobserved)
        );
        assert_eq!(
            observation.execution_state,
            VmExecutionState::CatalogUnobserved
        );
        assert!(observation.relay_route_ready);
        assert!(!report.contains("fixture-private-account"));
        assert!(!report.contains("fixture-incarnation"));
        Ok(())
    }

    #[test]
    fn lima_cam_doctor_refuses_unsubstantiated_catalog_or_execution() -> Result<()> {
        let mut packet = diagnostic_packet();
        packet.readiness.catalog_observed = true;
        assert!(observe(&packet, true).is_err());
        packet.readiness.catalog_observed = false;
        packet.readiness.vm_execution_ready = true;
        assert!(observe(&packet, true).is_err());
        packet.readiness.vm_execution_ready = false;
        // A host-ready claim needs a catalog and a relay deadline.
        packet.host_broker = Some(HostBrokerDoctor {
            state: VmHostBrokerState::HostReady,
            relay_deadline_unix_millis: Some(1),
        });
        assert!(observe(&packet, true).is_err());
        packet.host_broker = Some(HostBrokerDoctor {
            state: VmHostBrokerState::HostSignInRequired,
            relay_deadline_unix_millis: Some(1),
        });
        assert!(observe(&packet, true).is_err());
        // Impossible broker states on a brokered provider are refused.
        for impossible in [
            VmHostBrokerState::GuestLoginRequired,
            VmHostBrokerState::Unsupported,
            VmHostBrokerState::Offline,
        ] {
            packet.host_broker = Some(HostBrokerDoctor {
                state: impossible,
                relay_deadline_unix_millis: None,
            });
            assert!(observe(&packet, true).is_err(), "{impossible:?}");
        }
        // Brokered providers must carry host custody evidence.
        packet.host_broker = None;
        assert!(observe(&packet, true).is_err());
        Ok(())
    }

    #[test]
    fn lima_cam_doctor_requires_host_custody_and_guest_route_for_execution() -> Result<()> {
        let mut packet = diagnostic_packet();
        packet.host_broker = Some(HostBrokerDoctor {
            state: VmHostBrokerState::HostSignInRequired,
            relay_deadline_unix_millis: None,
        });
        let signed_out = observe(&packet, true)?;
        assert_eq!(
            signed_out.host_broker_state,
            Some(VmHostBrokerState::HostSignInRequired)
        );
        assert_eq!(
            signed_out.execution_state,
            VmExecutionState::HostSignInRequired
        );
        assert!(!signed_out.host_signed_in);
        assert!(!signed_out.guest_login_required);
        assert!(!signed_out.vm_execution_ready);
        let unrouted = observe(&diagnostic_packet(), false)?;
        assert!(!unrouted.relay_route_ready && !unrouted.vm_execution_ready);
        assert!(unrouted.host_signed_in);
        Ok(())
    }

    #[test]
    fn lima_cam_doctor_classifies_all_guest_login_providers_and_refuses_broker_claims() -> Result<()>
    {
        for provider in [
            "codex-cli",
            "gemini-cli",
            "grok-cli",
            "cursor",
            "antigravity-cli",
            "vibe-cli",
            "github-copilot",
        ] {
            let mut packet = DoctorPacket {
                readiness: VmCamReadiness {
                    authority_id: "fixture-authority".into(),
                    binding: SelectedAccountBinding {
                        provider_id: provider.into(),
                        account_id: "fixture-private-account".into(),
                        account_incarnation: "fixture-incarnation".into(),
                        selection_revision: 3,
                    },
                    metadata_bridge_ready: true,
                    catalog_observed: false,
                    execution_support: super::super::VmCamExecutionSupport::GuestLoginRequired,
                    vm_execution_ready: false,
                },
                catalog: None,
                host_broker: None,
            };
            let obs = observe(&packet, true)?;
            assert_eq!(obs.provider_id, provider);
            assert!(obs.metadata_bridge_ready);
            assert!(!obs.catalog_observed);
            assert!(!obs.host_signed_in);
            assert!(obs.guest_login_required);
            assert_eq!(obs.host_broker_state, None);
            assert_eq!(obs.execution_state, VmExecutionState::GuestLoginRequired);
            assert!(!obs.relay_route_ready);
            assert!(!obs.vm_execution_ready);
            let encoded = serde_json::to_string(&obs)?;
            assert!(!encoded.contains("fixture-private-account"));
            assert!(!encoded.contains("fixture-incarnation"));

            // Guest-login providers must never carry host broker custody claims.
            packet.host_broker = Some(HostBrokerDoctor {
                state: VmHostBrokerState::GuestLoginRequired,
                relay_deadline_unix_millis: None,
            });
            assert!(observe(&packet, true).is_err(), "{provider}");
        }
        Ok(())
    }

    #[test]
    fn plan_bridge_action_covers_all_supported_providers_and_distinguishes_guest_auth() {
        assert_eq!(
            plan_bridge_action("doctor", "claude-code").unwrap(),
            BridgeAction::Doctor
        );
        assert_eq!(
            plan_bridge_action("run", "claude-code").unwrap(),
            BridgeAction::RunBroker
        );
        for provider in [
            "codex-cli",
            "gemini-cli",
            "grok-cli",
            "cursor",
            "antigravity-cli",
            "vibe-cli",
            "github-copilot",
        ] {
            assert_eq!(
                plan_bridge_action("doctor", provider).unwrap(),
                BridgeAction::Doctor,
                "{provider}"
            );
            let run_err = plan_bridge_action("run", provider).unwrap_err().to_string();
            assert!(
                run_err.contains(provider)
                    && run_err.contains("separately authenticated, CAM-managed guest account")
                    && run_err.contains("unset MARS_LIMA_CAM_PROVIDER"),
                "{provider}: {run_err}"
            );
            for passthrough in ["plan", "status", "steer", "feedback", "collect"] {
                assert_eq!(
                    plan_bridge_action(passthrough, provider).unwrap(),
                    BridgeAction::Passthrough
                );
            }
        }
        assert!(plan_bridge_action("doctor", "future-runtime").is_err());
        assert!(plan_bridge_action("run", "future-runtime").is_err());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn host_doctor_packet_pipeline_covers_all_providers_and_offline_refusal() -> Result<()> {
        use coding_agent_manager_lib::account_authority::{
            claude_credential::now_unix_millis, vm_relay::MAX_RELAY_LIFETIME_MILLIS,
            StoredAccountRegistry,
        };
        use coding_agent_manager_lib::model::{AuthKind, StoredAccountMaterial};
        use coding_agent_manager_lib::{paths, providers};
        use std::fs::{self, OpenOptions};
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

        let temp = tempfile::tempdir()?;
        let missing = StoredAccountRegistry::new(temp.path().join("absent/stored-accounts.json"));
        // Offline / unknown network profiles refuse before touching metadata.
        for profile in ["none", "unknown"] {
            assert!(prepare_doctor_packet_from_registry(&missing, "claude-code", profile).is_err());
            assert!(prepare_doctor_packet_from_registry(&missing, "vibe-cli", profile).is_err());
        }
        assert!(!temp.path().join("absent").exists());

        let registry = StoredAccountRegistry::new(paths::stored_accounts_path(temp.path()));
        // Register and select all 7 guest-login providers.
        for (provider, auth_kind, material) in [
            (
                "codex-cli",
                AuthKind::OAuth,
                StoredAccountMaterial::VendorHome,
            ),
            (
                "gemini-cli",
                AuthKind::ApiKey,
                StoredAccountMaterial::CredentialStore,
            ),
            (
                "grok-cli",
                AuthKind::OAuth,
                StoredAccountMaterial::VendorHome,
            ),
            ("cursor", AuthKind::OAuth, StoredAccountMaterial::VendorHome),
            (
                "antigravity-cli",
                AuthKind::OAuth,
                StoredAccountMaterial::VendorHome,
            ),
            (
                "vibe-cli",
                AuthKind::ApiKey,
                StoredAccountMaterial::CredentialStore,
            ),
            (
                "github-copilot",
                AuthKind::OAuth,
                StoredAccountMaterial::CredentialStore,
            ),
        ] {
            registry.begin_add(provider, "private-acct", "Work", auth_kind, material)?;
            registry.complete_add(provider, "private-acct")?;
            registry.select_complete_revision(provider, "private-acct", None)?;

            let attachment = prepare_doctor_packet_from_registry(&registry, provider, "egress")?;
            assert_eq!(attachment.flag, "--lima-cam-observation-stdin");
            let obs = read_doctor_observation_with_route(attachment.packet.as_slice(), || true)?;
            assert_eq!(obs.provider_id, provider);
            assert!(obs.metadata_bridge_ready);
            assert!(!obs.host_signed_in);
            assert!(obs.guest_login_required);
            assert_eq!(obs.host_broker_state, None);
            assert_eq!(obs.execution_state, VmExecutionState::GuestLoginRequired);
            assert!(!obs.relay_route_ready);
            assert!(!obs.vm_execution_ready);
            let report = serde_json::to_string(&obs)?;
            assert!(!report.contains("private-acct"));
        }

        // Unselected Claude fails closed with actionable message, never falling back.
        let unselected_err =
            prepare_doctor_packet_from_registry(&registry, "claude-code", "egress")
                .err()
                .expect("unselected claude must fail")
                .to_string();
        assert!(unselected_err.contains("ambient guest login is refused"));

        // Selected Claude without credentials -> HostSignInRequired.
        registry.begin_add(
            "claude-code",
            "private-claude",
            "Claude",
            AuthKind::OAuth,
            StoredAccountMaterial::VendorHome,
        )?;
        registry.complete_add("claude-code", "private-claude")?;
        registry.select_complete_revision("claude-code", "private-claude", None)?;
        let signed_out_att =
            prepare_doctor_packet_from_registry(&registry, "claude-code", "egress")?;
        let signed_out =
            read_doctor_observation_with_route(signed_out_att.packet.as_slice(), || true)?;
        assert!(!signed_out.host_signed_in);
        assert!(!signed_out.catalog_observed);
        assert_eq!(
            signed_out.host_broker_state,
            Some(VmHostBrokerState::HostSignInRequired)
        );
        assert_eq!(
            signed_out.execution_state,
            VmExecutionState::HostSignInRequired
        );
        assert!(!signed_out.vm_execution_ready);

        // Signed-in Claude without catalog -> CatalogUnobserved (host_signed_in = true).
        let home = providers::managed_account_dir(temp.path(), "claude-code", "private-claude");
        fs::create_dir_all(&home)?;
        fs::set_permissions(&home, fs::Permissions::from_mode(0o700))?;
        let secret_token = "synthetic-oauth-secret-must-never-leak";
        let secret_refresh = "synthetic-refresh-secret-must-never-leak";
        let cred_file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(home.join(".credentials.json"))?;
        serde_json::to_writer(
            cred_file,
            &serde_json::json!({
                "claudeAiOauth": {
                    "accessToken": secret_token,
                    "refreshToken": secret_refresh,
                    "expiresAt": now_unix_millis()? + MAX_RELAY_LIFETIME_MILLIS,
                }
            }),
        )?;
        let no_cat_att = prepare_doctor_packet_from_registry(&registry, "claude-code", "egress")?;
        let no_cat = read_doctor_observation_with_route(no_cat_att.packet.as_slice(), || true)?;
        assert!(no_cat.host_signed_in);
        assert!(!no_cat.catalog_observed);
        assert_eq!(
            no_cat.host_broker_state,
            Some(VmHostBrokerState::CatalogUnobserved)
        );
        assert_eq!(no_cat.execution_state, VmExecutionState::CatalogUnobserved);
        assert!(!no_cat.vm_execution_ready);

        // Signed-in Claude with managed catalog -> HostSignedIn (no route) / VmExecutionReady (route).
        let cat_dir = home.join("cache/model-catalog");
        fs::create_dir_all(&cat_dir)?;
        fs::write(
            cat_dir.join("managed.json"),
            serde_json::to_vec(&serde_json::json!({
                "version": 2,
                "fetchedAt": 1_797_889_531_499i64,
                "catalog": {
                    "surface": "cc",
                    "config": {
                        "models": [{
                            "id": "claude-fixture",
                            "section": "main",
                            "thinking": {
                                "type": "effort",
                                "effort_options": [{"id": "high"}]
                            },
                            "runtime": {"effort_levels": ["high"], "default_effort": "high"}
                        }]
                    }
                }
            }))?,
        )?;
        let ready_att = prepare_doctor_packet_from_registry(&registry, "claude-code", "egress")?;
        let raw_packet = std::str::from_utf8(&ready_att.packet)?;
        assert!(!raw_packet.contains(secret_token));
        assert!(!raw_packet.contains(secret_refresh));

        let unrouted = read_doctor_observation_with_route(ready_att.packet.as_slice(), || false)?;
        assert!(unrouted.host_signed_in);
        assert!(unrouted.catalog_observed);
        assert_eq!(
            unrouted.host_broker_state,
            Some(VmHostBrokerState::HostReady)
        );
        assert_eq!(unrouted.execution_state, VmExecutionState::HostSignedIn);
        assert!(!unrouted.relay_route_ready);
        assert!(!unrouted.vm_execution_ready);

        let routed = read_doctor_observation_with_route(ready_att.packet.as_slice(), || true)?;
        assert!(routed.host_signed_in);
        assert!(routed.catalog_observed);
        assert_eq!(routed.host_broker_state, Some(VmHostBrokerState::HostReady));
        assert_eq!(routed.execution_state, VmExecutionState::VmExecutionReady);
        assert!(routed.relay_route_ready);
        assert!(routed.vm_execution_ready);
        let obs_json = serde_json::to_string(&routed)?;
        for secret in ["private-claude", secret_token, secret_refresh] {
            assert!(!obs_json.contains(secret), "leaked {secret}");
        }
        Ok(())
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn host_session_supports_auto_pin_policies_and_additive_run_attachment() -> Result<()> {
        use coding_agent_manager_lib::account_authority::{
            claude_credential::now_unix_millis,
            vm_relay::{VmRunPacket, MAX_RELAY_LIFETIME_MILLIS},
            StoredAccountRegistry,
        };
        use coding_agent_manager_lib::account_selection::SelectionPolicyStore;
        use coding_agent_manager_lib::model::{AuthKind, StoredAccountMaterial};
        use coding_agent_manager_lib::{paths, providers};
        use std::fs::{self, OpenOptions};
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

        let temp = tempfile::tempdir()?;
        let missing = StoredAccountRegistry::new(temp.path().join("absent/stored-accounts.json"));
        assert!(try_prepare_additive_run_packet_from_registry(&missing, "egress").is_none());
        assert!(validate_network_profile(None).is_ok_and(|p| p == "egress"));
        assert!(validate_network_profile(Some("egress")).is_ok());
        assert!(validate_network_profile(Some("apple_nat")).is_ok());
        assert!(validate_network_profile(Some("none")).is_err());
        assert!(validate_network_profile(Some("bogus")).is_err());

        let registry = StoredAccountRegistry::new(paths::stored_accounts_path(temp.path()));
        // Complete account with legacy is_selected == false succeeds in Auto mode.
        registry.begin_add(
            "claude-code",
            "auto-claude",
            "Auto Claude",
            AuthKind::OAuth,
            StoredAccountMaterial::VendorHome,
        )?;
        registry.complete_add("claude-code", "auto-claude")?;
        assert!(registry.selected_binding("claude-code")?.is_none());

        let home = providers::managed_account_dir(temp.path(), "claude-code", "auto-claude");
        fs::create_dir_all(&home)?;
        fs::set_permissions(&home, fs::Permissions::from_mode(0o700))?;
        let cred_file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(home.join(".credentials.json"))?;
        serde_json::to_writer(
            cred_file,
            &serde_json::json!({
                "claudeAiOauth": {
                    "accessToken": "synthetic-auto-token",
                    "refreshToken": "synthetic-auto-refresh",
                    "expiresAt": now_unix_millis()? + MAX_RELAY_LIFETIME_MILLIS,
                }
            }),
        )?;
        let cat_dir = home.join("cache/model-catalog");
        fs::create_dir_all(&cat_dir)?;
        fs::write(
            cat_dir.join("managed.json"),
            serde_json::to_vec(&serde_json::json!({
                "version": 2,
                "fetchedAt": 1_797_889_531_499i64,
                "catalog": {
                    "surface": "cc",
                    "config": {
                        "models": [{
                            "id": "claude-fixture",
                            "section": "main",
                            "thinking": {
                                "type": "effort",
                                "effort_options": [{"id": "high"}]
                            },
                            "runtime": {"effort_levels": ["high"], "default_effort": "high"}
                        }]
                    }
                }
            }))?,
        )?;

        // Additive attachment succeeds on egress and apple_nat with exclusive = false,
        // and silently refuses offline / unknown profiles.
        assert!(try_prepare_additive_run_packet_from_registry(&registry, "none").is_none());
        assert!(try_prepare_additive_run_packet_from_registry(&registry, "unknown").is_none());
        let additive = try_prepare_additive_run_packet_from_registry(&registry, "egress")
            .expect("ready Auto Claude account should attach additively");
        assert_eq!(additive.flag, "--lima-cam-run-stdin");
        let packet: VmRunPacket = serde_json::from_slice(&additive.packet)?;
        assert!(!packet.exclusive);
        assert_eq!(packet.catalog.binding.account_id, "auto-claude");
        drop(additive);

        let apple_nat_doc =
            prepare_doctor_packet_from_registry(&registry, "claude-code", "apple_nat")?;
        let obs = read_doctor_observation_with_route(apple_nat_doc.packet.as_slice(), || true)?;
        assert_eq!(obs.execution_state, VmExecutionState::VmExecutionReady);
        drop(apple_nat_doc);

        // Pinned mode pins exact account and fails closed when pinned account is missing.
        registry.begin_add(
            "claude-code",
            "pinned-claude",
            "Pinned Claude",
            AuthKind::OAuth,
            StoredAccountMaterial::VendorHome,
        )?;
        registry.complete_add("claude-code", "pinned-claude")?;
        let mut policies = SelectionPolicyStore::load(temp.path())?;
        policies.set_pinned("claude-code", "pinned-claude")?;

        let pinned_session = open_host_session_from_registry(&registry, "claude-code", "egress")?;
        assert_eq!(pinned_session.binding().account_id, "pinned-claude");
        drop(pinned_session);

        policies.set_pinned("claude-code", "missing-claude")?;
        assert!(open_host_session_from_registry(&registry, "claude-code", "egress").is_err());
        assert!(try_prepare_additive_run_packet_from_registry(&registry, "egress").is_none());
        Ok(())
    }
}
