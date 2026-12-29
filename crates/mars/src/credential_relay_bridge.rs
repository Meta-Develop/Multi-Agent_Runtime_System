//! Per-guest bindings for the loopback credential relay. NAT callers must
//! forward the advertised gateway port to the host loopback listener.
//! Install the sanitized environment without inheriting the host environment.

use crate::credential_relay::{
    CredentialRelayServer, GuestRelayEnvSpec, RelayProviderKind, RelayServerConfig,
    UpstreamTransport,
};
use crate::darwin_vm::{lifecycle::DarwinVmNetworkProfile, vsock_protocol::GuestExecRequest};
use anyhow::{ensure, Context, Result};
use std::collections::BTreeMap;
use std::fmt;
use std::net::{Ipv4Addr, SocketAddr};

pub static HOST_PROVIDER_SECRET_ENV_VARS: &[&str] = &[
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "XAI_API_KEY",
    "CLAUDE_CODE_OAUTH_TOKEN",
    "CODEX_API_KEY",
    "CODEX_ACCESS_TOKEN",
    "ANTHROPIC_AUTH_TOKEN",
    "DEEPSEEK_API_KEY",
    "MISTRAL_API_KEY",
    "CURSOR_API_KEY",
    "COPILOT_GITHUB_TOKEN",
    "GH_TOKEN",
    "GITHUB_TOKEN",
    "AZURE_OPENAI_API_KEY",
    "OPENROUTER_API_KEY",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "MARS_VIBE_CREDENTIAL_FILE",
    "GROK_AUTH_PATH",
    "MARS_GROK_AUTH_PATH",
    "CODEX_HOME",
    "CLAUDE_CONFIG_DIR",
    "CLAUDE_SECURESTORAGE_CONFIG_DIR",
    "GROK_HOME",
    "GEMINI_CLI_HOME",
    "CURSOR_CONFIG_DIR",
    "DSH_HOME",
    "VIBE_HOME",
];

const BASE_URL_VARS: &[&str] = &[
    "OPENAI_BASE_URL",
    "ANTHROPIC_BASE_URL",
    "GOOGLE_GEMINI_BASE_URL",
    "XAI_BASE_URL",
];

fn relay_controlled(name: &str) -> bool {
    HOST_PROVIDER_SECRET_ENV_VARS
        .iter()
        .chain(BASE_URL_VARS)
        .any(|key| key.eq_ignore_ascii_case(name))
}

/// Preserve unrelated WSLENV entries, including their flags and ordering.
pub fn scrub_wslenv_value(raw_wslenv: &str) -> String {
    raw_wslenv
        .split(':')
        .filter(|entry| {
            let name = entry.split_once('/').map_or(*entry, |(name, _)| name);
            !relay_controlled(name)
        })
        .collect::<Vec<_>>()
        .join(":")
}

/// Pass only a minimal guest-scoped base map, never the raw host process environment.
/// Install the returned pairs inside the guest scope (e.g. `systemd-run --user --scope`).
/// Setting Windows `WSLENV` alone is insufficient.
/// The returned values include a live ephemeral token. Never log the map.
pub fn merge_guest_relay_env(
    base_env: &BTreeMap<String, String>,
    relay_env: &GuestRelayEnvSpec,
) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    for (key, value) in base_env {
        if relay_controlled(key) {
            continue;
        }
        let value = if key.eq_ignore_ascii_case("WSLENV") {
            scrub_wslenv_value(value)
        } else {
            value.clone()
        };
        env.insert(key.clone(), value);
    }
    // The relay generates ASCII tokens. Never install a partial pair.
    if let Ok(pairs) = relay_env.variables() {
        for (key, value) in pairs {
            env.insert(key.to_owned(), value.to_owned());
        }
    }
    env
}

fn private_or_shared(ip: Ipv4Addr) -> bool {
    ip.is_private() || matches!(ip.octets(), [100, 64..=127, _, _])
}

/// Parse the literal authority before any URL normalization can discard
/// userinfo, dot segments, or an explicit default port.
pub fn validate_guest_relay_base_url(raw: &str) -> Result<String> {
    let rest = raw
        .strip_prefix("http://")
        .context("expected HTTP relay origin")?;
    let (host, port) = rest
        .strip_suffix('/')
        .unwrap_or(rest)
        .split_once(':')
        .context("missing relay port")?;
    let ip = host
        .parse::<Ipv4Addr>()
        .context("invalid relay IPv4 address")?;
    ensure!(
        ip == Ipv4Addr::LOCALHOST || private_or_shared(ip),
        "disallowed relay address"
    );
    ensure!(
        port.bytes().all(|b| b.is_ascii_digit()),
        "invalid relay port"
    );
    let port = port.parse::<u16>().context("invalid relay port")?;
    ensure!(port != 0, "zero relay port");
    Ok(format!("http://{ip}:{port}"))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WslRelayAddressMode {
    MirroredLoopback,
    NatHostGateway(Ipv4Addr),
}

impl WslRelayAddressMode {
    fn guest_ip(self) -> Result<Ipv4Addr> {
        match self {
            Self::MirroredLoopback => Ok(Ipv4Addr::LOCALHOST),
            Self::NatHostGateway(ip) => {
                ensure!(private_or_shared(ip), "invalid WSL NAT gateway");
                Ok(ip)
            }
        }
    }
}

struct Binding {
    provider: RelayProviderKind,
    server: CredentialRelayServer,
    guest_base_url: String,
    env: GuestRelayEnvSpec,
}

impl Binding {
    fn start(
        ip: Ipv4Addr,
        config: RelayServerConfig,
        transport: impl UpstreamTransport,
    ) -> Result<Self> {
        let provider = config.provider;
        let server = CredentialRelayServer::start_loopback(config, transport)?;
        let guest_base_url = format!("http://{ip}:{}", server.local_addr().port());
        validate_guest_relay_base_url(&guest_base_url)?;
        let env = server.guest_env(&guest_base_url)?;
        Ok(Self {
            provider,
            server,
            guest_base_url,
            env,
        })
    }

    fn metadata(&self, debug: &mut fmt::DebugStruct<'_, '_>) {
        debug
            .field("provider", &self.provider)
            .field("local_addr", &self.server.local_addr())
            .field("guest_base_url", &self.guest_base_url);
    }
}

pub struct WslRelaySession(Binding);

impl WslRelaySession {
    pub fn start<T: UpstreamTransport>(
        config: RelayServerConfig,
        address_mode: WslRelayAddressMode,
        transport: T,
    ) -> Result<Self> {
        Binding::start(address_mode.guest_ip()?, config, transport).map(Self)
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.0.server.local_addr()
    }
    pub fn guest_base_url(&self) -> &str {
        &self.0.guest_base_url
    }
    pub fn guest_env(&self) -> &GuestRelayEnvSpec {
        &self.0.env
    }

    /// Pass only a minimal guest-scoped base map, never the raw host process environment.
    /// Install the returned pairs inside the guest scope (e.g. `systemd-run --user --scope`).
    /// Setting Windows `WSLENV` alone is insufficient.
    pub fn sanitized_scope_env(
        &self,
        base_env: &BTreeMap<String, String>,
    ) -> BTreeMap<String, String> {
        merge_guest_relay_env(base_env, self.guest_env())
    }

    pub fn shutdown(self) {
        self.0.server.shutdown();
    }
}

impl fmt::Debug for WslRelaySession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut debug = f.debug_struct("WslRelaySession");
        self.0.metadata(&mut debug);
        debug.finish()
    }
}

pub struct DarwinVmRelayBinding {
    binding: Binding,
    credential_handle_ref: String,
}

impl DarwinVmRelayBinding {
    pub fn start<T: UpstreamTransport>(
        incarnation_id: String,
        network_profile: DarwinVmNetworkProfile,
        guest_gateway_ip: Ipv4Addr,
        config: RelayServerConfig,
        transport: T,
    ) -> Result<Self> {
        ensure!(
            network_profile == DarwinVmNetworkProfile::AppleNat,
            "offline Darwin VM network profile 'none' forbids credential relay binding"
        );
        ensure!(
            (1..=64).contains(&incarnation_id.len())
                && incarnation_id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')),
            "invalid Darwin VM incarnation ID"
        );
        ensure!(guest_gateway_ip.is_private(), "invalid Darwin VM gateway");
        let slug = match config.provider {
            RelayProviderKind::OpenAi => "openai",
            RelayProviderKind::Anthropic => "anthropic",
            RelayProviderKind::Gemini => "gemini",
            RelayProviderKind::Xai => "xai",
        };
        Ok(Self {
            binding: Binding::start(guest_gateway_ip, config, transport)?,
            credential_handle_ref: format!("relay-{slug}-{incarnation_id}"),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.binding.server.local_addr()
    }
    pub fn guest_base_url(&self) -> &str {
        &self.binding.guest_base_url
    }
    pub fn credential_handle_ref(&self) -> &str {
        &self.credential_handle_ref
    }
    pub fn guest_env(&self) -> &GuestRelayEnvSpec {
        &self.binding.env
    }

    /// Only the opaque reference travels over the exec protocol.
    pub fn attach_to_exec_request(&self, request: &mut GuestExecRequest) -> Result<()> {
        ensure!(
            request.network_profile == DarwinVmNetworkProfile::AppleNat,
            "relay requires Apple NAT"
        );
        ensure!(
            request.credential_handle_ref.is_none(),
            "credential handle already set"
        );
        ensure!(
            !request.env.keys().any(|name| relay_controlled(name)),
            "relay environment override forbidden"
        );
        request.credential_handle_ref = Some(self.credential_handle_ref.clone());
        if let Err(error) = request.validate() {
            request.credential_handle_ref = None;
            return Err(error);
        }
        Ok(())
    }

    pub fn shutdown(self) {
        self.binding.server.shutdown();
    }
}

impl fmt::Debug for DarwinVmRelayBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut debug = f.debug_struct("DarwinVmRelayBinding");
        self.binding.metadata(&mut debug);
        debug
            .field("credential_handle_ref", &self.credential_handle_ref)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::credential_relay::{
        RedactedSecret, RelayUpstreamError, UpstreamHttpRequest, UpstreamHttpResponse,
    };
    use crate::darwin_vm::vsock_protocol::GuestCgroupLimits;
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::time::Duration;

    const HOST: &str = "fake-host-only-provider-credential";
    const GATEWAY: Ipv4Addr = Ipv4Addr::new(192, 168, 64, 1);
    const NAT: DarwinVmNetworkProfile = DarwinVmNetworkProfile::AppleNat;

    fn config(provider: RelayProviderKind) -> RelayServerConfig {
        RelayServerConfig::new(provider, RedactedSecret::new(HOST).unwrap())
    }

    struct Mock;
    impl UpstreamTransport for Mock {
        fn forward(
            &self,
            request: UpstreamHttpRequest,
        ) -> Result<UpstreamHttpResponse, RelayUpstreamError> {
            assert_eq!(request.credential.expose_secret(), HOST.as_bytes());
            Ok(UpstreamHttpResponse {
                status: 200,
                headers: vec![],
                body: b"upstream-ok".to_vec(),
            })
        }
    }

    #[test]
    fn scrub_preserves_unrelated_entries() {
        assert_eq!(scrub_wslenv_value("PATH/l:OPENAI_API_KEY/u:anthropic_api_key:MARS_STATE/p:GEMINI_API_KEY/p:OpenAi_Base_Url:FOO"),"PATH/l:MARS_STATE/p:FOO");
        assert_eq!(
            scrub_wslenv_value(
                "PATH/l:CODEX_ACCESS_TOKEN/u:DEEPSEEK_API_KEY:MISTRAL_API_KEY/u:CURSOR_API_KEY:COPILOT_GITHUB_TOKEN/u:GH_TOKEN/u:GITHUB_TOKEN/u:AZURE_OPENAI_API_KEY:OPENROUTER_API_KEY:GOOGLE_APPLICATION_CREDENTIALS/p:FOO"
            ),
            "PATH/l:FOO"
        );
        let session = WslRelaySession::start(
            config(RelayProviderKind::OpenAi),
            WslRelayAddressMode::MirroredLoopback,
            Mock,
        )
        .unwrap();
        let mut base = BTreeMap::from([
            ("CODEX_ACCESS_TOKEN".into(), "host-codex-secret".into()),
            ("DEEPSEEK_API_KEY".into(), "host-deepseek-secret".into()),
            ("MISTRAL_API_KEY".into(), "host-mistral-secret".into()),
            ("CURSOR_API_KEY".into(), "host-cursor-secret".into()),
            ("COPILOT_GITHUB_TOKEN".into(), "host-copilot-secret".into()),
            ("GH_TOKEN".into(), "host-gh-secret".into()),
            ("GITHUB_TOKEN".into(), "host-github-secret".into()),
            ("AZURE_OPENAI_API_KEY".into(), "host-azure-secret".into()),
            ("OPENROUTER_API_KEY".into(), "host-openrouter-secret".into()),
            (
                "GOOGLE_APPLICATION_CREDENTIALS".into(),
                r"C:\Users\alice\creds.json".into(),
            ),
            (
                "WSLENV".into(),
                "CODEX_ACCESS_TOKEN/u:COPILOT_GITHUB_TOKEN/u:GOOGLE_APPLICATION_CREDENTIALS/p:KEEP/l".into(),
            ),
        ]);
        let host_paths = [
            "MARS_VIBE_CREDENTIAL_FILE",
            "GROK_AUTH_PATH",
            "MARS_GROK_AUTH_PATH",
            "CODEX_HOME",
            "CLAUDE_CONFIG_DIR",
            "CLAUDE_SECURESTORAGE_CONFIG_DIR",
            "GROK_HOME",
            "GEMINI_CLI_HOME",
            "CURSOR_CONFIG_DIR",
            "DSH_HOME",
            "VIBE_HOME",
        ];
        for key in host_paths {
            assert_eq!(
                scrub_wslenv_value(&format!("KEEP/l:{key}/p:{key}/u")),
                "KEEP/l",
                "leaked {key} through WSLENV"
            );
            base.insert(key.into(), "host-path".into());
        }
        let merged = session.sanitized_scope_env(&base);
        session.shutdown();
        for key in [
            "CODEX_ACCESS_TOKEN",
            "DEEPSEEK_API_KEY",
            "MISTRAL_API_KEY",
            "CURSOR_API_KEY",
            "COPILOT_GITHUB_TOKEN",
            "GH_TOKEN",
            "GITHUB_TOKEN",
            "AZURE_OPENAI_API_KEY",
            "OPENROUTER_API_KEY",
            "GOOGLE_APPLICATION_CREDENTIALS",
        ]
        .into_iter()
        .chain(host_paths)
        {
            assert!(!merged.contains_key(key), "leaked {key}");
        }
        assert_eq!(merged.get("WSLENV").map(String::as_str), Some("KEEP/l"));
        assert_eq!(scrub_wslenv_value(":A/lu::B/p:"), ":A/lu::B/p:");
        for name in HOST_PROVIDER_SECRET_ENV_VARS.iter().chain(BASE_URL_VARS) {
            assert_eq!(
                scrub_wslenv_value(&format!("{}{}", name.to_ascii_lowercase(), "/pw")),
                ""
            );
        }
    }

    #[test]
    fn only_literal_private_origins_with_ports() {
        use WslRelayAddressMode::*;
        assert_eq!(MirroredLoopback.guest_ip().unwrap(), Ipv4Addr::LOCALHOST);
        assert_eq!(
            validate_guest_relay_base_url("http://127.0.0.1:80/").unwrap(),
            "http://127.0.0.1:80"
        );
        for host in [
            "10.0.0.1",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.64.1",
            "100.64.0.1",
            "100.127.255.254",
        ] {
            let ip = host.parse().unwrap();
            assert_eq!(NatHostGateway(ip).guest_ip().unwrap(), ip);
            assert!(validate_guest_relay_base_url(&format!("http://{host}:65535")).is_ok());
        }
        assert!(NatHostGateway(Ipv4Addr::LOCALHOST).guest_ip().is_err());
        for host in [
            "127.0.0.2",
            "169.254.169.254",
            "8.8.8.8",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "100.63.255.255",
            "100.128.0.1",
            "172.32.0.1",
        ] {
            assert!(NatHostGateway(host.parse().unwrap()).guest_ip().is_err());
            assert!(validate_guest_relay_base_url(&format!("http://{host}:1")).is_err());
        }
        for raw in [
            "https://10.0.0.1:1",
            "http://localhost:1",
            "http://[::1]:1",
            "http://127.1:1",
            "http://@10.0.0.1:1",
            "http://user@10.0.0.1:1",
            "http://10.0.0.1",
            "http://10.0.0.1:0",
            "http://10.0.0.1:65536",
            "http://10.0.0.1:+1",
            "http://10.0.0.1:1/..",
            "http://10.0.0.1:1//",
            "http://10.0.0.1:1?",
            "http://10.0.0.1:1#",
        ] {
            assert!(validate_guest_relay_base_url(raw).is_err(), "{raw}");
        }
    }

    #[test]
    fn wsl_scope_authenticates_over_tcp() {
        use RelayProviderKind::*;
        for (provider, key, base, suffix, header) in [
            (
                OpenAi,
                "OPENAI_API_KEY",
                "OPENAI_BASE_URL",
                "/v1",
                "Authorization: Bearer",
            ),
            (
                Anthropic,
                "ANTHROPIC_API_KEY",
                "ANTHROPIC_BASE_URL",
                "",
                "x-api-key:",
            ),
            (
                Gemini,
                "GEMINI_API_KEY",
                "GOOGLE_GEMINI_BASE_URL",
                "",
                "x-goog-api-key:",
            ),
            (
                Xai,
                "XAI_API_KEY",
                "XAI_BASE_URL",
                "/v1",
                "Authorization: Bearer",
            ),
        ] {
            let session = WslRelaySession::start(
                config(provider),
                WslRelayAddressMode::MirroredLoopback,
                Mock,
            )
            .unwrap();
            let addr = session.local_addr();
            let mut inherited: BTreeMap<_, _> = HOST_PROVIDER_SECRET_ENV_VARS
                .iter()
                .chain(BASE_URL_VARS)
                .map(|k| (k.to_ascii_lowercase(), HOST.to_owned()))
                .collect();
            inherited.insert("OPENAI_API_KEY".into(), HOST.into());
            inherited.insert("WsLeNv".into(), "PATH/l:CLAUDE_CODE_OAUTH_TOKEN/u".into());
            inherited.insert("LANG".into(), "C".into());
            let env = session.sanitized_scope_env(&inherited);
            assert_eq!(env.len(), 4);
            assert_eq!(env["WsLeNv"], "PATH/l");
            assert_eq!(env["LANG"], "C");
            assert_eq!(env[base], format!("{}{suffix}", session.guest_base_url()));
            let token = &env[key];
            assert!(!format!("{env:?}").contains(HOST));
            let debug = format!("{session:?} {:?}", session.guest_env());
            assert!(!debug.contains(token) && !debug.contains(HOST));

            let endpoint = session.guest_base_url().strip_prefix("http://").unwrap();
            let mut socket = TcpStream::connect(endpoint).unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            write!(
                socket,
                "GET /v1/models HTTP/1.1\r\nHost: {endpoint}\r\n{header} {token}\r\n\r\n"
            )
            .unwrap();
            let mut response = String::new();
            socket.read_to_string(&mut response).unwrap();
            assert!(response.starts_with("HTTP/1.1 200") && response.ends_with("upstream-ok"));
            session.shutdown();
            assert!(TcpStream::connect(addr).is_err());
        }
    }

    #[test]
    fn nat_advertises_gateway_and_drops_loopback_listener() {
        let session = WslRelaySession::start(
            config(RelayProviderKind::OpenAi),
            WslRelayAddressMode::NatHostGateway(GATEWAY),
            Mock,
        )
        .unwrap();
        let addr = session.local_addr();
        assert!(addr.ip().is_loopback());
        assert_eq!(
            session.guest_base_url(),
            format!("http://{GATEWAY}:{}", addr.port())
        );
        drop(session);
        assert!(TcpStream::connect(addr).is_err());
    }

    fn bind(
        id: &str,
        profile: DarwinVmNetworkProfile,
        ip: Ipv4Addr,
    ) -> Result<DarwinVmRelayBinding> {
        DarwinVmRelayBinding::start(
            id.into(),
            profile,
            ip,
            config(RelayProviderKind::Anthropic),
            Mock,
        )
    }

    #[test]
    fn darwin_rejects_invalid_bindings() {
        assert_eq!(
            bind("vm", DarwinVmNetworkProfile::None, GATEWAY)
                .unwrap_err()
                .to_string(),
            "offline Darwin VM network profile 'none' forbids credential relay binding"
        );
        for id in ["", "a/b", "a b", "é", &"a".repeat(65)] {
            assert!(bind(id, NAT, GATEWAY).is_err());
        }
        for ip in [
            "169.254.169.254",
            "8.8.8.8",
            "127.0.0.1",
            "100.64.0.1",
            "224.0.0.1",
        ] {
            assert!(bind("vm", NAT, ip.parse().unwrap()).is_err());
        }
    }

    #[test]
    fn darwin_exec_attaches_only_a_validated_handle() {
        let binding = bind("vm_1.0-a", NAT, GATEWAY).unwrap();
        let addr = binding.local_addr();
        assert!(addr.ip().is_loopback());
        assert_eq!(
            binding.guest_base_url(),
            format!("http://{GATEWAY}:{}", addr.port())
        );
        assert_eq!(binding.credential_handle_ref(), "relay-anthropic-vm_1.0-a");
        let debug = format!("{binding:?}");
        let [(_, token), (_, url)] = binding.guest_env().variables().unwrap();
        assert_eq!(url, binding.guest_base_url());
        assert!(!debug.contains(token) && !debug.contains(HOST));
        let mut request = GuestExecRequest {
            request_id: "exec-1".into(),
            argv: vec!["/usr/bin/tool".into()],
            working_dir: "/workspace/repo".into(),
            env: BTreeMap::new(),
            limits: GuestCgroupLimits {
                cpu_quota_percent: 200,
                memory_max_bytes: 512 * 1024 * 1024,
                pids_max: 256,
                runtime_timeout_secs: 120,
            },
            network_profile: DarwinVmNetworkProfile::None,
            credential_handle_ref: None,
        };
        assert!(binding.attach_to_exec_request(&mut request).is_err());
        request.network_profile = NAT;
        request.env.insert("OPENAI_API_KEY".into(), HOST.into());
        assert!(binding.attach_to_exec_request(&mut request).is_err());
        request.env.clear();
        request.request_id.clear();
        assert!(binding.attach_to_exec_request(&mut request).is_err());
        assert!(request.credential_handle_ref.is_none());
        request.request_id = "exec-1".into();
        binding.attach_to_exec_request(&mut request).unwrap();
        request.validate().unwrap();
        assert!(request.env.is_empty());
        assert!(binding.attach_to_exec_request(&mut request).is_err());
        assert_eq!(
            request.credential_handle_ref.as_deref(),
            Some(binding.credential_handle_ref())
        );
        binding.shutdown();
        assert!(TcpStream::connect(addr).is_err());
    }
}
