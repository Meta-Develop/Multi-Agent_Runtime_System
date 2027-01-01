//! HTTP transport and lifecycle for the local relay.
//!
//! This module owns only the network boundary. Dialect translation is injected
//! through [`RelayTranslator`], so the HTTP server never depends on a provider
//! adapter and streaming events can be translated without buffering a complete
//! response.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use axum::body::{to_bytes, Body, Bytes};
use axum::extract::{Request, State};
use axum::http::header::{
    ACCEPT, ACCEPT_ENCODING, AUTHORIZATION, CONNECTION, CONTENT_ENCODING, CONTENT_LENGTH,
    CONTENT_TYPE, EXPECT, HOST, RETRY_AFTER, TRANSFER_ENCODING, VIA, WWW_AUTHENTICATE,
};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, Response, StatusCode, Version};
use axum::response::IntoResponse;
use axum::routing::any;
use axum::Router;
use futures_util::stream::{self, Stream};
use futures_util::StreamExt;
use serde_json::json;
use subtle::ConstantTimeEq;
use time::{Duration as TimeDuration, OffsetDateTime};
use tokio::net::TcpListener;
use tokio::sync::{oneshot, Mutex};
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use super::{
    translate_request, translate_response, RelayConfig, SourceEvent,
    StreamTranslator as CoreStreamTranslator, TranslatedEvent, TranslatedRequest,
    TranslationContext, WireFormat,
};
use crate::account_authority::{validate_account_incarnation, SelectedUseLease};
use crate::account_limits::{AccountLimits, AccountLimitsStore};
use crate::error::{Error, Result};
use crate::model::{ProviderQuotaList, QuotaListOutcome, RelaySettings, RelayStatus, RouteRule};
use crate::providers;
use crate::quota_cache::{
    classify_rate_limit_headers, global_observed_quota_cache, parse_rate_limit_reset_deadline,
    parse_retry_after_deadline, relay_quota_cache, ObservedQuotaCache, ParsedRateLimitHeaders,
};
use crate::reset_override::ResetOverrideStore;
use crate::router::{
    reasoning_budget_is_valid, validate_rules, AccountLimitsHandle, RouteAccount, RouteError,
    RouteSelection, RouterState,
};
use crate::storage::Secret;

const MAX_REQUEST_BYTES: usize = 64 * 1024 * 1024;
const MAX_RESPONSE_BYTES: usize = 64 * 1024 * 1024;
const MAX_VM_REQUEST_BYTES: usize = 8 * 1024 * 1024;
const MAX_VM_USERINFO_RESPONSE_BYTES: usize = 1024 * 1024;
const MAX_STREAM_EVENT_BYTES: usize = 1024 * 1024;
const MAX_RELAY_HOPS: usize = 16;
const SHUTDOWN_GRACE: Duration = Duration::from_secs(2);
const VM_STRIPPED_TENANT_HEADERS: [&str; 8] = [
    "x-external-organization-id",
    "x-external-workspace-id",
    "openai-organization",
    "openai-project",
    "chatgpt-account-id",
    "copilot-integration-id",
    "editor-version",
    "openai-intent",
];

const PREFIXES: [&str; 6] = [
    "/v1/chat/completions",
    "/v1/responses",
    "/v1/images/generations",
    "/v1/messages",
    "/v1beta/models/*:generateContent",
    "/v1beta/models/*:streamGenerateContent",
];

const UPSTREAM_URL_ENV: &str = "CODING_AGENT_MANAGER_RELAY_UPSTREAM_URL";
const UPSTREAM_DIALECT_ENV: &str = "CODING_AGENT_MANAGER_RELAY_UPSTREAM_DIALECT";
const UPSTREAM_MODEL_ENV: &str = "CODING_AGENT_MANAGER_RELAY_UPSTREAM_MODEL";
const UPSTREAM_AUTH_HEADER_ENV: &str = "CODING_AGENT_MANAGER_RELAY_UPSTREAM_AUTH_HEADER";
const UPSTREAM_AUTH_TOKEN_ENV: &str = "CODING_AGENT_MANAGER_RELAY_UPSTREAM_AUTH_TOKEN";
const ROUTED_TARGET_ENV_PREFIX: &str = "CODING_AGENT_MANAGER_RELAY_TARGET_";
const ANTHROPIC_VERSION: &str = "2023-06-01";
const ROUTE_FALLBACK_THROTTLE: TimeDuration = TimeDuration::seconds(60);
/// Translates the three independent protocol surfaces used by the transport.
///
/// Streaming creates one bounded, metadata-only session per upstream response.
/// The HTTP layer owns SSE decoding/framing and the session translates decoded
/// source events into zero or more target events without buffering content.
pub trait RelayTranslator: Send + Sync + 'static {
    fn request(
        &self,
        from: WireFormat,
        to: WireFormat,
        context: TranslationContext<'_>,
        body: &[u8],
    ) -> Result<TranslatedRequest>;

    fn response(&self, from: WireFormat, to: WireFormat, body: &[u8]) -> Result<Vec<u8>>;

    fn stream(&self, from: WireFormat, to: WireFormat) -> Box<dyn RelayStreamTranslator>;
}

/// One metadata-only translator session per upstream response.
pub trait RelayStreamTranslator: Send + 'static {
    fn translate(&mut self, event: SourceEvent<'_>) -> Result<Vec<TranslatedEvent>>;
}

/// Built-in adapter to the relay core's pure body translators and bounded
/// per-response streaming translator.
pub struct CoreTranslator;

impl RelayTranslator for CoreTranslator {
    fn request(
        &self,
        from: WireFormat,
        to: WireFormat,
        context: TranslationContext<'_>,
        body: &[u8],
    ) -> Result<TranslatedRequest> {
        translate_request(from, to, context, body)
    }

    fn response(&self, from: WireFormat, to: WireFormat, body: &[u8]) -> Result<Vec<u8>> {
        translate_response(from, to, body)
    }

    fn stream(&self, from: WireFormat, to: WireFormat) -> Box<dyn RelayStreamTranslator> {
        Box::new(CoreStreamTranslator::new(from, to))
    }
}

impl RelayStreamTranslator for CoreStreamTranslator {
    fn translate(&mut self, event: SourceEvent<'_>) -> Result<Vec<TranslatedEvent>> {
        CoreStreamTranslator::translate(self, event)
    }
}

/// Credential attached to the configured upstream request.
///
/// Deliberately implements neither `Debug`, `Display`, `Serialize`, nor
/// `Clone`. The shared storage-layer [`Secret`] remains the one greppable
/// secret representation; the relay never calls a credential store directly.
pub enum RelayUpstreamAuth {
    Bearer(Secret),
    Header { name: HeaderName, value: Secret },
}

impl RelayUpstreamAuth {
    pub fn bearer(secret: Secret) -> Self {
        Self::Bearer(secret)
    }

    pub fn header(name: &str, secret: Secret) -> Result<Self> {
        let name = HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| relay_error("upstream credential header name is invalid"))?;
        if is_reserved_protocol_header(&name) {
            return Err(relay_error(
                "upstream credential header name is not allowed",
            ));
        }
        let auth = Self::Header {
            name,
            value: secret,
        };
        validate_upstream_auth(&auth)?;
        Ok(auth)
    }
}

/// Fixed upstream chosen by the core routing/account layer.
///
/// Only a fixed, explicitly configured base URL is accepted. The server appends
/// a path chosen from the target dialect; it never appends the inbound path or
/// query, so a client cannot turn the relay into an open proxy. This type is
/// intentionally not serializable or debuggable; its optional credential must
/// never cross IPC or enter diagnostics.
pub struct RelayTarget {
    base_url: reqwest::Url,
    dialect: WireFormat,
    target_model: Option<String>,
    auth: Option<RelayUpstreamAuth>,
}

impl RelayTarget {
    pub fn new(endpoint: &str, dialect: WireFormat) -> Result<Self> {
        let base_url = reqwest::Url::parse(endpoint)
            .map_err(|_| relay_error("relay upstream endpoint is invalid"))?;
        validate_upstream_endpoint(&base_url)?;
        Ok(Self {
            base_url,
            dialect,
            target_model: None,
            auth: None,
        })
    }

    pub fn with_target_model(mut self, target_model: impl Into<String>) -> Result<Self> {
        let target_model = target_model.into();
        if target_model.trim().is_empty() {
            return Err(relay_error("relay target model must be nonempty"));
        }
        self.target_model = Some(target_model);
        Ok(self)
    }

    pub fn with_auth(mut self, auth: RelayUpstreamAuth) -> Result<Self> {
        validate_upstream_auth(&auth)?;
        self.auth = Some(auth);
        Ok(self)
    }

    /// True when this upstream endpoint targets the relay's own listener
    /// `(listener_ip, listener_port)` directly (including RFC 6761 §6.3
    /// localhost names and wildcard/unspecified bind addresses).
    pub fn targets_listener(&self, listener_ip: IpAddr, listener_port: u16) -> bool {
        endpoint_targets_listener(&self.base_url, listener_ip, listener_port)
    }

    /// Read the optional legacy singleton upstream from
    /// `CODING_AGENT_MANAGER_RELAY_UPSTREAM_*` process environment variables.
    ///
    /// Returns `Ok(None)` when no endpoint is configured. Errors never contain
    /// variable values.
    pub fn from_environment() -> Result<Option<Self>> {
        let endpoint = match std::env::var(UPSTREAM_URL_ENV) {
            Ok(value) if !value.is_empty() => value,
            Ok(_) | Err(std::env::VarError::NotPresent) => return Ok(None),
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err(relay_error("relay upstream endpoint is not Unicode"));
            }
        };
        let dialect = match std::env::var(UPSTREAM_DIALECT_ENV) {
            Ok(value) => parse_dialect(&value)?,
            Err(std::env::VarError::NotPresent) => {
                return Err(relay_error("relay upstream dialect is not configured"));
            }
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err(relay_error("relay upstream dialect is not Unicode"));
            }
        };
        let mut target = Self::new(&endpoint, dialect)?;
        match std::env::var(UPSTREAM_MODEL_ENV) {
            Ok(model) if !model.is_empty() => target = target.with_target_model(model)?,
            Ok(_) | Err(std::env::VarError::NotPresent) => {}
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err(relay_error("relay upstream model is not Unicode"));
            }
        }
        let auth_header = optional_environment_value(UPSTREAM_AUTH_HEADER_ENV)?;
        let auth_token = optional_environment_value(UPSTREAM_AUTH_TOKEN_ENV)?;
        target = apply_environment_auth(target, auth_header, auth_token)?;
        Ok(Some(target))
    }
}

/// One explicitly configured account target available to routing rules.
///
/// The account identity is non-secret, but the target can contain a credential,
/// so this binding deliberately implements neither `Debug` nor `Serialize`.
/// A rule selects the provider, and the router requires at least one binding
/// for that provider (and no duplicated `(provider, account)` pair) before any
/// request can be sent. With several bindings the router ranks them by usage.
pub struct RoutedRelayTarget {
    provider_id: String,
    account_id: String,
    account_incarnation: Option<String>,
    selected_use_lease: Option<SelectedUseLease>,
    account_limits: AccountLimits,
    /// Durable limits document this target's limits came from; the running
    /// relay re-reads it whenever the file changes.
    limits_source: Option<std::path::PathBuf>,
    target: Arc<RelayTarget>,
}

impl RoutedRelayTarget {
    pub fn new(
        provider_id: impl Into<String>,
        account_id: impl Into<String>,
        target: RelayTarget,
    ) -> Result<Self> {
        let provider_id = provider_id.into();
        let account_id = account_id.into();
        if provider_id.trim().is_empty() || account_id.trim().is_empty() {
            return Err(relay_error(
                "routed relay target provider and account ids must be nonempty",
            ));
        }
        Ok(Self {
            provider_id,
            account_id,
            account_incarnation: None,
            selected_use_lease: None,
            account_limits: AccountLimits::default(),
            limits_source: None,
            target: Arc::new(target),
        })
    }

    /// Follow the durable limits document at `path`: a running relay re-reads it
    /// before routing whenever it changes, so a change made by any process (for
    /// example the CLI) applies without a relay restart.
    pub fn with_limits_source(mut self, path: impl Into<std::path::PathBuf>) -> Self {
        self.limits_source = Some(path.into());
        self
    }

    /// Enforce operator soft/hard thresholds and a reserve floor for this
    /// account during automatic selection. Invalid limits are rejected.
    pub fn with_account_limits(mut self, limits: AccountLimits) -> Result<Self> {
        limits.validate()?;
        self.account_limits = limits;
        Ok(self)
    }

    /// Bind this target to one exact managed-account incarnation so quota
    /// reads, live response-header snapshots, and HTTP 429 cooldown deadlines
    /// stay scoped strictly to that incarnation.
    pub fn with_account_incarnation(mut self, incarnation: impl Into<String>) -> Result<Self> {
        let incarnation = incarnation.into();
        validate_account_incarnation(&incarnation).map_err(|_| {
            relay_error(
                "routed relay target account incarnation must be a valid 32-character lowercase hex identifier",
            )
        })?;
        self.account_incarnation = Some(incarnation);
        Ok(self)
    }

    pub(crate) fn with_selected_use_lease(mut self, lease: SelectedUseLease) -> Result<Self> {
        if self.account_incarnation.is_none() {
            return Err(relay_error(
                "selected-use lease requires an incarnation-bound routed relay target",
            ));
        }
        self.selected_use_lease = Some(lease);
        Ok(self)
    }

    pub fn provider_id(&self) -> &str {
        &self.provider_id
    }

    pub fn account_id(&self) -> &str {
        &self.account_id
    }

    pub fn account_incarnation(&self) -> Option<&str> {
        self.account_incarnation.as_deref()
    }

    pub fn dialect(&self) -> WireFormat {
        self.target.dialect
    }

    pub fn targets_listener(&self, listener_ip: IpAddr, listener_port: u16) -> bool {
        self.target.targets_listener(listener_ip, listener_port)
    }
}

/// Supplies one secret-free M4 quota snapshot for a routed request.
///
/// Implementations must return provider outcomes rather than fabricate a
/// utilization when no signal exists. The relay calls this exactly once per
/// request and the router validates every numeric snapshot before using it.
pub trait RelayQuotaSource: Send + Sync + 'static {
    fn snapshot(&self) -> Vec<ProviderQuotaList>;

    /// Incarnation-scoped snapshot for the exact `(provider_id, account_id, incarnation)`
    /// bindings currently routed by the relay. Defaults to [`Self::snapshot`] for
    /// custom/test quota sources.
    fn snapshot_for_incarnations(
        &self,
        bound_accounts: &[(String, String, Option<String>)],
    ) -> Vec<ProviderQuotaList> {
        let _ = bound_accounts;
        self.snapshot()
    }

    /// Backing [`ObservedQuotaCache`] shared by this quota source, if any.
    ///
    /// Returning `Some(cache)` guarantees that routed relay constructors record
    /// live upstream response headers into the exact same cache read during
    /// quota-aware route selection.
    fn observed_quota_cache(&self) -> Option<Arc<ObservedQuotaCache>> {
        None
    }
}

/// Production quota source backed strictly by an injected in-memory disposable
/// [`ObservedQuotaCache`] (populated by account-scoped refreshes and live HTTP
/// response headers). Never spawns blocking subprocesses on the async HTTP path.
pub struct AdapterQuotaSource {
    cache: Arc<ObservedQuotaCache>,
}

impl Default for AdapterQuotaSource {
    fn default() -> Self {
        Self::new(global_observed_quota_cache())
    }
}

impl AdapterQuotaSource {
    /// Construct a production quota source reading from the exact shared
    /// `cache` that receives relay response-header observations.
    pub fn new(cache: Arc<ObservedQuotaCache>) -> Self {
        Self { cache }
    }
}

impl RelayQuotaSource for AdapterQuotaSource {
    fn snapshot(&self) -> Vec<ProviderQuotaList> {
        let now = OffsetDateTime::now_utc();
        providers::registry()
            .into_iter()
            .map(|adapter| {
                let provider_id = adapter.id();
                // Without incarnation bindings, only expose unbound observations (`None`).
                let snapshots =
                    self.cache
                        .snapshots_for_provider_incarnations_at(provider_id, &[], now);
                ProviderQuotaList {
                    provider_id: provider_id.to_owned(),
                    plan_label: None,
                    plan_account_id: None,
                    plan_account_incarnation: None,
                    outcome: if snapshots.is_empty() {
                        QuotaListOutcome::NoSignal
                    } else {
                        QuotaListOutcome::Available
                    },
                    snapshots,
                }
            })
            .collect()
    }

    fn snapshot_for_incarnations(
        &self,
        bound_accounts: &[(String, String, Option<String>)],
    ) -> Vec<ProviderQuotaList> {
        let now = OffsetDateTime::now_utc();
        let mut by_provider: HashMap<&str, Vec<crate::model::QuotaSnapshot>> = HashMap::new();
        for (provider_id, account_id, incarnation) in bound_accounts {
            let snapshots = self.cache.snapshots_for_account_incarnation_at(
                provider_id,
                account_id,
                incarnation.as_deref(),
                now,
            );
            by_provider
                .entry(provider_id.as_str())
                .or_default()
                .extend(snapshots);
        }
        providers::registry()
            .into_iter()
            .map(|adapter| {
                let provider_id = adapter.id();
                let snapshots = by_provider.remove(provider_id).unwrap_or_default();
                ProviderQuotaList {
                    provider_id: provider_id.to_owned(),
                    plan_label: None,
                    plan_account_id: None,
                    plan_account_incarnation: None,
                    outcome: if snapshots.is_empty() {
                        QuotaListOutcome::NoSignal
                    } else {
                        QuotaListOutcome::Available
                    },
                    snapshots,
                }
            })
            .collect()
    }

    fn observed_quota_cache(&self) -> Option<Arc<ObservedQuotaCache>> {
        Some(Arc::clone(&self.cache))
    }
}

fn optional_environment_value(name: &str) -> Result<Option<String>> {
    match std::env::var(name) {
        Ok(value) => Ok(Some(value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(relay_error(
            "relay upstream environment value is not Unicode",
        )),
    }
}

fn apply_environment_auth(
    target: RelayTarget,
    header: Option<String>,
    token: Option<String>,
) -> Result<RelayTarget> {
    let Some(token) = token else {
        return if header.is_some() {
            Err(relay_error(
                "relay upstream auth header is set without an auth token",
            ))
        } else {
            Ok(target)
        };
    };
    if token.is_empty() {
        return Err(relay_error("relay upstream auth token must be nonempty"));
    }
    let secret = Secret::new(token.into_bytes());
    let auth = match header.as_deref() {
        None => RelayUpstreamAuth::bearer(secret),
        Some(name) if name.eq_ignore_ascii_case("authorization") => {
            RelayUpstreamAuth::bearer(secret)
        }
        Some(name) => RelayUpstreamAuth::header(name, secret)?,
    };
    target.with_auth(auth)
}

fn validate_upstream_endpoint(endpoint: &reqwest::Url) -> Result<()> {
    if !endpoint.username().is_empty()
        || endpoint.password().is_some()
        || endpoint.query().is_some()
        || endpoint.fragment().is_some()
        || !endpoint.path().ends_with('/')
    {
        return Err(relay_error(
            "relay upstream base URL must end in `/` and contain no credentials, query, or fragment",
        ));
    }
    match endpoint.scheme() {
        "https" => Ok(()),
        "http" if endpoint_host_is_loopback(endpoint) => Ok(()),
        _ => Err(relay_error(
            "relay upstream endpoint must use HTTPS (HTTP is allowed only on loopback)",
        )),
    }
}

pub(crate) fn endpoint_host_is_loopback(endpoint: &reqwest::Url) -> bool {
    let Some(host) = endpoint.host_str() else {
        return false;
    };
    let bare = host
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(host);
    is_localhost_name(bare)
        || bare
            .parse::<IpAddr>()
            .is_ok_and(|address| address.is_loopback())
}

/// True for RFC 6761 §6.3 localhost names: `localhost`, `localhost.`,
/// `<subdomain>.localhost`, and `<subdomain>.localhost.` (case-insensitive,
/// rejecting empty labels such as `.localhost`, `a..localhost`, or
/// `localhost..`).
fn is_localhost_name(host: &str) -> bool {
    let trimmed = host.strip_suffix('.').unwrap_or(host);
    if trimmed.is_empty() || trimmed.split('.').any(str::is_empty) {
        return false;
    }
    trimmed.eq_ignore_ascii_case("localhost")
        || trimmed
            .rsplit_once('.')
            .is_some_and(|(_, tld)| tld.eq_ignore_ascii_case("localhost"))
}

fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

fn endpoint_targets_listener(
    endpoint: &reqwest::Url,
    listener_ip: IpAddr,
    listener_port: u16,
) -> bool {
    endpoint_targets_listener_with_options(
        endpoint,
        listener_ip,
        listener_port,
        default_ipv6_accepts_ipv4(),
        None,
    )
}

fn endpoint_targets_listener_with_options(
    endpoint: &reqwest::Url,
    listener_ip: IpAddr,
    listener_port: u16,
    ipv6_accepts_ipv4: bool,
    explicit_local_ips: Option<&[IpAddr]>,
) -> bool {
    let Some(target_port) = endpoint.port_or_known_default() else {
        return false;
    };
    if target_port != listener_port {
        return false;
    }
    let Some(host) = endpoint.host_str() else {
        return false;
    };
    let bare = host
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(host);
    let listener_ip = canonical_ip(listener_ip);
    if is_localhost_name(bare) {
        return listener_ip.is_unspecified()
            || listener_ip == IpAddr::V4(Ipv4Addr::LOCALHOST)
            || listener_ip == IpAddr::V6(Ipv6Addr::LOCALHOST);
    }
    let Ok(target_ip) = bare.parse::<IpAddr>() else {
        return false;
    };
    let target_ip = canonical_ip(target_ip);
    if listener_ip.is_unspecified() {
        let family_matches = match listener_ip {
            IpAddr::V4(_) => matches!(target_ip, IpAddr::V4(_)),
            IpAddr::V6(_) => match target_ip {
                IpAddr::V6(_) => true,
                IpAddr::V4(_) => ipv6_accepts_ipv4,
            },
        };
        if !family_matches {
            return false;
        }
        if target_ip.is_loopback() || target_ip.is_unspecified() {
            return true;
        }
        if let Some(explicit) = explicit_local_ips {
            return explicit.iter().any(|ip| canonical_ip(*ip) == target_ip);
        }
        return is_local_interface_ip(target_ip);
    }
    if target_ip.is_unspecified() {
        return match target_ip {
            IpAddr::V4(_) => matches!(listener_ip, IpAddr::V4(v4) if v4.is_loopback()),
            IpAddr::V6(_) => listener_ip.is_loopback(),
        };
    }
    target_ip == listener_ip
}

fn default_ipv6_accepts_ipv4() -> bool {
    #[cfg(target_os = "linux")]
    {
        match std::fs::read_to_string("/proc/sys/net/ipv6/bindv6only") {
            Ok(value) => value.trim() == "0",
            Err(_) => true,
        }
    }
    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    {
        let mut v6only: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>();
        // SAFETY: `v6only` and `len` are valid initialized stack storage for a
        // read-only `sysctlbyname` query of `net.inet6.ip6.v6only`.
        let rc = unsafe {
            libc::sysctlbyname(
                c"net.inet6.ip6.v6only".as_ptr(),
                (&mut v6only as *mut libc::c_int).cast(),
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc == 0 && len == std::mem::size_of::<libc::c_int>() {
            v6only == 0
        } else {
            true
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "freebsd")))]
    {
        // Winsock and OpenBSD IPv6 wildcard listeners default to IPV6_V6ONLY=1.
        false
    }
}

fn listener_ipv6_accepts_ipv4(listener: &TcpListener) -> bool {
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        let mut v6only: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: `listener` owns a live IPv6 socket descriptor and `v6only`/`len`
        // are valid initialized storage for `IPV6_V6ONLY`.
        let rc = unsafe {
            libc::getsockopt(
                listener.as_raw_fd(),
                libc::IPPROTO_IPV6,
                libc::IPV6_V6ONLY,
                (&mut v6only as *mut libc::c_int).cast(),
                &mut len,
            )
        };
        if rc == 0 && len == std::mem::size_of::<libc::c_int>() as libc::socklen_t {
            v6only == 0
        } else {
            default_ipv6_accepts_ipv4()
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        const IPPROTO_IPV6: i32 = 41;
        const IPV6_V6ONLY: i32 = 27;
        #[link(name = "ws2_32")]
        extern "system" {
            fn getsockopt(
                s: usize,
                level: i32,
                optname: i32,
                optval: *mut u8,
                optlen: *mut i32,
            ) -> i32;
        }
        let mut v6only: i32 = 1;
        let mut len = std::mem::size_of::<i32>() as i32;
        // SAFETY: `listener` owns a live Winsock IPv6 socket and `v6only`/`len`
        // are valid initialized storage for `IPV6_V6ONLY`.
        let rc = unsafe {
            getsockopt(
                listener.as_raw_socket() as usize,
                IPPROTO_IPV6,
                IPV6_V6ONLY,
                (&mut v6only as *mut i32).cast(),
                &mut len,
            )
        };
        if rc == 0 && len == std::mem::size_of::<i32>() as i32 {
            v6only == 0
        } else {
            default_ipv6_accepts_ipv4()
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = listener;
        default_ipv6_accepts_ipv4()
    }
}

fn is_local_interface_ip(target_ip: IpAddr) -> bool {
    let target_ip = canonical_ip(target_ip);
    // Fail closed if OS interface enumeration fails rather than assuming a
    // same-port literal IP under a wildcard bind is remote.
    local_interface_ips().is_none_or(|ips| ips.contains(&target_ip))
}

#[cfg(unix)]
fn local_interface_ips() -> Option<Vec<IpAddr>> {
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: `getifaddrs` writes a valid linked list pointer (or null on error)
    // to `head`, and `freeifaddrs` frees the list before returning.
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return None;
    }
    let mut result = Vec::new();
    let mut current = head;
    while !current.is_null() {
        // SAFETY: `current` points to a live `ifaddrs` node owned by `head`.
        let node = unsafe { &*current };
        if !node.ifa_addr.is_null() {
            // SAFETY: `ifa_addr` points to a socket address whose family is in `sa_family`.
            let family = i32::from(unsafe { (*node.ifa_addr).sa_family });
            if family == libc::AF_INET {
                // SAFETY: `sa_family == AF_INET` guarantees `sockaddr_in` layout.
                let sin = unsafe { &*(node.ifa_addr as *const libc::sockaddr_in) };
                let ip = IpAddr::V4(Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr)));
                result.push(canonical_ip(ip));
            } else if family == libc::AF_INET6 {
                // SAFETY: `sa_family == AF_INET6` guarantees `sockaddr_in6` layout.
                let sin6 = unsafe { &*(node.ifa_addr as *const libc::sockaddr_in6) };
                let ip = IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.s6_addr));
                result.push(canonical_ip(ip));
            }
        }
        current = node.ifa_next;
    }
    if !head.is_null() {
        // SAFETY: `head` was allocated by `getifaddrs` above.
        unsafe { libc::freeifaddrs(head) };
    }
    Some(result)
}

#[cfg(windows)]
fn local_interface_ips() -> Option<Vec<IpAddr>> {
    const AF_UNSPEC: u32 = 0;
    const AF_INET: u16 = 2;
    const AF_INET6: u16 = 23;
    const GAA_FLAG_SKIP_ANYCAST: u32 = 0x0002;
    const GAA_FLAG_SKIP_MULTICAST: u32 = 0x0004;
    const GAA_FLAG_SKIP_DNS_SERVER: u32 = 0x0008;
    const GAA_FLAG_SKIP_FRIENDLY_NAME: u32 = 0x0020;
    const FLAGS: u32 = GAA_FLAG_SKIP_ANYCAST
        | GAA_FLAG_SKIP_MULTICAST
        | GAA_FLAG_SKIP_DNS_SERVER
        | GAA_FLAG_SKIP_FRIENDLY_NAME;
    const ERROR_SUCCESS: u32 = 0;
    const ERROR_BUFFER_OVERFLOW: u32 = 111;
    const ERROR_NO_DATA: u32 = 232;

    #[repr(C)]
    struct SocketAddress {
        lp_sockaddr: *const u8,
        i_sockaddr_length: i32,
    }

    #[repr(C)]
    struct IpAdapterUnicastAddressHeader {
        _alignment: u64,
        next: *const Self,
        address: SocketAddress,
    }

    #[repr(C)]
    struct IpAdapterAddressesHeader {
        _alignment: u64,
        next: *const Self,
        _adapter_name: *const u8,
        first_unicast_address: *const IpAdapterUnicastAddressHeader,
    }

    #[link(name = "iphlpapi")]
    extern "system" {
        fn GetAdaptersAddresses(
            family: u32,
            flags: u32,
            reserved: *mut std::ffi::c_void,
            adapter_addresses: *mut u8,
            size_pointer: *mut u32,
        ) -> u32;
    }

    let mut size: u32 = 16 * 1024;
    let mut buffer: Vec<u64>;
    for _ in 0..4 {
        let words = (size as usize).div_ceil(std::mem::size_of::<u64>()).max(1);
        buffer = vec![0u64; words];
        size = u32::try_from(words * std::mem::size_of::<u64>()).ok()?;
        // SAFETY: `buffer` is 8-byte aligned and writable for `size` bytes.
        let rc = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC,
                FLAGS,
                std::ptr::null_mut(),
                buffer.as_mut_ptr().cast(),
                &mut size,
            )
        };
        if rc == ERROR_NO_DATA {
            return Some(Vec::new());
        }
        if rc == ERROR_BUFFER_OVERFLOW {
            continue;
        }
        if rc != ERROR_SUCCESS {
            return None;
        }
        let mut result = Vec::new();
        let mut adapter = buffer.as_ptr().cast::<IpAdapterAddressesHeader>();
        while !adapter.is_null() {
            // SAFETY: `adapter` points to a valid `IP_ADAPTER_ADDRESSES_LH` prefix in `buffer`.
            let adapter_ref = unsafe { &*adapter };
            let mut unicast = adapter_ref.first_unicast_address;
            while !unicast.is_null() {
                // SAFETY: `unicast` points to a valid `IP_ADAPTER_UNICAST_ADDRESS_LH` prefix in `buffer`.
                let unicast_ref = unsafe { &*unicast };
                let addr = &unicast_ref.address;
                if !addr.lp_sockaddr.is_null() && addr.i_sockaddr_length >= 2 {
                    let len = addr.i_sockaddr_length as usize;
                    // SAFETY: `lp_sockaddr` points to `i_sockaddr_length` readable bytes.
                    let bytes = unsafe { std::slice::from_raw_parts(addr.lp_sockaddr, len) };
                    let family = u16::from_ne_bytes([bytes[0], bytes[1]]);
                    if family == AF_INET && len >= 8 {
                        let ip = IpAddr::V4(Ipv4Addr::new(bytes[4], bytes[5], bytes[6], bytes[7]));
                        result.push(canonical_ip(ip));
                    } else if family == AF_INET6 && len >= 24 {
                        let mut octets = [0u8; 16];
                        octets.copy_from_slice(&bytes[8..24]);
                        result.push(canonical_ip(IpAddr::V6(Ipv6Addr::from(octets))));
                    }
                }
                unicast = unicast_ref.next;
            }
            adapter = adapter_ref.next;
        }
        return Some(result);
    }
    None
}

#[cfg(not(any(unix, windows)))]
fn local_interface_ips() -> Option<Vec<IpAddr>> {
    None
}

fn parse_dialect(value: &str) -> Result<WireFormat> {
    match value {
        "openai-chat-completions" => Ok(WireFormat::OpenAiChatCompletions),
        "openai-responses" => Ok(WireFormat::OpenAiResponses),
        "openai-images-generations" => Ok(WireFormat::OpenAiImagesGenerations),
        "anthropic-messages" => Ok(WireFormat::AnthropicMessages),
        "gemini-generate-content" => Ok(WireFormat::GeminiGenerateContent),
        _ => Err(relay_error("relay upstream dialect is unknown")),
    }
}

/// Maximum indexed environment target groups per provider.
const MAX_INDEXED_ENV_TARGETS: u32 = 16;

/// Resolve explicit upstream targets for every provider named by `rules` from
/// `CODING_AGENT_MANAGER_RELAY_TARGET_<KEY>_*` process environment variables.
///
/// Each provider may configure one unindexed default group
/// (`..._<KEY>_URL`, ...) and any number of indexed groups
/// (`..._<KEY>_<N>_URL`, ..., `N` in `1..=16`), one per account. Providers
/// with no configured variables are omitted so server start fails closed for
/// them. Errors never contain variable values.
pub fn routed_targets_from_environment(rules: &[RouteRule]) -> Result<Vec<RoutedRelayTarget>> {
    let mut seen = HashSet::new();
    let mut targets = Vec::new();
    for rule in rules {
        if !seen.insert(rule.provider_id.as_str()) {
            continue;
        }
        let key = routed_environment_key(&rule.provider_id)?;
        let groups = std::iter::once(None).chain((1..=MAX_INDEXED_ENV_TARGETS).map(Some));
        for index in groups {
            if let Some(target) = routed_target_from_environment_group(rule, &key, index)? {
                targets.push(target);
            }
        }
    }
    Ok(targets)
}

fn routed_target_from_environment_group(
    rule: &RouteRule,
    key: &str,
    index: Option<u32>,
) -> Result<Option<RoutedRelayTarget>> {
    let name = |suffix: &str| match index {
        Some(index) => format!("{ROUTED_TARGET_ENV_PREFIX}{key}_{index}_{suffix}"),
        None => format!("{ROUTED_TARGET_ENV_PREFIX}{key}_{suffix}"),
    };
    let endpoint = optional_environment_value(&name("URL"))?;
    let dialect = optional_environment_value(&name("DIALECT"))?;
    let account_id = optional_environment_value(&name("ACCOUNT_ID"))?;
    let auth_header = optional_environment_value(&name("AUTH_HEADER"))?;
    let auth_token = optional_environment_value(&name("AUTH_TOKEN"))?;

    if endpoint.is_none()
        && dialect.is_none()
        && account_id.is_none()
        && auth_header.is_none()
        && auth_token.is_none()
    {
        return Ok(None);
    }
    let (Some(endpoint), Some(dialect), Some(account_id)) = (endpoint, dialect, account_id) else {
        return Err(relay_error(
            "routed relay target environment configuration is partial",
        ));
    };
    if endpoint.is_empty() || dialect.is_empty() || account_id.trim().is_empty() {
        return Err(relay_error(
            "routed relay target environment configuration is incomplete",
        ));
    }

    let target = RelayTarget::new(&endpoint, parse_dialect(&dialect)?)?;
    let target = apply_environment_auth(target, auth_header, auth_token)?;
    Ok(Some(RoutedRelayTarget::new(
        rule.provider_id.clone(),
        account_id,
        target,
    )?))
}

fn routed_environment_key(provider_id: &str) -> Result<String> {
    if provider_id.len() > 64
        || provider_id.is_empty()
        || !provider_id
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    {
        return Err(relay_error(
            "routed relay provider id is not a supported environment key",
        ));
    }
    Ok(provider_id.to_ascii_uppercase().replace('-', "_"))
}

fn route_configuration_error(error: RouteError) -> Error {
    Error::Io(io::Error::new(io::ErrorKind::InvalidInput, error))
}

enum RelayRequestMode {
    Fixed(Option<RelayTarget>),
    Routed(RoutedServerState),
}

struct BoundRoutedTarget {
    target: Arc<RelayTarget>,
    account_incarnation: Option<String>,
}

struct RoutedServerState {
    rules: Vec<RouteRule>,
    settings: RelaySettings,
    accounts: Vec<RouteAccount>,
    targets: HashMap<(String, String), BoundRoutedTarget>,
    _selected_use_leases: Vec<SelectedUseLease>,
    quota_source: Arc<dyn RelayQuotaSource>,
    observed_quotas: Arc<ObservedQuotaCache>,
    router: Mutex<RouterState>,
    limits: AccountLimitsHandle,
    limits_watch: Arc<std::sync::Mutex<Option<LimitsWatch>>>,
}

/// Identity of the persisted limits document as last applied: any rewrite
/// (the store replaces the file atomically) changes at least one component.
#[derive(Debug, Clone, PartialEq, Eq)]
struct LimitsFingerprint {
    modified: Option<std::time::SystemTime>,
    len: u64,
    #[cfg(unix)]
    inode: u64,
}

fn limits_fingerprint(path: &std::path::Path) -> Option<LimitsFingerprint> {
    let metadata = std::fs::metadata(path).ok()?;
    Some(LimitsFingerprint {
        modified: metadata.modified().ok(),
        len: metadata.len(),
        #[cfg(unix)]
        inode: std::os::unix::fs::MetadataExt::ino(&metadata),
    })
}

#[derive(Debug)]
struct LimitsWatch {
    path: std::path::PathBuf,
    applied: Option<LimitsFingerprint>,
}

/// Refreshes the operator limits of one running routed relay from the durable
/// limits store, binding each target to its exact account incarnation.
#[derive(Debug, Clone)]
struct LimitsRefresher {
    handle: AccountLimitsHandle,
    bindings: Vec<(String, String, Option<String>)>,
    watch: Arc<std::sync::Mutex<Option<LimitsWatch>>>,
}

impl LimitsRefresher {
    /// Stat, load and apply the limits document inside ONE acquisition of the
    /// watch mutex, so no reader can apply an older copy over a newer one.
    /// `force` reloads from `fallback_dir` (or the watched path) even when the
    /// fingerprint is unchanged. A document that cannot be authenticated keeps
    /// the last authenticated limits in force.
    fn reload_limits_now(&self, force: Option<&std::path::Path>) -> Result<bool> {
        let mut guard = self
            .watch
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (dir, current) = match guard.as_ref() {
            Some(watch) => {
                let current = limits_fingerprint(&watch.path);
                if force.is_none() && current == watch.applied {
                    return Ok(false);
                }
                let Some(parent) = watch.path.parent() else {
                    return Ok(false);
                };
                (parent.to_path_buf(), current)
            }
            None => match force {
                Some(dir) => (dir.to_path_buf(), None),
                None => return Ok(false),
            },
        };
        let store = AccountLimitsStore::load(&dir)?;
        self.refresh(&store);
        if let Some(watch) = guard.as_mut() {
            watch.applied = current;
        }
        Ok(true)
    }

    fn refresh(&self, store: &AccountLimitsStore) {
        self.handle.replace(
            self.bindings
                .iter()
                .filter_map(|(provider, account, incarnation)| {
                    let incarnation = incarnation.as_deref()?;
                    Some((
                        provider.clone(),
                        account.clone(),
                        store.limits_for(provider, account, incarnation),
                    ))
                }),
        );
    }
}

impl RoutedServerState {
    fn new(
        rules: Vec<RouteRule>,
        settings: RelaySettings,
        targets: Vec<RoutedRelayTarget>,
        quota_source: Arc<dyn RelayQuotaSource>,
        observed_quotas: Arc<ObservedQuotaCache>,
    ) -> Result<Self> {
        validate_rules(&rules).map_err(route_configuration_error)?;
        if settings
            .default_reasoning_budget
            .as_ref()
            .is_some_and(|budget| !reasoning_budget_is_valid(budget))
        {
            return Err(relay_error("relay default reasoning budget is invalid"));
        }
        if let Some(source_cache) = quota_source.observed_quota_cache() {
            if !Arc::ptr_eq(&source_cache, &observed_quotas) {
                return Err(relay_error(
                    "routed relay quota source and response-header recorder must share one observed quota cache",
                ));
            }
        }

        let active_providers: HashSet<&str> =
            rules.iter().map(|rule| rule.provider_id.as_str()).collect();
        let mut providers = HashSet::new();
        let mut identities = HashSet::new();
        let mut accounts = Vec::with_capacity(targets.len());
        let mut target_map = HashMap::with_capacity(targets.len());
        let mut leases = Vec::new();
        let mut limits = Vec::new();
        let mut limits_source = None;
        for binding in targets {
            if limits_source.is_none() {
                limits_source = binding.limits_source.clone();
            }
            // Several accounts may serve one provider; only an exactly
            // duplicated `(provider, account)` pair is ambiguous.
            if !identities.insert((binding.provider_id.clone(), binding.account_id.clone())) {
                return Err(relay_error(
                    "routed relay target configuration is ambiguous",
                ));
            }
            providers.insert(binding.provider_id.clone());
            // Only retain selected-use leases for providers actually referenced
            // by routing rules so inert extra targets never block account mutations.
            if active_providers.contains(binding.provider_id.as_str()) {
                if let Some(lease) = binding.selected_use_lease {
                    leases.push(lease);
                }
            }
            limits.push((
                binding.provider_id.clone(),
                binding.account_id.clone(),
                binding.account_limits,
            ));
            let account = RouteAccount {
                provider_id: binding.provider_id,
                account_id: binding.account_id,
            };
            target_map.insert(
                (account.provider_id.clone(), account.account_id.clone()),
                BoundRoutedTarget {
                    target: binding.target,
                    account_incarnation: binding.account_incarnation,
                },
            );
            accounts.push(account);
        }

        if rules
            .iter()
            .any(|rule| !providers.contains(&rule.provider_id))
        {
            return Err(relay_error(
                "a routed relay rule has no configured account target",
            ));
        }

        let mut router = RouterState::default();
        router.set_account_limits(limits);
        let limits = router.limits_handle();
        Ok(Self {
            rules,
            settings,
            accounts,
            targets: target_map,
            _selected_use_leases: leases,
            quota_source,
            observed_quotas,
            router: Mutex::new(router),
            limits,
            limits_watch: Arc::new(std::sync::Mutex::new(limits_source.map(|path| {
                LimitsWatch {
                    // Never stamp the file's current fingerprint here: the limits were
                    // loaded earlier by the caller, so a write since then would be
                    // missed. `None` makes the first request re-check the file.
                    applied: None,
                    path,
                }
            }))),
        })
    }

    /// Re-read the persisted limits document when it changed since it was last
    /// applied, so a change made by another process is enforced on the very next
    /// request. A document that cannot be authenticated keeps the last
    /// authenticated limits in force and is retried on the next request.
    fn sync_limits_from_disk(&self) {
        // An unauthenticated document is retried on the next request.
        let _ = self.limits_refresher().reload_limits_now(None);
    }

    fn limits_refresher(&self) -> LimitsRefresher {
        LimitsRefresher {
            handle: self.limits.clone(),
            watch: Arc::clone(&self.limits_watch),
            bindings: self
                .targets
                .iter()
                .map(|((provider, account), bound)| {
                    (
                        provider.clone(),
                        account.clone(),
                        bound.account_incarnation.clone(),
                    )
                })
                .collect(),
        }
    }

    fn target_with_incarnation(
        &self,
        selection: &RouteSelection,
    ) -> Option<(&RelayTarget, Option<&str>)> {
        self.targets
            .get(&(selection.provider_id.clone(), selection.account_id.clone()))
            .map(|bound| (bound.target.as_ref(), bound.account_incarnation.as_deref()))
    }

    fn bound_accounts_with_incarnations(&self) -> Vec<(String, String, Option<String>)> {
        self.accounts
            .iter()
            .map(|account| {
                let incarnation = self
                    .targets
                    .get(&(account.provider_id.clone(), account.account_id.clone()))
                    .and_then(|bound| bound.account_incarnation.clone());
                (
                    account.provider_id.clone(),
                    account.account_id.clone(),
                    incarnation,
                )
            })
            .collect()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RelayModeKind {
    Fixed,
    Routed,
}

struct ServerState {
    vm_provider: Option<VmProviderScope>,
    mode: RelayRequestMode,
    translator: Arc<dyn RelayTranslator>,
    client: reqwest::Client,
    direct_client: reqwest::Client,
    relay_auth_token: Option<Secret>,
    via_pseudonym: String,
}

struct VmProviderScope {
    admitted: Box<dyn Fn() -> bool + Send + Sync>,
    models: HashSet<String>,
    allowed_paths: Vec<String>,
    allowed_path_prefixes: Vec<String>,
    userinfo_upstream_url: Option<reqwest::Url>,
    extra_headers: Vec<(HeaderName, HeaderValue)>,
    upstream_origin: String,
}

fn vm_path_is_safe(path: &str) -> bool {
    if !path.starts_with('/')
        || path.contains("..")
        || path.contains('\\')
        || path.contains("//")
        || path.bytes().any(|byte| byte < 0x20 || byte == 0x7f)
    {
        return false;
    }
    let lower = path.to_ascii_lowercase();
    !lower.contains("%2e")
        && !lower.contains("%2f")
        && !lower.contains("%5c")
        && !lower.contains("%00")
}

fn validate_vm_userinfo_url(endpoint: &reqwest::Url) -> Result<()> {
    if !endpoint.username().is_empty()
        || endpoint.password().is_some()
        || endpoint.fragment().is_some()
        || !endpoint.origin().is_tuple()
    {
        return Err(relay_error(
            "VM relay userinfo URL must have a concrete origin and contain no credentials or fragment",
        ));
    }
    match endpoint.scheme() {
        "https" => Ok(()),
        "http" if endpoint_host_is_loopback(endpoint) => Ok(()),
        _ => Err(relay_error(
            "VM relay userinfo URL must use HTTPS (HTTP is allowed only on loopback)",
        )),
    }
}

impl ServerState {
    /// Never route loopback or plaintext HTTP upstream traffic through an
    /// inherited proxy, so credentials and payloads stay on loopback.
    fn upstream_client(&self, endpoint: &reqwest::Url) -> &reqwest::Client {
        if endpoint.scheme() == "http" || endpoint_host_is_loopback(endpoint) {
            &self.direct_client
        } else {
            &self.client
        }
    }
}

/// One independently owned listener. Tests use this directly with an
/// ephemeral port; the desktop-facing functions below own one global instance.
pub struct RelayServer {
    status: RelayStatus,
    mode: RelayModeKind,
    shutdown: Option<oneshot::Sender<()>>,
    task: JoinHandle<Result<()>>,
    /// Present for a routed relay: lets an operator limit change take effect live.
    limits: Option<LimitsRefresher>,
}

impl RelayServer {
    pub async fn start(
        config: RelayConfig,
        target: Option<RelayTarget>,
        translator: Arc<dyn RelayTranslator>,
    ) -> Result<Self> {
        Self::start_with_mode(
            config,
            RelayRequestMode::Fixed(target),
            RelayModeKind::Fixed,
            translator,
            None,
        )
        .await
    }

    /// Serve one provider's inference over an authenticated, loopback-only VM
    /// capability. The caller owns admission and must stop this relay with its
    /// bridge session. Provider credentials and tenant headers stay on the host.
    #[allow(clippy::too_many_arguments)]
    pub async fn start_vm_provider(
        auth_token: String,
        upstream_base_url: &str,
        dialect: WireFormat,
        upstream_auth: RelayUpstreamAuth,
        allowed_paths: &[&str],
        extra_headers: Vec<(HeaderName, HeaderValue)>,
        models: impl IntoIterator<Item = String>,
        admission: impl Fn() -> bool + Send + Sync + 'static,
    ) -> Result<Self> {
        Self::start_vm_provider_scoped(
            auth_token,
            upstream_base_url,
            dialect,
            upstream_auth,
            allowed_paths,
            &[],
            None,
            extra_headers,
            models,
            admission,
        )
        .await
    }

    /// Serve one provider's host-brokered VM capability with exact allowed
    /// paths, prefix-matched native protocol routes, and an optional pinned
    /// `GET /userinfo` upstream route.
    #[allow(clippy::too_many_arguments)]
    pub async fn start_vm_provider_scoped(
        auth_token: String,
        upstream_base_url: &str,
        dialect: WireFormat,
        upstream_auth: RelayUpstreamAuth,
        allowed_paths: &[&str],
        allowed_path_prefixes: &[String],
        userinfo_upstream_url: Option<&str>,
        extra_headers: Vec<(HeaderName, HeaderValue)>,
        models: impl IntoIterator<Item = String>,
        admission: impl Fn() -> bool + Send + Sync + 'static,
    ) -> Result<Self> {
        if auth_token.len() != 64 || !auth_token.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(relay_error("invalid VM relay capability"));
        }
        if allowed_paths.is_empty() && allowed_path_prefixes.is_empty() {
            return Err(relay_error(
                "VM relay requires at least one allowed request path",
            ));
        }
        let mut normalized_paths = Vec::with_capacity(allowed_paths.len());
        for path in allowed_paths {
            let bare_path = path.split_once('?').map_or(*path, |(p, _)| p);
            if !vm_path_is_safe(bare_path)
                || (route_for_path(bare_path).is_none()
                    && !matches!(
                        bare_path,
                        "/v1/models" | "/models" | "/chat/completions" | "/responses" | "/messages"
                    ))
            {
                return Err(relay_error("VM relay allowed path is not supported"));
            }
            normalized_paths.push((*path).to_owned());
        }
        let mut normalized_prefixes = Vec::with_capacity(allowed_path_prefixes.len());
        for prefix in allowed_path_prefixes {
            if prefix.len() <= 1
                || prefix.contains('?')
                || prefix.contains('#')
                || !vm_path_is_safe(prefix)
            {
                return Err(relay_error("VM relay allowed path prefix is not supported"));
            }
            normalized_prefixes.push(prefix.clone());
        }
        let parsed_userinfo_url = match userinfo_upstream_url {
            Some(raw) => {
                let url = reqwest::Url::parse(raw)
                    .map_err(|_| relay_error("VM relay userinfo URL is invalid"))?;
                validate_vm_userinfo_url(&url)?;
                Some(url)
            }
            None => None,
        };
        for (name, _) in &extra_headers {
            if is_reserved_protocol_header(name)
                || is_vendor_auth_header(name)
                || *name == AUTHORIZATION
            {
                return Err(relay_error("VM relay extra header name is not allowed"));
            }
        }
        let config = RelayConfig {
            bind_address: "127.0.0.1".into(),
            port: 0,
            auth_token: Some(auth_token),
        };
        let models = models.into_iter().collect::<HashSet<_>>();
        if models.is_empty() {
            return Err(relay_error("VM relay requires at least one admitted model"));
        }
        let target = RelayTarget::new(upstream_base_url, dialect)?.with_auth(upstream_auth)?;
        let origin = target.base_url.origin();
        if !origin.is_tuple() {
            return Err(relay_error(
                "VM relay upstream origin must be a concrete scheme/host/port tuple",
            ));
        }
        let upstream_origin = origin.ascii_serialization();
        Self::start_with_mode(
            config,
            RelayRequestMode::Fixed(Some(target)),
            RelayModeKind::Fixed,
            Arc::new(CoreTranslator),
            Some(VmProviderScope {
                admitted: Box::new(admission),
                models,
                allowed_paths: normalized_paths,
                allowed_path_prefixes: normalized_prefixes,
                userinfo_upstream_url: parsed_userinfo_url,
                extra_headers,
                upstream_origin,
            }),
        )
        .await
    }

    /// Serve only Claude inference over an authenticated, loopback-only VM
    /// capability. The caller owns admission and must stop this relay with
    /// its bridge session. The provider bearer stays on the host.
    pub async fn start_vm_claude(
        auth_token: String,
        provider_bearer: Secret,
        models: impl IntoIterator<Item = String>,
        admission: impl Fn() -> bool + Send + Sync + 'static,
    ) -> Result<Self> {
        Self::start_vm_provider(
            auth_token,
            "https://api.anthropic.com/",
            WireFormat::AnthropicMessages,
            RelayUpstreamAuth::bearer(provider_bearer),
            &["/v1/messages", "/v1/messages?beta=true"],
            Vec::new(),
            models,
            admission,
        )
        .await
    }

    /// Start a listener whose upstream attempts come only from explicit rules.
    ///
    /// Every provider named by a rule must resolve to exactly one identity-
    /// bearing target before the socket is bound. Extra targets are inert; they
    /// cannot become an implicit fallback.
    pub async fn start_routed(
        config: RelayConfig,
        rules: Vec<RouteRule>,
        targets: Vec<RoutedRelayTarget>,
        quota_source: Arc<dyn RelayQuotaSource>,
        translator: Arc<dyn RelayTranslator>,
    ) -> Result<Self> {
        let observed_quotas = quota_source
            .observed_quota_cache()
            .unwrap_or_else(|| Arc::new(ObservedQuotaCache::new()));
        Self::start_routed_with_settings(
            config,
            rules,
            RelaySettings::default(),
            targets,
            quota_source,
            observed_quotas,
            translator,
        )
        .await
    }

    /// Start a rule-driven listener with explicit FR-9 relay defaults and a
    /// shared observed-quota cache for explicit runtime targets.
    pub async fn start_routed_with_settings(
        config: RelayConfig,
        rules: Vec<RouteRule>,
        settings: RelaySettings,
        targets: Vec<RoutedRelayTarget>,
        quota_source: Arc<dyn RelayQuotaSource>,
        observed_quotas: Arc<ObservedQuotaCache>,
        translator: Arc<dyn RelayTranslator>,
    ) -> Result<Self> {
        let routed =
            RoutedServerState::new(rules, settings, targets, quota_source, observed_quotas)?;
        let refresher = routed.limits_refresher();
        let mut server = Self::start_with_mode(
            config,
            RelayRequestMode::Routed(routed),
            RelayModeKind::Routed,
            translator,
            None,
        )
        .await?;
        server.limits = Some(refresher);
        Ok(server)
    }

    async fn start_with_mode(
        config: RelayConfig,
        mode: RelayRequestMode,
        mode_kind: RelayModeKind,
        translator: Arc<dyn RelayTranslator>,
        vm_provider: Option<VmProviderScope>,
    ) -> Result<Self> {
        let bind_address = validate_listener_config(&config)?;
        let listener = TcpListener::bind((bind_address, config.port)).await?;
        let local_address = listener.local_addr()?;
        let ipv6_accepts_ipv4 = if local_address.is_ipv6() {
            listener_ipv6_accepts_ipv4(&listener)
        } else {
            false
        };
        reject_self_targeting_mode(
            &mode,
            local_address.ip(),
            local_address.port(),
            ipv6_accepts_ipv4,
        )?;
        if let Some(userinfo_url) = vm_provider
            .as_ref()
            .and_then(|scope| scope.userinfo_upstream_url.as_ref())
        {
            if endpoint_targets_listener_with_options(
                userinfo_url,
                local_address.ip(),
                local_address.port(),
                ipv6_accepts_ipv4,
                None,
            ) {
                return Err(relay_error(
                    "relay upstream endpoint cannot target the relay listener itself",
                ));
            }
        }
        let via_pseudonym = generate_via_pseudonym()?;
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| relay_error("relay upstream client could not be initialized"))?;
        let direct_client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .dns_resolver(Arc::new(LoopbackOnlyResolver))
            .build()
            .map_err(|_| relay_error("relay direct upstream client could not be initialized"))?;
        let state = Arc::new(ServerState {
            vm_provider,
            mode,
            translator,
            client,
            direct_client,
            relay_auth_token: config.auth_token.map(String::into_bytes).map(Secret::new),
            via_pseudonym,
        });
        let app = Router::new()
            .fallback(any(handle_request))
            .with_state(state);
        let (shutdown, shutdown_rx) = oneshot::channel();
        let task = tokio::spawn(async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = shutdown_rx.await;
                })
                .await
                .map_err(|_| relay_error("relay listener stopped unexpectedly"))
        });
        Ok(Self {
            status: RelayStatus {
                running: true,
                bind_address: local_address.ip().to_string(),
                port: local_address.port(),
                prefixes: relay_prefixes(),
            },
            mode: mode_kind,
            shutdown: Some(shutdown),
            task,
            limits: None,
        })
    }

    pub fn status(&self) -> RelayStatus {
        let mut status = self.status.clone();
        status.running = !self.task.is_finished();
        status
    }

    pub async fn stop(mut self) -> Result<RelayStatus> {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        let result = tokio::select! {
            joined = &mut self.task => joined,
            () = tokio::time::sleep(SHUTDOWN_GRACE) => {
                self.task.abort();
                (&mut self.task).await
            }
        };
        match result {
            Ok(server_result) => server_result?,
            Err(join_error) if join_error.is_cancelled() => {}
            Err(_) => return Err(relay_error("relay listener task failed")),
        }
        self.status.running = false;
        Ok(self.status.clone())
    }
}

impl Drop for RelayServer {
    fn drop(&mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        self.task.abort();
    }
}

fn relay_instance() -> &'static Mutex<Option<RelayServer>> {
    static INSTANCE: OnceLock<Mutex<Option<RelayServer>>> = OnceLock::new();
    INSTANCE.get_or_init(|| Mutex::new(None))
}

/// Start the desktop relay with the safe loopback default.
///
/// The optional upstream endpoint/dialect/model and runtime-only credential
/// come from process configuration. None is serialized into [`RelayStatus`].
/// If the target is absent, the listener starts but returns an explicit 503
/// instead of silently selecting an account or vendor.
pub async fn start_relay() -> Result<RelayStatus> {
    let mut relay = relay_instance().lock().await;
    if let Some(server) = relay.as_ref() {
        if !server.task.is_finished() {
            return if server.mode == RelayModeKind::Fixed {
                Ok(server.status())
            } else {
                Err(relay_error(
                    "the relay must be stopped before changing routing mode",
                ))
            };
        }
    }
    if let Some(stopped) = relay.take() {
        drop(stopped);
    }
    let target = RelayTarget::from_environment()?;
    let server =
        RelayServer::start(RelayConfig::default(), target, Arc::new(CoreTranslator)).await?;
    let status = server.status();
    *relay = Some(server);
    Ok(status)
}

/// Start the desktop-core relay in explicit rule-driven mode using default relay settings.
pub async fn start_routed_relay(rules: Vec<RouteRule>) -> Result<RelayStatus> {
    start_routed_relay_with_settings(rules, RelaySettings::default()).await
}

/// Start the desktop-core relay in explicit rule-driven mode with FR-9 user defaults.
///
/// Targets and any upstream authentication come strictly from explicit runtime
/// environment groups (`CODING_AGENT_MANAGER_RELAY_TARGET_<KEY>_*`); the relay
/// never reads `CredentialStore` or managed vendor account homes (`SECURITY_MODEL.md`,
/// `ARCHITECTURE.md`) and fails closed when a rule's provider has no configured target.
pub async fn start_routed_relay_with_settings(
    rules: Vec<RouteRule>,
    settings: RelaySettings,
) -> Result<RelayStatus> {
    let targets = routed_targets_from_environment(&rules)?;
    start_routed_relay_with_managed_targets(rules, settings, targets).await
}

/// Start the desktop-core relay in explicit rule-driven mode using caller-resolved
/// [`RoutedRelayTarget`] bindings (for example from explicit environment groups
/// or opt-in [`super::resolve_managed_account_relay_targets`]).
pub async fn start_routed_relay_with_managed_targets(
    rules: Vec<RouteRule>,
    settings: RelaySettings,
    targets: Vec<RoutedRelayTarget>,
) -> Result<RelayStatus> {
    let mut relay = relay_instance().lock().await;
    if let Some(server) = relay.as_ref() {
        if !server.task.is_finished() {
            return Err(relay_error(
                "the relay must be stopped before changing routed configuration",
            ));
        }
    }
    if let Some(stopped) = relay.take() {
        drop(stopped);
    }

    let cache = relay_quota_cache();
    let server = RelayServer::start_routed_with_settings(
        RelayConfig::default(),
        rules,
        settings,
        targets,
        Arc::new(AdapterQuotaSource::new(Arc::clone(&cache))),
        cache,
        Arc::new(CoreTranslator),
    )
    .await?;
    let status = server.status();
    *relay = Some(server);
    Ok(status)
}

/// Apply the operator limits in `store` to the running routed relay, if any,
/// so a limit change never waits for a relay restart. Returns whether a live
/// routed relay was updated.
///
/// The limits are re-read from `data_dir` while the relay lock is held, so a
/// delayed caller can never push a stale pre-read copy over newer limits.
pub async fn refresh_relay_account_limits(data_dir: &std::path::Path) -> Result<bool> {
    let relay = relay_instance().lock().await;
    let Some(server) = relay.as_ref().filter(|server| !server.task.is_finished()) else {
        return Ok(false);
    };
    match &server.limits {
        Some(refresher) => {
            refresher.reload_limits_now(Some(data_dir))?;
            Ok(true)
        }
        None => Ok(false),
    }
}

/// Stop the desktop relay. Repeated stops are harmless.
pub async fn stop_relay() -> Result<RelayStatus> {
    let server = relay_instance().lock().await.take();
    match server {
        Some(server) => server.stop().await,
        None => Ok(stopped_status()),
    }
}

/// Return only the listener state that is safe to serialize to the webview.
pub async fn relay_status() -> Result<RelayStatus> {
    let relay = relay_instance().lock().await;
    Ok(relay
        .as_ref()
        .map_or_else(stopped_status, RelayServer::status))
}

fn stopped_status() -> RelayStatus {
    let config = RelayConfig::default();
    RelayStatus {
        running: false,
        bind_address: config.bind_address,
        port: config.port,
        prefixes: relay_prefixes(),
    }
}

fn relay_prefixes() -> Vec<String> {
    PREFIXES
        .iter()
        .map(|prefix| (*prefix).to_string())
        .collect()
}

fn validate_listener_config(config: &RelayConfig) -> Result<IpAddr> {
    config.validate()?;
    let bind_address = config
        .bind_address
        .parse::<IpAddr>()
        .map_err(|_| relay_error("relay bind address must be an IP address"))?;
    let auth_token = config.auth_token.as_deref();
    if !bind_address.is_loopback() && auth_token.is_none_or(|token| token.trim().is_empty()) {
        return Err(Error::CredentialStoreUnavailable(
            "a non-loopback relay binding requires a nonempty auth token".to_string(),
        ));
    }
    if let Some(token) = auth_token {
        bearer_header_value(token)?;
    }
    Ok(bind_address)
}

async fn handle_request(State(state): State<Arc<ServerState>>, request: Request) -> Response<Body> {
    if !request_is_authorized(&state, request.headers()) {
        return unauthorized();
    }
    if let Some(scope) = &state.vm_provider {
        if !(scope.admitted)() {
            return json_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "VM relay admission expired",
            );
        }
        let path = request.uri().path();
        let path_and_query = request.uri().path_and_query().map(|pq| pq.as_str());
        if request.method() == Method::GET && path_and_query == Some("/mars-vm/ready") {
            return StatusCode::NO_CONTENT.into_response();
        }
        match inspect_inbound_via(request.headers(), &state.via_pseudonym) {
            InboundViaCheck::Ok => {}
            InboundViaCheck::LoopDetected => {
                return json_error(StatusCode::LOOP_DETECTED, "relay forwarding loop detected");
            }
            InboundViaCheck::Malformed => {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    "relay received malformed Via header",
                );
            }
        }
        let RelayRequestMode::Fixed(Some(target)) = &state.mode else {
            return json_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "relay target is not configured",
            );
        };
        if request.method() == Method::GET && path_and_query == Some("/userinfo") {
            if let Some(userinfo_url) = &scope.userinfo_upstream_url {
                return handle_vm_userinfo_request(&state, scope, request, target, userinfo_url)
                    .await;
            }
            return json_error(StatusCode::NOT_FOUND, "VM relay path is not allowed");
        }
        if !vm_path_is_safe(path) {
            return json_error(StatusCode::NOT_FOUND, "VM relay path is not allowed");
        }
        let exact_match = path_and_query
            .is_some_and(|pq| scope.allowed_paths.iter().any(|allowed| allowed == pq));
        let prefix_match = scope
            .allowed_path_prefixes
            .iter()
            .any(|prefix| path == prefix || path.starts_with(prefix));
        if !exact_match && !prefix_match {
            return json_error(StatusCode::NOT_FOUND, "VM relay path is not allowed");
        }
        if exact_match {
            if matches!(path, "/v1/models" | "/models") {
                if request.method() == Method::GET {
                    return handle_vm_passthrough_request(&state, scope, request, target, false)
                        .await;
                }
                return json_error(
                    StatusCode::METHOD_NOT_ALLOWED,
                    "VM relay method is not allowed",
                );
            }
            if request.method() != Method::POST {
                return json_error(
                    StatusCode::METHOD_NOT_ALLOWED,
                    "VM relay method is not allowed",
                );
            }
            if let Some(inbound) = route_for_path(path) {
                if inbound.dialect == target.dialect {
                    return handle_fixed_request(&state, request, inbound, Some(target)).await;
                }
                return handle_vm_passthrough_request(&state, scope, request, target, true).await;
            }
            if matches!(path, "/chat/completions" | "/responses" | "/messages") {
                return handle_vm_passthrough_request(&state, scope, request, target, true).await;
            }
            return json_error(StatusCode::NOT_FOUND, "VM relay path is not allowed");
        }
        if !matches!(
            *request.method(),
            Method::GET | Method::POST | Method::PUT | Method::PATCH | Method::DELETE
        ) {
            return json_error(
                StatusCode::METHOD_NOT_ALLOWED,
                "VM relay method is not allowed",
            );
        }
        return handle_vm_passthrough_request(&state, scope, request, target, false).await;
    }
    match inspect_inbound_via(request.headers(), &state.via_pseudonym) {
        InboundViaCheck::Ok => {}
        InboundViaCheck::LoopDetected => {
            return json_error(StatusCode::LOOP_DETECTED, "relay forwarding loop detected");
        }
        InboundViaCheck::Malformed => {
            return json_error(
                StatusCode::BAD_REQUEST,
                "relay received malformed Via header",
            );
        }
    }
    if request.method() != Method::POST {
        let mut response = json_error(StatusCode::METHOD_NOT_ALLOWED, "relay accepts POST only");
        response
            .headers_mut()
            .insert(axum::http::header::ALLOW, HeaderValue::from_static("POST"));
        return response;
    }
    let inbound = match route_for_path(request.uri().path()) {
        Some(route) => route,
        None => return json_error(StatusCode::NOT_FOUND, "unknown relay path"),
    };

    match &state.mode {
        RelayRequestMode::Fixed(target) => {
            handle_fixed_request(&state, request, inbound, target.as_ref()).await
        }
        RelayRequestMode::Routed(routed) => {
            handle_routed_request(&state, routed, request, inbound).await
        }
    }
}

async fn handle_fixed_request(
    state: &ServerState,
    request: Request,
    inbound: InboundRoute,
    target: Option<&RelayTarget>,
) -> Response<Body> {
    let Some(target) = target else {
        return json_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "relay target is not configured",
        );
    };

    let (parts, body) = request.into_parts();
    let body_limit = if state.vm_provider.is_some() {
        MAX_VM_REQUEST_BYTES
    } else {
        MAX_REQUEST_BYTES
    };
    let body = match to_bytes(body, body_limit).await {
        Ok(body) => body,
        Err(_) => {
            return json_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "relay request body is too large",
            )
        }
    };
    if let Some(scope) = &state.vm_provider {
        #[derive(serde::Deserialize)]
        struct RequestedModel {
            model: String,
        }
        if !serde_json::from_slice::<RequestedModel>(&body)
            .is_ok_and(|request| scope.models.contains(&request.model))
        {
            return json_error(StatusCode::FORBIDDEN, "VM relay model is not allowed");
        }
        if !(scope.admitted)() {
            return json_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "VM relay admission expired",
            );
        }
    }
    let translated = match state.translator.request(
        inbound.dialect,
        target.dialect,
        TranslationContext {
            source_model: inbound.source_model.as_deref(),
            target_model: target.target_model.as_deref(),
            source_stream: inbound.source_stream,
            default_reasoning: None,
            route_reasoning: None,
        },
        &body,
    ) {
        Ok(translated) => translated,
        Err(error) => return translation_error(error),
    };
    let mut endpoint = match upstream_endpoint(
        target,
        translated.target_model.as_deref(),
        translated.stream,
    ) {
        Ok(endpoint) => endpoint,
        Err(error) => return translation_error(error),
    };
    if matches!(
        (inbound.dialect, target.dialect),
        (WireFormat::AnthropicMessages, WireFormat::AnthropicMessages)
    ) && parts.uri.query() == Some("beta=true")
    {
        endpoint.set_query(Some("beta=true"));
    }
    if let Some(scope) = &state.vm_provider {
        if endpoint.origin().ascii_serialization() != scope.upstream_origin {
            return json_error(StatusCode::BAD_GATEWAY, "VM relay upstream origin mismatch");
        }
    }
    let mut outbound = state
        .upstream_client(&endpoint)
        .request(parts.method, endpoint)
        .body(translated.body);
    let mut headers = match outbound_headers(
        &parts.headers,
        parts.version,
        state.relay_auth_token.is_some(),
        inbound.dialect,
        target,
        &state.via_pseudonym,
    ) {
        Ok(headers) => headers,
        Err(_) => {
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "relay upstream credential header is invalid",
            );
        }
    };
    if let Some(scope) = &state.vm_provider {
        for name in VM_STRIPPED_TENANT_HEADERS {
            headers.remove(name);
        }
        for (name, value) in &scope.extra_headers {
            headers.insert(name.clone(), value.clone());
        }
    }
    outbound = outbound.headers(headers);
    let upstream = match outbound.send().await {
        Ok(response) => response,
        Err(_) => return json_error(StatusCode::BAD_GATEWAY, "relay upstream request failed"),
    };
    upstream_response(state, inbound.dialect, target.dialect, upstream).await
}

fn vm_passthrough_headers(
    inbound: &HeaderMap,
    inbound_version: Version,
    target: &RelayTarget,
    scope: &VmProviderScope,
    via_pseudonym: &str,
    default_json_content_type: bool,
    apply_extra_headers: bool,
) -> Result<HeaderMap> {
    let connection_scoped = connection_scoped_headers(inbound);
    let mut outbound = HeaderMap::new();
    for (name, value) in inbound {
        if is_hop_by_hop(name)
            || connection_scoped.contains(name)
            || name == HOST
            || name == CONTENT_LENGTH
            || name == VIA
            || name == AUTHORIZATION
            || is_vendor_auth_header(name)
            || VM_STRIPPED_TENANT_HEADERS
                .iter()
                .any(|stripped| name.as_str().eq_ignore_ascii_case(stripped))
        {
            continue;
        }
        outbound.append(name.clone(), value.clone());
    }
    if let Some(auth) = &target.auth {
        apply_upstream_auth(&mut outbound, auth)?;
    }
    if apply_extra_headers {
        for (name, value) in &scope.extra_headers {
            outbound.insert(name.clone(), value.clone());
        }
    }
    if default_json_content_type {
        outbound
            .entry(CONTENT_TYPE)
            .or_insert(HeaderValue::from_static("application/json"));
    }
    outbound.insert(
        VIA,
        outbound_via_header(
            inbound,
            inbound_version,
            &connection_scoped,
            via_pseudonym,
            true,
        )?,
    );
    Ok(outbound)
}

async fn handle_vm_passthrough_request(
    state: &ServerState,
    scope: &VmProviderScope,
    request: Request,
    target: &RelayTarget,
    enforce_model_allowlist: bool,
) -> Response<Body> {
    let (parts, body) = request.into_parts();
    let body = match to_bytes(body, MAX_VM_REQUEST_BYTES).await {
        Ok(body) => body,
        Err(_) => {
            return json_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "relay request body is too large",
            );
        }
    };
    if enforce_model_allowlist {
        #[derive(serde::Deserialize)]
        struct RequestedModel {
            model: String,
        }
        if !serde_json::from_slice::<RequestedModel>(&body)
            .is_ok_and(|request| scope.models.contains(&request.model))
        {
            return json_error(StatusCode::FORBIDDEN, "VM relay model is not allowed");
        }
    }
    if !(scope.admitted)() {
        return json_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "VM relay admission expired",
        );
    }
    let path = parts.uri.path();
    let base_prefix = target.base_url.path().trim_end_matches('/');
    let joined_path = if base_prefix.is_empty() {
        path.to_owned()
    } else {
        format!("{base_prefix}{path}")
    };
    let mut endpoint = target.base_url.clone();
    endpoint.set_path(&joined_path);
    endpoint.set_query(parts.uri.query());
    if endpoint.origin().ascii_serialization() != scope.upstream_origin
        || !vm_path_is_safe(endpoint.path())
        || endpoint.path() != joined_path
    {
        return json_error(StatusCode::BAD_GATEWAY, "VM relay upstream origin mismatch");
    }
    let default_json_content_type =
        !body.is_empty() && matches!(parts.method, Method::POST | Method::PUT | Method::PATCH);
    let headers = match vm_passthrough_headers(
        &parts.headers,
        parts.version,
        target,
        scope,
        &state.via_pseudonym,
        default_json_content_type,
        true,
    ) {
        Ok(headers) => headers,
        Err(_) => {
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "relay upstream credential header is invalid",
            );
        }
    };
    let mut outbound = state
        .upstream_client(&endpoint)
        .request(parts.method, endpoint)
        .headers(headers);
    if !body.is_empty() {
        outbound = outbound.body(body);
    }
    let upstream = match outbound.send().await {
        Ok(response) => response,
        Err(_) => return json_error(StatusCode::BAD_GATEWAY, "relay upstream request failed"),
    };
    upstream_response(state, target.dialect, target.dialect, upstream).await
}

async fn handle_vm_userinfo_request(
    state: &ServerState,
    scope: &VmProviderScope,
    request: Request,
    target: &RelayTarget,
    userinfo_url: &reqwest::Url,
) -> Response<Body> {
    let (parts, _body) = request.into_parts();
    if !(scope.admitted)() {
        return json_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "VM relay admission expired",
        );
    }
    let headers = match vm_passthrough_headers(
        &parts.headers,
        parts.version,
        target,
        scope,
        &state.via_pseudonym,
        false,
        false,
    ) {
        Ok(headers) => headers,
        Err(_) => {
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "relay upstream credential header is invalid",
            );
        }
    };
    let upstream = match state
        .upstream_client(userinfo_url)
        .get(userinfo_url.clone())
        .headers(headers)
        .send()
        .await
    {
        Ok(response) => response,
        Err(_) => return json_error(StatusCode::BAD_GATEWAY, "relay upstream request failed"),
    };
    let status = upstream.status();
    if !status.is_success() {
        return upstream_error(status, upstream.headers());
    }
    let resp_headers = response_headers(upstream.headers());
    let body = match collect_limited(upstream.bytes_stream(), MAX_VM_USERINFO_RESPONSE_BYTES).await
    {
        Ok(body) => body,
        Err(error) => return *error,
    };
    build_response(status, resp_headers, Body::from(body))
}

async fn handle_routed_request(
    state: &ServerState,
    routed: &RoutedServerState,
    request: Request,
    inbound: InboundRoute,
) -> Response<Body> {
    let (parts, body) = request.into_parts();
    let body = match to_bytes(body, MAX_REQUEST_BYTES).await {
        Ok(body) => body,
        Err(_) => {
            return json_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "relay request body is too large",
            )
        }
    };
    let inbound_model = match routed_inbound_model(&inbound, &body) {
        Ok(model) => model,
        Err(error) => return translation_error(error),
    };
    let bound_incarnations = routed.bound_accounts_with_incarnations();
    let overrides = routed
        .observed_quotas
        .reset_overrides_dir()
        .and_then(|dir| ResetOverrideStore::load(dir).ok());
    let start_index = 0;
    let mut last_rate_limit = None;
    // Accounts already attempted for this request. After an upstream 429 the
    // same rule is retried so a sibling account of the same provider is tried
    // before any later rule.
    let mut tried: HashSet<(String, String)> = HashSet::new();

    loop {
        let now = OffsetDateTime::now_utc();
        routed.sync_limits_from_disk();
        if let Some(store) = overrides.as_ref() {
            routed.observed_quotas.apply_reset_overrides(store, now);
        }
        // Re-read snapshots every attempt so a 429 retry sees evictions or
        // invalidations written (in-process or on disk) while the previous
        // attempt was in flight.
        let quotas = routed
            .quota_source
            .snapshot_for_incarnations(&bound_incarnations);
        let selection = {
            let mut router = routed.router.lock().await;
            if let Some(store) = overrides.as_ref() {
                router.apply_reset_overrides(store, now);
            }
            // Cooldowns shared through the observed-quota cache (for example
            // restored from the durable usage ledger) rank accounts out before
            // any upstream I/O.
            for (provider_id, account_id, incarnation) in &bound_incarnations {
                if let Some(observation) = routed
                    .observed_quotas
                    .throttle_observation_for_incarnation_at(
                        provider_id,
                        account_id,
                        incarnation.as_deref(),
                        now,
                    )
                {
                    router.record_throttle_observation(provider_id, account_id, observation);
                }
            }
            router.select_next_excluding_with_overrides(
                &routed.rules,
                &routed.accounts,
                &quotas,
                &inbound_model,
                start_index,
                now,
                &tried,
                overrides.as_ref(),
                Some(&routed.observed_quotas),
            )
        };
        let selection = match selection {
            Ok(selection) => selection,
            Err(error) => {
                return last_rate_limit.unwrap_or_else(|| routed_selection_error(error));
            }
        };
        let Some((target, incarnation)) = routed.target_with_incarnation(&selection) else {
            return json_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "selected routing target is unavailable",
            );
        };
        if let Some(observation) = routed
            .observed_quotas
            .throttle_observation_for_incarnation_at(
                &selection.provider_id,
                &selection.account_id,
                incarnation,
                now,
            )
        {
            routed.router.lock().await.record_throttle_observation(
                &selection.provider_id,
                &selection.account_id,
                observation,
            );
            tried.insert((selection.provider_id.clone(), selection.account_id.clone()));
            continue;
        }

        let translated = match state.translator.request(
            inbound.dialect,
            target.dialect,
            TranslationContext {
                source_model: inbound.source_model.as_deref(),
                target_model: Some(&selection.target_model),
                source_stream: inbound.source_stream,
                default_reasoning: routed.settings.default_reasoning_budget.as_ref(),
                route_reasoning: selection.reasoning_budget.as_ref(),
            },
            &body,
        ) {
            Ok(translated) => translated,
            Err(error) => return translation_error(error),
        };
        let endpoint = match upstream_endpoint(
            target,
            translated.target_model.as_deref(),
            translated.stream,
        ) {
            Ok(endpoint) => endpoint,
            Err(error) => return translation_error(error),
        };
        let headers = match routed_outbound_headers(
            &parts.headers,
            parts.version,
            inbound.dialect,
            target,
            &state.via_pseudonym,
        ) {
            Ok(headers) => headers,
            Err(_) => {
                return json_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "relay upstream credential header is invalid",
                );
            }
        };
        // Taken before the request leaves: a response that outlives an
        // invalidation of this incarnation belongs to the predecessor credential.
        let dispatched_at = OffsetDateTime::now_utc();
        let upstream = match state
            .upstream_client(&endpoint)
            .request(parts.method.clone(), endpoint)
            .headers(headers)
            .body(translated.body)
            .send()
            .await
        {
            Ok(response) => response,
            Err(_) => return json_error(StatusCode::BAD_GATEWAY, "relay upstream request failed"),
        };

        let observed_at = OffsetDateTime::now_utc();
        let header_snapshots = match classify_rate_limit_headers(
            upstream.headers(),
            &selection.account_id,
            Some(&selection.target_model),
            upstream.status(),
            observed_at,
        ) {
            ParsedRateLimitHeaders::Observed(snapshots) => {
                if !snapshots.is_empty() {
                    routed
                        .observed_quotas
                        .record_all_for_incarnation_dispatched(
                            &selection.provider_id,
                            incarnation,
                            dispatched_at,
                            snapshots.clone(),
                        );
                }
                snapshots
            }
            ParsedRateLimitHeaders::Malformed => {
                // Invalidate previously cached low-utilization snapshots without
                // clearing any active HTTP 429 cooldown deadline (ARCHITECTURE.md).
                routed.observed_quotas.invalidate_snapshots_only_dispatched(
                    &selection.provider_id,
                    &selection.account_id,
                    incarnation,
                    dispatched_at,
                );
                Vec::new()
            }
            ParsedRateLimitHeaders::Absent => Vec::new(),
        };

        if upstream.status() != StatusCode::TOO_MANY_REQUESTS {
            return upstream_response(state, inbound.dialect, target.dialect, upstream).await;
        }

        let deadline = rate_limit_deadline(
            upstream.headers(),
            &header_snapshots,
            &selection,
            observed_at,
        );
        routed
            .observed_quotas
            .record_throttle_observation_for_incarnation_dispatched(
                &selection.provider_id,
                &selection.account_id,
                incarnation,
                deadline,
                observed_at,
                dispatched_at,
            );
        let response = upstream_error(upstream.status(), upstream.headers());
        {
            let mut router = routed.router.lock().await;
            router.record_account_throttle_at(
                &selection.provider_id,
                &selection.account_id,
                deadline,
                observed_at,
            );
        }
        tried.insert((selection.provider_id.clone(), selection.account_id.clone()));
        last_rate_limit = Some(response);
    }
}

fn routed_inbound_model(inbound: &InboundRoute, body: &[u8]) -> Result<String> {
    if let Some(model) = inbound.source_model.as_deref() {
        if !model.trim().is_empty() {
            return Ok(model.to_owned());
        }
    } else if let Ok(serde_json::Value::Object(root)) = serde_json::from_slice(body) {
        if let Some(model) = root
            .get("model")
            .and_then(serde_json::Value::as_str)
            .filter(|model| !model.trim().is_empty())
        {
            return Ok(model.to_owned());
        }
    }
    Err(relay_error(
        "routed relay request must contain a nonempty model",
    ))
}

fn routed_selection_error(error: RouteError) -> Response<Body> {
    let status = if error == RouteError::UnmatchedModel {
        StatusCode::BAD_REQUEST
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    json_error(status, &error.to_string())
}

fn request_is_authorized(state: &ServerState, headers: &HeaderMap) -> bool {
    state
        .relay_auth_token
        .as_ref()
        .is_none_or(|expected| bearer_matches(headers, expected.expose()))
}

fn bearer_matches(headers: &HeaderMap, expected: &[u8]) -> bool {
    let Some(actual) = headers.get(AUTHORIZATION).map(HeaderValue::as_bytes) else {
        return false;
    };
    let Some((scheme, token)) = actual.split_at_checked(6) else {
        return false;
    };
    scheme.eq_ignore_ascii_case(b"Bearer")
        && token.first() == Some(&b' ')
        && token[1..].ct_eq(expected).into()
}

#[derive(Debug, PartialEq, Eq)]
struct InboundRoute {
    dialect: WireFormat,
    source_model: Option<String>,
    source_stream: bool,
}

fn route_for_path(path: &str) -> Option<InboundRoute> {
    match path {
        "/v1/chat/completions" => Some(inbound_route(WireFormat::OpenAiChatCompletions)),
        "/v1/responses" => Some(inbound_route(WireFormat::OpenAiResponses)),
        "/v1/images/generations" => Some(inbound_route(WireFormat::OpenAiImagesGenerations)),
        "/v1/messages" => Some(inbound_route(WireFormat::AnthropicMessages)),
        _ => gemini_route_from_path(path).map(|(source_model, source_stream)| InboundRoute {
            dialect: WireFormat::GeminiGenerateContent,
            source_model: Some(source_model.to_string()),
            source_stream,
        }),
    }
}

fn inbound_route(dialect: WireFormat) -> InboundRoute {
    InboundRoute {
        dialect,
        source_model: None,
        source_stream: false,
    }
}

fn gemini_route_from_path(path: &str) -> Option<(&str, bool)> {
    let model_and_action = path.strip_prefix("/v1beta/models/")?;
    let (model, source_stream) = model_and_action
        .strip_suffix(":generateContent")
        .map(|model| (model, false))
        .or_else(|| {
            model_and_action
                .strip_suffix(":streamGenerateContent")
                .map(|model| (model, true))
        })?;
    (!model.is_empty()).then_some((model, source_stream))
}

fn upstream_endpoint(
    target: &RelayTarget,
    target_model: Option<&str>,
    stream: bool,
) -> Result<reqwest::Url> {
    let mut endpoint = target.base_url.clone();
    let mut segments = endpoint
        .path_segments_mut()
        .map_err(|_| relay_error("relay upstream base URL cannot be used for paths"))?;
    segments.pop_if_empty();
    match target.dialect {
        WireFormat::OpenAiChatCompletions => {
            segments.extend(["v1", "chat", "completions"]);
        }
        WireFormat::OpenAiResponses => {
            segments.extend(["v1", "responses"]);
        }
        WireFormat::OpenAiImagesGenerations => {
            segments.extend(["v1", "images", "generations"]);
        }
        WireFormat::AnthropicMessages => {
            segments.extend(["v1", "messages"]);
        }
        WireFormat::GeminiGenerateContent => {
            let model = target_model
                .filter(|model| !model.is_empty())
                .ok_or_else(|| relay_error("Gemini target model is missing after translation"))?;
            let action = if stream {
                "streamGenerateContent"
            } else {
                "generateContent"
            };
            let model_and_action = format!("{model}:{action}");
            segments.extend(["v1beta", "models", model_and_action.as_str()]);
        }
    };
    drop(segments);
    if target.dialect == WireFormat::GeminiGenerateContent && stream {
        endpoint.query_pairs_mut().append_pair("alt", "sse");
    }
    Ok(endpoint)
}

fn outbound_headers(
    inbound: &HeaderMap,
    inbound_version: Version,
    relay_auth_used: bool,
    inbound_dialect: WireFormat,
    target: &RelayTarget,
    via_pseudonym: &str,
) -> Result<HeaderMap> {
    let connection_scoped = connection_scoped_headers(inbound);
    let mut outbound = HeaderMap::new();
    for (name, value) in inbound {
        if is_hop_by_hop(name)
            || connection_scoped.contains(name)
            || name == HOST
            || name == CONTENT_LENGTH
            || name == VIA
            || (relay_auth_used && name == AUTHORIZATION)
            || ((target.auth.is_some() || inbound_dialect != target.dialect)
                && is_vendor_auth_header(name))
        {
            continue;
        }
        outbound.append(name.clone(), value.clone());
    }
    if let Some(auth) = &target.auth {
        apply_upstream_auth(&mut outbound, auth)?;
    }
    outbound
        .entry(CONTENT_TYPE)
        .or_insert(HeaderValue::from_static("application/json"));
    if target.dialect == WireFormat::AnthropicMessages {
        outbound
            .entry(HeaderName::from_static("anthropic-version"))
            .or_insert(HeaderValue::from_static(ANTHROPIC_VERSION));
    }
    outbound.insert(
        VIA,
        outbound_via_header(
            inbound,
            inbound_version,
            &connection_scoped,
            via_pseudonym,
            true,
        )?,
    );
    Ok(outbound)
}

fn routed_outbound_headers(
    inbound: &HeaderMap,
    inbound_version: Version,
    inbound_dialect: WireFormat,
    target: &RelayTarget,
    via_pseudonym: &str,
) -> Result<HeaderMap> {
    let connection_scoped = connection_scoped_headers(inbound);
    let mut outbound = HeaderMap::new();
    for (name, value) in inbound {
        if !connection_scoped.contains(name)
            && is_permitted_routed_inbound_header(name, inbound_dialect, target.dialect)
        {
            outbound.append(name.clone(), value.clone());
        }
    }
    outbound.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    if target.dialect == WireFormat::AnthropicMessages {
        outbound
            .entry(HeaderName::from_static("anthropic-version"))
            .or_insert(HeaderValue::from_static(ANTHROPIC_VERSION));
    }
    outbound.insert(
        VIA,
        outbound_via_header(
            inbound,
            inbound_version,
            &connection_scoped,
            via_pseudonym,
            false,
        )?,
    );
    if let Some(auth) = &target.auth {
        apply_upstream_auth(&mut outbound, auth)?;
    }
    Ok(outbound)
}

fn reject_self_targeting_mode(
    mode: &RelayRequestMode,
    listener_ip: IpAddr,
    listener_port: u16,
    ipv6_accepts_ipv4: bool,
) -> Result<()> {
    let targets_self = |target: &RelayTarget| {
        endpoint_targets_listener_with_options(
            &target.base_url,
            listener_ip,
            listener_port,
            ipv6_accepts_ipv4,
            None,
        )
    };
    let self_targeted = match mode {
        RelayRequestMode::Fixed(Some(target)) => targets_self(target),
        RelayRequestMode::Fixed(None) => false,
        RelayRequestMode::Routed(routed) => {
            let active_providers: HashSet<&str> = routed
                .rules
                .iter()
                .map(|rule| rule.provider_id.as_str())
                .collect();
            routed
                .targets
                .iter()
                .filter(|((provider_id, _), _)| active_providers.contains(provider_id.as_str()))
                .any(|(_, bound)| targets_self(&bound.target))
        }
    };
    if self_targeted {
        return Err(relay_error(
            "relay upstream endpoint cannot target the relay listener itself",
        ));
    }
    Ok(())
}

fn generate_via_pseudonym() -> Result<String> {
    let mut nonce = [0u8; 16];
    getrandom::getrandom(&mut nonce)
        .map_err(|_| relay_error("relay loop-guard token could not be initialized"))?;
    let mut pseudonym = String::from("cam-relay-");
    for byte in nonce {
        use std::fmt::Write;
        let _ = write!(&mut pseudonym, "{byte:02x}");
    }
    Ok(pseudonym)
}

fn via_received_protocol(version: Version) -> &'static str {
    match version {
        Version::HTTP_09 => "0.9",
        Version::HTTP_10 => "1.0",
        Version::HTTP_11 => "1.1",
        Version::HTTP_2 => "2",
        Version::HTTP_3 => "3",
        _ => "1.1",
    }
}

fn trim_ows(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|byte| !matches!(byte, b' ' | b'\t'))
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|byte| !matches!(byte, b' ' | b'\t'))
        .map_or(start, |index| index + 1);
    &bytes[start..end]
}

/// Split an RFC 9110 §7.6.3 `Via` field value as raw bytes on commas outside
/// nested `(...)` comments (honoring `\` quoted-pairs and `obs-text` bytes
/// `0x80..=0xFF` inside comments per RFC 9110 §5.6.5).
///
/// Returns `None` if the header value has unbalanced comments (`(` without `)`
/// or stray `)`) or a trailing `\` escape, so malformed comments can never hide
/// appended relay hops from downstream loop detection.
fn split_via_entries(raw: &[u8]) -> Option<Vec<&[u8]>> {
    let mut entries = Vec::new();
    let mut start = 0usize;
    let mut depth = 0usize;
    let mut escaped = false;
    for (idx, &byte) in raw.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        match byte {
            b'\\' if depth > 0 => escaped = true,
            b'(' => depth += 1,
            b')' => {
                if depth == 0 {
                    return None;
                }
                depth -= 1;
            }
            b',' if depth == 0 => {
                let entry = trim_ows(&raw[start..idx]);
                if !entry.is_empty() {
                    entries.push(entry);
                }
                start = idx + 1;
            }
            _ => {}
        }
    }
    if depth != 0 || escaped {
        return None;
    }
    let tail = trim_ows(&raw[start..]);
    if !tail.is_empty() {
        entries.push(tail);
    }
    Some(entries)
}

/// Extract `(received-protocol, received-by pseudonym)` as ASCII byte slices
/// from one RFC 9110 §7.6.3 `Via` entry (`received-protocol RWS received-by
/// [ RWS comment ]`), ignoring any `obs-text` bytes inside the comment.
fn parse_via_entry(entry: &[u8]) -> Option<(&[u8], &[u8])> {
    let trimmed = trim_ows(entry);
    let proto_end = trimmed
        .iter()
        .position(|byte| matches!(byte, b' ' | b'\t'))?;
    let proto = &trimmed[..proto_end];
    if proto.is_empty() || !proto.iter().all(|byte| (0x21..=0x7E).contains(byte)) {
        return None;
    }
    let rest_start = trimmed[proto_end..]
        .iter()
        .position(|byte| !matches!(byte, b' ' | b'\t'))?
        + proto_end;
    let rest = &trimmed[rest_start..];
    let by_end = rest
        .iter()
        .position(|byte| matches!(byte, b' ' | b'\t' | b'('))
        .unwrap_or(rest.len());
    let received_by = &rest[..by_end];
    if received_by.is_empty() || !received_by.iter().all(|byte| (0x21..=0x7E).contains(byte)) {
        return None;
    }
    let host_or_pseudonym = if received_by.starts_with(b"[") {
        received_by
    } else if let Some(colon) = received_by.iter().rposition(|byte| *byte == b':') {
        let host = &received_by[..colon];
        let port = &received_by[colon + 1..];
        if !host.is_empty() && !port.is_empty() && port.iter().all(u8::is_ascii_digit) {
            host
        } else {
            received_by
        }
    } else {
        received_by
    };
    Some((proto, host_or_pseudonym))
}

fn is_relay_pseudonym(pseudonym: &[u8]) -> bool {
    pseudonym.len() == 42
        && pseudonym[..10].eq_ignore_ascii_case(b"cam-relay-")
        && pseudonym[10..].iter().all(u8::is_ascii_hexdigit)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InboundViaCheck {
    Ok,
    LoopDetected,
    Malformed,
}

fn inspect_inbound_via(headers: &HeaderMap, own_pseudonym: &str) -> InboundViaCheck {
    let own_bytes = own_pseudonym.as_bytes();
    let mut relay_hops = 0usize;
    let mut malformed = false;
    for value in headers.get_all(VIA) {
        let Some(entries) = split_via_entries(value.as_bytes()) else {
            malformed = true;
            continue;
        };
        for entry in entries {
            let Some((_, pseudonym)) = parse_via_entry(entry) else {
                continue;
            };
            if pseudonym.eq_ignore_ascii_case(own_bytes) {
                return InboundViaCheck::LoopDetected;
            }
            if is_relay_pseudonym(pseudonym) {
                relay_hops = relay_hops.saturating_add(1);
                if relay_hops >= MAX_RELAY_HOPS {
                    return InboundViaCheck::LoopDetected;
                }
            }
        }
    }
    if malformed {
        InboundViaCheck::Malformed
    } else {
        InboundViaCheck::Ok
    }
}

fn outbound_via_header(
    inbound: &HeaderMap,
    inbound_version: Version,
    connection_scoped: &HashSet<HeaderName>,
    own_pseudonym: &str,
    preserve_non_relay_entries: bool,
) -> Result<HeaderValue> {
    let mut entries: Vec<Vec<u8>> = Vec::new();
    // Honor RFC 9110 §7.6.1: when `Connection` nominates `Via`, remove all
    // inbound `Via` entries rather than forwarding them onward.
    if !connection_scoped.contains(&VIA) {
        for value in inbound.get_all(VIA) {
            let Some(parsed_entries) = split_via_entries(value.as_bytes()) else {
                return Err(relay_error("relay received malformed Via header"));
            };
            for entry in parsed_entries {
                if preserve_non_relay_entries {
                    entries.push(entry.to_vec());
                } else if let Some((proto, pseudonym)) = parse_via_entry(entry) {
                    if is_relay_pseudonym(pseudonym) {
                        let mut canonical = Vec::with_capacity(proto.len() + 1 + pseudonym.len());
                        canonical.extend_from_slice(proto);
                        canonical.push(b' ');
                        canonical.extend(pseudonym.iter().map(u8::to_ascii_lowercase));
                        entries.push(canonical);
                    }
                }
            }
        }
    }
    entries
        .push(format!("{} {own_pseudonym}", via_received_protocol(inbound_version)).into_bytes());
    let mut joined = Vec::new();
    for (idx, entry) in entries.iter().enumerate() {
        if idx > 0 {
            joined.extend_from_slice(b", ");
        }
        joined.extend_from_slice(entry);
    }
    HeaderValue::from_bytes(&joined)
        .map_err(|_| relay_error("relay Via header could not be constructed"))
}

/// Parse every header field name nominated in one or more `Connection` header
/// values (RFC 9110 §7.6.1) so relays remove connection-scoped fields before
/// forwarding a message.
fn connection_scoped_headers(headers: &HeaderMap) -> HashSet<HeaderName> {
    let mut scoped = HashSet::new();
    for value in headers.get_all(CONNECTION) {
        for token in value.as_bytes().split(|byte| *byte == b',') {
            let start = token
                .iter()
                .position(|byte| !matches!(byte, b' ' | b'\t'))
                .unwrap_or(token.len());
            let end = token
                .iter()
                .rposition(|byte| !matches!(byte, b' ' | b'\t'))
                .map_or(start, |index| index + 1);
            let trimmed = &token[start..end];
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(name) = HeaderName::from_bytes(trimmed) {
                scoped.insert(name);
            }
        }
    }
    scoped
}

/// Strict allowlist of non-credential inbound headers forwarded in routed mode.
///
/// Routed mode never forwards arbitrary inbound headers because upstream
/// gateways can accept vendor-specific auth or account-selector headers (such
/// as Azure OpenAI `api-key`, `ocp-apim-subscription-key`, cookies, or
/// organization headers) that would authenticate an unconfigured account while
/// quota observations are attributed to the configured `RoutedRelayTarget`.
/// Non-credential dialect feature flags (`anthropic-version`, `anthropic-beta`,
/// `openai-beta`) are forwarded only when both the inbound request and the
/// chosen target belong to the matching dialect family so same-dialect clients
/// keep beta capability parity while cross-dialect translations strip them.
fn is_permitted_routed_inbound_header(
    name: &HeaderName,
    inbound_dialect: WireFormat,
    target_dialect: WireFormat,
) -> bool {
    if name == ACCEPT {
        return true;
    }
    match (inbound_dialect, target_dialect) {
        (WireFormat::AnthropicMessages, WireFormat::AnthropicMessages) => {
            name == "anthropic-version" || name == "anthropic-beta"
        }
        (
            WireFormat::OpenAiChatCompletions
            | WireFormat::OpenAiResponses
            | WireFormat::OpenAiImagesGenerations,
            WireFormat::OpenAiChatCompletions
            | WireFormat::OpenAiResponses
            | WireFormat::OpenAiImagesGenerations,
        ) => name == "openai-beta",
        _ => false,
    }
}

/// Protocol and framing headers that must never be overwritten by a configured
/// `RelayUpstreamAuth::Header` credential.
fn is_reserved_protocol_header(name: &HeaderName) -> bool {
    is_hop_by_hop(name)
        || name == HOST
        || name == CONTENT_LENGTH
        || name == CONTENT_TYPE
        || name == CONTENT_ENCODING
        || name == ACCEPT
        || name == ACCEPT_ENCODING
        || name == EXPECT
        || name == VIA
        || name == "anthropic-version"
        || name == "anthropic-beta"
        || name == "openai-beta"
}

struct LoopbackOnlyResolver;

impl reqwest::dns::Resolve for LoopbackOnlyResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let result = resolve_loopback_host(name.as_str()).map(|addrs| {
            let iter: reqwest::dns::Addrs = Box::new(addrs.into_iter());
            iter
        });
        Box::pin(async move { result })
    }
}

fn resolve_loopback_host(
    host: &str,
) -> std::result::Result<Vec<SocketAddr>, Box<dyn std::error::Error + Send + Sync>> {
    let bare = host
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(host);
    if is_localhost_name(bare) {
        // RFC 6761 §6.3: resolve `localhost` and `.localhost` names directly
        // to loopback without querying system DNS or `/etc/hosts`, so
        // plaintext HTTP or loopback upstreams can never be redirected
        // off-host.
        return Ok(vec![
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0),
        ]);
    }
    if let Ok(ip) = bare.parse::<IpAddr>() {
        if ip.is_loopback() {
            return Ok(vec![SocketAddr::new(ip, 0)]);
        }
    }
    Err(Box::new(io::Error::new(
        io::ErrorKind::PermissionDenied,
        "loopback-only relay client refused non-loopback upstream host",
    )))
}

fn is_vendor_auth_header(name: &HeaderName) -> bool {
    name == AUTHORIZATION || name == "x-api-key" || name == "x-goog-api-key"
}

fn is_hop_by_hop(name: &HeaderName) -> bool {
    name == CONNECTION
        || name == TRANSFER_ENCODING
        || name == "keep-alive"
        || name == "proxy-authenticate"
        || name == "proxy-authentication-info"
        || name == "proxy-authorization"
        || name == "proxy-connection"
        || name == "te"
        || name == "trailer"
        || name == "upgrade"
}

fn validate_upstream_auth(auth: &RelayUpstreamAuth) -> Result<()> {
    match auth {
        RelayUpstreamAuth::Bearer(secret) => {
            let mut value = Zeroizing::new(Vec::with_capacity(7 + secret.expose().len()));
            value.extend_from_slice(b"Bearer ");
            value.extend_from_slice(secret.expose());
            HeaderValue::from_bytes(&value)
                .map_err(|_| relay_error("upstream credential contains invalid header bytes"))?;
        }
        RelayUpstreamAuth::Header { name, value } => {
            if is_reserved_protocol_header(name) {
                return Err(relay_error(
                    "upstream credential header name is not allowed",
                ));
            }
            HeaderValue::from_bytes(value.expose())
                .map_err(|_| relay_error("upstream credential contains invalid header bytes"))?;
        }
    }
    Ok(())
}

fn apply_upstream_auth(headers: &mut HeaderMap, auth: &RelayUpstreamAuth) -> Result<()> {
    match auth {
        RelayUpstreamAuth::Bearer(secret) => {
            let mut value = Zeroizing::new(Vec::with_capacity(7 + secret.expose().len()));
            value.extend_from_slice(b"Bearer ");
            value.extend_from_slice(secret.expose());
            let value = HeaderValue::from_bytes(&value)
                .map_err(|_| relay_error("upstream credential contains invalid header bytes"))?;
            headers.insert(AUTHORIZATION, value);
        }
        RelayUpstreamAuth::Header { name, value } => {
            let value = HeaderValue::from_bytes(value.expose())
                .map_err(|_| relay_error("upstream credential contains invalid header bytes"))?;
            headers.insert(name.clone(), value);
        }
    }
    Ok(())
}

async fn upstream_response(
    state: &ServerState,
    inbound: WireFormat,
    upstream_dialect: WireFormat,
    upstream: reqwest::Response,
) -> Response<Body> {
    let status = upstream.status();
    if !status.is_success() {
        return upstream_error(status, upstream.headers());
    }

    let headers = response_headers(upstream.headers());
    let is_event_stream = upstream
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|value| value.trim().eq_ignore_ascii_case("text/event-stream"));

    if inbound == upstream_dialect {
        let stream = upstream.bytes_stream().map(|item| {
            item.map_err(|_| io::Error::other("relay upstream response stream failed"))
        });
        return build_response(status, headers, Body::from_stream(stream));
    }

    if is_event_stream {
        let stream = translate_sse(
            upstream.bytes_stream(),
            upstream_dialect,
            state.translator.stream(upstream_dialect, inbound),
        );
        return build_response(status, headers, Body::from_stream(stream));
    }

    let body = match collect_limited(upstream.bytes_stream(), MAX_RESPONSE_BYTES).await {
        Ok(body) => body,
        Err(error) => return *error,
    };
    match state.translator.response(upstream_dialect, inbound, &body) {
        Ok(body) => build_response(status, headers, Body::from(body)),
        Err(error) => translation_error(error),
    }
}

async fn collect_limited<S>(
    stream: S,
    limit: usize,
) -> std::result::Result<Vec<u8>, Box<Response<Body>>>
where
    S: Stream<Item = std::result::Result<Bytes, reqwest::Error>>,
{
    let mut stream = Box::pin(stream);
    let mut output = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|_| {
            Box::new(json_error(
                StatusCode::BAD_GATEWAY,
                "relay upstream response stream failed",
            ))
        })?;
        if output.len().saturating_add(chunk.len()) > limit {
            return Err(Box::new(json_error(
                StatusCode::BAD_GATEWAY,
                "relay upstream response body is too large to translate",
            )));
        }
        output.extend_from_slice(&chunk);
    }
    Ok(output)
}

struct SseState<S> {
    upstream: Pin<Box<S>>,
    buffer: Vec<u8>,
    upstream_dialect: WireFormat,
    translator: Box<dyn RelayStreamTranslator>,
    pending: VecDeque<Bytes>,
    upstream_done: bool,
    terminal_seen: bool,
}

fn translate_sse<S>(
    upstream: S,
    upstream_dialect: WireFormat,
    translator: Box<dyn RelayStreamTranslator>,
) -> impl Stream<Item = std::result::Result<Bytes, io::Error>>
where
    S: Stream<Item = std::result::Result<Bytes, reqwest::Error>>,
{
    let state = SseState {
        upstream: Box::pin(upstream),
        buffer: Vec::new(),
        upstream_dialect,
        translator,
        pending: VecDeque::new(),
        upstream_done: false,
        terminal_seen: false,
    };
    stream::unfold(state, |mut state| async move {
        loop {
            if let Some(output) = state.pending.pop_front() {
                return Some((Ok(output), state));
            }
            if let Some(event) = take_sse_event(&mut state.buffer) {
                if let Some(source) = parse_sse_event(&event) {
                    state.terminal_seen |= source.terminal;
                    if let Err(error) = queue_translated_events(&mut state, &source) {
                        return Some((Err(error), state));
                    }
                } else {
                    state.pending.push_back(Bytes::from(event));
                }
                continue;
            }
            if state.upstream_done {
                if !state.buffer.is_empty() {
                    let event = std::mem::take(&mut state.buffer);
                    if let Some(source) = parse_sse_event(&event) {
                        state.terminal_seen |= source.terminal;
                        if let Err(error) = queue_translated_events(&mut state, &source) {
                            return Some((Err(error), state));
                        }
                    } else {
                        state.pending.push_back(Bytes::from(event));
                    }
                    continue;
                }
                if matches!(
                    state.upstream_dialect,
                    WireFormat::GeminiGenerateContent | WireFormat::OpenAiResponses
                ) && !state.terminal_seen
                {
                    state.terminal_seen = true;
                    let terminal = ParsedSseEvent {
                        event_name: None,
                        data: Vec::new(),
                        terminal: true,
                    };
                    if let Err(error) = queue_translated_events(&mut state, &terminal) {
                        return Some((Err(error), state));
                    }
                    continue;
                }
                return None;
            }
            match state.upstream.next().await {
                Some(Ok(chunk)) => {
                    if state.buffer.len().saturating_add(chunk.len()) > MAX_STREAM_EVENT_BYTES {
                        return Some((
                            Err(io::Error::other("relay stream event is too large")),
                            state,
                        ));
                    }
                    state.buffer.extend_from_slice(&chunk);
                }
                Some(Err(_)) => {
                    return Some((
                        Err(io::Error::other("relay upstream response stream failed")),
                        state,
                    ));
                }
                None => state.upstream_done = true,
            }
        }
    })
}

fn queue_translated_events<S>(
    state: &mut SseState<S>,
    source: &ParsedSseEvent,
) -> std::result::Result<(), io::Error> {
    let translated = state
        .translator
        .translate(SourceEvent {
            event_name: source.event_name.as_deref(),
            data: &source.data,
            terminal: source.terminal,
        })
        .map_err(|_| io::Error::other("relay stream event translation failed"))?;
    state.pending.extend(
        translated
            .into_iter()
            .filter_map(frame_translated_event)
            .map(Bytes::from),
    );
    Ok(())
}

struct ParsedSseEvent {
    event_name: Option<String>,
    data: Vec<u8>,
    terminal: bool,
}

fn parse_sse_event(event: &[u8]) -> Option<ParsedSseEvent> {
    let normalized = String::from_utf8_lossy(event).replace("\r\n", "\n");
    let mut event_name = None;
    let mut data = Vec::new();
    for line in normalized.lines() {
        if let Some(value) = line.strip_prefix("event:") {
            event_name = Some(value.strip_prefix(' ').unwrap_or(value).to_string());
            continue;
        }
        let Some(value) = line.strip_prefix("data:") else {
            continue;
        };
        if !data.is_empty() {
            data.push(b'\n');
        }
        data.extend_from_slice(value.strip_prefix(' ').unwrap_or(value).as_bytes());
    }
    if data.is_empty() {
        return None;
    }
    let terminal = data == b"[DONE]" || event_name.as_deref() == Some("message_stop");
    Some(ParsedSseEvent {
        event_name,
        data,
        terminal,
    })
}

fn frame_translated_event(event: TranslatedEvent) -> Option<Vec<u8>> {
    if event.terminal && event.data.is_empty() && event.event_name.is_none() {
        return None;
    }
    if event.data.is_empty() && event.event_name.is_none() {
        return None;
    }
    let mut framed = Vec::with_capacity(event.data.len() + 32);
    if let Some(event_name) = event.event_name {
        framed.extend_from_slice(b"event: ");
        framed.extend_from_slice(event_name.as_bytes());
        framed.push(b'\n');
    }
    for line in event.data.split(|byte| *byte == b'\n') {
        framed.extend_from_slice(b"data: ");
        framed.extend_from_slice(line);
        framed.push(b'\n');
    }
    framed.push(b'\n');
    Some(framed)
}

fn take_sse_event(buffer: &mut Vec<u8>) -> Option<Vec<u8>> {
    // SSE permits LF and CRLF. Events are intentionally small and capped above;
    // a linear scan keeps this parser dependency-free.
    let (end, delimiter_len) = buffer
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|position| (position, 4))
        .or_else(|| {
            buffer
                .windows(2)
                .position(|window| window == b"\n\n")
                .map(|position| (position, 2))
        })?;
    let rest = buffer.split_off(end + delimiter_len);
    Some(std::mem::replace(buffer, rest))
}

fn response_headers(upstream: &HeaderMap) -> HeaderMap {
    let connection_scoped = connection_scoped_headers(upstream);
    let mut headers = HeaderMap::new();
    for (name, value) in upstream {
        if !is_hop_by_hop(name) && !connection_scoped.contains(name) && name != CONTENT_LENGTH {
            headers.append(name.clone(), value.clone());
        }
    }
    headers
}

fn upstream_error(status: StatusCode, upstream_headers: &HeaderMap) -> Response<Body> {
    let mut response = json_error(status, "relay upstream returned an error");
    let connection_scoped = connection_scoped_headers(upstream_headers);
    if !connection_scoped.contains(&RETRY_AFTER) {
        let mut retry_values = upstream_headers.get_all(RETRY_AFTER).iter();
        if let (Some(retry_after), None) = (retry_values.next(), retry_values.next()) {
            let value = retry_after.as_bytes();
            if !value.is_empty() && value.len() <= 20 && value.iter().all(u8::is_ascii_digit) {
                response
                    .headers_mut()
                    .insert(RETRY_AFTER, retry_after.clone());
            }
        }
    }
    response
}

fn rate_limit_deadline(
    headers: &HeaderMap,
    observed_snapshots: &[crate::model::QuotaSnapshot],
    selection: &RouteSelection,
    observed_at: OffsetDateTime,
) -> OffsetDateTime {
    let retry_after =
        parse_retry_after_deadline(headers, StatusCode::TOO_MANY_REQUESTS, observed_at);
    let prior_quota_reset = selection
        .quota_resets_at
        .filter(|reset| *reset > observed_at);
    let response_header_reset = observed_snapshots
        .iter()
        .filter_map(|snapshot| snapshot.resets_at.as_deref())
        .filter_map(|raw| {
            OffsetDateTime::parse(raw, &time::format_description::well_known::Rfc3339).ok()
        })
        .filter(|reset| *reset > observed_at)
        .max();
    let reset_only_header = parse_rate_limit_reset_deadline(headers, observed_at);

    [
        retry_after,
        prior_quota_reset,
        response_header_reset,
        reset_only_header,
    ]
    .into_iter()
    .flatten()
    .max()
    .unwrap_or(observed_at + ROUTE_FALLBACK_THROTTLE)
}

fn build_response(status: StatusCode, headers: HeaderMap, body: Body) -> Response<Body> {
    let mut response = Response::new(body);
    *response.status_mut() = status;
    *response.headers_mut() = headers;
    response
}

fn unauthorized() -> Response<Body> {
    let mut response = json_error(StatusCode::UNAUTHORIZED, "relay authentication required");
    response
        .headers_mut()
        .insert(WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    response
}

fn translation_error(error: Error) -> Response<Body> {
    json_error(StatusCode::BAD_REQUEST, &error.to_string())
}

fn json_error(status: StatusCode, message: &str) -> Response<Body> {
    let body = serde_json::to_vec(&json!({ "error": { "message": message } }))
        .unwrap_or_else(|_| br#"{"error":{"message":"internal relay error"}}"#.to_vec());
    let mut response = Response::new(Body::from(body));
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    response
}

pub(super) fn validate_bearer_token(token: &str) -> Result<()> {
    // RFC 6750 §2.1 `b64token = 1*( ALPHA / DIGIT / "-" / "." / "_" / "~" / "+" / "/" ) *"="`
    let body = token.trim_end_matches('=');
    if body.is_empty()
        || !body.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'+' | b'/')
        })
    {
        return Err(relay_error(
            "relay auth token must be a valid RFC 6750 bearer token",
        ));
    }
    Ok(())
}

pub(super) fn bearer_header_value(token: &str) -> Result<HeaderValue> {
    validate_bearer_token(token)?;
    let mut value = Zeroizing::new(Vec::with_capacity(7 + token.len()));
    value.extend_from_slice(b"Bearer ");
    value.extend_from_slice(token.as_bytes());
    HeaderValue::from_bytes(&value)
        .map_err(|_| relay_error("relay auth token contains invalid header bytes"))
}

fn relay_error(message: &'static str) -> Error {
    Error::Io(io::Error::other(message))
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::extract::State;
    use axum::http::Request as HttpRequest;
    use axum::routing::post;
    use tokio::sync::oneshot;

    use super::*;

    struct MarkerTranslator {
        stream_events: Arc<AtomicUsize>,
    }

    impl MarkerTranslator {
        fn new() -> Self {
            Self {
                stream_events: Arc::new(AtomicUsize::new(0)),
            }
        }
    }

    impl RelayTranslator for MarkerTranslator {
        fn request(
            &self,
            _from: WireFormat,
            _to: WireFormat,
            context: TranslationContext<'_>,
            body: &[u8],
        ) -> Result<TranslatedRequest> {
            let input: serde_json::Value = serde_json::from_slice(body)?;
            Ok(TranslatedRequest {
                body: serde_json::to_vec(&json!({
                    "translatedRequest": input,
                    "sourceModel": context.source_model,
                    "targetModel": context.target_model,
                }))?,
                target_model: context.target_model.map(str::to_string),
                stream: context.source_stream,
            })
        }

        fn response(&self, _from: WireFormat, _to: WireFormat, body: &[u8]) -> Result<Vec<u8>> {
            let input: serde_json::Value = serde_json::from_slice(body)?;
            Ok(serde_json::to_vec(&json!({ "translatedResponse": input }))?)
        }

        fn stream(&self, _from: WireFormat, _to: WireFormat) -> Box<dyn RelayStreamTranslator> {
            Box::new(MarkerStreamTranslator {
                stream_events: Arc::clone(&self.stream_events),
            })
        }
    }

    struct MarkerStreamTranslator {
        stream_events: Arc<AtomicUsize>,
    }

    impl RelayStreamTranslator for MarkerStreamTranslator {
        fn translate(&mut self, event: SourceEvent<'_>) -> Result<Vec<TranslatedEvent>> {
            let number = self.stream_events.fetch_add(1, Ordering::SeqCst) + 1;
            Ok(vec![TranslatedEvent {
                event_name: Some("translated".to_string()),
                data: serde_json::to_vec(&json!({
                    "event": number,
                    "inputBytes": event.data.len(),
                }))?,
                terminal: event.terminal,
            }])
        }
    }

    #[test]
    fn only_documented_paths_select_a_dialect() {
        assert_eq!(
            route_for_path("/v1/chat/completions"),
            Some(inbound_route(WireFormat::OpenAiChatCompletions))
        );
        assert_eq!(
            route_for_path("/v1/responses"),
            Some(inbound_route(WireFormat::OpenAiResponses))
        );
        assert_eq!(
            route_for_path("/v1/images/generations"),
            Some(inbound_route(WireFormat::OpenAiImagesGenerations))
        );
        assert_eq!(
            route_for_path("/v1/messages"),
            Some(inbound_route(WireFormat::AnthropicMessages))
        );
        assert_eq!(
            route_for_path("/v1beta/models/gemini-2.5-pro:generateContent"),
            Some(InboundRoute {
                dialect: WireFormat::GeminiGenerateContent,
                source_model: Some("gemini-2.5-pro".to_string()),
                source_stream: false,
            })
        );
        assert_eq!(
            route_for_path("/v1beta/models/gemini-2.5-flash:streamGenerateContent"),
            Some(InboundRoute {
                dialect: WireFormat::GeminiGenerateContent,
                source_model: Some("gemini-2.5-flash".to_string()),
                source_stream: true,
            })
        );
        for unknown in [
            "/v1/chat/completions/",
            "/v1/messages/extra",
            "/v1/images/generations/",
            "/v1beta/models/:generateContent",
            "/v1beta/models/gemini-2.5-pro:streamGenerateContent/",
        ] {
            assert_eq!(route_for_path(unknown), None, "accepted `{unknown}`");
        }
    }

    #[test]
    fn gemini_upstream_path_carries_model_stream_action_and_sse_query() {
        let target = RelayTarget::new(
            "https://relay-upstream.invalid/",
            WireFormat::GeminiGenerateContent,
        )
        .unwrap();
        let endpoint = upstream_endpoint(&target, Some("gemini-FAKE/model"), true).unwrap();
        assert_eq!(
            endpoint.as_str(),
            "https://relay-upstream.invalid/v1beta/models/gemini-FAKE%2Fmodel:streamGenerateContent?alt=sse"
        );
    }

    #[test]
    fn upstream_endpoint_preserves_base_path_without_corrupting_root_targets() {
        let opencode = RelayTarget::new(
            "https://opencode.ai/zen/",
            WireFormat::OpenAiChatCompletions,
        )
        .unwrap();
        assert_eq!(
            upstream_endpoint(&opencode, None, false).unwrap().as_str(),
            "https://opencode.ai/zen/v1/chat/completions"
        );
        let deepseek = RelayTarget::new(
            "https://api.deepseek.com/",
            WireFormat::OpenAiChatCompletions,
        )
        .unwrap();
        assert_eq!(
            upstream_endpoint(&deepseek, None, false).unwrap().as_str(),
            "https://api.deepseek.com/v1/chat/completions"
        );
        let anthropic =
            RelayTarget::new("https://api.anthropic.com/", WireFormat::AnthropicMessages).unwrap();
        assert_eq!(
            upstream_endpoint(&anthropic, None, false).unwrap().as_str(),
            "https://api.anthropic.com/v1/messages"
        );
    }

    #[test]
    fn sse_done_sentinel_is_marked_terminal_without_losing_its_data() {
        let event = parse_sse_event(b"data: [DONE]\n\n").unwrap();
        assert!(event.terminal);
        assert_eq!(event.data, b"[DONE]");
    }

    #[test]
    fn invalid_environment_credential_error_never_contains_the_value() {
        let target = RelayTarget::new(
            "https://relay-upstream.invalid/",
            WireFormat::OpenAiResponses,
        )
        .unwrap();
        let secret = "FAKE-invalid\nupstream-token";
        let result = apply_environment_auth(target, None, Some(secret.to_string()));
        match result {
            Ok(_) => panic!("invalid credential header value was accepted"),
            Err(error) => assert!(!error.to_string().contains(secret)),
        }
    }

    #[test]
    fn routed_rate_limit_deadline_uses_later_known_reset_and_explicit_fallback() {
        let observed_at = OffsetDateTime::UNIX_EPOCH;
        let mut selection = RouteSelection {
            rule_index: 0,
            provider_id: "provider-FAKE".to_owned(),
            account_id: "account-FAKE".to_owned(),
            target_model: "model-FAKE".to_owned(),
            quota_resets_at: Some(observed_at + TimeDuration::seconds(90)),
            reasoning_budget: None,
        };
        let mut headers = HeaderMap::new();
        headers.insert(RETRY_AFTER, HeaderValue::from_static("30"));
        assert_eq!(
            rate_limit_deadline(&headers, &[], &selection, observed_at),
            observed_at + TimeDuration::seconds(90),
            "later M4 reset must win"
        );

        headers.insert(RETRY_AFTER, HeaderValue::from_static("120"));
        assert_eq!(
            rate_limit_deadline(&headers, &[], &selection, observed_at),
            observed_at + TimeDuration::seconds(120),
            "later Retry-After must win"
        );

        selection.quota_resets_at = None;
        headers.insert(RETRY_AFTER, HeaderValue::from_static("not-a-delay"));
        assert_eq!(
            rate_limit_deadline(&headers, &[], &selection, observed_at),
            observed_at + TimeDuration::seconds(60),
            "unknown reset must use the documented conservative fallback"
        );
    }

    #[tokio::test]
    async fn vm_claude_requires_the_live_capability_and_refuses_unbound_paths_and_models() {
        use std::sync::atomic::AtomicBool;

        let active = Arc::new(AtomicBool::new(true));
        let admitted = Arc::clone(&active);
        let token = "a".repeat(64);
        let server = RelayServer::start_vm_claude(
            token.clone(),
            Secret::new(b"fixture-provider-bearer".to_vec()),
            ["claude-fixture".into()],
            move || admitted.load(Ordering::Acquire),
        )
        .await
        .unwrap();
        assert_eq!(server.status().bind_address, "127.0.0.1");
        let url = format!("http://127.0.0.1:{}", server.status().port);
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let readiness = || client.get(format!("{url}/mars-vm/ready"));
        assert_eq!(
            readiness().send().await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            readiness()
                .bearer_auth(&token)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::NO_CONTENT
        );
        for rejected in ["/v1/responses", "/v1/messages?alternate=1"] {
            assert_eq!(
                client
                    .post(format!("{url}{rejected}"))
                    .bearer_auth(&token)
                    .send()
                    .await
                    .unwrap()
                    .status(),
                StatusCode::NOT_FOUND
            );
        }
        let wrong_model = client
            .post(format!("{url}/v1/messages"))
            .bearer_auth(&token)
            .json(&json!({"model": "other"}))
            .send()
            .await
            .unwrap();
        assert_eq!(wrong_model.status(), StatusCode::FORBIDDEN);
        active.store(false, Ordering::Release);
        assert_eq!(
            readiness()
                .bearer_auth(&token)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        server.stop().await.unwrap();
        assert!(readiness().bearer_auth(&token).send().await.is_err());
    }

    #[tokio::test]
    async fn exposed_listener_refuses_missing_or_empty_auth_before_bind() {
        for auth_token in [None, Some(String::new()), Some("   ".to_string())] {
            let result = RelayServer::start(
                RelayConfig {
                    bind_address: "0.0.0.0".to_string(),
                    port: 0,
                    auth_token,
                },
                None,
                Arc::new(CoreTranslator),
            )
            .await;
            assert!(result.is_err());
        }
    }

    #[tokio::test]
    async fn exposed_listener_enforces_bearer_token_on_every_request() {
        let token = "FAKE-relay-token";
        let server = RelayServer::start(
            RelayConfig {
                bind_address: "0.0.0.0".to_string(),
                port: 0,
                auth_token: Some(token.to_string()),
            },
            None,
            Arc::new(CoreTranslator),
        )
        .await
        .unwrap();
        let endpoint = format!("http://127.0.0.1:{}/v1/messages", server.status().port);
        let client = reqwest::Client::new();

        let missing = client.post(&endpoint).body("{}").send().await.unwrap();
        assert_eq!(missing.status(), StatusCode::UNAUTHORIZED);
        let wrong = client
            .post(&endpoint)
            .bearer_auth("FAKE-wrong-token")
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);
        assert!(!wrong.text().await.unwrap().contains(token));
        let accepted = client
            .post(&endpoint)
            .bearer_auth(token)
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(accepted.status(), StatusCode::SERVICE_UNAVAILABLE);

        server.stop().await.unwrap();
    }

    #[tokio::test]
    async fn listener_starts_reports_paths_rejects_unknown_and_stops() {
        let server = RelayServer::start(ephemeral_loopback(), None, Arc::new(CoreTranslator))
            .await
            .unwrap();
        let running = server.status();
        assert!(running.running);
        assert_ne!(running.port, 0);
        assert_eq!(running.prefixes, relay_prefixes());
        let response = reqwest::Client::new()
            .post(format!("http://127.0.0.1:{}/unknown", running.port))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert!(response
            .text()
            .await
            .unwrap()
            .contains("unknown relay path"));
        let stopped = server.stop().await.unwrap();
        assert!(!stopped.running);
    }

    #[tokio::test]
    async fn fake_upstream_receives_translated_body_and_injected_credential() {
        let (received_tx, received_rx) = oneshot::channel();
        let (upstream_url, upstream_stop, upstream_task) = fake_upstream(received_tx).await;
        let target = RelayTarget::new(&upstream_url, WireFormat::AnthropicMessages)
            .unwrap()
            .with_target_model("claude-FAKE")
            .unwrap();
        let target = apply_environment_auth(
            target,
            Some("authorization".to_string()),
            Some("FAKE-upstream-token".to_string()),
        )
        .unwrap();
        let server = RelayServer::start(
            ephemeral_loopback(),
            Some(target),
            Arc::new(MarkerTranslator::new()),
        )
        .await
        .unwrap();

        let response = reqwest::Client::new()
            .post(format!(
                "http://127.0.0.1:{}/v1/chat/completions",
                server.status().port
            ))
            .bearer_auth("FAKE-client-token")
            .header(CONTENT_TYPE, "application/json")
            .body(r#"{"prompt":"hello"}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let response_body: serde_json::Value =
            serde_json::from_slice(&response.bytes().await.unwrap()).unwrap();
        assert_eq!(
            response_body,
            json!({ "translatedResponse": { "upstream": "ok" } })
        );
        let received = received_rx.await.unwrap();
        assert_eq!(
            received.body,
            json!({
                "translatedRequest": { "prompt": "hello" },
                "sourceModel": null,
                "targetModel": "claude-FAKE",
            })
        );
        assert_eq!(received.authorization, "Bearer FAKE-upstream-token");
        assert_eq!(received.anthropic_version, ANTHROPIC_VERSION);
        assert_eq!(received.content_type, "application/json");

        server.stop().await.unwrap();
        let _ = upstream_stop.send(());
        upstream_task.await.unwrap();
    }

    #[tokio::test]
    async fn cross_dialect_request_does_not_forward_the_clients_credential() {
        let (received_tx, received_rx) = oneshot::channel();
        let (upstream_url, upstream_stop, upstream_task) = fake_upstream(received_tx).await;
        let target = RelayTarget::new(&upstream_url, WireFormat::AnthropicMessages).unwrap();
        let server = RelayServer::start(
            ephemeral_loopback(),
            Some(target),
            Arc::new(MarkerTranslator::new()),
        )
        .await
        .unwrap();

        let response = reqwest::Client::new()
            .post(format!(
                "http://127.0.0.1:{}/v1/chat/completions",
                server.status().port
            ))
            .bearer_auth("FAKE-client-token-must-not-cross")
            .header(CONTENT_TYPE, "application/json")
            .body(r#"{"prompt":"hello"}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(received_rx.await.unwrap().authorization.is_empty());

        server.stop().await.unwrap();
        let _ = upstream_stop.send(());
        upstream_task.await.unwrap();
    }

    #[tokio::test]
    async fn cross_dialect_rate_limit_preserves_status_without_echoing_vendor_body() {
        let upstream_body =
            r#"{"type":"error","error":{"type":"rate_limit_error","message":"slow down"}}"#;
        let (upstream_url, upstream_stop, upstream_task) =
            fake_error_upstream(StatusCode::TOO_MANY_REQUESTS, upstream_body, None).await;
        let target = RelayTarget::new(&upstream_url, WireFormat::AnthropicMessages).unwrap();
        let server = RelayServer::start(
            ephemeral_loopback(),
            Some(target),
            Arc::new(MarkerTranslator::new()),
        )
        .await
        .unwrap();

        let response = reqwest::Client::new()
            .post(format!(
                "http://127.0.0.1:{}/v1/chat/completions",
                server.status().port
            ))
            .header(CONTENT_TYPE, "application/json")
            .body(r#"{"prompt":"hello"}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(response.headers().get("retry-after").unwrap(), "17");
        assert!(response.headers().get("x-upstream-request-id").is_none());
        let response_body = response.text().await.unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&response_body).unwrap(),
            json!({ "error": { "message": "relay upstream returned an error" } })
        );
        assert!(!response_body.contains("slow down"));

        server.stop().await.unwrap();
        let _ = upstream_stop.send(());
        upstream_task.await.unwrap();
    }

    #[tokio::test]
    async fn same_dialect_vendor_error_cannot_echo_the_clients_credential() {
        let token = "FAKE-client-vendor-token";
        let upstream_body = r#"{"type":"invalid_request_error","echo":"FAKE-client-vendor-token"}"#;
        let (upstream_url, upstream_stop, upstream_task) =
            fake_error_upstream(StatusCode::BAD_REQUEST, upstream_body, Some(token)).await;
        let target = RelayTarget::new(&upstream_url, WireFormat::AnthropicMessages).unwrap();
        let server = RelayServer::start(
            ephemeral_loopback(),
            Some(target),
            Arc::new(MarkerTranslator::new()),
        )
        .await
        .unwrap();

        let response = reqwest::Client::new()
            .post(format!(
                "http://127.0.0.1:{}/v1/messages",
                server.status().port
            ))
            .header("x-api-key", token)
            .header(CONTENT_TYPE, "application/json")
            .body(r#"{"prompt":"hello"}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert!(response.headers().get("x-debug-credential").is_none());
        let response_body = response.text().await.unwrap();
        assert!(!response_body.contains(token));
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&response_body).unwrap(),
            json!({ "error": { "message": "relay upstream returned an error" } })
        );

        server.stop().await.unwrap();
        let _ = upstream_stop.send(());
        upstream_task.await.unwrap();
    }

    #[tokio::test]
    async fn sse_is_translated_one_event_at_a_time() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let (shutdown, shutdown_rx) = oneshot::channel();
        let app = Router::new().route(
            "/v1/messages",
            post(|| async {
                let chunks: [std::result::Result<Bytes, io::Error>; 2] = [
                    Ok(Bytes::from_static(b"event: first\ndata: 1\n\n")),
                    Ok(Bytes::from_static(b"event: second\ndata: 2\n\n")),
                ];
                Response::builder()
                    .header(CONTENT_TYPE, "text/event-stream; charset=utf-8")
                    .body(Body::from_stream(stream::iter(chunks)))
                    .unwrap()
            }),
        );
        let upstream_task = tokio::spawn(async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = shutdown_rx.await;
                })
                .await
                .unwrap();
        });
        let translator = Arc::new(MarkerTranslator::new());
        let target =
            RelayTarget::new(&format!("http://{address}/"), WireFormat::AnthropicMessages).unwrap();
        let server = RelayServer::start(ephemeral_loopback(), Some(target), translator.clone())
            .await
            .unwrap();

        let response = reqwest::Client::new()
            .post(format!(
                "http://127.0.0.1:{}/v1/chat/completions",
                server.status().port
            ))
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.text().await.unwrap(),
            "event: translated\ndata: {\"event\":1,\"inputBytes\":1}\n\nevent: translated\ndata: {\"event\":2,\"inputBytes\":1}\n\n"
        );
        assert_eq!(translator.stream_events.load(Ordering::SeqCst), 2);

        server.stop().await.unwrap();
        let _ = shutdown.send(());
        upstream_task.await.unwrap();
    }

    struct ReceivedRequest {
        body: serde_json::Value,
        authorization: String,
        anthropic_version: String,
        content_type: String,
    }

    async fn non_stream_upstream(
        State(sender): State<Arc<Mutex<Option<oneshot::Sender<ReceivedRequest>>>>>,
        request: HttpRequest<Body>,
    ) -> Response<Body> {
        let authorization = request
            .headers()
            .get(AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_string();
        let anthropic_version = request
            .headers()
            .get("anthropic-version")
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_string();
        let content_type = request
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_string();
        let body = to_bytes(request.into_body(), MAX_REQUEST_BYTES)
            .await
            .unwrap();
        let body = serde_json::from_slice(&body).unwrap();
        if let Some(sender) = sender.lock().await.take() {
            let _ = sender.send(ReceivedRequest {
                body,
                authorization,
                anthropic_version,
                content_type,
            });
        }
        Response::builder()
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"upstream":"ok"}"#))
            .unwrap()
    }

    async fn fake_upstream(
        sender: oneshot::Sender<ReceivedRequest>,
    ) -> (String, oneshot::Sender<()>, JoinHandle<()>) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let state = Arc::new(Mutex::new(Some(sender)));
        let app = Router::new()
            .route("/v1/messages", post(non_stream_upstream))
            .with_state(state);
        let (shutdown, shutdown_rx) = oneshot::channel();
        let task = tokio::spawn(async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = shutdown_rx.await;
                })
                .await
                .unwrap();
        });
        (format!("http://{address}/"), shutdown, task)
    }

    async fn fake_error_upstream(
        status: StatusCode,
        body: &'static str,
        echoed_credential: Option<&'static str>,
    ) -> (String, oneshot::Sender<()>, JoinHandle<()>) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let app = Router::new().route(
            "/v1/messages",
            post(move || async move {
                let mut response = Response::builder()
                    .status(status)
                    .header(CONTENT_TYPE, "application/json")
                    .header("x-upstream-request-id", "FAKE-request-id")
                    .header("retry-after", "17");
                if let Some(credential) = echoed_credential {
                    response = response.header("x-debug-credential", credential);
                }
                response.body(Body::from(body)).unwrap()
            }),
        );
        let (shutdown, shutdown_rx) = oneshot::channel();
        let task = tokio::spawn(async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = shutdown_rx.await;
                })
                .await
                .unwrap();
        });
        (format!("http://{address}/"), shutdown, task)
    }

    fn ephemeral_loopback() -> RelayConfig {
        RelayConfig {
            bind_address: "127.0.0.1".to_string(),
            port: 0,
            auth_token: None,
        }
    }

    #[test]
    fn rate_limit_deadline_uses_observed_response_header_reset_when_retry_after_absent() {
        let observed_at = OffsetDateTime::parse(
            "2026-12-20T00:00:00Z",
            &time::format_description::well_known::Rfc3339,
        )
        .expect("ts");
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-ratelimit-limit-requests",
            HeaderValue::from_static("100"),
        );
        headers.insert(
            "x-ratelimit-remaining-requests",
            HeaderValue::from_static("0"),
        );
        headers.insert(
            "x-ratelimit-reset-requests",
            HeaderValue::from_static("300s"),
        );
        let observed_snapshots = crate::quota_cache::parse_rate_limit_headers(
            &headers,
            "acct-a",
            Some("gpt-5"),
            StatusCode::TOO_MANY_REQUESTS,
            observed_at,
        );
        let selection = RouteSelection {
            rule_index: 0,
            provider_id: "codex-cli".to_owned(),
            account_id: "acct-a".to_owned(),
            target_model: "gpt-5".to_owned(),
            quota_resets_at: None,
            reasoning_budget: None,
        };
        let deadline = rate_limit_deadline(&headers, &observed_snapshots, &selection, observed_at);
        assert_eq!(deadline, observed_at + TimeDuration::seconds(300));

        // Reset-only 429 (no limit/remaining and no Retry-After) must still honor the 5-minute reset.
        let mut reset_only = HeaderMap::new();
        reset_only.insert(
            "x-ratelimit-reset-requests",
            HeaderValue::from_static("300s"),
        );
        let reset_only_deadline = rate_limit_deadline(&reset_only, &[], &selection, observed_at);
        assert_eq!(
            reset_only_deadline,
            observed_at + TimeDuration::seconds(300)
        );

        // Duplicate Retry-After headers (e.g. 86400 and 10) must be ignored rather than
        // taking the first value, falling back to the 60s default cooldown.
        let mut dup_retry = HeaderMap::new();
        dup_retry.append(RETRY_AFTER, HeaderValue::from_static("86400"));
        dup_retry.append(RETRY_AFTER, HeaderValue::from_static("10"));
        let dup_deadline = rate_limit_deadline(&dup_retry, &[], &selection, observed_at);
        assert_eq!(dup_deadline, observed_at + ROUTE_FALLBACK_THROTTLE);
        assert!(upstream_error(StatusCode::TOO_MANY_REQUESTS, &dup_retry)
            .headers()
            .get(RETRY_AFTER)
            .is_none());

        // Long valid numeric Retry-After (> 7 days) must be preserved, not shortened to 60s.
        let mut long_retry = HeaderMap::new();
        long_retry.insert(RETRY_AFTER, HeaderValue::from_static("691200"));
        assert_eq!(
            rate_limit_deadline(&long_retry, &[], &selection, observed_at),
            observed_at + TimeDuration::seconds(691_200)
        );
    }

    #[test]
    fn ipv6_loopback_http_upstream_is_allowed_and_non_loopback_rejected() {
        let loopback = RelayTarget::new("http://[::1]:8080/", WireFormat::OpenAiChatCompletions)
            .expect("IPv6 loopback HTTP upstream is allowed");
        assert_eq!(loopback.base_url.as_str(), "http://[::1]:8080/");
        assert!(RelayTarget::new(
            "http://[2001:db8::1]:8080/",
            WireFormat::OpenAiChatCompletions,
        )
        .is_err());
        assert!(RelayTarget::new(
            "https://[2001:db8::1]:8443/",
            WireFormat::OpenAiChatCompletions,
        )
        .is_ok());
    }

    #[test]
    fn loopback_only_resolver_pins_localhost_to_loopback_and_rejects_non_loopback() {
        let expected_localhost = vec![
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0),
        ];
        for accepted in [
            "localhost",
            "LOCALHOST",
            "localhost.",
            "LOCALHOST.",
            "api.localhost",
            "a.b.localhost.",
        ] {
            assert_eq!(
                resolve_loopback_host(accepted).expect(accepted),
                expected_localhost
            );
            let http_url = reqwest::Url::parse(&format!("http://{accepted}:8080/")).expect("http");
            let https_url =
                reqwest::Url::parse(&format!("https://{accepted}:8443/")).expect("https");
            assert!(
                endpoint_host_is_loopback(&http_url),
                "expected loopback for `{http_url}`"
            );
            assert!(
                endpoint_host_is_loopback(&https_url),
                "expected loopback for `{https_url}`"
            );
            assert!(
                RelayTarget::new(http_url.as_str(), WireFormat::OpenAiChatCompletions).is_ok(),
                "expected HTTP localhost allowed for `{http_url}`"
            );
        }
        assert_eq!(
            resolve_loopback_host("127.0.0.1").expect("v4 loopback"),
            vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)]
        );
        assert_eq!(
            resolve_loopback_host("[::1]").expect("v6 loopback"),
            vec![SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0)]
        );
        for rejected in [
            "example.com",
            "localhost..",
            ".localhost",
            "a..localhost",
            "notlocalhost",
            "localhost.example.com",
            "203.0.113.5",
            "0.0.0.0",
            "2001:db8::1",
        ] {
            assert!(
                resolve_loopback_host(rejected).is_err(),
                "must refuse non-loopback host `{rejected}`"
            );
            if let Ok(url) = reqwest::Url::parse(&format!("https://{rejected}:8443/")) {
                assert!(
                    !endpoint_host_is_loopback(&url),
                    "must not classify `{url}` as loopback"
                );
            }
        }
    }

    #[test]
    fn upstream_auth_header_rejects_reserved_protocol_headers() {
        for forbidden in [
            "content-type",
            "Content-Type",
            "content-encoding",
            "content-length",
            "host",
            "accept",
            "accept-encoding",
            "expect",
            "via",
            "anthropic-version",
            "anthropic-beta",
            "openai-beta",
            "connection",
            "proxy-connection",
            "proxy-authentication-info",
            "transfer-encoding",
        ] {
            assert!(
                RelayUpstreamAuth::header(forbidden, Secret::new(b"FAKE-token".to_vec())).is_err(),
                "must reject reserved header `{forbidden}`"
            );
            let target =
                RelayTarget::new("http://127.0.0.1:8080/", WireFormat::OpenAiChatCompletions)
                    .expect("target");
            assert!(
                target
                    .with_auth(RelayUpstreamAuth::Header {
                        name: HeaderName::from_bytes(forbidden.to_ascii_lowercase().as_bytes())
                            .expect("header name"),
                        value: Secret::new(b"FAKE-token".to_vec()),
                    })
                    .is_err(),
                "with_auth must reject directly constructed reserved header `{forbidden}`"
            );
        }
        for allowed in [
            "api-key",
            "x-api-key",
            "x-goog-api-key",
            "ocp-apim-subscription-key",
        ] {
            assert!(
                RelayUpstreamAuth::header(allowed, Secret::new(b"FAKE-token".to_vec())).is_ok(),
                "must allow credential header `{allowed}`"
            );
        }
    }

    #[test]
    fn connection_scoped_headers_are_stripped_before_relay_defaults() {
        let pseudonym = "cam-relay-0123456789abcdef0123456789abcdef";
        let expected_via = format!("1.1 {pseudonym}");
        let mut inbound = HeaderMap::new();
        inbound.insert(
            CONNECTION,
            HeaderValue::from_static("Accept, Anthropic-Version, Via"),
        );
        inbound.insert(ACCEPT, HeaderValue::from_static("text/event-stream"));
        inbound.insert(
            HeaderName::from_static("anthropic-version"),
            HeaderValue::from_static("2024-01-01"),
        );
        inbound.insert(
            VIA,
            HeaderValue::from_static("1.1 cam-relay-fedcba9876543210fedcba9876543210"),
        );
        inbound.insert(
            HeaderName::from_static("proxy-connection"),
            HeaderValue::from_static("keep-alive"),
        );
        inbound.insert(
            HeaderName::from_static("proxy-authentication-info"),
            HeaderValue::from_static("rspauth=abc"),
        );
        let anthropic_target =
            RelayTarget::new("http://127.0.0.1:8080/", WireFormat::AnthropicMessages)
                .expect("anthropic target")
                .with_auth(
                    RelayUpstreamAuth::header(
                        "x-api-key",
                        Secret::new(b"FAKE-target-anthropic-key".to_vec()),
                    )
                    .expect("header auth"),
                )
                .expect("with auth");

        let out = routed_outbound_headers(
            &inbound,
            Version::HTTP_11,
            WireFormat::AnthropicMessages,
            &anthropic_target,
            pseudonym,
        )
        .expect("routed");
        assert!(
            out.get(ACCEPT).is_none(),
            "connection-scoped Accept must be stripped: {out:?}"
        );
        assert_eq!(
            out.get("anthropic-version").and_then(|v| v.to_str().ok()),
            Some(ANTHROPIC_VERSION),
            "connection-scoped anthropic-version must be replaced by relay default"
        );
        assert_eq!(
            out.get(CONTENT_TYPE).and_then(|v| v.to_str().ok()),
            Some("application/json")
        );
        // `Connection: Via` drops the inbound relay Via entry and emits only our own hop.
        assert_eq!(
            out.get(VIA).and_then(|v| v.to_str().ok()),
            Some(expected_via.as_str())
        );

        // Actual inbound HTTP/1.0 version is reflected in emitted `Via`.
        let out_http10 = routed_outbound_headers(
            &HeaderMap::new(),
            Version::HTTP_10,
            WireFormat::AnthropicMessages,
            &anthropic_target,
            pseudonym,
        )
        .expect("http10 routed");
        assert_eq!(
            out_http10.get(VIA).and_then(|v| v.to_str().ok()),
            Some(format!("1.0 {pseudonym}").as_str())
        );

        // RFC 9110 §7.6.3 `Via` parsing matches our pseudonym across protocol
        // formatting, whitespace, comments with commas, port suffixes, and case.
        let mut formatted_via = HeaderMap::new();
        formatted_via.insert(
            VIA,
            HeaderValue::from_static(
                "HTTP/1.1  other-proxy (a, b), 1.0\tCAM-RELAY-0123456789ABCDEF0123456789ABCDEF:8787 (hop, note)",
            ),
        );
        assert_eq!(
            inspect_inbound_via(&formatted_via, pseudonym),
            InboundViaCheck::LoopDetected
        );

        // RFC 9110 §5.6.5 / §7.6.3 `Via` parsing must parse raw header bytes so
        // `obs-text` bytes (> 0x7F) inside comments never blind loop detection
        // or drop relay hops from outbound `Via`.
        let mut obs_text_via = HeaderMap::new();
        obs_text_via.insert(
            VIA,
            HeaderValue::from_bytes(
                b"HTTP/1.1 other-proxy (caf\xe9, note), 1.0 CAM-RELAY-0123456789ABCDEF0123456789ABCDEF:8787 (r\xe9sum\xe9)",
            )
            .expect("obs-text Via header"),
        );
        assert_eq!(
            inspect_inbound_via(&obs_text_via, pseudonym),
            InboundViaCheck::LoopDetected
        );
        let mut obs_text_peer = HeaderMap::new();
        obs_text_peer.insert(
            VIA,
            HeaderValue::from_bytes(
                b"1.1 other (caf\xe9), 1.0 cam-relay-fedcba9876543210fedcba9876543210 (r\xe9sum\xe9)",
            )
            .expect("peer obs-text Via"),
        );
        let propagated_routed = routed_outbound_headers(
            &obs_text_peer,
            Version::HTTP_11,
            WireFormat::AnthropicMessages,
            &anthropic_target,
            pseudonym,
        )
        .expect("propagated routed");
        assert_eq!(
            propagated_routed.get(VIA).and_then(|v| v.to_str().ok()),
            Some(
                format!("1.0 cam-relay-fedcba9876543210fedcba9876543210, 1.1 {pseudonym}").as_str()
            )
        );

        // Malformed `Via` comments (unterminated `(`, escaped closing `\`,
        // trailing `\`, or stray `)`) must be rejected so fixed mode can never
        // append relay hops inside an open comment and bypass loop detection.
        for malformed in [
            "1.1 proxy (",
            "1.1 proxy (, 1.1 cam-relay-0123456789abcdef0123456789abcdef",
            "1.1 proxy (, 1.1 cam-relay-fedcba9876543210fedcba9876543210",
            "1.1 proxy (\\), 1.1 cam-relay-0123456789abcdef0123456789abcdef",
            "1.1 proxy (\\",
            "1.1 proxy )",
        ] {
            let mut bad_via = HeaderMap::new();
            bad_via.insert(VIA, HeaderValue::from_str(malformed).expect("header"));
            assert_eq!(
                inspect_inbound_via(&bad_via, pseudonym),
                InboundViaCheck::Malformed,
                "expected malformed Via for `{malformed}`"
            );
            assert!(
                outbound_headers(
                    &bad_via,
                    Version::HTTP_11,
                    false,
                    WireFormat::AnthropicMessages,
                    &anthropic_target,
                    pseudonym,
                )
                .is_err(),
                "fixed outbound_headers must refuse malformed Via `{malformed}`"
            );
        }
        // Valid escaped paren inside a balanced comment is still accepted.
        let mut valid_escaped = HeaderMap::new();
        valid_escaped.insert(
            VIA,
            HeaderValue::from_static(
                "1.1 proxy (\\)), 1.1 cam-relay-0123456789abcdef0123456789abcdef",
            ),
        );
        assert_eq!(
            inspect_inbound_via(&valid_escaped, pseudonym),
            InboundViaCheck::LoopDetected
        );

        let mut max_hops_via = HeaderMap::new();
        let hops = (0..MAX_RELAY_HOPS)
            .map(|i| format!("HTTP/1.0  cam-relay-{i:032x}:8080 (hop {i})"))
            .collect::<Vec<_>>()
            .join(", ");
        max_hops_via.insert(VIA, HeaderValue::from_str(&hops).expect("via"));
        assert_eq!(
            inspect_inbound_via(&max_hops_via, pseudonym),
            InboundViaCheck::LoopDetected
        );

        let fixed_out = outbound_headers(
            &inbound,
            Version::HTTP_11,
            false,
            WireFormat::AnthropicMessages,
            &anthropic_target,
            pseudonym,
        )
        .expect("fixed headers");
        assert!(fixed_out.get("proxy-connection").is_none());
        assert!(fixed_out.get("proxy-authentication-info").is_none());
        assert!(fixed_out.get(ACCEPT).is_none());
        assert_eq!(
            fixed_out.get(VIA).and_then(|v| v.to_str().ok()),
            Some(expected_via.as_str())
        );

        let mut upstream_resp = HeaderMap::new();
        upstream_resp.insert(
            CONNECTION,
            HeaderValue::from_static("x-hop-only, retry-after"),
        );
        upstream_resp.insert(
            HeaderName::from_static("x-hop-only"),
            HeaderValue::from_static("drop-me"),
        );
        upstream_resp.insert(
            HeaderName::from_static("proxy-connection"),
            HeaderValue::from_static("keep-alive"),
        );
        upstream_resp.insert(
            HeaderName::from_static("proxy-authentication-info"),
            HeaderValue::from_static("rspauth=abc"),
        );
        upstream_resp.insert(RETRY_AFTER, HeaderValue::from_static("45"));
        upstream_resp.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        let forwarded_resp = response_headers(&upstream_resp);
        assert!(forwarded_resp.get("x-hop-only").is_none());
        assert!(forwarded_resp.get("proxy-connection").is_none());
        assert!(forwarded_resp.get("proxy-authentication-info").is_none());
        assert!(forwarded_resp.get(RETRY_AFTER).is_none());
        assert_eq!(
            forwarded_resp
                .get(CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/json")
        );

        let err_resp = upstream_error(StatusCode::TOO_MANY_REQUESTS, &upstream_resp);
        assert!(
            err_resp.headers().get(RETRY_AFTER).is_none(),
            "connection-scoped Retry-After must not be copied onto upstream error responses"
        );
    }

    #[tokio::test]
    async fn self_targeting_upstream_and_forwarding_loops_are_refused() {
        let listener_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        for self_url in [
            "http://127.0.0.1:8787/",
            "http://localhost:8787/",
            "http://api.localhost:8787/",
            "http://localhost.:8787/",
            "https://127.0.0.1:8787/",
        ] {
            let target =
                RelayTarget::new(self_url, WireFormat::OpenAiChatCompletions).expect("target");
            assert!(
                target.targets_listener(listener_ip, 8787),
                "expected `{self_url}` to be flagged as self-targeting"
            );
            assert!(
                !target.targets_listener(listener_ip, 8788),
                "different port must not be flagged as self-targeting"
            );
        }
        let wildcard_target =
            RelayTarget::new("http://127.0.0.1:8787/", WireFormat::OpenAiChatCompletions)
                .expect("target");
        assert!(wildcard_target.targets_listener(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 8787));
        assert_eq!(
            wildcard_target.targets_listener(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 8787),
            default_ipv6_accepts_ipv4()
        );
        let wildcard_v6_target =
            RelayTarget::new("http://[::1]:8787/", WireFormat::OpenAiChatCompletions)
                .expect("v6 target");
        assert!(wildcard_v6_target.targets_listener(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 8787));

        // Wildcard binds must catch same-port HTTPS targets using a local
        // non-loopback interface IP while respecting actual IPv6-only vs
        // dual-stack address-family coverage and allowing remote hosts.
        let local_lan = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
        let remote_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5));
        let lan_url = reqwest::Url::parse("https://192.0.2.10:8787/").expect("lan url");
        let v4_loopback_url = reqwest::Url::parse("http://127.0.0.1:8787/").expect("v4 loopback");
        let v6_loopback_url = reqwest::Url::parse("http://[::1]:8787/").expect("v6 loopback");
        let remote_url = reqwest::Url::parse("https://203.0.113.5:8787/").expect("remote url");
        assert!(endpoint_targets_listener_with_options(
            &lan_url,
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            8787,
            false,
            Some(&[local_lan]),
        ));
        // Dual-stack `::` listener (`ipv6_accepts_ipv4 = true`) covers local IPv4.
        assert!(endpoint_targets_listener_with_options(
            &lan_url,
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            8787,
            true,
            Some(&[local_lan]),
        ));
        assert!(endpoint_targets_listener_with_options(
            &v4_loopback_url,
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            8787,
            true,
            Some(&[local_lan]),
        ));
        // IPv6-only `::` listener (`ipv6_accepts_ipv4 = false`, e.g. Windows
        // default) allows distinct same-port IPv4 upstreams while still
        // rejecting IPv6 loopback self-targets.
        assert!(!endpoint_targets_listener_with_options(
            &v4_loopback_url,
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            8787,
            false,
            Some(&[local_lan]),
        ));
        assert!(!endpoint_targets_listener_with_options(
            &lan_url,
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            8787,
            false,
            Some(&[local_lan]),
        ));
        assert!(endpoint_targets_listener_with_options(
            &v6_loopback_url,
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            8787,
            false,
            Some(&[local_lan]),
        ));
        assert!(!endpoint_targets_listener_with_options(
            &remote_url,
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            8787,
            true,
            Some(&[local_lan]),
        ));
        assert!(!endpoint_targets_listener_with_options(
            &lan_url,
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            8788,
            true,
            Some(&[local_lan]),
        ));
        assert_ne!(local_lan, remote_ip);

        // Extra unused targets in `start_routed` remain inert even if they
        // happen to point to the listener address/port, whereas a referenced
        // provider targeting the listener is refused.
        let probe = TcpListener::bind(("127.0.0.1", 0)).await.expect("probe");
        let chosen_port = probe.local_addr().expect("probe addr").port();
        drop(probe);
        let active_target = RoutedRelayTarget::new(
            "codex-cli",
            "acct-1",
            RelayTarget::new("http://127.0.0.1:9/", WireFormat::OpenAiChatCompletions)
                .expect("active target"),
        )
        .expect("routed active");
        let unused_self_target = RoutedRelayTarget::new(
            "unused-provider",
            "acct-unused",
            RelayTarget::new(
                &format!("http://127.0.0.1:{chosen_port}/"),
                WireFormat::OpenAiChatCompletions,
            )
            .expect("unused self target"),
        )
        .expect("routed unused");
        let cache = Arc::new(ObservedQuotaCache::new());
        let with_unused = RelayServer::start_routed_with_settings(
            RelayConfig {
                bind_address: "127.0.0.1".to_owned(),
                port: chosen_port,
                auth_token: None,
            },
            vec![RouteRule {
                match_model: "gpt-*".to_owned(),
                provider_id: "codex-cli".to_owned(),
                target_model: "gpt-5".to_owned(),
                max_utilization: None,
                reasoning_budget: None,
            }],
            RelaySettings::default(),
            vec![active_target, unused_self_target],
            Arc::new(AdapterQuotaSource::new(Arc::clone(&cache))),
            Arc::clone(&cache),
            Arc::new(CoreTranslator),
        )
        .await
        .expect("unused target pointing at listener must remain inert");
        with_unused.stop().await.expect("stop with_unused");

        let used_self_target = RoutedRelayTarget::new(
            "codex-cli",
            "acct-1",
            RelayTarget::new(
                &format!("http://127.0.0.1:{chosen_port}/"),
                WireFormat::OpenAiChatCompletions,
            )
            .expect("used self target"),
        )
        .expect("routed used");
        assert!(
            RelayServer::start_routed_with_settings(
                RelayConfig {
                    bind_address: "127.0.0.1".to_owned(),
                    port: chosen_port,
                    auth_token: None,
                },
                vec![RouteRule {
                    match_model: "gpt-*".to_owned(),
                    provider_id: "codex-cli".to_owned(),
                    target_model: "gpt-5".to_owned(),
                    max_utilization: None,
                    reasoning_budget: None,
                }],
                RelaySettings::default(),
                vec![used_self_target],
                Arc::new(AdapterQuotaSource::new(Arc::clone(&cache))),
                cache,
                Arc::new(CoreTranslator),
            )
            .await
            .is_err(),
            "referenced self-targeting provider must be refused"
        );

        let relay_port_cell: Arc<Mutex<Option<u16>>> = Arc::new(Mutex::new(None));
        let proxy_port_cell = Arc::clone(&relay_port_cell);
        let proxy_hits = Arc::new(AtomicUsize::new(0));
        let proxy_hits_inner = Arc::clone(&proxy_hits);
        let proxy_app = Router::new().fallback(any(move |request: HttpRequest<Body>| {
            let relay_port_cell = Arc::clone(&proxy_port_cell);
            let proxy_hits = Arc::clone(&proxy_hits_inner);
            async move {
                proxy_hits.fetch_add(1, Ordering::SeqCst);
                let relay_port = relay_port_cell.lock().await.expect("relay port");
                let (parts, body) = request.into_parts();
                let bytes = to_bytes(body, MAX_REQUEST_BYTES).await.expect("body");
                let client = reqwest::Client::builder()
                    .no_proxy()
                    .build()
                    .expect("proxy client");
                let mut builder = client
                    .post(format!("http://127.0.0.1:{relay_port}{}", parts.uri.path()))
                    .header(CONTENT_TYPE, "application/json")
                    .body(bytes);
                for value in parts.headers.get_all(VIA) {
                    builder = builder.header(VIA, value.clone());
                }
                let upstream = builder.send().await.expect("forward back to relay");
                let status = upstream.status();
                let body = upstream.bytes().await.expect("resp body");
                Response::builder()
                    .status(status)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(body))
                    .expect("resp")
            }
        }));
        let proxy_listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind");
        let proxy_addr = proxy_listener.local_addr().expect("addr");
        let (proxy_shutdown, proxy_shutdown_rx) = oneshot::channel();
        let proxy_task = tokio::spawn(async move {
            let _ = axum::serve(proxy_listener, proxy_app)
                .with_graceful_shutdown(async move {
                    let _ = proxy_shutdown_rx.await;
                })
                .await;
        });

        let target = RelayTarget::new(
            &format!("http://{proxy_addr}/"),
            WireFormat::OpenAiChatCompletions,
        )
        .expect("proxy target");
        let server = RelayServer::start(
            RelayConfig {
                bind_address: "127.0.0.1".to_owned(),
                port: 0,
                auth_token: None,
            },
            Some(target),
            Arc::new(CoreTranslator),
        )
        .await
        .expect("start relay");
        *relay_port_cell.lock().await = Some(server.status().port);

        let response = reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("client")
            .post(format!(
                "http://127.0.0.1:{}/v1/chat/completions",
                server.status().port
            ))
            .header(CONTENT_TYPE, "application/json")
            .body(r#"{"model":"gpt-5","messages":[{"role":"user","content":"hi"}]}"#)
            .send()
            .await
            .expect("send");
        assert_eq!(response.status(), StatusCode::LOOP_DETECTED);
        assert_eq!(
            proxy_hits.load(Ordering::SeqCst),
            1,
            "forwarding loop must stop on the very first cycle"
        );

        // An unterminated `Via` comment must be rejected with 400 Bad Request
        // before ever reaching the upstream proxy.
        let malformed_resp = reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("client")
            .post(format!(
                "http://127.0.0.1:{}/v1/chat/completions",
                server.status().port
            ))
            .header(CONTENT_TYPE, "application/json")
            .header(VIA, "1.1 attacker (")
            .body(r#"{"model":"gpt-5","messages":[{"role":"user","content":"hi"}]}"#)
            .send()
            .await
            .expect("send malformed via");
        assert_eq!(malformed_resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            proxy_hits.load(Ordering::SeqCst),
            1,
            "malformed Via must not forward to upstream"
        );

        server.stop().await.expect("stop relay");
        let _ = proxy_shutdown.send(());
        proxy_task.await.expect("join proxy");
    }

    #[tokio::test]
    async fn live_fixed_and_routed_errors_strip_connection_scoped_retry_after() {
        let app = Router::new().fallback(any(|| async {
            Response::builder()
                .status(StatusCode::TOO_MANY_REQUESTS)
                .header(CONTENT_TYPE, "application/json")
                .header(CONNECTION, "Retry-After")
                .header(RETRY_AFTER, "45")
                .body(Body::from(r#"{"error":"rate limited"}"#))
                .expect("429 resp")
        }));
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let (shutdown, shutdown_rx) = oneshot::channel();
        let upstream_task = tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = shutdown_rx.await;
                })
                .await;
        });

        let client = reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("client");

        let fixed_target = RelayTarget::new(
            &format!("http://{addr}/"),
            WireFormat::OpenAiChatCompletions,
        )
        .expect("target");
        let fixed_server = RelayServer::start(
            RelayConfig {
                bind_address: "127.0.0.1".to_owned(),
                port: 0,
                auth_token: None,
            },
            Some(fixed_target),
            Arc::new(CoreTranslator),
        )
        .await
        .expect("start fixed");
        let fixed_resp = client
            .post(format!(
                "http://127.0.0.1:{}/v1/chat/completions",
                fixed_server.status().port
            ))
            .header(CONTENT_TYPE, "application/json")
            .body(r#"{"model":"gpt-5","messages":[{"role":"user","content":"hi"}]}"#)
            .send()
            .await
            .expect("fixed req");
        assert_eq!(fixed_resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(fixed_resp.headers().get(RETRY_AFTER).is_none());
        fixed_server.stop().await.expect("stop fixed");

        let routed_target = RoutedRelayTarget::new(
            "codex-cli",
            "acct-1",
            RelayTarget::new(
                &format!("http://{addr}/"),
                WireFormat::OpenAiChatCompletions,
            )
            .expect("target"),
        )
        .expect("routed target");
        let cache = Arc::new(ObservedQuotaCache::new());
        let routed_server = RelayServer::start_routed_with_settings(
            RelayConfig {
                bind_address: "127.0.0.1".to_owned(),
                port: 0,
                auth_token: None,
            },
            vec![RouteRule {
                match_model: "gpt-*".to_owned(),
                provider_id: "codex-cli".to_owned(),
                target_model: "gpt-5".to_owned(),
                max_utilization: None,
                reasoning_budget: None,
            }],
            RelaySettings::default(),
            vec![routed_target],
            Arc::new(AdapterQuotaSource::new(Arc::clone(&cache))),
            cache,
            Arc::new(CoreTranslator),
        )
        .await
        .expect("start routed");
        let routed_resp = client
            .post(format!(
                "http://127.0.0.1:{}/v1/chat/completions",
                routed_server.status().port
            ))
            .header(CONTENT_TYPE, "application/json")
            .body(r#"{"model":"gpt-5","messages":[{"role":"user","content":"hi"}]}"#)
            .send()
            .await
            .expect("routed req");
        assert_eq!(routed_resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(routed_resp.headers().get(RETRY_AFTER).is_none());
        routed_server.stop().await.expect("stop routed");

        let _ = shutdown.send(());
        upstream_task.await.expect("join upstream");
    }

    #[tokio::test]
    async fn localhost_http_upstream_uses_loopback_only_resolver_and_rejects_remote_host() {
        let direct_client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .dns_resolver(Arc::new(LoopbackOnlyResolver))
            .build()
            .expect("direct client");
        let rejected = direct_client
            .post("http://example.invalid:80/v1/chat/completions")
            .send()
            .await;
        assert!(
            rejected.is_err(),
            "loopback-only direct client must refuse non-loopback hostnames"
        );

        let (tx, rx) = oneshot::channel();
        let (endpoint, shutdown, upstream_task) = fake_upstream(tx).await;
        let port = reqwest::Url::parse(&endpoint)
            .expect("parse endpoint")
            .port()
            .expect("upstream port");
        let localhost_target = RelayTarget::new(
            &format!("http://localhost:{port}/"),
            WireFormat::AnthropicMessages,
        )
        .expect("localhost target")
        .with_auth(RelayUpstreamAuth::bearer(Secret::new(
            b"FAKE-localhost-upstream".to_vec(),
        )))
        .expect("auth");
        let server = RelayServer::start(
            RelayConfig {
                bind_address: "127.0.0.1".to_owned(),
                port: 0,
                auth_token: None,
            },
            Some(localhost_target),
            Arc::new(CoreTranslator),
        )
        .await
        .expect("start relay");

        let response = reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("client")
            .post(format!(
                "http://127.0.0.1:{}/v1/messages",
                server.status().port
            ))
            .header(CONTENT_TYPE, "application/json")
            .body(r#"{"model":"claude-3-5-sonnet","max_tokens":16,"messages":[{"role":"user","content":"hi"}]}"#)
            .send()
            .await
            .expect("send request");
        assert_eq!(response.status(), StatusCode::OK);
        let received = rx.await.expect("upstream received");
        assert_eq!(received.authorization, "Bearer FAKE-localhost-upstream");

        server.stop().await.expect("stop relay");
        let _ = shutdown.send(());
        upstream_task.await.expect("join upstream");
    }

    #[test]
    fn routed_outbound_headers_uses_strict_allowlist_and_strips_arbitrary_auth_headers() {
        let mut inbound = HeaderMap::new();
        inbound.insert(ACCEPT, HeaderValue::from_static("text/event-stream"));
        inbound.insert(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
        inbound.insert(
            HeaderName::from_static("anthropic-version"),
            HeaderValue::from_static("2024-01-01"),
        );
        inbound.insert(
            HeaderName::from_static("anthropic-beta"),
            HeaderValue::from_static("context-management-2025-06-27"),
        );
        inbound.insert(
            HeaderName::from_static("openai-beta"),
            HeaderValue::from_static("assistants=v2"),
        );
        inbound.insert(
            AUTHORIZATION,
            HeaderValue::from_static("Bearer FAKE-inbound-bearer"),
        );
        inbound.insert(
            HeaderName::from_static("api-key"),
            HeaderValue::from_static("FAKE-inbound-azure-key"),
        );
        inbound.insert(
            HeaderName::from_static("ocp-apim-subscription-key"),
            HeaderValue::from_static("FAKE-inbound-apim-key"),
        );
        inbound.insert(
            HeaderName::from_static("x-api-key"),
            HeaderValue::from_static("FAKE-inbound-anthropic-key"),
        );
        inbound.insert(
            HeaderName::from_static("x-goog-api-key"),
            HeaderValue::from_static("FAKE-inbound-google-key"),
        );
        inbound.insert(
            HeaderName::from_static("openai-organization"),
            HeaderValue::from_static("FAKE-inbound-org"),
        );
        inbound.insert(
            HeaderName::from_static("cookie"),
            HeaderValue::from_static("session=FAKE-cookie"),
        );
        inbound.insert(
            HeaderName::from_static("x-custom-secret"),
            HeaderValue::from_static("FAKE-custom-secret"),
        );

        let pseudonym = "cam-relay-0123456789abcdef0123456789abcdef";
        let expected_via = format!("1.1 {pseudonym}");
        inbound.insert(VIA, HeaderValue::from_static("1.1 fake-inbound-proxy"));

        let openai_target =
            RelayTarget::new("http://127.0.0.1:8080/", WireFormat::OpenAiChatCompletions)
                .expect("openai target")
                .with_auth(
                    RelayUpstreamAuth::header(
                        "api-key",
                        Secret::new(b"FAKE-target-azure-key".to_vec()),
                    )
                    .expect("header auth"),
                )
                .expect("with auth");
        let openai_out = routed_outbound_headers(
            &inbound,
            Version::HTTP_11,
            WireFormat::OpenAiChatCompletions,
            &openai_target,
            pseudonym,
        )
        .expect("openai headers");
        assert_eq!(
            openai_out.get(ACCEPT).and_then(|v| v.to_str().ok()),
            Some("text/event-stream")
        );
        assert_eq!(
            openai_out.get(CONTENT_TYPE).and_then(|v| v.to_str().ok()),
            Some("application/json")
        );
        assert_eq!(
            openai_out.get("api-key").and_then(|v| v.to_str().ok()),
            Some("FAKE-target-azure-key")
        );
        assert_eq!(
            openai_out.get("openai-beta").and_then(|v| v.to_str().ok()),
            Some("assistants=v2")
        );
        assert!(openai_out.get("anthropic-beta").is_none());
        assert!(openai_out.get("anthropic-version").is_none());
        assert_eq!(
            openai_out.get(VIA).and_then(|v| v.to_str().ok()),
            Some(expected_via.as_str())
        );
        assert_eq!(openai_out.len(), 5, "unexpected headers: {openai_out:?}");

        let anthropic_target =
            RelayTarget::new("http://127.0.0.1:8080/", WireFormat::AnthropicMessages)
                .expect("anthropic target")
                .with_auth(
                    RelayUpstreamAuth::header(
                        "x-api-key",
                        Secret::new(b"FAKE-target-anthropic-key".to_vec()),
                    )
                    .expect("header auth"),
                )
                .expect("with auth");
        let anthropic_out = routed_outbound_headers(
            &inbound,
            Version::HTTP_11,
            WireFormat::AnthropicMessages,
            &anthropic_target,
            pseudonym,
        )
        .expect("anthropic headers");
        assert_eq!(
            anthropic_out
                .get("anthropic-version")
                .and_then(|v| v.to_str().ok()),
            Some("2024-01-01")
        );
        assert_eq!(
            anthropic_out
                .get("anthropic-beta")
                .and_then(|v| v.to_str().ok()),
            Some("context-management-2025-06-27")
        );
        assert!(anthropic_out.get("openai-beta").is_none());
        assert_eq!(
            anthropic_out.get("x-api-key").and_then(|v| v.to_str().ok()),
            Some("FAKE-target-anthropic-key")
        );
        assert_eq!(
            anthropic_out.get(VIA).and_then(|v| v.to_str().ok()),
            Some(expected_via.as_str())
        );
        assert!(anthropic_out.get("api-key").is_none());
        assert_eq!(
            anthropic_out.len(),
            6,
            "unexpected headers: {anthropic_out:?}"
        );

        // Cross-dialect routing strips vendor beta headers and resets anthropic-version to default.
        let cross_to_anthropic = routed_outbound_headers(
            &inbound,
            Version::HTTP_11,
            WireFormat::OpenAiChatCompletions,
            &anthropic_target,
            pseudonym,
        )
        .expect("cross-dialect anthropic headers");
        assert!(cross_to_anthropic.get("anthropic-beta").is_none());
        assert!(cross_to_anthropic.get("openai-beta").is_none());
        assert_eq!(
            cross_to_anthropic
                .get("anthropic-version")
                .and_then(|v| v.to_str().ok()),
            Some(ANTHROPIC_VERSION)
        );
        let cross_to_openai = routed_outbound_headers(
            &inbound,
            Version::HTTP_11,
            WireFormat::AnthropicMessages,
            &openai_target,
            pseudonym,
        )
        .expect("cross-dialect openai headers");
        assert!(cross_to_openai.get("openai-beta").is_none());
        assert!(cross_to_openai.get("anthropic-beta").is_none());

        let gemini_target =
            RelayTarget::new("http://127.0.0.1:8080/", WireFormat::GeminiGenerateContent)
                .expect("gemini target");
        let gemini_out = routed_outbound_headers(
            &inbound,
            Version::HTTP_11,
            WireFormat::GeminiGenerateContent,
            &gemini_target,
            pseudonym,
        )
        .expect("gemini headers");
        assert!(gemini_out.get("anthropic-beta").is_none());
        assert!(gemini_out.get("anthropic-version").is_none());
        assert!(gemini_out.get("openai-beta").is_none());
        assert_eq!(gemini_out.len(), 3, "unexpected headers: {gemini_out:?}");

        let default_version_out = routed_outbound_headers(
            &HeaderMap::new(),
            Version::HTTP_11,
            WireFormat::AnthropicMessages,
            &anthropic_target,
            pseudonym,
        )
        .expect("default version");
        assert_eq!(
            default_version_out
                .get("anthropic-version")
                .and_then(|v| v.to_str().ok()),
            Some(ANTHROPIC_VERSION)
        );
    }

    #[tokio::test]
    async fn same_dialect_routed_anthropic_forwards_anthropic_beta_and_strips_inbound_key() {
        let captured_headers: Arc<Mutex<Option<HeaderMap>>> = Arc::new(Mutex::new(None));
        let captured_for_handler = Arc::clone(&captured_headers);
        let upstream_app = axum::Router::new().route(
            "/v1/messages",
            axum::routing::post(move |headers: HeaderMap| {
                let captured = Arc::clone(&captured_for_handler);
                async move {
                    *captured.lock().await = Some(headers);
                    (
                        StatusCode::OK,
                        [(CONTENT_TYPE, HeaderValue::from_static("application/json"))],
                        r#"{"id":"msg_1","type":"message","role":"assistant","model":"claude-sonnet-4-6","content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn","usage":{"input_tokens":1,"output_tokens":1}}"#,
                    )
                }
            }),
        );
        let upstream_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind upstream");
        let upstream_addr = upstream_listener.local_addr().expect("upstream addr");
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let upstream_task = tokio::spawn(async move {
            let _ = axum::serve(upstream_listener, upstream_app)
                .with_graceful_shutdown(async {
                    let _ = shutdown_rx.await;
                })
                .await;
        });

        let target = RelayTarget::new(
            &format!("http://{upstream_addr}/"),
            WireFormat::AnthropicMessages,
        )
        .expect("target")
        .with_auth(
            RelayUpstreamAuth::header(
                "x-api-key",
                Secret::new(b"FAKE-configured-anthropic-key".to_vec()),
            )
            .expect("auth"),
        )
        .expect("with auth");
        let routed_target =
            RoutedRelayTarget::new("claude-code", "acct-claude", target).expect("routed target");
        let cache = Arc::new(ObservedQuotaCache::new());
        let relay = RelayServer::start_routed_with_settings(
            RelayConfig {
                bind_address: "127.0.0.1".to_owned(),
                port: 0,
                auth_token: None,
            },
            vec![RouteRule {
                match_model: "claude-*".to_owned(),
                provider_id: "claude-code".to_owned(),
                target_model: "claude-sonnet-4-6".to_owned(),
                max_utilization: None,
                reasoning_budget: None,
            }],
            RelaySettings::default(),
            vec![routed_target],
            Arc::new(AdapterQuotaSource::new(Arc::clone(&cache))),
            cache,
            Arc::new(CoreTranslator),
        )
        .await
        .expect("start routed relay");
        let relay_url = format!("http://127.0.0.1:{}/v1/messages", relay.status().port);

        let client = reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("client");
        let response = client
            .post(&relay_url)
            .header(CONTENT_TYPE, "application/json")
            .header("anthropic-version", "2023-06-01")
            .header(
                "anthropic-beta",
                "context-management-2025-06-27,interleaved-thinking-2025-05-14",
            )
            .header("x-api-key", "FAKE-client-supplied-key")
            .header("openai-beta", "assistants=v2")
            .body(r#"{"model":"claude-sonnet-4-6","max_tokens":16,"messages":[{"role":"user","content":"hi"}]}"#)
            .send()
            .await
            .expect("send request");
        assert_eq!(response.status(), StatusCode::OK);

        let seen = captured_headers
            .lock()
            .await
            .clone()
            .expect("upstream must receive request");
        assert_eq!(
            seen.get("anthropic-beta").and_then(|v| v.to_str().ok()),
            Some("context-management-2025-06-27,interleaved-thinking-2025-05-14")
        );
        assert_eq!(
            seen.get("anthropic-version").and_then(|v| v.to_str().ok()),
            Some("2023-06-01")
        );
        assert_eq!(
            seen.get("x-api-key").and_then(|v| v.to_str().ok()),
            Some("FAKE-configured-anthropic-key")
        );
        assert!(seen.get("openai-beta").is_none());

        relay.stop().await.expect("stop relay");
        let _ = shutdown_tx.send(());
        upstream_task.await.expect("join upstream");
    }

    #[test]
    fn a_running_relay_rereads_the_persisted_limits_when_another_process_changes_them() {
        use crate::account_authority::StoredAccountRegistry;
        use crate::model::{AuthKind, StoredAccountMaterial};

        let dir = tempfile::tempdir().expect("data dir");
        let incarnation =
            StoredAccountRegistry::new(crate::paths::stored_accounts_path(dir.path()))
                .enroll_complete_under_lock(
                    "codex-cli",
                    "acct-1",
                    AuthKind::OAuth,
                    StoredAccountMaterial::VendorHome,
                    |_| Ok(Some("Acct".to_owned())),
                )
                .expect("enroll")
                .expect("newly enrolled");
        let mut store = AccountLimitsStore::load(dir.path()).expect("limits");
        let target = RoutedRelayTarget::new(
            "codex-cli",
            "acct-1",
            RelayTarget::new("http://127.0.0.1:9/", WireFormat::OpenAiChatCompletions)
                .expect("target"),
        )
        .expect("routed")
        .with_account_incarnation(incarnation.clone())
        .expect("incarnation")
        .with_limits_source(store.path());
        let early = AccountLimits {
            hard_threshold: Some(0.95),
            ..AccountLimits::default()
        };
        store
            .set("codex-cli", "acct-1", &incarnation, early)
            .expect("write between load and bind");
        let cache = Arc::new(ObservedQuotaCache::new());
        let state = RoutedServerState::new(
            vec![RouteRule {
                match_model: "gpt-*".to_owned(),
                provider_id: "codex-cli".to_owned(),
                target_model: "gpt-5".to_owned(),
                max_utilization: None,
                reasoning_budget: None,
            }],
            RelaySettings::default(),
            vec![target],
            Arc::new(AdapterQuotaSource::new(Arc::clone(&cache))),
            cache,
        )
        .expect("routed state");
        // The pre-bind write is picked up by the first request.
        state.sync_limits_from_disk();
        assert_eq!(state.limits.get("codex-cli", "acct-1"), Some(early));

        // A different process (the CLI) writes the limits file.
        let limits = |hard: f64| AccountLimits {
            hard_threshold: Some(hard),
            ..AccountLimits::default()
        };
        store
            .set("codex-cli", "acct-1", &incarnation, limits(0.9))
            .expect("first change");
        state.sync_limits_from_disk();
        assert_eq!(state.limits.get("codex-cli", "acct-1"), Some(limits(0.9)));

        // An unchanged file is not re-read, and a later change is observed.
        state.sync_limits_from_disk();
        std::thread::sleep(std::time::Duration::from_millis(30));
        store
            .set("codex-cli", "acct-1", &incarnation, limits(0.5))
            .expect("second change");
        state.sync_limits_from_disk();
        assert_eq!(state.limits.get("codex-cli", "acct-1"), Some(limits(0.5)));

        // A document that cannot be authenticated keeps the last good limits.
        std::fs::write(store.path(), b"{ not json").expect("corrupt");
        state.sync_limits_from_disk();
        assert_eq!(state.limits.get("codex-cli", "acct-1"), Some(limits(0.5)));
    }
}
