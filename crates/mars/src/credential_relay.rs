//! Host-side ephemeral credential and API proxy relay.
//!
//! A guest (ephemeral VM or WSL2 scope) receives only a single-incarnation bearer
//! token and the relay URL. The relay authenticates that token, scrubs the
//! request, injects the host-held provider credential and forwards to exactly one
//! allowlisted HTTPS origin. Every ambiguity is rejected.
//!
//! Limitations: requests and responses are fully buffered (server-sent event
//! streams arrive only once complete), each connection carries one request, and
//! the listener binds host loopback only, so the caller must provide the
//! guest-to-host forwarding path named by the guest base URL.

use crate::darwin_vm::StreamingSha256;
use anyhow::{bail, ensure, Context, Result};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, ACCEPT_ENCODING};
use std::collections::HashMap;
use std::fmt;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use url::Url;

/// Upper bound on the request line plus headers.
pub const MAX_HEADER_BYTES: usize = 32 * 1024;
/// Default request body limit.
pub const DEFAULT_MAX_BODY_BYTES: usize = 16 * 1024 * 1024;
/// Largest configurable request body limit.
pub const MAX_BODY_BYTES_CEILING: usize = 32 * 1024 * 1024;
/// Largest upstream response body that is forwarded.
pub const MAX_RESPONSE_BYTES: usize = 32 * 1024 * 1024;
/// Default number of concurrently served connections.
pub const DEFAULT_MAX_IN_FLIGHT: usize = 8;
/// Largest configurable number of concurrently served connections.
pub const MAX_IN_FLIGHT_CEILING: usize = 64;
/// Default deadline for each of reading a request and writing its response.
pub const DEFAULT_IO_TIMEOUT: Duration = Duration::from_secs(30);

const MAX_IO_TIMEOUT: Duration = Duration::from_secs(600);
/// Upper bound on the whole-exchange timeout of an upstream transport.
pub const MAX_UPSTREAM_TIMEOUT: Duration = Duration::from_secs(3600);
const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);
const ACCEPT_POLL_INTERVAL: Duration = Duration::from_millis(20);
const LINGER_TIMEOUT: Duration = Duration::from_millis(500);
const LINGER_MAX_BYTES: usize = 1024 * 1024;
const TOKEN_BYTES: usize = 32;

fn wipe(buffer: &mut Vec<u8>) {
    zeroize::Zeroize::zeroize(buffer);
}

/// Compare equal-length inputs without stopping at the first mismatch.
/// Lengths are not treated as secret.
///
/// The XOR accumulator is accessed through volatile reads and writes so that it
/// is not turned into an early exit; Rust offers no formal timing guarantee.
/// Bearer authentication therefore never compares token bytes directly: it
/// compares HMAC-SHA256 tags under a random per-server key, so any timing
/// variation reveals nothing usable about the token.
pub fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0_u8;
    for (a, b) in left.iter().zip(right) {
        // SAFETY: every pointer comes from a live reference to an initialized
        // `u8`, and `difference` is exclusively owned by this frame.
        unsafe {
            let next = std::ptr::read_volatile(&difference)
                | (std::ptr::read_volatile(a) ^ std::ptr::read_volatile(b));
            std::ptr::write_volatile(&mut difference, next);
        }
    }
    // SAFETY: `difference` is a live, initialized local.
    unsafe { std::ptr::read_volatile(&difference) == 0 }
}

/// RFC 2104 HMAC-SHA256 for a key shorter than the 64-byte hash block.
fn hmac_sha256(key: &[u8; TOKEN_BYTES], message: &[u8]) -> [u8; 32] {
    let mut inner_pad = [0x36_u8; 64];
    let mut outer_pad = [0x5c_u8; 64];
    for ((inner, outer), byte) in inner_pad.iter_mut().zip(&mut outer_pad).zip(key) {
        *inner ^= byte;
        *outer ^= byte;
    }
    let mut inner = StreamingSha256::new();
    inner.update(&inner_pad);
    inner.update(message);
    let mut outer = StreamingSha256::new();
    outer.update(&outer_pad);
    outer.update(&inner.finalize());
    outer.finalize()
}

/// A header-safe secret that is wiped on drop and never printed.
pub struct RedactedSecret(Vec<u8>);

impl RedactedSecret {
    /// Takes ownership of `raw`; a rejected buffer is wiped before returning.
    pub fn new(raw: impl Into<Vec<u8>>) -> Result<Self> {
        let secret = Self(raw.into());
        secret.validate()?;
        Ok(secret)
    }

    /// Refuse empty secrets and anything other than visible ASCII.
    pub fn validate(&self) -> Result<()> {
        ensure!(!self.0.is_empty(), "secret is empty");
        ensure!(
            self.0.iter().all(u8::is_ascii_graphic),
            "secret contains whitespace, control or non-ASCII bytes"
        );
        Ok(())
    }

    /// Raw bytes, for transports that must place the credential on the wire.
    pub fn expose_secret(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for RedactedSecret {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

impl fmt::Debug for RedactedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Single-incarnation guest bearer token: 256 random bits as lowercase hex.
///
/// Only the relay can mint one, so a provider credential cannot be passed where
/// a guest token is expected.
#[derive(Debug)]
pub struct EphemeralToken(RedactedSecret);

impl EphemeralToken {
    fn generate() -> Result<Self> {
        let mut entropy = [0_u8; TOKEN_BYTES];
        fill_entropy(&mut entropy).context("OS entropy is unavailable")?;
        Self::from_entropy(&entropy)
    }

    fn from_entropy(entropy: &[u8; TOKEN_BYTES]) -> Result<Self> {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let hex: Vec<u8> = entropy
            .iter()
            .flat_map(|b| [HEX[usize::from(b >> 4)], HEX[usize::from(b & 0x0f)]])
            .collect();
        RedactedSecret::new(hex).map(Self)
    }

    #[cfg(test)]
    fn deterministic(byte: u8) -> Result<Self> {
        Self::from_entropy(&[byte; TOKEN_BYTES])
    }

    /// Raw token bytes, for provisioning the guest.
    pub fn expose_secret(&self) -> &[u8] {
        self.0.expose_secret()
    }
}

#[cfg(unix)]
fn fill_entropy(buffer: &mut [u8]) -> io::Result<()> {
    std::fs::File::open("/dev/urandom")?.read_exact(buffer)
}

#[cfg(windows)]
fn fill_entropy(buffer: &mut [u8]) -> io::Result<()> {
    #[link(name = "bcrypt")]
    extern "system" {
        fn BCryptGenRandom(
            algorithm: *mut core::ffi::c_void,
            buffer: *mut u8,
            length: u32,
            flags: u32,
        ) -> i32;
    }
    const USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
    let length = u32::try_from(buffer.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
    // SAFETY: the pointer and length describe the exclusively borrowed slice, and
    // a null algorithm handle is valid with the system-preferred RNG flag.
    let status = unsafe {
        BCryptGenRandom(
            std::ptr::null_mut(),
            buffer.as_mut_ptr(),
            length,
            USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status == 0 {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "BCryptGenRandom failed with NTSTATUS {status:#x}"
        )))
    }
}

#[cfg(not(any(unix, windows)))]
fn fill_entropy(_buffer: &mut [u8]) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

/// Supported upstream API providers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RelayProviderKind {
    OpenAi,
    Anthropic,
    Gemini,
    Xai,
}

impl RelayProviderKind {
    const ALL: [Self; 4] = [Self::OpenAi, Self::Anthropic, Self::Gemini, Self::Xai];

    fn upstream_origin(self) -> &'static str {
        match self {
            Self::OpenAi => "https://api.openai.com",
            Self::Anthropic => "https://api.anthropic.com",
            Self::Gemini => "https://generativelanguage.googleapis.com",
            Self::Xai => "https://api.x.ai",
        }
    }

    fn path_prefixes(self) -> &'static [&'static str] {
        match self {
            Self::Gemini => &["/v1/", "/v1beta/"],
            Self::OpenAi | Self::Anthropic | Self::Xai => &["/v1/"],
        }
    }

    fn auth_header(self) -> RelayAuthHeader {
        match self {
            Self::OpenAi | Self::Xai => RelayAuthHeader::AuthorizationBearer,
            Self::Anthropic => RelayAuthHeader::XApiKey,
            Self::Gemini => RelayAuthHeader::XGoogApiKey,
        }
    }
}

/// Header that carries the credential for a provider.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RelayAuthHeader {
    AuthorizationBearer,
    XApiKey,
    XGoogApiKey,
}

impl RelayAuthHeader {
    /// Lowercase header name.
    pub fn name(self) -> &'static str {
        match self {
            Self::AuthorizationBearer => "authorization",
            Self::XApiKey => "x-api-key",
            Self::XGoogApiKey => "x-goog-api-key",
        }
    }

    /// Full header value carrying `secret`.
    pub fn value(self, secret: &RedactedSecret) -> Result<RedactedSecret> {
        secret.validate()?;
        let prefix: &[u8] = match self {
            Self::AuthorizationBearer => b"Bearer ",
            Self::XApiKey | Self::XGoogApiKey => b"",
        };
        // The scheme separator is the only space, so bypass `validate` here.
        Ok(RedactedSecret([prefix, secret.expose_secret()].concat()))
    }

    fn token(self, value: &str) -> Option<&str> {
        match self {
            Self::AuthorizationBearer => {
                let (scheme, token) = value.split_once(' ')?;
                scheme.eq_ignore_ascii_case("bearer").then_some(token)
            }
            Self::XApiKey | Self::XGoogApiKey => Some(value),
        }
    }
}

/// An allowlisted HTTPS provider origin.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RelayUpstreamUrl {
    origin: &'static str,
}

impl RelayUpstreamUrl {
    /// Accepts only `https://<allowlisted host>`, optionally with `:443` and `/`.
    pub fn parse_https(raw: &str) -> Result<Self> {
        let url = Url::parse(raw).context("upstream URL is not valid")?;
        ensure!(url.scheme() == "https", "upstream URL must use https");
        ensure!(
            url.username().is_empty() && url.password().is_none(),
            "upstream URL must not carry user information"
        );
        ensure!(
            url.query().is_none() && url.fragment().is_none() && url.path() == "/",
            "upstream URL must be a bare origin"
        );
        ensure!(
            matches!(url.port(), None | Some(443)),
            "upstream URL must use port 443"
        );
        let Some(url::Host::Domain(host)) = url.host() else {
            bail!("upstream URL must name a DNS host");
        };
        let origin = RelayProviderKind::ALL
            .into_iter()
            .map(RelayProviderKind::upstream_origin)
            .find(|origin| origin.strip_prefix("https://") == Some(host))
            .context("upstream host is not allowlisted")?;
        // The parser normalizes many spellings; require the input to be canonical.
        let suffix = raw
            .strip_prefix(origin)
            .context("upstream URL is not in canonical form")?;
        ensure!(
            matches!(suffix, "" | "/" | ":443" | ":443/"),
            "upstream URL is not in canonical form"
        );
        Ok(Self { origin })
    }

    /// Origin without a trailing slash.
    pub fn origin(&self) -> &str {
        self.origin
    }
}

/// Fixed routing policy of one provider.
#[derive(Clone, Debug)]
pub struct RelayRoutePolicy {
    upstream: RelayUpstreamUrl,
    auth_header: RelayAuthHeader,
    path_prefixes: &'static [&'static str],
}

impl RelayRoutePolicy {
    pub fn for_provider(provider: RelayProviderKind) -> Result<Self> {
        Ok(Self {
            upstream: RelayUpstreamUrl::parse_https(provider.upstream_origin())?,
            auth_header: provider.auth_header(),
            path_prefixes: provider.path_prefixes(),
        })
    }

    pub fn upstream(&self) -> &RelayUpstreamUrl {
        &self.upstream
    }

    pub fn auth_header(&self) -> RelayAuthHeader {
        self.auth_header
    }

    pub fn path_prefixes(&self) -> &'static [&'static str] {
        self.path_prefixes
    }
}

/// An origin-form request target that passed validation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ValidatedTarget(String);

impl ValidatedTarget {
    /// Path and optional query, exactly as received.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Validate a request target against the allowed path prefixes.
///
/// Encoded dots, backslashes, reserved delimiters, percent signs and control
/// bytes are rejected in the path so no later decoding step can change which resource is addressed. Query
/// parameters that carry credentials are rejected as well.
pub fn validate_relay_request_target(
    target: &str,
    allowed_prefixes: &[&str],
) -> Result<ValidatedTarget> {
    ensure!(
        target.starts_with('/'),
        "request target must be origin-form"
    );
    let (path, query) = match target.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (target, None),
    };
    ensure!(
        path.bytes()
            .all(|b| is_pchar_byte(b) || matches!(b, b'/' | b'%')),
        "path contains a forbidden byte"
    );
    ensure!(!path.contains("//"), "path contains an empty segment");
    ensure!(!path.contains(';'), "path parameters are not allowed");
    ensure!(
        path.split('/')
            .all(|segment| !matches!(segment, "." | "..")),
        "path contains a dot segment"
    );
    for escape in path.split('%').skip(1) {
        let byte = decode_escape(escape).context("path contains a malformed escape")?;
        ensure!(
            !is_rfc3986_reserved(byte)
                && !matches!(byte, b'.' | b'\\' | b'%')
                && !byte.is_ascii_control(),
            "path contains a forbidden escape"
        );
    }
    ensure!(
        allowed_prefixes
            .iter()
            .any(|prefix| path.starts_with(prefix)),
        "path is outside the allowed prefixes"
    );
    if let Some(query) = query {
        ensure!(
            query
                .bytes()
                .all(|b| is_pchar_byte(b) || matches!(b, b'/' | b'?' | b'%')),
            "query contains a forbidden byte"
        );
        ensure!(
            query
                .split('%')
                .skip(1)
                .all(|escape| decode_escape(escape).is_some()),
            "query contains a malformed escape"
        );
    }
    for parameter in query.into_iter().flat_map(|q| q.split(['&', ';'])) {
        let name = parameter.split('=').next().unwrap_or_default();
        let name = url::form_urlencoded::parse(name.as_bytes())
            .next()
            .map(|(name, _)| name.to_ascii_lowercase())
            .unwrap_or_default();
        ensure!(
            !matches!(
                name.as_str(),
                "key" | "api_key" | "apikey" | "access_token" | "oauth_token"
            ),
            "query carries a credential parameter"
        );
    }
    Ok(ValidatedTarget(target.to_owned()))
}

/// RFC 3986 section 2.2 `gen-delims` and `sub-delims`.
fn is_rfc3986_reserved(byte: u8) -> bool {
    b":/?#[]@!$&'()*+,;=".contains(&byte)
}

/// RFC 3986 `pchar` without the leading `%` of a percent-escape.
fn is_pchar_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@".contains(&byte)
}

fn decode_escape(after_percent: &str) -> Option<u8> {
    let hex = after_percent.get(..2)?;
    hex.bytes()
        .all(|b| b.is_ascii_hexdigit())
        .then(|| u8::from_str_radix(hex, 16).ok())
        .flatten()
}

/// Minimal guest environment: the ephemeral token and the relay URL only.
pub struct GuestRelayEnvSpec {
    key_name: &'static str,
    token: Vec<u8>,
    base_url_name: &'static str,
    base_url: String,
}

impl GuestRelayEnvSpec {
    /// `guest_visible_base_url` is the relay origin as the guest reaches it.
    pub fn for_provider(
        provider: RelayProviderKind,
        guest_visible_base_url: &str,
        ephemeral_token: &EphemeralToken,
    ) -> Result<Self> {
        let url = Url::parse(guest_visible_base_url).context("guest relay URL is not valid")?;
        ensure!(
            matches!(url.scheme(), "http" | "https")
                && url.host().is_some()
                && url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none()
                && url.path() == "/",
            "guest relay URL must be a bare http(s) origin"
        );
        let origin = url.as_str().trim_end_matches('/');
        // Client libraries differ in whether their base URL includes `/v1`.
        let (key_name, base_url_name, suffix) = match provider {
            RelayProviderKind::OpenAi => ("OPENAI_API_KEY", "OPENAI_BASE_URL", "/v1"),
            RelayProviderKind::Anthropic => ("ANTHROPIC_API_KEY", "ANTHROPIC_BASE_URL", ""),
            RelayProviderKind::Gemini => ("GEMINI_API_KEY", "GOOGLE_GEMINI_BASE_URL", ""),
            RelayProviderKind::Xai => ("XAI_API_KEY", "XAI_BASE_URL", "/v1"),
        };
        Ok(Self {
            key_name,
            token: ephemeral_token.expose_secret().to_vec(),
            base_url_name,
            base_url: format!("{origin}{suffix}"),
        })
    }

    /// Name and value pairs to set inside the guest.
    pub fn variables(&self) -> Result<[(&'static str, &str); 2]> {
        let token = std::str::from_utf8(&self.token).context("token is not UTF-8")?;
        Ok([
            (self.key_name, token),
            (self.base_url_name, self.base_url.as_str()),
        ])
    }
}

impl Drop for GuestRelayEnvSpec {
    fn drop(&mut self) {
        wipe(&mut self.token);
    }
}

impl fmt::Debug for GuestRelayEnvSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GuestRelayEnvSpec")
            .field(self.key_name, &"[REDACTED]")
            .field(self.base_url_name, &self.base_url)
            .finish()
    }
}

/// A scrubbed request ready for the upstream provider.
pub struct UpstreamHttpRequest {
    pub method: &'static str,
    /// Absolute HTTPS URL on the allowlisted origin.
    pub url: String,
    /// Forwardable guest headers; never contains a credential.
    pub headers: Vec<(String, Vec<u8>)>,
    pub auth_header: RelayAuthHeader,
    /// Host-held provider secret, without any scheme prefix.
    pub credential: Arc<RedactedSecret>,
    pub body: Vec<u8>,
}

impl fmt::Debug for UpstreamHttpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpstreamHttpRequest")
            .field("method", &self.method)
            .field("auth_header", &self.auth_header)
            .field("credential", &self.credential)
            .field("body_bytes", &self.body.len())
            .finish_non_exhaustive()
    }
}

/// A buffered upstream response.
#[derive(Default)]
pub struct UpstreamHttpResponse {
    pub status: u16,
    pub headers: Vec<(String, Vec<u8>)>,
    pub body: Vec<u8>,
}

/// Metadata only: header values and body bytes may carry secrets.
impl fmt::Debug for UpstreamHttpResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpstreamHttpResponse")
            .field("status", &self.status)
            .field("header_count", &self.headers.len())
            .field("body_len", &self.body.len())
            .finish()
    }
}

/// Upstream failure. It deliberately carries no transport-provided text.
#[derive(Debug, thiserror::Error)]
pub enum RelayUpstreamError {
    #[error("upstream request timed out")]
    Timeout,
    #[error("upstream request failed")]
    Transport,
    #[error("upstream response exceeds the size limit")]
    ResponseTooLarge,
}

/// Sends one scrubbed request upstream.
///
/// Implementations must not follow redirects and must bound their own duration.
pub trait UpstreamTransport: Send + Sync + 'static {
    fn forward(
        &self,
        request: UpstreamHttpRequest,
    ) -> Result<UpstreamHttpResponse, RelayUpstreamError>;
}

/// HTTPS transport that never follows redirects and ignores ambient proxies.
pub struct ReqwestUpstreamTransport {
    client: reqwest::blocking::Client,
    timeout: Duration,
}

impl fmt::Debug for ReqwestUpstreamTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReqwestUpstreamTransport")
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl ReqwestUpstreamTransport {
    /// `timeout` bounds the whole exchange, including reading the response.
    pub fn new(timeout: Duration) -> Result<Self> {
        ensure!(
            !timeout.is_zero() && timeout <= MAX_UPSTREAM_TIMEOUT,
            "upstream timeout is out of range"
        );
        let client = reqwest::blocking::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .https_only(true)
            .no_proxy()
            .timeout(timeout)
            .build()
            .context("cannot build the upstream HTTPS client")?;
        Ok(Self { client, timeout })
    }
}

fn upstream_url(raw: &str, auth_header: RelayAuthHeader) -> Result<Url, RelayUpstreamError> {
    let (provider, suffix) = RelayProviderKind::ALL
        .into_iter()
        .find_map(|provider| {
            raw.strip_prefix(provider.upstream_origin())
                .map(|suffix| (provider, suffix))
        })
        .ok_or(RelayUpstreamError::Transport)?;
    if auth_header != provider.auth_header() {
        return Err(RelayUpstreamError::Transport);
    }
    // Check the original target before URL parsing can normalize dot segments.
    let raw_target = suffix.strip_prefix(":443").unwrap_or(suffix);
    validate_relay_request_target(raw_target, provider.path_prefixes())
        .map_err(|_| RelayUpstreamError::Transport)?;

    let url = Url::parse(raw).map_err(|_| RelayUpstreamError::Transport)?;
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || !matches!(url.port(), None | Some(443))
    {
        return Err(RelayUpstreamError::Transport);
    }
    Ok(url)
}

fn upstream_headers(request: &UpstreamHttpRequest) -> Result<HeaderMap, RelayUpstreamError> {
    let listed =
        byte_connection_listed(&request.headers).map_err(|_| RelayUpstreamError::Transport)?;
    let mut headers = HeaderMap::new();
    for (name, value) in &request.headers {
        let name =
            HeaderName::from_bytes(name.as_bytes()).map_err(|_| RelayUpstreamError::Transport)?;
        if !forward_request_header(name.as_str(), &listed) {
            continue;
        }
        let value = HeaderValue::from_bytes(value).map_err(|_| RelayUpstreamError::Transport)?;
        headers
            .try_append(name, value)
            .map_err(|_| RelayUpstreamError::Transport)?;
    }
    headers
        .try_insert(ACCEPT_ENCODING, HeaderValue::from_static("identity"))
        .map_err(|_| RelayUpstreamError::Transport)?;
    let credential = request
        .auth_header
        .value(&request.credential)
        .map_err(|_| RelayUpstreamError::Transport)?;
    let mut credential = HeaderValue::from_bytes(credential.expose_secret())
        .map_err(|_| RelayUpstreamError::Transport)?;
    credential.set_sensitive(true);
    headers
        .try_insert(request.auth_header.name(), credential)
        .map_err(|_| RelayUpstreamError::Transport)?;
    Ok(headers)
}

impl UpstreamTransport for ReqwestUpstreamTransport {
    fn forward(
        &self,
        request: UpstreamHttpRequest,
    ) -> Result<UpstreamHttpResponse, RelayUpstreamError> {
        // One deadline spans connecting, sending and reading the whole body.
        let deadline = Instant::now()
            .checked_add(self.timeout)
            .ok_or(RelayUpstreamError::Timeout)?;
        let failed = |error: reqwest::Error| {
            if error.is_timeout() {
                RelayUpstreamError::Timeout
            } else {
                RelayUpstreamError::Transport
            }
        };
        let method = reqwest::Method::from_bytes(request.method.as_bytes())
            .map_err(|_| RelayUpstreamError::Transport)?;
        let url = upstream_url(&request.url, request.auth_header)?;
        let mut builder = self
            .client
            .request(method, url)
            .headers(upstream_headers(&request)?);
        if !request.body.is_empty() {
            builder = builder.body(request.body);
        }
        let left = remaining(deadline).map_err(|_| RelayUpstreamError::Timeout)?;
        let response = builder.timeout(left).send().map_err(failed)?;
        let status = response.status().as_u16();
        let headers = response
            .headers()
            .iter()
            .map(|(name, value)| (name.as_str().to_owned(), value.as_bytes().to_vec()))
            .collect();
        let body = read_response_body(response, deadline, MAX_RESPONSE_BYTES)?;
        Ok(UpstreamHttpResponse {
            status,
            headers,
            body,
        })
    }
}

/// Read at most `limit` bytes in bounded chunks, failing once `deadline` passes
/// so that a trickling upstream cannot extend the exchange.
fn read_response_body(
    reader: impl Read,
    deadline: Instant,
    limit: usize,
) -> Result<Vec<u8>, RelayUpstreamError> {
    let mut reader = reader.take(limit as u64 + 1);
    let mut body = Vec::new();
    let mut chunk = [0_u8; 8 * 1024];
    loop {
        let result = reader.read(&mut chunk);
        if Instant::now() > deadline {
            return Err(RelayUpstreamError::Timeout);
        }
        match result {
            Ok(0) => break,
            Ok(count) => body.extend_from_slice(&chunk[..count]),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) if error.kind() == io::ErrorKind::TimedOut => {
                return Err(RelayUpstreamError::Timeout)
            }
            Err(_) => return Err(RelayUpstreamError::Transport),
        }
    }
    if body.len() > limit {
        return Err(RelayUpstreamError::ResponseTooLarge);
    }
    Ok(body)
}

/// Settings for one relay session.
#[derive(Debug)]
pub struct RelayServerConfig {
    pub provider: RelayProviderKind,
    pub credential: RedactedSecret,
    pub max_body_bytes: usize,
    pub max_in_flight: usize,
    pub io_timeout: Duration,
    /// Requests at or after this instant are refused.
    pub expires_at: Option<Instant>,
}

impl RelayServerConfig {
    pub fn new(provider: RelayProviderKind, credential: RedactedSecret) -> Self {
        Self {
            provider,
            credential,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            max_in_flight: DEFAULT_MAX_IN_FLIGHT,
            io_timeout: DEFAULT_IO_TIMEOUT,
            expires_at: None,
        }
    }
}

struct Shared {
    policy: RelayRoutePolicy,
    credential: Arc<RedactedSecret>,
    token: EphemeralToken,
    /// Random key blinding token comparisons.
    token_mac_key: [u8; TOKEN_BYTES],
    expected_token_mac: [u8; 32],
    max_body_bytes: usize,
    max_in_flight: usize,
    io_timeout: Duration,
    expires_at: Option<Instant>,
    transport: Box<dyn UpstreamTransport>,
    shutdown: AtomicBool,
    /// Sockets of in-flight connections; its size is the concurrency count.
    active: Mutex<HashMap<u64, TcpStream>>,
    /// Workers that still hold this state; shutdown waits for zero.
    in_flight: Arc<AtomicUsize>,
}

impl Shared {
    fn active(&self) -> std::sync::MutexGuard<'_, HashMap<u64, TcpStream>> {
        self.active.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn expired(&self) -> bool {
        self.expires_at
            .is_some_and(|deadline| Instant::now() >= deadline)
    }
}

/// Releases a concurrency slot, including when the transport panics.
struct Slot {
    shared: Arc<Shared>,
    id: u64,
    /// Declared after `shared` so that it is dropped after that reference.
    _in_flight: InFlight,
}

impl Drop for Slot {
    fn drop(&mut self) {
        if thread::panicking() {
            tracing::warn!("credential relay worker panicked");
        }
        self.shared.active().remove(&self.id);
    }
}

/// Counts one worker for as long as it lives.
struct InFlight(Arc<AtomicUsize>);

impl InFlight {
    fn enter(counter: &Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        Self(Arc::clone(counter))
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// A running relay bound to host loopback.
pub struct CredentialRelayServer {
    shared: Arc<Shared>,
    local_addr: SocketAddr,
    listener: Option<JoinHandle<()>>,
}

impl CredentialRelayServer {
    /// Bind an OS-assigned loopback port and mint a fresh guest token.
    pub fn start_loopback(
        config: RelayServerConfig,
        transport: impl UpstreamTransport,
    ) -> Result<Self> {
        Self::start_with_token(config, transport, EphemeralToken::generate()?)
    }

    fn start_with_token(
        config: RelayServerConfig,
        transport: impl UpstreamTransport,
        token: EphemeralToken,
    ) -> Result<Self> {
        config.credential.validate()?;
        ensure!(
            (1..=MAX_BODY_BYTES_CEILING).contains(&config.max_body_bytes),
            "request body limit is out of range"
        );
        ensure!(
            (1..=MAX_IN_FLIGHT_CEILING).contains(&config.max_in_flight),
            "concurrency limit is out of range"
        );
        ensure!(
            !config.io_timeout.is_zero() && config.io_timeout <= MAX_IO_TIMEOUT,
            "I/O timeout is out of range"
        );
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .context("cannot bind the loopback relay")?;
        let local_addr = listener.local_addr()?;
        // Polling lets the accept loop observe shutdown without being woken.
        listener
            .set_nonblocking(true)
            .context("cannot make the relay listener non-blocking")?;
        let mut token_mac_key = [0_u8; TOKEN_BYTES];
        fill_entropy(&mut token_mac_key).context("OS entropy is unavailable")?;
        let expected_token_mac = hmac_sha256(&token_mac_key, token.expose_secret());
        let shared = Arc::new(Shared {
            policy: RelayRoutePolicy::for_provider(config.provider)?,
            credential: Arc::new(config.credential),
            token,
            token_mac_key,
            expected_token_mac,
            max_body_bytes: config.max_body_bytes,
            max_in_flight: config.max_in_flight,
            io_timeout: config.io_timeout,
            expires_at: config.expires_at,
            transport: Box::new(transport),
            shutdown: AtomicBool::new(false),
            active: Mutex::new(HashMap::new()),
            in_flight: Arc::new(AtomicUsize::new(0)),
        });
        let accept_shared = Arc::clone(&shared);
        let listener = thread::Builder::new()
            .name("credential-relay".to_owned())
            .spawn(move || accept_loop(listener, accept_shared))
            .context("cannot start the relay listener thread")?;
        Ok(Self {
            shared,
            local_addr,
            listener: Some(listener),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn ephemeral_token(&self) -> &EphemeralToken {
        &self.shared.token
    }

    /// Guest environment for reaching this relay at `guest_base_url`.
    pub fn guest_env(&self, guest_base_url: &str) -> Result<GuestRelayEnvSpec> {
        let provider = RelayProviderKind::ALL
            .into_iter()
            .find(|p| p.upstream_origin() == self.shared.policy.upstream.origin())
            .context("relay provider is unknown")?;
        GuestRelayEnvSpec::for_provider(provider, guest_base_url, &self.shared.token)
    }

    /// Stop accepting, sever open connections and join the listener thread.
    ///
    /// Connection workers are awaited for at most the grace period and never
    /// joined. One that outlives it is detached; its client socket is already
    /// closed.
    pub fn shutdown(mut self) {
        self.stop();
    }

    fn stop(&mut self) {
        let Some(listener) = self.listener.take() else {
            return;
        };
        self.shared.shutdown.store(true, Ordering::Release);
        if listener.join().is_err() {
            tracing::warn!("credential relay listener panicked");
        }
    }
}

impl Drop for CredentialRelayServer {
    fn drop(&mut self) {
        self.stop();
    }
}

fn accept_loop(listener: TcpListener, shared: Arc<Shared>) {
    let mut next_id = 0_u64;
    while !shared.shutdown.load(Ordering::Acquire) {
        let stream = match listener.accept() {
            Ok((stream, _)) => stream,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            // Includes `WouldBlock`: nothing is pending yet.
            Err(_) => {
                thread::sleep(ACCEPT_POLL_INTERVAL);
                continue;
            }
        };
        // Accepted sockets can inherit non-blocking mode from the listener, but
        // connection I/O relies on blocking calls bounded by timeouts.
        if stream.set_nonblocking(false).is_err()
            || stream.set_read_timeout(Some(shared.io_timeout)).is_err()
            || stream.set_write_timeout(Some(shared.io_timeout)).is_err()
        {
            continue;
        }
        let id = next_id;
        next_id += 1;
        let Ok(tracked) = stream.try_clone() else {
            continue;
        };
        {
            let mut active = shared.active();
            if active.len() >= shared.max_in_flight {
                drop(active);
                reject_busy(stream);
                continue;
            }
            active.insert(id, tracked);
        }
        let slot = Slot {
            shared: Arc::clone(&shared),
            id,
            _in_flight: InFlight::enter(&shared.in_flight),
        };
        // On spawn failure the closure is dropped, releasing the slot and socket.
        // On success the handle is dropped, detaching the worker: `join` can block
        // in thread-local destructors and so cannot be bounded.
        let spawned = thread::Builder::new()
            .name("credential-relay-conn".to_owned())
            .spawn(move || {
                // Move the whole guard so the slot lives as long as the worker.
                let slot = slot;
                serve_connection(stream, &slot.shared);
            });
        if spawned.is_err() {
            tracing::warn!("cannot start a credential relay worker");
        }
    }
    drop(listener);
    for stream in shared.active().values() {
        // Already-closed sockets report an error that needs no handling.
        let _ = stream.shutdown(Shutdown::Both);
    }
    let deadline = Instant::now() + SHUTDOWN_GRACE;
    while shared.in_flight.load(Ordering::Acquire) > 0 && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
}

/// Runs on the listener thread, so it must not wait for the peer.
fn reject_busy(mut stream: TcpStream) {
    // The request is never read here, so its method may be HEAD: send no body.
    const RESPONSE: &[u8] =
        b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    if stream
        .set_write_timeout(Some(Duration::from_millis(100)))
        .is_ok()
    {
        // Best effort: the connection is dropped either way.
        let _ = stream.write_all(RESPONSE);
        let _ = stream.shutdown(Shutdown::Write);
        // Drain already-buffered request bytes without waiting so closing
        // does not emit a TCP RST that discards the 503 response.
        if stream.set_nonblocking(true).is_ok() {
            let mut junk = [0_u8; 4096];
            let _ = stream.read(&mut junk);
        }
    }
}

fn serve_connection(mut stream: TcpStream, shared: &Shared) {
    let mut is_head = false;
    let response = handle_request(&mut stream, shared, &mut is_head)
        .unwrap_or_else(|status| render_error(status, is_head, shared.policy.auth_header));
    if write_before(&mut stream, &response, Instant::now() + shared.io_timeout).is_err() {
        return;
    }
    // Drain unread input so that closing does not reset away the response.
    let _ = stream.shutdown(Shutdown::Write);
    let deadline = Instant::now() + LINGER_TIMEOUT;
    let mut drained = 0;
    let mut chunk = [0_u8; 4096];
    while drained < LINGER_MAX_BYTES {
        match read_before(&mut stream, &mut chunk, deadline) {
            Ok(0) | Err(_) => break,
            Ok(count) => drained += count,
        }
    }
}

fn remaining(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
        .ok_or_else(|| io::ErrorKind::TimedOut.into())
}

fn read_before(stream: &mut TcpStream, buffer: &mut [u8], deadline: Instant) -> io::Result<usize> {
    stream.set_read_timeout(Some(remaining(deadline)?))?;
    stream.read(buffer)
}

fn write_before(stream: &mut TcpStream, mut data: &[u8], deadline: Instant) -> io::Result<()> {
    while !data.is_empty() {
        stream.set_write_timeout(Some(remaining(deadline)?))?;
        match stream.write(data) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(count) => data = &data[count..],
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn read_status(error: &io::Error) -> u16 {
    match error.kind() {
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => 408,
        _ => 400,
    }
}

struct RequestHead {
    method: &'static str,
    target: String,
    is_http_1_1: bool,
    /// Lowercased names with trimmed values.
    headers: Vec<(String, String)>,
}

impl RequestHead {
    fn values<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> {
        self.headers
            .iter()
            .filter(move |(candidate, _)| candidate == name)
            .map(|(_, value)| value.as_str())
    }
}

fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

/// Parse a header block that excludes the terminating empty line.
fn parse_head(block: &[u8]) -> Result<RequestHead, u16> {
    // Non-ASCII header bytes are refused rather than reinterpreted.
    let text = std::str::from_utf8(block).map_err(|_| 400_u16)?;
    if !text.is_ascii() {
        return Err(400);
    }
    let mut lines = text.split("\r\n");
    if text
        .split("\r\n")
        .any(|line| line.bytes().any(|b| b != b'\t' && b.is_ascii_control()))
    {
        return Err(400);
    }
    let mut parts = lines.next().ok_or(400_u16)?.split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(400);
    };
    let method = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"]
        .into_iter()
        .find(|allowed| *allowed == method)
        .ok_or(405_u16)?;
    let is_http_1_1 = match version {
        "HTTP/1.1" => true,
        "HTTP/1.0" => false,
        _ => return Err(505),
    };
    let headers = lines
        .map(|line| {
            let (name, value) = line.split_once(':').ok_or(400_u16)?;
            if name.is_empty() || !name.bytes().all(is_token_byte) {
                return Err(400);
            }
            Ok((
                name.to_ascii_lowercase(),
                value.trim_matches([' ', '\t']).to_owned(),
            ))
        })
        .collect::<Result<Vec<_>, u16>>()?;
    let head = RequestHead {
        method,
        target: target.to_owned(),
        is_http_1_1,
        headers,
    };
    // RFC 9112 section 3.2: exactly one valid `Host` for HTTP/1.1.
    let mut host_count = 0_usize;
    for host in head.values("host") {
        if !is_valid_host(host) {
            return Err(400);
        }
        host_count += 1;
    }
    if host_count > 1 || (is_http_1_1 && host_count == 0) {
        return Err(400);
    }
    Ok(head)
}

/// RFC 9110 `Host = uri-host [ ":" port ]`.
fn is_valid_host(value: &str) -> bool {
    // The byte allowlist excludes whitespace, controls, userinfo and any path,
    // query or fragment delimiter, several of which the URL parser would accept.
    let allowed = |b: u8| b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=%:[]".contains(&b);
    if value.is_empty() || !value.bytes().all(allowed) {
        return false;
    }
    Url::parse(&format!("http://{value}/")).is_ok_and(|url| {
        url.username().is_empty()
            && url.password().is_none()
            && url.path() == "/"
            && url.query().is_none()
            && url.fragment().is_none()
            && url.host().is_some()
    })
}

fn content_length(head: &RequestHead) -> Result<Option<u64>, u16> {
    if head.values("transfer-encoding").next().is_some() {
        return Err(400);
    }
    let mut values = head.values("content-length");
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() || value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(400);
    }
    value.parse().map(Some).map_err(|_| 400)
}

fn authenticate(head: &RequestHead, shared: &Shared) -> Result<(), u16> {
    let header = shared.policy.auth_header;
    let mut values = head.values(header.name());
    let (Some(value), None) = (values.next(), values.next()) else {
        return Err(401);
    };
    let token = header.token(value).ok_or(401_u16)?;
    // Compare fixed-size keyed tags, never the token bytes or their length.
    let candidate_mac = hmac_sha256(&shared.token_mac_key, token.as_bytes());
    if !constant_time_eq(&candidate_mac, &shared.expected_token_mac) || shared.expired() {
        return Err(401);
    }
    Ok(())
}

fn connection_listed<'a>(values: impl Iterator<Item = &'a str>) -> Vec<String> {
    values
        .flat_map(|value| value.split(','))
        .map(|name| name.trim().to_ascii_lowercase())
        .collect()
}

fn byte_connection_listed(
    headers: &[(String, Vec<u8>)],
) -> Result<Vec<String>, std::str::Utf8Error> {
    let values = headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("connection"))
        .map(|(_, value)| std::str::from_utf8(value))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(connection_listed(values.into_iter()))
}

fn is_hop_by_hop(name: &str) -> bool {
    matches!(
        name,
        "connection"
            | "keep-alive"
            | "proxy-connection"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    )
}

fn forward_request_header(name: &str, listed: &[String]) -> bool {
    !is_hop_by_hop(name)
        && !listed.iter().any(|listed| listed == name)
        && !name.starts_with("x-forwarded-")
        && !matches!(
            name,
            "authorization"
                | "x-api-key"
                | "x-goog-api-key"
                | "api-key"
                | "cookie"
                | "host"
                | "forwarded"
                | "via"
                | "x-real-ip"
                | "content-length"
                | "expect"
                | "accept-encoding"
        )
}

fn scrub_request_headers(head: &RequestHead) -> Vec<(String, Vec<u8>)> {
    let listed = connection_listed(head.values("connection"));
    let mut headers: Vec<_> = head
        .headers
        .iter()
        .filter(|(name, _)| forward_request_header(name, &listed))
        .map(|(name, value)| (name.clone(), value.clone().into_bytes()))
        .collect();
    // An unencoded response is required to inspect it for reflected secrets.
    headers.push(("accept-encoding".to_owned(), b"identity".to_vec()));
    headers
}

/// Returns the response bytes, or the status of a fixed error response.
/// `is_head` is set as soon as the method is known to be `HEAD`.
fn handle_request(
    stream: &mut TcpStream,
    shared: &Shared,
    is_head: &mut bool,
) -> Result<Vec<u8>, u16> {
    let deadline = Instant::now() + shared.io_timeout;
    let mut buffer = Vec::new();
    let mut chunk = [0_u8; 4096];
    let head_end = loop {
        if let Some(end) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
            break end;
        }
        if buffer.len() >= MAX_HEADER_BYTES {
            return Err(431);
        }
        let count = read_before(stream, &mut chunk, deadline).map_err(|e| read_status(&e))?;
        if count == 0 {
            return Err(400);
        }
        buffer.extend_from_slice(&chunk[..count]);
        // Read from the request line so that early rejections honor it too.
        *is_head = buffer.starts_with(b"HEAD ");
    };
    if head_end + 4 > MAX_HEADER_BYTES {
        return Err(431);
    }
    let head = parse_head(&buffer[..head_end])?;
    let length = content_length(&head)?;
    authenticate(&head, shared)?;
    let target = validate_relay_request_target(&head.target, shared.policy.path_prefixes)
        .map_err(|_| 403_u16)?;
    let length = usize::try_from(length.unwrap_or(0)).map_err(|_| 413_u16)?;
    if length > shared.max_body_bytes {
        return Err(413);
    }

    let mut body = buffer.split_off(head_end + 4);
    // Anything past the declared length is discarded with the connection.
    body.truncate(length);
    let mut expectations = head.values("expect");
    if let Some(expectation) = expectations.next() {
        if !expectation.eq_ignore_ascii_case("100-continue") || expectations.next().is_some() {
            return Err(417);
        }
        // RFC 9110 section 10.1.1: ignore the expectation from HTTP/1.0.
        if head.is_http_1_1 {
            write_before(stream, b"HTTP/1.1 100 Continue\r\n\r\n", deadline)
                .map_err(|_| 400_u16)?;
        }
    }
    while body.len() < length {
        let wanted = chunk.len().min(length - body.len());
        let count =
            read_before(stream, &mut chunk[..wanted], deadline).map_err(|e| read_status(&e))?;
        if count == 0 {
            return Err(400);
        }
        body.extend_from_slice(&chunk[..count]);
    }

    // The body may have arrived slowly; re-check before spending the credential.
    if shared.expired() || shared.shutdown.load(Ordering::Acquire) {
        return Err(401);
    }
    let request = UpstreamHttpRequest {
        method: head.method,
        url: format!("{}{}", shared.policy.upstream.origin(), target.as_str()),
        headers: scrub_request_headers(&head),
        auth_header: shared.policy.auth_header,
        credential: Arc::clone(&shared.credential),
        body,
    };
    let response = shared
        .transport
        .forward(request)
        .map_err(|error| match error {
            RelayUpstreamError::Timeout => 504_u16,
            RelayUpstreamError::Transport | RelayUpstreamError::ResponseTooLarge => 502,
        })?;
    render_response(head.method, &response, shared.credential.expose_secret())
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        205 => "Reset Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        413 => "Content Too Large",
        417 => "Expectation Failed",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        505 => "HTTP Version Not Supported",
        _ => "",
    }
}

/// `omit_body` answers `HEAD`: same status and headers, no body bytes.
fn render_error(status: u16, omit_body: bool, auth_header: RelayAuthHeader) -> Vec<u8> {
    let body = format!("{{\"error\":\"{}\"}}", reason(status));
    let extra = match status {
        // RFC 9110 section 15.5.2: challenge for the mechanism actually accepted.
        401 => match auth_header {
            RelayAuthHeader::AuthorizationBearer => {
                "WWW-Authenticate: Bearer realm=\"mars-credential-relay\"\r\n"
            }
            RelayAuthHeader::XApiKey => {
                "WWW-Authenticate: ApiKey realm=\"mars-credential-relay\", header=\"x-api-key\"\r\n"
            }
            RelayAuthHeader::XGoogApiKey => {
                "WWW-Authenticate: ApiKey realm=\"mars-credential-relay\", header=\"x-goog-api-key\"\r\n"
            }
        },
        405 => "Allow: GET, HEAD, POST, PUT, PATCH, DELETE\r\n",
        _ => "",
    };
    let mut output = format!(
        "HTTP/1.1 {status} {}\r\n{extra}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        reason(status),
        body.len()
    )
    .into_bytes();
    if !omit_body {
        output.extend_from_slice(body.as_bytes());
    }
    output
}

fn render_response(
    method: &str,
    response: &UpstreamHttpResponse,
    secret: &[u8],
) -> Result<Vec<u8>, u16> {
    let status = response.status;
    // An encoded body cannot be inspected for a reflected secret.
    let encoded = response.headers.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("content-encoding")
            && !value.trim_ascii().eq_ignore_ascii_case(b"identity")
    });
    if !(200..=599).contains(&status)
        || encoded
        || response.body.len() > MAX_RESPONSE_BYTES
        || contains(&response.body, secret)
    {
        return Err(502);
    }
    let listed = byte_connection_listed(&response.headers).map_err(|_| 502u16)?;
    let mut output = format!("HTTP/1.1 {status} {}\r\n", reason(status)).into_bytes();
    let mut head_length = None;
    for (name, value) in &response.headers {
        if name.is_empty()
            || !name.bytes().all(is_token_byte)
            || value.iter().any(|b| matches!(b, b'\r' | b'\n' | 0))
            || contains(value, secret)
            || contains(name.as_bytes(), secret)
        {
            return Err(502);
        }
        let name = name.to_ascii_lowercase();
        if name == "content-length" {
            head_length = std::str::from_utf8(value)
                .ok()
                .and_then(|v| v.parse::<u64>().ok());
            continue;
        }
        if is_hop_by_hop(&name) || listed.contains(&name) || name == "set-cookie" {
            continue;
        }
        output.extend_from_slice(name.as_bytes());
        output.extend_from_slice(b": ");
        output.extend_from_slice(value);
        output.extend_from_slice(b"\r\n");
    }
    let bodiless = method == "HEAD" || matches!(status, 204 | 205 | 304);
    // RFC 9110 section 8.6: never on 1xx or 204. Section 15.3.6: a 205 has no
    // content. Otherwise a HEAD response describes the length of the
    // corresponding GET body.
    let length = if matches!(status, 100..=199 | 204) {
        None
    } else if status == 205 {
        Some(0)
    } else if method == "HEAD" {
        head_length
    } else {
        (!bodiless).then_some(response.body.len() as u64)
    };
    if let Some(length) = length {
        output.extend_from_slice(format!("content-length: {length}\r\n").as_bytes());
    }
    output.extend_from_slice(b"connection: close\r\n\r\n");
    if !bodiless {
        output.extend_from_slice(&response.body);
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    const REAL: &str = "real-provider-secret-0123456789";

    struct Seen {
        method: &'static str,
        url: String,
        headers: Vec<(String, Vec<u8>)>,
        auth_header: RelayAuthHeader,
        auth_value: Vec<u8>,
        body: Vec<u8>,
    }

    #[derive(Clone, Default)]
    struct Mock {
        seen: Arc<Mutex<Vec<Seen>>>,
        reflect_secret: bool,
        content_encoding: Option<&'static str>,
        status: Option<u16>,
        gate: Option<Arc<Mutex<mpsc::Receiver<()>>>>,
    }

    impl Mock {
        fn calls(&self) -> usize {
            self.seen.lock().unwrap().len()
        }
    }

    impl UpstreamTransport for Mock {
        fn forward(
            &self,
            request: UpstreamHttpRequest,
        ) -> Result<UpstreamHttpResponse, RelayUpstreamError> {
            let auth = request.auth_header.value(&request.credential).unwrap();
            let body = if self.reflect_secret {
                auth.expose_secret().to_vec()
            } else {
                b"{\"ok\":true}".to_vec()
            };
            self.seen.lock().unwrap().push(Seen {
                method: request.method,
                url: request.url,
                headers: request.headers,
                auth_header: request.auth_header,
                auth_value: auth.expose_secret().to_vec(),
                body: request.body,
            });
            if let Some(gate) = &self.gate {
                let _ = gate.lock().unwrap().recv_timeout(Duration::from_secs(10));
            }
            let header = |n: &str, v: &str| (n.to_owned(), v.as_bytes().to_vec());
            let mut headers = vec![
                header("Content-Type", "application/json"),
                header("X-Request-Id", "abc"),
                header("Connection", "x-internal"),
                header("X-Internal", "hidden"),
                header("Set-Cookie", "session=1"),
                header("Content-Length", "999"),
            ];
            if let Some(encoding) = self.content_encoding {
                headers.push(header("Content-Encoding", encoding));
            }
            Ok(UpstreamHttpResponse {
                status: self.status.unwrap_or(201),
                headers,
                body,
            })
        }
    }

    fn config(provider: RelayProviderKind) -> RelayServerConfig {
        RelayServerConfig::new(provider, RedactedSecret::new(REAL).unwrap())
    }

    fn start(config: RelayServerConfig, mock: &Mock) -> CredentialRelayServer {
        CredentialRelayServer::start_with_token(
            config,
            mock.clone(),
            EphemeralToken::deterministic(0xab).unwrap(),
        )
        .unwrap()
    }

    fn token() -> String {
        "ab".repeat(TOKEN_BYTES)
    }

    fn connect(server: &CredentialRelayServer) -> TcpStream {
        let stream = TcpStream::connect(server.local_addr()).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        stream
    }

    fn read_all(mut stream: TcpStream) -> String {
        let mut response = Vec::new();
        stream.read_to_end(&mut response).unwrap();
        String::from_utf8(response).unwrap()
    }

    fn send(server: &CredentialRelayServer, request: &str) -> String {
        let mut stream = connect(server);
        stream.write_all(request.as_bytes()).unwrap();
        read_all(stream)
    }

    fn get(server: &CredentialRelayServer, line: &str, extra: &str) -> String {
        send(
            server,
            &format!(
                "{line} HTTP/1.1\r\nHost: relay\r\nAuthorization: Bearer {}\r\n{extra}\r\n",
                token()
            ),
        )
    }

    fn status(response: &str) -> u16 {
        response.split(' ').nth(1).unwrap().parse().unwrap()
    }

    #[test]
    fn secrets_are_redacted_validated_and_compared() {
        let secret = RedactedSecret::new(REAL).unwrap();
        assert_eq!(format!("{secret:?}"), "[REDACTED]");
        assert!(!format!("{:?}", config(RelayProviderKind::OpenAi)).contains(REAL));
        for bad in ["", "a\r\nb", "a\nb", "a\0b", "a b", "a\u{7f}", "é"] {
            assert!(RedactedSecret::new(bad).is_err(), "{bad:?}");
        }
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"xbc"));
        assert!(!constant_time_eq(b"abc", b"ab"));
    }

    #[test]
    fn generated_tokens_are_fresh_lowercase_hex() {
        let first = EphemeralToken::generate().unwrap();
        let second = EphemeralToken::generate().unwrap();
        assert_eq!(first.expose_secret().len(), 64);
        assert!(first
            .expose_secret()
            .iter()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        assert_ne!(first.expose_secret(), second.expose_secret());
    }

    #[test]
    fn upstream_urls_are_canonical_allowlisted_https() {
        for provider in [
            RelayProviderKind::OpenAi,
            RelayProviderKind::Anthropic,
            RelayProviderKind::Gemini,
            RelayProviderKind::Xai,
        ] {
            let origin = provider.upstream_origin();
            for raw in [
                origin.to_owned(),
                format!("{origin}/"),
                format!("{origin}:443"),
            ] {
                assert_eq!(
                    RelayUpstreamUrl::parse_https(&raw).unwrap().origin(),
                    origin
                );
            }
        }
        for raw in [
            "http://api.openai.com",
            "https://127.0.0.1",
            "https://169.254.169.254",
            "https://[::1]",
            "https://localhost",
            "https://api.openai.com.",
            "https://user@api.openai.com",
            "https://@api.openai.com",
            "https://api.openai.com:8443",
            "https://api.openai.com?x=1",
            "https://api.openai.com#x",
            "https://api.openai.com/v1",
            "https://api.openai.com/a/..",
            "https://api.openai.com.evil.example",
            "https://evil.example",
            "https://API.openai.com",
            " https://api.openai.com",
        ] {
            assert!(RelayUpstreamUrl::parse_https(raw).is_err(), "{raw}");
        }
    }

    #[test]
    fn request_targets_fail_closed() {
        for target in [
            "/v1/models",
            "/v1/models/m:generate?alt=sse",
            "/v1/a%20b",
            "/v1/a@b!$&'()*+,=:-._~",
            "/v1/x?a=/b?c;d=%2F%25&e=@:",
        ] {
            assert!(
                validate_relay_request_target(target, &["/v1/"]).is_ok(),
                "{target}"
            );
        }
        for target in [
            "/v1/../secret",
            "/v1/./x",
            "/v1/%2e%2e/x",
            "/v1/%2E./x",
            "/v1/a%2fb",
            "/v1/a%5cb",
            "/v1/%252e%252e/x",
            "/v1/%00",
            "/v1/%zz",
            "/v1/%+1",
            "/v1/models%3badmin",
            "/v1/models%23frag",
            "/v1/models%3fkey=1",
            "/v1/models%3Agenerate",
            "/v1/user%40host",
            "/v1/a%2Cb",
            "/v1/a%21b",
            "/v1/a%24b",
            "/v1/a%26b",
            "/v1/a%27b",
            "/v1/a%28b",
            "/v1/a%29b",
            "/v1/a%2Ab",
            "/v1/a%2Bb",
            "/v1/a%3Db",
            "/v1/a%5Bb",
            "/v1/a%5Db",
            "/v1/..;/x",
            "/v1//x",
            "/v1/a\\b",
            "/v1/x#f",
            "/v1/x\0",
            "/v1/x y",
            "http://evil/v1/x",
            "evil:443",
            "*",
            "/admin",
            "/v1",
            "/v1/x?key=abc",
            "/v1/x?a=1&%6Bey=abc",
            "/v1/<x",
            "/v1/{x",
            "/v1/`x",
            "/v1/x?a=<script>",
            "/v1/x?a=%ZZ",
            "/v1/x?a=%2",
            "/v1/x?a=%",
            "/v1/x?a=foo|bar",
        ] {
            assert!(
                validate_relay_request_target(target, &["/v1/"]).is_err(),
                "{target}"
            );
        }
    }

    #[test]
    fn forwards_with_real_credential_and_scrubbed_headers() {
        let mock = Mock::default();
        let server = start(config(RelayProviderKind::OpenAi), &mock);
        let response = send(
            &server,
            &format!(
                "POST /v1/responses?x=1 HTTP/1.1\r\nHost: relay\r\nAuthorization: Bearer {}\r\n\
                 X-Api-Key: guest\r\nCookie: a=b\r\nX-Forwarded-For: 1.2.3.4\r\n\
                 Proxy-Authorization: Basic zzz\r\nConnection: close, X-Custom-Hop\r\n\
                 X-Custom-Hop: drop\r\nX-Keep: yes\r\nAccept-Encoding: gzip\r\n\
                 Content-Length: 5\r\n\r\nhello",
                token()
            ),
        );
        assert_eq!(status(&response), 201);
        assert!(response.contains("x-request-id: abc\r\n"));
        assert!(response.contains("content-length: 11\r\n"));
        assert!(response.contains("connection: close\r\n"));
        assert!(response.ends_with("\r\n\r\n{\"ok\":true}"));
        for absent in ["x-internal", "set-cookie", "999", REAL] {
            assert!(!response.contains(absent), "{absent}");
        }

        let seen = mock.seen.lock().unwrap();
        let seen = &seen[0];
        assert_eq!(seen.method, "POST");
        assert_eq!(seen.url, "https://api.openai.com/v1/responses?x=1");
        assert_eq!(seen.body, b"hello");
        assert_eq!(seen.auth_header, RelayAuthHeader::AuthorizationBearer);
        assert_eq!(seen.auth_value, format!("Bearer {REAL}").into_bytes());
        assert_eq!(
            seen.headers,
            vec![
                ("x-keep".to_owned(), b"yes".to_vec()),
                ("accept-encoding".to_owned(), b"identity".to_vec()),
            ]
        );
    }

    #[test]
    fn provider_specific_key_headers_are_honored() {
        for (provider, header, path) in [
            (RelayProviderKind::Anthropic, "x-api-key", "/v1/messages"),
            (
                RelayProviderKind::Gemini,
                "x-goog-api-key",
                "/v1beta/models",
            ),
        ] {
            let mock = Mock::default();
            let server = start(config(provider), &mock);
            let response = send(
                &server,
                &format!(
                    "GET {path} HTTP/1.1\r\nHost: relay\r\n{header}: {}\r\n\r\n",
                    token()
                ),
            );
            assert_eq!(status(&response), 201);
            let seen = mock.seen.lock().unwrap();
            assert_eq!(seen[0].auth_header.name(), header);
            assert_eq!(seen[0].auth_value, REAL.as_bytes());
            assert!(seen[0].headers.iter().all(|(name, _)| name != header));
        }
    }

    #[test]
    fn bad_tokens_and_expiry_never_reach_upstream() {
        let mock = Mock::default();
        let server = start(config(RelayProviderKind::OpenAi), &mock);
        let good = token();
        for headers in [
            String::new(),
            "Authorization: Bearer wrong\r\n".to_owned(),
            format!("Authorization: Basic {good}\r\n"),
            format!("x-api-key: {good}\r\n"),
            format!("Authorization: Bearer {good}\r\nAuthorization: Bearer {good}\r\n"),
        ] {
            let response = send(
                &server,
                &format!("GET /v1/models HTTP/1.1\r\nHost: relay\r\n{headers}\r\n"),
            );
            assert_eq!(status(&response), 401, "{headers}");
        }

        let mut expired = config(RelayProviderKind::OpenAi);
        expired.expires_at = Some(Instant::now());
        let expired = start(expired, &mock);
        assert_eq!(status(&get(&expired, "GET /v1/models", "")), 401);
        assert_eq!(mock.calls(), 0);
    }

    #[test]
    fn hostile_requests_never_reach_upstream() {
        let mock = Mock::default();
        let mut limited = config(RelayProviderKind::OpenAi);
        limited.max_body_bytes = 8;
        let server = start(limited, &mock);
        let huge = format!("X-Big: {}\r\n", "a".repeat(MAX_HEADER_BYTES));
        for (line, extra, expected) in [
            ("CONNECT api.openai.com:443", "", 405),
            ("TRACE /v1/x", "", 405),
            ("OPTIONS /v1/x", "", 405),
            ("GET /v1/../secret", "", 403),
            ("GET http://evil/v1/x", "", 403),
            ("GET /admin", "", 403),
            ("POST /v1/x", "Transfer-Encoding: chunked\r\n", 400),
            (
                "POST /v1/x",
                "Content-Length: 0\r\nTransfer-Encoding: chunked\r\n",
                400,
            ),
            (
                "POST /v1/x",
                "Content-Length: 1\r\nContent-Length: 1\r\n",
                400,
            ),
            ("POST /v1/x", "Content-Length: +1\r\n", 400),
            ("POST /v1/x", "Content-Length: 1, 1\r\n", 400),
            ("POST /v1/x", "Content-Length : 1\r\n", 400),
            ("POST /v1/x", "X-A: 1\r\n folded\r\n", 400),
            ("POST /v1/x", "X-A: 1\nContent-Length: 1\r\n", 400),
            ("POST /v1/x", "Content-Length: 9\r\n", 413),
            ("GET /v1/x", huge.as_str(), 431),
        ] {
            assert_eq!(
                status(&get(&server, line, extra)),
                expected,
                "{line} {}",
                &extra[..extra.len().min(60)]
            );
        }
        let old = send(&server, "GET /v1/x HTTP/2.0\r\n\r\n");
        assert_eq!(status(&old), 505);
        assert_eq!(mock.calls(), 0);
    }

    #[test]
    fn host_header_is_required_and_validated() {
        let mock = Mock::default();
        let server = start(config(RelayProviderKind::OpenAi), &mock);
        let request = |version: &str, hosts: &str| {
            send(
                &server,
                &format!(
                    "GET /v1/models {version}\r\n{hosts}Authorization: Bearer {}\r\n\r\n",
                    token()
                ),
            )
        };
        let malformed = [
            "",
            "a b",
            "a\tb",
            "user@relay",
            "@relay",
            "relay/",
            "relay/path",
            "relay?q",
            "relay#f",
            "relay\\x",
            "relay:port",
            "relay:65536",
            "::1",
            "[::1",
        ];
        for version in ["HTTP/1.1", "HTTP/1.0"] {
            for host in malformed {
                let response = request(version, &format!("Host: {host}\r\n"));
                assert_eq!(status(&response), 400, "{version} {host:?}");
            }
            let response = request(version, "Host: relay\r\nhost: relay\r\n");
            assert_eq!(status(&response), 400, "{version} duplicate");
        }
        assert_eq!(status(&request("HTTP/1.1", "")), 400);
        assert_eq!(mock.calls(), 0);

        for host in ["relay", "relay:8080", "127.0.0.1:9", "[::1]:9"] {
            let response = request("HTTP/1.1", &format!("Host: {host}\r\n"));
            assert_eq!(status(&response), 201, "{host}");
        }
        assert_eq!(status(&request("HTTP/1.0", "")), 201);
    }

    #[test]
    fn token_tags_use_hmac_sha256() {
        // RFC 4231 test case 1; zero-padding the 20-byte key leaves the tag unchanged.
        let mut key = [0_u8; TOKEN_BYTES];
        key[..20].fill(0x0b);
        let tag: String = hmac_sha256(&key, b"Hi There")
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(
            tag,
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
    }

    #[test]
    fn reflected_secret_is_withheld() {
        let mock = Mock {
            reflect_secret: true,
            ..Mock::default()
        };
        let server = start(config(RelayProviderKind::OpenAi), &mock);
        let response = get(&server, "GET /v1/models", "");
        assert_eq!(status(&response), 502);
        assert!(!response.contains(REAL));
    }

    #[test]
    fn non_identity_content_encoding_is_withheld() {
        for (encoding, expected) in [("gzip", 502), ("identity, gzip", 502), (" Identity ", 201)] {
            let mock = Mock {
                content_encoding: Some(encoding),
                ..Mock::default()
            };
            let server = start(config(RelayProviderKind::OpenAi), &mock);
            let response = get(&server, "GET /v1/models", "");
            assert_eq!(status(&response), expected, "{encoding}");
            assert_eq!(response.contains("{\"ok\":true}"), expected == 201);
            assert_eq!(mock.calls(), 1);
        }
    }

    #[test]
    fn debug_output_is_metadata_only() {
        let header = vec![("x-header-name".to_owned(), b"header-value".to_vec())];
        let response = UpstreamHttpResponse {
            status: 200,
            headers: header.clone(),
            body: b"body-bytes".to_vec(),
        };
        let request = UpstreamHttpRequest {
            method: "POST",
            url: "https://api.openai.com/v1/x?q=url-query".to_owned(),
            headers: header,
            auth_header: RelayAuthHeader::AuthorizationBearer,
            credential: Arc::new(RedactedSecret::new(REAL).unwrap()),
            body: b"body-bytes".to_vec(),
        };
        assert_eq!(
            format!("{response:?}"),
            "UpstreamHttpResponse { status: 200, header_count: 1, body_len: 10 }"
        );
        let debug = format!("{request:?}");
        for absent in [REAL, "header-value", "body-bytes", "url-query", "98, 111"] {
            assert!(!debug.contains(absent), "{absent}");
        }
    }

    #[test]
    fn head_errors_carry_no_body() {
        let mock = Mock {
            content_encoding: Some("gzip"),
            ..Mock::default()
        };
        let server = start(config(RelayProviderKind::OpenAi), &mock);
        let bad_token = send(
            &server,
            "HEAD /v1/models HTTP/1.1\r\nHost: relay\r\nAuthorization: Bearer wrong\r\n\r\n",
        );
        for (response, expected) in [
            (bad_token, 401),
            (get(&server, "HEAD /admin", ""), 403),
            (get(&server, "HEAD /v1/models", ""), 502),
            (send(&server, "HEAD /v1/models HTTP/2.0\r\n\r\n"), 505),
        ] {
            assert_eq!(status(&response), expected);
            assert!(response.contains("Content-Length: "), "{response}");
            assert!(response.ends_with("\r\n\r\n"), "{response}");
        }
    }

    #[test]
    fn response_body_reads_are_bounded_by_size_and_deadline() {
        struct Trickle;
        impl Read for Trickle {
            fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
                thread::sleep(Duration::from_millis(5));
                buffer[0] = b'x';
                Ok(1)
            }
        }
        let later = || Instant::now() + Duration::from_secs(5);
        assert!(matches!(
            read_response_body(
                Trickle,
                Instant::now() + Duration::from_millis(30),
                MAX_RESPONSE_BYTES
            ),
            Err(RelayUpstreamError::Timeout)
        ));
        assert_eq!(
            read_response_body(&b"1234"[..], later(), 4).unwrap(),
            b"1234"
        );
        assert!(matches!(
            read_response_body(&b"12345"[..], later(), 4),
            Err(RelayUpstreamError::ResponseTooLarge)
        ));
    }

    #[test]
    fn reqwest_transport_rejects_invalid_timeouts() {
        for timeout in [
            Duration::ZERO,
            MAX_UPSTREAM_TIMEOUT + Duration::from_nanos(1),
            MAX_UPSTREAM_TIMEOUT + Duration::from_secs(1),
            Duration::MAX,
        ] {
            assert!(
                ReqwestUpstreamTransport::new(timeout).is_err(),
                "{timeout:?}"
            );
        }
        for timeout in [Duration::from_secs(1), MAX_UPSTREAM_TIMEOUT] {
            assert!(
                ReqwestUpstreamTransport::new(timeout).is_ok(),
                "{timeout:?}"
            );
        }
    }

    #[test]
    fn reqwest_transport_debug_shows_only_timeout() {
        let transport = ReqwestUpstreamTransport::new(Duration::from_secs(1)).unwrap();
        assert_eq!(
            format!("{transport:?}"),
            "ReqwestUpstreamTransport { timeout: 1s, .. }"
        );
    }

    #[test]
    fn reqwest_transport_validates_https_allowlisted_upstream_url() {
        use RelayAuthHeader::{AuthorizationBearer, XApiKey, XGoogApiKey};

        for (raw, auth) in [
            (
                "https://api.openai.com/v1/responses?x=1",
                AuthorizationBearer,
            ),
            ("https://api.anthropic.com/v1/messages", XApiKey),
            (
                "https://generativelanguage.googleapis.com/v1beta/models",
                XGoogApiKey,
            ),
            ("https://api.x.ai/v1/models", AuthorizationBearer),
        ] {
            assert_eq!(upstream_url(raw, auth).unwrap().as_str(), raw);
        }
        assert_eq!(
            upstream_url("https://api.openai.com:443/v1/models", AuthorizationBearer)
                .unwrap()
                .as_str(),
            "https://api.openai.com/v1/models"
        );
        for raw in [
            "not a URL",
            "http://api.openai.com/v1/models",
            "https://api.openai.com",
            "https://api.openai.com/admin",
            "https://api.openai.com/v1beta/models",
            "https://api.openai.com/v1/../admin",
            "https://api.openai.com/v1/%2e%2e/admin",
            "https://api.openai.com:443/v1/a/../models",
            r"https://api.openai.com/v1\..\admin",
            "https://api.openai.com/v1/models?key=abc",
            "https://api.openai.com.example/v1/models",
            "https://user:pass@api.openai.com/v1/models",
            "https://@api.openai.com/v1/models",
            "https://api.openai.com:8443/v1/models",
            "https://api.openai.com/v1/models#fragment",
            "https://api.openai.com/v1/\nmodels",
            "https://127.0.0.1/v1/models",
            "https://[::1]/v1/models",
        ] {
            assert!(
                matches!(
                    upstream_url(raw, AuthorizationBearer),
                    Err(RelayUpstreamError::Transport)
                ),
                "{raw}"
            );
        }
    }

    #[test]
    fn reqwest_transport_rejects_mismatched_auth_headers() {
        use RelayAuthHeader::{AuthorizationBearer, XApiKey, XGoogApiKey};

        for (raw, auth) in [
            ("https://api.openai.com/v1/models", XApiKey),
            ("https://api.anthropic.com/v1/messages", AuthorizationBearer),
            (
                "https://generativelanguage.googleapis.com/v1beta/models",
                XApiKey,
            ),
            ("https://api.x.ai/v1/chat/completions", XGoogApiKey),
        ] {
            assert!(
                matches!(upstream_url(raw, auth), Err(RelayUpstreamError::Transport)),
                "{raw} {auth:?}"
            );
        }
    }

    #[test]
    fn upstream_headers_reject_non_utf8_connection() {
        let request = UpstreamHttpRequest {
            method: "GET",
            url: "https://api.openai.com/v1/models".to_owned(),
            headers: vec![
                ("connection".to_owned(), b"close".to_vec()),
                ("Connection".to_owned(), vec![0xff]),
            ],
            auth_header: RelayAuthHeader::AuthorizationBearer,
            credential: Arc::new(RedactedSecret::new(REAL).unwrap()),
            body: Vec::new(),
        };
        assert!(matches!(
            upstream_headers(&request),
            Err(RelayUpstreamError::Transport)
        ));
    }

    #[test]
    fn render_response_rejects_non_utf8_connection() {
        let response = UpstreamHttpResponse {
            status: 200,
            headers: vec![
                ("connection".to_owned(), b"close".to_vec()),
                ("Connection".to_owned(), vec![0xff]),
            ],
            body: Vec::new(),
        };
        assert_eq!(render_response("GET", &response, REAL.as_bytes()), Err(502));
    }

    #[test]
    fn reqwest_transport_forces_identity_encoding_and_strips_sensitive_headers() {
        let mut request = UpstreamHttpRequest {
            method: "GET",
            url: "https://api.openai.com/v1/models".to_owned(),
            headers: [
                "Authorization",
                "authorization",
                "X-Api-Key",
                "X-Goog-Api-Key",
                "Proxy-Authorization",
                "Host",
                "Transfer-Encoding",
                "Content-Length",
                "Keep-Alive",
                "Upgrade",
                "TE",
                "Trailer",
                "Accept-Encoding",
                "accept-encoding",
                "X-Custom-Hop",
            ]
            .into_iter()
            .map(|name| (name.to_owned(), b"guest".to_vec()))
            .collect(),
            auth_header: RelayAuthHeader::AuthorizationBearer,
            credential: Arc::new(RedactedSecret::new(REAL).unwrap()),
            body: Vec::new(),
        };
        request.headers.extend([
            ("Connection".to_owned(), b"close, X-Custom-Hop".to_vec()),
            ("X-Keep".to_owned(), b"yes".to_vec()),
        ]);
        for (auth, name, expected) in [
            (
                RelayAuthHeader::AuthorizationBearer,
                "authorization",
                format!("Bearer {REAL}"),
            ),
            (RelayAuthHeader::XApiKey, "x-api-key", REAL.to_owned()),
            (
                RelayAuthHeader::XGoogApiKey,
                "x-goog-api-key",
                REAL.to_owned(),
            ),
        ] {
            request.auth_header = auth;
            let headers = upstream_headers(&request).unwrap();
            assert_eq!(headers.len(), 3);
            assert_eq!(headers["x-keep"], "yes");
            assert_eq!(headers["accept-encoding"], "identity");
            assert_eq!(headers[name].as_bytes(), expected.as_bytes());
            assert!(headers[name].is_sensitive());
            assert!(!format!("{headers:?}").contains(REAL));
        }
    }

    #[test]
    fn expect_continue_and_head_are_handled() {
        let mock = Mock::default();
        let server = start(config(RelayProviderKind::OpenAi), &mock);
        let head = get(&server, "HEAD /v1/models", "");
        assert!(head.contains("content-length: 999\r\n"));
        assert!(head.ends_with("\r\n\r\n"));

        let mut stream = connect(&server);
        write!(
            stream,
            "POST /v1/x HTTP/1.1\r\nHost: relay\r\nAuthorization: Bearer {}\r\n\
             Expect: 100-continue\r\nContent-Length: 2\r\n\r\n",
            token()
        )
        .unwrap();
        let mut interim = [0_u8; 25];
        stream.read_exact(&mut interim).unwrap();
        assert_eq!(&interim, b"HTTP/1.1 100 Continue\r\n\r\n");
        stream.write_all(b"hi").unwrap();
        assert_eq!(status(&read_all(stream)), 201);
        assert_eq!(mock.seen.lock().unwrap()[1].body, b"hi");
    }

    #[test]
    fn http_1_0_expect_continue_is_ignored() {
        let mock = Mock::default();
        let server = start(config(RelayProviderKind::OpenAi), &mock);
        let response = send(
            &server,
            &format!(
                "POST /v1/x HTTP/1.0\r\nAuthorization: Bearer {}\r\n\
                 Expect: 100-continue\r\nContent-Length: 2\r\n\r\nhi",
                token()
            ),
        );
        assert_eq!(status(&response), 201, "{response}");
        assert!(!response.contains("100 Continue"), "{response}");
        assert_eq!(mock.seen.lock().unwrap()[0].body, b"hi");
    }

    #[test]
    fn no_content_responses_omit_content_length() {
        let mock = Mock {
            status: Some(204),
            ..Mock::default()
        };
        let server = start(config(RelayProviderKind::OpenAi), &mock);
        for line in ["HEAD /v1/models", "GET /v1/models"] {
            let response = get(&server, line, "");
            assert_eq!(status(&response), 204, "{line}");
            assert!(
                !response.to_ascii_lowercase().contains("content-length"),
                "{line} {response}"
            );
            assert!(response.ends_with("\r\n\r\n"), "{line} {response}");
        }
    }

    #[test]
    fn reset_content_responses_carry_no_body() {
        let mock = Mock {
            status: Some(205),
            ..Mock::default()
        };
        let server = start(config(RelayProviderKind::OpenAi), &mock);
        for line in ["HEAD /v1/models", "GET /v1/models"] {
            let response = get(&server, line, "");
            assert!(
                response.starts_with("HTTP/1.1 205 Reset Content\r\n"),
                "{line} {response}"
            );
            assert!(
                response.contains("\r\ncontent-length: 0\r\n"),
                "{line} {response}"
            );
            assert!(response.ends_with("\r\n\r\n"), "{line} {response}");
        }
    }

    #[test]
    fn unauthorized_challenge_matches_the_provider() {
        let mock = Mock::default();
        for (provider, challenge) in [
            (
                RelayProviderKind::OpenAi,
                "Bearer realm=\"mars-credential-relay\"",
            ),
            (
                RelayProviderKind::Xai,
                "Bearer realm=\"mars-credential-relay\"",
            ),
            (
                RelayProviderKind::Anthropic,
                "ApiKey realm=\"mars-credential-relay\", header=\"x-api-key\"",
            ),
            (
                RelayProviderKind::Gemini,
                "ApiKey realm=\"mars-credential-relay\", header=\"x-goog-api-key\"",
            ),
        ] {
            let server = start(config(provider), &mock);
            let response = send(&server, "GET /v1/models HTTP/1.1\r\nHost: relay\r\n\r\n");
            assert_eq!(status(&response), 401, "{provider:?}");
            assert!(
                response.contains(&format!("\r\nWWW-Authenticate: {challenge}\r\n")),
                "{provider:?} {response}"
            );
        }
        assert_eq!(mock.calls(), 0);
    }

    #[test]
    fn concurrency_is_bounded() {
        let (release, gate) = mpsc::channel();
        let mock = Mock {
            gate: Some(Arc::new(Mutex::new(gate))),
            ..Mock::default()
        };
        let mut single = config(RelayProviderKind::OpenAi);
        single.max_in_flight = 1;
        let server = start(single, &mock);
        let mut first = connect(&server);
        write!(
            first,
            "GET /v1/x HTTP/1.1\r\nHost: relay\r\nAuthorization: Bearer {}\r\n\r\n",
            token()
        )
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while mock.calls() == 0 {
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(5));
        }
        let busy = get(&server, "HEAD /v1/x", "");
        assert_eq!(status(&busy), 503);
        assert!(busy.contains("\r\nContent-Length: 0\r\n"), "{busy}");
        assert!(busy.ends_with("\r\n\r\n"), "{busy}");
        release.send(()).unwrap();
        assert_eq!(status(&read_all(first)), 201);
        assert_eq!(mock.calls(), 1);
    }

    #[test]
    fn guest_environment_holds_only_token_and_relay_url() {
        let mock = Mock::default();
        for (provider, key, base_name, base) in [
            (
                RelayProviderKind::OpenAi,
                "OPENAI_API_KEY",
                "OPENAI_BASE_URL",
                "http://10.0.0.1:9/v1",
            ),
            (
                RelayProviderKind::Anthropic,
                "ANTHROPIC_API_KEY",
                "ANTHROPIC_BASE_URL",
                "http://10.0.0.1:9",
            ),
            (
                RelayProviderKind::Gemini,
                "GEMINI_API_KEY",
                "GOOGLE_GEMINI_BASE_URL",
                "http://10.0.0.1:9",
            ),
            (
                RelayProviderKind::Xai,
                "XAI_API_KEY",
                "XAI_BASE_URL",
                "http://10.0.0.1:9/v1",
            ),
        ] {
            let server = start(config(provider), &mock);
            let spec = server.guest_env("http://10.0.0.1:9").unwrap();
            let token = token();
            assert_eq!(
                spec.variables().unwrap(),
                [(key, token.as_str()), (base_name, base)]
            );
            let debug = format!("{spec:?}");
            assert!(!debug.contains(&token) && !debug.contains(REAL));
            assert!(server.guest_env("http://u:p@10.0.0.1").is_err());
        }
    }

    #[test]
    fn shutdown_is_prompt_and_closes_the_listener() {
        let mock = Mock::default();
        let server =
            CredentialRelayServer::start_loopback(config(RelayProviderKind::Xai), mock).unwrap();
        let address = server.local_addr();
        assert!(address.ip().is_loopback());
        // An idle client must not hold shutdown until its read deadline.
        let idle = connect(&server);
        let began = Instant::now();
        server.shutdown();
        assert!(began.elapsed() < Duration::from_secs(5));
        assert!(TcpStream::connect_timeout(&address, Duration::from_secs(1)).is_err());
        drop(idle);
    }

    /// Sends the worker's panic state once the last owner of the relay is gone.
    struct BlockingTransport {
        entered: mpsc::Sender<()>,
        release: Mutex<mpsc::Receiver<()>>,
        dropped: mpsc::Sender<bool>,
    }

    impl UpstreamTransport for BlockingTransport {
        fn forward(
            &self,
            _request: UpstreamHttpRequest,
        ) -> Result<UpstreamHttpResponse, RelayUpstreamError> {
            self.entered.send(()).unwrap();
            // Returns when the test sends or drops the release sender.
            let _ = self.release.lock().unwrap().recv();
            Err(RelayUpstreamError::Transport)
        }
    }

    impl Drop for BlockingTransport {
        fn drop(&mut self) {
            let _ = self.dropped.send(thread::panicking());
        }
    }

    /// Releases a `BlockingTransport` even if the test panics.
    struct ReleaseOnDrop(mpsc::Sender<()>);

    impl Drop for ReleaseOnDrop {
        fn drop(&mut self) {
            // The receiver is gone if the transport was already dropped.
            let _ = self.0.send(());
        }
    }

    #[test]
    fn drop_stops_the_listener_and_rejects_new_connections() {
        let mock = Mock::default();
        let server = start(config(RelayProviderKind::OpenAi), &mock);
        assert_eq!(status(&get(&server, "GET /v1/models", "")), 201);
        let address = server.local_addr();
        let shared = Arc::downgrade(&server.shared);

        let began = Instant::now();
        drop(server);
        assert!(began.elapsed() < SHUTDOWN_GRACE);
        // The listener thread held a strong reference until it exited.
        assert_eq!(shared.strong_count(), 0);
        assert!(TcpStream::connect_timeout(&address, Duration::from_secs(1)).is_err());
    }

    #[test]
    fn shutdown_joins_the_listener_without_a_wake_up_connection() {
        let mock = Mock::default();
        let mut server = start(config(RelayProviderKind::OpenAi), &mock);
        // Complete one exchange so the listener is confirmed inside its accept loop.
        assert_eq!(status(&get(&server, "GET /v1/models", "")), 201);
        let bearer = RelayAuthHeader::AuthorizationBearer;
        assert!(String::from_utf8(render_error(401, false, bearer))
            .unwrap()
            .contains("WWW-Authenticate: Bearer realm=\"mars-credential-relay\"\r\n"));
        assert!(String::from_utf8(render_error(405, false, bearer))
            .unwrap()
            .contains("Allow: GET, HEAD, POST, PUT, PATCH, DELETE\r\n"));
        thread::sleep(Duration::from_millis(30));
        let shared = Arc::downgrade(&server.shared);
        // Port 0 is never connectable, so nothing can wake a blocked `accept`.
        server.local_addr.set_port(0);

        let (done, finished) = mpsc::channel();
        let stopper = thread::spawn(move || {
            server.shutdown();
            done.send(()).unwrap();
        });
        finished.recv_timeout(SHUTDOWN_GRACE).unwrap();
        stopper.join().unwrap();
        assert_eq!(shared.strong_count(), 0);
    }

    #[test]
    fn shutdown_detaches_a_worker_stuck_in_the_transport() {
        let (entered, in_transport) = mpsc::channel();
        let (release, gate) = mpsc::channel();
        let release = ReleaseOnDrop(release);
        let (dropped, transport_dropped) = mpsc::channel();
        let server = CredentialRelayServer::start_with_token(
            config(RelayProviderKind::OpenAi),
            BlockingTransport {
                entered,
                release: Mutex::new(gate),
                dropped,
            },
            EphemeralToken::deterministic(0xab).unwrap(),
        )
        .unwrap();
        let mut client = connect(&server);
        write!(
            client,
            "GET /v1/x HTTP/1.1\r\nHost: relay\r\nAuthorization: Bearer {}\r\n\r\n",
            token()
        )
        .unwrap();
        in_transport.recv_timeout(Duration::from_secs(5)).unwrap();

        // Shut down on a helper thread so that a hang fails instead of stalling.
        let (done, finished) = mpsc::channel();
        let began = Instant::now();
        let stopper = thread::spawn(move || {
            server.shutdown();
            let _ = done.send(());
        });
        finished
            .recv_timeout(SHUTDOWN_GRACE + Duration::from_secs(2))
            .unwrap();
        assert!(began.elapsed() >= SHUTDOWN_GRACE);
        stopper.join().unwrap();
        // The client is severed even though its worker is still blocked.
        match client.read(&mut [0_u8; 1]) {
            Ok(count) => assert_eq!(count, 0),
            Err(error) => assert!(!matches!(
                error.kind(),
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
            )),
        }
        assert!(transport_dropped.try_recv().is_err());

        drop(release);
        let panicked = transport_dropped
            .recv_timeout(Duration::from_secs(5))
            .unwrap();
        assert!(!panicked);
    }
}
