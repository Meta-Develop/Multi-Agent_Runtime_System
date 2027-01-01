//! Native Claude Code PKCE S256 OAuth flow and `.relay-oauth.json` custody.
//!
//! Eliminates macOS Keychain friction by completing Authorization Code + PKCE
//! S256 directly against Anthropic's OAuth endpoints, persisting file-backed
//! credentials to `<managed_home>/.relay-oauth.json` (`0600`) and merging
//! `oauthAccount` into `<managed_home>/.claude.json` (`0600`), and supporting
//! bounded automatic refresh when `.relay-oauth.json` expires.

use std::fs::{self, File};
use std::io::{self, ErrorKind, Read, Seek, SeekFrom};
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use reqwest::Url;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{Error, Result};
use crate::fsx;
use crate::login::{ActiveLoginAuthorization, LoginAuthorization, LoginUrlHandoff};
use crate::providers::gemini_oauth::{OAuthLoginRunError, LOGIN_DEADLINE};

pub(crate) const CLIENT_ID: &str = "9d1c250a-e61b-44d9-88ed-5944d1962f5e";
pub(crate) const AUTHORIZE_URL: &str = "https://claude.ai/oauth/authorize";
pub(crate) const TOKEN_URL: &str = "https://platform.claude.com/v1/oauth/token";
pub(crate) const PROFILE_URL: &str = "https://api.anthropic.com/api/oauth/profile";
pub(crate) const SCOPES: &str =
    "user:profile user:inference user:sessions:claude_code user:mcp_servers";
pub(crate) const CALLBACK_PATH: &str = "/callback";
pub(crate) const RELAY_OAUTH_FILE: &str = ".relay-oauth.json";
const IDENTITY_FILE: &str = ".claude.json";
const ANTHROPIC_OAUTH_BETA: &str = "oauth-2025-04-20";
const FRAME_BYTES: usize = 8192;
const MAX_OAUTH_RESPONSE_BYTES: usize = 64 * 1024;
const MAX_IDENTITY_BYTES: usize = 4 * 1024 * 1024;
const MAX_CREDENTIAL_FILE_BYTES: usize = 1024 * 1024;
const MAX_PROFILE_FIELD_BYTES: usize = 256;
pub(crate) const REFRESH_TIMEOUT: Duration = Duration::from_secs(10);
pub(crate) const REFRESH_SKEW_MILLIS: u64 = 60_000;
const PROFILE_TIMEOUT: Duration = Duration::from_secs(10);

/// Endpoint configuration for Claude OAuth. Production always uses
/// [`ClaudeOAuthEndpoints::production`]; tests may supply loopback URLs.
#[doc(hidden)]
#[derive(Debug, Clone)]
pub struct ClaudeOAuthEndpoints {
    pub authorize_url: String,
    pub token_url: String,
    pub profile_url: String,
}

impl ClaudeOAuthEndpoints {
    pub fn production() -> Self {
        Self {
            authorize_url: AUTHORIZE_URL.to_owned(),
            token_url: TOKEN_URL.to_owned(),
            profile_url: PROFILE_URL.to_owned(),
        }
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub(crate) struct ClaudeOAuthGrant {
    pub(crate) access_token: String,
    pub(crate) refresh_token: Option<String>,
    pub(crate) expires_at: u64,
    pub(crate) organization_uuid: Option<String>,
}

#[derive(Debug, Default)]
pub(crate) struct ClaudeOAuthProfile {
    pub(crate) account_uuid: Option<String>,
    pub(crate) email_address: Option<String>,
    pub(crate) organization_uuid: Option<String>,
    pub(crate) billing_type: Option<String>,
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub(crate) struct RefreshCandidate {
    pub(crate) refresh_token: String,
    pub(crate) expires_at: Option<u64>,
    pub(crate) organization_uuid: Option<String>,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
struct TokenGrantResponse {
    access_token: String,
    #[serde(default)]
    refresh_token: Option<String>,
    expires_in: i64,
    #[serde(default)]
    token_type: Option<String>,
}

#[derive(Serialize)]
struct AuthorizationCodeRequest<'a> {
    grant_type: &'static str,
    code: &'a str,
    state: &'a str,
    client_id: &'static str,
    redirect_uri: &'a str,
    code_verifier: &'a str,
}

#[derive(Serialize)]
struct RefreshTokenRequest<'a> {
    grant_type: &'static str,
    refresh_token: &'a str,
    client_id: &'static str,
}

struct BrowserSession {
    listener: TcpListener,
    redirect: Url,
    port: u16,
    state: Zeroizing<String>,
    verifier: Zeroizing<String>,
}

impl BrowserSession {
    async fn bind() -> Result<Self> {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .map_err(|_| failure("loopback listener unavailable"))?;
        let port = listener
            .local_addr()
            .map_err(|_| failure("loopback address unavailable"))?
            .port();
        if port == 0 {
            return Err(failure("loopback port unavailable"));
        }
        let redirect = Url::parse(&format!("http://localhost:{port}{CALLBACK_PATH}"))
            .map_err(|_| failure("invalid loopback redirect URI"))?;
        Ok(Self {
            listener,
            redirect,
            port,
            state: random_text()?,
            verifier: random_text()?,
        })
    }

    fn authorization_url(&self, authorize_endpoint: &str) -> Result<Url> {
        let mut url = Url::parse(authorize_endpoint)
            .map_err(|_| failure("invalid authorization endpoint"))?;
        let challenge = pkce_challenge(&self.verifier);
        url.query_pairs_mut().extend_pairs([
            ("client_id", CLIENT_ID),
            ("response_type", "code"),
            ("redirect_uri", self.redirect.as_str()),
            ("scope", SCOPES),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
            ("state", self.state.as_str()),
        ]);
        Ok(url)
    }

    async fn callback(&self) -> Result<Zeroizing<String>> {
        let (mut stream, peer) = self
            .listener
            .accept()
            .await
            .map_err(|_| failure("callback connection failed"))?;
        if !peer.ip().is_loopback() {
            return Err(failure("callback peer is not loopback"));
        }
        let result = read_callback(&mut stream, &self.redirect, self.port, &self.state).await;
        let response = if result.is_ok() {
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\n\r\nAuthorization received. Return to MARS Desktop to check the result."
        } else {
            "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\n\r\nAuthorization was not accepted. Return to MARS Desktop."
        };
        let _ = stream.write_all(response.as_bytes()).await;
        let _ = stream.shutdown().await;
        result
    }
}

fn random_text() -> Result<Zeroizing<String>> {
    let mut entropy = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(entropy.as_mut()).map_err(|_| failure("secure randomness unavailable"))?;
    Ok(Zeroizing::new(URL_SAFE_NO_PAD.encode(entropy.as_ref())))
}

fn pkce_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

async fn read_callback(
    stream: &mut TcpStream,
    redirect: &Url,
    port: u16,
    expected_state: &str,
) -> Result<Zeroizing<String>> {
    let mut bytes = Zeroizing::new(Vec::new());
    let mut chunk = Zeroizing::new([0u8; 1024]);
    loop {
        let count = stream
            .read(chunk.as_mut())
            .await
            .map_err(|_| failure("callback read failed"))?;
        if count == 0 || bytes.len().saturating_add(count) > FRAME_BYTES {
            return Err(failure("incomplete or oversized callback"));
        }
        bytes.extend_from_slice(&chunk[..count]);
        if let Some(end) = bytes.windows(4).position(|part| part == b"\r\n\r\n") {
            if end + 4 != bytes.len() {
                return Err(failure("callback body is not permitted"));
            }
            let request =
                std::str::from_utf8(&bytes).map_err(|_| failure("invalid callback encoding"))?;
            return parse_callback(request, redirect, port, expected_state);
        }
    }
}

fn parse_callback(
    request: &str,
    redirect: &Url,
    port: u16,
    expected_state: &str,
) -> Result<Zeroizing<String>> {
    if request.len() > FRAME_BYTES || !request.ends_with("\r\n\r\n") {
        return Err(failure("invalid callback frame"));
    }
    let mut lines = request[..request.len() - 4].split("\r\n");
    let parts = lines
        .next()
        .unwrap_or_default()
        .split(' ')
        .collect::<Vec<_>>();
    if parts.len() != 3 || parts[0] != "GET" || parts[2] != "HTTP/1.1" {
        return Err(failure("invalid callback request line"));
    }
    if parts[1]
        .bytes()
        .any(|byte| byte <= b' ' || !byte.is_ascii())
    {
        return Err(failure("invalid callback target encoding"));
    }
    let target = parts[1].as_bytes();
    for (index, byte) in target.iter().enumerate() {
        if *byte == b'%'
            && (target
                .get(index + 1)
                .is_none_or(|byte| !byte.is_ascii_hexdigit())
                || target
                    .get(index + 2)
                    .is_none_or(|byte| !byte.is_ascii_hexdigit()))
        {
            return Err(failure("invalid callback percent encoding"));
        }
    }
    let allowed_localhost = format!("localhost:{port}");
    let allowed_ipv4 = format!("127.0.0.1:{port}");
    let mut host_seen = false;
    for line in lines {
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| failure("invalid callback header"))?;
        if name.is_empty()
            || name
                .bytes()
                .any(|byte| !byte.is_ascii_alphanumeric() && byte != b'-')
        {
            return Err(failure("invalid callback header name"));
        }
        if name.eq_ignore_ascii_case("host") {
            let trimmed = value.trim();
            if host_seen || (trimmed != allowed_localhost && trimmed != allowed_ipv4) {
                return Err(failure("callback host mismatch"));
            }
            host_seen = true;
        }
        if name.eq_ignore_ascii_case("transfer-encoding")
            || (name.eq_ignore_ascii_case("content-length") && value.trim() != "0")
        {
            return Err(failure("callback body is not permitted"));
        }
    }
    if !host_seen || !parts[1].starts_with(&format!("{CALLBACK_PATH}?")) || parts[1].contains('#') {
        return Err(failure("invalid callback target"));
    }
    let url = redirect
        .join(parts[1])
        .map_err(|_| failure("invalid callback query"))?;
    if url.path() != CALLBACK_PATH {
        return Err(failure("callback path mismatch"));
    }
    let mut state = None;
    let mut code = None;
    let mut denied = None;
    for (name, value) in url.query_pairs() {
        let slot = match name.as_ref() {
            "state" => &mut state,
            "code" => &mut code,
            "error" => &mut denied,
            _ => continue,
        };
        if slot.is_some() || value.is_empty() || value.chars().any(char::is_control) {
            return Err(failure("duplicate or empty callback parameter"));
        }
        *slot = Some(Zeroizing::new(value.into_owned()));
    }
    let state = state.ok_or_else(|| failure("callback state missing"))?;
    if !bool::from(state.as_bytes().ct_eq(expected_state.as_bytes())) {
        return Err(failure("callback state mismatch"));
    }
    match (code, denied) {
        (Some(code), None) => Ok(code),
        (None, Some(_)) => Err(failure("authorization denied")),
        _ => Err(failure("callback must contain one authorization outcome")),
    }
}

async fn oauth_login_with_deadline<F, Fut>(
    deadline: Duration,
    oauth: F,
) -> std::result::Result<(), OAuthLoginRunError>
where
    F: FnOnce(tokio::time::Instant) -> Fut,
    Fut: std::future::Future<Output = std::result::Result<(), OAuthLoginRunError>>,
{
    let deadline = tokio::time::Instant::now() + deadline;
    match tokio::time::timeout_at(deadline, oauth(deadline)).await {
        Ok(result) => result,
        Err(_) => Err(OAuthLoginRunError::Cancelled),
    }
}

/// Complete native Claude PKCE S256 OAuth into `home`, writing
/// `<home>/.relay-oauth.json` (`0600`) and merging `<home>/.claude.json` (`0600`).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) async fn run_managed_oauth_login_with_handoff(
    home: &Path,
    cancel: tokio::sync::watch::Receiver<bool>,
    handoff: Option<LoginUrlHandoff>,
) -> std::result::Result<(), OAuthLoginRunError> {
    let endpoints = ClaudeOAuthEndpoints::production();
    run_managed_oauth_login_with_endpoints(home, cancel, handoff, &endpoints, LOGIN_DEADLINE).await
}

/// Hermetic in-crate seam for the full PKCE authorize -> callback -> token
/// exchange -> profile fetch -> `.relay-oauth.json` + `.claude.json` write flow.
pub(crate) async fn run_managed_oauth_login_with_endpoints(
    home: &Path,
    cancel: tokio::sync::watch::Receiver<bool>,
    handoff: Option<LoginUrlHandoff>,
    endpoints: &ClaudeOAuthEndpoints,
    deadline: Duration,
) -> std::result::Result<(), OAuthLoginRunError> {
    oauth_login_with_deadline(deadline, |deadline_instant| {
        run_managed_oauth_login_unbounded(home, cancel, handoff, endpoints, deadline_instant)
    })
    .await
}

/// Integration-test seam that publishes the generated PKCE authorize URL over a
/// oneshot channel without exposing crate-internal handoff types.
#[doc(hidden)]
pub async fn run_managed_oauth_login_with_url_channel(
    home: &Path,
    cancel: tokio::sync::watch::Receiver<bool>,
    url_tx: tokio::sync::oneshot::Sender<String>,
    endpoints: &ClaudeOAuthEndpoints,
    deadline: Duration,
) -> Result<()> {
    let tx = std::sync::Mutex::new(Some(url_tx));
    let handoff = LoginUrlHandoff::new(move |authorization| {
        if let Some(auth) = authorization {
            if let Ok(mut slot) = tx.lock() {
                if let Some(sender) = slot.take() {
                    let _ = sender.send(auth.public.authorization_url);
                }
            }
        }
        true
    });
    match run_managed_oauth_login_with_endpoints(home, cancel, Some(handoff), endpoints, deadline)
        .await
    {
        Ok(()) => Ok(()),
        Err(OAuthLoginRunError::Cancelled) => Err(failure("login cancelled")),
        Err(OAuthLoginRunError::Failed(error)) => Err(error),
    }
}

async fn run_managed_oauth_login_unbounded(
    home: &Path,
    mut cancel: tokio::sync::watch::Receiver<bool>,
    handoff: Option<LoginUrlHandoff>,
    endpoints: &ClaudeOAuthEndpoints,
    deadline: tokio::time::Instant,
) -> std::result::Result<(), OAuthLoginRunError> {
    ensure_managed_home(home).map_err(OAuthLoginRunError::Failed)?;
    ensure_optional_regular_file(&home.join(RELAY_OAUTH_FILE))
        .map_err(OAuthLoginRunError::Failed)?;
    ensure_optional_regular_file(&home.join(IDENTITY_FILE)).map_err(OAuthLoginRunError::Failed)?;

    let session = BrowserSession::bind()
        .await
        .map_err(OAuthLoginRunError::Failed)?;
    let code = receive_authorization_code(
        &session,
        &endpoints.authorize_url,
        handoff.as_ref(),
        deadline,
        &mut cancel,
        |url| open_browser(url).map(|(browser, _reaper)| browser),
    )
    .await?;

    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
    if remaining.is_zero() || *cancel.borrow() {
        return Err(OAuthLoginRunError::Cancelled);
    }

    let token_client = http_client(
        remaining.min(Duration::from_secs(30)),
        is_loopback_url(&endpoints.token_url),
    )
    .map_err(OAuthLoginRunError::Failed)?;
    let mut grant = exchange_authorization_code(
        &token_client,
        &endpoints.token_url,
        &code,
        &session.state,
        &session.redirect,
        &session.verifier,
    )
    .await
    .map_err(OAuthLoginRunError::Failed)?;

    let profile_timeout = deadline
        .saturating_duration_since(tokio::time::Instant::now())
        .min(PROFILE_TIMEOUT);
    let profile = if !profile_timeout.is_zero() {
        match http_client(profile_timeout, is_loopback_url(&endpoints.profile_url)) {
            Ok(profile_client) => {
                fetch_profile(&profile_client, &endpoints.profile_url, &grant.access_token)
                    .await
                    .unwrap_or_default()
            }
            Err(_) => ClaudeOAuthProfile::default(),
        }
    } else {
        ClaudeOAuthProfile::default()
    };

    if grant.organization_uuid.is_none() {
        grant.organization_uuid = profile.organization_uuid.clone();
    }

    write_claude_oauth_documents(home, &grant, &profile).map_err(OAuthLoginRunError::Failed)?;
    Ok(())
}

async fn receive_authorization_code<F>(
    session: &BrowserSession,
    authorize_endpoint: &str,
    handoff: Option<&LoginUrlHandoff>,
    deadline: tokio::time::Instant,
    cancel: &mut tokio::sync::watch::Receiver<bool>,
    open: F,
) -> std::result::Result<Zeroizing<String>, OAuthLoginRunError>
where
    F: FnOnce(&str) -> Result<BrowserExit>,
{
    if *cancel.borrow() || tokio::time::Instant::now() >= deadline {
        return Err(OAuthLoginRunError::Cancelled);
    }
    let url = session
        .authorization_url(authorize_endpoint)
        .map_err(OAuthLoginRunError::Failed)?;
    let browser = if let Some(handoff) = handoff {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        let expires_at_unix_ms = SystemTime::now()
            .checked_add(remaining)
            .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
            .and_then(|time| u64::try_from(time.as_millis()).ok());
        if !handoff.publish(ActiveLoginAuthorization {
            public: LoginAuthorization {
                authorization_url: url.to_string(),
                user_code: None,
                expires_at_unix_ms,
            },
            valid_until: deadline.into_std(),
        }) {
            return Err(OAuthLoginRunError::Cancelled);
        }
        None
    } else {
        Some(open(url.as_str()).map_err(OAuthLoginRunError::Failed)?)
    };
    let result = select_code_or_cancel(session, browser, cancel).await;
    if let Some(handoff) = handoff {
        handoff.invalidate();
    }
    result
}

async fn select_code_or_cancel(
    session: &BrowserSession,
    browser: Option<BrowserExit>,
    cancel: &mut tokio::sync::watch::Receiver<bool>,
) -> std::result::Result<Zeroizing<String>, OAuthLoginRunError> {
    if *cancel.borrow() {
        return Err(OAuthLoginRunError::Cancelled);
    }
    let flow = async {
        match browser {
            Some(browser) => code_with_browser(session, browser).await,
            None => session.callback().await,
        }
    };
    tokio::pin!(flow);
    loop {
        tokio::select! {
            biased;
            changed = cancel.changed() => {
                match changed {
                    Err(_) => return Err(OAuthLoginRunError::Cancelled),
                    Ok(()) if *cancel.borrow() => return Err(OAuthLoginRunError::Cancelled),
                    Ok(()) => continue,
                }
            }
            result = &mut flow => {
                return result.map_err(OAuthLoginRunError::Failed);
            }
        }
    }
}

type BrowserExit = tokio::sync::oneshot::Receiver<io::Result<ExitStatus>>;

fn open_browser(url: &str) -> Result<(BrowserExit, std::thread::JoinHandle<()>)> {
    #[cfg(target_os = "windows")]
    let mut command = {
        let mut command = Command::new("rundll32.exe");
        command.arg("url.dll,FileProtocolHandler");
        command
    };
    #[cfg(target_os = "macos")]
    let mut command = Command::new("open");
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    let mut command = Command::new("xdg-open");
    command.arg(url);
    handoff_browser(command)
}

fn handoff_browser(mut command: Command) -> Result<(BrowserExit, std::thread::JoinHandle<()>)> {
    let (child_tx, child_rx) = std::sync::mpsc::channel::<Child>();
    let (exit_tx, exit_rx) = tokio::sync::oneshot::channel();
    let reaper = std::thread::Builder::new()
        .name("claude-oauth-browser-reaper".into())
        .spawn(move || {
            if let Ok(mut child) = child_rx.recv() {
                let _ = exit_tx.send(child.wait());
            }
        })
        .map_err(|_| failure("system browser reaper unavailable"))?;
    let child = match command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(child) => child,
        Err(_) => {
            drop(child_tx);
            let _ = reaper.join();
            return Err(failure("system browser could not be opened"));
        }
    };
    child_tx
        .send(child)
        .map_err(|_| failure("system browser handoff failed"))?;
    Ok((exit_rx, reaper))
}

async fn code_with_browser(
    session: &BrowserSession,
    mut browser: BrowserExit,
) -> Result<Zeroizing<String>> {
    let callback = session.callback();
    tokio::pin!(callback);
    tokio::select! {
        result = &mut callback => result,
        exit = &mut browser => {
            match exit {
                Ok(Ok(status)) if status.success() => callback.await,
                _ => Err(failure("system browser refused the authorization URL")),
            }
        }
    }
}

pub(crate) fn is_loopback_url(raw: &str) -> bool {
    let Ok(url) = Url::parse(raw) else {
        return false;
    };
    matches!(url.scheme(), "http" | "https")
        && matches!(url.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"))
        && url.port().is_some_and(|port| port != 0)
        && url.username().is_empty()
        && url.password().is_none()
}

fn http_client(timeout: Duration, disable_proxy: bool) -> Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .timeout(timeout);
    if disable_proxy || cfg!(test) {
        builder = builder.no_proxy();
    }
    builder
        .build()
        .map_err(|_| failure("OAuth HTTP client unavailable"))
}

async fn response_bytes(mut response: reqwest::Response) -> Result<Zeroizing<Vec<u8>>> {
    if !response.status().is_success() {
        return Err(failure("OAuth endpoint refused the request"));
    }
    let mut bytes = Zeroizing::new(Vec::new());
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| failure("OAuth response read failed"))?
    {
        if bytes.len().saturating_add(chunk.len()) > MAX_OAUTH_RESPONSE_BYTES {
            return Err(failure("OAuth response exceeds its admission bound"));
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

fn is_valid_oauth_token(token: &str) -> bool {
    !token.is_empty()
        && token.trim().len() == token.len()
        && token
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && !byte.is_ascii_control())
}

fn sanitize_profile_field(raw: Option<&str>) -> Option<String> {
    let value = raw?.trim();
    if value.is_empty()
        || value.len() > MAX_PROFILE_FIELD_BYTES
        || value.chars().any(char::is_control)
    {
        return None;
    }
    Some(value.to_owned())
}

fn now_unix_millis() -> Result<u64> {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| failure("system clock is invalid"))?;
    u64::try_from(elapsed.as_millis()).map_err(|_| failure("system clock is out of range"))
}

fn compute_expires_at_ms(now_ms: u64, expires_in_secs: i64) -> Result<u64> {
    if expires_in_secs <= 0 {
        return Err(failure("invalid token lifetime"));
    }
    let secs = u64::try_from(expires_in_secs).map_err(|_| failure("invalid token lifetime"))?;
    secs.checked_mul(1000)
        .and_then(|millis| now_ms.checked_add(millis))
        .ok_or_else(|| failure("token expiry is out of range"))
}

fn validate_grant_response(
    grant: &TokenGrantResponse,
    fallback_refresh_token: Option<&str>,
    organization_uuid: Option<String>,
) -> Result<ClaudeOAuthGrant> {
    if !is_valid_oauth_token(&grant.access_token) {
        return Err(failure("incomplete or invalid OAuth access token"));
    }
    if let Some(ref token_type) = grant.token_type {
        if !token_type.eq_ignore_ascii_case("Bearer") {
            return Err(failure("unsupported OAuth token type"));
        }
    }
    let refresh_token = match grant.refresh_token.as_deref() {
        Some(raw) => {
            if !is_valid_oauth_token(raw) {
                return Err(failure("invalid OAuth refresh token"));
            }
            Some(raw.to_owned())
        }
        None => match fallback_refresh_token {
            Some(existing) if is_valid_oauth_token(existing) => Some(existing.to_owned()),
            _ => None,
        },
    };
    let expires_at = compute_expires_at_ms(now_unix_millis()?, grant.expires_in)?;
    Ok(ClaudeOAuthGrant {
        access_token: grant.access_token.clone(),
        refresh_token,
        expires_at,
        organization_uuid,
    })
}

async fn exchange_authorization_code(
    client: &reqwest::Client,
    endpoint: &str,
    code: &str,
    state: &str,
    redirect: &Url,
    verifier: &str,
) -> Result<ClaudeOAuthGrant> {
    let request = AuthorizationCodeRequest {
        grant_type: "authorization_code",
        code,
        state,
        client_id: CLIENT_ID,
        redirect_uri: redirect.as_str(),
        code_verifier: verifier,
    };
    let mut payload = Zeroizing::new(
        serde_json::to_vec(&request).map_err(|_| failure("token request could not be encoded"))?,
    );
    let response = client
        .post(endpoint)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header(reqwest::header::ACCEPT, "application/json")
        .body(std::mem::take(&mut *payload))
        .send()
        .await
        .map_err(|_| failure("token exchange failed; request was not retried"))?;
    let bytes = response_bytes(response).await?;
    let grant: TokenGrantResponse =
        serde_json::from_slice(&bytes).map_err(|_| failure("invalid token response"))?;
    validate_grant_response(&grant, None, None)
}

async fn fetch_profile(
    client: &reqwest::Client,
    endpoint: &str,
    access_token: &str,
) -> Result<ClaudeOAuthProfile> {
    let authorization = Zeroizing::new(format!("Bearer {access_token}"));
    let mut auth_header = reqwest::header::HeaderValue::from_str(authorization.as_str())
        .map_err(|_| failure("invalid OAuth authorization header"))?;
    auth_header.set_sensitive(true);
    let response = client
        .get(endpoint)
        .header(reqwest::header::AUTHORIZATION, auth_header)
        .header(reqwest::header::ACCEPT, "application/json")
        .header("anthropic-beta", ANTHROPIC_OAUTH_BETA)
        .send()
        .await
        .map_err(|_| failure("account profile unavailable"))?;
    let bytes = response_bytes(response).await?;
    let root: Value =
        serde_json::from_slice(&bytes).map_err(|_| failure("invalid account profile response"))?;
    let Some(object) = root.as_object() else {
        return Err(failure("invalid account profile response"));
    };
    let account = object.get("account").and_then(Value::as_object);
    let organization = object.get("organization").and_then(Value::as_object);

    let account_uuid = sanitize_profile_field(
        account
            .and_then(|map| map.get("uuid"))
            .and_then(Value::as_str)
            .or_else(|| object.get("accountUuid").and_then(Value::as_str))
            .or_else(|| object.get("account_uuid").and_then(Value::as_str)),
    );
    let email_address = sanitize_profile_field(
        account
            .and_then(|map| map.get("email"))
            .and_then(Value::as_str)
            .or_else(|| object.get("emailAddress").and_then(Value::as_str))
            .or_else(|| object.get("email").and_then(Value::as_str)),
    );
    let organization_uuid = sanitize_profile_field(
        organization
            .and_then(|map| map.get("uuid"))
            .and_then(Value::as_str)
            .or_else(|| object.get("organizationUuid").and_then(Value::as_str))
            .or_else(|| object.get("organization_uuid").and_then(Value::as_str)),
    );
    let billing_type = sanitize_profile_field(
        organization
            .and_then(|map| map.get("billing_type"))
            .and_then(Value::as_str)
            .or_else(|| object.get("billingType").and_then(Value::as_str))
            .or_else(|| object.get("billing_type").and_then(Value::as_str)),
    );
    Ok(ClaudeOAuthProfile {
        account_uuid,
        email_address,
        organization_uuid,
        billing_type,
    })
}

fn ensure_managed_home(home: &Path) -> Result<()> {
    if !home.is_absolute() {
        return Err(failure("managed home must be absolute"));
    }
    match fs::symlink_metadata(home) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
            Err(failure("managed home is not a regular directory"))
        }
        Ok(_) => Ok(()),
        Err(error) if error.kind() == ErrorKind::NotFound => {
            fsx::create_dir_all_private(home)?;
            Ok(())
        }
        Err(_) => Err(failure("managed home cannot be inspected")),
    }
}

fn ensure_optional_regular_file(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
            Err(failure("managed OAuth document is not a regular file"))
        }
        Ok(_) => Ok(()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(_) => Err(failure("managed OAuth document cannot be inspected")),
    }
}

fn read_optional_regular_bounded(
    path: &Path,
    max_bytes: usize,
) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(failure("managed OAuth document cannot be inspected")),
    };
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > max_bytes as u64 {
        return Err(failure(
            "managed OAuth document is not a bounded regular file",
        ));
    }
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
    }
    let file = options
        .open(path)
        .map_err(|_| failure("managed OAuth document cannot be opened"))?;
    if !file
        .metadata()
        .map_err(|_| failure("managed OAuth document cannot be inspected"))?
        .is_file()
    {
        return Err(failure("managed OAuth document is not a regular file"));
    }
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(max_bytes as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| failure("managed OAuth document cannot be read"))?;
    if bytes.len() > max_bytes {
        return Err(failure("managed OAuth document exceeds its size bound"));
    }
    Ok(Some(bytes))
}

fn stable_fallback_account_uuid(home: &Path) -> String {
    let name = home
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .filter(|value| !value.is_empty())
        .unwrap_or("managed");
    let mut hasher = Sha256::new();
    hasher.update(b"cam-claude-oauth-account-uuid-v1\0");
    hasher.update(name.as_bytes());
    let digest = hasher.finalize();
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-4{:01x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        digest[0],
        digest[1],
        digest[2],
        digest[3],
        digest[4],
        digest[5],
        digest[6] & 0x0f,
        digest[7],
        (digest[8] & 0x3f) | 0x80,
        digest[9],
        digest[10],
        digest[11],
        digest[12],
        digest[13],
        digest[14],
        digest[15],
    )
}

fn build_relay_oauth_bytes(grant: &ClaudeOAuthGrant) -> Result<Zeroizing<Vec<u8>>> {
    #[derive(Serialize)]
    struct RelayOAuthEnvelope<'a> {
        #[serde(rename = "claudeAiOauth")]
        claude_ai_oauth: RelayOAuthPayload<'a>,
        #[serde(rename = "organizationUuid", skip_serializing_if = "Option::is_none")]
        organization_uuid: Option<&'a str>,
    }

    #[derive(Serialize)]
    struct RelayOAuthPayload<'a> {
        #[serde(rename = "accessToken")]
        access_token: &'a str,
        #[serde(rename = "refreshToken", skip_serializing_if = "Option::is_none")]
        refresh_token: Option<&'a str>,
        #[serde(rename = "expiresAt")]
        expires_at: u64,
    }

    let envelope = RelayOAuthEnvelope {
        claude_ai_oauth: RelayOAuthPayload {
            access_token: grant.access_token.as_str(),
            refresh_token: grant.refresh_token.as_deref(),
            expires_at: grant.expires_at,
        },
        organization_uuid: grant.organization_uuid.as_deref(),
    };
    let mut bytes = Zeroizing::new(
        serde_json::to_vec_pretty(&envelope)
            .map_err(|_| failure("OAuth credentials could not be encoded"))?,
    );
    bytes.push(b'\n');
    Ok(bytes)
}

fn merge_claude_identity_bytes(
    home: &Path,
    previous: Option<&[u8]>,
    profile: &ClaudeOAuthProfile,
) -> Result<Zeroizing<Vec<u8>>> {
    let mut root: Map<String, Value> = match previous {
        Some(bytes) => serde_json::from_slice(bytes)
            .map_err(|_| failure("managed .claude.json must be a JSON object"))?,
        None => Map::new(),
    };
    let mut oauth_account = match root.get("oauthAccount") {
        Some(Value::Object(existing)) => existing.clone(),
        Some(Value::Null) | None => Map::new(),
        Some(_) => {
            return Err(failure(
                "managed .claude.json oauthAccount must be an object",
            ))
        }
    };
    let account_uuid = profile
        .account_uuid
        .clone()
        .or_else(|| {
            oauth_account
                .get("accountUuid")
                .and_then(Value::as_str)
                .and_then(|value| sanitize_profile_field(Some(value)))
        })
        .unwrap_or_else(|| stable_fallback_account_uuid(home));
    oauth_account.insert("accountUuid".to_owned(), Value::String(account_uuid));
    if let Some(ref email) = profile.email_address {
        oauth_account.insert("emailAddress".to_owned(), Value::String(email.clone()));
    }
    if let Some(ref org_uuid) = profile.organization_uuid {
        oauth_account.insert(
            "organizationUuid".to_owned(),
            Value::String(org_uuid.clone()),
        );
    }
    if let Some(ref billing_type) = profile.billing_type {
        oauth_account.insert(
            "billingType".to_owned(),
            Value::String(billing_type.clone()),
        );
    }
    root.insert("oauthAccount".to_owned(), Value::Object(oauth_account));
    let mut bytes = Zeroizing::new(
        serde_json::to_vec_pretty(&Value::Object(root))
            .map_err(|_| failure("managed .claude.json could not be encoded"))?,
    );
    bytes.push(b'\n');
    Ok(bytes)
}

fn write_claude_oauth_documents(
    home: &Path,
    grant: &ClaudeOAuthGrant,
    profile: &ClaudeOAuthProfile,
) -> Result<()> {
    ensure_managed_home(home)?;
    let identity_path = home.join(IDENTITY_FILE);
    let relay_path = home.join(RELAY_OAUTH_FILE);
    ensure_optional_regular_file(&identity_path)?;
    ensure_optional_regular_file(&relay_path)?;

    let previous_identity = read_optional_regular_bounded(&identity_path, MAX_IDENTITY_BYTES)?;
    let identity_bytes = merge_claude_identity_bytes(
        home,
        previous_identity.as_deref().map(Vec::as_slice),
        profile,
    )?;
    let relay_bytes = build_relay_oauth_bytes(grant)?;

    fsx::write_atomic(&identity_path, &identity_bytes)
        .map_err(|_| failure("managed .claude.json write failed"))?;
    fsx::write_atomic(&relay_path, &relay_bytes)
        .map_err(|_| failure("managed .relay-oauth.json write failed"))?;
    Ok(())
}

pub(crate) fn persist_relay_oauth_grant(home: &Path, grant: &ClaudeOAuthGrant) -> Result<()> {
    ensure_managed_home(home)?;
    let relay_path = home.join(RELAY_OAUTH_FILE);
    ensure_optional_regular_file(&relay_path)?;
    let relay_bytes = build_relay_oauth_bytes(grant)?;
    fsx::write_atomic(&relay_path, &relay_bytes)
        .map_err(|_| failure("managed .relay-oauth.json write failed"))?;
    Ok(())
}

/// Extract refresh metadata from an already-opened bounded private credential file.
pub(crate) fn read_refresh_candidate_from_file(file: &mut File) -> Option<RefreshCandidate> {
    file.seek(SeekFrom::Start(0)).ok()?;
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(MAX_CREDENTIAL_FILE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() > MAX_CREDENTIAL_FILE_BYTES {
        return None;
    }
    parse_refresh_candidate(&bytes)
}

/// Extract refresh metadata from a regular non-symlink credential file on disk.
pub(crate) fn read_refresh_candidate_from_path(path: &Path) -> Option<RefreshCandidate> {
    let bytes = read_optional_regular_bounded(path, MAX_CREDENTIAL_FILE_BYTES)
        .ok()
        .flatten()?;
    parse_refresh_candidate(&bytes)
}

fn parse_refresh_candidate(bytes: &[u8]) -> Option<RefreshCandidate> {
    #[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
    struct RawDoc {
        #[serde(rename = "claudeAiOauth")]
        oauth: Option<RawOAuth>,
        #[serde(rename = "organizationUuid", default)]
        organization_uuid: Option<String>,
    }
    #[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
    struct RawOAuth {
        #[serde(rename = "refreshToken", default)]
        refresh_token: Option<String>,
        #[serde(rename = "expiresAt", default)]
        expires_at: Option<u64>,
    }
    let parsed: RawDoc = serde_json::from_slice(bytes).ok()?;
    let oauth = parsed.oauth.as_ref()?;
    let refresh_token = oauth.refresh_token.as_deref()?;
    if !is_valid_oauth_token(refresh_token) {
        return None;
    }
    Some(RefreshCandidate {
        refresh_token: refresh_token.to_owned(),
        expires_at: oauth.expires_at,
        organization_uuid: sanitize_profile_field(parsed.organization_uuid.as_deref()),
    })
}

async fn refresh_oauth_token(
    endpoint: &str,
    refresh_token: &str,
    organization_uuid: Option<String>,
    timeout: Duration,
) -> Result<ClaudeOAuthGrant> {
    if !is_valid_oauth_token(refresh_token) {
        return Err(failure("invalid OAuth refresh token"));
    }
    let timeout = timeout.min(REFRESH_TIMEOUT);
    if timeout.is_zero() {
        return Err(failure("OAuth refresh deadline expired"));
    }
    let client = http_client(timeout, is_loopback_url(endpoint))?;
    let request = RefreshTokenRequest {
        grant_type: "refresh_token",
        refresh_token,
        client_id: CLIENT_ID,
    };
    let mut payload = Zeroizing::new(
        serde_json::to_vec(&request)
            .map_err(|_| failure("OAuth refresh request could not be encoded"))?,
    );
    let response = client
        .post(endpoint)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header(reqwest::header::ACCEPT, "application/json")
        .body(std::mem::take(&mut *payload))
        .send()
        .await
        .map_err(|_| failure("OAuth token refresh failed; request was not retried"))?;
    let bytes = response_bytes(response).await?;
    let grant: TokenGrantResponse =
        serde_json::from_slice(&bytes).map_err(|_| failure("invalid OAuth refresh response"))?;
    validate_grant_response(&grant, Some(refresh_token), organization_uuid)
}

/// Refresh an expired Claude OAuth token on a dedicated bounded runtime thread
/// and atomically persist the refreshed grant to `<home>/.relay-oauth.json` (`0600`).
pub(crate) fn refresh_oauth_token_and_persist_blocking(
    home: &Path,
    refresh_token: &str,
    organization_uuid: Option<&str>,
    token_url_override: Option<&str>,
    timeout: Duration,
) -> Result<Zeroizing<String>> {
    let endpoint = match token_url_override {
        Some(url) => {
            if !is_loopback_url(url) {
                return Err(failure("OAuth token URL override must be loopback"));
            }
            url.to_owned()
        }
        None => {
            if cfg!(test) {
                return Err(failure(
                    "refusing to contact remote OAuth token endpoint in unit tests",
                ));
            }
            TOKEN_URL.to_owned()
        }
    };
    let timeout = timeout.min(REFRESH_TIMEOUT);
    if timeout.is_zero() {
        return Err(failure("OAuth refresh deadline expired"));
    }
    let refresh_owned = Zeroizing::new(refresh_token.to_owned());
    let org_owned = sanitize_profile_field(organization_uuid);
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name("claude-oauth-refresh".into())
        .spawn(move || {
            let outcome = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|_| failure("OAuth refresh runtime unavailable"))
                .and_then(|runtime| {
                    runtime.block_on(async move {
                        tokio::time::timeout(
                            timeout,
                            refresh_oauth_token(&endpoint, &refresh_owned, org_owned, timeout),
                        )
                        .await
                        .map_err(|_| failure("OAuth token refresh timed out"))?
                    })
                });
            let _ = tx.send(outcome);
        })
        .map_err(|_| failure("OAuth refresh worker unavailable"))?;
    let grant = rx
        .recv_timeout(timeout + Duration::from_millis(500))
        .map_err(|_| failure("OAuth token refresh timed out"))??;
    persist_relay_oauth_grant(home, &grant)?;
    Ok(Zeroizing::new(grant.access_token.clone()))
}

/// Attempt to refresh an expired file-backed Claude OAuth credential inside
/// `config_dir` (checking `.relay-oauth.json` first, then `.credentials.json`).
/// Returns `Ok(None)` when no refreshable expired grant is present.
pub(crate) fn try_refresh_expired_relay_oauth_blocking(
    config_dir: &Path,
    token_url_override: Option<&str>,
    timeout: Duration,
) -> Result<Option<Zeroizing<String>>> {
    let now_ms = now_unix_millis()?;
    let mut candidate = None;
    for filename in [RELAY_OAUTH_FILE, ".credentials.json"] {
        let path = config_dir.join(filename);
        if let Some(found) = read_refresh_candidate_from_path(&path) {
            if found
                .expires_at
                .is_some_and(|expires| expires <= now_ms.saturating_add(REFRESH_SKEW_MILLIS))
            {
                candidate = Some(found);
                break;
            }
        }
    }
    let Some(candidate) = candidate else {
        return Ok(None);
    };
    let access_token = refresh_oauth_token_and_persist_blocking(
        config_dir,
        &candidate.refresh_token,
        candidate.organization_uuid.as_deref(),
        token_url_override,
        timeout,
    )?;
    Ok(Some(access_token))
}

fn failure(reason: &'static str) -> Error {
    Error::ConfigWrite {
        provider: "claude-code".to_owned(),
        reason: reason.to_owned(),
    }
}
