//! Shared explicit login lifecycle for managed accounts (MARS integration §5).
//!
//! Gemini, Codex, Claude, Grok, Cursor, Antigravity, Vibe, Fireworks Nexus, and GitHub Copilot
//! OAuth share the handle / idempotency / cancel path. Legacy synchronous
//! `add_managed_account` remains unchanged.

use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use tokio::runtime::Handle;
use tokio::task::JoinHandle;

use crate::account_authority::PendingLoginLease;
use crate::error::{Error, Result};
use crate::model::{AuthKind, StoredAccountMaterial, StoredAccountMetadata};
use crate::providers::{
    antigravity_cli::AntigravityCliAdapter, claude_code::ClaudeCodeAdapter,
    codex_cli::CodexCliAdapter, complete_managed_login_account, cursor::CursorAdapter,
    fireworks_nexus::FireworksNexusAdapter, gemini_cli::GeminiCliAdapter,
    github_copilot::GithubCopilotAdapter, grok_cli::GrokCliAdapter, vibe_cli::VibeCliAdapter,
    OAuthLoginRunError, PendingOAuthHomePlan, PreparedPendingOAuthHome, ProviderAdapter,
    StoredAccountRegistry, LOGIN_DEADLINE,
};

/// Adapter seams used by [`LoginService::start`]: identity, pending-home
/// prepare, task clone, finish, and the existing OAuth run helper.
pub(crate) trait PendingOAuthLogin: ProviderAdapter + Send + Sync + 'static {
    fn prepare_pending_oauth_home(
        &self,
        account: &StoredAccountMetadata,
    ) -> Result<PreparedPendingOAuthHome>;
    fn prepare_reauth_oauth_home(
        &self,
        account: &StoredAccountMetadata,
    ) -> Result<PreparedPendingOAuthHome>;
    fn clone_for_login_task(&self) -> Self
    where
        Self: Sized;
    fn finish_pending_oauth_login(
        &self,
        home: &Path,
        account: &StoredAccountMetadata,
    ) -> Result<()>;
    fn run_pending_oauth_login(
        &self,
        home: &Path,
        account: &StoredAccountMetadata,
        plan: PendingOAuthHomePlan,
        cancel: tokio::sync::watch::Receiver<bool>,
        handoff: Option<LoginUrlHandoff>,
    ) -> impl std::future::Future<Output = std::result::Result<(), OAuthLoginRunError>> + Send;
    fn run_pending_oauth_login_with_device_auth(
        &self,
        home: &Path,
        account: &StoredAccountMetadata,
        plan: PendingOAuthHomePlan,
        cancel: tokio::sync::watch::Receiver<bool>,
        handoff: Option<LoginUrlHandoff>,
        device_auth: bool,
    ) -> impl std::future::Future<Output = std::result::Result<(), OAuthLoginRunError>> + Send {
        async move {
            if device_auth {
                return Err(OAuthLoginRunError::Failed(Error::NotImplemented(
                    "device auth login",
                )));
            }
            self.run_pending_oauth_login(home, account, plan, cancel, handoff)
                .await
        }
    }
    fn has_oauth_material(&self, home: &Path, account: &StoredAccountMetadata) -> bool {
        oauth_material_present(&account.provider_id, home)
    }
}

impl PendingOAuthLogin for GeminiCliAdapter {
    fn prepare_pending_oauth_home(
        &self,
        account: &StoredAccountMetadata,
    ) -> Result<PreparedPendingOAuthHome> {
        GeminiCliAdapter::prepare_pending_oauth_home(self, account)
    }

    fn prepare_reauth_oauth_home(
        &self,
        account: &StoredAccountMetadata,
    ) -> Result<PreparedPendingOAuthHome> {
        GeminiCliAdapter::prepare_reauth_oauth_home(self, account)
    }

    fn clone_for_login_task(&self) -> Self {
        GeminiCliAdapter::clone_for_login_task(self)
    }

    fn finish_pending_oauth_login(
        &self,
        home: &Path,
        _account: &StoredAccountMetadata,
    ) -> Result<()> {
        GeminiCliAdapter::finish_pending_oauth_login(self, home)
    }

    async fn run_pending_oauth_login(
        &self,
        home: &Path,
        _account: &StoredAccountMetadata,
        plan: PendingOAuthHomePlan,
        cancel: tokio::sync::watch::Receiver<bool>,
        handoff: Option<LoginUrlHandoff>,
    ) -> std::result::Result<(), OAuthLoginRunError> {
        match handoff {
            Some(handoff) => {
                self.run_pending_oauth_login_with_handoff(home, plan, cancel, handoff)
                    .await
            }
            None => GeminiCliAdapter::run_pending_oauth_login(self, home, plan, cancel).await,
        }
    }
}

impl PendingOAuthLogin for CodexCliAdapter {
    fn prepare_pending_oauth_home(
        &self,
        account: &StoredAccountMetadata,
    ) -> Result<PreparedPendingOAuthHome> {
        CodexCliAdapter::prepare_pending_oauth_home(self, account)
    }

    fn prepare_reauth_oauth_home(
        &self,
        account: &StoredAccountMetadata,
    ) -> Result<PreparedPendingOAuthHome> {
        CodexCliAdapter::prepare_reauth_oauth_home(self, account)
    }

    fn clone_for_login_task(&self) -> Self {
        CodexCliAdapter::clone_for_login_task(self)
    }

    fn finish_pending_oauth_login(
        &self,
        home: &Path,
        _account: &StoredAccountMetadata,
    ) -> Result<()> {
        CodexCliAdapter::finish_pending_oauth_login(self, home)
    }

    fn run_pending_oauth_login(
        &self,
        home: &Path,
        _account: &StoredAccountMetadata,
        plan: PendingOAuthHomePlan,
        cancel: tokio::sync::watch::Receiver<bool>,
        handoff: Option<LoginUrlHandoff>,
    ) -> impl std::future::Future<Output = std::result::Result<(), OAuthLoginRunError>> + Send {
        CodexCliAdapter::run_pending_oauth_login(self, home, plan, cancel, handoff)
    }

    fn run_pending_oauth_login_with_device_auth(
        &self,
        home: &Path,
        _account: &StoredAccountMetadata,
        plan: PendingOAuthHomePlan,
        cancel: tokio::sync::watch::Receiver<bool>,
        handoff: Option<LoginUrlHandoff>,
        device_auth: bool,
    ) -> impl std::future::Future<Output = std::result::Result<(), OAuthLoginRunError>> + Send {
        CodexCliAdapter::run_pending_oauth_login_with_device_auth(
            self,
            home,
            plan,
            cancel,
            handoff,
            device_auth,
        )
    }
}

impl PendingOAuthLogin for ClaudeCodeAdapter {
    fn prepare_pending_oauth_home(
        &self,
        account: &StoredAccountMetadata,
    ) -> Result<PreparedPendingOAuthHome> {
        ClaudeCodeAdapter::prepare_pending_oauth_home(self, account)
    }

    fn prepare_reauth_oauth_home(
        &self,
        account: &StoredAccountMetadata,
    ) -> Result<PreparedPendingOAuthHome> {
        ClaudeCodeAdapter::prepare_reauth_oauth_home(self, account)
    }

    fn clone_for_login_task(&self) -> Self {
        ClaudeCodeAdapter::clone_for_login_task(self)
    }

    fn finish_pending_oauth_login(
        &self,
        home: &Path,
        _account: &StoredAccountMetadata,
    ) -> Result<()> {
        ClaudeCodeAdapter::finish_pending_oauth_login(self, home)
    }

    fn run_pending_oauth_login(
        &self,
        home: &Path,
        _account: &StoredAccountMetadata,
        plan: PendingOAuthHomePlan,
        cancel: tokio::sync::watch::Receiver<bool>,
        handoff: Option<LoginUrlHandoff>,
    ) -> impl std::future::Future<Output = std::result::Result<(), OAuthLoginRunError>> + Send {
        ClaudeCodeAdapter::run_pending_oauth_login(self, home, plan, cancel, handoff)
    }

    fn has_oauth_material(&self, home: &Path, _account: &StoredAccountMetadata) -> bool {
        ClaudeCodeAdapter::has_oauth_material(self, home)
    }
}

impl PendingOAuthLogin for GrokCliAdapter {
    fn prepare_pending_oauth_home(
        &self,
        account: &StoredAccountMetadata,
    ) -> Result<PreparedPendingOAuthHome> {
        GrokCliAdapter::prepare_pending_oauth_home(self, account)
    }

    fn prepare_reauth_oauth_home(
        &self,
        account: &StoredAccountMetadata,
    ) -> Result<PreparedPendingOAuthHome> {
        GrokCliAdapter::prepare_reauth_oauth_home(self, account)
    }

    fn clone_for_login_task(&self) -> Self {
        GrokCliAdapter::clone_for_login_task(self)
    }

    fn finish_pending_oauth_login(
        &self,
        home: &Path,
        _account: &StoredAccountMetadata,
    ) -> Result<()> {
        GrokCliAdapter::finish_pending_oauth_login(self, home)
    }

    fn run_pending_oauth_login(
        &self,
        home: &Path,
        _account: &StoredAccountMetadata,
        plan: PendingOAuthHomePlan,
        cancel: tokio::sync::watch::Receiver<bool>,
        handoff: Option<LoginUrlHandoff>,
    ) -> impl std::future::Future<Output = std::result::Result<(), OAuthLoginRunError>> + Send {
        GrokCliAdapter::run_pending_oauth_login(self, home, plan, cancel, handoff)
    }
}

impl PendingOAuthLogin for CursorAdapter {
    fn prepare_pending_oauth_home(
        &self,
        account: &StoredAccountMetadata,
    ) -> Result<PreparedPendingOAuthHome> {
        CursorAdapter::prepare_pending_oauth_home(self, account)
    }

    fn prepare_reauth_oauth_home(
        &self,
        account: &StoredAccountMetadata,
    ) -> Result<PreparedPendingOAuthHome> {
        CursorAdapter::prepare_reauth_oauth_home(self, account)
    }

    fn clone_for_login_task(&self) -> Self {
        CursorAdapter::clone_for_login_task(self)
    }

    fn finish_pending_oauth_login(
        &self,
        home: &Path,
        _account: &StoredAccountMetadata,
    ) -> Result<()> {
        CursorAdapter::finish_pending_oauth_login(self, home)
    }

    fn run_pending_oauth_login(
        &self,
        home: &Path,
        _account: &StoredAccountMetadata,
        plan: PendingOAuthHomePlan,
        cancel: tokio::sync::watch::Receiver<bool>,
        handoff: Option<LoginUrlHandoff>,
    ) -> impl std::future::Future<Output = std::result::Result<(), OAuthLoginRunError>> + Send {
        CursorAdapter::run_pending_oauth_login(self, home, plan, cancel, handoff)
    }
}

impl PendingOAuthLogin for AntigravityCliAdapter {
    fn prepare_pending_oauth_home(
        &self,
        account: &StoredAccountMetadata,
    ) -> Result<PreparedPendingOAuthHome> {
        AntigravityCliAdapter::prepare_pending_oauth_home(self, account)
    }

    fn prepare_reauth_oauth_home(
        &self,
        account: &StoredAccountMetadata,
    ) -> Result<PreparedPendingOAuthHome> {
        AntigravityCliAdapter::prepare_reauth_oauth_home(self, account)
    }

    fn clone_for_login_task(&self) -> Self {
        AntigravityCliAdapter::clone_for_login_task(self)
    }

    fn finish_pending_oauth_login(
        &self,
        home: &Path,
        _account: &StoredAccountMetadata,
    ) -> Result<()> {
        AntigravityCliAdapter::finish_pending_oauth_login(self, home)
    }

    fn run_pending_oauth_login(
        &self,
        home: &Path,
        _account: &StoredAccountMetadata,
        plan: PendingOAuthHomePlan,
        cancel: tokio::sync::watch::Receiver<bool>,
        handoff: Option<LoginUrlHandoff>,
    ) -> impl std::future::Future<Output = std::result::Result<(), OAuthLoginRunError>> + Send {
        AntigravityCliAdapter::run_pending_oauth_login(self, home, plan, cancel, handoff)
    }
}

impl PendingOAuthLogin for VibeCliAdapter {
    fn prepare_pending_oauth_home(
        &self,
        account: &StoredAccountMetadata,
    ) -> Result<PreparedPendingOAuthHome> {
        VibeCliAdapter::prepare_pending_oauth_home(self, account)
    }

    fn prepare_reauth_oauth_home(
        &self,
        account: &StoredAccountMetadata,
    ) -> Result<PreparedPendingOAuthHome> {
        VibeCliAdapter::prepare_reauth_oauth_home(self, account)
    }

    fn clone_for_login_task(&self) -> Self {
        VibeCliAdapter::clone_for_login_task(self)
    }

    fn finish_pending_oauth_login(
        &self,
        home: &Path,
        _account: &StoredAccountMetadata,
    ) -> Result<()> {
        VibeCliAdapter::finish_pending_oauth_login(self, home)
    }

    fn run_pending_oauth_login(
        &self,
        home: &Path,
        _account: &StoredAccountMetadata,
        plan: PendingOAuthHomePlan,
        cancel: tokio::sync::watch::Receiver<bool>,
        handoff: Option<LoginUrlHandoff>,
    ) -> impl std::future::Future<Output = std::result::Result<(), OAuthLoginRunError>> + Send {
        VibeCliAdapter::run_pending_oauth_login(self, home, plan, cancel, handoff)
    }
}

impl PendingOAuthLogin for FireworksNexusAdapter {
    fn prepare_pending_oauth_home(
        &self,
        account: &StoredAccountMetadata,
    ) -> Result<PreparedPendingOAuthHome> {
        FireworksNexusAdapter::prepare_pending_oauth_home(self, account)
    }

    fn prepare_reauth_oauth_home(
        &self,
        account: &StoredAccountMetadata,
    ) -> Result<PreparedPendingOAuthHome> {
        FireworksNexusAdapter::prepare_reauth_oauth_home(self, account)
    }

    fn clone_for_login_task(&self) -> Self {
        self.clone()
    }

    fn finish_pending_oauth_login(
        &self,
        home: &Path,
        _account: &StoredAccountMetadata,
    ) -> Result<()> {
        FireworksNexusAdapter::finish_pending_oauth_login(self, home)
    }

    fn run_pending_oauth_login(
        &self,
        home: &Path,
        _account: &StoredAccountMetadata,
        plan: PendingOAuthHomePlan,
        cancel: tokio::sync::watch::Receiver<bool>,
        handoff: Option<LoginUrlHandoff>,
    ) -> impl std::future::Future<Output = std::result::Result<(), OAuthLoginRunError>> + Send {
        FireworksNexusAdapter::run_pending_oauth_login(self, home, plan, cancel, handoff)
    }
}

impl PendingOAuthLogin for GithubCopilotAdapter {
    fn prepare_pending_oauth_home(
        &self,
        account: &StoredAccountMetadata,
    ) -> Result<PreparedPendingOAuthHome> {
        GithubCopilotAdapter::prepare_pending_oauth_home(self, account)
    }

    fn prepare_reauth_oauth_home(
        &self,
        account: &StoredAccountMetadata,
    ) -> Result<PreparedPendingOAuthHome> {
        GithubCopilotAdapter::prepare_reauth_oauth_home(self, account)
    }

    fn clone_for_login_task(&self) -> Self {
        GithubCopilotAdapter::clone_for_login_task(self)
    }

    fn finish_pending_oauth_login(
        &self,
        _home: &Path,
        account: &StoredAccountMetadata,
    ) -> Result<()> {
        GithubCopilotAdapter::finish_pending_oauth_login(self, account)
    }

    fn run_pending_oauth_login(
        &self,
        _home: &Path,
        account: &StoredAccountMetadata,
        plan: PendingOAuthHomePlan,
        cancel: tokio::sync::watch::Receiver<bool>,
        handoff: Option<LoginUrlHandoff>,
    ) -> impl std::future::Future<Output = std::result::Result<(), OAuthLoginRunError>> + Send {
        GithubCopilotAdapter::run_pending_oauth_login(self, account, plan, cancel, handoff)
    }

    fn has_oauth_material(&self, _home: &Path, account: &StoredAccountMetadata) -> bool {
        GithubCopilotAdapter::has_oauth_material(self, account)
    }
}

/// Opaque login handle. Never encodes provider or account identifiers.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct LoginHandle(String);

/// Account binding returned with every handle and required on status/cancel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LoginAccountBinding {
    pub provider_id: String,
    pub account_id: String,
    pub account_incarnation: String,
}

/// Closed login lifecycle states from MARS integration §5.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LoginState {
    WaitingForUser,
    InProgress,
    Ready,
    Cancelled,
    Failed,
    Unknown,
}

/// Sanitized status for one login handle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LoginStatus {
    pub handle: LoginHandle,
    pub binding: LoginAccountBinding,
    pub state: LoginState,
    /// Present only for terminal failure; never contains secrets or raw vendor output.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure_reason: Option<String>,
}

/// Browser ownership for an explicit login. Existing callers remain automatic.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LoginBrowserMode {
    #[default]
    Automatic,
    CallerManaged,
}

/// Public authorization handoff, returned only for a live bound login.
/// The OAuth code, PKCE verifier and tokens never enter this value.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LoginAuthorization {
    pub authorization_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at_unix_ms: Option<u64>,
}

/// Validate a public OAuth device-flow user verification code (e.g. `ABCD-1234`).
pub fn valid_device_user_code(code: &str) -> bool {
    (4..=64).contains(&code.len())
        && code
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

/// Validate that a public login authorization's optional `user_code` is
/// permitted and well-formed for `provider_id`.
///
/// Only `github-copilot` and `codex-cli` (device-code fallback) use
/// device-flow user codes; any `user_code` on another provider or any
/// malformed code fails closed.
pub fn valid_login_authorization_user_code(
    provider_id: &str,
    authorization: &LoginAuthorization,
) -> bool {
    match authorization.user_code.as_deref() {
        None => true,
        Some(code) => {
            matches!(provider_id, "github-copilot" | "codex-cli") && valid_device_user_code(code)
        }
    }
}

/// Extract a standalone uppercase hyphenated Codex device user code (e.g.
/// `VN73-N2PIQ`) from a single output line.
///
/// Matches strictly `^[A-Z0-9]{2,16}(-[A-Z0-9]{2,16})+$` after trimming
/// surrounding whitespace and verifies [`valid_device_user_code`].
#[cfg(any(unix, test))]
pub(crate) fn extract_codex_device_user_code(line: &str) -> Option<String> {
    let text = line.trim();
    if !valid_device_user_code(text) {
        return None;
    }
    let mut segment_count = 0_usize;
    for segment in text.split('-') {
        if !(2..=16).contains(&segment.len())
            || !segment
                .bytes()
                .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit())
        {
            return None;
        }
        segment_count += 1;
    }
    if segment_count < 2 {
        return None;
    }
    Some(text.to_string())
}

/// Sanitize a [`LoginAuthorization`] for `provider_id`, failing closed
/// (returning `None`) if `user_code` is unexpected or malformed.
pub fn sanitize_login_authorization(
    provider_id: &str,
    authorization: LoginAuthorization,
) -> Option<LoginAuthorization> {
    if valid_login_authorization_user_code(provider_id, &authorization) {
        Some(authorization)
    } else {
        None
    }
}

pub(crate) struct ActiveLoginAuthorization {
    pub public: LoginAuthorization,
    pub valid_until: Instant,
}

/// In-memory producer capability bound to one operation, never the registry.
pub(crate) struct LoginUrlHandoff {
    publish: Box<dyn Fn(Option<ActiveLoginAuthorization>) -> bool + Send + Sync>,
}

impl LoginUrlHandoff {
    pub(crate) fn new(
        publish: impl Fn(Option<ActiveLoginAuthorization>) -> bool + Send + Sync + 'static,
    ) -> Self {
        Self {
            publish: Box::new(publish),
        }
    }

    pub(crate) fn publish(&self, authorization: ActiveLoginAuthorization) -> bool {
        (self.publish)(Some(authorization))
    }

    pub(crate) fn invalidate(&self) {
        (self.publish)(None);
    }
}

impl Drop for LoginUrlHandoff {
    fn drop(&mut self) {
        self.invalidate();
    }
}

/// Accept only public authorization requests from the supported native flows.
/// Callback codes, tokens, custom issuers and arbitrary browser targets fail closed.
pub fn vendor_authorization_url(provider: &str, line: &str) -> Option<String> {
    if provider == "fireworks-nexus" {
        let text = line.trim();
        if text.len() > 8192 || text.contains('\\') || text.bytes().any(|b| b.is_ascii_control()) {
            return None;
        }
        let raw = text
            .split_ascii_whitespace()
            .find(|word| word.starts_with("https://"))?;
        let authority = raw
            .strip_prefix("https://")?
            .split(['/', '?', '#'])
            .next()?;
        if !matches!(
            authority.strip_suffix(":443").unwrap_or(authority),
            "nexus.fireworks.ai" | "app.fireworks.ai" | "fireworks.ai"
        ) {
            return None;
        }
        let url = reqwest::Url::parse(raw).ok()?;
        if url.fragment().is_some()
            || url.query_pairs().any(|(k, _)| {
                matches!(
                    k.to_ascii_lowercase().as_str(),
                    "code"
                        | "access_token"
                        | "token"
                        | "id_token"
                        | "refresh_token"
                        | "api_key"
                        | "code_verifier"
                        | "client_secret"
                )
            })
        {
            return None;
        }
        return Some(url.to_string());
    }
    if provider == "cursor" {
        return cursor_authorization_url(line);
    }
    if provider == "claude-code" {
        return claude_authorization_url(line);
    }
    if provider == "github-copilot" {
        return github_copilot_authorization_url(line);
    }
    if provider == "vibe-cli" {
        return vibe_authorization_url(line);
    }
    if provider == "codex-cli" {
        if let Some(device_url) = codex_device_authorization_url(line) {
            return Some(device_url);
        }
    }
    let (host, path, callback_path) = match provider {
        "codex-cli" => ("auth.openai.com", "/oauth/authorize", "/auth/callback"),
        "grok-cli" => ("auth.x.ai", "/oauth2/authorize", "/callback"),
        "gemini-cli" => (
            "accounts.google.com",
            "/o/oauth2/v2/auth",
            "/oauth2callback",
        ),
        "antigravity-cli" => ("accounts.google.com", "/o/oauth2/auth", "/auth/callback"),
        _ => return None,
    };
    let text = line.trim();
    if text.len() > 8192 || text.bytes().any(|byte| byte.is_ascii_control()) {
        return None;
    }
    let url = reqwest::Url::parse(text).ok()?;
    if url.scheme() != "https"
        || url.host_str() != Some(host)
        || url.path() != path
        || url.port().is_some_and(|port| port != 443)
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return None;
    }
    if !validate_pkce_oauth_query(&url, callback_path, false) {
        return None;
    }
    Some(url.to_string())
}

fn validate_pkce_oauth_query(
    url: &reqwest::Url,
    callback_path: &str,
    allow_code_true_flag: bool,
) -> bool {
    let mut parameters = HashMap::new();
    for (key, value) in url.query_pairs() {
        if key == "code" {
            if !allow_code_true_flag || value != "true" {
                return false;
            }
            if parameters
                .insert(key.into_owned(), value.into_owned())
                .is_some()
            {
                return false;
            }
            continue;
        }
        if !matches!(
            key.as_ref(),
            "response_type"
                | "client_id"
                | "redirect_uri"
                | "scope"
                | "state"
                | "code_challenge"
                | "code_challenge_method"
                | "nonce"
                | "audience"
                | "originator"
                | "id_token_add_organizations"
                | "codex_cli_simplified_flow"
                | "organization_id"
                | "allowed_workspace_id"
                | "principal_type"
                | "principal_id"
                | "referrer"
                | "plan"
                | "access_type"
                | "prompt"
                | "include_granted_scopes"
        ) || parameters
            .insert(key.into_owned(), value.into_owned())
            .is_some()
        {
            return false;
        }
    }
    let parameter = |key: &str| parameters.get(key).map(String::as_str);
    if parameter("response_type") != Some("code")
        || parameter("code_challenge_method") != Some("S256")
        || parameter("client_id").is_none_or(str::is_empty)
        || parameter("state").is_none_or(str::is_empty)
        || parameter("code_challenge").is_none_or(|value| {
            value.len() != 43
                || !value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        })
    {
        return false;
    }
    let Some(redirect_raw) = parameter("redirect_uri") else {
        return false;
    };
    let Ok(redirect) = reqwest::Url::parse(redirect_raw) else {
        return false;
    };
    redirect.scheme() == "http"
        && matches!(redirect.host_str(), Some("localhost" | "127.0.0.1"))
        && redirect.port().is_some_and(|port| port != 0)
        && redirect.path() == callback_path
        && redirect.username().is_empty()
        && redirect.password().is_none()
        && redirect.query().is_none()
        && redirect.fragment().is_none()
}

fn vibe_authorization_url(line: &str) -> Option<String> {
    let text = line.trim();
    if text.is_empty()
        || text.len() > 8192
        || text
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
    {
        return None;
    }
    let url = reqwest::Url::parse(text).ok()?;
    if url.scheme() != "https"
        || url.host_str() != Some("auth.mistral.ai")
        || !matches!(url.path(), "/oauth2/auth" | "/authorize")
        || url.port().is_some_and(|port| port != 443)
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return None;
    }
    if !validate_pkce_oauth_query(&url, "/callback", false) {
        return None;
    }
    Some(url.to_string())
}

fn github_copilot_authorization_url(line: &str) -> Option<String> {
    let text = line.trim();
    if text.len() > 8192 || text.bytes().any(|byte| byte.is_ascii_control()) {
        return None;
    }
    let url = reqwest::Url::parse(text).ok()?;
    if url.scheme() != "https"
        || url.host_str() != Some("github.com")
        || url.path() != "/login/device"
        || url.port().is_some_and(|port| port != 443)
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return None;
    }
    Some(url.to_string())
}

fn codex_device_authorization_url(line: &str) -> Option<String> {
    let text = line.trim();
    if text.len() > 8192 || text.bytes().any(|byte| byte.is_ascii_control()) {
        return None;
    }
    let url = reqwest::Url::parse(text).ok()?;
    if url.scheme() != "https"
        || url.host_str() != Some("auth.openai.com")
        || url.path() != "/codex/device"
        || url.port().is_some_and(|port| port != 443)
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return None;
    }
    Some(url.to_string())
}

fn claude_authorization_url(line: &str) -> Option<String> {
    let text = line.trim();
    if text.len() > 8192 || text.bytes().any(|byte| byte.is_ascii_control()) {
        return None;
    }
    let url = reqwest::Url::parse(text).ok()?;
    if url.scheme() != "https"
        || url.port().is_some_and(|port| port != 443)
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return None;
    }
    let is_cai_loopback =
        url.host_str() == Some("claude.com") && url.path() == "/cai/oauth/authorize";
    let is_legacy_authorize = matches!(url.host_str(), Some("claude.ai" | "console.anthropic.com"))
        && url.path() == "/oauth/authorize";
    if !is_cai_loopback && !is_legacy_authorize {
        return None;
    }
    let query = url.query()?;
    if is_legacy_authorize && !query.contains('=') && !query.contains('&') {
        if (16..=256).contains(&query.len())
            && query
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
        {
            return Some(url.to_string());
        }
        return None;
    }
    if validate_pkce_oauth_query(&url, "/callback", is_cai_loopback) {
        Some(url.to_string())
    } else {
        None
    }
}

// Cursor's native login uses a public challenge/UUID poll flow, not a loopback
// OAuth redirect. Only the default CLI target from that flow is an owner action;
// the private verifier and token/poll responses never cross this port.
fn cursor_authorization_url(line: &str) -> Option<String> {
    let text = line.trim();
    if text.len() > 8192 || text.bytes().any(|byte| byte.is_ascii_control()) {
        return None;
    }
    let text = text
        .strip_prefix("Open a browser and navigate to this link: ")
        .unwrap_or(text);
    let url = reqwest::Url::parse(text).ok()?;
    if url.scheme() != "https"
        || url.host_str() != Some("cursor.com")
        || url.path() != "/loginDeepControl"
        || url.port().is_some_and(|port| port != 443)
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return None;
    }
    let mut parameters = HashMap::new();
    for (key, value) in url.query_pairs() {
        if !matches!(
            key.as_ref(),
            "challenge" | "uuid" | "mode" | "redirectTarget"
        ) || parameters
            .insert(key.into_owned(), value.into_owned())
            .is_some()
        {
            return None;
        }
    }
    let parameter = |key: &str| parameters.get(key).map(String::as_str);
    let uuid = parameter("uuid")?;
    let uuid_bytes = uuid.as_bytes();
    if parameter("mode") != Some("login")
        || parameter("redirectTarget") != Some("cli")
        || parameter("challenge").is_none_or(|value| {
            value.len() != 43
                || !value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        })
        || uuid_bytes.len() != 36
        || !uuid_bytes.iter().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                *byte == b'-'
            } else {
                byte.is_ascii_digit() || matches!(byte, b'a'..=b'f')
            }
        })
        || uuid_bytes[14] != b'4'
        || !matches!(uuid_bytes[19], b'8' | b'9' | b'a' | b'b')
    {
        return None;
    }
    Some(url.to_string())
}

/// On macOS, some vendor CLIs (notably `agy login`) ignore `BROWSER` and invoke
/// `open <url>` via `PATH`. Prepending a private (`0o700`) directory containing
/// only a symlink `open -> /usr/bin/true` suppresses duplicate browser tabs
/// without any shell script, wrapper executable, or URL logger.
#[cfg(target_os = "macos")]
struct MacosOpenSuppressionGuard {
    dir: std::path::PathBuf,
}

#[cfg(target_os = "macos")]
impl MacosOpenSuppressionGuard {
    fn create() -> std::io::Result<Self> {
        use std::os::unix::fs::{symlink, DirBuilderExt};

        let base = std::env::temp_dir();
        let mut dir = None;
        for _ in 0..16 {
            let mut entropy = [0_u8; 16];
            getrandom::getrandom(&mut entropy).map_err(|_| {
                std::io::Error::other("entropy unavailable for browser suppression directory")
            })?;
            let candidate = base.join(format!("cam-noop-open-{}", URL_SAFE_NO_PAD.encode(entropy)));
            let mut builder = std::fs::DirBuilder::new();
            builder.mode(0o700);
            match builder.create(&candidate) {
                Ok(()) => {
                    dir = Some(candidate);
                    break;
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error),
            }
        }
        let dir = dir.ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "browser suppression directory collision limit exhausted",
            )
        })?;
        let symlink_path = dir.join("open");
        if let Err(error) = symlink("/usr/bin/true", &symlink_path) {
            let _ = std::fs::remove_dir(&dir);
            return Err(error);
        }
        Ok(Self { dir })
    }

    fn prepend_to_command_path(&self, command: &mut std::process::Command) -> std::io::Result<()> {
        let mut explicit_path = None;
        for (key, value) in command.get_envs() {
            if key == std::ffi::OsStr::new("PATH") {
                explicit_path = Some(value.map(std::ffi::OsStr::to_os_string));
            }
        }
        let existing_path = match explicit_path {
            Some(value) => value,
            None => std::env::var_os("PATH"),
        };
        let mut paths = vec![self.dir.clone()];
        if let Some(existing) = existing_path {
            paths.extend(std::env::split_paths(&existing));
        }
        let joined = std::env::join_paths(paths).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "browser suppression PATH could not be joined",
            )
        })?;
        command.env("PATH", joined);
        Ok(())
    }
}

#[cfg(target_os = "macos")]
impl Drop for MacosOpenSuppressionGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(self.dir.join("open"));
        let _ = std::fs::remove_dir(&self.dir);
    }
}

/// Native CLI owns login; only its validated public URL crosses the login port.
/// Unix is the supported managed authority route. No raw output is logged,
/// returned, or retained beyond bounded, zeroized in-memory line buffers.
pub(crate) async fn run_vendor_oauth_handoff(
    command: std::process::Command,
    provider: &'static str,
    cancel: tokio::sync::watch::Receiver<bool>,
    handoff: LoginUrlHandoff,
) -> std::result::Result<(), OAuthLoginRunError> {
    run_vendor_oauth_handoff_inner(command, provider, false, cancel, Some(handoff)).await
}

/// Device-code authorization variant of [`run_vendor_oauth_handoff`].
pub(crate) async fn run_vendor_oauth_device_handoff(
    command: std::process::Command,
    provider: &'static str,
    cancel: tokio::sync::watch::Receiver<bool>,
    handoff: LoginUrlHandoff,
) -> std::result::Result<(), OAuthLoginRunError> {
    run_vendor_oauth_handoff_inner(command, provider, true, cancel, Some(handoff)).await
}

pub(crate) async fn run_vendor_oauth_handoff_inner(
    mut command: std::process::Command,
    provider: &'static str,
    device_auth: bool,
    mut cancel: tokio::sync::watch::Receiver<bool>,
    handoff: Option<LoginUrlHandoff>,
) -> std::result::Result<(), OAuthLoginRunError> {
    #[cfg(not(unix))]
    {
        let _ = (&mut command, provider, device_auth, &mut cancel, handoff);
        Err(OAuthLoginRunError::Failed(Error::NotImplemented(
            "native authorization handoff on this platform",
        )))
    }
    #[cfg(unix)]
    {
        use std::io::{ErrorKind, Read};
        use std::os::fd::{AsRawFd, OwnedFd};
        use std::process::{Child, Stdio};
        use zeroize::{Zeroize, Zeroizing};

        struct OwnedChild {
            child: Child,
            reaped: bool,
        }
        impl Drop for OwnedChild {
            fn drop(&mut self) {
                if !self.reaped {
                    let _ = self.child.kill();
                    let _ = self.child.wait();
                }
            }
        }
        let failed = |reason: &str| OAuthLoginRunError::Failed(login_refused(provider, reason));
        if *cancel.borrow() {
            return Err(OAuthLoginRunError::Cancelled);
        }
        let is_codex_device_auth = provider == "codex-cli" && device_auth;
        let captures_stdout = matches!(
            provider,
            "cursor" | "claude-code" | "antigravity-cli" | "vibe-cli" | "fireworks-nexus"
        ) || is_codex_device_auth;
        command
            .stdin(Stdio::null())
            // Cursor, Claude Code, Antigravity CLI, and Codex device auth print
            // their authorization details to stdout. Keep the other native flows'
            // existing stdout-discard behavior unchanged.
            .stdout(if captures_stdout {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stderr(Stdio::piped())
            .env("RUST_LOG", "off")
            .env("NO_COLOR", "1");
        let caller_managed = handoff.is_some();
        if caller_managed {
            // Native webbrowser honors BROWSER before WSL/desktop fallback.
            // A fixed no-op prevents vendor auto-opening; the GUI owner opens
            // the bound public action. No script, shell or URL logger is used.
            command.env("BROWSER", "/bin/true");
        }
        let handoff = handoff.unwrap_or_else(|| LoginUrlHandoff::new(|_| true));
        #[cfg(target_os = "macos")]
        let _macos_open_guard = if caller_managed {
            let guard = MacosOpenSuppressionGuard::create()
                .map_err(|_| failed("native login browser suppression unavailable"))?;
            guard
                .prepend_to_command_path(&mut command)
                .map_err(|_| failed("native login browser suppression unavailable"))?;
            Some(guard)
        } else {
            None
        };
        let child = command
            .spawn()
            .map_err(|_| failed("native login could not start"))?;
        let mut owned = OwnedChild {
            child,
            reaped: false,
        };
        struct LoginOutput {
            pipe: std::fs::File,
            line: Zeroizing<Vec<u8>>,
            overflow: bool,
        }
        let stderr = owned
            .child
            .stderr
            .take()
            .ok_or_else(|| failed("native login output unavailable"))?;
        let mut pipes = vec![std::fs::File::from(OwnedFd::from(stderr))];
        if captures_stdout {
            let stdout = owned
                .child
                .stdout
                .take()
                .ok_or_else(|| failed("native login output unavailable"))?;
            pipes.push(std::fs::File::from(OwnedFd::from(stdout)));
        }
        let mut outputs = Vec::with_capacity(pipes.len());
        for pipe in pipes {
            let fd = pipe.as_raw_fd();
            // Both calls operate only on a newly spawned owned child's pipe.
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
            if flags == -1
                || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } == -1
            {
                return Err(failed("native login output could not be bounded"));
            }
            outputs.push(LoginOutput {
                pipe,
                line: Zeroizing::new(Vec::with_capacity(8192)),
                overflow: false,
            });
        }
        let deadline = Instant::now() + LOGIN_DEADLINE;
        let expires_at_unix_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|now| u64::try_from((now + LOGIN_DEADLINE).as_millis()).ok());
        let mut bytes = Zeroizing::new([0_u8; 4096]);
        let mut published = false;
        let mut pending_device_url: Option<String> = None;
        let mut pending_device_code: Option<String> = None;
        let mut saw_device_prompt = false;
        let mut total = 0_usize;
        loop {
            if *cancel.borrow() {
                return Err(OAuthLoginRunError::Cancelled);
            }
            if Instant::now() >= deadline {
                return Err(failed("native login deadline expired"));
            }
            // Bound work per tick as well as retained bytes and total output.
            for output in &mut outputs {
                for _ in 0..16 {
                    let count = match output.pipe.read(bytes.as_mut()) {
                        Ok(0) => break,
                        Ok(count) => count,
                        Err(error) if error.kind() == ErrorKind::WouldBlock => break,
                        Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                        Err(_) => return Err(failed("native login output could not be read")),
                    };
                    total += count;
                    if total > 256 * 1024 {
                        return Err(failed("native login output exceeded its bound"));
                    }
                    for byte in &bytes[..count] {
                        if *byte == b'\n' {
                            if !output.overflow && !published {
                                if let Ok(text) = std::str::from_utf8(&output.line) {
                                    if is_codex_device_auth {
                                        if pending_device_url.is_none() {
                                            if let Some(url) = vendor_authorization_url(
                                                provider, text,
                                            )
                                            .filter(|url| {
                                                url == "https://auth.openai.com/codex/device"
                                            }) {
                                                pending_device_url = Some(url);
                                                saw_device_prompt = true;
                                            }
                                        }
                                        if !saw_device_prompt
                                            && text.to_ascii_lowercase().contains("one-time code")
                                        {
                                            saw_device_prompt = true;
                                        }
                                        if saw_device_prompt && pending_device_code.is_none() {
                                            if let Some(code) = extract_codex_device_user_code(text)
                                            {
                                                pending_device_code = Some(code);
                                            }
                                        }
                                        if let (Some(url), Some(code)) = (
                                            pending_device_url.as_ref(),
                                            pending_device_code.as_ref(),
                                        ) {
                                            if !handoff.publish(ActiveLoginAuthorization {
                                                public: LoginAuthorization {
                                                    authorization_url: url.clone(),
                                                    user_code: Some(code.clone()),
                                                    expires_at_unix_ms,
                                                },
                                                valid_until: deadline,
                                            }) {
                                                return Err(OAuthLoginRunError::Cancelled);
                                            }
                                            published = true;
                                            pending_device_url = None;
                                            pending_device_code = None;
                                        }
                                    } else if let Some(url) =
                                        vendor_authorization_url(provider, text)
                                    {
                                        if !handoff.publish(ActiveLoginAuthorization {
                                            public: LoginAuthorization {
                                                authorization_url: url,
                                                user_code: None,
                                                expires_at_unix_ms,
                                            },
                                            valid_until: deadline,
                                        }) {
                                            return Err(OAuthLoginRunError::Cancelled);
                                        }
                                        published = true;
                                    }
                                }
                            }
                            output.line.zeroize();
                            output.overflow = false;
                        } else if !output.overflow {
                            if output.line.len() == 8192 {
                                output.line.zeroize();
                                output.overflow = true;
                            } else {
                                output.line.push(*byte);
                            }
                        }
                    }
                    bytes.zeroize();
                }
            }
            if let Some(status) = owned
                .child
                .try_wait()
                .map_err(|_| failed("native login state unavailable"))?
            {
                owned.reaped = true;
                return if status.success() {
                    Ok(())
                } else {
                    Err(failed("native login exited unsuccessfully"))
                };
            }
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_millis(20)) => {}
                _ = cancel.changed() => {
                    if *cancel.borrow() { return Err(OAuthLoginRunError::Cancelled); }
                    if cancel.has_changed().is_err() { return Err(OAuthLoginRunError::Cancelled); }
                }
            }
        }
    }
}

/// Input for starting a managed-account login.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LoginStartRequest {
    pub provider_id: String,
    pub account_id: String,
    pub label: String,
    pub auth_kind: AuthKind,
    pub idempotency_key: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub device_auth: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub reauthenticate: bool,
}

/// Caller-owned login lifecycle service. On drop, active operations receive a
/// shutdown cancel signal; owned async work keeps its pending-login lease until
/// it settles and terminalizes state without aborting in-flight callbacks.
pub struct LoginService {
    registry: StoredAccountRegistry,
    runtime: Handle,
    operation_retain: Duration,
    inner: Mutex<LoginServiceInner>,
}

struct LoginServiceInner {
    operations: HashMap<LoginHandle, Arc<LoginOperation>>,
    idempotency: HashMap<String, IdempotencyRecord>,
    tasks: HashMap<LoginHandle, JoinHandle<()>>,
}

struct IdempotencyRecord {
    fingerprint: RequestFingerprint,
    handle: LoginHandle,
    binding: Option<LoginAccountBinding>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RequestFingerprint {
    provider_id: String,
    account_id: String,
    label: String,
    auth_kind: AuthKind,
    browser_mode: LoginBrowserMode,
    device_auth: bool,
    reauthenticate: bool,
}

struct LoginOperation {
    binding: LoginAccountBinding,
    cancel_tx: tokio::sync::watch::Sender<bool>,
    expire_cancel_sent: AtomicBool,
    state: Mutex<OperationState>,
    started_at: Instant,
    browser_mode: LoginBrowserMode,
    device_auth: bool,
    #[allow(dead_code)]
    reauthenticate: bool,
}

struct OperationState {
    public: LoginState,
    failure_reason: Option<String>,
    finished_at: Option<Instant>,
    authorization: Option<ActiveLoginAuthorization>,
}

/// Retain finished operations for status recovery. Bound follows the provider's
/// [`LOGIN_DEADLINE`] plus a short post-deadline recovery window.
const OPERATION_RETAIN: Duration = Duration::from_secs(LOGIN_DEADLINE.as_secs() + 120);

impl LoginService {
    pub fn new(registry: StoredAccountRegistry, runtime: Handle) -> Self {
        Self::with_operation_retain(registry, runtime, OPERATION_RETAIN)
    }

    /// Test-only control of in-memory status retention bounds.
    #[doc(hidden)]
    pub fn with_operation_retain(
        registry: StoredAccountRegistry,
        runtime: Handle,
        operation_retain: Duration,
    ) -> Self {
        Self {
            registry,
            runtime,
            operation_retain,
            inner: Mutex::new(LoginServiceInner {
                operations: HashMap::new(),
                idempotency: HashMap::new(),
                tasks: HashMap::new(),
            }),
        }
    }

    /// Begin Gemini, Codex, Claude, Grok, or Cursor OAuth login for a new pending
    /// account, or replay an idempotent start request.
    pub fn start(
        &self,
        request: LoginStartRequest,
        adapter: &GeminiCliAdapter,
    ) -> Result<LoginStatus> {
        self.start_pending_oauth(request, adapter)
    }

    /// Explicit Gemini browser handoff; automatic remains the legacy default.
    pub fn start_with_browser_mode(
        &self,
        request: LoginStartRequest,
        adapter: &GeminiCliAdapter,
        browser_mode: LoginBrowserMode,
    ) -> Result<LoginStatus> {
        self.start_pending_oauth_with_browser_mode(request, adapter, browser_mode)
    }

    pub(crate) fn start_pending_oauth<A: PendingOAuthLogin>(
        &self,
        request: LoginStartRequest,
        adapter: &A,
    ) -> Result<LoginStatus> {
        self.start_pending_oauth_with_browser_mode(request, adapter, LoginBrowserMode::Automatic)
    }

    pub(crate) fn start_pending_oauth_with_browser_mode<A: PendingOAuthLogin>(
        &self,
        request: LoginStartRequest,
        adapter: &A,
        browser_mode: LoginBrowserMode,
    ) -> Result<LoginStatus> {
        validate_start_request(&request)?;
        if request.device_auth && request.provider_id != "codex-cli" {
            return Err(Error::NotImplemented("device auth login"));
        }
        if request.provider_id != adapter.id() {
            return Err(Error::UnknownProvider(request.provider_id));
        }
        if (request.provider_id == "github-copilot" || request.device_auth)
            && browser_mode == LoginBrowserMode::Automatic
        {
            return Err(Error::NotImplemented(
                "automatic browser login for device flow",
            ));
        }
        if request.auth_kind != AuthKind::OAuth {
            return Err(login_refused(
                &request.provider_id,
                "only OAuth login is supported in this release",
            ));
        }
        let fingerprint = RequestFingerprint::from(&request, browser_mode);
        self.reap_expired();

        let replay = {
            let inner = self.inner.lock().expect("login lock");
            match inner.idempotency.get(&request.idempotency_key) {
                Some(record) if record.fingerprint != fingerprint => {
                    return Err(login_refused(
                        &request.provider_id,
                        "idempotency key was reused with a different login request",
                    ));
                }
                Some(record) => {
                    if let Some(binding) = record.binding.clone() {
                        Some((record.handle.clone(), binding))
                    } else {
                        return Err(Error::AccountAuthorityBusy {
                            reason: "login start is already in progress for this idempotency key"
                                .to_string(),
                        });
                    }
                }
                None => None,
            }
        };
        if let Some((handle, binding)) = replay {
            return self.status(&handle, &binding);
        }

        let plan = adapter
            .managed_account_plan_for(AuthKind::OAuth)
            .ok_or(Error::NotImplemented("login.start"))?;
        let handle = new_login_handle()?;
        {
            let mut inner = self.inner.lock().expect("login lock");
            if inner.idempotency.contains_key(&request.idempotency_key) {
                return Err(Error::AccountAuthorityBusy {
                    reason: "login start is already in progress for this idempotency key"
                        .to_string(),
                });
            }
            inner.idempotency.insert(
                request.idempotency_key.clone(),
                IdempotencyRecord {
                    fingerprint: fingerprint.clone(),
                    handle: handle.clone(),
                    binding: None,
                },
            );
        }

        let (account, pending_lease, prepared) = if request.reauthenticate {
            match self.registry.begin_reauthenticate_with_lease_and_prepare(
                &request.provider_id,
                &request.account_id,
                &request.label,
                plan.auth_kind,
                plan.material,
                |account| adapter.prepare_reauth_oauth_home(account),
            ) {
                Ok((account, lease, mut prepared)) => {
                    prepared.plan = PendingOAuthHomePlan::NeedsInteractiveOAuth;
                    (account, lease, prepared)
                }
                Err(error) => {
                    self.remove_idempotency_key(&request.idempotency_key);
                    return Err(error);
                }
            }
        } else {
            let account = match self.registry.begin_add(
                &request.provider_id,
                &request.account_id,
                &request.label,
                plan.auth_kind,
                plan.material,
            ) {
                Ok(account) => account,
                Err(error) => {
                    self.remove_idempotency_key(&request.idempotency_key);
                    return Err(error);
                }
            };
            let pending_lease = match self.registry.acquire_pending_login_lease(
                &account.provider_id,
                &account.id,
                &account.account_incarnation,
                account.auth_kind,
                account.material,
            ) {
                Ok(lease) => lease,
                Err(error) => {
                    self.remove_idempotency_key(&request.idempotency_key);
                    return Err(error);
                }
            };
            let prepared = match adapter.prepare_pending_oauth_home(&account) {
                Ok(prepared) => prepared,
                Err(error) => {
                    self.remove_idempotency_key(&request.idempotency_key);
                    return Err(error);
                }
            };
            (account, pending_lease, prepared)
        };
        let binding = LoginAccountBinding {
            provider_id: account.provider_id.clone(),
            account_id: account.id.clone(),
            account_incarnation: account.account_incarnation.clone(),
        };
        let home = prepared.path;
        let oauth_plan = prepared.plan;

        let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
        let operation = Arc::new(LoginOperation {
            binding: binding.clone(),
            cancel_tx,
            expire_cancel_sent: AtomicBool::new(false),
            state: Mutex::new(OperationState {
                public: LoginState::WaitingForUser,
                failure_reason: None,
                finished_at: None,
                authorization: None,
            }),
            started_at: Instant::now(),
            browser_mode,
            device_auth: request.device_auth,
            reauthenticate: request.reauthenticate,
        });

        {
            let mut inner = self.inner.lock().expect("login lock");
            if let Some(record) = inner.idempotency.get_mut(&request.idempotency_key) {
                record.binding = Some(binding.clone());
            }
            inner
                .operations
                .insert(handle.clone(), Arc::clone(&operation));
        }

        let registry = StoredAccountRegistry::new(self.registry.metadata_path().to_path_buf());
        let adapter = adapter.clone_for_login_task();
        let op = Arc::clone(&operation);
        let task = self.runtime.spawn(async move {
            run_pending_oauth_task(
                registry,
                adapter,
                PreparedPendingOAuthHome {
                    path: home,
                    plan: oauth_plan,
                },
                account,
                cancel_rx,
                op,
                pending_lease,
            )
            .await;
        });

        {
            let mut inner = self.inner.lock().expect("login lock");
            inner.tasks.insert(handle.clone(), task);
        }

        Ok(LoginStatus {
            handle,
            binding,
            state: LoginState::WaitingForUser,
            failure_reason: None,
        })
    }

    pub fn status(
        &self,
        handle: &LoginHandle,
        binding: &LoginAccountBinding,
    ) -> Result<LoginStatus> {
        self.reap_expired();
        let inner = self.inner.lock().expect("login lock");
        let Some(operation) = inner.operations.get(handle) else {
            return Ok(unknown_status(handle.clone(), binding.clone()));
        };
        if operation.binding != *binding {
            return Err(login_refused(
                &binding.provider_id,
                "login handle does not match the supplied account binding",
            ));
        }
        Ok(operation.status(handle))
    }

    pub fn cancel(
        &self,
        handle: &LoginHandle,
        binding: &LoginAccountBinding,
    ) -> Result<LoginStatus> {
        self.reap_expired();
        let inner = self.inner.lock().expect("login lock");
        let Some(operation) = inner.operations.get(handle) else {
            return Ok(unknown_status(handle.clone(), binding.clone()));
        };
        if operation.binding != *binding {
            return Err(login_refused(
                &binding.provider_id,
                "login handle does not match the supplied account binding",
            ));
        }
        let already_terminal = {
            let state = operation.state.lock().expect("state lock");
            matches!(
                state.public,
                LoginState::Ready | LoginState::Failed | LoginState::Cancelled
            ) || (state.public == LoginState::Unknown && state.finished_at.is_some())
        };
        if already_terminal {
            return Ok(operation.status(handle));
        }
        let _ = operation.cancel_tx.send(true);
        operation.invalidate_authorization();
        Ok(operation.status(handle))
    }

    /// Read only the live URL belonging to the exact handle and incarnation.
    pub fn authorization(
        &self,
        handle: &LoginHandle,
        binding: &LoginAccountBinding,
    ) -> Result<Option<LoginAuthorization>> {
        self.reap_expired();
        let inner = self.inner.lock().expect("login lock");
        let Some(operation) = inner.operations.get(handle) else {
            return Ok(None);
        };
        if operation.binding != *binding {
            return Err(login_refused(
                &binding.provider_id,
                "login handle does not match the supplied account binding",
            ));
        }
        let mut state = operation.state.lock().expect("state lock");
        if *operation.cancel_tx.borrow()
            || state.finished_at.is_some()
            || state
                .authorization
                .as_ref()
                .is_some_and(|url| Instant::now() >= url.valid_until)
        {
            state.authorization = None;
        }
        Ok(state.authorization.as_ref().map(|url| url.public.clone()))
    }

    fn remove_idempotency_key(&self, key: &str) {
        let mut inner = self.inner.lock().expect("login lock");
        inner.idempotency.remove(key);
    }

    fn shutdown_active_operations(&self) {
        let mut inner = self.inner.lock().expect("login lock");
        for operation in inner.operations.values() {
            let _ = operation.cancel_tx.send(true);
            operation.invalidate_authorization();
        }
        inner.tasks.clear();
    }

    fn reap_expired(&self) {
        let mut inner = self.inner.lock().expect("login lock");
        let mut settled_expired = Vec::new();
        for (handle, operation) in inner.operations.iter() {
            let state = operation.state.lock().expect("state lock");
            if let Some(at) = state.finished_at {
                if at.elapsed() > self.operation_retain {
                    settled_expired.push(handle.clone());
                }
                continue;
            }
            if operation.started_at.elapsed() > self.operation_retain
                && !operation.expire_cancel_sent.swap(true, Ordering::SeqCst)
            {
                let _ = operation.cancel_tx.send(true);
            }
        }
        for handle in settled_expired {
            inner.operations.remove(&handle);
            inner.tasks.remove(&handle);
            inner
                .idempotency
                .retain(|_, record| record.handle != handle);
        }
    }
}

impl Drop for LoginService {
    fn drop(&mut self) {
        self.shutdown_active_operations();
    }
}

impl LoginOperation {
    fn url_handoff(self: &Arc<Self>) -> LoginUrlHandoff {
        let weak = Arc::downgrade(self);
        LoginUrlHandoff::new(move |authorization| {
            let Some(operation) = weak.upgrade() else {
                return false;
            };
            let mut state = operation.state.lock().expect("state lock");
            if authorization.as_ref().is_some_and(|url| {
                operation.browser_mode != LoginBrowserMode::CallerManaged
                    || *operation.cancel_tx.borrow()
                    || state.finished_at.is_some()
                    || Instant::now() >= url.valid_until
            }) {
                return false;
            }
            state.authorization = authorization;
            true
        })
    }

    fn invalidate_authorization(&self) {
        self.state.lock().expect("state lock").authorization = None;
    }

    fn status(&self, handle: &LoginHandle) -> LoginStatus {
        let state = self.state.lock().expect("state lock");
        LoginStatus {
            handle: handle.clone(),
            binding: self.binding.clone(),
            state: state.public.clone(),
            failure_reason: state.failure_reason.clone(),
        }
    }

    fn mark_in_progress(&self) {
        let mut state = self.state.lock().expect("state lock");
        if matches!(
            state.public,
            LoginState::WaitingForUser | LoginState::InProgress
        ) {
            state.public = LoginState::InProgress;
        }
    }

    fn mark_ready(&self) {
        let mut state = self.state.lock().expect("state lock");
        state.authorization = None;
        state.public = LoginState::Ready;
        state.failure_reason = None;
        state.finished_at = Some(Instant::now());
    }

    fn mark_failed(&self, reason: String) {
        let mut state = self.state.lock().expect("state lock");
        state.authorization = None;
        if matches!(state.public, LoginState::Ready) {
            return;
        }
        state.public = LoginState::Failed;
        state.failure_reason = Some(reason);
        state.finished_at = Some(Instant::now());
    }

    fn mark_cancelled(&self) {
        let mut state = self.state.lock().expect("state lock");
        state.authorization = None;
        if matches!(state.public, LoginState::Ready) {
            return;
        }
        state.public = LoginState::Cancelled;
        state.failure_reason = None;
        state.finished_at = Some(Instant::now());
    }

    fn mark_commit_outcome_unknown(&self) {
        let mut state = self.state.lock().expect("state lock");
        state.authorization = None;
        if matches!(state.public, LoginState::Ready) {
            return;
        }
        state.public = LoginState::Unknown;
        state.failure_reason = Some(COMMIT_OUTCOME_UNKNOWN.to_string());
        state.finished_at = Some(Instant::now());
    }
}

const COMMIT_OUTCOME_UNKNOWN: &str = "account completion outcome is uncertain";
const FAILURE_LOGIN_CANCELLED: &str = "login was cancelled before it could finish";
const FAILURE_LOGIN_PROVISION: &str = "login provisioning failed";
const FAILURE_LOGIN_COMMIT: &str = "login finished but account completion failed";
const FAILURE_LOGIN_INTERNAL: &str = "login failed for an internal reason";

async fn run_pending_oauth_task<A: PendingOAuthLogin>(
    registry: StoredAccountRegistry,
    adapter: A,
    prepared: PreparedPendingOAuthHome,
    account: StoredAccountMetadata,
    cancel_rx: tokio::sync::watch::Receiver<bool>,
    operation: Arc<LoginOperation>,
    pending_lease: PendingLoginLease,
) {
    let PreparedPendingOAuthHome {
        path: home,
        plan: oauth_plan,
    } = prepared;
    let target_material = adapter
        .managed_account_plan_for(account.auth_kind)
        .map_or(account.material, |plan| plan.material);
    operation.mark_in_progress();
    let handoff = (operation.browser_mode == LoginBrowserMode::CallerManaged)
        .then(|| operation.url_handoff());
    let oauth = adapter
        .run_pending_oauth_login_with_device_auth(
            &home,
            &account,
            oauth_plan,
            cancel_rx,
            handoff,
            operation.device_auth,
        )
        .await;
    match oauth {
        Ok(()) => {
            if let Err(error) = adapter.finish_pending_oauth_login(&home, &account) {
                drop(pending_lease);
                operation.mark_failed(sanitize_login_error(&error, FAILURE_LOGIN_PROVISION));
                return;
            }
            drop(pending_lease);
            match commit_managed_login_after_oauth(
                &registry,
                &adapter,
                &home,
                &account,
                target_material,
            ) {
                ManagedLoginCommitOutcome::Ready => operation.mark_ready(),
                ManagedLoginCommitOutcome::OutcomeUnknown => {
                    operation.mark_commit_outcome_unknown();
                }
                ManagedLoginCommitOutcome::Failed(reason) => operation.mark_failed(reason),
            }
        }
        Err(OAuthLoginRunError::Cancelled) => {
            drop(pending_lease);
            operation.mark_cancelled();
        }
        Err(OAuthLoginRunError::Failed(error)) => {
            drop(pending_lease);
            operation.mark_failed(sanitize_login_error(&error, FAILURE_LOGIN_PROVISION));
        }
    }
}

fn oauth_material_present(provider_id: &str, home: &Path) -> bool {
    match provider_id {
        "gemini-cli" => home.join(".gemini/oauth_creds.json").is_file(),
        "codex-cli" => home.join("auth.json").is_file(),
        "claude-code" => home.join(".credentials.json").is_file(),
        "grok-cli" => home.join("auth.json").is_file(),
        "cursor" => home.join(".cursor/auth.json").is_file(),
        "antigravity-cli" => home
            .join(".gemini/antigravity-cli/antigravity-oauth-token-unified")
            .is_file(),
        "fireworks-nexus" => crate::providers::fireworks_nexus::has_material(home),
        "vibe-cli" => home.join("oidc_tokens.json").is_file(),
        "github-copilot" => home.join("oauth-token").is_file(),
        _ => false,
    }
}

enum ManagedLoginCommitOutcome {
    Ready,
    OutcomeUnknown,
    Failed(String),
}

/// Fenced registry completion after OAuth material is present and the pending
/// login lease has been released. Callers must not hold the lease across this.
fn commit_managed_login_after_oauth<A: PendingOAuthLogin>(
    registry: &StoredAccountRegistry,
    adapter: &A,
    home: &Path,
    account: &StoredAccountMetadata,
    target_material: StoredAccountMaterial,
) -> ManagedLoginCommitOutcome {
    match complete_managed_login_account(
        registry,
        adapter as &dyn ProviderAdapter,
        &account.id,
        &account.account_incarnation,
        account.auth_kind,
        target_material,
    ) {
        Ok(()) => ManagedLoginCommitOutcome::Ready,
        Err(Error::StaleAccount { .. }) if adapter.has_oauth_material(home, account) => {
            ManagedLoginCommitOutcome::OutcomeUnknown
        }
        Err(Error::StaleAccount { account_id }) => {
            ManagedLoginCommitOutcome::Failed(sanitize_login_error(
                &Error::StaleAccount {
                    account_id: account_id.clone(),
                },
                FAILURE_LOGIN_COMMIT,
            ))
        }
        Err(_) if adapter.has_oauth_material(home, account) => {
            ManagedLoginCommitOutcome::OutcomeUnknown
        }
        Err(error) => {
            ManagedLoginCommitOutcome::Failed(sanitize_login_error(&error, FAILURE_LOGIN_COMMIT))
        }
    }
}

impl RequestFingerprint {
    fn from(request: &LoginStartRequest, browser_mode: LoginBrowserMode) -> Self {
        Self {
            provider_id: request.provider_id.clone(),
            account_id: request.account_id.clone(),
            label: request.label.clone(),
            auth_kind: request.auth_kind,
            browser_mode,
            device_auth: request.device_auth,
            reauthenticate: request.reauthenticate,
        }
    }
}

/// All managed login providers accept caller-managed authorization.
pub(crate) fn supports_managed_login(provider: &str) -> bool {
    [
        "gemini-cli",
        "codex-cli",
        "claude-code",
        "grok-cli",
        "cursor",
        "antigravity-cli",
        "vibe-cli",
        "fireworks-nexus",
        "github-copilot",
    ]
    .contains(&provider)
}

fn validate_start_request(request: &LoginStartRequest) -> Result<()> {
    if request.idempotency_key.is_empty() || request.idempotency_key.len() > 128 {
        return Err(login_refused(
            &request.provider_id,
            "idempotency key is missing or too long",
        ));
    }
    if !supports_managed_login(&request.provider_id) {
        return Err(Error::NotImplemented("login.start"));
    }
    Ok(())
}

fn new_login_handle() -> Result<LoginHandle> {
    let mut bytes = [0u8; 24];
    getrandom::getrandom(&mut bytes)
        .map_err(|_| login_refused("account-metadata", "login handle entropy unavailable"))?;
    Ok(LoginHandle(URL_SAFE_NO_PAD.encode(bytes)))
}

fn unknown_status(handle: LoginHandle, binding: LoginAccountBinding) -> LoginStatus {
    LoginStatus {
        handle,
        binding,
        state: LoginState::Unknown,
        failure_reason: None,
    }
}

fn login_refused(provider: &str, reason: impl Into<String>) -> Error {
    Error::ConfigWrite {
        provider: provider.to_string(),
        reason: reason.into(),
    }
}

fn sanitize_login_error(error: &Error, category: &'static str) -> String {
    let detail = match error {
        Error::ConfigWrite { reason, .. } | Error::ConfigRead { reason, .. } => reason.as_str(),
        Error::UnknownAccount(_) => "requested account is not available",
        Error::AccountAuthorityUnavailable { .. } => "account authority is unavailable",
        Error::CredentialStoreUnavailable(_) => "credential storage is unavailable",
        Error::NotImplemented(_) => "requested login operation is not implemented",
        Error::AccountAuthorityBusy { reason } => reason.as_str(),
        Error::StaleSelection { .. }
        | Error::StaleAccount { .. }
        | Error::UnknownProvider(_)
        | Error::NoSelectedAccount(_)
        | Error::ProviderNotInstalled { .. } => category,
        Error::Io(_) => "a local I/O operation failed",
        Error::Serde(_) => "stored metadata could not be interpreted",
    };
    redact_sensitive_markers(&format!("{category}: {detail}"))
}

fn redact_sensitive_markers(text: &str) -> String {
    let mut sanitized = String::with_capacity(text.len());
    for token in text.split_whitespace() {
        let mut piece = token.to_string();
        if piece.contains("FAKE-") || piece.contains("GOCSPX-") || piece.contains("@") {
            piece = "<redacted>".to_string();
        }
        if piece.contains('/') || piece.contains('\\') {
            piece = "<path>".to_string();
        }
        if !sanitized.is_empty() {
            sanitized.push(' ');
        }
        sanitized.push_str(&piece);
    }
    if sanitized.is_empty() {
        category_fallback(text)
    } else {
        sanitized
    }
}

fn category_fallback(text: &str) -> String {
    if text.contains("cancel") {
        FAILURE_LOGIN_CANCELLED.to_string()
    } else {
        FAILURE_LOGIN_INTERNAL.to_string()
    }
}

#[cfg(test)]
mod tests;
