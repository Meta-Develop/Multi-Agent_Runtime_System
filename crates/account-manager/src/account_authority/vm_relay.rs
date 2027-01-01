//! Host-only credential custody for the Lima Claude inference relay.
//!
//! Shared by the `mars` CLI bridge and MARS Desktop. The host keeps the selected
//! account's OAuth material and selected-use lease; one guest run receives only
//! an expiring random relay capability plus the verified, digest-bound catalog.
//! Refresh tokens, cookies, passwords and vendor homes never leave the host;
//! expired file-backed Claude OAuth grants may be refreshed in place into
//! `.relay-oauth.json` (`0600`) on the host.

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{ErrorKind, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use axum::http::{HeaderName, HeaderValue};
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use zeroize::Zeroizing;

use super::claude_credential::{
    now_unix_millis, open_credential_file, read_oauth_grant, require_private_managed_home,
    safe_account_component, verify_credential_source, CredentialIdentity,
};
use super::vm_bridge::{
    execution_support, execution_support_for, guest_login_guidance, prepare_session, VmCamCatalog,
    VmCamError, VmCamExecutionSupport, VmCamSession,
};
use super::{authority_id_for, AuthorityContext, SelectedAccountBinding, StoredAccountRegistry};
use crate::account_selection::{
    AccountSelectionMode, ProviderSelectionPolicy, SelectionPolicyStore,
};
use crate::model::{AuthKind, StoredAccountMaterial, StoredAccountMetadata};
use crate::relay::{RelayServer, RelayUpstreamAuth, WireFormat};
use crate::storage::{default_store, Secret, SecretRef};

/// A relay capability never outlives one hour, bounded further by OAuth expiry.
pub const MAX_RELAY_LIFETIME_MILLIS: u64 = 3_600_000;
pub const VM_RUN_PACKET_V2_SCHEMA_VERSION: u32 = 2;
const GRANT_MARGIN_MILLIS: u64 = 30_000;
const OAUTH_EXPIRY_SKEW_MILLIS: u64 = 60_000;
const MAX_PRIVATE_CREDENTIAL_BYTES: usize = 1024 * 1024;
const MAX_WHOAMI_CACHE_BYTES: usize = 64 * 1024;
const MAX_TENANT_HEADER_BYTES: usize = 256;
const OIDC_TOKENS_ENTRY: &str = "cli-oidc:v1:tokens";
const CLAUDE_CODE: &str = "claude-code";
const VIBE_CLI: &str = "vibe-cli";
const CODEX_CLI: &str = "codex-cli";
const ANTIGRAVITY_CLI: &str = "antigravity-cli";
const GROK_CLI: &str = "grok-cli";
const DEEPSEEK_CLI: &str = "deepseek-cli";
const GITHUB_COPILOT: &str = "github-copilot";
const FIREWORKS_NEXUS: &str = "fireworks-nexus";
const FIREWORKS_INFERENCE_API_BASE_URL: &str = "https://api.fireworks.ai/inference/";
const FIREWORKS_ALLOWED_PATHS: &[&str] = &[
    "/v1/chat/completions",
    "/v1/responses",
    "/v1/messages",
    "/v1/models",
    "/chat/completions",
    "/responses",
    "/messages",
    "/models",
];
const OPENCODE_CLI: &str = "opencode-cli";
const ANTHROPIC_API_BASE_URL: &str = "https://api.anthropic.com/";
const DEFAULT_VIBE_API_ORIGIN: &str = "https://api.mistral.ai";
const CODEX_CHATGPT_API_BASE_URL: &str = "https://chatgpt.com/";
const CODEX_OPENAI_API_BASE_URL: &str = "https://api.openai.com/";
const ANTIGRAVITY_API_BASE_URL: &str = "https://daily-cloudcode-pa.googleapis.com/";
const ANTIGRAVITY_USERINFO_URL: &str = "https://www.googleapis.com/oauth2/v2/userinfo";
const GROK_OIDC_API_BASE_URL: &str = "https://cli-chat-proxy.grok.com/";
const GROK_API_KEY_BASE_URL: &str = "https://api.x.ai/";
const DEEPSEEK_API_BASE_URL: &str = "https://api.deepseek.com/";
const GITHUB_COPILOT_TOKEN_EXCHANGE_URL: &str = "https://api.github.com/copilot_internal/v2/token";
const GITHUB_COPILOT_DEFAULT_API_BASE_URL: &str = "https://api.githubcopilot.com/";
const OPENCODE_API_BASE_URL: &str = "https://opencode.ai/zen/";
const CLAUDE_ALLOWED_PATHS: &[&str] = &["/v1/messages", "/v1/messages?beta=true"];
const VIBE_ALLOWED_PATHS: &[&str] = &["/v1/chat/completions"];
const CODEX_API_KEY_ALLOWED_PATHS: &[&str] =
    &["/v1/responses", "/v1/chat/completions", "/v1/models"];
const CODEX_OAUTH_ALLOWED_PREFIXES: &[&str] = &["/backend-api/"];
const ANTIGRAVITY_ALLOWED_PREFIXES: &[&str] = &["/v1internal:"];
const GROK_ALLOWED_PATHS: &[&str] = &["/v1/chat/completions", "/v1/responses", "/v1/models"];
const DEEPSEEK_ALLOWED_PATHS: &[&str] = &[
    "/chat/completions",
    "/v1/chat/completions",
    "/models",
    "/v1/models",
];
const GITHUB_COPILOT_ALLOWED_PATHS: &[&str] = &[
    "/chat/completions",
    "/v1/chat/completions",
    "/responses",
    "/v1/responses",
    "/models",
    "/v1/models",
];
const OPENCODE_ALLOWED_PATHS: &[&str] = &[
    "/v1/chat/completions",
    "/v1/responses",
    "/v1/messages",
    "/v1/models",
];
const ORGANIZATION_ID_HEADER: &str = "x-external-organization-id";
const WORKSPACE_ID_HEADER: &str = "x-external-workspace-id";
const CHATGPT_ACCOUNT_ID_HEADER: &str = "chatgpt-account-id";
const COPILOT_INTEGRATION_ID_HEADER: &str = "copilot-integration-id";
const COPILOT_EDITOR_VERSION_HEADER: &str = "editor-version";
const COPILOT_OPENAI_INTENT_HEADER: &str = "openai-intent";
const COPILOT_EXCHANGE_USER_AGENT: &str = "GitHubCopilotChat/0.26.7";
const COPILOT_EXCHANGE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_COPILOT_EXCHANGE_BYTES: usize = 64 * 1024;
const ANTIGRAVITY_TOKEN_RELATIVE_PATH: &str =
    ".gemini/antigravity-cli/antigravity-oauth-token-unified";
const ANTIGRAVITY_REFRESH_TIMEOUT: Duration = Duration::from_secs(10);

fn default_exclusive() -> bool {
    true
}

/// Private packet for exactly one fresh guest `mars run --lima-cam-run-stdin`.
/// Deliver it only over the run's private Lima channel; never persist it.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VmRunPacket {
    pub catalog: VmCamCatalog,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_kind: Option<AuthKind>,
    pub relay_port: u16,
    pub relay_token: String,
    pub relay_deadline_unix_millis: u64,
    #[serde(default = "default_exclusive")]
    pub exclusive: bool,
}

impl std::fmt::Debug for VmRunPacket {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("VmRunPacket")
            .field("catalog_sha256", &self.catalog.sha256)
            .field("auth_kind", &self.auth_kind)
            .field("relay_port", &self.relay_port)
            .field("relay_token", &"<redacted>")
            .field(
                "relay_deadline_unix_millis",
                &self.relay_deadline_unix_millis,
            )
            .field("exclusive", &self.exclusive)
            .finish()
    }
}

impl VmRunPacket {
    pub fn into_attachment(self) -> VmRelayAttachment {
        VmRelayAttachment {
            catalog: self.catalog,
            auth_kind: self.auth_kind,
            relay_port: self.relay_port,
            relay_token: self.relay_token,
            relay_deadline_unix_millis: self.relay_deadline_unix_millis,
        }
    }
}

impl From<VmRunPacket> for VmRelayAttachment {
    fn from(packet: VmRunPacket) -> Self {
        packet.into_attachment()
    }
}

/// One provider relay attachment inside [`VmRunPacketV2`].
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VmRelayAttachment {
    pub catalog: VmCamCatalog,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_kind: Option<AuthKind>,
    pub relay_port: u16,
    pub relay_token: String,
    pub relay_deadline_unix_millis: u64,
}

impl std::fmt::Debug for VmRelayAttachment {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("VmRelayAttachment")
            .field("provider_id", &self.catalog.binding.provider_id)
            .field("catalog_sha256", &self.catalog.sha256)
            .field("auth_kind", &self.auth_kind)
            .field("relay_port", &self.relay_port)
            .field("relay_token", &"<redacted>")
            .field(
                "relay_deadline_unix_millis",
                &self.relay_deadline_unix_millis,
            )
            .finish()
    }
}

/// Multi-provider private packet for one fresh guest run.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VmRunPacketV2 {
    pub schema_version: u32,
    pub relays: Vec<VmRelayAttachment>,
    #[serde(default = "default_exclusive")]
    pub exclusive: bool,
}

impl std::fmt::Debug for VmRunPacketV2 {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("VmRunPacketV2")
            .field("schema_version", &self.schema_version)
            .field("relays", &self.relays)
            .field("exclusive", &self.exclusive)
            .finish()
    }
}

/// Decode and validate either a v2 multi-relay packet or a legacy single-relay
/// [`VmRunPacket`], normalizing both to [`VmRunPacketV2`].
pub fn decode_vm_run_packet(bytes: &[u8]) -> Result<VmRunPacketV2, VmRelayError> {
    let raw: Value = serde_json::from_slice(bytes).map_err(|_| VmRelayError::InvalidRunPacket)?;
    let object = raw.as_object().ok_or(VmRelayError::InvalidRunPacket)?;
    let packet = if object.contains_key("schema_version") || object.contains_key("relays") {
        let v2: VmRunPacketV2 =
            serde_json::from_slice(bytes).map_err(|_| VmRelayError::InvalidRunPacket)?;
        if v2.schema_version != VM_RUN_PACKET_V2_SCHEMA_VERSION {
            return Err(VmRelayError::InvalidRunPacket);
        }
        v2
    } else {
        let legacy: VmRunPacket =
            serde_json::from_slice(bytes).map_err(|_| VmRelayError::InvalidRunPacket)?;
        VmRunPacketV2 {
            schema_version: VM_RUN_PACKET_V2_SCHEMA_VERSION,
            exclusive: legacy.exclusive,
            relays: vec![legacy.into_attachment()],
        }
    };
    validate_vm_run_packet_v2(&packet)?;
    Ok(packet)
}

fn validate_vm_run_packet_v2(packet: &VmRunPacketV2) -> Result<(), VmRelayError> {
    if packet.schema_version != VM_RUN_PACKET_V2_SCHEMA_VERSION || packet.relays.is_empty() {
        return Err(VmRelayError::InvalidRunPacket);
    }
    let mut providers = HashSet::with_capacity(packet.relays.len());
    let mut ports = HashSet::with_capacity(packet.relays.len());
    let mut tokens = HashSet::with_capacity(packet.relays.len());
    for attachment in &packet.relays {
        if attachment.relay_port == 0
            || attachment.relay_deadline_unix_millis == 0
            || attachment.relay_token.len() != 64
            || !attachment
                .relay_token
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(VmRelayError::InvalidRunPacket);
        }
        attachment
            .catalog
            .validate(
                &attachment.catalog.authority_id,
                &attachment.catalog.binding,
            )
            .map_err(|_| VmRelayError::InvalidRunPacket)?;
        if !providers.insert(attachment.catalog.binding.provider_id.as_str())
            || !ports.insert(attachment.relay_port)
            || !tokens.insert(attachment.relay_token.as_str())
        {
            return Err(VmRelayError::InvalidRunPacket);
        }
    }
    Ok(())
}

/// Closed, secret-free relay failures for operator diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum VmRelayError {
    #[error(transparent)]
    Cam(#[from] VmCamError),
    #[error("host CAM account is not a complete managed sign-in for host brokering; sign in again in MARS Desktop")]
    HostSignInRequired,
    #[error("host Claude OAuth sign-in is backed by macOS Keychain; Lima brokering requires file-backed relay custody (.credentials.json or .relay-oauth.json) or an API-key Claude account")]
    HostKeychainBackedOAuth,
    #[error("host credential is unavailable, not privately held, or expires too soon; refresh the sign-in in MARS Desktop")]
    HostCredentialUnavailable,
    #[error("host CAM catalog admits no selectable model for the VM relay")]
    NoSelectableModel,
    #[error("host CAM relay could not start")]
    RelayUnavailable,
    #[error("VM run packet is malformed or violates relay invariants")]
    InvalidRunPacket,
}

/// Stable binding digest shared by `mars doctor` and MARS Desktop. It proves
/// which binding was observed without revealing account identifiers.
pub fn vm_binding_sha256(authority_id: &str, binding: &SelectedAccountBinding) -> String {
    let bytes = serde_json::to_vec(&("mars-lima-cam-doctor-binding-v1", authority_id, binding))
        .unwrap_or_default();
    format!("{:x}", Sha256::digest(bytes))
}

fn authority_context_for_registry(
    registry: &StoredAccountRegistry,
    provider_id: &str,
) -> AuthorityContext {
    let mut context = AuthorityContext::new(StoredAccountRegistry::new(registry.metadata_path()));
    if let Some(data_dir) = registry.metadata_path().parent() {
        let is_production_data_dir =
            crate::paths::project_dirs().is_some_and(|dirs| data_dir == dirs.data_dir());
        let adapter: Option<Arc<dyn crate::providers::ProviderAdapter>> = match provider_id {
            "claude-code" => Some(Arc::new(if is_production_data_dir {
                crate::providers::claude_code::ClaudeCodeAdapter::default()
            } else {
                crate::providers::claude_code::ClaudeCodeAdapter::default().with_data_dir(data_dir)
            })),
            "codex-cli" => Some(Arc::new(if is_production_data_dir {
                crate::providers::codex_cli::CodexCliAdapter::default()
            } else {
                crate::providers::codex_cli::CodexCliAdapter::default().with_data_dir(data_dir)
            })),
            "grok-cli" => Some(Arc::new(if is_production_data_dir {
                crate::providers::grok_cli::GrokCliAdapter::default()
            } else {
                crate::providers::grok_cli::GrokCliAdapter::default().with_data_dir(data_dir)
            })),
            "cursor" => Some(Arc::new(if is_production_data_dir {
                crate::providers::cursor::CursorAdapter::default()
            } else {
                crate::providers::cursor::CursorAdapter::default().with_data_dir(data_dir)
            })),
            "antigravity-cli" => Some(Arc::new(if is_production_data_dir {
                crate::providers::antigravity_cli::AntigravityCliAdapter::default()
            } else {
                crate::providers::antigravity_cli::AntigravityCliAdapter::default()
                    .with_data_dir(data_dir)
            })),
            "vibe-cli" => Some(Arc::new(if is_production_data_dir {
                crate::providers::vibe_cli::VibeCliAdapter::default()
            } else {
                crate::providers::vibe_cli::VibeCliAdapter::default().with_data_dir(data_dir)
            })),
            "deepseek-cli" => Some(Arc::new(if is_production_data_dir {
                crate::providers::deepseek_cli::DeepSeekCliAdapter::default()
            } else {
                crate::providers::deepseek_cli::DeepSeekCliAdapter::default()
                    .with_data_dir(data_dir)
            })),
            FIREWORKS_NEXUS => Some(Arc::new(
                crate::providers::fireworks_nexus::FireworksNexusAdapter::default()
                    .with_data_dir(data_dir),
            )),
            "opencode-cli" => Some(Arc::new(if is_production_data_dir {
                crate::providers::opencode_cli::OpencodeCliAdapter::default()
            } else {
                crate::providers::opencode_cli::OpencodeCliAdapter::default()
                    .with_data_dir(data_dir)
            })),
            "github-copilot" => Some(Arc::new(if is_production_data_dir {
                crate::providers::github_copilot::GithubCopilotAdapter::default()
            } else {
                crate::providers::github_copilot::GithubCopilotAdapter::default()
                    .with_data_dir(data_dir)
            })),
            _ => None,
        };
        if let Some(adapter) = adapter {
            context = context.with_adapter(adapter);
        }
    }
    context
}

fn load_selection_policy(
    registry: &StoredAccountRegistry,
    provider_id: &str,
) -> Result<ProviderSelectionPolicy, VmCamError> {
    let data_dir = registry
        .metadata_path()
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .ok_or(VmCamError::AuthorityUnavailable)?;
    let store =
        SelectionPolicyStore::load(data_dir).map_err(|_| VmCamError::AuthorityUnavailable)?;
    Ok(store.policy_for(provider_id))
}

fn resolve_host_binding(
    registry: &StoredAccountRegistry,
    provider_id: &str,
) -> Result<SelectedAccountBinding, VmCamError> {
    let policy = load_selection_policy(registry, provider_id)?;
    let (selected, revision) = registry
        .selected_with_revision(provider_id)
        .map_err(|_| VmCamError::AuthorityUnavailable)?;
    match (policy.mode, policy.pinned_account_id) {
        (AccountSelectionMode::Pinned, Some(pinned_id)) => {
            let account = registry
                .complete(provider_id, &pinned_id)
                .map_err(|_| VmCamError::AuthorityUnavailable)?;
            if let Some(current) = selected {
                if current.id == account.id
                    && current.account_incarnation == account.account_incarnation
                {
                    return Ok(SelectedAccountBinding {
                        provider_id: provider_id.to_owned(),
                        account_id: current.id,
                        account_incarnation: current.account_incarnation,
                        selection_revision: revision,
                    });
                }
            }
            registry
                .select_complete_fenced(
                    provider_id,
                    &account.id,
                    Some(&account.account_incarnation),
                    Some(revision),
                )
                .map_err(|_| VmCamError::AuthorityUnavailable)
        }
        (AccountSelectionMode::Pinned, None) => Err(VmCamError::AuthorityUnavailable),
        (AccountSelectionMode::Auto, _) => {
            if let Some(current) = selected {
                return Ok(SelectedAccountBinding {
                    provider_id: provider_id.to_owned(),
                    account_id: current.id,
                    account_incarnation: current.account_incarnation,
                    selection_revision: revision,
                });
            }
            let accounts = registry
                .list_complete_accounts(provider_id)
                .map_err(|_| VmCamError::AuthorityUnavailable)?;
            let account = accounts
                .iter()
                .find(|candidate| {
                    provider_id == CLAUDE_CODE
                        && candidate.auth_kind == AuthKind::OAuth
                        && candidate.material == StoredAccountMaterial::VendorHome
                })
                .or_else(|| accounts.first())
                .ok_or(VmCamError::AuthorityUnavailable)?;
            registry
                .select_complete_fenced(
                    provider_id,
                    &account.id,
                    Some(&account.account_incarnation),
                    Some(revision),
                )
                .map_err(|_| VmCamError::AuthorityUnavailable)
        }
    }
}

/// Open the selected account's host session over a Desktop-managed local store.
/// The network profile check precedes every registry operation.
pub fn open_host_session(
    registry: &StoredAccountRegistry,
    provider_id: &str,
    network_profile: &str,
) -> Result<(Arc<VmCamSession>, SelectedAccountBinding), VmRelayError> {
    match network_profile {
        "none" => return Err(VmCamError::Offline.into()),
        "apple_nat" | "egress" => {}
        _ => return Err(VmCamError::NetworkProfile.into()),
    }
    if execution_support(provider_id) == VmCamExecutionSupport::UnsupportedProvider {
        return Err(VmCamError::UnsupportedProvider.into());
    }
    let binding = resolve_host_binding(registry, provider_id)?;
    let session = prepare_session(
        network_profile,
        Arc::new(authority_context_for_registry(registry, provider_id)),
        binding.clone(),
    )?;
    Ok((Arc::new(session), binding))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PrivateFileIdentity {
    #[cfg(unix)]
    device: u64,
    #[cfg(unix)]
    inode: u64,
    length: u64,
    modified: Option<SystemTime>,
    digest: String,
}

fn private_file_identity(metadata: &fs::Metadata, digest: String) -> PrivateFileIdentity {
    #[cfg(unix)]
    use std::os::unix::fs::MetadataExt;
    PrivateFileIdentity {
        #[cfg(unix)]
        device: metadata.dev(),
        #[cfg(unix)]
        inode: metadata.ino(),
        length: metadata.len(),
        modified: metadata.modified().ok(),
        digest,
    }
}

fn private_file_identity_without_digest(identity: &PrivateFileIdentity) -> PrivateFileIdentity {
    PrivateFileIdentity {
        #[cfg(unix)]
        device: identity.device,
        #[cfg(unix)]
        inode: identity.inode,
        length: identity.length,
        modified: identity.modified,
        digest: String::new(),
    }
}

fn read_private_file_bytes(
    file: &mut File,
) -> Result<(Vec<u8>, PrivateFileIdentity), VmRelayError> {
    file.seek(SeekFrom::Start(0))
        .map_err(|_| VmRelayError::HostCredentialUnavailable)?;
    let mut bytes = Vec::new();
    file.take((MAX_PRIVATE_CREDENTIAL_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| VmRelayError::HostCredentialUnavailable)?;
    if bytes.len() > MAX_PRIVATE_CREDENTIAL_BYTES {
        bytes.fill(0);
        return Err(VmRelayError::HostCredentialUnavailable);
    }
    let digest = format!("{:x}", Sha256::digest(&bytes));
    let metadata = file.metadata().map_err(|_| {
        bytes.fill(0);
        VmRelayError::HostCredentialUnavailable
    })?;
    Ok((bytes, private_file_identity(&metadata, digest)))
}

fn verify_private_file(
    mut held: &File,
    path: &Path,
    expected: &PrivateFileIdentity,
) -> Result<(), VmRelayError> {
    let observed =
        open_credential_file(path).map_err(|_| VmRelayError::HostCredentialUnavailable)?;
    let observed_meta = observed
        .metadata()
        .map_err(|_| VmRelayError::HostCredentialUnavailable)?;
    if private_file_identity(&observed_meta, String::new())
        != private_file_identity_without_digest(expected)
    {
        return Err(VmRelayError::HostCredentialUnavailable);
    }
    held.seek(SeekFrom::Start(0))
        .map_err(|_| VmRelayError::HostCredentialUnavailable)?;
    let mut bytes = Vec::new();
    held.take((MAX_PRIVATE_CREDENTIAL_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| VmRelayError::HostCredentialUnavailable)?;
    let unchanged = bytes.len() <= MAX_PRIVATE_CREDENTIAL_BYTES
        && format!("{:x}", Sha256::digest(&bytes)) == expected.digest;
    bytes.fill(0);
    if !unchanged {
        return Err(VmRelayError::HostCredentialUnavailable);
    }
    Ok(())
}

enum CustodyFileGuard {
    Claude {
        path: PathBuf,
        file: Mutex<File>,
        identity: CredentialIdentity,
    },
    Codex {
        path: PathBuf,
        file: Mutex<File>,
        identity: PrivateFileIdentity,
    },
    Antigravity {
        path: PathBuf,
        file: Mutex<File>,
        identity: PrivateFileIdentity,
    },
    PrivateFile {
        path: PathBuf,
        file: Mutex<File>,
        identity: PrivateFileIdentity,
    },
}

impl CustodyFileGuard {
    fn verify(&self) -> bool {
        match self {
            Self::Claude {
                path,
                file,
                identity,
            } => file
                .lock()
                .is_ok_and(|file| verify_credential_source(&file, path, identity).is_ok()),
            Self::Codex {
                path,
                file,
                identity,
            }
            | Self::Antigravity {
                path,
                file,
                identity,
            }
            | Self::PrivateFile {
                path,
                file,
                identity,
            } => file
                .lock()
                .is_ok_and(|file| verify_private_file(&file, path, identity).is_ok()),
        }
    }
}

#[derive(Clone, Copy)]
enum CustodyMode<'a> {
    /// Strict offline disk and lease verification used by `assess_host_broker`,
    /// `assess_session`, and `preflight_relay`. Never contacts any network
    /// endpoint or spawns provider CLIs in any build configuration.
    OfflineAssessment,
    /// Live relay startup mode used by `VmHostRelay::start_for_provider*` (and
    /// explicit loopback refresh test helpers).
    LiveRelay {
        oauth_token_url_override: Option<&'a str>,
    },
}

struct Custody {
    upstream_base_url: String,
    dialect: WireFormat,
    upstream_auth: RelayUpstreamAuth,
    allowed_paths: &'static [&'static str],
    allowed_path_prefixes: Vec<String>,
    userinfo_upstream_url: Option<String>,
    extra_headers: Vec<(HeaderName, HeaderValue)>,
    deadline_unix_millis: u64,
    file_guard: Option<CustodyFileGuard>,
}

fn validate_secret_header_value(raw: &[u8]) -> bool {
    !raw.is_empty()
        && !raw.first().is_some_and(u8::is_ascii_whitespace)
        && !raw.last().is_some_and(u8::is_ascii_whitespace)
        && raw
            .iter()
            .all(|byte| byte.is_ascii_graphic() || *byte == b' ')
}

fn read_private_api_key_file(
    path: &Path,
) -> Result<(Secret, File, PrivateFileIdentity), VmRelayError> {
    let mut file =
        open_credential_file(path).map_err(|_| VmRelayError::HostCredentialUnavailable)?;
    let (raw_bytes, identity) = read_private_file_bytes(&mut file)?;
    let bytes = Zeroizing::new(raw_bytes);
    let text = std::str::from_utf8(&bytes).map_err(|_| VmRelayError::HostCredentialUnavailable)?;
    let mut key = Zeroizing::new(text.trim().as_bytes().to_vec());
    if !validate_secret_header_value(&key) {
        return Err(VmRelayError::HostCredentialUnavailable);
    }
    Ok((Secret::new(std::mem::take(&mut *key)), file, identity))
}

fn read_credential_store_api_key(
    provider_id: &str,
    account_id: &str,
) -> Result<Secret, VmRelayError> {
    let store = default_store().map_err(|_| VmRelayError::HostCredentialUnavailable)?;
    let secret = store
        .get(&SecretRef::for_account(provider_id, account_id))
        .map_err(|_| VmRelayError::HostCredentialUnavailable)?
        .ok_or(VmRelayError::HostCredentialUnavailable)?;
    if !validate_secret_header_value(secret.expose()) {
        return Err(VmRelayError::HostCredentialUnavailable);
    }
    Ok(secret)
}

fn try_private_api_key_in_home(
    data: &Path,
    home: &Path,
    candidates: &[&str],
) -> Result<Option<(Secret, PathBuf, File, PrivateFileIdentity)>, VmRelayError> {
    match fs::symlink_metadata(home) {
        Ok(_) => {
            require_private_managed_home(data, home)
                .map_err(|_| VmRelayError::HostCredentialUnavailable)?;
        }
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(VmRelayError::HostCredentialUnavailable),
    }
    for name in candidates {
        let candidate = home.join(name);
        match fs::symlink_metadata(&candidate) {
            Ok(_) => {
                let (secret, file, identity) = read_private_api_key_file(&candidate)?;
                return Ok(Some((secret, candidate, file, identity)));
            }
            Err(error) if error.kind() == ErrorKind::NotFound => continue,
            Err(_) => return Err(VmRelayError::HostCredentialUnavailable),
        }
    }
    Ok(None)
}

enum ClaudeCredentialCandidate {
    Fresh {
        path: PathBuf,
        file: File,
        bearer: Secret,
        identity: CredentialIdentity,
        expires: u64,
    },
    ExpiringSoon {
        path: PathBuf,
        file: File,
        bearer: Secret,
        identity: CredentialIdentity,
        expires: u64,
        refresh: Option<crate::providers::claude_code::claude_oauth::RefreshCandidate>,
    },
    Expired {
        refresh: Option<crate::providers::claude_code::claude_oauth::RefreshCandidate>,
    },
}

fn inspect_claude_credential_candidate(
    path: &Path,
    now: u64,
) -> Result<Option<ClaudeCredentialCandidate>, VmRelayError> {
    use crate::providers::claude_code::claude_oauth::{
        read_refresh_candidate_from_file, REFRESH_SKEW_MILLIS,
    };

    match fs::symlink_metadata(path) {
        Ok(_) => {}
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(VmRelayError::HostCredentialUnavailable),
    }
    let mut file =
        open_credential_file(path).map_err(|_| VmRelayError::HostCredentialUnavailable)?;
    if let Ok((bearer, identity, expires)) = read_oauth_grant(&mut file, now + GRANT_MARGIN_MILLIS)
    {
        if expires > now.saturating_add(REFRESH_SKEW_MILLIS) {
            return Ok(Some(ClaudeCredentialCandidate::Fresh {
                path: path.to_path_buf(),
                file,
                bearer,
                identity,
                expires,
            }));
        }
        let refresh = read_refresh_candidate_from_file(&mut file);
        return Ok(Some(ClaudeCredentialCandidate::ExpiringSoon {
            path: path.to_path_buf(),
            file,
            bearer,
            identity,
            expires,
            refresh,
        }));
    }
    let refresh = read_refresh_candidate_from_file(&mut file);
    Ok(Some(ClaudeCredentialCandidate::Expired { refresh }))
}

fn build_claude_oauth_custody(
    session: &VmCamSession,
    path: PathBuf,
    file: File,
    bearer: Secret,
    identity: CredentialIdentity,
    expires: u64,
    now: u64,
) -> Result<Custody, VmRelayError> {
    session.verify_active()?;
    Ok(Custody {
        upstream_base_url: ANTHROPIC_API_BASE_URL.to_owned(),
        dialect: WireFormat::AnthropicMessages,
        upstream_auth: RelayUpstreamAuth::bearer(bearer),
        allowed_paths: CLAUDE_ALLOWED_PATHS,
        allowed_path_prefixes: Vec::new(),
        userinfo_upstream_url: None,
        extra_headers: Vec::new(),
        deadline_unix_millis: expires.min(now + MAX_RELAY_LIFETIME_MILLIS),
        file_guard: Some(CustodyFileGuard::Claude {
            path,
            file: Mutex::new(file),
            identity,
        }),
    })
}

fn claude_custody(
    session: &VmCamSession,
    data: &Path,
    account: &StoredAccountMetadata,
    mode: CustodyMode<'_>,
) -> Result<Custody, VmRelayError> {
    use crate::providers::claude_code::claude_oauth::{
        is_loopback_url, refresh_oauth_token_and_persist_blocking, REFRESH_TIMEOUT,
        RELAY_OAUTH_FILE,
    };

    let binding = session.binding();
    let home =
        crate::providers::managed_account_dir(data, &binding.provider_id, &binding.account_id);
    let now = now_unix_millis().map_err(|_| VmRelayError::HostCredentialUnavailable)?;
    match (account.auth_kind, account.material) {
        (AuthKind::OAuth, StoredAccountMaterial::VendorHome) => {
            require_private_managed_home(data, &home)
                .map_err(|_| VmRelayError::HostSignInRequired)?;
            let primary_path = home.join(".credentials.json");
            let relay_path = home.join(RELAY_OAUTH_FILE);
            let primary = inspect_claude_credential_candidate(&primary_path, now)?;
            let relay = inspect_claude_credential_candidate(&relay_path, now)?;

            if primary.is_none() && relay.is_none() {
                #[cfg(target_os = "macos")]
                {
                    let claude_json = home.join(".claude.json");
                    let has_claude_json = fs::symlink_metadata(&claude_json)
                        .is_ok_and(|meta| !meta.file_type().is_symlink() && meta.is_file());
                    if has_claude_json
                        && crate::providers::claude_code::ClaudeCodeAdapter::default()
                            .has_oauth_material(&home)
                    {
                        return Err(VmRelayError::HostKeychainBackedOAuth);
                    }
                }
                return Err(VmRelayError::HostCredentialUnavailable);
            }

            // Pick the freshest non-expiring file-backed grant without refreshing.
            let fresh_choice = match (&primary, &relay) {
                (
                    Some(ClaudeCredentialCandidate::Fresh { expires: p_exp, .. }),
                    Some(ClaudeCredentialCandidate::Fresh { expires: r_exp, .. }),
                ) => Some(*r_exp > *p_exp),
                (Some(ClaudeCredentialCandidate::Fresh { .. }), _) => Some(false),
                (_, Some(ClaudeCredentialCandidate::Fresh { .. })) => Some(true),
                _ => None,
            };
            if let Some(use_relay) = fresh_choice {
                let chosen = if use_relay { relay } else { primary };
                return match chosen {
                    Some(ClaudeCredentialCandidate::Fresh {
                        path,
                        file,
                        bearer,
                        identity,
                        expires,
                    }) => build_claude_oauth_custody(
                        session, path, file, bearer, identity, expires, now,
                    ),
                    _ => Err(VmRelayError::HostCredentialUnavailable),
                };
            }

            // Otherwise, the available file-backed grant is expired or within the
            // 60s refresh skew window. Refresh into `.relay-oauth.json` only in
            // `LiveRelay` mode when a refresh token is present.
            let (refresh_allowed, oauth_token_url_override) = match mode {
                CustodyMode::OfflineAssessment => (false, None),
                CustodyMode::LiveRelay {
                    oauth_token_url_override: Some(url),
                } => {
                    if !is_loopback_url(url) {
                        return Err(VmRelayError::HostCredentialUnavailable);
                    }
                    (true, Some(url))
                }
                CustodyMode::LiveRelay {
                    oauth_token_url_override: None,
                } => (!cfg!(test), None),
            };
            if refresh_allowed {
                let refresh_candidate =
                    [&relay, &primary]
                        .into_iter()
                        .find_map(|candidate| match candidate {
                            Some(
                                ClaudeCredentialCandidate::ExpiringSoon { refresh, .. }
                                | ClaudeCredentialCandidate::Expired { refresh },
                            ) => refresh.as_ref(),
                            _ => None,
                        });
                if let Some(candidate) = refresh_candidate {
                    session.verify_active()?;
                    if refresh_oauth_token_and_persist_blocking(
                        &home,
                        &candidate.refresh_token,
                        candidate.organization_uuid.as_deref(),
                        oauth_token_url_override,
                        REFRESH_TIMEOUT,
                    )
                    .is_ok()
                    {
                        let refreshed_now = now_unix_millis()
                            .map_err(|_| VmRelayError::HostCredentialUnavailable)?;
                        let mut file = open_credential_file(&relay_path)
                            .map_err(|_| VmRelayError::HostCredentialUnavailable)?;
                        let (bearer, identity, expires) =
                            read_oauth_grant(&mut file, refreshed_now + GRANT_MARGIN_MILLIS)
                                .map_err(|_| VmRelayError::HostCredentialUnavailable)?;
                        return build_claude_oauth_custody(
                            session,
                            relay_path,
                            file,
                            bearer,
                            identity,
                            expires,
                            refreshed_now,
                        );
                    }
                }
            }

            // If refresh could not run or failed, fall back to a still-valid
            // ExpiringSoon grant (> 30s remaining) when present; otherwise fail closed.
            for candidate in [relay, primary] {
                if let Some(ClaudeCredentialCandidate::ExpiringSoon {
                    path,
                    file,
                    bearer,
                    identity,
                    expires,
                    ..
                }) = candidate
                {
                    return build_claude_oauth_custody(
                        session, path, file, bearer, identity, expires, now,
                    );
                }
            }
            Err(VmRelayError::HostCredentialUnavailable)
        }
        (
            AuthKind::ApiKey,
            StoredAccountMaterial::VendorHome | StoredAccountMaterial::CredentialStore,
        ) => {
            let (secret, file_guard) = if let Some((secret, path, file, identity)) =
                try_private_api_key_in_home(data, &home, &["api-key", "api_key", ".api-key"])?
            {
                (
                    secret,
                    Some(CustodyFileGuard::PrivateFile {
                        path,
                        file: Mutex::new(file),
                        identity,
                    }),
                )
            } else if account.material == StoredAccountMaterial::CredentialStore {
                (
                    read_credential_store_api_key(&binding.provider_id, &binding.account_id)?,
                    None,
                )
            } else {
                return Err(VmRelayError::HostCredentialUnavailable);
            };
            let upstream_auth = RelayUpstreamAuth::header("x-api-key", secret)
                .map_err(|_| VmRelayError::HostCredentialUnavailable)?;
            session.verify_active()?;
            Ok(Custody {
                upstream_base_url: ANTHROPIC_API_BASE_URL.to_owned(),
                dialect: WireFormat::AnthropicMessages,
                upstream_auth,
                allowed_paths: CLAUDE_ALLOWED_PATHS,
                allowed_path_prefixes: Vec::new(),
                userinfo_upstream_url: None,
                extra_headers: Vec::new(),
                deadline_unix_millis: now + MAX_RELAY_LIFETIME_MILLIS,
                file_guard,
            })
        }
        _ => Err(VmRelayError::HostSignInRequired),
    }
}

fn validate_tenant_header(value: Option<&Value>) -> Option<String> {
    let raw = value.and_then(Value::as_str)?.trim();
    if raw.is_empty()
        || raw.len() > MAX_TENANT_HEADER_BYTES
        || !raw.bytes().all(|byte| byte.is_ascii_graphic())
    {
        return None;
    }
    Some(raw.to_owned())
}

struct VibeOidcGrant {
    bearer: Secret,
    expires_at_millis: Option<u64>,
    organization_id: Option<String>,
    workspace_id: Option<String>,
}

fn parse_vibe_token_object(object: &Map<String, Value>) -> Option<VibeOidcGrant> {
    let selected_id_token = match object.get("id_token") {
        Some(Value::String(raw)) => {
            if !raw
                .bytes()
                .all(|byte| byte.is_ascii_graphic() || byte == b' ')
            {
                return None;
            }
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                None
            } else if validate_secret_header_value(trimmed.as_bytes()) {
                Some(trimmed)
            } else {
                return None;
            }
        }
        None | Some(Value::Null) => None,
        Some(_) => return None,
    };
    let (token, expiry_value) = match selected_id_token {
        Some(id_token) => {
            let expiry = match object.get("id_token_expires_at") {
                None | Some(Value::Null) => object.get("expires_at"),
                some => some,
            };
            (id_token, expiry)
        }
        None => {
            let access_token = match object.get("access_token") {
                Some(Value::String(raw)) => {
                    if !raw
                        .bytes()
                        .all(|byte| byte.is_ascii_graphic() || byte == b' ')
                    {
                        return None;
                    }
                    let trimmed = raw.trim();
                    if validate_secret_header_value(trimmed.as_bytes()) {
                        trimmed
                    } else {
                        return None;
                    }
                }
                None | Some(_) => return None,
            };
            (access_token, object.get("expires_at"))
        }
    };
    let expires_at_millis = match expiry_value {
        None | Some(Value::Null) => None,
        Some(raw) => {
            let value = raw.as_f64().filter(|v| v.is_finite() && *v > 0.0)?;
            let millis = if value > 1.0e11 {
                value
            } else {
                value * 1000.0
            };
            if !millis.is_finite() || millis < 0.0 || millis > u64::MAX as f64 {
                return None;
            }
            Some(millis as u64)
        }
    };
    let tenant = object.get("tenant").and_then(Value::as_object);
    let organization_id = tenant.and_then(|map| validate_tenant_header(map.get("organization_id")));
    let workspace_id = tenant.and_then(|map| validate_tenant_header(map.get("workspace_id")));
    let mut bearer_bytes = Zeroizing::new(token.as_bytes().to_vec());
    Some(VibeOidcGrant {
        bearer: Secret::new(std::mem::take(&mut *bearer_bytes)),
        expires_at_millis,
        organization_id,
        workspace_id,
    })
}

fn parse_vibe_oidc_candidate(value: &Value) -> Option<VibeOidcGrant> {
    match value {
        Value::Object(object) => parse_vibe_token_object(object),
        Value::String(text) => match serde_json::from_str::<Value>(text).ok()? {
            Value::Object(object) => parse_vibe_token_object(&object),
            _ => None,
        },
        _ => None,
    }
}

fn extract_vibe_oidc_grant(root: &Value) -> Option<VibeOidcGrant> {
    if let Some(grant) = root.as_object().and_then(parse_vibe_token_object) {
        return Some(grant);
    }
    root.get(OIDC_TOKENS_ENTRY)
        .and_then(parse_vibe_oidc_candidate)
        .or_else(|| {
            root.get("entries")
                .and_then(|entries| entries.get(OIDC_TOKENS_ENTRY))
                .and_then(parse_vibe_oidc_candidate)
        })
}

fn resolve_vibe_api_base(home: &Path) -> String {
    let whoami_path = home.join("whoami_cache.json");
    let Ok(file) = open_credential_file(&whoami_path) else {
        return format!("{DEFAULT_VIBE_API_ORIGIN}/");
    };
    let mut bytes = Vec::new();
    if file
        .take((MAX_WHOAMI_CACHE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .is_err()
        || bytes.len() > MAX_WHOAMI_CACHE_BYTES
    {
        return format!("{DEFAULT_VIBE_API_ORIGIN}/");
    }
    let Ok(root) = serde_json::from_slice::<Value>(&bytes) else {
        return format!("{DEFAULT_VIBE_API_ORIGIN}/");
    };
    let raw_base = root
        .get("payload")
        .and_then(|payload| payload.get("api_base"))
        .and_then(Value::as_str)
        .or_else(|| {
            root.as_object()?
                .iter()
                .filter_map(|(key, entry)| {
                    let base = entry.get("payload")?.get("api_base")?.as_str()?;
                    let stored_at = entry
                        .get("stored_at_timestamp")
                        .and_then(Value::as_i64)
                        .unwrap_or(i64::MIN);
                    Some((stored_at, key.as_str(), base))
                })
                .max()
                .map(|(_, _, base)| base)
        });
    let origin = raw_base
        .and_then(crate::providers::vibe_cli::validate_api_base)
        .unwrap_or_else(|| DEFAULT_VIBE_API_ORIGIN.to_owned());
    format!("{origin}/")
}

fn vibe_custody(
    session: &VmCamSession,
    data: &Path,
    account: &StoredAccountMetadata,
) -> Result<Custody, VmRelayError> {
    let binding = session.binding();
    let home =
        crate::providers::managed_account_dir(data, &binding.provider_id, &binding.account_id);
    let now = now_unix_millis().map_err(|_| VmRelayError::HostCredentialUnavailable)?;
    match (account.auth_kind, account.material) {
        (AuthKind::OAuth, StoredAccountMaterial::VendorHome) => {
            require_private_managed_home(data, &home)
                .map_err(|_| VmRelayError::HostSignInRequired)?;
            let tokens_path = home.join("oidc_tokens.json");
            let mut file = open_credential_file(&tokens_path)
                .map_err(|_| VmRelayError::HostCredentialUnavailable)?;
            let (mut bytes, identity) = read_private_file_bytes(&mut file)?;
            let parsed = serde_json::from_slice::<Value>(&bytes);
            bytes.fill(0);
            let root = parsed.map_err(|_| VmRelayError::HostCredentialUnavailable)?;
            let grant =
                extract_vibe_oidc_grant(&root).ok_or(VmRelayError::HostCredentialUnavailable)?;
            let deadline = match grant.expires_at_millis {
                Some(expires_at) => {
                    if expires_at <= now + GRANT_MARGIN_MILLIS {
                        return Err(VmRelayError::HostCredentialUnavailable);
                    }
                    expires_at.min(now + MAX_RELAY_LIFETIME_MILLIS)
                }
                None => now + MAX_RELAY_LIFETIME_MILLIS,
            };
            let mut extra_headers = Vec::new();
            if let Some(org_id) = grant.organization_id {
                let value = HeaderValue::from_str(&org_id)
                    .map_err(|_| VmRelayError::HostCredentialUnavailable)?;
                extra_headers.push((HeaderName::from_static(ORGANIZATION_ID_HEADER), value));
            }
            if let Some(ws_id) = grant.workspace_id {
                let value = HeaderValue::from_str(&ws_id)
                    .map_err(|_| VmRelayError::HostCredentialUnavailable)?;
                extra_headers.push((HeaderName::from_static(WORKSPACE_ID_HEADER), value));
            }
            let upstream_base_url = resolve_vibe_api_base(&home);
            session.verify_active()?;
            Ok(Custody {
                upstream_base_url,
                dialect: WireFormat::OpenAiChatCompletions,
                upstream_auth: RelayUpstreamAuth::bearer(grant.bearer),
                allowed_paths: VIBE_ALLOWED_PATHS,
                allowed_path_prefixes: Vec::new(),
                userinfo_upstream_url: None,
                extra_headers,
                deadline_unix_millis: deadline,
                file_guard: Some(CustodyFileGuard::PrivateFile {
                    path: tokens_path,
                    file: Mutex::new(file),
                    identity,
                }),
            })
        }
        (
            AuthKind::ApiKey,
            StoredAccountMaterial::VendorHome | StoredAccountMaterial::CredentialStore,
        ) => {
            let (secret, file_guard) = if let Some((secret, path, file, identity)) =
                try_private_api_key_in_home(
                    data,
                    &home,
                    &["api-key", "mistral_api_key", "api_key", ".api-key"],
                )? {
                (
                    secret,
                    Some(CustodyFileGuard::PrivateFile {
                        path,
                        file: Mutex::new(file),
                        identity,
                    }),
                )
            } else if account.material == StoredAccountMaterial::CredentialStore {
                (
                    read_credential_store_api_key(&binding.provider_id, &binding.account_id)?,
                    None,
                )
            } else {
                return Err(VmRelayError::HostCredentialUnavailable);
            };
            let upstream_base_url = resolve_vibe_api_base(&home);
            session.verify_active()?;
            Ok(Custody {
                upstream_base_url,
                dialect: WireFormat::OpenAiChatCompletions,
                upstream_auth: RelayUpstreamAuth::bearer(secret),
                allowed_paths: VIBE_ALLOWED_PATHS,
                allowed_path_prefixes: Vec::new(),
                userinfo_upstream_url: None,
                extra_headers: Vec::new(),
                deadline_unix_millis: now + MAX_RELAY_LIFETIME_MILLIS,
                file_guard,
            })
        }
        _ => Err(VmRelayError::HostSignInRequired),
    }
}

fn extract_jwt_exp_unix_millis(token: &str) -> Result<Option<u64>, VmRelayError> {
    let mut parts = token.split('.');
    let (Some(header_b64), Some(payload_b64), Some(sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Ok(None);
    };
    if header_b64.is_empty() || payload_b64.is_empty() || sig_b64.is_empty() {
        return Err(VmRelayError::HostCredentialUnavailable);
    }
    let header_trimmed = header_b64.trim_end_matches('=');
    let Ok(header_bytes) =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(header_trimmed.as_bytes())
    else {
        return Ok(None);
    };
    let header_bytes = Zeroizing::new(header_bytes);
    let Ok(Value::Object(_)) = serde_json::from_slice::<Value>(&header_bytes) else {
        return Ok(None);
    };
    let payload_trimmed = payload_b64.trim_end_matches('=');
    let payload_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload_trimmed.as_bytes())
        .map_err(|_| VmRelayError::HostCredentialUnavailable)?;
    let payload_bytes = Zeroizing::new(payload_bytes);
    let Value::Object(payload) = serde_json::from_slice::<Value>(&payload_bytes)
        .map_err(|_| VmRelayError::HostCredentialUnavailable)?
    else {
        return Err(VmRelayError::HostCredentialUnavailable);
    };
    match payload.get("exp") {
        None | Some(Value::Null) => Ok(None),
        Some(raw) => {
            let secs = raw
                .as_u64()
                .filter(|secs| *secs > 0)
                .or_else(|| {
                    raw.as_f64()
                        .filter(|v| v.is_finite() && *v > 0.0 && *v <= u64::MAX as f64)
                        .map(|v| v as u64)
                })
                .ok_or(VmRelayError::HostCredentialUnavailable)?;
            secs.checked_mul(1_000)
                .map(Some)
                .ok_or(VmRelayError::HostCredentialUnavailable)
        }
    }
}

fn read_codex_auth_json_api_key(
    path: &Path,
) -> Result<(Secret, File, PrivateFileIdentity), VmRelayError> {
    let mut file =
        open_credential_file(path).map_err(|_| VmRelayError::HostCredentialUnavailable)?;
    let (raw_bytes, identity) = read_private_file_bytes(&mut file)?;
    let bytes = Zeroizing::new(raw_bytes);
    let root = serde_json::from_slice::<Value>(&bytes)
        .map_err(|_| VmRelayError::HostCredentialUnavailable)?;
    let raw_key = root
        .get("OPENAI_API_KEY")
        .and_then(Value::as_str)
        .ok_or(VmRelayError::HostCredentialUnavailable)?;
    if !raw_key
        .bytes()
        .all(|byte| byte.is_ascii_graphic() || byte == b' ')
    {
        return Err(VmRelayError::HostCredentialUnavailable);
    }
    let trimmed = raw_key.trim();
    if !validate_secret_header_value(trimmed.as_bytes()) {
        return Err(VmRelayError::HostCredentialUnavailable);
    }
    let mut secret_bytes = Zeroizing::new(trimmed.as_bytes().to_vec());
    Ok((
        Secret::new(std::mem::take(&mut *secret_bytes)),
        file,
        identity,
    ))
}

fn codex_custody(
    session: &VmCamSession,
    data: &Path,
    account: &StoredAccountMetadata,
) -> Result<Custody, VmRelayError> {
    let binding = session.binding();
    let home =
        crate::providers::managed_account_dir(data, &binding.provider_id, &binding.account_id);
    let now = now_unix_millis().map_err(|_| VmRelayError::HostCredentialUnavailable)?;
    match (account.auth_kind, account.material) {
        (AuthKind::OAuth, StoredAccountMaterial::VendorHome) => {
            require_private_managed_home(data, &home)
                .map_err(|_| VmRelayError::HostSignInRequired)?;
            let auth_path = home.join("auth.json");
            let mut file = open_credential_file(&auth_path)
                .map_err(|_| VmRelayError::HostCredentialUnavailable)?;
            let (raw_bytes, identity) = read_private_file_bytes(&mut file)?;
            let bytes = Zeroizing::new(raw_bytes);
            let root = serde_json::from_slice::<Value>(&bytes)
                .map_err(|_| VmRelayError::HostCredentialUnavailable)?;
            let tokens = root
                .get("tokens")
                .and_then(Value::as_object)
                .ok_or(VmRelayError::HostCredentialUnavailable)?;
            let raw_access_token = tokens
                .get("access_token")
                .and_then(Value::as_str)
                .ok_or(VmRelayError::HostCredentialUnavailable)?;
            if !validate_secret_header_value(raw_access_token.as_bytes()) {
                return Err(VmRelayError::HostCredentialUnavailable);
            }
            let deadline = match extract_jwt_exp_unix_millis(raw_access_token)? {
                Some(exp_millis) => {
                    if exp_millis <= now.saturating_add(OAUTH_EXPIRY_SKEW_MILLIS) {
                        return Err(VmRelayError::HostCredentialUnavailable);
                    }
                    exp_millis.min(now + MAX_RELAY_LIFETIME_MILLIS)
                }
                None => now + MAX_RELAY_LIFETIME_MILLIS,
            };
            let mut extra_headers = Vec::new();
            match tokens.get("account_id") {
                None | Some(Value::Null) => {}
                Some(Value::String(raw_id)) if raw_id.is_empty() => {}
                Some(Value::String(raw_id)) => {
                    let valid = validate_tenant_header(Some(&Value::String(raw_id.clone())))
                        .filter(|trimmed| trimmed == raw_id)
                        .ok_or(VmRelayError::HostCredentialUnavailable)?;
                    let value = HeaderValue::from_str(&valid)
                        .map_err(|_| VmRelayError::HostCredentialUnavailable)?;
                    extra_headers.push((HeaderName::from_static(CHATGPT_ACCOUNT_ID_HEADER), value));
                }
                Some(_) => return Err(VmRelayError::HostCredentialUnavailable),
            }
            let mut token_bytes = Zeroizing::new(raw_access_token.as_bytes().to_vec());
            let bearer = Secret::new(std::mem::take(&mut *token_bytes));
            session.verify_active()?;
            Ok(Custody {
                upstream_base_url: CODEX_CHATGPT_API_BASE_URL.to_owned(),
                dialect: WireFormat::OpenAiResponses,
                upstream_auth: RelayUpstreamAuth::bearer(bearer),
                allowed_paths: &[],
                allowed_path_prefixes: CODEX_OAUTH_ALLOWED_PREFIXES
                    .iter()
                    .map(|prefix| (*prefix).to_owned())
                    .collect(),
                userinfo_upstream_url: None,
                extra_headers,
                deadline_unix_millis: deadline,
                file_guard: Some(CustodyFileGuard::Codex {
                    path: auth_path,
                    file: Mutex::new(file),
                    identity,
                }),
            })
        }
        (
            AuthKind::ApiKey,
            StoredAccountMaterial::VendorHome | StoredAccountMaterial::CredentialStore,
        ) => {
            let auth_path = home.join("auth.json");
            let (secret, file_guard) = match fs::symlink_metadata(&home) {
                Ok(_) => {
                    require_private_managed_home(data, &home)
                        .map_err(|_| VmRelayError::HostCredentialUnavailable)?;
                    match fs::symlink_metadata(&auth_path) {
                        Ok(_) => {
                            let (secret, file, identity) =
                                read_codex_auth_json_api_key(&auth_path)?;
                            (
                                secret,
                                Some(CustodyFileGuard::Codex {
                                    path: auth_path,
                                    file: Mutex::new(file),
                                    identity,
                                }),
                            )
                        }
                        Err(error) if error.kind() == ErrorKind::NotFound => {
                            if let Some((secret, path, file, identity)) =
                                try_private_api_key_in_home(
                                    data,
                                    &home,
                                    &["openai_api_key", "api_key", ".api-key"],
                                )?
                            {
                                (
                                    secret,
                                    Some(CustodyFileGuard::Codex {
                                        path,
                                        file: Mutex::new(file),
                                        identity,
                                    }),
                                )
                            } else if account.material == StoredAccountMaterial::CredentialStore {
                                (
                                    read_credential_store_api_key(
                                        &binding.provider_id,
                                        &binding.account_id,
                                    )?,
                                    None,
                                )
                            } else {
                                return Err(VmRelayError::HostCredentialUnavailable);
                            }
                        }
                        Err(_) => return Err(VmRelayError::HostCredentialUnavailable),
                    }
                }
                Err(error) if error.kind() == ErrorKind::NotFound => {
                    if account.material == StoredAccountMaterial::CredentialStore {
                        (
                            read_credential_store_api_key(
                                &binding.provider_id,
                                &binding.account_id,
                            )?,
                            None,
                        )
                    } else {
                        return Err(VmRelayError::HostCredentialUnavailable);
                    }
                }
                Err(_) => return Err(VmRelayError::HostCredentialUnavailable),
            };
            session.verify_active()?;
            Ok(Custody {
                upstream_base_url: CODEX_OPENAI_API_BASE_URL.to_owned(),
                dialect: WireFormat::OpenAiResponses,
                upstream_auth: RelayUpstreamAuth::bearer(secret),
                allowed_paths: CODEX_API_KEY_ALLOWED_PATHS,
                allowed_path_prefixes: Vec::new(),
                userinfo_upstream_url: None,
                extra_headers: Vec::new(),
                deadline_unix_millis: now + MAX_RELAY_LIFETIME_MILLIS,
                file_guard,
            })
        }
        _ => Err(VmRelayError::HostSignInRequired),
    }
}

fn require_private_antigravity_token_dir(
    data: &Path,
    home: &Path,
) -> Result<PathBuf, VmRelayError> {
    require_private_managed_home(data, home).map_err(|_| VmRelayError::HostSignInRequired)?;
    for rel in [".gemini", ".gemini/antigravity-cli"] {
        let dir = home.join(rel);
        let meta =
            fs::symlink_metadata(&dir).map_err(|_| VmRelayError::HostCredentialUnavailable)?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(VmRelayError::HostCredentialUnavailable);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            // SAFETY: `geteuid` has no preconditions and returns the effective UID.
            if meta.uid() != unsafe { libc::geteuid() } {
                return Err(VmRelayError::HostCredentialUnavailable);
            }
        }
    }
    Ok(home.join(ANTIGRAVITY_TOKEN_RELATIVE_PATH))
}

fn read_antigravity_oauth_token(
    token_path: &Path,
) -> Result<(Secret, Option<u64>, File, PrivateFileIdentity), VmRelayError> {
    let mut file =
        open_credential_file(token_path).map_err(|_| VmRelayError::HostCredentialUnavailable)?;
    let (raw_bytes, identity) = read_private_file_bytes(&mut file)?;
    let bytes = Zeroizing::new(raw_bytes);
    let root = serde_json::from_slice::<Value>(&bytes)
        .map_err(|_| VmRelayError::HostCredentialUnavailable)?;
    let token_obj = root
        .get("token")
        .and_then(Value::as_object)
        .ok_or(VmRelayError::HostCredentialUnavailable)?;
    let raw_access_token = token_obj
        .get("access_token")
        .and_then(Value::as_str)
        .ok_or(VmRelayError::HostCredentialUnavailable)?;
    if !validate_secret_header_value(raw_access_token.as_bytes()) {
        return Err(VmRelayError::HostCredentialUnavailable);
    }
    let expiry_millis = match token_obj.get("expiry") {
        None | Some(Value::Null) => None,
        Some(Value::String(raw_expiry)) => {
            let parsed = OffsetDateTime::parse(raw_expiry.trim(), &Rfc3339)
                .map_err(|_| VmRelayError::HostCredentialUnavailable)?;
            let millis = parsed.unix_timestamp_nanos() / 1_000_000;
            let millis_u64 =
                u64::try_from(millis).map_err(|_| VmRelayError::HostCredentialUnavailable)?;
            Some(millis_u64)
        }
        Some(_) => return Err(VmRelayError::HostCredentialUnavailable),
    };
    let mut token_bytes = Zeroizing::new(raw_access_token.as_bytes().to_vec());
    let bearer = Secret::new(std::mem::take(&mut *token_bytes));
    Ok((bearer, expiry_millis, file, identity))
}

fn antigravity_refresh_command(program: &Path, home: &Path) -> Command {
    let mut command = Command::new(program);
    command
        .args(["usage", "--json"])
        .current_dir(home)
        .env("HOME", home)
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("XDG_DATA_HOME")
        .env_remove("XDG_STATE_HOME")
        .env_remove("CLOUD_CODE_URL")
        .env_remove("USER_INFO_OVERRIDE_URL")
        .env("AGY_CLI_FORCE_FILE_TOKEN_STORAGE", "1")
        .env("NO_COLOR", "1")
        .env("TERM", "dumb")
        .env("SSH_CONNECTION", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    command
}

fn refresh_antigravity_token_via_cli(home: &Path) -> bool {
    let Some(program) = crate::providers::resolve_binary_on_path("agy") else {
        return false;
    };
    let mut command = antigravity_refresh_command(&program, home);
    let Ok(mut child) = command.spawn() else {
        return false;
    };
    let deadline = Instant::now() + ANTIGRAVITY_REFRESH_TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(20));
            }
            _ => {
                #[cfg(unix)]
                if let Ok(pgid) = i32::try_from(child.id()) {
                    // SAFETY: `child` was spawned into its own process group (`process_group(0)`)
                    // and has not been reaped yet.
                    unsafe {
                        libc::kill(-pgid, libc::SIGKILL);
                    }
                }
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
        }
    }
}

fn antigravity_custody(
    session: &VmCamSession,
    data: &Path,
    account: &StoredAccountMetadata,
    mode: CustodyMode<'_>,
) -> Result<Custody, VmRelayError> {
    let binding = session.binding();
    let home =
        crate::providers::managed_account_dir(data, &binding.provider_id, &binding.account_id);
    if account.auth_kind != AuthKind::OAuth || account.material != StoredAccountMaterial::VendorHome
    {
        return Err(VmRelayError::HostSignInRequired);
    }
    let token_path = require_private_antigravity_token_dir(data, &home)?;
    let (mut bearer, mut expiry_millis, mut file, mut identity) =
        read_antigravity_oauth_token(&token_path)?;
    let mut now = now_unix_millis().map_err(|_| VmRelayError::HostCredentialUnavailable)?;
    let is_expired_or_skewed =
        expiry_millis.is_some_and(|exp| exp <= now.saturating_add(OAUTH_EXPIRY_SKEW_MILLIS));
    if is_expired_or_skewed {
        if matches!(mode, CustodyMode::OfflineAssessment) || cfg!(test) {
            return Err(VmRelayError::HostCredentialUnavailable);
        }
        session.verify_active()?;
        if !refresh_antigravity_token_via_cli(&home) {
            return Err(VmRelayError::HostCredentialUnavailable);
        }
        let refreshed_path = require_private_antigravity_token_dir(data, &home)?;
        let (refreshed_bearer, refreshed_expiry, refreshed_file, refreshed_identity) =
            read_antigravity_oauth_token(&refreshed_path)?;
        now = now_unix_millis().map_err(|_| VmRelayError::HostCredentialUnavailable)?;
        if refreshed_expiry.is_some_and(|exp| exp <= now.saturating_add(OAUTH_EXPIRY_SKEW_MILLIS)) {
            return Err(VmRelayError::HostCredentialUnavailable);
        }
        bearer = refreshed_bearer;
        expiry_millis = refreshed_expiry;
        file = refreshed_file;
        identity = refreshed_identity;
    }
    let deadline = match expiry_millis {
        Some(exp) => exp.min(now + MAX_RELAY_LIFETIME_MILLIS),
        None => now + MAX_RELAY_LIFETIME_MILLIS,
    };
    session.verify_active()?;
    Ok(Custody {
        upstream_base_url: ANTIGRAVITY_API_BASE_URL.to_owned(),
        dialect: WireFormat::GeminiGenerateContent,
        upstream_auth: RelayUpstreamAuth::bearer(bearer),
        allowed_paths: &[],
        allowed_path_prefixes: ANTIGRAVITY_ALLOWED_PREFIXES
            .iter()
            .map(|prefix| (*prefix).to_owned())
            .collect(),
        userinfo_upstream_url: Some(ANTIGRAVITY_USERINFO_URL.to_owned()),
        extra_headers: Vec::new(),
        deadline_unix_millis: deadline,
        file_guard: Some(CustodyFileGuard::Antigravity {
            path: token_path,
            file: Mutex::new(file),
            identity,
        }),
    })
}

/// Exchanged Copilot session token and validated API origin.
pub(crate) struct CopilotSessionToken {
    pub(crate) token: Secret,
    pub(crate) api_base_url: String,
    pub(crate) expires_at_millis: u64,
}

fn validate_copilot_api_endpoint(raw: &str, allow_loopback: bool) -> Option<String> {
    let trimmed = raw.trim();
    let url = reqwest::Url::parse(trimmed).ok()?;
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || !matches!(url.path(), "" | "/")
    {
        return None;
    }
    let host = url.host_str()?;
    match url.scheme() {
        "https" => {
            if url.port().is_some() {
                return None;
            }
            let bare = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
            let valid_copilot_host = bare == "api.githubcopilot.com"
                || bare
                    .strip_suffix(".githubcopilot.com")
                    .is_some_and(|prefix| {
                        !prefix.is_empty()
                            && prefix.split('.').all(|label| {
                                !label.is_empty()
                                    && !label.starts_with('-')
                                    && !label.ends_with('-')
                                    && label
                                        .bytes()
                                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                            })
                    });
            if !valid_copilot_host {
                return None;
            }
        }
        "http" if allow_loopback => {
            if !crate::relay::endpoint_host_is_loopback(&url) {
                return None;
            }
        }
        _ => return None,
    }
    let canonical = format!("{}/", url.as_str().trim_end_matches('/'));
    Some(canonical)
}

/// Exchange a GitHub OAuth/PAT token on the host for a short-lived Copilot
/// session token via `GET /copilot_internal/v2/token`.
///
/// The raw GitHub token never leaves the host or reaches `api.githubcopilot.com`.
pub(crate) fn exchange_copilot_session_token_blocking(
    github_token: &Secret,
    exchange_url_override: Option<&str>,
    timeout: Duration,
) -> Result<CopilotSessionToken, VmRelayError> {
    use crate::providers::claude_code::claude_oauth::is_loopback_url;

    let (exchange_url, allow_loopback) = match exchange_url_override {
        Some(url) => {
            if !is_loopback_url(url) {
                return Err(VmRelayError::HostCredentialUnavailable);
            }
            (url.to_owned(), true)
        }
        None => (GITHUB_COPILOT_TOKEN_EXCHANGE_URL.to_owned(), false),
    };
    let raw_token = std::str::from_utf8(github_token.expose())
        .map_err(|_| VmRelayError::HostCredentialUnavailable)?;
    if !validate_secret_header_value(raw_token.as_bytes()) {
        return Err(VmRelayError::HostCredentialUnavailable);
    }
    let auth_header_text = Zeroizing::new(format!("token {raw_token}"));
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name("copilot-token-exchange".into())
        .spawn(move || {
            let result = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|_| VmRelayError::HostCredentialUnavailable)
                .and_then(|runtime| {
                    runtime.block_on(async move {
                        tokio::time::timeout(timeout, async move {
                            let mut auth_val =
                                reqwest::header::HeaderValue::from_str(&auth_header_text)
                                    .map_err(|_| VmRelayError::HostCredentialUnavailable)?;
                            auth_val.set_sensitive(true);
                            let mut builder = reqwest::Client::builder()
                                .redirect(reqwest::redirect::Policy::none())
                                .retry(reqwest::retry::never());
                            if allow_loopback {
                                builder = builder.no_proxy();
                            }
                            let client = builder
                                .build()
                                .map_err(|_| VmRelayError::HostCredentialUnavailable)?;
                            let mut response = client
                                .get(&exchange_url)
                                .header(reqwest::header::AUTHORIZATION, auth_val)
                                .header(reqwest::header::ACCEPT, "application/json")
                                .header(reqwest::header::USER_AGENT, COPILOT_EXCHANGE_USER_AGENT)
                                .send()
                                .await
                                .map_err(|_| VmRelayError::HostCredentialUnavailable)?;
                            if response.status() != reqwest::StatusCode::OK {
                                return Err(VmRelayError::HostCredentialUnavailable);
                            }
                            let mut body = Zeroizing::new(Vec::new());
                            while let Some(chunk) = response
                                .chunk()
                                .await
                                .map_err(|_| VmRelayError::HostCredentialUnavailable)?
                            {
                                if body.len().saturating_add(chunk.len())
                                    > MAX_COPILOT_EXCHANGE_BYTES
                                {
                                    return Err(VmRelayError::HostCredentialUnavailable);
                                }
                                body.extend_from_slice(&chunk);
                            }
                            Ok(body)
                        })
                        .await
                        .map_err(|_| VmRelayError::HostCredentialUnavailable)?
                    })
                });
            let _ = sender.send(result);
        })
        .map_err(|_| VmRelayError::HostCredentialUnavailable)?;
    let body = receiver
        .recv_timeout(timeout + Duration::from_millis(500))
        .map_err(|_| VmRelayError::HostCredentialUnavailable)??;
    let parsed = serde_json::from_slice::<Value>(&body)
        .map_err(|_| VmRelayError::HostCredentialUnavailable)?;
    let root = parsed
        .as_object()
        .ok_or(VmRelayError::HostCredentialUnavailable)?;
    let raw_session_token = root
        .get("token")
        .and_then(Value::as_str)
        .ok_or(VmRelayError::HostCredentialUnavailable)?;
    if !validate_secret_header_value(raw_session_token.as_bytes()) {
        return Err(VmRelayError::HostCredentialUnavailable);
    }
    let expires_at_secs = root
        .get("expires_at")
        .and_then(Value::as_u64)
        .filter(|secs| *secs > 0)
        .ok_or(VmRelayError::HostCredentialUnavailable)?;
    let expires_at_millis = expires_at_secs
        .checked_mul(1_000)
        .ok_or(VmRelayError::HostCredentialUnavailable)?;
    let now = now_unix_millis().map_err(|_| VmRelayError::HostCredentialUnavailable)?;
    if expires_at_millis <= now.saturating_add(GRANT_MARGIN_MILLIS) {
        return Err(VmRelayError::HostCredentialUnavailable);
    }
    let raw_api_endpoint = match root
        .get("endpoints")
        .and_then(Value::as_object)
        .and_then(|endpoints| endpoints.get("api"))
    {
        None | Some(Value::Null) => GITHUB_COPILOT_DEFAULT_API_BASE_URL,
        Some(Value::String(raw)) => raw.as_str(),
        Some(_) => return Err(VmRelayError::HostCredentialUnavailable),
    };
    let api_base_url = validate_copilot_api_endpoint(raw_api_endpoint, allow_loopback)
        .ok_or(VmRelayError::HostCredentialUnavailable)?;
    let mut token_bytes = Zeroizing::new(raw_session_token.as_bytes().to_vec());
    Ok(CopilotSessionToken {
        token: Secret::new(std::mem::take(&mut *token_bytes)),
        api_base_url,
        expires_at_millis,
    })
}

fn parse_grok_expires_at_millis(value: Option<&Value>) -> Result<Option<u64>, VmRelayError> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(raw)) => {
            let parsed = OffsetDateTime::parse(raw.trim(), &Rfc3339)
                .map_err(|_| VmRelayError::HostCredentialUnavailable)?;
            let millis = parsed.unix_timestamp_nanos() / 1_000_000;
            u64::try_from(millis)
                .map(Some)
                .map_err(|_| VmRelayError::HostCredentialUnavailable)
        }
        Some(Value::Number(num)) => {
            if let Some(val) = num.as_u64() {
                if val == 0 {
                    return Err(VmRelayError::HostCredentialUnavailable);
                }
                let millis = if val > 100_000_000_000 {
                    val
                } else {
                    val.checked_mul(1_000)
                        .ok_or(VmRelayError::HostCredentialUnavailable)?
                };
                return Ok(Some(millis));
            }
            let val = num
                .as_f64()
                .filter(|v| v.is_finite() && *v > 0.0)
                .ok_or(VmRelayError::HostCredentialUnavailable)?;
            let millis = if val > 1.0e11 { val } else { val * 1000.0 };
            if !millis.is_finite() || millis <= 0.0 || millis > u64::MAX as f64 {
                return Err(VmRelayError::HostCredentialUnavailable);
            }
            Ok(Some(millis as u64))
        }
        Some(_) => Err(VmRelayError::HostCredentialUnavailable),
    }
}

fn extract_header_safe_string_field(raw: &str) -> Option<Secret> {
    if !raw
        .bytes()
        .all(|byte| byte.is_ascii_graphic() || byte == b' ')
    {
        return None;
    }
    let trimmed = raw.trim();
    if !validate_secret_header_value(trimmed.as_bytes()) {
        return None;
    }
    let mut bytes = Zeroizing::new(trimmed.as_bytes().to_vec());
    Some(Secret::new(std::mem::take(&mut *bytes)))
}

fn grok_custody(
    session: &VmCamSession,
    data: &Path,
    account: &StoredAccountMetadata,
) -> Result<Custody, VmRelayError> {
    let binding = session.binding();
    let home =
        crate::providers::managed_account_dir(data, &binding.provider_id, &binding.account_id);
    let now = now_unix_millis().map_err(|_| VmRelayError::HostCredentialUnavailable)?;
    if !matches!(
        (account.auth_kind, account.material),
        (
            AuthKind::OAuth | AuthKind::ApiKey,
            StoredAccountMaterial::VendorHome | StoredAccountMaterial::CredentialStore
        )
    ) {
        return Err(VmRelayError::HostSignInRequired);
    }

    if account.material == StoredAccountMaterial::VendorHome {
        require_private_managed_home(data, &home).map_err(|_| VmRelayError::HostSignInRequired)?;
    }

    let auth_path = home.join("auth.json");
    match fs::symlink_metadata(&auth_path) {
        Ok(_) => {
            if account.material != StoredAccountMaterial::VendorHome {
                require_private_managed_home(data, &home)
                    .map_err(|_| VmRelayError::HostCredentialUnavailable)?;
            }
            let mut file = open_credential_file(&auth_path)
                .map_err(|_| VmRelayError::HostCredentialUnavailable)?;
            let (raw_bytes, identity) = read_private_file_bytes(&mut file)?;
            let bytes = Zeroizing::new(raw_bytes);
            let root = serde_json::from_slice::<Value>(&bytes)
                .map_err(|_| VmRelayError::HostCredentialUnavailable)?;
            let map = root
                .as_object()
                .ok_or(VmRelayError::HostCredentialUnavailable)?;

            let mut scopes: Vec<&String> = map.keys().collect();
            scopes.sort();

            for scope in &scopes {
                if matches!(
                    scope.as_str(),
                    "xai::api_key" | "https://accounts.x.ai/sign-in"
                ) {
                    continue;
                }
                let Some(entry) = map.get(*scope).and_then(Value::as_object) else {
                    continue;
                };
                let token_field = entry
                    .get("key")
                    .or_else(|| entry.get("access_token"))
                    .and_then(Value::as_str);
                let Some(raw_token) = token_field else {
                    continue;
                };
                let secret = extract_header_safe_string_field(raw_token)
                    .ok_or(VmRelayError::HostCredentialUnavailable)?;
                let deadline = match parse_grok_expires_at_millis(entry.get("expires_at"))? {
                    Some(exp_millis) => {
                        if exp_millis <= now.saturating_add(GRANT_MARGIN_MILLIS) {
                            return Err(VmRelayError::HostCredentialUnavailable);
                        }
                        exp_millis.min(now + MAX_RELAY_LIFETIME_MILLIS)
                    }
                    None => now + MAX_RELAY_LIFETIME_MILLIS,
                };
                session.verify_active()?;
                return Ok(Custody {
                    upstream_base_url: GROK_OIDC_API_BASE_URL.to_owned(),
                    dialect: WireFormat::OpenAiChatCompletions,
                    upstream_auth: RelayUpstreamAuth::bearer(secret),
                    allowed_paths: GROK_ALLOWED_PATHS,
                    allowed_path_prefixes: Vec::new(),
                    userinfo_upstream_url: None,
                    extra_headers: Vec::new(),
                    deadline_unix_millis: deadline,
                    file_guard: Some(CustodyFileGuard::PrivateFile {
                        path: auth_path,
                        file: Mutex::new(file),
                        identity,
                    }),
                });
            }

            if let Some(api_entry) = map.get("xai::api_key") {
                let raw_key = match api_entry {
                    Value::String(s) => Some(s.as_str()),
                    Value::Object(obj) => obj
                        .get("key")
                        .or_else(|| obj.get("api_key"))
                        .and_then(Value::as_str),
                    _ => None,
                };
                if let Some(raw_key) = raw_key {
                    let secret = extract_header_safe_string_field(raw_key)
                        .ok_or(VmRelayError::HostCredentialUnavailable)?;
                    session.verify_active()?;
                    return Ok(Custody {
                        upstream_base_url: GROK_API_KEY_BASE_URL.to_owned(),
                        dialect: WireFormat::OpenAiChatCompletions,
                        upstream_auth: RelayUpstreamAuth::bearer(secret),
                        allowed_paths: GROK_ALLOWED_PATHS,
                        allowed_path_prefixes: Vec::new(),
                        userinfo_upstream_url: None,
                        extra_headers: Vec::new(),
                        deadline_unix_millis: now + MAX_RELAY_LIFETIME_MILLIS,
                        file_guard: Some(CustodyFileGuard::PrivateFile {
                            path: auth_path,
                            file: Mutex::new(file),
                            identity,
                        }),
                    });
                }
            }
        }
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(_) => return Err(VmRelayError::HostCredentialUnavailable),
    }

    if let Some((secret, path, file, identity)) =
        try_private_api_key_in_home(data, &home, &["api-key", "api_key", ".api-key"])?
    {
        session.verify_active()?;
        return Ok(Custody {
            upstream_base_url: GROK_API_KEY_BASE_URL.to_owned(),
            dialect: WireFormat::OpenAiChatCompletions,
            upstream_auth: RelayUpstreamAuth::bearer(secret),
            allowed_paths: GROK_ALLOWED_PATHS,
            allowed_path_prefixes: Vec::new(),
            userinfo_upstream_url: None,
            extra_headers: Vec::new(),
            deadline_unix_millis: now + MAX_RELAY_LIFETIME_MILLIS,
            file_guard: Some(CustodyFileGuard::PrivateFile {
                path,
                file: Mutex::new(file),
                identity,
            }),
        });
    }

    if account.auth_kind == AuthKind::ApiKey
        && account.material == StoredAccountMaterial::CredentialStore
    {
        let secret = read_credential_store_api_key(&binding.provider_id, &binding.account_id)?;
        session.verify_active()?;
        return Ok(Custody {
            upstream_base_url: GROK_API_KEY_BASE_URL.to_owned(),
            dialect: WireFormat::OpenAiChatCompletions,
            upstream_auth: RelayUpstreamAuth::bearer(secret),
            allowed_paths: GROK_ALLOWED_PATHS,
            allowed_path_prefixes: Vec::new(),
            userinfo_upstream_url: None,
            extra_headers: Vec::new(),
            deadline_unix_millis: now + MAX_RELAY_LIFETIME_MILLIS,
            file_guard: None,
        });
    }

    Err(VmRelayError::HostCredentialUnavailable)
}

fn deepseek_custody(
    session: &VmCamSession,
    data: &Path,
    account: &StoredAccountMetadata,
) -> Result<Custody, VmRelayError> {
    let binding = session.binding();
    let home =
        crate::providers::managed_account_dir(data, &binding.provider_id, &binding.account_id);
    let now = now_unix_millis().map_err(|_| VmRelayError::HostCredentialUnavailable)?;
    if account.auth_kind != AuthKind::ApiKey
        || !matches!(
            account.material,
            StoredAccountMaterial::VendorHome | StoredAccountMaterial::CredentialStore
        )
    {
        return Err(VmRelayError::HostSignInRequired);
    }
    let (secret, file_guard) = if let Some((secret, path, file, identity)) =
        try_private_api_key_in_home(data, &home, &["api-key", "api_key", ".api-key"])?
    {
        (
            secret,
            Some(CustodyFileGuard::PrivateFile {
                path,
                file: Mutex::new(file),
                identity,
            }),
        )
    } else if account.material == StoredAccountMaterial::CredentialStore {
        (
            read_credential_store_api_key(&binding.provider_id, &binding.account_id)?,
            None,
        )
    } else {
        return Err(VmRelayError::HostCredentialUnavailable);
    };
    session.verify_active()?;
    Ok(Custody {
        upstream_base_url: DEEPSEEK_API_BASE_URL.to_owned(),
        dialect: WireFormat::OpenAiChatCompletions,
        upstream_auth: RelayUpstreamAuth::bearer(secret),
        allowed_paths: DEEPSEEK_ALLOWED_PATHS,
        allowed_path_prefixes: Vec::new(),
        userinfo_upstream_url: None,
        extra_headers: Vec::new(),
        deadline_unix_millis: now + MAX_RELAY_LIFETIME_MILLIS,
        file_guard,
    })
}

fn github_copilot_custody(
    session: &VmCamSession,
    data: &Path,
    account: &StoredAccountMetadata,
    mode: CustodyMode<'_>,
) -> Result<Custody, VmRelayError> {
    let binding = session.binding();
    let home =
        crate::providers::managed_account_dir(data, &binding.provider_id, &binding.account_id);
    let now = now_unix_millis().map_err(|_| VmRelayError::HostCredentialUnavailable)?;
    let candidates: &[&str] = match (account.auth_kind, account.material) {
        (
            AuthKind::OAuth,
            StoredAccountMaterial::VendorHome | StoredAccountMaterial::CredentialStore,
        ) => &["oauth-token", "api-key", "api_key", ".api-key"],
        (
            AuthKind::ApiKey,
            StoredAccountMaterial::VendorHome | StoredAccountMaterial::CredentialStore,
        ) => &["api-key", "oauth-token", "api_key", ".api-key"],
        _ => return Err(VmRelayError::HostSignInRequired),
    };
    let (github_token, file_guard) = if let Some((secret, path, file, identity)) =
        try_private_api_key_in_home(data, &home, candidates)?
    {
        (
            secret,
            Some(CustodyFileGuard::PrivateFile {
                path,
                file: Mutex::new(file),
                identity,
            }),
        )
    } else if account.material == StoredAccountMaterial::CredentialStore {
        (
            read_credential_store_api_key(&binding.provider_id, &binding.account_id)?,
            None,
        )
    } else {
        return Err(VmRelayError::HostCredentialUnavailable);
    };

    session.verify_active()?;
    let (copilot_session_token, upstream_base_url, deadline) = match mode {
        CustodyMode::OfflineAssessment => (
            Secret::new(b"offline-assessment-only".to_vec()),
            GITHUB_COPILOT_DEFAULT_API_BASE_URL.to_owned(),
            now + MAX_RELAY_LIFETIME_MILLIS,
        ),
        CustodyMode::LiveRelay {
            oauth_token_url_override,
        } => {
            let exchanged = exchange_copilot_session_token_blocking(
                &github_token,
                oauth_token_url_override,
                COPILOT_EXCHANGE_TIMEOUT,
            )?;
            let post_now =
                now_unix_millis().map_err(|_| VmRelayError::HostCredentialUnavailable)?;
            if exchanged.expires_at_millis <= post_now.saturating_add(GRANT_MARGIN_MILLIS) {
                return Err(VmRelayError::HostCredentialUnavailable);
            }
            let deadline = exchanged
                .expires_at_millis
                .saturating_sub(GRANT_MARGIN_MILLIS)
                .min(post_now.saturating_add(MAX_RELAY_LIFETIME_MILLIS));
            (exchanged.token, exchanged.api_base_url, deadline)
        }
    };

    session.verify_active()?;
    let extra_headers = vec![
        (
            HeaderName::from_static(COPILOT_INTEGRATION_ID_HEADER),
            HeaderValue::from_static("vscode-chat"),
        ),
        (
            HeaderName::from_static(COPILOT_EDITOR_VERSION_HEADER),
            HeaderValue::from_static("vscode/1.99.0"),
        ),
        (
            HeaderName::from_static(COPILOT_OPENAI_INTENT_HEADER),
            HeaderValue::from_static("conversation-panel"),
        ),
    ];
    Ok(Custody {
        upstream_base_url,
        dialect: WireFormat::OpenAiChatCompletions,
        upstream_auth: RelayUpstreamAuth::bearer(copilot_session_token),
        allowed_paths: GITHUB_COPILOT_ALLOWED_PATHS,
        allowed_path_prefixes: Vec::new(),
        userinfo_upstream_url: None,
        extra_headers,
        deadline_unix_millis: deadline,
        file_guard,
    })
}

fn fireworks_nexus_custody(
    session: &VmCamSession,
    data: &Path,
    account: &StoredAccountMetadata,
) -> Result<Custody, VmRelayError> {
    use crate::providers::fireworks_nexus;
    if account.material != StoredAccountMaterial::VendorHome
        || !matches!(account.auth_kind, AuthKind::ApiKey | AuthKind::OAuth)
    {
        return Err(VmRelayError::HostSignInRequired);
    }
    let unavailable = VmRelayError::HostCredentialUnavailable;
    let home = crate::providers::managed_account_dir(data, FIREWORKS_NEXUS, &account.id);
    fireworks_nexus::check_home(data, &home, false)
        .map_err(|_| VmRelayError::HostCredentialUnavailable)?
        .then_some(())
        .ok_or(unavailable)?;
    let (path, mut file) = fireworks_nexus::credential_source(&home)
        .map_err(|_| VmRelayError::HostCredentialUnavailable)?
        .ok_or(VmRelayError::HostCredentialUnavailable)?;
    let (bytes, identity) = read_private_file_bytes(&mut file)?;
    let mut key = fireworks_nexus::decode_credential(&path, Zeroizing::new(bytes))
        .map_err(|_| VmRelayError::HostCredentialUnavailable)?;
    session.verify_active()?;
    Ok(Custody {
        upstream_base_url: FIREWORKS_INFERENCE_API_BASE_URL.into(),
        dialect: WireFormat::OpenAiChatCompletions,
        upstream_auth: RelayUpstreamAuth::bearer(Secret::new(std::mem::take(&mut *key))),
        allowed_paths: FIREWORKS_ALLOWED_PATHS,
        allowed_path_prefixes: vec![],
        userinfo_upstream_url: None,
        extra_headers: vec![],
        deadline_unix_millis: now_unix_millis()
            .map_err(|_| VmRelayError::HostCredentialUnavailable)?
            + MAX_RELAY_LIFETIME_MILLIS,
        file_guard: Some(CustodyFileGuard::PrivateFile {
            path,
            file: Mutex::new(file),
            identity,
        }),
    })
}

fn opencode_custody(
    session: &VmCamSession,
    data: &Path,
    account: &StoredAccountMetadata,
) -> Result<Custody, VmRelayError> {
    let binding = session.binding();
    let home =
        crate::providers::managed_account_dir(data, &binding.provider_id, &binding.account_id);
    let now = now_unix_millis().map_err(|_| VmRelayError::HostCredentialUnavailable)?;
    if account.auth_kind != AuthKind::ApiKey
        || !matches!(
            account.material,
            StoredAccountMaterial::VendorHome | StoredAccountMaterial::CredentialStore
        )
    {
        return Err(VmRelayError::HostSignInRequired);
    }
    let (secret, file_guard) = if let Some((secret, path, file, identity)) =
        try_private_api_key_in_home(data, &home, &["api-key", "api_key", ".api-key"])?
    {
        (
            secret,
            Some(CustodyFileGuard::PrivateFile {
                path,
                file: Mutex::new(file),
                identity,
            }),
        )
    } else if account.material == StoredAccountMaterial::CredentialStore {
        (
            read_credential_store_api_key(&binding.provider_id, &binding.account_id)?,
            None,
        )
    } else {
        return Err(VmRelayError::HostCredentialUnavailable);
    };
    session.verify_active()?;
    Ok(Custody {
        upstream_base_url: OPENCODE_API_BASE_URL.to_owned(),
        dialect: WireFormat::OpenAiChatCompletions,
        upstream_auth: RelayUpstreamAuth::bearer(secret),
        allowed_paths: OPENCODE_ALLOWED_PATHS,
        allowed_path_prefixes: Vec::new(),
        userinfo_upstream_url: None,
        extra_headers: Vec::new(),
        deadline_unix_millis: now + MAX_RELAY_LIFETIME_MILLIS,
        file_guard,
    })
}

/// Verify the bound account's private managed home and current access grant
/// without exposing either. Expired file-backed Claude OAuth grants with a
/// refresh token are refreshed into `.relay-oauth.json` (`0600`) on the host
/// during live relay startup; offline assessments never contact any network
/// endpoint or spawn provider CLIs.
fn account_custody(
    session: &VmCamSession,
    registry: &StoredAccountRegistry,
    mode: CustodyMode<'_>,
) -> Result<Custody, VmRelayError> {
    account_custody_with_auth_kind(session, registry, mode).map(|(_, custody)| custody)
}

fn account_custody_with_auth_kind(
    session: &VmCamSession,
    registry: &StoredAccountRegistry,
    mode: CustodyMode<'_>,
) -> Result<(AuthKind, Custody), VmRelayError> {
    let binding = session.binding();
    if !safe_account_component(&binding.account_id) {
        return Err(VmRelayError::HostSignInRequired);
    }
    let account = registry
        .complete(&binding.provider_id, &binding.account_id)
        .map_err(|_| VmRelayError::HostSignInRequired)?;
    if account.account_incarnation != binding.account_incarnation {
        return Err(VmRelayError::HostSignInRequired);
    }
    if execution_support_for(&binding.provider_id, Some(account.auth_kind))
        != VmCamExecutionSupport::HostBrokerRequired
    {
        return Err(VmRelayError::HostSignInRequired);
    }
    let data = registry
        .metadata_path()
        .parent()
        .ok_or(VmRelayError::HostSignInRequired)?;
    let custody = match binding.provider_id.as_str() {
        CLAUDE_CODE => claude_custody(session, data, &account, mode),
        VIBE_CLI => vibe_custody(session, data, &account),
        CODEX_CLI => codex_custody(session, data, &account),
        ANTIGRAVITY_CLI => antigravity_custody(session, data, &account, mode),
        GROK_CLI => grok_custody(session, data, &account),
        DEEPSEEK_CLI => deepseek_custody(session, data, &account),
        GITHUB_COPILOT => github_copilot_custody(session, data, &account, mode),
        FIREWORKS_NEXUS => fireworks_nexus_custody(session, data, &account),
        OPENCODE_CLI => opencode_custody(session, data, &account),
        _ => Err(VmRelayError::HostSignInRequired),
    }?;
    Ok((account.auth_kind, custody))
}

fn relay_models(catalog: &VmCamCatalog) -> Result<Vec<String>, VmRelayError> {
    let mut models = catalog
        .selectable_model_ids()
        .map(str::to_owned)
        .collect::<Vec<_>>();
    if models.is_empty() {
        return Err(VmRelayError::NoSelectableModel);
    }
    // The pinned native client may issue an auxiliary request alongside the
    // selected primary, but only the model the live catalog designated. This
    // allowlist does not validate auxiliary request shape: it relies on the guest
    // broker to reject auxiliary requests with tools.
    if let Some(auxiliary) = catalog.auxiliary_model_id() {
        if !models.iter().any(|model| model == auxiliary) {
            models.push(auxiliary.to_owned());
        }
    }
    Ok(models)
}

fn relay_token() -> Result<String, VmRelayError> {
    let mut random = [0_u8; 32];
    getrandom::getrandom(&mut random).map_err(|_| VmRelayError::RelayUnavailable)?;
    let token = random.iter().map(|byte| format!("{byte:02x}")).collect();
    random.fill(0);
    Ok(token)
}

/// Secret-free offline proof that a relay could be attached for this catalog now.
pub fn preflight_relay(
    session: &VmCamSession,
    registry: &StoredAccountRegistry,
    catalog: &VmCamCatalog,
) -> Result<u64, VmRelayError> {
    preflight_relay_inner(session, registry, catalog, CustodyMode::OfflineAssessment)
}

/// Test helper: preflight a relay with an explicit loopback OAuth token refresh
/// or Copilot session exchange URL override.
#[doc(hidden)]
pub fn preflight_relay_with_oauth_token_url(
    session: &VmCamSession,
    registry: &StoredAccountRegistry,
    catalog: &VmCamCatalog,
    oauth_token_url_override: &str,
) -> Result<u64, VmRelayError> {
    preflight_relay_inner(
        session,
        registry,
        catalog,
        CustodyMode::LiveRelay {
            oauth_token_url_override: Some(oauth_token_url_override),
        },
    )
}

fn preflight_relay_inner(
    session: &VmCamSession,
    registry: &StoredAccountRegistry,
    catalog: &VmCamCatalog,
    mode: CustodyMode<'_>,
) -> Result<u64, VmRelayError> {
    catalog.validate(
        &authority_id_for(registry.metadata_path()),
        session.binding(),
    )?;
    relay_models(catalog)?;
    Ok(account_custody(session, registry, mode)?.deadline_unix_millis)
}

/// One host relay for one guest run. Dropping it revokes the session lease and
/// stops the loopback listener, which fails the guest run closed.
pub struct VmHostRelay {
    runtime: Option<tokio::runtime::Runtime>,
    server: Option<RelayServer>,
    session: Arc<VmCamSession>,
    deadline_unix_millis: u64,
}

impl VmHostRelay {
    /// Start a host relay for any host-brokerable provider (`claude-code`,
    /// `vibe-cli`, `codex-cli`, `antigravity-cli`, `grok-cli`, `deepseek-cli`,
    /// `github-copilot`, `fireworks-nexus`, or `opencode-cli`) on a private runtime.
    pub fn start_for_provider(
        session: &Arc<VmCamSession>,
        registry: &StoredAccountRegistry,
        catalog: VmCamCatalog,
    ) -> Result<(Self, VmRunPacket), VmRelayError> {
        Self::start_for_provider_inner(session, registry, catalog, None, None, None)
    }

    /// Test helper: start a host relay routed strictly to a local loopback
    /// upstream (`http://127.0.0.1:<port>/`) while exercising real host custody.
    #[doc(hidden)]
    pub fn start_for_provider_with_loopback_upstream(
        session: &Arc<VmCamSession>,
        registry: &StoredAccountRegistry,
        catalog: VmCamCatalog,
        upstream_port: u16,
    ) -> Result<(Self, VmRunPacket), VmRelayError> {
        Self::start_for_provider_with_loopback_endpoints(
            session,
            registry,
            catalog,
            upstream_port,
            None,
        )
    }

    /// Test helper: start a host relay routed strictly to a local loopback
    /// upstream with an explicit loopback OAuth token refresh URL override.
    #[doc(hidden)]
    pub fn start_for_provider_with_loopback_endpoints(
        session: &Arc<VmCamSession>,
        registry: &StoredAccountRegistry,
        catalog: VmCamCatalog,
        upstream_port: u16,
        oauth_token_url_override: Option<&str>,
    ) -> Result<(Self, VmRunPacket), VmRelayError> {
        if upstream_port == 0 {
            return Err(VmRelayError::RelayUnavailable);
        }
        Self::start_for_provider_inner(
            session,
            registry,
            catalog,
            Some(format!("http://127.0.0.1:{upstream_port}/")),
            oauth_token_url_override,
            None,
        )
    }

    /// Test helper: start a host relay routed strictly to a local loopback
    /// primary upstream and an explicit loopback `/userinfo` upstream override.
    #[doc(hidden)]
    pub fn start_for_provider_with_loopback_upstream_and_userinfo(
        session: &Arc<VmCamSession>,
        registry: &StoredAccountRegistry,
        catalog: VmCamCatalog,
        upstream_port: u16,
        userinfo_url_override: Option<&str>,
    ) -> Result<(Self, VmRunPacket), VmRelayError> {
        if upstream_port == 0 {
            return Err(VmRelayError::RelayUnavailable);
        }
        let userinfo_override = match userinfo_url_override {
            Some(raw) => {
                let parsed =
                    reqwest::Url::parse(raw).map_err(|_| VmRelayError::RelayUnavailable)?;
                if parsed.scheme() != "http"
                    || !crate::providers::claude_code::claude_oauth::is_loopback_url(raw)
                {
                    return Err(VmRelayError::RelayUnavailable);
                }
                Some(raw.to_owned())
            }
            None => None,
        };
        Self::start_for_provider_inner(
            session,
            registry,
            catalog,
            Some(format!("http://127.0.0.1:{upstream_port}/")),
            None,
            userinfo_override,
        )
    }

    fn start_for_provider_inner(
        session: &Arc<VmCamSession>,
        registry: &StoredAccountRegistry,
        catalog: VmCamCatalog,
        loopback_upstream_override: Option<String>,
        oauth_token_url_override: Option<&str>,
        loopback_userinfo_override: Option<String>,
    ) -> Result<(Self, VmRunPacket), VmRelayError> {
        catalog.validate(
            &authority_id_for(registry.metadata_path()),
            session.binding(),
        )?;
        let models = relay_models(&catalog)?;
        let (auth_kind, custody) = account_custody_with_auth_kind(
            session,
            registry,
            CustodyMode::LiveRelay {
                oauth_token_url_override,
            },
        )?;
        let Custody {
            upstream_base_url,
            dialect,
            upstream_auth,
            allowed_paths,
            allowed_path_prefixes,
            userinfo_upstream_url,
            extra_headers,
            deadline_unix_millis: deadline,
            file_guard,
        } = custody;
        let upstream_base_url = match loopback_upstream_override {
            Some(loopback_origin) => {
                if let (Ok(orig), Ok(mut override_url)) = (
                    reqwest::Url::parse(&upstream_base_url),
                    reqwest::Url::parse(&loopback_origin),
                ) {
                    override_url.set_path(orig.path());
                    override_url.into()
                } else {
                    loopback_origin
                }
            }
            None => upstream_base_url,
        };
        let userinfo_upstream_url = match (userinfo_upstream_url, loopback_userinfo_override) {
            (Some(_), Some(override_url)) => Some(override_url),
            (existing, _) => existing,
        };
        let relay_token = relay_token()?;
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|_| VmRelayError::RelayUnavailable)?;
        let lease = Arc::clone(session);
        let server = runtime
            .block_on(RelayServer::start_vm_provider_scoped(
                relay_token.clone(),
                &upstream_base_url,
                dialect,
                upstream_auth,
                allowed_paths,
                &allowed_path_prefixes,
                userinfo_upstream_url.as_deref(),
                extra_headers,
                models,
                move || {
                    now_unix_millis().is_ok_and(|now| now < deadline)
                        && lease.verify_active().is_ok()
                        && file_guard.as_ref().is_none_or(CustodyFileGuard::verify)
                },
            ))
            .map_err(|_| VmRelayError::RelayUnavailable)?;
        let relay_port = server.status().port;
        Ok((
            Self {
                runtime: Some(runtime),
                server: Some(server),
                session: Arc::clone(session),
                deadline_unix_millis: deadline,
            },
            VmRunPacket {
                catalog,
                auth_kind: Some(auth_kind),
                relay_port,
                relay_token,
                relay_deadline_unix_millis: deadline,
                exclusive: true,
            },
        ))
    }

    /// Wrapper kept for existing Claude relay callers.
    pub fn start_claude_relay(
        session: &Arc<VmCamSession>,
        registry: &StoredAccountRegistry,
        catalog: VmCamCatalog,
    ) -> Result<(Self, VmRunPacket), VmRelayError> {
        Self::start_for_provider(session, registry, catalog)
    }

    /// Start the relay on a private runtime. Call from a blocking context.
    pub fn start(
        session: &Arc<VmCamSession>,
        registry: &StoredAccountRegistry,
        catalog: VmCamCatalog,
    ) -> Result<(Self, VmRunPacket), VmRelayError> {
        Self::start_for_provider(session, registry, catalog)
    }

    pub fn deadline_unix_millis(&self) -> u64 {
        self.deadline_unix_millis
    }

    pub fn binding(&self) -> &SelectedAccountBinding {
        self.session.binding()
    }

    /// True while the deadline has not passed and the listener still runs.
    pub fn is_live(&self) -> bool {
        now_unix_millis().is_ok_and(|now| now < self.deadline_unix_millis)
            && self
                .server
                .as_ref()
                .is_some_and(|server| server.status().running)
    }
}

impl Drop for VmHostRelay {
    fn drop(&mut self) {
        self.session.revoke();
        if let (Some(runtime), Some(server)) = (self.runtime.take(), self.server.take()) {
            let _ = runtime.block_on(server.stop());
            runtime.shutdown_timeout(Duration::from_millis(500));
        }
    }
}

/// Host-side broker status for one provider, without credentials or account ids.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VmHostBrokerState {
    /// Selected, signed in, catalog observed and relay custody verified.
    HostReady,
    /// Host account is signed in (e.g. macOS Keychain-backed Claude OAuth),
    /// but file-backed relay custody or an API key is required for Lima brokering.
    HostRelayCustodyRequired,
    HostSignInRequired,
    CatalogUnobserved,
    GuestLoginRequired,
    Unsupported,
    Offline,
}

/// What MARS Desktop shows for one provider and VM route.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum VmExecutionState {
    VmExecutionReady,
    HostSignedIn,
    CatalogUnobserved,
    HostSignInRequired,
    GuestLoginRequired,
    Unsupported,
    Offline,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VmHostBrokerAssessment {
    pub provider_id: String,
    pub execution_support: VmCamExecutionSupport,
    pub state: VmHostBrokerState,
    pub reason: String,
    pub selection_revision: Option<u64>,
    pub binding_sha256: Option<String>,
    pub catalog_sha256: Option<String>,
    pub catalog_observed_at: Option<String>,
    pub relay_deadline_unix_millis: Option<u64>,
}

impl VmHostBrokerAssessment {
    /// A digest-free assessment, for refusals decided before account access.
    pub fn new(provider_id: &str, state: VmHostBrokerState, reason: impl ToString) -> Self {
        Self {
            provider_id: provider_id.to_owned(),
            execution_support: execution_support(provider_id),
            state,
            reason: reason.to_string(),
            selection_revision: None,
            binding_sha256: None,
            catalog_sha256: None,
            catalog_observed_at: None,
            relay_deadline_unix_millis: None,
        }
    }

    /// Combine host readiness with whether a broker-capable VM route is ready.
    /// A ready host alone is only "host signed in"; it never implies a guest.
    pub fn execution_state(&self, broker_route_ready: bool) -> VmExecutionState {
        match self.state {
            VmHostBrokerState::HostReady if broker_route_ready => {
                VmExecutionState::VmExecutionReady
            }
            VmHostBrokerState::HostReady | VmHostBrokerState::HostRelayCustodyRequired => {
                VmExecutionState::HostSignedIn
            }
            VmHostBrokerState::HostSignInRequired => VmExecutionState::HostSignInRequired,
            VmHostBrokerState::CatalogUnobserved => VmExecutionState::CatalogUnobserved,
            VmHostBrokerState::GuestLoginRequired => VmExecutionState::GuestLoginRequired,
            VmHostBrokerState::Unsupported => VmExecutionState::Unsupported,
            VmHostBrokerState::Offline => VmExecutionState::Offline,
        }
    }
}

fn guest_login_reason(provider_id: &str) -> String {
    match guest_login_guidance(provider_id) {
        Some(guidance) => format!(
            "This provider is not brokered from the host; sign in to a separately authenticated, CAM-managed guest account. {guidance}"
        ),
        None => "This provider is not brokered from the host; sign in to a separately authenticated, CAM-managed guest account.".to_owned(),
    }
}

fn cam_state(error: VmCamError) -> VmHostBrokerState {
    match error {
        VmCamError::Offline | VmCamError::NetworkProfile => VmHostBrokerState::Offline,
        VmCamError::UnsupportedProvider => VmHostBrokerState::Unsupported,
        VmCamError::AuthorityUnavailable => VmHostBrokerState::HostSignInRequired,
        VmCamError::CatalogUnobserved | VmCamError::CatalogBinding => {
            VmHostBrokerState::CatalogUnobserved
        }
    }
}

fn relay_state(error: VmRelayError) -> VmHostBrokerState {
    match error {
        VmRelayError::Cam(error) => cam_state(error),
        VmRelayError::HostKeychainBackedOAuth => VmHostBrokerState::HostRelayCustodyRequired,
        VmRelayError::NoSelectableModel => VmHostBrokerState::CatalogUnobserved,
        VmRelayError::HostSignInRequired
        | VmRelayError::HostCredentialUnavailable
        | VmRelayError::RelayUnavailable
        | VmRelayError::InvalidRunPacket => VmHostBrokerState::HostSignInRequired,
    }
}

/// Host assessment for one provider. Opens no listener, verifies credential
/// custody strictly offline, and releases the selected-use lease before
/// returning. Catalog observation is hermetic and offline for cached catalogs
/// and for all isolated/test registries; for an uncached or stale catalog in
/// the production application data directory, observation delegates to the
/// provider adapter (which may populate its local catalog cache).
pub fn assess_host_broker(
    registry: &StoredAccountRegistry,
    provider_id: &str,
    network_profile: &str,
) -> VmHostBrokerAssessment {
    // Must precede every registry/adapter/provider check so offline profiles
    // always fail closed uniformly.
    match network_profile {
        "none" => {
            return VmHostBrokerAssessment::new(
                provider_id,
                VmHostBrokerState::Offline,
                VmCamError::Offline,
            )
        }
        "apple_nat" | "egress" => {}
        _ => {
            return VmHostBrokerAssessment::new(
                provider_id,
                VmHostBrokerState::Offline,
                VmCamError::NetworkProfile,
            )
        }
    }
    let support = execution_support(provider_id);
    match support {
        VmCamExecutionSupport::UnsupportedProvider => {
            return VmHostBrokerAssessment::new(
                provider_id,
                VmHostBrokerState::Unsupported,
                "VM execution is unsupported for this provider.",
            )
        }
        VmCamExecutionSupport::GuestLoginRequired => {
            return VmHostBrokerAssessment::new(
                provider_id,
                VmHostBrokerState::GuestLoginRequired,
                guest_login_reason(provider_id),
            )
        }
        VmCamExecutionSupport::HostBrokerRequired => {}
    }
    let (session, _) = match open_host_session(registry, provider_id, network_profile) {
        Ok(opened) => opened,
        Err(VmRelayError::Cam(VmCamError::AuthorityUnavailable)) => {
            let mut assessment = VmHostBrokerAssessment::new(
                provider_id,
                VmHostBrokerState::HostSignInRequired,
                "Select a signed-in host account for this provider in MARS Desktop; ambient guest login is refused.",
            );
            assessment.execution_support = support;
            return assessment;
        }
        Err(error) => {
            let mut assessment =
                VmHostBrokerAssessment::new(provider_id, relay_state(error), error);
            assessment.execution_support = support;
            return assessment;
        }
    };
    let assessment = assess_session(&session, registry);
    session.revoke();
    assessment
}

/// Assess an already opened host session. Opens no listener, verifies
/// credential custody strictly offline, and leaves the caller's session (and
/// lease) untouched. Catalog observation is hermetic and offline for cached
/// catalogs and for all isolated/test registries; for an uncached or stale
/// catalog in the production application data directory, observation delegates
/// to the provider adapter (which may populate its local catalog cache).
pub fn assess_session(
    session: &VmCamSession,
    registry: &StoredAccountRegistry,
) -> VmHostBrokerAssessment {
    let binding = session.binding();
    let authority_id = authority_id_for(registry.metadata_path());
    let auth_kind = registry
        .complete(&binding.provider_id, &binding.account_id)
        .ok()
        .map(|account| account.auth_kind);
    let support = execution_support_for(&binding.provider_id, auth_kind);
    let mut assessment = VmHostBrokerAssessment::new(
        &binding.provider_id,
        VmHostBrokerState::HostReady,
        "Host account, catalog and relay custody are verified.",
    );
    assessment.execution_support = support;
    assessment.selection_revision = Some(binding.selection_revision);
    assessment.binding_sha256 = Some(vm_binding_sha256(&authority_id, binding));
    match assessment.execution_support {
        VmCamExecutionSupport::GuestLoginRequired => {
            assessment.state = VmHostBrokerState::GuestLoginRequired;
            assessment.reason = guest_login_reason(&binding.provider_id);
            return assessment;
        }
        VmCamExecutionSupport::UnsupportedProvider => {
            assessment.state = VmHostBrokerState::Unsupported;
            assessment.reason = "VM execution is unsupported for this provider.".into();
            return assessment;
        }
        VmCamExecutionSupport::HostBrokerRequired => {}
    }
    // Sign-in custody is checked before the catalog so a missing login is never
    // reported as a catalog problem.
    let mut outcome = || -> Result<u64, VmRelayError> {
        let deadline = account_custody(session, registry, CustodyMode::OfflineAssessment)?
            .deadline_unix_millis;
        let catalog = session.catalog()?;
        assessment.catalog_sha256 = Some(catalog.sha256.clone());
        assessment.catalog_observed_at = Some(catalog.observed_at.clone());
        catalog.validate(&authority_id, binding)?;
        relay_models(&catalog)?;
        Ok(deadline)
    };
    match outcome() {
        Ok(deadline) => assessment.relay_deadline_unix_millis = Some(deadline),
        Err(error) => {
            assessment.state = relay_state(error);
            assessment.reason = error.to_string();
        }
    }
    assessment
}

#[cfg(all(test, unix))]
#[path = "vm_relay_tests.rs"]
mod tests;
