//! Host-only credential custody for the Lima Claude inference relay.
//!
//! Shared by the `mars` CLI bridge and MARS Desktop. The host keeps the selected
//! account's OAuth material and selected-use lease; one guest run receives only
//! an expiring random relay capability plus the verified, digest-bound catalog.
//! Refresh tokens, cookies, passwords and vendor homes never leave the host, and
//! nothing here refreshes, copies or writes a login.

use std::fs::File;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::claude_credential::{
    now_unix_millis, open_credential_file, read_oauth_grant, require_private_managed_home,
    safe_account_component, verify_credential_source, CredentialIdentity,
};
use super::vm_bridge::{
    execution_support, prepare_session, VmCamCatalog, VmCamError, VmCamExecutionSupport,
    VmCamSession,
};
use super::{authority_id_for, AuthorityContext, SelectedAccountBinding, StoredAccountRegistry};
use crate::account_selection::{
    AccountSelectionMode, ProviderSelectionPolicy, SelectionPolicyStore,
};
use crate::model::{AuthKind, StoredAccountMaterial};
use crate::relay::RelayServer;
use crate::storage::Secret;

/// A relay capability never outlives one hour, bounded further by OAuth expiry.
pub const MAX_RELAY_LIFETIME_MILLIS: u64 = 3_600_000;
const GRANT_MARGIN_MILLIS: u64 = 30_000;
const CLAUDE_CODE: &str = "claude-code";

fn default_exclusive() -> bool {
    true
}

/// Private packet for exactly one fresh guest `mars run --lima-cam-run-stdin`.
/// Deliver it only over the run's private Lima channel; never persist it.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VmRunPacket {
    pub catalog: VmCamCatalog,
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

/// Closed, secret-free relay failures for operator diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum VmRelayError {
    #[error(transparent)]
    Cam(#[from] VmCamError),
    #[error("host CAM account is not a complete managed Claude OAuth sign-in; sign in again in MARS Desktop")]
    HostSignInRequired,
    #[error("host Claude OAuth access is unavailable, not privately held, or expires too soon; refresh the sign-in in MARS Desktop")]
    HostCredentialUnavailable,
    #[error("host CAM catalog admits no selectable model for the VM relay")]
    NoSelectableModel,
    #[error("host CAM relay could not start")]
    RelayUnavailable,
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
        let adapter: Option<Arc<dyn crate::providers::ProviderAdapter>> = match provider_id {
            "claude-code" => Some(Arc::new(
                crate::providers::claude_code::ClaudeCodeAdapter::default().with_data_dir(data_dir),
            )),
            "codex-cli" => Some(Arc::new(
                crate::providers::codex_cli::CodexCliAdapter::default().with_data_dir(data_dir),
            )),
            "grok-cli" => Some(Arc::new(
                crate::providers::grok_cli::GrokCliAdapter::default().with_data_dir(data_dir),
            )),
            "cursor" => Some(Arc::new(
                crate::providers::cursor::CursorAdapter::default().with_data_dir(data_dir),
            )),
            "antigravity-cli" => Some(Arc::new(
                crate::providers::antigravity_cli::AntigravityCliAdapter::default()
                    .with_data_dir(data_dir),
            )),
            "vibe-cli" => Some(Arc::new(
                crate::providers::vibe_cli::VibeCliAdapter::default().with_data_dir(data_dir),
            )),
            "deepseek-cli" => Some(Arc::new(
                crate::providers::deepseek_cli::DeepSeekCliAdapter::default()
                    .with_data_dir(data_dir),
            )),
            "opencode-cli" => Some(Arc::new(
                crate::providers::opencode_cli::OpencodeCliAdapter::default()
                    .with_data_dir(data_dir),
            )),
            "github-copilot" => Some(Arc::new(
                crate::providers::github_copilot::GithubCopilotAdapter::default()
                    .with_data_dir(data_dir),
            )),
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

struct Custody {
    credential_path: std::path::PathBuf,
    file: File,
    bearer: Secret,
    identity: CredentialIdentity,
    deadline_unix_millis: u64,
}

/// Verify the bound account's private managed home and current access grant
/// without exposing either. Never refreshes or rewrites the login.
fn account_custody(
    session: &VmCamSession,
    registry: &StoredAccountRegistry,
) -> Result<Custody, VmRelayError> {
    let binding = session.binding();
    if binding.provider_id != CLAUDE_CODE || !safe_account_component(&binding.account_id) {
        return Err(VmRelayError::HostSignInRequired);
    }
    let account = registry
        .complete(&binding.provider_id, &binding.account_id)
        .map_err(|_| VmRelayError::HostSignInRequired)?;
    if account.account_incarnation != binding.account_incarnation
        || account.auth_kind != AuthKind::OAuth
        || account.material != StoredAccountMaterial::VendorHome
    {
        return Err(VmRelayError::HostSignInRequired);
    }
    let data = registry
        .metadata_path()
        .parent()
        .ok_or(VmRelayError::HostSignInRequired)?;
    let home =
        crate::providers::managed_account_dir(data, &binding.provider_id, &binding.account_id);
    require_private_managed_home(data, &home).map_err(|_| VmRelayError::HostSignInRequired)?;
    let credential_path = home.join(".credentials.json");
    let mut file = open_credential_file(&credential_path)
        .map_err(|_| VmRelayError::HostCredentialUnavailable)?;
    let now = now_unix_millis().map_err(|_| VmRelayError::HostCredentialUnavailable)?;
    let (bearer, identity, expires) = read_oauth_grant(&mut file, now + GRANT_MARGIN_MILLIS)
        .map_err(|_| VmRelayError::HostCredentialUnavailable)?;
    session.verify_active()?;
    Ok(Custody {
        credential_path,
        file,
        bearer,
        identity,
        deadline_unix_millis: expires.min(now + MAX_RELAY_LIFETIME_MILLIS),
    })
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

/// Secret-free proof that a relay could be attached for this catalog now.
pub fn preflight_relay(
    session: &VmCamSession,
    registry: &StoredAccountRegistry,
    catalog: &VmCamCatalog,
) -> Result<u64, VmRelayError> {
    catalog.validate(
        &authority_id_for(registry.metadata_path()),
        session.binding(),
    )?;
    relay_models(catalog)?;
    Ok(account_custody(session, registry)?.deadline_unix_millis)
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
    /// Start the relay on a private runtime. Call from a blocking context.
    pub fn start(
        session: &Arc<VmCamSession>,
        registry: &StoredAccountRegistry,
        catalog: VmCamCatalog,
    ) -> Result<(Self, VmRunPacket), VmRelayError> {
        catalog.validate(
            &authority_id_for(registry.metadata_path()),
            session.binding(),
        )?;
        let models = relay_models(&catalog)?;
        let Custody {
            credential_path,
            file,
            bearer,
            identity,
            deadline_unix_millis: deadline,
        } = account_custody(session, registry)?;
        let relay_token = relay_token()?;
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|_| VmRelayError::RelayUnavailable)?;
        let lease = Arc::clone(session);
        let credential = Mutex::new(file);
        let server = runtime
            .block_on(RelayServer::start_vm_claude(
                relay_token.clone(),
                bearer,
                models,
                move || {
                    now_unix_millis().is_ok_and(|now| now < deadline)
                        && lease.verify_active().is_ok()
                        && credential.lock().is_ok_and(|file| {
                            verify_credential_source(&file, &credential_path, &identity).is_ok()
                        })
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
                relay_port,
                relay_token,
                relay_deadline_unix_millis: deadline,
                exclusive: true,
            },
        ))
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
            VmHostBrokerState::HostReady => VmExecutionState::HostSignedIn,
            VmHostBrokerState::HostSignInRequired => VmExecutionState::HostSignInRequired,
            VmHostBrokerState::CatalogUnobserved => VmExecutionState::CatalogUnobserved,
            VmHostBrokerState::GuestLoginRequired => VmExecutionState::GuestLoginRequired,
            VmHostBrokerState::Unsupported => VmExecutionState::Unsupported,
            VmHostBrokerState::Offline => VmExecutionState::Offline,
        }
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
        VmRelayError::NoSelectableModel => VmHostBrokerState::CatalogUnobserved,
        VmRelayError::HostSignInRequired
        | VmRelayError::HostCredentialUnavailable
        | VmRelayError::RelayUnavailable => VmHostBrokerState::HostSignInRequired,
    }
}

/// Read-only host assessment for one provider. Opens no listener and contacts
/// no provider; the selected-use lease is released before returning.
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
    match execution_support(provider_id) {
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
                "This provider is not brokered from the host; sign in to a separately authenticated, CAM-managed guest account.",
            )
        }
        VmCamExecutionSupport::HostBrokerRequired => {}
    }
    let (session, _) = match open_host_session(registry, provider_id, network_profile) {
        Ok(opened) => opened,
        Err(VmRelayError::Cam(VmCamError::AuthorityUnavailable)) => {
            return VmHostBrokerAssessment::new(
                provider_id,
                VmHostBrokerState::HostSignInRequired,
                "Select a signed-in host account for this provider in MARS Desktop; ambient guest login is refused.",
            )
        }
        Err(error) => return VmHostBrokerAssessment::new(provider_id, relay_state(error), error),
    };
    let assessment = assess_session(&session, registry);
    session.revoke();
    assessment
}

/// Assess an already opened host session. Opens no listener, contacts no
/// provider and leaves the caller's session (and lease) untouched.
pub fn assess_session(
    session: &VmCamSession,
    registry: &StoredAccountRegistry,
) -> VmHostBrokerAssessment {
    let binding = session.binding();
    let authority_id = authority_id_for(registry.metadata_path());
    let mut assessment = VmHostBrokerAssessment::new(
        &binding.provider_id,
        VmHostBrokerState::HostReady,
        "Host account, catalog and relay custody are verified.",
    );
    assessment.selection_revision = Some(binding.selection_revision);
    assessment.binding_sha256 = Some(vm_binding_sha256(&authority_id, binding));
    match assessment.execution_support {
        VmCamExecutionSupport::GuestLoginRequired => {
            assessment.state = VmHostBrokerState::GuestLoginRequired;
            assessment.reason = "This provider is not brokered from the host; sign in to a separately authenticated, CAM-managed guest account.".into();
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
        let deadline = account_custody(session, registry)?.deadline_unix_millis;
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
