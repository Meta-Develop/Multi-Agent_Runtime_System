//! A per-session, read-only view of a host CAM authority for a disposable guest.
//!
//! Forward this capability, never the authority listener itself. The caller owns
//! the private transport and must drop the session when that transport or child
//! terminates. This metadata capability does not grant provider execution.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;

use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

use super::protocol::{dispatch_for_peer_with_deadline, DecodedOperation};
use super::{
    decode_request, validate_observed_models_for_binding, AccountObserveRequest,
    AccountObserveResult, AuthorityContext, AuthorityResponse, DecodedRequest, ErrorCode,
    ModelsObservation, ObservationOutcome, ObserveCategory, SelectedAccountBinding,
    SelectedUseLease, MAX_RESPONSE_BYTES, PROTOCOL_VERSION,
};
use crate::model::AuthKind;

const CATALOG_VERSION: u32 = 1;
const OPERATIONS: [&str; 4] = [
    "authority.describe",
    "selection.get",
    "account.observe",
    "vm.catalog.get",
];

/// Closed, secret-free failures. Never attach upstream errors or response bodies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum VmCamError {
    #[error("offline VM profiles refuse CAM authority and relay attachments")]
    Offline,
    #[error("VM CAM network profile is unsupported")]
    NetworkProfile,
    #[error("VM CAM requires a supported, explicitly selected host account")]
    UnsupportedProvider,
    #[error(
        "host CAM authority or selected account is unavailable; ambient guest login is refused"
    )]
    AuthorityUnavailable,
    #[error(
        "host CAM model/effort catalog is unobserved, stale, or unusable for the selected account"
    )]
    CatalogUnobserved,
    #[error("VM CAM catalog integrity or account binding validation failed")]
    CatalogBinding,
}

/// Account-scoped metadata only. The digest covers provenance, timestamp and the
/// full authority/account tuple. It is an integrity check, not authentication;
/// import this envelope only over the session's authenticated private transport.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VmCamCatalog {
    pub schema_version: u32,
    pub authority_id: String,
    pub binding: SelectedAccountBinding,
    pub observed_at: String,
    pub models: ModelsObservation,
    /// Optional catalog-designated auxiliary model the pinned native client may
    /// request beside the selected primary. Never defaulted to a hardcoded slug.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auxiliary_model_id: Option<String>,
    pub sha256: String,
}

/// Same shape rules as selectable model ids: non-empty, bounded, ASCII
/// alphanumeric start, then alphanumerics or `-._:` (no whitespace/control).
fn is_valid_auxiliary_model_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id.as_bytes()[0].is_ascii_alphanumeric()
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b':'))
}

impl VmCamCatalog {
    /// Models in this observation that may be considered for an execution
    /// request. Unknown access remains unknown and is verified by the provider.
    pub fn selectable_model_ids(&self) -> impl Iterator<Item = &str> {
        self.models
            .models
            .iter()
            .filter(|model| {
                super::model_has_selectable_efforts(model)
                    && model.access != super::ModelAccessOutcome::Unavailable
            })
            .map(|model| model.model_id.as_str())
    }

    /// Catalog-designated auxiliary model, if the live catalog designated one.
    pub fn auxiliary_model_id(&self) -> Option<&str> {
        self.auxiliary_model_id.as_deref()
    }

    /// Designate (or clear) the auxiliary model and re-seal the digest.
    pub fn with_auxiliary_model_id(
        mut self,
        auxiliary_model_id: Option<String>,
    ) -> Result<Self, VmCamError> {
        if auxiliary_model_id
            .as_deref()
            .is_some_and(|id| !is_valid_auxiliary_model_id(id))
        {
            return Err(VmCamError::CatalogBinding);
        }
        self.auxiliary_model_id = auxiliary_model_id;
        self.sha256 = self.digest()?;
        Ok(self)
    }

    pub fn from_observation(
        authority_id: &str,
        binding: &SelectedAccountBinding,
        observation: &AccountObserveResult,
    ) -> Result<Self, VmCamError> {
        if observation.binding != *binding || authority_id.is_empty() {
            return Err(VmCamError::CatalogBinding);
        }
        let category = observation
            .models
            .as_ref()
            .ok_or(VmCamError::CatalogUnobserved)?;
        if category.outcome != ObservationOutcome::Observed {
            return Err(VmCamError::CatalogUnobserved);
        }
        let models = category
            .content
            .clone()
            .ok_or(VmCamError::CatalogUnobserved)?;
        validate_catalog_models(&models, binding, &observation.observed_at)?;
        let mut catalog = Self {
            schema_version: CATALOG_VERSION,
            authority_id: authority_id.to_owned(),
            binding: binding.clone(),
            observed_at: observation.observed_at.clone(),
            models,
            auxiliary_model_id: None,
            sha256: String::new(),
        };
        catalog.sha256 = catalog.digest()?;
        Ok(catalog)
    }

    /// Verify the admitted source identity as well as the envelope's integrity.
    /// Never use a self-asserted envelope as evidence of host authentication.
    pub fn validate(
        &self,
        authority_id: &str,
        binding: &SelectedAccountBinding,
    ) -> Result<(), VmCamError> {
        if self.schema_version != CATALOG_VERSION
            || self.authority_id.is_empty()
            || self.authority_id != authority_id
            || self.binding != *binding
            || self
                .auxiliary_model_id
                .as_deref()
                .is_some_and(|id| !is_valid_auxiliary_model_id(id))
            || self.sha256 != self.digest()?
        {
            return Err(VmCamError::CatalogBinding);
        }
        validate_catalog_models(&self.models, binding, &self.observed_at)
    }

    pub(super) fn digest(&self) -> Result<String, VmCamError> {
        let mut bytes = serde_json::to_vec(&(
            "mars-vm-cam-catalog-v1",
            self.schema_version,
            &self.authority_id,
            &self.binding,
            &self.observed_at,
            &self.models,
        ))
        .map_err(|_| VmCamError::CatalogBinding)?;
        // Appended only when designated so catalogs without one keep their digest.
        if let Some(id) = &self.auxiliary_model_id {
            bytes.extend(
                serde_json::to_vec(&("auxiliary", id)).map_err(|_| VmCamError::CatalogBinding)?,
            );
        }
        // Leave room for framing and the digest itself in the authority ceiling.
        if bytes.len() > MAX_RESPONSE_BYTES / 2 {
            return Err(VmCamError::CatalogUnobserved);
        }
        Ok(format!("{:x}", Sha256::digest(bytes)))
    }
}

fn validate_catalog_models(
    models: &ModelsObservation,
    binding: &SelectedAccountBinding,
    observed_at: &str,
) -> Result<(), VmCamError> {
    validate_observed_models_for_binding(models, binding)
        .map_err(|_| VmCamError::CatalogUnobserved)?;
    let provenance = models
        .provenance
        .as_ref()
        .ok_or(VmCamError::CatalogUnobserved)?;
    if provenance.stale
        || OffsetDateTime::parse(observed_at, &Rfc3339).is_err()
        || !models
            .models
            .iter()
            .any(super::model_has_selectable_efforts)
    {
        return Err(VmCamError::CatalogUnobserved);
    }
    // Preserve a cache's unknown access and absent principal evidence. The outer
    // binding proves which managed account was observed, not model entitlement.
    Ok(())
}

/// Execution support is deliberately separate from a reachable metadata bridge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VmCamExecutionSupport {
    /// Runs only through a host-owned relay (`vm_relay`) attached to one fresh
    /// guest run; this metadata session alone never grants execution.
    HostBrokerRequired,
    /// These CLIs are not host-brokered and require separately authenticated,
    /// CAM-managed guest session material.
    GuestLoginRequired,
    UnsupportedProvider,
}

pub fn execution_support_for(
    provider_id: &str,
    auth_kind: Option<AuthKind>,
) -> VmCamExecutionSupport {
    match provider_id {
        "claude-code" | "vibe-cli" => VmCamExecutionSupport::HostBrokerRequired,
        "codex-cli" if auth_kind == Some(AuthKind::ApiKey) => {
            VmCamExecutionSupport::HostBrokerRequired
        }
        "codex-cli" | "gemini-cli" | "grok-cli" | "cursor" | "antigravity-cli"
        | "github-copilot" | "deepseek-cli" | "opencode-cli" => {
            VmCamExecutionSupport::GuestLoginRequired
        }
        _ => VmCamExecutionSupport::UnsupportedProvider,
    }
}

pub fn execution_support(provider_id: &str) -> VmCamExecutionSupport {
    execution_support_for(provider_id, None)
}

/// Crisp setup instructions for providers that require a CAM-managed guest login.
pub fn guest_login_guidance(provider_id: &str) -> Option<&'static str> {
    match provider_id {
        "antigravity-cli" => {
            Some("Run `mars account add agy --label <name>` inside the Linux guest.")
        }
        "codex-cli" => Some("Run `mars account add codex --label <name>` inside the Linux guest."),
        "gemini-cli" => {
            Some("Run `mars account add gemini --label <name>` inside the Linux guest.")
        }
        "grok-cli" => Some("Run `mars account add grok --label <name>` inside the Linux guest."),
        "cursor" => Some("Run `mars account add cursor --label <name>` inside the Linux guest."),
        "github-copilot" => {
            Some("Run `mars account add copilot --label <name>` inside the Linux guest.")
        }
        "deepseek-cli" => {
            Some("Run `mars account add deepseek --label <name>` inside the Linux guest.")
        }
        "opencode-cli" => {
            Some("Run `mars account add opencode --label <name>` inside the Linux guest.")
        }
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VmCamReadiness {
    pub authority_id: String,
    pub binding: SelectedAccountBinding,
    /// The host-side scoped capability is prepared. The transport owner must
    /// independently prove guest connectivity; this is not a relay health probe.
    pub metadata_bridge_ready: bool,
    pub catalog_observed: bool,
    pub execution_support: VmCamExecutionSupport,
    pub vm_execution_ready: bool,
}

/// Holds a host-side use lease for exactly one account. No credential or vendor
/// home path is exposed by this public API, serialized, or sent to the guest.
pub struct VmCamSession {
    context: Arc<AuthorityContext>,
    binding: SelectedAccountBinding,
    _lease: SelectedUseLease,
    revoked: AtomicBool,
}

pub fn prepare_session(
    network_profile: &str,
    context: Arc<AuthorityContext>,
    binding: SelectedAccountBinding,
) -> Result<VmCamSession, VmCamError> {
    // Must precede every registry/adapter/store operation, including selection.
    match network_profile {
        "none" => return Err(VmCamError::Offline),
        "apple_nat" | "egress" => {}
        _ => return Err(VmCamError::NetworkProfile),
    }
    if execution_support(&binding.provider_id) == VmCamExecutionSupport::UnsupportedProvider {
        return Err(VmCamError::UnsupportedProvider);
    }
    context
        .bounds
        .validate()
        .map_err(|_| VmCamError::AuthorityUnavailable)?;
    if context.authority_id.is_empty() {
        return Err(VmCamError::AuthorityUnavailable);
    }
    let (lease, _) = context
        .registry
        .acquire_selected_use_snapshot_with_deadline(
            &binding,
            Instant::now() + context.bounds.request_io_deadline,
        )
        .map_err(|_| VmCamError::AuthorityUnavailable)?;
    Ok(VmCamSession {
        context,
        binding,
        _lease: lease,
        revoked: AtomicBool::new(false),
    })
}

impl VmCamSession {
    pub fn binding(&self) -> &SelectedAccountBinding {
        &self.binding
    }

    /// Revoke before shutting down the forwarding transport. In-flight requests
    /// recheck revocation before returning metadata; no new work is admitted.
    pub fn revoke(&self) {
        self.revoked.store(true, Ordering::Release);
    }

    pub fn catalog(&self) -> Result<VmCamCatalog, VmCamError> {
        self.catalog_before_deadline(Instant::now() + self.context.bounds.request_io_deadline)
    }

    fn catalog_before_deadline(&self, deadline: Instant) -> Result<VmCamCatalog, VmCamError> {
        let observation = self.observe(vec![ObserveCategory::Models], deadline)?;
        let catalog = VmCamCatalog::from_observation(
            &self.context.authority_id,
            &self.binding,
            &observation,
        )?;
        // Only the managed Claude Code catalog can designate an auxiliary model, and
        // only through its own attributes; any failure leaves it unset.
        if self.binding.provider_id != "claude-code" {
            return Ok(catalog);
        }
        let (_lease, account) = self
            .context
            .registry
            .acquire_selected_use_snapshot_with_deadline(&self.binding, deadline)
            .map_err(|_| VmCamError::AuthorityUnavailable)?;
        let auxiliary = self
            .context
            .adapters
            .get(&self.binding.provider_id)
            .map(|adapter| adapter.managed_auxiliary_model_id_for_account(&account))
            .or_else(|| {
                self.context.fallback_find.then(|| {
                    crate::providers::find(&self.binding.provider_id).and_then(|adapter| {
                        adapter.managed_auxiliary_model_id_for_account(&account)
                    })
                })
            })
            .flatten();
        catalog.with_auxiliary_model_id(auxiliary)
    }

    pub fn readiness(&self) -> Result<VmCamReadiness, VmCamError> {
        self.observe_readiness().map(|(readiness, _)| readiness)
    }

    pub fn observe_readiness(&self) -> Result<(VmCamReadiness, Option<VmCamCatalog>), VmCamError> {
        let catalog = match self.catalog() {
            Ok(catalog) => Some(catalog),
            Err(VmCamError::CatalogUnobserved) => None,
            Err(error) => return Err(error),
        };
        let readiness = VmCamReadiness {
            authority_id: self.context.authority_id.clone(),
            binding: self.binding.clone(),
            metadata_bridge_ready: true,
            catalog_observed: catalog.is_some(),
            execution_support: execution_support(&self.binding.provider_id),
            // A valid catalog cannot substitute for an attached execution broker.
            vm_execution_ready: false,
        };
        Ok((readiness, catalog))
    }

    /// Check the live selection under a bounded registry deadline while the
    /// host retains the original selected-use lease.
    pub fn verify_active(&self) -> Result<(), VmCamError> {
        self.revalidate(Instant::now() + self.context.bounds.request_io_deadline)
    }

    fn revalidate(&self, deadline: Instant) -> Result<(), VmCamError> {
        if self.revoked.load(Ordering::Acquire) || Instant::now() >= deadline {
            return Err(VmCamError::AuthorityUnavailable);
        }
        self.context
            .registry
            .acquire_selected_use_snapshot_with_deadline(&self.binding, deadline)
            .map_err(|_| VmCamError::AuthorityUnavailable)?;
        if self.revoked.load(Ordering::Acquire) || Instant::now() >= deadline {
            return Err(VmCamError::AuthorityUnavailable);
        }
        Ok(())
    }

    fn observe(
        &self,
        categories: Vec<ObserveCategory>,
        deadline: Instant,
    ) -> Result<AccountObserveResult, VmCamError> {
        self.revalidate(deadline)?;
        let response = dispatch_for_peer_with_deadline(
            &self.context,
            &DecodedRequest {
                request_id: "vm-cam-observe".into(),
                operation: DecodedOperation::AccountObserve {
                    authority_id: self.context.authority_id.clone(),
                    request: AccountObserveRequest {
                        binding: self.binding.clone(),
                        categories,
                    },
                },
            },
            None,
            Some(deadline),
        );
        let result = response.result.ok_or(VmCamError::AuthorityUnavailable)?;
        let mut observation: AccountObserveResult =
            serde_json::from_value(result).map_err(|_| VmCamError::AuthorityUnavailable)?;
        if observation.binding != self.binding {
            return Err(VmCamError::AuthorityUnavailable);
        }
        scrub_category_error(observation.auth.as_mut());
        scrub_category_error(observation.models.as_mut());
        scrub_category_error(observation.quota.as_mut());
        self.revalidate(deadline)?;
        Ok(observation)
    }

    /// Serve one framed request on an already accepted Unix stream. Reuses the
    /// authority's bounded framing/deadlines and kernel same-UID peer checks.
    /// The owner must stop accepting connections when the VM child exits.
    #[cfg(unix)]
    pub fn serve_connection(
        &self,
        mut stream: std::os::unix::net::UnixStream,
    ) -> std::io::Result<()> {
        use std::os::fd::AsRawFd;
        let peer = super::peer::peer_credentials(stream.as_raw_fd())?;
        if !super::peer::authorize_peer(peer, super::peer::effective_uid()) {
            return Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
        }
        let bounds = self.context.bounds;
        let deadline = Instant::now() + bounds.request_io_deadline;
        let response =
            match super::server::read_request(&mut stream, bounds.max_request_bytes, deadline) {
                Ok(bytes) => self.dispatch_before_deadline(&bytes, deadline),
                Err(super::server::ReadOutcome::Refused(response)) => response,
                Err(super::server::ReadOutcome::IdleOrIo) => return Ok(()),
            };
        super::server::write_response(&mut stream, &response, bounds.max_response_bytes, deadline)
    }

    /// Dispatch only the closed, account-scoped metadata subset. There is no
    /// caller-provided upstream RPC, endpoint, credential, home or environment.
    pub fn dispatch(&self, bytes: &[u8]) -> AuthorityResponse {
        self.dispatch_before_deadline(
            bytes,
            Instant::now() + self.context.bounds.request_io_deadline,
        )
    }

    fn dispatch_before_deadline(&self, bytes: &[u8], deadline: Instant) -> AuthorityResponse {
        if bytes.len() > self.context.bounds.max_request_bytes {
            return AuthorityResponse::error(
                "",
                ErrorCode::InvalidRequest,
                "VM CAM request is too large",
            );
        }
        let request = match decode_request(bytes) {
            Ok(request) => request,
            Err(failure) => return AuthorityResponse::from_failure(failure),
        };
        // Session-only extension: the host authority itself does not implement
        // this operation. The strict decoder already rejected duplicate keys.
        let catalog_request = matches!(&request.operation,
            DecodedOperation::Unsupported { operation } if operation == "vm.catalog.get");
        if catalog_request
            && !serde_json::from_slice::<serde_json::Value>(bytes)
                .is_ok_and(|value| value.as_object().is_some_and(|object| object.len() == 3))
        {
            return AuthorityResponse::error(
                request.request_id,
                ErrorCode::InvalidRequest,
                "vm.catalog.get does not accept parameters",
            );
        }
        let allowed = match &request.operation {
            DecodedOperation::AuthorityDescribe => true,
            DecodedOperation::SelectionGet { provider_id } => {
                provider_id == &self.binding.provider_id
            }
            DecodedOperation::AccountObserve {
                authority_id,
                request,
            } => authority_id == &self.context.authority_id && request.binding == self.binding,
            _ => catalog_request,
        };
        if !allowed {
            return AuthorityResponse::error(request.request_id, ErrorCode::AccessDenied,
                "VM CAM capability permits only bound account metadata; host authority RPC is refused");
        }
        if self.revalidate(deadline).is_err() {
            return AuthorityResponse::error(
                request.request_id,
                ErrorCode::Unavailable,
                "host CAM selection is unavailable or changed; ambient guest login is refused",
            );
        }
        let response = match request.operation {
            DecodedOperation::AuthorityDescribe => AuthorityResponse::result(
                request.request_id,
                json!({
                    "protocolVersion": PROTOCOL_VERSION,
                    "authorityId": self.context.authority_id,
                    "operations": OPERATIONS,
                    "vmAccountBinding": self.binding,
                    "vmExecutionReady": false,
                    "vmExecutionSupport": execution_support(&self.binding.provider_id),
                }),
            ),
            DecodedOperation::SelectionGet { .. } => AuthorityResponse::result(
                request.request_id,
                json!({
                    "selected": true,
                    "authorityId": self.context.authority_id,
                    "providerId": self.binding.provider_id,
                    "accountId": self.binding.account_id,
                    "accountIncarnation": self.binding.account_incarnation,
                    "selectionRevision": self.binding.selection_revision,
                }),
            ),
            DecodedOperation::AccountObserve {
                request: observe_request,
                ..
            } => match self.observe(observe_request.categories, deadline) {
                Ok(observation) => match serde_json::to_value(observation) {
                    Ok(value) => AuthorityResponse::result(&request.request_id, value),
                    Err(_) => AuthorityResponse::error(
                        &request.request_id,
                        ErrorCode::Unavailable,
                        "host CAM account observation could not be encoded",
                    ),
                },
                Err(_) => AuthorityResponse::error(
                    &request.request_id,
                    ErrorCode::Unavailable,
                    "host CAM account observation failed",
                ),
            },
            _ if catalog_request => match self.catalog_before_deadline(deadline) {
                Ok(catalog) => match serde_json::to_value(catalog) {
                    Ok(value) => AuthorityResponse::result(request.request_id, value),
                    Err(_) => AuthorityResponse::error(
                        request.request_id,
                        ErrorCode::Unavailable,
                        "host CAM catalog could not be encoded",
                    ),
                },
                Err(error) => AuthorityResponse::error(
                    request.request_id,
                    ErrorCode::Unavailable,
                    error.to_string(),
                ),
            },
            _ => AuthorityResponse::error(
                request.request_id,
                ErrorCode::AccessDenied,
                "VM CAM operation is not permitted",
            ),
        };
        if self.revalidate(deadline).is_err() {
            return AuthorityResponse::error(
                response.request_id,
                ErrorCode::Unavailable,
                "host CAM session is unavailable or revoked",
            );
        }
        if serde_json::to_vec(&response).map_or(true, |body| {
            body.len() > self.context.bounds.max_response_bytes
        }) {
            return AuthorityResponse::error(
                response.request_id,
                ErrorCode::Unavailable,
                "host CAM metadata exceeds the VM response ceiling",
            );
        }
        response
    }
}

fn scrub_category_error<T>(category: Option<&mut super::CategoryObservation<T>>) {
    if let Some(category) = category {
        if let ObservationOutcome::Failed { error } = &mut category.outcome {
            error.message = "host CAM account observation failed".into();
            category.content = None;
        }
    }
}
