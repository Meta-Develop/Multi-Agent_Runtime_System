//! Explicit opt-in resolution of routed relay targets from selected managed
//! accounts stored in [`StoredAccountRegistry`] + [`CredentialStore`].
//!
//! Security boundaries (`apps/desktop/docs/SECURITY_MODEL.md`, `apps/desktop/docs/ARCHITECTURE.md`):
//! - Strictly opt-in: headless `cam-relay` and `routed_targets_from_environment`
//!   never invoke this module and never read `CredentialStore` or vendor homes.
//! - Only `Complete`, `CredentialStore`-backed `ApiKey` accounts with a verified
//!   wire profile (currently `gemini-cli` and `claude-code`) are resolved here.
//!   [`resolve_managed_account_relay_targets`] resolves the provider's selected
//!   account only; [`resolve_all_managed_account_relay_targets`] resolves every
//!   complete account (owner-policy `Auto`), and
//!   [`resolve_managed_account_relay_targets_with_policy`] picks per provider
//!   between the two (`Auto` vs. an explicitly `Pinned` account).
//! - Vendor-written OAuth homes (`StoredAccountMaterial::VendorHome`, e.g.
//!   Grok CLI, Codex CLI, Claude Code) are explicitly refused without ever
//!   reading, parsing, or extracting files from those directories.
//! - Resolution acquires a [`SelectedUseLease`] per resolved account, bound to
//!   its exact `account_incarnation` and the provider's `selection_revision`,
//!   attaches both the incarnation and lease to the resulting
//!   [`RoutedRelayTarget`], and never copies secret bytes into logs,
//!   diagnostics, or error strings. Leases of different accounts of one
//!   provider are independent and held concurrently.

use std::collections::{BTreeMap, HashSet};
use std::time::{Duration, Instant};

use crate::account_authority::{SelectedUseLease, StoredAccountRegistry};
use crate::account_selection::{AccountSelectionMode, SelectionPolicyStore};
use crate::error::{Error, Result};
use crate::model::{
    AuthKind, RouteRule, StoredAccountMaterial, StoredAccountMetadata, StoredAccountState,
};
use crate::router::validate_rules;
use crate::storage::{CredentialStore, SecretRef};

use super::server::endpoint_host_is_loopback;
use super::{
    routed_targets_from_environment, RelayTarget, RelayUpstreamAuth, RoutedRelayTarget, WireFormat,
};

/// Pinned official HTTPS base URL for Gemini API-key relay targets.
pub const GEMINI_OFFICIAL_API_BASE_URL: &str = "https://generativelanguage.googleapis.com/";

/// Pinned official HTTPS base URL for Anthropic Claude API-key relay targets.
pub const ANTHROPIC_OFFICIAL_API_BASE_URL: &str = "https://api.anthropic.com/";

/// Bounded wait for acquiring a shared [`SelectedUseLease`] during managed
/// relay target resolution so exclusive registry leases never stall startup
/// indefinitely (`Error::AccountAuthorityBusy` on expiry).
const MANAGED_TARGET_LEASE_TIMEOUT: Duration = Duration::from_secs(5);

/// Explicit endpoint policy for opt-in managed-account relay target resolution.
///
/// Defaults to pinned official HTTPS endpoints per supported API-key provider.
/// Callers (and hermetic tests) may register per-provider overrides ONLY for
/// either the provider's pinned official HTTPS vendor host(s) or a loopback
/// endpoint (`127.0.0.1`, `[::1]`, RFC 6761 `localhost` / `*.localhost`).
/// Arbitrary third-party HTTPS hosts are strictly refused so a stored API key
/// can never be exfiltrated to an unowned host (`apps/desktop/docs/SECURITY_MODEL.md` §4).
#[derive(Debug, Clone, Default)]
pub struct ManagedRelayEndpointPolicy {
    overrides: BTreeMap<String, String>,
}

impl ManagedRelayEndpointPolicy {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register an explicit base URL override for `provider_id`, validating
    /// immediately that the URL obeys both [`RelayTarget::new`] and the
    /// vendor-host-or-loopback policy (`apps/desktop/docs/SECURITY_MODEL.md` §4).
    pub fn with_endpoint_override(
        mut self,
        provider_id: impl Into<String>,
        endpoint: impl Into<String>,
    ) -> Result<Self> {
        let provider_id = provider_id.into();
        let endpoint = endpoint.into();
        let profile = managed_api_key_profile(&provider_id)?;
        let _ = RelayTarget::new(&endpoint, profile.dialect)?;
        let parsed = reqwest::Url::parse(&endpoint)
            .map_err(|_| managed_relay_error("managed relay endpoint override is invalid"))?;
        let host_allowed = endpoint_host_is_loopback(&parsed)
            || (parsed.scheme() == "https"
                && parsed.port().is_none_or(|port| port == 443)
                && parsed.host_str().is_some_and(|host| {
                    profile
                        .allowed_vendor_hosts
                        .iter()
                        .any(|allowed| host.eq_ignore_ascii_case(allowed))
                }));
        if !host_allowed {
            return Err(managed_relay_error(format!(
                "managed relay endpoint override for `{provider_id}` must target the pinned vendor host over HTTPS or a loopback test listener"
            )));
        }
        self.overrides.insert(provider_id, endpoint);
        Ok(self)
    }

    fn endpoint_for<'a>(&'a self, provider_id: &str, default_url: &'a str) -> &'a str {
        self.overrides
            .get(provider_id)
            .map(String::as_str)
            .unwrap_or(default_url)
    }
}

struct ManagedApiKeyProfile {
    dialect: WireFormat,
    default_base_url: &'static str,
    allowed_vendor_hosts: &'static [&'static str],
    auth_header: Option<&'static str>,
}

fn managed_api_key_profile(provider_id: &str) -> Result<ManagedApiKeyProfile> {
    match provider_id {
        "gemini-cli" => Ok(ManagedApiKeyProfile {
            dialect: WireFormat::GeminiGenerateContent,
            default_base_url: GEMINI_OFFICIAL_API_BASE_URL,
            allowed_vendor_hosts: &["generativelanguage.googleapis.com"],
            auth_header: Some("x-goog-api-key"),
        }),
        "claude-code" => Ok(ManagedApiKeyProfile {
            dialect: WireFormat::AnthropicMessages,
            default_base_url: ANTHROPIC_OFFICIAL_API_BASE_URL,
            allowed_vendor_hosts: &["api.anthropic.com"],
            auth_header: Some("x-api-key"),
        }),
        _ => Err(managed_relay_error(format!(
            "provider `{provider_id}` does not support direct managed-account relay credential binding; configure an explicit runtime target environment group"
        ))),
    }
}

fn managed_relay_error(message: impl Into<String>) -> Error {
    Error::Io(std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        message.into(),
    ))
}

enum StoreSlot<'a, FS> {
    Borrowed(&'a dyn CredentialStore),
    Lazy {
        loader: Option<FS>,
        loaded: Option<Box<dyn CredentialStore>>,
    },
}

impl<FS> StoreSlot<'_, FS>
where
    FS: FnOnce() -> Result<Box<dyn CredentialStore>>,
{
    fn get(&mut self) -> Result<&dyn CredentialStore> {
        match self {
            Self::Borrowed(store) => Ok(*store),
            Self::Lazy { loader, loaded } => {
                if loaded.is_none() {
                    let load = loader.take().ok_or_else(|| {
                        Error::CredentialStoreUnavailable(
                            "credential store loader was already consumed".to_owned(),
                        )
                    })?;
                    *loaded = Some(load()?);
                }
                Ok(loaded.as_deref().expect("credential store populated above"))
            }
        }
    }
}

type UnusedLoader = fn() -> Result<Box<dyn CredentialStore>>;

/// Resolve one incarnation-bound, lease-backed [`RoutedRelayTarget`] per unique
/// provider named by `rules` from the selected complete `CredentialStore`-backed
/// API-key accounts in `registry`.
///
/// Fails closed if any rule provider has no selected complete account, uses a
/// vendor-written home rather than `CredentialStore`, uses a non-API-key auth
/// mode, has a missing/empty/malformed secret in `credential_store`, or lacks
/// a verified API-key relay wire profile.
///
/// This function acquires synchronous cross-process registry/lease locks and
/// reads from [`CredentialStore`]; async callers must invoke it via
/// `tokio::task::spawn_blocking`.
pub fn resolve_managed_account_relay_targets(
    rules: &[RouteRule],
    registry: &StoredAccountRegistry,
    credential_store: &dyn CredentialStore,
    endpoints: &ManagedRelayEndpointPolicy,
) -> Result<Vec<RoutedRelayTarget>> {
    validate_rules(rules)
        .map_err(|err| Error::Io(std::io::Error::new(std::io::ErrorKind::InvalidInput, err)))?;

    let deadline = Instant::now() + MANAGED_TARGET_LEASE_TIMEOUT;
    let mut store = StoreSlot::<UnusedLoader>::Borrowed(credential_store);
    let mut seen = HashSet::new();
    let mut targets = Vec::new();
    for rule in rules {
        if !seen.insert(rule.provider_id.as_str()) {
            continue;
        }
        let target = resolve_single_managed_provider(
            &rule.provider_id,
            registry,
            &mut store,
            endpoints,
            deadline,
        )?;
        targets.push(target);
    }
    Ok(targets)
}

/// Resolve one incarnation-bound, lease-backed [`RoutedRelayTarget`] for EVERY
/// complete `CredentialStore`-backed API-key account of each unique provider
/// named by `rules` (owner-policy `Auto`), each holding its own per-account
/// [`SelectedUseLease`] acquired via
/// [`StoredAccountRegistry::acquire_account_use`]'s bounded variant.
///
/// Accounts that cannot be relayed (vendor-written OAuth homes, non-API-key
/// auth, missing or malformed stored credentials, or an account replaced
/// while resolving) are skipped so one unusable account never blocks the
/// others. The call fails closed, returning the first refusal, only when a
/// rule provider ends up with no usable account at all.
///
/// Like [`resolve_managed_account_relay_targets`], this acquires synchronous
/// cross-process locks; async callers must use `tokio::task::spawn_blocking`.
pub fn resolve_all_managed_account_relay_targets(
    rules: &[RouteRule],
    registry: &StoredAccountRegistry,
    credential_store: &dyn CredentialStore,
    endpoints: &ManagedRelayEndpointPolicy,
) -> Result<Vec<RoutedRelayTarget>> {
    validate_rules(rules)
        .map_err(|err| Error::Io(std::io::Error::new(std::io::ErrorKind::InvalidInput, err)))?;

    let deadline = Instant::now() + MANAGED_TARGET_LEASE_TIMEOUT;
    let mut store = StoreSlot::<UnusedLoader>::Borrowed(credential_store);
    let mut seen = HashSet::new();
    let mut targets = Vec::new();
    for rule in rules {
        if !seen.insert(rule.provider_id.as_str()) {
            continue;
        }
        targets.extend(resolve_all_accounts_of_provider(
            &rule.provider_id,
            registry,
            &mut store,
            endpoints,
            deadline,
        )?);
    }
    Ok(targets)
}

/// Resolve managed targets honoring the per-provider [`SelectionPolicyStore`]:
/// `Auto` (the default) resolves every complete account like
/// [`resolve_all_managed_account_relay_targets`]; `Pinned` resolves only the
/// pinned account (selected or not) and fails closed when it is absent,
/// incomplete or unusable.
pub fn resolve_managed_account_relay_targets_with_policy(
    rules: &[RouteRule],
    registry: &StoredAccountRegistry,
    credential_store: &dyn CredentialStore,
    endpoints: &ManagedRelayEndpointPolicy,
    policies: &SelectionPolicyStore,
) -> Result<Vec<RoutedRelayTarget>> {
    let mut store = StoreSlot::<UnusedLoader>::Borrowed(credential_store);
    resolve_managed_account_relay_targets_with_policy_slot(
        rules, registry, &mut store, endpoints, policies,
    )
}

/// Like [`resolve_managed_account_relay_targets_with_policy`], but invokes
/// `load_store` lazily at most once and ONLY when at least one matched
/// complete API-key account actually requires `StoredAccountMaterial::CredentialStore`.
pub fn resolve_managed_account_relay_targets_with_policy_lazy<FS>(
    rules: &[RouteRule],
    registry: &StoredAccountRegistry,
    load_store: FS,
    endpoints: &ManagedRelayEndpointPolicy,
    policies: &SelectionPolicyStore,
) -> Result<Vec<RoutedRelayTarget>>
where
    FS: FnOnce() -> Result<Box<dyn CredentialStore>>,
{
    let mut store = StoreSlot::Lazy {
        loader: Some(load_store),
        loaded: None,
    };
    resolve_managed_account_relay_targets_with_policy_slot(
        rules, registry, &mut store, endpoints, policies,
    )
}

fn resolve_managed_account_relay_targets_with_policy_slot<FS>(
    rules: &[RouteRule],
    registry: &StoredAccountRegistry,
    credential_store: &mut StoreSlot<'_, FS>,
    endpoints: &ManagedRelayEndpointPolicy,
    policies: &SelectionPolicyStore,
) -> Result<Vec<RoutedRelayTarget>>
where
    FS: FnOnce() -> Result<Box<dyn CredentialStore>>,
{
    validate_rules(rules)
        .map_err(|err| Error::Io(std::io::Error::new(std::io::ErrorKind::InvalidInput, err)))?;

    let deadline = Instant::now() + MANAGED_TARGET_LEASE_TIMEOUT;
    let mut seen = HashSet::new();
    let mut targets = Vec::new();
    for rule in rules {
        let provider_id = rule.provider_id.as_str();
        if !seen.insert(provider_id) {
            continue;
        }
        let policy = policies.policy_for(provider_id);
        match (policy.mode, policy.pinned_account_id) {
            (AccountSelectionMode::Pinned, Some(account_id)) => {
                let account = registry.complete(provider_id, &account_id)?;
                targets.push(resolve_one_account(
                    &account,
                    registry,
                    credential_store,
                    endpoints,
                    deadline,
                )?);
            }
            (AccountSelectionMode::Pinned, None) => {
                return Err(managed_relay_error(format!(
                    "pinned selection policy for `{provider_id}` names no account"
                )));
            }
            (AccountSelectionMode::Auto, _) => {
                targets.extend(resolve_all_accounts_of_provider(
                    provider_id,
                    registry,
                    credential_store,
                    endpoints,
                    deadline,
                )?);
            }
        }
    }
    Ok(targets)
}

/// Bind each incarnation-bound target to its operator-configured soft/hard
/// thresholds and reserve floor so automatic routing never spends past them.
/// Targets without a configured limit, or without an incarnation binding
/// (limits are incarnation-scoped), are returned unchanged.
pub fn apply_account_limits(
    targets: Vec<RoutedRelayTarget>,
    limits: &crate::account_limits::AccountLimitsStore,
) -> Result<Vec<RoutedRelayTarget>> {
    targets
        .into_iter()
        .map(|target| {
            let configured = target.account_incarnation().map(|incarnation| {
                limits.limits_for(target.provider_id(), target.account_id(), incarnation)
            });
            let target = target.with_limits_source(limits.path());
            match configured {
                Some(configured) if !configured.is_empty() => {
                    target.with_account_limits(configured)
                }
                _ => Ok(target),
            }
        })
        .collect()
}

/// Resolve routed relay targets preferring explicit
/// `CODING_AGENT_MANAGER_RELAY_TARGET_<KEY>_*` environment groups when
/// configured for a provider, and resolving any remaining rule providers via
/// [`resolve_managed_account_relay_targets`].
///
/// Partial or malformed environment groups still fail closed immediately rather
/// than silently falling back to a managed account.
pub fn resolve_routed_targets_preferring_environment(
    rules: &[RouteRule],
    registry: &StoredAccountRegistry,
    credential_store: &dyn CredentialStore,
    endpoints: &ManagedRelayEndpointPolicy,
) -> Result<Vec<RoutedRelayTarget>> {
    validate_rules(rules)
        .map_err(|err| Error::Io(std::io::Error::new(std::io::ErrorKind::InvalidInput, err)))?;

    let mut targets = routed_targets_from_environment(rules)?;
    let covered: HashSet<String> = targets
        .iter()
        .map(|target| target.provider_id().to_owned())
        .collect();
    let remaining_rules: Vec<RouteRule> = rules
        .iter()
        .filter(|rule| !covered.contains(&rule.provider_id))
        .cloned()
        .collect();
    if !remaining_rules.is_empty() {
        let managed = resolve_managed_account_relay_targets(
            &remaining_rules,
            registry,
            credential_store,
            endpoints,
        )?;
        targets.extend(managed);
    }
    Ok(targets)
}

fn resolve_all_accounts_of_provider<FS>(
    provider_id: &str,
    registry: &StoredAccountRegistry,
    credential_store: &mut StoreSlot<'_, FS>,
    endpoints: &ManagedRelayEndpointPolicy,
    deadline: Instant,
) -> Result<Vec<RoutedRelayTarget>>
where
    FS: FnOnce() -> Result<Box<dyn CredentialStore>>,
{
    // Unsupported providers are refused up front, before any lease is taken.
    managed_api_key_profile(provider_id)?;
    let accounts = registry.list_complete_accounts(provider_id)?;
    let mut targets = Vec::with_capacity(accounts.len());
    let mut first_error = None;
    for account in &accounts {
        match resolve_one_account(account, registry, credential_store, endpoints, deadline) {
            Ok(target) => targets.push(target),
            Err(error) => {
                first_error.get_or_insert(error);
            }
        }
    }
    if targets.is_empty() {
        return Err(first_error.unwrap_or_else(|| {
            managed_relay_error(format!(
                "no complete managed account is registered for `{provider_id}`"
            ))
        }));
    }
    Ok(targets)
}

/// Lease and bind one exact complete account incarnation.
fn resolve_one_account<FS>(
    account: &StoredAccountMetadata,
    registry: &StoredAccountRegistry,
    credential_store: &mut StoreSlot<'_, FS>,
    endpoints: &ManagedRelayEndpointPolicy,
    deadline: Instant,
) -> Result<RoutedRelayTarget>
where
    FS: FnOnce() -> Result<Box<dyn CredentialStore>>,
{
    // Refuse before leasing so unsupported accounts never hold a lease.
    managed_api_key_profile(&account.provider_id)?;
    let (lease, account) = registry.acquire_account_use_snapshot(
        &account.provider_id,
        &account.id,
        &account.account_incarnation,
        Some(deadline),
    )?;
    bind_managed_account(account, lease, credential_store, endpoints)
}

fn resolve_single_managed_provider<FS>(
    provider_id: &str,
    registry: &StoredAccountRegistry,
    credential_store: &mut StoreSlot<'_, FS>,
    endpoints: &ManagedRelayEndpointPolicy,
    deadline: Instant,
) -> Result<RoutedRelayTarget>
where
    FS: FnOnce() -> Result<Box<dyn CredentialStore>>,
{
    managed_api_key_profile(provider_id)?;
    let (lease, account) =
        registry.acquire_current_selected_use_snapshot_with_deadline(provider_id, deadline)?;
    bind_managed_account(account, lease, credential_store, endpoints)
}

fn bind_managed_account<FS>(
    account: StoredAccountMetadata,
    lease: SelectedUseLease,
    credential_store: &mut StoreSlot<'_, FS>,
    endpoints: &ManagedRelayEndpointPolicy,
) -> Result<RoutedRelayTarget>
where
    FS: FnOnce() -> Result<Box<dyn CredentialStore>>,
{
    let provider_id = account.provider_id.clone();
    let provider_id = provider_id.as_str();
    let profile = managed_api_key_profile(provider_id)?;

    if account.state != StoredAccountState::Complete {
        return Err(Error::StaleAccount {
            account_id: account.id,
        });
    }

    if account.material != StoredAccountMaterial::CredentialStore {
        return Err(managed_relay_error(format!(
            "account for `{provider_id}` is backed by a vendor home, which the relay refuses to extract; use a CredentialStore API-key account or configure an explicit runtime target environment group"
        )));
    }
    if account.auth_kind != AuthKind::ApiKey {
        return Err(managed_relay_error(format!(
            "account for `{provider_id}` does not use API-key credentials supported by direct relay binding"
        )));
    }

    let secret = credential_store
        .get()?
        .get(&SecretRef::for_account(&account.provider_id, &account.id))?
        .ok_or_else(|| {
            Error::CredentialStoreUnavailable(format!(
                "stored credential for a `{provider_id}` account is missing"
            ))
        })?;
    let raw = secret.expose();
    if raw.is_empty()
        || raw.first().is_some_and(u8::is_ascii_whitespace)
        || raw.last().is_some_and(u8::is_ascii_whitespace)
    {
        return Err(managed_relay_error(format!(
            "stored credential for a `{provider_id}` account is empty or has surrounding whitespace"
        )));
    }

    let auth = match profile.auth_header {
        Some(header_name) => RelayUpstreamAuth::header(header_name, secret)?,
        None => RelayUpstreamAuth::bearer(secret),
    };
    let endpoint = endpoints.endpoint_for(provider_id, profile.default_base_url);
    let target = RelayTarget::new(endpoint, profile.dialect)?.with_auth(auth)?;
    RoutedRelayTarget::new(provider_id.to_owned(), account.id, target)?
        .with_account_incarnation(account.account_incarnation)?
        .with_selected_use_lease(lease)
}
