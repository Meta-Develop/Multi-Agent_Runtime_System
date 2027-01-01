//! Provider adapters.
//!
//! Every managed agent tool is reached through exactly one [`ProviderAdapter`].
//! Core code never special-cases a vendor; adding a tool means adding a module
//! here and one line in [`registry`]. See `apps/desktop/docs/ARCHITECTURE.md`.
//!
//! Config-path claims in these modules carry a confidence marker matching
//! `docs/research/`:
//! `[verified-local]` observed on a real installation, `[verified-docs]` from
//! official documentation, `[inferred]` reasoned but unconfirmed,
//! `[unknown]` not yet established. Never upgrade a marker without evidence.

use std::collections::{BTreeSet, HashSet};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use crate::error::{Error, Result};
use crate::model::{
    Account, AuthKind, InstallState, ProviderDescriptor, QuotaSnapshot, StoredAccountMaterial,
    StoredAccountMetadata, StoredAccountState,
};
use crate::storage::{CredentialStore, Secret, SecretRef};

pub use crate::account_authority::{
    AuthObservation, CategoryObservation, ModelsObservation, ObservationError,
    ObservationErrorKind, ObservationOutcome, ObserveCategory, QuotaObservation,
    SelectedAccountBinding, SelectedUseLease, StoredAccountRegistry,
};

pub mod leased_launch;
pub use leased_launch::{spawn_selected_launch, LeasedChild};
pub mod launch_lifecycle;
pub mod observe;
pub use observe::{observe_selected_account, observe_selected_account_with_deadline};

pub mod antigravity_cli;
pub(crate) mod catalog_refresh;
pub mod claude_code;
pub mod codex_cli;
pub mod cursor;
pub mod deepseek_cli;
pub mod fireworks_nexus;
pub mod gemini_cli;
pub(crate) mod gemini_oauth;
pub mod github_copilot;
pub mod grok_cli;
pub mod opencode_cli;
pub mod vibe_cli;

pub(crate) use gemini_oauth::{OAuthLoginRunError, LOGIN_DEADLINE};

/// Account-free harness for external inference through the MARS host relay.
pub const DEFAULT_EXTERNAL_MODEL_HARNESS: &str = "opencode";

/// Whether prepare already validated an existing managed OAuth marker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingOAuthHomePlan {
    NeedsInteractiveOAuth,
    RecoveredExistingMarker,
}

/// Isolated managed home plus whether interactive OAuth still has to run.
pub struct PreparedPendingOAuthHome {
    pub path: PathBuf,
    pub plan: PendingOAuthHomePlan,
}

/// How activating an account changes what the provider tool will use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActivationMechanism {
    /// The adapter atomically updates the vendor's live configuration.
    ToolConfiguration,
    /// Core persists a selection which is consumed only by an app-launched
    /// child process or a host relay for external inference.
    LaunchEnvironment,
}

/// Non-secret declaration for the core-owned account lifecycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ManagedAccountPlan {
    pub auth_kind: AuthKind,
    pub material: StoredAccountMaterial,
}

/// One environment action declared by an adapter for a launched child.
///
/// Secret material is never carried here. `Secret` means core derives a
/// [`SecretRef`] from the selected account and resolves it immediately before
/// spawning the child.
#[derive(Clone)]
enum LaunchEnvironment {
    SetPlain { name: String, value: OsString },
    SetSecret { name: String },
    SetPrivateFileSecret { name: String, path: PathBuf },
    Remove { name: String },
}

/// Complete adapter-declared command for an environment-selected account.
///
/// This type deliberately implements neither `Serialize` nor `Debug`: program
/// arguments and environment values are native-core data, never IPC payloads.
#[derive(Clone)]
pub struct LaunchSpec {
    program: PathBuf,
    args: Vec<OsString>,
    environment: Vec<LaunchEnvironment>,
    working_directory: Option<PathBuf>,
    credential_inputs: Vec<String>,
}

impl LaunchSpec {
    pub fn new(program: impl Into<PathBuf>) -> Self {
        Self {
            program: program.into(),
            args: Vec::new(),
            environment: Vec::new(),
            working_directory: None,
            credential_inputs: Vec::new(),
        }
    }

    pub fn arg(mut self, arg: impl Into<OsString>) -> Self {
        self.args.push(arg.into());
        self
    }

    /// Set the exact workspace whose provider settings apply to this launch.
    pub fn current_dir(mut self, directory: impl Into<PathBuf>) -> Self {
        self.working_directory = Some(directory.into());
        self
    }

    /// Set public, non-secret environment data such as a selected home path.
    pub fn set_plain_env(mut self, name: impl Into<String>, value: impl Into<OsString>) -> Self {
        self.environment.push(LaunchEnvironment::SetPlain {
            name: name.into(),
            value: value.into(),
        });
        self
    }

    /// Set one variable from the selected account's credential at spawn time.
    pub fn set_secret_env(mut self, name: impl Into<String>) -> Self {
        self.environment
            .push(LaunchEnvironment::SetSecret { name: name.into() });
        self
    }

    /// Set one variable from a validated owner-only private file in the
    /// selected account's `VendorHome` at spawn time without touching
    /// `CredentialStore`.
    pub fn set_private_file_secret_env(
        mut self,
        name: impl Into<String>,
        path: impl Into<PathBuf>,
    ) -> Self {
        self.environment
            .push(LaunchEnvironment::SetPrivateFileSecret {
                name: name.into(),
                path: path.into(),
            });
        self
    }

    /// Remove an inherited variable which would override the selected account.
    pub fn remove_env(mut self, name: impl Into<String>) -> Self {
        self.environment
            .push(LaunchEnvironment::Remove { name: name.into() });
        self
    }

    pub fn requires_credential(&self) -> bool {
        self.environment
            .iter()
            .any(|entry| matches!(entry, LaunchEnvironment::SetSecret { .. }))
    }

    pub fn has_private_file_secret(&self) -> bool {
        self.environment
            .iter()
            .any(|entry| matches!(entry, LaunchEnvironment::SetPrivateFileSecret { .. }))
    }

    /// Declare inherited credential inputs that must be removed or replaced
    /// from the selected store. Values are never read from the parent process.
    pub fn credential_environment_inputs(
        mut self,
        names: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.credential_inputs
            .extend(names.into_iter().map(Into::into));
        self
    }

    /// Non-secret `SetPlain` environment mutations declared for a launch.
    pub fn plain_environment(&self) -> Vec<(String, OsString)> {
        self.environment
            .iter()
            .filter_map(|entry| match entry {
                LaunchEnvironment::SetPlain { name, value } => Some((name.clone(), value.clone())),
                LaunchEnvironment::SetSecret { .. }
                | LaunchEnvironment::SetPrivateFileSecret { .. }
                | LaunchEnvironment::Remove { .. } => None,
            })
            .collect()
    }

    /// Inherited variables an adapter requires removing before launch.
    pub fn environment_removals(&self) -> Vec<String> {
        self.environment
            .iter()
            .filter_map(|entry| match entry {
                LaunchEnvironment::Remove { name } => Some(name.clone()),
                LaunchEnvironment::SetPlain { .. }
                | LaunchEnvironment::SetSecret { .. }
                | LaunchEnvironment::SetPrivateFileSecret { .. } => None,
            })
            .collect()
    }
}

/// Verified active owner `(account_id, account_incarnation)` for an ambient
/// plan observation.
pub type AmbientPlanOwner = (String, Option<String>);

/// Ambient plan label paired with its atomically verified active owner.
pub type AmbientPlanWithOwner = (Option<String>, Option<AmbientPlanOwner>);

/// The contract every managed tool must satisfy.
///
/// Implementations must be side-effect free except in [`activate_account`],
/// [`add_account`], [`delete_account`], and [`provision_stored_account`].
/// [`activate_account`] must write a recoverable backup before it replaces any
/// file the user's tool owns (NFR-4 in `apps/desktop/docs/SPEC.md`). Core-managed lifecycle
/// hooks are journaled by [`StoredAccountRegistry`].
pub trait ProviderAdapter: Send + Sync {
    /// Stable identifier used in config, IPC, and on disk. Never renamed.
    fn id(&self) -> &'static str;

    /// Optional default execution harness for an external inference provider.
    fn default_execution_harness(&self) -> Option<&'static str> {
        None
    }

    /// Static description of the provider, independent of machine state.
    fn descriptor(&self) -> ProviderDescriptor;

    /// Files and directories this adapter reads or writes on this host.
    ///
    /// Used by diagnostics and by the backup subsystem. Paths that do not exist
    /// are still returned, so the caller can report what was expected.
    fn config_paths(&self) -> Vec<PathBuf>;

    /// Whether the tool appears to be installed on this machine.
    fn detect(&self) -> InstallState;

    /// Accounts the adapter can see, including the currently active one.
    fn list_accounts(&self) -> Result<Vec<Account>>;

    /// Whether activation writes vendor config or selects launch environment.
    ///
    /// Existing adapters keep their file-based behaviour by default. An
    /// environment-selected adapter must implement local launch or declare a relay harness.
    fn activation_mechanism(&self) -> ActivationMechanism {
        ActivationMechanism::ToolConfiguration
    }

    /// Declare the child command and exact environment selection for `account`.
    ///
    /// Core owns applying this declaration to a child process. Implementations
    /// must never mutate the application process environment.
    fn launch_spec(&self, _account: &StoredAccountMetadata) -> Result<LaunchSpec> {
        Err(Error::NotImplemented("launch_account"))
    }

    /// Opt into the core-owned stored-account lifecycle.
    ///
    /// `None` preserves legacy adapter-owned add/delete behavior. Managed
    /// adapters must implement both lifecycle hooks below.
    fn managed_account_plan(&self) -> Option<ManagedAccountPlan> {
        None
    }

    /// Plan for one requested auth kind, if this adapter manages that kind.
    ///
    /// The default keeps a single-plan adapter working: it returns the
    /// adapter's only plan when the kind matches, otherwise `None`.
    fn managed_account_plan_for(&self, auth_kind: AuthKind) -> Option<ManagedAccountPlan> {
        self.managed_account_plan()
            .filter(|plan| plan.auth_kind == auth_kind)
    }

    /// Provision material for a core-owned pending account.
    ///
    /// A credential-backed provider returns a `Secret` acquired entirely in
    /// native code. A vendor-home provider writes only its managed vendor home
    /// and returns `None`. The default fails closed.
    fn provision_stored_account(&self, _account: &StoredAccountMetadata) -> Result<Option<Secret>> {
        Err(Error::NotImplemented("provision_stored_account"))
    }

    /// Validate that a pre-existing unregistered legacy OAuth slot on disk
    /// contains structurally usable OAuth credential material before legacy
    /// enrollment promotes it to a `Complete` stored account.
    fn validate_legacy_oauth_enrollment(&self, _account_id: &str) -> Result<()> {
        Err(Error::NotImplemented("validate_legacy_oauth_enrollment"))
    }

    /// Read-only refusal/gating hook run before deletion becomes durable.
    ///
    /// Implementations may check locks or active sessions before metadata and
    /// app-owned isolated material are removed. The default fails closed.
    fn validate_stored_account_delete(&self, _account: &StoredAccountMetadata) -> Result<()> {
        Err(Error::NotImplemented("validate_stored_account_delete"))
    }

    /// Remove this application's isolated managed account directory under
    /// `{data_dir}/accounts/{provider_id}/{account_id}` during commit for
    /// `VendorHome` accounts. Must never follow symlinks or touch ambient user
    /// directories. Defaults to a no-op for adapters without managed home cleanup.
    fn cleanup_managed_account_dir(&self, _account: &StoredAccountMetadata) -> Result<()> {
        Ok(())
    }

    /// Make `account_id` the account the tool will use on its next start.
    ///
    /// Must be atomic from the tool's point of view: either the switch fully
    /// happened or the previous state is intact.
    fn activate_account(&self, account_id: &str) -> Result<()>;

    /// Legacy adapter-owned creation of a stored account named `account_id`.
    ///
    /// May be long-running and interactive: an implementation may spawn the
    /// vendor tool's own login so the user can complete a browser sign-in at
    /// that tool's prompts. Stdio is inherited; this application does not
    /// compose, parse, or log credential material.
    ///
    /// A provider may create an isolated vendor-written managed home, but must
    /// not mutate the home currently used by externally launched tools. A
    /// failed attempt must remain recoverable.
    ///
    /// The default returns [`Error::NotImplemented`] so an adapter that has
    /// not grown this method cannot be mistaken for one that has (NFR-8).
    fn add_account(&self, _account_id: &str) -> Result<()> {
        Err(Error::NotImplemented("add_account"))
    }

    /// Legacy adapter-owned deletion. Provider-specific semantics apply; core-
    /// managed environment accounts remove the managed account directory under
    /// `{data_dir}/accounts/{provider}/{id}` while leaving ambient user homes
    /// untouched.
    ///
    /// The default returns [`Error::NotImplemented`] so an adapter that has
    /// not grown this method cannot be mistaken for one that has (NFR-8).
    fn delete_account(&self, _account_id: &str) -> Result<()> {
        Err(Error::NotImplemented("delete_account"))
    }

    /// Quota signals the provider exposes, if any.
    ///
    /// Returning an empty vector is correct and expected for providers that
    /// publish no usable signal. Never synthesise a number.
    fn quota(&self) -> Result<Vec<QuotaSnapshot>> {
        Ok(Vec::new())
    }

    /// Optional non-secret plan label sourced independently of quota usage.
    ///
    /// A plan name never implies that a numeric quota signal exists.
    fn plan_label(&self) -> Result<Option<String>> {
        Ok(None)
    }

    /// Ambient plan label paired with its atomically verified active owner
    /// `(account_id, account_incarnation)`.
    ///
    /// Adapters exposing an ambient plan label must revalidate live identity
    /// around collection and discard the plan when ownership changes or cannot
    /// be established.
    fn ambient_plan_with_owner(&self) -> Result<AmbientPlanWithOwner> {
        let plan = self.plan_label()?;
        Ok((plan, None))
    }

    /// Account-scoped quota read. Defaults to the legacy provider-wide hook.
    fn quota_for_account(&self, account: &StoredAccountMetadata) -> Result<Vec<QuotaSnapshot>> {
        let _ = account;
        self.quota()
    }

    /// Account-scoped plan label. Fail closed (`Ok(None)`) unless the adapter
    /// explicitly reads the selected managed account's own metadata rather than
    /// falling back to the user's ambient home.
    fn plan_label_for_account(&self, account: &StoredAccountMetadata) -> Result<Option<String>> {
        let _ = account;
        Ok(None)
    }

    /// Collect quota snapshots and optional plan label together for a single stored
    /// account within an optional absolute deadline, avoiding duplicate probes
    /// and preserving explicit errors from either field.
    fn quota_and_plan_for_account_with_deadline(
        &self,
        account: &StoredAccountMetadata,
        deadline: Option<Instant>,
    ) -> Result<(Vec<QuotaSnapshot>, Option<String>)> {
        let _ = deadline;
        let snapshots = self.quota_for_account(account)?;
        if snapshots.is_empty() {
            return Ok((snapshots, None));
        }
        let plan_label = self.plan_label_for_account(account)?;
        Ok((snapshots, plan_label))
    }

    /// Store-aware variant of
    /// [`Self::quota_and_plan_for_account_with_deadline`].
    ///
    /// Adapters whose live quota probe needs the account's credential (for
    /// example a bearer held only in the `CredentialStore`) override this
    /// method. The default ignores the store, so every other adapter keeps its
    /// existing behavior.
    fn quota_and_plan_for_account_with_store_and_deadline(
        &self,
        account: &StoredAccountMetadata,
        _credential_store: Option<&dyn CredentialStore>,
        deadline: Option<Instant>,
    ) -> Result<(Vec<QuotaSnapshot>, Option<String>)> {
        self.quota_and_plan_for_account_with_deadline(account, deadline)
    }

    /// Observe the exact selected binding within an optional request deadline.
    ///
    /// Preserves binding-aware adapter overrides (`observe_account_for_binding`)
    /// by default; adapters with deadline-bounded probes (such as Codex) override
    /// this method to honor `deadline` while keeping binding validation intact.
    fn observe_account_for_binding_with_deadline(
        &self,
        account: &StoredAccountMetadata,
        binding: &SelectedAccountBinding,
        categories: &BTreeSet<ObserveCategory>,
        credential_store: Option<&dyn CredentialStore>,
        deadline: Option<Instant>,
    ) -> Result<observe::AdapterObservePayload> {
        let _ = deadline;
        self.observe_account_for_binding(account, binding, categories, credential_store)
    }

    /// Observe the exact selected binding, preserving legacy adapter overrides.
    fn observe_account_for_binding(
        &self,
        account: &StoredAccountMetadata,
        _binding: &SelectedAccountBinding,
        categories: &BTreeSet<ObserveCategory>,
        credential_store: Option<&dyn CredentialStore>,
    ) -> Result<observe::AdapterObservePayload> {
        self.observe_account(account, categories, credential_store)
    }

    /// Read-only observations for one stored account and explicit categories.
    fn observe_account(
        &self,
        account: &StoredAccountMetadata,
        categories: &BTreeSet<ObserveCategory>,
        credential_store: Option<&dyn CredentialStore>,
    ) -> Result<observe::AdapterObservePayload> {
        self.observe_account_with_deadline(account, categories, credential_store, None)
    }

    /// Read-only observations for one stored account with an optional absolute
    /// request deadline covering spawning, probing, and cleanup.
    fn observe_account_with_deadline(
        &self,
        account: &StoredAccountMetadata,
        categories: &BTreeSet<ObserveCategory>,
        credential_store: Option<&dyn CredentialStore>,
        deadline: Option<Instant>,
    ) -> Result<observe::AdapterObservePayload> {
        let mut payload = observe::AdapterObservePayload::empty();
        if categories.contains(&ObserveCategory::Auth) {
            payload.auth = Some(self.observe_auth_for_account(account, credential_store)?);
        }
        if categories.contains(&ObserveCategory::Models) {
            payload.models = Some(self.observe_models_for_account(account)?);
        }
        if categories.contains(&ObserveCategory::Quota) {
            const RESPONSE_IO_RESERVE: Duration = Duration::from_millis(350);
            let probe_deadline = match deadline {
                Some(deadline) => {
                    let Some(bounded) = deadline.checked_sub(RESPONSE_IO_RESERVE) else {
                        payload.quota = Some(CategoryObservation::failed(ObservationError {
                            kind: ObservationErrorKind::Other,
                            message: "account observation deadline exceeded".to_string(),
                        }));
                        return Ok(payload);
                    };
                    if Instant::now() >= bounded {
                        payload.quota = Some(CategoryObservation::failed(ObservationError {
                            kind: ObservationErrorKind::Other,
                            message: "account observation deadline exceeded".to_string(),
                        }));
                        return Ok(payload);
                    }
                    Some(bounded)
                }
                None => None,
            };
            payload.quota = Some(
                match self.quota_and_plan_for_account_with_store_and_deadline(
                    account,
                    credential_store,
                    probe_deadline,
                ) {
                    Ok((snapshots, _)) if snapshots.is_empty() => CategoryObservation::unknown(),
                    Ok((snapshots, plan_label)) => {
                        if let Some(message) = observe::invalid_quota_snapshot_message(&snapshots) {
                            CategoryObservation::failed(ObservationError {
                                kind: ObservationErrorKind::Other,
                                message: message.to_string(),
                            })
                        } else {
                            let now = time::OffsetDateTime::now_utc();
                            let fresh: Vec<QuotaSnapshot> = snapshots
                                .into_iter()
                                .filter(|snap| {
                                    !crate::quota_cache::snapshot_is_expired_at(snap, now)
                                })
                                .collect();
                            if fresh.is_empty() {
                                CategoryObservation::unknown()
                            } else {
                                CategoryObservation::observed(QuotaObservation {
                                    snapshots: fresh,
                                    plan_label,
                                })
                            }
                        }
                    }
                    Err(Error::NotImplemented(_)) => CategoryObservation::unavailable(),
                    Err(error) => {
                        CategoryObservation::failed(observe::observation_error_from_core(&error))
                    }
                },
            );
        }
        Ok(payload)
    }

    fn observe_auth_for_account(
        &self,
        _account: &StoredAccountMetadata,
        _credential_store: Option<&dyn CredentialStore>,
    ) -> Result<CategoryObservation<AuthObservation>> {
        Ok(observe::auth_category_unavailable())
    }

    fn observe_models_for_account(
        &self,
        _account: &StoredAccountMetadata,
    ) -> Result<CategoryObservation<ModelsObservation>> {
        Ok(observe::models_category_default())
    }

    /// Catalog-designated auxiliary model of a managed account, derived only
    /// from catalog attributes. Fail-safe: `None` unless the provider can prove one.
    fn managed_auxiliary_model_id_for_account(
        &self,
        _account: &StoredAccountMetadata,
    ) -> Option<String> {
        None
    }
}

/// Spawn an adapter-declared provider process for a selected account.
///
/// Stdio is inherited and never captured. Secret values are retrieved only for
/// `SetSecret` entries immediately before `spawn`, applied only to this
/// `Command`, and never included in an error or return value.
/// Stored-account callers should use [`spawn_selected_launch`] to retain the
/// exact selected-use lease throughout child custody.
pub fn spawn_launch(
    spec: LaunchSpec,
    account: &StoredAccountMetadata,
    credential_store: Option<&dyn CredentialStore>,
) -> Result<Child> {
    spawn_launch_with(spec, account, credential_store, |command| {
        spawn_command(command, &account.provider_id)
    })
}

// The lifecycle supplies the final admission check at the actual spawn edge.
fn spawn_launch_with(
    spec: LaunchSpec,
    account: &StoredAccountMetadata,
    credential_store: Option<&dyn CredentialStore>,
    spawn: impl FnOnce(&mut Command) -> Result<Child>,
) -> Result<Child> {
    if account.state != StoredAccountState::Complete || !account.is_selected {
        return Err(Error::ConfigWrite {
            provider: account.provider_id.clone(),
            reason: format!(
                "account `{}` is not a selected complete account",
                account.id
            ),
        });
    }

    validate_launch_environment(&spec, account)?;

    let mut command = Command::new(&spec.program);
    command
        .args(&spec.args)
        .current_dir(
            spec.working_directory
                .as_ref()
                .expect("validated launch working directory"),
        )
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());

    for entry in spec.environment {
        match entry {
            LaunchEnvironment::SetPlain { name, value } => {
                command.env(name, value);
            }
            LaunchEnvironment::SetSecret { name } => {
                let store = credential_store.ok_or_else(|| {
                    Error::CredentialStoreUnavailable(
                        "the selected launch requires a credential store".to_string(),
                    )
                })?;
                let key = SecretRef::for_account(&account.provider_id, &account.id);
                let secret = store
                    .get(&key)?
                    .ok_or_else(|| Error::UnknownAccount(account.id.clone()))?;
                let value = std::str::from_utf8(secret.expose()).map_err(|_| {
                    Error::CredentialStoreUnavailable(
                        "the selected credential is not valid UTF-8".to_string(),
                    )
                })?;
                command.env(name, value);
            }
            LaunchEnvironment::SetPrivateFileSecret { name, path } => {
                let secret = read_launch_private_secret_file(account, &path)?;
                let value = std::str::from_utf8(&secret).map_err(|_| {
                    metadata_write_error(
                        &account.provider_id,
                        "the selected private token file is not valid UTF-8",
                    )
                })?;
                command.env(name, value);
            }
            LaunchEnvironment::Remove { name } => {
                command.env_remove(name);
            }
        }
    }

    spawn(&mut command)
}

fn spawn_command(command: &mut Command, provider: &str) -> Result<Child> {
    command.spawn().map_err(|error| Error::ConfigWrite {
        provider: provider.to_string(),
        reason: format!("could not start provider tool ({})", error.kind()),
    })
}

/// Validate the adapter/account binding before asking an adapter to declare a
/// launch. This prevents metadata for one provider from selecting another
/// provider's credential or home.
pub fn launch_spec_for(
    adapter: &dyn ProviderAdapter,
    account: &StoredAccountMetadata,
) -> Result<LaunchSpec> {
    if adapter.activation_mechanism() != ActivationMechanism::LaunchEnvironment {
        return Err(Error::NotImplemented("launch_provider"));
    }
    if account.state != StoredAccountState::Complete {
        return Err(Error::UnknownAccount(account.id.clone()));
    }
    if account.provider_id != adapter.id() {
        return Err(Error::UnknownProvider(account.provider_id.clone()));
    }
    let spec = adapter.launch_spec(account)?;
    validate_launch_environment(&spec, account)?;
    Ok(spec)
}

/// Validate host custody before launch. Guests receive only an ephemeral relay
/// token and loopback URL. Direct local OpenCode runs scope the selected key to
/// the child and redact output. Fireworks needs no OpenCode Zen key.
pub fn validate_selection_for(
    adapter: &dyn ProviderAdapter,
    account: &StoredAccountMetadata,
) -> Result<()> {
    if adapter.default_execution_harness().is_none() {
        return launch_spec_for(adapter, account).map(drop);
    }
    if account.provider_id != adapter.id()
        || account.state != StoredAccountState::Complete
        || adapter.observe_auth_for_account(account, None)?.outcome != ObservationOutcome::Observed
    {
        return Err(Error::UnknownAccount(account.id.clone()));
    }
    Ok(())
}

/// Validate an environment-driven selection before persisting it.
///
/// Adapters may use `launch_spec` to refuse a vendor lock, active session, or
/// incompatible local setting. Selection is written only after that read-only
/// validation succeeds. Launch validates again to close the staleness window.
pub fn select_launch_account(
    registry: &StoredAccountRegistry,
    adapter: &dyn ProviderAdapter,
    account_id: &str,
) -> Result<()> {
    select_launch_account_fenced(registry, adapter, account_id, None)
}

/// Validate an environment-driven selection and commit it atomically while
/// fencing on an optional confirmed `expected_incarnation` so a replacement
/// occupying the same `account_id` cannot be selected under a stale confirmation.
pub fn select_launch_account_fenced(
    registry: &StoredAccountRegistry,
    adapter: &dyn ProviderAdapter,
    account_id: &str,
    expected_incarnation: Option<&str>,
) -> Result<()> {
    if let Some(expected) = expected_incarnation {
        if expected.trim().is_empty() {
            return Err(Error::StaleAccount {
                account_id: account_id.to_string(),
            });
        }
    }
    let target = match registry.complete(adapter.id(), account_id) {
        Ok(account) => account,
        Err(Error::UnknownAccount(_)) if expected_incarnation.is_some() => {
            return Err(Error::StaleAccount {
                account_id: account_id.to_string(),
            });
        }
        Err(error) => return Err(error),
    };
    if let Some(expected) = expected_incarnation {
        if target.account_incarnation != expected {
            return Err(Error::StaleAccount {
                account_id: account_id.to_string(),
            });
        }
    }
    let (current, initial_revision) = registry.selected_with_revision(adapter.id())?;
    if let Some(current) = current {
        if current.id != target.id {
            validate_selection_for(adapter, &current)?;
        }
    }
    validate_selection_for(adapter, &target)?;
    registry.select_complete_fenced(
        adapter.id(),
        account_id,
        Some(target.account_incarnation.as_str()),
        Some(initial_revision),
    )?;
    Ok(())
}

/// Run the provider-neutral add transaction around adapter provisioning.
pub fn add_managed_account(
    registry: &StoredAccountRegistry,
    adapter: &dyn ProviderAdapter,
    account_id: &str,
    label: &str,
    credential_store: Option<&dyn CredentialStore>,
) -> Result<()> {
    add_managed_account_for(registry, adapter, account_id, label, credential_store, None)
}

/// Pending metadata is durable before a provider can create material. Secrets
/// returned by native provider code go directly to `CredentialStore`; they are
/// never serialized or returned to commands/UI.
///
/// `None` uses [`ProviderAdapter::managed_account_plan`]. A supplied kind uses
/// [`ProviderAdapter::managed_account_plan_for`].
pub fn add_managed_account_for(
    registry: &StoredAccountRegistry,
    adapter: &dyn ProviderAdapter,
    account_id: &str,
    label: &str,
    credential_store: Option<&dyn CredentialStore>,
    auth_kind: Option<AuthKind>,
) -> Result<()> {
    let plan = match auth_kind {
        Some(kind) => adapter
            .managed_account_plan_for(kind)
            .ok_or(Error::NotImplemented("add_managed_account"))?,
        None => adapter
            .managed_account_plan()
            .ok_or(Error::NotImplemented("add_managed_account"))?,
    };
    let (account, _pending_lease) = registry.begin_add_with_lease(
        adapter.id(),
        account_id,
        label,
        plan.auth_kind,
        plan.material,
    )?;
    let provisioned = adapter.provision_stored_account(&account)?;
    let secret_to_store = match (plan.material, provisioned) {
        (StoredAccountMaterial::CredentialStore, Some(secret)) => {
            if credential_store.is_none() {
                return Err(Error::CredentialStoreUnavailable(
                    "adding this account requires a credential store".to_string(),
                ));
            }
            Some(secret)
        }
        (StoredAccountMaterial::CredentialStore, None) => {
            return Err(metadata_write_error(
                adapter.id(),
                "provider did not return required credential material",
            ));
        }
        (StoredAccountMaterial::VendorHome, None) => None,
        (StoredAccountMaterial::VendorHome, Some(_secret)) => {
            return Err(metadata_write_error(
                adapter.id(),
                "provider returned credential material for a vendor-home account",
            ));
        }
    };
    registry.complete_pending_with_commit(
        adapter.id(),
        account_id,
        &account.account_incarnation,
        plan.auth_kind,
        plan.material,
        |_| {
            if let Some(secret) = secret_to_store.as_ref() {
                let store = credential_store.ok_or_else(|| {
                    Error::CredentialStoreUnavailable(
                        "adding this account requires a credential store".to_string(),
                    )
                })?;
                store.put(&SecretRef::for_account(adapter.id(), account_id), secret)?;
            }
            Ok(())
        },
    )
}

/// Complete a pending managed account after provider login succeeded.
///
/// Selection is unchanged. The caller must supply the exact incarnation frozen
/// at login start; completion is atomic under the registry lock.
pub fn complete_managed_login_account(
    registry: &StoredAccountRegistry,
    adapter: &dyn ProviderAdapter,
    account_id: &str,
    expected_incarnation: &str,
    auth_kind: AuthKind,
    material: StoredAccountMaterial,
) -> Result<()> {
    let plan = adapter
        .managed_account_plan_for(auth_kind)
        .ok_or(Error::NotImplemented("complete_managed_login_account"))?;
    if material != plan.material || auth_kind != plan.auth_kind {
        return Err(metadata_write_error(
            adapter.id(),
            "stored account metadata does not match the adapter lifecycle",
        ));
    }
    registry.complete_login_if_incarnation_matches(
        adapter.id(),
        account_id,
        expected_incarnation,
        auth_kind,
        material,
    )
}

/// Run the provider-neutral delete transaction, removing the managed account
/// directory under `{data_dir}/accounts/{provider}/{id}` while leaving ambient
/// user homes untouched.
pub fn delete_managed_account(
    registry: &StoredAccountRegistry,
    adapter: &dyn ProviderAdapter,
    account_id: &str,
    credential_store: Option<&dyn CredentialStore>,
) -> Result<()> {
    let _ = delete_managed_account_impl(
        registry,
        adapter,
        account_id,
        None,
        |_| Ok(()),
        || {
            let store = credential_store.ok_or_else(|| {
                Error::CredentialStoreUnavailable(
                    "deleting this account requires a credential store".to_string(),
                )
            })?;
            store.delete(&SecretRef::for_account(adapter.id(), account_id))
        },
    )?;
    Ok(())
}

/// Run the provider-neutral delete transaction in one incarnation-fenced locked
/// registry transaction, removing the managed account directory under
/// `{data_dir}/accounts/{provider}/{id}` while leaving ambient user homes
/// untouched, loading a credential store lazily only when needed and returning
/// the deleted account's `account_incarnation`.
pub fn delete_managed_account_fenced(
    registry: &StoredAccountRegistry,
    adapter: &dyn ProviderAdapter,
    account_id: &str,
    expected_incarnation: Option<&str>,
    load_store: impl FnOnce() -> Result<Box<dyn CredentialStore>>,
) -> Result<String> {
    delete_managed_account_fenced_with_cleanup(
        registry,
        adapter,
        account_id,
        expected_incarnation,
        |_| Ok(()),
        load_store,
    )
}

/// [`delete_managed_account_fenced`] that runs `cleanup` (derived-state removal)
/// under the registry lock after the lease check and before the registry entry
/// is changed; a failing `cleanup` keeps the account so the deletion can be
/// retried.
pub fn delete_managed_account_fenced_with_cleanup(
    registry: &StoredAccountRegistry,
    adapter: &dyn ProviderAdapter,
    account_id: &str,
    expected_incarnation: Option<&str>,
    cleanup: impl FnOnce(&StoredAccountMetadata) -> Result<()>,
    load_store: impl FnOnce() -> Result<Box<dyn CredentialStore>>,
) -> Result<String> {
    delete_managed_account_impl(
        registry,
        adapter,
        account_id,
        expected_incarnation,
        cleanup,
        || {
            let store = load_store()?;
            store.delete(&SecretRef::for_account(adapter.id(), account_id))
        },
    )
}

fn delete_managed_account_impl(
    registry: &StoredAccountRegistry,
    adapter: &dyn ProviderAdapter,
    account_id: &str,
    expected_incarnation: Option<&str>,
    cleanup: impl FnOnce(&StoredAccountMetadata) -> Result<()>,
    delete_secret: impl FnOnce() -> Result<()>,
) -> Result<String> {
    registry.delete_hybrid_cleanup_then_commit(
        adapter.id(),
        account_id,
        expected_incarnation,
        |account| {
            let plan = adapter
                .managed_account_plan_for(account.auth_kind)
                .ok_or(Error::NotImplemented("delete_managed_account"))?;
            let is_legacy_credential_store = account.material
                == StoredAccountMaterial::CredentialStore
                && plan.material == StoredAccountMaterial::VendorHome
                && matches!(
                    (adapter.id(), account.auth_kind),
                    ("github-copilot", AuthKind::OAuth | AuthKind::ApiKey)
                        | ("vibe-cli", AuthKind::ApiKey)
                        | ("claude-code", AuthKind::ApiKey)
                );
            if account.auth_kind != plan.auth_kind
                || (account.material != plan.material && !is_legacy_credential_store)
            {
                return Err(metadata_write_error(
                    adapter.id(),
                    "stored account metadata does not match the adapter lifecycle",
                ));
            }
            adapter.validate_stored_account_delete(account)
        },
        cleanup,
        |account| {
            if account.material == StoredAccountMaterial::CredentialStore {
                delete_secret()?;
            } else if account.material == StoredAccountMaterial::VendorHome {
                adapter.cleanup_managed_account_dir(account)?;
            }
            Ok(())
        },
    )
}

fn environment_name_is_safe(name: &str) -> bool {
    !name.is_empty() && !name.contains(['=', '\0'])
}

struct ManagedPrivateSecretPath {
    data_dir: PathBuf,
    accounts_dir: PathBuf,
    provider_dir: PathBuf,
    account_dir: PathBuf,
}

fn private_secret_file_name_is_safe(file_name: &str) -> bool {
    !file_name.is_empty()
        && file_name.len() <= 128
        && file_name != "."
        && file_name != ".."
        && !file_name.contains(['/', '\\', '\0'])
        && file_name.bytes().all(|byte| byte.is_ascii_graphic())
}

fn parse_managed_private_secret_path(
    path: &Path,
    account: &StoredAccountMetadata,
) -> Result<ManagedPrivateSecretPath> {
    use std::ffi::OsStr;
    use std::path::Component;

    if account.material != StoredAccountMaterial::VendorHome {
        return Err(metadata_write_error(
            &account.provider_id,
            "private file secret requires a vendor-home account",
        ));
    }
    if !account_id_is_safe(&account.id) || account.provider_id.is_empty() {
        return Err(metadata_write_error(
            &account.provider_id,
            "private file secret requires a safe managed account identity",
        ));
    }
    if !path.is_absolute() {
        return Err(metadata_write_error(
            &account.provider_id,
            "private file secret path must be absolute",
        ));
    }
    let raw_bytes = path.as_os_str().as_encoded_bytes();
    if raw_bytes.ends_with(b"/") || (cfg!(windows) && raw_bytes.ends_with(b"\\")) {
        return Err(metadata_write_error(
            &account.provider_id,
            "private file secret path must name a file, not a directory",
        ));
    }
    if raw_bytes
        .split(|&byte| byte == b'/' || (cfg!(windows) && byte == b'\\'))
        .any(|segment| segment == b"." || segment == b"..")
    {
        return Err(metadata_write_error(
            &account.provider_id,
            "private file secret path must not contain '.' or '..' segments",
        ));
    }
    let components: Vec<Component<'_>> = path.components().collect();
    if components
        .iter()
        .any(|component| matches!(component, Component::ParentDir | Component::CurDir))
    {
        return Err(metadata_write_error(
            &account.provider_id,
            "private file secret path must not contain traversal components",
        ));
    }
    if components.len() < 5 {
        return Err(metadata_write_error(
            &account.provider_id,
            "private file secret path is outside the selected account's managed layout",
        ));
    }
    let split_index = components.len() - 4;
    let (prefix, tail) = components.split_at(split_index);
    if !prefix
        .iter()
        .any(|component| matches!(component, Component::Normal(_)))
    {
        return Err(metadata_write_error(
            &account.provider_id,
            "private file secret path must reside under a non-empty managed data directory",
        ));
    }
    let [Component::Normal(accounts_seg), Component::Normal(provider_seg), Component::Normal(account_seg), Component::Normal(file_seg)] =
        tail
    else {
        return Err(metadata_write_error(
            &account.provider_id,
            "private file secret path does not match the managed account layout",
        ));
    };
    if *accounts_seg != OsStr::new("accounts")
        || *provider_seg != OsStr::new(account.provider_id.as_str())
        || *account_seg != OsStr::new(account.id.as_str())
    {
        return Err(metadata_write_error(
            &account.provider_id,
            "private file secret path does not match the selected account's managed directory",
        ));
    }
    let Some(file_name) = file_seg.to_str() else {
        return Err(metadata_write_error(
            &account.provider_id,
            "private file secret filename must be valid UTF-8",
        ));
    };
    if !private_secret_file_name_is_safe(file_name) {
        return Err(metadata_write_error(
            &account.provider_id,
            "private file secret filename is not a safe single path component",
        ));
    }
    let data_dir: PathBuf = prefix.iter().collect();
    if !data_dir.is_absolute() {
        return Err(metadata_write_error(
            &account.provider_id,
            "private file secret data directory must be absolute",
        ));
    }
    let accounts_dir = data_dir.join("accounts");
    let provider_dir = accounts_dir.join(&account.provider_id);
    let account_dir = provider_dir.join(&account.id);
    Ok(ManagedPrivateSecretPath {
        data_dir,
        accounts_dir,
        provider_dir,
        account_dir,
    })
}

fn validate_launch_environment(spec: &LaunchSpec, account: &StoredAccountMetadata) -> Result<()> {
    if !spec
        .working_directory
        .as_ref()
        .is_some_and(|directory| directory.is_absolute())
    {
        return Err(metadata_write_error(
            &account.provider_id,
            "adapter did not declare an absolute launch working directory",
        ));
    }
    let mut names = HashSet::new();
    for entry in &spec.environment {
        let name = match entry {
            LaunchEnvironment::SetPlain { name, .. }
            | LaunchEnvironment::SetSecret { name }
            | LaunchEnvironment::Remove { name } => name,
            LaunchEnvironment::SetPrivateFileSecret { name, path } => {
                parse_managed_private_secret_path(path, account)?;
                name
            }
        };
        if !environment_name_is_safe(name) || !names.insert(name.to_ascii_uppercase()) {
            return Err(metadata_write_error(
                &account.provider_id,
                "adapter declared an invalid or duplicate environment variable",
            ));
        }
    }
    let expects_credential = account.material == StoredAccountMaterial::CredentialStore;
    for name in &spec.credential_inputs {
        if !environment_name_is_safe(name)
            || !spec.environment.iter().any(|entry| match entry {
                LaunchEnvironment::SetSecret { name: controlled }
                | LaunchEnvironment::SetPrivateFileSecret {
                    name: controlled, ..
                }
                | LaunchEnvironment::Remove { name: controlled } => controlled == name,
                LaunchEnvironment::SetPlain { .. } => false,
            })
        {
            return Err(metadata_write_error(
                &account.provider_id,
                "inherited credential input was not removed or replaced from the selected store",
            ));
        }
    }
    if spec.requires_credential() != expects_credential {
        return Err(metadata_write_error(
            &account.provider_id,
            "adapter launch environment does not match stored account material",
        ));
    }
    Ok(())
}

fn read_launch_private_secret_file(
    account: &StoredAccountMetadata,
    path: &Path,
) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    use std::io::Read as _;

    const MAX_SECRET_BYTES: usize = 4096;
    let provider_id = account.provider_id.as_str();
    let layout = parse_managed_private_secret_path(path, account)?;
    for (directory, label) in [
        (layout.data_dir.as_path(), "application data directory"),
        (layout.accounts_dir.as_path(), "managed accounts directory"),
        (layout.provider_dir.as_path(), "provider accounts directory"),
        (layout.account_dir.as_path(), "managed account directory"),
    ] {
        let dir_meta = std::fs::symlink_metadata(directory).map_err(|error| {
            metadata_write_error(
                provider_id,
                format!(
                    "private token {label} cannot be inspected ({})",
                    error.kind()
                ),
            )
        })?;
        if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
            return Err(metadata_write_error(
                provider_id,
                format!("private token {label} is not a non-symlink directory"),
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if dir_meta.permissions().mode() & 0o077 != 0 {
                return Err(metadata_write_error(
                    provider_id,
                    format!("private token {label} is not owner-only"),
                ));
            }
        }
    }
    let link_meta = std::fs::symlink_metadata(path).map_err(|error| {
        metadata_write_error(
            provider_id,
            format!("private token file cannot be inspected ({})", error.kind()),
        )
    })?;
    if link_meta.file_type().is_symlink() || !link_meta.is_file() {
        return Err(metadata_write_error(
            provider_id,
            "private token file is not a regular non-symlink file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if link_meta.permissions().mode() & 0o077 != 0 {
            return Err(metadata_write_error(
                provider_id,
                "private token file is not owner-only",
            ));
        }
    }
    if usize::try_from(link_meta.len()).map_or(true, |len| len > MAX_SECRET_BYTES) {
        return Err(metadata_write_error(
            provider_id,
            "private token file exceeds size limit",
        ));
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
    }
    let file = options.open(path).map_err(|error| {
        metadata_write_error(
            provider_id,
            format!("private token file cannot be opened ({})", error.kind()),
        )
    })?;
    let fd_meta = file.metadata().map_err(|error| {
        metadata_write_error(
            provider_id,
            format!("private token file cannot be verified ({})", error.kind()),
        )
    })?;
    if !fd_meta.is_file() {
        return Err(metadata_write_error(
            provider_id,
            "private token file is not a regular file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if fd_meta.dev() != link_meta.dev() || fd_meta.ino() != link_meta.ino() {
            return Err(metadata_write_error(
                provider_id,
                "private token file changed while opening",
            ));
        }
        if fd_meta.permissions().mode() & 0o077 != 0 {
            return Err(metadata_write_error(
                provider_id,
                "private token file is not owner-only",
            ));
        }
    }
    #[cfg(windows)]
    {
        let file_identity = file
            .try_clone()
            .and_then(same_file::Handle::from_file)
            .map_err(|error| {
                metadata_write_error(
                    provider_id,
                    format!(
                        "private token file identity cannot be verified ({})",
                        error.kind()
                    ),
                )
            })?;
        let path_identity = same_file::Handle::from_path(path).map_err(|error| {
            metadata_write_error(
                provider_id,
                format!(
                    "private token file identity cannot be rechecked ({})",
                    error.kind()
                ),
            )
        })?;
        if file_identity != path_identity {
            return Err(metadata_write_error(
                provider_id,
                "private token file changed while opening",
            ));
        }
    }
    let mut bytes = zeroize::Zeroizing::new(Vec::new());
    file.take(MAX_SECRET_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| {
            metadata_write_error(
                provider_id,
                format!("private token file cannot be read ({})", error.kind()),
            )
        })?;
    if bytes.is_empty()
        || bytes.len() > MAX_SECRET_BYTES
        || !bytes.iter().all(|byte| byte.is_ascii_graphic())
    {
        return Err(metadata_write_error(
            provider_id,
            "private token file does not contain a valid header-safe token",
        ));
    }
    Ok(bytes)
}

fn metadata_write_error(provider_id: &str, reason: impl Into<String>) -> Error {
    Error::ConfigWrite {
        provider: provider_id.to_string(),
        reason: reason.into(),
    }
}

/// All adapters known to this build, in display order.
pub fn registry() -> Vec<Box<dyn ProviderAdapter>> {
    vec![
        Box::new(claude_code::ClaudeCodeAdapter::default()),
        Box::new(codex_cli::CodexCliAdapter::default()),
        Box::new(cursor::CursorAdapter::default()),
        Box::new(grok_cli::GrokCliAdapter::default()),
        Box::new(gemini_cli::GeminiCliAdapter::default()),
        Box::new(github_copilot::GithubCopilotAdapter::default()),
        Box::new(antigravity_cli::AntigravityCliAdapter::default()),
        Box::new(vibe_cli::VibeCliAdapter::default()),
        Box::new(deepseek_cli::DeepSeekCliAdapter::default()),
        Box::new(opencode_cli::OpencodeCliAdapter::default()),
        Box::new(fireworks_nexus::FireworksNexusAdapter::default()),
    ]
}

/// Look up a single adapter by its stable id.
pub fn find(id: &str) -> Option<Box<dyn ProviderAdapter>> {
    registry().into_iter().find(|adapter| adapter.id() == id)
}

/// Home directory helper shared by adapters.
///
/// Returns `None` rather than panicking so a headless or unusual environment
/// degrades into "not installed" instead of crashing the application.
pub(crate) fn home_dir() -> Option<PathBuf> {
    directories::BaseDirs::new().map(|dirs| dirs.home_dir().to_path_buf())
}

/// `true` when the named executable resolves on `PATH` (including `PATHEXT`
/// extensions such as `.exe` and `.cmd` on Windows).
pub(crate) fn binary_on_path(binary: &str) -> bool {
    resolve_binary_on_path(binary).is_some()
}

/// Resolve an executable on `PATH`, honoring `PATHEXT` on Windows.
pub(crate) fn resolve_binary_on_path(binary: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    let pathext = std::env::var_os("PATHEXT");
    resolve_binary_in_path_list(binary, &path, pathext.as_deref(), cfg!(windows))
}

fn resolve_binary_in_path_list(
    binary: &str,
    path_env: &std::ffi::OsStr,
    pathext_env: Option<&std::ffi::OsStr>,
    windows_mode: bool,
) -> Option<PathBuf> {
    if binary.is_empty() {
        return None;
    }
    let extensions: Vec<String> = if windows_mode && Path::new(binary).extension().is_none() {
        let raw = pathext_env
            .and_then(|value| value.to_str())
            .filter(|value| !value.trim().is_empty())
            .unwrap_or(".COM;.EXE;.BAT;.CMD");
        raw.split(';')
            .map(str::trim)
            .filter(|ext| ext.starts_with('.') && ext.len() > 1)
            .map(|ext| ext.to_ascii_lowercase())
            .collect()
    } else {
        Vec::new()
    };

    for dir in std::env::split_paths(path_env) {
        if windows_mode && !extensions.is_empty() {
            for ext in &extensions {
                let lower = dir.join(format!("{binary}{ext}"));
                if lower.is_file() {
                    return Some(lower);
                }
                let upper = dir.join(format!("{binary}{}", ext.to_ascii_uppercase()));
                if upper.is_file() {
                    return Some(upper);
                }
            }
        }
        let direct = dir.join(binary);
        if direct.is_file() {
            return Some(direct);
        }
    }
    None
}

/// Non-secret opaque observation identity for an unregistered live/ambient
/// account on disk, shared across account listings, quota snapshots, and plan
/// ownership so independent UI IPC loads cannot cross-attribute a live switch.
pub(crate) fn ambient_identity_token(domain: &str, parts: &[&[u8]]) -> String {
    use sha2::{Digest, Sha256};

    let mut hasher = Sha256::new();
    hasher.update(b"cam-ambient-identity-v1\0");
    hasher.update(domain.as_bytes());
    for part in parts {
        hasher.update(b"\0part:");
        hasher.update((part.len() as u64).to_le_bytes());
        hasher.update(Sha256::digest(part));
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    format!("ambient:{hex}")
}

/// One consistent observation of an unregistered legacy disk slot: the exact
/// credential file bytes read alongside the non-secret filesystem identity
/// token derived from that same observation.
pub(crate) struct ObservedLegacySlot {
    pub(crate) files: Vec<Option<Vec<u8>>>,
    pub(crate) token: String,
}

pub(crate) fn observe_legacy_slot_once(
    dir: &Path,
    credential_files: &[&str],
) -> Option<ObservedLegacySlot> {
    use sha2::{Digest, Sha256};
    use std::io::Read as _;

    let dir_meta = std::fs::symlink_metadata(dir).ok()?;
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return None;
    }
    let mut hasher = Sha256::new();
    hasher.update(b"cam-legacy-slot-v1\0");
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        hasher.update(dir_meta.dev().to_le_bytes());
        hasher.update(dir_meta.ino().to_le_bytes());
    }
    #[cfg(not(unix))]
    {
        let canonical = std::fs::canonicalize(dir).ok()?;
        hasher.update(canonical.to_string_lossy().as_bytes());
        if let Ok(created) = dir_meta.created() {
            if let Ok(dur) = created.duration_since(std::time::UNIX_EPOCH) {
                hasher.update(dur.as_nanos().to_le_bytes());
            }
        }
        if let Ok(modified) = dir_meta.modified() {
            if let Ok(dur) = modified.duration_since(std::time::UNIX_EPOCH) {
                hasher.update(dur.as_nanos().to_le_bytes());
            }
        }
    }

    let mut files = Vec::with_capacity(credential_files.len());
    for rel in credential_files {
        hasher.update(b"\0file:");
        hasher.update(rel.as_bytes());
        let file_path = dir.join(rel);
        match std::fs::symlink_metadata(&file_path) {
            Ok(link_meta) if !link_meta.file_type().is_symlink() && link_meta.is_file() => {
                let mut open_options = std::fs::OpenOptions::new();
                open_options.read(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    open_options.custom_flags(libc::O_NOFOLLOW);
                }
                let mut file = open_options.open(&file_path).ok()?;
                let fd_meta = file.metadata().ok()?;
                if !fd_meta.is_file() {
                    return None;
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    if fd_meta.dev() != link_meta.dev() || fd_meta.ino() != link_meta.ino() {
                        return None;
                    }
                }
                let mut bytes = Vec::new();
                file.read_to_end(&mut bytes).ok()?;
                hasher.update(b":present:");
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    hasher.update(fd_meta.dev().to_le_bytes());
                    hasher.update(fd_meta.ino().to_le_bytes());
                }
                hasher.update((bytes.len() as u64).to_le_bytes());
                let file_digest = Sha256::digest(&bytes);
                hasher.update(file_digest);
                files.push(Some(bytes));
            }
            Ok(_) => return None,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                hasher.update(b":absent");
                files.push(None);
            }
            Err(_) => return None,
        }
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    Some(ObservedLegacySlot {
        files,
        token: format!("legacy:{hex}"),
    })
}

/// Non-secret filesystem identity token for an unregistered legacy disk slot.
///
/// Captures both directory identity (`(dev, ino)` on Unix, canonical path and
/// timestamps elsewhere) and the SHA-256 digests of its credential files without
/// exposing or retaining secret bytes. Re-evaluated under the registry lock at
/// deletion time so a deleted-and-recreated legacy slot fails closed with
/// [`Error::StaleAccount`].
pub fn legacy_slot_identity_token(dir: &Path, credential_files: &[&str]) -> Option<String> {
    observe_legacy_slot_once(dir, credential_files).map(|observed| observed.token)
}

/// Directory that holds one managed account's vendor-issued files.
///
/// `{data_dir}/accounts/{provider_id}/{account_id}`. Callers pass
/// `paths::project_dirs().data_dir()` in production so the identity triple
/// is never spelled a second time. The live tool home (`~/.codex` and
/// friends) is not one of these directories.
pub fn managed_account_dir(data_dir: &Path, provider_id: &str, account_id: &str) -> PathBuf {
    data_dir.join("accounts").join(provider_id).join(account_id)
}

/// Safely remove this application's isolated managed account directory at
/// `{data_dir}/accounts/{provider_id}/{account_id}` without ever following
/// symlinks or touching any ambient user directory.
///
/// Every existing path component (`data_dir`, `accounts`, `{provider_id}`,
/// `{account_id}`) is verified via `symlink_metadata` to be a real non-symlink
/// directory before removal. Missing directories are treated as already clean.
pub(crate) fn remove_managed_account_dir_safe(
    data_dir: &Path,
    provider_id: &str,
    account_id: &str,
) -> Result<()> {
    if !account_id_is_safe(account_id)
        || !account_id_is_safe(provider_id)
        || !data_dir.is_absolute()
    {
        return Err(metadata_write_error(
            provider_id,
            "refusing to remove managed account directory with an unsafe path",
        ));
    }
    let accounts_dir = data_dir.join("accounts");
    let provider_dir = accounts_dir.join(provider_id);
    let home = managed_account_dir(data_dir, provider_id, account_id);
    if home == provider_dir {
        return Err(metadata_write_error(
            provider_id,
            "refusing to remove the provider accounts tree",
        ));
    }
    for (directory, label) in [
        (data_dir, "application data directory"),
        (accounts_dir.as_path(), "managed accounts directory"),
        (provider_dir.as_path(), "provider accounts directory"),
        (home.as_path(), "managed account directory"),
    ] {
        match std::fs::symlink_metadata(directory) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() || !metadata.is_dir() {
                    return Err(metadata_write_error(
                        provider_id,
                        format!("{label} is not a real non-symlink directory"),
                    ));
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => {
                return Err(metadata_write_error(
                    provider_id,
                    format!("{label} cannot be inspected ({})", error.kind()),
                ));
            }
        }
    }
    match std::fs::remove_dir_all(&home) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(metadata_write_error(
            provider_id,
            format!(
                "managed account directory could not be removed ({})",
                error.kind()
            ),
        )),
    }
}

/// Application-assigned account ids are path components. Reject anything
/// that could escape the managed-account tree.
pub(crate) fn account_id_is_safe(account_id: &str) -> bool {
    !account_id.is_empty()
        && account_id.len() <= 128
        && !account_id.contains("..")
        && account_id
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || matches!(character, '-' | '_'))
}

/// Whether a process whose `comm` or argv0 file name equals `name` appears
/// to be running.
///
/// Detecting by process name is inherently approximate: a renamed binary
/// is a false negative; an unrelated program that reused the name is a
/// false positive. A pid whose `comm` and cmdline are both unreadable is
/// skipped (another false-negative window). When the process table itself
/// cannot be read, this returns `Err` so a writer can refuse rather than
/// guess. Off Linux there is no `/proc` scan, so this always returns `Err`.
pub(crate) fn process_named_is_running(name: &str) -> Result<bool> {
    #[cfg(target_os = "linux")]
    {
        linux_process_named_is_running(name)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = name;
        Err(Error::Io(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "cannot inspect the process table on this platform",
        )))
    }
}

/// `comm` (trimmed) or the argv0 file name equals `name` (or `name.exe`).
///
/// Substring matches are rejected: `codex-helper` is not `codex`. `comm`
/// is Linux's 15-character process name; `codex` fits.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn process_name_matches(name: &str, comm: &str, argv0: &str) -> bool {
    if comm == name {
        return true;
    }
    let exe = Path::new(argv0)
        .file_name()
        .and_then(|component| component.to_str())
        .unwrap_or("");
    exe == name || exe.strip_suffix(".exe") == Some(name)
}

#[cfg(target_os = "linux")]
fn linux_process_named_is_running(name: &str) -> Result<bool> {
    let proc = Path::new("/proc");
    let entries = std::fs::read_dir(proc).map_err(|error| {
        Error::Io(std::io::Error::new(
            error.kind(),
            format!("reading /proc: {error}"),
        ))
    })?;
    for entry in entries {
        let entry = entry.map_err(|error| {
            Error::Io(std::io::Error::new(
                error.kind(),
                format!("reading /proc: {error}"),
            ))
        })?;
        let file_name = entry.file_name();
        let Some(pid) = file_name
            .to_str()
            .filter(|label| !label.is_empty() && label.bytes().all(|byte| byte.is_ascii_digit()))
        else {
            continue;
        };
        let dir = proc.join(pid);
        let comm = std::fs::read_to_string(dir.join("comm")).unwrap_or_default();
        let cmdline = std::fs::read(dir.join("cmdline")).unwrap_or_default();
        if comm.is_empty() && cmdline.is_empty() {
            // Unreadable pid: cannot tell whether it is `name`. Skipping
            // it is a known false-negative window (see the function doc).
            continue;
        }
        let argv0 = cmdline
            .split(|byte| *byte == 0)
            .next()
            .and_then(|bytes| std::str::from_utf8(bytes).ok())
            .unwrap_or("");
        if process_name_matches(name, comm.trim(), argv0) {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn account_id_is_safe_rejects_path_escape() {
        assert!(account_id_is_safe("acct-work"));
        assert!(account_id_is_safe("codex-cli-on-disk"));
        assert!(!account_id_is_safe(""));
        assert!(!account_id_is_safe("../etc"));
        assert!(!account_id_is_safe("acct/work"));
        assert!(!account_id_is_safe("acct work"));
    }

    #[test]
    fn managed_account_dir_nests_provider_then_account() {
        let root = Path::new("/data");
        assert_eq!(
            managed_account_dir(root, "codex-cli", "acct-work"),
            PathBuf::from("/data/accounts/codex-cli/acct-work")
        );
    }

    #[test]
    fn process_name_matches_is_exact() {
        assert!(process_name_matches("codex", "codex", ""));
        assert!(process_name_matches("codex", "", "/usr/bin/codex"));
        assert!(process_name_matches("codex", "", "/usr/bin/codex.exe"));
        assert!(!process_name_matches("codex", "codex-helper", ""));
        assert!(!process_name_matches("codex", "", "/usr/bin/codex-helper"));
        assert!(!process_name_matches(
            "codex",
            "cargo",
            "/path/M4-codex-switch/target/debug/deps/foo"
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn process_named_is_running_is_false_for_an_absent_name() {
        assert!(!process_named_is_running("cam-absent-process-9f3a2c").unwrap());
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn process_named_is_running_cannot_tell_off_linux() {
        assert!(process_named_is_running("codex").is_err());
    }

    #[test]
    fn resolve_binary_in_path_list_honors_windows_pathext_and_unix_names() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cmd_path = dir.path().join("codex.cmd");
        std::fs::write(&cmd_path, b"@echo off\r\n").expect("write codex.cmd");
        let path_env = std::env::join_paths([dir.path()]).expect("join paths");

        assert_eq!(
            resolve_binary_in_path_list("codex", &path_env, None, false),
            None,
            "Unix discovery requires literal name"
        );
        assert_eq!(
            resolve_binary_in_path_list(
                "codex",
                &path_env,
                Some(std::ffi::OsStr::new(".EXE;.CMD")),
                true,
            ),
            Some(cmd_path.clone()),
            "Windows discovery must find codex.cmd via PATHEXT"
        );

        // Coexistence with an extensionless POSIX shell shim: Windows must still
        // select PATHEXT executables (.cmd / .exe) before the extensionless shim.
        let shim_path = dir.path().join("codex");
        std::fs::write(&shim_path, b"#!/bin/sh\n").expect("write extensionless codex shim");
        assert_eq!(
            resolve_binary_in_path_list("codex", &path_env, None, false),
            Some(shim_path.clone()),
            "Unix discovery selects literal codex"
        );
        assert_eq!(
            resolve_binary_in_path_list(
                "codex",
                &path_env,
                Some(std::ffi::OsStr::new(".EXE;.CMD")),
                true,
            ),
            Some(cmd_path),
            "Windows discovery must select codex.cmd before extensionless codex shim"
        );

        let exe_bin = dir.path().join("codex.exe");
        std::fs::write(&exe_bin, b"MZ").expect("write codex.exe");
        assert_eq!(
            resolve_binary_in_path_list(
                "codex",
                &path_env,
                Some(std::ffi::OsStr::new(".EXE;.CMD")),
                true,
            ),
            Some(exe_bin),
            "Windows discovery must honor PATHEXT precedence (.exe before .cmd and extensionless shim)"
        );
        assert_eq!(
            resolve_binary_in_path_list("codex", &path_env, None, false),
            Some(shim_path),
            "Unix discovery continues to resolve literal codex when all three files coexist"
        );
    }

    #[test]
    fn select_launch_account_fenced_rejects_concurrent_selection_change_during_validation() {
        use std::sync::atomic::{AtomicBool, Ordering};

        struct RacingValidationAdapter {
            registry_path: PathBuf,
            switched: AtomicBool,
        }
        impl ProviderAdapter for RacingValidationAdapter {
            fn id(&self) -> &'static str {
                "race-provider"
            }
            fn activation_mechanism(&self) -> ActivationMechanism {
                ActivationMechanism::LaunchEnvironment
            }
            fn descriptor(&self) -> ProviderDescriptor {
                unimplemented!("unused")
            }
            fn config_paths(&self) -> Vec<PathBuf> {
                Vec::new()
            }
            fn detect(&self) -> InstallState {
                InstallState::Installed
            }
            fn list_accounts(&self) -> Result<Vec<Account>> {
                Ok(Vec::new())
            }
            fn activate_account(&self, _account_id: &str) -> Result<()> {
                Err(Error::NotImplemented("activate"))
            }
            fn launch_spec(&self, account: &StoredAccountMetadata) -> Result<LaunchSpec> {
                if account.id == "acct-a" && !self.switched.swap(true, Ordering::SeqCst) {
                    // Simulate another actor changing selection from A -> C while A is being validated.
                    let reg = StoredAccountRegistry::new(self.registry_path.clone());
                    reg.select_complete("race-provider", "acct-c")
                        .expect("concurrent select c");
                }
                let cwd = std::env::current_dir().expect("cwd");
                Ok(LaunchSpec::new("echo").current_dir(cwd))
            }
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let reg_path = dir.path().join("stored-accounts.json");
        let registry = StoredAccountRegistry::new(reg_path.clone());
        for id in ["acct-a", "acct-b", "acct-c"] {
            registry
                .begin_add(
                    "race-provider",
                    id,
                    id,
                    AuthKind::OAuth,
                    StoredAccountMaterial::VendorHome,
                )
                .expect("begin");
            registry
                .complete_add("race-provider", id)
                .expect("complete");
        }
        registry
            .select_complete("race-provider", "acct-a")
            .expect("select a");
        let inc_b = registry
            .account("race-provider", "acct-b")
            .expect("acct b")
            .account_incarnation;

        let adapter = RacingValidationAdapter {
            registry_path: reg_path,
            switched: AtomicBool::new(false),
        };
        let err = select_launch_account_fenced(&registry, &adapter, "acct-b", Some(&inc_b))
            .expect_err("concurrent selection change during validation must fail closed");
        assert!(
            matches!(err, Error::StaleSelection { .. }),
            "expected StaleSelection, got {err:?}"
        );
        // Selection must remain at `acct-c`, never silently overwritten without validating C.
        let selected = registry
            .selected("race-provider")
            .expect("selected")
            .expect("some");
        assert_eq!(selected.id, "acct-c");
    }

    #[test]
    fn select_launch_account_fenced_with_none_incarnation_rejects_target_replacement_during_validation(
    ) {
        use std::sync::atomic::{AtomicBool, Ordering};

        struct TargetReplacingAdapter {
            registry_path: PathBuf,
            replaced: AtomicBool,
        }
        impl ProviderAdapter for TargetReplacingAdapter {
            fn id(&self) -> &'static str {
                "replace-provider"
            }
            fn activation_mechanism(&self) -> ActivationMechanism {
                ActivationMechanism::LaunchEnvironment
            }
            fn descriptor(&self) -> ProviderDescriptor {
                unimplemented!("unused")
            }
            fn config_paths(&self) -> Vec<PathBuf> {
                Vec::new()
            }
            fn detect(&self) -> InstallState {
                InstallState::Installed
            }
            fn list_accounts(&self) -> Result<Vec<Account>> {
                Ok(Vec::new())
            }
            fn activate_account(&self, _account_id: &str) -> Result<()> {
                Err(Error::NotImplemented("activate"))
            }
            fn launch_spec(&self, account: &StoredAccountMetadata) -> Result<LaunchSpec> {
                if account.id == "acct-b" && !self.replaced.swap(true, Ordering::SeqCst) {
                    // Delete and recreate unselected `acct-b` during validation so the
                    // provider's selection_revision remains unchanged while `acct-b`
                    // receives a brand-new unvalidated incarnation.
                    let reg = StoredAccountRegistry::new(self.registry_path.clone());
                    reg.begin_delete("replace-provider", "acct-b")
                        .expect("begin delete old acct-b");
                    reg.finish_delete("replace-provider", "acct-b")
                        .expect("finish delete old acct-b");
                    reg.begin_add(
                        "replace-provider",
                        "acct-b",
                        "acct-b-replacement",
                        AuthKind::OAuth,
                        StoredAccountMaterial::VendorHome,
                    )
                    .expect("re-add acct-b");
                    reg.complete_add("replace-provider", "acct-b")
                        .expect("complete replacement acct-b");
                }
                let cwd = std::env::current_dir().expect("cwd");
                Ok(LaunchSpec::new("echo").current_dir(cwd))
            }
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let reg_path = dir.path().join("stored-accounts.json");
        let registry = StoredAccountRegistry::new(reg_path.clone());
        for id in ["acct-a", "acct-b"] {
            registry
                .begin_add(
                    "replace-provider",
                    id,
                    id,
                    AuthKind::OAuth,
                    StoredAccountMaterial::VendorHome,
                )
                .expect("begin");
            registry
                .complete_add("replace-provider", id)
                .expect("complete");
        }
        registry
            .select_complete("replace-provider", "acct-a")
            .expect("select a");

        let adapter = TargetReplacingAdapter {
            registry_path: reg_path,
            replaced: AtomicBool::new(false),
        };
        let err = select_launch_account_fenced(&registry, &adapter, "acct-b", None).expect_err(
            "target replacement during validation must fail even when expected_incarnation is None",
        );
        assert!(
            matches!(err, Error::StaleAccount { ref account_id } if account_id == "acct-b"),
            "expected StaleAccount for acct-b, got {err:?}"
        );
        let selected = registry
            .selected("replace-provider")
            .expect("selected")
            .expect("some");
        assert_eq!(selected.id, "acct-a");
    }

    #[test]
    fn observe_account_quota_filters_expired_and_stale_resetless_snapshots_to_unknown() {
        use crate::account_authority::ObservationOutcome;
        use crate::model::QuotaSource;
        use time::format_description::well_known::Rfc3339;
        use time::{Duration as TimeDuration, OffsetDateTime};

        struct ExpiredQuotaAdapter;
        impl ProviderAdapter for ExpiredQuotaAdapter {
            fn id(&self) -> &'static str {
                "expired-quota-provider"
            }
            fn descriptor(&self) -> ProviderDescriptor {
                unimplemented!("unused")
            }
            fn config_paths(&self) -> Vec<PathBuf> {
                Vec::new()
            }
            fn detect(&self) -> InstallState {
                InstallState::Unknown
            }
            fn list_accounts(&self) -> Result<Vec<Account>> {
                Ok(Vec::new())
            }
            fn activate_account(&self, _account_id: &str) -> Result<()> {
                Err(Error::NotImplemented("activate"))
            }
            fn quota_for_account(
                &self,
                account: &StoredAccountMetadata,
            ) -> Result<Vec<QuotaSnapshot>> {
                let now = OffsetDateTime::now_utc();
                let expired_reset = (now - TimeDuration::seconds(30))
                    .format(&Rfc3339)
                    .expect("fmt");
                let old_captured = (now - TimeDuration::minutes(20))
                    .format(&Rfc3339)
                    .expect("fmt");
                let recent_captured = (now - TimeDuration::minutes(1))
                    .format(&Rfc3339)
                    .expect("fmt");
                Ok(vec![
                    QuotaSnapshot {
                        account_id: account.id.clone(),
                        model: None,
                        utilization: 0.9,
                        window_label: Some("5h".to_owned()),
                        resets_at: Some(expired_reset),
                        captured_at: recent_captured,
                        source: QuotaSource::Api,
                        account_incarnation: Some(account.account_incarnation.clone()),
                    },
                    QuotaSnapshot {
                        account_id: account.id.clone(),
                        model: None,
                        utilization: 0.8,
                        window_label: Some("requests".to_owned()),
                        resets_at: None,
                        captured_at: old_captured,
                        source: QuotaSource::Header,
                        account_incarnation: Some(account.account_incarnation.clone()),
                    },
                ])
            }
        }

        let account = StoredAccountMetadata {
            id: "work".to_owned(),
            provider_id: "expired-quota-provider".to_owned(),
            label: "Work".to_owned(),
            auth_kind: AuthKind::OAuth,
            material: StoredAccountMaterial::VendorHome,
            state: StoredAccountState::Complete,
            is_selected: true,
            account_incarnation: "inc-1".to_owned(),
        };
        let categories = BTreeSet::from([ObserveCategory::Quota]);
        let payload = ExpiredQuotaAdapter
            .observe_account(&account, &categories, None)
            .expect("observe");
        let quota = payload.quota.expect("quota category");
        assert_eq!(quota.outcome, ObservationOutcome::Unknown);
        assert!(quota.content.is_none());
    }

    #[test]
    fn private_file_secret_rejects_arbitrary_traversal_and_cross_account_paths() {
        let dir = tempfile::tempdir().expect("tempdir");
        let data_dir = dir.path().join("cam-data");
        let cwd = dir.path().to_path_buf();
        let account = StoredAccountMetadata {
            id: "work".to_owned(),
            provider_id: "github-copilot".to_owned(),
            label: "Work".to_owned(),
            auth_kind: AuthKind::OAuth,
            material: StoredAccountMaterial::VendorHome,
            state: StoredAccountState::Complete,
            is_selected: true,
            account_incarnation: "inc-1".to_owned(),
        };

        let make_spec = |path: PathBuf| {
            LaunchSpec::new("copilot")
                .current_dir(&cwd)
                .credential_environment_inputs(["COPILOT_GITHUB_TOKEN"])
                .set_private_file_secret_env("COPILOT_GITHUB_TOKEN", path)
        };

        let valid_path =
            managed_account_dir(&data_dir, "github-copilot", "work").join("oauth-token");
        let valid_spec = make_spec(valid_path.clone());
        assert!(!valid_spec.requires_credential());
        assert!(valid_spec.has_private_file_secret());
        validate_launch_environment(&valid_spec, &account)
            .expect("valid managed private file path must pass");

        let rejected_paths = [
            (
                "relative path",
                PathBuf::from("accounts/github-copilot/work/oauth-token"),
            ),
            ("arbitrary absolute file", dir.path().join("secret-token")),
            (
                "outside accounts tree",
                data_dir.join("other/github-copilot/work/oauth-token"),
            ),
            (
                "cross-account path",
                managed_account_dir(&data_dir, "github-copilot", "other").join("oauth-token"),
            ),
            (
                "cross-provider path",
                managed_account_dir(&data_dir, "codex-cli", "work").join("oauth-token"),
            ),
            (
                "parent-dir traversal out of account",
                data_dir.join("accounts/github-copilot/work/../other/oauth-token"),
            ),
            (
                "parent-dir traversal before accounts",
                data_dir.join("accounts/../accounts/github-copilot/work/oauth-token"),
            ),
            (
                "cur-dir segment inside account",
                data_dir.join("accounts/github-copilot/work/./oauth-token"),
            ),
            (
                "cur-dir segment before accounts",
                data_dir.join("./accounts/github-copilot/work/oauth-token"),
            ),
            (
                "root-only prefix without data_dir",
                PathBuf::from("/accounts/github-copilot/work/oauth-token"),
            ),
        ];

        for (label, bad_path) in rejected_paths {
            let spec = make_spec(bad_path);
            assert!(
                validate_launch_environment(&spec, &account).is_err(),
                "{label}: validate_launch_environment must reject"
            );
        }

        let mut credential_store_account = account.clone();
        credential_store_account.material = StoredAccountMaterial::CredentialStore;
        assert!(
            validate_launch_environment(&valid_spec, &credential_store_account).is_err(),
            "CredentialStore account must reject SetPrivateFileSecret"
        );
    }

    #[cfg(unix)]
    #[test]
    fn read_launch_private_secret_file_rejects_symlinked_or_non_private_managed_ancestors() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let account = StoredAccountMetadata {
            id: "work".to_owned(),
            provider_id: "github-copilot".to_owned(),
            label: "Work".to_owned(),
            auth_kind: AuthKind::OAuth,
            material: StoredAccountMaterial::VendorHome,
            state: StoredAccountState::Complete,
            is_selected: true,
            account_incarnation: "inc-1".to_owned(),
        };

        let build_valid_tree = |root: &Path| -> (PathBuf, PathBuf, PathBuf, PathBuf, PathBuf) {
            let data_dir = root.join("data");
            let accounts_dir = data_dir.join("accounts");
            let provider_dir = accounts_dir.join("github-copilot");
            let account_dir = provider_dir.join("work");
            std::fs::create_dir_all(&account_dir).expect("mkdir managed tree");
            for dir in [&data_dir, &accounts_dir, &provider_dir, &account_dir] {
                std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
                    .expect("chmod 0700");
            }
            let token_path = account_dir.join("oauth-token");
            std::fs::write(&token_path, b"FAKE-copilot-private-token").expect("write token");
            std::fs::set_permissions(&token_path, std::fs::Permissions::from_mode(0o600))
                .expect("chmod 0600");
            (
                data_dir,
                accounts_dir,
                provider_dir,
                account_dir,
                token_path,
            )
        };

        // Baseline valid tree succeeds.
        let base_dir = tempfile::tempdir().expect("tempdir");
        let (data_dir, accounts_dir, provider_dir, account_dir, token_path) =
            build_valid_tree(base_dir.path());
        let secret = read_launch_private_secret_file(&account, &token_path)
            .expect("valid managed tree must succeed");
        assert_eq!(secret.as_slice(), b"FAKE-copilot-private-token");

        // Non-owner-only permissions on any of the 4 managed ancestors must fail closed.
        for (label, ancestor) in [
            ("data_dir", &data_dir),
            ("accounts", &accounts_dir),
            ("provider_dir", &provider_dir),
            ("account_dir", &account_dir),
        ] {
            std::fs::set_permissions(ancestor, std::fs::Permissions::from_mode(0o755))
                .expect("chmod 0755");
            assert!(
                read_launch_private_secret_file(&account, &token_path).is_err(),
                "{label} with 0755 permissions must be rejected"
            );
            std::fs::set_permissions(ancestor, std::fs::Permissions::from_mode(0o700))
                .expect("restore 0700");
        }

        // Symlinked data_dir must fail closed.
        let sym_data_root = tempfile::tempdir().expect("tempdir");
        let (real_data, _, _, _, _) = build_valid_tree(sym_data_root.path());
        let linked_data = sym_data_root.path().join("linked-data");
        symlink(&real_data, &linked_data).expect("symlink data_dir");
        let linked_token =
            managed_account_dir(&linked_data, "github-copilot", "work").join("oauth-token");
        assert!(
            read_launch_private_secret_file(&account, &linked_token).is_err(),
            "symlinked data_dir must be rejected"
        );

        // Symlinked accounts directory must fail closed.
        let sym_accounts_root = tempfile::tempdir().expect("tempdir");
        let (_, real_accounts, _, _, _) = build_valid_tree(sym_accounts_root.path());
        let alt_data = sym_accounts_root.path().join("alt-data");
        std::fs::create_dir(&alt_data).expect("mkdir alt_data");
        std::fs::set_permissions(&alt_data, std::fs::Permissions::from_mode(0o700))
            .expect("chmod 0700");
        symlink(&real_accounts, alt_data.join("accounts")).expect("symlink accounts");
        let linked_token =
            managed_account_dir(&alt_data, "github-copilot", "work").join("oauth-token");
        assert!(
            read_launch_private_secret_file(&account, &linked_token).is_err(),
            "symlinked accounts ancestor must be rejected"
        );

        // Symlinked provider directory must fail closed.
        let sym_provider_root = tempfile::tempdir().expect("tempdir");
        let (_, _, real_provider, _, _) = build_valid_tree(sym_provider_root.path());
        let alt_data = sym_provider_root.path().join("alt-data");
        let alt_accounts = alt_data.join("accounts");
        std::fs::create_dir_all(&alt_accounts).expect("mkdir alt_accounts");
        for dir in [&alt_data, &alt_accounts] {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
                .expect("chmod 0700");
        }
        symlink(&real_provider, alt_accounts.join("github-copilot")).expect("symlink provider_dir");
        let linked_token =
            managed_account_dir(&alt_data, "github-copilot", "work").join("oauth-token");
        assert!(
            read_launch_private_secret_file(&account, &linked_token).is_err(),
            "symlinked provider ancestor must be rejected"
        );

        // Symlinked account directory must fail closed.
        let sym_account_root = tempfile::tempdir().expect("tempdir");
        let (_, _, _, real_account, _) = build_valid_tree(sym_account_root.path());
        let alt_data = sym_account_root.path().join("alt-data");
        let alt_accounts = alt_data.join("accounts");
        let alt_provider = alt_accounts.join("github-copilot");
        std::fs::create_dir_all(&alt_provider).expect("mkdir alt_provider");
        for dir in [&alt_data, &alt_accounts, &alt_provider] {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
                .expect("chmod 0700");
        }
        symlink(&real_account, alt_provider.join("work")).expect("symlink account_dir");
        let linked_token =
            managed_account_dir(&alt_data, "github-copilot", "work").join("oauth-token");
        assert!(
            read_launch_private_secret_file(&account, &linked_token).is_err(),
            "symlinked account ancestor must be rejected"
        );
    }

    #[test]
    fn prepare_external_rejects_private_file_secret_fail_closed() {
        struct PrivateFileSecretAdapter {
            data_dir: PathBuf,
            cwd: PathBuf,
        }
        impl ProviderAdapter for PrivateFileSecretAdapter {
            fn id(&self) -> &'static str {
                "github-copilot"
            }
            fn activation_mechanism(&self) -> ActivationMechanism {
                ActivationMechanism::LaunchEnvironment
            }
            fn descriptor(&self) -> ProviderDescriptor {
                unimplemented!("unused")
            }
            fn config_paths(&self) -> Vec<PathBuf> {
                Vec::new()
            }
            fn detect(&self) -> InstallState {
                InstallState::Installed
            }
            fn list_accounts(&self) -> Result<Vec<Account>> {
                Ok(Vec::new())
            }
            fn activate_account(&self, _account_id: &str) -> Result<()> {
                Err(Error::NotImplemented("activate"))
            }
            fn launch_spec(&self, account: &StoredAccountMetadata) -> Result<LaunchSpec> {
                let token_path =
                    managed_account_dir(&self.data_dir, self.id(), &account.id).join("oauth-token");
                Ok(LaunchSpec::new("copilot")
                    .current_dir(&self.cwd)
                    .credential_environment_inputs(["COPILOT_GITHUB_TOKEN"])
                    .set_private_file_secret_env("COPILOT_GITHUB_TOKEN", token_path))
            }
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let data_dir = dir.path().join("cam-data");
        let registry = StoredAccountRegistry::new(data_dir.join("stored-accounts.json"));
        registry
            .begin_add(
                "github-copilot",
                "work",
                "Work",
                AuthKind::OAuth,
                StoredAccountMaterial::VendorHome,
            )
            .expect("begin add");
        registry
            .complete_add("github-copilot", "work")
            .expect("complete add");
        registry
            .select_complete("github-copilot", "work")
            .expect("select");
        let (selected, selection_revision) = registry
            .selected_with_revision("github-copilot")
            .expect("selected");
        let selected = selected.expect("some");
        let binding = SelectedAccountBinding {
            provider_id: selected.provider_id.clone(),
            account_id: selected.id.clone(),
            account_incarnation: selected.account_incarnation.clone(),
            selection_revision,
        };
        let adapter = PrivateFileSecretAdapter {
            data_dir,
            cwd: dir.path().to_path_buf(),
        };
        let spec = launch_spec_for(&adapter, &selected).expect("launch spec");
        assert!(
            !spec.requires_credential(),
            "SetPrivateFileSecret must not open CredentialStore"
        );
        assert!(spec.has_private_file_secret());

        let lifecycle = launch_lifecycle::LaunchLifecycle::new(
            "run-external-private-secret",
            "op-1",
            binding,
            None,
        )
        .expect("lifecycle");
        let mut constructed = false;
        let result: Result<(launch_lifecycle::ExternalLaunchCustody, ())> = lifecycle
            .prepare_external(&registry, &adapter, |_| {
                constructed = true;
                Ok(())
            });
        assert!(
            result.is_err(),
            "prepare_external must reject LaunchSpec with SetPrivateFileSecret fail-closed"
        );
        assert!(
            !constructed,
            "prepare_external must not invoke construct when rejecting SetPrivateFileSecret"
        );
    }

    #[test]
    fn remove_managed_account_dir_safe_rejects_unsafe_provider_and_account_ids() {
        let dir = tempfile::tempdir().expect("tempdir");
        let data_dir = dir.path().join("cam-data");
        let valid_home = managed_account_dir(&data_dir, "claude-code", "work");
        std::fs::create_dir_all(&valid_home).expect("mkdir valid");

        for bad_provider in ["", "../escape", "claude/code", "claude code"] {
            assert!(
                remove_managed_account_dir_safe(&data_dir, bad_provider, "work").is_err(),
                "unsafe provider_id `{bad_provider}` must be rejected"
            );
        }
        for bad_account in ["", "../escape", "work/sub", "work id"] {
            assert!(
                remove_managed_account_dir_safe(&data_dir, "claude-code", bad_account).is_err(),
                "unsafe account_id `{bad_account}` must be rejected"
            );
        }
        assert!(
            valid_home.is_dir(),
            "failed unsafe removals must leave valid home untouched"
        );

        remove_managed_account_dir_safe(&data_dir, "claude-code", "work")
            .expect("valid removal succeeds");
        assert!(!valid_home.exists());
    }
}
