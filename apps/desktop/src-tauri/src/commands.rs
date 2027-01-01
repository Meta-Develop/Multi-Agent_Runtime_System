//! Tauri command surface.
//!
//! This is the only place the webview can call into Rust. Keep commands thin:
//! they translate IPC arguments into core calls and translate errors back. No
//! business logic lives here.

#[cfg(any(target_os = "macos", test))]
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::account_authority::SelectedAccountBinding;
use crate::error::{Error, Result};
use crate::model::{
    Account, AccountListError, AccountListErrorKind, AccountListOutcome, AuthKind,
    ProviderAccountList, ProviderDescriptor, ProviderQuotaList, QuotaListError, QuotaListErrorKind,
    QuotaListOutcome, QuotaSnapshot, RelaySettings, RelayStatus, RouteRule, StoredAccountMetadata,
    StoredAccountState,
};
use crate::providers;
use crate::providers::claude_code::ClaudeCodeAdapter;
use crate::providers::codex_cli::CodexCliAdapter;
use crate::providers::{ActivationMechanism, ProviderAdapter};
use crate::relay;
use crate::router::{self, RouteError, RouteRuleField};
use crate::storage;
use coding_agent_manager_core::account_selection::SelectionPolicyStore;
use coding_agent_manager_core::quota_cache;

use crate::account_authority::{LaunchOperationStatus, OperationHandle};
use crate::authority_client;
use crate::installer;
use crate::launch_client::{DesktopLaunch, ManagedLaunchService};
#[path = "login_commands.rs"]
mod login_commands;
#[path = "observe_commands.rs"]
mod observe_commands;
#[path = "usage_commands.rs"]
mod usage_commands;

use authority_client::{account_authority, select_launch_account, AccountAuthority};
use tauri::Manager;

/// Providers whose `list_accounts` inspects only an API key, not OAuth.
///
/// Ceiling: this list is a stand-in for an adapter-reported inspect-scope,
/// which would be a trait change (out of scope for the IPC/UI boundary).
/// Gemini is omitted: it lists stored OAuth vendor-home accounts and may
/// mask `google_accounts.json` `active` without reading token bytes.
const API_KEY_ONLY_LISTING: &[&str] = &[];

const ROUTE_RULES_SCHEMA_VERSION: u32 = 1;
const ROUTE_RULES_FILE: &str = "route-rules.json";
const RELAY_SETTINGS_SCHEMA_VERSION: u32 = 1;
const RELAY_SETTINGS_FILE: &str = "relay-settings.json";

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RouteRulesDocument {
    schema_version: u32,
    rules: Vec<RouteRule>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RelaySettingsDocument {
    schema_version: u32,
    settings: RelaySettings,
}

#[derive(Debug, PartialEq, Eq)]
struct RouteRulesValidationError {
    position: usize,
    category: &'static str,
}

/// Read-only retry of managed authority discovery and identity validation.
#[tauri::command]
pub async fn account_authority_state() -> authority_client::AuthorityState {
    tauri::async_runtime::spawn_blocking(authority_client::account_authority_state)
        .await
        .expect("account authority state worker")
}

fn is_retired_desktop_provider(id: &str) -> bool {
    matches!(id, "gemini-cli" | "cursor")
}

/// Every adapter compiled into this build, with live detection state.
#[tauri::command]
pub fn list_providers() -> Vec<ProviderDescriptor> {
    providers::registry()
        .iter()
        .map(|adapter| adapter.descriptor())
        .filter(|descriptor| !is_retired_desktop_provider(&descriptor.id))
        .collect()
}

/// Detect installer dependencies without running any installer.
#[tauri::command]
pub async fn list_dependencies() -> std::result::Result<Vec<installer::DependencyStatus>, String> {
    tauri::async_runtime::spawn_blocking(installer::list_dependencies)
        .await
        .map_err(|error| format!("Dependency detection worker failed: {error}"))
}

/// Install one allowlisted dependency.
#[tauri::command]
pub async fn install_dependency(
    target_id: String,
) -> std::result::Result<installer::InstallItemResult, String> {
    tauri::async_runtime::spawn_blocking(move || installer::install_dependency(&target_id))
        .await
        .map_err(|error| format!("Installer worker failed: {error}"))?
}

/// Install explicit dependencies, or every missing auto-installable item when omitted.
#[tauri::command]
pub async fn install_missing_dependencies(
    target_ids: Option<Vec<String>>,
) -> std::result::Result<Vec<installer::InstallItemResult>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        installer::install_missing_dependencies(target_ids)
    })
    .await
    .map_err(|error| format!("Installer worker failed: {error}"))?
}

/// Accounts for one provider, or for every provider when `provider_id` is null.
///
/// Each adapter produces its own [`ProviderAccountList`]. A failure or an
/// unimplemented adapter is reported on that provider and does not fail the
/// call, so one unfinished or broken adapter cannot blank the UI.
#[tauri::command]
pub async fn list_accounts(provider_id: Option<String>) -> Vec<ProviderAccountList> {
    tauri::async_runtime::spawn_blocking(move || collect_account_listings(provider_id.as_deref()))
        .await
        .expect("list accounts worker")
}

fn collect_account_listings(provider_id: Option<&str>) -> Vec<ProviderAccountList> {
    let adapters = match provider_id {
        Some(id) => providers::find(id).into_iter().collect::<Vec<_>>(),
        None => providers::registry(),
    };
    let authority = account_authority();
    adapters
        .iter()
        .map(|adapter| match &authority {
            Ok(AccountAuthority::InProcess(_)) => listing_for(adapter.as_ref()),
            Ok(AccountAuthority::Remote(client)) => listing_from_result(
                adapter.id(),
                (|| {
                    let records = client.accounts_list(adapter.id())?;
                    let selected = client.selected_binding(adapter.id())?;
                    remote_account_rows(adapter.id(), records, selected.as_ref())
                })(),
            ),
            Err(error) => ProviderAccountList {
                provider_id: adapter.id().to_string(),
                accounts: Vec::new(),
                outcome: AccountListOutcome::Failed {
                    error: account_list_error(error),
                },
            },
        })
        .collect()
}

/// Remote metadata is not evidence of a local tool identity or vendor acceptance.
fn remote_account_rows(
    provider_id: &str,
    records: Vec<StoredAccountMetadata>,
    selected: Option<&SelectedAccountBinding>,
) -> Result<Vec<Account>> {
    if records
        .iter()
        .any(|record| record.provider_id != provider_id)
        || selected.is_some_and(|binding| binding.provider_id != provider_id)
    {
        return Err(Error::ConfigRead {
            provider: "account-authority".to_string(),
            reason: "account listing did not match the requested provider".to_string(),
        });
    }
    Ok(records
        .into_iter()
        .map(|record| {
            let complete = record.state == StoredAccountState::Complete;
            let is_selected = complete
                && record.is_selected
                && selected.is_some_and(|binding| {
                    binding.account_id == record.id
                        && binding.account_incarnation == record.account_incarnation
                });
            Account {
                id: record.id,
                provider_id: record.provider_id,
                label: record.label,
                masked_identity: None,
                auth_kind: record.auth_kind,
                is_active: false,
                is_selected_for_launch: is_selected,
                is_stored: true,
                is_incomplete: !complete,
                expires_at: None,
                account_incarnation: Some(record.account_incarnation),
            }
        })
        .collect())
}

/// Codex and Claude can enumerate stored copies when the live document
/// is damaged. The trait still returns `Result<Vec<Account>>`, so a
/// listing+warning has to be recovered from the concrete type. Other
/// adapters keep the existing `Ok` / `Err` mapping. A trait method that
/// returned both would remove this branch.
fn listing_for(adapter: &dyn ProviderAdapter) -> ProviderAccountList {
    match adapter.id() {
        "codex-cli" => listing_from_detailed(
            "codex-cli",
            CodexCliAdapter::default().list_accounts_detailed(),
        ),
        "claude-code" => listing_from_detailed(
            "claude-code",
            ClaudeCodeAdapter::default().list_accounts_detailed(),
        ),
        id => listing_from_result(id, adapter.list_accounts()),
    }
}

fn listing_from_detailed(
    provider_id: &str,
    result: Result<(Vec<Account>, Option<Error>)>,
) -> ProviderAccountList {
    match result {
        Ok((accounts, Some(error))) => ProviderAccountList {
            provider_id: provider_id.to_string(),
            accounts,
            outcome: AccountListOutcome::ListedWithError {
                error: account_list_error(&error),
            },
        },
        Ok((accounts, None)) => listing_from_result(provider_id, Ok(accounts)),
        Err(error) => listing_from_result(provider_id, Err(error)),
    }
}

fn listing_from_result(provider_id: &str, result: Result<Vec<Account>>) -> ProviderAccountList {
    match result {
        Ok(accounts) => ProviderAccountList {
            provider_id: provider_id.to_string(),
            accounts,
            outcome: if is_api_key_only_listing(provider_id) {
                AccountListOutcome::ListedApiKeyOnly
            } else {
                AccountListOutcome::Listed
            },
        },
        Err(Error::NotImplemented(_)) => ProviderAccountList {
            provider_id: provider_id.to_string(),
            accounts: Vec::new(),
            outcome: AccountListOutcome::NotImplemented,
        },
        Err(error) => ProviderAccountList {
            provider_id: provider_id.to_string(),
            accounts: Vec::new(),
            outcome: AccountListOutcome::Failed {
                error: account_list_error(&error),
            },
        },
    }
}

fn is_api_key_only_listing(provider_id: &str) -> bool {
    API_KEY_ONLY_LISTING.contains(&provider_id)
}

fn account_list_error(error: &Error) -> AccountListError {
    match error {
        Error::AccountAuthorityUnavailable { .. } => AccountListError {
            kind: AccountListErrorKind::AccountAuthorityUnavailable,
            path: None,
            message: error.to_string(),
        },
        Error::ConfigRead { reason, .. } => AccountListError {
            kind: AccountListErrorKind::ConfigRead,
            path: path_from_reason(reason),
            message: error.to_string(),
        },
        Error::CredentialStoreUnavailable(_) => AccountListError {
            kind: AccountListErrorKind::CredentialStoreUnavailable,
            path: None,
            message: error.to_string(),
        },
        _ => AccountListError {
            kind: AccountListErrorKind::Other,
            path: None,
            message: error.to_string(),
        },
    }
}

/// Adapters that include a path put it first in `ConfigRead.reason`
/// (`/abs/auth.json is not valid JSON`). A bare filename is not a path.
fn path_from_reason(reason: &str) -> Option<String> {
    let token = reason.split([' ', '(']).next().unwrap_or("");
    if token.contains('/') || token.contains('\\') {
        Some(token.to_string())
    } else {
        None
    }
}

pub(crate) fn adapter_for(provider_id: &str) -> Result<Box<dyn providers::ProviderAdapter>> {
    providers::find(provider_id).ok_or_else(|| Error::UnknownProvider(provider_id.to_string()))
}

/// Create a stored account on `provider_id` named `account_id`.
///
/// Legacy adapters own their transaction. Core-managed adapters persist
/// pending/complete metadata around native provisioning and send any returned
/// `Secret` directly to `CredentialStore`; no secret is an IPC argument.
///
/// Vendor login blocks until the CLI or loopback finishes. Offload that wait
/// so this invoke does not occupy the command thread for the whole login.
#[tauri::command]
pub async fn add_account(
    provider_id: String,
    account_id: String,
    auth_kind: Option<AuthKind>,
) -> Result<()> {
    tauri::async_runtime::spawn_blocking(move || {
        add_account_blocking(provider_id, account_id, auth_kind)
    })
    .await
    .expect("add_account worker")
}

fn add_account_blocking(
    provider_id: String,
    account_id: String,
    auth_kind: Option<AuthKind>,
) -> Result<()> {
    let adapter = adapter_for(&provider_id)?;
    let authority = account_authority()?;
    add_account_with_authority(adapter.as_ref(), &authority, &account_id, auth_kind)
}

fn add_account_with_authority(
    adapter: &dyn ProviderAdapter,
    authority: &AccountAuthority,
    account_id: &str,
    auth_kind: Option<AuthKind>,
) -> Result<()> {
    if matches!(authority, AccountAuthority::Remote(_)) {
        return Err(Error::NotImplemented(
            "remote add_account; use login.start for OAuth",
        ));
    }
    let Some(plan) = (match auth_kind {
        Some(kind) => adapter.managed_account_plan_for(kind),
        None => adapter.managed_account_plan(),
    }) else {
        return adapter.add_account(account_id);
    };
    let store = (plan.material == crate::model::StoredAccountMaterial::CredentialStore)
        .then(storage::default_store)
        .transpose()?;
    providers::add_managed_account_for(
        authority.in_process_registry()?,
        adapter,
        account_id,
        account_id,
        store.as_deref(),
        auth_kind,
    )
}

/// Make `account_id` the account `provider_id`'s tool will use on its next start.
///
/// Account ids are per-provider. `expected_incarnation` carries the exact
/// incarnation or `legacy:<sha256>` identity token shown in the UI confirmation
/// so a replacement occupying the same slot cannot be enrolled or selected under
/// a stale confirmation.
#[tauri::command]
pub async fn activate_account(
    provider_id: String,
    account_id: String,
    expected_incarnation: Option<String>,
) -> Result<()> {
    tauri::async_runtime::spawn_blocking(move || {
        activate_account_blocking(provider_id, account_id, expected_incarnation)
    })
    .await
    .expect("activate_account worker")
}

fn activate_account_blocking(
    provider_id: String,
    account_id: String,
    expected_incarnation: Option<String>,
) -> Result<()> {
    let adapter = adapter_for(&provider_id)?;
    let authority = account_authority()?;
    activate_account_with_authority(
        adapter.as_ref(),
        &authority,
        &account_id,
        expected_incarnation.as_deref(),
    )
}

fn activate_account_with_authority(
    adapter: &dyn ProviderAdapter,
    authority: &AccountAuthority,
    account_id: &str,
    expected_incarnation: Option<&str>,
) -> Result<()> {
    let expected = match expected_incarnation {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(Error::StaleAccount {
                    account_id: account_id.to_owned(),
                });
            }
            Some(trimmed)
        }
        None => None,
    };
    if matches!(authority, AccountAuthority::Remote(_)) {
        return select_launch_account(authority, adapter, account_id, expected);
    }
    match adapter.activation_mechanism() {
        ActivationMechanism::ToolConfiguration => adapter.activate_account(account_id),
        ActivationMechanism::LaunchEnvironment => {
            if adapter.managed_account_plan().is_none()
                && adapter.managed_account_plan_for(AuthKind::OAuth).is_some()
            {
                let Some(confirmed) = expected else {
                    return Err(Error::StaleAccount {
                        account_id: account_id.to_owned(),
                    });
                };
                if confirmed.starts_with("legacy:") {
                    let registry = authority.in_process_registry()?;
                    let enrolled_incarnation =
                        enroll_legacy_oauth_slot_fenced(registry, adapter, account_id, confirmed)?;
                    return select_launch_account(
                        authority,
                        adapter,
                        account_id,
                        Some(&enrolled_incarnation),
                    );
                }
                return select_launch_account(authority, adapter, account_id, Some(confirmed));
            }
            select_launch_account(authority, adapter, account_id, expected)
        }
    }
}

/// Explicitly enroll a pre-existing complete disk-only OAuth slot (for hybrid
/// adapters such as Claude Code or Codex CLI) into `StoredAccountRegistry`
/// atomically under the registry write lock, verifying the confirmed
/// `legacy:<sha256>` identity token before enrollment and returning the newly
/// created registered incarnation so selection commits against that exact row.
fn enroll_legacy_oauth_slot_fenced(
    registry: &crate::account_authority::StoredAccountRegistry,
    adapter: &dyn ProviderAdapter,
    account_id: &str,
    expected_legacy_token: &str,
) -> Result<String> {
    let data_dir = registry
        .metadata_path()
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .ok_or_else(|| Error::ConfigWrite {
            provider: adapter.id().to_owned(),
            reason: "account authority directory is unavailable".to_owned(),
        })?;
    let credential_files: &[&str] = match adapter.id() {
        "codex-cli" => &["auth.json"],
        "claude-code" => &[".credentials.json", ".claude.json"],
        _ => &[],
    };
    let enrolled = registry.enroll_complete_under_lock(
        adapter.id(),
        account_id,
        AuthKind::OAuth,
        crate::model::StoredAccountMaterial::VendorHome,
        |registered| {
            ensure_no_registered_path_alias(registry, registered, adapter.id(), account_id)?;
            let slot_dir = providers::managed_account_dir(data_dir, adapter.id(), account_id);
            let current_token = providers::legacy_slot_identity_token(&slot_dir, credential_files);
            if current_token.as_deref() != Some(expected_legacy_token) {
                return Err(Error::StaleAccount {
                    account_id: account_id.to_owned(),
                });
            }
            let Some(legacy) = adapter.list_accounts()?.into_iter().find(|account| {
                account.id == account_id
                    && account.is_stored
                    && !account.is_incomplete
                    && account.auth_kind == AuthKind::OAuth
                    && account.account_incarnation.as_deref() == Some(expected_legacy_token)
            }) else {
                return Err(Error::StaleAccount {
                    account_id: account_id.to_owned(),
                });
            };
            let candidate = crate::model::StoredAccountMetadata {
                id: account_id.to_owned(),
                provider_id: adapter.id().to_owned(),
                label: legacy.label.clone(),
                auth_kind: AuthKind::OAuth,
                state: crate::model::StoredAccountState::Complete,
                material: crate::model::StoredAccountMaterial::VendorHome,
                is_selected: false,
                account_incarnation: "legacy-probe".to_owned(),
            };
            // Validate structural OAuth material and safe path while holding the registry lock.
            adapter.validate_legacy_oauth_enrollment(account_id)?;
            let _ = adapter.launch_spec(&candidate)?;
            Ok(Some(legacy.label))
        },
    )?;
    enrolled.ok_or_else(|| Error::StaleAccount {
        account_id: account_id.to_owned(),
    })
}

/// Refuse legacy fallback when `account_id` aliases a registered account under
/// case-insensitive or Unicode-folding filesystems (such as macOS APFS or Windows NTFS).
fn ensure_no_registered_path_alias(
    registry: &crate::account_authority::StoredAccountRegistry,
    registered: &[crate::model::StoredAccountMetadata],
    provider_id: &str,
    account_id: &str,
) -> Result<()> {
    let provider_accounts: Vec<&crate::model::StoredAccountMetadata> = registered
        .iter()
        .filter(|account| account.provider_id == provider_id)
        .collect();
    if provider_accounts
        .iter()
        .any(|existing| existing.id.eq_ignore_ascii_case(account_id))
    {
        return Err(Error::ConfigWrite {
            provider: provider_id.to_owned(),
            reason: "account id differs only by letter case from a registered account; use the exact registered id".to_owned(),
        });
    }
    if let Some(data_dir) = registry.metadata_path().parent() {
        let candidate_dir = data_dir.join("accounts").join(provider_id).join(account_id);
        for existing in provider_accounts {
            let existing_dir = data_dir
                .join("accounts")
                .join(provider_id)
                .join(&existing.id);
            if directories_refer_to_same_inode(&candidate_dir, &existing_dir).map_err(|error| {
                Error::ConfigWrite {
                    provider: provider_id.to_owned(),
                    reason: format!(
                        "could not verify backing directory uniqueness ({})",
                        error.kind()
                    ),
                }
            })? {
                return Err(Error::ConfigWrite {
                    provider: provider_id.to_owned(),
                    reason: "account path aliases a registered account directory; use the exact registered id".to_owned(),
                });
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
fn metadata_if_exists(path: &Path) -> io::Result<Option<fs::Metadata>> {
    match fs::metadata(path) {
        Ok(meta) => Ok(Some(meta)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

#[cfg(not(unix))]
fn canonicalize_if_exists(path: &Path) -> io::Result<Option<PathBuf>> {
    match fs::canonicalize(path) {
        Ok(canon) => Ok(Some(canon)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn directories_refer_to_same_inode(left: &Path, right: &Path) -> io::Result<bool> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // Inspect both paths independently (following symlinks via `fs::metadata`)
        // so a missing path on one side never hides a permission or symlink-loop
        // error on the other side.
        let left_meta = metadata_if_exists(left)?;
        let right_meta = metadata_if_exists(right)?;
        Ok(match (left_meta, right_meta) {
            (Some(l), Some(r)) => l.dev() == r.dev() && l.ino() == r.ino(),
            _ => false,
        })
    }
    #[cfg(not(unix))]
    {
        let left_canon = canonicalize_if_exists(left)?;
        let right_canon = canonicalize_if_exists(right)?;
        Ok(match (left_canon, right_canon) {
            (Some(l), Some(r)) => l == r,
            _ => false,
        })
    }
}

/// Forget a stored account. Core-managed deletion clears selection first,
/// deletes credential-store material when present, and removes the managed
/// account directory under `{data_dir}/accounts/{provider}/{id}` while leaving
/// ambient user homes untouched.
///
/// `expected_incarnation` carries the authority incarnation shown in the UI
/// confirmation so stale confirmations cannot delete a replacement account.
#[tauri::command]
pub async fn delete_account(
    provider_id: String,
    account_id: String,
    expected_incarnation: Option<String>,
) -> Result<()> {
    tauri::async_runtime::spawn_blocking(move || {
        delete_account_blocking(provider_id, account_id, expected_incarnation)
    })
    .await
    .expect("delete_account worker")
}

fn delete_account_blocking(
    provider_id: String,
    account_id: String,
    expected_incarnation: Option<String>,
) -> Result<()> {
    let adapter = adapter_for(&provider_id)?;
    let authority = account_authority()?;
    delete_account_with_authority(
        &provider_id,
        &account_id,
        expected_incarnation.as_deref(),
        adapter.as_ref(),
        &authority,
    )
}

fn delete_account_with_authority(
    provider_id: &str,
    account_id: &str,
    expected_incarnation: Option<&str>,
    adapter: &dyn ProviderAdapter,
    authority: &AccountAuthority,
) -> Result<()> {
    // The derived-state cleanup (pin, limits, durable ledger invalidation, local
    // usage and receipts) runs INSIDE the locked registry transaction, after the
    // lease check and before the registry entry changes: a leased account fails
    // busy with all of its state intact, and a failing cleanup keeps the entry
    // so retrying the deletion retries the cleanup.
    delete_account_inner(
        provider_id,
        account_id,
        expected_incarnation,
        adapter,
        authority,
    )
}

/// Drop the removed account's pin, operator limits, durable observed-quota cache
/// and durable local usage (consumption, holds and settled receipts) so they
/// neither leak into a later account with the same id nor keep counting against
/// the usage document's receipt ceiling (`mars account remove` does the same).
/// Every step is scoped to the removed registered incarnation, so a
/// concurrently re-enrolled account of the same id keeps its own state. Every
/// step runs regardless of the others' failures and the failures are reported
/// together.
fn cleanup_removed_account(
    data_dir: &Path,
    provider_id: &str,
    account_id: &str,
    incarnation: &str,
) -> Result<()> {
    let mut failures = Vec::new();
    let mut first_error = None;
    let mut note = |step: &str, result: Result<()>| {
        if let Err(error) = result {
            failures.push(format!("{step}: {error}"));
            first_error.get_or_insert(error);
        }
    };
    // A deleted account must not stay pinned, or the provider would be stuck on
    // a pin that can never resolve.
    note(
        "clearing the provider pin",
        SelectionPolicyStore::load(data_dir)
            .and_then(|mut store| store.clear_pin_if_matches(provider_id, account_id))
            .map(|_| ()),
    );
    note(
        "clearing the account limits",
        coding_agent_manager_core::account_limits::AccountLimitsStore::load(data_dir).and_then(
            |mut limits| limits.clear_account_incarnation(provider_id, account_id, incarnation),
        ),
    );
    // The durable observed-quota ledger is shared with other processes (the
    // relay, the CLI), so its invalidation watermark is persisted at once and a
    // failed persist fails the cleanup. The watermark is written even when no
    // ledger file exists yet, so a relay that later merges an older in-flight
    // observation discards it.
    let ledger = crate::paths::usage_ledger_path(data_dir);
    note(
        "persisting the quota invalidation",
        quota_cache::shared_persistent_observed_quota_cache(ledger)
            .try_invalidate_account_incarnation(provider_id, account_id, Some(incarnation)),
    );
    if crate::paths::account_usage_path(data_dir).exists() {
        note(
            "clearing the local usage",
            coding_agent_manager_core::account_usage::UsageRecorder::new(data_dir)
                .invalidate_account(
                    provider_id,
                    account_id,
                    Some(incarnation),
                    time::OffsetDateTime::now_utc().unix_timestamp(),
                ),
        );
    }
    match (first_error, failures.len()) {
        (None, _) => Ok(()),
        (Some(error), 1) => Err(error),
        (Some(_), _) => Err(Error::ConfigWrite {
            provider: provider_id.to_owned(),
            reason: format!(
                "the account cleanup failed and the account was kept: {}",
                failures.join("; ")
            ),
        }),
    }
}

fn delete_account_inner(
    provider_id: &str,
    account_id: &str,
    expected_incarnation: Option<&str>,
    adapter: &dyn ProviderAdapter,
    authority: &AccountAuthority,
) -> Result<()> {
    if matches!(authority, AccountAuthority::Remote(_)) {
        return Err(Error::NotImplemented("remote delete_account"));
    }
    let supports_managed = adapter.managed_account_plan().is_some()
        || adapter.managed_account_plan_for(AuthKind::OAuth).is_some()
        || adapter.managed_account_plan_for(AuthKind::ApiKey).is_some();
    if !supports_managed {
        return adapter.delete_account(account_id);
    }
    let registry = authority.in_process_registry()?;
    let data_dir = registry
        .metadata_path()
        .parent()
        .filter(|path| !path.as_os_str().is_empty());
    let cleanup = |account: &crate::model::StoredAccountMetadata| -> Result<()> {
        match data_dir {
            Some(data_dir) => cleanup_removed_account(
                data_dir,
                provider_id,
                account_id,
                &account.account_incarnation,
            ),
            None => Ok(()),
        }
    };
    if adapter.managed_account_plan().is_some() {
        let Some(expected) = expected_incarnation else {
            return Err(Error::StaleAccount {
                account_id: account_id.to_owned(),
            });
        };
        let deleted_incarnation = providers::delete_managed_account_fenced_with_cleanup(
            registry,
            adapter,
            account_id,
            Some(expected),
            cleanup,
            storage::default_store,
        )?;
        quota_cache::global_observed_quota_cache().invalidate_account_incarnation(
            provider_id,
            account_id,
            Some(&deleted_incarnation),
        );
        return Ok(());
    }
    // Hybrid adapters (Codex / Claude) list managed directories on disk while
    // participating in `StoredAccountRegistry` selection and `SelectedUseLease`
    // protection. Every confirmation must carry the exact identity token from the
    // listing: either a registered incarnation or a `legacy:<sha256>` filesystem
    // identity token for unregistered legacy slots. Missing or mismatched tokens
    // always fail closed with `Error::StaleAccount`.
    let Some(expected) = expected_incarnation
        .map(str::trim)
        .filter(|value| !value.is_empty())
    else {
        return Err(Error::StaleAccount {
            account_id: account_id.to_owned(),
        });
    };
    if expected.starts_with("legacy:") {
        let data_dir = registry
            .metadata_path()
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .ok_or_else(|| Error::ConfigWrite {
                provider: provider_id.to_owned(),
                reason: "account authority directory is unavailable".to_owned(),
            })?;
        let credential_files: &[&str] = match provider_id {
            "codex-cli" => &["auth.json"],
            "claude-code" => &[".credentials.json", ".claude.json"],
            _ => &[],
        };
        registry.with_registry_lock(|registered| {
            if registered
                .iter()
                .any(|account| account.provider_id == provider_id && account.id == account_id)
            {
                return Err(Error::StaleAccount {
                    account_id: account_id.to_owned(),
                });
            }
            ensure_no_registered_path_alias(registry, registered, provider_id, account_id)?;
            let slot_dir = providers::managed_account_dir(data_dir, provider_id, account_id);
            let current_token = providers::legacy_slot_identity_token(&slot_dir, credential_files);
            if current_token.as_deref() != Some(expected) {
                return Err(Error::StaleAccount {
                    account_id: account_id.to_owned(),
                });
            }
            adapter.delete_account(account_id)
        })?;
        // Unregistered legacy disk slots never persist observations under
        // `account_incarnation: None` in `ObservedQuotaCache`; that namespace is
        // reserved for explicit runtime relay targets and must not be evicted here.
        return Ok(());
    }
    let deleted_incarnation = registry.delete_hybrid_cleanup_then_commit(
        provider_id,
        account_id,
        Some(expected),
        |account| {
            if account.material == crate::model::StoredAccountMaterial::VendorHome {
                adapter.validate_stored_account_delete(account)?;
            }
            Ok(())
        },
        cleanup,
        |account| {
            if account.material == crate::model::StoredAccountMaterial::CredentialStore {
                let store = storage::default_store()?;
                store.delete(&crate::storage::SecretRef::for_account(
                    provider_id,
                    account_id,
                ))?;
            } else {
                match adapter.delete_account(account_id) {
                    Ok(()) | Err(Error::UnknownAccount(_)) => {}
                    Err(error) => return Err(error),
                }
            }
            Ok(())
        },
    )?;
    quota_cache::global_observed_quota_cache().invalidate_account_incarnation(
        provider_id,
        account_id,
        Some(&deleted_incarnation),
    );
    Ok(())
}

/// Start a provider tool with the environment of its selected stored account.
///
/// The webview supplies no environment or credential value. The adapter
/// declares the command; core resolves any credential only at spawn time and
/// returns non-secret process metadata.
#[tauri::command]
pub async fn launch_provider(
    provider_id: String,
    expected_incarnation: Option<String>,
    service: tauri::State<'_, ManagedLaunchService>,
) -> Result<DesktopLaunch> {
    let service = service.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        service.start_fenced(
            adapter_for(&provider_id)?.as_ref(),
            expected_incarnation.as_deref(),
        )
    })
    .await
    .expect("launch_provider worker")
}

/// Refresh only a launch reference issued by this desktop process.
#[tauri::command]
pub async fn launch_status(
    handle: OperationHandle,
    service: tauri::State<'_, ManagedLaunchService>,
) -> Result<LaunchOperationStatus> {
    let service = service.inner().clone();
    tauri::async_runtime::spawn_blocking(move || service.status(&handle, false))
        .await
        .expect("launch_status worker")
}

/// Request cancellation; only the authority can confirm the child's exit.
#[tauri::command]
pub async fn launch_cancel(
    handle: OperationHandle,
    service: tauri::State<'_, ManagedLaunchService>,
) -> Result<LaunchOperationStatus> {
    let service = service.inner().clone();
    tauri::async_runtime::spawn_blocking(move || service.status(&handle, true))
        .await
        .expect("launch_cancel worker")
}

/// One honest quota result for every registered provider.
///
/// Empty adapter output is an explicit `no-signal`, while collection errors
/// stay scoped to their provider. Snapshots are validated before IPC so an
/// adapter contract violation can never become a visible number (FR-5, NFR-8).
#[tauri::command]
pub async fn list_quota() -> Vec<ProviderQuotaList> {
    tauri::async_runtime::spawn_blocking(collect_quota_listings)
        .await
        .expect("list quota worker")
}

fn collect_quota_listings() -> Vec<ProviderQuotaList> {
    let authority = account_authority();
    providers::registry()
        .iter()
        .filter(|adapter| !is_retired_desktop_provider(adapter.id()))
        .map(|adapter| match &authority {
            Ok(AccountAuthority::InProcess(registry)) => {
                quota_listing_for(adapter.as_ref(), registry)
            }
            // There is no unbound remote quota operation. Do not substitute the
            // Windows user's ambient provider account for the Linux selection.
            Ok(AccountAuthority::Remote(_)) => {
                quota_listing_from_results(adapter.id(), Ok(Vec::new()), Ok(None))
            }
            Err(error) => failed_quota_listing(adapter.id(), quota_list_error(error)),
        })
        .collect()
}

fn quota_listing_for(
    adapter: &dyn ProviderAdapter,
    registry: &crate::account_authority::StoredAccountRegistry,
) -> ProviderQuotaList {
    // Observations persist in the secret-free usage ledger; live relay
    // observations are merged in first so one cache backs the dashboard.
    let overrides =
        match usage_commands::apply_desktop_reset_overrides(time::OffsetDateTime::now_utc()) {
            Ok(overrides) => overrides,
            Err(error) => return failed_quota_listing(adapter.id(), quota_list_error(&error)),
        };
    usage_commands::absorb_relay_for_provider(registry, adapter.id());
    let cache = usage_commands::desktop_usage_cache();
    let mut listing = quota_listing_for_with_cache(adapter, registry, &cache, None);

    // The probe may straddle a reset boundary or return an older direct observation.
    let now = time::OffsetDateTime::now_utc();
    usage_commands::apply_shared_reset_overrides(&cache, &overrides, now);
    listing.snapshots.retain(|snapshot| {
        overrides
            .latest_passed_reset_at(adapter.id(), &snapshot.account_id, now)
            .is_none_or(|boundary| {
                time::OffsetDateTime::parse(
                    &snapshot.captured_at,
                    &time::format_description::well_known::Rfc3339,
                )
                .is_ok_and(|captured| captured >= boundary)
            })
    });
    if listing.snapshots.is_empty() && listing.outcome == QuotaListOutcome::Available {
        listing.outcome = QuotaListOutcome::NoSignal;
    }
    listing
}

fn quota_listing_for_with_cache(
    adapter: &dyn ProviderAdapter,
    registry: &crate::account_authority::StoredAccountRegistry,
    cache: &quota_cache::ObservedQuotaCache,
    codex_override: Option<&CodexCliAdapter>,
) -> ProviderQuotaList {
    let snapshot = match registry.acquire_quota_observation_snapshot(adapter.id()) {
        Ok(snapshot) => snapshot,
        Err(error) => return failed_quota_listing(adapter.id(), quota_list_error(&error)),
    };
    let selected = snapshot.selected.as_ref().map(|(account, _lease)| account);
    let selected_incarnation = selected.map(|account| account.account_incarnation.as_str());
    let mut live_incarnations_for_cache = snapshot.live_incarnations.clone();

    let mut observed_override: Option<Vec<QuotaSnapshot>> = None;
    let (primary_snapshots, plan_label, ambient_owner) = if adapter.id() == "codex-cli" {
        let owned_codex_adapter = if codex_override.is_none() {
            registry
                .metadata_path()
                .parent()
                .filter(|path| !path.as_os_str().is_empty())
                .map(CodexCliAdapter::for_authority_root)
        } else {
            None
        };
        let codex_adapter = codex_override.or(owned_codex_adapter.as_ref());
        let unselected_accounts: Vec<&crate::model::StoredAccountMetadata> = snapshot
            .complete_accounts
            .iter()
            .filter(|account| {
                !selected.is_some_and(|sel| {
                    sel.id == account.id && sel.account_incarnation == account.account_incarnation
                })
            })
            .collect();
        let unselected_pairs: Vec<(String, String)> = unselected_accounts
            .iter()
            .map(|account| (account.id.clone(), account.account_incarnation.clone()))
            .collect();

        match selected {
            Some(account) => {
                let probe_result = match codex_adapter {
                    Some(codex) => codex.quota_and_plan_for_account_verified(account, None),
                    None => Ok(providers::codex_cli::ManagedQuotaObservation::Unverified),
                };
                match probe_result {
                    Ok(providers::codex_cli::ManagedQuotaObservation::Verified {
                        snapshots,
                        plan_label,
                        auth_fingerprint,
                    }) => {
                        // Commit the verified observation, revalidate every unselected
                        // complete Codex account, and read the IPC snapshot set inside
                        // one cache lock so concurrent rotations can never mix windows
                        // or pair a predecessor plan label with replacement snapshots.
                        let (outcome, observed_ipc) = cache.commit_verified_and_read_provider_ipc(
                            adapter.id(),
                            Some(quota_cache::SelectedCredentialCommit {
                                account_id: &account.id,
                                account_incarnation: &account.account_incarnation,
                                expected_fingerprint: auth_fingerprint,
                                snapshots,
                            }),
                            None,
                            &unselected_pairs,
                            &mut live_incarnations_for_cache,
                            || {
                                codex_adapter.and_then(|codex| {
                                    codex.managed_auth_fingerprint(account).ok().flatten()
                                })
                            },
                            |id, inc| {
                                let meta = unselected_accounts.iter().find(|acct| {
                                    acct.id == id && acct.account_incarnation == inc
                                })?;
                                codex_adapter.and_then(|codex| {
                                    codex.managed_auth_fingerprint(meta).ok().flatten()
                                })
                            },
                        );
                        observed_override = Some(observed_ipc);
                        match outcome {
                            Some(quota_cache::VerifiedCredentialCommit::Recorded) => {
                                (Ok(Vec::new()), Ok(plan_label), None)
                            }
                            _ => (Ok(Vec::new()), Ok(None), None),
                        }
                    }
                    Ok(providers::codex_cli::ManagedQuotaObservation::Unverified) => {
                        let (_, observed_ipc) = cache.commit_verified_and_read_provider_ipc(
                            adapter.id(),
                            None,
                            Some((&account.id, &account.account_incarnation)),
                            &unselected_pairs,
                            &mut live_incarnations_for_cache,
                            || None,
                            |id, inc| {
                                let meta = unselected_accounts.iter().find(|acct| {
                                    acct.id == id && acct.account_incarnation == inc
                                })?;
                                codex_adapter.and_then(|codex| {
                                    codex.managed_auth_fingerprint(meta).ok().flatten()
                                })
                            },
                        );
                        observed_override = Some(observed_ipc);
                        (Ok(Vec::new()), Ok(None), None)
                    }
                    Err(error) => {
                        cache.invalidate_account_incarnation(
                            adapter.id(),
                            &account.id,
                            Some(&account.account_incarnation),
                        );
                        return failed_quota_listing(adapter.id(), quota_list_error(&error));
                    }
                }
            }
            None => {
                let obs = match codex_override {
                    Some(custom) => custom.quota_and_plan_with_owner(),
                    None => CodexCliAdapter::default().quota_and_plan_with_owner(),
                };
                match obs {
                    Ok(observation) => {
                        let (_, observed_ipc) = cache.commit_verified_and_read_provider_ipc(
                            adapter.id(),
                            None,
                            None,
                            &unselected_pairs,
                            &mut live_incarnations_for_cache,
                            || None,
                            |id, inc| {
                                let meta = unselected_accounts.iter().find(|acct| {
                                    acct.id == id && acct.account_incarnation == inc
                                })?;
                                codex_adapter.and_then(|codex| {
                                    codex.managed_auth_fingerprint(meta).ok().flatten()
                                })
                            },
                        );
                        observed_override = Some(observed_ipc);
                        (
                            Ok(observation.snapshots),
                            Ok(observation.plan_label),
                            observation.owner,
                        )
                    }
                    Err(error) => {
                        return failed_quota_listing(adapter.id(), quota_list_error(&error));
                    }
                }
            }
        }
    } else if let Some(account) = selected {
        (
            adapter.quota_for_account(account),
            adapter.plan_label_for_account(account),
            None,
        )
    } else {
        let snapshots = adapter.quota();
        let (plan, owner) = match adapter.ambient_plan_with_owner() {
            Ok((plan, owner)) => (Ok(plan), owner),
            Err(error) => (Err(error), None),
        };
        (snapshots, plan, owner)
    };

    // Load cached observations AFTER probe verification / fingerprint
    // reconciliation, sanitizing unbound explicit relay target IDs to opaque
    // identifiers before they cross webview IPC (NFR-1). Managed Codex reads
    // its consistent snapshot set atomically inside the lock above.
    let observed = observed_override.unwrap_or_else(|| {
        cache
            .snapshots_for_provider_incarnations_for_ipc(adapter.id(), &live_incarnations_for_cache)
    });

    let (plan_owner_id, plan_owner_incarnation) = if let Some(account) = selected {
        (
            Some(account.id.clone()),
            Some(account.account_incarnation.clone()),
        )
    } else {
        let verified_owner = ambient_owner.or_else(|| {
            primary_snapshots.as_ref().ok().and_then(|rows| {
                let first = rows.first()?;
                let same_owner = rows.iter().all(|snap| {
                    snap.account_id == first.account_id
                        && snap.account_incarnation == first.account_incarnation
                });
                same_owner.then(|| (first.account_id.clone(), first.account_incarnation.clone()))
            })
        });
        match verified_owner {
            Some((id, inc)) => (Some(id), inc),
            None => (None, None),
        }
    };

    let merged = primary_snapshots.map(|mut primary| {
        if let Some(incarnation) = selected_incarnation {
            for snap in &mut primary {
                snap.account_incarnation = Some(incarnation.to_owned());
            }
            // Only persist observations into the reusable cross-request cache when
            // bound to a verified leased incarnation. Managed Codex snapshots are
            // already atomically committed under their credential fingerprint above,
            // so skip unfenced insertion for `codex-cli`.
            if adapter.id() != "codex-cli" && !primary.is_empty() {
                cache.record_all_for_incarnation(adapter.id(), Some(incarnation), primary.clone());
            }
        }
        quota_cache::merge_quota_snapshots(primary, observed)
    });
    drop(snapshot);
    let plan_label = match plan_label {
        Ok(Some(label)) if plan_owner_id.is_some() => Ok(Some(label)),
        Ok(_) => Ok(None),
        Err(error) => Err(error),
    };
    quota_listing_from_results_with_owner(
        adapter.id(),
        merged,
        plan_label,
        plan_owner_id,
        plan_owner_incarnation,
    )
}

fn quota_listing_from_results(
    provider_id: &str,
    snapshots: Result<Vec<QuotaSnapshot>>,
    plan_label: Result<Option<String>>,
) -> ProviderQuotaList {
    quota_listing_from_results_with_owner(provider_id, snapshots, plan_label, None, None)
}

fn quota_listing_from_results_with_owner(
    provider_id: &str,
    snapshots: Result<Vec<QuotaSnapshot>>,
    plan_label: Result<Option<String>>,
    plan_account_id: Option<String>,
    plan_account_incarnation: Option<String>,
) -> ProviderQuotaList {
    let snapshots = match snapshots {
        Ok(snapshots) => snapshots,
        Err(error) => return failed_quota_listing(provider_id, quota_list_error(&error)),
    };
    let plan_label = match plan_label {
        Ok(plan_label) => plan_label,
        Err(error) => return failed_quota_listing(provider_id, quota_list_error(&error)),
    };
    if let Some(error) = invalid_snapshot_error(&snapshots) {
        return failed_quota_listing(provider_id, error);
    }
    let outcome = if snapshots.is_empty() {
        QuotaListOutcome::NoSignal
    } else {
        QuotaListOutcome::Available
    };
    let has_plan = plan_label.is_some();
    ProviderQuotaList {
        provider_id: provider_id.to_string(),
        plan_label,
        plan_account_id: if has_plan { plan_account_id } else { None },
        plan_account_incarnation: if has_plan {
            plan_account_incarnation
        } else {
            None
        },
        snapshots,
        outcome,
    }
}

fn invalid_snapshot_error(snapshots: &[QuotaSnapshot]) -> Option<QuotaListError> {
    for snapshot in snapshots {
        if !snapshot.utilization.is_finite() || !(0.0..=1.0).contains(&snapshot.utilization) {
            return Some(QuotaListError {
                kind: QuotaListErrorKind::InvalidSnapshot,
                path: None,
                message: "adapter returned quota utilization outside 0..=1".to_string(),
            });
        }
        if !is_rfc3339(&snapshot.captured_at) {
            return Some(QuotaListError {
                kind: QuotaListErrorKind::InvalidSnapshot,
                path: None,
                message: "adapter returned quota with invalid capturedAt".to_string(),
            });
        }
        if snapshot
            .resets_at
            .as_deref()
            .is_some_and(|resets_at| !is_rfc3339(resets_at))
        {
            return Some(QuotaListError {
                kind: QuotaListErrorKind::InvalidSnapshot,
                path: None,
                message: "adapter returned quota with invalid resetsAt".to_string(),
            });
        }
    }
    None
}

fn is_rfc3339(timestamp: &str) -> bool {
    time::OffsetDateTime::parse(timestamp, &time::format_description::well_known::Rfc3339).is_ok()
}

fn failed_quota_listing(provider_id: &str, error: QuotaListError) -> ProviderQuotaList {
    ProviderQuotaList {
        provider_id: provider_id.to_string(),
        plan_label: None,
        plan_account_id: None,
        plan_account_incarnation: None,
        snapshots: Vec::new(),
        outcome: QuotaListOutcome::Failed { error },
    }
}

fn quota_list_error(error: &Error) -> QuotaListError {
    match error {
        Error::AccountAuthorityUnavailable { .. } => QuotaListError {
            kind: QuotaListErrorKind::AccountAuthorityUnavailable,
            path: None,
            message: error.to_string(),
        },
        Error::ConfigRead { reason, .. } => QuotaListError {
            kind: QuotaListErrorKind::ConfigRead,
            path: path_from_reason(reason),
            message: error.to_string(),
        },
        _ => QuotaListError {
            kind: QuotaListErrorKind::Other,
            path: None,
            message: error.to_string(),
        },
    }
}

/// Return the complete ordered routing-rule document.
///
/// A missing document is the valid empty rule list. Malformed, unsupported,
/// or invalid existing state fails closed instead of being silently reset.
#[tauri::command]
pub fn list_route_rules() -> Result<Vec<RouteRule>> {
    load_route_rules(&route_rules_path()?)
}

/// Atomically replace the complete ordered routing-rule document.
///
/// The webview supplies only non-secret rule metadata. Validation is repeated
/// here at the native trust boundary, and an unreadable or unsupported current
/// document prevents replacement so a newer build's state is never downgraded.
#[tauri::command]
pub fn replace_route_rules(rules: Vec<RouteRule>) -> Result<()> {
    replace_route_rules_at(&route_rules_path()?, rules)
}

fn route_rules_path() -> Result<PathBuf> {
    crate::paths::project_dirs()
        .map(|dirs| dirs.data_dir().join(ROUTE_RULES_FILE))
        .ok_or_else(|| Error::ConfigRead {
            provider: "router".to_owned(),
            reason: "the application data directory could not be resolved".to_owned(),
        })
}

fn load_route_rules(path: &Path) -> Result<Vec<RouteRule>> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(crate::fsx::io_at(path, error)),
    };
    let document: RouteRulesDocument =
        serde_json::from_slice(&bytes).map_err(|_| route_rules_read_error(path, None))?;
    if document.schema_version != ROUTE_RULES_SCHEMA_VERSION {
        return Err(route_rules_read_error(path, None));
    }
    validate_route_rules(&document.rules)
        .map_err(|issue| route_rules_read_error(path, Some(issue)))?;
    Ok(document.rules)
}

fn replace_route_rules_at(path: &Path, rules: Vec<RouteRule>) -> Result<()> {
    // Validate the old document first. A malformed or newer file is not an
    // invitation to overwrite data this build cannot safely interpret.
    let _existing = load_route_rules(path)?;
    validate_route_rules(&rules).map_err(route_rules_write_error)?;

    let document = RouteRulesDocument {
        schema_version: ROUTE_RULES_SCHEMA_VERSION,
        rules,
    };
    let mut bytes = serde_json::to_vec_pretty(&document)?;
    bytes.push(b'\n');
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        crate::fsx::create_dir_all_private(parent)?;
    }
    crate::fsx::write_atomic(path, &bytes)
}

fn validate_route_rules(rules: &[RouteRule]) -> std::result::Result<(), RouteRulesValidationError> {
    if let Err(error) = router::validate_rules(rules) {
        let RouteError::InvalidRule { rule_index, field } = error else {
            return Err(RouteRulesValidationError {
                position: 1,
                category: "invalid rule",
            });
        };
        return Err(RouteRulesValidationError {
            position: rule_index + 1,
            category: route_rule_field_category(field),
        });
    }
    for (index, rule) in rules.iter().enumerate() {
        if providers::find(&rule.provider_id).is_none() {
            return Err(RouteRulesValidationError {
                position: index + 1,
                category: "unregistered provider id",
            });
        }
    }
    Ok(())
}

fn route_rule_field_category(field: RouteRuleField) -> &'static str {
    match field {
        RouteRuleField::MatchModel => "invalid model pattern",
        RouteRuleField::ProviderId => "invalid provider id",
        RouteRuleField::TargetModel => "invalid target model",
        RouteRuleField::MaxUtilization => "invalid quota ceiling",
        RouteRuleField::ReasoningBudget => "invalid reasoning budget",
    }
}

fn route_rules_read_error(path: &Path, issue: Option<RouteRulesValidationError>) -> Error {
    let category = issue.map_or_else(
        || "invalid or unsupported document".to_owned(),
        |issue| format!("rule {}: {}", issue.position, issue.category),
    );
    Error::ConfigRead {
        provider: "router".to_owned(),
        reason: format!("{}: {category}", path.display()),
    }
}

fn route_rules_write_error(issue: RouteRulesValidationError) -> Error {
    Error::ConfigWrite {
        provider: "router".to_owned(),
        reason: format!("rule {}: {}", issue.position, issue.category),
    }
}

/// Return persisted user defaults for the local relay (FR-9).
#[tauri::command]
pub fn get_relay_settings() -> Result<RelaySettings> {
    load_relay_settings(&relay_settings_path()?)
}

/// Atomically persist validated user defaults for the local relay (FR-9).
#[tauri::command]
pub fn update_relay_settings(settings: RelaySettings) -> Result<()> {
    save_relay_settings_at(&relay_settings_path()?, settings)
}

fn relay_settings_path() -> Result<PathBuf> {
    crate::paths::project_dirs()
        .map(|dirs| dirs.data_dir().join(RELAY_SETTINGS_FILE))
        .ok_or_else(|| Error::ConfigRead {
            provider: "relay".to_owned(),
            reason: "the application data directory could not be resolved".to_owned(),
        })
}

fn load_relay_settings(path: &Path) -> Result<RelaySettings> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(RelaySettings::default())
        }
        Err(error) => return Err(crate::fsx::io_at(path, error)),
    };
    let document: RelaySettingsDocument =
        serde_json::from_slice(&bytes).map_err(|_| Error::ConfigRead {
            provider: "relay".to_owned(),
            reason: format!("{}: invalid or unsupported relay settings", path.display()),
        })?;
    if document.schema_version != RELAY_SETTINGS_SCHEMA_VERSION {
        return Err(Error::ConfigRead {
            provider: "relay".to_owned(),
            reason: format!("{}: unsupported relay settings version", path.display()),
        });
    }
    if document
        .settings
        .default_reasoning_budget
        .as_ref()
        .is_some_and(|budget| !router::reasoning_budget_is_valid(budget))
    {
        return Err(Error::ConfigRead {
            provider: "relay".to_owned(),
            reason: format!("{}: invalid default reasoning budget", path.display()),
        });
    }
    Ok(document.settings)
}

fn save_relay_settings_at(path: &Path, settings: RelaySettings) -> Result<()> {
    let _existing = load_relay_settings(path)?;
    if settings
        .default_reasoning_budget
        .as_ref()
        .is_some_and(|budget| !router::reasoning_budget_is_valid(budget))
    {
        return Err(Error::ConfigWrite {
            provider: "relay".to_owned(),
            reason: "invalid default reasoning budget".to_owned(),
        });
    }
    let document = RelaySettingsDocument {
        schema_version: RELAY_SETTINGS_SCHEMA_VERSION,
        settings,
    };
    let mut bytes = serde_json::to_vec_pretty(&document)?;
    bytes.push(b'\n');
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        crate::fsx::create_dir_all_private(parent)?;
    }
    crate::fsx::write_atomic(path, &bytes)
}

/// Resolve routed relay targets for desktop `start_relay`.
///
/// Explicit `CODING_AGENT_MANAGER_RELAY_TARGET_<KEY>_*` environment groups are
/// always evaluated first (partial groups fail closed immediately). When
/// `settings.allow_managed_api_key_targets` is `false` (the default), neither
/// `AccountAuthority` nor `CredentialStore` is ever opened. When explicitly
/// opted in, uncovered rule providers are resolved strictly through a local
/// in-process account authority and `CredentialStore` (refusing remote
/// authorities and vendor-written OAuth homes).
fn resolve_desktop_routed_targets<FA, FS, FP>(
    rules: &[RouteRule],
    settings: &RelaySettings,
    load_authority: FA,
    load_store: FS,
    load_policies: FP,
    endpoints: &relay::ManagedRelayEndpointPolicy,
) -> Result<Vec<relay::RoutedRelayTarget>>
where
    FA: FnOnce() -> Result<AccountAuthority>,
    FS: FnOnce() -> Result<Box<dyn crate::storage::CredentialStore>>,
    FP: FnOnce() -> Result<SelectionPolicyStore>,
{
    let mut targets = relay::routed_targets_from_environment(rules)?;
    if !settings.allow_managed_api_key_targets {
        return Ok(targets);
    }
    let covered: std::collections::HashSet<&str> = targets
        .iter()
        .map(relay::RoutedRelayTarget::provider_id)
        .collect();
    let remaining_rules: Vec<RouteRule> = rules
        .iter()
        .filter(|rule| !covered.contains(rule.provider_id.as_str()))
        .cloned()
        .collect();
    if remaining_rules.is_empty() {
        return Ok(targets);
    }
    let authority = load_authority()?;
    let registry = authority.in_process_registry()?;
    let policies = load_policies()?;
    // `Auto` (default) relays through every complete account of a rule's
    // provider with usage-aware ranking and sibling 429 failover; `Pinned`
    // resolves only the pinned account. `load_store` runs lazily ONLY when a
    // matched account actually uses `StoredAccountMaterial::CredentialStore`.
    let managed = relay::resolve_managed_account_relay_targets_with_policy_lazy(
        &remaining_rules,
        registry,
        load_store,
        endpoints,
        &policies,
    )?;
    for provider_id in managed
        .iter()
        .map(relay::RoutedRelayTarget::provider_id)
        .collect::<std::collections::BTreeSet<_>>()
    {
        usage_commands::seed_relay_for_provider(registry, provider_id);
    }
    targets.extend(managed);
    Ok(targets)
}

/// Load the secret-free per-provider selection policies for relay startup.
fn load_selection_policies() -> Result<SelectionPolicyStore> {
    let dirs = crate::paths::project_dirs().ok_or_else(|| Error::ConfigRead {
        provider: "selection-policy".to_owned(),
        reason: "the application data directory could not be resolved".to_owned(),
    })?;
    SelectionPolicyStore::load(dirs.data_dir())
}

/// Start the rule-driven relay with its safe default loopback configuration.
///
/// Rules and relay settings come only from validated durable native documents.
/// No listener configuration, account target, or authentication token crosses
/// IPC, and the legacy singleton target can never become an implicit fallback.
#[tauri::command]
pub async fn start_relay() -> Result<RelayStatus> {
    let (rules, settings, targets) = tauri::async_runtime::spawn_blocking(|| {
        let rules = load_route_rules(&route_rules_path()?)?;
        let settings = load_relay_settings(&relay_settings_path()?)?;
        let targets = resolve_desktop_routed_targets(
            &rules,
            &settings,
            authority_client::account_authority,
            storage::default_store,
            load_selection_policies,
            &relay::ManagedRelayEndpointPolicy::new(),
        )?;
        // Operator soft/hard thresholds and reserve floors bound automatic
        // routing; a malformed limits document fails closed like the policies.
        let targets =
            relay::apply_account_limits(targets, &usage_commands::load_account_limits()?)?;
        Ok::<_, Error>((rules, settings, targets))
    })
    .await
    .map_err(|_| Error::ConfigRead {
        provider: "relay".to_owned(),
        reason: "relay setup worker failed".to_owned(),
    })??;
    relay::start_routed_relay_with_managed_targets(rules, settings, targets).await
}

/// Stop the relay listener and return its resulting state.
#[tauri::command]
pub async fn stop_relay() -> Result<RelayStatus> {
    relay::stop_relay().await
}

/// Return public listener state. The relay core owns the configured prefixes.
#[tauri::command]
pub async fn relay_status() -> Result<RelayStatus> {
    relay::relay_status().await
}

/// The production generated handler is shared with the desktop IPC integration test.
/// Keep every command registered here so tests exercise the desktop dispatch table.
pub fn invoke_handler<R: tauri::Runtime>(
) -> impl Fn(tauri::ipc::Invoke<R>) -> bool + Send + Sync + 'static {
    tauri::generate_handler![
        crate::session_client::session_request,
        crate::scope_client::scope_open_source,
        crate::scope_client::scope_list_runs,
        crate::scope_client::scope_get_topology,
        crate::scope_client::scope_discover_runs,
        crate::scope_client::scope_list_projects,
        crate::scope_client::scope_add_project,
        crate::scope_client::scope_remove_project,
        crate::session_routes::session_routes,
        crate::session_prepared::session_setup,
        crate::session_prepared::session_wsl_readiness,
        crate::vm_cam::vm_cam_readiness,
        crate::cli_install::cli_install_status,
        crate::cli_install::install_bundled_cli_to_path,
        account_authority_state,
        list_providers,
        list_dependencies,
        install_dependency,
        install_missing_dependencies,
        list_accounts,
        add_account,
        activate_account,
        delete_account,
        launch_provider,
        launch_status,
        launch_cancel,
        list_quota,
        list_route_rules,
        replace_route_rules,
        get_relay_settings,
        update_relay_settings,
        start_relay,
        stop_relay,
        relay_status,
        login_commands::login_start,
        login_commands::login_status,
        login_commands::login_cancel,
        login_commands::login_open_authorization,
        observe_commands::observe_account,
        observe_commands::selected_account_binding,
        usage_commands::list_account_usage,
        usage_commands::refresh_account_usage,
        usage_commands::list_reset_overrides,
        usage_commands::set_reset_override,
        usage_commands::clear_reset_override,
        usage_commands::get_selection_policy,
        usage_commands::set_selection_policy,
        usage_commands::set_account_limits,
    ]
}

/// Install app-owned states without discovering account authority or connecting a runtime.
/// The mock-runtime smoke uses this same setup to guard independent first-run navigation.
pub fn manage_native_states<R: tauri::Runtime>(app: &tauri::App<R>) {
    app.manage(crate::session_routes::SessionState::default());
    app.manage(crate::scope_client::ScopeSourceRegistry::default());
    app.manage(ManagedLaunchService::lazy());
    app.manage(login_commands::build_lazy_managed_login_service());
}

#[cfg(any(target_os = "macos", test))]
fn macos_gui_standard_bin_dirs(home: Option<&Path>) -> Vec<PathBuf> {
    let mut candidates = vec![
        PathBuf::from("/opt/homebrew/bin"),
        PathBuf::from("/usr/local/bin"),
    ];
    if let Some(home) = home.filter(|path| path.is_absolute()) {
        candidates.push(home.join(".local/bin"));
        candidates.push(home.join(".nix-profile/bin"));
    }
    candidates.push(PathBuf::from("/run/current-system/sw/bin"));
    candidates.push(PathBuf::from("/nix/var/nix/profiles/default/bin"));
    candidates
}

#[cfg(any(target_os = "macos", test))]
fn augmented_path_with_candidates(
    current_path: Option<&OsStr>,
    candidates: impl IntoIterator<Item = PathBuf>,
    exists: impl Fn(&Path) -> bool,
) -> Option<OsString> {
    let mut entries: Vec<PathBuf> = current_path
        .map(std::env::split_paths)
        .into_iter()
        .flatten()
        .collect();
    let mut changed = false;
    for candidate in candidates {
        if exists(&candidate) && !entries.iter().any(|existing| existing == &candidate) {
            entries.push(candidate);
            changed = true;
        }
    }
    if !changed {
        return None;
    }
    std::env::join_paths(entries).ok()
}

/// Augment a minimal macOS LaunchServices `PATH` with standard user, Homebrew,
/// and Nix binary directories that exist on disk, preserving existing entry
/// precedence and avoiding duplicates. Returns `None` if no new directories
/// need to be appended.
#[cfg(any(target_os = "macos", test))]
fn augmented_macos_gui_path(current_path: Option<&OsStr>, home: Option<&Path>) -> Option<OsString> {
    augmented_path_with_candidates(
        current_path,
        macos_gui_standard_bin_dirs(home),
        Path::is_dir,
    )
}

/// Start the desktop application. Tauri remains confined to this IPC module.
#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    #[cfg(target_os = "macos")]
    {
        let home = std::env::var_os("HOME").map(PathBuf::from);
        if let Some(updated) =
            augmented_macos_gui_path(std::env::var_os("PATH").as_deref(), home.as_deref())
        {
            std::env::set_var("PATH", updated);
        }
    }
    tauri::Builder::default()
        .setup(|app| {
            manage_native_states(app);
            Ok(())
        })
        .invoke_handler(invoke_handler())
        .run(tauri::generate_context!())
        .expect("error while running MARS Desktop");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Account, AuthKind, QuotaSource, StoredAccountMaterial};

    #[test]
    fn unavailable_authority_listings_preserve_typed_actionable_failures() {
        for state in ["setup-required", "invalid-configuration", "unavailable"] {
            let error = authority_client::unavailable(state, "managed authority not ready");
            let listing = listing_from_result("codex-cli", Err(error));
            assert!(listing.accounts.is_empty());
            let json = serde_json::to_value(listing).unwrap();
            assert_eq!(
                json["outcome"]["error"]["kind"],
                "account-authority-unavailable"
            );
            assert!(json["outcome"]["error"]["message"]
                .as_str()
                .unwrap()
                .contains("Settings"));
            let error = authority_client::unavailable(state, "managed authority not ready");
            let quota = failed_quota_listing("codex-cli", quota_list_error(&error));
            assert!(quota.snapshots.is_empty());
            assert_eq!(
                serde_json::to_value(quota).unwrap()["outcome"]["error"]["kind"],
                "account-authority-unavailable"
            );
        }
    }

    fn remote_record(state: StoredAccountState) -> StoredAccountMetadata {
        StoredAccountMetadata {
            id: "work".to_string(),
            provider_id: "codex-cli".to_string(),
            label: "Work".to_string(),
            auth_kind: AuthKind::OAuth,
            state,
            material: StoredAccountMaterial::VendorHome,
            is_selected: true,
            account_incarnation: "incarnation-1".to_string(),
        }
    }

    fn remote_binding(incarnation: &str) -> SelectedAccountBinding {
        SelectedAccountBinding {
            provider_id: "codex-cli".to_string(),
            account_id: "work".to_string(),
            account_incarnation: incarnation.to_string(),
            selection_revision: 7,
        }
    }

    #[test]
    fn remote_listing_requires_complete_exact_selected_incarnation_without_auth_claim() {
        let selected = remote_binding("incarnation-1");
        let rows = remote_account_rows(
            "codex-cli",
            vec![remote_record(StoredAccountState::Complete)],
            Some(&selected),
        )
        .expect("rows");
        assert!(rows[0].is_selected_for_launch);
        assert!(!rows[0].is_active);
        assert!(rows[0].masked_identity.is_none());
        assert!(rows[0].expires_at.is_none());

        let stale = remote_binding("old-incarnation");
        let rows = remote_account_rows(
            "codex-cli",
            vec![remote_record(StoredAccountState::Complete)],
            Some(&stale),
        )
        .expect("stale rows");
        assert!(!rows[0].is_selected_for_launch);

        for state in [StoredAccountState::Pending, StoredAccountState::Deleting] {
            let rows =
                remote_account_rows("codex-cli", vec![remote_record(state)], Some(&selected))
                    .expect("pending rows");
            assert!(rows[0].is_incomplete);
            assert!(!rows[0].is_selected_for_launch);
            assert!(!rows[0].is_active);
        }
    }

    #[test]
    fn remote_listing_refuses_cross_provider_records_and_selection() {
        let mut record = remote_record(StoredAccountState::Complete);
        record.provider_id = "grok-cli".to_string();
        assert!(remote_account_rows("codex-cli", vec![record], None).is_err());
        let mut selected = remote_binding("incarnation-1");
        selected.provider_id = "grok-cli".to_string();
        assert!(remote_account_rows(
            "codex-cli",
            vec![remote_record(StoredAccountState::Complete)],
            Some(&selected)
        )
        .is_err());
    }

    fn sample_account(provider_id: &str) -> Account {
        Account {
            id: "test-account".to_string(),
            provider_id: provider_id.to_string(),
            label: "Test".to_string(),
            masked_identity: Some("****0001".to_string()),
            auth_kind: AuthKind::ApiKey,
            is_active: true,
            is_selected_for_launch: false,
            is_stored: false,
            is_incomplete: false,
            expires_at: None,
            account_incarnation: None,
        }
    }

    fn sample_quota() -> QuotaSnapshot {
        QuotaSnapshot {
            account_id: "test-account".to_string(),
            model: None,
            utilization: 0.25,
            window_label: Some("5 hours".to_string()),
            resets_at: None,
            captured_at: "2030-01-01T00:00:00Z".to_string(),
            source: QuotaSource::LocalFile,
            account_incarnation: None,
        }
    }

    fn sample_route_rule(pattern: &str, provider_id: &str, target_model: &str) -> RouteRule {
        RouteRule {
            match_model: pattern.to_owned(),
            provider_id: provider_id.to_owned(),
            target_model: target_model.to_owned(),
            max_utilization: None,
            reasoning_budget: None,
        }
    }

    #[test]
    fn listed_empty_is_listed_not_a_failure() {
        let listing = listing_from_result("codex-cli", Ok(Vec::new()));
        assert_eq!(listing.provider_id, "codex-cli");
        assert!(listing.accounts.is_empty());
        assert_eq!(listing.outcome, AccountListOutcome::Listed);
    }

    #[test]
    fn listed_accounts_are_preserved() {
        let listing = listing_from_result("codex-cli", Ok(vec![sample_account("codex-cli")]));
        assert_eq!(listing.accounts.len(), 1);
        assert_eq!(listing.outcome, AccountListOutcome::Listed);
    }

    #[test]
    fn list_providers_excludes_retired_providers_and_includes_current_lineup() {
        let providers = list_providers();
        assert!(!providers.is_empty());
        for retired_id in ["gemini-cli", "cursor"] {
            assert!(
                providers
                    .iter()
                    .all(|descriptor| descriptor.id != retired_id),
                "retired {retired_id} must be excluded from desktop provider list"
            );
        }
        assert!(
            providers
                .iter()
                .any(|descriptor| descriptor.id == "opencode-cli"),
            "opencode-cli must be present in desktop provider list"
        );
        let grok = providers
            .iter()
            .find(|descriptor| descriptor.id == "grok-cli")
            .expect("grok-cli must be present in desktop provider list");
        assert_eq!(grok.display_name, "Grok Build");
    }

    #[test]
    fn gemini_empty_is_listed() {
        let listing = listing_from_result("gemini-cli", Ok(Vec::new()));
        assert!(listing.accounts.is_empty());
        assert_eq!(listing.outcome, AccountListOutcome::Listed);
    }

    #[test]
    fn gemini_with_accounts_is_listed() {
        let listing = listing_from_result("gemini-cli", Ok(vec![sample_account("gemini-cli")]));
        assert_eq!(listing.accounts.len(), 1);
        assert_eq!(listing.outcome, AccountListOutcome::Listed);
    }

    #[test]
    fn not_implemented_is_its_own_outcome() {
        let listing = listing_from_result(
            "cursor",
            Err(Error::NotImplemented("cursor::list_accounts")),
        );
        assert!(listing.accounts.is_empty());
        assert_eq!(listing.outcome, AccountListOutcome::NotImplemented);
    }

    #[test]
    fn config_read_carries_kind_path_and_message_without_inventing_a_secret() {
        let error = Error::ConfigRead {
            provider: "codex-cli".to_string(),
            reason: "/tmp/cam-test/auth.json is not valid JSON".to_string(),
        };
        let listing = listing_from_result("codex-cli", Err(error));
        assert!(listing.accounts.is_empty());
        let AccountListOutcome::Failed { error } = listing.outcome else {
            panic!("expected Failed, got {:?}", listing.outcome);
        };
        assert_eq!(error.kind, AccountListErrorKind::ConfigRead);
        assert_eq!(error.path.as_deref(), Some("/tmp/cam-test/auth.json"));
        assert_eq!(
            error.message,
            "configuration for `codex-cli` could not be read: /tmp/cam-test/auth.json is not valid JSON"
        );
        assert!(
            !error.message.contains("FAKE-"),
            "surfaced error leaked fixture secret material: {}",
            error.message
        );
    }

    #[test]
    fn config_read_without_a_path_leaves_path_unset() {
        let error = Error::ConfigRead {
            provider: "grok-cli".to_string(),
            reason: "auth.json is not valid JSON".to_string(),
        };
        let listing = listing_from_result("grok-cli", Err(error));
        let AccountListOutcome::Failed { error } = listing.outcome else {
            panic!("expected Failed, got {:?}", listing.outcome);
        };
        assert_eq!(error.kind, AccountListErrorKind::ConfigRead);
        assert_eq!(error.path, None);
    }

    #[test]
    fn credential_store_unavailable_has_its_own_kind() {
        let listing = listing_from_result(
            "codex-cli",
            Err(Error::CredentialStoreUnavailable("locked".to_string())),
        );
        let AccountListOutcome::Failed { error } = listing.outcome else {
            panic!("expected Failed, got {:?}", listing.outcome);
        };
        assert_eq!(error.kind, AccountListErrorKind::CredentialStoreUnavailable);
        assert_eq!(error.path, None);
        assert!(error.message.contains("credential store is unavailable"));
    }

    #[test]
    fn other_errors_map_to_other() {
        let listing = listing_from_result(
            "codex-cli",
            Err(Error::UnknownAccount("missing".to_string())),
        );
        let AccountListOutcome::Failed { error } = listing.outcome else {
            panic!("expected Failed, got {:?}", listing.outcome);
        };
        assert_eq!(error.kind, AccountListErrorKind::Other);
    }

    #[test]
    fn listed_with_error_keeps_accounts_and_the_live_error() {
        let listing = listing_from_detailed(
            "codex-cli",
            Ok((
                vec![sample_account("codex-cli")],
                Some(Error::ConfigRead {
                    provider: "codex-cli".to_string(),
                    reason: "/tmp/cam-test/auth.json is not valid JSON".to_string(),
                }),
            )),
        );
        assert_eq!(listing.accounts.len(), 1);
        let AccountListOutcome::ListedWithError { error } = listing.outcome else {
            panic!("expected ListedWithError, got {:?}", listing.outcome);
        };
        assert_eq!(error.kind, AccountListErrorKind::ConfigRead);
        assert_eq!(error.path.as_deref(), Some("/tmp/cam-test/auth.json"));
        assert!(
            !error.message.contains("FAKE-"),
            "surfaced error leaked fixture secret material: {}",
            error.message
        );
    }

    #[test]
    fn listed_with_no_live_error_stays_listed() {
        let listing = listing_from_detailed("codex-cli", Ok((Vec::new(), None)));
        assert!(listing.accounts.is_empty());
        assert_eq!(listing.outcome, AccountListOutcome::Listed);
    }

    #[test]
    fn one_failed_listing_does_not_prevent_collecting_another() {
        // Classification is per result: a Failed and a Listed can sit in the
        // same vec. The registry walk is not called here — it would read the
        // real home directory.
        let listings = [
            listing_from_result(
                "codex-cli",
                Err(Error::ConfigRead {
                    provider: "codex-cli".to_string(),
                    reason: "/tmp/cam-test/auth.json is not valid JSON".to_string(),
                }),
            ),
            listing_from_result("claude-code", Ok(vec![sample_account("claude-code")])),
        ];
        assert!(matches!(
            listings[0].outcome,
            AccountListOutcome::Failed { .. }
        ));
        assert_eq!(listings[1].accounts.len(), 1);
        assert_eq!(listings[1].outcome, AccountListOutcome::Listed);
    }

    #[test]
    fn available_quota_preserves_sourced_snapshots() {
        let listing = quota_listing_from_results(
            "example",
            Ok(vec![sample_quota()]),
            Ok(Some("Example plan".to_string())),
        );
        assert_eq!(listing.outcome, QuotaListOutcome::Available);
        assert_eq!(listing.plan_label.as_deref(), Some("Example plan"));
        assert_eq!(listing.snapshots, vec![sample_quota()]);
    }

    #[test]
    fn empty_quota_is_explicit_no_signal() {
        let listing =
            quota_listing_from_results("claude-code", Ok(Vec::new()), Ok(Some("pro".to_string())));
        assert_eq!(listing.outcome, QuotaListOutcome::NoSignal);
        assert_eq!(listing.plan_label.as_deref(), Some("pro"));
        assert!(listing.snapshots.is_empty());
    }

    #[test]
    fn quota_error_is_retained_and_clears_visible_data() {
        let listing = quota_listing_from_results(
            "codex-cli",
            Err(Error::ConfigRead {
                provider: "codex-cli".to_string(),
                reason: "/tmp/cam-test/quota.json is not valid JSON".to_string(),
            }),
            Ok(None),
        );
        assert!(listing.snapshots.is_empty());
        assert_eq!(listing.plan_label, None);
        let QuotaListOutcome::Failed { error } = listing.outcome else {
            panic!("expected failed quota outcome");
        };
        assert_eq!(error.kind, QuotaListErrorKind::ConfigRead);
        assert_eq!(error.path.as_deref(), Some("/tmp/cam-test/quota.json"));
    }

    #[test]
    fn plan_error_is_a_failed_quota_outcome() {
        let listing = quota_listing_from_results(
            "claude-code",
            Ok(Vec::new()),
            Err(Error::ConfigRead {
                provider: "claude-code".to_string(),
                reason: "/tmp/cam-test/.claude.json has malformed plan metadata".to_string(),
            }),
        );
        assert!(listing.snapshots.is_empty());
        assert_eq!(listing.plan_label, None);
        assert!(matches!(
            listing.outcome,
            QuotaListOutcome::Failed {
                error: QuotaListError {
                    kind: QuotaListErrorKind::ConfigRead,
                    ..
                }
            }
        ));
    }

    #[test]
    fn invalid_quota_snapshot_becomes_failed_without_a_number() {
        for utilization in [f32::NAN, f32::INFINITY, -0.01, 1.01] {
            let mut snapshot = sample_quota();
            snapshot.utilization = utilization;
            let listing = quota_listing_from_results("example", Ok(vec![snapshot]), Ok(None));
            assert!(listing.snapshots.is_empty());
            assert!(matches!(
                listing.outcome,
                QuotaListOutcome::Failed {
                    error: QuotaListError {
                        kind: QuotaListErrorKind::InvalidSnapshot,
                        ..
                    }
                }
            ));
        }
    }

    #[test]
    fn invalid_quota_timestamps_become_failed() {
        for (captured_at, resets_at) in [
            ("", None),
            ("not-a-timestamp", None),
            ("2030-01-01T00:00:00Z", Some("tomorrow")),
        ] {
            let mut snapshot = sample_quota();
            snapshot.captured_at = captured_at.to_string();
            snapshot.resets_at = resets_at.map(str::to_string);
            let listing = quota_listing_from_results("example", Ok(vec![snapshot]), Ok(None));
            assert!(listing.snapshots.is_empty());
            assert!(matches!(
                listing.outcome,
                QuotaListOutcome::Failed {
                    error: QuotaListError {
                        kind: QuotaListErrorKind::InvalidSnapshot,
                        ..
                    }
                }
            ));
        }
    }

    #[test]
    fn missing_route_rule_document_is_an_empty_list() {
        let temp = tempfile::tempdir().expect("route rules TempDir");
        let path = temp.path().join("missing/route-rules.json");

        assert_eq!(load_route_rules(&path).expect("missing document"), vec![]);
        assert!(!path.exists());
    }

    #[test]
    fn route_rules_roundtrip_in_order_with_versioned_schema() {
        let temp = tempfile::tempdir().expect("route rules TempDir");
        let path = temp.path().join("private/nested/route-rules.json");
        let rules = vec![
            sample_route_rule("model-*", "codex-cli", "upstream-first"),
            RouteRule {
                max_utilization: Some(0.5),
                ..sample_route_rule("model-exact", "claude-code", "upstream-second")
            },
        ];

        replace_route_rules_at(&path, rules.clone()).expect("write rules");
        assert_eq!(load_route_rules(&path).expect("read rules"), rules);
        let document: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).expect("route document bytes"))
                .expect("route document JSON");
        assert_eq!(document["schemaVersion"], ROUTE_RULES_SCHEMA_VERSION);
        assert_eq!(document["rules"][0]["targetModel"], "upstream-first");
        assert_eq!(document["rules"][1]["targetModel"], "upstream-second");

        replace_route_rules_at(&path, Vec::new()).expect("empty list is valid");
        assert!(load_route_rules(&path).expect("read empty list").is_empty());
    }

    #[test]
    fn malformed_unknown_or_newer_document_refuses_overwrite_byte_for_byte() {
        let replacement = vec![sample_route_rule(
            "model",
            "codex-cli",
            "replacement-upstream",
        )];
        for (name, original) in [
            ("malformed", br#"{"marker":"FAKE-file-content""#.as_slice()),
            (
                "unknown-field",
                br#"{"schemaVersion":1,"rules":[],"futureField":true}"#.as_slice(),
            ),
            ("newer", br#"{"schemaVersion":2,"rules":[]}"#.as_slice()),
        ] {
            let temp = tempfile::tempdir().expect("route rules TempDir");
            let path = temp.path().join(format!("{name}.json"));
            fs::write(&path, original).expect("stage existing document");

            let error = replace_route_rules_at(&path, replacement.clone())
                .expect_err("unsupported existing document must refuse overwrite");
            assert!(matches!(&error, Error::ConfigRead { .. }));
            assert!(!error.to_string().contains("FAKE-file-content"));
            assert_eq!(fs::read(&path).expect("preserved bytes"), original);
        }
    }

    #[test]
    fn invalid_new_rule_refuses_the_entire_replacement() {
        let temp = tempfile::tempdir().expect("route rules TempDir");
        let path = temp.path().join("route-rules.json");
        replace_route_rules_at(
            &path,
            vec![sample_route_rule("model", "codex-cli", "old-upstream")],
        )
        .expect("stage valid document");
        let before = fs::read(&path).expect("old document bytes");
        let submitted = "FAKE-secret-shaped*invalid-pattern";
        let invalid = vec![
            sample_route_rule("valid", "codex-cli", "valid-upstream"),
            sample_route_rule(submitted, "claude-code", "new-upstream"),
        ];

        let error = replace_route_rules_at(&path, invalid)
            .expect_err("invalid replacement must be rejected atomically");
        assert!(matches!(&error, Error::ConfigWrite { provider, reason }
            if provider == "router" && reason == "rule 2: invalid model pattern"));
        assert!(!error.to_string().contains(submitted));
        assert_eq!(fs::read(&path).expect("preserved old bytes"), before);
    }

    #[test]
    fn unregistered_provider_is_rejected_without_echoing_its_value() {
        let temp = tempfile::tempdir().expect("route rules TempDir");
        let path = temp.path().join("route-rules.json");
        let submitted = "FAKE-provider-not-registered";
        let rules = vec![sample_route_rule("model", submitted, "upstream")];

        let error = replace_route_rules_at(&path, rules)
            .expect_err("unregistered provider must be rejected");
        assert!(matches!(&error, Error::ConfigWrite { provider, reason }
            if provider == "router" && reason == "rule 1: unregistered provider id"));
        assert!(!error.to_string().contains(submitted));
        assert!(!path.exists());
    }

    #[test]
    fn invalid_existing_rules_refuse_replacement() {
        let temp = tempfile::tempdir().expect("route rules TempDir");
        let path = temp.path().join("route-rules.json");
        let original = br#"{
  "schemaVersion": 1,
  "rules": [{
    "matchModel": "model",
    "providerId": "FAKE-future-provider",
    "targetModel": "upstream",
    "maxUtilization": null
  }]
}
"#;
        fs::write(&path, original).expect("stage future-provider document");

        let error = replace_route_rules_at(
            &path,
            vec![sample_route_rule("model", "codex-cli", "replacement")],
        )
        .expect_err("invalid existing rules must refuse replacement");
        assert!(matches!(&error, Error::ConfigRead { provider, reason }
            if provider == "router" && reason.contains("rule 1: unregistered provider id")));
        assert!(!error.to_string().contains("FAKE-future-provider"));
        assert_eq!(fs::read(&path).expect("preserved existing bytes"), original);
    }

    #[test]
    fn unknown_provider_id_yields_no_listings() {
        assert!(collect_account_listings(Some("not-a-provider")).is_empty());
    }

    #[test]
    fn add_account_unknown_provider_is_unknown_provider() {
        let error = tauri::async_runtime::block_on(add_account(
            "not-a-provider".into(),
            "acct-work".into(),
            None,
        ))
        .expect_err("unknown provider");
        assert!(matches!(
            error,
            Error::UnknownProvider(ref id) if id == "not-a-provider"
        ));
    }

    #[test]
    fn activate_account_unknown_provider_is_unknown_provider() {
        let error = tauri::async_runtime::block_on(activate_account(
            "not-a-provider".into(),
            "acct-work".into(),
            None,
        ))
        .expect_err("unknown provider");
        assert!(matches!(
            error,
            Error::UnknownProvider(ref id) if id == "not-a-provider"
        ));
    }

    #[test]
    fn delete_account_unknown_provider_is_unknown_provider() {
        let error = tauri::async_runtime::block_on(delete_account(
            "not-a-provider".into(),
            "acct-work".into(),
            None,
        ))
        .expect_err("unknown provider");
        assert!(matches!(
            error,
            Error::UnknownProvider(ref id) if id == "not-a-provider"
        ));
    }

    #[test]
    fn mutating_commands_on_an_unimplemented_adapter_are_not_implemented() {
        let temp = tempfile::tempdir().expect("isolated unimplemented adapter");
        let home = temp.path().join("home");
        let metadata_path = crate::paths::stored_accounts_path(&temp.path().join("data"));
        // GitHub Copilot now has a managed account lifecycle, so a local adapter
        // that implements only the required methods stands in for "inert".
        struct InertAdapter;
        impl ProviderAdapter for InertAdapter {
            fn id(&self) -> &'static str {
                "inert-fixture"
            }
            fn descriptor(&self) -> crate::model::ProviderDescriptor {
                crate::model::ProviderDescriptor {
                    id: self.id().to_string(),
                    display_name: "Inert fixture".to_string(),
                    vendor: "Fixture".to_string(),
                    auth_kinds: Vec::new(),
                    maturity: crate::model::Maturity::Planned,
                    install_state: crate::model::InstallState::NotInstalled,
                    capabilities: Vec::new(),
                }
            }
            fn config_paths(&self) -> Vec<PathBuf> {
                Vec::new()
            }
            fn detect(&self) -> crate::model::InstallState {
                crate::model::InstallState::NotInstalled
            }
            fn list_accounts(&self) -> Result<Vec<Account>> {
                Ok(Vec::new())
            }
            fn activate_account(&self, _account_id: &str) -> Result<()> {
                Err(Error::NotImplemented("inert-fixture::activate_account"))
            }
        }
        let adapter = InertAdapter;
        let authority = AccountAuthority::InProcess(
            crate::account_authority::StoredAccountRegistry::new(metadata_path.clone()),
        );
        let add = add_account_with_authority(&adapter, &authority, "acct-work", None)
            .expect_err("unimplemented add");
        let activate = activate_account_with_authority(&adapter, &authority, "acct-work", None)
            .expect_err("unimplemented activate");
        let delete =
            delete_account_with_authority(adapter.id(), "acct-work", None, &adapter, &authority)
                .expect_err("unimplemented delete");
        assert!(matches!(add, Error::NotImplemented(_)), "got {add:?}");
        assert!(
            matches!(activate, Error::NotImplemented(_)),
            "got {activate:?}"
        );
        assert!(matches!(delete, Error::NotImplemented(_)), "got {delete:?}");
        assert!(
            !home.exists(),
            "inert operations must not create a vendor home"
        );
        assert!(
            !metadata_path.exists(),
            "inert operations must not create metadata"
        );
    }

    #[test]
    fn relay_settings_roundtrip_and_refuse_corrupt_or_oversized_budget() {
        use crate::model::{ReasoningBudgetConfig, ReasoningEffort};

        let temp = tempfile::tempdir().expect("relay settings TempDir");
        let path = temp.path().join("private/relay-settings.json");
        assert_eq!(
            load_relay_settings(&path).expect("missing file defaults empty"),
            RelaySettings::default()
        );

        let settings = RelaySettings {
            default_reasoning_budget: Some(ReasoningBudgetConfig::Effort {
                effort: ReasoningEffort::High,
            }),
            allow_managed_api_key_targets: true,
        };
        save_relay_settings_at(&path, settings.clone()).expect("save effort");
        assert_eq!(load_relay_settings(&path).expect("read effort"), settings);

        // Default `allow_managed_api_key_targets: false` omits the field cleanly and round-trips.
        let env_only = RelaySettings::default();
        save_relay_settings_at(&path, env_only.clone()).expect("save default");
        let serialized = fs::read_to_string(&path).expect("read raw settings");
        assert!(!serialized.contains("allowManagedApiKeyTargets"));
        assert_eq!(load_relay_settings(&path).expect("read default"), env_only);

        let invalid = RelaySettings {
            default_reasoning_budget: Some(ReasoningBudgetConfig::BudgetTokens {
                budget_tokens: 9_999_999,
            }),
            ..RelaySettings::default()
        };
        assert!(save_relay_settings_at(&path, invalid).is_err());

        fs::write(&path, b"{not valid json").expect("corrupt");
        assert!(save_relay_settings_at(&path, RelaySettings::default()).is_err());
    }

    #[test]
    fn resolve_desktop_routed_targets_honors_opt_in_and_isolates_default_mode() {
        use crate::model::AuthKind;
        use crate::storage::{CredentialStore, Secret, SecretRef};
        use std::collections::HashMap;
        use std::sync::Mutex;

        struct MapStore(Mutex<HashMap<SecretRef, Vec<u8>>>);
        impl CredentialStore for MapStore {
            fn id(&self) -> &'static str {
                "desktop-test-store"
            }
            fn is_available(&self) -> bool {
                true
            }
            fn put(&self, key: &SecretRef, secret: &Secret) -> Result<()> {
                self.0
                    .lock()
                    .unwrap()
                    .insert(key.clone(), secret.expose().to_vec());
                Ok(())
            }
            fn get(&self, key: &SecretRef) -> Result<Option<Secret>> {
                Ok(self.0.lock().unwrap().get(key).cloned().map(Secret::new))
            }
            fn delete(&self, key: &SecretRef) -> Result<()> {
                self.0.lock().unwrap().remove(key);
                Ok(())
            }
        }

        let rules = vec![
            RouteRule {
                match_model: "gemini-*".to_owned(),
                provider_id: "gemini-cli".to_owned(),
                target_model: "gemini-2.5-pro".to_owned(),
                max_utilization: None,
                reasoning_budget: None,
            },
            RouteRule {
                match_model: "claude-*".to_owned(),
                provider_id: "claude-code".to_owned(),
                target_model: "claude-sonnet-4-6".to_owned(),
                max_utilization: None,
                reasoning_budget: None,
            },
        ];

        // 1. Default (`allow_managed_api_key_targets = false`) NEVER calls authority or store loaders.
        let default_targets = resolve_desktop_routed_targets(
            &rules,
            &RelaySettings::default(),
            || panic!("authority loader must not be invoked when opt-in is disabled"),
            || panic!("credential store loader must not be invoked when opt-in is disabled"),
            || panic!("policy loader must not be invoked when opt-in is disabled"),
            &relay::ManagedRelayEndpointPolicy::new(),
        )
        .expect("default env-only resolution succeeds");
        assert!(default_targets.is_empty());

        // 2. Opt-in (`allow_managed_api_key_targets = true`) resolves selected Complete API-key
        // accounts for both gemini-cli and claude-code from the local in-process authority.
        let temp = tempfile::tempdir().expect("tempdir");
        let metadata_path = crate::paths::stored_accounts_path(temp.path());
        let registry = crate::account_authority::StoredAccountRegistry::new(metadata_path.clone());
        let seed_store = MapStore(Mutex::new(HashMap::new()));
        registry
            .add_with_secret(
                "gemini-cli",
                "gem-desk",
                "Gemini Desktop",
                AuthKind::ApiKey,
                &Secret::new(b"FAKE-DESK-GEM-KEY".to_vec()),
                &seed_store,
            )
            .expect("add gemini");
        let gem_sel = registry
            .select_complete_revision("gemini-cli", "gem-desk", None)
            .expect("select gemini");
        registry
            .add_with_secret(
                "claude-code",
                "claude-desk",
                "Claude Desktop",
                AuthKind::ApiKey,
                &Secret::new(b"FAKE-DESK-CLAUDE-KEY".to_vec()),
                &seed_store,
            )
            .expect("add claude");
        let claude_sel = registry
            .select_complete_revision("claude-code", "claude-desk", None)
            .expect("select claude");

        let opt_in = RelaySettings {
            allow_managed_api_key_targets: true,
            ..RelaySettings::default()
        };
        let resolved = resolve_desktop_routed_targets(
            &rules,
            &opt_in,
            || {
                Ok(AccountAuthority::InProcess(
                    crate::account_authority::StoredAccountRegistry::new(metadata_path.clone()),
                ))
            },
            || {
                Ok(Box::new(MapStore(Mutex::new(
                    seed_store.0.lock().unwrap().clone(),
                ))))
            },
            || SelectionPolicyStore::load(temp.path()),
            &relay::ManagedRelayEndpointPolicy::new(),
        )
        .expect("opt-in managed target resolution must succeed");
        assert_eq!(resolved.len(), 2);
        let gem = resolved
            .iter()
            .find(|t| t.provider_id() == "gemini-cli")
            .expect("gemini target");
        assert_eq!(gem.account_id(), "gem-desk");
        assert_eq!(
            gem.account_incarnation(),
            Some(gem_sel.account_incarnation.as_str())
        );
        let claude = resolved
            .iter()
            .find(|t| t.provider_id() == "claude-code")
            .expect("claude target");
        assert_eq!(claude.account_id(), "claude-desk");
        assert_eq!(
            claude.account_incarnation(),
            Some(claude_sel.account_incarnation.as_str())
        );

        // 3. Authority failure fails closed without invoking CredentialStore.
        let auth_err = resolve_desktop_routed_targets(
            &rules,
            &opt_in,
            || {
                Err(Error::AccountAuthorityUnavailable {
                    state: "unavailable",
                    reason: "remote authority does not expose local CredentialStore".to_owned(),
                })
            },
            || panic!("store must not be opened when authority lookup fails"),
            || panic!("policies must not be loaded when authority lookup fails"),
            &relay::ManagedRelayEndpointPolicy::new(),
        )
        .err()
        .expect("remote/unavailable authority must fail closed");
        assert!(matches!(
            auth_err,
            Error::AccountAuthorityUnavailable { .. }
        ));

        // 4. Opt-in with zero CredentialStore accounts (empty registry or VendorHome-only
        // accounts) NEVER invokes `load_store` (zero macOS Keychain prompts).
        let vendor_only_dir = tempfile::tempdir().expect("vendor-only tempdir");
        let vendor_only_meta = crate::paths::stored_accounts_path(vendor_only_dir.path());
        let vendor_registry =
            crate::account_authority::StoredAccountRegistry::new(vendor_only_meta.clone());
        vendor_registry
            .begin_add(
                "claude-code",
                "claude-vendor-api",
                "Claude Vendor API",
                AuthKind::ApiKey,
                crate::model::StoredAccountMaterial::VendorHome,
            )
            .expect("begin vendor-home claude api key");
        vendor_registry
            .complete_add("claude-code", "claude-vendor-api")
            .expect("complete vendor-home claude api key");
        let vendor_err = resolve_desktop_routed_targets(
            &rules,
            &opt_in,
            || {
                Ok(AccountAuthority::InProcess(
                    crate::account_authority::StoredAccountRegistry::new(vendor_only_meta.clone()),
                ))
            },
            || panic!("store must NEVER be opened when zero CredentialStore accounts exist"),
            || SelectionPolicyStore::load(vendor_only_dir.path()),
            &relay::ManagedRelayEndpointPolicy::new(),
        )
        .err()
        .expect("vendor-home-only registry must fail closed without touching CredentialStore");
        assert!(
            vendor_err
                .to_string()
                .contains("no complete managed account")
                || vendor_err.to_string().contains("vendor home"),
            "unexpected error: {vendor_err}"
        );
    }

    #[test]
    fn delete_account_clears_only_the_matching_pin() {
        use coding_agent_manager_core::account_selection::AccountSelectionMode;

        let temp = tempfile::tempdir().expect("isolated pin clear");
        let home = temp.path().join("home");
        let data = temp.path().join("data");
        let metadata_path = crate::paths::stored_accounts_path(&data);
        let registry = crate::account_authority::StoredAccountRegistry::new(metadata_path.clone());
        for id in ["work", "play"] {
            registry
                .begin_add(
                    "codex-cli",
                    id,
                    id,
                    AuthKind::OAuth,
                    crate::model::StoredAccountMaterial::VendorHome,
                )
                .expect("begin codex");
            let dir = data.join("accounts/codex-cli").join(id);
            fs::create_dir_all(&dir).expect("mkdir managed");
            fs::write(
                dir.join("auth.json"),
                br#"{"tokens":{"access_token":"tok"}}"#,
            )
            .expect("write auth");
            registry.complete_add("codex-cli", id).expect("complete");
        }
        let incarnation = |id: &str| {
            registry
                .account("codex-cli", id)
                .expect("account")
                .account_incarnation
        };
        let adapter = providers::codex_cli::CodexCliAdapter::with_home(&home).with_data_dir(&data);
        let authority = AccountAuthority::InProcess(
            crate::account_authority::StoredAccountRegistry::new(metadata_path),
        );

        let mut policies = SelectionPolicyStore::load(&data).expect("policies");
        policies.set_pinned("codex-cli", "work").expect("pin work");
        // Deleting a different account keeps the pin.
        delete_account_with_authority(
            "codex-cli",
            "play",
            Some(&incarnation("play")),
            &adapter,
            &authority,
        )
        .expect("delete play");
        let kept = SelectionPolicyStore::load(&data).expect("reload");
        assert_eq!(
            kept.policy_for("codex-cli").mode,
            AccountSelectionMode::Pinned
        );
        // Deleting the pinned account reverts the provider to auto.
        delete_account_with_authority(
            "codex-cli",
            "work",
            Some(&incarnation("work")),
            &adapter,
            &authority,
        )
        .expect("delete work");
        let cleared = SelectionPolicyStore::load(&data).expect("reload");
        let policy = cleared.policy_for("codex-cli");
        assert_eq!(policy.mode, AccountSelectionMode::Auto);
        assert_eq!(policy.pinned_account_id, None);
    }

    #[test]
    fn delete_account_clears_the_removed_accounts_limits_usage_and_settled_receipts() {
        use coding_agent_manager_core::account_limits::{AccountLimits, AccountLimitsStore};
        use coding_agent_manager_core::account_usage::{
            AccountUsageLedger, Measurement, UsageRecorder, UsageUnit, WindowRef,
        };

        let temp = tempfile::tempdir().expect("isolated usage clear");
        let home = temp.path().join("home");
        let data = temp.path().join("data");
        let metadata_path = crate::paths::stored_accounts_path(&data);
        let registry = crate::account_authority::StoredAccountRegistry::new(metadata_path.clone());
        for id in ["work", "play"] {
            registry
                .begin_add(
                    "codex-cli",
                    id,
                    id,
                    AuthKind::OAuth,
                    crate::model::StoredAccountMaterial::VendorHome,
                )
                .expect("begin codex");
            let dir = data.join("accounts/codex-cli").join(id);
            fs::create_dir_all(&dir).expect("mkdir managed");
            fs::write(
                dir.join("auth.json"),
                br#"{"tokens":{"access_token":"tok"}}"#,
            )
            .expect("write auth");
            registry.complete_add("codex-cli", id).expect("complete");
        }
        let incarnation = |id: &str| {
            registry
                .account("codex-cli", id)
                .expect("account")
                .account_incarnation
        };
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let recorder = UsageRecorder::new(&data);
        let mut limits = AccountLimitsStore::load(&data).expect("limits");
        for id in ["work", "play"] {
            let inc = incarnation(id);
            let window = WindowRef {
                provider_id: "codex-cli",
                account_id: id,
                account_incarnation: &inc,
                window_label: "rolling-5h",
                resets_at_unix: Some(now + 3_600),
            };
            assert_eq!(
                recorder
                    .settle(
                        std::slice::from_ref(&window),
                        UsageUnit::Tokens,
                        &format!("res-{id}"),
                        5.0,
                        1,
                        Measurement::Observed,
                        now,
                    )
                    .expect("settle")
                    .charged(),
                1
            );
            limits
                .set(
                    "codex-cli",
                    id,
                    &inc,
                    AccountLimits {
                        hard_threshold: Some(0.9),
                        ..AccountLimits::default()
                    },
                )
                .expect("set limits");
        }
        let usage_path = crate::paths::account_usage_path(&data);
        assert!(
            !crate::paths::usage_ledger_path(&data).exists(),
            "no observed-quota ledger exists before the deletion"
        );
        let before = AccountUsageLedger::load(
            &usage_path,
            time::OffsetDateTime::from_unix_timestamp(now).expect("now"),
        )
        .expect("usage before");
        assert_eq!(before.settled_receipt_count(), 2);

        let adapter = providers::codex_cli::CodexCliAdapter::with_home(&home).with_data_dir(&data);
        let authority = AccountAuthority::InProcess(
            crate::account_authority::StoredAccountRegistry::new(metadata_path),
        );
        let work_incarnation = incarnation("work");
        delete_account_with_authority(
            "codex-cli",
            "work",
            Some(&work_incarnation),
            &adapter,
            &authority,
        )
        .expect("delete work");

        let after = AccountUsageLedger::load(
            &usage_path,
            time::OffsetDateTime::from_unix_timestamp(now).expect("now"),
        )
        .expect("usage after");
        assert_eq!(
            after.settled_receipt_count(),
            1,
            "only the surviving account's receipt keeps counting"
        );
        assert_eq!(after.consumption_count(), 1);
        let observed = coding_agent_manager_core::usage_ledger::UsageLedger::load(
            &crate::paths::usage_ledger_path(&data),
            time::OffsetDateTime::now_utc(),
        )
        .expect("observed ledger after deletion");
        assert!(
            observed
                .invalidated_at("codex-cli", "work", &work_incarnation)
                .is_some(),
            "the invalidation watermark is durable even without a prior ledger file"
        );
        let reloaded = AccountLimitsStore::load(&data).expect("limits reload");
        assert!(reloaded
            .limits_for("codex-cli", "work", &work_incarnation)
            .is_empty());
        assert_eq!(
            reloaded
                .limits_for("codex-cli", "play", &incarnation("play"))
                .hard_threshold,
            Some(0.9)
        );
    }

    #[test]
    fn delete_of_a_leased_account_fails_busy_and_leaves_limits_usage_and_receipts_intact() {
        use coding_agent_manager_core::account_limits::{AccountLimits, AccountLimitsStore};
        use coding_agent_manager_core::account_usage::{
            AccountUsageLedger, Measurement, UsageRecorder, UsageUnit, WindowRef,
        };

        let temp = tempfile::tempdir().expect("isolated leased delete");
        let home = temp.path().join("home");
        let data = temp.path().join("data");
        let metadata_path = crate::paths::stored_accounts_path(&data);
        let registry = crate::account_authority::StoredAccountRegistry::new(metadata_path.clone());
        registry
            .begin_add(
                "codex-cli",
                "work",
                "Work",
                AuthKind::OAuth,
                crate::model::StoredAccountMaterial::VendorHome,
            )
            .expect("begin codex");
        let dir = data.join("accounts/codex-cli/work");
        fs::create_dir_all(&dir).expect("mkdir managed");
        fs::write(
            dir.join("auth.json"),
            br#"{"tokens":{"access_token":"tok"}}"#,
        )
        .expect("write auth");
        registry
            .complete_add("codex-cli", "work")
            .expect("complete");
        registry
            .select_complete("codex-cli", "work")
            .expect("select");
        let binding = registry
            .selected_binding("codex-cli")
            .expect("binding")
            .expect("selected");
        let inc = binding.account_incarnation.clone();
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let window = WindowRef {
            provider_id: "codex-cli",
            account_id: "work",
            account_incarnation: &inc,
            window_label: "rolling-5h",
            resets_at_unix: Some(now + 3_600),
        };
        UsageRecorder::new(&data)
            .settle(
                std::slice::from_ref(&window),
                UsageUnit::Tokens,
                "res-work",
                5.0,
                1,
                Measurement::Observed,
                now,
            )
            .expect("settle");
        AccountLimitsStore::load(&data)
            .expect("limits")
            .set(
                "codex-cli",
                "work",
                &inc,
                AccountLimits {
                    hard_threshold: Some(0.9),
                    ..AccountLimits::default()
                },
            )
            .expect("set limits");
        let _lease = registry
            .acquire_selected_use(&binding)
            .expect("acquire lease");

        let adapter = providers::codex_cli::CodexCliAdapter::with_home(&home).with_data_dir(&data);
        let authority = AccountAuthority::InProcess(
            crate::account_authority::StoredAccountRegistry::new(metadata_path),
        );
        let busy =
            delete_account_with_authority("codex-cli", "work", Some(&inc), &adapter, &authority)
                .expect_err("leased account must not be deleted");
        assert!(
            matches!(busy, Error::AccountAuthorityBusy { .. }),
            "expected AccountAuthorityBusy, got {busy:?}"
        );

        let usage = AccountUsageLedger::load(
            &crate::paths::account_usage_path(&data),
            time::OffsetDateTime::from_unix_timestamp(now).expect("now"),
        )
        .expect("usage after busy delete");
        assert_eq!(usage.settled_receipt_count(), 1);
        assert_eq!(usage.consumption_count(), 1);
        assert_eq!(
            AccountLimitsStore::load(&data)
                .expect("limits reload")
                .limits_for("codex-cli", "work", &inc)
                .hard_threshold,
            Some(0.9)
        );
        assert!(
            !crate::paths::usage_ledger_path(&data).exists(),
            "no invalidation watermark is written for a refused deletion"
        );
        assert!(registry.account("codex-cli", "work").is_ok());
    }

    #[test]
    fn delete_account_blocks_while_leased_and_removes_hybrid_codex_disk_and_metadata() {
        let temp = tempfile::tempdir().expect("isolated codex delete");
        let home = temp.path().join("home");
        let data = temp.path().join("data");
        let metadata_path = crate::paths::stored_accounts_path(&data);
        let registry = crate::account_authority::StoredAccountRegistry::new(metadata_path.clone());
        registry
            .begin_add(
                "codex-cli",
                "work",
                "Work",
                AuthKind::OAuth,
                crate::model::StoredAccountMaterial::VendorHome,
            )
            .expect("begin codex");
        let managed_dir = data.join("accounts/codex-cli/work");
        fs::create_dir_all(&managed_dir).expect("mkdir managed");
        fs::write(
            managed_dir.join("auth.json"),
            br#"{"tokens":{"access_token":"tok"}}"#,
        )
        .expect("write auth");
        registry
            .complete_add("codex-cli", "work")
            .expect("complete");
        registry
            .select_complete("codex-cli", "work")
            .expect("select");
        let binding = registry
            .selected_binding("codex-cli")
            .expect("binding")
            .expect("selected");
        let lease = registry
            .acquire_selected_use(&binding)
            .expect("acquire lease");

        let adapter = providers::codex_cli::CodexCliAdapter::with_home(&home).with_data_dir(&data);
        let authority = AccountAuthority::InProcess(
            crate::account_authority::StoredAccountRegistry::new(metadata_path),
        );

        let busy = delete_account_with_authority(
            "codex-cli",
            "work",
            Some(&binding.account_incarnation),
            &adapter,
            &authority,
        )
        .expect_err("active lease must block delete");
        assert!(
            matches!(busy, Error::AccountAuthorityBusy { .. }),
            "expected AccountAuthorityBusy, got {busy:?}"
        );
        // Case-insensitive alias must never bypass the lease check on macOS/Windows FS.
        let alias_err = delete_account_with_authority(
            "codex-cli",
            "WORK",
            Some("legacy:deadbeef"),
            &adapter,
            &authority,
        )
        .expect_err("case alias must be refused while registered");
        assert!(
            matches!(alias_err, Error::ConfigWrite { .. }),
            "expected ConfigWrite for case alias, got {alias_err:?}"
        );
        // Missing expected incarnation for a registered account must reject as stale.
        let missing_inc =
            delete_account_with_authority("codex-cli", "work", None, &adapter, &authority)
                .expect_err("registered account requires matching incarnation");
        assert!(
            matches!(missing_inc, Error::StaleAccount { .. }),
            "expected StaleAccount, got {missing_inc:?}"
        );
        // Stale incarnation must reject without touching disk even after lease release.
        assert!(managed_dir.is_dir(), "managed dir must remain while leased");
        assert!(
            registry.account("codex-cli", "work").is_ok(),
            "registry entry must remain while leased"
        );

        drop(lease);

        let stale_err = delete_account_with_authority(
            "codex-cli",
            "work",
            Some("stale-incarnation"),
            &adapter,
            &authority,
        )
        .expect_err("stale incarnation must reject without deleting replacement");
        assert!(
            matches!(stale_err, Error::StaleAccount { .. }),
            "expected StaleAccount, got {stale_err:?}"
        );
        assert!(
            managed_dir.is_dir(),
            "managed dir must remain on stale delete"
        );

        delete_account_with_authority(
            "codex-cli",
            "work",
            Some(&binding.account_incarnation),
            &adapter,
            &authority,
        )
        .expect("delete after lease release");
        assert!(
            !managed_dir.exists(),
            "hybrid codex delete must remove managed dir"
        );
        assert!(
            matches!(
                registry.account("codex-cli", "work"),
                Err(Error::UnknownAccount(_))
            ),
            "registry entry must be removed after delete"
        );

        // Recreating a legacy unregistered directory must NOT be deleted by a stale incarnation.
        fs::create_dir_all(&managed_dir).expect("recreate legacy dir");
        fs::write(
            managed_dir.join("auth.json"),
            br#"{"tokens":{"access_token":"tok-replacement"}}"#,
        )
        .expect("write replacement auth");
        let stale_missing = delete_account_with_authority(
            "codex-cli",
            "work",
            Some(&binding.account_incarnation),
            &adapter,
            &authority,
        )
        .expect_err("stale incarnation must never fall back to legacy disk deletion");
        assert!(matches!(stale_missing, Error::StaleAccount { .. }));
        assert!(
            managed_dir.is_dir(),
            "legacy replacement dir must remain intact"
        );

        // Legacy-to-legacy replacement fencing: a confirmation token captured from
        // the first unregistered legacy slot must NOT delete a recreated replacement.
        let listed_v1 = adapter.list_accounts().expect("list legacy v1");
        let legacy_v1_token = listed_v1
            .iter()
            .find(|acct| acct.id == "work")
            .and_then(|acct| acct.account_incarnation.clone())
            .expect("legacy slot must emit legacy identity token");
        assert!(legacy_v1_token.starts_with("legacy:"));

        fs::remove_dir_all(&managed_dir).expect("remove legacy v1");
        fs::create_dir_all(&managed_dir).expect("recreate legacy v2");
        fs::write(
            managed_dir.join("auth.json"),
            br#"{"tokens":{"access_token":"tok-replacement-v2"}}"#,
        )
        .expect("write legacy v2 auth");

        let stale_legacy = delete_account_with_authority(
            "codex-cli",
            "work",
            Some(&legacy_v1_token),
            &adapter,
            &authority,
        )
        .expect_err("stale legacy token must reject replacement legacy slot");
        assert!(matches!(stale_legacy, Error::StaleAccount { .. }));
        assert!(
            managed_dir.is_dir(),
            "replacement legacy directory must remain intact"
        );

        let listed_v2 = adapter.list_accounts().expect("list legacy v2");
        let legacy_v2_token = listed_v2
            .iter()
            .find(|acct| acct.id == "work")
            .and_then(|acct| acct.account_incarnation.clone())
            .expect("legacy v2 token");
        assert_ne!(legacy_v1_token, legacy_v2_token);
        delete_account_with_authority(
            "codex-cli",
            "work",
            Some(&legacy_v2_token),
            &adapter,
            &authority,
        )
        .expect("fresh legacy token deletes legacy v2 cleanly");
        assert!(!managed_dir.exists());
    }

    #[cfg(unix)]
    #[test]
    fn directories_refer_to_same_inode_propagates_errors_in_both_orders() {
        let dir = tempfile::tempdir().expect("tempdir");
        let missing = dir.path().join("missing");
        let symlink_loop = dir.path().join("loop");
        std::os::unix::fs::symlink(&symlink_loop, &symlink_loop).expect("symlink loop");
        assert!(
            directories_refer_to_same_inode(&missing, &symlink_loop).is_err(),
            "(missing, symlink_loop) must propagate error"
        );
        assert!(
            directories_refer_to_same_inode(&symlink_loop, &missing).is_err(),
            "(symlink_loop, missing) must propagate error"
        );
    }

    #[test]
    fn ambient_quota_listing_does_not_cache_across_identity_changes() {
        struct AmbientOnceAdapter(std::sync::atomic::AtomicBool);
        impl ProviderAdapter for AmbientOnceAdapter {
            fn id(&self) -> &'static str {
                "ambient-test-provider"
            }
            fn descriptor(&self) -> ProviderDescriptor {
                unimplemented!("unused")
            }
            fn config_paths(&self) -> Vec<PathBuf> {
                Vec::new()
            }
            fn detect(&self) -> crate::model::InstallState {
                crate::model::InstallState::Unknown
            }
            fn list_accounts(&self) -> Result<Vec<Account>> {
                Ok(Vec::new())
            }
            fn activate_account(&self, _account_id: &str) -> Result<()> {
                Err(Error::NotImplemented("activate"))
            }
            fn quota(&self) -> Result<Vec<QuotaSnapshot>> {
                if self.0.swap(false, std::sync::atomic::Ordering::SeqCst) {
                    Ok(vec![sample_quota()])
                } else {
                    Ok(Vec::new())
                }
            }
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let registry =
            crate::account_authority::StoredAccountRegistry::new(dir.path().join("accounts.json"));
        let adapter = AmbientOnceAdapter(std::sync::atomic::AtomicBool::new(true));

        let first = quota_listing_for(&adapter, &registry);
        assert_eq!(first.outcome, QuotaListOutcome::Available);
        assert_eq!(first.snapshots.len(), 1);

        // Next refresh returns empty (e.g., ambient account changed); old ambient snapshot
        // must NOT survive in the global cache and leak into the new listing.
        let second = quota_listing_for(&adapter, &registry);
        assert_eq!(second.outcome, QuotaListOutcome::NoSignal);
        assert!(second.snapshots.is_empty());
    }

    #[test]
    fn activate_account_enrolls_legacy_disk_only_claude_slot_for_launch_selection() {
        let temp = tempfile::tempdir().expect("isolated legacy claude");
        let home = temp.path().join("home");
        let data = temp.path().join("data");
        let slot_dir = data.join("accounts/claude-code/legacy-work");
        fs::create_dir_all(&slot_dir).expect("mkdir slot");
        fs::write(
            slot_dir.join(".credentials.json"),
            br#"{"claudeAiOauth":{"accessToken":"tok-legacy","subscriptionType":"max"}}"#,
        )
        .expect("write creds");
        fs::write(
            slot_dir.join(".claude.json"),
            br#"{"oauthAccount":{"emailAddress":"legacy@example.com","billingType":"max"}}"#,
        )
        .expect("write identity");

        let metadata_path = crate::paths::stored_accounts_path(&data);
        let registry = crate::account_authority::StoredAccountRegistry::new(metadata_path.clone());
        let adapter =
            providers::claude_code::ClaudeCodeAdapter::with_home(&home).with_data_dir(&data);
        let authority = AccountAuthority::InProcess(
            crate::account_authority::StoredAccountRegistry::new(metadata_path),
        );

        // Before selection, legacy disk slot is not yet in stored-accounts.json.
        assert!(matches!(
            registry.account("claude-code", "legacy-work"),
            Err(Error::UnknownAccount(_))
        ));
        let listed = adapter.list_accounts().expect("list legacy");
        let legacy_token = listed
            .iter()
            .find(|account| account.id == "legacy-work")
            .and_then(|account| account.account_incarnation.clone())
            .expect("legacy token");
        assert!(legacy_token.starts_with("legacy:"));

        // Missing or mismatched incarnation must fail closed without enrolling.
        assert!(matches!(
            activate_account_with_authority(&adapter, &authority, "legacy-work", None),
            Err(Error::StaleAccount { .. })
        ));
        assert!(matches!(
            activate_account_with_authority(
                &adapter,
                &authority,
                "legacy-work",
                Some("legacy:0000000000000000000000000000000000000000000000000000000000000000"),
            ),
            Err(Error::StaleAccount { .. })
        ));
        assert!(matches!(
            registry.account("claude-code", "legacy-work"),
            Err(Error::UnknownAccount(_))
        ));

        // Confirmed legacy token enrolls and selects the exact slot.
        activate_account_with_authority(&adapter, &authority, "legacy-work", Some(&legacy_token))
            .expect("explicit launch selection enrolls legacy slot");

        let selected = registry
            .selected("claude-code")
            .expect("selected lookup")
            .expect("legacy slot selected");
        assert_eq!(selected.id, "legacy-work");
        assert_eq!(
            adapter
                .plan_label_for_account(&selected)
                .expect("plan label")
                .as_deref(),
            Some("max")
        );

        // Replacing the enrolled account before selection commit must fail with StaleAccount.
        let enrolled_inc = selected.account_incarnation.clone();
        delete_account_with_authority(
            "claude-code",
            "legacy-work",
            Some(&enrolled_inc),
            &adapter,
            &authority,
        )
        .expect("delete enrolled");
        fs::create_dir_all(&slot_dir).expect("recreate slot");
        fs::write(
            slot_dir.join(".credentials.json"),
            br#"{"claudeAiOauth":{"accessToken":"tok-replacement","subscriptionType":"pro"}}"#,
        )
        .expect("write replacement creds");
        fs::write(
            slot_dir.join(".claude.json"),
            br#"{"oauthAccount":{"emailAddress":"replacement@example.com","billingType":"pro"}}"#,
        )
        .expect("write replacement id");
        // Stale legacy token from predecessor fails closed against replacement slot.
        assert!(matches!(
            activate_account_with_authority(
                &adapter,
                &authority,
                "legacy-work",
                Some(&legacy_token),
            ),
            Err(Error::StaleAccount { .. })
        ));
        // Re-enroll replacement and verify committing selection with predecessor registered
        // incarnation fails closed atomically.
        let replacement_token = adapter
            .list_accounts()
            .expect("list replacement")
            .into_iter()
            .find(|account| account.id == "legacy-work")
            .and_then(|account| account.account_incarnation)
            .expect("replacement legacy token");
        let replacement_inc =
            enroll_legacy_oauth_slot_fenced(&registry, &adapter, "legacy-work", &replacement_token)
                .expect("enroll replacement");
        assert_ne!(replacement_inc, enrolled_inc);
        assert!(matches!(
            select_launch_account(&authority, &adapter, "legacy-work", Some(&enrolled_inc)),
            Err(Error::StaleAccount { .. })
        ));
        assert!(registry
            .selected("claude-code")
            .expect("selected")
            .is_none());
        select_launch_account(&authority, &adapter, "legacy-work", Some(&replacement_inc))
            .expect("exact enrolled incarnation commits selection");
    }

    #[test]
    fn interrupted_hybrid_deletion_tombstone_is_visible_and_recovers_idempotently() {
        let temp = tempfile::tempdir().expect("isolated interrupted delete");
        let home = temp.path().join("home");
        let data = temp.path().join("data");
        let metadata_path = crate::paths::stored_accounts_path(&data);
        let registry = crate::account_authority::StoredAccountRegistry::new(metadata_path.clone());
        let adapter = providers::codex_cli::CodexCliAdapter::with_home(&home).with_data_dir(&data);
        let authority = AccountAuthority::InProcess(
            crate::account_authority::StoredAccountRegistry::new(metadata_path),
        );

        registry
            .begin_add(
                "codex-cli",
                "work",
                "Work",
                AuthKind::OAuth,
                crate::model::StoredAccountMaterial::VendorHome,
            )
            .expect("begin add");
        let slot_dir = data.join("accounts/codex-cli/work");
        fs::create_dir_all(&slot_dir).expect("mkdir slot");
        fs::write(
            slot_dir.join("auth.json"),
            br#"{"tokens":{"access_token":"tok-work","account_id":"acct-work-0001"}}"#,
        )
        .expect("write auth");
        registry
            .complete_add("codex-cli", "work")
            .expect("complete");
        let inc = registry
            .account("codex-cli", "work")
            .expect("registered")
            .account_incarnation;

        // Simulate crash after persisting `Deleting` and removing disk directory, before final commit.
        registry
            .begin_delete("codex-cli", "work")
            .expect("begin delete");
        fs::remove_dir_all(&slot_dir).expect("remove dir");

        // Listing surfaces the metadata-only tombstone with its registered incarnation.
        let listed = adapter.list_accounts().expect("list tombstone");
        let row = listed
            .iter()
            .find(|account| account.id == "work")
            .expect("tombstone must remain visible");
        assert!(row.is_incomplete);
        assert_eq!(row.account_incarnation.as_deref(), Some(inc.as_str()));

        // Retrying deletion with the surfaced incarnation succeeds idempotently and clears metadata.
        delete_account_with_authority("codex-cli", "work", Some(&inc), &adapter, &authority)
            .expect("idempotent tombstone recovery succeeds");
        assert!(matches!(
            registry.account("codex-cli", "work"),
            Err(Error::UnknownAccount(_))
        ));

        // The account ID can now be reused cleanly.
        registry
            .begin_add(
                "codex-cli",
                "work",
                "Work Reborn",
                AuthKind::OAuth,
                crate::model::StoredAccountMaterial::VendorHome,
            )
            .expect("id reuse succeeds after tombstone cleanup");
    }

    #[test]
    fn claude_ambient_quota_listing_binds_plan_owner_atomically_without_post_hoc_listing() {
        let temp = tempfile::tempdir().expect("isolated claude ambient");
        let home = temp.path().join("home");
        let data = temp.path().join("data");
        fs::create_dir_all(home.join(".claude")).expect("mkdir .claude");
        fs::write(
            home.join(".claude/.credentials.json"),
            br#"{"claudeAiOauth":{"accessToken":"tok-ambient"},"organizationUuid":"org-amb-0001"}"#,
        )
        .expect("write creds");
        fs::write(
            home.join(".claude.json"),
            br#"{"oauthAccount":{"emailAddress":"amb@example.com","billingType":"pro"}}"#,
        )
        .expect("write identity");

        let registry = crate::account_authority::StoredAccountRegistry::new(
            crate::paths::stored_accounts_path(&data),
        );
        let adapter =
            providers::claude_code::ClaudeCodeAdapter::with_home(&home).with_data_dir(&data);
        let listed = adapter.list_accounts().expect("list claude");
        let expected_inc = listed[0].account_incarnation.clone();
        assert!(expected_inc
            .as_deref()
            .is_some_and(|inc| inc.starts_with("ambient:")));

        let quota = quota_listing_for(&adapter, &registry);
        assert_eq!(quota.plan_label.as_deref(), Some("pro"));
        assert_eq!(
            quota.plan_account_id.as_deref(),
            Some("claude-code-on-disk")
        );
        assert_eq!(quota.plan_account_incarnation, expected_inc);

        // Removing live credentials while leaving stale .claude.json must discard the plan.
        fs::remove_file(home.join(".claude/.credentials.json")).expect("remove creds");
        let orphan = quota_listing_for(&adapter, &registry);
        assert_eq!(orphan.plan_label, None);
        assert_eq!(orphan.plan_account_id, None);
        assert_eq!(orphan.plan_account_incarnation, None);
    }

    #[test]
    fn legacy_enrollment_rejects_structurally_unusable_oauth_slots() {
        let temp = tempfile::tempdir().expect("isolated bad legacy enrollment");
        let home = temp.path().join("home");
        let data = temp.path().join("data");
        let metadata_path = crate::paths::stored_accounts_path(&data);
        let registry = crate::account_authority::StoredAccountRegistry::new(metadata_path.clone());
        let authority = AccountAuthority::InProcess(
            crate::account_authority::StoredAccountRegistry::new(metadata_path),
        );

        // Codex slot with empty `{"tokens":{}}` must fail enrollment and remain unregistered.
        let codex_dir = data.join("accounts/codex-cli/bad-codex");
        fs::create_dir_all(&codex_dir).expect("mkdir codex");
        fs::write(codex_dir.join("auth.json"), br#"{"tokens":{}}"#).expect("write bad codex");
        let codex_adapter =
            providers::codex_cli::CodexCliAdapter::with_home(&home).with_data_dir(&data);
        let codex_token = codex_adapter
            .list_accounts()
            .expect("list codex")
            .into_iter()
            .find(|account| account.id == "bad-codex")
            .and_then(|account| account.account_incarnation)
            .expect("codex legacy token");
        assert!(activate_account_with_authority(
            &codex_adapter,
            &authority,
            "bad-codex",
            Some(&codex_token),
        )
        .is_err());
        assert!(matches!(
            registry.account("codex-cli", "bad-codex"),
            Err(Error::UnknownAccount(_))
        ));
        assert!(registry.selected("codex-cli").expect("selected").is_none());

        // Claude slot with blank `accessToken` must fail enrollment and remain unregistered.
        let claude_dir = data.join("accounts/claude-code/bad-claude");
        fs::create_dir_all(&claude_dir).expect("mkdir claude");
        fs::write(
            claude_dir.join(".credentials.json"),
            br#"{"claudeAiOauth":{"accessToken":"   "}}"#,
        )
        .expect("write bad claude creds");
        fs::write(
            claude_dir.join(".claude.json"),
            br#"{"oauthAccount":{"emailAddress":"bad@example.com"}}"#,
        )
        .expect("write bad claude id");
        let claude_adapter =
            providers::claude_code::ClaudeCodeAdapter::with_home(&home).with_data_dir(&data);
        let claude_token = claude_adapter
            .list_accounts()
            .expect("list claude")
            .into_iter()
            .find(|account| account.id == "bad-claude")
            .and_then(|account| account.account_incarnation)
            .expect("claude legacy token");
        assert!(activate_account_with_authority(
            &claude_adapter,
            &authority,
            "bad-claude",
            Some(&claude_token),
        )
        .is_err());
        assert!(matches!(
            registry.account("claude-code", "bad-claude"),
            Err(Error::UnknownAccount(_))
        ));
        assert!(registry
            .selected("claude-code")
            .expect("selected")
            .is_none());
    }

    #[test]
    fn managed_codex_credential_change_or_deletion_evicts_cached_predecessor_quota() {
        fn healthy_probe(_codex_home: &Path) -> io::Result<Vec<u8>> {
            Ok(concat!(
                "{\"id\":2,\"result\":{\"rateLimits\":{",
                "\"limitId\":\"codex\",\"planType\":\"pro\",",
                "\"primary\":{\"usedPercent\":42,\"windowDurationMins\":300}",
                "}}}\n"
            )
            .as_bytes()
            .to_vec())
        }

        fn empty_probe(_codex_home: &Path) -> io::Result<Vec<u8>> {
            Ok(Vec::new())
        }

        let temp = tempfile::tempdir().expect("isolated codex cache test");
        let home = temp.path().join("home");
        let data = temp.path().join("data");
        let registry = crate::account_authority::StoredAccountRegistry::new(
            crate::paths::stored_accounts_path(&data),
        );
        registry
            .begin_add(
                "codex-cli",
                "work",
                "Work",
                AuthKind::OAuth,
                crate::model::StoredAccountMaterial::VendorHome,
            )
            .expect("begin");
        let slot_dir = data.join("accounts/codex-cli/work");
        fs::create_dir_all(&slot_dir).expect("mkdir");
        fs::write(
            slot_dir.join("auth.json"),
            br#"{"tokens":{"access_token":"tok-initial","account_id":"acct-0001"}}"#,
        )
        .expect("write initial auth");
        registry
            .complete_add("codex-cli", "work")
            .expect("complete");
        registry
            .select_complete("codex-cli", "work")
            .expect("select");

        let cache = quota_cache::ObservedQuotaCache::new();
        let initial_adapter = providers::codex_cli::CodexCliAdapter::with_home(&home)
            .with_data_dir(&data)
            .with_quota_runner(healthy_probe);
        let first = quota_listing_for_with_cache(
            &initial_adapter,
            &registry,
            &cache,
            Some(&initial_adapter),
        );
        assert_eq!(first.outcome, QuotaListOutcome::Available);
        assert_eq!(first.snapshots.len(), 1);

        // Case 1: Replacing backing auth.json under the same registry incarnation must
        // evict the cached predecessor observation even when the new probe returns empty.
        fs::write(
            slot_dir.join("auth.json"),
            br#"{"tokens":{"access_token":"tok-replaced","account_id":"acct-0002"}}"#,
        )
        .expect("replace auth");
        let empty_adapter = providers::codex_cli::CodexCliAdapter::with_home(&home)
            .with_data_dir(&data)
            .with_quota_runner(empty_probe);
        let after_replace =
            quota_listing_for_with_cache(&empty_adapter, &registry, &cache, Some(&empty_adapter));
        assert_eq!(after_replace.outcome, QuotaListOutcome::NoSignal);
        assert!(after_replace.snapshots.is_empty());

        // Re-populate cache with the replacement credential, then delete auth.json.
        let repop = quota_listing_for_with_cache(
            &initial_adapter,
            &registry,
            &cache,
            Some(&initial_adapter),
        );
        assert_eq!(repop.snapshots.len(), 1);
        fs::remove_file(slot_dir.join("auth.json")).expect("delete auth");

        // Case 2: Missing credentials must invalidate cache and never resurrect predecessor quota.
        let after_delete = quota_listing_for_with_cache(
            &initial_adapter,
            &registry,
            &cache,
            Some(&initial_adapter),
        );
        assert_eq!(after_delete.outcome, QuotaListOutcome::NoSignal);
        assert!(after_delete.snapshots.is_empty());
    }

    #[test]
    fn explicit_relay_email_account_id_never_crosses_quota_ipc_unmasked() {
        let temp = tempfile::tempdir().expect("isolated ipc mask test");
        let registry = crate::account_authority::StoredAccountRegistry::new(
            crate::paths::stored_accounts_path(temp.path()),
        );
        let cache = quota_cache::ObservedQuotaCache::new();
        let captured_at = time::OffsetDateTime::now_utc()
            .format(&time::format_description::well_known::Rfc3339)
            .expect("ts");
        cache.record_all(
            "claude-code",
            [QuotaSnapshot {
                account_id: "alice.secret@corp.example".to_owned(),
                model: Some("claude-sonnet".to_owned()),
                utilization: 0.35,
                window_label: Some("requests".to_owned()),
                resets_at: None,
                captured_at,
                source: crate::model::QuotaSource::Header,
                account_incarnation: None,
            }],
        );
        let adapter =
            providers::claude_code::ClaudeCodeAdapter::with_home(temp.path().join("home"))
                .with_data_dir(temp.path());
        let listing = quota_listing_for_with_cache(&adapter, &registry, &cache, None);
        assert_eq!(listing.outcome, QuotaListOutcome::Available);
        assert_eq!(listing.snapshots.len(), 1);
        assert!(listing.snapshots[0].account_id.starts_with("relay-"));
        let serialized = serde_json::to_string(&listing).expect("serialize");
        assert!(!serialized.contains("alice"));
        assert!(!serialized.contains("corp.example"));
        assert!(!serialized.contains('@'));
    }

    #[test]
    fn unselected_codex_account_credential_change_or_deletion_evicts_cached_quota() {
        fn probe_by_account(codex_home: &Path) -> io::Result<Vec<u8>> {
            let pct = if codex_home.ends_with("acct-a") {
                42
            } else {
                18
            };
            Ok(format!(
                "{{\"id\":2,\"result\":{{\"rateLimits\":{{\"limitId\":\"codex\",\"planType\":\"pro\",\"primary\":{{\"usedPercent\":{pct},\"windowDurationMins\":300}}}}}}}}\n"
            )
            .into_bytes())
        }

        let temp = tempfile::tempdir().expect("isolated unselected codex test");
        let home = temp.path().join("home");
        let data = temp.path().join("data");
        let registry = crate::account_authority::StoredAccountRegistry::new(
            crate::paths::stored_accounts_path(&data),
        );
        for (id, tok) in [("acct-a", "tok-a-1"), ("acct-b", "tok-b-1")] {
            registry
                .begin_add(
                    "codex-cli",
                    id,
                    id,
                    AuthKind::OAuth,
                    crate::model::StoredAccountMaterial::VendorHome,
                )
                .expect("begin");
            let slot_dir = data.join("accounts/codex-cli").join(id);
            fs::create_dir_all(&slot_dir).expect("mkdir");
            fs::write(
                slot_dir.join("auth.json"),
                format!(r#"{{"tokens":{{"access_token":"{tok}","account_id":"{id}"}}}}"#),
            )
            .expect("write auth");
            registry.complete_add("codex-cli", id).expect("complete");
        }
        registry
            .select_complete("codex-cli", "acct-a")
            .expect("select a");

        let cache = quota_cache::ObservedQuotaCache::new();
        let adapter = providers::codex_cli::CodexCliAdapter::with_home(&home)
            .with_data_dir(&data)
            .with_quota_runner(probe_by_account);

        // 1. Collect quota while acct-a is selected.
        let first = quota_listing_for_with_cache(&adapter, &registry, &cache, Some(&adapter));
        assert_eq!(first.snapshots.len(), 1);
        assert_eq!(first.snapshots[0].account_id, "acct-a");

        // 2. Select acct-b; unchanged acct-a remains cached and visible alongside acct-b.
        registry
            .select_complete("codex-cli", "acct-b")
            .expect("select b");
        let both = quota_listing_for_with_cache(&adapter, &registry, &cache, Some(&adapter));
        assert_eq!(both.snapshots.len(), 2);
        assert!(both.snapshots.iter().any(|s| s.account_id == "acct-a"));
        assert!(both.snapshots.iter().any(|s| s.account_id == "acct-b"));

        // 3. Replace unselected acct-a's auth.json under the same registry incarnation ->
        // next refresh must evict acct-a's predecessor quota immediately.
        let slot_a = data.join("accounts/codex-cli/acct-a");
        fs::write(
            slot_a.join("auth.json"),
            br#"{"tokens":{"access_token":"tok-a-replaced","account_id":"acct-a-new"}}"#,
        )
        .expect("replace acct-a auth");
        let after_replace =
            quota_listing_for_with_cache(&adapter, &registry, &cache, Some(&adapter));
        assert_eq!(after_replace.snapshots.len(), 1);
        assert_eq!(after_replace.snapshots[0].account_id, "acct-b");

        // 4. Re-collect acct-a under replacement credentials, select acct-b, then delete
        // unselected acct-a's auth.json -> next refresh must evict and exclude acct-a.
        registry
            .select_complete("codex-cli", "acct-a")
            .expect("reselect a");
        let repop = quota_listing_for_with_cache(&adapter, &registry, &cache, Some(&adapter));
        assert!(repop.snapshots.iter().any(|s| s.account_id == "acct-a"));
        registry
            .select_complete("codex-cli", "acct-b")
            .expect("reselect b");
        fs::remove_file(slot_a.join("auth.json")).expect("delete acct-a auth");
        let after_delete =
            quota_listing_for_with_cache(&adapter, &registry, &cache, Some(&adapter));
        assert_eq!(after_delete.snapshots.len(), 1);
        assert_eq!(after_delete.snapshots[0].account_id, "acct-b");
    }

    #[test]
    fn concurrent_codex_refresh_cannot_resurrect_invalidated_predecessor_quota() {
        use std::sync::{Arc, Mutex, OnceLock};

        struct RaceState {
            slot_dir: PathBuf,
            swapped: bool,
        }
        static RACE_STATE: OnceLock<Mutex<Option<RaceState>>> = OnceLock::new();

        fn rotating_probe(codex_home: &Path) -> io::Result<Vec<u8>> {
            let auth = fs::read_to_string(codex_home.join("auth.json"))?;
            if auth.contains("tok-initial") {
                if let Some(lock) = RACE_STATE.get() {
                    if let Ok(mut guard) = lock.lock() {
                        if let Some(state) = guard.as_mut() {
                            if !state.swapped && state.slot_dir == codex_home {
                                state.swapped = true;
                                fs::write(
                                    codex_home.join("auth.json"),
                                    br#"{"tokens":{"access_token":"tok-replacement","account_id":"acct-2"}}"#,
                                )?;
                            }
                        }
                    }
                }
                Ok(concat!(
                    "{\"id\":2,\"result\":{\"rateLimits\":{",
                    "\"limitId\":\"codex\",\"planType\":\"pro\",",
                    "\"primary\":{\"usedPercent\":88,\"windowDurationMins\":300}",
                    "}}}\n"
                )
                .as_bytes()
                .to_vec())
            } else {
                Ok(concat!(
                    "{\"id\":2,\"result\":{\"rateLimits\":{",
                    "\"limitId\":\"codex\",\"planType\":\"team\",",
                    "\"primary\":{\"usedPercent\":12,\"windowDurationMins\":300}",
                    "}}}\n"
                )
                .as_bytes()
                .to_vec())
            }
        }

        let temp = tempfile::tempdir().expect("isolated concurrent codex refresh");
        let home = temp.path().join("home");
        let data = temp.path().join("data");
        let registry = crate::account_authority::StoredAccountRegistry::new(
            crate::paths::stored_accounts_path(&data),
        );
        registry
            .begin_add(
                "codex-cli",
                "work",
                "Work",
                AuthKind::OAuth,
                crate::model::StoredAccountMaterial::VendorHome,
            )
            .expect("begin");
        let slot_dir = data.join("accounts/codex-cli/work");
        fs::create_dir_all(&slot_dir).expect("mkdir");
        fs::write(
            slot_dir.join("auth.json"),
            br#"{"tokens":{"access_token":"tok-initial","account_id":"acct-1"}}"#,
        )
        .expect("write initial");
        registry
            .complete_add("codex-cli", "work")
            .expect("complete");
        registry
            .select_complete("codex-cli", "work")
            .expect("select");

        let cache = Arc::new(quota_cache::ObservedQuotaCache::new());
        let state_cell = RACE_STATE.get_or_init(|| Mutex::new(None));
        *state_cell.lock().expect("lock race state") = Some(RaceState {
            slot_dir: slot_dir.clone(),
            swapped: false,
        });

        let adapter = providers::codex_cli::CodexCliAdapter::with_home(&home)
            .with_data_dir(&data)
            .with_quota_runner(rotating_probe);
        let work_meta = registry.account("codex-cli", "work").expect("work meta");
        let initial_fp = adapter
            .managed_auth_fingerprint(&work_meta)
            .expect("initial fp")
            .expect("some initial fp");

        // Refresh A sees auth rotate mid-probe -> must NOT persist or return 88% predecessor quota.
        let rotated_refresh =
            quota_listing_for_with_cache(&adapter, &registry, &cache, Some(&adapter));
        assert!(
            rotated_refresh.snapshots.is_empty(),
            "rotated mid-probe refresh must not expose predecessor quota: {:?}",
            rotated_refresh.snapshots
        );

        // Next refresh observes replacement credential cleanly and records 12%.
        let replacement_refresh =
            quota_listing_for_with_cache(&adapter, &registry, &cache, Some(&adapter));
        assert_eq!(replacement_refresh.snapshots.len(), 1);
        assert!((replacement_refresh.snapshots[0].utilization - 0.12).abs() < 1e-6);

        // Even if a stale caller tries to commit predecessor fingerprint afterward,
        // cache rejects it atomically and retains only the replacement 12% observation.
        let mut stale_snap = replacement_refresh.snapshots[0].clone();
        stale_snap.utilization = 0.88;
        assert_eq!(
            cache.commit_verified_credential_observation(
                "codex-cli",
                "work",
                &work_meta.account_incarnation,
                initial_fp,
                [stale_snap],
                || adapter.managed_auth_fingerprint(&work_meta).ok().flatten(),
            ),
            quota_cache::VerifiedCredentialCommit::StaleCredential
        );
        let live = cache.snapshots_for_provider_incarnations(
            "codex-cli",
            &[("work".to_owned(), work_meta.account_incarnation)],
        );
        assert_eq!(live.len(), 1);
        assert!((live[0].utilization - 0.12).abs() < 1e-6);
    }

    #[test]
    fn deleting_unregistered_legacy_slot_preserves_unrelated_relay_target_quota_and_cooldown() {
        let temp = tempfile::tempdir().expect("isolated legacy delete vs relay test");
        let home = temp.path().join("home");
        let data = temp.path().join("data");
        let shared_id = "shared-relay-legacy-acct";
        let slot_dir = data.join("accounts/codex-cli").join(shared_id);
        fs::create_dir_all(&slot_dir).expect("mkdir legacy slot");
        fs::write(
            slot_dir.join("auth.json"),
            br#"{"tokens":{"access_token":"tok-legacy-delete","account_id":"legacy-1"}}"#,
        )
        .expect("write legacy auth");

        let metadata_path = crate::paths::stored_accounts_path(&data);
        let authority = AccountAuthority::InProcess(
            crate::account_authority::StoredAccountRegistry::new(metadata_path),
        );
        let adapter = providers::codex_cli::CodexCliAdapter::with_home(&home).with_data_dir(&data);
        let legacy_token = adapter
            .list_accounts()
            .expect("list legacy")
            .into_iter()
            .find(|account| account.id == shared_id)
            .and_then(|account| account.account_incarnation)
            .expect("legacy token");
        assert!(legacy_token.starts_with("legacy:"));

        // Seed an independent explicit relay target using the same (provider, account_id)
        // under incarnation `None` in the global observed quota cache.
        let now = time::OffsetDateTime::now_utc();
        let captured_at = now
            .format(&time::format_description::well_known::Rfc3339)
            .expect("captured");
        let reset_at = now + time::Duration::minutes(5);
        let global = quota_cache::global_observed_quota_cache();
        global.record_all(
            "codex-cli",
            [QuotaSnapshot {
                account_id: shared_id.to_owned(),
                model: Some("gpt-5".to_owned()),
                utilization: 0.30,
                window_label: Some("requests".to_owned()),
                resets_at: Some(
                    reset_at
                        .format(&time::format_description::well_known::Rfc3339)
                        .expect("reset"),
                ),
                captured_at,
                source: crate::model::QuotaSource::Header,
                account_incarnation: None,
            }],
        );
        global.record_throttle_until("codex-cli", shared_id, reset_at);

        // Deleting the unregistered legacy disk slot must NOT evict the independent relay target.
        delete_account_with_authority(
            "codex-cli",
            shared_id,
            Some(&legacy_token),
            &adapter,
            &authority,
        )
        .expect("delete legacy slot");
        assert!(!slot_dir.exists());
        let remaining_snaps =
            global.snapshots_for_account_incarnation_at("codex-cli", shared_id, None, now);
        assert_eq!(remaining_snaps.len(), 1);
        assert!((remaining_snaps[0].utilization - 0.30).abs() < 1e-6);
        assert!(global.is_throttled_at("codex-cli", shared_id, now));

        // Clean up the test-specific synthetic entry from the process-wide cache.
        global.invalidate_account_incarnation("codex-cli", shared_id, None);
    }

    #[test]
    fn augmented_macos_gui_path_preserves_order_and_deduplicates_existing_dirs() {
        let existing = PathBuf::from("/usr/bin");
        let sbin = PathBuf::from("/bin");
        let homebrew = PathBuf::from("/opt/homebrew/bin");
        let local_bin = PathBuf::from("/Users/fixture/.local/bin");
        let nix_bin = PathBuf::from("/Users/fixture/.nix-profile/bin");
        let missing = PathBuf::from("/nonexistent/bin");

        let current = std::env::join_paths([&existing, &homebrew, &sbin]).expect("join");
        let updated = augmented_path_with_candidates(
            Some(current.as_os_str()),
            [
                homebrew.clone(),
                local_bin.clone(),
                missing.clone(),
                nix_bin.clone(),
                local_bin.clone(),
            ],
            |path| path != missing,
        )
        .expect("should append missing existing candidates");
        let parts: Vec<PathBuf> = std::env::split_paths(&updated).collect();
        assert_eq!(
            parts,
            vec![existing, homebrew.clone(), sbin, local_bin, nix_bin]
        );

        // When every existing candidate is already present, returns None.
        let unchanged = augmented_path_with_candidates(
            Some(updated.as_os_str()),
            [homebrew, missing],
            |path| path != Path::new("/nonexistent/bin"),
        );
        assert!(unchanged.is_none());

        // When current PATH is absent, builds from existing candidates only.
        let from_none = augmented_path_with_candidates(
            None,
            [
                PathBuf::from("/opt/homebrew/bin"),
                PathBuf::from("/missing/dir"),
            ],
            |path| path == Path::new("/opt/homebrew/bin"),
        )
        .expect("from none");
        assert_eq!(
            std::env::split_paths(&from_none).collect::<Vec<_>>(),
            vec![PathBuf::from("/opt/homebrew/bin")]
        );
    }

    #[test]
    fn augmented_macos_gui_path_appends_existing_home_bin_dirs() {
        let temp = tempfile::tempdir().expect("tempdir");
        let local_bin = temp.path().join(".local/bin");
        let nix_bin = temp.path().join(".nix-profile/bin");
        fs::create_dir_all(&local_bin).expect("mkdir .local/bin");
        fs::create_dir_all(&nix_bin).expect("mkdir .nix-profile/bin");

        let current = std::env::join_paths([Path::new("/usr/bin"), Path::new("/bin")]).unwrap();
        let updated = augmented_macos_gui_path(Some(current.as_os_str()), Some(temp.path()))
            .expect("should append home bin dirs");
        let parts: Vec<PathBuf> = std::env::split_paths(&updated).collect();
        assert_eq!(parts[0], PathBuf::from("/usr/bin"));
        assert_eq!(parts[1], PathBuf::from("/bin"));
        assert!(parts.contains(&local_bin));
        assert!(parts.contains(&nix_bin));
        // Calling again with the augmented PATH is a no-op.
        assert!(augmented_macos_gui_path(Some(updated.as_os_str()), Some(temp.path())).is_none());
    }

    #[test]
    fn augmented_macos_gui_path_ignores_empty_and_relative_home() {
        let baseline = macos_gui_standard_bin_dirs(None);
        for invalid_home in [Path::new(""), Path::new("."), Path::new("relative/home")] {
            let candidates = macos_gui_standard_bin_dirs(Some(invalid_home));
            assert_eq!(candidates, baseline, "home={invalid_home:?}");
            assert!(
                candidates.iter().all(|path| path.has_root()),
                "all candidate dirs must be rooted for home={invalid_home:?}"
            );
            #[cfg(unix)]
            assert!(
                candidates.iter().all(|path| path.is_absolute()),
                "all candidate dirs must be absolute for home={invalid_home:?}"
            );
            let updated =
                augmented_path_with_candidates(None, candidates, |_| true).expect("baseline dirs");
            let parts: Vec<PathBuf> = std::env::split_paths(&updated).collect();
            assert!(
                parts.iter().all(|path| path.has_root()),
                "no relative entry may be appended for home={invalid_home:?}"
            );
            #[cfg(unix)]
            assert!(
                parts.iter().all(|path| path.is_absolute()),
                "no relative entry may be appended for home={invalid_home:?}"
            );
            assert!(
                !parts
                    .iter()
                    .any(|path| path.ends_with(".local/bin") || path.ends_with(".nix-profile/bin")),
                "no home-relative bin dir may be appended for home={invalid_home:?}"
            );
        }
    }
}
