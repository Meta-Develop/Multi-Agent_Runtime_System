//! Durable stored-account registry with cross-process coordination.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use crate::error::{Error, Result};
use crate::model::{AuthKind, StoredAccountMaterial, StoredAccountMetadata, StoredAccountState};
use crate::storage::{CredentialStore, Secret, SecretRef};

use super::binding::SelectedAccountBinding;
use super::document::{
    bump_selection_revision, metadata_write_error, parse_document_bytes, selection_revision_for,
    validate_document, validate_metadata_fields, StoredAccountsDocument, STORED_ACCOUNTS_VERSION,
};
use super::incarnation::new_account_incarnation;
use super::lock::RegistryFileLock;
use super::use_lease::{
    refuse_account_authority_mutations, validate_provider_use_leases, SelectedUseLease,
};

static STORED_ACCOUNTS_IN_PROCESS_LOCK: Mutex<()> = Mutex::new(());

/// Whether re-authenticating `existing` is an in-place migration of a legacy
/// `CredentialStore`-backed GitHub Copilot OAuth account to `VendorHome`.
fn is_oauth_vendor_home_upgrade(
    existing: &StoredAccountMetadata,
    auth_kind: AuthKind,
    material: StoredAccountMaterial,
) -> bool {
    existing.provider_id == "github-copilot"
        && existing.auth_kind == AuthKind::OAuth
        && auth_kind == AuthKind::OAuth
        && existing.material == StoredAccountMaterial::CredentialStore
        && material == StoredAccountMaterial::VendorHome
}

/// Atomically captured live `Complete` accounts and `(account_id, account_incarnation)`
/// pairs paired with an optional shared [`SelectedUseLease`] on the selected account.
pub struct QuotaObservationSnapshot {
    pub live_incarnations: Vec<(String, String)>,
    pub complete_accounts: Vec<StoredAccountMetadata>,
    pub selected: Option<(StoredAccountMetadata, SelectedUseLease)>,
}

pub struct StoredAccountRegistry {
    path: PathBuf,
}

impl StoredAccountRegistry {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn metadata_path(&self) -> &Path {
        &self.path
    }

    /// Diagnostic snapshot of all stored accounts for `provider_id`: never locks,
    /// creates files, or migrates v1.
    pub fn provider_accounts_snapshot(
        &self,
        provider_id: &str,
    ) -> Result<Vec<StoredAccountMetadata>> {
        use std::io::Read;

        const MAX_BYTES: u64 = 8 * 1024 * 1024;
        let mut options = fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            // FILE_FLAG_OPEN_REPARSE_POINT: inspect the link, never its target.
            options.custom_flags(0x0020_0000);
        }
        let file = match options.open(&self.path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(crate::fsx::io_at(&self.path, error)),
        };
        let metadata = file.metadata()?;
        if !metadata.is_file()
            || metadata.len() > MAX_BYTES
            || !super::lock::open_file_identity_matches_path(&file, &self.path, "account snapshot")?
        {
            return Err(snapshot_error("metadata is not a bounded regular file"));
        }
        #[cfg(unix)]
        super::socket_path::reject_owner_and_mode(&self.path, &metadata)
            .map_err(|_| snapshot_error("metadata ownership or permissions are unsafe"))?;
        let mut bytes = Vec::new();
        file.take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_BYTES {
            return Err(snapshot_error("metadata exceeds the snapshot limit"));
        }
        if document_schema_version(&bytes)? != STORED_ACCOUNTS_VERSION {
            return Err(snapshot_error("metadata requires explicit migration"));
        }
        let document = parse_document_bytes(&bytes)?;
        validate_document(&document)?;
        Ok(document
            .accounts
            .into_iter()
            .filter(|account| account.provider_id == provider_id)
            .collect())
    }

    /// Diagnostic snapshot only: never locks, creates files, or migrates v1.
    /// A legacy document needs explicit migration before it has durable
    /// incarnation identities, so it cannot supply a managed-home snapshot.
    pub fn selected_account_snapshot(
        &self,
        provider_id: &str,
    ) -> Result<Option<StoredAccountMetadata>> {
        Ok(self
            .provider_accounts_snapshot(provider_id)?
            .into_iter()
            .find(|account| account.state == StoredAccountState::Complete && account.is_selected))
    }

    pub fn load(&self) -> Result<Vec<StoredAccountMetadata>> {
        self.with_locked(|document| Ok(document.accounts.clone()))
    }

    /// Every `Complete` account registered for `provider_id`, selected or not,
    /// in registry order. Incomplete (`Pending`/`Deleting`) rows are never
    /// returned, so every result is a valid automatic-selection candidate.
    pub fn list_complete_accounts(&self, provider_id: &str) -> Result<Vec<StoredAccountMetadata>> {
        self.with_locked(|document| {
            Ok(document
                .accounts
                .iter()
                .filter(|account| {
                    account.provider_id == provider_id
                        && account.state == StoredAccountState::Complete
                })
                .cloned()
                .collect())
        })
    }

    /// Run `operation` while holding both the in-process guard and cross-process
    /// registry file lock so callers can inspect current metadata and execute
    /// fenced disk cleanup without racing concurrent account enrollment.
    pub fn with_registry_lock<T>(
        &self,
        operation: impl FnOnce(&[StoredAccountMetadata]) -> Result<T>,
    ) -> Result<T> {
        self.with_locked(|document| operation(&document.accounts))
    }

    /// Atomically validate and enroll an already-complete legacy disk slot under
    /// the registry write lock so concurrent deletion cannot race between disk
    /// validation and persisting metadata.
    ///
    /// Returns `Ok(Some(incarnation))` when newly enrolled, or `Ok(None)` when
    /// an account with the same id or directory is already registered or
    /// `validate_for_label` declines enrollment.
    pub fn enroll_complete_under_lock(
        &self,
        provider_id: &str,
        account_id: &str,
        auth_kind: AuthKind,
        material: StoredAccountMaterial,
        validate_for_label: impl FnOnce(&[StoredAccountMetadata]) -> Result<Option<String>>,
    ) -> Result<Option<String>> {
        validate_metadata_fields(provider_id, account_id, account_id)?;
        let _process = in_process_guard()?;
        let _registry = RegistryFileLock::acquire(&self.path)?;
        let mut document = self.read_document_under_lock()?;
        for account in &document.accounts {
            if account.provider_id == provider_id
                && (account.id.eq_ignore_ascii_case(account_id)
                    || self.accounts_share_directory(provider_id, &account.id, account_id)?)
            {
                return Ok(None);
            }
        }
        let Some(label) = validate_for_label(&document.accounts)? else {
            return Ok(None);
        };
        validate_metadata_fields(provider_id, account_id, &label)?;
        let incarnation = new_account_incarnation();
        document.accounts.push(StoredAccountMetadata {
            id: account_id.to_string(),
            provider_id: provider_id.to_string(),
            label,
            auth_kind,
            state: StoredAccountState::Complete,
            material,
            is_selected: false,
            account_incarnation: incarnation.clone(),
        });
        self.write_document(&document)?;
        Ok(Some(incarnation))
    }

    /// Execute a single-owner, incarnation-fenced deletion for hybrid disk+registry
    /// adapters while holding the registry lock across `Deleting` durability,
    /// material removal, and final metadata removal so concurrent deletions or
    /// recreations can never remove a replacement account's home.
    ///
    /// When `expected_incarnation` is `Some(expected)`, verifies the target exists
    /// and matches `expected` under the lock before validation or material removal,
    /// returning [`Error::StaleAccount`] on absence or mismatch so callers never
    /// fall back to legacy disk deletion.
    ///
    /// Returns the deleted account's `account_incarnation` for precise cache
    /// invalidation.
    pub fn delete_hybrid_under_lock(
        &self,
        provider_id: &str,
        account_id: &str,
        expected_incarnation: Option<&str>,
        validate_material: impl FnOnce(&StoredAccountMetadata) -> Result<()>,
        remove_material: impl FnOnce(&StoredAccountMetadata) -> Result<()>,
    ) -> Result<String> {
        self.delete_hybrid_cleanup_then_commit(
            provider_id,
            account_id,
            expected_incarnation,
            validate_material,
            |_| Ok(()),
            remove_material,
        )
    }

    /// [`Self::delete_hybrid_under_lock`] with a `cleanup` step for the account's
    /// derived state (pin, limits, usage, receipts, durable ledger invalidation).
    ///
    /// Under the registry lock the account must exist, match the fence and not be
    /// leased ([`Error::AccountAuthorityBusy`] fails before anything is touched).
    /// The account is first persisted as `Deleting` (inactive, unselected), then
    /// `cleanup` runs: if it fails the account stays safely `Deleting` and a retry
    /// re-runs the cleanup. Only after `cleanup` succeeds is the material removed
    /// and the entry dropped.
    pub fn delete_hybrid_cleanup_then_commit(
        &self,
        provider_id: &str,
        account_id: &str,
        expected_incarnation: Option<&str>,
        validate_material: impl FnOnce(&StoredAccountMetadata) -> Result<()>,
        cleanup: impl FnOnce(&StoredAccountMetadata) -> Result<()>,
        remove_material: impl FnOnce(&StoredAccountMetadata) -> Result<()>,
    ) -> Result<String> {
        if let Some(expected) = expected_incarnation {
            if expected.trim().is_empty() {
                return Err(Error::StaleAccount {
                    account_id: account_id.to_string(),
                });
            }
        }
        let _process = in_process_guard()?;
        let _registry = RegistryFileLock::acquire(&self.path)?;
        let mut document = self.read_document_under_lock()?;
        let index = match document
            .accounts
            .iter()
            .position(|account| account.provider_id == provider_id && account.id == account_id)
        {
            Some(index) => index,
            None => {
                return Err(if expected_incarnation.is_some() {
                    Error::StaleAccount {
                        account_id: account_id.to_string(),
                    }
                } else {
                    Error::UnknownAccount(account_id.to_string())
                });
            }
        };
        let target = document.accounts[index].clone();
        if let Some(expected) = expected_incarnation {
            if target.account_incarnation != expected {
                return Err(Error::StaleAccount {
                    account_id: account_id.to_string(),
                });
            }
        }
        // Refuse registered deletion if any sibling account for the same provider
        // aliases the same backing home (case-insensitive or same resolved directory).
        for (sibling_idx, sibling) in document.accounts.iter().enumerate() {
            if sibling_idx == index || sibling.provider_id != provider_id {
                continue;
            }
            let same_dir = self.accounts_share_directory(provider_id, &target.id, &sibling.id)?;
            if sibling.id.eq_ignore_ascii_case(&target.id) || same_dir {
                refuse_account_authority_mutations(&self.path, sibling)?;
                return Err(metadata_write_error(
                    provider_id,
                    "registered account shares a backing directory with another registered account",
                ));
            }
        }
        validate_material(&target)?;
        refuse_account_authority_mutations(&self.path, &target)?;
        // Persist Deleting + unselected BEFORE cleanup so the account is inactive
        // and can never serve live traffic with cleared limits/usage if cleanup
        // or the final registry write later fails; a retry re-runs cleanup.
        if document.accounts[index].state != StoredAccountState::Deleting
            || document.accounts[index].is_selected
        {
            let was_selected = document.accounts[index].is_selected;
            document.accounts[index].state = StoredAccountState::Deleting;
            document.accounts[index].is_selected = false;
            if was_selected {
                bump_selection_revision(&mut document, provider_id)?;
            }
            self.write_document(&document)?;
        }
        cleanup(&target)?;

        remove_material(&target)?;

        document.accounts.retain(|account| {
            !(account.provider_id == provider_id
                && account.id == account_id
                && account.account_incarnation == target.account_incarnation)
        });
        self.write_document(&document)?;
        Ok(target.account_incarnation)
    }

    /// Atomically snapshot live `Complete` `(account_id, incarnation)` pairs and
    /// acquire a shared [`SelectedUseLease`] for the selected account (if any) in
    /// one locked registry read so quota collection cannot mix predecessor
    /// observations with a concurrently replaced account.
    pub fn acquire_quota_observation_snapshot(
        &self,
        provider_id: &str,
    ) -> Result<QuotaObservationSnapshot> {
        let _process = in_process_guard()?;
        let _registry = RegistryFileLock::acquire(&self.path)?;
        let document = self.read_document_under_lock()?;
        let complete_accounts: Vec<StoredAccountMetadata> = document
            .accounts
            .iter()
            .filter(|account| {
                account.provider_id == provider_id && account.state == StoredAccountState::Complete
            })
            .cloned()
            .collect();
        let live_incarnations: Vec<(String, String)> = complete_accounts
            .iter()
            .map(|account| (account.id.clone(), account.account_incarnation.clone()))
            .collect();
        let selected = match selected_binding_from_document(&document, provider_id) {
            Some(binding) => {
                let account = document
                    .accounts
                    .iter()
                    .find(|account| {
                        account.provider_id == provider_id
                            && account.id == binding.account_id
                            && account.state == StoredAccountState::Complete
                            && account.account_incarnation == binding.account_incarnation
                    })
                    .cloned();
                match account {
                    Some(account) => {
                        let lease =
                            SelectedUseLease::acquire_while_registry_held(&self.path, &binding)?;
                        Some((account, lease))
                    }
                    None => None,
                }
            }
            None => None,
        };
        Ok(QuotaObservationSnapshot {
            live_incarnations,
            complete_accounts,
            selected,
        })
    }

    /// Reserve a fresh pending account and hold an exact-incarnation
    /// [`super::use_lease::PendingLoginLease`] before releasing the registry lock
    /// so concurrent deletion/recreation cannot race provisioning or credential writes.
    pub fn begin_add_with_lease(
        &self,
        provider_id: &str,
        account_id: &str,
        label: &str,
        auth_kind: AuthKind,
        material: StoredAccountMaterial,
    ) -> Result<(StoredAccountMetadata, super::use_lease::PendingLoginLease)> {
        validate_metadata_fields(provider_id, account_id, label)?;
        let _process = in_process_guard()?;
        let _registry = RegistryFileLock::acquire(&self.path)?;
        let mut document = self.read_document_under_lock()?;
        for account in &document.accounts {
            if account.provider_id == provider_id
                && (account.id.eq_ignore_ascii_case(account_id)
                    || self.accounts_share_directory(provider_id, &account.id, account_id)?)
            {
                return Err(metadata_write_error(
                    provider_id,
                    format!("account `{account_id}` already exists"),
                ));
            }
        }
        let account = StoredAccountMetadata {
            id: account_id.to_string(),
            provider_id: provider_id.to_string(),
            label: label.to_string(),
            auth_kind,
            state: StoredAccountState::Pending,
            material,
            is_selected: false,
            account_incarnation: new_account_incarnation(),
        };
        let binding = super::use_lease::PendingLoginBinding {
            provider_id: account.provider_id.clone(),
            account_id: account.id.clone(),
            account_incarnation: account.account_incarnation.clone(),
        };
        let lease = super::use_lease::PendingLoginLease::acquire_while_registry_files_held(
            &self.path, &binding,
        )?;
        document.accounts.push(account.clone());
        self.write_document(&document)?;
        Ok((account, lease))
    }

    /// Re-authenticate an existing `Pending` or `Complete` account in place
    /// under the registry lock, holding a fresh exact-incarnation
    /// [`super::use_lease::PendingLoginLease`] and running `prepare` before
    /// committing the updated metadata.
    ///
    /// Preserves `is_selected` and preserves `Complete` state so cancelling a
    /// re-authentication on an already-working account never downgrades it.
    pub fn begin_reauthenticate_with_lease_and_prepare<R>(
        &self,
        provider_id: &str,
        account_id: &str,
        label: &str,
        auth_kind: AuthKind,
        material: StoredAccountMaterial,
        prepare: impl FnOnce(&StoredAccountMetadata) -> Result<R>,
    ) -> Result<(
        StoredAccountMetadata,
        super::use_lease::PendingLoginLease,
        R,
    )> {
        let label_trimmed = label.trim();
        let validation_label = if label_trimmed.is_empty() {
            account_id
        } else {
            label
        };
        validate_metadata_fields(provider_id, account_id, validation_label)?;
        let _process = in_process_guard()?;
        let _registry = RegistryFileLock::acquire(&self.path)?;
        let mut document = self.read_document_under_lock()?;
        let index = document
            .accounts
            .iter()
            .position(|account| account.provider_id == provider_id && account.id == account_id)
            .ok_or_else(|| Error::UnknownAccount(account_id.to_string()))?;
        let existing = document.accounts[index].clone();
        if existing.state == StoredAccountState::Deleting {
            return Err(metadata_write_error(
                provider_id,
                format!("account `{account_id}` is being deleted and cannot be re-authenticated"),
            ));
        }
        let material_upgrade = is_oauth_vendor_home_upgrade(&existing, auth_kind, material);
        if existing.state == StoredAccountState::Complete
            && (existing.auth_kind != auth_kind
                || (existing.material != material && !material_upgrade))
        {
            return Err(metadata_write_error(
                provider_id,
                format!(
                    "complete account `{account_id}` cannot change auth kind or material during re-authentication"
                ),
            ));
        }
        refuse_account_authority_mutations(&self.path, &existing)?;

        let updated = StoredAccountMetadata {
            id: existing.id.clone(),
            provider_id: existing.provider_id.clone(),
            label: if label_trimmed.is_empty() {
                existing.label.clone()
            } else {
                label.to_string()
            },
            auth_kind,
            state: existing.state,
            // Preserve legacy material while re-authentication is in flight so
            // cancellation never leaves an already-complete account broken.
            material: if material_upgrade {
                existing.material
            } else {
                material
            },
            is_selected: existing.is_selected,
            account_incarnation: new_account_incarnation(),
        };
        let binding = super::use_lease::PendingLoginBinding {
            provider_id: updated.provider_id.clone(),
            account_id: updated.id.clone(),
            account_incarnation: updated.account_incarnation.clone(),
        };
        let lease = if existing.state == StoredAccountState::Complete {
            super::use_lease::PendingLoginLease::acquire_exclusive_while_registry_files_held(
                &self.path, &binding,
            )?
        } else {
            super::use_lease::PendingLoginLease::acquire_while_registry_files_held(
                &self.path, &binding,
            )?
        };
        let prepared = prepare(&updated)?;
        document.accounts[index] = updated.clone();
        self.write_document(&document)?;
        Ok((updated, lease, prepared))
    }

    /// Atomically verify one pending account's exact incarnation and lifecycle
    /// binding under the registry lock, run `commit_material` before marking the
    /// row complete, and persist `Complete`.
    pub fn complete_pending_with_commit(
        &self,
        provider_id: &str,
        account_id: &str,
        expected_incarnation: &str,
        auth_kind: AuthKind,
        material: StoredAccountMaterial,
        commit_material: impl FnOnce(&StoredAccountMetadata) -> Result<()>,
    ) -> Result<()> {
        let _process = in_process_guard()?;
        let _registry = RegistryFileLock::acquire(&self.path)?;
        let mut document = self.read_document_under_lock()?;
        verify_pending_login_target(
            &document,
            provider_id,
            account_id,
            expected_incarnation,
            auth_kind,
            material,
        )?;
        let index = document
            .accounts
            .iter()
            .position(|account| account.provider_id == provider_id && account.id == account_id)
            .ok_or_else(|| Error::UnknownAccount(account_id.to_string()))?;
        let target = document.accounts[index].clone();
        commit_material(&target)?;
        document.accounts[index].state = StoredAccountState::Complete;
        self.write_document(&document)
    }

    pub fn begin_add(
        &self,
        provider_id: &str,
        account_id: &str,
        label: &str,
        auth_kind: AuthKind,
        material: StoredAccountMaterial,
    ) -> Result<StoredAccountMetadata> {
        validate_metadata_fields(provider_id, account_id, label)?;
        self.with_locked_mut(|document| {
            for account in &document.accounts {
                if account.provider_id == provider_id
                    && (account.id.eq_ignore_ascii_case(account_id)
                        || self.accounts_share_directory(provider_id, &account.id, account_id)?)
                {
                    return Err(metadata_write_error(
                        provider_id,
                        format!("account `{account_id}` already exists"),
                    ));
                }
            }
            let account = StoredAccountMetadata {
                id: account_id.to_string(),
                provider_id: provider_id.to_string(),
                label: label.to_string(),
                auth_kind,
                state: StoredAccountState::Pending,
                material,
                is_selected: false,
                account_incarnation: new_account_incarnation(),
            };
            document.accounts.push(account.clone());
            Ok(account)
        })
    }

    /// Reserve a fresh pending OAuth identity and prepare its vendor home before
    /// publishing it. The callback must create the home exclusively, never
    /// adopt existing material, launch login, or reenter this registry.
    /// On callback failure no pending row is published. A home left by a failed
    /// metadata write is retained and must not be adopted by a later attempt.
    pub(crate) fn prepare_pending_oauth_vendor_home<R>(
        &self,
        provider_id: &str,
        account_id: &str,
        prepare: impl FnOnce(&StoredAccountMetadata) -> Result<R>,
    ) -> Result<R> {
        validate_metadata_fields(provider_id, account_id, account_id)?;
        let _process = in_process_guard()?;
        let _registry = RegistryFileLock::acquire(&self.path)?;
        let mut document = self.read_document_under_lock()?;
        for account in &document.accounts {
            if account.provider_id == provider_id
                && (account.id.eq_ignore_ascii_case(account_id)
                    || self.accounts_share_directory(provider_id, &account.id, account_id)?)
            {
                return Err(metadata_write_error(provider_id, "account already exists"));
            }
        }
        let account = StoredAccountMetadata {
            id: account_id.to_string(),
            provider_id: provider_id.to_string(),
            label: account_id.to_string(),
            auth_kind: AuthKind::OAuth,
            state: StoredAccountState::Pending,
            material: StoredAccountMaterial::VendorHome,
            is_selected: false,
            account_incarnation: new_account_incarnation(),
        };
        let binding = super::use_lease::PendingLoginBinding {
            provider_id: account.provider_id.clone(),
            account_id: account.id.clone(),
            account_incarnation: account.account_incarnation.clone(),
        };
        // Reserve this exact new incarnation while the registry lock excludes
        // prepare/delete/recreate interleavings. Keep its lease through commit.
        let _login = super::use_lease::PendingLoginLease::acquire_while_registry_files_held(
            &self.path, &binding,
        )?;
        let prepared = prepare(&account)?;
        document.accounts.push(account);
        self.write_document(&document)?;
        Ok(prepared)
    }

    pub fn complete_add(&self, provider_id: &str, account_id: &str) -> Result<()> {
        self.update_account(provider_id, account_id, |account| {
            if account.state != StoredAccountState::Pending {
                return Err(metadata_write_error(
                    provider_id,
                    format!("account `{account_id}` is not pending"),
                ));
            }
            account.state = StoredAccountState::Complete;
            Ok(())
        })
    }

    /// Acquire a shared pending-login lease after verifying the exact pending
    /// incarnation under the registry file lock. Call before any managed-home
    /// effect for that login attempt.
    pub fn acquire_pending_login_lease(
        &self,
        provider_id: &str,
        account_id: &str,
        expected_incarnation: &str,
        auth_kind: AuthKind,
        material: StoredAccountMaterial,
    ) -> Result<super::use_lease::PendingLoginLease> {
        let _process = in_process_guard()?;
        let _registry = RegistryFileLock::acquire(&self.path)?;
        let document = self.read_document_under_lock()?;
        verify_pending_login_target(
            &document,
            provider_id,
            account_id,
            expected_incarnation,
            auth_kind,
            material,
        )?;
        let binding = super::use_lease::PendingLoginBinding {
            provider_id: provider_id.to_string(),
            account_id: account_id.to_string(),
            account_incarnation: expected_incarnation.to_string(),
        };
        super::use_lease::PendingLoginLease::acquire_while_registry_files_held(&self.path, &binding)
    }

    /// Atomically complete one pending account only when its incarnation and
    /// lifecycle binding still match the login attempt that finished OAuth.
    pub fn complete_pending_if_incarnation_matches(
        &self,
        provider_id: &str,
        account_id: &str,
        expected_incarnation: &str,
        auth_kind: AuthKind,
        material: StoredAccountMaterial,
    ) -> Result<()> {
        self.with_locked_mut(|document| {
            let account = document
                .accounts
                .iter_mut()
                .find(|account| account.provider_id == provider_id && account.id == account_id)
                .ok_or_else(|| Error::UnknownAccount(account_id.to_string()))?;
            if account.account_incarnation != expected_incarnation {
                return Err(Error::StaleAccount {
                    account_id: account_id.to_string(),
                });
            }
            if account.state != StoredAccountState::Pending {
                return Err(metadata_write_error(
                    provider_id,
                    format!("account `{account_id}` is not pending"),
                ));
            }
            if account.is_selected {
                return Err(metadata_write_error(
                    provider_id,
                    "login completion cannot change account selection",
                ));
            }
            let material_upgrade = is_oauth_vendor_home_upgrade(account, auth_kind, material);
            if account.auth_kind != auth_kind || (account.material != material && !material_upgrade)
            {
                return Err(metadata_write_error(
                    provider_id,
                    "stored account metadata does not match the login attempt",
                ));
            }
            account.material = material;
            account.state = StoredAccountState::Complete;
            Ok(())
        })
    }

    /// Atomically complete a login or in-place re-authentication when the
    /// account's incarnation and lifecycle binding still match.
    ///
    /// Promotes `Pending -> Complete` (preserving unselected) and preserves
    /// `Complete -> Complete` (preserving `is_selected` for re-authenticated
    /// accounts).
    pub fn complete_login_if_incarnation_matches(
        &self,
        provider_id: &str,
        account_id: &str,
        expected_incarnation: &str,
        auth_kind: AuthKind,
        material: StoredAccountMaterial,
    ) -> Result<()> {
        self.with_locked_mut(|document| {
            let account = document
                .accounts
                .iter_mut()
                .find(|account| account.provider_id == provider_id && account.id == account_id)
                .ok_or_else(|| Error::UnknownAccount(account_id.to_string()))?;
            if account.account_incarnation != expected_incarnation {
                return Err(Error::StaleAccount {
                    account_id: account_id.to_string(),
                });
            }
            match account.state {
                StoredAccountState::Pending => {
                    if account.is_selected {
                        return Err(metadata_write_error(
                            provider_id,
                            "login completion cannot change account selection",
                        ));
                    }
                }
                StoredAccountState::Complete => {}
                StoredAccountState::Deleting => {
                    return Err(metadata_write_error(
                        provider_id,
                        format!("account `{account_id}` is being deleted"),
                    ));
                }
            }
            let material_upgrade = is_oauth_vendor_home_upgrade(account, auth_kind, material);
            if account.auth_kind != auth_kind || (account.material != material && !material_upgrade)
            {
                return Err(metadata_write_error(
                    provider_id,
                    "stored account metadata does not match the login attempt",
                ));
            }
            account.material = material;
            account.state = StoredAccountState::Complete;
            Ok(())
        })
    }

    /// Complete and explicitly select a pending OAuth vendor home in one write.
    /// The validator must only inspect vendor state, never reenter the registry
    /// or launch login. Keep both the registry lock and exact-incarnation login
    /// lease through validation and the durable metadata replacement.
    pub(crate) fn complete_pending_oauth_vendor_home_and_select(
        &self,
        binding: &super::use_lease::PendingLoginBinding,
        validate: impl FnOnce(&StoredAccountMetadata, Option<&StoredAccountMetadata>) -> Result<()>,
    ) -> Result<SelectedAccountBinding> {
        let _process = in_process_guard()?;
        let _registry = RegistryFileLock::acquire(&self.path)?;
        let mut document = self.read_document_under_lock()?;
        verify_pending_login_target(
            &document,
            &binding.provider_id,
            &binding.account_id,
            &binding.account_incarnation,
            AuthKind::OAuth,
            StoredAccountMaterial::VendorHome,
        )?;
        let target = document
            .accounts
            .iter()
            .find(|account| {
                account.provider_id == binding.provider_id && account.id == binding.account_id
            })
            .ok_or_else(|| Error::UnknownAccount(binding.account_id.clone()))?;
        // Only this pending incarnation's material changes. Other accounts may
        // remain in use while the future selection changes to this account.
        refuse_account_authority_mutations(&self.path, target)?;
        let _login = super::use_lease::PendingLoginLease::acquire_while_registry_files_held(
            &self.path, binding,
        )?;
        let previous = document
            .accounts
            .iter()
            .find(|account| account.provider_id == binding.provider_id && account.is_selected);
        validate(target, previous)?;
        for account in document
            .accounts
            .iter_mut()
            .filter(|account| account.provider_id == binding.provider_id)
        {
            account.is_selected = account.id == binding.account_id;
            if account.is_selected {
                account.state = StoredAccountState::Complete;
            }
        }
        let revision = bump_selection_revision(&mut document, &binding.provider_id)?;
        let selected = binding_for_selection(&document, &binding.provider_id, revision)?;
        self.write_document(&document)?;
        Ok(selected)
    }

    pub fn add_with_secret(
        &self,
        provider_id: &str,
        account_id: &str,
        label: &str,
        auth_kind: AuthKind,
        secret: &Secret,
        credential_store: &dyn CredentialStore,
    ) -> Result<()> {
        let (account, _lease) = self.begin_add_with_lease(
            provider_id,
            account_id,
            label,
            auth_kind,
            StoredAccountMaterial::CredentialStore,
        )?;
        self.complete_pending_with_commit(
            provider_id,
            account_id,
            &account.account_incarnation,
            auth_kind,
            StoredAccountMaterial::CredentialStore,
            |_| credential_store.put(&SecretRef::for_account(provider_id, account_id), secret),
        )
    }

    pub fn select_complete(&self, provider_id: &str, account_id: &str) -> Result<()> {
        self.select_complete_revision(provider_id, account_id, None)?;
        Ok(())
    }

    pub fn select_complete_revision(
        &self,
        provider_id: &str,
        account_id: &str,
        expected_revision: Option<u64>,
    ) -> Result<SelectedAccountBinding> {
        self.select_complete_fenced(provider_id, account_id, None, expected_revision)
    }

    /// Select a complete account while atomically fencing on both optional
    /// `expected_incarnation` and optional `expected_revision` under the
    /// registry write lock.
    pub fn select_complete_fenced(
        &self,
        provider_id: &str,
        account_id: &str,
        expected_incarnation: Option<&str>,
        expected_revision: Option<u64>,
    ) -> Result<SelectedAccountBinding> {
        if let Some(expected) = expected_incarnation {
            if expected.trim().is_empty() {
                return Err(Error::StaleAccount {
                    account_id: account_id.to_string(),
                });
            }
        }
        self.with_locked_mut(|document| {
            validate_provider_use_leases(&self.path, provider_id)?;
            if let Some(expected) = expected_revision {
                if selection_revision_for(document, provider_id) != expected {
                    return Err(Error::StaleSelection {
                        provider: provider_id.to_string(),
                    });
                }
            }
            let target = document
                .accounts
                .iter()
                .find(|account| account.provider_id == provider_id && account.id == account_id);
            match target {
                Some(account) if account.state == StoredAccountState::Complete => {
                    if let Some(expected) = expected_incarnation {
                        if account.account_incarnation != expected {
                            return Err(Error::StaleAccount {
                                account_id: account_id.to_string(),
                            });
                        }
                    }
                }
                _ => {
                    return Err(if expected_incarnation.is_some() {
                        Error::StaleAccount {
                            account_id: account_id.to_string(),
                        }
                    } else {
                        Error::UnknownAccount(account_id.to_string())
                    });
                }
            }
            for account in document
                .accounts
                .iter_mut()
                .filter(|account| account.provider_id == provider_id)
            {
                account.is_selected = account.id == account_id;
            }
            let revision = bump_selection_revision(document, provider_id)?;
            binding_for_selection(document, provider_id, revision)
        })
    }

    pub fn selected(&self, provider_id: &str) -> Result<Option<StoredAccountMetadata>> {
        Ok(self.load()?.into_iter().find(|account| {
            account.provider_id == provider_id
                && account.state == StoredAccountState::Complete
                && account.is_selected
        }))
    }

    /// Atomically read both the currently selected complete account and the
    /// provider's selection revision under one registry lock so callers can
    /// validate the current selection and commit CAS against the exact revision
    /// they validated.
    pub fn selected_with_revision(
        &self,
        provider_id: &str,
    ) -> Result<(Option<StoredAccountMetadata>, u64)> {
        self.with_locked(|document| {
            let selected = document
                .accounts
                .iter()
                .find(|account| {
                    account.provider_id == provider_id
                        && account.state == StoredAccountState::Complete
                        && account.is_selected
                })
                .cloned();
            let revision = selection_revision_for(document, provider_id);
            Ok((selected, revision))
        })
    }

    pub fn selected_binding(&self, provider_id: &str) -> Result<Option<SelectedAccountBinding>> {
        self.with_locked(|document| Ok(selected_binding_from_document(document, provider_id)))
    }

    pub fn selection_revision(&self, provider_id: &str) -> Result<u64> {
        self.with_locked(|document| Ok(selection_revision_for(document, provider_id)))
    }

    pub fn complete(&self, provider_id: &str, account_id: &str) -> Result<StoredAccountMetadata> {
        self.load()?
            .into_iter()
            .find(|account| {
                account.provider_id == provider_id
                    && account.id == account_id
                    && account.state == StoredAccountState::Complete
            })
            .ok_or_else(|| Error::UnknownAccount(account_id.to_string()))
    }

    pub fn account(&self, provider_id: &str, account_id: &str) -> Result<StoredAccountMetadata> {
        self.load()?
            .into_iter()
            .find(|account| account.provider_id == provider_id && account.id == account_id)
            .ok_or_else(|| Error::UnknownAccount(account_id.to_string()))
    }

    pub fn begin_delete(&self, provider_id: &str, account_id: &str) -> Result<()> {
        self.with_locked_mut(|document| {
            let account = document
                .accounts
                .iter_mut()
                .find(|account| account.provider_id == provider_id && account.id == account_id)
                .ok_or_else(|| Error::UnknownAccount(account_id.to_string()))?;
            refuse_account_authority_mutations(&self.path, account)?;
            let was_selected = account.is_selected;
            account.state = StoredAccountState::Deleting;
            account.is_selected = false;
            if was_selected {
                bump_selection_revision(document, provider_id)?;
            }
            Ok(())
        })
    }

    pub fn finish_delete(&self, provider_id: &str, account_id: &str) -> Result<()> {
        self.with_locked_mut(|document| {
            let account = document
                .accounts
                .iter()
                .find(|account| account.provider_id == provider_id && account.id == account_id)
                .ok_or_else(|| Error::UnknownAccount(account_id.to_string()))?;
            refuse_account_authority_mutations(&self.path, account)?;
            let before = document.accounts.len();
            document.accounts.retain(|account| {
                !(account.provider_id == provider_id
                    && account.id == account_id
                    && account.state == StoredAccountState::Deleting)
            });
            if document.accounts.len() == before {
                return Err(Error::UnknownAccount(account_id.to_string()));
            }
            Ok(())
        })
    }

    pub fn delete(
        &self,
        provider_id: &str,
        account_id: &str,
        credential_store: Option<&dyn CredentialStore>,
    ) -> Result<()> {
        self.begin_delete(provider_id, account_id)?;
        let account = self
            .load()?
            .into_iter()
            .find(|account| account.provider_id == provider_id && account.id == account_id)
            .ok_or_else(|| Error::UnknownAccount(account_id.to_string()))?;
        if account.material == StoredAccountMaterial::CredentialStore {
            let store = credential_store.ok_or_else(|| {
                Error::CredentialStoreUnavailable(
                    "deleting this account requires its credential store".to_string(),
                )
            })?;
            store.delete(&SecretRef::for_account(provider_id, account_id))?;
        }
        self.finish_delete(provider_id, account_id)
    }

    pub fn recover(&self, credential_store: Option<&dyn CredentialStore>) -> Result<()> {
        self.with_locked_mut(|document| {
            for account in document
                .accounts
                .iter()
                .filter(|account| account.state != StoredAccountState::Complete)
            {
                if account.state == StoredAccountState::Pending
                    && account.material == StoredAccountMaterial::VendorHome
                {
                    continue;
                }
                refuse_account_authority_mutations(&self.path, account)?;
            }

            let mut changed = false;
            for account in document
                .accounts
                .iter()
                .filter(|account| account.state != StoredAccountState::Complete)
            {
                if account.state == StoredAccountState::Pending
                    && account.material == StoredAccountMaterial::VendorHome
                {
                    continue;
                }
                if account.material == StoredAccountMaterial::CredentialStore {
                    let store = credential_store.ok_or_else(|| {
                        Error::CredentialStoreUnavailable(
                            "recovering account metadata requires its credential store".to_string(),
                        )
                    })?;
                    store.delete(&SecretRef::for_account(&account.provider_id, &account.id))?;
                }
                changed = true;
            }
            if changed {
                document.accounts.retain(|account| {
                    account.state == StoredAccountState::Complete
                        || (account.state == StoredAccountState::Pending
                            && account.material == StoredAccountMaterial::VendorHome)
                });
            }
            Ok(())
        })
    }

    pub fn acquire_selected_use(
        &self,
        expected: &SelectedAccountBinding,
    ) -> Result<SelectedUseLease> {
        self.acquire_selected_use_snapshot(expected)
            .map(|(lease, _account)| lease)
    }

    /// Lease the exact account a launch froze, WITHOUT changing the provider's
    /// selection. The selected account leases exactly as
    /// [`Self::acquire_selected_use`]. Under the `Auto` policy with several
    /// complete accounts, a non-selected sibling is leased in place when the
    /// selection revision the launch carries is still the current one, so a
    /// launch never promotes its account or bumps the provider selection
    /// revision. `Pinned` and single-account providers stay strict.
    pub fn acquire_launch_use(
        &self,
        expected: &SelectedAccountBinding,
    ) -> Result<SelectedUseLease> {
        self.acquire_launch_use_snapshot(expected)
            .map(|(lease, _account)| lease)
    }

    /// [`Self::acquire_launch_use`] returning the metadata frozen with the lease.
    ///
    /// The provider selection revision, the provider's selection policy, the
    /// complete-account count and the exact account incarnation are all
    /// validated inside the SAME registry lock acquisition that takes the
    /// lease, so a concurrent selection change can never admit a stale launch.
    ///
    /// The selection-policy lock is taken after the registry lock (the only
    /// allowed order, see `account_selection`) and held through the lease, so
    /// a concurrent pin can never land between the policy check and the
    /// lease. An active pin must name the exact account on every path,
    /// including the exact-selected one.
    pub(crate) fn acquire_launch_use_snapshot(
        &self,
        expected: &SelectedAccountBinding,
    ) -> Result<(SelectedUseLease, StoredAccountMetadata)> {
        let _process = in_process_guard()?;
        let _registry = RegistryFileLock::acquire(&self.path)?;
        let (_policy_lock, policy) = match self.path.parent() {
            Some(data_dir) => {
                let (lock, policy) =
                    crate::account_selection::locked_policy_for(data_dir, &expected.provider_id)?;
                (Some(lock), policy)
            }
            None => (
                None,
                crate::account_selection::ProviderSelectionPolicy::auto(&expected.provider_id),
            ),
        };
        if policy.mode == crate::account_selection::AccountSelectionMode::Pinned
            && policy.pinned_account_id.as_deref() != Some(expected.account_id.as_str())
        {
            return Err(Error::StaleSelection {
                provider: expected.provider_id.clone(),
            });
        }
        let document = self.read_document_under_lock()?;
        let selected = selected_binding_from_document(&document, &expected.provider_id);
        if selected.as_ref() == Some(expected) {
            return self.lease_exact_account_under_lock(&document, expected);
        }
        if policy.mode == crate::account_selection::AccountSelectionMode::Auto
            && exact_sibling_launch_allowed(&document, selected.as_ref(), expected)
        {
            return self.lease_exact_account_under_lock(&document, expected);
        }
        Err(strict_selection_mismatch(selected.as_ref(), expected))
    }

    /// Lease one exact complete account incarnation of `document`, which the
    /// caller read while holding the registry lock it still holds.
    fn lease_exact_account_under_lock(
        &self,
        document: &StoredAccountsDocument,
        expected: &SelectedAccountBinding,
    ) -> Result<(SelectedUseLease, StoredAccountMetadata)> {
        let account = document
            .accounts
            .iter()
            .find(|account| {
                account.provider_id == expected.provider_id && account.id == expected.account_id
            })
            .ok_or_else(|| Error::UnknownAccount(expected.account_id.clone()))?;
        if account.state != StoredAccountState::Complete {
            return Err(Error::UnknownAccount(expected.account_id.clone()));
        }
        if account.account_incarnation != expected.account_incarnation {
            return Err(Error::StaleAccount {
                account_id: expected.account_id.clone(),
            });
        }
        let lease = SelectedUseLease::acquire_while_registry_held(&self.path, expected)?;
        Ok((lease, account.clone()))
    }

    /// Freeze launch metadata with the selection validation and lease acquisition.
    pub(crate) fn acquire_selected_use_snapshot(
        &self,
        expected: &SelectedAccountBinding,
    ) -> Result<(SelectedUseLease, StoredAccountMetadata)> {
        self.acquire_selected_use_snapshot_impl(expected, None)
    }

    /// Freeze metadata with selection validation and lease acquisition bounded by
    /// an absolute `deadline`, returning [`Error::AccountAuthorityBusy`] if an
    /// exclusive lock/lease prevents acquisition before `deadline`.
    pub(crate) fn acquire_selected_use_snapshot_with_deadline(
        &self,
        expected: &SelectedAccountBinding,
        deadline: std::time::Instant,
    ) -> Result<(SelectedUseLease, StoredAccountMetadata)> {
        self.acquire_selected_use_snapshot_impl(expected, Some(deadline))
    }

    /// Atomically read the currently selected complete account for `provider_id`
    /// and acquire a shared [`SelectedUseLease`] under a single absolute
    /// `deadline` covering the in-process guard, registry file lock, and use
    /// lease. Returns [`Error::AccountAuthorityBusy`] if any lock/lease cannot
    /// be acquired before `deadline`.
    pub(crate) fn acquire_current_selected_use_snapshot_with_deadline(
        &self,
        provider_id: &str,
        deadline: std::time::Instant,
    ) -> Result<(SelectedUseLease, StoredAccountMetadata)> {
        let _process = in_process_guard_until(deadline)?;
        let _registry = RegistryFileLock::acquire_until(&self.path, deadline)?;
        let document = self.read_document_under_lock()?;
        let binding = selected_binding_from_document(&document, provider_id)
            .ok_or_else(|| Error::NoSelectedAccount(provider_id.to_owned()))?;
        let account = document
            .accounts
            .iter()
            .find(|account| {
                account.provider_id == binding.provider_id && account.id == binding.account_id
            })
            .ok_or_else(|| Error::UnknownAccount(binding.account_id.clone()))?;
        if account.state != StoredAccountState::Complete {
            return Err(Error::UnknownAccount(binding.account_id.clone()));
        }
        if account.account_incarnation != binding.account_incarnation {
            return Err(Error::StaleAccount {
                account_id: binding.account_id.clone(),
            });
        }
        let lease =
            SelectedUseLease::acquire_while_registry_held_until(&self.path, &binding, deadline)?;
        Ok((lease, account.clone()))
    }

    fn acquire_selected_use_snapshot_impl(
        &self,
        expected: &SelectedAccountBinding,
        deadline: Option<std::time::Instant>,
    ) -> Result<(SelectedUseLease, StoredAccountMetadata)> {
        let _process = match deadline {
            Some(deadline) => in_process_guard_until(deadline)?,
            None => in_process_guard()?,
        };
        let _registry = match deadline {
            Some(deadline) => RegistryFileLock::acquire_until(&self.path, deadline)?,
            None => RegistryFileLock::acquire(&self.path)?,
        };
        let document = self.read_document_under_lock()?;
        let binding = selected_binding_from_document(&document, &expected.provider_id);
        if binding.as_ref() != Some(expected) {
            return Err(strict_selection_mismatch(binding.as_ref(), expected));
        }
        let account = document
            .accounts
            .iter()
            .find(|account| {
                account.provider_id == expected.provider_id && account.id == expected.account_id
            })
            .ok_or_else(|| Error::UnknownAccount(expected.account_id.clone()))?;
        if account.state != StoredAccountState::Complete {
            return Err(Error::UnknownAccount(expected.account_id.clone()));
        }
        if account.account_incarnation != expected.account_incarnation {
            return Err(Error::StaleAccount {
                account_id: expected.account_id.clone(),
            });
        }
        let lease = match deadline {
            Some(deadline) => {
                SelectedUseLease::acquire_while_registry_held_until(&self.path, expected, deadline)?
            }
            None => SelectedUseLease::acquire_while_registry_held(&self.path, expected)?,
        };
        Ok((lease, account.clone()))
    }

    /// Acquire a shared use lease on one exact complete account incarnation,
    /// whether or not the account is the provider's selected account.
    ///
    /// Fails with [`Error::UnknownAccount`] when the account is absent or not
    /// `Complete` and with [`Error::StaleAccount`] when it was replaced and no
    /// longer matches `expected_incarnation`. Leases on different accounts of
    /// the same provider are independent, so they can be held concurrently.
    pub fn acquire_account_use(
        &self,
        provider_id: &str,
        account_id: &str,
        expected_incarnation: &str,
    ) -> Result<SelectedUseLease> {
        self.acquire_account_use_impl(provider_id, account_id, expected_incarnation, None)
            .map(|(lease, _account)| lease)
    }

    /// [`Self::acquire_account_use`] optionally bounded by an absolute
    /// `deadline` and returning the metadata frozen together with the lease.
    pub(crate) fn acquire_account_use_snapshot(
        &self,
        provider_id: &str,
        account_id: &str,
        expected_incarnation: &str,
        deadline: Option<std::time::Instant>,
    ) -> Result<(SelectedUseLease, StoredAccountMetadata)> {
        self.acquire_account_use_impl(provider_id, account_id, expected_incarnation, deadline)
    }

    fn acquire_account_use_impl(
        &self,
        provider_id: &str,
        account_id: &str,
        expected_incarnation: &str,
        deadline: Option<std::time::Instant>,
    ) -> Result<(SelectedUseLease, StoredAccountMetadata)> {
        let _process = match deadline {
            Some(deadline) => in_process_guard_until(deadline)?,
            None => in_process_guard()?,
        };
        let _registry = match deadline {
            Some(deadline) => RegistryFileLock::acquire_until(&self.path, deadline)?,
            None => RegistryFileLock::acquire(&self.path)?,
        };
        let document = self.read_document_under_lock()?;
        let account = document
            .accounts
            .iter()
            .find(|account| account.provider_id == provider_id && account.id == account_id)
            .ok_or_else(|| Error::UnknownAccount(account_id.to_string()))?;
        if account.state != StoredAccountState::Complete {
            return Err(Error::UnknownAccount(account_id.to_string()));
        }
        if account.account_incarnation != expected_incarnation {
            return Err(Error::StaleAccount {
                account_id: account_id.to_string(),
            });
        }
        let binding = SelectedAccountBinding {
            provider_id: account.provider_id.clone(),
            account_id: account.id.clone(),
            account_incarnation: account.account_incarnation.clone(),
            selection_revision: selection_revision_for(&document, provider_id),
        };
        let lease = match deadline {
            Some(deadline) => {
                SelectedUseLease::acquire_while_registry_held_until(&self.path, &binding, deadline)?
            }
            None => SelectedUseLease::acquire_while_registry_held(&self.path, &binding)?,
        };
        Ok((lease, account.clone()))
    }

    /// Shared lease for one complete account incarnation, whether or not it is selected.
    /// The registry lock is released before the lease is returned.
    pub(crate) fn acquire_complete_account_use(
        &self,
        provider_id: &str,
        account_id: &str,
    ) -> Result<(SelectedUseLease, StoredAccountMetadata)> {
        self.acquire_complete_account_lease(provider_id, account_id, false)
    }

    #[cfg(unix)]
    pub(crate) fn acquire_complete_account_catalog_refresh(
        &self,
        provider_id: &str,
        account_id: &str,
    ) -> Result<(SelectedUseLease, StoredAccountMetadata)> {
        self.acquire_complete_account_lease(provider_id, account_id, true)
    }

    fn acquire_complete_account_lease(
        &self,
        provider_id: &str,
        account_id: &str,
        exclusive: bool,
    ) -> Result<(SelectedUseLease, StoredAccountMetadata)> {
        let _process = in_process_guard()?;
        let _registry = RegistryFileLock::acquire(&self.path)?;
        let document = self.read_document_under_lock()?;
        let account = document
            .accounts
            .iter()
            .find(|account| account.provider_id == provider_id && account.id == account_id)
            .ok_or_else(|| Error::UnknownAccount(account_id.to_string()))?;
        if account.state != StoredAccountState::Complete {
            return Err(Error::UnknownAccount(account_id.to_string()));
        }
        let binding = SelectedAccountBinding {
            provider_id: account.provider_id.clone(),
            account_id: account.id.clone(),
            account_incarnation: account.account_incarnation.clone(),
            selection_revision: selection_revision_for(&document, provider_id),
        };
        let lease = if exclusive {
            SelectedUseLease::acquire_exclusive_while_registry_held(&self.path, &binding)?
        } else {
            SelectedUseLease::acquire_while_registry_held(&self.path, &binding)?
        };
        Ok((lease, account.clone()))
    }

    fn update_account(
        &self,
        provider_id: &str,
        account_id: &str,
        update: impl FnOnce(&mut StoredAccountMetadata) -> Result<()>,
    ) -> Result<()> {
        self.with_locked_mut(|document| {
            let account = document
                .accounts
                .iter_mut()
                .find(|account| account.provider_id == provider_id && account.id == account_id)
                .ok_or_else(|| Error::UnknownAccount(account_id.to_string()))?;
            update(account)
        })
    }

    fn with_locked<R>(
        &self,
        reader: impl FnOnce(&StoredAccountsDocument) -> Result<R>,
    ) -> Result<R> {
        let _process = in_process_guard()?;
        let _file = RegistryFileLock::acquire(&self.path)?;
        let document = self.read_document_under_lock()?;
        reader(&document)
    }

    fn with_locked_mut<R>(
        &self,
        mutator: impl FnOnce(&mut StoredAccountsDocument) -> Result<R>,
    ) -> Result<R> {
        let _process = in_process_guard()?;
        let _file = RegistryFileLock::acquire(&self.path)?;
        let mut document = self.read_document_under_lock()?;
        let result = mutator(&mut document)?;
        self.write_document(&document)?;
        Ok(result)
    }

    fn read_document_under_lock(&self) -> Result<StoredAccountsDocument> {
        let bytes = match fs::read(&self.path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(StoredAccountsDocument::default());
            }
            Err(error) => return Err(crate::fsx::io_at(&self.path, error)),
        };
        let migrated_from_v1 =
            document_schema_version(&bytes)? == super::document::STORED_ACCOUNTS_VERSION_V1;
        let document = parse_document_bytes(&bytes).map_err(|error| match error {
            Error::ConfigRead { provider, reason } => Error::ConfigRead {
                provider,
                reason: format!("{}: {reason}", self.path.display()),
            },
            other => other,
        })?;
        validate_document(&document).map_err(|error| Error::ConfigRead {
            provider: "account-metadata".to_string(),
            reason: format!("{} is inconsistent: {error}", self.path.display()),
        })?;
        if migrated_from_v1 {
            self.write_document(&document)?;
        }
        Ok(document)
    }

    fn write_document(&self, document: &StoredAccountsDocument) -> Result<()> {
        validate_document(document)?;
        if document.schema_version != STORED_ACCOUNTS_VERSION {
            return Err(Error::ConfigWrite {
                provider: "account-metadata".to_string(),
                reason: format!(
                    "refusing to write unsupported schema version {}",
                    document.schema_version
                ),
            });
        }
        if let Some(parent) = self.path.parent() {
            crate::fsx::create_dir_all_private(parent)?;
        }
        let mut bytes = serde_json::to_vec_pretty(document)?;
        bytes.push(b'\n');
        crate::fsx::write_atomic(&self.path, &bytes)
    }

    fn accounts_share_directory(
        &self,
        provider_id: &str,
        left_id: &str,
        right_id: &str,
    ) -> Result<bool> {
        let Some(data_dir) = self.path.parent() else {
            return Ok(false);
        };
        let left = data_dir.join("accounts").join(provider_id).join(left_id);
        let right = data_dir.join("accounts").join(provider_id).join(right_id);
        directories_share_identity_checked(&left, &right).map_err(|error| {
            metadata_write_error(
                provider_id,
                format!(
                    "could not verify backing directory uniqueness ({})",
                    error.kind()
                ),
            )
        })
    }
}

fn snapshot_error(reason: &str) -> Error {
    Error::ConfigRead {
        provider: "account-metadata".to_string(),
        reason: reason.to_string(),
    }
}

fn document_schema_version(bytes: &[u8]) -> Result<u32> {
    let value: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|error| Error::ConfigRead {
            provider: "account-metadata".to_string(),
            reason: format!("metadata is not valid JSON: {error}"),
        })?;
    value
        .get("schemaVersion")
        .and_then(|field| field.as_u64())
        .ok_or_else(|| Error::ConfigRead {
            provider: "account-metadata".to_string(),
            reason: "metadata is missing schemaVersion".to_string(),
        })
        .map(|version| version as u32)
}

/// The strict error for a launch whose frozen binding is not the provider's
/// current selected binding.
/// Whether `expected` names a non-selected sibling a multi-account `Auto`
/// launch may lease in place: the provider selection revision is exactly the
/// one the launch froze (whether or not a default account is selected) and the
/// provider has at least two complete accounts. The caller holds the registry
/// lock over `document` and has already checked the `Auto` policy under the
/// selection-policy lock.
fn exact_sibling_launch_allowed(
    document: &StoredAccountsDocument,
    selected: Option<&SelectedAccountBinding>,
    expected: &SelectedAccountBinding,
) -> bool {
    let provider = expected.provider_id.as_str();
    if selected.is_some_and(|selected| selected.account_id == expected.account_id) {
        return false;
    }
    if selection_revision_for(document, provider) != expected.selection_revision {
        return false;
    }
    document
        .accounts
        .iter()
        .filter(|account| {
            account.provider_id == provider && account.state == StoredAccountState::Complete
        })
        .count()
        >= 2
}

fn strict_selection_mismatch(
    selected: Option<&SelectedAccountBinding>,
    expected: &SelectedAccountBinding,
) -> Error {
    let Some(binding) = selected else {
        return Error::NoSelectedAccount(expected.provider_id.clone());
    };
    if binding.selection_revision != expected.selection_revision {
        return Error::StaleSelection {
            provider: expected.provider_id.clone(),
        };
    }
    if binding.account_incarnation != expected.account_incarnation {
        return Error::StaleAccount {
            account_id: expected.account_id.clone(),
        };
    }
    if binding.account_id != expected.account_id {
        return Error::UnknownAccount(expected.account_id.clone());
    }
    Error::StaleSelection {
        provider: expected.provider_id.clone(),
    }
}

fn selected_binding_from_document(
    document: &StoredAccountsDocument,
    provider_id: &str,
) -> Option<SelectedAccountBinding> {
    let account = document.accounts.iter().find(|account| {
        account.provider_id == provider_id
            && account.state == StoredAccountState::Complete
            && account.is_selected
    })?;
    Some(SelectedAccountBinding {
        provider_id: provider_id.to_string(),
        account_id: account.id.clone(),
        account_incarnation: account.account_incarnation.clone(),
        selection_revision: selection_revision_for(document, provider_id),
    })
}

fn binding_for_selection(
    document: &StoredAccountsDocument,
    provider_id: &str,
    revision: u64,
) -> Result<SelectedAccountBinding> {
    let account = document
        .accounts
        .iter()
        .find(|account| {
            account.provider_id == provider_id
                && account.state == StoredAccountState::Complete
                && account.is_selected
        })
        .ok_or_else(|| Error::UnknownAccount(provider_id.to_string()))?;
    Ok(SelectedAccountBinding {
        provider_id: provider_id.to_string(),
        account_id: account.id.clone(),
        account_incarnation: account.account_incarnation.clone(),
        selection_revision: revision,
    })
}

fn in_process_guard() -> Result<MutexGuard<'static, ()>> {
    STORED_ACCOUNTS_IN_PROCESS_LOCK.lock().map_err(|_| {
        Error::Io(std::io::Error::other(
            "stored-account metadata lock is poisoned",
        ))
    })
}

fn in_process_guard_until(deadline: std::time::Instant) -> Result<MutexGuard<'static, ()>> {
    loop {
        match STORED_ACCOUNTS_IN_PROCESS_LOCK.try_lock() {
            Ok(guard) => return Ok(guard),
            Err(std::sync::TryLockError::WouldBlock) => {
                let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                if remaining.is_zero() {
                    return Err(Error::AccountAuthorityBusy {
                        reason: "stored-account in-process registry lock timed out".to_string(),
                    });
                }
                std::thread::sleep(remaining.min(std::time::Duration::from_millis(10)));
            }
            Err(std::sync::TryLockError::Poisoned(_)) => {
                return Err(Error::Io(std::io::Error::other(
                    "stored-account metadata lock is poisoned",
                )));
            }
        }
    }
}

fn verify_pending_login_target(
    document: &StoredAccountsDocument,
    provider_id: &str,
    account_id: &str,
    expected_incarnation: &str,
    auth_kind: AuthKind,
    material: StoredAccountMaterial,
) -> Result<()> {
    let account = document
        .accounts
        .iter()
        .find(|account| account.provider_id == provider_id && account.id == account_id)
        .ok_or_else(|| Error::UnknownAccount(account_id.to_string()))?;
    if account.account_incarnation != expected_incarnation {
        return Err(Error::StaleAccount {
            account_id: account_id.to_string(),
        });
    }
    if account.state != StoredAccountState::Pending {
        return Err(metadata_write_error(
            provider_id,
            format!("account `{account_id}` is not pending"),
        ));
    }
    if account.is_selected {
        return Err(metadata_write_error(
            provider_id,
            "pending login cannot proceed for a selected account",
        ));
    }
    if account.auth_kind != auth_kind || account.material != material {
        return Err(metadata_write_error(
            provider_id,
            "stored account metadata does not match the login attempt",
        ));
    }
    Ok(())
}

fn metadata_if_exists(path: &Path) -> std::io::Result<Option<fs::Metadata>> {
    match fs::metadata(path) {
        Ok(meta) => Ok(Some(meta)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

#[cfg(not(any(unix, windows)))]
fn canonicalize_if_exists(path: &Path) -> std::io::Result<Option<PathBuf>> {
    match fs::canonicalize(path) {
        Ok(canon) => Ok(Some(canon)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn directories_share_identity_checked(left: &Path, right: &Path) -> std::io::Result<bool> {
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
    #[cfg(windows)]
    {
        let left_meta = metadata_if_exists(left)?;
        let right_meta = metadata_if_exists(right)?;
        if left_meta.is_none() || right_meta.is_none() {
            return Ok(false);
        }
        same_file::is_same_file(left, right)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let left_canon = canonicalize_if_exists(left)?;
        let right_canon = canonicalize_if_exists(right)?;
        Ok(match (left_canon, right_canon) {
            (Some(l), Some(r)) => l == r,
            _ => false,
        })
    }
}

#[cfg(test)]
#[path = "registry_lease_tests.rs"]
mod lease_tests;

#[cfg(test)]
mod pending_login_tests {
    use super::*;
    use crate::model::AuthKind;

    #[test]
    fn snapshot_reads_selection_without_registry_or_use_lock_files() {
        let (dir, registry) = registry();
        assert!(registry
            .selected_account_snapshot("codex-cli")
            .unwrap()
            .is_none());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
        let account = StoredAccountMetadata {
            id: "work".into(),
            provider_id: "codex-cli".into(),
            label: "Work".into(),
            auth_kind: AuthKind::OAuth,
            state: StoredAccountState::Complete,
            material: StoredAccountMaterial::VendorHome,
            is_selected: true,
            account_incarnation: new_account_incarnation(),
        };
        let document = StoredAccountsDocument {
            accounts: vec![account.clone()],
            ..StoredAccountsDocument::default()
        };
        let bytes = serde_json::to_vec(&document).unwrap();
        fs::write(registry.metadata_path(), &bytes).unwrap();
        assert_eq!(
            registry.selected_account_snapshot("codex-cli").unwrap(),
            Some(account)
        );
        assert_eq!(fs::read(registry.metadata_path()).unwrap(), bytes);
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    fn registry() -> (tempfile::TempDir, StoredAccountRegistry) {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("stored-accounts.json");
        (dir, StoredAccountRegistry::new(path))
    }

    #[test]
    fn atomic_completion_holds_pending_lease_and_failed_validation_preserves_document() {
        let (_dir, registry) = registry();
        let account = registry
            .begin_add(
                "grok-cli",
                "work",
                "Work",
                AuthKind::OAuth,
                StoredAccountMaterial::VendorHome,
            )
            .unwrap();
        let before = fs::read(registry.metadata_path()).unwrap();
        let binding = super::super::use_lease::PendingLoginBinding {
            provider_id: account.provider_id.clone(),
            account_id: account.id.clone(),
            account_incarnation: account.account_incarnation.clone(),
        };
        let result = registry.complete_pending_oauth_vendor_home_and_select(
            &binding,
            |pending, previous| {
                assert_eq!(pending.account_incarnation, binding.account_incarnation);
                assert!(previous.is_none());
                // This inspects the real lease files without reentering the registry.
                assert!(matches!(
                    refuse_account_authority_mutations(registry.metadata_path(), pending),
                    Err(Error::AccountAuthorityBusy { .. })
                ));
                Err(metadata_write_error("grok-cli", "FAKE-validator-refusal"))
            },
        );
        assert!(result.is_err());
        assert_eq!(fs::read(registry.metadata_path()).unwrap(), before);
        refuse_account_authority_mutations(registry.metadata_path(), &account).unwrap();
    }

    #[test]
    fn fresh_home_preparation_holds_exact_identity_and_registry_lock_before_publication() {
        use fs2::FileExt;
        let contention_code = fs2::lock_contended_error()
            .raw_os_error()
            .expect("fs2 provides a native lock-contention code");
        #[cfg(windows)]
        assert_eq!(contention_code, 33, "Windows ERROR_LOCK_VIOLATION");
        let (_dir, registry) = registry();
        let result: Result<()> =
            registry.prepare_pending_oauth_vendor_home("grok-cli", "work", |pending| {
                assert_eq!(pending.state, StoredAccountState::Pending);
                assert!(!pending.is_selected);
                let binding = SelectedAccountBinding {
                    provider_id: pending.provider_id.clone(),
                    account_id: pending.id.clone(),
                    account_incarnation: pending.account_incarnation.clone(),
                    selection_revision: 0,
                };
                let lease_path =
                    super::super::use_lease::use_lock_path(registry.metadata_path(), &binding)?;
                let lease_file = fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(lease_path)?;
                let lease_error = FileExt::try_lock_exclusive(&lease_file).unwrap_err();
                assert_eq!(lease_error.raw_os_error(), Some(contention_code));
                let registry_path =
                    super::super::lock::registry_lock_path(registry.metadata_path());
                let registry_file = fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(registry_path)?;
                let registry_error = FileExt::try_lock_exclusive(&registry_file).unwrap_err();
                assert_eq!(registry_error.raw_os_error(), Some(contention_code));
                assert!(
                    !registry.metadata_path().exists(),
                    "pending row published before fresh-home reservation"
                );
                Err(metadata_write_error("grok-cli", "FAKE-reservation-refusal"))
            });
        assert!(result.is_err());
        assert!(!registry.metadata_path().exists());
        validate_provider_use_leases(registry.metadata_path(), "grok-cli").unwrap();
    }

    #[test]
    fn pending_login_lease_blocks_delete_until_released() {
        let (_dir, registry) = registry();
        let account = registry
            .begin_add(
                "gemini-cli",
                "work",
                "Work",
                AuthKind::OAuth,
                StoredAccountMaterial::VendorHome,
            )
            .expect("begin");
        let lease = registry
            .acquire_pending_login_lease(
                "gemini-cli",
                "work",
                &account.account_incarnation,
                AuthKind::OAuth,
                StoredAccountMaterial::VendorHome,
            )
            .expect("lease");
        assert!(registry.begin_delete("gemini-cli", "work").is_err());
        drop(lease);
        registry.begin_delete("gemini-cli", "work").expect("delete");
    }

    #[test]
    fn stale_incarnation_completion_does_not_complete_replaced_row() {
        let (_dir, registry) = registry();
        let first = registry
            .begin_add(
                "gemini-cli",
                "work",
                "Work",
                AuthKind::OAuth,
                StoredAccountMaterial::VendorHome,
            )
            .expect("begin");
        let old_incarnation = first.account_incarnation.clone();
        registry.begin_delete("gemini-cli", "work").expect("delete");
        registry
            .finish_delete("gemini-cli", "work")
            .expect("finish");
        let second = registry
            .begin_add(
                "gemini-cli",
                "work",
                "Work",
                AuthKind::OAuth,
                StoredAccountMaterial::VendorHome,
            )
            .expect("readd");
        assert_ne!(second.account_incarnation, old_incarnation);
        assert!(matches!(
            registry.complete_pending_if_incarnation_matches(
                "gemini-cli",
                "work",
                &old_incarnation,
                AuthKind::OAuth,
                StoredAccountMaterial::VendorHome,
            ),
            Err(Error::StaleAccount { .. })
        ));
        registry
            .complete_pending_if_incarnation_matches(
                "gemini-cli",
                "work",
                &second.account_incarnation,
                AuthKind::OAuth,
                StoredAccountMaterial::VendorHome,
            )
            .expect("complete new");
        let row = registry.account("gemini-cli", "work").expect("row");
        assert_eq!(row.state, StoredAccountState::Complete);
        assert_eq!(row.account_incarnation, second.account_incarnation);
        assert!(!row.is_selected);
    }

    #[test]
    fn cleanup_runs_only_after_the_lease_check_and_a_failed_cleanup_keeps_the_entry() {
        let (_dir, registry) = registry();
        let (first, lease) = registry
            .begin_add_with_lease(
                "gemini-cli",
                "work",
                "Work",
                AuthKind::ApiKey,
                StoredAccountMaterial::CredentialStore,
            )
            .expect("begin with lease");
        let incarnation = first.account_incarnation.clone();

        let cleanup_ran = std::cell::Cell::new(false);
        let busy = registry.delete_hybrid_cleanup_then_commit(
            "gemini-cli",
            "work",
            Some(&incarnation),
            |_| Ok(()),
            |_| {
                cleanup_ran.set(true);
                Ok(())
            },
            |_| Ok(()),
        );
        assert!(
            matches!(busy, Err(Error::AccountAuthorityBusy { .. })),
            "expected AccountAuthorityBusy, got {busy:?}"
        );
        assert!(!cleanup_ran.get(), "a busy account is never cleaned up");
        drop(lease);

        let failed = registry.delete_hybrid_cleanup_then_commit(
            "gemini-cli",
            "work",
            Some(&incarnation),
            |_| Ok(()),
            |_| {
                Err(Error::ConfigWrite {
                    provider: "gemini-cli".to_owned(),
                    reason: "cleanup failed".to_owned(),
                })
            },
            |_| Ok(()),
        );
        assert!(failed.is_err());
        let row = registry
            .account("gemini-cli", "work")
            .expect("the entry stays so a retry can finish the cleanup");
        assert_eq!(
            row.state,
            StoredAccountState::Deleting,
            "a failed cleanup leaves the account inactive (Deleting), never active"
        );
        assert!(!row.is_selected);
        let deleted = registry
            .delete_hybrid_cleanup_then_commit(
                "gemini-cli",
                "work",
                Some(&incarnation),
                |_| Ok(()),
                |_| Ok(()),
                |_| Ok(()),
            )
            .expect("retry succeeds");
        assert_eq!(deleted, incarnation);
        assert!(registry.account("gemini-cli", "work").is_err());
    }

    #[test]
    fn begin_add_with_lease_blocks_delete_and_stale_commit_never_overwrites_replacement() {
        let (_dir, registry) = registry();
        let (first, lease) = registry
            .begin_add_with_lease(
                "gemini-cli",
                "work",
                "Work",
                AuthKind::ApiKey,
                StoredAccountMaterial::CredentialStore,
            )
            .expect("begin with lease");
        let old_incarnation = first.account_incarnation.clone();

        // While the pending lease is held, deletion must be rejected as busy.
        let busy = registry.delete_hybrid_under_lock(
            "gemini-cli",
            "work",
            Some(&old_incarnation),
            |_| Ok(()),
            |_| Ok(()),
        );
        assert!(
            matches!(busy, Err(Error::AccountAuthorityBusy { .. })),
            "expected AccountAuthorityBusy, got {busy:?}"
        );

        drop(lease);
        let deleted = registry
            .delete_hybrid_under_lock(
                "gemini-cli",
                "work",
                Some(&old_incarnation),
                |_| Ok(()),
                |_| Ok(()),
            )
            .expect("delete after lease release");
        assert_eq!(deleted, old_incarnation);

        let (replacement, replacement_lease) = registry
            .begin_add_with_lease(
                "gemini-cli",
                "work",
                "Work",
                AuthKind::ApiKey,
                StoredAccountMaterial::CredentialStore,
            )
            .expect("recreate");
        assert_ne!(replacement.account_incarnation, old_incarnation);

        // Stale provisioning commit must reject with StaleAccount without invoking commit_material.
        let mut commit_invoked = false;
        let stale = registry.complete_pending_with_commit(
            "gemini-cli",
            "work",
            &old_incarnation,
            AuthKind::ApiKey,
            StoredAccountMaterial::CredentialStore,
            |_| {
                commit_invoked = true;
                Ok(())
            },
        );
        assert!(matches!(stale, Err(Error::StaleAccount { .. })));
        assert!(!commit_invoked, "stale commit must never write material");

        // Stale delete against replacement incarnation must fail closed without touching callbacks.
        let mut validated = false;
        let mut removed = false;
        let stale_delete = registry.delete_hybrid_under_lock(
            "gemini-cli",
            "work",
            Some(&old_incarnation),
            |_| {
                validated = true;
                Ok(())
            },
            |_| {
                removed = true;
                Ok(())
            },
        );
        assert!(matches!(stale_delete, Err(Error::StaleAccount { .. })));
        assert!(!validated && !removed);

        registry
            .complete_pending_with_commit(
                "gemini-cli",
                "work",
                &replacement.account_incarnation,
                AuthKind::ApiKey,
                StoredAccountMaterial::CredentialStore,
                |_| Ok(()),
            )
            .expect("complete replacement");
        drop(replacement_lease);
        let final_row = registry.account("gemini-cli", "work").expect("final row");
        assert_eq!(final_row.state, StoredAccountState::Complete);
        assert_eq!(
            final_row.account_incarnation,
            replacement.account_incarnation
        );
    }

    #[cfg(unix)]
    #[test]
    fn directories_share_identity_propagates_errors_in_both_argument_orders() {
        let dir = tempfile::tempdir().expect("tempdir");
        let missing = dir.path().join("does-not-exist");
        let symlink_loop = dir.path().join("loop");
        std::os::unix::fs::symlink(&symlink_loop, &symlink_loop).expect("symlink loop");

        assert!(
            directories_share_identity_checked(&missing, &symlink_loop).is_err(),
            "(missing, symlink_loop) must fail closed"
        );
        assert!(
            directories_share_identity_checked(&symlink_loop, &missing).is_err(),
            "(symlink_loop, missing) must fail closed"
        );
    }

    #[test]
    fn acquire_current_selected_use_snapshot_with_deadline_respects_registry_lock_deadline() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("stored-accounts.json");
        let registry = StoredAccountRegistry::new(path.clone());
        let (_pending, lease) = registry
            .begin_add_with_lease(
                "gemini-cli",
                "work",
                "Work",
                AuthKind::ApiKey,
                StoredAccountMaterial::CredentialStore,
            )
            .expect("begin add");
        let row = registry.account("gemini-cli", "work").expect("pending row");
        registry
            .complete_pending_with_commit(
                "gemini-cli",
                "work",
                &row.account_incarnation,
                AuthKind::ApiKey,
                StoredAccountMaterial::CredentialStore,
                |_| Ok(()),
            )
            .expect("complete");
        drop(lease);
        registry
            .select_complete("gemini-cli", "work")
            .expect("select");

        // Hold the registry file lock across the entire lookup deadline to prove
        // the lookup itself (not just the later use-lease step) fails closed with
        // AccountAuthorityBusy once the deadline elapses.
        let _held_registry_lock = RegistryFileLock::acquire(&path).expect("acquire registry lock");
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(40);
        let err = registry
            .acquire_current_selected_use_snapshot_with_deadline("gemini-cli", deadline)
            .err()
            .expect("held registry lock must time out");
        assert!(
            matches!(err, Error::AccountAuthorityBusy { .. }),
            "expected AccountAuthorityBusy, got: {err:?}"
        );
    }
}
