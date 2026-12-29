//! Per-run account binding for multi-account automatic selection.
//!
//! With the default `Auto` policy every complete account of a provider is a
//! selection candidate, so the account a run froze at selection time is not
//! necessarily the provider's currently selected (default) account when the
//! launch is revalidated, and a provider may have no default at all.
//! [`validate_frozen_selection`] is an early, advisory refusal of a frozen
//! `(provider, account, incarnation, revision)` binding that can no longer
//! launch. It NEVER rewrites the binding: every launch path passes the
//! ORIGINAL frozen binding to both the registry lease and the authority socket
//! revalidation, so any provider selection-revision change after selection is
//! refused at launch.
//!
//! - The provider selection revision must still be the frozen one.
//! - `Pinned` policy refuses a frozen account other than the pin.
//! - `Auto` policy with at least two complete accounts requires the frozen
//!   account to still be complete at the frozen incarnation; it is leased in
//!   place, never promoted to the provider default.
//! - A provider with fewer than two complete accounts keeps the legacy strict
//!   contract (the lease requires the frozen binding to be the selected one).
//!
//! The registry's `acquire_launch_use` re-validates the revision, policy,
//! complete-account count and incarnation under the same lock that takes the
//! lease, so this validation can never admit a stale launch.

use anyhow::{anyhow, bail, Context, Result};
use coding_agent_manager_lib::account_authority::{SelectedAccountBinding, StoredAccountRegistry};
use coding_agent_manager_lib::account_selection::{AccountSelectionMode, SelectionPolicyStore};

/// Refuse a frozen binding that can no longer launch, without ever rewriting
/// it: the provider selection revision changed, the frozen account is not the
/// pin, or (multi-account `Auto`) it is no longer a complete account at the
/// frozen incarnation.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn validate_frozen_selection(
    registry: &StoredAccountRegistry,
    frozen: &SelectedAccountBinding,
) -> Result<()> {
    let Some(data_dir) = registry.metadata_path().parent() else {
        return Ok(());
    };
    let provider = frozen.provider_id.as_str();
    let revision = registry
        .selection_revision(provider)
        .map_err(|error| anyhow!("failed to read `{provider}` selection revision: {error}"))?;
    if revision != frozen.selection_revision {
        bail!(
            "the `{provider}` selection changed after account `{}` was selected (revision {} is now {revision})",
            frozen.account_id,
            frozen.selection_revision
        );
    }
    let policy = SelectionPolicyStore::load(data_dir)
        .map_err(|error| anyhow!("failed to read account selection policy: {error}"))?
        .policy_for(provider);
    match policy.mode {
        AccountSelectionMode::Pinned => {
            if policy.pinned_account_id.as_deref() != Some(frozen.account_id.as_str()) {
                bail!(
                    "account `{}` is not the account pinned for `{provider}`",
                    frozen.account_id
                );
            }
        }
        AccountSelectionMode::Auto => {
            let complete = registry.list_complete_accounts(provider).map_err(|error| {
                anyhow!("failed to list complete `{provider}` accounts: {error}")
            })?;
            if complete.len() < 2 {
                return Ok(());
            }
            let account = complete
                .iter()
                .find(|account| account.id == frozen.account_id)
                .with_context(|| {
                    format!(
                        "account `{}` is no longer a complete `{provider}` account",
                        frozen.account_id
                    )
                })?;
            if account.account_incarnation != frozen.account_incarnation {
                bail!(
                    "account `{}` no longer matches the requested incarnation",
                    frozen.account_id
                );
            }
        }
    }
    Ok(())
}

/// [`validate_frozen_selection`] for a launch: a frozen binding observed
/// against a different execution authority is left to the caller's strict
/// authority check, which reports the mismatch.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn validate_frozen_launch(
    registry: &StoredAccountRegistry,
    frozen: &SelectedAccountBinding,
    frozen_authority_id: Option<&str>,
) -> Result<()> {
    if let Some(expected) = frozen_authority_id {
        if expected
            != coding_agent_manager_lib::account_authority::authority_id_for(
                registry.metadata_path(),
            )
        {
            return Ok(());
        }
    }
    validate_frozen_selection(registry, frozen)
}

/// Whether the provider's `current` default selection still admits a launch
/// of `frozen` (an early, cheap refusal before the atomic registry lease): the
/// frozen account is the selected one at exactly the frozen binding, or it is
/// a sibling the launch leases in place while the provider selection revision
/// is unchanged. A provider with no default admits the launch here and leaves
/// the decision to the lease.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn launch_admits_current_selection(
    current: Option<&SelectedAccountBinding>,
    frozen: &SelectedAccountBinding,
) -> bool {
    let Some(current) = current else {
        return true;
    };
    current == frozen
        || (current.provider_id == frozen.provider_id
            && current.account_id != frozen.account_id
            && current.selection_revision == frozen.selection_revision)
}

#[cfg(test)]
mod tests {
    use super::*;
    use coding_agent_manager_lib::model::{AuthKind, StoredAccountMaterial};
    use coding_agent_manager_lib::paths::stored_accounts_path;

    const PROVIDER: &str = "codex-cli";

    fn registry_with(accounts: &[&str]) -> (tempfile::TempDir, StoredAccountRegistry) {
        let root = tempfile::tempdir().expect("tempdir");
        let registry = StoredAccountRegistry::new(stored_accounts_path(root.path()));
        for account in accounts {
            registry
                .begin_add(
                    PROVIDER,
                    account,
                    account,
                    AuthKind::OAuth,
                    StoredAccountMaterial::VendorHome,
                )
                .expect("begin add");
            let home = root.path().join("accounts").join(PROVIDER).join(account);
            std::fs::create_dir_all(&home).expect("managed home");
            std::fs::write(home.join("auth.json"), b"{}").expect("auth");
            registry.complete_add(PROVIDER, account).expect("complete");
        }
        (root, registry)
    }

    fn frozen_for(registry: &StoredAccountRegistry, account: &str) -> SelectedAccountBinding {
        let stored = registry.complete(PROVIDER, account).expect("account");
        SelectedAccountBinding {
            provider_id: PROVIDER.to_string(),
            account_id: stored.id,
            account_incarnation: stored.account_incarnation,
            selection_revision: registry.selection_revision(PROVIDER).expect("revision"),
        }
    }

    #[test]
    fn single_account_refuses_a_stale_revision() {
        let (_root, registry) = registry_with(&["work"]);
        registry.select_complete(PROVIDER, "work").expect("select");
        let mut frozen = frozen_for(&registry, "work");
        validate_frozen_selection(&registry, &frozen).expect("current binding");
        frozen.selection_revision += 9;
        assert!(validate_frozen_selection(&registry, &frozen).is_err());
        assert!(registry.acquire_launch_use(&frozen).is_err());
    }

    #[test]
    fn lease_resolution_never_promotes_the_unselected_sibling() {
        let (_root, registry) = registry_with(&["work", "personal"]);
        registry.select_complete(PROVIDER, "work").expect("select");
        let selected_before = registry
            .selected_binding(PROVIDER)
            .expect("selected")
            .expect("binding");
        let frozen = frozen_for(&registry, "personal");
        validate_frozen_selection(&registry, &frozen).expect("sibling admitted");
        validate_frozen_launch(&registry, &frozen, None).expect("sibling admitted");
        assert_eq!(
            registry.selected_binding(PROVIDER).expect("selected"),
            Some(selected_before)
        );
        // The launch authority leases that exact frozen sibling in place; the
        // default account and the selection revision stay put.
        let _lease = registry.acquire_launch_use(&frozen).expect("exact lease");
        assert_eq!(
            registry.selection_revision(PROVIDER).expect("revision"),
            frozen.selection_revision
        );
        // An incarnation fence still refuses a replaced account.
        let mut stale = frozen.clone();
        stale.account_incarnation.push_str("-replaced");
        assert!(validate_frozen_selection(&registry, &stale).is_err());
    }

    #[test]
    fn auto_refuses_a_stale_frozen_revision_for_default_and_sibling() {
        let (_root, registry) = registry_with(&["work", "personal"]);
        registry.select_complete(PROVIDER, "work").expect("select");
        let default = frozen_for(&registry, "work");
        let sibling = frozen_for(&registry, "personal");
        // The provider selection changes after both runs froze their account.
        registry
            .select_complete(PROVIDER, "personal")
            .expect("select");
        registry
            .select_complete(PROVIDER, "work")
            .expect("reselect");
        for frozen in [&default, &sibling] {
            assert!(
                validate_frozen_selection(&registry, frozen).is_err(),
                "{}",
                frozen.account_id
            );
            assert!(
                registry.acquire_launch_use(frozen).is_err(),
                "{}: the original frozen binding is refused at the lease",
                frozen.account_id
            );
        }
    }

    #[test]
    fn auto_without_a_default_refuses_a_stale_frozen_revision() {
        let (_root, registry) = registry_with(&["work", "personal"]);
        assert!(registry
            .selected_binding(PROVIDER)
            .expect("selected")
            .is_none());
        let frozen = frozen_for(&registry, "personal");
        validate_frozen_launch(&registry, &frozen, None).expect("current winner");
        drop(registry.acquire_launch_use(&frozen).expect("exact lease"));
        let mut stale = frozen.clone();
        stale.selection_revision += 1;
        assert!(validate_frozen_launch(&registry, &stale, None).is_err());
        assert!(registry.acquire_launch_use(&stale).is_err());
        // A real selection change after the winner froze is refused too.
        registry.select_complete(PROVIDER, "work").expect("select");
        assert!(validate_frozen_launch(&registry, &frozen, None).is_err());
        assert!(registry.acquire_launch_use(&frozen).is_err());
    }

    #[test]
    fn auto_rejects_replaced_incarnation_and_missing_account() {
        let (_root, registry) = registry_with(&["work", "personal"]);
        registry.select_complete(PROVIDER, "work").expect("select");
        let mut stale = frozen_for(&registry, "personal");
        stale.account_incarnation.push_str("-replaced");
        assert!(validate_frozen_selection(&registry, &stale).is_err());
        let mut missing = frozen_for(&registry, "personal");
        missing.account_id = "ghost".to_string();
        assert!(validate_frozen_selection(&registry, &missing).is_err());
        assert_eq!(
            registry
                .selected_binding(PROVIDER)
                .expect("selected")
                .map(|binding| binding.account_id),
            Some("work".to_string())
        );
    }

    #[test]
    fn pinned_policy_is_strict_and_refuses_other_accounts() {
        let (root, registry) = registry_with(&["work", "personal"]);
        registry.select_complete(PROVIDER, "work").expect("select");
        SelectionPolicyStore::load(root.path())
            .expect("policy store")
            .set_pinned(PROVIDER, "work")
            .expect("pin");
        let mut frozen = frozen_for(&registry, "work");
        validate_frozen_selection(&registry, &frozen).expect("pinned account");
        frozen.selection_revision += 3;
        assert!(validate_frozen_selection(&registry, &frozen).is_err());
        let sibling = frozen_for(&registry, "personal");
        assert!(validate_frozen_selection(&registry, &sibling).is_err());
        assert!(
            registry.acquire_launch_use(&sibling).is_err(),
            "the atomic launch lease refuses an unpinned sibling too"
        );
        assert_eq!(
            registry
                .selected_binding(PROVIDER)
                .expect("selected")
                .map(|binding| binding.account_id),
            Some("work".to_string()),
            "a pinned provider never promotes a sibling"
        );
    }

    #[test]
    fn launch_admission_tolerates_siblings_and_no_default_but_not_drift() {
        let (_root, registry) = registry_with(&["work", "personal"]);
        let none_selected = frozen_for(&registry, "personal");
        assert!(launch_admits_current_selection(None, &none_selected));
        registry.select_complete(PROVIDER, "work").expect("select");
        let current = registry
            .selected_binding(PROVIDER)
            .expect("selected")
            .expect("binding");
        let sibling = frozen_for(&registry, "personal");
        assert!(launch_admits_current_selection(Some(&current), &sibling));
        assert!(launch_admits_current_selection(Some(&current), &current));
        let mut stale_sibling = sibling.clone();
        stale_sibling.selection_revision += 1;
        assert!(!launch_admits_current_selection(
            Some(&current),
            &stale_sibling
        ));
        let mut replaced_default = current.clone();
        replaced_default.account_incarnation.push_str("-replaced");
        assert!(!launch_admits_current_selection(
            Some(&current),
            &replaced_default
        ));
    }

    #[test]
    fn non_codex_providers_lease_a_non_default_sibling_without_promotion() {
        for provider in ["claude-code", "grok-cli", "gemini-cli", "cursor"] {
            let root = tempfile::tempdir().expect("tempdir");
            let registry = StoredAccountRegistry::new(stored_accounts_path(root.path()));
            for account in ["work", "personal"] {
                registry
                    .begin_add(
                        provider,
                        account,
                        account,
                        AuthKind::OAuth,
                        StoredAccountMaterial::VendorHome,
                    )
                    .expect("begin add");
                registry.complete_add(provider, account).expect("complete");
            }
            registry.select_complete(provider, "work").expect("select");
            let before = registry
                .selected_binding(provider)
                .expect("selected")
                .expect("binding");
            let stored = registry.complete(provider, "personal").expect("account");
            let frozen = SelectedAccountBinding {
                provider_id: provider.to_owned(),
                account_id: stored.id,
                account_incarnation: stored.account_incarnation,
                selection_revision: before.selection_revision,
            };
            validate_frozen_launch(&registry, &frozen, None).expect("sibling admitted");
            assert!(launch_admits_current_selection(Some(&before), &frozen));
            let lease = registry.acquire_launch_use(&frozen).expect("exact lease");
            assert_eq!(
                registry.selected_binding(provider).expect("selected"),
                Some(before.clone()),
                "{provider}: the launch never promotes the frozen sibling"
            );
            drop(lease);
            // The run's later lens re-observation of the sibling still sees
            // the revision it froze.
            assert_eq!(
                registry.selection_revision(provider).expect("revision"),
                frozen.selection_revision,
                "{provider}"
            );
            // A provider revision change after selection refuses the original
            // frozen binding at every launch check.
            registry
                .select_complete(provider, "personal")
                .expect("select");
            registry
                .select_complete(provider, "work")
                .expect("reselect");
            let current = registry
                .selected_binding(provider)
                .expect("selected")
                .expect("binding");
            assert!(
                validate_frozen_launch(&registry, &frozen, None).is_err(),
                "{provider}"
            );
            assert!(
                !launch_admits_current_selection(Some(&current), &frozen),
                "{provider}"
            );
            assert!(registry.acquire_launch_use(&frozen).is_err(), "{provider}");
        }
    }
}
