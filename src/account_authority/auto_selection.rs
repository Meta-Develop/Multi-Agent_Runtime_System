//! Per-run account binding for multi-account automatic selection.
//!
//! With the default `Auto` policy every complete account of a provider is a
//! selection candidate, so the account a run froze at selection time is not
//! necessarily the provider's currently selected account when the launch is
//! revalidated (a sibling run may have promoted another account, bumping the
//! selection revision). [`reconcile_frozen_selection`] resolves the frozen
//! `(provider, account, incarnation)` triple to the live binding the launch
//! must lease:
//!
//! - `Pinned` policy keeps the strict legacy contract: the frozen binding is
//!   returned unchanged so the caller's exact selected-binding comparison
//!   refuses any drift, and a frozen account other than the pin is refused.
//! - `Auto` policy with at least two complete accounts accepts any complete
//!   account whose incarnation still matches the frozen one. When it is not
//!   the selected account it is promoted under an incarnation fence so the
//!   Coding Agent Manager launch lifecycle (which leases the selected account)
//!   binds exactly that account. Selection is the automatic-routing mechanism
//!   under `Auto`, so promoting the winner is the policy's own semantics.
//! - A provider with fewer than two complete accounts keeps the legacy strict
//!   contract so single-account users are unaffected.

use anyhow::{anyhow, bail, Context, Result};
use coding_agent_manager_lib::account_authority::{SelectedAccountBinding, StoredAccountRegistry};
use coding_agent_manager_lib::account_selection::{AccountSelectionMode, SelectionPolicyStore};

/// Resolve the frozen binding to the live binding a launch must lease.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn reconcile_frozen_selection(
    registry: &StoredAccountRegistry,
    frozen: &SelectedAccountBinding,
) -> Result<SelectedAccountBinding> {
    let Some(data_dir) = registry.metadata_path().parent() else {
        return Ok(frozen.clone());
    };
    let provider = frozen.provider_id.as_str();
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
            Ok(frozen.clone())
        }
        AccountSelectionMode::Auto => {
            let complete = registry.list_complete_accounts(provider).map_err(|error| {
                anyhow!("failed to list complete `{provider}` accounts: {error}")
            })?;
            if complete.len() < 2 {
                return Ok(frozen.clone());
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
            let current = registry
                .selected_binding(provider)
                .map_err(|error| anyhow!("failed to read `{provider}` selection: {error}"))?;
            if let Some(current) = current {
                if current.account_id == frozen.account_id
                    && current.account_incarnation == frozen.account_incarnation
                {
                    return Ok(current);
                }
            }
            registry
                .select_complete_fenced(
                    provider,
                    &frozen.account_id,
                    Some(&frozen.account_incarnation),
                    None,
                )
                .map_err(|error| anyhow!("failed to bind account `{}`: {error}", frozen.account_id))
        }
    }
}

/// Selection revision a frozen launch binding must carry after reconciliation.
///
/// A frozen binding observed against a different execution authority is left
/// untouched so the caller's strict authority check reports the mismatch.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn reconciled_selection_revision(
    registry: &StoredAccountRegistry,
    frozen: &SelectedAccountBinding,
    frozen_authority_id: Option<&str>,
) -> Result<u64> {
    if let Some(expected) = frozen_authority_id {
        if expected
            != coding_agent_manager_lib::account_authority::authority_id_for(
                registry.metadata_path(),
            )
        {
            return Ok(frozen.selection_revision);
        }
    }
    Ok(reconcile_frozen_selection(registry, frozen)?.selection_revision)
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
    fn single_account_keeps_strict_frozen_binding() {
        let (_root, registry) = registry_with(&["work"]);
        registry.select_complete(PROVIDER, "work").expect("select");
        let mut frozen = frozen_for(&registry, "work");
        frozen.selection_revision += 9;
        assert_eq!(
            reconcile_frozen_selection(&registry, &frozen).expect("reconcile"),
            frozen
        );
    }

    #[test]
    fn auto_promotes_unselected_sibling_under_incarnation_fence() {
        let (_root, registry) = registry_with(&["work", "personal"]);
        registry.select_complete(PROVIDER, "work").expect("select");
        let frozen = frozen_for(&registry, "personal");
        let live = reconcile_frozen_selection(&registry, &frozen).expect("promote");
        assert_eq!(live.account_id, "personal");
        assert_eq!(live.account_incarnation, frozen.account_incarnation);
        assert_eq!(
            registry.selected_binding(PROVIDER).expect("selected"),
            Some(live)
        );
    }

    #[test]
    fn auto_accepts_selected_account_with_stale_revision() {
        let (_root, registry) = registry_with(&["work", "personal"]);
        registry.select_complete(PROVIDER, "work").expect("select");
        let mut frozen = frozen_for(&registry, "work");
        frozen.selection_revision = 0;
        let live = reconcile_frozen_selection(&registry, &frozen).expect("relaxed");
        assert_eq!(live.account_id, "work");
        assert_ne!(live.selection_revision, 0);
    }

    #[test]
    fn auto_rejects_replaced_incarnation_and_missing_account() {
        let (_root, registry) = registry_with(&["work", "personal"]);
        registry.select_complete(PROVIDER, "work").expect("select");
        let mut stale = frozen_for(&registry, "personal");
        stale.account_incarnation.push_str("-replaced");
        assert!(reconcile_frozen_selection(&registry, &stale).is_err());
        let mut missing = frozen_for(&registry, "personal");
        missing.account_id = "ghost".to_string();
        assert!(reconcile_frozen_selection(&registry, &missing).is_err());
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
        frozen.selection_revision += 3;
        assert_eq!(
            reconcile_frozen_selection(&registry, &frozen).expect("strict"),
            frozen
        );
        let sibling = frozen_for(&registry, "personal");
        assert!(reconcile_frozen_selection(&registry, &sibling).is_err());
        assert_eq!(
            registry
                .selected_binding(PROVIDER)
                .expect("selected")
                .map(|binding| binding.account_id),
            Some("work".to_string()),
            "a pinned provider never promotes a sibling"
        );
    }
}
