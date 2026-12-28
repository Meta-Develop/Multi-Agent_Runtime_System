//! Resolution and launch-time revalidation of managed vendor homes.
//!
//! Vibe and Antigravity keep each managed account in an isolated vendor home
//! (`{data_dir}/accounts/{provider}/{account}`). A frozen run binding names one
//! account incarnation; before any session is staged from that home the account
//! must still be a `Complete` registry entry with the same incarnation, so a
//! deleted-and-recreated account can never be launched through a stale binding.

use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use coding_agent_manager_lib::account_authority::{SelectedAccountBinding, StoredAccountRegistry};
use coding_agent_manager_lib::model::{StoredAccountMaterial, StoredAccountState};
use coding_agent_manager_lib::paths::stored_accounts_path;
use coding_agent_manager_lib::providers::managed_account_dir;

use super::FrozenManagedHomeSelectedBinding;

fn account_id_is_path_safe(account_id: &str) -> bool {
    !account_id.is_empty()
        && account_id.len() <= 128
        && !account_id.contains("..")
        && account_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// The isolated managed home of the account `binding` names, verified against
/// the registry under `data_dir`: the account must exist, be `Complete`, own a
/// vendor home and carry exactly the bound incarnation.
pub(crate) fn resolve_managed_home(
    data_dir: &Path,
    binding: &SelectedAccountBinding,
) -> Result<PathBuf> {
    if !account_id_is_path_safe(&binding.account_id) {
        bail!("managed account id is not a safe path component");
    }
    let registry = StoredAccountRegistry::new(stored_accounts_path(data_dir));
    let account = registry
        .provider_accounts_snapshot(&binding.provider_id)
        .map_err(|error| anyhow!("failed to read managed accounts: {error}"))?
        .into_iter()
        .find(|account| account.id == binding.account_id)
        .with_context(|| {
            format!(
                "managed `{}` account `{}` is no longer registered",
                binding.provider_id, binding.account_id
            )
        })?;
    if account.state != StoredAccountState::Complete {
        bail!(
            "managed `{}` account `{}` is not complete",
            binding.provider_id,
            binding.account_id
        );
    }
    if account.account_incarnation != binding.account_incarnation {
        bail!(
            "managed `{}` account `{}` changed incarnation since selection",
            binding.provider_id,
            binding.account_id
        );
    }
    if account.material != StoredAccountMaterial::VendorHome {
        bail!(
            "managed `{}` account `{}` does not own a vendor home",
            binding.provider_id,
            binding.account_id
        );
    }
    Ok(managed_account_dir(
        data_dir,
        &binding.provider_id,
        &binding.account_id,
    ))
}

/// Revalidate a frozen binding at launch and return the exact managed home to
/// stage the session from. Any mismatch refuses; there is no ambient fallback.
pub(crate) fn verify_frozen_managed_home(
    data_dir: &Path,
    expected_provider: &str,
    frozen: &FrozenManagedHomeSelectedBinding,
) -> Result<PathBuf> {
    if frozen.provider_id != expected_provider {
        bail!(
            "frozen managed binding belongs to `{}`, not `{expected_provider}`",
            frozen.provider_id
        );
    }
    let recorded = frozen.managed_home.as_ref().with_context(|| {
        format!(
            "managed `{expected_provider}` account `{}` has no resolved home; refusing the ambient home",
            frozen.account_id
        )
    })?;
    let binding = SelectedAccountBinding {
        provider_id: frozen.provider_id.clone(),
        account_id: frozen.account_id.clone(),
        account_incarnation: frozen.account_incarnation.clone(),
        selection_revision: frozen.selection_revision,
    };
    let current = resolve_managed_home(data_dir, &binding)?;
    if &current != recorded {
        bail!(
            "managed `{expected_provider}` account `{}` home changed since selection",
            frozen.account_id
        );
    }
    Ok(current)
}

#[cfg(test)]
mod tests {
    use super::*;
    use coding_agent_manager_lib::model::AuthKind;

    const PROVIDER: &str = super::super::VIBE_CLI_PROVIDER_ID;

    fn registered(data_dir: &Path, account: &str) -> (SelectedAccountBinding, PathBuf) {
        let registry = StoredAccountRegistry::new(stored_accounts_path(data_dir));
        registry
            .begin_add(
                PROVIDER,
                account,
                account,
                AuthKind::OAuth,
                StoredAccountMaterial::VendorHome,
            )
            .expect("begin add");
        let home = managed_account_dir(data_dir, PROVIDER, account);
        std::fs::create_dir_all(&home).expect("managed home");
        registry.complete_add(PROVIDER, account).expect("complete");
        registry.select_complete(PROVIDER, account).expect("select");
        let binding = registry
            .selected_binding(PROVIDER)
            .expect("selected binding")
            .expect("one selected");
        (binding, home)
    }

    #[test]
    fn resolves_the_exact_registered_home_for_a_matching_incarnation() {
        let data = tempfile::tempdir().expect("data dir");
        let (binding, home) = registered(data.path(), "work");
        assert_eq!(
            resolve_managed_home(data.path(), &binding).expect("resolves"),
            home
        );
        let frozen = FrozenManagedHomeSelectedBinding::from_selected_binding(
            None,
            &binding,
            Some(home.clone()),
        );
        assert_eq!(
            verify_frozen_managed_home(data.path(), PROVIDER, &frozen).expect("verifies"),
            home
        );
    }

    #[test]
    fn refuses_stale_mismatched_or_unresolved_bindings() {
        let data = tempfile::tempdir().expect("data dir");
        let (binding, home) = registered(data.path(), "work");
        let frozen = |binding: &SelectedAccountBinding, home: Option<PathBuf>| {
            FrozenManagedHomeSelectedBinding::from_selected_binding(None, binding, home)
        };

        let mut stale = binding.clone();
        stale.account_incarnation = "recreated-incarnation".to_string();
        let error =
            verify_frozen_managed_home(data.path(), PROVIDER, &frozen(&stale, Some(home.clone())))
                .expect_err("stale incarnation refuses");
        assert!(error.to_string().contains("changed incarnation"), "{error}");

        let error = verify_frozen_managed_home(data.path(), PROVIDER, &frozen(&binding, None))
            .expect_err("unresolved home refuses");
        assert!(error.to_string().contains("ambient home"), "{error}");

        let error = verify_frozen_managed_home(
            data.path(),
            PROVIDER,
            &frozen(&binding, Some(data.path().join("elsewhere"))),
        )
        .expect_err("a different recorded home refuses");
        assert!(error.to_string().contains("home changed"), "{error}");

        let error = verify_frozen_managed_home(
            data.path(),
            super::super::ANTIGRAVITY_CLI_PROVIDER_ID,
            &frozen(&binding, Some(home.clone())),
        )
        .expect_err("a binding of another provider refuses");
        assert!(error.to_string().contains("belongs to"), "{error}");

        let mut missing = binding.clone();
        missing.account_id = "ghost".to_string();
        assert!(resolve_managed_home(data.path(), &missing).is_err());
        let mut traversal = binding;
        traversal.account_id = "../escape".to_string();
        assert!(resolve_managed_home(data.path(), &traversal).is_err());
    }
}
