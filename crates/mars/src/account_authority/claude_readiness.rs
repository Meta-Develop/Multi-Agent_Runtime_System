//! Read-only Claude credential checks shared by live discovery and launch.

use std::path::{Path, PathBuf};

use anyhow::{bail, Result};
use coding_agent_manager_lib::account_authority::claude_credential::{
    open_credential_file, read_oauth_grant, require_private_managed_home, safe_account_component,
};
use coding_agent_manager_lib::account_authority::StoredAccountRegistry;
use coding_agent_manager_lib::model::{AuthKind, StoredAccountMaterial, StoredAccountMetadata};
use coding_agent_manager_lib::paths::stored_accounts_path;

use super::CLAUDE_CODE_PROVIDER_ID;

pub(super) fn managed_oauth_home(
    data_dir: &Path,
    account: &StoredAccountMetadata,
) -> Result<PathBuf> {
    if account.auth_kind != AuthKind::OAuth || account.material != StoredAccountMaterial::VendorHome
    {
        bail!("selected Coding Agent Manager Claude account is not managed OAuth vendor-home material");
    }
    if !safe_account_component(&account.id) {
        bail!("selected Coding Agent Manager Claude account id is unsafe");
    }
    let home = data_dir
        .join("accounts")
        .join(CLAUDE_CODE_PROVIDER_ID)
        .join(&account.id);
    require_private_managed_home(data_dir, &home)?;
    Ok(home)
}

/// Whether the managed OAuth grant of the EXACT Claude account a run resolved
/// or froze (`account_id`) covers `deadline_unix_millis`. `None` (no account
/// observation, so no run-resolved account) falls back to the provider's
/// selected default; a named account is never substituted by the default.
pub(super) fn registry_grant_covers(
    data_dir: &Path,
    account_id: Option<&str>,
    deadline_unix_millis: u64,
) -> bool {
    let registry = StoredAccountRegistry::new(stored_accounts_path(data_dir));
    let account = match account_id {
        Some(account_id) => registry.complete(CLAUDE_CODE_PROVIDER_ID, account_id).ok(),
        None => registry
            .selected_account_snapshot(CLAUDE_CODE_PROVIDER_ID)
            .ok()
            .flatten(),
    };
    let Some(account) = account else {
        return false;
    };
    let Ok(home) = managed_oauth_home(data_dir, &account) else {
        return false;
    };
    let Ok(mut file) = open_credential_file(&home.join(".credentials.json")) else {
        return false;
    };
    // Secret zeroizes on drop. Neither the grant nor its identity leaves this probe.
    read_oauth_grant(&mut file, deadline_unix_millis)
        .map(drop)
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use coding_agent_manager_lib::account_authority::claude_credential::now_unix_millis;
    use std::fs;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    #[test]
    fn readiness_requires_a_selected_account_and_private_credential() -> Result<()> {
        let data = tempfile::tempdir()?;
        let deadline = now_unix_millis()? + 60_000;
        assert!(!registry_grant_covers(data.path(), None, deadline));
        assert_eq!(fs::read_dir(data.path())?.count(), 0);

        let registry = select_account(data.path())?;
        assert!(!registry_grant_covers(data.path(), None, deadline));
        registry.begin_delete(CLAUDE_CODE_PROVIDER_ID, "work")?;
        Ok(())
    }

    fn select_account(data: &Path) -> Result<StoredAccountRegistry> {
        let registry = StoredAccountRegistry::new(stored_accounts_path(data));
        registry.begin_add(
            CLAUDE_CODE_PROVIDER_ID,
            "work",
            "Work",
            AuthKind::OAuth,
            StoredAccountMaterial::VendorHome,
        )?;
        registry.complete_add(CLAUDE_CODE_PROVIDER_ID, "work")?;
        registry.select_complete_revision(CLAUDE_CODE_PROVIDER_ID, "work", None)?;
        let home = data.join("accounts/claude-code/work");
        fs::create_dir_all(&home)?;
        fs::set_permissions(home, fs::Permissions::from_mode(0o700))?;
        Ok(registry)
    }

    #[test]
    fn readiness_requires_expiry_strictly_after_deadline_and_holds_no_lease() -> Result<()> {
        let data = tempfile::tempdir()?;
        let registry = select_account(data.path())?;
        let path = data
            .path()
            .join("accounts/claude-code/work/.credentials.json");
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        let now = now_unix_millis()?;
        let deadline = now + 60_000;
        for expiry in [now - 1, deadline - 1, deadline, deadline + 1] {
            fs::write(
                &path,
                serde_json::to_vec(&serde_json::json!({
                    "claudeAiOauth": {"accessToken": "synthetic", "expiresAt": expiry}
                }))?,
            )?;
            assert_eq!(
                registry_grant_covers(data.path(), None, deadline),
                expiry > deadline
            );
        }
        registry.begin_delete(CLAUDE_CODE_PROVIDER_ID, "work")?;
        Ok(())
    }

    #[test]
    fn readiness_reads_the_exact_resolved_account_not_the_provider_default() -> Result<()> {
        let data = tempfile::tempdir()?;
        // "work" is the provider default with no credential; "personal" is a
        // non-default sibling with a grant covering the deadline.
        let registry = select_account(data.path())?;
        registry.begin_add(
            CLAUDE_CODE_PROVIDER_ID,
            "personal",
            "Personal",
            AuthKind::OAuth,
            StoredAccountMaterial::VendorHome,
        )?;
        registry.complete_add(CLAUDE_CODE_PROVIDER_ID, "personal")?;
        let home = data.path().join("accounts/claude-code/personal");
        fs::create_dir_all(&home)?;
        fs::set_permissions(&home, fs::Permissions::from_mode(0o700))?;
        let path = home.join(".credentials.json");
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        let deadline = now_unix_millis()? + 60_000;
        fs::write(
            &path,
            serde_json::to_vec(&serde_json::json!({
                "claudeAiOauth": {"accessToken": "synthetic", "expiresAt": deadline + 60_000}
            }))?,
        )?;
        assert!(registry_grant_covers(
            data.path(),
            Some("personal"),
            deadline
        ));
        assert!(!registry_grant_covers(data.path(), Some("work"), deadline));
        assert!(
            !registry_grant_covers(data.path(), None, deadline),
            "the default account's readiness never stands in for the resolved sibling"
        );
        assert!(!registry_grant_covers(data.path(), Some("ghost"), deadline));
        registry.begin_delete(CLAUDE_CODE_PROVIDER_ID, "personal")?;
        registry.begin_delete(CLAUDE_CODE_PROVIDER_ID, "work")?;
        Ok(())
    }
}
