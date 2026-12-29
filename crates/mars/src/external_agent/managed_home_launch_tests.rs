//! A selected non-ambient Vibe / Antigravity account must stage its session
//! from exactly its isolated managed home, and a stale binding must refuse.

use super::*;
use crate::account_authority::{
    managed_home_run_account_binding, record_observed_managed_home_selection,
    FrozenManagedHomeSelectedBinding, ANTIGRAVITY_CLI_PROVIDER_ID, VIBE_CLI_PROVIDER_ID,
};
use coding_agent_manager_lib::account_authority::{SelectedAccountBinding, StoredAccountRegistry};
use coding_agent_manager_lib::model::{AuthKind, StoredAccountMaterial};
use coding_agent_manager_lib::paths::stored_accounts_path;
use coding_agent_manager_lib::providers::managed_account_dir;
use std::os::unix::fs::PermissionsExt;

fn token_document(marker: &str) -> String {
    format!(
        r#"{{"access_token":"synthetic-access-token-{marker}-0123456789","refresh_token":"synthetic-refresh-token-{marker}-0123456789"}}"#
    )
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    fs::write(path, bytes)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

fn private_dir(path: &Path) -> Result<()> {
    fs::create_dir_all(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

/// Register `work` (selected) and `play` for `provider`, each with its own
/// session in its managed home. Returns the binding of the non-selected `play`.
fn register_accounts(data_dir: &Path, provider: &str) -> Result<SelectedAccountBinding> {
    let registry = StoredAccountRegistry::new(stored_accounts_path(data_dir));
    for account in ["work", "play"] {
        registry.begin_add(
            provider,
            account,
            account,
            AuthKind::OAuth,
            StoredAccountMaterial::VendorHome,
        )?;
        let home = managed_account_dir(data_dir, provider, account);
        private_dir(&home)?;
        let document = token_document(account);
        if provider == VIBE_CLI_PROVIDER_ID {
            write_private(&home.join("oidc_tokens.json"), document.as_bytes())?;
        } else {
            let cli = home.join(".gemini").join("antigravity-cli");
            private_dir(&cli)?;
            write_private(
                &cli.join("antigravity-oauth-token-unified"),
                document.as_bytes(),
            )?;
        }
        registry.complete_add(provider, account)?;
    }
    registry.select_complete(provider, "work")?;
    let selected = registry
        .selected_binding(provider)?
        .context("a selected account")?;
    let play = registry.account(provider, "play")?;
    Ok(SelectedAccountBinding {
        provider_id: provider.to_string(),
        account_id: "play".to_string(),
        account_incarnation: play.account_incarnation,
        selection_revision: selected.selection_revision,
    })
}

fn command(invocation: ExternalAgentInvocation, scratch: &Path) -> ExternalAgentCommand {
    let mut command = ExternalAgentCommand::codex(
        "/usr/local/bin/agent",
        scratch,
        scratch.join("prompt.md"),
        scratch.join("events.jsonl"),
        scratch.join("last-message.raw"),
        Duration::from_secs(10),
    );
    command.invocation = invocation;
    if invocation == ExternalAgentInvocation::Vibe {
        command.model = Some("devstral-2".to_string());
    }
    command
}

fn staging_root(dir: &Path) -> Result<SecureOutputRoot> {
    private_dir(dir)?;
    SecureOutputRoot::open_private(&fs::canonicalize(dir)?)
}

fn frozen_for_run(
    run_id: &str,
    provider: &str,
    binding: &SelectedAccountBinding,
    data_dir: &Path,
) -> FrozenManagedHomeSelectedBinding {
    let frozen = record_observed_managed_home_selection(
        Some(run_id),
        provider,
        Some("authority".to_string()),
        Some(binding),
        None,
        Some(data_dir),
    )
    .expect("the observed binding freezes");
    assert_eq!(
        managed_home_run_account_binding(provider, run_id).as_ref(),
        Some(&frozen)
    );
    assert_eq!(
        frozen.managed_home.as_deref(),
        Some(managed_account_dir(data_dir, provider, "play").as_path())
    );
    frozen
}

#[test]
fn selected_non_ambient_vibe_account_stages_exactly_its_managed_home() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let data_dir = temp.path().join("data");
    let binding = register_accounts(&data_dir, VIBE_CLI_PROVIDER_ID)?;
    let run_id = "managed-home-vibe-run";
    let frozen = frozen_for_run(run_id, VIBE_CLI_PROVIDER_ID, &binding, &data_dir);

    let spec = command(ExternalAgentInvocation::Vibe, temp.path())
        .with_runtime_adapter(
            RuntimeId::Vibe,
            RuntimeAdapterConfig::defaults(RuntimeId::Vibe),
        )
        .with_agent_lifecycle(temp.path(), "worker", run_id, "task");
    assert_eq!(spec.managed_home_run_account_binding, Some(frozen.clone()));

    let mut root = staging_root(&temp.path().join("staging"))?;
    let staged_output = temp.path().join("staging").join("last-message.raw");
    {
        let _assigned = assign_managed_launch_home_from(&spec, Some(&data_dir))?;
        let staging = vibe::stage(&spec, &mut root, &staged_output)?;
        assert!(staging.oidc_staged, "the managed session must be staged");
        let staged = fs::read_to_string(staging.home.path().join("oidc_tokens.json"))?;
        assert!(
            staged.contains("token-play-"),
            "must be the selected account"
        );
        assert!(!staged.contains("token-work-"), "never a sibling account");
        staging.cleanup()?;
    }

    // A stale incarnation refuses and stages nothing (no ambient fallback).
    let mut stale = frozen.clone();
    stale.account_incarnation = "recreated".to_string();
    let stale_spec = spec
        .clone()
        .with_managed_home_run_account_binding(Some(stale));
    let error = assign_managed_launch_home_from(&stale_spec, Some(&data_dir))
        .err()
        .context("stale incarnation must refuse")?;
    assert!(error.to_string().contains("incarnation"), "{error:#}");

    // An unresolved home refuses rather than reading the ambient home.
    let mut unresolved = frozen;
    unresolved.managed_home = None;
    let unresolved_spec = spec.with_managed_home_run_account_binding(Some(unresolved));
    let error = assign_managed_launch_home_from(&unresolved_spec, Some(&data_dir))
        .err()
        .context("unresolved home must refuse")?;
    assert!(error.to_string().contains("ambient"), "{error:#}");
    let error = assign_managed_launch_home_from(&unresolved_spec, None)
        .err()
        .context("missing data dir must refuse")?;
    assert!(error.to_string().contains("ambient"), "{error:#}");
    Ok(())
}

#[test]
fn managed_vibe_home_ignores_the_operator_credential_file() -> Result<()> {
    struct RestoreEnv(Option<std::ffi::OsString>);
    impl Drop for RestoreEnv {
        fn drop(&mut self) {
            match self.0.take() {
                Some(value) => std::env::set_var(vibe::CREDENTIAL_FILE_ENV, value),
                None => std::env::remove_var(vibe::CREDENTIAL_FILE_ENV),
            }
        }
    }
    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _serial = ENV_LOCK.lock().unwrap_or_else(|error| error.into_inner());

    let temp = tempfile::tempdir()?;
    let data_dir = temp.path().join("data");
    let binding = register_accounts(&data_dir, VIBE_CLI_PROVIDER_ID)?;
    let run_id = "managed-home-vibe-credential-file-run";
    frozen_for_run(run_id, VIBE_CLI_PROVIDER_ID, &binding, &data_dir);

    let credential_file = temp.path().join("operator.env");
    write_private(
        &credential_file,
        b"MISTRAL_API_KEY=synthetic-operator-api-key-0123456789\n",
    )?;
    let _restore = RestoreEnv(std::env::var_os(vibe::CREDENTIAL_FILE_ENV));
    std::env::set_var(vibe::CREDENTIAL_FILE_ENV, &credential_file);

    let spec = command(ExternalAgentInvocation::Vibe, temp.path())
        .with_runtime_adapter(
            RuntimeId::Vibe,
            RuntimeAdapterConfig::defaults(RuntimeId::Vibe),
        )
        .with_agent_lifecycle(temp.path(), "worker", run_id, "task");
    let mut root = staging_root(&temp.path().join("staging"))?;
    let staged_output = temp.path().join("staging").join("last-message.raw");
    let _assigned = assign_managed_launch_home_from(&spec, Some(&data_dir))?;
    let staging = vibe::stage(&spec, &mut root, &staged_output)?;
    assert!(staging.oidc_staged, "the managed session must win");
    let staged = fs::read_to_string(staging.home.path().join("oidc_tokens.json"))?;
    assert!(
        staged.contains("token-play-"),
        "must be the managed account"
    );

    let mut environment = BTreeMap::new();
    environment.insert(
        vibe::CREDENTIAL_ENV.to_string(),
        "inherited-key".to_string(),
    );
    vibe::apply_environment(&staging, &mut environment)?;
    assert!(
        !environment.contains_key(vibe::CREDENTIAL_ENV),
        "the operator API key must never reach a managed launch"
    );
    assert!(!environment.contains_key("VIBE_TEST_DISABLE_KEYRING"));
    assert_eq!(
        environment.get("VIBE_HOME").map(String::as_str),
        staging.home.path().to_str()
    );
    staging.cleanup()?;
    Ok(())
}

#[test]
fn selected_non_ambient_antigravity_account_stages_exactly_its_managed_home() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let data_dir = temp.path().join("data");
    let binding = register_accounts(&data_dir, ANTIGRAVITY_CLI_PROVIDER_ID)?;
    let run_id = "managed-home-antigravity-run";
    let frozen = frozen_for_run(run_id, ANTIGRAVITY_CLI_PROVIDER_ID, &binding, &data_dir);

    let spec = command(ExternalAgentInvocation::Antigravity, temp.path())
        .with_runtime_adapter(
            RuntimeId::Antigravity,
            RuntimeAdapterConfig::defaults(RuntimeId::Antigravity),
        )
        .with_agent_lifecycle(temp.path(), "worker", run_id, "task");
    assert_eq!(spec.managed_home_run_account_binding, Some(frozen.clone()));

    let mut root = staging_root(&temp.path().join("staging"))?;
    {
        let _assigned = assign_managed_launch_home_from(&spec, Some(&data_dir))?;
        let staging = antigravity::stage(&mut root)?;
        let staged = fs::read_to_string(
            root.path()
                .join("antigravity-home/.gemini/antigravity-cli/antigravity-oauth-token-unified"),
        )?;
        assert!(
            staged.contains("token-play-"),
            "must be the selected account"
        );
        assert!(!staged.contains("token-work-"), "never a sibling account");
        staging.cleanup()?;
    }

    let mut stale = frozen.clone();
    stale.account_incarnation = "recreated".to_string();
    let stale_spec = spec
        .clone()
        .with_managed_home_run_account_binding(Some(stale));
    assert!(assign_managed_launch_home_from(&stale_spec, Some(&data_dir)).is_err());

    let mut mismatched = frozen;
    mismatched.provider_id = VIBE_CLI_PROVIDER_ID.to_string();
    let mismatched_spec = spec.with_managed_home_run_account_binding(Some(mismatched));
    assert!(assign_managed_launch_home_from(&mismatched_spec, Some(&data_dir)).is_err());
    Ok(())
}

#[test]
fn a_launch_without_a_managed_binding_keeps_the_legacy_ambient_behavior() -> Result<()> {
    let temp = tempfile::tempdir()?;
    for invocation in [
        ExternalAgentInvocation::Vibe,
        ExternalAgentInvocation::Antigravity,
    ] {
        let spec = command(invocation, temp.path());
        assert!(assign_managed_launch_home_from(&spec, None)?.is_none());
    }
    Ok(())
}

#[test]
fn managed_home_bindings_are_isolated_per_run_and_provider() {
    let run_a = "managed-home-isolation-a";
    let run_b = "managed-home-isolation-b";
    let binding = |provider: &str, account: &str| SelectedAccountBinding {
        provider_id: provider.to_string(),
        account_id: account.to_string(),
        account_incarnation: format!("inc-{account}"),
        selection_revision: 1,
    };
    record_observed_managed_home_selection(
        Some(run_a),
        VIBE_CLI_PROVIDER_ID,
        None,
        Some(&binding(VIBE_CLI_PROVIDER_ID, "a")),
        None,
        None,
    );
    record_observed_managed_home_selection(
        Some(run_b),
        ANTIGRAVITY_CLI_PROVIDER_ID,
        None,
        Some(&binding(ANTIGRAVITY_CLI_PROVIDER_ID, "b")),
        None,
        None,
    );
    assert_eq!(
        managed_home_run_account_binding(VIBE_CLI_PROVIDER_ID, run_a)
            .map(|frozen| frozen.account_id),
        Some("a".to_string())
    );
    assert!(managed_home_run_account_binding(VIBE_CLI_PROVIDER_ID, run_b).is_none());
    assert!(managed_home_run_account_binding(ANTIGRAVITY_CLI_PROVIDER_ID, run_a).is_none());
    // Without a data dir the home is unresolved, which launch refuses.
    assert!(
        managed_home_run_account_binding(VIBE_CLI_PROVIDER_ID, run_a)
            .and_then(|frozen| frozen.managed_home)
            .is_none()
    );
    // Clearing an unrelated run leaves this one intact.
    record_observed_managed_home_selection(
        Some(run_b),
        VIBE_CLI_PROVIDER_ID,
        None,
        None,
        None,
        None,
    );
    assert!(managed_home_run_account_binding(VIBE_CLI_PROVIDER_ID, run_a).is_some());
}

#[test]
fn credential_account_id_reports_the_managed_home_account() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let binding = |provider: &str| FrozenManagedHomeSelectedBinding {
        authority_socket: None,
        authority_id: Some("authority".to_string()),
        provider_id: provider.to_string(),
        account_id: "play".to_string(),
        account_incarnation: "incarnation".to_string(),
        selection_revision: 1,
        managed_home: None,
    };
    for (invocation, provider) in [
        (ExternalAgentInvocation::Vibe, VIBE_CLI_PROVIDER_ID),
        (
            ExternalAgentInvocation::Antigravity,
            ANTIGRAVITY_CLI_PROVIDER_ID,
        ),
    ] {
        let unbound = command(invocation, temp.path());
        assert_eq!(unbound.credential_account_id(), None);
        let bound = unbound.with_managed_home_run_account_binding(Some(binding(provider)));
        assert_eq!(bound.credential_account_id(), Some("play"));
    }
    Ok(())
}
