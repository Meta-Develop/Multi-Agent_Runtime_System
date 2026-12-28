//! Per-account observation across every complete account of a provider.

use coding_agent_manager_lib::account_authority::{ObservationOutcome, StoredAccountRegistry};
use coding_agent_manager_lib::error::Error;
use coding_agent_manager_lib::model::{AuthKind, StoredAccountMaterial};
use coding_agent_manager_lib::paths::stored_accounts_path;
use coding_agent_manager_lib::providers::gemini_cli::GeminiCliAdapter;
use coding_agent_manager_lib::providers::observe::{
    observe_account_with_deadline, observe_all_accounts_with_deadline,
};
use coding_agent_manager_lib::providers::ObserveCategory;
use coding_agent_manager_lib::storage::{CredentialStore, Secret, SecretRef};

const TEST_KEY: &str = "FAKE-gemini-key-0001";

struct MemoryStore;

impl CredentialStore for MemoryStore {
    fn id(&self) -> &'static str {
        "memory"
    }

    fn is_available(&self) -> bool {
        true
    }

    fn put(
        &self,
        _key: &SecretRef,
        _secret: &Secret,
    ) -> coding_agent_manager_lib::error::Result<()> {
        Ok(())
    }

    fn get(&self, _key: &SecretRef) -> coding_agent_manager_lib::error::Result<Option<Secret>> {
        Ok(Some(Secret::new(TEST_KEY.as_bytes().to_vec())))
    }

    fn delete(&self, _key: &SecretRef) -> coding_agent_manager_lib::error::Result<()> {
        Ok(())
    }
}

fn gemini_fixture() -> (tempfile::TempDir, GeminiCliAdapter, StoredAccountRegistry) {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    let data = dir.path().join("data");
    let cwd = dir.path().join("workspace");
    std::fs::create_dir_all(home.join(".gemini")).expect("home gemini dir");
    std::fs::create_dir_all(cwd.join(".gemini")).expect("workspace gemini dir");
    std::fs::write(
        home.join(".gemini/settings.json"),
        r#"{"security":{"auth":{"selectedType":"gemini-api-key"}}}"#,
    )
    .expect("settings");
    let adapter = GeminiCliAdapter::with_test_context(
        home,
        data.clone(),
        cwd,
        dir.path().join("system/settings.json"),
        dir.path().join("system/system-defaults.json"),
        Some(TEST_KEY),
    );
    let registry = StoredAccountRegistry::new(stored_accounts_path(&data));
    for id in ["work", "personal"] {
        registry
            .begin_add(
                "gemini-cli",
                id,
                id,
                AuthKind::ApiKey,
                StoredAccountMaterial::CredentialStore,
            )
            .expect("begin add");
        registry
            .complete_add("gemini-cli", id)
            .expect("complete add");
    }
    (dir, adapter, registry)
}

#[test]
fn gemini_observe_account_covers_an_unselected_account_without_selecting_it() {
    let (_dir, adapter, registry) = gemini_fixture();
    let store = MemoryStore;
    let selected = registry
        .select_complete_revision("gemini-cli", "work", None)
        .expect("select");
    let personal = registry
        .account("gemini-cli", "personal")
        .expect("personal");
    let categories = [ObserveCategory::Auth, ObserveCategory::Quota];

    let result = observe_account_with_deadline(
        &registry,
        &adapter,
        "personal",
        &personal.account_incarnation,
        &categories,
        Some(&store),
        None,
    )
    .expect("observe unselected account");
    assert_eq!(result.binding.account_id, "personal");
    assert_eq!(
        result.binding.account_incarnation,
        personal.account_incarnation
    );
    assert_eq!(
        result.binding.selection_revision,
        selected.selection_revision
    );
    let json = serde_json::to_string(&result).expect("json");
    assert!(!json.contains("utilization"), "{json}");
    assert_eq!(
        result.quota.expect("quota").outcome,
        ObservationOutcome::Unknown
    );

    // The selection is untouched by the observation.
    assert!(
        !registry
            .account("gemini-cli", "personal")
            .unwrap()
            .is_selected
    );
    assert_eq!(
        registry.selection_revision("gemini-cli").expect("revision"),
        selected.selection_revision
    );

    // A replaced incarnation, an empty or a duplicated category list are refused.
    assert!(matches!(
        observe_account_with_deadline(
            &registry,
            &adapter,
            "personal",
            "stale-incarnation",
            &categories,
            Some(&store),
            None,
        ),
        Err(Error::StaleAccount { .. })
    ));
    assert!(observe_account_with_deadline(
        &registry,
        &adapter,
        "personal",
        &personal.account_incarnation,
        &[],
        Some(&store),
        None,
    )
    .is_err());
    assert!(observe_account_with_deadline(
        &registry,
        &adapter,
        "personal",
        &personal.account_incarnation,
        &[ObserveCategory::Auth, ObserveCategory::Auth],
        Some(&store),
        None,
    )
    .is_err());
}

#[test]
fn gemini_observe_all_accounts_reports_each_account_independently() {
    let (_dir, adapter, registry) = gemini_fixture();
    let store = MemoryStore;
    registry
        .select_complete_revision("gemini-cli", "work", None)
        .expect("select");

    let outcomes = observe_all_accounts_with_deadline(
        &registry,
        &adapter,
        &[ObserveCategory::Auth],
        Some(&store),
        None,
    )
    .expect("observe all");
    let mut ids: Vec<&str> = outcomes.iter().map(|o| o.account_id.as_str()).collect();
    ids.sort_unstable();
    assert_eq!(ids, ["personal", "work"]);
    for outcome in &outcomes {
        let observed = outcome.result.as_ref().expect("per-account observation");
        assert_eq!(observed.binding.account_id, outcome.account_id);
    }
}
