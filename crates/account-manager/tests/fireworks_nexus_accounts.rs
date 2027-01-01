//! Integration tests for the Fireworks Nexus external inference provider.

use coding_agent_manager_lib::{
    fsx,
    model::{AuthKind, Maturity, StoredAccountMetadata},
    paths,
    providers::{
        self,
        fireworks_nexus::{read_managed_credential, FireworksNexusAdapter as Adapter, PROVIDER_ID},
        ObservationOutcome, ObserveCategory, ProviderAdapter, StoredAccountRegistry,
    },
};
use serde_json::json;
use std::{fs, path::PathBuf, sync::Arc};

const KEY: &str = "FAKE-fireworks-integration-key";
struct Fixture {
    _root: tempfile::TempDir,
    data: PathBuf,
    home: PathBuf,
    registry: StoredAccountRegistry,
    adapter: Adapter,
}
impl Fixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let data = root.path().canonicalize().unwrap().join("data");
        let home = providers::managed_account_dir(&data, PROVIDER_ID, "work");
        let registry = StoredAccountRegistry::new(paths::stored_accounts_path(&data));
        let adapter = Adapter::with_home(root.path().join("unused"))
            .with_data_dir(&data)
            .with_test_api_key(KEY)
            .with_identity_probe(Arc::new(|key, timeout| {
                assert!(key == KEY && timeout.as_secs() <= 5);
                let mut headers = reqwest::header::HeaderMap::new();
                headers.insert("x-fireworks-account-id", "FAKE-org".parse().unwrap());
                Ok((headers, br#"{"user_id":"FAKE-user"}"#.to_vec()))
            }));
        Self {
            _root: root,
            data,
            home,
            registry,
            adapter,
        }
    }
    fn enroll(&self) -> StoredAccountMetadata {
        providers::add_managed_account(&self.registry, &self.adapter, "work", "Work", None)
            .unwrap();
        self.registry.complete(PROVIDER_ID, "work").unwrap()
    }
}

#[test]
fn relay_only_selection_and_identity() {
    let f = Fixture::new();
    let adapter = providers::find(PROVIDER_ID).unwrap();
    assert_eq!(adapter.default_execution_harness(), Some("opencode"));
    assert_eq!(providers::DEFAULT_EXTERNAL_MODEL_HARNESS, "opencode");
    assert_eq!(adapter.descriptor().maturity, Maturity::Supported);
    assert_eq!(
        adapter.descriptor().auth_kinds,
        [AuthKind::OAuth, AuthKind::ApiKey]
    );
    let account = f.enroll();
    providers::select_launch_account(&f.registry, &f.adapter, "work").unwrap();
    assert!(f.adapter.list_accounts().unwrap()[0].is_selected_for_launch);
    assert!(f.adapter.launch_spec(&account).is_err());
    assert!(
        read_managed_credential(&f.data, "work")
            .unwrap()
            .unwrap()
            .as_slice()
            == KEY.as_bytes()
    );
    let meta: serde_json::Value =
        serde_json::from_slice(&fs::read(f.home.join("account_meta.json")).unwrap()).unwrap();
    assert!(meta == json!({"account_id":"FAKE-org","user_id":"FAKE-user"}));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for (file, mode) in [
            ("", 0o700),
            ("api-key", 0o600),
            ("account_meta.json", 0o600),
        ] {
            assert_eq!(
                fs::metadata(f.home.join(file))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                mode
            );
        }
    }
}

#[test]
fn bad_keys_and_identity_errors_are_redacted() {
    for value in [
        "",
        "                ",
        "FAKE-too-short",
        "FAKE-control-character\n",
        &"x".repeat(4097),
    ] {
        let f = Fixture::new();
        let adapter = f.adapter.with_test_api_key(value);
        let error = providers::add_managed_account(&f.registry, &adapter, "work", "Work", None)
            .unwrap_err();
        assert!(!format!("{error:?} {error}").contains("FAKE-"));
        assert!(!f.home.join("api-key").exists());
    }
    let f = Fixture::new();
    let adapter = f
        .adapter
        .with_identity_probe(Arc::new(|_, _| Err(KEY.into())));
    let err =
        providers::add_managed_account(&f.registry, &adapter, "work", "Work", None).unwrap_err();
    assert!(!format!("{err:?} {err}").contains(KEY));
    assert!(!f.home.join("api-key").exists());
}

#[cfg(unix)]
#[test]
fn links_cannot_redirect_enrollment_or_reads() {
    use std::os::unix::fs::symlink;
    for slot in ["api-key", "account_meta.json", "config"] {
        let f = Fixture::new();
        fsx::create_dir_all_private(&f.home).unwrap();
        symlink(f.data.join("outside"), f.home.join(slot)).unwrap();
        assert!(
            providers::add_managed_account(&f.registry, &f.adapter, "work", "Work", None).is_err()
        );
        assert!(!f.data.join("outside").exists());
    }
    let f = Fixture::new();
    let a = f.enroll();
    fs::hard_link(f.home.join("api-key"), f.data.join("alias")).unwrap();
    assert!(read_managed_credential(&f.data, "work").is_err());
    symlink(
        f.home.join("api-key"),
        f.home.join("model_catalog_cache.json"),
    )
    .unwrap();
    assert!(matches!(
        f.adapter.observe_models_for_account(&a).unwrap().outcome,
        ObservationOutcome::Failed { .. }
    ));
}

#[test]
fn catalog_handles_both_formats_offline_and_refresh() {
    let f = Fixture::new();
    let a = f.enroll();
    assert_eq!(
        f.adapter.observe_models_for_account(&a).unwrap().outcome,
        ObservationOutcome::Unknown
    );
    let native = f.adapter.clone().with_models_probe(Arc::new(|_, _| {
        Ok(json!({"models":[
            {"name":"accounts/fireworks/models/test"},
            {"id":"auto"},
            {"name":"../escape"}
        ]})
        .to_string()
        .into_bytes())
    }));
    let observed = native
        .observe_models_for_account(&a)
        .unwrap()
        .content
        .unwrap();
    assert_eq!(observed.models.len(), 2);
    assert_eq!(
        observed.models[0].model_id,
        "accounts/fireworks/models/test"
    );
    assert_eq!(observed.models[1].model_id, "auto");
    let path = f.home.join("model_catalog_cache.json");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o600);
    }
    let fresh = f
        .adapter
        .clone()
        .with_models_probe(Arc::new(|_, _| Ok(br#"{"data":[{"id":"new"}]}"#.to_vec())));
    assert_eq!(
        fresh
            .observe_models_for_account(&a)
            .unwrap()
            .content
            .unwrap()
            .models
            .len(),
        2
    );
    let mut cache: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    cache["fetched_at"] = (time::OffsetDateTime::now_utc() - time::Duration::days(8))
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap()
        .into();
    fsx::write_atomic(&path, &serde_json::to_vec(&cache).unwrap()).unwrap();
    assert!(
        f.adapter
            .observe_models_for_account(&a)
            .unwrap()
            .content
            .unwrap()
            .provenance
            .unwrap()
            .stale
    );
    assert_eq!(
        fresh
            .observe_models_for_account(&a)
            .unwrap()
            .content
            .unwrap()
            .models[0]
            .model_id,
        "new"
    );
}

#[test]
fn quota_checks_both_windows_and_identity_before_transport() {
    let f = Fixture::new();
    let a = f.enroll();
    let observe = |adapter: &Adapter| {
        adapter
            .observe_account(&a, &[ObserveCategory::Quota].into_iter().collect(), None)
            .unwrap()
            .quota
            .unwrap()
    };
    assert_eq!(observe(&f.adapter).outcome, ObservationOutcome::Unknown);
    let probe = |pct: f64, end: &'static str| {
        f.adapter
            .clone()
            .with_quota_probe(Arc::new(move |url, key, _| {
                let expected =
                    "https://api.fireworks.ai/v1/accounts/FAKE-org/users/FAKE-user/nexusPlanUsage";
                assert_eq!(url, expected);
                assert!(key == KEY);
                Ok(json!({
                    "rollingWindow":{"usedPercent":25,"endTime":"2099-01-01T00:00:00Z"},
                    "monthly":{"usedPercent":pct,"endTime":end}
                })
                .to_string()
                .into_bytes())
            }))
    };
    let good = probe(70.0, "2099-02-01T00:00:00Z");
    let snapshots = observe(&good).content.unwrap().snapshots;
    assert_eq!(snapshots.len(), 2);
    assert_eq!(snapshots[0].utilization, 0.25);
    assert_eq!(snapshots[1].utilization, 0.7);
    assert_eq!(
        snapshots[1].resets_at.as_deref(),
        Some("2099-02-01T00:00:00Z")
    );
    for bad in [
        probe(-1., "2099-01-01T00:00:00Z"),
        probe(101., "2099-01-01T00:00:00Z"),
        probe(50., "bad"),
    ] {
        assert!(matches!(
            observe(&bad).outcome,
            ObservationOutcome::Failed { .. }
        ));
    }
    for id in ["..", "x/y", "x?y", "x%2fy"] {
        fsx::write_atomic(
            &f.home.join("account_meta.json"),
            json!({"account_id":id,"user_id":"FAKE-user"})
                .to_string()
                .as_bytes(),
        )
        .unwrap();
        assert!(matches!(
            observe(&good).outcome,
            ObservationOutcome::Failed { .. }
        ));
    }
    fs::remove_file(f.home.join("account_meta.json")).unwrap();
    assert_eq!(observe(&good).outcome, ObservationOutcome::Unknown);
}

#[cfg(unix)]
#[test]
fn oauth_port_uses_isolated_home_and_replays() {
    use coding_agent_manager_lib::{
        account_authority::{GeminiLoginPort, LoginPort},
        login::{LoginBrowserMode, LoginService, LoginStartRequest, LoginState},
        providers::{claude_code::ClaudeCodeAdapter, gemini_cli::GeminiCliAdapter},
    };
    use std::os::unix::fs::PermissionsExt;
    let f = Fixture::new();
    const FAKE_LOGIN: &str = r#"
 test "$HOME" = "$PWD"
 test "$XDG_CONFIG_HOME" = "$HOME/config"
 test "$XDG_DATA_HOME" = "$HOME/data"
 test "$XDG_STATE_HOME" = "$HOME/state"
 test "$XDG_CACHE_HOME" = "$HOME/cache"
 test -z "${FIREWORKS_API_KEY+x}"
 test "$BROWSER" = /bin/true
 echo https://nexus.fireworks.ai/login
 mkdir -p "$XDG_CONFIG_HOME/nexus"
 printf '%s' '{"access_token":"FAKE-fireworks-integration-key"}' > "$XDG_CONFIG_HOME/nexus/credentials.json"
 "#;
    let adapter = f.adapter.with_oauth_login_runner(Arc::new(|| {
        let mut cmd = std::process::Command::new("/bin/sh");
        cmd.args(["-ec", FAKE_LOGIN]);
        cmd
    }));
    let rt = tokio::runtime::Runtime::new().unwrap();
    let service = LoginService::new(
        StoredAccountRegistry::new(f.registry.metadata_path()),
        rt.handle().clone(),
    );
    let port = GeminiLoginPort::new(
        service,
        GeminiCliAdapter::default(),
        ClaudeCodeAdapter::default(),
    )
    .with_fireworks_nexus_adapter(adapter);
    let start = |reauthenticate| {
        port.start_with_browser_mode(
            LoginStartRequest {
                provider_id: PROVIDER_ID.into(),
                account_id: "work".into(),
                label: "Work".into(),
                auth_kind: AuthKind::OAuth,
                idempotency_key: format!("fireworks-login-{reauthenticate}"),
                device_auth: false,
                reauthenticate,
            },
            LoginBrowserMode::CallerManaged,
        )
        .unwrap()
    };
    for reauth in [false, true] {
        let status = start(reauth);
        for _ in 0..200 {
            let current = port.status(&status.handle, &status.binding).unwrap();
            if current.state == LoginState::Ready {
                break;
            }
            assert_ne!(current.state, LoginState::Failed);
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert_eq!(start(reauth).handle, status.handle);
        assert_eq!(
            port.status(&status.handle, &status.binding).unwrap().state,
            LoginState::Ready
        );
        for (relative, mode) in [
            ("config", 0o700),
            ("config/nexus", 0o700),
            ("config/nexus/credentials.json", 0o600),
        ] {
            let permissions = fs::metadata(f.home.join(relative)).unwrap().permissions();
            assert_eq!(permissions.mode() & 0o777, mode, "{relative}");
        }
    }
    assert_eq!(
        f.registry.complete(PROVIDER_ID, "work").unwrap().auth_kind,
        AuthKind::OAuth
    );
    assert!(
        read_managed_credential(&f.data, "work")
            .unwrap()
            .unwrap()
            .as_slice()
            == KEY.as_bytes()
    );
    assert!(f.home.join("account_meta.json").is_file());
}
