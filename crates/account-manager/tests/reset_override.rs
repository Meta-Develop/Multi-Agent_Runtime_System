use coding_agent_manager_lib::paths::reset_overrides_path;
use coding_agent_manager_lib::reset_override::{
    ManualResetOverride, ResetOverrideSource, ResetOverrideStore,
};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};

fn now() -> OffsetDateTime {
    OffsetDateTime::parse("2030-01-01T00:00:00Z", &Rfc3339).expect("time")
}

fn entry(provider: &str, account: Option<&str>, resets_at: OffsetDateTime) -> ManualResetOverride {
    ManualResetOverride {
        provider_id: provider.to_owned(),
        account_id: account.map(str::to_owned),
        resets_at: resets_at.format(&Rfc3339).expect("reset"),
        created_at: now().format(&Rfc3339).expect("creation"),
        source: ResetOverrideSource::Manual,
        note: Some("  promotional reset  ".to_owned()),
    }
}

#[test]
fn store_reloads_before_mutations_and_resolves_active_and_passed_overrides() {
    let dir = tempfile::tempdir().expect("directory");
    let mut first = ResetOverrideStore::load(dir.path()).expect("empty store");
    let mut second = ResetOverrideStore::load(dir.path()).expect("empty store");
    let earlier = now() + Duration::hours(1);
    let later = now() + Duration::hours(2);

    let saved = first
        .set_override(entry(" provider ", None, earlier), now())
        .expect("provider reset");
    assert_eq!(saved.provider_id, "provider");
    assert_eq!(saved.note.as_deref(), Some("promotional reset"));

    second
        .set_override(entry("provider", Some("work"), later), now())
        .expect("account reset from stale view");
    assert_eq!(second.list_active(None, now()).len(), 2);
    assert_eq!(
        second.effective_manual_reset_at("provider", "work", now()),
        Some(earlier)
    );
    assert_eq!(
        second.effective_manual_reset_at("provider", "work", earlier),
        Some(later)
    );
    assert_eq!(
        second.latest_passed_reset_at("provider", "work", later),
        Some(later)
    );
    assert_eq!(
        second.latest_passed_reset_at("provider", "other", later),
        Some(earlier)
    );

    // An offset spelling of the same instant still ties with the provider reset.
    let mut tied = entry("provider", Some("work"), earlier);
    tied.resets_at = "2030-01-01T10:00:00+09:00".to_owned();
    first.set_override(tied, now()).expect("upsert");
    let active = first.list_active(Some("provider"), now());
    assert_eq!(active[0].account_id, None);
    assert_eq!(active[1].account_id.as_deref(), Some("work"));
    assert_eq!(
        first.effective_manual_override("provider", "work", now()),
        Some(active[1].clone())
    );

    assert!(second
        .clear_override("provider", Some("work"))
        .expect("clear"));
    assert!(!second
        .clear_override("provider", Some("work"))
        .expect("already clear"));
    assert_eq!(second.list_active(None, now()), vec![saved]);

    let after_retention = earlier + Duration::days(7) + Duration::seconds(1);
    assert_eq!(
        second.latest_passed_reset_at("provider", "work", after_retention),
        None
    );
    second
        .set_override(
            entry("another", None, after_retention + Duration::hours(1)),
            after_retention,
        )
        .expect("set and prune");
    let contents = std::fs::read_to_string(reset_overrides_path(dir.path())).expect("document");
    assert!(!contents.contains("\"provider\""));
}

#[test]
fn invalid_entries_and_unrecognized_documents_fail_closed() {
    let dir = tempfile::tempdir().expect("directory");
    let mut store = ResetOverrideStore::load(dir.path()).expect("empty store");
    let valid = entry("provider", None, now() + Duration::hours(1));
    for invalid in [
        entry(" ", None, now() + Duration::hours(1)),
        entry("provider", Some(""), now() + Duration::hours(1)),
        entry("provider", None, now()),
        ManualResetOverride {
            note: Some(" ".to_owned()),
            ..valid.clone()
        },
        ManualResetOverride {
            note: Some("bad\ntext".to_owned()),
            ..valid.clone()
        },
        ManualResetOverride {
            provider_id: "é".repeat(129),
            ..valid.clone()
        },
        ManualResetOverride {
            created_at: "tomorrow".to_owned(),
            ..valid.clone()
        },
        ManualResetOverride {
            resets_at: "tomorrow".to_owned(),
            ..valid.clone()
        },
    ] {
        assert!(store.set_override(invalid, now()).is_err());
    }
    let path = reset_overrides_path(dir.path());
    assert!(!path.exists());

    for invalid in [
        "malformed",
        r#"{"schemaVersion":2,"overrides":[]}"#,
        r#"{"schemaVersion":1,"overrides":[],"token":"fake"}"#,
        r#"{"schemaVersion":1,"overrides":[{"providerId":"provider","resetsAt":"2030-01-01T01:00:00Z","createdAt":"2030-01-01T00:00:00Z","source":"manual","token":"fake"}]}"#,
    ] {
        std::fs::write(&path, invalid).expect("write fixture");
        assert!(ResetOverrideStore::load(dir.path()).is_err());
        assert!(store.set_override(valid.clone(), now()).is_err());
        assert!(store.clear_override("provider", None).is_err());
        assert_eq!(std::fs::read_to_string(&path).expect("unchanged"), invalid);
    }
}
