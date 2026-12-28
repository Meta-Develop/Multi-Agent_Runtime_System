//! Durable, secret-free per-account usage ledger and the persistent
//! `ObservedQuotaCache` write-through.

use coding_agent_manager_lib::model::{QuotaSnapshot, QuotaSource};
use coding_agent_manager_lib::paths::usage_ledger_path;
use coding_agent_manager_lib::quota_cache::ObservedQuotaCache;
use coding_agent_manager_lib::usage_ledger::{
    LiveAccountIncarnation, UsageLedger, MAX_LEDGER_ENTRIES,
};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};

fn stamp(value: OffsetDateTime) -> String {
    value.format(&Rfc3339).unwrap()
}

fn snapshot(
    account: &str,
    incarnation: Option<&str>,
    utilization: f32,
    resets_in: Option<Duration>,
    captured_ago: Duration,
) -> QuotaSnapshot {
    let now = OffsetDateTime::now_utc();
    QuotaSnapshot {
        account_id: account.to_owned(),
        model: None,
        utilization,
        window_label: Some("5h".to_owned()),
        resets_at: resets_in.map(|delta| stamp(now + delta)),
        captured_at: stamp(now - captured_ago),
        source: QuotaSource::Header,
        account_incarnation: incarnation.map(str::to_owned),
    }
}

fn live(provider: &str, account: &str, incarnation: &str) -> LiveAccountIncarnation {
    LiveAccountIncarnation {
        provider_id: provider.to_owned(),
        account_id: account.to_owned(),
        account_incarnation: incarnation.to_owned(),
    }
}

#[test]
fn ledger_round_trips_snapshots_and_throttles_atomically() {
    let dir = tempfile::tempdir().unwrap();
    let path = usage_ledger_path(dir.path());
    let now = OffsetDateTime::now_utc();

    let mut ledger = UsageLedger::new();
    assert!(ledger.record_snapshot(
        "claude-code",
        snapshot(
            "work",
            Some("inc-1"),
            0.4,
            Some(Duration::hours(2)),
            Duration::seconds(5)
        ),
    ));
    assert!(ledger.record_throttle("claude-code", "work", "inc-1", now + Duration::minutes(3)));
    ledger.save(&path, now).unwrap();

    let reloaded = UsageLedger::load(&path, now).unwrap();
    assert_eq!(reloaded, ledger);
    assert_eq!(reloaded.snapshot_count(), 1);
    assert_eq!(reloaded.throttle_count(), 1);
    let snapshots = reloaded.snapshots_for("claude-code", "work", "inc-1", now);
    assert_eq!(snapshots.len(), 1);
    assert!((snapshots[0].utilization - 0.4).abs() < f32::EPSILON);
    assert!(reloaded
        .throttle_until("claude-code", "work", "inc-1", now)
        .is_some());
    // Other incarnations of the same account id see nothing.
    assert!(reloaded
        .snapshots_for("claude-code", "work", "inc-2", now)
        .is_empty());
    assert!(reloaded
        .throttle_until("claude-code", "work", "inc-2", now)
        .is_none());
}

#[test]
fn missing_ledger_is_empty_and_unknown_or_future_documents_are_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let path = usage_ledger_path(dir.path());
    let now = OffsetDateTime::now_utc();
    assert!(UsageLedger::load(&path, now).unwrap().is_empty());

    for bad in [
        r#"{"schemaVersion":2,"entries":[],"throttles":[]}"#,
        r#"{"schemaVersion":1,"entries":[],"throttles":[],"token":"x"}"#,
        "garbage",
    ] {
        std::fs::write(&path, bad).unwrap();
        assert!(UsageLedger::load(&path, now).is_err(), "must reject {bad}");
    }
}

#[test]
fn ledger_never_stores_unbound_invalid_or_older_snapshots() {
    let mut ledger = UsageLedger::new();
    // No incarnation: not attributable to one account lifetime.
    assert!(!ledger.record_snapshot(
        "claude-code",
        snapshot(
            "work",
            None,
            0.4,
            Some(Duration::hours(1)),
            Duration::seconds(1)
        ),
    ));
    // Out-of-range utilization.
    assert!(!ledger.record_snapshot(
        "claude-code",
        snapshot(
            "work",
            Some("inc"),
            1.5,
            Some(Duration::hours(1)),
            Duration::seconds(1)
        ),
    ));
    assert!(ledger.is_empty());

    assert!(ledger.record_snapshot(
        "claude-code",
        snapshot(
            "work",
            Some("inc"),
            0.5,
            Some(Duration::hours(1)),
            Duration::seconds(1)
        ),
    ));
    // An older observation of the same key never replaces a newer one.
    assert!(!ledger.record_snapshot(
        "claude-code",
        snapshot(
            "work",
            Some("inc"),
            0.1,
            Some(Duration::hours(1)),
            Duration::minutes(5)
        ),
    ));
    assert_eq!(ledger.snapshot_count(), 1);
    let kept = ledger.snapshots_for("claude-code", "work", "inc", OffsetDateTime::now_utc());
    assert!((kept[0].utilization - 0.5).abs() < f32::EPSILON);
}

#[test]
fn throttle_deadlines_only_extend() {
    let now = OffsetDateTime::now_utc();
    let mut ledger = UsageLedger::new();
    ledger.record_throttle("p", "a", "i", now + Duration::minutes(10));
    ledger.record_throttle("p", "a", "i", now + Duration::minutes(1));
    assert_eq!(
        ledger.throttle_until("p", "a", "i", now),
        Some(now + Duration::minutes(10))
    );
    assert!(!ledger.record_throttle("p", " ", "i", now + Duration::minutes(1)));
}

#[test]
fn expired_entries_are_pruned_on_load_and_save() {
    let dir = tempfile::tempdir().unwrap();
    let path = usage_ledger_path(dir.path());
    let now = OffsetDateTime::now_utc();

    let mut ledger = UsageLedger::new();
    // Past reset, resetless entry older than 15 minutes, and an elapsed throttle.
    ledger.record_snapshot(
        "p",
        snapshot(
            "a",
            Some("i"),
            0.2,
            Some(Duration::minutes(30)),
            Duration::seconds(1),
        ),
    );
    ledger.record_snapshot(
        "p",
        snapshot("b", Some("i"), 0.2, None, Duration::minutes(20)),
    );
    ledger.record_snapshot(
        "p",
        snapshot(
            "c",
            Some("i"),
            0.2,
            Some(Duration::hours(1)),
            Duration::seconds(1),
        ),
    );
    ledger.record_throttle("p", "c", "i", now + Duration::minutes(1));
    ledger.record_throttle("p", "d", "i", now + Duration::seconds(10));
    ledger.save(&path, now).unwrap();

    // Saving drops the already-stale resetless entry.
    let after_save = UsageLedger::load(&path, now).unwrap();
    assert_eq!(after_save.snapshot_count(), 2);

    // Loading later drops the entry whose reset has passed and the throttle.
    let later = now + Duration::minutes(45);
    let after_load = UsageLedger::load(&path, later).unwrap();
    assert_eq!(after_load.snapshot_count(), 1);
    assert!(after_load.snapshots_for("p", "c", "i", later).len() == 1);
    assert_eq!(after_load.throttle_count(), 0);
}

#[test]
fn stale_incarnations_are_pruned_per_listed_provider_only() {
    let now = OffsetDateTime::now_utc();
    let mut ledger = UsageLedger::new();
    for (provider, account, incarnation) in [
        ("p", "a", "old"),
        ("p", "a", "new"),
        ("p", "b", "gone"),
        ("other", "x", "whatever"),
    ] {
        ledger.record_snapshot(
            provider,
            snapshot(
                account,
                Some(incarnation),
                0.3,
                Some(Duration::hours(1)),
                Duration::seconds(1),
            ),
        );
        ledger.record_throttle(provider, account, incarnation, now + Duration::minutes(5));
    }
    ledger.retain_live_incarnations(&["p"], &[live("p", "a", "new")]);
    assert_eq!(ledger.snapshot_count(), 2);
    assert_eq!(ledger.throttle_count(), 2);
    assert_eq!(ledger.snapshots_for("p", "a", "new", now).len(), 1);
    assert!(ledger.snapshots_for("p", "a", "old", now).is_empty());
    assert!(ledger.snapshots_for("p", "b", "gone", now).is_empty());
    // A provider not named in the live view keeps its history.
    assert_eq!(ledger.snapshots_for("other", "x", "whatever", now).len(), 1);
}

#[test]
fn entry_count_is_bounded() {
    let dir = tempfile::tempdir().unwrap();
    let path = usage_ledger_path(dir.path());
    let now = OffsetDateTime::now_utc();
    let mut ledger = UsageLedger::new();
    for index in 0..(MAX_LEDGER_ENTRIES + 40) {
        ledger.record_snapshot(
            "p",
            snapshot(
                &format!("acct-{index}"),
                Some("i"),
                0.1,
                Some(Duration::hours(1)),
                Duration::seconds(i64::try_from(index).unwrap() % 600),
            ),
        );
    }
    ledger.save(&path, now).unwrap();
    let reloaded = UsageLedger::load(&path, now).unwrap();
    assert_eq!(reloaded.snapshot_count(), MAX_LEDGER_ENTRIES);
}

#[test]
fn persisted_ledger_contains_no_credential_material() {
    let dir = tempfile::tempdir().unwrap();
    let path = usage_ledger_path(dir.path());
    let cache = ObservedQuotaCache::with_persistence(path.clone());
    cache.record_all_for_incarnation(
        "claude-code",
        Some("inc-1"),
        [snapshot(
            "work",
            Some("inc-1"),
            0.5,
            Some(Duration::hours(1)),
            Duration::seconds(1),
        )],
    );
    cache.reconcile_credential_fingerprint("claude-code", "work", "inc-1", [7_u8; 32]);
    let text = std::fs::read_to_string(&path).unwrap();
    let lowered = text.to_ascii_lowercase();
    for forbidden in [
        "token",
        "secret",
        "password",
        "apikey",
        "api_key",
        "credential",
        "fingerprint",
    ] {
        assert!(
            !lowered.contains(forbidden),
            "ledger leaks `{forbidden}`: {text}"
        );
    }
    let json: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(json["schemaVersion"], 1);
}

#[test]
fn persistent_cache_restores_snapshots_and_throttles_after_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = usage_ledger_path(dir.path());
    let now = OffsetDateTime::now_utc();

    {
        let cache = ObservedQuotaCache::with_persistence(path.clone());
        cache.record_all_for_incarnation(
            "claude-code",
            Some("inc-1"),
            [snapshot(
                "work",
                Some("inc-1"),
                0.5,
                Some(Duration::hours(1)),
                Duration::seconds(1),
            )],
        );
        cache.record_throttle_until_for_incarnation(
            "claude-code",
            "work",
            Some("inc-1"),
            now + Duration::minutes(4),
        );
        // Unbound observations are process-local and never persisted.
        cache.record_all(
            "claude-code",
            [snapshot(
                "env-target",
                None,
                0.9,
                Some(Duration::hours(1)),
                Duration::seconds(1),
            )],
        );
    }

    let restarted = ObservedQuotaCache::with_persistence(path.clone());
    let restored =
        restarted.snapshots_for_account_incarnation_at("claude-code", "work", Some("inc-1"), now);
    assert_eq!(restored.len(), 1);
    assert!((restored[0].utilization - 0.5).abs() < f32::EPSILON);
    assert!(restarted
        .throttle_until_for_incarnation_at("claude-code", "work", Some("inc-1"), now)
        .is_some());
    assert!(restarted
        .snapshots_for_account_incarnation_at("claude-code", "env-target", None, now)
        .is_empty());
    // A replaced account (new incarnation) never inherits restored usage.
    assert!(restarted
        .snapshots_for_account_incarnation_at("claude-code", "work", Some("inc-2"), now)
        .is_empty());
}

#[test]
fn persistent_cache_writes_through_eviction_and_prune() {
    let dir = tempfile::tempdir().unwrap();
    let path = usage_ledger_path(dir.path());
    let now = OffsetDateTime::now_utc();
    let cache = ObservedQuotaCache::with_persistence(path.clone());
    for (account, incarnation) in [("a", "inc-a"), ("b", "inc-b")] {
        cache.record_all_for_incarnation(
            "p",
            Some(incarnation),
            [snapshot(
                account,
                Some(incarnation),
                0.3,
                Some(Duration::hours(1)),
                Duration::seconds(1),
            )],
        );
    }
    assert_eq!(UsageLedger::load(&path, now).unwrap().snapshot_count(), 2);

    cache.invalidate_account_incarnation("p", "a", Some("inc-a"));
    assert_eq!(UsageLedger::load(&path, now).unwrap().snapshot_count(), 1);

    cache.prune_stale_incarnations("p", &[("c".to_owned(), "inc-c".to_owned())]);
    assert!(UsageLedger::load(&path, now).unwrap().is_empty());
}

#[test]
fn in_memory_cache_never_touches_disk_and_corrupt_ledger_starts_empty() {
    let dir = tempfile::tempdir().unwrap();
    let path = usage_ledger_path(dir.path());
    let now = OffsetDateTime::now_utc();

    let memory = ObservedQuotaCache::new();
    memory.record_all_for_incarnation(
        "p",
        Some("inc"),
        [snapshot(
            "a",
            Some("inc"),
            0.3,
            Some(Duration::hours(1)),
            Duration::seconds(1),
        )],
    );
    memory.flush();
    assert!(!path.exists());

    std::fs::write(&path, "{ not a ledger").unwrap();
    let cache = ObservedQuotaCache::with_persistence(path.clone());
    assert!(cache
        .snapshots_for_account_incarnation_at("p", "a", Some("inc"), now)
        .is_empty());
    cache.record_all_for_incarnation(
        "p",
        Some("inc"),
        [snapshot(
            "a",
            Some("inc"),
            0.3,
            Some(Duration::hours(1)),
            Duration::seconds(1),
        )],
    );
    assert_eq!(UsageLedger::load(&path, now).unwrap().snapshot_count(), 1);
}
