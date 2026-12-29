//! Durable, secret-free per-account usage ledger and the persistent
//! `ObservedQuotaCache` write-through.

use coding_agent_manager_lib::model::{QuotaSnapshot, QuotaSource};
use coding_agent_manager_lib::paths::usage_ledger_path;
use coding_agent_manager_lib::quota_cache::{
    snapshot_is_expired_with_reset_boundary, ObservedQuotaCache,
};
use coding_agent_manager_lib::reset_override::{
    ManualResetOverride, ResetOverrideSource, ResetOverrideStore,
};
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

fn cycle_snapshot(
    account: &str,
    utilization: f32,
    captured: OffsetDateTime,
    reset: OffsetDateTime,
) -> QuotaSnapshot {
    QuotaSnapshot {
        account_id: account.to_owned(),
        model: None,
        utilization,
        window_label: Some("5h".to_owned()),
        resets_at: Some(stamp(reset)),
        captured_at: stamp(captured),
        source: QuotaSource::Header,
        account_incarnation: Some("inc-1".to_owned()),
    }
}

#[test]
fn burn_velocity_learns_in_cycle_and_survives_cache_write_through() {
    let dir = tempfile::tempdir().expect("directory");
    let path = usage_ledger_path(dir.path());
    let cache = ObservedQuotaCache::with_persistence(path.clone());
    let now = OffsetDateTime::now_utc();
    let reset = now + Duration::hours(2);
    let observations = [
        cycle_snapshot("work", 0.1, now - Duration::hours(3), reset),
        cycle_snapshot("work", 0.3, now - Duration::hours(2), reset),
        cycle_snapshot(
            "work",
            0.7,
            now - Duration::hours(1),
            reset + Duration::seconds(30),
        ),
    ];
    let mut ledger = UsageLedger::new();
    assert_eq!(
        cache.learned_burn_rate("provider", "work", Some("5h")),
        None
    );
    assert_eq!(
        ledger.learned_burn_rate("provider", "work", Some("5h")),
        None
    );
    for snapshot in observations {
        cache.record_all_for_incarnation("provider", Some("inc-1"), [snapshot.clone()]);
        assert!(ledger.record_snapshot("provider", snapshot));
    }
    let learned = ledger
        .learned_burn_rate("provider", "work", Some("5h"))
        .expect("rate");
    assert_eq!(learned.sample_count, 2);
    assert!((learned.utilization_per_hour - 0.27).abs() < 1e-6);
    assert_eq!(
        ledger.learned_burn_rate("provider", "new", Some("5h")),
        Some(learned)
    );
    assert_eq!(
        ledger.learned_burn_rate("provider", "new", Some("7d")),
        None
    );
    assert_eq!(ledger.learned_burn_rate("other", "work", Some("5h")), None);

    for snapshot in [
        // Negative delta, even though the vendor failed to change its reported reset.
        cycle_snapshot("work", 0.1, now - Duration::minutes(2), reset),
        // Jitter below a minute.
        cycle_snapshot("work", 0.5, now - Duration::seconds(100), reset),
        // Unrelated account incarnation.
        QuotaSnapshot {
            account_incarnation: Some("inc-2".to_owned()),
            ..cycle_snapshot("work", 0.9, now - Duration::seconds(1), reset)
        },
    ] {
        cache.record_all_for_incarnation(
            "provider",
            snapshot.account_incarnation.as_deref(),
            [snapshot.clone()],
        );
        assert!(ledger.record_snapshot("provider", snapshot));
    }
    assert_eq!(
        ledger.learned_burn_rate("provider", "work", Some("5h")),
        Some(learned)
    );
    assert_eq!(
        cache.learned_burn_rate("provider", "work", Some("5h")),
        Some(learned)
    );
    let reloaded = ObservedQuotaCache::with_persistence(path);
    assert_eq!(
        reloaded.learned_burn_rate("provider", "work", Some("5h")),
        Some(learned)
    );
}

#[test]
fn provider_burn_rate_fallback_keeps_window_lengths_separate() {
    let now = OffsetDateTime::now_utc();
    let reset = now + Duration::days(5);
    let mut ledger = UsageLedger::new();
    for (elapsed, utilization) in [(2, 0.10), (1, 0.105)] {
        assert!(ledger.record_snapshot(
            "provider",
            QuotaSnapshot {
                window_label: Some("7d".to_owned()),
                ..cycle_snapshot("work", utilization, now - Duration::hours(elapsed), reset)
            },
        ));
    }

    assert!(ledger
        .learned_burn_rate("provider", "new", Some(" 7D "))
        .is_some());
    assert_eq!(
        ledger.learned_burn_rate("provider", "new", Some("5h")),
        None
    );
    assert_eq!(
        ledger.learned_burn_rate("provider", "work", Some("5h")),
        None
    );
}

#[test]
fn burn_velocity_gates_elapsed_time_and_cycle_and_clamps_the_rate() {
    let mut ledger = UsageLedger::new();
    let now = OffsetDateTime::now_utc();
    for (account, start, end, previous_reset, reset) in [
        (
            "too-far",
            now - Duration::days(8),
            now,
            now + Duration::hours(5),
            now + Duration::hours(5),
        ),
        (
            "new-cycle",
            now - Duration::hours(1),
            now,
            now - Duration::minutes(1),
            now + Duration::hours(5),
        ),
    ] {
        ledger.record_snapshot(
            "provider",
            cycle_snapshot(account, 0.0, start, previous_reset),
        );
        ledger.record_snapshot("provider", cycle_snapshot(account, 1.0, end, reset));
    }
    assert_eq!(
        ledger.learned_burn_rate("provider", "too-far", Some("5h")),
        None
    );
    assert_eq!(
        ledger.learned_burn_rate("provider", "new-cycle", Some("5h")),
        None
    );

    let reset = now + Duration::hours(5);
    ledger.record_snapshot(
        "provider",
        cycle_snapshot("cap", 0.0, now - Duration::minutes(1), reset),
    );
    // Moving forecast, but this observation still predates the previous reset.
    ledger.record_snapshot(
        "provider",
        cycle_snapshot("cap", 1.0, now, reset + Duration::minutes(10)),
    );
    let rate = ledger
        .learned_burn_rate("provider", "cap", Some("5h"))
        .expect("rate");
    assert_eq!(rate.sample_count, 1);
    assert_eq!(rate.utilization_per_hour, 10.0);
}

#[test]
fn passed_resets_discard_pre_reset_data_and_preserve_boundary_observations() {
    let dir = tempfile::tempdir().expect("directory");
    let path = usage_ledger_path(dir.path());
    let now = OffsetDateTime::now_utc();
    let boundary = now - Duration::minutes(1);
    let before = boundary - Duration::seconds(1);
    let deadline = now + Duration::days(3);
    let mut overrides = ResetOverrideStore::load(dir.path()).expect("empty store");
    for (provider, account) in [("provider", None), ("other", Some("target"))] {
        overrides
            .set_override(
                ManualResetOverride {
                    provider_id: provider.to_owned(),
                    account_id: account.map(str::to_owned),
                    resets_at: stamp(boundary),
                    created_at: stamp(before),
                    source: ResetOverrideSource::Manual,
                    note: None,
                },
                before,
            )
            .expect("override");
    }

    let cache = ObservedQuotaCache::with_persistence(path.clone());
    let stale = cycle_snapshot("stale", 0.99, before, deadline);
    assert!(!snapshot_is_expired_with_reset_boundary(
        &stale,
        before,
        Some(boundary)
    ));
    assert!(snapshot_is_expired_with_reset_boundary(
        &stale,
        boundary,
        Some(boundary)
    ));
    assert!(snapshot_is_expired_with_reset_boundary(
        &QuotaSnapshot {
            captured_at: "invalid".to_owned(),
            ..stale.clone()
        },
        boundary,
        Some(boundary)
    ));
    for (provider, account, observed) in [
        ("provider", "stale", before),
        ("provider", "fresh", boundary),
        ("other", "target", before),
        ("other", "unaffected", before),
    ] {
        cache.record_all_for_incarnation(
            provider,
            Some("inc-1"),
            [cycle_snapshot(account, 0.99, observed, deadline)],
        );
        cache.record_throttle_until_for_incarnation_at(
            provider,
            account,
            Some("inc-1"),
            deadline,
            observed,
        );
    }
    cache.apply_reset_overrides(&overrides, before);
    assert_eq!(cache.snapshots_for_provider_at("provider", before).len(), 2);
    cache.apply_reset_overrides(&overrides, boundary);
    let reloaded = ObservedQuotaCache::with_persistence(path);
    for observed in [&cache, &reloaded] {
        for (provider, account, present) in [
            ("provider", "stale", false),
            ("provider", "fresh", true),
            ("other", "target", false),
            ("other", "unaffected", true),
        ] {
            let snapshots = observed.snapshots_for_account_incarnation_at(
                provider,
                account,
                Some("inc-1"),
                boundary,
            );
            assert_eq!(snapshots.len(), usize::from(present));
            assert_eq!(
                observed.throttle_until_for_incarnation_at(
                    provider,
                    account,
                    Some("inc-1"),
                    boundary,
                ),
                present.then_some(deadline)
            );
        }
    }
}

#[test]
fn legacy_ledger_preserves_cooldowns_until_a_matching_manual_reset() {
    let now = OffsetDateTime::now_utc();
    let deadline = now + Duration::hours(5);
    let legacy = serde_json::json!({
        "schemaVersion": 1,
        "throttles": [{
            "providerId": "provider",
            "accountId": "work",
            "accountIncarnation": "inc-1",
            "until": stamp(deadline)
        }]
    });
    let mut ledger = UsageLedger::decode(&serde_json::to_vec(&legacy).expect("bytes"), now)
        .expect("legacy document");
    assert_eq!(ledger.learned_burn_rate("provider", "work", None), None);
    assert_eq!(
        ledger.throttle_until("provider", "work", "inc-1", now),
        Some(deadline)
    );
    ledger.invalidate_before_reset("provider", Some("unrelated"), now);
    assert_eq!(
        ledger.throttle_until("provider", "work", "inc-1", now),
        Some(deadline)
    );
    ledger.invalidate_before_reset("provider", None, now);
    assert_eq!(
        ledger.throttle_until("provider", "work", "inc-1", now),
        None
    );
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
