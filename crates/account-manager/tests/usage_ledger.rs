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

#[test]
fn the_shared_persistent_cache_is_one_durable_instance_per_ledger_path() {
    use coding_agent_manager_lib::quota_cache::shared_persistent_observed_quota_cache;
    let dir = tempfile::tempdir().unwrap();
    let path = usage_ledger_path(dir.path());
    let relay_side = shared_persistent_observed_quota_cache(path.clone());
    let dashboard_side = shared_persistent_observed_quota_cache(path.clone());
    assert!(
        std::sync::Arc::ptr_eq(&relay_side, &dashboard_side),
        "one writer per ledger: the relay and the dashboard share the instance"
    );
    relay_side.record_all_for_incarnation(
        "codex-cli",
        Some("0123456789abcdef0123456789abcdef"),
        [snapshot(
            "acct-1",
            Some("0123456789abcdef0123456789abcdef"),
            0.7,
            Some(Duration::hours(1)),
            Duration::seconds(1),
        )],
    );
    // The dashboard sees the relay's observation immediately, and a fresh load
    // of the ledger file finds it too.
    let seen = dashboard_side.snapshots_for_account_incarnation_at(
        "codex-cli",
        "acct-1",
        Some("0123456789abcdef0123456789abcdef"),
        OffsetDateTime::now_utc(),
    );
    assert_eq!(seen.len(), 1);
    let reloaded = ObservedQuotaCache::with_persistence(path);
    assert_eq!(
        reloaded
            .snapshots_for_account_incarnation_at(
                "codex-cli",
                "acct-1",
                Some("0123456789abcdef0123456789abcdef"),
                OffsetDateTime::now_utc(),
            )
            .len(),
        1
    );
}

#[test]
fn concurrent_relay_and_cli_caches_never_clobber_each_others_observations() {
    let dir = tempfile::tempdir().unwrap();
    let path = usage_ledger_path(dir.path());
    let now = OffsetDateTime::now_utc();

    // Both processes loaded the (empty) ledger before either wrote anything.
    let relay = ObservedQuotaCache::with_persistence(path.clone());
    let cli = ObservedQuotaCache::with_persistence(path.clone());

    // Out of order: the relay records and writes through first; the CLI refresh
    // finishes later with a disjoint observation and a throttle of its own.
    relay.record_all_for_incarnation(
        "claude-code",
        Some("inc-1"),
        [snapshot(
            "relay-acct",
            Some("inc-1"),
            0.30,
            Some(Duration::hours(2)),
            Duration::seconds(5),
        )],
    );
    cli.record_all_for_incarnation(
        "claude-code",
        Some("inc-2"),
        [snapshot(
            "cli-acct",
            Some("inc-2"),
            0.60,
            Some(Duration::hours(2)),
            Duration::seconds(3),
        )],
    );
    cli.record_throttle_until_for_incarnation(
        "claude-code",
        "cli-acct",
        Some("inc-2"),
        now + Duration::minutes(4),
    );

    // The durable document keeps BOTH observations (and the throttle).
    let fresh = ObservedQuotaCache::with_persistence(path.clone());
    let relay_seen =
        fresh.snapshots_for_account_incarnation_at("claude-code", "relay-acct", Some("inc-1"), now);
    let cli_seen =
        fresh.snapshots_for_account_incarnation_at("claude-code", "cli-acct", Some("inc-2"), now);
    assert_eq!(relay_seen.len(), 1, "the relay observation survived");
    assert_eq!(cli_seen.len(), 1, "the CLI observation survived");
    assert!(fresh
        .throttle_until_for_incarnation_at("claude-code", "cli-acct", Some("inc-2"), now)
        .is_some());

    // The still-running relay also sees the CLI's observation after its next write.
    relay.flush();
    assert_eq!(
        relay
            .snapshots_for_account_incarnation_at("claude-code", "cli-acct", Some("inc-2"), now)
            .len(),
        1
    );
}

#[test]
fn concurrent_writers_keep_the_freshest_observation_of_one_key() {
    let dir = tempfile::tempdir().unwrap();
    let path = usage_ledger_path(dir.path());
    let now = OffsetDateTime::now_utc();
    let relay = ObservedQuotaCache::with_persistence(path.clone());
    let cli = ObservedQuotaCache::with_persistence(path.clone());

    // The relay observes the newer value first; the CLI then writes an older one.
    relay.record_all_for_incarnation(
        "claude-code",
        Some("inc-1"),
        [snapshot(
            "shared",
            Some("inc-1"),
            0.70,
            Some(Duration::hours(2)),
            Duration::seconds(1),
        )],
    );
    cli.record_all_for_incarnation(
        "claude-code",
        Some("inc-1"),
        [snapshot(
            "shared",
            Some("inc-1"),
            0.20,
            Some(Duration::hours(2)),
            Duration::minutes(10),
        )],
    );
    let fresh = ObservedQuotaCache::with_persistence(path);
    let seen =
        fresh.snapshots_for_account_incarnation_at("claude-code", "shared", Some("inc-1"), now);
    assert_eq!(seen.len(), 1);
    assert!(
        (seen[0].utilization - 0.70).abs() < f32::EPSILON,
        "the older write never replaces the fresher observation"
    );
}

#[test]
fn an_eviction_is_not_resurrected_by_the_merge_with_the_disk_document() {
    let dir = tempfile::tempdir().unwrap();
    let path = usage_ledger_path(dir.path());
    let now = OffsetDateTime::now_utc();
    let writer = ObservedQuotaCache::with_persistence(path.clone());
    writer.record_all_for_incarnation(
        "claude-code",
        Some("inc-1"),
        [snapshot(
            "doomed",
            Some("inc-1"),
            0.5,
            Some(Duration::hours(1)),
            Duration::seconds(1),
        )],
    );
    // A second process loads it, removes the account, and writes through.
    let cli = ObservedQuotaCache::with_persistence(path.clone());
    cli.invalidate_account_incarnation("claude-code", "doomed", Some("inc-1"));
    let after = ObservedQuotaCache::with_persistence(path.clone());
    assert!(after
        .snapshots_for_account_incarnation_at("claude-code", "doomed", Some("inc-1"), now)
        .is_empty());
    // The original writer's next, unrelated write does not bring it back either.
    writer.record_all_for_incarnation(
        "claude-code",
        Some("inc-2"),
        [snapshot(
            "other",
            Some("inc-2"),
            0.1,
            Some(Duration::hours(1)),
            Duration::seconds(1),
        )],
    );
    let last = ObservedQuotaCache::with_persistence(path);
    assert!(last
        .snapshots_for_account_incarnation_at("claude-code", "doomed", Some("inc-1"), now)
        .is_empty());
    assert_eq!(
        last.snapshots_for_account_incarnation_at("claude-code", "other", Some("inc-2"), now)
            .len(),
        1
    );
}

#[test]
fn an_invalidation_never_reimports_the_predecessors_observation_written_before_it() {
    let dir = tempfile::tempdir().unwrap();
    let path = usage_ledger_path(dir.path());
    let now = OffsetDateTime::now_utc();

    // Process A loads the (empty) ledger first.
    let process_a = ObservedQuotaCache::with_persistence(path.clone());
    // A relay then writes the predecessor credential's observation and cooldown
    // (captured at T=100 in the scenario) after A loaded and before it invalidates.
    let relay = ObservedQuotaCache::with_persistence(path.clone());
    relay.record_all_for_incarnation(
        "claude-code",
        Some("inc-1"),
        [snapshot(
            "work",
            Some("inc-1"),
            0.95,
            Some(Duration::hours(2)),
            Duration::seconds(30),
        )],
    );
    relay.record_throttle_until_for_incarnation(
        "claude-code",
        "work",
        Some("inc-1"),
        now + Duration::minutes(10),
    );
    let before = ObservedQuotaCache::with_persistence(path.clone());
    assert_eq!(
        before
            .snapshots_for_account_incarnation_at("claude-code", "work", Some("inc-1"), now)
            .len(),
        1,
        "the relay's observation is on disk"
    );

    // A invalidates the account at T=101 and writes through.
    process_a.invalidate_account_incarnation("claude-code", "work", Some("inc-1"));

    let reloaded = ObservedQuotaCache::with_persistence(path.clone());
    assert!(
        reloaded
            .snapshots_for_account_incarnation_at("claude-code", "work", Some("inc-1"), now)
            .is_empty(),
        "the predecessor's observation was not re-imported"
    );
    assert!(
        reloaded
            .throttle_until_for_incarnation_at("claude-code", "work", Some("inc-1"), now)
            .is_none(),
        "the predecessor's cooldown was not re-imported"
    );
    // A's own later flush does not bring either back.
    process_a.flush();
    let again = ObservedQuotaCache::with_persistence(path.clone());
    assert!(again
        .snapshots_for_account_incarnation_at("claude-code", "work", Some("inc-1"), now)
        .is_empty());

    // An observation captured AFTER the invalidation is a new one and survives.
    relay.record_all_for_incarnation(
        "claude-code",
        Some("inc-1"),
        [snapshot(
            "work",
            Some("inc-1"),
            0.10,
            Some(Duration::hours(2)),
            Duration::seconds(0),
        )],
    );
    process_a.flush();
    let last = ObservedQuotaCache::with_persistence(path);
    let seen = last.snapshots_for_account_incarnation_at("claude-code", "work", Some("inc-1"), now);
    assert_eq!(seen.len(), 1, "a post-invalidation observation is kept");
    assert!((seen[0].utilization - 0.10).abs() < f32::EPSILON);
}

#[test]
fn a_credential_change_within_one_incarnation_never_reimports_the_predecessors_observation() {
    let dir = tempfile::tempdir().unwrap();
    let path = usage_ledger_path(dir.path());
    let now = OffsetDateTime::now_utc();
    let process_a = ObservedQuotaCache::with_persistence(path.clone());
    process_a.reconcile_credential_fingerprint("claude-code", "work", "inc-1", [1_u8; 32]);
    let relay = ObservedQuotaCache::with_persistence(path.clone());
    relay.record_all_for_incarnation(
        "claude-code",
        Some("inc-1"),
        [snapshot(
            "work",
            Some("inc-1"),
            0.97,
            Some(Duration::hours(2)),
            Duration::seconds(30),
        )],
    );
    // The credential changed under the same incarnation.
    process_a.reconcile_credential_fingerprint("claude-code", "work", "inc-1", [2_u8; 32]);
    let reloaded = ObservedQuotaCache::with_persistence(path);
    assert!(reloaded
        .snapshots_for_account_incarnation_at("claude-code", "work", Some("inc-1"), now)
        .is_empty());
}

fn pause() {
    std::thread::sleep(std::time::Duration::from_millis(5));
}

#[test]
fn a_response_to_a_request_dispatched_before_an_invalidation_is_never_stored() {
    let cache = ObservedQuotaCache::new();
    // The request leaves under the predecessor credential (T=99) ...
    let dispatched_before = OffsetDateTime::now_utc();
    pause();
    // ... the account is invalidated (T=100) ...
    cache.invalidate_account_incarnation("claude-code", "work", Some("inc-1"));
    pause();
    // ... and its response, header snapshot and 429 together, arrives (T=101).
    let now = OffsetDateTime::now_utc();
    cache.record_all_for_incarnation_dispatched(
        "claude-code",
        Some("inc-1"),
        dispatched_before,
        [snapshot(
            "work",
            Some("inc-1"),
            0.95,
            Some(Duration::hours(2)),
            Duration::seconds(0),
        )],
    );
    cache.record_throttle_until_for_incarnation_dispatched(
        "claude-code",
        "work",
        Some("inc-1"),
        now + Duration::minutes(10),
        dispatched_before,
    );
    assert!(cache
        .snapshots_for_account_incarnation_at("claude-code", "work", Some("inc-1"), now)
        .is_empty());
    assert!(cache
        .throttle_until_for_incarnation_at("claude-code", "work", Some("inc-1"), now)
        .is_none());

    // A request dispatched after the invalidation uses the replacement.
    let dispatched_after = OffsetDateTime::now_utc();
    pause();
    cache.record_all_for_incarnation_dispatched(
        "claude-code",
        Some("inc-1"),
        dispatched_after,
        [snapshot(
            "work",
            Some("inc-1"),
            0.10,
            Some(Duration::hours(2)),
            Duration::seconds(0),
        )],
    );
    cache.record_throttle_until_for_incarnation_dispatched(
        "claude-code",
        "work",
        Some("inc-1"),
        now + Duration::minutes(10),
        dispatched_after,
    );
    let later = OffsetDateTime::now_utc();
    assert_eq!(
        cache
            .snapshots_for_account_incarnation_at("claude-code", "work", Some("inc-1"), later)
            .len(),
        1
    );
    assert!(cache
        .throttle_until_for_incarnation_at("claude-code", "work", Some("inc-1"), later)
        .is_some());
}

#[test]
fn a_late_response_from_a_predecessor_request_is_never_imported_by_the_file_merge() {
    let dir = tempfile::tempdir().unwrap();
    let path = usage_ledger_path(dir.path());
    let process_a = ObservedQuotaCache::with_persistence(path.clone());
    let relay = ObservedQuotaCache::with_persistence(path.clone());

    // The relay dispatches a request under the predecessor credential (T=99).
    let dispatched = OffsetDateTime::now_utc();
    pause();
    // Process A invalidates the incarnation (T=100) and writes through.
    process_a.invalidate_account_incarnation("claude-code", "work", Some("inc-1"));
    pause();
    // The relay knows nothing of it: the response (header snapshot + 429) lands
    // at T=101. Its locked write adopts the watermark A persisted at T=100 and
    // refuses both, so the shared ledger never holds a predecessor observation.
    let now = OffsetDateTime::now_utc();
    relay.record_all_for_incarnation_dispatched(
        "claude-code",
        Some("inc-1"),
        dispatched,
        [snapshot(
            "work",
            Some("inc-1"),
            0.95,
            Some(Duration::hours(2)),
            Duration::seconds(0),
        )],
    );
    relay.record_throttle_until_for_incarnation_dispatched(
        "claude-code",
        "work",
        Some("inc-1"),
        now + Duration::minutes(10),
        dispatched,
    );
    let on_disk = UsageLedger::load(&path, now).unwrap();
    assert_eq!(on_disk.snapshot_count(), 0, "the relay's write was refused");
    assert_eq!(on_disk.throttle_count(), 0);
    assert!(on_disk
        .invalidated_at("claude-code", "work", "inc-1")
        .is_some());
    assert!(relay
        .snapshots_for_account_incarnation_at("claude-code", "work", Some("inc-1"), now)
        .is_empty());
    // A fresh reader sees nothing before A flushes again.
    let fresh = ObservedQuotaCache::with_persistence(path.clone());
    assert!(fresh
        .snapshots_for_account_incarnation_at("claude-code", "work", Some("inc-1"), now)
        .is_empty());
    assert!(fresh
        .throttle_until_for_incarnation_at("claude-code", "work", Some("inc-1"), now)
        .is_none());

    // A's locked merge discards both and writes a clean document back.
    process_a.flush();
    assert!(process_a
        .snapshots_for_account_incarnation_at("claude-code", "work", Some("inc-1"), now)
        .is_empty());
    assert!(process_a
        .throttle_until_for_incarnation_at("claude-code", "work", Some("inc-1"), now)
        .is_none());
    let reloaded = UsageLedger::load(&path, now).unwrap();
    assert_eq!(reloaded.snapshot_count(), 0);
    assert_eq!(reloaded.throttle_count(), 0);
}

#[test]
fn an_invalidation_is_durable_at_once_and_a_fresh_reader_never_reloads_predecessor_data() {
    let dir = tempfile::tempdir().unwrap();
    let path = usage_ledger_path(dir.path());
    let now = OffsetDateTime::now_utc();
    let cache = ObservedQuotaCache::with_persistence(path.clone());
    cache.record_all_for_incarnation(
        "claude-code",
        Some("inc-1"),
        [snapshot(
            "work",
            Some("inc-1"),
            0.95,
            Some(Duration::hours(2)),
            Duration::seconds(5),
        )],
    );
    cache.record_throttle_until_for_incarnation_dispatched(
        "claude-code",
        "work",
        Some("inc-1"),
        now + Duration::minutes(10),
        now - Duration::seconds(5),
    );
    assert_eq!(UsageLedger::load(&path, now).unwrap().snapshot_count(), 1);
    pause();
    // No explicit flush: the invalidation itself is on disk when it returns.
    cache.invalidate_account_incarnation("claude-code", "work", Some("inc-1"));
    let on_disk = UsageLedger::load(&path, now).unwrap();
    assert_eq!(on_disk.snapshot_count(), 0);
    assert_eq!(on_disk.throttle_count(), 0);
    assert!(on_disk
        .invalidated_at("claude-code", "work", "inc-1")
        .is_some());
    let fresh = ObservedQuotaCache::with_persistence(path.clone());
    assert!(fresh
        .snapshots_for_account_incarnation_at("claude-code", "work", Some("inc-1"), now)
        .is_empty());
    assert!(fresh
        .throttle_until_for_incarnation_at("claude-code", "work", Some("inc-1"), now)
        .is_none());

    // A document that still carries a predecessor record next to the watermark
    // (a stale writer) never loads it either.
    let mut raw = UsageLedger::new();
    raw.record_invalidation("claude-code", "work", "inc-1", OffsetDateTime::now_utc());
    raw.record_snapshot(
        "claude-code",
        snapshot(
            "work",
            Some("inc-1"),
            0.9,
            Some(Duration::hours(2)),
            Duration::minutes(1),
        ),
    );
    raw.record_throttle_dispatched(
        "claude-code",
        "work",
        "inc-1",
        now + Duration::minutes(10),
        Some(now - Duration::minutes(1)),
    );
    raw.record_snapshot(
        "claude-code",
        snapshot(
            "other",
            Some("inc-2"),
            0.4,
            Some(Duration::hours(2)),
            Duration::seconds(1),
        ),
    );
    raw.save(&path, now).unwrap();
    let reloaded = UsageLedger::load(&path, now).unwrap();
    assert_eq!(
        reloaded.snapshot_count(),
        1,
        "only the unrelated incarnation survives"
    );
    assert_eq!(reloaded.throttle_count(), 0);
}

#[test]
fn a_429_with_malformed_quota_headers_keeps_its_cooldown_recorded_and_persisted() {
    let dir = tempfile::tempdir().unwrap();
    let path = usage_ledger_path(dir.path());
    let cache = ObservedQuotaCache::with_persistence(path.clone());
    cache.record_all_for_incarnation(
        "claude-code",
        Some("inc-1"),
        [snapshot(
            "work",
            Some("inc-1"),
            0.30,
            Some(Duration::hours(2)),
            Duration::seconds(30),
        )],
    );
    // The request leaves, answers 429 with malformed quota headers: the
    // malformed snapshots are dropped, then the 429's own cooldown is recorded.
    let dispatched = OffsetDateTime::now_utc();
    pause();
    cache.invalidate_snapshots_only_dispatched("claude-code", "work", Some("inc-1"), dispatched);
    pause();
    let now = OffsetDateTime::now_utc();
    cache.record_throttle_until_for_incarnation_dispatched(
        "claude-code",
        "work",
        Some("inc-1"),
        now + Duration::minutes(10),
        dispatched,
    );
    assert!(cache
        .snapshots_for_account_incarnation_at("claude-code", "work", Some("inc-1"), now)
        .is_empty());
    assert!(cache
        .throttle_until_for_incarnation_at("claude-code", "work", Some("inc-1"), now)
        .is_some());
    let on_disk = UsageLedger::load(&path, now).unwrap();
    assert_eq!(on_disk.snapshot_count(), 0);
    assert_eq!(on_disk.throttle_count(), 1, "the cooldown is persisted");
    assert!(
        on_disk
            .invalidated_at("claude-code", "work", "inc-1")
            .is_none(),
        "clearing malformed snapshots never advances the invalidation marker"
    );
    let fresh = ObservedQuotaCache::with_persistence(path);
    assert!(fresh
        .throttle_until_for_incarnation_at("claude-code", "work", Some("inc-1"), now)
        .is_some());
}

#[test]
fn a_late_response_dispatched_before_a_snapshot_eviction_never_inserts_its_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    let path = usage_ledger_path(dir.path());
    let cache = ObservedQuotaCache::with_persistence(path.clone());
    let dispatched = OffsetDateTime::now_utc();
    pause();
    // A concurrent malformed-header response evicts the incarnation's snapshots.
    cache.invalidate_snapshots_only("claude-code", "work", Some("inc-1"));
    pause();
    // The earlier-dispatched response now completes with a valid snapshot.
    cache.record_all_for_incarnation_dispatched(
        "claude-code",
        Some("inc-1"),
        dispatched,
        [snapshot(
            "work",
            Some("inc-1"),
            0.95,
            Some(Duration::hours(2)),
            Duration::seconds(30),
        )],
    );
    let now = OffsetDateTime::now_utc();
    assert!(cache
        .snapshots_for_account_incarnation_at("claude-code", "work", Some("inc-1"), now)
        .is_empty());
    assert_eq!(UsageLedger::load(&path, now).unwrap().snapshot_count(), 0);
}

#[test]
fn malformed_header_eviction_never_reimports_another_processs_older_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    let path = usage_ledger_path(dir.path());
    let evicting = ObservedQuotaCache::with_persistence(path.clone());
    let relay = ObservedQuotaCache::with_persistence(path.clone());

    // The evicting process holds an active cooldown for the incarnation.
    let now = OffsetDateTime::now_utc();
    evicting.record_throttle_until_for_incarnation_dispatched(
        "claude-code",
        "work",
        Some("inc-1"),
        now + Duration::minutes(10),
        now,
    );
    // After the evicting process loaded the ledger, another process (the relay)
    // writes an observation captured shortly before the malformed response.
    relay.record_all_for_incarnation(
        "claude-code",
        Some("inc-1"),
        [snapshot(
            "work",
            Some("inc-1"),
            0.30,
            Some(Duration::hours(2)),
            Duration::seconds(5),
        )],
    );
    assert_eq!(UsageLedger::load(&path, now).unwrap().snapshot_count(), 1);
    pause();

    evicting.invalidate_snapshots_only("claude-code", "work", Some("inc-1"));
    let after = OffsetDateTime::now_utc();
    assert!(evicting
        .snapshots_for_account_incarnation_at("claude-code", "work", Some("inc-1"), after)
        .is_empty());
    let on_disk = UsageLedger::load(&path, after).unwrap();
    assert_eq!(
        on_disk.snapshot_count(),
        0,
        "the older snapshot written by another process is dropped, not re-imported"
    );
    assert!(
        evicting
            .throttle_until_for_incarnation_at("claude-code", "work", Some("inc-1"), after)
            .is_some(),
        "the 429 cooldown survives the snapshot eviction"
    );
    assert_eq!(on_disk.throttle_count(), 1);
    assert!(on_disk
        .invalidated_at("claude-code", "work", "inc-1")
        .is_none());

    // A later flush still does not resurrect it, but a snapshot captured after
    // the eviction is imported normally.
    evicting.flush();
    assert!(evicting
        .snapshots_for_account_incarnation_at("claude-code", "work", Some("inc-1"), after)
        .is_empty());
    pause();
    relay.record_all_for_incarnation(
        "claude-code",
        Some("inc-1"),
        [snapshot(
            "work",
            Some("inc-1"),
            0.55,
            Some(Duration::hours(2)),
            Duration::seconds(0),
        )],
    );
    evicting.flush();
    let later = OffsetDateTime::now_utc();
    let fresh =
        evicting.snapshots_for_account_incarnation_at("claude-code", "work", Some("inc-1"), later);
    assert_eq!(fresh.len(), 1);
    assert!((fresh[0].utilization - 0.55).abs() < f32::EPSILON);
}

#[test]
fn a_second_process_cannot_persist_a_snapshot_captured_before_the_eviction() {
    let dir = tempfile::tempdir().unwrap();
    let path = usage_ledger_path(dir.path());
    let evicting = ObservedQuotaCache::with_persistence(path.clone());
    let relay = ObservedQuotaCache::with_persistence(path.clone());
    // The relay holds a snapshot captured before the eviction, in memory only.
    relay.record_all_for_incarnation(
        "claude-code",
        Some("inc-1"),
        [snapshot(
            "work",
            Some("inc-1"),
            0.30,
            Some(Duration::hours(2)),
            Duration::seconds(5),
        )],
    );
    pause();
    evicting.invalidate_snapshots_only("claude-code", "work", Some("inc-1"));
    let now = OffsetDateTime::now_utc();
    let on_disk = UsageLedger::load(&path, now).unwrap();
    assert_eq!(on_disk.snapshot_count(), 0);
    assert!(
        on_disk.snapshots_cleared().next().is_some(),
        "the eviction watermark is persisted next to the invalidations"
    );
    // The relay flushes later: the persisted watermark retires its old snapshot.
    relay.flush();
    assert!(relay
        .snapshots_for_account_incarnation_at("claude-code", "work", Some("inc-1"), now)
        .is_empty());
    assert_eq!(UsageLedger::load(&path, now).unwrap().snapshot_count(), 0);
}

#[test]
fn snapshot_eviction_also_rejects_late_snapshots_of_an_unbound_target() {
    let cache = ObservedQuotaCache::new();
    let dispatched = OffsetDateTime::now_utc();
    pause();
    cache.invalidate_snapshots_only("claude-code", "work", None);
    pause();
    cache.record_all_for_incarnation_dispatched(
        "claude-code",
        None,
        dispatched,
        [snapshot(
            "work",
            None,
            0.95,
            Some(Duration::hours(2)),
            Duration::seconds(30),
        )],
    );
    let now = OffsetDateTime::now_utc();
    assert!(cache
        .snapshots_for_account_incarnation_at("claude-code", "work", None, now)
        .is_empty());
}
