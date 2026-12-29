//! Durable per-account consumption, reservations, limits, warnings and
//! unit-grouped totals.

use coding_agent_manager_lib::account_authority::StoredAccountRegistry;
use coding_agent_manager_lib::account_limits::{
    warnings_for, AccountLimits, AccountLimitsStore, LimitState, WarningInput, WarningLevel,
};
use coding_agent_manager_lib::account_selection::{
    best_eligible, rank_accounts, AccountCandidateUsage, AccountEligibility,
};
use coding_agent_manager_lib::account_usage::{
    build_account_detail, totals_by_unit, AccountDetailInput, AccountUsageLedger, Measurement,
    ReserveOutcome, SourceSlice, UsageProvenance, UsageRecorder, UsageUnit, WindowRef, WindowScope,
};
use coding_agent_manager_lib::model::{
    AuthKind, QuotaSnapshot, QuotaSource, StoredAccountMaterial,
};
use coding_agent_manager_lib::paths::{
    account_limits_path, account_usage_path, stored_accounts_path,
};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};

const INC: &str = "0123456789abcdef0123456789abcdef";

/// Enroll `account_id` as a complete registered account of `codex-cli` under
/// `data_dir` and return its authority-assigned incarnation. Durable writers
/// refuse any account that is not registered.
fn register(data_dir: &std::path::Path, account_id: &str) -> String {
    StoredAccountRegistry::new(stored_accounts_path(data_dir))
        .enroll_complete_under_lock(
            "codex-cli",
            account_id,
            AuthKind::OAuth,
            StoredAccountMaterial::VendorHome,
            |_| Ok(Some(account_id.to_owned())),
        )
        .unwrap()
        .unwrap()
}

fn stamp(value: OffsetDateTime) -> String {
    value.format(&Rfc3339).unwrap()
}

fn scope(account: &str, label: &str, resets: Option<OffsetDateTime>) -> WindowScope {
    WindowScope::new(
        "codex-cli",
        account,
        INC,
        Some(label),
        resets.map(stamp).as_deref(),
    )
    .unwrap()
}

fn consume(
    ledger: &mut AccountUsageLedger,
    window: &WindowScope,
    unit: UsageUnit,
    source: &str,
    amount: f64,
    requests: u64,
    now: OffsetDateTime,
) -> bool {
    ledger.record_attributed(
        window,
        unit,
        source,
        amount,
        requests,
        Measurement::Observed,
        now,
    )
}

fn snapshot(account: &str, utilization: f32, source: QuotaSource) -> QuotaSnapshot {
    let now = OffsetDateTime::now_utc();
    QuotaSnapshot {
        account_id: account.to_owned(),
        model: None,
        utilization,
        window_label: Some("5h".to_owned()),
        resets_at: Some(stamp(now + Duration::hours(2))),
        captured_at: stamp(now),
        source,
        account_incarnation: Some(INC.to_owned()),
    }
}

fn detail_of(
    account: &str,
    snapshots: &[QuotaSnapshot],
    ledger: &AccountUsageLedger,
    limits: AccountLimits,
    now: OffsetDateTime,
) -> coding_agent_manager_lib::account_usage::AccountUsageDetail {
    build_account_detail(&AccountDetailInput {
        provider_id: "codex-cli",
        account_id: account,
        account_incarnation: INC,
        snapshots,
        throttled_until: None,
        ledger,
        limits,
        now,
    })
}

#[test]
fn consumption_and_reservations_round_trip_durably() {
    let dir = tempfile::tempdir().unwrap();
    let inc = register(dir.path(), "acct-1");
    let path = account_usage_path(dir.path());
    let recorder = UsageRecorder::new(dir.path());
    let now_unix = OffsetDateTime::now_utc().unix_timestamp();
    let now = OffsetDateTime::from_unix_timestamp(now_unix).unwrap();
    let window = WindowRef {
        provider_id: "codex-cli",
        account_id: "acct-1",
        account_incarnation: &inc,
        window_label: "5h",
        resets_at_unix: Some(now_unix + 3 * 3_600),
    };
    let record = |source: &str, amount: f64, requests: u64| {
        assert!(recorder
            .record_attributed(
                &window,
                UsageUnit::Tokens,
                source,
                amount,
                requests,
                Measurement::Observed,
                now_unix,
            )
            .unwrap());
    };
    // Two workspaces share the account window: each source adds up, and a
    // replay of one source is idempotent instead of double counting.
    record("ws-a", 1_500.0, 2);
    record("ws-b", 500.0, 1);
    record("ws-a", 1_500.0, 2);
    assert_eq!(
        recorder
            .reserve(
                std::slice::from_ref(&window),
                UsageUnit::Tokens,
                "run-1",
                250.0,
                now_unix,
                3_600
            )
            .unwrap(),
        1
    );
    let document = std::fs::read_to_string(&path).unwrap();
    assert!(
        document.contains("\"integrity\": \"hmac-sha256-v1:"),
        "the persisted document is authenticated"
    );
    assert!(
        !document.contains("ws-a") && !document.contains("ws-b"),
        "caller-supplied attribution labels are never persisted verbatim"
    );

    let reloaded = AccountUsageLedger::load(&path, now).unwrap();
    assert_eq!(reloaded.consumption_count(), 1);
    assert_eq!(reloaded.reservation_count(), 1);
    let detail = build_account_detail(&AccountDetailInput {
        provider_id: "codex-cli",
        account_id: "acct-1",
        account_incarnation: &inc,
        snapshots: &[],
        throttled_until: None,
        ledger: &reloaded,
        limits: AccountLimits::default(),
        now,
    });
    let w = &detail.windows[0];
    assert_eq!(w.consumed, Some(2_000.0));
    assert_eq!(w.requests, Some(3));
    assert_eq!(w.reserved, 250.0);
    assert_eq!(w.provenance, UsageProvenance::LocalObserved);
    assert_eq!(detail.reservations.len(), 1);
}

#[test]
fn history_is_bound_to_the_account_incarnation() {
    let now = OffsetDateTime::now_utc();
    let window = scope("acct-1", "5h", None);
    let mut ledger = AccountUsageLedger::new();
    consume(
        &mut ledger,
        &window,
        UsageUnit::Tokens,
        "ws-a",
        10.0,
        1,
        now,
    );

    let other = build_account_detail(&AccountDetailInput {
        provider_id: "codex-cli",
        account_id: "acct-1",
        account_incarnation: "ffffffffffffffffffffffffffffffff",
        snapshots: &[],
        throttled_until: None,
        ledger: &ledger,
        limits: AccountLimits::default(),
        now,
    });
    assert!(
        other.windows.is_empty(),
        "a replaced incarnation inherits nothing"
    );

    ledger.retain_live_incarnations(&["codex-cli"], &[]);
    assert!(ledger.is_empty());
}

#[test]
fn provenance_is_honest_and_never_fabricates_numbers() {
    let now = OffsetDateTime::now_utc();
    let mut ledger = AccountUsageLedger::new();
    let no_signal = scope("acct-1", "weekly", None);
    ledger.record_no_signal(&no_signal, now);
    // A signal-less record can never gain a number through the unknown unit.
    assert!(!consume(
        &mut ledger,
        &no_signal,
        UsageUnit::Unknown,
        "ws-a",
        5.0,
        0,
        now
    ));
    assert!(!consume(
        &mut ledger,
        &no_signal,
        UsageUnit::Tokens,
        "ws-a",
        f64::NAN,
        0,
        now
    ));
    assert!(!consume(
        &mut ledger,
        &no_signal,
        UsageUnit::Tokens,
        "ws-a",
        -1.0,
        0,
        now
    ));

    let detail = detail_of("acct-1", &[], &ledger, AccountLimits::default(), now);
    assert_eq!(detail.windows.len(), 1);
    assert_eq!(detail.windows[0].consumed, None);
    assert_eq!(detail.windows[0].provenance, UsageProvenance::Unknown);

    // Probe and relay snapshots keep their own provenance next to local data.
    let snapshots = [
        snapshot("acct-1", 0.4, QuotaSource::Api),
        snapshot("acct-1", 0.5, QuotaSource::Header),
    ];
    let detail = detail_of("acct-1", &snapshots, &ledger, AccountLimits::default(), now);
    let provenances: Vec<_> = detail.windows.iter().map(|w| w.provenance).collect();
    assert!(provenances.contains(&UsageProvenance::ProviderProbe));
    assert!(provenances.contains(&UsageProvenance::RelayHeader));
    assert!(provenances.contains(&UsageProvenance::Unknown));

    // A tampered document carrying a number for an unknown signal is rejected.
    let encoded = String::from_utf8(ledger.encode(now).unwrap()).unwrap();
    let tampered = encoded.replace(
        "\"requests\": 0",
        "\"requests\": 0,\n      \"consumed\": 12.0",
    );
    assert!(AccountUsageLedger::decode(tampered.as_bytes(), now).is_err());
    // ...and so is any edit of the authenticated document, however well formed.
    let dir = tempfile::tempdir().unwrap();
    let inc = register(dir.path(), "acct-1");
    let path = account_usage_path(dir.path());
    let now_unix = now.unix_timestamp();
    assert!(UsageRecorder::new(dir.path())
        .record_attributed(
            &WindowRef {
                provider_id: "codex-cli",
                account_id: "acct-1",
                account_incarnation: &inc,
                window_label: "weekly",
                resets_at_unix: Some(now_unix + 86_400),
            },
            UsageUnit::Tokens,
            "ws-a",
            12.0,
            1,
            Measurement::Observed,
            now_unix,
        )
        .unwrap());
    let signed = std::fs::read_to_string(&path).unwrap();
    assert!(AccountUsageLedger::load(&path, now).is_ok());
    std::fs::write(
        &path,
        signed.replace("\"consumed\": 12.0", "\"consumed\": 1.0"),
    )
    .unwrap();
    assert!(AccountUsageLedger::load(&path, now).is_err());
}

#[test]
fn elapsed_windows_become_stale_and_leave_the_totals() {
    let now = OffsetDateTime::now_utc();
    let past = scope("acct-1", "5h", Some(now - Duration::minutes(5)));
    let mut ledger = AccountUsageLedger::new();
    consume(
        &mut ledger,
        &past,
        UsageUnit::Tokens,
        "ws-a",
        900.0,
        1,
        now - Duration::hours(1),
    );
    let detail = detail_of("acct-1", &[], &ledger, AccountLimits::default(), now);
    assert_eq!(detail.windows[0].provenance, UsageProvenance::Stale);
    let totals = totals_by_unit([("acct-1", &detail)]);
    assert_eq!(totals[0].consumed, None);
    assert_eq!(totals[0].excluded_stale, 1);
}

#[test]
fn reservations_settle_release_and_expire() {
    let now = OffsetDateTime::now_utc();
    let session = scope("acct-1", "session", None);
    let weekly = scope("acct-1", "weekly", None);
    let mut ledger = AccountUsageLedger::new();
    for window in [&session, &weekly] {
        assert!(ledger.reserve(
            window,
            UsageUnit::AllowanceUnits,
            "adm-1",
            40.0,
            now,
            Duration::hours(1)
        ));
    }
    assert!(ledger.reserve(
        &session,
        UsageUnit::AllowanceUnits,
        "adm-2",
        10.0,
        now,
        Duration::seconds(30)
    ));
    assert_eq!(ledger.reservation_count(), 3);

    let outcome = ledger.settle(
        &[session.clone(), weekly.clone()],
        UsageUnit::AllowanceUnits,
        "adm-1",
        25.0,
        1,
        Measurement::Observed,
        now,
    );
    assert_eq!((outcome.settled_holds, outcome.late_charges), (2, 0));
    assert_eq!(ledger.reservation_count(), 1);
    let detail = detail_of("acct-1", &[], &ledger, AccountLimits::default(), now);
    let session_row = detail
        .windows
        .iter()
        .find(|w| w.window_label == "session")
        .unwrap();
    assert_eq!(session_row.consumed, Some(25.0));
    assert_eq!(session_row.reserved, 10.0);

    // An expired hold stops counting and is pruned on save.
    let later = now + Duration::minutes(5);
    let detail = detail_of("acct-1", &[], &ledger, AccountLimits::default(), later);
    assert!(detail.reservations.is_empty());
    assert_eq!(ledger.release("codex-cli", "acct-1", INC, "adm-2"), 1);
}

#[test]
fn no_credential_like_value_is_ever_persisted() {
    for bad in [
        "sk-live-abcdef123456",
        "person@example.com",
        "Bearer x",
        "ghp_abc",
    ] {
        assert!(
            WindowScope::new("codex-cli", bad, INC, Some("5h"), None).is_none(),
            "{bad}"
        );
        assert!(
            WindowScope::new(bad, "acct-1", INC, Some("5h"), None).is_none(),
            "{bad}"
        );
        assert!(
            WindowScope::new("codex-cli", "acct-1", bad, Some("5h"), None).is_none(),
            "{bad}"
        );
    }
    let now = OffsetDateTime::now_utc();
    let mut ledger = AccountUsageLedger::new();
    let window = scope("acct-1", "5h", None);
    assert!(!ledger.reserve(
        &window,
        UsageUnit::Tokens,
        "sk-secret",
        1.0,
        now,
        Duration::hours(1)
    ));
    consume(&mut ledger, &window, UsageUnit::Tokens, "ws-a", 1.0, 1, now);
    assert!(
        !consume(
            &mut ledger,
            &window,
            UsageUnit::Tokens,
            "sk-secret",
            1.0,
            1,
            now
        ),
        "an attribution source is validated like every other identifier"
    );
    let encoded = String::from_utf8(ledger.encode(now).unwrap()).unwrap();
    for needle in [
        "sk-", "secret", "password", "@", "bearer", "api_key", "apikey",
    ] {
        assert!(
            !encoded.to_lowercase().contains(&needle.to_lowercase()),
            "{needle}"
        );
    }
}

#[test]
fn recorder_updates_are_atomic_and_unit_second_based() {
    let dir = tempfile::tempdir().unwrap();
    let inc = register(dir.path(), "acct-1");
    let inc = inc.as_str();
    let recorder = UsageRecorder::new(dir.path());
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let window = WindowRef {
        provider_id: "codex-cli",
        account_id: "acct-1",
        account_incarnation: inc,
        window_label: "rolling-5h",
        resets_at_unix: Some(now + 3_600),
    };
    assert!(recorder
        .record_attributed(
            &window,
            UsageUnit::Tokens,
            "ws-a",
            100.0,
            2,
            Measurement::Observed,
            now
        )
        .unwrap());
    // A rolling window may shrink; the source's recomputation replaces only itself.
    assert!(recorder
        .record_attributed(
            &window,
            UsageUnit::Tokens,
            "ws-a",
            60.0,
            1,
            Measurement::Observed,
            now + 1
        )
        .unwrap());
    assert_eq!(
        recorder
            .reserve(
                std::slice::from_ref(&window),
                UsageUnit::Tokens,
                "run-9",
                30.0,
                now,
                600
            )
            .unwrap(),
        1
    );
    let loaded = AccountUsageLedger::load(
        &account_usage_path(dir.path()),
        OffsetDateTime::from_unix_timestamp(now).unwrap(),
    )
    .unwrap();
    assert_eq!(loaded.consumption_count(), 1);
    assert_eq!(loaded.reservation_count(), 1);
    assert_eq!(
        recorder
            .settle(
                std::slice::from_ref(&window),
                UsageUnit::Tokens,
                "run-9",
                20.0,
                1,
                Measurement::Observed,
                now
            )
            .unwrap()
            .settled_holds,
        1
    );
}

#[test]
fn limits_validate_evaluate_and_apply_the_reserve_floor() {
    assert!(AccountLimits {
        soft_threshold: Some(0.9),
        hard_threshold: Some(0.8),
        reserve_floor: None
    }
    .validate()
    .is_err());
    assert!(AccountLimits {
        soft_threshold: Some(1.5),
        ..AccountLimits::default()
    }
    .validate()
    .is_err());
    assert!(AccountLimits {
        reserve_floor: Some(1.0),
        ..AccountLimits::default()
    }
    .validate()
    .is_err());
    assert!(AccountLimits {
        soft_threshold: Some(0.95),
        reserve_floor: Some(0.2),
        ..AccountLimits::default()
    }
    .validate()
    .is_err());

    let limits = AccountLimits {
        soft_threshold: Some(0.7),
        hard_threshold: Some(0.95),
        reserve_floor: Some(0.1),
    };
    limits.validate().unwrap();
    assert!(
        (limits.hard_ceiling().unwrap() - 0.9).abs() < 1e-6,
        "reserve floor lowers the ceiling"
    );
    assert_eq!(limits.evaluate(Some(0.5)), LimitState::Within);
    assert_eq!(limits.evaluate(Some(0.75)), LimitState::SoftReached);
    assert_eq!(limits.evaluate(Some(0.9)), LimitState::ReserveFloorReached);
    let hard_only = AccountLimits {
        hard_threshold: Some(0.8),
        ..AccountLimits::default()
    };
    assert_eq!(hard_only.evaluate(Some(0.8)), LimitState::HardReached);
    assert_eq!(limits.evaluate(None), LimitState::Unverifiable);
    assert_eq!(
        AccountLimits::default().evaluate(Some(0.99)),
        LimitState::Unconfigured
    );
}

#[test]
fn warnings_name_the_exact_account_provider_window_and_reset() {
    let limits = AccountLimits {
        reserve_floor: Some(0.1),
        ..AccountLimits::default()
    };
    let warnings = warnings_for(&WarningInput {
        provider_id: "codex-cli",
        account_id: "acct-7",
        limits: &limits,
        utilization: Some(0.93),
        window_label: Some("weekly"),
        resets_at: Some("2030-05-01T00:00:00Z"),
        throttled_until: None,
    });
    assert_eq!(warnings.len(), 1);
    let warning = &warnings[0];
    assert_eq!(warning.level, WarningLevel::ReserveFloor);
    for part in [
        "codex-cli",
        "acct-7",
        "weekly",
        "2030-05-01T00:00:00Z",
        "reserve floor",
    ] {
        assert!(
            warning.message.contains(part),
            "{part}: {}",
            warning.message
        );
    }

    // Unknown reset time is stated, not invented; no signal is unverifiable.
    let unverifiable = warnings_for(&WarningInput {
        provider_id: "codex-cli",
        account_id: "acct-7",
        limits: &limits,
        utilization: None,
        window_label: None,
        resets_at: None,
        throttled_until: None,
    });
    assert_eq!(unverifiable[0].level, WarningLevel::Unverifiable);
    assert!(unverifiable[0].message.contains("reset time unknown"));
}

#[test]
fn hard_ceiling_and_reserve_floor_block_auto_selection() {
    let now = OffsetDateTime::now_utc();
    let limits = AccountLimits {
        reserve_floor: Some(0.2),
        soft_threshold: Some(0.5),
        ..AccountLimits::default()
    };
    let capped = AccountCandidateUsage {
        utilization: Some(0.85),
        ..AccountCandidateUsage::unknown("capped")
    }
    .with_limits(&limits);
    let soft = AccountCandidateUsage {
        utilization: Some(0.6),
        ..AccountCandidateUsage::unknown("soft")
    }
    .with_limits(&limits);
    let free = AccountCandidateUsage {
        utilization: Some(0.7),
        ..AccountCandidateUsage::unknown("free")
    };

    let ranked = rank_accounts(&[capped.clone(), soft.clone(), free.clone()], now);
    let capped_row = ranked.iter().find(|r| r.account_id == "capped").unwrap();
    assert_eq!(capped_row.eligibility, AccountEligibility::LimitReached);
    // Soft-reached sorts behind the healthy unconfigured account even though
    // its raw utilization is lower.
    assert_eq!(best_eligible(&ranked).unwrap().account_id, "free");
    assert!(
        ranked
            .iter()
            .find(|r| r.account_id == "soft")
            .unwrap()
            .near_exhaustion
    );

    // When only a capped account remains nothing is auto-selected: no silent spend.
    assert!(best_eligible(&rank_accounts(&[capped], now)).is_none());

    // Paid overage never overrides the mandatory reserve floor.
    let overage = AccountCandidateUsage {
        utilization: Some(0.85),
        has_overage: true,
        ..AccountCandidateUsage::unknown("o")
    }
    .with_limits(&limits);
    assert!(best_eligible(&rank_accounts(&[overage], now)).is_none());

    // A hard ceiling that cannot be verified (no fresh evidence) fails closed.
    let unknown = AccountCandidateUsage::unknown("u").with_limits(&limits);
    let ranked = rank_accounts(&[unknown], now);
    assert_eq!(ranked[0].eligibility, AccountEligibility::LimitUnverifiable);
    assert!(best_eligible(&ranked).is_none());

    // A soft-only limit never blocks: unknown stays eligible, ranked unknown.
    let soft_only = AccountLimits {
        soft_threshold: Some(0.5),
        ..AccountLimits::default()
    };
    let unknown = AccountCandidateUsage::unknown("s").with_limits(&soft_only);
    assert!(best_eligible(&rank_accounts(&[unknown], now)).is_some());
}

#[test]
fn reservations_count_against_basis_point_limits() {
    let now = OffsetDateTime::now_utc();
    let limits = AccountLimits {
        hard_threshold: Some(0.9),
        ..AccountLimits::default()
    };
    let snapshots = [snapshot("acct-1", 0.85, QuotaSource::Api)];
    let mut ledger = AccountUsageLedger::new();
    assert_eq!(
        detail_of("acct-1", &snapshots, &ledger, limits, now).limit_state,
        LimitState::Within
    );
    ledger.reserve(
        &scope("acct-1", "5h", None),
        UsageUnit::BasisPoints,
        "run-1",
        600.0,
        now,
        Duration::hours(1),
    );
    let detail = detail_of("acct-1", &snapshots, &ledger, limits, now);
    assert_eq!(detail.limit_state, LimitState::HardReached);
    assert!(detail
        .warnings
        .iter()
        .any(|w| w.level == WarningLevel::Hard && w.account_id == "acct-1"));
}

#[test]
fn totals_never_collapse_incomparable_units() {
    let now = OffsetDateTime::now_utc();
    let mut ledger = AccountUsageLedger::new();
    consume(
        &mut ledger,
        &scope("a", "5h", None),
        UsageUnit::Tokens,
        "ws-a",
        1_000.0,
        1,
        now,
    );
    consume(
        &mut ledger,
        &scope("b", "5h", None),
        UsageUnit::Tokens,
        "ws-a",
        500.0,
        1,
        now,
    );
    consume(
        &mut ledger,
        &scope("b", "5h", None),
        UsageUnit::Usd,
        "ws-a",
        2.5,
        1,
        now,
    );
    consume(
        &mut ledger,
        &scope("a", "5h", None),
        UsageUnit::AllowanceUnits,
        "ws-a",
        7.0,
        1,
        now,
    );
    ledger.record_no_signal(&scope("c", "weekly", None), now);
    let probe = [snapshot("a", 0.4, QuotaSource::Api)];

    let a = detail_of("a", &probe, &ledger, AccountLimits::default(), now);
    let b = detail_of("b", &[], &ledger, AccountLimits::default(), now);
    let c = detail_of("c", &[], &ledger, AccountLimits::default(), now);
    let d = detail_of("d", &[], &ledger, AccountLimits::default(), now);
    let totals = totals_by_unit([("a", &a), ("b", &b), ("c", &c), ("d", &d)]);

    let get = |unit| totals.iter().find(|t| t.unit == unit).unwrap();
    assert_eq!(get(UsageUnit::Tokens).consumed, Some(1_500.0));
    assert_eq!(get(UsageUnit::Tokens).accounts, 2);
    assert_eq!(get(UsageUnit::Usd).consumed, Some(2.5));
    assert_eq!(get(UsageUnit::AllowanceUnits).consumed, Some(7.0));
    assert_eq!(get(UsageUnit::BasisPoints).consumed, Some(4_000.0));
    let unknown = get(UsageUnit::Unknown);
    assert_eq!(
        unknown.consumed, None,
        "no number is invented for a signal-less account"
    );
    assert_eq!(
        unknown.accounts, 2,
        "a signal-less window and an account with no rows at all are both explicit"
    );
    assert_eq!(totals.len(), 5);
}

#[test]
fn limits_store_persists_per_incarnation_and_validates() {
    let dir = tempfile::tempdir().unwrap();
    let inc = register(dir.path(), "acct-1");
    let inc = inc.as_str();
    let mut store = AccountLimitsStore::load(dir.path()).unwrap();
    let limits = AccountLimits {
        soft_threshold: Some(0.6),
        hard_threshold: Some(0.9),
        reserve_floor: Some(0.05),
    };
    store.set("codex-cli", "acct-1", inc, limits).unwrap();
    assert!(store
        .set(
            "codex-cli",
            "acct-1",
            inc,
            AccountLimits {
                soft_threshold: Some(2.0),
                ..AccountLimits::default()
            }
        )
        .is_err());
    assert!(store
        .set("codex-cli", "person@example.com", inc, limits)
        .is_err());

    let reloaded = AccountLimitsStore::load(dir.path()).unwrap();
    assert_eq!(reloaded.limits_for("codex-cli", "acct-1", inc), limits);
    assert!(reloaded
        .limits_for("codex-cli", "acct-1", "ffffffffffffffffffffffffffffffff")
        .is_empty());

    let mut reloaded = reloaded;
    reloaded
        .clear_account_incarnation("codex-cli", "acct-1", inc)
        .unwrap();
    assert!(AccountLimitsStore::load(dir.path())
        .unwrap()
        .limits_for("codex-cli", "acct-1", inc)
        .is_empty());

    std::fs::write(
        account_limits_path(dir.path()),
        "{\"schemaVersion\":1,\"limits\":[],\"extra\":1}",
    )
    .unwrap();
    assert!(AccountLimitsStore::load(dir.path()).is_err());
}

#[test]
fn clearing_one_incarnation_preserves_a_reenrolled_incarnation_limits() {
    let dir = tempfile::tempdir().unwrap();
    let registry = StoredAccountRegistry::new(stored_accounts_path(dir.path()));
    let enroll = || {
        registry
            .enroll_complete_under_lock(
                "codex-cli",
                "acct-1",
                AuthKind::OAuth,
                StoredAccountMaterial::VendorHome,
                |_| Ok(Some("acct-1".to_owned())),
            )
            .unwrap()
            .unwrap()
    };
    let first = enroll();
    let mut store = AccountLimitsStore::load(dir.path()).unwrap();
    let limits_a = AccountLimits {
        soft_threshold: Some(0.5),
        ..AccountLimits::default()
    };
    store.set("codex-cli", "acct-1", &first, limits_a).unwrap();
    // Delete and re-enroll the same id: the new incarnation is distinct and
    // configures its own limits while incarnation A's stale entry remains.
    let second = {
        registry
            .delete_hybrid_under_lock("codex-cli", "acct-1", Some(&first), |_| Ok(()), |_| Ok(()))
            .unwrap();
        enroll()
    };
    assert_ne!(first, second);
    let limits_b = AccountLimits {
        hard_threshold: Some(0.8),
        ..AccountLimits::default()
    };
    let mut store = AccountLimitsStore::load(dir.path()).unwrap();
    store.set("codex-cli", "acct-1", &second, limits_b).unwrap();

    store
        .clear_account_incarnation("codex-cli", "acct-1", &first)
        .unwrap();
    let reloaded = AccountLimitsStore::load(dir.path()).unwrap();
    assert!(reloaded
        .limits_for("codex-cli", "acct-1", &first)
        .is_empty());
    assert_eq!(
        reloaded.limits_for("codex-cli", "acct-1", &second),
        limits_b,
        "removing incarnation A must not erase incarnation B's limits"
    );
}

#[test]
fn persisted_documents_match_their_published_schemas() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../schemas");
    let load = |name: &str| -> serde_json::Value {
        serde_json::from_slice(&std::fs::read(root.join(name)).unwrap()).unwrap()
    };
    let check = |schema: &serde_json::Value, array: &str, document: &serde_json::Value| {
        let item_schema = &schema["properties"][array]["items"];
        let allowed = item_schema["properties"].as_object().unwrap();
        let required = item_schema["required"].as_array().unwrap();
        let record = &document[array][0];
        for key in record.as_object().unwrap().keys() {
            assert!(
                allowed.contains_key(key),
                "{array}.{key} missing from schema"
            );
        }
        for key in required {
            assert!(
                record.get(key.as_str().unwrap()).is_some(),
                "{array}.{key} required but absent"
            );
        }
    };

    let now = OffsetDateTime::now_utc();
    let mut ledger = AccountUsageLedger::new();
    let window = scope("acct-1", "5h", Some(now + Duration::hours(1)));
    consume(&mut ledger, &window, UsageUnit::Tokens, "ws-a", 5.0, 1, now);
    ledger.reserve(
        &window,
        UsageUnit::Tokens,
        "run-1",
        1.0,
        now,
        Duration::hours(1),
    );
    let usage: serde_json::Value = serde_json::from_slice(&ledger.encode(now).unwrap()).unwrap();
    let usage_schema = load("account-usage-v1.schema.json");
    check(&usage_schema, "consumption", &usage);
    check(&usage_schema, "reservations", &usage);

    let dir = tempfile::tempdir().unwrap();
    let inc = register(dir.path(), "acct-1");
    let inc = inc.as_str();
    let mut store = AccountLimitsStore::load(dir.path()).unwrap();
    store
        .set(
            "codex-cli",
            "acct-1",
            inc,
            AccountLimits {
                soft_threshold: Some(0.5),
                hard_threshold: Some(0.9),
                reserve_floor: Some(0.1),
            },
        )
        .unwrap();
    let limits: serde_json::Value =
        serde_json::from_slice(&std::fs::read(account_limits_path(dir.path())).unwrap()).unwrap();
    check(&load("account-limits-v1.schema.json"), "limits", &limits);
}

#[test]
fn checked_reservations_count_the_dispatch_and_concurrent_holds_atomically() {
    let now = OffsetDateTime::now_utc();
    let window = scope("acct-1", "5h", Some(now + Duration::hours(2)));
    let other = scope("acct-1", "weekly", Some(now + Duration::days(3)));
    let mut ledger = AccountUsageLedger::new();
    consume(
        &mut ledger,
        &window,
        UsageUnit::Tokens,
        "ws-a",
        600.0,
        1,
        now,
    );

    let held = |ledger: &mut AccountUsageLedger, id: &str, amount: f64| {
        ledger.reserve_checked(
            &[
                (window.clone(), Some(900.0)),
                (other.clone(), Some(10_000.0)),
            ],
            UsageUnit::Tokens,
            id,
            amount,
            now,
            Duration::hours(1),
        )
    };
    assert_eq!(held(&mut ledger, "run-1", 200.0), ReserveOutcome::Reserved);
    // 600 consumed + 200 held + 150 proposed passes the 900 ceiling.
    assert_eq!(
        held(&mut ledger, "run-2", 150.0),
        ReserveOutcome::Refused {
            projected: 950.0,
            ceiling: 900.0
        }
    );
    assert_eq!(
        ledger.reservation_count(),
        2,
        "a refusal holds nothing, in any window"
    );
    // Re-reserving the same id replaces its own hold instead of stacking.
    assert_eq!(held(&mut ledger, "run-1", 300.0), ReserveOutcome::Reserved);
    assert_eq!(
        ledger.reserved_total("codex-cli", "acct-1", INC, "5h", UsageUnit::Tokens, now),
        300.0
    );
    assert_eq!(
        ledger.reserve_checked(
            &[],
            UsageUnit::Tokens,
            "run-3",
            1.0,
            now,
            Duration::hours(1)
        ),
        ReserveOutcome::Invalid
    );
}

#[test]
fn late_settlement_of_an_expired_hold_keeps_the_actual() {
    let dir = tempfile::tempdir().unwrap();
    let inc = register(dir.path(), "acct-1");
    let inc = inc.as_str();
    let recorder = UsageRecorder::new(dir.path());
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let window = WindowRef {
        provider_id: "codex-cli",
        account_id: "acct-1",
        account_incarnation: inc,
        window_label: "weekly",
        resets_at_unix: Some(now + 7 * 86_400),
    };
    assert_eq!(
        recorder
            .reserve(
                std::slice::from_ref(&window),
                UsageUnit::AllowanceUnits,
                "adm-1",
                40.0,
                now,
                60
            )
            .unwrap(),
        1
    );
    // Settled long after the hold's TTL: the hold is still found and replaced.
    let late = now + 3_600;
    let outcome = recorder
        .settle(
            std::slice::from_ref(&window),
            UsageUnit::AllowanceUnits,
            "adm-1",
            25.0,
            1,
            Measurement::Observed,
            late,
        )
        .unwrap();
    assert_eq!((outcome.settled_holds, outcome.late_charges), (1, 0));

    // A different process already pruned the hold: the actual is still charged.
    let outcome = recorder
        .settle(
            std::slice::from_ref(&window),
            UsageUnit::AllowanceUnits,
            "adm-2",
            5.0,
            1,
            Measurement::Observed,
            late,
        )
        .unwrap();
    assert_eq!((outcome.settled_holds, outcome.late_charges), (0, 1));
    // Settling twice is idempotent.
    recorder
        .settle(
            &[window],
            UsageUnit::AllowanceUnits,
            "adm-2",
            5.0,
            1,
            Measurement::Observed,
            late,
        )
        .unwrap();

    let loaded = AccountUsageLedger::load(
        &account_usage_path(dir.path()),
        OffsetDateTime::from_unix_timestamp(late).unwrap(),
    )
    .unwrap();
    let detail = build_account_detail(&AccountDetailInput {
        provider_id: "codex-cli",
        account_id: "acct-1",
        account_incarnation: inc,
        snapshots: &[],
        throttled_until: None,
        ledger: &loaded,
        limits: AccountLimits::default(),
        now: OffsetDateTime::from_unix_timestamp(late).unwrap(),
    });
    assert_eq!(detail.windows[0].consumed, Some(30.0));
    assert_eq!(detail.windows[0].reserved, 0.0);
}

#[test]
fn a_hold_that_crossed_a_reset_charges_the_window_active_at_settlement() {
    let now = OffsetDateTime::now_utc();
    let reset = now + Duration::minutes(10);
    let window = scope("acct-1", "5h", Some(reset));
    let mut ledger = AccountUsageLedger::new();
    assert!(ledger.reserve(
        &window,
        UsageUnit::Tokens,
        "run-1",
        100.0,
        now,
        Duration::hours(6)
    ));

    let settled_at = reset + Duration::minutes(30);
    let outcome = ledger.settle(
        std::slice::from_ref(&window),
        UsageUnit::Tokens,
        "run-1",
        80.0,
        1,
        Measurement::Observed,
        settled_at,
    );
    assert_eq!((outcome.settled_holds, outcome.reset_crossings), (1, 1));

    // The elapsed window is never charged; its successor (5h later) is, and the
    // split across the reset is unknown, so the charge is labelled an estimate.
    let elapsed = detail_of("acct-1", &[], &ledger, AccountLimits::default(), settled_at);
    let fresh: Vec<_> = elapsed
        .windows
        .iter()
        .filter(|w| w.provenance != UsageProvenance::Stale)
        .collect();
    assert_eq!(fresh.len(), 1);
    assert_eq!(fresh[0].consumed, Some(80.0));
    assert_eq!(fresh[0].provenance, UsageProvenance::LocalEstimated);
    assert_eq!(
        fresh[0].resets_at.as_deref(),
        Some(stamp(reset + Duration::hours(5)).as_str())
    );
    assert!(elapsed
        .windows
        .iter()
        .all(|w| w.consumed.is_none() || w.provenance != UsageProvenance::LocalObserved));
}

#[test]
fn estimates_taint_a_window_total_but_workspaces_never_overwrite_each_other() {
    let now = OffsetDateTime::now_utc();
    let window = scope("acct-1", "calendar-month", Some(now + Duration::days(10)));
    let mut ledger = AccountUsageLedger::new();
    assert!(ledger.record_attributed(
        &window,
        UsageUnit::Tokens,
        "ws-a",
        100.0,
        1,
        Measurement::Observed,
        now
    ));
    assert!(ledger.record_attributed(
        &window,
        UsageUnit::Tokens,
        "ws-b",
        40.0,
        1,
        Measurement::Estimated,
        now
    ));
    // A later, empty projection of one workspace zeroes only that workspace.
    assert!(ledger.record_attributed(
        &window,
        UsageUnit::Tokens,
        "ws-a",
        0.0,
        0,
        Measurement::Observed,
        now
    ));
    let detail = detail_of("acct-1", &[], &ledger, AccountLimits::default(), now);
    assert_eq!(detail.windows[0].consumed, Some(40.0));
    assert_eq!(
        detail.windows[0].provenance,
        UsageProvenance::LocalEstimated
    );
}

#[test]
fn totals_do_not_double_count_overlapping_rows_or_mix_windows() {
    let now = OffsetDateTime::now_utc();
    let mut ledger = AccountUsageLedger::new();
    // The same session window read by a probe and by relay headers, a weekly
    // window and a model-specific quota: three different buckets, never one sum.
    let mut model_specific = snapshot("a", 0.20, QuotaSource::Api);
    model_specific.model = Some("gpt-5".to_owned());
    let mut weekly = snapshot("a", 0.60, QuotaSource::Api);
    weekly.window_label = Some("weekly".to_owned());
    let snapshots = [
        snapshot("a", 0.40, QuotaSource::Api),
        snapshot("a", 0.45, QuotaSource::Header),
        weekly,
        model_specific,
    ];
    ledger.reserve(
        &scope("a", "weekly", None),
        UsageUnit::AllowanceUnits,
        "adm-1",
        9.0,
        now,
        Duration::hours(1),
    );
    ledger.reserve(
        &scope("a", "session", None),
        UsageUnit::AllowanceUnits,
        "adm-1",
        9.0,
        now,
        Duration::hours(1),
    );
    let a = detail_of("a", &snapshots, &ledger, AccountLimits::default(), now);
    let totals = totals_by_unit([("a", &a)]);
    let bp = |label: &str, scope: Option<&str>| {
        totals
            .iter()
            .find(|t| {
                t.unit == UsageUnit::BasisPoints
                    && t.window_label.as_deref() == Some(label)
                    && t.quota_scope.as_deref() == scope
            })
            .unwrap()
    };
    assert_eq!(
        bp("5h", None).consumed,
        Some(4_500.0),
        "largest reading, not 8500"
    );
    assert_eq!(bp("weekly", None).consumed, Some(6_000.0));
    assert_eq!(bp("5h", Some("gpt-5")).consumed, Some(2_000.0));
    for window in ["weekly", "session"] {
        let held = totals
            .iter()
            .find(|t| {
                t.unit == UsageUnit::AllowanceUnits && t.window_label.as_deref() == Some(window)
            })
            .unwrap();
        assert_eq!(
            held.reserved,
            Some(9.0),
            "one hold per window bucket, never 18"
        );
    }
}

#[test]
fn limits_documents_are_authenticated_and_reject_credential_shaped_ids() {
    let dir = tempfile::tempdir().unwrap();
    let inc = register(dir.path(), "acct-1");
    let inc = inc.as_str();
    let mut store = AccountLimitsStore::load(dir.path()).unwrap();
    let limits = AccountLimits {
        hard_threshold: Some(0.9),
        ..AccountLimits::default()
    };
    store.set("codex-cli", "acct-1", inc, limits).unwrap();
    for bad in [
        "sk-live-abcdef123456",
        "Zk3JfQ9aLm2VxT7pRb4NcYd8WsHu6EoGiK1AqXz5",
    ] {
        assert!(store.set("codex-cli", bad, inc, limits).is_err(), "{bad}");
        assert!(
            store.set("codex-cli", "acct-1", bad, limits).is_err(),
            "{bad}"
        );
        assert!(store.set(bad, "acct-1", inc, limits).is_err(), "{bad}");
    }
    // Lifting the ceiling by editing the file is detected, not believed.
    let path = account_limits_path(dir.path());
    let edited = std::fs::read_to_string(&path)
        .unwrap()
        .replace("0.9", "0.99");
    std::fs::write(&path, edited).unwrap();
    assert!(AccountLimitsStore::load(dir.path()).is_err());
    // A document without a tag is untrusted too.
    std::fs::write(&path, "{\"schemaVersion\":1,\"limits\":[]}").unwrap();
    assert!(AccountLimitsStore::load(dir.path()).is_err());
}

#[test]
fn workspaces_with_different_rolling_boundaries_add_up() {
    let now = OffsetDateTime::now_utc();
    let first = scope("acct-1", "rolling-5h", Some(now + Duration::hours(2)));
    let second = scope("acct-1", "rolling-5h", Some(now + Duration::hours(3)));
    let mut ledger = AccountUsageLedger::new();
    // Two workspaces started at different times, so each has its own boundary.
    assert!(consume(
        &mut ledger,
        &first,
        UsageUnit::Tokens,
        "ws-a",
        100.0,
        2,
        now
    ));
    assert!(consume(
        &mut ledger,
        &second,
        UsageUnit::Tokens,
        "ws-b",
        50.0,
        1,
        now
    ));
    // The first workspace replays under the shifted boundary: the replay
    // REPLACES its earlier contribution (it is never counted twice, and a lower
    // replay lowers the total).
    assert!(consume(
        &mut ledger,
        &second,
        UsageUnit::Tokens,
        "ws-a",
        80.0,
        2,
        now
    ));

    assert_eq!(
        ledger.window_consumed(&first, UsageUnit::Tokens, now),
        130.0
    );
    assert_eq!(
        ledger.window_consumed(&second, UsageUnit::Tokens, now),
        130.0
    );

    let detail = detail_of("acct-1", &[], &ledger, AccountLimits::default(), now);
    let rows: f64 = detail
        .windows
        .iter()
        .filter(|window| window.unit == UsageUnit::Tokens)
        .filter_map(|window| window.consumed)
        .sum();
    assert_eq!(rows, 130.0, "rows partition the sources");
    let totals = totals_by_unit([("acct-1", &detail)]);
    let tokens = totals
        .iter()
        .find(|total| total.unit == UsageUnit::Tokens)
        .unwrap();
    assert_eq!(tokens.consumed, Some(130.0));
    assert_eq!(tokens.accounts, 1);

    // A ceiling check sees both workspaces' usage.
    let mut checked = ledger.clone();
    assert!(matches!(
        checked.reserve_checked(
            &[(first.clone(), Some(140.0))],
            UsageUnit::Tokens,
            "adm-1",
            20.0,
            now,
            Duration::hours(1)
        ),
        ReserveOutcome::Refused { .. }
    ));
}

#[test]
fn settlements_past_the_attribution_cap_fold_into_a_rollover_and_keep_the_total() {
    let now = OffsetDateTime::now_utc();
    let window = scope("acct-1", "weekly", Some(now + Duration::days(3)));
    let mut ledger = AccountUsageLedger::new();
    assert!(consume(
        &mut ledger,
        &window,
        UsageUnit::Tokens,
        "ws-a",
        5.0,
        1,
        now
    ));
    let settle = |ledger: &mut AccountUsageLedger, index: u32, at: OffsetDateTime| {
        ledger.settle(
            std::slice::from_ref(&window),
            UsageUnit::Tokens,
            &format!("adm-{index}"),
            2.0,
            1,
            Measurement::Observed,
            at,
        )
    };
    for index in 0..200_u32 {
        let at = now + Duration::seconds(i64::from(index));
        assert_eq!(
            settle(&mut ledger, index, at).charged(),
            1,
            "settlement {index} was dropped"
        );
    }
    let at = now + Duration::minutes(10);
    assert_eq!(
        ledger.window_consumed(&window, UsageUnit::Tokens, at),
        5.0 + 200.0 * 2.0,
        "every nonzero settlement stays in the total"
    );
    // Replaying a receipt that was already folded into the rollover is
    // idempotent: the first settlements were compacted long ago, yet replaying
    // them (and one that was never compacted) never charges them again.
    for index in [0_u32, 1, 15, 199] {
        assert_eq!(
            settle(&mut ledger, index, at).charged(),
            1,
            "a replayed receipt still reports its charge"
        );
    }
    assert_eq!(
        ledger.window_consumed(&window, UsageUnit::Tokens, at),
        5.0 + 200.0 * 2.0,
        "a replayed settlement receipt is never charged twice"
    );
    // The workspace's own replay is never folded and still replaces itself.
    assert!(consume(
        &mut ledger,
        &window,
        UsageUnit::Tokens,
        "ws-a",
        7.0,
        1,
        at
    ));
    assert_eq!(
        ledger.window_consumed(&window, UsageUnit::Tokens, at),
        7.0 + 200.0 * 2.0
    );
    // The folded total and the compacted receipt ids survive a durable round trip.
    let reloaded = AccountUsageLedger::decode(&ledger.encode(at).unwrap(), at).unwrap();
    assert_eq!(
        reloaded.window_consumed(&window, UsageUnit::Tokens, at),
        7.0 + 200.0 * 2.0
    );
    let mut reloaded = reloaded;
    assert_eq!(settle(&mut reloaded, 0, at).charged(), 1);
    assert_eq!(
        reloaded.window_consumed(&window, UsageUnit::Tokens, at),
        7.0 + 200.0 * 2.0,
        "the compaction memory is part of the persisted document"
    );
    // The rollover id is reserved for compaction and cannot be written directly.
    let mut other = AccountUsageLedger::new();
    assert!(!consume(
        &mut other,
        &window,
        UsageUnit::Tokens,
        "settled-rollover",
        1.0,
        1,
        now
    ));
}

#[test]
fn one_reservation_counts_once_across_reset_boundaries() {
    let now = OffsetDateTime::now_utc();
    let first = scope("acct-1", "5h", Some(now + Duration::hours(2)));
    let shifted = scope("acct-1", "5h", Some(now + Duration::hours(3)));
    let mut ledger = AccountUsageLedger::new();
    assert!(ledger.reserve(
        &first,
        UsageUnit::Tokens,
        "adm-1",
        10.0,
        now,
        Duration::hours(1)
    ));
    // Re-reserving under a shifted boundary replaces the hold instead of
    // leaving a second copy behind.
    assert!(ledger.reserve(
        &shifted,
        UsageUnit::Tokens,
        "adm-1",
        10.0,
        now,
        Duration::hours(1)
    ));
    assert_eq!(ledger.reservation_count(), 1);
    assert_eq!(
        ledger.reserved_total("codex-cli", "acct-1", INC, "5h", UsageUnit::Tokens, now),
        10.0
    );
}

#[test]
fn writers_refuse_accounts_that_are_not_registered() {
    let dir = tempfile::tempdir().unwrap();
    let registered = register(dir.path(), "acct-1");
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let recorder = UsageRecorder::new(dir.path());
    fn window<'a>(account_id: &'a str, incarnation: &'a str, now: i64) -> WindowRef<'a> {
        WindowRef {
            provider_id: "codex-cli",
            account_id,
            account_incarnation: incarnation,
            window_label: "weekly",
            resets_at_unix: Some(now + 86_400),
        }
    }
    // A syntactically valid id that no registered account carries is refused.
    for (account, incarnation) in [("someone-elses-secret", INC), ("acct-1", INC)] {
        let unregistered = window(account, incarnation, now);
        assert!(!recorder
            .record_attributed(
                &unregistered,
                UsageUnit::Tokens,
                "ws-a",
                1.0,
                1,
                Measurement::Observed,
                now
            )
            .unwrap());
        assert_eq!(
            recorder
                .reserve(
                    std::slice::from_ref(&unregistered),
                    UsageUnit::Tokens,
                    "adm-1",
                    1.0,
                    now,
                    60
                )
                .unwrap(),
            0
        );
        let mut store = AccountLimitsStore::load(dir.path()).unwrap();
        assert!(store
            .set(
                "codex-cli",
                account,
                incarnation,
                AccountLimits {
                    hard_threshold: Some(0.9),
                    ..AccountLimits::default()
                }
            )
            .is_err());
    }
    assert!(!account_usage_path(dir.path()).exists());
    assert!(!account_limits_path(dir.path()).exists());

    let good = window("acct-1", &registered, now);
    assert!(recorder
        .record_attributed(
            &good,
            UsageUnit::Tokens,
            "ws-a",
            1.0,
            1,
            Measurement::Observed,
            now
        )
        .unwrap());
}

#[test]
fn a_batch_replaces_the_hold_with_the_charge_in_one_transaction() {
    use coding_agent_manager_lib::account_usage::AttributedContribution;
    let dir = tempfile::tempdir().unwrap();
    let inc = register(dir.path(), "acct-1");
    let inc = inc.as_str();
    let recorder = UsageRecorder::new(dir.path());
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let window = WindowRef {
        provider_id: "codex-cli",
        account_id: "acct-1",
        account_incarnation: inc,
        window_label: "rolling-5h",
        resets_at_unix: Some(now + 3_600),
    };
    assert_eq!(
        recorder
            .reserve(
                std::slice::from_ref(&window),
                UsageUnit::Tokens,
                "res-1",
                40.0,
                now,
                3_600
            )
            .unwrap(),
        1
    );
    let accepted = recorder
        .record_batch(
            &[AttributedContribution {
                window: window.clone(),
                unit: UsageUnit::Tokens,
                source: "ws-a",
                amount: 35.0,
                requests: 1,
                measurement: Measurement::Observed,
            }],
            Some(("codex-cli", "acct-1", inc, "res-1")),
            now + 5,
        )
        .unwrap();
    assert_eq!(accepted, 1);
    let at = OffsetDateTime::from_unix_timestamp(now + 5).unwrap();
    let loaded = AccountUsageLedger::load(&account_usage_path(dir.path()), at).unwrap();
    assert_eq!(loaded.reservation_count(), 0, "the hold is gone");
    let scope = WindowScope::new(
        "codex-cli",
        "acct-1",
        inc,
        Some("rolling-5h"),
        Some(&stamp(
            OffsetDateTime::from_unix_timestamp(now + 3_600).unwrap(),
        )),
    )
    .unwrap();
    assert_eq!(loaded.window_consumed(&scope, UsageUnit::Tokens, at), 35.0);
}

fn at(hour: u8, minute: u8) -> OffsetDateTime {
    // 2030-05-01 00:00:00 UTC
    OffsetDateTime::from_unix_timestamp(1_903_564_800)
        .unwrap()
        .replace_hour(hour)
        .unwrap()
        .replace_minute(minute)
        .unwrap()
}

#[test]
fn a_rolling_workspace_expires_event_by_event_not_all_at_once() {
    // One workspace, a 5h rolling window, events at 10:00 and 12:00: each event
    // leaves the window at its own `event time + 5h`.
    let slice = |reset: OffsetDateTime, amount: f64| SourceSlice {
        scope: scope("acct-1", "rolling-5h", Some(reset)),
        amount,
        requests: 1,
        measurement: Measurement::Observed,
    };
    let any = scope("acct-1", "rolling-5h", None);
    let mut ledger = AccountUsageLedger::new();
    assert!(ledger.record_attributed_slices(
        UsageUnit::Tokens,
        "ws-a",
        &[slice(at(15, 0), 100.0), slice(at(17, 0), 50.0)],
        at(12, 0),
    ));
    assert_eq!(
        ledger.window_consumed(&any, UsageUnit::Tokens, at(14, 59)),
        150.0
    );
    // 15:00: the 10:00 event aged out, the 12:00 event counts until 17:00.
    assert_eq!(
        ledger.window_consumed(&any, UsageUnit::Tokens, at(15, 0)),
        50.0
    );
    assert_eq!(
        ledger.window_consumed(&any, UsageUnit::Tokens, at(16, 59)),
        50.0
    );
    assert_eq!(
        ledger.window_consumed(&any, UsageUnit::Tokens, at(17, 0)),
        0.0
    );
    // A ceiling check at 15:00 sees only the surviving event.
    let mut checked = ledger.clone();
    assert_eq!(
        checked.reserve_checked(
            &[(any.clone(), Some(120.0))],
            UsageUnit::Tokens,
            "adm-1",
            60.0,
            at(15, 0),
            Duration::hours(1)
        ),
        ReserveOutcome::Reserved
    );
    // The workspace reprojects at 15:00 with the 12:00 event only: the expired
    // slice is replaced, not kept beside it.
    assert!(ledger.record_attributed_slices(
        UsageUnit::Tokens,
        "ws-a",
        &[slice(at(17, 0), 50.0)],
        at(15, 0),
    ));
    assert_eq!(ledger.consumption_count(), 1);
    assert_eq!(
        ledger.window_consumed(&any, UsageUnit::Tokens, at(15, 0)),
        50.0
    );
    // Another workspace's slices are untouched by that replay.
    assert!(ledger.record_attributed_slices(
        UsageUnit::Tokens,
        "ws-b",
        &[slice(at(16, 0), 7.0)],
        at(15, 0),
    ));
    assert!(ledger.record_attributed_slices(
        UsageUnit::Tokens,
        "ws-a",
        &[slice(at(17, 0), 40.0)],
        at(15, 30),
    ));
    assert_eq!(
        ledger.window_consumed(&any, UsageUnit::Tokens, at(15, 30)),
        47.0
    );
}

#[test]
fn a_rejected_charge_never_releases_the_hold() {
    use coding_agent_manager_lib::account_usage::AttributedContribution;
    let dir = tempfile::tempdir().unwrap();
    let inc = register(dir.path(), "acct-1");
    let recorder = UsageRecorder::new(dir.path());
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let window = WindowRef {
        provider_id: "codex-cli",
        account_id: "acct-1",
        account_incarnation: &inc,
        window_label: "rolling-5h",
        resets_at_unix: Some(now + 3_600),
    };
    assert_eq!(
        recorder
            .reserve(
                std::slice::from_ref(&window),
                UsageUnit::Tokens,
                "res-1",
                40.0,
                now,
                3_600
            )
            .unwrap(),
        1
    );
    let contribution = |source: &'static str, amount: f64| AttributedContribution {
        window: window.clone(),
        unit: UsageUnit::Tokens,
        source,
        amount,
        requests: 1,
        measurement: Measurement::Observed,
    };
    // The second contribution is rejected (not a finite amount): the first one
    // must not be recorded and the hold must survive intact.
    // A refused replacement charge is an error, never a clean `Ok(0)`: the
    // supervisor must fail closed instead of letting the hold expire uncharged.
    assert!(recorder
        .record_batch(
            &[contribution("ws-a", 35.0), contribution("ws-b", f64::NAN)],
            Some(("codex-cli", "acct-1", &inc, "res-1")),
            now + 5,
        )
        .is_err());
    let at = OffsetDateTime::from_unix_timestamp(now + 5).unwrap();
    let loaded = AccountUsageLedger::load(&account_usage_path(dir.path()), at).unwrap();
    assert_eq!(loaded.reservation_count(), 1, "the hold is still held");
    assert_eq!(
        loaded.reserved_total(
            "codex-cli",
            "acct-1",
            &inc,
            "rolling-5h",
            UsageUnit::Tokens,
            at
        ),
        40.0
    );
    assert_eq!(loaded.consumption_count(), 0, "nothing was half-recorded");
    // A batch naming an account that is not registered is rejected the same way.
    let stranger = WindowRef {
        account_id: "someone-else",
        ..window.clone()
    };
    assert!(recorder
        .record_batch(
            &[
                contribution("ws-a", 1.0),
                AttributedContribution {
                    window: stranger.clone(),
                    ..contribution("ws-a", 1.0)
                },
            ],
            Some(("codex-cli", "acct-1", &inc, "res-1")),
            now + 6,
        )
        .is_err());
    // Without a hold to release the same refusal is a plain `Ok(0)`.
    assert_eq!(
        recorder
            .record_batch(
                &[AttributedContribution {
                    window: stranger,
                    ..contribution("ws-a", 1.0)
                }],
                None,
                now + 6,
            )
            .unwrap(),
        0
    );
    let loaded = AccountUsageLedger::load(&account_usage_path(dir.path()), at).unwrap();
    assert_eq!(loaded.reservation_count(), 1);
}

#[test]
fn attribution_labels_are_persisted_as_opaque_ids_only() {
    let dir = tempfile::tempdir().unwrap();
    let inc = register(dir.path(), "acct-1");
    let recorder = UsageRecorder::new(dir.path());
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let window = WindowRef {
        provider_id: "codex-cli",
        account_id: "acct-1",
        account_incarnation: &inc,
        window_label: "weekly",
        resets_at_unix: Some(now + 86_400),
    };
    let label = "client-acme-secret-project";
    assert!(recorder
        .record_attributed(
            &window,
            UsageUnit::Tokens,
            label,
            9.0,
            1,
            Measurement::Observed,
            now
        )
        .unwrap());
    let document = std::fs::read_to_string(account_usage_path(dir.path())).unwrap();
    assert!(
        !document.contains(label),
        "the caller's label is not on disk"
    );
    assert!(!document.contains("acme"));
    // The same label is the same source, so a replay still replaces itself.
    assert!(recorder
        .record_attributed(
            &window,
            UsageUnit::Tokens,
            label,
            4.0,
            1,
            Measurement::Observed,
            now + 1
        )
        .unwrap());
    let at = OffsetDateTime::from_unix_timestamp(now + 1).unwrap();
    let loaded = AccountUsageLedger::load(&account_usage_path(dir.path()), at).unwrap();
    let scope = WindowScope::new(
        "codex-cli",
        "acct-1",
        &inc,
        Some("weekly"),
        Some(&stamp(
            OffsetDateTime::from_unix_timestamp(now + 86_400).unwrap(),
        )),
    )
    .unwrap();
    assert_eq!(loaded.window_consumed(&scope, UsageUnit::Tokens, at), 4.0);
    // A document naming a verbatim, non-opaque source is rejected on load.
    let verbatim = document.replace(
        &document
            .split("\"source\": \"")
            .nth(1)
            .and_then(|rest| rest.split('"').next())
            .unwrap()
            .to_owned(),
        label,
    );
    assert!(AccountUsageLedger::decode(verbatim.as_bytes(), at).is_err());
}

#[test]
fn a_reset_governing_window_no_longer_decides_the_limit_state() {
    let now = OffsetDateTime::now_utc();
    let snapshot_in = |label: &str, utilization: f32, reset: OffsetDateTime| QuotaSnapshot {
        window_label: Some(label.to_owned()),
        resets_at: Some(stamp(reset)),
        ..snapshot("acct-1", utilization, QuotaSource::Api)
    };
    let snapshots = [
        snapshot_in("5h", 0.95, now - Duration::minutes(1)),
        snapshot_in("weekly", 0.4, now + Duration::days(2)),
    ];
    let limits = AccountLimits {
        hard_threshold: Some(0.9),
        ..AccountLimits::default()
    };
    let detail = detail_of(
        "acct-1",
        &snapshots,
        &AccountUsageLedger::new(),
        limits,
        now,
    );
    assert_eq!(
        detail.limit_state,
        LimitState::Within,
        "the 5h window reset; only the 40% weekly window is fresh"
    );
    assert!(detail.warnings.is_empty());
    let reset_row = detail
        .windows
        .iter()
        .find(|window| window.window_label == "5h")
        .unwrap();
    assert_eq!(reset_row.provenance, UsageProvenance::Stale);
    // While the 5h window is still live it governs.
    let live = [
        snapshot_in("5h", 0.95, now + Duration::hours(1)),
        snapshot_in("weekly", 0.4, now + Duration::days(2)),
    ];
    let detail = detail_of("acct-1", &live, &AccountUsageLedger::new(), limits, now);
    assert_eq!(detail.limit_state, LimitState::HardReached);
}

#[test]
fn active_rows_past_the_entry_bound_are_never_evicted() {
    let now = OffsetDateTime::now_utc();
    let mut ledger = AccountUsageLedger::new();
    let rows: i64 = 1_100;
    for index in 0..rows {
        let window = scope(
            "acct-1",
            "weekly",
            Some(now + Duration::hours(1) + Duration::seconds(index)),
        );
        assert!(consume(
            &mut ledger,
            &window,
            UsageUnit::Tokens,
            &format!("ws-{index}"),
            1.0,
            1,
            now
        ));
    }
    let probe = scope("acct-1", "weekly", None);
    assert_eq!(
        ledger.window_consumed(&probe, UsageUnit::Tokens, now),
        rows as f64
    );
    // Persisting prunes: every row is still active, so none may be evicted and
    // admission keeps seeing the whole consumption.
    let reloaded = AccountUsageLedger::decode(&ledger.encode(now).unwrap(), now).unwrap();
    assert_eq!(reloaded.consumption_count(), rows as usize);
    assert_eq!(
        reloaded.window_consumed(&probe, UsageUnit::Tokens, now),
        rows as f64,
        "active consumption is never understated"
    );
}

#[test]
fn pruning_past_the_entry_bound_evicts_only_expired_rows() {
    let now = OffsetDateTime::now_utc();
    let mut ledger = AccountUsageLedger::new();
    let rows: i64 = 1_030;
    for index in 0..rows {
        let window = scope(
            "acct-1",
            "weekly",
            Some(now + Duration::minutes(1) + Duration::seconds(index)),
        );
        assert!(consume(
            &mut ledger,
            &window,
            UsageUnit::Tokens,
            &format!("ws-{index}"),
            1.0,
            1,
            now
        ));
    }
    // 600 seconds later the first ~540 rows have expired; the rest are active.
    let later = now + Duration::seconds(600);
    let probe = scope("acct-1", "weekly", None);
    let active = ledger.window_consumed(&probe, UsageUnit::Tokens, later);
    assert!(active > 0.0 && active < rows as f64);
    let reloaded = AccountUsageLedger::decode(&ledger.encode(later).unwrap(), later).unwrap();
    assert_eq!(
        reloaded.consumption_count(),
        1_024,
        "only expired rows are evicted down to the bound"
    );
    assert_eq!(
        reloaded.window_consumed(&probe, UsageUnit::Tokens, later),
        active,
        "no active row was dropped"
    );
}

#[test]
fn a_rejected_replacement_charge_never_releases_the_hold() {
    let now = OffsetDateTime::now_utc();
    let window = scope("acct-1", "weekly", Some(now + Duration::days(3)));
    let mut ledger = AccountUsageLedger::new();
    // A full row of workspace sources has no safe fold: a new settlement is refused.
    for index in 0..64 {
        assert!(consume(
            &mut ledger,
            &window,
            UsageUnit::Tokens,
            &format!("ws-{index}"),
            1.0,
            1,
            now
        ));
    }
    assert!(ledger.reserve(
        &window,
        UsageUnit::Tokens,
        "adm-1",
        10.0,
        now,
        Duration::hours(1)
    ));
    let before = ledger.clone();
    let outcome = ledger.settle(
        std::slice::from_ref(&window),
        UsageUnit::Tokens,
        "adm-1",
        10.0,
        1,
        Measurement::Observed,
        now,
    );
    assert_eq!(outcome.charged(), 0, "the charge was rejected");
    assert_eq!(outcome.settled_holds, 0, "a rejected charge counts no hold");
    assert_eq!(ledger.reservation_count(), 1, "the hold is not released");
    assert_eq!(ledger, before, "a rejected settlement changes nothing");
}

#[test]
fn compacted_receipts_are_never_forgotten_while_the_row_is_active() {
    let now = OffsetDateTime::now_utc();
    let window = scope("acct-1", "weekly", Some(now + Duration::days(3)));
    let mut ledger = AccountUsageLedger::new();
    let settle = |ledger: &mut AccountUsageLedger, index: u32| {
        ledger.settle(
            std::slice::from_ref(&window),
            UsageUnit::Tokens,
            &format!("adm-{index}"),
            1.0,
            1,
            Measurement::Observed,
            now + Duration::seconds(i64::from(index)),
        )
    };
    // More than 512 settlements are compacted into the rollover bucket.
    let total: u32 = 900;
    for index in 0..total {
        assert_eq!(settle(&mut ledger, index).charged(), 1);
    }
    let at = now + Duration::minutes(30);
    assert_eq!(
        ledger.window_consumed(&window, UsageUnit::Tokens, at),
        f64::from(total)
    );
    let mut reloaded = AccountUsageLedger::decode(&ledger.encode(at).unwrap(), at).unwrap();
    for target in [&mut ledger, &mut reloaded] {
        for index in [0_u32, 1, 100, 400] {
            settle(target, index);
        }
        assert_eq!(
            target.window_consumed(&window, UsageUnit::Tokens, at),
            f64::from(total),
            "an old receipt replayed after >512 compactions is not charged again"
        );
    }
}

#[test]
fn the_reservation_past_the_active_cap_is_refused_and_no_unexpired_hold_is_evicted() {
    let now = OffsetDateTime::now_utc();
    let window = scope("acct-1", "weekly", Some(now + Duration::days(3)));
    let mut ledger = AccountUsageLedger::new();
    let hold = |ledger: &mut AccountUsageLedger, index: usize| {
        ledger.reserve_checked(
            &[(window.clone(), None)],
            UsageUnit::Tokens,
            &format!("run-{index}"),
            1.0,
            now + Duration::seconds(i64::try_from(index).unwrap()),
            Duration::hours(2),
        )
    };
    for index in 0..1024 {
        assert_eq!(hold(&mut ledger, index), ReserveOutcome::Reserved);
    }
    // The 1025th active hold is refused outright instead of evicting the oldest.
    assert_eq!(hold(&mut ledger, 1024), ReserveOutcome::Full);
    assert_eq!(ledger.reservation_count(), 1024);
    // Re-reserving an existing id replaces it and never needs a new slot.
    assert_eq!(hold(&mut ledger, 0), ReserveOutcome::Reserved);

    // Persisting and reloading keeps every unexpired hold, the first included.
    let at = now + Duration::minutes(30);
    let reloaded = AccountUsageLedger::decode(&ledger.encode(at).unwrap(), at).unwrap();
    assert_eq!(reloaded.reservation_count(), 1024);
    assert_eq!(
        reloaded.reserved_total("codex-cli", "acct-1", INC, "weekly", UsageUnit::Tokens, at),
        1024.0
    );

    // Expired holds are what make room: after they lapse a new hold is accepted.
    let later = now + Duration::hours(3);
    assert_eq!(
        ledger.reserve_checked(
            &[(window.clone(), None)],
            UsageUnit::Tokens,
            "run-fresh",
            1.0,
            later,
            Duration::hours(2),
        ),
        ReserveOutcome::Reserved
    );
    assert_eq!(ledger.reservation_count(), 1);
}

#[test]
fn the_recorder_refuses_with_an_error_when_the_active_reservation_cap_is_reached() {
    let dir = tempfile::tempdir().unwrap();
    let inc = register(dir.path(), "acct-1");
    let recorder = UsageRecorder::new(dir.path());
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let window = WindowRef {
        provider_id: "codex-cli",
        account_id: "acct-1",
        account_incarnation: &inc,
        window_label: "weekly",
        resets_at_unix: Some(now + 7 * 86_400),
    };
    for index in 0..1024 {
        assert_eq!(
            recorder
                .reserve(
                    std::slice::from_ref(&window),
                    UsageUnit::Tokens,
                    &format!("run-{index}"),
                    1.0,
                    now,
                    3_600,
                )
                .unwrap(),
            1
        );
    }
    assert!(
        recorder
            .reserve(
                std::slice::from_ref(&window),
                UsageUnit::Tokens,
                "run-1024",
                1.0,
                now,
                3_600,
            )
            .is_err(),
        "the 1025th active hold is an error, never a silent success"
    );
    let ledger =
        AccountUsageLedger::load(&account_usage_path(dir.path()), OffsetDateTime::now_utc())
            .unwrap();
    assert_eq!(ledger.reservation_count(), 1024);
    assert_eq!(
        ledger.reserved_total(
            "codex-cli",
            "acct-1",
            &inc,
            "weekly",
            UsageUnit::Tokens,
            OffsetDateTime::now_utc()
        ),
        1024.0,
        "the first hold is still held"
    );
}

#[test]
fn replaying_an_uncompacted_receipt_after_its_window_reset_never_recharges_it() {
    let now = OffsetDateTime::now_utc();
    let reset = now + Duration::minutes(10);
    let window = scope("acct-1", "5h", Some(reset));
    let mut ledger = AccountUsageLedger::new();
    let settle = |ledger: &mut AccountUsageLedger, at: OffsetDateTime| {
        ledger.settle(
            std::slice::from_ref(&window),
            UsageUnit::Tokens,
            "adm-1",
            40.0,
            1,
            Measurement::Observed,
            at,
        )
    };
    assert_eq!(settle(&mut ledger, now).charged(), 1);
    assert_eq!(
        ledger.window_consumed(&window, UsageUnit::Tokens, now),
        40.0
    );

    // The window resets; the same receipt is replayed in the new window. It was
    // already charged once (in the elapsed window): the new window stays clean.
    let later = reset + Duration::minutes(30);
    let successor = scope("acct-1", "5h", Some(reset + Duration::hours(5)));
    settle(&mut ledger, later);
    assert_eq!(
        ledger.window_consumed(&successor, UsageUnit::Tokens, later),
        0.0,
        "an already-settled receipt is not moved into the new window"
    );
    // The same holds after a persisted reload.
    let mut reloaded = AccountUsageLedger::decode(&ledger.encode(later).unwrap(), later).unwrap();
    settle(&mut reloaded, later + Duration::minutes(1));
    assert_eq!(
        reloaded.window_consumed(&successor, UsageUnit::Tokens, later),
        0.0
    );
}

#[test]
fn fractional_usd_sum_reloads_with_integrity() {
    let dir = tempfile::tempdir().unwrap();
    let inc = register(dir.path(), "acct-1");
    let path = account_usage_path(dir.path());
    let now_unix = OffsetDateTime::now_utc().unix_timestamp();
    let window = WindowRef {
        provider_id: "codex-cli",
        account_id: "acct-1",
        account_incarnation: &inc,
        window_label: "5h",
        resets_at_unix: Some(now_unix + 3 * 3_600),
    };
    let recorder = UsageRecorder::new(dir.path());
    for (source, amount) in [("a", 0.01_f64 + 0.09_f64), ("b", 0.01_f64), ("c", 0.09_f64)] {
        assert!(recorder
            .record_attributed(
                &window,
                UsageUnit::Usd,
                source,
                amount,
                1,
                Measurement::Observed,
                now_unix,
            )
            .unwrap());
    }
    let now = OffsetDateTime::from_unix_timestamp(now_unix).unwrap();
    assert!(AccountUsageLedger::load(&path, now).is_ok());
}

#[test]
fn round_21_22_edge_floats_write_reload_and_verify_without_drift() {
    let dir = tempfile::tempdir().unwrap();
    let inc = register(dir.path(), "acct-1");
    let inc = inc.as_str();

    // Limits: each exact edge value signs, reloads and re-verifies on pass one.
    let soft_reserve = AccountLimits {
        soft_threshold: Some(0.08891462216502363),
        hard_threshold: None,
        reserve_floor: Some(0.9110853778349763),
    };
    let hard = AccountLimits {
        soft_threshold: None,
        hard_threshold: Some(0.20737286309121405),
        reserve_floor: None,
    };
    let mut store = AccountLimitsStore::load(dir.path()).unwrap();
    store.set("codex-cli", "acct-1", inc, soft_reserve).unwrap();
    let reloaded = AccountLimitsStore::load(dir.path()).unwrap();
    assert_eq!(
        reloaded.limits_for("codex-cli", "acct-1", inc),
        soft_reserve
    );
    let mut store = reloaded;
    store.set("codex-cli", "acct-1", inc, hard).unwrap();
    let reloaded = AccountLimitsStore::load(dir.path()).unwrap();
    assert_eq!(reloaded.limits_for("codex-cli", "acct-1", inc), hard);

    // Usage: fractional USD charges survive the signed write and reload.
    let recorder = UsageRecorder::new(dir.path());
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let window = WindowRef {
        provider_id: "codex-cli",
        account_id: "acct-1",
        account_incarnation: inc,
        window_label: "calendar-month",
        resets_at_unix: Some(now + 3_600),
    };
    for (source, amount) in [("ws-a", 5.60978336546325e-9), ("ws-b", 0.01 + 0.09)] {
        assert!(recorder
            .record_attributed(
                &window,
                UsageUnit::Usd,
                source,
                amount,
                1,
                Measurement::Observed,
                now
            )
            .unwrap());
        let at = OffsetDateTime::from_unix_timestamp(now).unwrap();
        let ledger = AccountUsageLedger::load(&account_usage_path(dir.path()), at).unwrap();
        let scope = WindowScope::new(
            "codex-cli",
            "acct-1",
            inc,
            Some("calendar-month"),
            Some(&stamp(
                OffsetDateTime::from_unix_timestamp(now + 3_600).unwrap(),
            )),
        )
        .unwrap();
        let consumed = ledger.window_consumed(&scope, UsageUnit::Usd, at);
        assert!(consumed >= amount, "{source}: {consumed}");
    }
}
