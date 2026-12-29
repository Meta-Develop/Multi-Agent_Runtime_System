//! Multi-account selection policy persistence and pure usage-aware ranking.

use coding_agent_manager_lib::account_selection::{
    best_eligible, parse_window_duration_seconds, rank_accounts, window_duration_from_label,
    AccountCandidateUsage, AccountEligibility, AccountSelectionMode, SelectionPolicyStore,
};
use coding_agent_manager_lib::paths::selection_policy_path;
use time::{Duration, OffsetDateTime};

fn now() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_900_000_000).expect("fixed instant")
}

fn candidate(account_id: &str, utilization: f32) -> AccountCandidateUsage {
    AccountCandidateUsage {
        utilization: Some(utilization),
        ..AccountCandidateUsage::unknown(account_id)
    }
}

fn windowed(
    account_id: &str,
    utilization: f32,
    label: &str,
    resets_in: Duration,
) -> AccountCandidateUsage {
    AccountCandidateUsage {
        window_label: Some(label.to_owned()),
        resets_at: Some(now() + resets_in),
        ..candidate(account_id, utilization)
    }
}

fn order(ranked: &[coding_agent_manager_lib::account_selection::RankedAccount]) -> Vec<&str> {
    ranked
        .iter()
        .map(|account| account.account_id.as_str())
        .collect()
}

#[test]
fn policy_defaults_to_auto_and_round_trips_atomically() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = SelectionPolicyStore::load(dir.path()).unwrap();
    let default = store.policy_for("claude-code");
    assert_eq!(default.mode, AccountSelectionMode::Auto);
    assert_eq!(default.pinned_account_id, None);
    assert!(!selection_policy_path(dir.path()).exists());

    store.set_pinned("claude-code", "work").unwrap();
    store.set_auto("gemini-cli").unwrap();

    let reloaded = SelectionPolicyStore::load(dir.path()).unwrap();
    let pinned = reloaded.policy_for("claude-code");
    assert_eq!(pinned.mode, AccountSelectionMode::Pinned);
    assert_eq!(pinned.pinned_account_id.as_deref(), Some("work"));
    assert_eq!(
        reloaded.policy_for("gemini-cli").mode,
        AccountSelectionMode::Auto
    );
    assert_eq!(
        reloaded.policy_for("unlisted").mode,
        AccountSelectionMode::Auto
    );

    store.set_auto("claude-code").unwrap();
    let cleared = SelectionPolicyStore::load(dir.path()).unwrap();
    assert_eq!(
        cleared.policy_for("claude-code").mode,
        AccountSelectionMode::Auto
    );
    assert_eq!(cleared.policy_for("claude-code").pinned_account_id, None);
}

#[test]
fn policy_document_is_versioned_secret_free_and_strict() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = SelectionPolicyStore::load(dir.path()).unwrap();
    store.set_pinned("claude-code", "work").unwrap();
    let path = selection_policy_path(dir.path());
    let text = std::fs::read_to_string(&path).unwrap();
    let json: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(json["schemaVersion"], 1);
    assert_eq!(json["policies"][0]["providerId"], "claude-code");
    assert_eq!(json["policies"][0]["mode"], "pinned");
    assert_eq!(json["policies"][0]["pinnedAccountId"], "work");

    for bad in [
        r#"{"schemaVersion":2,"policies":[]}"#,
        r#"{"schemaVersion":1,"policies":[],"extra":true}"#,
        r#"{"schemaVersion":1,"policies":[{"providerId":"p","mode":"auto","unknown":1}]}"#,
        r#"{"schemaVersion":1,"policies":[{"providerId":"p","mode":"pinned"}]}"#,
        r#"{"schemaVersion":1,"policies":[{"providerId":"p","mode":"auto","pinnedAccountId":"a"}]}"#,
        r#"{"schemaVersion":1,"policies":[{"providerId":"p","mode":"auto"},{"providerId":"p","mode":"auto"}]}"#,
        "not json",
    ] {
        std::fs::write(&path, bad).unwrap();
        assert!(
            SelectionPolicyStore::load(dir.path()).is_err(),
            "must reject: {bad}"
        );
    }
}

#[test]
fn policy_rejects_blank_or_malformed_identifiers() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = SelectionPolicyStore::load(dir.path()).unwrap();
    assert!(store.set_pinned("claude-code", " ").is_err());
    assert!(store.set_pinned("", "work").is_err());
    assert!(store.set_pinned("claude-code", "wo\nrk").is_err());
    assert!(!selection_policy_path(dir.path()).exists());
}

#[test]
fn window_labels_map_to_durations_with_a_safe_default() {
    assert_eq!(window_duration_from_label(Some("5h")), Duration::hours(5));
    assert_eq!(window_duration_from_label(Some("7d")), Duration::days(7));
    assert_eq!(window_duration_from_label(Some("30d")), Duration::days(30));
    assert_eq!(window_duration_from_label(Some("1m")), Duration::minutes(1));
    assert_eq!(
        window_duration_from_label(Some("90m")),
        Duration::minutes(90)
    );
    assert_eq!(window_duration_from_label(Some("3mo")), Duration::days(90));
    assert_eq!(
        window_duration_from_label(Some("2 hours")),
        Duration::hours(2)
    );
    assert_eq!(
        window_duration_from_label(Some("weird")),
        Duration::hours(1)
    );
    assert_eq!(window_duration_from_label(None), Duration::hours(1));
}

#[test]
fn named_prefixed_and_unit_window_labels_parse_exactly() {
    for (label, seconds) in [
        ("5h", 18_000),
        ("7d", 604_800),
        ("90m", 5_400),
        ("3mo", 3 * 2_592_000),
        ("30d", 2_592_000),
        ("hourly", 3_600),
        ("daily", 86_400),
        ("day", 86_400),
        ("24h", 86_400),
        ("weekly", 604_800),
        ("week", 604_800),
        ("monthly", 2_592_000),
        ("month", 2_592_000),
        ("Monthly", 2_592_000),
        ("codex:5h", 18_000),
        ("claude:7d", 604_800),
        ("primary:weekly", 604_800),
        ("45 secs", 45),
        ("2wks", 1_209_600),
        ("2 months", 2 * 2_592_000),
    ] {
        assert_eq!(
            parse_window_duration_seconds(label),
            Some(seconds),
            "{label}"
        );
    }
    for bad in ["", "weird", ":5h", "codex:abc", "0h", "5", "h", "5x"] {
        assert_eq!(parse_window_duration_seconds(bad), None, "{bad}");
    }
    assert_eq!(
        window_duration_from_label(Some("monthly")),
        Duration::days(30)
    );
    assert_eq!(
        window_duration_from_label(Some("codex:5h")),
        Duration::hours(5)
    );
    assert_eq!(window_duration_from_label(Some("daily")), Duration::days(1));
}

#[test]
fn burn_down_activates_on_named_and_prefixed_windows() {
    for (label, window) in [
        ("monthly", Duration::days(30)),
        ("weekly", Duration::days(7)),
        ("codex:5h", Duration::hours(5)),
        ("90m", Duration::minutes(90)),
    ] {
        // `expiring` has 70% left but its window resets in a sliver of the
        // window; `fresh` has more left but a full window.
        let expiring = windowed("expiring", 0.30, label, window / 100);
        let fresh = windowed("fresh", 0.05, label, window);
        let ranked = rank_accounts(&[fresh, expiring], now());
        assert_eq!(order(&ranked), ["expiring", "fresh"], "{label}");
        assert!(ranked[0].burn_down_boost > 0.0, "{label}");
        assert_eq!(ranked[1].burn_down_boost, 0.0, "{label}");
    }
}

#[test]
fn throttled_and_exhausted_accounts_are_reported_not_hidden() {
    let throttled = AccountCandidateUsage {
        throttled_until: Some(now() + Duration::minutes(3)),
        ..candidate("throttled", 0.1)
    };
    let exhausted = candidate("exhausted", 1.0);
    let overage = AccountCandidateUsage {
        has_overage: true,
        ..candidate("overage", 1.0)
    };
    let expired_throttle = AccountCandidateUsage {
        throttled_until: Some(now() - Duration::seconds(1)),
        ..candidate("recovered", 0.4)
    };
    let ranked = rank_accounts(&[throttled, exhausted, overage, expired_throttle], now());
    let status = |id: &str| {
        ranked
            .iter()
            .find(|account| account.account_id == id)
            .map(|account| account.eligibility)
            .unwrap()
    };
    assert_eq!(status("throttled"), AccountEligibility::Throttled);
    assert_eq!(status("exhausted"), AccountEligibility::Exhausted);
    assert_eq!(status("overage"), AccountEligibility::Eligible);
    assert_eq!(status("recovered"), AccountEligibility::Eligible);
    // Eligible accounts come first, blocked ones last.
    assert!(ranked[..2].iter().all(|account| account.is_eligible()));
    assert!(ranked[2..].iter().all(|account| !account.is_eligible()));
    assert_eq!(ranked.len(), 4);
}

#[test]
fn no_eligible_account_yields_no_selection() {
    let ranked = rank_accounts(&[candidate("full", 1.0)], now());
    assert_eq!(best_eligible(&ranked), None);
    assert_eq!(best_eligible(&[]), None);
}

#[test]
fn more_remaining_quota_wins_without_reset_information() {
    let ranked = rank_accounts(
        &[
            candidate("b", 0.6),
            candidate("a", 0.2),
            candidate("c", 0.4),
        ],
        now(),
    );
    assert_eq!(order(&ranked), ["a", "c", "b"]);
}

#[test]
fn expiring_surplus_quota_is_burned_down_first() {
    // `expiring` has 70% left but its 7d window resets in one hour, so that
    // quota is about to be lost. `fresh` has more left but a full window.
    let expiring = windowed("expiring", 0.30, "7d", Duration::hours(1));
    let fresh = windowed("fresh", 0.05, "7d", Duration::days(7));
    let ranked = rank_accounts(&[fresh, expiring], now());
    assert_eq!(order(&ranked), ["expiring", "fresh"]);
    assert!(ranked[0].burn_down_boost > 0.0);
    assert_eq!(ranked[1].burn_down_boost, 0.0);
}

#[test]
fn burn_down_needs_surplus_over_the_remaining_window() {
    // Both reset imminently, but `used` has little quota left, so there is no
    // surplus to burn and plain remaining-quota ordering applies.
    let used = windowed("used", 0.85, "5h", Duration::minutes(5));
    let roomy = windowed("roomy", 0.10, "5h", Duration::minutes(5));
    let ranked = rank_accounts(&[used, roomy], now());
    assert_eq!(order(&ranked), ["roomy", "used"]);
}

#[test]
fn burn_down_grows_with_reset_imminence() {
    let soon = windowed("soon", 0.50, "5h", Duration::minutes(10));
    let later = windowed("later", 0.50, "5h", Duration::hours(2));
    let ranked = rank_accounts(&[later, soon], now());
    assert_eq!(order(&ranked), ["soon", "later"]);
    assert!(ranked[0].burn_down_boost > ranked[1].burn_down_boost);
}

#[test]
fn manual_reset_and_learned_burn_change_urgency_without_changing_safety_tiers() {
    let soon = now() + Duration::hours(1);
    let slow = AccountCandidateUsage {
        manual_resets_at: Some(soon),
        learned_burn_rate_per_hour: Some(0.0),
        burn_rate_samples: 9,
        ..windowed("slow", 0.4, "5h", Duration::hours(5))
    };
    let fast = AccountCandidateUsage {
        account_id: "fast".to_owned(),
        learned_burn_rate_per_hour: Some(1.0),
        ..slow.clone()
    };
    let baseline = AccountCandidateUsage {
        account_id: "no-samples".to_owned(),
        burn_rate_samples: 0,
        ..slow.clone()
    };
    let fresh = windowed("fresh", 0.05, "5h", Duration::hours(5));
    let near = AccountCandidateUsage {
        utilization: Some(0.90),
        account_id: "near".to_owned(),
        ..slow.clone()
    };
    let exhausted = AccountCandidateUsage {
        utilization: Some(1.0),
        account_id: "exhausted".to_owned(),
        ..slow.clone()
    };
    let throttled = AccountCandidateUsage {
        throttled_until: Some(now() + Duration::hours(2)),
        account_id: "throttled".to_owned(),
        ..slow.clone()
    };
    let ranked = rank_accounts(
        &[
            fast,
            slow.clone(),
            baseline,
            fresh,
            near,
            exhausted,
            throttled,
        ],
        now(),
    );
    assert_eq!(
        order(&ranked),
        [
            "slow",
            "no-samples",
            "fresh",
            "fast",
            "near",
            "exhausted",
            "throttled"
        ]
    );
    assert_eq!(ranked[0].resets_at, Some(soon));
    assert_eq!(ranked[0].manual_resets_at, Some(soon));
    assert!(ranked[0].burn_down_boost > ranked[1].burn_down_boost);
    assert_eq!(ranked[3].burn_down_boost, 0.0);
    assert!(ranked[4].near_exhaustion);
    assert_eq!(ranked[5].eligibility, AccountEligibility::Exhausted);
    assert_eq!(ranked[6].eligibility, AccountEligibility::Throttled);

    let past_manual = AccountCandidateUsage {
        manual_resets_at: Some(now()),
        ..slow.clone()
    };
    let past_provider = AccountCandidateUsage {
        resets_at: Some(now() - Duration::seconds(1)),
        ..slow
    };
    let ranked = rank_accounts(&[past_manual, past_provider], now());
    assert_eq!(ranked[0].resets_at, Some(soon));
    assert_eq!(ranked[1].resets_at, Some(now() + Duration::hours(5)));
}

#[test]
fn near_exhausted_accounts_are_a_last_resort_and_unknown_is_never_invented() {
    let ranked = rank_accounts(
        &[
            candidate("near", 0.95),
            AccountCandidateUsage::unknown("unknown"),
            candidate("healthy", 0.80),
        ],
        now(),
    );
    assert_eq!(order(&ranked), ["healthy", "unknown", "near"]);
    let unknown = ranked.iter().find(|a| a.account_id == "unknown").unwrap();
    assert_eq!(unknown.utilization, None);
    assert!(
        ranked
            .iter()
            .find(|a| a.account_id == "near")
            .unwrap()
            .near_exhaustion
    );
    assert!(!unknown.near_exhaustion);

    // When everything is nearly exhausted the least used one still serves.
    let all_near = rank_accounts(&[candidate("x", 0.97), candidate("y", 0.92)], now());
    assert_eq!(order(&all_near), ["y", "x"]);
    assert!(best_eligible(&all_near).is_some());
}

#[test]
fn ties_break_by_reset_then_utilization_then_selected_then_id() {
    // Equal score and no burn-down: sooner reset wins.
    let sooner = windowed("z-sooner", 0.5, "7d", Duration::days(2));
    let later = windowed("a-later", 0.5, "7d", Duration::days(3));
    assert_eq!(
        order(&rank_accounts(&[later, sooner], now())),
        ["z-sooner", "a-later"]
    );

    // Fully tied: the currently selected account wins, then the account id.
    let selected = AccountCandidateUsage {
        is_selected: true,
        ..candidate("m-selected", 0.5)
    };
    let ranked = rank_accounts(&[candidate("a-other", 0.5), selected], now());
    assert_eq!(order(&ranked), ["m-selected", "a-other"]);
    let ranked = rank_accounts(&[candidate("b", 0.5), candidate("a", 0.5)], now());
    assert_eq!(order(&ranked), ["a", "b"]);
}

#[test]
fn ranking_is_deterministic_for_any_input_order() {
    let inputs = [
        windowed("a", 0.2, "5h", Duration::hours(4)),
        windowed("b", 0.6, "5h", Duration::minutes(20)),
        candidate("c", 0.3),
        AccountCandidateUsage::unknown("d"),
        candidate("e", 0.99),
        candidate("f", 1.0),
    ];
    let forward = rank_accounts(&inputs, now());
    let mut reversed_inputs = inputs.to_vec();
    reversed_inputs.reverse();
    let reversed = rank_accounts(&reversed_inputs, now());
    assert_eq!(forward, reversed);
}

#[test]
fn non_finite_utilization_is_treated_as_unknown() {
    let ranked = rank_accounts(&[candidate("nan", f32::NAN), candidate("ok", 0.5)], now());
    assert_eq!(order(&ranked), ["ok", "nan"]);
    assert_eq!(ranked[1].utilization, None);
}

#[test]
fn clear_pin_if_matches_only_clears_the_exact_pin() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = SelectionPolicyStore::load(dir.path()).unwrap();
    store.set_pinned("claude-code", "work").unwrap();
    store.set_pinned("codex-cli", "play").unwrap();

    assert!(!store.clear_pin_if_matches("claude-code", "other").unwrap());
    assert!(!store.clear_pin_if_matches("gemini-cli", "work").unwrap());
    assert_eq!(
        store.policy_for("claude-code").mode,
        AccountSelectionMode::Pinned
    );

    assert!(store.clear_pin_if_matches("claude-code", "work").unwrap());
    let reloaded = SelectionPolicyStore::load(dir.path()).unwrap();
    assert_eq!(
        reloaded.policy_for("claude-code").mode,
        AccountSelectionMode::Auto
    );
    assert_eq!(
        reloaded
            .policy_for("codex-cli")
            .pinned_account_id
            .as_deref(),
        Some("play")
    );
}

#[test]
fn concurrent_policy_writers_do_not_lose_updates() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_path_buf();
    let handles: Vec<_> = (0..8)
        .map(|index| {
            let path = path.clone();
            std::thread::spawn(move || {
                let mut store = SelectionPolicyStore::load(&path).unwrap();
                store
                    .set_pinned(&format!("provider-{index}"), "account")
                    .unwrap();
            })
        })
        .collect();
    for handle in handles {
        handle.join().unwrap();
    }
    let store = SelectionPolicyStore::load(&path).unwrap();
    for index in 0..8 {
        assert_eq!(
            store
                .policy_for(&format!("provider-{index}"))
                .pinned_account_id
                .as_deref(),
            Some("account"),
            "provider-{index} update was lost"
        );
    }
}
