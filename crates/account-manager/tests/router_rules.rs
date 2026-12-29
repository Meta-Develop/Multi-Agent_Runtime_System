//! Public M6 router and relay contract tests. Network tests use loopback fakes;
//! no vendor endpoint or process is used.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex as StdMutex};

use axum::body::{to_bytes, Body};
use axum::extract::{Request, State};
use axum::http::{Response, StatusCode};
use axum::routing::any;
use axum::Router as AxumRouter;

use coding_agent_manager_lib::model::{
    ProviderQuotaList, QuotaListError, QuotaListErrorKind, QuotaListOutcome, QuotaSnapshot,
    QuotaSource, RouteRule,
};
use coding_agent_manager_lib::quota_cache::ObservedQuotaCache;
use coding_agent_manager_lib::relay::{
    CoreTranslator, RelayConfig, RelayQuotaSource, RelayServer, RelayTarget, RelayUpstreamAuth,
    RoutedRelayTarget, WireFormat,
};
use coding_agent_manager_lib::reset_override::{
    ManualResetOverride, ResetOverrideSource, ResetOverrideStore,
};
use coding_agent_manager_lib::router::{
    validate_rules, RouteAccount, RouteError, RouteRuleField, RouterState,
};
use coding_agent_manager_lib::storage::Secret;
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

fn timestamp(value: &str) -> OffsetDateTime {
    OffsetDateTime::parse(value, &Rfc3339).expect("test timestamp")
}

fn now() -> OffsetDateTime {
    timestamp("2030-01-01T00:00:00Z")
}

fn rule(pattern: &str, provider: &str, target: &str) -> RouteRule {
    RouteRule {
        match_model: pattern.to_owned(),
        provider_id: provider.to_owned(),
        target_model: target.to_owned(),
        max_utilization: None,
        reasoning_budget: None,
    }
}

fn gated_rule(pattern: &str, provider: &str, target: &str, ceiling: f32) -> RouteRule {
    RouteRule {
        max_utilization: Some(ceiling),
        ..rule(pattern, provider, target)
    }
}

fn account(provider: &str, account: &str) -> RouteAccount {
    RouteAccount {
        provider_id: provider.to_owned(),
        account_id: account.to_owned(),
    }
}

fn snapshot(
    account: &str,
    model: Option<&str>,
    utilization: f32,
    resets_at: Option<&str>,
) -> QuotaSnapshot {
    QuotaSnapshot {
        account_id: account.to_owned(),
        model: model.map(str::to_owned),
        utilization,
        window_label: Some("FAKE-window".to_owned()),
        resets_at: resets_at.map(str::to_owned),
        captured_at: "2029-12-31T23:59:00Z".to_owned(),
        source: QuotaSource::Header,
        account_incarnation: None,
    }
}

fn available(provider: &str, snapshots: Vec<QuotaSnapshot>) -> ProviderQuotaList {
    ProviderQuotaList {
        provider_id: provider.to_owned(),
        plan_label: None,
        plan_account_id: None,
        plan_account_incarnation: None,
        snapshots,
        outcome: QuotaListOutcome::Available,
    }
}

fn no_signal(provider: &str) -> ProviderQuotaList {
    ProviderQuotaList {
        provider_id: provider.to_owned(),
        plan_label: None,
        plan_account_id: None,
        plan_account_incarnation: None,
        snapshots: Vec::new(),
        outcome: QuotaListOutcome::NoSignal,
    }
}

fn failed(provider: &str) -> ProviderQuotaList {
    ProviderQuotaList {
        provider_id: provider.to_owned(),
        plan_label: None,
        plan_account_id: None,
        plan_account_incarnation: None,
        snapshots: Vec::new(),
        outcome: QuotaListOutcome::Failed {
            error: QuotaListError {
                kind: QuotaListErrorKind::Other,
                path: None,
                message: "FAKE-quota-collection-failed".to_owned(),
            },
        },
    }
}

#[test]
fn router_uses_manual_reset_and_learned_velocity_and_drops_pre_reset_inputs() {
    let dir = tempfile::tempdir().expect("directory");
    let mut overrides = ResetOverrideStore::load(dir.path()).expect("store");
    let start = OffsetDateTime::now_utc();
    let boundary = start + Duration::minutes(15);
    overrides
        .set_override(
            ManualResetOverride {
                provider_id: "provider".to_owned(),
                account_id: Some("work".to_owned()),
                resets_at: boundary.format(&Rfc3339).expect("reset"),
                created_at: start.format(&Rfc3339).expect("created"),
                source: ResetOverrideSource::Manual,
                note: None,
            },
            start,
        )
        .expect("override");
    let rules = [rule("*", "provider", "upstream")];
    let accounts = [account("provider", "fresh"), account("provider", "work")];
    let reset = (start + Duration::hours(5))
        .format(&Rfc3339)
        .expect("provider reset");
    let work = QuotaSnapshot {
        captured_at: start.format(&Rfc3339).expect("capture"),
        ..snapshot("work", None, 0.45, Some(&reset))
    };
    let fresh = QuotaSnapshot {
        account_id: "fresh".to_owned(),
        utilization: 0.05,
        ..work.clone()
    };
    let quotas = [available("provider", vec![fresh, work.clone()])];
    let mut router = RouterState::default();
    assert_eq!(
        router
            .select_next(&rules, &accounts, &quotas, "inbound", 0, start)
            .expect("default selection")
            .account_id,
        "fresh"
    );
    assert_eq!(
        router
            .select_next_excluding_with_overrides(
                &rules,
                &accounts,
                &quotas,
                "inbound",
                0,
                start,
                &HashSet::new(),
                Some(&overrides),
                None,
            )
            .expect("burn down")
            .account_id,
        "work"
    );

    let cache = ObservedQuotaCache::new();
    for minutes in (1..=9).rev() {
        cache.record_all(
            "provider",
            [QuotaSnapshot {
                utilization: 0.45 - (minutes - 1) as f32 * 0.05,
                captured_at: (start - Duration::minutes(minutes))
                    .format(&Rfc3339)
                    .expect("capture"),
                ..work.clone()
            }],
        );
    }
    assert_eq!(
        router
            .select_next_excluding_with_overrides(
                &rules,
                &accounts,
                &quotas,
                "inbound",
                0,
                start,
                &HashSet::new(),
                Some(&overrides),
                Some(&cache),
            )
            .expect("fast work account has no expiring surplus")
            .account_id,
        "fresh"
    );

    let old = router
        .select_next_excluding_with_overrides(
            &rules,
            &accounts,
            &quotas,
            "inbound",
            0,
            start,
            &HashSet::new(),
            Some(&overrides),
            None,
        )
        .expect("work selected");
    router.record_rate_limit(&old, boundary + Duration::hours(3));
    let work_only = [accounts[1].clone()];
    assert!(router
        .select_next(&rules, &work_only, &quotas, "inbound", 0, boundary)
        .is_err());
    let stale_full = [available(
        "provider",
        vec![QuotaSnapshot {
            utilization: 1.0,
            ..work
        }],
    )];
    assert_eq!(
        router
            .select_next_excluding_with_overrides(
                &rules,
                &work_only,
                &stale_full,
                "inbound",
                0,
                boundary,
                &HashSet::new(),
                Some(&overrides),
                None,
            )
            .expect("stale quota and throttle dropped")
            .account_id,
        "work"
    );
}

#[test]
fn route_rule_wire_contract_is_camel_case_and_closed() {
    let value = serde_json::to_value(gated_rule("model-*", "provider-a", "upstream-a", 0.5))
        .expect("serialize rule");
    assert_eq!(
        value,
        serde_json::json!({
            "matchModel": "model-*",
            "providerId": "provider-a",
            "targetModel": "upstream-a",
            "maxUtilization": 0.5
        })
    );

    let unknown = serde_json::json!({
        "matchModel": "model-*",
        "providerId": "provider-a",
        "targetModel": "upstream-a",
        "maxUtilization": null,
        "accountId": "FAKE-account-must-not-enter-rule"
    });
    assert!(serde_json::from_value::<RouteRule>(unknown).is_err());
}

#[test]
fn ordered_exact_and_prefix_matching_are_case_sensitive() {
    let rules = vec![
        rule("model-*", "provider-a", "upstream-a"),
        rule("model-pro", "provider-b", "upstream-b"),
    ];
    let accounts = vec![
        account("provider-a", "account-a"),
        account("provider-b", "account-b"),
    ];
    let mut router = RouterState::default();

    let selection = router
        .select_next(&rules, &accounts, &[], "model-pro", 0, now())
        .expect("ordered prefix match");
    assert_eq!(selection.rule_index, 0);
    assert_eq!(selection.provider_id, "provider-a");
    assert_eq!(selection.account_id, "account-a");
    assert_eq!(selection.target_model, "upstream-a");

    assert_eq!(
        router.select_next(&rules, &accounts, &[], "MODEL-pro", 0, now()),
        Err(RouteError::UnmatchedModel)
    );

    let exact = vec![rule("model-pro", "provider-b", "upstream-b")];
    assert_eq!(
        router.select_next(&exact, &accounts, &[], "model-pro-plus", 0, now()),
        Err(RouteError::UnmatchedModel)
    );
}

#[test]
fn validation_rejects_bad_fields_without_echoing_them() {
    let invalid_patterns = ["", "model-*suffix", "model-**"];
    for pattern in invalid_patterns {
        let rules = [rule(pattern, "provider-a", "upstream-a")];
        assert_eq!(
            validate_rules(&rules),
            Err(RouteError::InvalidRule {
                rule_index: 0,
                field: RouteRuleField::MatchModel,
            })
        );
    }

    let bad_provider = [rule("model", "   ", "upstream")];
    assert!(matches!(
        validate_rules(&bad_provider),
        Err(RouteError::InvalidRule {
            field: RouteRuleField::ProviderId,
            ..
        })
    ));
    let bad_target = [rule("model", "provider", "   ")];
    assert!(matches!(
        validate_rules(&bad_target),
        Err(RouteError::InvalidRule {
            field: RouteRuleField::TargetModel,
            ..
        })
    ));
    for ceiling in [-0.01, 1.01, f32::INFINITY, f32::NAN] {
        let rules = [gated_rule("model", "provider", "upstream", ceiling)];
        assert!(matches!(
            validate_rules(&rules),
            Err(RouteError::InvalidRule {
                field: RouteRuleField::MaxUtilization,
                ..
            })
        ));
    }

    let submitted = "FAKE-secret-shaped-submitted-value";
    let error = validate_rules(&[rule(submitted, "provider", "")]).expect_err("invalid target");
    assert!(!error.to_string().contains(submitted));
}

#[test]
fn quota_uses_the_conservative_maximum_and_allows_equality() {
    let rules = vec![
        gated_rule("model", "provider-a", "upstream-a", 0.6),
        rule("model", "provider-b", "upstream-b"),
    ];
    let accounts = vec![
        account("provider-a", "account-a"),
        account("provider-b", "account-b"),
    ];
    let at_ceiling = vec![available(
        "provider-a",
        vec![
            snapshot("account-a", Some("upstream-a"), 0.4, None),
            snapshot("account-a", None, 0.6, None),
        ],
    )];
    let mut router = RouterState::default();
    assert_eq!(
        router
            .select_next(&rules, &accounts, &at_ceiling, "model", 0, now())
            .expect("equal utilization remains eligible")
            .provider_id,
        "provider-a"
    );

    let above = vec![available(
        "provider-a",
        vec![
            snapshot("account-a", Some("upstream-a"), 0.7, None),
            snapshot("account-a", None, 0.6, None),
        ],
    )];
    assert_eq!(
        router
            .select_next(&rules, &accounts, &above, "model", 0, now())
            .expect("above-ceiling route falls through")
            .provider_id,
        "provider-b"
    );
}

#[test]
fn a_live_limit_change_applies_to_the_next_selection_without_rebuilding_the_router() {
    use coding_agent_manager_lib::account_limits::AccountLimits;

    let rules = vec![
        rule("model", "provider-a", "upstream-a"),
        rule("model", "provider-b", "upstream-b"),
    ];
    let accounts = vec![
        account("provider-a", "account-a"),
        account("provider-b", "account-b"),
    ];
    let quotas = vec![available(
        "provider-a",
        vec![snapshot("account-a", None, 0.5, None)],
    )];
    let router = &mut RouterState::default();
    let handle = router.limits_handle();

    assert_eq!(
        router
            .select_next(&rules, &accounts, &quotas, "model", 0, now())
            .expect("unrestricted")
            .provider_id,
        "provider-a"
    );

    // Lowering the ceiling through the shared handle (what a running relay's
    // refresher does) closes the account on the very next selection.
    handle.replace([(
        "provider-a".to_owned(),
        "account-a".to_owned(),
        AccountLimits {
            soft_threshold: None,
            hard_threshold: Some(0.4),
            reserve_floor: None,
        },
    )]);
    assert_eq!(
        router
            .select_next(&rules, &accounts, &quotas, "model", 0, now())
            .expect("falls through the capped account")
            .provider_id,
        "provider-b"
    );

    // A ceiling with no verified utilization is unverifiable, not headroom.
    let no_signal_quotas = vec![no_signal("provider-a")];
    assert_eq!(
        router
            .select_next(&rules, &accounts, &no_signal_quotas, "model", 0, now())
            .expect("unverifiable ceiling falls through")
            .provider_id,
        "provider-b"
    );

    // Clearing the limit lifts the cap again.
    handle.replace(std::iter::empty());
    assert_eq!(
        router
            .select_next(&rules, &accounts, &quotas, "model", 0, now())
            .expect("cap lifted")
            .provider_id,
        "provider-a"
    );
}

#[test]
fn every_missing_or_unusable_quota_case_makes_a_gated_rule_ungateable() {
    let rules = vec![
        gated_rule("model", "provider-a", "upstream-a", 0.8),
        rule("model", "provider-b", "upstream-b"),
    ];
    let accounts = vec![
        account("provider-a", "account-a"),
        account("provider-b", "account-b"),
    ];
    let mut invalid = snapshot("account-a", Some("upstream-a"), 0.2, None);
    invalid.captured_at = "not-a-timestamp".to_owned();
    let cases = vec![
        Vec::new(),
        vec![no_signal("provider-a")],
        vec![failed("provider-a")],
        vec![available(
            "provider-a",
            vec![snapshot("wrong-account", Some("upstream-a"), 0.2, None)],
        )],
        vec![available(
            "provider-a",
            vec![snapshot("account-a", Some("wrong-model"), 0.2, None)],
        )],
        vec![available("provider-a", Vec::new())],
        vec![available("provider-a", vec![invalid])],
    ];

    for quotas in cases {
        let selection = RouterState::default()
            .select_next(&rules, &accounts, &quotas, "model", 0, now())
            .expect("ungateable preferred rule must skip");
        assert_eq!(selection.provider_id, "provider-b");
    }
}

#[test]
fn ungated_rule_is_eligible_without_a_quota_signal() {
    let rules = [rule("model", "provider-a", "upstream-a")];
    let accounts = [account("provider-a", "account-a")];
    let selection = RouterState::default()
        .select_next(
            &rules,
            &accounts,
            &[no_signal("provider-a")],
            "model",
            0,
            now(),
        )
        .expect("ungated rule");
    assert_eq!(selection.account_id, "account-a");
    assert_eq!(selection.quota_resets_at, None);
}

#[test]
fn expired_quota_snapshot_is_excluded_from_routing_ceiling() {
    let rules = vec![
        gated_rule("model", "provider-a", "upstream-a", 0.8),
        rule("model", "provider-b", "upstream-b"),
    ];
    let accounts = vec![
        account("provider-a", "account-a"),
        account("provider-b", "account-b"),
    ];
    let expired = snapshot(
        "account-a",
        Some("upstream-a"),
        0.95,
        Some("2029-12-31T23:59:00Z"),
    );
    let fresh = snapshot(
        "account-a",
        Some("upstream-a"),
        0.30,
        Some("2030-01-01T01:00:00Z"),
    );
    let quotas = vec![available("provider-a", vec![expired, fresh])];
    let selection = RouterState::default()
        .select_next(&rules, &accounts, &quotas, "model", 0, now())
        .expect("fresh snapshot under ceiling must win over expired high utilization");
    assert_eq!(selection.provider_id, "provider-a");
}

#[test]
fn selection_returns_the_latest_applicable_future_reset() {
    let rules = [rule("model", "provider-a", "upstream-a")];
    let accounts = [account("provider-a", "account-a")];
    let quotas = [available(
        "provider-a",
        vec![
            snapshot(
                "account-a",
                Some("upstream-a"),
                0.2,
                Some("2030-01-01T00:10:00Z"),
            ),
            snapshot("account-a", None, 0.3, Some("2030-01-01T01:00:00Z")),
            snapshot(
                "account-a",
                Some("wrong-model"),
                0.9,
                Some("2030-01-02T00:00:00Z"),
            ),
            snapshot(
                "account-a",
                Some("upstream-a"),
                0.1,
                Some("2029-12-31T23:00:00Z"),
            ),
        ],
    )];
    let selection = RouterState::default()
        .select_next(&rules, &accounts, &quotas, "model", 0, now())
        .expect("selection");
    assert_eq!(
        selection.quota_resets_at,
        Some(timestamp("2030-01-01T01:00:00Z"))
    );
}

#[test]
fn unmatched_and_matching_but_ineligible_are_distinct() {
    let rules = [gated_rule("model-a", "provider-a", "upstream-a", 0.8)];
    let accounts = [account("provider-a", "account-a")];
    let mut router = RouterState::default();

    assert_eq!(
        router.select_next(&[], &accounts, &[], "model-a", 0, now()),
        Err(RouteError::UnmatchedModel)
    );
    assert_eq!(
        router.select_next(&rules, &accounts, &[], "model-b", 0, now()),
        Err(RouteError::UnmatchedModel)
    );
    assert_eq!(
        router.select_next(&rules, &accounts, &[], "model-a", 0, now()),
        Err(RouteError::NoEligibleRoute)
    );
}

#[test]
fn missing_or_duplicate_accounts_are_errors_not_fallback() {
    let rules = vec![
        rule("model", "provider-a", "upstream-a"),
        rule("model", "provider-b", "upstream-b"),
    ];
    let fallback_only = [account("provider-b", "account-b")];
    assert_eq!(
        RouterState::default().select_next(&rules, &fallback_only, &[], "model", 0, now()),
        Err(RouteError::MissingRouteAccount { rule_index: 0 })
    );

    // Only an exactly duplicated `(provider, account)` pair is ambiguous.
    let duplicate = [
        account("provider-a", "account-a"),
        account("provider-a", "account-a"),
        account("provider-b", "account-b"),
    ];
    assert_eq!(
        RouterState::default().select_next(&rules, &duplicate, &[], "model", 0, now()),
        Err(RouteError::DuplicateRouteAccounts { rule_index: 0 })
    );

    let blank = [
        account("provider-a", "  "),
        account("provider-b", "account-b"),
    ];
    assert_eq!(
        RouterState::default().select_next(&rules, &blank, &[], "model", 0, now()),
        Err(RouteError::InvalidRouteAccount { rule_index: 0 })
    );
}

fn windowed_snapshot(
    account: &str,
    utilization: f32,
    window_label: &str,
    resets_at: &str,
) -> QuotaSnapshot {
    QuotaSnapshot {
        window_label: Some(window_label.to_owned()),
        ..snapshot(account, None, utilization, Some(resets_at))
    }
}

#[test]
fn several_accounts_of_one_provider_are_ranked_by_remaining_quota() {
    let rules = vec![rule("model", "provider-a", "upstream-a")];
    let accounts = [
        account("provider-a", "account-heavy"),
        account("provider-a", "account-light"),
    ];
    let quotas = vec![available(
        "provider-a",
        vec![
            snapshot("account-heavy", None, 0.70, None),
            snapshot("account-light", None, 0.10, None),
        ],
    )];
    let selected = RouterState::default()
        .select_next(&rules, &accounts, &quotas, "model", 0, now())
        .expect("multi-account selection");
    assert_eq!(selected.account_id, "account-light");
    assert_eq!(selected.rule_index, 0);
}

#[test]
fn imminent_reset_burns_down_surplus_quota_before_a_fresh_window() {
    let rules = vec![rule("model", "provider-a", "upstream-a")];
    let accounts = [
        account("provider-a", "account-fresh"),
        account("provider-a", "account-expiring"),
    ];
    // `account-expiring` has half its 5h window unused but resets in 10 minutes;
    // `account-fresh` has more headroom but a full window left.
    let quotas = vec![available(
        "provider-a",
        vec![
            windowed_snapshot("account-fresh", 0.20, "5h", "2030-01-01T04:30:00Z"),
            windowed_snapshot("account-expiring", 0.50, "5h", "2030-01-01T00:10:00Z"),
        ],
    )];
    let selected = RouterState::default()
        .select_next(&rules, &accounts, &quotas, "model", 0, now())
        .expect("burn-down selection");
    assert_eq!(selected.account_id, "account-expiring");
}

#[test]
fn nearly_exhausted_and_unknown_accounts_rank_behind_healthy_ones() {
    let rules = vec![rule("model", "provider-a", "upstream-a")];
    let accounts = [
        account("provider-a", "account-a-unknown"),
        account("provider-a", "account-b-near"),
        account("provider-a", "account-c-healthy"),
    ];
    let quotas = vec![available(
        "provider-a",
        vec![
            snapshot("account-b-near", None, 0.95, None),
            snapshot("account-c-healthy", None, 0.60, None),
        ],
    )];
    let mut router = RouterState::default();
    let mut tried = HashSet::new();
    let mut order = Vec::new();
    while let Ok(selection) =
        router.select_next_excluding(&rules, &accounts, &quotas, "model", 0, now(), &tried)
    {
        tried.insert((selection.provider_id.clone(), selection.account_id.clone()));
        order.push(selection.account_id);
    }
    assert_eq!(
        order,
        ["account-c-healthy", "account-a-unknown", "account-b-near"]
    );
}

#[test]
fn exhausted_account_is_skipped_but_siblings_remain_selectable() {
    let rules = vec![rule("model", "provider-a", "upstream-a")];
    let accounts = [
        account("provider-a", "account-full"),
        account("provider-a", "account-open"),
    ];
    let quotas = vec![available(
        "provider-a",
        vec![
            snapshot("account-full", None, 1.0, None),
            snapshot("account-open", None, 0.95, None),
        ],
    )];
    let selected = RouterState::default()
        .select_next(&rules, &accounts, &quotas, "model", 0, now())
        .expect("sibling selected");
    assert_eq!(selected.account_id, "account-open");

    let only_full = [account("provider-a", "account-full")];
    assert!(RouterState::default()
        .select_next(&rules, &only_full, &quotas, "model", 0, now())
        .is_err());
}

#[test]
fn rate_limit_selects_a_sibling_account_before_the_next_rule() {
    let rules = vec![
        rule("model", "provider-a", "upstream-a"),
        rule("model", "provider-b", "upstream-b"),
    ];
    let accounts = [
        account("provider-a", "account-a-1"),
        account("provider-a", "account-a-2"),
        account("provider-b", "account-b"),
    ];
    let mut router = RouterState::default();
    let mut tried = HashSet::new();

    let first = router
        .select_next_excluding(&rules, &accounts, &[], "model", 0, now(), &tried)
        .expect("first account");
    assert_eq!(
        (first.rule_index, first.account_id.as_str()),
        (0, "account-a-1")
    );
    router.record_rate_limit(&first, now() + Duration::minutes(5));
    tried.insert((first.provider_id.clone(), first.account_id.clone()));

    let sibling = router
        .select_next_excluding(&rules, &accounts, &[], "model", 0, now(), &tried)
        .expect("sibling account");
    assert_eq!(
        (sibling.rule_index, sibling.account_id.as_str()),
        (0, "account-a-2")
    );
    router.record_rate_limit(&sibling, now() + Duration::minutes(5));
    tried.insert((sibling.provider_id.clone(), sibling.account_id.clone()));

    let next_rule = router
        .select_next_excluding(&rules, &accounts, &[], "model", 0, now(), &tried)
        .expect("next rule once every sibling is exhausted");
    assert_eq!(
        (next_rule.rule_index, next_rule.account_id.as_str()),
        (1, "account-b")
    );

    // The recorded throttles keep both siblings out even without `tried`.
    let fresh = router
        .select_next(&rules, &accounts, &[], "model", 0, now())
        .expect("throttled siblings skipped");
    assert_eq!(fresh.rule_index, 1);
}

#[test]
fn externally_observed_throttle_removes_an_account_from_selection() {
    let rules = vec![rule("model", "provider-a", "upstream-a")];
    let accounts = [
        account("provider-a", "account-a-1"),
        account("provider-a", "account-a-2"),
    ];
    let mut router = RouterState::default();
    router.record_account_throttle("provider-a", "account-a-1", now() + Duration::minutes(1));
    // A later, shorter observation never shortens the deadline.
    router.record_account_throttle("provider-a", "account-a-1", now() + Duration::seconds(5));
    assert_eq!(
        router.throttle_until("provider-a", "account-a-1"),
        Some(now() + Duration::minutes(1))
    );
    let selected = router
        .select_next(&rules, &accounts, &[], "model", 0, now())
        .expect("unthrottled sibling");
    assert_eq!(selected.account_id, "account-a-2");
}

#[test]
fn throttle_skips_until_expiry_and_same_account_later_rules_stay_skipped() {
    let rules = vec![
        rule("model", "provider-a", "upstream-a-first"),
        rule("model", "provider-a", "upstream-a-second"),
        rule("model", "provider-b", "upstream-b"),
    ];
    let accounts = vec![
        account("provider-a", "account-a"),
        account("provider-b", "account-b"),
    ];
    let mut router = RouterState::default();
    let first = router
        .select_next(&rules, &accounts, &[], "model", 0, now())
        .expect("first account");
    let deadline = now() + Duration::minutes(10);
    router.record_rate_limit(&first, deadline);

    let failover = router
        .select_next(&rules, &accounts, &[], "model", first.rule_index + 1, now())
        .expect("same account skipped, next account selected");
    assert_eq!(failover.rule_index, 2);
    assert_eq!(failover.account_id, "account-b");

    let after_expiry = router
        .select_next(
            &rules,
            &accounts,
            &[],
            "model",
            0,
            deadline + Duration::seconds(1),
        )
        .expect("expired account eligible again");
    assert_eq!(after_expiry.rule_index, 0);
    assert_eq!(after_expiry.account_id, "account-a");
}

#[test]
fn rate_limit_deadline_updates_monotonically() {
    let rules = [rule("model", "provider-a", "upstream-a")];
    let accounts = [account("provider-a", "account-a")];
    let mut router = RouterState::default();
    let selection = router
        .select_next(&rules, &accounts, &[], "model", 0, now())
        .expect("selection");
    let later = now() + Duration::hours(1);
    let earlier = now() + Duration::minutes(5);

    router.record_rate_limit(&selection, later);
    router.record_rate_limit(&selection, earlier);
    assert_eq!(
        router.throttle_until("provider-a", "account-a"),
        Some(later)
    );
}

#[derive(Clone)]
struct StaticQuotaSource {
    quotas: Vec<ProviderQuotaList>,
}

impl RelayQuotaSource for StaticQuotaSource {
    fn snapshot(&self) -> Vec<ProviderQuotaList> {
        self.quotas.clone()
    }
}

#[derive(Clone)]
struct FakeUpstreamState {
    name: &'static str,
    status: StatusCode,
    retry_after: Option<&'static str>,
    requests: Arc<StdMutex<Vec<CapturedRequest>>>,
    order: Arc<StdMutex<Vec<String>>>,
}

#[derive(Debug)]
struct CapturedRequest {
    headers: HashMap<String, String>,
    body: serde_json::Value,
}

struct FakeUpstream {
    url: String,
    requests: Arc<StdMutex<Vec<CapturedRequest>>>,
    shutdown: Option<oneshot::Sender<()>>,
    task: JoinHandle<()>,
}

impl FakeUpstream {
    async fn start(
        name: &'static str,
        status: StatusCode,
        retry_after: Option<&'static str>,
        order: Arc<StdMutex<Vec<String>>>,
    ) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind fake upstream");
        let address = listener.local_addr().expect("fake upstream address");
        let requests = Arc::new(StdMutex::new(Vec::new()));
        let state = FakeUpstreamState {
            name,
            status,
            retry_after,
            requests: Arc::clone(&requests),
            order,
        };
        let app = AxumRouter::new()
            .fallback(any(capture_upstream_request))
            .with_state(state);
        let (shutdown, shutdown_rx) = oneshot::channel();
        let task = tokio::spawn(async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = shutdown_rx.await;
                })
                .await
                .expect("serve fake upstream");
        });
        Self {
            url: format!("http://{address}/"),
            requests,
            shutdown: Some(shutdown),
            task,
        }
    }

    fn count(&self) -> usize {
        self.requests.lock().expect("captured requests").len()
    }

    async fn stop(mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        self.task.await.expect("join fake upstream");
    }
}

async fn capture_upstream_request(
    State(state): State<FakeUpstreamState>,
    request: Request,
) -> Response<Body> {
    let mut headers = HashMap::new();
    for name in [
        "authorization",
        "x-api-key",
        "x-goog-api-key",
        "openai-organization",
        "openai-project",
        "x-goog-user-project",
        "cookie",
    ] {
        if let Some(value) = request.headers().get(name) {
            headers.insert(
                name.to_owned(),
                value.to_str().expect("fake header value").to_owned(),
            );
        }
    }
    let body = to_bytes(request.into_body(), 1024 * 1024)
        .await
        .expect("read fake request");
    let body = serde_json::from_slice(&body).expect("fake request JSON");
    state
        .requests
        .lock()
        .expect("captured requests")
        .push(CapturedRequest { headers, body });
    state
        .order
        .lock()
        .expect("request order")
        .push(state.name.to_owned());

    let mut builder = Response::builder()
        .status(state.status)
        .header("content-type", "application/json");
    if let Some(retry_after) = state.retry_after {
        builder = builder.header("retry-after", retry_after);
    }
    builder
        .body(Body::from(format!(r#"{{"servedBy":"{}"}}"#, state.name)))
        .expect("fake response")
}

fn ephemeral_relay() -> RelayConfig {
    RelayConfig {
        bind_address: "127.0.0.1".to_owned(),
        port: 0,
        auth_token: None,
    }
}

fn routed_target(
    provider_id: &str,
    account_id: &str,
    upstream: &FakeUpstream,
    dialect: WireFormat,
    token: &str,
) -> RoutedRelayTarget {
    let target = RelayTarget::new(&upstream.url, dialect)
        .expect("relay target")
        .with_auth(RelayUpstreamAuth::bearer(Secret::new(
            token.as_bytes().to_vec(),
        )))
        .expect("relay target auth");
    RoutedRelayTarget::new(provider_id, account_id, target).expect("routed target")
}

fn quota_source() -> Arc<dyn RelayQuotaSource> {
    Arc::new(StaticQuotaSource { quotas: Vec::new() })
}

async fn start_routed_server(
    rules: Vec<RouteRule>,
    targets: Vec<RoutedRelayTarget>,
) -> RelayServer {
    RelayServer::start_routed(
        ephemeral_relay(),
        rules,
        targets,
        quota_source(),
        Arc::new(CoreTranslator),
    )
    .await
    .expect("start routed relay")
}

async fn routed_request(port: u16, model: &str) -> reqwest::Response {
    reqwest::Client::new()
        .post(format!("http://127.0.0.1:{port}/v1/chat/completions"))
        .header("authorization", "Bearer FAKE-client-authorization")
        .header("x-api-key", "FAKE-client-x-api-key")
        .header("x-goog-api-key", "FAKE-client-google-api-key")
        .header("openai-organization", "FAKE-client-organization")
        .header("openai-project", "FAKE-client-project")
        .header("x-goog-user-project", "FAKE-client-google-project")
        .header("cookie", "session=FAKE-client-cookie")
        .header("content-type", "application/json")
        .body(
            serde_json::to_vec(&serde_json::json!({
                "model": model,
                "messages": [{ "role": "user", "content": "FAKE-prompt" }]
            }))
            .expect("request JSON"),
        )
        .send()
        .await
        .expect("send routed request")
}

#[tokio::test]
async fn routed_first_success_uses_only_its_selected_account_and_credential() {
    let order = Arc::new(StdMutex::new(Vec::new()));
    let first = FakeUpstream::start("first", StatusCode::OK, None, Arc::clone(&order)).await;
    let later = FakeUpstream::start("later", StatusCode::OK, None, Arc::clone(&order)).await;
    let unrelated =
        FakeUpstream::start("unrelated", StatusCode::OK, None, Arc::clone(&order)).await;
    let server = start_routed_server(
        vec![
            rule("client-model", "provider-a", "target-a"),
            rule("client-model", "provider-b", "target-b"),
        ],
        vec![
            routed_target(
                "provider-a",
                "account-a",
                &first,
                WireFormat::OpenAiChatCompletions,
                "FAKE-selected-a",
            ),
            routed_target(
                "provider-b",
                "account-b",
                &later,
                WireFormat::OpenAiChatCompletions,
                "FAKE-selected-b",
            ),
            routed_target(
                "provider-unrelated",
                "account-unrelated",
                &unrelated,
                WireFormat::OpenAiChatCompletions,
                "FAKE-selected-unrelated",
            ),
        ],
    )
    .await;

    let response = routed_request(server.status().port, "client-model").await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(order.lock().expect("request order").as_slice(), ["first"]);
    assert_eq!(later.count(), 0);
    assert_eq!(unrelated.count(), 0);

    {
        let requests = first.requests.lock().expect("first requests");
        let captured = requests.first().expect("selected request");
        assert_eq!(
            captured.headers.get("authorization").map(String::as_str),
            Some("Bearer FAKE-selected-a")
        );
        for stripped in [
            "x-api-key",
            "x-goog-api-key",
            "openai-organization",
            "openai-project",
            "x-goog-user-project",
            "cookie",
        ] {
            assert!(
                !captured.headers.contains_key(stripped),
                "forwarded {stripped}"
            );
        }
        assert_eq!(captured.body["model"], "target-a");
    }

    server.stop().await.expect("stop relay");
    first.stop().await;
    later.stop().await;
    unrelated.stop().await;
}

#[tokio::test]
async fn routed_429_fails_over_then_immediately_skips_the_throttled_account() {
    let order = Arc::new(StdMutex::new(Vec::new()));
    let limited = FakeUpstream::start(
        "limited",
        StatusCode::TOO_MANY_REQUESTS,
        Some("120"),
        Arc::clone(&order),
    )
    .await;
    let fallback = FakeUpstream::start("fallback", StatusCode::OK, None, Arc::clone(&order)).await;
    let server = start_routed_server(
        vec![
            rule("client-model", "provider-a", "target-a"),
            rule("client-model", "provider-b", "target-b"),
        ],
        vec![
            routed_target(
                "provider-a",
                "account-a",
                &limited,
                WireFormat::OpenAiChatCompletions,
                "FAKE-selected-a",
            ),
            routed_target(
                "provider-b",
                "account-b",
                &fallback,
                WireFormat::OpenAiChatCompletions,
                "FAKE-selected-b",
            ),
        ],
    )
    .await;

    let first = routed_request(server.status().port, "client-model").await;
    assert_eq!(first.status(), StatusCode::OK);
    let second = routed_request(server.status().port, "client-model").await;
    assert_eq!(second.status(), StatusCode::OK);
    assert_eq!(
        order.lock().expect("request order").as_slice(),
        ["limited", "fallback", "fallback"]
    );
    assert_eq!(limited.count(), 1);
    assert_eq!(fallback.count(), 2);

    server.stop().await.expect("stop relay");
    limited.stop().await;
    fallback.stop().await;
}

#[tokio::test]
async fn routed_exhaustion_after_rate_limit_returns_the_sanitized_429() {
    let order = Arc::new(StdMutex::new(Vec::new()));
    let limited = FakeUpstream::start(
        "limited",
        StatusCode::TOO_MANY_REQUESTS,
        Some("75"),
        Arc::clone(&order),
    )
    .await;
    let server = start_routed_server(
        vec![rule("client-model", "provider-a", "target-a")],
        vec![routed_target(
            "provider-a",
            "account-a",
            &limited,
            WireFormat::OpenAiChatCompletions,
            "FAKE-selected-a",
        )],
    )
    .await;

    let response = routed_request(server.status().port, "client-model").await;
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(response.headers().get("retry-after").unwrap(), "75");
    let body = response.text().await.expect("sanitized rate-limit body");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&body).expect("rate-limit JSON"),
        serde_json::json!({ "error": { "message": "relay upstream returned an error" } })
    );
    assert!(!body.contains("FAKE-"));
    assert_eq!(order.lock().expect("request order").as_slice(), ["limited"]);

    server.stop().await.expect("stop relay");
    limited.stop().await;
}

#[tokio::test]
async fn routed_unmatched_request_contacts_no_selected_or_unrelated_target() {
    let order = Arc::new(StdMutex::new(Vec::new()));
    let selected = FakeUpstream::start("selected", StatusCode::OK, None, Arc::clone(&order)).await;
    let unrelated =
        FakeUpstream::start("unrelated", StatusCode::OK, None, Arc::clone(&order)).await;
    let server = start_routed_server(
        vec![rule("known-model", "provider-a", "target-a")],
        vec![
            routed_target(
                "provider-a",
                "account-a",
                &selected,
                WireFormat::OpenAiChatCompletions,
                "FAKE-selected-a",
            ),
            routed_target(
                "provider-unrelated",
                "account-unrelated",
                &unrelated,
                WireFormat::OpenAiChatCompletions,
                "FAKE-selected-unrelated",
            ),
        ],
    )
    .await;

    let response = routed_request(server.status().port, "unknown-model").await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(order.lock().expect("request order").is_empty());
    assert_eq!(selected.count(), 0);
    assert_eq!(unrelated.count(), 0);

    server.stop().await.expect("stop relay");
    selected.stop().await;
    unrelated.stop().await;
}

#[tokio::test]
async fn routed_non_rate_limit_failure_never_contacts_a_later_rule() {
    let order = Arc::new(StdMutex::new(Vec::new()));
    let failed = FakeUpstream::start(
        "failed",
        StatusCode::INTERNAL_SERVER_ERROR,
        None,
        Arc::clone(&order),
    )
    .await;
    let fallback = FakeUpstream::start("fallback", StatusCode::OK, None, Arc::clone(&order)).await;
    let server = start_routed_server(
        vec![
            rule("client-model", "provider-a", "target-a"),
            rule("client-model", "provider-b", "target-b"),
        ],
        vec![
            routed_target(
                "provider-a",
                "account-a",
                &failed,
                WireFormat::OpenAiChatCompletions,
                "FAKE-selected-a",
            ),
            routed_target(
                "provider-b",
                "account-b",
                &fallback,
                WireFormat::OpenAiChatCompletions,
                "FAKE-selected-b",
            ),
        ],
    )
    .await;

    let response = routed_request(server.status().port, "client-model").await;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(order.lock().expect("request order").as_slice(), ["failed"]);
    assert_eq!(fallback.count(), 0);

    server.stop().await.expect("stop relay");
    failed.stop().await;
    fallback.stop().await;
}

#[tokio::test]
async fn routed_translation_failure_never_contacts_a_later_rule() {
    let order = Arc::new(StdMutex::new(Vec::new()));
    let incompatible =
        FakeUpstream::start("incompatible", StatusCode::OK, None, Arc::clone(&order)).await;
    let fallback = FakeUpstream::start("fallback", StatusCode::OK, None, Arc::clone(&order)).await;
    let server = start_routed_server(
        vec![
            rule("client-model", "provider-a", "target-a"),
            rule("client-model", "provider-b", "target-b"),
        ],
        vec![
            routed_target(
                "provider-a",
                "account-a",
                &incompatible,
                WireFormat::AnthropicMessages,
                "FAKE-selected-a",
            ),
            routed_target(
                "provider-b",
                "account-b",
                &fallback,
                WireFormat::OpenAiChatCompletions,
                "FAKE-selected-b",
            ),
        ],
    )
    .await;

    let response = routed_request(server.status().port, "client-model").await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(order.lock().expect("request order").is_empty());
    assert_eq!(incompatible.count(), 0);
    assert_eq!(fallback.count(), 0);

    server.stop().await.expect("stop relay");
    incompatible.stop().await;
    fallback.stop().await;
}

#[tokio::test]
async fn routed_multiple_accounts_of_one_provider_are_accepted() {
    let order = Arc::new(StdMutex::new(Vec::new()));
    let one = FakeUpstream::start("one", StatusCode::OK, None, Arc::clone(&order)).await;
    let two = FakeUpstream::start("two", StatusCode::OK, None, Arc::clone(&order)).await;
    let server = start_routed_server(
        vec![rule("client-model", "provider-a", "target-a")],
        vec![
            routed_target(
                "provider-a",
                "account-a-1",
                &one,
                WireFormat::OpenAiChatCompletions,
                "FAKE-selected-one",
            ),
            routed_target(
                "provider-a",
                "account-a-2",
                &two,
                WireFormat::OpenAiChatCompletions,
                "FAKE-selected-two",
            ),
        ],
    )
    .await;

    let response = routed_request(server.status().port, "client-model").await;
    assert_eq!(response.status(), StatusCode::OK);
    // Both unknown-quota accounts tie, so the account id breaks the tie.
    assert_eq!(order.lock().expect("request order").as_slice(), ["one"]);
    assert_eq!(two.count(), 0);

    server.stop().await.expect("stop relay");
    one.stop().await;
    two.stop().await;
}

#[tokio::test]
async fn routed_429_fails_over_to_a_sibling_account_before_the_next_rule() {
    let order = Arc::new(StdMutex::new(Vec::new()));
    let limited = FakeUpstream::start(
        "limited",
        StatusCode::TOO_MANY_REQUESTS,
        Some("120"),
        Arc::clone(&order),
    )
    .await;
    let sibling = FakeUpstream::start("sibling", StatusCode::OK, None, Arc::clone(&order)).await;
    let later = FakeUpstream::start("later", StatusCode::OK, None, Arc::clone(&order)).await;
    let server = start_routed_server(
        vec![
            rule("client-model", "provider-a", "target-a"),
            rule("client-model", "provider-b", "target-b"),
        ],
        vec![
            routed_target(
                "provider-a",
                "account-a-1",
                &limited,
                WireFormat::OpenAiChatCompletions,
                "FAKE-selected-limited",
            ),
            routed_target(
                "provider-a",
                "account-a-2",
                &sibling,
                WireFormat::OpenAiChatCompletions,
                "FAKE-selected-sibling",
            ),
            routed_target(
                "provider-b",
                "account-b",
                &later,
                WireFormat::OpenAiChatCompletions,
                "FAKE-selected-later",
            ),
        ],
    )
    .await;

    let first = routed_request(server.status().port, "client-model").await;
    assert_eq!(first.status(), StatusCode::OK);
    let second = routed_request(server.status().port, "client-model").await;
    assert_eq!(second.status(), StatusCode::OK);
    assert_eq!(
        order.lock().expect("request order").as_slice(),
        ["limited", "sibling", "sibling"]
    );
    assert_eq!(limited.count(), 1);
    assert_eq!(later.count(), 0);

    {
        let sibling_requests = sibling.requests.lock().expect("sibling requests");
        assert_eq!(
            sibling_requests[0]
                .headers
                .get("authorization")
                .map(String::as_str),
            Some("Bearer FAKE-selected-sibling")
        );
    }

    server.stop().await.expect("stop relay");
    limited.stop().await;
    sibling.stop().await;
    later.stop().await;
}

#[tokio::test]
async fn routed_429_on_every_sibling_advances_to_the_next_rule() {
    let order = Arc::new(StdMutex::new(Vec::new()));
    let limited_one = FakeUpstream::start(
        "limited-one",
        StatusCode::TOO_MANY_REQUESTS,
        Some("120"),
        Arc::clone(&order),
    )
    .await;
    let limited_two = FakeUpstream::start(
        "limited-two",
        StatusCode::TOO_MANY_REQUESTS,
        Some("120"),
        Arc::clone(&order),
    )
    .await;
    let later = FakeUpstream::start("later", StatusCode::OK, None, Arc::clone(&order)).await;
    let server = start_routed_server(
        vec![
            rule("client-model", "provider-a", "target-a"),
            rule("client-model", "provider-b", "target-b"),
        ],
        vec![
            routed_target(
                "provider-a",
                "account-a-1",
                &limited_one,
                WireFormat::OpenAiChatCompletions,
                "FAKE-selected-one",
            ),
            routed_target(
                "provider-a",
                "account-a-2",
                &limited_two,
                WireFormat::OpenAiChatCompletions,
                "FAKE-selected-two",
            ),
            routed_target(
                "provider-b",
                "account-b",
                &later,
                WireFormat::OpenAiChatCompletions,
                "FAKE-selected-later",
            ),
        ],
    )
    .await;

    let response = routed_request(server.status().port, "client-model").await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        order.lock().expect("request order").as_slice(),
        ["limited-one", "limited-two", "later"]
    );

    server.stop().await.expect("stop relay");
    limited_one.stop().await;
    limited_two.stop().await;
    later.stop().await;
}

#[tokio::test]
async fn routed_missing_or_duplicate_target_catalog_is_rejected_before_bind() {
    let order = Arc::new(StdMutex::new(Vec::new()));
    let available =
        FakeUpstream::start("available", StatusCode::OK, None, Arc::clone(&order)).await;
    let rules = vec![
        rule("client-model", "provider-missing", "target-missing"),
        rule("client-model", "provider-b", "target-b"),
    ];
    let missing = RelayServer::start_routed(
        ephemeral_relay(),
        rules,
        vec![routed_target(
            "provider-b",
            "account-b",
            &available,
            WireFormat::OpenAiChatCompletions,
            "FAKE-selected-b",
        )],
        quota_source(),
        Arc::new(CoreTranslator),
    )
    .await;
    assert!(missing.is_err());

    let duplicate_rules = vec![rule("client-model", "provider-b", "target-b")];
    let ambiguous = RelayServer::start_routed(
        ephemeral_relay(),
        duplicate_rules,
        vec![
            routed_target(
                "provider-b",
                "account-b-one",
                &available,
                WireFormat::OpenAiChatCompletions,
                "FAKE-selected-b-one",
            ),
            routed_target(
                "provider-b",
                "account-b-one",
                &available,
                WireFormat::OpenAiChatCompletions,
                "FAKE-selected-b-two",
            ),
        ],
        quota_source(),
        Arc::new(CoreTranslator),
    )
    .await;
    assert!(ambiguous.is_err());
    assert_eq!(available.count(), 0);
    assert!(order.lock().expect("request order").is_empty());

    available.stop().await;
}

#[test]
fn stale_resetless_quota_snapshot_older_than_fifteen_minutes_is_ineligible() {
    let mut router = RouterState::default();
    let rules = vec![gated_rule("claude-*", "claude-code", "claude-sonnet", 0.8)];
    let accounts = vec![account("claude-code", "acct-1")];
    let mut stale = snapshot("acct-1", Some("claude-sonnet"), 0.25, None);
    stale.captured_at = "2030-01-01T00:00:00Z".to_owned();
    let quotas = vec![available("claude-code", vec![stale])];

    let fresh_now = OffsetDateTime::parse(
        "2030-01-01T00:15:00Z",
        &time::format_description::well_known::Rfc3339,
    )
    .expect("fresh ts");
    assert!(
        router
            .select_next(&rules, &accounts, &quotas, "claude-sonnet", 0, fresh_now)
            .is_ok(),
        "reset-less snapshot within 15 minutes remains eligible"
    );

    let stale_now = OffsetDateTime::parse(
        "2030-01-01T00:15:01Z",
        &time::format_description::well_known::Rfc3339,
    )
    .expect("stale ts");
    assert_eq!(
        router.select_next(&rules, &accounts, &quotas, "claude-sonnet", 0, stale_now),
        Err(RouteError::NoEligibleRoute),
        "reset-less snapshot older than 15 minutes must be treated as expired/ineligible"
    );
}

#[test]
fn malformed_reset_header_cannot_satisfy_quota_gated_route() {
    use axum::http::{HeaderMap, HeaderValue, StatusCode};
    use coding_agent_manager_lib::quota_cache::parse_rate_limit_headers;

    let observed_at = OffsetDateTime::parse(
        "2030-01-01T00:00:00Z",
        &time::format_description::well_known::Rfc3339,
    )
    .expect("ts");
    let mut headers = HeaderMap::new();
    headers.insert(
        "anthropic-ratelimit-unified-5h-utilization",
        HeaderValue::from_static("0.15"),
    );
    headers.insert(
        "anthropic-ratelimit-unified-5h-reset",
        HeaderValue::from_static("invalid-reset"),
    );
    let parsed = parse_rate_limit_headers(
        &headers,
        "acct-1",
        Some("claude-sonnet"),
        StatusCode::OK,
        observed_at,
    );
    assert!(parsed.is_empty());

    let mut router = RouterState::default();
    let rules = vec![gated_rule("claude-*", "claude-code", "claude-sonnet", 0.8)];
    let accounts = vec![account("claude-code", "acct-1")];
    let quotas = vec![available("claude-code", parsed)];
    assert_eq!(
        router.select_next(&rules, &accounts, &quotas, "claude-sonnet", 0, observed_at),
        Err(RouteError::NoEligibleRoute)
    );
}

#[test]
fn duplicate_numeric_quota_headers_cannot_admit_quota_gated_route() {
    use axum::http::{HeaderMap, HeaderValue, StatusCode};
    use coding_agent_manager_lib::quota_cache::parse_rate_limit_headers;

    let observed_at = OffsetDateTime::parse(
        "2030-01-01T00:00:00Z",
        &time::format_description::well_known::Rfc3339,
    )
    .expect("ts");
    let mut headers = HeaderMap::new();
    headers.insert(
        "x-ratelimit-limit-requests",
        HeaderValue::from_static("100"),
    );
    headers.append(
        "x-ratelimit-remaining-requests",
        HeaderValue::from_static("90"),
    );
    headers.append(
        "x-ratelimit-remaining-requests",
        HeaderValue::from_static("0"),
    );
    let parsed = parse_rate_limit_headers(
        &headers,
        "acct-1",
        Some("gpt-5"),
        StatusCode::OK,
        observed_at,
    );
    assert!(parsed.is_empty());

    let mut router = RouterState::default();
    let rules = vec![gated_rule("gpt-*", "codex-cli", "gpt-5", 0.8)];
    let accounts = vec![account("codex-cli", "acct-1")];
    let quotas = vec![available("codex-cli", parsed)];
    assert_eq!(
        router.select_next(&rules, &accounts, &quotas, "gpt-5", 0, observed_at),
        Err(RouteError::NoEligibleRoute)
    );

    // Conflicting cross-family headers (Anthropic 100% + OpenAI 10%) on the same
    // response must reject the entire response's rate-limit header set even when a
    // sibling `tokens` window is otherwise valid at 10%, preventing an 80% gated route
    // from being admitted on contradictory evidence (ARCHITECTURE.md).
    let mut cross_family = HeaderMap::new();
    cross_family.insert(
        "anthropic-ratelimit-requests-limit",
        HeaderValue::from_static("100"),
    );
    cross_family.insert(
        "anthropic-ratelimit-requests-remaining",
        HeaderValue::from_static("0"),
    );
    cross_family.insert(
        "x-ratelimit-limit-requests",
        HeaderValue::from_static("100"),
    );
    cross_family.insert(
        "x-ratelimit-remaining-requests",
        HeaderValue::from_static("90"),
    );
    cross_family.insert("x-ratelimit-limit-tokens", HeaderValue::from_static("1000"));
    cross_family.insert(
        "x-ratelimit-remaining-tokens",
        HeaderValue::from_static("900"),
    );
    let parsed_cross = parse_rate_limit_headers(
        &cross_family,
        "acct-1",
        Some("gpt-5"),
        StatusCode::OK,
        observed_at,
    );
    assert!(parsed_cross.is_empty());
    assert_eq!(
        router.select_next(
            &rules,
            &accounts,
            &[available("codex-cli", parsed_cross)],
            "gpt-5",
            0,
            observed_at,
        ),
        Err(RouteError::NoEligibleRoute)
    );
}

#[tokio::test]
async fn routed_429_with_duplicate_retry_after_falls_back_to_sixty_second_cooldown() {
    use axum::body::Body;
    use axum::http::Response;
    use axum::routing::post;
    use axum::Router;
    use coding_agent_manager_lib::quota_cache::ObservedQuotaCache;
    use tokio::net::TcpListener;
    use tokio::sync::oneshot;

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let app = Router::new().route(
        "/v1/chat/completions",
        post(|| async {
            Response::builder()
                .status(429)
                .header("content-type", "application/json")
                .header("retry-after", "86400")
                .header("retry-after", "10")
                .body(Body::from(r#"{"error":{"message":"rate limited"}}"#))
                .expect("429 response")
        }),
    );
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = shutdown_rx.await;
            })
            .await;
    });

    let cache = Arc::new(ObservedQuotaCache::new());
    let rules = vec![rule("gpt-*", "codex-cli", "gpt-5")];
    let relay_target = RelayTarget::new(
        &format!("http://{addr}/"),
        WireFormat::OpenAiChatCompletions,
    )
    .expect("relay target")
    .with_auth(RelayUpstreamAuth::bearer(Secret::new(
        b"FAKE-dup-key".to_vec(),
    )))
    .expect("relay auth");
    let target = RoutedRelayTarget::new("codex-cli", "acct-dup", relay_target).expect("target");
    let relay = RelayServer::start_routed_with_settings(
        ephemeral_relay(),
        rules,
        coding_agent_manager_lib::model::RelaySettings::default(),
        vec![target],
        quota_source(),
        Arc::clone(&cache),
        Arc::new(CoreTranslator),
    )
    .await
    .expect("start routed relay");

    let before = OffsetDateTime::now_utc();
    let resp = routed_request(relay.status().port, "gpt-5").await;
    let after = OffsetDateTime::now_utc();

    assert_eq!(resp.status(), reqwest::StatusCode::TOO_MANY_REQUESTS);
    assert!(resp.headers().get("retry-after").is_none());
    let deadline = cache
        .throttle_until_at("codex-cli", "acct-dup", before)
        .expect("fallback cooldown recorded");
    assert!(
        deadline >= before + time::Duration::seconds(55)
            && deadline <= after + time::Duration::seconds(65),
        "expected ~60s fallback cooldown rather than 86400s first header, got {deadline}"
    );

    relay.stop().await.expect("stop relay");
    let _ = shutdown_tx.send(());
    let _ = task.await;
}

#[tokio::test]
async fn routed_malformed_quota_headers_invalidate_previously_cached_low_utilization() {
    use axum::body::Body;
    use axum::http::Response;
    use axum::routing::post;
    use axum::Router;
    use coding_agent_manager_lib::quota_cache::ObservedQuotaCache;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::TcpListener;
    use tokio::sync::oneshot;

    let calls = Arc::new(AtomicUsize::new(0));
    let calls_for_handler = Arc::clone(&calls);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let app = Router::new().route(
        "/v1/chat/completions",
        post(move || {
            let calls = Arc::clone(&calls_for_handler);
            async move {
                let n = calls.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    // Response 1: clean 10% utilization (eligible for 80% gate).
                    Response::builder()
                        .status(200)
                        .header("content-type", "application/json")
                        .header("x-ratelimit-limit-requests", "100")
                        .header("x-ratelimit-remaining-requests", "90")
                        .header("x-ratelimit-reset-requests", "300s")
                        .body(Body::from(
                            r#"{"id":"1","object":"chat.completion","model":"gpt-5","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}]}"#,
                        ))
                        .expect("ok response 1")
                } else {
                    // Response 2: contradictory Anthropic 100% + OpenAI 10% headers.
                    Response::builder()
                        .status(200)
                        .header("content-type", "application/json")
                        .header("anthropic-ratelimit-requests-limit", "100")
                        .header("anthropic-ratelimit-requests-remaining", "0")
                        .header("x-ratelimit-limit-requests", "100")
                        .header("x-ratelimit-remaining-requests", "90")
                        .body(Body::from(
                            r#"{"id":"2","object":"chat.completion","model":"gpt-5","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}]}"#,
                        ))
                        .expect("ok response 2")
                }
            }
        }),
    );
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = shutdown_rx.await;
            })
            .await;
    });

    let cache = Arc::new(ObservedQuotaCache::new());
    let rules = vec![
        gated_rule("gpt-gated", "codex-cli", "gpt-5", 0.8),
        rule("gpt-seed", "codex-cli", "gpt-5"),
    ];
    let relay_target = RelayTarget::new(
        &format!("http://{addr}/"),
        WireFormat::OpenAiChatCompletions,
    )
    .expect("relay target")
    .with_auth(RelayUpstreamAuth::bearer(Secret::new(
        b"FAKE-malformed-key".to_vec(),
    )))
    .expect("relay auth");
    let target = RoutedRelayTarget::new("codex-cli", "acct-m", relay_target).expect("target");
    let quota_source = Arc::new(coding_agent_manager_lib::relay::AdapterQuotaSource::new(
        Arc::clone(&cache),
    ));
    let relay = RelayServer::start_routed_with_settings(
        ephemeral_relay(),
        rules,
        coding_agent_manager_lib::model::RelaySettings::default(),
        vec![target],
        quota_source,
        Arc::clone(&cache),
        Arc::new(CoreTranslator),
    )
    .await
    .expect("start routed relay");

    // 1. Seed 10% utilization via ungated request -> cached -> gated request succeeds.
    assert_eq!(
        routed_request(relay.status().port, "gpt-seed")
            .await
            .status(),
        reqwest::StatusCode::OK
    );
    assert_eq!(
        cache.snapshots_for_provider("codex-cli").len(),
        1,
        "clean 10% observation must be cached"
    );

    // 2. Malformed contradictory headers on the next request must invalidate the
    // cached 10% observation so the gated route is no longer eligible.
    assert_eq!(
        routed_request(relay.status().port, "gpt-gated")
            .await
            .status(),
        reqwest::StatusCode::OK
    );
    assert!(
        cache.snapshots_for_provider("codex-cli").is_empty(),
        "malformed contradictory headers must invalidate previously cached snapshots"
    );
    let blocked = routed_request(relay.status().port, "gpt-gated").await;
    assert_eq!(blocked.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);

    relay.stop().await.expect("stop relay");
    let _ = shutdown_tx.send(());
    let _ = task.await;
}
