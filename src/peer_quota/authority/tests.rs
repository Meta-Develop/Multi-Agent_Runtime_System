use super::*;

#[cfg(unix)]
fn fixture(limit: u64, used: u64, observed: u64) -> (tempfile::TempDir, PeerQuotaStore) {
    use std::os::unix::fs::PermissionsExt;
    let directory = tempfile::tempdir().unwrap();
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let store = PeerQuotaStore::new(
        directory.path(),
        AuthorityIdentity {
            authority_id: 9,
            generation: 2,
        },
        Duration::from_secs(2),
    )
    .unwrap();
    store
        .provision(
            SharedQuotaLedger::new(
                60,
                2,
                BTreeMap::from([(1, AccountQuotaState::new(limit, used, observed))]),
            )
            .unwrap(),
        )
        .unwrap();
    (directory, store)
}

#[cfg(unix)]
fn snapshot(store: &PeerQuotaStore) -> Snapshot {
    serde_json::from_slice(&std::fs::read(store.directory.join(STATE_NAME)).unwrap()).unwrap()
}

#[cfg(unix)]
#[test]
fn independent_clients_serialize_one_account_across_host_ids() {
    let (directory, store) = fixture(100, 20, 1000);
    let start = std::sync::Arc::new(std::sync::Barrier::new(16));
    let handles: Vec<_> = (1..=16)
        .map(|host| {
            let start = start.clone();
            let client =
                PeerQuotaStore::new(directory.path(), store.identity(), Duration::from_secs(2))
                    .unwrap();
            std::thread::spawn(move || {
                start.wait();
                client.reserve(1, host, 20, 1000)
            })
        })
        .collect();
    let results: Vec<_> = handles
        .into_iter()
        .map(|handle| handle.join().unwrap())
        .collect();
    let admitted: Vec<_> = results
        .iter()
        .filter_map(|result| result.as_ref().ok())
        .collect();
    assert_eq!(
        admitted.len(),
        4,
        "one account, never four per-host ceilings"
    );
    assert!(results
        .iter()
        .filter_map(|result| result.as_ref().err())
        .all(|error| *error == PeerQuotaError::QuotaExhausted));
    assert_eq!(
        admitted
            .iter()
            .map(|r| r.reservation_id)
            .collect::<BTreeSet<_>>()
            .len(),
        4
    );
    let saved = snapshot(&store);
    assert_eq!(
        saved.ledger.account(1).unwrap().reserved_units().unwrap(),
        80
    );
    assert_eq!(saved.ledger.accounts.len(), 1);
}

#[cfg(unix)]
#[test]
fn restart_and_lost_claim_response_cannot_grant_a_second_launch() {
    let (directory, store) = fixture(100, 20, 1000);
    let request = store.reserve(1, 11, 80, 1000).unwrap();
    store.claim(request, 1000).unwrap();
    drop(store);
    let recovered = PeerQuotaStore::new(
        directory.path(),
        AuthorityIdentity {
            authority_id: 9,
            generation: 2,
        },
        Duration::from_secs(1),
    )
    .unwrap();
    assert_eq!(
        recovered.claim(request, 1001),
        Err(PeerQuotaError::AlreadyClaimed)
    );
    assert_eq!(
        recovered.cancel_unclaimed(request, 1001),
        Err(PeerQuotaError::AlreadyClaimed)
    );
    assert_eq!(
        recovered.reserve(1, 12, 1, 1001),
        Err(PeerQuotaError::QuotaExhausted)
    );
    assert_eq!(
        snapshot(&recovered)
            .ledger
            .account(1)
            .unwrap()
            .reserved_units()
            .unwrap(),
        80
    );
}

#[cfg(unix)]
#[test]
fn stale_claim_fails_closed_and_never_renews_observation() {
    let (_directory, store) = fixture(100, 0, 1000);
    let request = store.reserve(1, 11, 100, 1000).unwrap();
    assert_eq!(store.claim(request, 1061), Err(PeerQuotaError::LedgerStale));
    assert_eq!(
        store.reserve(1, 12, 1, 1061),
        Err(PeerQuotaError::LedgerStale)
    );
    assert_eq!(
        snapshot(&store)
            .ledger
            .account(1)
            .unwrap()
            .reserved_units()
            .unwrap(),
        100
    );
    // Reconciliation preserves the hold, and cannot raise the old ceiling.
    store.reconcile_account(1, 1000, 0, 1062).unwrap();
    assert_eq!(
        store.reserve(1, 12, 1, 1062),
        Err(PeerQuotaError::QuotaExhausted)
    );
}

#[cfg(unix)]
#[test]
fn cancel_only_unclaimed_and_settlement_requires_trusted_observer() {
    let (_directory, store) = fixture(100, 0, 1000);
    let request = store.reserve(1, 11, 100, 1000).unwrap();
    store.cancel_unclaimed(request, 1001).unwrap();
    store.cancel_unclaimed(request, 1002).unwrap();
    assert_eq!(
        store.claim(request, 1002),
        Err(PeerQuotaError::ReservationUnknown)
    );
    let next = store.reserve(1, 12, 100, 1002).unwrap();
    assert!(next.reservation_id > request.reservation_id);
    store.claim(next, 1002).unwrap();
    let usage = PeerUsageSettlement {
        account_id: 1,
        host_id: 12,
        reservation_id: next.reservation_id,
        actual_units: 25,
    };
    let receipt = store.settle_observed(usage, 1003).unwrap();
    assert_eq!(store.settle_observed(usage, 1004).unwrap(), receipt);
    assert_eq!(
        store.settle_observed(
            PeerUsageSettlement {
                actual_units: 0,
                ..usage
            },
            1004
        ),
        Err(PeerQuotaError::SettlementConflict)
    );
    store.reserve(1, 11, 75, 1004).unwrap();
    assert_eq!(
        store.reserve(1, 12, 1, 1004),
        Err(PeerQuotaError::QuotaExhausted)
    );
}

#[cfg(unix)]
#[test]
fn refresh_never_rewinds_usage_or_drops_claimed_work() {
    let (_directory, store) = fixture(100, 10, 1000);
    let request = store.reserve(1, 11, 60, 1000).unwrap();
    store.claim(request, 1001).unwrap();
    store
        .settle_observed(
            PeerUsageSettlement {
                account_id: 1,
                host_id: 11,
                reservation_id: request.reservation_id,
                actual_units: 30,
            },
            1002,
        )
        .unwrap();
    store.reconcile_account(1, 1000, 0, 1003).unwrap();
    let saved = snapshot(&store);
    assert_eq!(saved.ledger.account(1).unwrap().quota_limit(), 100);
    assert_eq!(saved.ledger.account(1).unwrap().used_units(), 40);
    assert!(saved.claimed.contains(&request.reservation_id));
    assert_eq!(
        store.reconcile_account(1, 100, 0, 1002),
        Err(PeerQuotaError::ClockSkew)
    );
    store.reserve(1, 12, 60, 1003).unwrap();
    assert_eq!(
        store.reserve(1, 11, 1, 1003),
        Err(PeerQuotaError::QuotaExhausted)
    );
}

#[cfg(unix)]
#[test]
fn observed_overrun_is_latched_even_if_exact_receipt_cannot_be_represented() {
    let (_directory, store) = fixture(100, 1, 1000);
    let request = store.reserve(1, 11, 10, 1000).unwrap();
    store.claim(request, 1000).unwrap();
    let usage = PeerUsageSettlement {
        account_id: 1,
        host_id: 11,
        reservation_id: request.reservation_id,
        actual_units: u64::MAX,
    };
    assert_eq!(
        store.settle_observed(usage, 1001),
        Err(PeerQuotaError::ArithmeticOverflow)
    );
    let saved = snapshot(&store);
    assert_eq!(
        saved.observations.get(&request.reservation_id),
        Some(&usage)
    );
    assert_eq!(
        saved.ledger.account(1).unwrap().reserved_units().unwrap(),
        10
    );
    assert_eq!(
        store.record_observed_usage(
            PeerUsageSettlement {
                actual_units: 0,
                ..usage
            },
            1002
        ),
        Err(PeerQuotaError::SettlementConflict)
    );
    assert_eq!(
        store.reserve(1, 12, 1, 1002),
        Err(PeerQuotaError::QuotaExhausted)
    );
}

#[cfg(unix)]
#[test]
fn refresh_keeps_the_overrun_latch_when_the_account_still_has_margin() {
    let (_directory, store) = fixture(100, 0, 1000);
    let request = store.reserve(1, 11, 10, 1000).unwrap();
    store.claim(request, 1000).unwrap();
    let receipt = store
        .settle_observed(
            PeerUsageSettlement {
                account_id: 1,
                host_id: 11,
                reservation_id: request.reservation_id,
                actual_units: 11,
            },
            1001,
        )
        .unwrap();
    store.reconcile_account(1, 100, 11, 1062).unwrap();
    assert_eq!(store.reconcile_claim(request, 1062).unwrap(), Some(receipt));
    assert_eq!(
        store.reserve(1, 12, 1, 1062),
        Err(PeerQuotaError::QuotaExhausted)
    );
}

#[cfg(unix)]
#[test]
fn authority_applies_verified_zero_after_claim_without_refreshing_admission() {
    let (_directory, store) = fixture(10, 0, 1000);
    let request = store.reserve(1, 11, 10, 1000).unwrap();
    store.claim(request, 1000).unwrap();
    let usage = PeerUsageSettlement {
        account_id: 1,
        host_id: 11,
        reservation_id: request.reservation_id,
        actual_units: 0,
    };
    assert_eq!(store.reconcile_claim(request, 1061).unwrap(), None);
    assert_eq!(
        store.cancel_unclaimed(request, 1061),
        Err(PeerQuotaError::AlreadyClaimed)
    );
    store.record_observed_usage(usage, 1061).unwrap();
    let receipt = store.reconcile_claim(request, 1061).unwrap().unwrap();
    assert_eq!(receipt.settlement, usage);
    assert_eq!(receipt.remaining_reserved_units, 0);
    assert_eq!(
        store.reserve(1, 12, 1, 1061),
        Err(PeerQuotaError::LedgerStale)
    );
}

#[cfg(unix)]
#[test]
fn absent_corrupt_wrong_authority_and_nonprivate_state_never_bootstrap() {
    use std::os::unix::fs::PermissionsExt;
    let (directory, store) = fixture(100, 0, 1000);
    let path = directory.path().join(STATE_NAME);
    let original = std::fs::read(&path).unwrap();
    let wrong = PeerQuotaStore::new(
        directory.path(),
        AuthorityIdentity {
            authority_id: 9,
            generation: 3,
        },
        Duration::from_secs(1),
    )
    .unwrap();
    assert_eq!(
        wrong.reserve(1, 11, 1, 1000),
        Err(PeerQuotaError::AuthorityMismatch)
    );
    assert_eq!(std::fs::read(&path).unwrap(), original);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(
        store.reserve(1, 11, 1, 1000),
        Err(PeerQuotaError::LedgerUnavailable)
    );
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::write(&path, br#"{"access_token":"never-echo-this"}"#).unwrap();
    let error = store.reserve(1, 11, 1, 1000).unwrap_err();
    assert_eq!(error, PeerQuotaError::LedgerCorrupt);
    assert!(!error.to_string().contains("never-echo-this"));
    assert_eq!(
        std::fs::read(&path).unwrap(),
        br#"{"access_token":"never-echo-this"}"#
    );
    std::fs::remove_file(&path).unwrap();
    assert_eq!(
        store.reserve(1, 11, 1, 1000),
        Err(PeerQuotaError::LedgerUnavailable)
    );
    assert!(!path.exists());
}

#[cfg(unix)]
#[test]
fn links_are_not_alternate_authorities() {
    use std::os::unix::fs::symlink;
    let (directory, store) = fixture(100, 0, 1000);
    let path = directory.path().join(STATE_NAME);
    let original = directory.path().join("original.json");
    std::fs::rename(&path, &original).unwrap();
    symlink(&original, &path).unwrap();
    assert_eq!(
        store.reserve(1, 11, 1, 1000),
        Err(PeerQuotaError::LedgerUnavailable)
    );
    std::fs::remove_file(&path).unwrap();
    std::fs::hard_link(&original, &path).unwrap();
    assert_eq!(
        store.reserve(1, 11, 1, 1000),
        Err(PeerQuotaError::LedgerUnavailable)
    );
}

#[cfg(unix)]
#[test]
fn replaced_lock_fences_old_writer_before_any_grant_is_published() {
    let (directory, store) = fixture(100, 0, 1000);
    let before = std::fs::read(directory.path().join(STATE_NAME)).unwrap();
    store
        .with_lock(|root, old_lock| {
            let mut pending: Snapshot = serde_json::from_slice(&before).unwrap();
            pending
                .ledger
                .admit(
                    PeerAdmissionRequest {
                        account_id: 1,
                        host_id: 11,
                        reservation_id: 1,
                        reserved_units: 100,
                    },
                    1000,
                )
                .unwrap();
            pending.next_reservation_id = 1;
            std::fs::rename(
                root.path().join(LOCK_NAME),
                root.path().join("retired-lock"),
            )
            .unwrap();
            let _replacement = KernelStateLock::acquire_direct(root, LOCK_NAME).unwrap();
            assert_eq!(
                store.publish(root, old_lock, &pending),
                Err(PeerQuotaError::LedgerUnavailable)
            );
            assert_eq!(std::fs::read(root.path().join(STATE_NAME)).unwrap(), before);
            Ok(())
        })
        .unwrap();
    // The new lock owner still observes the complete original allowance.
    store.reserve(1, 12, 100, 1000).unwrap();
}

#[cfg(unix)]
#[test]
fn lock_contention_has_a_deadline_without_stealing_or_resetting_it() {
    let (directory, store) = fixture(100, 0, 1000);
    let root = SafeRoot::open_existing(directory.path()).unwrap();
    let lock = KernelStateLock::acquire_direct(&root, LOCK_NAME).unwrap();
    let client = PeerQuotaStore::new(
        directory.path(),
        store.identity(),
        Duration::from_millis(20),
    )
    .unwrap();
    let before = std::fs::read(directory.path().join(STATE_NAME)).unwrap();
    let started = Instant::now();
    assert_eq!(
        client.reserve(1, 11, 1, 1000),
        Err(PeerQuotaError::LedgerUnavailable)
    );
    assert!(started.elapsed() < Duration::from_secs(1));
    lock.verify_direct_binding(&root).unwrap();
    assert_eq!(
        std::fs::read(directory.path().join(STATE_NAME)).unwrap(),
        before
    );
}

#[cfg(unix)]
#[test]
fn principal_cannot_claim_or_cancel_another_hosts_reservation() {
    let (_directory, store) = fixture(100, 0, 1000);
    let request = store.reserve(1, 11, 100, 1000).unwrap();
    assert!(matches!(
        execute(&store, 12, Operation::Claim(request), 1000),
        Err(PeerQuotaError::AuthorityMismatch)
    ));
    assert!(matches!(
        execute(&store, 12, Operation::Cancel(request), 1000),
        Err(PeerQuotaError::AuthorityMismatch)
    ));
    let forged = PeerAdmissionRequest {
        host_id: 12,
        ..request
    };
    assert!(matches!(
        execute(&store, 12, Operation::Claim(forged), 1000),
        Err(PeerQuotaError::ReservationConflict)
    ));
    assert_eq!(
        snapshot(&store)
            .ledger
            .account(1)
            .unwrap()
            .reserved_units()
            .unwrap(),
        100
    );
}

#[test]
fn bounded_closed_wire_rejects_secrets_unknown_ops_trailing_and_truncated_data() {
    let request = Request {
        authority: AuthorityIdentity {
            authority_id: 9,
            generation: 2,
        },
        operation: Operation::Reserve {
            account_id: 1,
            units: 1,
        },
    };
    let frame = encode_frame(&request).unwrap();
    assert!(decode_frame::<Request>(&frame).is_ok());
    for cut in 0..frame.len() {
        assert!(decode_frame::<Request>(&frame[..cut]).is_err());
    }
    let mut trailing = frame.clone();
    trailing.push(0);
    assert!(decode_frame::<Request>(&trailing).is_err());
    assert!(decode_frame::<Request>(&[0xff; 4]).is_err());
    for payload in [
        serde_json::json!({"authority":{"authority_id":9,"generation":2}, "operation":{"Reserve":{"account_id":1,"units":1,"access_token":"secret-sentinel"}}}),
        serde_json::json!({"authority":{"authority_id":9,"generation":2}, "operation":{"Settle":{"actual_units":0}}}),
        serde_json::json!({"authority":{"authority_id":9,"generation":2}, "operation":{"Reserve":{"account_id":1,"units":1}}, "host_id":12}),
    ] {
        let error = decode_frame::<Request>(&encode_frame(&payload).unwrap()).unwrap_err();
        assert_eq!(error, PeerQuotaError::LedgerCorrupt);
        assert!(!error.to_string().contains("secret-sentinel"));
    }
}

#[cfg(unix)]
fn store_identity() -> AuthorityIdentity {
    AuthorityIdentity {
        authority_id: 9,
        generation: 2,
    }
}

#[cfg(unix)]
fn usage(request: PeerAdmissionRequest, actual_units: u64) -> PeerUsageSettlement {
    PeerUsageSettlement {
        account_id: request.account_id,
        host_id: request.host_id,
        reservation_id: request.reservation_id,
        actual_units,
    }
}

#[cfg(unix)]
#[test]
fn settle_attempt_recovers_after_restart_without_reserving_or_accepting_amounts() {
    let (directory, store) = fixture(30, 0, 1000);
    let attempt = [7; 32];
    let first = store.reserve(1, 11, 10, 1000).unwrap();
    store.claim_inner(first, Some(attempt), 1000).unwrap();
    let second = store.reserve(1, 12, 10, 1000).unwrap();
    let state = store.directory.join(STATE_NAME);
    let published = std::fs::read(&state).unwrap();
    drop(store);

    // A restarted coordinator keeps no reservation ID, only the durable digest.
    let recovered =
        PeerQuotaStore::new(directory.path(), store_identity(), Duration::from_secs(1)).unwrap();
    assert_eq!(recovered.settle_attempt(1, 11, attempt, 1001), Ok(None));
    assert_eq!(
        std::fs::read(&state).unwrap(),
        published,
        "recovery publishes nothing and never reserves"
    );
    // Another requester, account or attempt cannot reach this claim.
    for (account, host, key) in [(1, 12, attempt), (2, 11, attempt), (1, 11, [8; 32])] {
        assert_eq!(
            recovered.settle_attempt(account, host, key, 1001),
            Err(PeerQuotaError::ReservationUnknown)
        );
    }
    assert_eq!(
        recovered.settle_attempt(1, 11, [0; 32], 1001),
        Err(PeerQuotaError::InvalidRequest)
    );
    assert_eq!(
        recovered.reserve(1, 13, 11, 1001),
        Err(PeerQuotaError::QuotaExhausted),
        "the claimed hold and the sibling's reservation still count"
    );

    // Only the trusted observer's final observation can release the hold.
    recovered
        .record_observed_usage(usage(first, 4), 1001)
        .unwrap();
    let receipt = recovered
        .settle_attempt(1, 11, attempt, 1002)
        .unwrap()
        .unwrap();
    assert_eq!(receipt.settlement, usage(first, 4));
    assert_eq!(receipt.combined_used_units, 4);
    assert_eq!(receipt.remaining_reserved_units, second.reserved_units);
    let settled = std::fs::read(&state).unwrap();
    assert_eq!(
        recovered.settle_attempt(1, 11, attempt, 1003),
        Ok(Some(receipt)),
        "replay returns the original receipt"
    );
    assert_eq!(std::fs::read(&state).unwrap(), settled);
    assert_eq!(snapshot(&recovered).next_reservation_id, 2);
}

#[cfg(unix)]
#[test]
fn settle_attempt_replays_a_receipt_applied_by_a_later_reserve_and_refuses_unreachable_authority() {
    let (directory, store) = fixture(20, 0, 1000);
    let attempt = [9; 32];
    let request = store.reserve(1, 11, 20, 1000).unwrap();
    store.claim_inner(request, Some(attempt), 1000).unwrap();
    store
        .record_observed_usage(usage(request, 5), 1001)
        .unwrap();
    // A sibling's reserve applies the final observation before the original
    // coordinator learns that its settlement reply was lost.
    store.reserve(1, 12, 15, 1001).unwrap();
    let receipt = store.settle_attempt(1, 11, attempt, 1002).unwrap().unwrap();
    assert_eq!(receipt.settlement, usage(request, 5));
    assert_eq!(receipt.combined_used_units, 5);
    assert_eq!(snapshot(&store).next_reservation_id, 2);

    // Unreachable, mismatched and corrupt authorities never invent a receipt.
    let missing = PeerQuotaStore::new(
        directory.path().join("absent"),
        store.identity(),
        Duration::from_secs(1),
    )
    .unwrap();
    assert_eq!(
        missing.settle_attempt(1, 11, attempt, 1002),
        Err(PeerQuotaError::LedgerUnavailable)
    );
    let wrong = PeerQuotaStore::new(
        directory.path(),
        AuthorityIdentity {
            authority_id: 9,
            generation: 3,
        },
        Duration::from_secs(1),
    )
    .unwrap();
    assert_eq!(
        wrong.settle_attempt(1, 11, attempt, 1002),
        Err(PeerQuotaError::AuthorityMismatch)
    );
}

#[cfg(unix)]
#[test]
fn settle_attempt_wire_operation_is_bound_to_the_trusted_host_and_carries_no_amount() {
    let (_directory, store) = fixture(20, 0, 1000);
    let attempt = [3; 32];
    let request = store.reserve(1, 11, 10, 1000).unwrap();
    store.claim_inner(request, Some(attempt), 1000).unwrap();
    let operation = Operation::SettleAttempt {
        account_id: 1,
        attempt,
    };
    assert!(matches!(
        execute(&store, 11, operation, 1001),
        Ok(Receipt::Settlement(None))
    ));
    assert_eq!(
        execute(&store, 12, operation, 1001).map(|_| ()),
        Err(PeerQuotaError::ReservationUnknown)
    );
    assert_eq!(
        execute(&store, 0, operation, 1001).map(|_| ()),
        Err(PeerQuotaError::InvalidRequest)
    );
    let encoded = serde_json::to_value(operation).unwrap();
    assert!(encoded["SettleAttempt"].get("actual_units").is_none());
    let unknown = br#"{"SettleAttempt":{"account_id":1,"attempt":[3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3],"actual_units":0}}"#;
    assert!(serde_json::from_slice::<Operation>(unknown).is_err());
}

#[cfg(not(unix))]
#[test]
fn unsupported_private_storage_never_claims_platform_safety() {
    let directory = tempfile::tempdir().unwrap();
    let store = PeerQuotaStore::new(
        directory.path(),
        AuthorityIdentity {
            authority_id: 9,
            generation: 2,
        },
        Duration::from_secs(1),
    )
    .unwrap();
    assert_eq!(
        store.reserve(1, 11, 1, 1000),
        Err(PeerQuotaError::UnsupportedPlatform)
    );
    assert!(std::fs::read_dir(directory.path())
        .unwrap()
        .next()
        .is_none());
}
