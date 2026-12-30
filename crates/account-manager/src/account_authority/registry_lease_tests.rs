use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

const PROVIDER: &str = "lease-fixture";

#[derive(Default)]
struct Store {
    puts: AtomicUsize,
    deletes: AtomicUsize,
}

impl CredentialStore for Store {
    fn id(&self) -> &'static str {
        "lease-fixture"
    }
    fn is_available(&self) -> bool {
        true
    }
    fn put(&self, _: &SecretRef, _: &Secret) -> Result<()> {
        self.puts.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    fn get(&self, _: &SecretRef) -> Result<Option<Secret>> {
        Ok(None)
    }
    fn delete(&self, _: &SecretRef) -> Result<()> {
        self.deletes.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

fn add(registry: &StoredAccountRegistry, store: &Store, id: &str) {
    registry
        .add_with_secret(
            PROVIDER,
            id,
            id,
            AuthKind::ApiKey,
            &Secret::new(b"FAKE-lease-material".to_vec()),
            store,
        )
        .unwrap();
}

#[test]
fn selected_lease_protects_material_while_future_selection_and_other_accounts_change() {
    let directory = tempfile::tempdir().unwrap();
    let registry = StoredAccountRegistry::new(directory.path().join("accounts.json"));
    let store = Store::default();
    add(&registry, &store, "work");
    add(&registry, &store, "other");
    let binding = registry
        .select_complete_revision(PROVIDER, "work", None)
        .unwrap();
    let (lease, frozen) = registry.acquire_selected_use_snapshot(&binding).unwrap();
    let future = registry
        .select_complete_revision(PROVIDER, "other", Some(binding.selection_revision))
        .unwrap();
    assert!(future.selection_revision > binding.selection_revision);
    assert!(frozen.is_selected);
    assert_eq!(frozen.account_incarnation, binding.account_incarnation);
    assert!(!registry.account(PROVIDER, "work").unwrap().is_selected);
    assert!(matches!(
        registry.select_complete_revision(PROVIDER, "work", Some(binding.selection_revision)),
        Err(Error::StaleSelection { .. })
    ));
    assert!(matches!(
        registry.acquire_selected_use(&binding),
        Err(Error::StaleSelection { .. })
    ));
    let before = fs::read(registry.metadata_path()).unwrap();
    for result in [
        registry.begin_delete(PROVIDER, "work"),
        registry.finish_delete(PROVIDER, "work"),
        registry.delete(PROVIDER, "work", Some(&store)),
    ] {
        assert!(matches!(result, Err(Error::AccountAuthorityBusy { .. })));
    }
    assert!(registry
        .add_with_secret(
            PROVIDER,
            "work",
            "Replacement",
            AuthKind::ApiKey,
            &Secret::new(b"FAKE-replacement".to_vec()),
            &store,
        )
        .is_err());
    assert_eq!(store.puts.load(Ordering::SeqCst), 2);
    assert_eq!(store.deletes.load(Ordering::SeqCst), 0);
    assert_eq!(fs::read(registry.metadata_path()).unwrap(), before);

    registry.delete(PROVIDER, "other", Some(&store)).unwrap();
    add(&registry, &store, "other");
    registry
        .begin_add(
            PROVIDER,
            "orphan",
            "Orphan",
            AuthKind::ApiKey,
            StoredAccountMaterial::CredentialStore,
        )
        .unwrap();
    registry.recover(Some(&store)).unwrap();
    assert!(registry.account(PROVIDER, "orphan").is_err());
    assert_eq!(store.deletes.load(Ordering::SeqCst), 2);
    assert_eq!(
        registry
            .account(PROVIDER, "work")
            .unwrap()
            .account_incarnation,
        binding.account_incarnation
    );
    assert!(matches!(
        registry.begin_delete(PROVIDER, "work"),
        Err(Error::AccountAuthorityBusy { .. })
    ));
    drop(lease);
    registry.delete(PROVIDER, "work", Some(&store)).unwrap();
    add(&registry, &store, "work");
    assert_ne!(
        registry
            .account(PROVIDER, "work")
            .unwrap()
            .account_incarnation,
        binding.account_incarnation
    );
}

#[test]
fn lease_barrier_matches_exact_incarnation_and_recovery_checks_every_target() {
    let directory = tempfile::tempdir().unwrap();
    let registry = StoredAccountRegistry::new(directory.path().join("accounts.json"));
    let store = Store::default();
    add(&registry, &store, "work");
    let old = registry
        .select_complete_revision(PROVIDER, "work", None)
        .unwrap();
    registry.delete(PROVIDER, "work", Some(&store)).unwrap();
    add(&registry, &store, "work");
    // A retained lease file for an old incarnation must not protect a new row.
    let old_lease = {
        let _lock = RegistryFileLock::acquire(registry.metadata_path()).unwrap();
        SelectedUseLease::acquire_while_registry_held(registry.metadata_path(), &old).unwrap()
    };
    registry.delete(PROVIDER, "work", Some(&store)).unwrap();
    drop(old_lease);

    for id in ["orphan", "login"] {
        registry
            .begin_add(
                PROVIDER,
                id,
                id,
                AuthKind::ApiKey,
                StoredAccountMaterial::CredentialStore,
            )
            .unwrap();
    }
    let pending = registry.account(PROVIDER, "login").unwrap();
    let login = registry
        .acquire_pending_login_lease(
            PROVIDER,
            "login",
            &pending.account_incarnation,
            AuthKind::ApiKey,
            StoredAccountMaterial::CredentialStore,
        )
        .unwrap();
    let before = fs::read(registry.metadata_path()).unwrap();
    assert!(matches!(
        registry.recover(Some(&store)),
        Err(Error::AccountAuthorityBusy { .. })
    ));
    assert_eq!(store.deletes.load(Ordering::SeqCst), 2);
    assert_eq!(fs::read(registry.metadata_path()).unwrap(), before);
    drop(login);
    registry.recover(Some(&store)).unwrap();
    assert_eq!(store.deletes.load(Ordering::SeqCst), 4);
}

#[test]
fn unknown_lease_state_refuses_selection_and_material_mutations() {
    for invalid in [
        "malformed",
        "directory",
        "directory-root",
        #[cfg(unix)]
        "symlink",
        #[cfg(unix)]
        "symlink-root",
    ] {
        let directory = tempfile::tempdir().unwrap();
        let registry = StoredAccountRegistry::new(directory.path().join("accounts.json"));
        let store = Store::default();
        add(&registry, &store, "work");
        add(&registry, &store, "other");
        registry.begin_delete(PROVIDER, "other").unwrap();
        let before = fs::read(registry.metadata_path()).unwrap();
        let locks = super::super::use_lease::use_lock_dir(registry.metadata_path());
        if locks.exists() {
            fs::remove_dir_all(&locks).unwrap();
        }
        if invalid == "directory-root" {
            fs::write(&locks, b"FAKE-not-a-directory").unwrap();
        } else if invalid == "symlink-root" {
            #[cfg(unix)]
            {
                let target = directory.path().join("real-locks");
                fs::create_dir(&target).unwrap();
                std::os::unix::fs::symlink(target, &locks).unwrap();
            }
        } else {
            fs::create_dir(&locks).unwrap();
            let name = format!("{PROVIDER}__work__{}.lock", "0".repeat(32));
            if invalid == "directory" {
                fs::create_dir(locks.join(name)).unwrap();
            } else if invalid == "symlink" {
                #[cfg(unix)]
                {
                    let target = directory.path().join("real-lock");
                    fs::write(&target, b"").unwrap();
                    std::os::unix::fs::symlink(target, locks.join(name)).unwrap();
                }
            } else {
                fs::write(locks.join(format!("{PROVIDER}__unknown.lock")), b"").unwrap();
            }
        }
        assert!(registry.select_complete(PROVIDER, "work").is_err());
        assert!(registry.delete(PROVIDER, "work", Some(&store)).is_err());
        assert!(registry.finish_delete(PROVIDER, "other").is_err());
        assert!(registry.recover(Some(&store)).is_err());
        assert_eq!(store.deletes.load(Ordering::SeqCst), 0);
        assert_eq!(fs::read(registry.metadata_path()).unwrap(), before);
    }
}

fn launch_binding(
    registry: &StoredAccountRegistry,
    account_id: &str,
    selection_revision: u64,
) -> SelectedAccountBinding {
    let account = registry.complete(PROVIDER, account_id).unwrap();
    SelectedAccountBinding {
        provider_id: PROVIDER.to_owned(),
        account_id: account.id,
        account_incarnation: account.account_incarnation,
        selection_revision,
    }
}

#[test]
fn launch_lease_admits_a_multi_account_auto_winner_with_no_default_selected() {
    let directory = tempfile::tempdir().unwrap();
    let registry = StoredAccountRegistry::new(directory.path().join("accounts.json"));
    let store = Store::default();
    add(&registry, &store, "work");
    add(&registry, &store, "other");
    assert!(registry.selected_binding(PROVIDER).unwrap().is_none());
    let revision = registry.selection_revision(PROVIDER).unwrap();
    let frozen = launch_binding(&registry, "other", revision);
    let (lease, account) = registry.acquire_launch_use_snapshot(&frozen).unwrap();
    assert_eq!(account.id, "other");
    assert!(
        registry.selected_binding(PROVIDER).unwrap().is_none(),
        "the launch must not promote the frozen winner"
    );
    assert_eq!(registry.selection_revision(PROVIDER).unwrap(), revision);
    drop(lease);
    // The strict selected-account route still refuses a registry with no default.
    assert!(matches!(
        registry.acquire_selected_use(&frozen),
        Err(Error::NoSelectedAccount(_))
    ));
}

#[test]
fn launch_lease_refuses_a_revision_that_changed_before_the_lease_lock() {
    let directory = tempfile::tempdir().unwrap();
    let registry = StoredAccountRegistry::new(directory.path().join("accounts.json"));
    let store = Store::default();
    add(&registry, &store, "work");
    add(&registry, &store, "other");
    let selected = registry
        .select_complete_revision(PROVIDER, "work", None)
        .unwrap();
    let frozen = launch_binding(&registry, "other", selected.selection_revision);
    // A concurrent selection change between freeze and launch bumps the
    // revision; the same lock acquisition that would take the lease refuses.
    registry
        .select_complete_revision(PROVIDER, "work", Some(selected.selection_revision))
        .unwrap();
    assert!(matches!(
        registry.acquire_launch_use(&frozen),
        Err(Error::StaleSelection { .. })
    ));
    // A replaced incarnation is refused even at the current revision.
    let mut replaced = launch_binding(
        &registry,
        "other",
        registry.selection_revision(PROVIDER).unwrap(),
    );
    replaced.account_incarnation.push_str("-replaced");
    assert!(matches!(
        registry.acquire_launch_use(&replaced),
        Err(Error::StaleAccount { .. })
    ));
}

#[test]
fn launch_lease_keeps_pinned_and_single_account_routes_strict() {
    let directory = tempfile::tempdir().unwrap();
    let registry = StoredAccountRegistry::new(directory.path().join("accounts.json"));
    let store = Store::default();
    add(&registry, &store, "work");
    let only = registry
        .select_complete_revision(PROVIDER, "work", None)
        .unwrap();
    drop(registry.acquire_launch_use(&only).unwrap());
    add(&registry, &store, "other");
    let revision = registry.selection_revision(PROVIDER).unwrap();
    let sibling = launch_binding(&registry, "other", revision);
    assert!(registry.acquire_launch_use(&sibling).is_ok());
    crate::account_selection::SelectionPolicyStore::load(directory.path())
        .unwrap()
        .set_pinned(PROVIDER, "work")
        .unwrap();
    assert!(
        registry.acquire_launch_use(&sibling).is_err(),
        "a Pinned provider never leases an unselected sibling"
    );
    assert!(registry.acquire_launch_use(&only).is_ok());
}

#[test]
fn launch_lease_refuses_the_exact_selected_account_when_a_pin_names_another() {
    let directory = tempfile::tempdir().unwrap();
    let registry = StoredAccountRegistry::new(directory.path().join("accounts.json"));
    let store = Store::default();
    add(&registry, &store, "work");
    add(&registry, &store, "other");
    let selected = registry
        .select_complete_revision(PROVIDER, "work", None)
        .unwrap();
    crate::account_selection::SelectionPolicyStore::load(directory.path())
        .unwrap()
        .set_pinned(PROVIDER, "other")
        .unwrap();
    assert!(
        registry.acquire_launch_use(&selected).is_err(),
        "the exact-selected fast path still honors an active pin"
    );
    crate::account_selection::SelectionPolicyStore::load(directory.path())
        .unwrap()
        .set_pinned(PROVIDER, "work")
        .unwrap();
    assert!(registry.acquire_launch_use(&selected).is_ok());
}

#[test]
fn policy_writes_wait_for_the_launch_policy_lock() {
    use std::sync::mpsc;
    use std::time::Duration;

    let directory = tempfile::tempdir().unwrap();
    // A launch lease holds this guard from its policy check through the lease.
    let (guard, policy) =
        crate::account_selection::locked_policy_for(directory.path(), PROVIDER).unwrap();
    assert_eq!(
        policy.mode,
        crate::account_selection::AccountSelectionMode::Auto
    );
    let (done_tx, done_rx) = mpsc::channel();
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let pinned = crate::account_selection::SelectionPolicyStore::load(directory.path())
                .and_then(|mut store| store.set_pinned(PROVIDER, "work"));
            done_tx.send(pinned.is_ok()).unwrap();
        });
        assert!(
            done_rx.recv_timeout(Duration::from_millis(200)).is_err(),
            "a pin must not land while a launch holds the policy lock"
        );
        drop(guard);
        assert!(done_rx.recv_timeout(Duration::from_secs(10)).unwrap());
    });
}

#[test]
fn begin_reauthenticate_refuses_auth_kind_or_material_change_on_complete_account() {
    let directory = tempfile::tempdir().unwrap();
    let registry = StoredAccountRegistry::new(directory.path().join("accounts.json"));
    let store = Store::default();
    add(&registry, &store, "work");
    let before_bytes = fs::read(registry.metadata_path()).unwrap();
    let before_account = registry.account(PROVIDER, "work").unwrap();
    assert_eq!(before_account.state, StoredAccountState::Complete);
    assert_eq!(before_account.auth_kind, AuthKind::ApiKey);
    assert_eq!(
        before_account.material,
        StoredAccountMaterial::CredentialStore
    );

    let result = registry.begin_reauthenticate_with_lease_and_prepare(
        PROVIDER,
        "work",
        "Work",
        AuthKind::OAuth,
        StoredAccountMaterial::VendorHome,
        |_| Ok(()),
    );
    assert!(
        matches!(result, Err(Error::ConfigWrite { .. })),
        "re-authenticating a Complete ApiKey account as OAuth must fail closed"
    );
    assert_eq!(
        fs::read(registry.metadata_path()).unwrap(),
        before_bytes,
        "stored accounts file must remain untouched on disk"
    );
    assert_eq!(registry.account(PROVIDER, "work").unwrap(), before_account);
}

#[test]
fn complete_account_reauthentication_and_selected_use_lease_are_mutually_exclusive() {
    use std::time::{Duration, Instant};

    let directory = tempfile::tempdir().unwrap();
    let registry = StoredAccountRegistry::new(directory.path().join("accounts.json"));
    let store = Store::default();
    add(&registry, &store, "work");
    let selected = registry
        .select_complete_revision(PROVIDER, "work", None)
        .unwrap();

    // 1. While a launch holds a SelectedUseLease on a Complete account,
    //    begin_reauthenticate_with_lease_and_prepare must fail closed immediately
    //    with AccountAuthorityBusy.
    let (use_lease, _) = registry.acquire_selected_use_snapshot(&selected).unwrap();
    let start = Instant::now();
    let reauth_while_in_use = registry.begin_reauthenticate_with_lease_and_prepare(
        PROVIDER,
        "work",
        "Work",
        AuthKind::ApiKey,
        StoredAccountMaterial::CredentialStore,
        |_| Ok(()),
    );
    assert!(
        matches!(reauth_while_in_use, Err(Error::AccountAuthorityBusy { .. })),
        "re-authentication must fail closed while SelectedUseLease is held"
    );
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "re-authentication contention must return immediately"
    );
    drop(use_lease);

    // 2. While re-authentication holds its exclusive lease on a Complete account,
    //    acquire_selected_use_snapshot must fail closed immediately with
    //    AccountAuthorityBusy (never blocking or succeeding).
    let (updated, reauth_lease, ()) = registry
        .begin_reauthenticate_with_lease_and_prepare(
            PROVIDER,
            "work",
            "Work",
            AuthKind::ApiKey,
            StoredAccountMaterial::CredentialStore,
            |_| Ok(()),
        )
        .unwrap();
    let updated_binding = SelectedAccountBinding {
        provider_id: PROVIDER.to_owned(),
        account_id: updated.id.clone(),
        account_incarnation: updated.account_incarnation.clone(),
        selection_revision: selected.selection_revision,
    };
    let start = Instant::now();
    let launch_while_reauthing = registry.acquire_selected_use_snapshot(&updated_binding);
    assert!(
        matches!(
            launch_while_reauthing,
            Err(Error::AccountAuthorityBusy { .. })
        ),
        "SelectedUseLease must fail closed while Complete re-authentication lease is held"
    );
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "SelectedUseLease contention must return immediately without blocking"
    );

    // Once re-authentication finishes and drops its lease, launch succeeds again.
    drop(reauth_lease);
    let (_lease_after, account_after) = registry
        .acquire_selected_use_snapshot(&updated_binding)
        .unwrap();
    assert_eq!(
        account_after.account_incarnation,
        updated.account_incarnation
    );
}
