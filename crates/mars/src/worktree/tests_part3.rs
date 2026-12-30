    #[test]
    fn startup_reconciliation_prunes_only_exact_authenticated_missing_path_registration() {
        let temp = TempDir::new().expect("tempdir");
        let repo_path = temp.path().join("repo");
        let root = temp.path().join("worktrees");
        WorktreeManager::init_repository(&repo_path, "main").expect("init repo");
        let repo = crate::git_repository::open(&repo_path).expect("open repo");
        commit_readme(&repo).expect("initial commit");
        let manager = WorktreeManager::new(&repo_path);
        let lane = create_gc_worktree(&manager, "registered-missing", &root);
        fs::remove_dir_all(&lane.path).expect("remove registered path");

        let report = manager
            .lifecycle(WorktreeLifecycleOptions {
                apply: true,
                startup_reconcile: true,
                destructive_reconciliation: true,
                worktree_root: Some(root),
                ..WorktreeLifecycleOptions::default()
            })
            .expect("exact stale registration reconciliation");
        assert_eq!(report.reconciliation.pruned_registration_count, 1);
        assert_eq!(report.reconciliation.forgotten_record_count, 1);
        assert_eq!(
            report.reconciliation.entries[0].action,
            WorktreeReconciliationAction::PrunedRegistrationAndForgotRecord
        );
        assert!(repo.find_worktree(&lane.name).is_err());
        assert!(repo.find_branch(&lane.branch, BranchType::Local).is_ok());
    }

    #[test]
    fn startup_reconciliation_active_claim_preserves_registered_missing_path_state() {
        let temp = TempDir::new().expect("tempdir");
        let repo_path = temp.path().join("repo");
        let root = temp.path().join("worktrees");
        WorktreeManager::init_repository(&repo_path, "main").expect("init repo");
        let repo = crate::git_repository::open(&repo_path).expect("open repo");
        commit_readme(&repo).expect("initial commit");
        let manager = WorktreeManager::new(&repo_path);
        let lane = create_gc_worktree(&manager, "claimed-missing-path", &root);
        SyncStore::open(&repo_path)
            .expect("claims")
            .claim_paths(&lane.name, ["src"])
            .expect("claim lane");
        fs::remove_dir_all(&lane.path).expect("remove registered path");

        let report = manager
            .lifecycle(WorktreeLifecycleOptions {
                apply: true,
                startup_reconcile: true,
                destructive_reconciliation: true,
                worktree_root: Some(root),
                ..WorktreeLifecycleOptions::default()
            })
            .expect("claimed missing-path reconciliation");
        let entry = report
            .reconciliation
            .entries
            .iter()
            .find(|entry| entry.name == lane.name)
            .expect("claimed missing-path entry");
        assert_eq!(
            entry.state,
            WorktreeReconciliationState::RegisteredMissingPath
        );
        assert_eq!(entry.action, WorktreeReconciliationAction::Protected);
        assert!(entry.detail.contains("active durable claim"));
        assert!(repo.find_worktree(&lane.name).is_ok());
    }

    #[test]
    fn post_reap_prune_preserves_unrelated_stale_registration() {
        let temp = TempDir::new().expect("tempdir");
        let repo_path = temp.path().join("repo");
        let root = temp.path().join("worktrees");
        WorktreeManager::init_repository(&repo_path, "main").expect("init repo");
        let repo = crate::git_repository::open(&repo_path).expect("open repo");
        commit_readme(&repo).expect("initial commit");
        let manager = WorktreeManager::new(&repo_path);
        let selected = create_gc_worktree(&manager, "selected-stale", &root);
        let unrelated = create_gc_worktree(&manager, "unrelated-stale", &root);
        fs::remove_dir_all(&selected.path).expect("remove selected path");
        fs::remove_dir_all(&unrelated.path).expect("remove unrelated path");

        let report = prune_stale_worktree_registrations(
            &repo,
            &BTreeSet::from([selected.name.clone()]),
            true,
        )
        .expect("scoped prune");
        assert_eq!(report.stale_registration_count, 2);
        assert_eq!(report.pruned_registration_count, 1);
        assert_eq!(report.protected_registration_count, 1);
        assert!(repo.find_worktree(&selected.name).is_err());
        assert!(repo.find_worktree(&unrelated.name).is_ok());
    }

    fn commit_readme(repo: &Repository) -> Result<Oid> {
        let workdir = repo.workdir().context("test repo must have workdir")?;
        fs::write(workdir.join("README.md"), "# Test\n").context("write README")?;

        let mut index = repo.index().context("open index")?;
        index
            .add_path(Path::new("README.md"))
            .context("add README")?;
        index.write().context("write index")?;
        let tree_id = index.write_tree().context("write tree")?;
        let tree = repo.find_tree(tree_id).context("find tree")?;
        let signature =
            Signature::now("mars test", "mars-test@example.invalid").context("signature")?;
        repo.commit(
            Some("HEAD"),
            &signature,
            &signature,
            "initial commit",
            &tree,
            &[],
        )
        .context("commit")
    }

    fn commit_descendant(repo: &Repository, path: &str, contents: &str) -> Result<Oid> {
        let workdir = repo.workdir().context("test repo must have workdir")?;
        fs::write(workdir.join(path), contents).context("write descendant contents")?;
        let mut index = repo.index().context("open index")?;
        index.add_path(Path::new(path)).context("add path")?;
        index.write().context("write index")?;
        let tree_id = index.write_tree().context("write tree")?;
        let tree = repo.find_tree(tree_id).context("find tree")?;
        let parent = repo
            .head()
            .context("find parent HEAD")?
            .peel_to_commit()
            .context("peel parent commit")?;
        let signature =
            Signature::now("mars test", "mars-test@example.invalid").context("signature")?;
        repo.commit(
            Some("HEAD"),
            &signature,
            &signature,
            "descendant commit",
            &tree,
            &[&parent],
        )
        .context("commit descendant")
    }

    #[cfg(unix)]
    #[test]
    fn managed_registry_admission_handles_8_16_32_concurrent_threads_without_timeouts() {
        for workers in [8_usize, 16, 32] {
            let temp = TempDir::new().expect("tempdir");
            let state_root =
                SafeRoot::open_or_create(temp.path().join("state")).expect("open state root");
            let lock_path = state_root
                .direct_child("managed_worktrees.lock")
                .expect("lock path");
            let before = crate::safe_state::kernel_lock_telemetry_snapshot();
            let completed = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let barrier = Arc::new(std::sync::Barrier::new(workers));
            std::thread::scope(|scope| {
                let mut handles = Vec::with_capacity(workers);
                for _ in 0..workers {
                    let barrier = Arc::clone(&barrier);
                    let completed = Arc::clone(&completed);
                    let state_root_ref = &state_root;
                    let lock_path_ref = &lock_path;
                    handles.push(scope.spawn(move || -> Result<()> {
                        barrier.wait();
                        let deadline = Instant::now() + Duration::from_secs(15);
                        let admission = managed_registry_admission_queue(state_root_ref)?;
                        let _permit = admission.acquire(deadline, lock_path_ref)?;
                        let remaining = managed_registry_lock_remaining(deadline)
                            .context("admission consumed full deadline")?;
                        let lock = KernelStateLock::acquire_direct_with_timeout(
                            state_root_ref,
                            "managed_worktrees.lock",
                            remaining,
                        )?;
                        drop(lock);
                        completed.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        Ok(())
                    }));
                }
                for handle in handles {
                    handle
                        .join()
                        .expect("admission concurrency worker panicked")
                        .unwrap_or_else(|error| {
                            panic!("admission worker failed at concurrency {workers}: {error:#}")
                        });
                }
            });
            assert_eq!(
                completed.load(std::sync::atomic::Ordering::SeqCst),
                workers,
                "every worker must acquire and release managed_worktrees.lock without timeout at concurrency {workers}"
            );
            let delta = crate::safe_state::kernel_lock_telemetry_snapshot().delta_since(&before);
            assert!(delta.managed_worktrees.acquisitions >= workers as u64);
        }
    }

    #[cfg(unix)]
    #[test]
    fn concurrent_8_16_32_materialize_worktrees_preserve_isolation_and_zero_timeouts() {
        for workers in [8_usize, 16, 32] {
            let temp = TempDir::new().expect("tempdir");
            let repo_path = temp.path().join("repo");
            let wt_root_path = temp.path().join("worktrees");
            WorktreeManager::init_repository(&repo_path, "main").expect("init repo");
            let repo = crate::git_repository::open(&repo_path).expect("open repo");
            let base_oid = commit_readme(&repo).expect("initial commit");
            let commit = repo.find_commit(base_oid).expect("find commit");
            for idx in 0..workers {
                repo.branch(&format!("mars/lane-{idx}"), &commit, false)
                    .expect("create branch");
            }
            drop(commit);
            drop(repo);

            let wt_root = SafeRoot::open_or_create_managed(&wt_root_path).expect("worktree root");
            let completed = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let barrier = Arc::new(std::sync::Barrier::new(workers));
            std::thread::scope(|scope| {
                let mut handles = Vec::with_capacity(workers);
                for idx in 0..workers {
                    let barrier = Arc::clone(&barrier);
                    let completed = Arc::clone(&completed);
                    let repo_path = repo_path.clone();
                    let wt_root_path = wt_root_path.clone();
                    let wt_root_ref = &wt_root;
                    handles.push(scope.spawn(move || -> Result<()> {
                        let name = format!("lane-{idx}");
                        let branch = format!("mars/{name}");
                        let stage_dir = wt_root_path.join(format!("stage-{idx}"));
                        fs::create_dir_all(&stage_dir)?;
                        let staging_path = stage_dir.join(&name);
                        barrier.wait();
                        let thread_repo = crate::git_repository::open(&repo_path)?;
                        let _backend = materialize::materialize_staged_worktree(
                            &thread_repo,
                            wt_root_ref,
                            &name,
                            &branch,
                            base_oid,
                            &staging_path,
                            false,
                            materialize::WorktreeMaterializationMode::Auto,
                        )?;
                        let linked = crate::git_repository::open(&staging_path)?;
                        let statuses = linked.statuses(None)?;
                        if !statuses.is_empty() {
                            bail!("materialized lane '{name}' was not clean");
                        }
                        fs::write(
                            staging_path.join("README.md"),
                            format!("# Lane {idx} isolated mutation\n"),
                        )?;
                        let diff = linked.diff_index_to_workdir(None, None)?;
                        if diff.deltas().len() != 1 {
                            bail!("lane '{name}' diff recapture count mismatch");
                        }
                        completed.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        Ok(())
                    }));
                }
                for handle in handles {
                    handle
                        .join()
                        .expect("materialize concurrency worker panicked")
                        .unwrap_or_else(|error| {
                            panic!("materialize worker failed at concurrency {workers}: {error:#}")
                        });
                }
            });
            assert_eq!(
                completed.load(std::sync::atomic::Ordering::SeqCst),
                workers,
                "all {workers} materialization workers must finish without lock timeout"
            );
            assert_eq!(
                fs::read_to_string(repo_path.join("README.md")).expect("primary README"),
                "# Test\n",
                "primary worktree must remain untouched after {workers}-way materialization"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn concurrent_managed_worktree_lifecycle_8_16_32_completes_with_zero_lock_timeouts() {
        for workers in [8_usize, 16, 32] {
            let temp = TempDir::new().expect("tempdir");
            let repo_path = temp.path().join("repo");
            let worktree_root = temp.path().join("worktrees");
            WorktreeManager::init_repository(&repo_path, "main").expect("init repo");
            let repo = crate::git_repository::open(&repo_path).expect("open repo");
            commit_readme(&repo).expect("initial commit");
            drop(repo);

            let before = crate::safe_state::kernel_lock_telemetry_snapshot();
            let completed = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let barrier = Arc::new(std::sync::Barrier::new(workers));
            std::thread::scope(|scope| {
                let mut handles = Vec::with_capacity(workers);
                for index in 0..workers {
                    let barrier = Arc::clone(&barrier);
                    let completed = Arc::clone(&completed);
                    let repo_path = repo_path.clone();
                    let worktree_root = worktree_root.clone();
                    handles.push(scope.spawn(move || -> Result<()> {
                        let agent_id = format!("stress-{workers}-{index}");
                        let manager = WorktreeManager::new(&repo_path);
                        barrier.wait();
                        let created = manager.create_for_test(WorktreeCreateOptions {
                            agent_id: agent_id.clone(),
                            branch: None,
                            base: None,
                            worktree_root: Some(worktree_root),
                        })?;
                        let listed = manager.list_managed_verified()?;
                        if !listed.iter().any(|record| record.name == created.name) {
                            bail!("created lane '{}' missing from list_managed_verified", created.name);
                        }
                        manager.remove(&agent_id, true, true)?;
                        completed.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        Ok(())
                    }));
                }
                let mut failures = Vec::new();
                for (index, handle) in handles.into_iter().enumerate() {
                    match handle.join() {
                        Ok(Ok(())) => {}
                        Ok(Err(error)) => {
                            failures.push(format!("worker {index}: {error:#}"));
                        }
                        Err(payload) => {
                            let detail = payload
                                .downcast_ref::<&str>()
                                .copied()
                                .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
                                .unwrap_or("<non-string panic>");
                            failures.push(format!("worker {index} panicked: {detail}"));
                        }
                    }
                }
                if !failures.is_empty() {
                    panic!(
                        "managed worktree lifecycle failed at concurrency {workers} ({} worker failure(s)):\n{}",
                        failures.len(),
                        failures.join("\n")
                    );
                }
            });

            assert_eq!(
                completed.load(std::sync::atomic::Ordering::SeqCst),
                workers,
                "all {workers} managed worktree lifecycle workers must complete without lock timeouts"
            );
            let delta = crate::safe_state::kernel_lock_telemetry_snapshot().delta_since(&before);
            assert!(
                delta.managed_worktrees.acquisitions >= (workers as u64) * 3,
                "expected lock telemetry for {workers}-way lifecycle"
            );
            let final_listed = WorktreeManager::new(&repo_path)
                .list_managed_verified()
                .expect("final list");
            assert!(
                final_listed.is_empty(),
                "all {workers} stress lanes must be retired cleanly"
            );
            let final_pending = WorktreeManager::new(&repo_path)
                .pending_operations()
                .expect("final pending ops");
            assert!(
                final_pending.is_empty(),
                "no pending operations may remain after {workers}-way stress"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn simulated_crash_between_phase1_reservation_and_phase2_activation_recovers_cleanly() {
        let temp = TempDir::new().expect("tempdir");
        let repo_path = temp.path().join("repo");
        let worktree_root = temp.path().join("worktrees");
        WorktreeManager::init_repository(&repo_path, "main").expect("init repo");
        let repo = crate::git_repository::open(&repo_path).expect("open repo");
        commit_readme(&repo).expect("initial commit");

        // Abort inside the off-lock checkout gap right after Phase 1 persisted
        // `CreatePrepared` and dropped `managed_worktrees.lock`, simulating a
        // crash before Phase 2 activation.
        let repo_path_crash = repo_path.clone();
        let worktree_root_crash = worktree_root.clone();
        let crash_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            set_create_checkout_gap_hook(|| {
                panic!("simulated crash between phase 1 reservation and phase 2 activation");
            });
            let _ = WorktreeManager::new(&repo_path_crash).create_for_test(WorktreeCreateOptions {
                agent_id: "crashed-phase1".to_string(),
                branch: None,
                base: None,
                worktree_root: Some(worktree_root_crash),
            });
        }));
        assert!(crash_result.is_err(), "simulated crash must unwind");

        // Verify the Phase 1 reservation survived durably in `CreatePrepared`.
        let pending = WorktreeManager::new(&repo_path)
            .pending_operations()
            .expect("pending ops after crash");
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].name, "crashed-phase1");
        assert_eq!(pending[0].kind, "create");
        assert_eq!(pending[0].phase, "create_prepared");

        // Subsequent operation must cleanly recover and retire the crashed Phase 1
        // reservation, staging directory, and MARS-owned branch.
        let recovered_peer = WorktreeManager::new(&repo_path)
            .create_for_test(WorktreeCreateOptions {
                agent_id: "post-crash-peer".to_string(),
                branch: None,
                base: None,
                worktree_root: Some(worktree_root.clone()),
            })
            .expect("peer create must recover crashed phase 1 reservation");
        assert_eq!(recovered_peer.name, "post-crash-peer");
        let pending_after = WorktreeManager::new(&repo_path)
            .pending_operations()
            .expect("pending ops after recovery");
        assert!(pending_after.is_empty());
        assert!(!worktree_root.join("crashed-phase1").exists());
        assert!(repo
            .find_branch("mars/crashed-phase1", BranchType::Local)
            .is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn remove_off_lock_gap_allows_peer_progress_and_recovers_simulated_crash() {
        let temp = TempDir::new().expect("tempdir");
        let repo_path = temp.path().join("repo");
        let worktree_root = temp.path().join("worktrees");
        WorktreeManager::init_repository(&repo_path, "main").expect("init repo");
        let repo = crate::git_repository::open(&repo_path).expect("open repo");
        commit_readme(&repo).expect("initial commit");

        let manager = WorktreeManager::new(&repo_path);
        manager
            .create_for_test(WorktreeCreateOptions {
                agent_id: "remove-owner".to_string(),
                branch: None,
                base: None,
                worktree_root: Some(worktree_root.clone()),
            })
            .expect("create remove-owner");

        // Part A: While `remove-owner` is in off-lock deletion (holding only its
        // per-incarnation removal lease), `managed_worktrees.lock` is free and
        // a peer can create, list, and remove without blocking.
        let peer_ran = Arc::new(std::sync::atomic::AtomicBool::new(false));
        set_remove_off_lock_gap_hook({
            let repo_path = repo_path.clone();
            let worktree_root = worktree_root.clone();
            let peer_ran = Arc::clone(&peer_ran);
            move || {
                let peer_mgr = WorktreeManager::new(&repo_path);
                // Concurrent remove of the SAME lane must fail closed.
                let dup_err = peer_mgr
                    .remove("remove-owner", true, true)
                    .expect_err("duplicate remove during off-lock gap must fail closed");
                assert!(
                    dup_err.to_string().contains("in-progress remove operation"),
                    "unexpected duplicate remove error: {dup_err:#}"
                );
                // Peer lifecycle on a disjoint lane must succeed immediately.
                let peer = peer_mgr
                    .create_for_test(WorktreeCreateOptions {
                        agent_id: "remove-peer".to_string(),
                        branch: None,
                        base: None,
                        worktree_root: Some(worktree_root),
                    })
                    .expect("peer create during remove off-lock gap");
                let listed = peer_mgr
                    .list_managed_verified()
                    .expect("peer list during remove off-lock gap");
                assert!(listed.iter().any(|record| record.name == peer.name));
                assert!(listed.iter().all(|record| record.name != "remove-owner"));
                peer_mgr
                    .remove("remove-peer", true, true)
                    .expect("peer remove during remove off-lock gap");
                peer_ran.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        });
        manager
            .remove("remove-owner", true, true)
            .expect("owner remove must finish cleanly");
        assert!(peer_ran.load(std::sync::atomic::Ordering::SeqCst));

        // Part B: Simulated crash inside the off-lock removal gap leaves
        // `MetadataQuarantined` durable; the next operation recovers it cleanly.
        manager
            .create_for_test(WorktreeCreateOptions {
                agent_id: "remove-crash".to_string(),
                branch: None,
                base: None,
                worktree_root: Some(worktree_root.clone()),
            })
            .expect("create remove-crash");
        let repo_path_crash = repo_path.clone();
        let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            set_remove_off_lock_gap_hook(|| {
                panic!("simulated crash during off-lock quarantine tree deletion");
            });
            let _ = WorktreeManager::new(&repo_path_crash).remove("remove-crash", true, true);
        }));
        assert!(crashed.is_err(), "simulated remove crash must unwind");

        let pending = manager
            .pending_operations()
            .expect("pending ops after remove crash");
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].name, "remove-crash");
        assert_eq!(pending[0].phase, "metadata_quarantined");

        // Trigger recovery via a fresh peer create.
        let survivor = manager
            .create_for_test(WorktreeCreateOptions {
                agent_id: "remove-crash-survivor".to_string(),
                branch: None,
                base: None,
                worktree_root: Some(worktree_root),
            })
            .expect("peer create must recover crashed off-lock remove");
        assert_eq!(survivor.name, "remove-crash-survivor");
        assert!(manager
            .pending_operations()
            .expect("pending ops after recovery")
            .is_empty());
        assert!(repo
            .find_branch("mars/remove-crash", BranchType::Local)
            .is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn list_managed_verified_off_lock_fails_closed_on_tampered_worktree() {
        let temp = TempDir::new().expect("tempdir");
        let repo_path = temp.path().join("repo");
        let worktree_root = temp.path().join("worktrees");
        WorktreeManager::init_repository(&repo_path, "main").expect("init repo");
        let repo = crate::git_repository::open(&repo_path).expect("open repo");
        commit_readme(&repo).expect("initial commit");

        let manager = WorktreeManager::new(&repo_path);
        let lane = manager
            .create_for_test(WorktreeCreateOptions {
                agent_id: "tamper-list".to_string(),
                branch: None,
                base: None,
                worktree_root: Some(worktree_root),
            })
            .expect("create lane");
        fs::remove_dir_all(&lane.path).expect("tamper by deleting worktree path");

        manager
            .list_managed_verified()
            .expect_err("off-lock verification must still fail closed on tampering");
    }

    #[cfg(unix)]
    #[test]
    fn create_rejects_primary_branch_and_branches_reserved_by_pending_operations() {
        let temp = TempDir::new().expect("tempdir");
        let repo_path = temp.path().join("repo");
        let worktree_root = temp.path().join("worktrees");
        WorktreeManager::init_repository(&repo_path, "main").expect("init repo");
        let repo = crate::git_repository::open(&repo_path).expect("open repo");
        commit_readme(&repo).expect("initial commit");

        let manager = WorktreeManager::new(&repo_path);

        // 1. Creating a managed worktree targeting primary branch `main` must fail closed.
        let main_err = manager
            .create_for_test(WorktreeCreateOptions {
                agent_id: "primary-conflict".to_string(),
                branch: Some("main".to_string()),
                base: None,
                worktree_root: Some(worktree_root.clone()),
            })
            .expect_err("must reject creating a lane on primary checked-out branch 'main'");
        assert!(
            main_err.to_string().contains("primary worktree"),
            "unexpected error for main checkout: {main_err:#}"
        );

        // 2. While `lane-create-owner` is in its off-lock create gap, another
        //    lane targeting the same branch must be rejected as reserved.
        let create_conflict_checked = Arc::new(std::sync::atomic::AtomicBool::new(false));
        set_create_checkout_gap_hook({
            let repo_path = repo_path.clone();
            let worktree_root = worktree_root.clone();
            let create_conflict_checked = Arc::clone(&create_conflict_checked);
            move || {
                let err = WorktreeManager::new(&repo_path)
                    .create_for_test(WorktreeCreateOptions {
                        agent_id: "branch-racer-create".to_string(),
                        branch: Some("mars/lane-create-owner".to_string()),
                        base: None,
                        worktree_root: Some(worktree_root),
                    })
                    .expect_err("peer create targeting pending-create branch must fail closed");
                assert!(
                    err.to_string()
                        .contains("reserved by an in-progress create operation"),
                    "unexpected pending-create branch conflict error: {err:#}"
                );
                create_conflict_checked.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        });
        let created = manager
            .create_for_test(WorktreeCreateOptions {
                agent_id: "lane-create-owner".to_string(),
                branch: None,
                base: None,
                worktree_root: Some(worktree_root.clone()),
            })
            .expect("create lane-create-owner");
        assert!(create_conflict_checked.load(std::sync::atomic::Ordering::SeqCst));

        // 3. While `lane-create-owner` is active, another lane targeting its
        //    checked-out branch must be rejected.
        let checked_out_err = manager
            .create_for_test(WorktreeCreateOptions {
                agent_id: "branch-racer-active".to_string(),
                branch: Some(created.branch.clone()),
                base: None,
                worktree_root: Some(worktree_root.clone()),
            })
            .expect_err("peer create targeting already checked-out branch must fail closed");
        assert!(
            checked_out_err
                .to_string()
                .contains("currently checked out in linked worktree"),
            "unexpected active-branch conflict error: {checked_out_err:#}"
        );

        // 4. While `lane-create-owner` is in its off-lock remove gap (before
        //    branch deletion finishes), a peer targeting that branch must be
        //    rejected as reserved by the in-progress remove operation.
        let remove_conflict_checked = Arc::new(std::sync::atomic::AtomicBool::new(false));
        set_remove_off_lock_gap_hook({
            let repo_path = repo_path.clone();
            let worktree_root = worktree_root.clone();
            let branch = created.branch.clone();
            let remove_conflict_checked = Arc::clone(&remove_conflict_checked);
            move || {
                let err = WorktreeManager::new(&repo_path)
                    .create_for_test(WorktreeCreateOptions {
                        agent_id: "branch-racer-remove".to_string(),
                        branch: Some(branch),
                        base: None,
                        worktree_root: Some(worktree_root),
                    })
                    .expect_err("peer create targeting pending-remove branch must fail closed");
                assert!(
                    err.to_string()
                        .contains("reserved by an in-progress remove operation"),
                    "unexpected pending-remove branch conflict error: {err:#}"
                );
                remove_conflict_checked.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        });
        manager
            .remove("lane-create-owner", true, true)
            .expect("remove lane-create-owner");
        assert!(remove_conflict_checked.load(std::sync::atomic::Ordering::SeqCst));
        assert!(repo
            .find_branch(&created.branch, BranchType::Local)
            .is_err());
    }

    #[cfg(unix)]
    #[test]
    fn retire_run_lane_and_gc_run_filesystem_deletion_off_lock_allowing_peer_progress() {
        let temp = TempDir::new().expect("tempdir");
        let repo_path = temp.path().join("repo");
        let worktree_root = temp.path().join("worktrees");
        WorktreeManager::init_repository(&repo_path, "main").expect("init repo");
        let repo = crate::git_repository::open(&repo_path).expect("open repo");
        commit_readme(&repo).expect("initial commit");

        let manager = WorktreeManager::new(&repo_path);

        // Part A: `retire_run_lane` drops `managed_worktrees.lock` before
        // recursive filesystem deletion so a peer can create, list, and remove
        // a disjoint lane concurrently without blocking.
        let (retire_record, retire_incarnation) = manager
            .create_for_test_with_incarnation(WorktreeCreateOptions {
                agent_id: "retire-offlock-owner".to_string(),
                branch: None,
                base: None,
                worktree_root: Some(worktree_root.clone()),
            })
            .expect("create retire-offlock-owner");
        let retire_peer_ran = Arc::new(std::sync::atomic::AtomicBool::new(false));
        set_remove_off_lock_gap_hook({
            let repo_path = repo_path.clone();
            let worktree_root = worktree_root.clone();
            let retire_peer_ran = Arc::clone(&retire_peer_ran);
            move || {
                let peer_mgr = WorktreeManager::new(&repo_path);
                let peer = peer_mgr
                    .create_for_test(WorktreeCreateOptions {
                        agent_id: "retire-offlock-peer".to_string(),
                        branch: None,
                        base: None,
                        worktree_root: Some(worktree_root),
                    })
                    .expect("peer create must proceed while retire_run_lane deletes off-lock");
                let listed = peer_mgr
                    .list_managed_verified()
                    .expect("peer list must proceed while retire_run_lane deletes off-lock");
                assert!(listed.iter().any(|record| record.name == peer.name));
                assert!(listed
                    .iter()
                    .all(|record| record.name != "retire-offlock-owner"));
                peer_mgr
                    .remove("retire-offlock-peer", true, true)
                    .expect("peer remove must proceed while retire_run_lane deletes off-lock");
                retire_peer_ran.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        });
        let outcome = manager
            .retire_run_lane(RunLaneRetirementRequest {
                incarnation: retire_incarnation,
                integration_ref: None,
            })
            .expect("retire_run_lane must succeed");
        assert_eq!(
            outcome.status,
            RunLaneRetirementStatus::Retired,
            "expected retire_run_lane to retire lane, got: {outcome:?}"
        );
        assert!(retire_peer_ran.load(std::sync::atomic::Ordering::SeqCst));
        assert!(!retire_record.path.exists());
        assert!(repo
            .find_branch(&retire_record.branch, BranchType::Local)
            .is_err());

        // Part B: GC removal drops `managed_worktrees.lock` before recursive
        // filesystem deletion so a peer can create, list, and remove a disjoint
        // lane concurrently without blocking.
        let gc_record = manager
            .create_for_test(WorktreeCreateOptions {
                agent_id: "gc-offlock-owner".to_string(),
                branch: None,
                base: None,
                worktree_root: Some(worktree_root.clone()),
            })
            .expect("create gc-offlock-owner");
        let gc_peer_ran = Arc::new(std::sync::atomic::AtomicBool::new(false));
        set_remove_off_lock_gap_hook({
            let repo_path = repo_path.clone();
            let worktree_root = worktree_root.clone();
            let gc_peer_ran = Arc::clone(&gc_peer_ran);
            move || {
                let peer_mgr = WorktreeManager::new(&repo_path);
                let peer = peer_mgr
                    .create_for_test(WorktreeCreateOptions {
                        agent_id: "gc-offlock-peer".to_string(),
                        branch: None,
                        base: None,
                        worktree_root: Some(worktree_root),
                    })
                    .expect("peer create must proceed while GC deletes off-lock");
                let listed = peer_mgr
                    .list_managed_verified()
                    .expect("peer list must proceed while GC deletes off-lock");
                assert!(listed.iter().any(|record| record.name == peer.name));
                assert!(listed.iter().all(|record| record.name != "gc-offlock-owner"));
                peer_mgr
                    .remove("gc-offlock-peer", true, true)
                    .expect("peer remove must proceed while GC deletes off-lock");
                gc_peer_ran.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        });
        let report = manager
            .gc(WorktreeGcOptions {
                worktree_root: Some(worktree_root),
                dry_run: false,
                remove_targets: false,
                targets_only: false,
                retention: WorktreeRetentionPolicy {
                    max_count: Some(0),
                    ..WorktreeRetentionPolicy::default()
                },
                allowed_untracked_paths: Vec::new(),
                exclude_agent_id: None,
                candidate_agent_ids: Some(BTreeSet::from(["gc-offlock-owner".to_string()])),
                merged_into_reference: None,
                superseded_by_agent_id: BTreeMap::new(),
                machine_global_retention: None,
            })
            .expect("GC off-lock removal must succeed");
        assert_eq!(report.removed_count, 1);
        assert!(gc_peer_ran.load(std::sync::atomic::Ordering::SeqCst));
        assert!(!gc_record.path.exists());
        assert!(manager
            .pending_operations()
            .expect("final pending ops")
            .is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn gc_and_reserved_child_check_skip_leftover_reflink_probe_temp_files() {
        let temp = TempDir::new().expect("tempdir");
        let repo_path = temp.path().join("repo");
        let worktree_root = temp.path().join("worktrees");
        WorktreeManager::init_repository(&repo_path, "main").expect("init repo");
        let repo = crate::git_repository::open(&repo_path).expect("open repo");
        commit_readme(&repo).expect("initial commit");
        let _root_guard = SafeRoot::open_or_create_managed(&worktree_root).expect("wt root");

        // Names exceed MAX_AGENT_ID_BYTES (64), matching real `random_temp_name` output.
        let leftover_src =
            ".mars-reflink-probe-src.12345678901234567890-98765432109876543210.tmp";
        let leftover_dst =
            ".mars-reflink-probe-dst.12345678901234567890-98765432109876543210.tmp";
        assert!(leftover_src.len() > MAX_AGENT_ID_BYTES);
        assert!(is_reserved_worktree_root_child(leftover_src));
        assert!(is_reserved_worktree_root_child(leftover_dst));
        assert!(!is_reserved_worktree_root_child(
            "..mars-reflink-probe-src.123-456.tmp"
        ));

        let src_path = worktree_root.join(leftover_src);
        let dst_path = worktree_root.join(leftover_dst);
        fs::write(&src_path, b"x").expect("write leftover src probe");
        fs::write(&dst_path, b"x").expect("write leftover dst probe");

        let mut report = WorktreeGcReport {
            dry_run: true,
            remove_targets: false,
            targets_only: false,
            max_age_seconds: None,
            max_count: None,
            max_total_bytes: None,
            allowed_untracked_paths: Vec::new(),
            considered_count: 0,
            removed_count: 0,
            protected_count: 0,
            retained_count: 0,
            target_removed_count: 0,
            orphan_removed_count: 0,
            apparent_considered_bytes: 0,
            estimated_reclaimable_bytes: 0,
            estimated_reclaimed_bytes: 0,
            entries: Vec::new(),
        };
        prune_unregistered_worktree_directories(
            &repo,
            &worktree_root,
            &BTreeSet::new(),
            true,
            None,
            &mut report,
        )
        .expect("orphan GC scan must skip leftover .mars-reflink-probe-*.tmp files");
        assert_eq!(report.orphan_removed_count, 0);
        assert!(report.entries.is_empty());
        assert!(src_path.is_file() && dst_path.is_file());

        let manager = WorktreeManager::new(&repo_path);
        let gc_report = manager
            .gc(WorktreeGcOptions {
                worktree_root: Some(worktree_root),
                dry_run: true,
                remove_targets: false,
                targets_only: false,
                retention: WorktreeRetentionPolicy::default(),
                allowed_untracked_paths: Vec::new(),
                exclude_agent_id: None,
                candidate_agent_ids: None,
                merged_into_reference: None,
                superseded_by_agent_id: BTreeMap::new(),
                machine_global_retention: None,
            })
            .expect("WorktreeManager::gc must skip leftover .mars-reflink-probe-*.tmp files");
        assert_eq!(gc_report.orphan_removed_count, 0);
        assert!(src_path.is_file() && dst_path.is_file());
    }

    #[cfg(unix)]
    #[test]
    fn compare_and_delete_local_branch_refuses_branch_checked_out_elsewhere() {
        let temp = TempDir::new().expect("tempdir");
        let repo_path = temp.path().join("repo");
        WorktreeManager::init_repository(&repo_path, "main").expect("init repo");
        let repo = crate::git_repository::open(&repo_path).expect("open repo");
        let oid = commit_readme(&repo).expect("initial commit");
        let commit = repo.find_commit(oid).expect("find commit");
        repo.branch("mars/checked-out-guard", &commit, false)
            .expect("create guarded branch");

        // Primary worktree checked out on branch -> must refuse deletion and preserve branch.
        repo.set_head("refs/heads/mars/checked-out-guard")
            .expect("point primary HEAD at guarded branch");
        let primary_err = compare_and_delete_local_branch(
            &repo,
            "mars/checked-out-guard",
            oid,
            false,
            "managed worktree removal",
        )
        .expect_err("must refuse deleting branch checked out in primary worktree");
        repo.set_head("refs/heads/main")
            .expect("restore primary HEAD");
        assert!(
            primary_err.to_string().contains("primary worktree"),
            "unexpected primary checkout error: {primary_err:#}"
        );
        assert!(repo
            .find_branch("mars/checked-out-guard", BranchType::Local)
            .is_ok());

        // Linked worktree checked out on branch -> must refuse deletion and preserve branch.
        let linked_path = temp.path().join("linked-wt");
        let branch_ref = repo
            .find_branch("mars/checked-out-guard", BranchType::Local)
            .expect("reopen branch")
            .into_reference();
        let mut add_opts = git2::WorktreeAddOptions::new();
        add_opts.reference(Some(&branch_ref));
        repo.worktree("linked-guard", &linked_path, Some(&add_opts))
            .expect("add linked worktree");
        let linked_err = compare_and_delete_local_branch(
            &repo,
            "mars/checked-out-guard",
            oid,
            false,
            "managed worktree removal",
        )
        .expect_err("must refuse deleting branch checked out in linked worktree");
        assert!(
            linked_err
                .to_string()
                .contains("linked worktree 'linked-guard'"),
            "unexpected linked checkout error: {linked_err:#}"
        );
        assert!(repo
            .find_branch("mars/checked-out-guard", BranchType::Local)
            .is_ok());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn retire_run_lane_preserves_lane_when_dirtiness_or_branch_state_changes_after_preflight() {
        let temp = TempDir::new().expect("tempdir");
        let repo_path = temp.path().join("repo");
        let worktree_root = temp.path().join("worktrees");
        WorktreeManager::init_repository(&repo_path, "main").expect("init repo");
        let repo = crate::git_repository::open(&repo_path).expect("open repo");
        let base_oid = commit_readme(&repo).expect("initial commit");

        let manager = WorktreeManager::new(&repo_path);

        // 1. Untracked file created after preflight before quarantine -> preserved as DirtyWorktree.
        let (untracked_lane, untracked_inc) = manager
            .create_for_test_with_incarnation(WorktreeCreateOptions {
                agent_id: "retire-late-untracked".to_string(),
                branch: None,
                base: None,
                worktree_root: Some(worktree_root.clone()),
            })
            .expect("create retire-late-untracked");
        let late_file = untracked_lane.path.join("late-untracked.txt");
        set_remove_pre_quarantine_hook({
            let late_file = late_file.clone();
            move || {
                fs::write(&late_file, "unsaved work\n").expect("write late untracked file");
            }
        });
        let outcome = manager
            .retire_run_lane(RunLaneRetirementRequest {
                incarnation: untracked_inc,
                integration_ref: None,
            })
            .expect("retire_run_lane must fail closed without error");
        assert_eq!(outcome.status, RunLaneRetirementStatus::Preserved);
        assert_eq!(outcome.reason, Some(RunLanePreservationReason::DirtyWorktree));
        assert!(late_file.is_file(), "late untracked file must be preserved");
        assert!(repo
            .find_branch(&untracked_lane.branch, BranchType::Local)
            .is_ok());
        assert!(manager.pending_operations().expect("pending").is_empty());

        // 2. Modified tracked file after preflight before quarantine -> preserved as DirtyWorktree.
        let (modified_lane, modified_inc) = manager
            .create_for_test_with_incarnation(WorktreeCreateOptions {
                agent_id: "retire-late-modified".to_string(),
                branch: None,
                base: None,
                worktree_root: Some(worktree_root.clone()),
            })
            .expect("create retire-late-modified");
        let tracked_readme = modified_lane.path.join("README.md");
        set_remove_pre_quarantine_hook({
            let tracked_readme = tracked_readme.clone();
            move || {
                fs::write(&tracked_readme, "# modified after preflight\n")
                    .expect("modify tracked file");
            }
        });
        let outcome = manager
            .retire_run_lane(RunLaneRetirementRequest {
                incarnation: modified_inc,
                integration_ref: None,
            })
            .expect("retire_run_lane must fail closed on late tracked edit");
        assert_eq!(outcome.status, RunLaneRetirementStatus::Preserved);
        assert_eq!(outcome.reason, Some(RunLanePreservationReason::DirtyWorktree));
        assert_eq!(
            fs::read_to_string(&tracked_readme).expect("read preserved edit"),
            "# modified after preflight\n"
        );
        assert!(repo
            .find_branch(&modified_lane.branch, BranchType::Local)
            .is_ok());
        assert!(manager.pending_operations().expect("pending").is_empty());

        // 3. Branch checked out elsewhere after preflight before quarantine -> preserved.
        let (checked_out_lane, checked_out_inc) = manager
            .create_for_test_with_incarnation(WorktreeCreateOptions {
                agent_id: "retire-late-checkout".to_string(),
                branch: None,
                base: None,
                worktree_root: Some(worktree_root.clone()),
            })
            .expect("create retire-late-checkout");
        set_remove_pre_quarantine_hook({
            let repo_path = repo_path.clone();
            let branch = checked_out_lane.branch.clone();
            move || {
                let r = crate::git_repository::open(&repo_path).expect("reopen repo");
                // Use symbolic HEAD update (like `git checkout --ignore-other-worktrees`)
                // because libgit2's `set_head` refuses to target a branch already
                // checked out in a linked worktree.
                r.reference_symbolic(
                    "HEAD",
                    &format!("refs/heads/{branch}"),
                    true,
                    "simulate primary HEAD pointing at retiring branch",
                )
                .expect("point primary HEAD at retiring branch");
            }
        });
        let outcome = manager
            .retire_run_lane(RunLaneRetirementRequest {
                incarnation: checked_out_inc,
                integration_ref: None,
            })
            .expect("retire_run_lane must preserve when branch checked out elsewhere");
        repo.reference_symbolic("HEAD", "refs/heads/main", true, "restore primary HEAD")
            .expect("restore primary HEAD to main");
        assert_eq!(outcome.status, RunLaneRetirementStatus::Preserved);
        assert_eq!(
            outcome.reason,
            Some(RunLanePreservationReason::BranchCheckedOutElsewhere)
        );
        assert!(checked_out_lane.path.is_dir());
        assert!(repo
            .find_branch(&checked_out_lane.branch, BranchType::Local)
            .is_ok());
        assert!(manager.pending_operations().expect("pending").is_empty());

        // 4. Integration ref reset after preflight so branch is no longer an ancestor -> preserved.
        let (merged_lane, merged_inc) = manager
            .create_for_test_with_incarnation(WorktreeCreateOptions {
                agent_id: "retire-late-unmerged".to_string(),
                branch: None,
                base: None,
                worktree_root: Some(worktree_root),
            })
            .expect("create retire-late-unmerged");
        let lane_repo = crate::git_repository::open(&merged_lane.path).expect("open lane repo");
        let lane_tip = commit_descendant(&lane_repo, "README.md", "# lane commit\n")
            .expect("commit on lane");
        repo.reference(
            "refs/heads/integration-target",
            lane_tip,
            true,
            "simulate merged integration ref",
        )
        .expect("create integration ref");
        set_remove_pre_quarantine_hook({
            let repo_path = repo_path.clone();
            move || {
                let r = crate::git_repository::open(&repo_path).expect("reopen repo");
                r.reference(
                    "refs/heads/integration-target",
                    base_oid,
                    true,
                    "rewind integration ref after preflight",
                )
                .expect("rewind integration ref");
            }
        });
        let outcome = manager
            .retire_run_lane(RunLaneRetirementRequest {
                incarnation: merged_inc,
                integration_ref: Some("refs/heads/integration-target".to_string()),
            })
            .expect("retire_run_lane must preserve when integration ref rewinds");
        assert_eq!(outcome.status, RunLaneRetirementStatus::Preserved);
        assert_eq!(
            outcome.reason,
            Some(RunLanePreservationReason::IntegrationRefInvalidOrNotAncestor)
        );
        assert!(merged_lane.path.is_dir());
        assert!(repo
            .find_branch(&merged_lane.branch, BranchType::Local)
            .is_ok());
        assert!(manager.pending_operations().expect("pending").is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn gc_preserves_lane_when_dirtiness_appears_after_preflight() {
        let temp = TempDir::new().expect("tempdir");
        let repo_path = temp.path().join("repo");
        let worktree_root = temp.path().join("worktrees");
        WorktreeManager::init_repository(&repo_path, "main").expect("init repo");
        let repo = crate::git_repository::open(&repo_path).expect("open repo");
        commit_readme(&repo).expect("initial commit");

        let manager = WorktreeManager::new(&repo_path);

        // 1. Untracked file created after preflight before quarantine -> GC preserves lane.
        let untracked_lane = manager
            .create_for_test(WorktreeCreateOptions {
                agent_id: "gc-late-untracked".to_string(),
                branch: None,
                base: None,
                worktree_root: Some(worktree_root.clone()),
            })
            .expect("create gc-late-untracked");
        let late_file = untracked_lane.path.join("late-gc-untracked.txt");
        set_remove_pre_quarantine_hook({
            let late_file = late_file.clone();
            move || {
                fs::write(&late_file, "unsaved gc work\n").expect("write late untracked file");
            }
        });
        let report = manager
            .gc(WorktreeGcOptions {
                worktree_root: Some(worktree_root.clone()),
                dry_run: false,
                remove_targets: false,
                targets_only: false,
                retention: WorktreeRetentionPolicy {
                    max_count: Some(0),
                    ..WorktreeRetentionPolicy::default()
                },
                allowed_untracked_paths: Vec::new(),
                exclude_agent_id: None,
                candidate_agent_ids: Some(BTreeSet::from(["gc-late-untracked".to_string()])),
                merged_into_reference: None,
                superseded_by_agent_id: BTreeMap::new(),
                machine_global_retention: None,
            })
            .expect("GC must fail closed and preserve dirty lane");
        assert_eq!(report.removed_count, 0);
        assert_eq!(report.protected_count, 1);
        assert!(late_file.is_file(), "late untracked file must be preserved");
        assert!(manager.pending_operations().expect("pending").is_empty());

        // 2. Tracked file modified after preflight before quarantine -> GC preserves lane.
        let modified_lane = manager
            .create_for_test(WorktreeCreateOptions {
                agent_id: "gc-late-modified".to_string(),
                branch: None,
                base: None,
                worktree_root: Some(worktree_root.clone()),
            })
            .expect("create gc-late-modified");
        let tracked_readme = modified_lane.path.join("README.md");
        set_remove_pre_quarantine_hook({
            let tracked_readme = tracked_readme.clone();
            move || {
                fs::write(&tracked_readme, "# edited before gc quarantine\n")
                    .expect("modify tracked file");
            }
        });
        let report = manager
            .gc(WorktreeGcOptions {
                worktree_root: Some(worktree_root),
                dry_run: false,
                remove_targets: false,
                targets_only: false,
                retention: WorktreeRetentionPolicy {
                    max_count: Some(0),
                    ..WorktreeRetentionPolicy::default()
                },
                allowed_untracked_paths: Vec::new(),
                exclude_agent_id: None,
                candidate_agent_ids: Some(BTreeSet::from(["gc-late-modified".to_string()])),
                merged_into_reference: None,
                superseded_by_agent_id: BTreeMap::new(),
                machine_global_retention: None,
            })
            .expect("GC must fail closed on late tracked modification");
        assert_eq!(report.removed_count, 0);
        assert_eq!(report.protected_count, 1);
        assert_eq!(
            fs::read_to_string(&tracked_readme).expect("read preserved tracked file"),
            "# edited before gc quarantine\n"
        );
        assert!(manager.pending_operations().expect("pending").is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn explicit_remove_refuses_to_delete_branch_checked_out_elsewhere() {
        let temp = TempDir::new().expect("tempdir");
        let repo_path = temp.path().join("repo");
        let worktree_root = temp.path().join("worktrees");
        WorktreeManager::init_repository(&repo_path, "main").expect("init repo");
        let repo = crate::git_repository::open(&repo_path).expect("open repo");
        commit_readme(&repo).expect("initial commit");

        let manager = WorktreeManager::new(&repo_path);
        let lane = manager
            .create_for_test(WorktreeCreateOptions {
                agent_id: "explicit-branch-guard".to_string(),
                branch: None,
                base: None,
                worktree_root: Some(worktree_root),
            })
            .expect("create explicit-branch-guard");

        // Part A: Checked out in primary before `remove(..., true, true)` starts -> rejected before quarantine.
        // Use symbolic HEAD update (like `git checkout --ignore-other-worktrees`)
        // because libgit2's `set_head` refuses to target a branch already
        // checked out in a linked worktree.
        repo.reference_symbolic(
            "HEAD",
            &format!("refs/heads/{}", lane.branch),
            true,
            "simulate primary HEAD pointing at lane branch",
        )
        .expect("point primary HEAD at lane branch");
        let pre_err = manager
            .remove(&lane.name, true, true)
            .expect_err("explicit remove must refuse deleting branch checked out in primary");
        repo.reference_symbolic("HEAD", "refs/heads/main", true, "restore primary HEAD")
            .expect("restore primary HEAD");
        assert!(
            pre_err.to_string().contains("primary worktree"),
            "unexpected pre-quarantine error: {pre_err:#}"
        );
        assert!(lane.path.is_dir(), "worktree must remain intact");
        assert!(repo.find_branch(&lane.branch, BranchType::Local).is_ok());
        assert!(manager.pending_operations().expect("pending").is_empty());

        // Part B: Checked out in primary during the off-lock deletion gap -> Phase 2 branch deletion refuses and preserves branch.
        set_remove_off_lock_gap_hook({
            let repo_path = repo_path.clone();
            let branch = lane.branch.clone();
            move || {
                let r = crate::git_repository::open(&repo_path).expect("reopen repo");
                r.reference_symbolic(
                    "HEAD",
                    &format!("refs/heads/{branch}"),
                    true,
                    "simulate primary HEAD pointing at lane branch during off-lock gap",
                )
                .expect("point primary HEAD at lane branch during off-lock gap");
            }
        });
        let phase2_err = manager
            .remove(&lane.name, true, true)
            .expect_err("explicit remove Phase 2 must refuse deleting branch checked out in primary");
        repo.reference_symbolic("HEAD", "refs/heads/main", true, "restore primary HEAD")
            .expect("restore primary HEAD");
        assert!(
            phase2_err.to_string().contains("primary worktree"),
            "unexpected Phase 2 branch guard error: {phase2_err:#}"
        );
        assert!(
            repo.find_branch(&lane.branch, BranchType::Local).is_ok(),
            "branch checked out in primary must be preserved"
        );
    }

    #[cfg(unix)]
    #[test]
    fn managed_snapshot_rollover_interval_and_registry_lock_cache_preserve_invariants() {
        assert_eq!(MANAGED_SNAPSHOT_MAX_RECORDS, 4_096);
        assert_eq!(
            MANAGED_SNAPSHOT_MAX_RECORDS,
            ManagedSnapshotSpec::MAX_RECORDS as u64
        );
        assert_eq!(
            (ManagedSnapshotSpec::MAX_PHYSICAL_INSTANCES as u64) * MANAGED_SNAPSHOT_MAX_RECORDS,
            528_384
        );

        let temp = TempDir::new().expect("tempdir");
        let repo_path = temp.path().join("repo");
        WorktreeManager::init_repository(&repo_path, "main").expect("init repo");
        let repo = crate::git_repository::open(&repo_path).expect("open repo");
        let store = ManagedWorktreeRegistryStore::open(&repo).expect("open store");
        let lock = store.lock().expect("acquire managed_worktrees.lock");

        assert!(lock.cached_active_incarnation("lane-a").is_none());
        let empty = store.empty_registry();
        assert!(lock.cached_registry_matches(&empty).is_none());

        let mut incarnations = BTreeMap::new();
        incarnations.insert(
            "lane-a".to_string(),
            ManagedIncarnation {
                generation: 3,
                nonce: "a".repeat(64),
                active: true,
            },
        );
        incarnations.insert(
            "lane-inactive".to_string(),
            ManagedIncarnation {
                generation: 1,
                nonce: "b".repeat(64),
                active: false,
            },
        );
        lock.set_verified_cache(&empty, &incarnations);
        assert_eq!(lock.cached_registry_matches(&empty), Some(true));
        let mut mutated = empty.clone();
        mutated.checksum = "tampered".to_string();
        assert_eq!(lock.cached_registry_matches(&mutated), Some(false));
        assert_eq!(
            lock.cached_active_incarnation("lane-a")
                .expect("cache populated")
                .expect("lane-a active")
                .generation,
            3
        );
        assert_eq!(
            lock.cached_active_incarnation("lane-inactive"),
            Some(None),
            "inactive incarnation must not be returned as active"
        );
        assert_eq!(lock.cached_active_incarnation("lane-missing"), Some(None));

        // verify_authenticated_registry still verifies the live lock and rejects stale in-memory registries.
        store
            .verify_authenticated_registry(&lock, &empty)
            .expect("matching cached registry passes");
        let err = store
            .verify_authenticated_registry(&lock, &mutated)
            .expect_err("mutated registry must fail closed");
        assert!(err.to_string().contains("changed since"));

        lock.clear_verified_cache();
        assert!(lock.cached_registry_matches(&empty).is_none());
        assert!(lock.cached_active_incarnation("lane-a").is_none());
    }

    #[cfg(unix)]
    #[test]
    fn ensure_branch_not_checked_out_elsewhere_tolerates_transient_empty_head_and_rejects_persistent_corruption()
    {
        let temp = TempDir::new().expect("tempdir");
        let repo_path = temp.path().join("repo");
        let wt_root = temp.path().join("worktrees");
        WorktreeManager::init_repository(&repo_path, "main").expect("init repo");
        let repo = crate::git_repository::open(&repo_path).expect("open repo");
        let base_oid = commit_readme(&repo).expect("initial commit");
        let commit = repo.find_commit(base_oid).expect("find commit");
        repo.branch("mars/transient-lane", &commit, false)
            .expect("create transient branch");
        repo.branch("mars/other-lane", &commit, false)
            .expect("create other branch");

        let wt_path = wt_root.join("transient-lane");
        fs::create_dir_all(&wt_root).expect("create wt root");
        let branch_ref = repo
            .find_branch("mars/transient-lane", BranchType::Local)
            .expect("find branch")
            .into_reference();
        let mut add_opts = git2::WorktreeAddOptions::new();
        add_opts.reference(Some(&branch_ref));
        repo.worktree("transient-lane", &wt_path, Some(&add_opts))
            .expect("add linked worktree");

        let head_path = repo
            .commondir()
            .join("worktrees")
            .join("transient-lane")
            .join("HEAD");

        // 1. Simulate libgit2 `git_worktree_add` momentarily leaving a 0-byte
        //    `HEAD` file before flushing its symbolic target.
        fs::write(&head_path, b"").expect("truncate HEAD to simulate mid-write");
        let writer_head = head_path.clone();
        let writer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(25));
            fs::write(&writer_head, b"ref: refs/heads/mars/transient-lane\n")
                .expect("flush HEAD content");
        });
        ensure_branch_not_checked_out_elsewhere(
            &repo,
            "mars/other-lane",
            None,
            "worktree materialization",
        )
        .expect("transient 0-byte HEAD must retry cleanly for unrelated branch");
        writer.join().expect("writer thread");

        // 2. Once populated, checking the branch actually checked out in that
        //    linked worktree must still reject it.
        let checked_out_err = ensure_branch_not_checked_out_elsewhere(
            &repo,
            "mars/transient-lane",
            None,
            "worktree materialization",
        )
        .expect_err("must still reject branch checked out in linked worktree");
        assert!(
            checked_out_err
                .to_string()
                .contains("linked worktree 'transient-lane'"),
            "unexpected checked-out error: {checked_out_err:#}"
        );

        // 3. A persistently empty/corrupted HEAD must still fail closed after
        //    the bounded transient retry window expires.
        fs::write(&head_path, b"").expect("persistently corrupt HEAD");
        let corrupt_err = ensure_branch_not_checked_out_elsewhere(
            &repo,
            "mars/other-lane",
            None,
            "worktree materialization",
        )
        .expect_err("persistently empty HEAD must fail closed");
        assert!(
            corrupt_err
                .to_string()
                .contains("failed to inspect HEAD of linked worktree 'transient-lane'"),
            "unexpected persistent corruption error: {corrupt_err:#}"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn verified_snapshot_tail_fast_path_supports_multi_save_and_fails_closed_on_tamper() {
        let temp = TempDir::new().expect("tempdir");
        let repo_path = temp.path().join("repo");
        WorktreeManager::init_repository(&repo_path, "main").expect("init repo");
        let repo = crate::git_repository::open(&repo_path).expect("open repo");
        commit_readme(&repo).expect("initial commit");

        let store = ManagedWorktreeRegistryStore::open(&repo).expect("open store");
        let lock = store.lock().expect("acquire registry lock");
        let mut registry = store.load(&lock).expect("initial load");
        // Perform multiple consecutive saves inside a single unbroken lock hold
        // exercising `try_open_verified_tail`.
        for _ in 0..3 {
            store.save(&lock, &mut registry).expect("consecutive save");
        }
        // Corrupt `.head.json` on disk while still holding the lock; the next
        // save must fall back from verified-tail and fail closed on tamper.
        let snapshot_root = store.state_root.path().join(ManagedSnapshotSpec::ROOT_NAME);
        let mut corrupted_head = false;
        for entry in fs::read_dir(&snapshot_root).expect("read snapshot root") {
            let entry = entry.expect("entry");
            if entry.file_type().expect("type").is_dir() {
                let head_file = entry.path().join(ManagedSnapshotSpec::HEAD_FILE_NAME);
                if head_file.is_file() {
                    fs::write(&head_file, b"{\"corrupted\":true}\n")
                        .expect("tamper journal head");
                    corrupted_head = true;
                }
            }
        }
        assert!(corrupted_head, "expected to locate journal .head.json");
        store
            .save(&lock, &mut registry)
            .expect_err("tampered journal head must fail closed despite cached verified tail");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn sequential_registry_load_reuses_shared_verified_tail_and_fails_closed_on_older_record_tamper(
    ) {
        let temp = TempDir::new().expect("tempdir");
        let repo_path = temp.path().join("repo");
        WorktreeManager::init_repository(&repo_path, "main").expect("init repo");
        let repo = crate::git_repository::open(&repo_path).expect("open repo");
        commit_readme(&repo).expect("initial commit");

        let store = ManagedWorktreeRegistryStore::open(&repo).expect("open store");
        let queue =
            managed_registry_admission_queue(&store.state_root).expect("admission queue");
        // A recently deleted TempDir in another test may reuse the same
        // filesystem inode while still retained in the bounded recent-queue
        // ring; clear any prior-test cached tail before checking initial state.
        queue.clear_verified_tail();
        assert!(
            queue.cached_verified_tail().is_none(),
            "cleared admission queue must not start with a cached tail"
        );

        // First lock hold: initialize + 2 saves -> 3 records on disk.
        {
            let lock = store.lock().expect("lock 1");
            let mut registry = store.load(&lock).expect("initial load");
            store.save(&lock, &mut registry).expect("save 1");
            store.save(&lock, &mut registry).expect("save 2");
        }

        let cached_tail = queue
            .cached_verified_tail()
            .expect("admission queue must retain verified tail across sequential locks");
        assert_eq!(cached_tail.record_count(), 3);

        // Verify the cached tail actually takes the fast path when untouched.
        {
            let lock = store.lock().expect("lock 2");
            let authenticator = store.open_authenticator().expect("open authenticator");
            let fast_store = AuthenticatedSnapshotStore::<
                ManagedSnapshotSpec,
                AuthenticatedManagedState,
            >::try_open_verified_tail(
                authenticator, MANAGED_LOGICAL_ID, &cached_tail
            )
            .expect("fast-path probe result");
            assert!(
                fast_store.is_some(),
                "try_open_verified_tail must succeed on untouched journal with matching stat digest"
            );
            drop(fast_store);

            let _loaded = store.load(&lock).expect("sequential load using shared tail");
            assert_eq!(
                queue
                    .cached_verified_tail()
                    .expect("shared tail preserved after sequential load")
                    .records_stat_digest(),
                cached_tail.records_stat_digest()
            );
        }

        // IMMEDIATELY (no sleep!) tamper with older record #1 in place with the
        // EXACT SAME BYTE LENGTH while leaving .head.json, records 2..3, and
        // the locator untouched.
        let snapshot_root = store.state_root.path().join(ManagedSnapshotSpec::ROOT_NAME);
        let mut first_record_path = None;
        for entry in fs::read_dir(&snapshot_root).expect("read snapshot root") {
            let entry = entry.expect("entry");
            if entry.file_type().expect("type").is_dir() {
                let candidate = entry.path().join("00000000000000000001.json");
                if candidate.is_file() {
                    first_record_path = Some(candidate);
                    break;
                }
            }
        }
        let first_record_path = first_record_path.expect("locate older record 00000000000000000001.json");
        let original = fs::read(&first_record_path).expect("read older record 1");
        let mut tampered = original.clone();
        let needle = b"\"phase\":\"snapshot\"";
        let pos = tampered
            .windows(needle.len())
            .position(|window| window == needle)
            .expect("locate phase field in record 1");
        tampered[pos..pos + needle.len()].copy_from_slice(b"\"phase\":\"tampered\"");
        assert_eq!(
            tampered.len(),
            original.len(),
            "in-place tamper must preserve exact byte length"
        );
        fs::write(&first_record_path, &tampered).expect("write same-length tampered record 1");

        // Subsequent sequential load MUST detect the stat digest mismatch,
        // fall back to full 1..N verification, fail closed, and clear the cache.
        {
            let lock = store.lock().expect("lock 3");
            store
                .load(&lock)
                .expect_err("same-length tamper of older record must fail closed on sequential load");
        }
        assert!(
            queue.cached_verified_tail().is_none(),
            "failed load must clear the shared admission tail cache"
        );
    }

    #[cfg(unix)]
    #[test]
    fn shared_verified_tail_clears_on_poison_verify_lock_and_open_authenticated_state_errors() {
        let temp = TempDir::new().expect("tempdir");
        let repo_a_path = temp.path().join("repo-a");
        let repo_b_path = temp.path().join("repo-b");
        WorktreeManager::init_repository(&repo_a_path, "main").expect("init repo a");
        WorktreeManager::init_repository(&repo_b_path, "main").expect("init repo b");
        let repo_a = crate::git_repository::open(&repo_a_path).expect("open repo a");
        let repo_b = crate::git_repository::open(&repo_b_path).expect("open repo b");

        let store_a = ManagedWorktreeRegistryStore::open(&repo_a).expect("open store a");
        let store_b = ManagedWorktreeRegistryStore::open(&repo_b).expect("open store b");
        let queue_a =
            managed_registry_admission_queue(&store_a.state_root).expect("admission queue a");
        let queue_b =
            managed_registry_admission_queue(&store_b.state_root).expect("admission queue b");

        let registry_a = store_a.empty_registry();
        let tail_a = VerifiedSnapshotTail::synthetic_for_cache_invalidation_test(
            AuthenticatedManagedState {
                version: 1,
                snapshot_revision: 1,
                repository: crate::artifacts::state_auth::RepositoryAuthBinding {
                    version: 1,
                    repository_id: "0".repeat(64),
                    common_dir_path_sha256: "0".repeat(64),
                    common_dir_identity: FileIdentity { device: 1, file: 1 },
                    key_identity: FileIdentity { device: 1, file: 2 },
                },
                registry: registry_a.clone(),
                incarnations: BTreeMap::new(),
                retired_leases: BTreeMap::new(),
            },
        );

        // 1. Failing initial verify_lock in load_with_incarnations must clear
        //    BOTH verified_cache and shared_verified_tail.
        let lock_a = store_a.lock().expect("lock a");
        lock_a.set_verified_cache_with_tail(&registry_a, &BTreeMap::new(), Some(tail_a.clone()));
        lock_a.set_shared_verified_tail(tail_a.clone());
        assert_eq!(lock_a.cached_registry_matches(&registry_a), Some(true));
        assert!(queue_a.cached_verified_tail().is_some());
        store_b
            .load_with_incarnations(&lock_a)
            .expect_err("mismatched lock must fail verify_lock in load_with_incarnations");
        assert!(
            lock_a.cached_registry_matches(&registry_a).is_none(),
            "load_with_incarnations verify_lock failure must clear verified_cache"
        );
        assert!(
            queue_a.cached_verified_tail().is_none(),
            "load_with_incarnations verify_lock failure must clear shared_verified_tail"
        );

        // 2. Failing initial verify_lock in open_authenticated_state must clear
        //    BOTH verified_cache and shared_verified_tail.
        lock_a.set_verified_cache_with_tail(&registry_a, &BTreeMap::new(), Some(tail_a.clone()));
        lock_a.set_shared_verified_tail(tail_a.clone());
        assert!(queue_a.cached_verified_tail().is_some());
        assert_eq!(lock_a.cached_registry_matches(&registry_a), Some(true));
        assert!(
            store_b.open_authenticated_state(&lock_a).is_err(),
            "mismatched lock must fail verify_lock in open_authenticated_state"
        );
        assert!(
            lock_a.cached_registry_matches(&registry_a).is_none(),
            "open_authenticated_state verify_lock failure must clear verified_cache"
        );
        assert!(
            queue_a.cached_verified_tail().is_none(),
            "open_authenticated_state verify_lock failure must clear shared_verified_tail"
        );
        drop(lock_a);

        // 3. Failing inside open_authenticated_state (e.g. open_authenticator /
        //    open_instance on an uninitialized store) must also clear BOTH caches.
        let lock_b = store_b.lock().expect("lock b");
        let empty_b = store_b.empty_registry();
        lock_b.set_verified_cache_with_tail(&empty_b, &BTreeMap::new(), Some(tail_a.clone()));
        lock_b.set_shared_verified_tail(tail_a.clone());
        assert!(
            store_b.open_authenticated_state(&lock_b).is_err(),
            "uninitialized store must fail open_authenticated_state"
        );
        assert!(
            lock_b.cached_registry_matches(&empty_b).is_none(),
            "open_authenticated_state inner error must clear verified_cache"
        );
        assert!(
            queue_b.cached_verified_tail().is_none(),
            "open_authenticated_state inner error must clear shared_verified_tail"
        );
        drop(lock_b);

        // 4. Poisoned verified_tail mutex must clear the cached tail and return
        //    None (fail-closed).
        queue_a.set_verified_tail(tail_a);
        assert!(queue_a.cached_verified_tail().is_some());
        let poison_queue = Arc::clone(&queue_a);
        let join = std::thread::spawn(move || {
            let _guard = poison_queue
                .verified_tail
                .lock()
                .expect("lock verified_tail for poison test");
            panic!("intentional poison");
        })
        .join();
        assert!(join.is_err(), "poisoning thread must panic");
        assert!(
            queue_a.cached_verified_tail().is_none(),
            "poisoned verified_tail mutex must fail closed with None"
        );
        assert!(
            queue_a.cached_verified_tail().is_none(),
            "poisoned verified_tail mutex must clear stored tail on recovery"
        );
    }
