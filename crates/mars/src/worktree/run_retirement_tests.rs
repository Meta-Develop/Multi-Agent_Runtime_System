use super::*;
use git2::Signature;
#[cfg(target_os = "linux")]
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use tempfile::TempDir;

fn init_test_repo() -> Result<(TempDir, PathBuf, Repository, Oid)> {
    let temp = TempDir::new()?;
    let repo_path = temp.path().join("repo");
    WorktreeManager::init_repository(&repo_path, "main")?;
    let repo = crate::git_repository::open(&repo_path)?;
    let sig = Signature::now("Test Author", "test@example.com")?;
    fs::write(repo_path.join("README.md"), "# initial\n")?;
    let mut index = repo.index()?;
    index.add_path(Path::new("README.md"))?;
    let tree_id = index.write_tree()?;
    let tree = repo.find_tree(tree_id)?;
    let head_oid = repo.commit(Some("HEAD"), &sig, &sig, "initial commit", &tree, &[])?;
    drop(tree);
    Ok((temp, repo_path, repo, head_oid))
}

#[cfg(target_os = "linux")]
fn commit_in_worktree(worktree_path: &Path, file: &str, content: &str, msg: &str) -> Result<Oid> {
    let wt_repo = crate::git_repository::open(worktree_path)?;
    let sig = Signature::now("Test Author", "test@example.com")?;
    fs::write(worktree_path.join(file), content)?;
    let mut index = wt_repo.index()?;
    index.add_path(Path::new(file))?;
    index.write()?;
    let tree_id = index.write_tree()?;
    let tree = wt_repo.find_tree(tree_id)?;
    let parent = wt_repo.head()?.peel_to_commit()?;
    let oid = wt_repo.commit(Some("HEAD"), &sig, &sig, msg, &tree, &[&parent])?;
    Ok(oid)
}

#[cfg(target_os = "linux")]
fn prepare_run_retirement_operation(
    repo: &Repository,
    name: &str,
    eligibility: RunRetirementBranchEligibility,
    expected_branch_oid: Oid,
) -> Result<(
    ManagedWorktreeRegistryStore,
    ManagedWorktreeBinding,
    PathBuf,
    PathBuf,
)> {
    let _claims_init = lock_run_retirement_claims(repo)?;
    let store = ManagedWorktreeRegistryStore::open(repo)?;
    let lock = store.lock()?;
    let mut registry = store.load(&lock)?;
    let binding = registry
        .records
        .get(name)
        .cloned()
        .context("expected registered managed worktree")?;
    let worktree_quarantine = deterministic_remove_quarantine_path(
        &binding.root,
        "worktree",
        &binding.name,
        &binding.path_identity,
    );
    let metadata_root = store.repository.common_dir.join("worktrees");
    let metadata_quarantine = deterministic_remove_quarantine_path(
        &metadata_root,
        "metadata",
        &binding.name,
        &binding.metadata_dir_identity,
    );
    let retiring_branch_ref_stamp = capture_loose_branch_ref_stamp(repo, &binding.branch)?;
    let operation = ManagedWorktreeOperation {
        kind: ManagedWorktreeOperationKind::Remove,
        relative_paths: false,
        phase: ManagedWorktreeOperationPhase::RemovePrepared,
        name: binding.name.clone(),
        root: binding.root.clone(),
        root_identity: binding.root_identity.clone(),
        path: binding.path.clone(),
        prepared_path_identity: Some(binding.path_identity.clone()),
        staging_root: None,
        staging_root_identity: None,
        staging_path: None,
        staged_path_identity: None,
        staged_metadata: None,
        branch: binding.branch.clone(),
        base_oid: binding.base_oid.clone(),
        branch_preexisting_oid: None,
        branch_ownership: ManagedBranchOwnership::CreatedByMars,
        owned_branch_oid: Some(binding.created_branch_oid.clone()),
        created_branch_ref_stamp: binding.created_branch_ref_stamp.clone(),
        created_branch_reflog_first_line: binding.created_branch_reflog_first_line.clone(),
        binding: Some(binding.clone()),
        delete_branch: true,
        force: true,
        expected_branch_oid: Some(expected_branch_oid.to_string()),
        gc_dirtiness_checksum: None,
        removal_safety: Some(ManagedRemovalSafety::RunRetirement {
            target: ManagedGcTargetSnapshot::Absent,
            eligibility,
            claim_owner_agent_id: None,
            retiring_branch_ref_stamp,
            branch_delete_attempted: false,
        }),
        worktree_quarantine_path: Some(worktree_quarantine.clone()),
        worktree_quarantine_identity: None,
        metadata_quarantine_path: Some(metadata_quarantine.clone()),
        metadata_quarantine_identity: None,
    };
    registry.operations.insert(binding.name.clone(), operation);
    store.save(&lock, &mut registry)?;
    Ok((store, binding, worktree_quarantine, metadata_quarantine))
}

#[cfg(target_os = "linux")]
#[test]
fn run_retirement_retires_created_by_mars_zero_commit_lane_and_branch() -> Result<()> {
    let (_temp, repo_path, repo, _head_oid) = init_test_repo()?;
    let manager = WorktreeManager::new(&repo_path);
    let (record, incarnation) =
        manager.create_for_test_with_incarnation(WorktreeCreateOptions {
            agent_id: "zero-commit-lane".to_string(),
            branch: None,
            base: None,
            worktree_root: None,
        })?;
    assert!(record.path.exists());
    assert!(repo
        .find_reference(&format!("refs/heads/{}", record.branch))
        .is_ok());

    let outcome = manager.retire_run_lane(RunLaneRetirementRequest {
        incarnation,
        integration_ref: None,
    })?;
    assert_eq!(outcome.status, RunLaneRetirementStatus::Retired);
    assert!(!record.path.exists());
    assert!(manager.list()?.is_empty());
    assert!(repo
        .find_reference(&format!("refs/heads/{}", record.branch))
        .is_err());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn run_retirement_retires_merged_lane_and_holds_integration_lock_across_commit() -> Result<()> {
    let (_temp, repo_path, repo, _head_oid) = init_test_repo()?;
    let manager = WorktreeManager::new(&repo_path);
    let (record, incarnation) =
        manager.create_for_test_with_incarnation(WorktreeCreateOptions {
            agent_id: "merged-lane".to_string(),
            branch: None,
            base: None,
            worktree_root: None,
        })?;
    let lane_oid = commit_in_worktree(&record.path, "feature.txt", "hello\n", "lane work")?;
    // Advance refs/heads/main to include lane_oid.
    repo.reference("refs/heads/main", lane_oid, true, "fast-forward main")?;

    let hook_ran = Arc::new(AtomicBool::new(false));
    let hook_ran_clone = Arc::clone(&hook_ran);
    let retiring_ref = format!("refs/heads/{}", record.branch);
    let _guard =
        set_run_retirement_post_commit_hook(Box::new(move |hook_repo, integration_ref| {
            hook_ran_clone.store(true, Ordering::SeqCst);
            // Retiring branch is already deleted when this hook fires...
            assert!(hook_repo.find_reference(&retiring_ref).is_err());
            // ...while integration_ref MUST still be locked by integration_tx!
            let mut probe_tx = hook_repo.transaction()?;
            let lock_err = probe_tx
                .lock_ref(integration_ref)
                .expect_err("integration_ref must stay locked across retiring_tx.commit()");
            assert_eq!(lock_err.code(), ErrorCode::Locked);
            Ok(())
        }));

    let outcome = manager.retire_run_lane(RunLaneRetirementRequest {
        incarnation,
        integration_ref: Some("refs/heads/main".to_string()),
    })?;
    assert_eq!(outcome.status, RunLaneRetirementStatus::Retired);
    assert!(hook_ran.load(Ordering::SeqCst));
    assert!(!record.path.exists());
    assert!(repo
        .find_reference(&format!("refs/heads/{}", record.branch))
        .is_err());
    // After retire_run_lane returns, integration_tx has been dropped so main can be locked again.
    let mut after_tx = repo.transaction()?;
    after_tx.lock_ref("refs/heads/main")?;
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn run_retirement_preserves_preexisting_and_unknown_branch_ownership() -> Result<()> {
    let (_temp, repo_path, repo, head_oid) = init_test_repo()?;
    let head_commit = repo.find_commit(head_oid)?;
    repo.branch("user-preexisting", &head_commit, false)?;
    let manager = WorktreeManager::new(&repo_path);
    let (record, incarnation) =
        manager.create_for_test_with_incarnation(WorktreeCreateOptions {
            agent_id: "preexisting-lane".to_string(),
            branch: Some("user-preexisting".to_string()),
            base: None,
            worktree_root: None,
        })?;
    assert!(!incarnation.branch_created_by_mars);

    let outcome = manager.retire_run_lane(RunLaneRetirementRequest {
        incarnation: incarnation.clone(),
        integration_ref: None,
    })?;
    assert_eq!(outcome.status, RunLaneRetirementStatus::Preserved);
    assert_eq!(
        outcome.reason,
        Some(RunLanePreservationReason::BranchNotOwnedByMars)
    );
    assert!(record.path.exists());
    assert!(repo.find_reference("refs/heads/user-preexisting").is_ok());

    // Even if a caller spoofs `branch_created_by_mars: true`, the authenticated binding blocks it.
    let mut spoofed = incarnation;
    spoofed.branch_created_by_mars = true;
    let outcome_spoofed = manager.retire_run_lane(RunLaneRetirementRequest {
        incarnation: spoofed,
        integration_ref: None,
    })?;
    assert_eq!(outcome_spoofed.status, RunLaneRetirementStatus::Preserved);
    assert_eq!(
        outcome_spoofed.reason,
        Some(RunLanePreservationReason::BranchNotOwnedByMars)
    );
    assert!(repo.find_reference("refs/heads/user-preexisting").is_ok());

    // Validator also strictly rejects ManagedBranchOwnership::Unknown for RunRetirement.
    let store = ManagedWorktreeRegistryStore::open(&repo)?;
    let lock = store.lock()?;
    let registry = store.load(&lock)?;
    let binding = registry
        .records
        .get("preexisting-lane")
        .cloned()
        .context("missing binding")?;
    let bad_op = ManagedWorktreeOperation {
        kind: ManagedWorktreeOperationKind::Remove,
        relative_paths: false,
        phase: ManagedWorktreeOperationPhase::RemovePrepared,
        name: binding.name.clone(),
        root: binding.root.clone(),
        root_identity: binding.root_identity.clone(),
        path: binding.path.clone(),
        prepared_path_identity: Some(binding.path_identity.clone()),
        staging_root: None,
        staging_root_identity: None,
        staging_path: None,
        staged_path_identity: None,
        staged_metadata: None,
        branch: binding.branch.clone(),
        base_oid: binding.base_oid.clone(),
        branch_preexisting_oid: None,
        branch_ownership: ManagedBranchOwnership::Unknown,
        owned_branch_oid: Some(binding.created_branch_oid.clone()),
        created_branch_ref_stamp: binding.created_branch_ref_stamp.clone(),
        created_branch_reflog_first_line: binding.created_branch_reflog_first_line.clone(),
        binding: Some(binding.clone()),
        delete_branch: true,
        force: true,
        expected_branch_oid: Some(head_oid.to_string()),
        gc_dirtiness_checksum: None,
        removal_safety: Some(ManagedRemovalSafety::RunRetirement {
            target: ManagedGcTargetSnapshot::Absent,
            eligibility: RunRetirementBranchEligibility::ZeroCommit {
                base_oid: binding.base_oid.clone(),
            },
            claim_owner_agent_id: None,
            retiring_branch_ref_stamp: None,
            branch_delete_attempted: false,
        }),
        worktree_quarantine_path: None,
        worktree_quarantine_identity: None,
        metadata_quarantine_path: None,
        metadata_quarantine_identity: None,
    };
    assert!(validate_managed_removal_safety(
        &bad_op,
        bad_op.removal_safety.as_ref().expect("safety")
    )
    .is_err());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn run_retirement_preserves_zero_diff_working_tree_with_unique_unmerged_commits() -> Result<()> {
    let (_temp, repo_path, repo, _head_oid) = init_test_repo()?;
    let manager = WorktreeManager::new(&repo_path);
    let (record, incarnation) =
        manager.create_for_test_with_incarnation(WorktreeCreateOptions {
            agent_id: "unmerged-commit-lane".to_string(),
            branch: None,
            base: None,
            worktree_root: None,
        })?;
    // Commit a change (working tree is clean / zero-diff, but branch has unique commits ahead of base).
    let _commit_oid = commit_in_worktree(&record.path, "unique.txt", "data\n", "unique commit")?;

    let outcome = manager.retire_run_lane(RunLaneRetirementRequest {
        incarnation,
        integration_ref: None,
    })?;
    assert_eq!(outcome.status, RunLaneRetirementStatus::Preserved);
    assert_eq!(
        outcome.reason,
        Some(RunLanePreservationReason::UniqueUnmergedCommits)
    );
    assert!(record.path.exists());
    assert!(repo
        .find_reference(&format!("refs/heads/{}", record.branch))
        .is_ok());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn run_retirement_rejects_self_ref_rewound_and_deleted_integration_ref() -> Result<()> {
    let (_temp, repo_path, repo, head_oid) = init_test_repo()?;
    let manager = WorktreeManager::new(&repo_path);
    let (record, incarnation) =
        manager.create_for_test_with_incarnation(WorktreeCreateOptions {
            agent_id: "integration-edge-lane".to_string(),
            branch: None,
            base: None,
            worktree_root: None,
        })?;
    let lane_oid = commit_in_worktree(&record.path, "edge.txt", "v1\n", "lane commit")?;

    // Self-reference is rejected at entrypoint.
    let self_outcome = manager.retire_run_lane(RunLaneRetirementRequest {
        incarnation: incarnation.clone(),
        integration_ref: Some(format!("refs/heads/{}", record.branch)),
    })?;
    assert_eq!(self_outcome.status, RunLaneRetirementStatus::Preserved);
    assert_eq!(
        self_outcome.reason,
        Some(RunLanePreservationReason::IntegrationRefInvalidOrNotAncestor)
    );

    // Deleted/missing integration ref is rejected.
    let missing_outcome = manager.retire_run_lane(RunLaneRetirementRequest {
        incarnation: incarnation.clone(),
        integration_ref: Some("refs/heads/does-not-exist".to_string()),
    })?;
    assert_eq!(missing_outcome.status, RunLaneRetirementStatus::Preserved);
    assert_eq!(
        missing_outcome.reason,
        Some(RunLanePreservationReason::IntegrationRefInvalidOrNotAncestor)
    );

    // Rewound integration ref (still at head_oid, does not contain lane_oid) is rejected.
    let rewound_outcome = manager.retire_run_lane(RunLaneRetirementRequest {
        incarnation: incarnation.clone(),
        integration_ref: Some("refs/heads/main".to_string()),
    })?;
    assert_eq!(rewound_outcome.status, RunLaneRetirementStatus::Preserved);
    assert_eq!(
        rewound_outcome.reason,
        Some(RunLanePreservationReason::IntegrationRefInvalidOrNotAncestor)
    );

    // Also verify recovery at MetadataDeleted fails closed if integration_ref is rewound or deleted.
    repo.reference("refs/heads/trunk-test", lane_oid, true, "merge lane")?;
    let (store, binding, wt_q, meta_q) = prepare_run_retirement_operation(
        &repo,
        "integration-edge-lane",
        RunRetirementBranchEligibility::MergedInto {
            integration_ref: "refs/heads/trunk-test".to_string(),
        },
        lane_oid,
    )?;
    // Simulate reaching MetadataDeleted after worktree & metadata removal.
    fs::remove_dir_all(&binding.path)?;
    fs::remove_dir_all(&binding.metadata_dir)?;
    let _ = (wt_q, meta_q);
    {
        let lock = store.lock()?;
        let mut registry = store.load(&lock)?;
        let op = registry
            .operations
            .get_mut("integration-edge-lane")
            .expect("op");
        op.phase = ManagedWorktreeOperationPhase::MetadataDeleted;
        store.save(&lock, &mut registry)?;
    }
    // Rewind trunk-test back to head_oid before recovery!
    repo.reference("refs/heads/trunk-test", head_oid, true, "rewind trunk")?;
    {
        let lock = store.lock()?;
        let mut registry = store.load(&lock)?;
        let err = recover_pending_operations(&repo, &store, &lock, &mut registry)
            .expect_err("rewound integration ref must fail closed during recovery");
        assert!(err.to_string().contains("no longer an ancestor"));
    }
    assert!(repo
        .find_reference(&format!("refs/heads/{}", record.branch))
        .is_ok());

    // Delete trunk-test before recovery!
    repo.find_reference("refs/heads/trunk-test")?.delete()?;
    {
        let lock = store.lock()?;
        let mut registry = store.load(&lock)?;
        let err = recover_pending_operations(&repo, &store, &lock, &mut registry)
            .expect_err("deleted integration ref must fail closed during recovery");
        assert!(err.to_string().contains("disappeared"));
    }
    assert!(repo
        .find_reference(&format!("refs/heads/{}", record.branch))
        .is_ok());
    Ok(())
}

#[test]
fn run_retirement_rejects_same_oid_symbolic_ref_substitution_on_both_refs() -> Result<()> {
    let (_temp, _repo_path, repo, head_oid) = init_test_repo()?;
    let head_commit = repo.find_commit(head_oid)?;
    repo.branch("precious-target", &head_commit, false)?;

    let dummy_id = FileIdentity { device: 1, file: 1 };
    let make_binding = |branch: &str| -> Result<ManagedWorktreeBinding> {
        Ok(ManagedWorktreeBinding {
            name: branch.to_string(),
            root: PathBuf::from("/unused"),
            root_identity: dummy_id.clone(),
            path: PathBuf::from("/unused/wt"),
            path_identity: dummy_id.clone(),
            metadata_dir: PathBuf::from("/unused/.git/worktrees/wt"),
            metadata_dir_identity: dummy_id.clone(),
            worktree_git_file_identity: dummy_id.clone(),
            metadata_gitdir_file_identity: dummy_id.clone(),
            metadata_head_file_identity: dummy_id.clone(),
            branch: branch.to_string(),
            branch_created_by_mars: true,
            base_oid: head_oid.to_string(),
            created_branch_oid: head_oid.to_string(),
            frozen_contract: None,
            created_branch_ref_stamp: capture_loose_branch_ref_stamp(&repo, branch)?,
            created_branch_reflog_first_line: read_branch_reflog_lines_bounded(&repo, branch)?
                .and_then(|lines| lines.into_iter().last()),
            created_at_unix_nanos: None,
            creation_lock_pending: false,
        })
    };

    // Case 1: Symbolic ref substitution on retiring_ref pointing to precious-target at exact same OID.
    repo.reference_symbolic(
        "refs/heads/retiring-sym",
        "refs/heads/precious-target",
        true,
        "substitute retiring with symref",
    )?;
    let sym_binding = make_binding("retiring-sym")?;
    let err1 = compare_and_delete_run_retirement_branch(
        &repo,
        &sym_binding,
        head_oid,
        &RunRetirementBranchEligibility::ZeroCommit {
            base_oid: head_oid.to_string(),
        },
        None,
        false,
        "test symref retiring",
        &mut || Ok(()),
    )
    .expect_err("symbolic retiring_ref must be rejected even at matching OID");
    assert!(err1.to_string().contains("not a direct reference"));
    assert!(repo.find_reference("refs/heads/retiring-sym").is_ok());
    assert!(repo.find_reference("refs/heads/precious-target").is_ok());

    // Case 2: Symbolic ref substitution on integration_ref pointing to precious-target at exact same OID.
    repo.branch("retiring-direct", &head_commit, false)?;
    repo.reference_symbolic(
        "refs/heads/integration-sym",
        "refs/heads/precious-target",
        true,
        "substitute integration with symref",
    )?;
    let direct_binding = make_binding("retiring-direct")?;
    let err2 = compare_and_delete_run_retirement_branch(
        &repo,
        &direct_binding,
        head_oid,
        &RunRetirementBranchEligibility::MergedInto {
            integration_ref: "refs/heads/integration-sym".to_string(),
        },
        None,
        false,
        "test symref integration",
        &mut || Ok(()),
    )
    .expect_err("symbolic integration_ref must be rejected even at matching OID");
    assert!(err2.to_string().contains("not a direct reference"));
    assert!(repo.find_reference("refs/heads/retiring-direct").is_ok());
    assert!(repo.find_reference("refs/heads/precious-target").is_ok());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn run_retirement_rejects_incarnation_mismatch_and_missing_proof() -> Result<()> {
    let (_temp, repo_path, repo, _head_oid) = init_test_repo()?;
    let manager = WorktreeManager::new(&repo_path);
    let (record1, incarnation1) =
        manager.create_for_test_with_incarnation(WorktreeCreateOptions {
            agent_id: "recreated-lane".to_string(),
            branch: None,
            base: None,
            worktree_root: None,
        })?;
    // Remove and recreate with the exact same name, path, and base OID -> new incarnation nonce!
    manager.remove("recreated-lane", true, true)?;
    let (record2, incarnation2) =
        manager.create_for_test_with_incarnation(WorktreeCreateOptions {
            agent_id: "recreated-lane".to_string(),
            branch: None,
            base: None,
            worktree_root: None,
        })?;
    assert_eq!(record1.path, record2.path);
    assert_ne!(incarnation1.nonce, incarnation2.nonce);

    // Trying to retire using run 1's stale incarnation MUST preserve run 2's lane!
    let outcome = manager.retire_run_lane(RunLaneRetirementRequest {
        incarnation: incarnation1,
        integration_ref: None,
    })?;
    assert_eq!(outcome.status, RunLaneRetirementStatus::Preserved);
    assert_eq!(
        outcome.reason,
        Some(RunLanePreservationReason::IncarnationMismatch)
    );
    assert!(record2.path.exists());
    assert!(repo
        .find_reference(&format!("refs/heads/{}", record2.branch))
        .is_ok());

    // Missing incarnation proof (empty nonce / generation 0) is preserved.
    let missing_proof = manager.retire_run_lane(RunLaneRetirementRequest {
        incarnation: ManagedWorktreeIncarnationBinding {
            name: "recreated-lane".to_string(),
            generation: 0,
            nonce: String::new(),
            created_branch_oid: incarnation2.created_branch_oid.clone(),
            branch_created_by_mars: true,
            claim_owner_agent_id: None,
        },
        integration_ref: None,
    })?;
    assert_eq!(missing_proof.status, RunLaneRetirementStatus::Preserved);
    assert_eq!(
        missing_proof.reason,
        Some(RunLanePreservationReason::MissingIncarnationProof)
    );
    assert!(record2.path.exists());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn run_retirement_preserves_active_claim_active_lease_and_aborts_on_post_prepare_changes(
) -> Result<()> {
    let (_temp, repo_path, repo, head_oid) = init_test_repo()?;
    let manager = WorktreeManager::new(&repo_path);
    let (record, incarnation) =
        manager.create_for_test_with_incarnation(WorktreeCreateOptions {
            agent_id: "guarded-lane".to_string(),
            branch: None,
            base: None,
            worktree_root: None,
        })?;

    // Active write lease blocks retirement at entrypoint.
    let lease = manager.acquire_write_execution_lease("guarded-lane")?;
    let leased_outcome = manager.retire_run_lane(RunLaneRetirementRequest {
        incarnation: incarnation.clone(),
        integration_ref: None,
    })?;
    assert_eq!(leased_outcome.status, RunLaneRetirementStatus::Preserved);
    assert_eq!(
        leased_outcome.reason,
        Some(RunLanePreservationReason::ActiveLease)
    );
    drop(lease);

    // Active sync claim blocks retirement at entrypoint.
    let sync_store = SyncStore::open(&repo_path)?;
    let claim = sync_store.claim_paths("guarded-lane", ["README.md"])?;
    let claimed_outcome = manager.retire_run_lane(RunLaneRetirementRequest {
        incarnation: incarnation.clone(),
        integration_ref: None,
    })?;
    assert_eq!(claimed_outcome.status, RunLaneRetirementStatus::Preserved);
    assert_eq!(
        claimed_outcome.reason,
        Some(RunLanePreservationReason::ActiveClaim)
    );
    sync_store.release(claim.token)?;

    // Recovery after RemovePrepared when a new claim is acquired aborts cleanly and preserves lane.
    let (store, binding, _wt_q, _meta_q) = prepare_run_retirement_operation(
        &repo,
        "guarded-lane",
        RunRetirementBranchEligibility::ZeroCommit {
            base_oid: head_oid.to_string(),
        },
        head_oid,
    )?;
    let claim2 = sync_store.claim_paths("guarded-lane", ["README.md"])?;
    {
        let lock = store.lock()?;
        let mut registry = store.load(&lock)?;
        recover_pending_operations(&repo, &store, &lock, &mut registry)?;
        assert!(!registry.operations.contains_key("guarded-lane"));
        assert!(registry.records.contains_key("guarded-lane"));
    }
    assert!(binding.path.exists());
    assert!(repo
        .find_reference(&format!("refs/heads/{}", record.branch))
        .is_ok());
    sync_store.release(claim2.token)?;

    // Recovery after RemovePrepared when dirtiness is added aborts cleanly and preserves lane.
    let (store2, binding2, _wt_q2, _meta_q2) = prepare_run_retirement_operation(
        &repo,
        "guarded-lane",
        RunRetirementBranchEligibility::ZeroCommit {
            base_oid: head_oid.to_string(),
        },
        head_oid,
    )?;
    fs::write(binding2.path.join("untracked.txt"), "important\n")?;
    {
        let lock = store2.lock()?;
        let mut registry = store2.load(&lock)?;
        recover_pending_operations(&repo, &store2, &lock, &mut registry)?;
        assert!(!registry.operations.contains_key("guarded-lane"));
        assert!(registry.records.contains_key("guarded-lane"));
    }
    assert!(binding2.path.join("untracked.txt").exists());
    assert!(repo
        .find_reference(&format!("refs/heads/{}", record.branch))
        .is_ok());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn run_retirement_recovers_across_interruption_windows_including_quarantine_and_post_branch_delete(
) -> Result<()> {
    // Window A: Crash after physical worktree rename to quarantine, BEFORE persisting WorktreeQuarantined,
    // combined with an active claim appearing before recovery -> must NOT orphan quarantine and must
    // complete quarantine cleanup cleanly.
    {
        let (_temp, repo_path, repo, head_oid) = init_test_repo()?;
        let manager = WorktreeManager::new(&repo_path);
        let (record, _incarnation) =
            manager.create_for_test_with_incarnation(WorktreeCreateOptions {
                agent_id: "crash-after-rename".to_string(),
                branch: None,
                base: None,
                worktree_root: None,
            })?;
        let (store, binding, wt_q, _meta_q) = prepare_run_retirement_operation(
            &repo,
            "crash-after-rename",
            RunRetirementBranchEligibility::ZeroCommit {
                base_oid: head_oid.to_string(),
            },
            head_oid,
        )?;
        // Acquire an active claim on the lane, then simulate physical move to quarantine
        // before WorktreeQuarantined was persisted.
        let sync_store = SyncStore::open(&repo_path)?;
        let claim = sync_store.claim_paths("crash-after-rename", ["README.md"])?;
        fs::rename(&binding.path, &wt_q)?;
        assert!(!binding.path.exists());
        assert!(wt_q.exists());

        let lock = store.lock()?;
        let mut registry = store.load(&lock)?;
        recover_pending_operations(&repo, &store, &lock, &mut registry)?;
        assert!(!wt_q.exists(), "quarantine must not be orphaned");
        assert!(!registry.operations.contains_key("crash-after-rename"));
        assert!(!registry.records.contains_key("crash-after-rename"));
        assert!(repo
            .find_reference(&format!("refs/heads/{}", record.branch))
            .is_err());
        sync_store.release(claim.token)?;
    }

    // Window B: Crash after atomic branch deletion succeeded, BEFORE persisting BranchDeleted /
    // clearing registry operation -> idempotent recovery succeeds even if integration_ref was deleted!
    {
        let (_temp, repo_path, repo, head_oid) = init_test_repo()?;
        let manager = WorktreeManager::new(&repo_path);
        let (record, _incarnation) =
            manager.create_for_test_with_incarnation(WorktreeCreateOptions {
                agent_id: "crash-after-branch-del".to_string(),
                branch: None,
                base: None,
                worktree_root: None,
            })?;
        repo.reference("refs/heads/temp-trunk", head_oid, true, "temp trunk")?;
        let (store, binding, _wt_q, _meta_q) = prepare_run_retirement_operation(
            &repo,
            "crash-after-branch-del",
            RunRetirementBranchEligibility::MergedInto {
                integration_ref: "refs/heads/temp-trunk".to_string(),
            },
            head_oid,
        )?;
        fs::remove_dir_all(&binding.path)?;
        fs::remove_dir_all(&binding.metadata_dir)?;
        {
            let lock = store.lock()?;
            let mut registry = store.load(&lock)?;
            let op = registry
                .operations
                .get_mut("crash-after-branch-del")
                .expect("op");
            op.phase = ManagedWorktreeOperationPhase::MetadataDeleted;
            store.save(&lock, &mut registry)?;
        }
        // Delete the retiring branch (simulating commit before crash) AND delete temp-trunk!
        repo.find_reference(&format!("refs/heads/{}", record.branch))?
            .delete()?;
        repo.find_reference("refs/heads/temp-trunk")?.delete()?;

        let lock = store.lock()?;
        let mut registry = store.load(&lock)?;
        recover_pending_operations(&repo, &store, &lock, &mut registry)?;
        assert!(!registry.operations.contains_key("crash-after-branch-del"));
        assert!(!registry.records.contains_key("crash-after-branch-del"));
    }

    // Window C: Concurrent branch tip movement before MetadataDeleted fails closed and preserves branch.
    {
        let (_temp, repo_path, repo, head_oid) = init_test_repo()?;
        let manager = WorktreeManager::new(&repo_path);
        let (record, _incarnation) =
            manager.create_for_test_with_incarnation(WorktreeCreateOptions {
                agent_id: "branch-tip-moved".to_string(),
                branch: None,
                base: None,
                worktree_root: None,
            })?;
        let new_oid = commit_in_worktree(&record.path, "moved.txt", "new\n", "moved tip")?;
        let (store, binding, _wt_q, _meta_q) = prepare_run_retirement_operation(
            &repo,
            "branch-tip-moved",
            RunRetirementBranchEligibility::ZeroCommit {
                base_oid: head_oid.to_string(),
            },
            head_oid,
        )?;
        fs::remove_dir_all(&binding.path)?;
        fs::remove_dir_all(&binding.metadata_dir)?;
        {
            let lock = store.lock()?;
            let mut registry = store.load(&lock)?;
            let op = registry.operations.get_mut("branch-tip-moved").expect("op");
            op.phase = ManagedWorktreeOperationPhase::MetadataDeleted;
            store.save(&lock, &mut registry)?;
        }
        let lock = store.lock()?;
        let mut registry = store.load(&lock)?;
        let err = recover_pending_operations(&repo, &store, &lock, &mut registry)
            .expect_err("moved branch tip must fail closed");
        assert!(err.to_string().contains("changed before"));
        let observed = repo
            .find_reference(&format!("refs/heads/{}", record.branch))?
            .target();
        assert_eq!(observed, Some(new_oid));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn run_retirement_handles_prepared_empty_container_abort_and_container_backed_recovery(
) -> Result<()> {
    // Subcase A: Prepared-but-empty Linux quarantine container when dirtiness appears before move
    // -> aborts cleanly, removes the empty container, and preserves the intact worktree and branch.
    {
        let (_temp, repo_path, repo, head_oid) = init_test_repo()?;
        let manager = WorktreeManager::new(&repo_path);
        let (record, _incarnation) =
            manager.create_for_test_with_incarnation(WorktreeCreateOptions {
                agent_id: "empty-container-abort".to_string(),
                branch: None,
                base: None,
                worktree_root: None,
            })?;
        let (store, binding, wt_q, _meta_q) = prepare_run_retirement_operation(
            &repo,
            "empty-container-abort",
            RunRetirementBranchEligibility::ZeroCommit {
                base_oid: head_oid.to_string(),
            },
            head_oid,
        )?;
        // Acquire the MARS removal worktree lock (as recovery does before quarantine)
        // and interrupt right after preparing the empty quarantine container while source is intact.
        ensure_removal_worktree_lock(&repo, &binding)?;
        let _errno = crate::safe_state::inject_rename_noreplace_errno(libc::EINVAL);
        crate::safe_state::interrupt_after_quarantine_container_prepare();
        assert!(quarantine_bound_directory(
            &binding.root,
            &binding.path,
            &wt_q,
            &binding.path_identity
        )
        .is_err());
        assert!(binding.path.exists());
        assert!(wt_q.exists());

        // Add dirtiness before recovery -> must abort RemovePrepared, clean up empty container,
        // AND release the MARS removal Git worktree lock.
        fs::write(binding.path.join("dirty.txt"), "keep\n")?;
        let lock = store.lock()?;
        let mut registry = store.load(&lock)?;
        recover_pending_operations(&repo, &store, &lock, &mut registry)?;
        assert!(!registry.operations.contains_key("empty-container-abort"));
        assert!(registry.records.contains_key("empty-container-abort"));
        assert!(binding.path.join("dirty.txt").exists());
        assert!(
            !wt_q.exists(),
            "prepared-but-empty quarantine container should be cleaned up on abort"
        );
        let wt = repo.find_worktree("empty-container-abort")?;
        assert_eq!(
            wt.is_locked()?,
            WorktreeLockStatus::Unlocked,
            "MARS removal lock must be released when RemovePrepared aborts"
        );
        assert!(repo
            .find_reference(&format!("refs/heads/{}", record.branch))
            .is_ok());
    }

    // Subcase C: Calling retire_run_lane when another lane has an intact RemovePrepared operation
    // AND claims state exists must reuse the held claims lock without self-deadlocking.
    {
        let (_temp, repo_path, repo, head_oid) = init_test_repo()?;
        let manager = WorktreeManager::new(&repo_path);
        let (_record_a, _inc_a) =
            manager.create_for_test_with_incarnation(WorktreeCreateOptions {
                agent_id: "pending-lane-a".to_string(),
                branch: None,
                base: None,
                worktree_root: None,
            })?;
        let (_record_b, inc_b) =
            manager.create_for_test_with_incarnation(WorktreeCreateOptions {
                agent_id: "retiring-lane-b".to_string(),
                branch: None,
                base: None,
                worktree_root: None,
            })?;
        // Initialize claims store so lock_run_retirement_claims acquires a real lock.
        let sync_store = SyncStore::open(&repo_path)?;
        let claim = sync_store.claim_paths("other-agent", ["README.md"])?;
        let _ = prepare_run_retirement_operation(
            &repo,
            "pending-lane-a",
            RunRetirementBranchEligibility::ZeroCommit {
                base_oid: head_oid.to_string(),
            },
            head_oid,
        )?;
        let outcome = manager.retire_run_lane(RunLaneRetirementRequest {
            incarnation: inc_b,
            integration_ref: None,
        })?;
        assert_eq!(outcome.status, RunLaneRetirementStatus::Retired);
        sync_store.release(claim.token)?;
    }

    // Subcase B: Container-backed move completes before WorktreeQuarantined is persisted ->
    // recovery completes cleanly without orphaning the container-backed payload.
    {
        let (_temp, repo_path, repo, head_oid) = init_test_repo()?;
        let manager = WorktreeManager::new(&repo_path);
        let (record, _incarnation) =
            manager.create_for_test_with_incarnation(WorktreeCreateOptions {
                agent_id: "container-backed-recover".to_string(),
                branch: None,
                base: None,
                worktree_root: None,
            })?;
        let (store, binding, wt_q, _meta_q) = prepare_run_retirement_operation(
            &repo,
            "container-backed-recover",
            RunRetirementBranchEligibility::ZeroCommit {
                base_oid: head_oid.to_string(),
            },
            head_oid,
        )?;
        let _errno = crate::safe_state::inject_rename_noreplace_errno(libc::EINVAL);
        quarantine_bound_directory(&binding.root, &binding.path, &wt_q, &binding.path_identity)?;
        assert!(!binding.path.exists());
        assert!(wt_q.exists());

        let lock = store.lock()?;
        let mut registry = store.load(&lock)?;
        recover_pending_operations(&repo, &store, &lock, &mut registry)?;
        assert!(!wt_q.exists());
        assert!(!registry.operations.contains_key("container-backed-recover"));
        assert!(!registry.records.contains_key("container-backed-recover"));
        assert!(repo
            .find_reference(&format!("refs/heads/{}", record.branch))
            .is_err());
    }
    Ok(())
}

#[test]
fn run_retirement_refuses_deleting_branch_checked_out_in_primary_worktree() -> Result<()> {
    let (_temp, _repo_path, repo, head_oid) = init_test_repo()?;
    let head_commit = repo.find_commit(head_oid)?;
    let unique_token = "mars-branch-incarnation:1:test-checked-out-nonce";
    let _branch = create_branch_with_unique_reflog(
        &repo,
        "checked-out-retiring",
        &head_commit,
        Some(unique_token),
    )?;
    repo.set_head("refs/heads/checked-out-retiring")?;

    let branch_stamp = capture_loose_branch_ref_stamp(&repo, "checked-out-retiring")?;
    let branch_reflog_first_line = capture_branch_creation_reflog_entry_for_token(
        &repo,
        "checked-out-retiring",
        head_oid,
        unique_token,
    )?;
    let dummy_identity = FileIdentity { device: 1, file: 1 };
    let test_binding = ManagedWorktreeBinding {
        name: "checked-out-retiring".to_string(),
        root: PathBuf::from("/unused"),
        root_identity: dummy_identity.clone(),
        path: PathBuf::from("/unused/checked-out-retiring"),
        path_identity: dummy_identity.clone(),
        metadata_dir: PathBuf::from("/unused/.git/worktrees/checked-out-retiring"),
        metadata_dir_identity: dummy_identity.clone(),
        worktree_git_file_identity: dummy_identity.clone(),
        metadata_gitdir_file_identity: dummy_identity.clone(),
        metadata_head_file_identity: dummy_identity,
        branch: "checked-out-retiring".to_string(),
        branch_created_by_mars: true,
        base_oid: head_oid.to_string(),
        created_branch_oid: head_oid.to_string(),
        frozen_contract: None,
        created_branch_ref_stamp: branch_stamp.clone(),
        created_branch_reflog_first_line: branch_reflog_first_line,
        created_at_unix_nanos: None,
        creation_lock_pending: false,
    };
    let err = compare_and_delete_run_retirement_branch(
        &repo,
        &test_binding,
        head_oid,
        &RunRetirementBranchEligibility::ZeroCommit {
            base_oid: head_oid.to_string(),
        },
        branch_stamp.as_ref(),
        false,
        "test checked-out primary branch",
        &mut || Ok(()),
    )
    .expect_err("checked-out branch in primary worktree must not be deleted");
    assert!(err.to_string().contains("currently checked out"));
    assert!(repo
        .find_reference("refs/heads/checked-out-retiring")
        .is_ok());

    // Multi-hop symbolic chain: HEAD -> refs/heads/alias-chain -> refs/heads/checked-out-retiring.
    repo.reference_symbolic(
        "refs/heads/alias-chain",
        "refs/heads/checked-out-retiring",
        true,
        "create symref chain",
    )?;
    repo.set_head("refs/heads/alias-chain")?;
    let err_chain = compare_and_delete_run_retirement_branch(
        &repo,
        &test_binding,
        head_oid,
        &RunRetirementBranchEligibility::ZeroCommit {
            base_oid: head_oid.to_string(),
        },
        branch_stamp.as_ref(),
        false,
        "test symref chain primary branch",
        &mut || Ok(()),
    )
    .expect_err("symbolic chain resolving to retiring branch must be blocked");
    assert!(err_chain.to_string().contains("currently checked out"));
    assert!(repo
        .find_reference("refs/heads/checked-out-retiring")
        .is_ok());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn run_retirement_handles_foreign_lock_abandoned_create_and_neutral_arbitration_claims_lock(
) -> Result<()> {
    // 1. Foreign Git worktree lock preserves the lane without leaving a blocking pending operation,
    //    and unrelated worktree operations continue to succeed.
    {
        let (_temp, repo_path, repo, _head_oid) = init_test_repo()?;
        let manager = WorktreeManager::new(&repo_path);
        let (record, incarnation) =
            manager.create_for_test_with_incarnation(WorktreeCreateOptions {
                agent_id: "foreign-locked-lane".to_string(),
                branch: None,
                base: None,
                worktree_root: None,
            })?;
        repo.find_worktree("foreign-locked-lane")?
            .lock(Some("external operator lock"))?;

        let outcome = manager.retire_run_lane(RunLaneRetirementRequest {
            incarnation: incarnation.clone(),
            integration_ref: None,
        })?;
        assert_eq!(outcome.status, RunLaneRetirementStatus::Preserved);
        assert_eq!(
            outcome.reason,
            Some(RunLanePreservationReason::ForeignWorktreeLock)
        );
        assert!(record.path.exists());
        // Unrelated managed worktree operations must NOT be blocked by a stuck pending operation.
        let listed = manager.list()?;
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].name, "foreign-locked-lane");

        // Active Git index.lock also preserves the lane without leaving a blocking pending operation.
        repo.find_worktree("foreign-locked-lane")?.unlock()?;
        let index_lock = repo
            .commondir()
            .join("worktrees")
            .join("foreign-locked-lane")
            .join("index.lock");
        fs::write(&index_lock, b"locked")?;
        let index_outcome = manager.retire_run_lane(RunLaneRetirementRequest {
            incarnation,
            integration_ref: None,
        })?;
        assert_eq!(index_outcome.status, RunLaneRetirementStatus::Preserved);
        assert_eq!(
            index_outcome.reason,
            Some(RunLanePreservationReason::ForeignWorktreeLock)
        );
        let listed2 = manager.list()?;
        assert_eq!(listed2.len(), 1);
        fs::remove_file(&index_lock)?;
    }

    // 2. Unrelated abandoned create operation fails closed in retire_run_lane (never recovered
    //    without a capability-bound cleanliness input).
    {
        let (_temp, repo_path, repo, head_oid) = init_test_repo()?;
        let manager = WorktreeManager::new(&repo_path);
        let (_record, incarnation) =
            manager.create_for_test_with_incarnation(WorktreeCreateOptions {
                agent_id: "retire-with-abandoned-create".to_string(),
                branch: None,
                base: None,
                worktree_root: None,
            })?;
        let store = ManagedWorktreeRegistryStore::open(&repo)?;
        {
            let lock = store.lock()?;
            let mut registry = store.load(&lock)?;
            let existing = registry
                .records
                .get("retire-with-abandoned-create")
                .cloned()
                .context("expected binding")?;
            registry.operations.insert(
                "abandoned-create-lane".to_string(),
                ManagedWorktreeOperation {
                    kind: ManagedWorktreeOperationKind::Create,
                    relative_paths: false,
                    phase: ManagedWorktreeOperationPhase::CreateIntent,
                    name: "abandoned-create-lane".to_string(),
                    root: existing.root.clone(),
                    root_identity: existing.root_identity.clone(),
                    path: existing.root.join("abandoned-create-lane"),
                    prepared_path_identity: None,
                    staging_root: None,
                    staging_root_identity: None,
                    staging_path: None,
                    staged_path_identity: None,
                    staged_metadata: None,
                    branch: "agent/abandoned-create-lane".to_string(),
                    base_oid: head_oid.to_string(),
                    branch_preexisting_oid: None,
                    branch_ownership: ManagedBranchOwnership::CreatedByMars,
                    owned_branch_oid: None,
                    created_branch_ref_stamp: None,
                    created_branch_reflog_first_line: None,
                    binding: None,
                    delete_branch: false,
                    force: false,
                    expected_branch_oid: None,
                    gc_dirtiness_checksum: None,
                    removal_safety: None,
                    worktree_quarantine_path: None,
                    worktree_quarantine_identity: None,
                    metadata_quarantine_path: None,
                    metadata_quarantine_identity: None,
                },
            );
            store.save(&lock, &mut registry)?;
        }
        let err = manager
            .retire_run_lane(RunLaneRetirementRequest {
                incarnation,
                integration_ref: None,
            })
            .expect_err("retire_run_lane must fail closed on unrelated abandoned create");
        assert!(err
            .to_string()
            .contains("capability-bound repository cleanliness"));
    }

    // 3. Neutral arbitration creation with an unrelated intact pending RunRetirement reuses
    //    NeutralClaimBoundary's held claims lock without self-contention timeout.
    {
        let (_temp, repo_path, repo, head_oid) = init_test_repo()?;
        let manager = WorktreeManager::new(&repo_path);
        let (_record, _incarnation) =
            manager.create_for_test_with_incarnation(WorktreeCreateOptions {
                agent_id: "pending-retire-before-neutral".to_string(),
                branch: None,
                base: None,
                worktree_root: None,
            })?;
        let sync_store = SyncStore::open(&repo_path)?;
        let claim = sync_store.claim_paths("other-agent", ["README.md"])?;
        let _ = prepare_run_retirement_operation(
            &repo,
            "pending-retire-before-neutral",
            RunRetirementBranchEligibility::ZeroCommit {
                base_oid: head_oid.to_string(),
            },
            head_oid,
        )?;
        let neutral = manager.create_neutral_for_test(NeutralWorktreeCreateOptions {
            arbiter_agent_id: "neutral-arbiter".to_string(),
            source_agent_ids: ["source-a".to_string(), "source-b".to_string()],
            base_oid: head_oid,
            worktree_root: None,
        })?;
        assert!(neutral.path.exists());
        sync_store.release(claim.token)?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn run_retirement_guards_claims_contention_submodules_prequarantine_checkout_and_surviving_lock(
) -> Result<()> {
    // 1. Claims lock contention: try_lock_run_retirement_claims fails immediately (non-blocking)
    //    without acquiring any blocking init lock when another holder owns the claims lock.
    {
        let (_temp, _repo_path, repo, _head_oid) = init_test_repo()?;
        let held = lock_run_retirement_claims(&repo)?;
        let started = std::time::Instant::now();
        let err = try_lock_run_retirement_claims(&repo).expect_err(
            "non-blocking recovery lock must fail immediately when claims lock is held",
        );
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_secs(2),
            "non-blocking claims lock waited too long ({elapsed:?}), indicating blocking init/lock"
        );
        assert!(
            format!("{err:#}").contains("busy"),
            "expected busy error, got: {err:#}"
        );
        drop(held);
    }

    // 2. Populated submodule with uncommitted changes is preserved at BOTH entrypoint and
    //    RemovePrepared recovery (despite GC status passing --ignore-submodules=all).
    {
        let (_temp, repo_path, repo, head_oid) = init_test_repo()?;
        // Add a gitlink entry (mode 160000) to HEAD so worktrees inherit a submodule entry.
        {
            let sig = Signature::now("Test Author", "test@example.com")?;
            let parent = repo.find_commit(head_oid)?;
            let parent_tree = parent.tree()?;
            let mut builder = repo.treebuilder(Some(&parent_tree))?;
            builder.insert("submod", head_oid, 0o160000)?;
            let new_tree_id = builder.write()?;
            let new_tree = repo.find_tree(new_tree_id)?;
            let new_oid = repo.commit(
                Some("HEAD"),
                &sig,
                &sig,
                "add gitlink submodule entry",
                &new_tree,
                &[&parent],
            )?;
            let _ = new_oid;
            let mut checkout = git2::build::CheckoutBuilder::new();
            checkout.force();
            repo.checkout_head(Some(&mut checkout))?;
        }
        let manager = WorktreeManager::new(&repo_path);
        let (record, incarnation) =
            manager.create_for_test_with_incarnation(WorktreeCreateOptions {
                agent_id: "submodule-lane".to_string(),
                branch: None,
                base: None,
                worktree_root: None,
            })?;
        // Populate the submodule directory with an uncommitted file inside the worktree.
        let sub_dir = record.path.join("submod");
        fs::create_dir_all(&sub_dir)?;
        fs::write(
            sub_dir.join("dirty-sub.txt"),
            "uncommitted submodule work\n",
        )?;

        // Entrypoint must preserve the lane as PopulatedSubmodule.
        let outcome = manager.retire_run_lane(RunLaneRetirementRequest {
            incarnation,
            integration_ref: None,
        })?;
        assert_eq!(outcome.status, RunLaneRetirementStatus::Preserved);
        assert_eq!(
            outcome.reason,
            Some(RunLanePreservationReason::PopulatedSubmodule)
        );
        assert!(sub_dir.join("dirty-sub.txt").exists());

        // RemovePrepared recovery must also abort and preserve the populated submodule.
        let current_head = repo.head()?.peel_to_commit()?.id();
        let (store, _binding, _wt_q, _meta_q) = prepare_run_retirement_operation(
            &repo,
            "submodule-lane",
            RunRetirementBranchEligibility::ZeroCommit {
                base_oid: current_head.to_string(),
            },
            current_head,
        )?;
        let lock = store.lock()?;
        let mut registry = store.load(&lock)?;
        recover_pending_operations(&repo, &store, &lock, &mut registry)?;
        assert!(!registry.operations.contains_key("submodule-lane"));
        assert!(registry.records.contains_key("submodule-lane"));
        assert!(sub_dir.join("dirty-sub.txt").exists());
    }

    // 3. Pre-quarantine checkout guard: if the primary worktree already checks out the retiring
    //    branch, retire_run_lane preserves the lane BEFORE quarantine and leaves no stuck operation.
    {
        let (_temp, repo_path, repo, _head_oid) = init_test_repo()?;
        let manager = WorktreeManager::new(&repo_path);
        let (record, incarnation) =
            manager.create_for_test_with_incarnation(WorktreeCreateOptions {
                agent_id: "checked-out-prequarantine".to_string(),
                branch: None,
                base: None,
                worktree_root: None,
            })?;
        // Simulate primary HEAD checking out the retiring branch (e.g. git checkout --ignore-other-worktrees).
        fs::write(
            repo.path().join("HEAD"),
            format!("ref: refs/heads/{}\n", record.branch),
        )?;

        let outcome = manager.retire_run_lane(RunLaneRetirementRequest {
            incarnation,
            integration_ref: None,
        })?;
        assert_eq!(outcome.status, RunLaneRetirementStatus::Preserved);
        assert_eq!(
            outcome.reason,
            Some(RunLanePreservationReason::BranchCheckedOutElsewhere)
        );
        assert!(record.path.exists());
        assert_eq!(manager.list()?.len(), 1);
    }

    // 4. Surviving <integration_ref>.lock after post-deletion crash: idempotent recovery at
    //    MetadataDeleted completes without locking integration_ref AND preserves the .lock file.
    {
        let (_temp, repo_path, repo, head_oid) = init_test_repo()?;
        let manager = WorktreeManager::new(&repo_path);
        let (record, _incarnation) =
            manager.create_for_test_with_incarnation(WorktreeCreateOptions {
                agent_id: "surviving-lock-recover".to_string(),
                branch: None,
                base: None,
                worktree_root: None,
            })?;
        repo.reference("refs/heads/lock-trunk", head_oid, true, "trunk")?;
        let (store, binding, _wt_q, _meta_q) = prepare_run_retirement_operation(
            &repo,
            "surviving-lock-recover",
            RunRetirementBranchEligibility::MergedInto {
                integration_ref: "refs/heads/lock-trunk".to_string(),
            },
            head_oid,
        )?;
        fs::remove_dir_all(&binding.path)?;
        fs::remove_dir_all(&binding.metadata_dir)?;
        {
            let lock = store.lock()?;
            let mut registry = store.load(&lock)?;
            let op = registry
                .operations
                .get_mut("surviving-lock-recover")
                .expect("op");
            op.phase = ManagedWorktreeOperationPhase::MetadataDeleted;
            store.save(&lock, &mut registry)?;
        }
        // Simulate retiring branch already deleted + surviving refs/heads/lock-trunk.lock file.
        repo.find_reference(&format!("refs/heads/{}", record.branch))?
            .delete()?;
        let surviving_lock = repo.commondir().join("refs/heads/lock-trunk.lock");
        fs::write(&surviving_lock, b"foreign-or-crash-lock")?;

        let lock = store.lock()?;
        let mut registry = store.load(&lock)?;
        recover_pending_operations(&repo, &store, &lock, &mut registry)?;
        assert!(!registry.operations.contains_key("surviving-lock-recover"));
        assert!(!registry.records.contains_key("surviving-lock-recover"));
        assert!(
            surviving_lock.exists(),
            "surviving integration_ref.lock must be preserved untouched during idempotent recovery"
        );
    }

    // 5. Nested `.worktrees/` checkout store and deinitialized submodule `modules/` metadata
    //    are both preserved at entrypoint and during RemovePrepared recovery.
    {
        let (_temp, repo_path, repo, head_oid) = init_test_repo()?;
        let manager = WorktreeManager::new(&repo_path);
        let (record, incarnation) =
            manager.create_for_test_with_incarnation(WorktreeCreateOptions {
                agent_id: "nested-and-modules-lane".to_string(),
                branch: None,
                base: None,
                worktree_root: None,
            })?;
        // 5a: Nested `.worktrees/child/` (ignored by GC status) must be preserved.
        let nested_wt = record.path.join(".worktrees").join("child");
        fs::create_dir_all(&nested_wt)?;
        fs::write(nested_wt.join("wip.txt"), "nested wip\n")?;
        let nested_outcome = manager.retire_run_lane(RunLaneRetirementRequest {
            incarnation: incarnation.clone(),
            integration_ref: None,
        })?;
        assert_eq!(nested_outcome.status, RunLaneRetirementStatus::Preserved);
        assert_eq!(
            nested_outcome.reason,
            Some(RunLanePreservationReason::PopulatedSubmodule)
        );
        assert!(nested_wt.join("wip.txt").exists());
        fs::remove_dir_all(record.path.join(".worktrees"))?;

        // 5b: Retained submodule metadata under `<metadata_dir>/modules/example` (deinitialized
        //     submodule with empty checkout) must be preserved at entrypoint AND recovery.
        let modules_example = repo
            .commondir()
            .join("worktrees")
            .join("nested-and-modules-lane")
            .join("modules")
            .join("example");
        fs::create_dir_all(&modules_example)?;
        fs::write(modules_example.join("HEAD"), b"ref: refs/heads/main\n")?;
        let mod_outcome = manager.retire_run_lane(RunLaneRetirementRequest {
            incarnation,
            integration_ref: None,
        })?;
        assert_eq!(mod_outcome.status, RunLaneRetirementStatus::Preserved);
        assert_eq!(
            mod_outcome.reason,
            Some(RunLanePreservationReason::PopulatedSubmodule)
        );
        let (store, _binding, _wt_q, _meta_q) = prepare_run_retirement_operation(
            &repo,
            "nested-and-modules-lane",
            RunRetirementBranchEligibility::ZeroCommit {
                base_oid: head_oid.to_string(),
            },
            head_oid,
        )?;
        let lock = store.lock()?;
        let mut registry = store.load(&lock)?;
        recover_pending_operations(&repo, &store, &lock, &mut registry)?;
        assert!(!registry.operations.contains_key("nested-and-modules-lane"));
        assert!(registry.records.contains_key("nested-and-modules-lane"));
        assert!(modules_example.join("HEAD").exists());
    }

    // 6. Retry worktree lane (`worker.attempt-2`) executing under `claim_owner_agent_id = "worker"`
    //    must detect active claims held by `"worker"` at BOTH entrypoint and RemovePrepared recovery.
    {
        let (_temp, repo_path, repo, head_oid) = init_test_repo()?;
        let manager = WorktreeManager::new(&repo_path);
        let (record, mut incarnation) =
            manager.create_for_test_with_incarnation(WorktreeCreateOptions {
                agent_id: "worker.attempt-2".to_string(),
                branch: None,
                base: None,
                worktree_root: None,
            })?;
        incarnation.claim_owner_agent_id = Some("worker".to_string());
        let sync_store = SyncStore::open(&repo_path)?;
        let claim = sync_store.claim_paths("worker", ["README.md"])?;

        let outcome = manager.retire_run_lane(RunLaneRetirementRequest {
            incarnation,
            integration_ref: None,
        })?;
        assert_eq!(outcome.status, RunLaneRetirementStatus::Preserved);
        assert_eq!(outcome.reason, Some(RunLanePreservationReason::ActiveClaim));
        assert!(record.path.exists());

        // Also verify RemovePrepared recovery respects persisted claim_owner_agent_id.
        let (store, _binding, _wt_q, _meta_q) = prepare_run_retirement_operation(
            &repo,
            "worker.attempt-2",
            RunRetirementBranchEligibility::ZeroCommit {
                base_oid: head_oid.to_string(),
            },
            head_oid,
        )?;
        {
            let lock = store.lock()?;
            let mut registry = store.load(&lock)?;
            if let Some(ManagedRemovalSafety::RunRetirement {
                claim_owner_agent_id,
                ..
            }) = registry
                .operations
                .get_mut("worker.attempt-2")
                .and_then(|op| op.removal_safety.as_mut())
            {
                *claim_owner_agent_id = Some("worker".to_string());
            }
            store.save(&lock, &mut registry)?;
        }
        let lock = store.lock()?;
        let mut registry = store.load(&lock)?;
        recover_pending_operations(&repo, &store, &lock, &mut registry)?;
        assert!(!registry.operations.contains_key("worker.attempt-2"));
        assert!(registry.records.contains_key("worker.attempt-2"));
        assert!(record.path.exists());
        sync_store.release(claim.token)?;
    }

    // 7. `.worktrees-quarantine-*` without any `.git` marker AND worktree-private
    //    `refs/worktree/keep` are preserved at BOTH entrypoint and RemovePrepared recovery.
    {
        let (_temp, repo_path, repo, head_oid) = init_test_repo()?;
        let manager = WorktreeManager::new(&repo_path);
        let (record, incarnation) =
            manager.create_for_test_with_incarnation(WorktreeCreateOptions {
                agent_id: "quarantine-and-private-refs".to_string(),
                branch: None,
                base: None,
                worktree_root: None,
            })?;
        // 7a: `.worktrees-quarantine-old/child/wip.txt` (no .git marker).
        let q_child = record.path.join(".worktrees-quarantine-old").join("child");
        fs::create_dir_all(&q_child)?;
        fs::write(q_child.join("wip.txt"), "quarantined wip\n")?;
        let q_outcome = manager.retire_run_lane(RunLaneRetirementRequest {
            incarnation: incarnation.clone(),
            integration_ref: None,
        })?;
        assert_eq!(q_outcome.status, RunLaneRetirementStatus::Preserved);
        assert_eq!(
            q_outcome.reason,
            Some(RunLanePreservationReason::PopulatedSubmodule)
        );
        assert!(q_child.join("wip.txt").exists());
        fs::remove_dir_all(record.path.join(".worktrees-quarantine-old"))?;

        // 7b: Worktree-private reference `refs/worktree/keep` under metadata_dir.
        let private_ref = repo
            .commondir()
            .join("worktrees")
            .join("quarantine-and-private-refs")
            .join("refs")
            .join("worktree")
            .join("keep");
        fs::create_dir_all(private_ref.parent().expect("parent"))?;
        fs::write(&private_ref, format!("{head_oid}\n"))?;
        let pref_outcome = manager.retire_run_lane(RunLaneRetirementRequest {
            incarnation,
            integration_ref: None,
        })?;
        assert_eq!(pref_outcome.status, RunLaneRetirementStatus::Preserved);
        assert_eq!(
            pref_outcome.reason,
            Some(RunLanePreservationReason::PopulatedSubmodule)
        );
        let (store, _binding, _wt_q, _meta_q) = prepare_run_retirement_operation(
            &repo,
            "quarantine-and-private-refs",
            RunRetirementBranchEligibility::ZeroCommit {
                base_oid: head_oid.to_string(),
            },
            head_oid,
        )?;
        let lock = store.lock()?;
        let mut registry = store.load(&lock)?;
        recover_pending_operations(&repo, &store, &lock, &mut registry)?;
        assert!(!registry
            .operations
            .contains_key("quarantine-and-private-refs"));
        assert!(registry.records.contains_key("quarantine-and-private-refs"));
        assert!(private_ref.exists());
    }

    // 8. Post-attempt crash (`branch_delete_attempted == true`):
    //    8a: User recreates the branch as a loose ref at the EXACT SAME OID (no inode-holder hack)
    //        -> recovery MUST preserve it unconditionally!
    //    8b: User recreates the branch AND packs refs (`packed-refs`, no loose ref) at the SAME OID
    //        -> recovery MUST preserve it unconditionally!
    //    8c: Branch is absent after crash -> recovery completes idempotently!
    {
        let (_temp, repo_path, repo, head_oid) = init_test_repo()?;
        let manager = WorktreeManager::new(&repo_path);
        let (record, _incarnation) =
            manager.create_for_test_with_incarnation(WorktreeCreateOptions {
                agent_id: "recreated-user-branch".to_string(),
                branch: None,
                base: None,
                worktree_root: None,
            })?;
        let (store, binding, _wt_q, _meta_q) = prepare_run_retirement_operation(
            &repo,
            "recreated-user-branch",
            RunRetirementBranchEligibility::ZeroCommit {
                base_oid: head_oid.to_string(),
            },
            head_oid,
        )?;
        fs::remove_dir_all(&binding.path)?;
        fs::remove_dir_all(&binding.metadata_dir)?;
        {
            let lock = store.lock()?;
            let mut registry = store.load(&lock)?;
            let op = registry
                .operations
                .get_mut("recreated-user-branch")
                .expect("op");
            op.phase = ManagedWorktreeOperationPhase::MetadataDeleted;
            if let Some(ManagedRemovalSafety::RunRetirement {
                branch_delete_attempted,
                ..
            }) = op.removal_safety.as_mut()
            {
                *branch_delete_attempted = true;
            }
            store.save(&lock, &mut registry)?;
        }
        // 8a: Delete and recreate as loose ref at exact same OID (no inode holder needed).
        let ref_name = format!("refs/heads/{}", record.branch);
        repo.find_reference(&ref_name)?.delete()?;
        repo.reference(&ref_name, head_oid, true, "user recreated loose branch")?;
        {
            let lock = store.lock()?;
            let mut registry = store.load(&lock)?;
            let err = recover_pending_operations(&repo, &store, &lock, &mut registry)
                .expect_err("loose recreated user branch after delete attempt must be preserved");
            assert!(
                format!("{err:#}").contains("already attempted deletion"),
                "unexpected error: {err:#}"
            );
            assert!(repo.find_reference(&ref_name).is_ok());
        }

        // 8b: Pack the recreated branch into packed-refs and remove the loose ref file ->
        //     recovery STILL preserves it (no `(None, false)` loophole).
        let packed_refs = repo.commondir().join("packed-refs");
        fs::write(
            &packed_refs,
            format!("# pack-refs with: peeled fully-peeled sorted\n{head_oid} {ref_name}\n"),
        )?;
        let loose_path = loose_local_branch_ref_path(&repo, &record.branch);
        if loose_path.exists() {
            fs::remove_file(&loose_path)?;
        }
        assert!(repo.find_reference(&ref_name).is_ok());
        {
            let lock = store.lock()?;
            let mut registry = store.load(&lock)?;
            let err = recover_pending_operations(&repo, &store, &lock, &mut registry)
                .expect_err("packed recreated user branch after delete attempt must be preserved");
            assert!(
                format!("{err:#}").contains("already attempted deletion"),
                "unexpected error: {err:#}"
            );
            assert!(repo.find_reference(&ref_name).is_ok());
        }

        // 8c: Once the branch is actually absent, recovery completes idempotently.
        repo.find_reference(&ref_name)?.delete()?;
        {
            let lock = store.lock()?;
            let mut registry = store.load(&lock)?;
            recover_pending_operations(&repo, &store, &lock, &mut registry)?;
            assert!(!registry.operations.contains_key("recreated-user-branch"));
            assert!(!registry.records.contains_key("recreated-user-branch"));
        }
    }

    // 9. Branch deleted and recreated at the ORIGINAL OID BEFORE retirement begins ->
    //    retire_run_lane detects broken creation-time branch continuity and preserves the lane!
    {
        let (_temp, repo_path, repo, head_oid) = init_test_repo()?;
        let manager = WorktreeManager::new(&repo_path);
        let (record, incarnation) =
            manager.create_for_test_with_incarnation(WorktreeCreateOptions {
                agent_id: "pre-retire-recreated-branch".to_string(),
                branch: None,
                base: None,
                worktree_root: None,
            })?;
        let ref_name = format!("refs/heads/{}", record.branch);
        repo.find_reference(&ref_name)?.delete()?;
        // Sleep 2ms so mtime/ctime nanoseconds advance even if the filesystem reuses the inode.
        std::thread::sleep(std::time::Duration::from_millis(2));
        repo.reference(
            &ref_name,
            head_oid,
            true,
            "user replaced branch before retirement",
        )?;

        let outcome = manager.retire_run_lane(RunLaneRetirementRequest {
            incarnation,
            integration_ref: None,
        })?;
        assert_eq!(outcome.status, RunLaneRetirementStatus::Preserved);
        assert_eq!(
            outcome.reason,
            Some(RunLanePreservationReason::BranchNotOwnedByMars)
        );
        assert!(record.path.exists());
        assert!(repo.find_reference(&ref_name).is_ok());
    }

    // 10. Crash after WorktreeQuarantined, followed by creation of a worktree-private ref
    //     `refs/worktree/keep` under metadata_dir -> recovery fails closed BEFORE metadata
    //     quarantine/deletion and preserves `refs/worktree/keep`!
    {
        let (_temp, repo_path, repo, head_oid) = init_test_repo()?;
        let manager = WorktreeManager::new(&repo_path);
        let (record, _incarnation) =
            manager.create_for_test_with_incarnation(WorktreeCreateOptions {
                agent_id: "post-wt-quarantine-private-ref".to_string(),
                branch: None,
                base: None,
                worktree_root: None,
            })?;
        let (store, binding, wt_q, _meta_q) = prepare_run_retirement_operation(
            &repo,
            "post-wt-quarantine-private-ref",
            RunRetirementBranchEligibility::ZeroCommit {
                base_oid: head_oid.to_string(),
            },
            head_oid,
        )?;
        // Simulate WorktreeQuarantined persisted after worktree was moved to quarantine.
        fs::rename(&binding.path, &wt_q)?;
        {
            let lock = store.lock()?;
            let mut registry = store.load(&lock)?;
            let op = registry
                .operations
                .get_mut("post-wt-quarantine-private-ref")
                .expect("op");
            op.phase = ManagedWorktreeOperationPhase::WorktreeQuarantined;
            op.worktree_quarantine_identity = Some(binding.path_identity.clone());
            store.save(&lock, &mut registry)?;
        }
        // Now create a worktree-private ref under metadata_dir after WorktreeQuarantined.
        let private_ref = binding
            .metadata_dir
            .join("refs")
            .join("worktree")
            .join("keep");
        fs::create_dir_all(private_ref.parent().expect("parent"))?;
        fs::write(&private_ref, format!("{head_oid}\n"))?;

        let lock = store.lock()?;
        let mut registry = store.load(&lock)?;
        let err = recover_pending_operations(&repo, &store, &lock, &mut registry)
            .expect_err("private ref added after WorktreeQuarantined must fail closed");
        assert!(
            format!("{err:#}").contains("worktree-private Git references"),
            "unexpected error: {err:#}"
        );
        assert!(
            private_ref.exists(),
            "worktree-private ref must be preserved and not deleted"
        );
        assert!(
            repo.find_reference(&format!("refs/heads/{}", record.branch))
                .is_ok(),
            "branch must remain preserved when metadata quarantine fails closed"
        );
    }

    // 11. Moved-tip branch (`MergedInto`) whose reflog chain was broken by delete+recreate
    //     (even if a stale reflog with the original first line survived) -> preserved!
    {
        let (_temp, repo_path, repo, _head_oid) = init_test_repo()?;
        let manager = WorktreeManager::new(&repo_path);
        let (record, incarnation) =
            manager.create_for_test_with_incarnation(WorktreeCreateOptions {
                agent_id: "moved-broken-reflog".to_string(),
                branch: None,
                base: None,
                worktree_root: None,
            })?;
        let lane_oid = commit_in_worktree(&record.path, "work.txt", "data\n", "lane commit")?;
        repo.reference("refs/heads/trunk-merged", lane_oid, true, "merge lane")?;
        // Simulate an intermediate deletion (`lane_oid -> 0000...`) followed by recreation
        // (`0000... -> lane_oid`): adjacent OIDs match `0000...`, so continuity MUST reject
        // zero-valued intermediate entries!
        let reflog_path = loose_local_branch_reflog_path(&repo, &record.branch);
        let existing_log = fs::read_to_string(&reflog_path)?;
        let tampered_log = format!(
            "{existing_log}{lane_oid} 0000000000000000000000000000000000000000 User <user@example.com> 1700000000 +0000\tbranch: deleted\n0000000000000000000000000000000000000000 {lane_oid} User <user@example.com> 1700000001 +0000\tbranch: recreated\n"
        );
        fs::write(&reflog_path, tampered_log)?;

        let outcome = manager.retire_run_lane(RunLaneRetirementRequest {
            incarnation,
            integration_ref: Some("refs/heads/trunk-merged".to_string()),
        })?;
        assert_eq!(outcome.status, RunLaneRetirementStatus::Preserved);
        assert_eq!(
            outcome.reason,
            Some(RunLanePreservationReason::BranchNotOwnedByMars)
        );
        assert!(record.path.exists());
        assert!(repo
            .find_reference(&format!("refs/heads/{}", record.branch))
            .is_ok());
    }

    // 12. Container-backed metadata quarantine (`<metadata_quarantine>/payload/refs/worktree/keep`)
    //     in WorktreeQuarantined / WorktreeDeleted -> inspects `payload/` via quarantined_payload_root,
    //     fails closed, and preserves the private ref!
    {
        let (_temp, repo_path, repo, head_oid) = init_test_repo()?;
        let manager = WorktreeManager::new(&repo_path);
        let (record, _incarnation) =
            manager.create_for_test_with_incarnation(WorktreeCreateOptions {
                agent_id: "container-meta-private-ref".to_string(),
                branch: None,
                base: None,
                worktree_root: None,
            })?;
        let (store, binding, wt_q, meta_q) = prepare_run_retirement_operation(
            &repo,
            "container-meta-private-ref",
            RunRetirementBranchEligibility::ZeroCommit {
                base_oid: head_oid.to_string(),
            },
            head_oid,
        )?;
        // Quarantine worktree normally, then FORCE container-backed metadata quarantine
        // so the real metadata lives under `<meta_q>/payload/`.
        fs::rename(&binding.path, &wt_q)?;
        let metadata_root_path = store.repository.common_dir.join("worktrees");
        let meta_root = SafeRoot::open_existing(&metadata_root_path)?;
        let meta_q_name = meta_q.file_name().expect("meta_q name");
        {
            let _errno = crate::safe_state::inject_rename_noreplace_errno(libc::EINVAL);
            let _quarantined = quarantine_bound_directory(
                &metadata_root_path,
                &binding.metadata_dir,
                &meta_q,
                &binding.metadata_dir_identity,
            )?;
        }
        assert!(!binding.metadata_dir.exists());
        // Verify container fallback actually placed the metadata under `payload/`.
        let payload_root = crate::safe_state::quarantined_payload_root(
            &meta_root,
            meta_q_name,
            &binding.metadata_dir_identity,
        )?
        .expect("container payload root");
        assert_eq!(
            payload_root.path().file_name(),
            Some(OsStr::new("payload")),
            "test must exercise container-backed payload/ layout"
        );
        let private_ref = payload_root
            .path()
            .join("refs")
            .join("worktree")
            .join("keep");
        fs::create_dir_all(private_ref.parent().expect("parent"))?;
        fs::write(&private_ref, format!("{head_oid}\n"))?;
        {
            let lock = store.lock()?;
            let mut registry = store.load(&lock)?;
            let op = registry
                .operations
                .get_mut("container-meta-private-ref")
                .expect("op");
            op.phase = ManagedWorktreeOperationPhase::WorktreeQuarantined;
            op.worktree_quarantine_identity = Some(binding.path_identity.clone());
            store.save(&lock, &mut registry)?;
        }
        {
            let lock = store.lock()?;
            let mut registry = store.load(&lock)?;
            let err = recover_pending_operations(&repo, &store, &lock, &mut registry)
                .expect_err("container-backed metadata with private ref must fail closed");
            assert!(
                format!("{err:#}").contains("worktree-private Git references"),
                "unexpected error: {err:#}"
            );
            assert!(private_ref.exists());
        }
        // Also verify WorktreeDeleted phase inspects BOTH container-backed quarantine AND
        // deterministic cleanup-coordinate recovery before deletion!
        {
            let lock = store.lock()?;
            let mut registry = store.load(&lock)?;
            let op = registry
                .operations
                .get_mut("container-meta-private-ref")
                .expect("op");
            op.phase = ManagedWorktreeOperationPhase::WorktreeDeleted;
            op.metadata_quarantine_identity = Some(binding.metadata_dir_identity.clone());
            store.save(&lock, &mut registry)?;
        }
        {
            let lock = store.lock()?;
            let mut registry = store.load(&lock)?;
            let err = recover_pending_operations(&repo, &store, &lock, &mut registry)
                .expect_err("WorktreeDeleted container metadata with private ref must fail closed");
            assert!(
                format!("{err:#}").contains("worktree-private Git references"),
                "unexpected error: {err:#}"
            );
            assert!(private_ref.exists());
        }
        // Move the container quarantine to its deterministic cleanup coordinate (simulating
        // crash during `remove_quarantined_bound_directory`) -> recovery STILL inspects it!
        let cleanup_name = crate::safe_state::quarantined_direct_child_cleanup_name(
            meta_q_name,
            &binding.metadata_dir_identity,
        )?;
        let cleanup_path = metadata_root_path.join(&cleanup_name);
        fs::rename(&meta_q, &cleanup_path)?;
        assert!(!meta_q.exists());
        assert!(cleanup_path.exists());
        {
            let lock = store.lock()?;
            let mut registry = store.load(&lock)?;
            let err = recover_pending_operations(&repo, &store, &lock, &mut registry).expect_err(
                "WorktreeDeleted cleanup-path metadata with private ref must fail closed",
            );
            assert!(
                format!("{err:#}").contains("worktree-private Git references"),
                "unexpected error: {err:#}"
            );
            assert!(cleanup_path.join("payload/refs/worktree/keep").exists());
            assert!(repo
                .find_reference(&format!("refs/heads/{}", record.branch))
                .is_ok());
        }
    }

    // 14. Post-attempt crash (`branch_delete_attempted == true`) where retiring branch is already
    //     absent AND a surviving `<retiring_ref>.lock` exists -> completes idempotently WITHOUT
    //     deleting the surviving `.lock` file!
    {
        let (_temp, repo_path, repo, head_oid) = init_test_repo()?;
        let manager = WorktreeManager::new(&repo_path);
        let (record, _incarnation) =
            manager.create_for_test_with_incarnation(WorktreeCreateOptions {
                agent_id: "absent-branch-surviving-lock".to_string(),
                branch: None,
                base: None,
                worktree_root: None,
            })?;
        let (store, binding, _wt_q, _meta_q) = prepare_run_retirement_operation(
            &repo,
            "absent-branch-surviving-lock",
            RunRetirementBranchEligibility::ZeroCommit {
                base_oid: head_oid.to_string(),
            },
            head_oid,
        )?;
        fs::remove_dir_all(&binding.path)?;
        fs::remove_dir_all(&binding.metadata_dir)?;
        {
            let lock = store.lock()?;
            let mut registry = store.load(&lock)?;
            let op = registry
                .operations
                .get_mut("absent-branch-surviving-lock")
                .expect("op");
            op.phase = ManagedWorktreeOperationPhase::MetadataDeleted;
            if let Some(ManagedRemovalSafety::RunRetirement {
                branch_delete_attempted,
                ..
            }) = op.removal_safety.as_mut()
            {
                *branch_delete_attempted = true;
            }
            store.save(&lock, &mut registry)?;
        }
        let ref_name = format!("refs/heads/{}", record.branch);
        repo.find_reference(&ref_name)?.delete()?;
        let retiring_lock_path = repo.commondir().join(format!("{ref_name}.lock"));
        if let Some(parent) = retiring_lock_path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&retiring_lock_path, b"foreign-or-residual-lock")?;

        let lock = store.lock()?;
        let mut registry = store.load(&lock)?;
        recover_pending_operations(&repo, &store, &lock, &mut registry)?;
        assert!(!registry
            .operations
            .contains_key("absent-branch-surviving-lock"));
        assert!(!registry
            .records
            .contains_key("absent-branch-surviving-lock"));
        assert!(
            retiring_lock_path.exists(),
            "idempotent recovery must preserve foreign/residual lock file without deleting it"
        );
    }

    // 15. Real serialized legacy `CreateObserved` operation (deserializing with
    //     `created_branch_ref_stamp: None`, `created_branch_reflog_first_line: None`)
    //     recovers cleanly into `registry.records`, AND `retire_run_lane` preserves it!
    {
        let (_temp, repo_path, repo, head_oid) = init_test_repo()?;
        let manager = WorktreeManager::new(&repo_path);
        let (record, incarnation) =
            manager.create_for_test_with_incarnation(WorktreeCreateOptions {
                agent_id: "legacy-create-observed".to_string(),
                branch: None,
                base: None,
                worktree_root: None,
            })?;
        let store = ManagedWorktreeRegistryStore::open(&repo)?;
        // Re-lock the worktree as if CreateObserved was interrupted before finalization,
        // serialize the binding & operation WITHOUT the new proof fields, and deserialize back.
        let wt = repo.find_worktree("legacy-create-observed")?;
        wt.lock(Some("mars-creating"))?;
        {
            let lock = store.lock()?;
            let mut registry = store.load(&lock)?;
            let mut binding = registry
                .records
                .remove("legacy-create-observed")
                .expect("binding");
            binding.created_branch_ref_stamp = None;
            binding.created_branch_reflog_first_line = None;
            binding.creation_lock_pending = true;
            // Round-trip through JSON with the new fields omitted to match a pre-upgrade file.
            let mut binding_json = serde_json::to_value(&binding)?;
            binding_json
                .as_object_mut()
                .expect("obj")
                .remove("created_branch_ref_stamp");
            binding_json
                .as_object_mut()
                .expect("obj")
                .remove("created_branch_reflog_first_line");
            let legacy_binding: ManagedWorktreeBinding = serde_json::from_value(binding_json)?;
            let op = ManagedWorktreeOperation {
                kind: ManagedWorktreeOperationKind::Create,
                relative_paths: false,
                phase: ManagedWorktreeOperationPhase::CreateObserved,
                name: legacy_binding.name.clone(),
                root: legacy_binding.root.clone(),
                root_identity: legacy_binding.root_identity.clone(),
                path: legacy_binding.path.clone(),
                prepared_path_identity: Some(legacy_binding.path_identity.clone()),
                staging_root: None,
                staging_root_identity: None,
                staging_path: None,
                staged_path_identity: None,
                staged_metadata: None,
                branch: legacy_binding.branch.clone(),
                base_oid: head_oid.to_string(),
                branch_preexisting_oid: None,
                branch_ownership: ManagedBranchOwnership::CreatedByMars,
                owned_branch_oid: Some(head_oid.to_string()),
                created_branch_ref_stamp: None,
                created_branch_reflog_first_line: None,
                binding: Some(legacy_binding),
                delete_branch: false,
                force: true,
                expected_branch_oid: None,
                gc_dirtiness_checksum: None,
                removal_safety: None,
                worktree_quarantine_path: None,
                worktree_quarantine_identity: None,
                metadata_quarantine_path: None,
                metadata_quarantine_identity: None,
            };
            registry
                .operations
                .insert("legacy-create-observed".to_string(), op);
            store.save(&lock, &mut registry)?;
        }
        {
            let lock = store.lock()?;
            let mut registry = store.load(&lock)?;
            recover_pending_operations_with_creation_cleanliness(
                &repo,
                &store,
                &lock,
                &mut registry,
                CreationCleanliness::TestOnly,
            )?;
            assert!(
                !registry.operations.contains_key("legacy-create-observed"),
                "legacy CreateObserved operation must recover cleanly"
            );
            let recovered = registry
                .records
                .get("legacy-create-observed")
                .expect("recovered binding");
            assert!(recovered.created_branch_ref_stamp.is_none());
            assert!(recovered.created_branch_reflog_first_line.is_none());
        }
        let outcome = manager.retire_run_lane(RunLaneRetirementRequest {
            incarnation,
            integration_ref: None,
        })?;
        assert_eq!(outcome.status, RunLaneRetirementStatus::Preserved);
        assert_eq!(
            outcome.reason,
            Some(RunLanePreservationReason::BranchNotOwnedByMars)
        );
        assert!(record.path.exists());
        assert!(repo
            .find_reference(&format!("refs/heads/{}", record.branch))
            .is_ok());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn dry_run_and_targets_only_gc_skip_all_pending_removal_origins() -> Result<()> {
    let (_temp, repo_path, repo, head_oid) = init_test_repo()?;
    let manager = WorktreeManager::new(&repo_path);
    let (retire_rec, _) = manager.create_for_test_with_incarnation(WorktreeCreateOptions {
        agent_id: "pending-retire-origin".to_string(),
        branch: None,
        base: None,
        worktree_root: None,
    })?;
    let (gc_rec, _) = manager.create_for_test_with_incarnation(WorktreeCreateOptions {
        agent_id: "pending-gc-origin".to_string(),
        branch: None,
        base: None,
        worktree_root: None,
    })?;
    let (explicit_rec, _) = manager.create_for_test_with_incarnation(WorktreeCreateOptions {
        agent_id: "pending-explicit-origin".to_string(),
        branch: None,
        base: None,
        worktree_root: None,
    })?;
    let (store, retire_binding, _, _) = prepare_run_retirement_operation(
        &repo,
        "pending-retire-origin",
        RunRetirementBranchEligibility::ZeroCommit {
            base_oid: head_oid.to_string(),
        },
        head_oid,
    )?;
    // Also persist pending GarbageCollection and Explicit removal operations.
    {
        let lock = store.lock()?;
        let mut registry = store.load(&lock)?;
        for (name, safety, delete_branch) in [
            (
                "pending-gc-origin",
                ManagedRemovalSafety::GarbageCollection {
                    dirtiness: ManagedGcDirtinessSnapshot::Clean,
                    target: ManagedGcTargetSnapshot::Absent,
                },
                false,
            ),
            (
                "pending-explicit-origin",
                ManagedRemovalSafety::Explicit,
                true,
            ),
        ] {
            let binding = registry.records.get(name).cloned().expect("binding");
            let wt_q = deterministic_remove_quarantine_path(
                &binding.root,
                "worktree",
                &binding.name,
                &binding.path_identity,
            );
            let meta_q = deterministic_remove_quarantine_path(
                &store.repository.common_dir.join("worktrees"),
                "metadata",
                &binding.name,
                &binding.metadata_dir_identity,
            );
            registry.operations.insert(
                binding.name.clone(),
                ManagedWorktreeOperation {
                    kind: ManagedWorktreeOperationKind::Remove,
                    relative_paths: false,
                    phase: ManagedWorktreeOperationPhase::RemovePrepared,
                    name: binding.name.clone(),
                    root: binding.root.clone(),
                    root_identity: binding.root_identity.clone(),
                    path: binding.path.clone(),
                    prepared_path_identity: Some(binding.path_identity.clone()),
                    staging_root: None,
                    staging_root_identity: None,
                    staging_path: None,
                    staged_path_identity: None,
                    staged_metadata: None,
                    branch: binding.branch.clone(),
                    base_oid: binding.base_oid.clone(),
                    branch_preexisting_oid: None,
                    branch_ownership: ManagedBranchOwnership::CreatedByMars,
                    owned_branch_oid: Some(binding.created_branch_oid.clone()),
                    created_branch_ref_stamp: binding.created_branch_ref_stamp.clone(),
                    created_branch_reflog_first_line: binding
                        .created_branch_reflog_first_line
                        .clone(),
                    binding: Some(binding),
                    delete_branch,
                    force: true,
                    expected_branch_oid: Some(head_oid.to_string()),
                    gc_dirtiness_checksum: None,
                    removal_safety: Some(safety),
                    worktree_quarantine_path: Some(wt_q),
                    worktree_quarantine_identity: None,
                    metadata_quarantine_path: Some(meta_q),
                    metadata_quarantine_identity: None,
                },
            );
        }
        store.save(&lock, &mut registry)?;
    }

    let dry_report = manager.gc(WorktreeGcOptions {
        worktree_root: None,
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
    })?;
    assert!(dry_report.dry_run);
    for (path, branch) in [
        (&retire_binding.path, &retire_rec.branch),
        (&gc_rec.path, &gc_rec.branch),
        (&explicit_rec.path, &explicit_rec.branch),
    ] {
        assert!(path.exists(), "dry-run GC must not execute pending removal");
        assert!(repo.find_reference(&format!("refs/heads/{branch}")).is_ok());
    }

    let targets_only_report = manager.gc(WorktreeGcOptions {
        worktree_root: None,
        dry_run: false,
        remove_targets: true,
        targets_only: true,
        retention: WorktreeRetentionPolicy::default(),
        allowed_untracked_paths: Vec::new(),
        exclude_agent_id: None,
        candidate_agent_ids: None,
        merged_into_reference: None,
        superseded_by_agent_id: BTreeMap::new(),
        machine_global_retention: None,
    })?;
    assert!(targets_only_report.targets_only);
    for (path, branch) in [
        (&retire_binding.path, &retire_rec.branch),
        (&gc_rec.path, &gc_rec.branch),
        (&explicit_rec.path, &explicit_rec.branch),
    ] {
        assert!(
            path.exists(),
            "targets-only GC must not execute pending removal"
        );
        assert!(repo.find_reference(&format!("refs/heads/{branch}")).is_ok());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn full_gc_preserves_lane_with_aborted_retirement_across_repeated_passes() -> Result<()> {
    let (_temp, repo_path, repo, head_oid) = init_test_repo()?;
    let manager = WorktreeManager::new(&repo_path);
    let (record, _incarnation) =
        manager.create_for_test_with_incarnation(WorktreeCreateOptions {
            agent_id: "aborted-retire-no-claim".to_string(),
            branch: None,
            base: None,
            worktree_root: None,
        })?;
    let (_store, binding, _wt_q, _meta_q) = prepare_run_retirement_operation(
        &repo,
        "aborted-retire-no-claim",
        RunRetirementBranchEligibility::ZeroCommit {
            base_oid: head_oid.to_string(),
        },
        head_oid,
    )?;
    let private_ref = binding
        .metadata_dir
        .join("refs")
        .join("worktree")
        .join("keep");
    fs::create_dir_all(private_ref.parent().expect("parent"))?;
    fs::write(&private_ref, format!("{head_oid}\n"))?;

    // Also create a second lane with nested `.worktrees/child/wip.txt` (ignored by GC
    // bounded status) and an aborted pending RunRetirement operation.
    let (nested_rec, _) = manager.create_for_test_with_incarnation(WorktreeCreateOptions {
        agent_id: "aborted-retire-nested-wip".to_string(),
        branch: None,
        base: None,
        worktree_root: None,
    })?;
    let _ = prepare_run_retirement_operation(
        &repo,
        "aborted-retire-nested-wip",
        RunRetirementBranchEligibility::ZeroCommit {
            base_oid: head_oid.to_string(),
        },
        head_oid,
    )?;
    let nested_wip = nested_rec
        .path
        .join(".worktrees")
        .join("child")
        .join("wip.txt");
    fs::create_dir_all(nested_wip.parent().expect("parent"))?;
    fs::write(&nested_wip, "nested worktree wip\n")?;

    // Run TWO consecutive full GC passes (max_count = Some(0)):
    // Pass 1 aborts & clears both pending RunRetirement operations and skips both lanes.
    // Pass 2 inspects both lanes as normal GC candidates and MUST STILL preserve both
    // `refs/worktree/keep` AND `.worktrees/child/wip.txt`!
    for pass in 1..=2 {
        let _report = manager.gc(WorktreeGcOptions {
            worktree_root: None,
            dry_run: false,
            remove_targets: false,
            targets_only: false,
            retention: WorktreeRetentionPolicy {
                max_age: None,
                max_count: Some(0),
                max_total_bytes: None,
            },
            allowed_untracked_paths: Vec::new(),
            exclude_agent_id: None,
            candidate_agent_ids: None,
            merged_into_reference: None,
            superseded_by_agent_id: BTreeMap::new(),
            machine_global_retention: None,
        })?;
        assert!(
            record.path.exists(),
            "full GC pass {pass} must preserve lane with private Git metadata"
        );
        assert!(
            private_ref.exists(),
            "full GC pass {pass} must preserve refs/worktree/keep"
        );
        assert!(
            nested_wip.exists(),
            "full GC pass {pass} must preserve nested .worktrees/child/wip.txt"
        );
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn pending_gc_recovery_preserves_private_metadata_after_worktree_quarantine() -> Result<()> {
    let (_temp, repo_path, repo, head_oid) = init_test_repo()?;
    let manager = WorktreeManager::new(&repo_path);
    let (_record, _incarnation) =
        manager.create_for_test_with_incarnation(WorktreeCreateOptions {
            agent_id: "gc-post-wt-quarantine-private-ref".to_string(),
            branch: None,
            base: None,
            worktree_root: None,
        })?;
    let _ = SyncStore::open(&repo_path)?;
    let store = ManagedWorktreeRegistryStore::open(&repo)?;
    let (binding, wt_q, meta_q) = {
        let lock = store.lock()?;
        let mut registry = store.load(&lock)?;
        let binding = registry
            .records
            .get("gc-post-wt-quarantine-private-ref")
            .cloned()
            .expect("binding");
        let wt_q = deterministic_remove_quarantine_path(
            &binding.root,
            "worktree",
            &binding.name,
            &binding.path_identity,
        );
        let meta_q = deterministic_remove_quarantine_path(
            &store.repository.common_dir.join("worktrees"),
            "metadata",
            &binding.name,
            &binding.metadata_dir_identity,
        );
        registry.operations.insert(
            binding.name.clone(),
            ManagedWorktreeOperation {
                kind: ManagedWorktreeOperationKind::Remove,
                relative_paths: false,
                phase: ManagedWorktreeOperationPhase::WorktreeQuarantined,
                name: binding.name.clone(),
                root: binding.root.clone(),
                root_identity: binding.root_identity.clone(),
                path: binding.path.clone(),
                prepared_path_identity: Some(binding.path_identity.clone()),
                staging_root: None,
                staging_root_identity: None,
                staging_path: None,
                staged_path_identity: None,
                staged_metadata: None,
                branch: binding.branch.clone(),
                base_oid: binding.base_oid.clone(),
                branch_preexisting_oid: None,
                branch_ownership: ManagedBranchOwnership::CreatedByMars,
                owned_branch_oid: Some(binding.created_branch_oid.clone()),
                created_branch_ref_stamp: binding.created_branch_ref_stamp.clone(),
                created_branch_reflog_first_line: binding.created_branch_reflog_first_line.clone(),
                binding: Some(binding.clone()),
                delete_branch: false,
                force: true,
                expected_branch_oid: Some(head_oid.to_string()),
                gc_dirtiness_checksum: None,
                removal_safety: Some(ManagedRemovalSafety::GarbageCollection {
                    dirtiness: ManagedGcDirtinessSnapshot::Clean,
                    target: ManagedGcTargetSnapshot::Absent,
                }),
                worktree_quarantine_path: Some(wt_q.clone()),
                worktree_quarantine_identity: Some(binding.path_identity.clone()),
                metadata_quarantine_path: Some(meta_q.clone()),
                metadata_quarantine_identity: None,
            },
        );
        store.save(&lock, &mut registry)?;
        (binding, wt_q, meta_q)
    };
    fs::rename(&binding.path, &wt_q)?;
    let private_ref = binding
        .metadata_dir
        .join("refs")
        .join("worktree")
        .join("keep");
    fs::create_dir_all(private_ref.parent().expect("parent"))?;
    fs::write(&private_ref, format!("{head_oid}\n"))?;
    {
        let lock = store.lock()?;
        let mut registry = store.load(&lock)?;
        let err = recover_pending_operations(&repo, &store, &lock, &mut registry)
            .expect_err("GC WorktreeQuarantined must preserve private Git metadata");
        assert!(
            format!("{err:#}").contains("worktree-private Git references"),
            "unexpected error: {err:#}"
        );
        assert!(private_ref.exists());
    }

    // Also verify WorktreeDeleted cleanup-coordinate inspection for GarbageCollection!
    let metadata_root_path = store.repository.common_dir.join("worktrees");
    let meta_q_name = meta_q.file_name().expect("meta_q name");
    {
        let _errno = crate::safe_state::inject_rename_noreplace_errno(libc::EINVAL);
        let _ = quarantine_bound_directory(
            &metadata_root_path,
            &binding.metadata_dir,
            &meta_q,
            &binding.metadata_dir_identity,
        )?;
    }
    let cleanup_name = crate::safe_state::quarantined_direct_child_cleanup_name(
        meta_q_name,
        &binding.metadata_dir_identity,
    )?;
    let cleanup_path = metadata_root_path.join(&cleanup_name);
    fs::rename(&meta_q, &cleanup_path)?;
    {
        let lock = store.lock()?;
        let mut registry = store.load(&lock)?;
        let op = registry
            .operations
            .get_mut("gc-post-wt-quarantine-private-ref")
            .expect("op");
        op.phase = ManagedWorktreeOperationPhase::WorktreeDeleted;
        op.metadata_quarantine_identity = Some(binding.metadata_dir_identity.clone());
        store.save(&lock, &mut registry)?;
    }
    {
        let lock = store.lock()?;
        let mut registry = store.load(&lock)?;
        let err = recover_pending_operations(&repo, &store, &lock, &mut registry)
            .expect_err("GC WorktreeDeleted cleanup path must preserve private Git metadata");
        assert!(
            format!("{err:#}").contains("worktree-private Git references"),
            "unexpected error: {err:#}"
        );
        assert!(cleanup_path.join("payload/refs/worktree/keep").exists());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn full_gc_preserves_retry_lane_with_active_owner_claim_without_pending_retirement() -> Result<()> {
    let (_temp, repo_path, _repo, _head_oid) = init_test_repo()?;
    let manager = WorktreeManager::new(&repo_path);
    let (record, _incarnation) =
        manager.create_for_test_with_incarnation(WorktreeCreateOptions {
            agent_id: "worker.attempt-2".to_string(),
            branch: None,
            base: None,
            worktree_root: None,
        })?;
    let sync_store = SyncStore::open(&repo_path)?;
    let claim = sync_store.claim_paths("worker", ["README.md"])?;
    let _report = manager.gc(WorktreeGcOptions {
        worktree_root: None,
        dry_run: false,
        remove_targets: false,
        targets_only: false,
        retention: WorktreeRetentionPolicy {
            max_age: None,
            max_count: Some(0),
            max_total_bytes: None,
        },
        allowed_untracked_paths: Vec::new(),
        exclude_agent_id: None,
        candidate_agent_ids: None,
        merged_into_reference: None,
        superseded_by_agent_id: BTreeMap::new(),
        machine_global_retention: None,
    })?;
    assert!(
        record.path.exists(),
        "full GC must protect retry lane when base owner holds an active claim"
    );
    sync_store.release(claim.token)?;
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn pending_gc_recovery_refuses_newly_acquired_retry_owner_claim() -> Result<()> {
    let (_temp, repo_path, repo, head_oid) = init_test_repo()?;
    let manager = WorktreeManager::new(&repo_path);
    let (record, _incarnation) =
        manager.create_for_test_with_incarnation(WorktreeCreateOptions {
            agent_id: "worker.attempt-2".to_string(),
            branch: None,
            base: None,
            worktree_root: None,
        })?;
    let store = ManagedWorktreeRegistryStore::open(&repo)?;
    {
        let lock = store.lock()?;
        let mut registry = store.load(&lock)?;
        let binding = registry
            .records
            .get("worker.attempt-2")
            .cloned()
            .expect("binding");
        let wt_q = deterministic_remove_quarantine_path(
            &binding.root,
            "worktree",
            &binding.name,
            &binding.path_identity,
        );
        let meta_q = deterministic_remove_quarantine_path(
            &store.repository.common_dir.join("worktrees"),
            "metadata",
            &binding.name,
            &binding.metadata_dir_identity,
        );
        registry.operations.insert(
            binding.name.clone(),
            ManagedWorktreeOperation {
                kind: ManagedWorktreeOperationKind::Remove,
                relative_paths: false,
                phase: ManagedWorktreeOperationPhase::RemovePrepared,
                name: binding.name.clone(),
                root: binding.root.clone(),
                root_identity: binding.root_identity.clone(),
                path: binding.path.clone(),
                prepared_path_identity: Some(binding.path_identity.clone()),
                staging_root: None,
                staging_root_identity: None,
                staging_path: None,
                staged_path_identity: None,
                staged_metadata: None,
                branch: binding.branch.clone(),
                base_oid: binding.base_oid.clone(),
                branch_preexisting_oid: None,
                branch_ownership: ManagedBranchOwnership::CreatedByMars,
                owned_branch_oid: Some(binding.created_branch_oid.clone()),
                created_branch_ref_stamp: binding.created_branch_ref_stamp.clone(),
                created_branch_reflog_first_line: binding.created_branch_reflog_first_line.clone(),
                binding: Some(binding),
                delete_branch: false,
                force: true,
                expected_branch_oid: Some(head_oid.to_string()),
                gc_dirtiness_checksum: None,
                removal_safety: Some(ManagedRemovalSafety::GarbageCollection {
                    dirtiness: ManagedGcDirtinessSnapshot::Clean,
                    target: ManagedGcTargetSnapshot::Absent,
                }),
                worktree_quarantine_path: Some(wt_q),
                worktree_quarantine_identity: None,
                metadata_quarantine_path: Some(meta_q),
                metadata_quarantine_identity: None,
            },
        );
        store.save(&lock, &mut registry)?;
    }
    let sync_store = SyncStore::open(&repo_path)?;
    let claim = sync_store.claim_paths("worker", ["README.md"])?;
    {
        let lock = store.lock()?;
        let mut registry = store.load(&lock)?;
        let err = recover_pending_operations(&repo, &store, &lock, &mut registry)
            .expect_err("pending GC recovery must refuse active retry-owner claim");
        assert!(
            format!("{err:#}").contains("active durable path claim"),
            "unexpected error: {err:#}"
        );
    }
    assert!(record.path.exists());
    sync_store.release(claim.token)?;
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn create_prepared_recovery_preserves_branch_when_creation_proof_is_missing() -> Result<()> {
    let (_temp, _repo_path, repo, head_oid) = init_test_repo()?;
    let store = ManagedWorktreeRegistryStore::open(&repo)?;
    let worktree_root = default_worktree_root(&repo);
    let root = SafeRoot::open_or_create_managed(&worktree_root)?;
    let commit = repo.find_commit(head_oid)?;

    let name = "create-missing-proof".to_string();
    let branch = "mars/create-missing-proof".to_string();
    let reserved = root.reserve_direct_child_directory(&name)?;
    let staging_name = root.random_direct_child_name("mars-stage")?;
    let staging = root.reserve_direct_child_directory(&staging_name)?;
    repo.branch(&branch, &commit, false)?;
    {
        let lock = store.lock()?;
        let mut registry = store.load(&lock)?;
        registry.operations.insert(
            name.clone(),
            ManagedWorktreeOperation {
                kind: ManagedWorktreeOperationKind::Create,
                relative_paths: false,
                phase: ManagedWorktreeOperationPhase::CreatePrepared,
                name: name.clone(),
                root: root.path().to_path_buf(),
                root_identity: root.identity().clone(),
                path: root.path().join(&name),
                prepared_path_identity: Some(reserved.identity().clone()),
                staging_root: Some(staging.path().to_path_buf()),
                staging_root_identity: Some(staging.identity().clone()),
                staging_path: Some(staging.path().join(&name)),
                staged_path_identity: None,
                staged_metadata: None,
                branch: branch.clone(),
                base_oid: head_oid.to_string(),
                branch_preexisting_oid: None,
                branch_ownership: ManagedBranchOwnership::CreatedByMars,
                owned_branch_oid: Some(head_oid.to_string()),
                created_branch_ref_stamp: None,
                created_branch_reflog_first_line: None,
                binding: None,
                delete_branch: false,
                force: false,
                expected_branch_oid: None,
                gc_dirtiness_checksum: None,
                removal_safety: None,
                worktree_quarantine_path: None,
                worktree_quarantine_identity: None,
                metadata_quarantine_path: None,
                metadata_quarantine_identity: None,
            },
        );
        store.save(&lock, &mut registry)?;
        recover_pending_operations_with_creation_cleanliness(
            &repo,
            &store,
            &lock,
            &mut registry,
            CreationCleanliness::TestOnly,
        )?;
        assert!(!registry.operations.contains_key(&name));
    }
    assert!(!reserved.path().exists());
    assert!(!staging.path().exists());
    assert!(
        repo.find_reference(&format!("refs/heads/{branch}")).is_ok(),
        "CreatePrepared without creation proof must preserve branch"
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn create_prepared_recovery_leaves_staging_intact_on_rejected_proof_and_succeeds_on_retry(
) -> Result<()> {
    let (_temp, _repo_path, repo, head_oid) = init_test_repo()?;
    let store = ManagedWorktreeRegistryStore::open(&repo)?;
    let worktree_root = default_worktree_root(&repo);
    let root = SafeRoot::open_or_create_managed(&worktree_root)?;
    let commit = repo.find_commit(head_oid)?;

    let name = "create-rejected-proof".to_string();
    let branch = "mars/create-rejected-proof".to_string();
    let ref_name = format!("refs/heads/{branch}");
    let reserved = root.reserve_direct_child_directory(&name)?;
    let staging_name = root.random_direct_child_name("mars-stage")?;
    let staging = root.reserve_direct_child_directory(&staging_name)?;
    let token = "mars-branch-incarnation:1:test-rejected-proof";
    let _b = create_branch_with_unique_reflog(&repo, &branch, &commit, Some(token))?;
    let stamp = capture_loose_branch_ref_stamp(&repo, &branch)?;
    let reflog_entry =
        capture_branch_creation_reflog_entry_for_token(&repo, &branch, head_oid, token)?;
    {
        let lock = store.lock()?;
        let mut registry = store.load(&lock)?;
        registry.operations.insert(
            name.clone(),
            ManagedWorktreeOperation {
                kind: ManagedWorktreeOperationKind::Create,
                relative_paths: false,
                phase: ManagedWorktreeOperationPhase::CreatePrepared,
                name: name.clone(),
                root: root.path().to_path_buf(),
                root_identity: root.identity().clone(),
                path: root.path().join(&name),
                prepared_path_identity: Some(reserved.identity().clone()),
                staging_root: Some(staging.path().to_path_buf()),
                staging_root_identity: Some(staging.identity().clone()),
                staging_path: Some(staging.path().join(&name)),
                staged_path_identity: None,
                staged_metadata: None,
                branch: branch.clone(),
                base_oid: head_oid.to_string(),
                branch_preexisting_oid: None,
                branch_ownership: ManagedBranchOwnership::CreatedByMars,
                owned_branch_oid: Some(head_oid.to_string()),
                created_branch_ref_stamp: stamp,
                created_branch_reflog_first_line: reflog_entry,
                binding: None,
                delete_branch: false,
                force: false,
                expected_branch_oid: None,
                gc_dirtiness_checksum: None,
                removal_safety: None,
                worktree_quarantine_path: None,
                worktree_quarantine_identity: None,
                metadata_quarantine_path: None,
                metadata_quarantine_identity: None,
            },
        );
        store.save(&lock, &mut registry)?;
    }
    // Replace the branch at the exact same OID.
    repo.find_reference(&ref_name)?.delete()?;
    std::thread::sleep(std::time::Duration::from_millis(2));
    repo.reference(&ref_name, head_oid, true, "user replaced branch")?;
    {
        let lock = store.lock()?;
        let mut registry = store.load(&lock)?;
        let err = recover_pending_operations_with_creation_cleanliness(
            &repo,
            &store,
            &lock,
            &mut registry,
            CreationCleanliness::TestOnly,
        )
        .expect_err("first recovery must reject replaced branch");
        assert!(
            format!("{err:#}").contains("stamp changed") || format!("{err:#}").contains("reflog"),
            "unexpected error: {err:#}"
        );
        assert!(registry.operations.contains_key(&name));
    }
    assert!(
        staging.path().exists(),
        "staging root must remain intact so a second recovery attempt can succeed"
    );
    assert!(repo.find_reference(&ref_name).is_ok());

    // Resolve the branch conflict (remove user branch) -> second recovery succeeds!
    repo.find_reference(&ref_name)?.delete()?;
    {
        let lock = store.lock()?;
        let mut registry = store.load(&lock)?;
        recover_pending_operations_with_creation_cleanliness(
            &repo,
            &store,
            &lock,
            &mut registry,
            CreationCleanliness::TestOnly,
        )?;
        assert!(!registry.operations.contains_key(&name));
    }
    assert!(!reserved.path().exists());
    assert!(!staging.path().exists());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn staged_gitlink_update_is_preserved_by_retirement_full_gc_and_pending_recovery() -> Result<()> {
    let (_temp, repo_path, repo, head_oid) = init_test_repo()?;
    let manager = WorktreeManager::new(&repo_path);
    let (record, incarnation) =
        manager.create_for_test_with_incarnation(WorktreeCreateOptions {
            agent_id: "staged-gitlink-lane".to_string(),
            branch: None,
            base: None,
            worktree_root: None,
        })?;
    // Stage a gitlink addition in the worktree index with an empty/unpopulated directory
    // (suppressed by `--ignore-submodules=all` in bounded Git status).
    let wt_repo = crate::git_repository::open(&record.path)?;
    let mut index = wt_repo.index()?;
    let gitlink_entry = git2::IndexEntry {
        ctime: git2::IndexTime::new(0, 0),
        mtime: git2::IndexTime::new(0, 0),
        dev: 0,
        ino: 0,
        mode: u32::from(git2::FileMode::Commit),
        uid: 0,
        gid: 0,
        file_size: 0,
        id: head_oid,
        flags: 0,
        flags_extended: 0,
        path: b"submod-empty".to_vec(),
    };
    index.add(&gitlink_entry)?;
    index.write()?;
    fs::create_dir_all(record.path.join("submod-empty"))?;

    // 1. Run retirement preserves the lane.
    let outcome = manager.retire_run_lane(RunLaneRetirementRequest {
        incarnation,
        integration_ref: None,
    })?;
    assert_eq!(outcome.status, RunLaneRetirementStatus::Preserved);
    assert_eq!(
        outcome.reason,
        Some(RunLanePreservationReason::PopulatedSubmodule)
    );
    assert!(record.path.exists());

    // 2. Full GC (max_count = Some(0)) preserves the lane.
    let _report = manager.gc(WorktreeGcOptions {
        worktree_root: None,
        dry_run: false,
        remove_targets: false,
        targets_only: false,
        retention: WorktreeRetentionPolicy {
            max_age: None,
            max_count: Some(0),
            max_total_bytes: None,
        },
        allowed_untracked_paths: Vec::new(),
        exclude_agent_id: None,
        candidate_agent_ids: None,
        merged_into_reference: None,
        superseded_by_agent_id: BTreeMap::new(),
        machine_global_retention: None,
    })?;
    assert!(
        record.path.exists(),
        "full GC must preserve lane with staged gitlink change"
    );

    // 3. Pending RunRetirement RemovePrepared recovery aborts and preserves the lane.
    let (store, _binding, _wt_q, _meta_q) = prepare_run_retirement_operation(
        &repo,
        "staged-gitlink-lane",
        RunRetirementBranchEligibility::ZeroCommit {
            base_oid: head_oid.to_string(),
        },
        head_oid,
    )?;
    {
        let lock = store.lock()?;
        let mut registry = store.load(&lock)?;
        recover_pending_operations(&repo, &store, &lock, &mut registry)?;
        assert!(!registry.operations.contains_key("staged-gitlink-lane"));
        assert!(registry.records.contains_key("staged-gitlink-lane"));
    }
    assert!(record.path.exists());

    // 4. Pending GarbageCollection RemovePrepared recovery fails closed and preserves the lane.
    {
        let lock = store.lock()?;
        let mut registry = store.load(&lock)?;
        let binding = registry
            .records
            .get("staged-gitlink-lane")
            .cloned()
            .expect("binding");
        let wt_q = deterministic_remove_quarantine_path(
            &binding.root,
            "worktree",
            &binding.name,
            &binding.path_identity,
        );
        let meta_q = deterministic_remove_quarantine_path(
            &store.repository.common_dir.join("worktrees"),
            "metadata",
            &binding.name,
            &binding.metadata_dir_identity,
        );
        registry.operations.insert(
            binding.name.clone(),
            ManagedWorktreeOperation {
                kind: ManagedWorktreeOperationKind::Remove,
                relative_paths: false,
                phase: ManagedWorktreeOperationPhase::RemovePrepared,
                name: binding.name.clone(),
                root: binding.root.clone(),
                root_identity: binding.root_identity.clone(),
                path: binding.path.clone(),
                prepared_path_identity: Some(binding.path_identity.clone()),
                staging_root: None,
                staging_root_identity: None,
                staging_path: None,
                staged_path_identity: None,
                staged_metadata: None,
                branch: binding.branch.clone(),
                base_oid: binding.base_oid.clone(),
                branch_preexisting_oid: None,
                branch_ownership: ManagedBranchOwnership::CreatedByMars,
                owned_branch_oid: Some(binding.created_branch_oid.clone()),
                created_branch_ref_stamp: binding.created_branch_ref_stamp.clone(),
                created_branch_reflog_first_line: binding.created_branch_reflog_first_line.clone(),
                binding: Some(binding),
                delete_branch: false,
                force: true,
                expected_branch_oid: Some(head_oid.to_string()),
                gc_dirtiness_checksum: None,
                removal_safety: Some(ManagedRemovalSafety::GarbageCollection {
                    dirtiness: ManagedGcDirtinessSnapshot::Clean,
                    target: ManagedGcTargetSnapshot::Absent,
                }),
                worktree_quarantine_path: Some(wt_q),
                worktree_quarantine_identity: None,
                metadata_quarantine_path: Some(meta_q),
                metadata_quarantine_identity: None,
            },
        );
        store.save(&lock, &mut registry)?;
    }
    {
        let lock = store.lock()?;
        let mut registry = store.load(&lock)?;
        let err = recover_pending_operations(&repo, &store, &lock, &mut registry)
            .expect_err("pending GC recovery must preserve staged gitlink change");
        assert!(
            format!("{err:#}").contains("staged gitlink"),
            "unexpected error: {err:#}"
        );
    }
    assert!(record.path.exists());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn retrying_interrupted_run_retirement_returns_retired_instead_of_preserved() -> Result<()> {
    let (_temp, repo_path, repo, head_oid) = init_test_repo()?;
    let manager = WorktreeManager::new(&repo_path);
    let (record, incarnation) =
        manager.create_for_test_with_incarnation(WorktreeCreateOptions {
            agent_id: "interrupted-retire-retry".to_string(),
            branch: None,
            base: None,
            worktree_root: None,
        })?;
    let _ = prepare_run_retirement_operation(
        &repo,
        "interrupted-retire-retry",
        RunRetirementBranchEligibility::ZeroCommit {
            base_oid: head_oid.to_string(),
        },
        head_oid,
    )?;
    let outcome = manager.retire_run_lane(RunLaneRetirementRequest {
        incarnation,
        integration_ref: None,
    })?;
    assert_eq!(
        outcome.status,
        RunLaneRetirementStatus::Retired,
        "retrying an interrupted retirement that completes during recovery must report Retired"
    );
    assert!(!record.path.exists());
    assert!(repo
        .find_reference(&format!("refs/heads/{}", record.branch))
        .is_err());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn dry_run_gc_does_not_initialize_missing_durable_claims_state() -> Result<()> {
    let (_temp, repo_path, repo, _head_oid) = init_test_repo()?;
    let manager = WorktreeManager::new(&repo_path);
    let (_record, _incarnation) =
        manager.create_for_test_with_incarnation(WorktreeCreateOptions {
            agent_id: "dry-run-no-claims-init".to_string(),
            branch: None,
            base: None,
            worktree_root: None,
        })?;
    // Confirm claims state is initially absent.
    assert!(
        SyncStore::open_existing_without_init(&repo_path)?
            .try_lock_authenticated_snapshot()
            .is_err(),
        "claims state should start uninitialized"
    );
    let report = manager.gc(WorktreeGcOptions {
        worktree_root: None,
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
    })?;
    assert!(report.dry_run);
    assert!(
        SyncStore::open_existing_without_init(&repo_path)?
            .try_lock_authenticated_snapshot()
            .is_err(),
        "dry-run GC must not initialize durable claims state when absent"
    );
    let _ = repo;
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn pending_gc_nested_scan_error_does_not_abort_unrelated_gc_lanes() -> Result<()> {
    let (_temp, repo_path, repo, head_oid) = init_test_repo()?;
    let manager = WorktreeManager::new(&repo_path);
    let (lane_a, _) = manager.create_for_test_with_incarnation(WorktreeCreateOptions {
        agent_id: "pending-gc-blocked-a".to_string(),
        branch: None,
        base: None,
        worktree_root: None,
    })?;
    let (lane_b, _) = manager.create_for_test_with_incarnation(WorktreeCreateOptions {
        agent_id: "eligible-gc-lane-b".to_string(),
        branch: None,
        base: None,
        worktree_root: None,
    })?;
    // Persist a pending GarbageCollection RemovePrepared operation for lane A, then add
    // a worktree-private ref so lane A's recovery fails closed.
    let store = ManagedWorktreeRegistryStore::open(&repo)?;
    {
        let lock = store.lock()?;
        let mut registry = store.load(&lock)?;
        let binding = registry
            .records
            .get("pending-gc-blocked-a")
            .cloned()
            .expect("binding");
        let wt_q = deterministic_remove_quarantine_path(
            &binding.root,
            "worktree",
            &binding.name,
            &binding.path_identity,
        );
        let meta_q = deterministic_remove_quarantine_path(
            &store.repository.common_dir.join("worktrees"),
            "metadata",
            &binding.name,
            &binding.metadata_dir_identity,
        );
        let private_ref = binding
            .metadata_dir
            .join("refs")
            .join("worktree")
            .join("keep");
        fs::create_dir_all(private_ref.parent().expect("parent"))?;
        fs::write(&private_ref, format!("{head_oid}\n"))?;
        registry.operations.insert(
            binding.name.clone(),
            ManagedWorktreeOperation {
                kind: ManagedWorktreeOperationKind::Remove,
                relative_paths: false,
                phase: ManagedWorktreeOperationPhase::RemovePrepared,
                name: binding.name.clone(),
                root: binding.root.clone(),
                root_identity: binding.root_identity.clone(),
                path: binding.path.clone(),
                prepared_path_identity: Some(binding.path_identity.clone()),
                staging_root: None,
                staging_root_identity: None,
                staging_path: None,
                staged_path_identity: None,
                staged_metadata: None,
                branch: binding.branch.clone(),
                base_oid: binding.base_oid.clone(),
                branch_preexisting_oid: None,
                branch_ownership: ManagedBranchOwnership::CreatedByMars,
                owned_branch_oid: Some(binding.created_branch_oid.clone()),
                created_branch_ref_stamp: binding.created_branch_ref_stamp.clone(),
                created_branch_reflog_first_line: binding.created_branch_reflog_first_line.clone(),
                binding: Some(binding),
                delete_branch: false,
                force: true,
                expected_branch_oid: Some(head_oid.to_string()),
                gc_dirtiness_checksum: None,
                removal_safety: Some(ManagedRemovalSafety::GarbageCollection {
                    dirtiness: ManagedGcDirtinessSnapshot::Clean,
                    target: ManagedGcTargetSnapshot::Absent,
                }),
                worktree_quarantine_path: Some(wt_q),
                worktree_quarantine_identity: None,
                metadata_quarantine_path: Some(meta_q),
                metadata_quarantine_identity: None,
            },
        );
        store.save(&lock, &mut registry)?;
    }

    let report = manager.gc(WorktreeGcOptions {
        worktree_root: None,
        dry_run: false,
        remove_targets: false,
        targets_only: false,
        retention: WorktreeRetentionPolicy {
            max_age: None,
            max_count: Some(0),
            max_total_bytes: None,
        },
        allowed_untracked_paths: Vec::new(),
        exclude_agent_id: None,
        candidate_agent_ids: None,
        merged_into_reference: None,
        superseded_by_agent_id: BTreeMap::new(),
        machine_global_retention: None,
    })?;
    assert!(
        lane_a.path.exists(),
        "blocked pending GC lane A must remain preserved"
    );
    assert!(
        !lane_b.path.exists(),
        "unrelated eligible lane B must still be processed by GC (removed_count={})",
        report.removed_count
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn pre_upgrade_pending_gc_operation_recovers_without_initialized_claims_store() -> Result<()> {
    let (_temp, repo_path, repo, head_oid) = init_test_repo()?;
    let manager = WorktreeManager::new(&repo_path);
    let (lane_a, _) = manager.create_for_test_with_incarnation(WorktreeCreateOptions {
        agent_id: "pre-upgrade-gc-lane".to_string(),
        branch: None,
        base: None,
        worktree_root: None,
    })?;
    let (lane_b, _) = manager.create_for_test_with_incarnation(WorktreeCreateOptions {
        agent_id: "unrelated-lookup-lane".to_string(),
        branch: None,
        base: None,
        worktree_root: None,
    })?;
    // Confirm claims store has NEVER been initialized in this repository.
    assert!(SyncStore::open_existing_without_init(&repo_path)?
        .try_lock_authenticated_snapshot()
        .is_err());
    let store = ManagedWorktreeRegistryStore::open(&repo)?;
    {
        let lock = store.lock()?;
        let mut registry = store.load(&lock)?;
        let binding = registry
            .records
            .get("pre-upgrade-gc-lane")
            .cloned()
            .expect("binding");
        let wt_q = deterministic_remove_quarantine_path(
            &binding.root,
            "worktree",
            &binding.name,
            &binding.path_identity,
        );
        let meta_q = deterministic_remove_quarantine_path(
            &store.repository.common_dir.join("worktrees"),
            "metadata",
            &binding.name,
            &binding.metadata_dir_identity,
        );
        registry.operations.insert(
            binding.name.clone(),
            ManagedWorktreeOperation {
                kind: ManagedWorktreeOperationKind::Remove,
                relative_paths: false,
                phase: ManagedWorktreeOperationPhase::RemovePrepared,
                name: binding.name.clone(),
                root: binding.root.clone(),
                root_identity: binding.root_identity.clone(),
                path: binding.path.clone(),
                prepared_path_identity: Some(binding.path_identity.clone()),
                staging_root: None,
                staging_root_identity: None,
                staging_path: None,
                staged_path_identity: None,
                staged_metadata: None,
                branch: binding.branch.clone(),
                base_oid: binding.base_oid.clone(),
                branch_preexisting_oid: None,
                branch_ownership: ManagedBranchOwnership::CreatedByMars,
                owned_branch_oid: Some(binding.created_branch_oid.clone()),
                created_branch_ref_stamp: binding.created_branch_ref_stamp.clone(),
                created_branch_reflog_first_line: binding.created_branch_reflog_first_line.clone(),
                binding: Some(binding),
                delete_branch: false,
                force: true,
                expected_branch_oid: Some(head_oid.to_string()),
                gc_dirtiness_checksum: None,
                removal_safety: Some(ManagedRemovalSafety::GarbageCollection {
                    dirtiness: ManagedGcDirtinessSnapshot::Clean,
                    target: ManagedGcTargetSnapshot::Absent,
                }),
                worktree_quarantine_path: Some(wt_q),
                worktree_quarantine_identity: None,
                metadata_quarantine_path: Some(meta_q),
                metadata_quarantine_identity: None,
            },
        );
        store.save(&lock, &mut registry)?;
    }

    // Unrelated worktree lookup must NOT be blocked by absent claims state!
    let verified_b = manager.get_managed_verified("unrelated-lookup-lane")?;
    assert_eq!(verified_b.path, lane_b.path);
    assert!(
        !lane_a.path.exists(),
        "pre-upgrade pending GC operation should have recovered cleanly"
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn gc_recovery_fails_closed_when_claims_snapshot_exists_without_claims_lock() -> Result<()> {
    let (_temp, repo_path, repo, head_oid) = init_test_repo()?;
    let manager = WorktreeManager::new(&repo_path);
    let (lane, _) = manager.create_for_test_with_incarnation(WorktreeCreateOptions {
        agent_id: "missing-lock-claimed-lane".to_string(),
        branch: None,
        base: None,
        worktree_root: None,
    })?;
    // Initialize claims and acquire an active claim, then delete `claims.lock`
    // while leaving the authenticated claims snapshot intact!
    let sync_store = SyncStore::open(&repo_path)?;
    let _claim = sync_store.claim_paths("missing-lock-claimed-lane", ["README.md"])?;
    let shared_state =
        crate::repository_state::existing_shared_path(&repo)?.expect("shared state path exists");
    let claims_lock_path = shared_state.join("claims.lock");
    assert!(claims_lock_path.exists());
    fs::remove_file(&claims_lock_path)?;

    let store = ManagedWorktreeRegistryStore::open(&repo)?;
    {
        let lock = store.lock()?;
        let mut registry = store.load(&lock)?;
        let binding = registry
            .records
            .get("missing-lock-claimed-lane")
            .cloned()
            .expect("binding");
        let wt_q = deterministic_remove_quarantine_path(
            &binding.root,
            "worktree",
            &binding.name,
            &binding.path_identity,
        );
        let meta_q = deterministic_remove_quarantine_path(
            &store.repository.common_dir.join("worktrees"),
            "metadata",
            &binding.name,
            &binding.metadata_dir_identity,
        );
        registry.operations.insert(
            binding.name.clone(),
            ManagedWorktreeOperation {
                kind: ManagedWorktreeOperationKind::Remove,
                relative_paths: false,
                phase: ManagedWorktreeOperationPhase::RemovePrepared,
                name: binding.name.clone(),
                root: binding.root.clone(),
                root_identity: binding.root_identity.clone(),
                path: binding.path.clone(),
                prepared_path_identity: Some(binding.path_identity.clone()),
                staging_root: None,
                staging_root_identity: None,
                staging_path: None,
                staged_path_identity: None,
                staged_metadata: None,
                branch: binding.branch.clone(),
                base_oid: binding.base_oid.clone(),
                branch_preexisting_oid: None,
                branch_ownership: ManagedBranchOwnership::CreatedByMars,
                owned_branch_oid: Some(binding.created_branch_oid.clone()),
                created_branch_ref_stamp: binding.created_branch_ref_stamp.clone(),
                created_branch_reflog_first_line: binding.created_branch_reflog_first_line.clone(),
                binding: Some(binding),
                delete_branch: false,
                force: true,
                expected_branch_oid: Some(head_oid.to_string()),
                gc_dirtiness_checksum: None,
                removal_safety: Some(ManagedRemovalSafety::GarbageCollection {
                    dirtiness: ManagedGcDirtinessSnapshot::Clean,
                    target: ManagedGcTargetSnapshot::Absent,
                }),
                worktree_quarantine_path: Some(wt_q),
                worktree_quarantine_identity: None,
                metadata_quarantine_path: Some(meta_q),
                metadata_quarantine_identity: None,
            },
        );
        store.save(&lock, &mut registry)?;
    }

    let lock = store.lock()?;
    let mut registry = store.load(&lock)?;
    let err = recover_pending_operations(&repo, &store, &lock, &mut registry)
        .expect_err("surviving claims state without claims.lock must fail closed");
    assert!(
        format!("{err:#}").contains("claims.lock is missing"),
        "unexpected error: {err:#}"
    );
    assert!(
        lane.path.exists(),
        "claimed worktree must be preserved when claims.lock is missing"
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn retire_run_lane_and_target_gc_preserve_nested_bare_git_repositories() -> Result<()> {
    let (_temp, repo_path, _repo, _head_oid) = init_test_repo()?;
    let manager = WorktreeManager::new(&repo_path);
    let (record, incarnation) =
        manager.create_for_test_with_incarnation(WorktreeCreateOptions {
            agent_id: "bare-repo-under-target".to_string(),
            branch: None,
            base: None,
            worktree_root: None,
        })?;
    let bare_target = record.path.join("target").join("cache").join("project.git");
    fs::create_dir_all(&bare_target)?;
    Repository::init_bare(&bare_target)?;

    // Target-only GC must preserve target/ containing a bare Git repository.
    let gc_report = manager.gc_with_target_liveness(
        WorktreeGcOptions {
            worktree_root: None,
            dry_run: false,
            remove_targets: true,
            targets_only: true,
            retention: WorktreeRetentionPolicy::default(),
            allowed_untracked_paths: Vec::new(),
            exclude_agent_id: None,
            candidate_agent_ids: None,
            merged_into_reference: None,
            superseded_by_agent_id: BTreeMap::new(),
            machine_global_retention: None,
        },
        |_| WorktreeTargetLiveness::Clear,
    )?;
    assert_eq!(gc_report.target_removed_count, 0);
    assert!(
        bare_target.join("HEAD").exists(),
        "target-only GC must preserve nested bare Git repo under target/"
    );

    // Run retirement must also preserve the lane containing the bare repo under target/.
    let outcome = manager.retire_run_lane_with_target_liveness(
        RunLaneRetirementRequest {
            incarnation: incarnation.clone(),
            integration_ref: None,
        },
        &|_| WorktreeTargetLiveness::Clear,
    )?;
    assert_eq!(
        outcome.status,
        RunLaneRetirementStatus::Preserved,
        "expected preservation for nested bare repo under target/, got {outcome:?}"
    );
    assert_eq!(
        outcome.reason,
        Some(RunLanePreservationReason::PopulatedSubmodule),
        "expected PopulatedSubmodule preservation reason, got {outcome:?}"
    );
    assert!(bare_target.join("HEAD").exists());

    // Now remove target/ and place a bare repo under excluded `.mars/cache/bare.git`.
    fs::remove_dir_all(record.path.join("target"))?;
    let bare_mars = record.path.join(".mars").join("cache").join("bare.git");
    fs::create_dir_all(&bare_mars)?;
    Repository::init_bare(&bare_mars)?;
    let outcome2 = manager.retire_run_lane_with_target_liveness(
        RunLaneRetirementRequest {
            incarnation,
            integration_ref: None,
        },
        &|_| WorktreeTargetLiveness::Clear,
    )?;
    assert_eq!(
        outcome2.status,
        RunLaneRetirementStatus::Preserved,
        "expected preservation for nested bare repo under .mars/, got {outcome2:?}"
    );
    assert_eq!(
        outcome2.reason,
        Some(RunLanePreservationReason::PopulatedSubmodule),
        "expected PopulatedSubmodule preservation reason, got {outcome2:?}"
    );
    assert!(bare_mars.join("HEAD").exists());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn recovery_preserves_quarantined_worktree_when_nested_repo_appears_after_quarantine() -> Result<()>
{
    let (_temp, repo_path, repo, head_oid) = init_test_repo()?;
    let manager = WorktreeManager::new(&repo_path);
    let (_record, _incarnation) =
        manager.create_for_test_with_incarnation(WorktreeCreateOptions {
            agent_id: "post-quarantine-nested-repo".to_string(),
            branch: None,
            base: None,
            worktree_root: None,
        })?;
    let store = ManagedWorktreeRegistryStore::open(&repo)?;
    let (wt_q, meta_q) = {
        let lock = store.lock()?;
        let mut registry = store.load(&lock)?;
        let binding = registry
            .records
            .get("post-quarantine-nested-repo")
            .cloned()
            .expect("binding");
        let wt_q = deterministic_remove_quarantine_path(
            &binding.root,
            "worktree",
            &binding.name,
            &binding.path_identity,
        );
        let meta_root = store.repository.common_dir.join("worktrees");
        let meta_q = deterministic_remove_quarantine_path(
            &meta_root,
            "metadata",
            &binding.name,
            &binding.metadata_dir_identity,
        );
        let wt_q_id = quarantine_bound_directory(
            &binding.root,
            &binding.path,
            &wt_q,
            &binding.path_identity,
        )?;
        let meta_q_id = quarantine_bound_directory(
            &meta_root,
            &binding.metadata_dir,
            &meta_q,
            &binding.metadata_dir_identity,
        )?;
        // Simulate a nested bare repo written into the quarantined worktree payload
        // during an interruption before `MetadataQuarantined` deletion runs.
        let safe_root = SafeRoot::open_existing(&binding.root)?;
        let q_name = wt_q.file_name().expect("q_name");
        let payload = crate::safe_state::quarantined_payload_root(&safe_root, q_name, &wt_q_id)?
            .expect("payload root");
        let late_bare = payload.path().join("target").join("late.git");
        fs::create_dir_all(&late_bare)?;
        Repository::init_bare(&late_bare)?;

        registry.operations.insert(
            binding.name.clone(),
            ManagedWorktreeOperation {
                kind: ManagedWorktreeOperationKind::Remove,
                relative_paths: false,
                phase: ManagedWorktreeOperationPhase::MetadataQuarantined,
                name: binding.name.clone(),
                root: binding.root.clone(),
                root_identity: binding.root_identity.clone(),
                path: binding.path.clone(),
                prepared_path_identity: Some(binding.path_identity.clone()),
                staging_root: None,
                staging_root_identity: None,
                staging_path: None,
                staged_path_identity: None,
                staged_metadata: None,
                branch: binding.branch.clone(),
                base_oid: binding.base_oid.clone(),
                branch_preexisting_oid: None,
                branch_ownership: ManagedBranchOwnership::CreatedByMars,
                owned_branch_oid: Some(binding.created_branch_oid.clone()),
                created_branch_ref_stamp: binding.created_branch_ref_stamp.clone(),
                created_branch_reflog_first_line: binding.created_branch_reflog_first_line.clone(),
                binding: Some(binding),
                delete_branch: false,
                force: true,
                expected_branch_oid: Some(head_oid.to_string()),
                gc_dirtiness_checksum: None,
                removal_safety: Some(ManagedRemovalSafety::GarbageCollection {
                    dirtiness: ManagedGcDirtinessSnapshot::Clean,
                    target: ManagedGcTargetSnapshot::Absent,
                }),
                worktree_quarantine_path: Some(wt_q.clone()),
                worktree_quarantine_identity: Some(wt_q_id),
                metadata_quarantine_path: Some(meta_q.clone()),
                metadata_quarantine_identity: Some(meta_q_id),
            },
        );
        store.save(&lock, &mut registry)?;
        (wt_q, meta_q)
    };

    let lock = store.lock()?;
    let mut registry = store.load(&lock)?;
    let err = recover_pending_operations(&repo, &store, &lock, &mut registry)
        .expect_err("recovery must fail closed when nested repo appears in quarantined worktree");
    assert!(
        format!("{err:#}").contains("nested bare Git repository"),
        "unexpected error: {err:#}"
    );
    assert!(wt_q.exists(), "quarantined worktree must remain preserved");
    assert!(
        meta_q.exists(),
        "quarantined metadata must remain preserved"
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn dry_run_gc_does_not_initialize_or_mutate_managed_registry_state() -> Result<()> {
    let (_temp, repo_path, repo, _head_oid) = init_test_repo()?;
    let manager = WorktreeManager::new(&repo_path);
    assert!(
        ManagedWorktreeRegistryStore::open_existing(&repo)?.is_none(),
        "managed registry state should start completely uninitialized"
    );
    let report = manager.gc(WorktreeGcOptions {
        worktree_root: None,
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
    })?;
    assert!(report.dry_run);
    assert_eq!(report.considered_count, 0);
    assert!(
        ManagedWorktreeRegistryStore::open_existing(&repo)?.is_none(),
        "dry-run GC must not create or initialize managed registry state"
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn target_only_gc_recovers_interrupted_target_quarantine_and_dry_run_preserves_it() -> Result<()> {
    let (_temp, repo_path, repo, _head_oid) = init_test_repo()?;
    let manager = WorktreeManager::new(&repo_path);
    let (record, _incarnation) =
        manager.create_for_test_with_incarnation(WorktreeCreateOptions {
            agent_id: "interrupted-target-gc".to_string(),
            branch: None,
            base: None,
            worktree_root: None,
        })?;
    let target_dir = record.path.join("target");
    fs::create_dir_all(&target_dir)?;
    fs::write(target_dir.join("artifact.bin"), b"build-output")?;
    let target_id = identity_for_path(&target_dir)?;
    let target_q =
        deterministic_remove_quarantine_path(&record.path, "target", "target", &target_id);
    let quarantined_id =
        quarantine_bound_directory(&record.path, &target_dir, &target_q, &target_id)?;
    let store = ManagedWorktreeRegistryStore::open(&repo)?;
    let worktree_identity = identity_for_path(&record.path)?;
    {
        let lock = store.lock()?;
        let mut registry = store.load(&lock)?;
        registry.target_quarantines.insert(
            record.name.clone(),
            ManagedTargetQuarantineRecord {
                lane_name: record.name.clone(),
                worktree_path: record.path.clone(),
                worktree_identity: Some(worktree_identity),
                target_path: target_dir.clone(),
                quarantine_path: target_q.clone(),
                target_identity: quarantined_id,
            },
        );
        store.save(&lock, &mut registry)?;
    }

    // Dry-run GC must leave the quarantined target and journal record untouched.
    let dry_report = manager.gc_with_target_liveness(
        WorktreeGcOptions {
            worktree_root: None,
            dry_run: true,
            remove_targets: true,
            targets_only: true,
            retention: WorktreeRetentionPolicy::default(),
            allowed_untracked_paths: Vec::new(),
            exclude_agent_id: None,
            candidate_agent_ids: None,
            merged_into_reference: None,
            superseded_by_agent_id: BTreeMap::new(),
            machine_global_retention: None,
        },
        |_| WorktreeTargetLiveness::Clear,
    )?;
    assert!(dry_report.dry_run);
    assert!(
        target_q.exists(),
        "dry-run GC must not delete quarantined target"
    );

    // Apply target-only GC must recover and delete the quarantined target and clear the journal.
    let _apply_report = manager.gc_with_target_liveness(
        WorktreeGcOptions {
            worktree_root: None,
            dry_run: false,
            remove_targets: true,
            targets_only: true,
            retention: WorktreeRetentionPolicy::default(),
            allowed_untracked_paths: Vec::new(),
            exclude_agent_id: None,
            candidate_agent_ids: None,
            merged_into_reference: None,
            superseded_by_agent_id: BTreeMap::new(),
            machine_global_retention: None,
        },
        |_| WorktreeTargetLiveness::Clear,
    )?;
    assert!(
        !target_q.exists(),
        "apply target-only GC must recover and remove quarantined target"
    );
    let lock = store.lock()?;
    let registry = store.load(&lock)?;
    assert!(
        registry.target_quarantines.is_empty(),
        "target quarantine journal must be cleared after recovery"
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn contract_first_run_retirement_removes_the_only_frozen_base_ref() -> Result<()> {
    let (_temp, repo_path, repo, original) = init_test_repo()?;
    let parent = repo.find_commit(original)?;
    let signature = Signature::now("Test Author", "test@example.com")?;
    let frozen = repo.commit(
        None,
        &signature,
        &signature,
        "freeze",
        &parent.tree()?,
        &[&parent],
    )?;
    let manager = WorktreeManager::new(&repo_path);
    let (lane, incarnation) = manager.create_for_test_with_incarnation(WorktreeCreateOptions {
        agent_id: "implementation".into(),
        branch: None,
        base: Some(frozen.to_string()),
        worktree_root: None,
    })?;
    {
        let lease = manager.acquire_write_execution_lease(&lane.name)?;
        manager.bind_frozen_contract(
            &lease,
            FrozenContractBase {
                run_id: "contract-run".into(),
                commit: frozen.to_string(),
                primary_head: original.to_string(),
                paths: vec!["README.md".into()],
                superseded: false,
            },
        )?;
    }
    assert_eq!(
        crate::git_repository::open(&lane.path)?.head()?.target(),
        Some(frozen)
    );
    assert_eq!(repo.head()?.target(), Some(original));
    let retired = manager.retire_run_lane(RunLaneRetirementRequest {
        incarnation,
        integration_ref: None,
    })?;
    assert_eq!(
        retired.status,
        RunLaneRetirementStatus::Retired,
        "{retired:?}"
    );
    assert!(!lane.path.exists());
    assert_eq!(repo.head()?.target(), Some(original));
    assert!(!repo
        .references()?
        .filter_map(std::result::Result::ok)
        .any(|reference| reference.target() == Some(frozen)));
    Ok(())
}
