use super::*;
use crate::worktree::FrozenContractBase;
use anyhow::ensure;

pub(super) fn project_frozen_contract_candidate(
    repo: &Repository,
    worktree: &Path,
    primary: Oid,
    agent_head: Option<Oid>,
    contract: &FrozenContractBase,
    local_git: MergeLocalGitOptions,
) -> Result<CapturedWorktreeTree> {
    ensure!(
        !contract.superseded,
        "implementation lane was superseded by an accepted contract revision"
    );
    let frozen = Oid::from_str(&contract.commit)?;
    let original = Oid::from_str(&contract.primary_head)?;
    let frozen_commit = repo.find_commit(frozen)?;
    ensure!(
        frozen_commit.parent_count() == 1 && frozen_commit.parent_id(0)? == original,
        "frozen contract commit has unexpected ancestry"
    );
    ensure!(
        agent_head == Some(frozen),
        "implementation worktree HEAD changed from its frozen base"
    );
    ensure!(
        primary == original || repo.graph_descendant_of(primary, original)?,
        "primary HEAD no longer descends from the run's original base"
    );
    let frozen_tree = frozen_commit.tree()?;
    let target_tree = repo.find_commit(primary)?.tree()?;
    require_matching_paths(
        &frozen_tree,
        &target_tree,
        &contract.paths,
        "integrate the accepted contract wave before previewing its implementation lanes",
    )?;

    verify_frozen_checkout(repo, &contract.paths)?;
    let index = TemporaryIndex::create(repo.commondir())?;
    let implementation = snapshot_worktree_candidate_from_base_with_index_and_local_git_options(
        repo,
        worktree,
        agent_head,
        Some(frozen),
        &index,
        local_git,
    )?;
    let paths = implementation
        .changes
        .iter()
        .map(|change| change.path.clone())
        .collect::<Vec<_>>();
    crate::supervise::contract_first::enforce_read_only(&paths, &contract.paths)?;
    require_matching_paths(
        &frozen_tree,
        &target_tree,
        &paths,
        "implementation scope is stale relative to primary HEAD",
    )?;
    // Prepare a tree containing current primary files and only the verified
    // lane delta. The temporary index leaves the primary index/ref untouched.
    let projection_repo = crate::git_repository::open_bare(&index.directory)?;
    let projection_base = projection_repo.find_tree(target_tree.id())?;
    let oid = if implementation.raw_diff.is_empty() {
        target_tree.id()
    } else {
        let diff = git2::Diff::from_buffer(&implementation.raw_diff)?;
        projection_repo
            .apply_to_tree(&projection_base, &diff, None)?
            .write_tree_to(&projection_repo)?
    };
    let changes = collect_snapshot_changes(worktree, target_tree.id(), oid, &index)?;
    ensure!(
        changes == implementation.changes,
        "projected implementation scope changed"
    );
    let entries = collect_candidate_snapshot_entries(&index, oid, &changes)?;
    let raw_diff = collect_snapshot_diff(worktree, target_tree.id(), oid, &index, local_git)?;
    Ok(CapturedWorktreeTree {
        oid,
        entries,
        changes,
        raw_diff,
    })
}

fn require_matching_paths(
    frozen: &git2::Tree<'_>,
    target: &git2::Tree<'_>,
    paths: &[PathBuf],
    reason: &str,
) -> Result<()> {
    for path in paths {
        let entry = |tree: &git2::Tree<'_>| -> Result<_> {
            match tree.get_path(path) {
                Ok(entry) => Ok(Some((entry.id(), entry.filemode()))),
                Err(error) if error.code() == ErrorCode::NotFound => Ok(None),
                Err(error) => Err(error.into()),
            }
        };
        ensure!(
            entry(frozen)? == entry(target)?,
            "{reason}: {}",
            path.display()
        );
    }
    Ok(())
}

// Candidate tree capture intentionally models the final working files. Check
// the real index and ignored paths as well so neither can hide a frozen edit.
pub(crate) fn verify_frozen_checkout(repo: &Repository, frozen: &[PathBuf]) -> Result<()> {
    if frozen.is_empty() {
        return Ok(());
    }
    let statuses = repo.statuses(Some(
        crate::git_repository::read_only_status_options()
            .include_untracked(true)
            .include_ignored(true)
            .recurse_untracked_dirs(true)
            .renames_head_to_index(false)
            .renames_index_to_workdir(false),
    ))?;
    ensure!(
        statuses.len() <= VALIDATION_RAW_MAX_ENTRIES,
        "frozen worktree status exceeds the candidate capture limit"
    );
    let changed = statuses
        .iter()
        .map(|entry| path_buf_from_git_bytes(entry.path_bytes()))
        .collect::<Result<Vec<_>>>()?;
    crate::supervise::contract_first::enforce_read_only(&changed, frozen)
}
