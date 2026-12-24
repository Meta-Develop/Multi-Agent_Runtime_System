//! Feed a verified SSH candidate to the existing coordinator-native runner.
//! No remote event, journal or report is converted into native evidence.
use super::*;
use crate::{
    mutation_taxonomy::AssignmentProcessLaunchKind,
    safe_state::{AtomicStateWriter, RegularFileBindingGuard},
};
use remote_execution::SupervisedSshCoordinator;
use std::{
    ffi::CString,
    os::{
        fd::AsRawFd,
        unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
        },
    },
    time::Instant,
};

pub(super) fn validate(command: &ExternalAgentCommand, result: &CollectedResult) -> Result<()> {
    if !CandidateCoordinator.command_uses_canonical_candidate_route(command)
        || command.assignment_process_launch_kind
            != Some(AssignmentProcessLaunchKind::AssignmentChild)
        || command.assignment_process_launch_grant.is_none()
        || command.agent_lifecycle.is_none()
    {
        bail!("remote candidate bytes cannot create native runtime evidence; coordinator recapture requires the parent-bound native assignment command");
    }
    command
        .bound_live_token_grant()
        .map_err(anyhow::Error::msg)?;
    candidate_report(result)?;
    Ok(())
}

fn candidate_report(result: &CollectedResult) -> Result<&[u8]> {
    let mut reports = result
        .outputs()
        .iter()
        .filter(|output| output.path().as_str() == "output/result");
    let report = reports
        .next()
        .context("SSH candidate final report is missing")?;
    if reports.next().is_some()
        || report.media_type() != "application/json"
        || report.bytes().len() as u64 > MAX_INPUT
        || Digest::for_bytes(report.bytes()) != *report.digest()
    {
        bail!("SSH candidate final report violates its declared output binding");
    }
    let value: Value = serde_json::from_slice(report.bytes())
        .context("SSH candidate final report is malformed JSON")?;
    if !value.is_object() {
        bail!("SSH candidate final report must be a JSON object");
    }
    Ok(report.bytes())
}

pub(super) fn run(
    command: &ExternalAgentCommand,
    result: &CollectedResult,
    manifest: &InputManifest,
    cancellation: &ProcessCancellation,
    remaining: Duration,
) -> Result<ExternalAgentRun> {
    #[cfg(test)]
    if let Some(run) = TEST_RUNNER.with(|slot| {
        slot.borrow().as_ref().map(|runner| {
            run_with_runner(
                command,
                result,
                manifest,
                cancellation,
                remaining,
                runner.as_ref(),
            )
        })
    }) {
        return run;
    }
    run_with_runner(
        command,
        result,
        manifest,
        cancellation,
        remaining,
        &|command, cancellation| {
            run_external_agent_cancellable_reviewed(command, cancellation, None)
        },
    )
}

fn run_with_runner(
    command: &ExternalAgentCommand,
    result: &CollectedResult,
    manifest: &InputManifest,
    cancellation: &ProcessCancellation,
    remaining: Duration,
    runner: &dyn Fn(&ExternalAgentCommand, &ProcessCancellation) -> ExternalAgentRun,
) -> Result<ExternalAgentRun> {
    validate(command, result)?;
    // The live grant seals prompt/input contents, paths and timeout. Do not
    // mutate or rebind it. The parent already admitted this exact unspent local
    // invocation; remote events never consume or manufacture its native grant.
    command
        .bound_live_token_grant()
        .map_err(anyhow::Error::msg)?;
    let deadline = Instant::now()
        .checked_add(remaining)
        .context("SSH recapture deadline exceeds the monotonic clock range")?;
    let cancellation = cancellation.child_scope_with_stop_check(move || Instant::now() >= deadline);
    if cancellation.is_cancelled() {
        bail!("SSH native recapture cancelled or assignment deadline exhausted");
    }
    materialize_candidate(command, result, manifest, &cancellation)?;
    if cancellation.is_cancelled() {
        bail!("SSH native recapture cancelled before local launch; tentative candidate retained");
    }
    command
        .bound_live_token_grant()
        .map_err(anyhow::Error::msg)?;
    // The original task prompt, reports, journal capabilities, account/model,
    // managed cwd, process grant and budget seal all remain exact. This is a
    // normal native continuation from a tentative candidate, like the isolated
    // parent candidate route. Its observations alone enter local acceptance.
    Ok(runner(command, &cancellation))
}

fn materialize_candidate(
    command: &ExternalAgentCommand,
    result: &CollectedResult,
    manifest: &InputManifest,
    cancellation: &ProcessCancellation,
) -> Result<()> {
    if manifest.digest() != result.identity().staged_digest() {
        bail!("SSH recapture manifest differs from the frozen execution");
    }
    let bundle = manifest
        .entries()
        .iter()
        .find(|entry| entry.path().as_str() == repository::BUNDLE_PATH)
        .and_then(ManifestEntry::input_bytes)
        .context("SSH recapture lacks the frozen source bundle")?;
    // A mutable checkout can never replace the held source, even on reentry.
    if repository::committed_snapshot_bundle(&command.cwd)? != bundle {
        bail!("SSH recapture local HEAD differs from the frozen source");
    }
    let temporary = tempfile::tempdir()?;
    let snapshot = Repository::init_bare(temporary.path())?;
    let base_commit = repository::fetch_bundle(&snapshot, bundle)?;
    let base = snapshot.find_commit(base_commit)?.tree()?;
    let candidate_id =
        candidate::apply_candidate(&snapshot, &base, result.patch(), result.changed_paths())?;
    let candidate = snapshot.find_tree(candidate_id)?;
    let root = SafeRoot::open_existing(&command.cwd)?;
    // Check every path before any change, including additions, deletions, modes,
    // symlink ancestors and hard links. Never overwrite preexisting local work.
    verify_paths(&root, &snapshot, &base, result.changed_paths())?;
    let local = crate::git_repository::open(&command.cwd)?;
    let index_tree = local.index()?.write_tree()?;
    for logical in result.changed_paths() {
        if cancellation.is_cancelled() {
            bail!("SSH candidate materialization cancelled; tentative state retained");
        }
        let relative = logical
            .as_str()
            .strip_prefix("workspace/")
            .context("SSH recapture path is outside workspace")?;
        let desired = match candidate.get_path(Path::new(logical.as_str())) {
            Ok(entry) => Some((snapshot.find_blob(entry.id())?, entry.filemode())),
            Err(error) if error.code() == git2::ErrorCode::NotFound => None,
            Err(error) => return Err(error.into()),
        };
        let path = Path::new(relative);
        let mut parent = root.clone();
        for part in path.parent().into_iter().flat_map(Path::components) {
            let std::path::Component::Normal(name) = part else {
                bail!("SSH candidate path is not normalized");
            };
            parent = match parent.open_direct_child_directory_pinned(name) {
                Ok(existing) => existing,
                Err(error)
                    if error
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|cause| cause.kind() == std::io::ErrorKind::NotFound) =>
                {
                    parent.create_direct_child_directory_pinned(name)?
                }
                Err(error) => return Err(error),
            };
        }
        let name = path
            .file_name()
            .context("SSH candidate path has no file name")?;
        parent.verify()?;
        let original = match base.get_path(Path::new(logical.as_str())) {
            Ok(entry) => {
                let binding =
                    RegularFileBindingGuard::bind(parent.direct_child(name)?, 2 * MAX_INPUT)?;
                if binding.contents() != snapshot.find_blob(entry.id())?.content() {
                    bail!("SSH recapture local file changed before binding: {relative}");
                }
                Some(binding)
            }
            Err(error) if error.code() == git2::ErrorCode::NotFound => None,
            Err(error) => return Err(error.into()),
        };
        verify_paths(&root, &snapshot, &base, std::slice::from_ref(logical))?;
        #[cfg(test)]
        if let Some(hook) = BEFORE_WRITE.with(|slot| slot.take()) {
            hook();
        }
        parent.verify()?;
        match desired {
            Some((blob, mode)) => {
                if let Some(original) = original {
                    let mut before_publication = true;
                    AtomicStateWriter::write_direct_fenced(&parent, name, blob.content(), || {
                        parent.verify()?;
                        // The writer invokes this fence before replacement and
                        // after publication. The original generation must still
                        // be bound at the first call; publication replaces it.
                        if std::mem::take(&mut before_publication) {
                            original.verify()?;
                        }
                        Ok(())
                    })?;
                } else {
                    // An addition has no replace authority. O_EXCL creation
                    // preserves a regular file created after the absence check.
                    parent.create_private_direct_child_file_pinned(name, blob.content())?;
                }
                parent.sync_direct_child_regular_file_pinned(
                    name,
                    Some(if mode == 0o100755 { 0o700 } else { 0o600 }),
                )?;
            }
            None => unlink_candidate_file(
                &parent,
                name,
                original
                    .as_ref()
                    .context("SSH deletion lacks its original file binding")?,
            )?,
        }
        parent.sync_directory_pinned()?;
        root.verify()?;
    }
    verify_paths(&root, &snapshot, &candidate, result.changed_paths())?;
    if local.index()?.write_tree()? != index_tree {
        bail!("SSH tentative candidate changed the local index");
    }
    Ok(())
}

// Deletion is relative to an opened parent inode, never a multi-component
// pathname. Reopening is checked against the pinned SafeRoot before unlinkat.
fn unlink_candidate_file(
    parent: &SafeRoot,
    name: &OsStr,
    original: &RegularFileBindingGuard,
) -> Result<()> {
    original.verify()?;
    let binding = parent.bind_owned_direct_child(
        name,
        original.identity(),
        crate::safe_state::DirectChildType::SingleLinkRegularFile,
    )?;
    let directory = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(parent.path())?;
    let metadata = directory.metadata()?;
    if metadata.dev() != parent.identity().device || metadata.ino() != parent.identity().file {
        bail!("SSH candidate deletion parent changed");
    }
    parent.verify()?;
    original.verify()?;
    binding.verify(parent)?;
    let name = CString::new(name.as_bytes())?;
    if unsafe { libc::unlinkat(directory.as_raw_fd(), name.as_ptr(), 0) } != 0 {
        return Err(std::io::Error::last_os_error()).context("unlink exact SSH candidate path");
    }
    directory.sync_all()?;
    parent.verify()?;
    Ok(())
}

fn verify_paths(
    root: &SafeRoot,
    repo: &Repository,
    tree: &git2::Tree<'_>,
    paths: &[LogicalPath],
) -> Result<()> {
    for logical in paths {
        let relative = logical
            .as_str()
            .strip_prefix("workspace/")
            .context("SSH recapture path is outside the workspace")?;
        repository::source_path(relative)?;
        let expected = match tree.get_path(Path::new(logical.as_str())) {
            Ok(entry) => Some((repo.find_blob(entry.id())?, entry.filemode())),
            Err(error) if error.code() == git2::ErrorCode::NotFound => None,
            Err(error) => return Err(error.into()),
        };
        let actual =
            BoundedRegularReader::read_relative_if_present(root.path(), relative, 2 * MAX_INPUT)?;
        if actual.as_deref() != expected.as_ref().map(|(blob, _)| blob.content()) {
            bail!("SSH recapture local path differs from the verified tree: {relative}");
        }
        if let Some((_, mode)) = expected {
            let mut executable = false;
            BoundedRegularReader::read_tree_no_follow_validated(
                root.path().join(relative),
                2 * MAX_INPUT,
                |metadata| {
                    if metadata.nlink() != 1 || metadata.uid() != unsafe { libc::geteuid() } {
                        bail!("SSH recapture requires an owned single-link regular file");
                    }
                    executable = metadata.permissions().mode() & 0o100 != 0;
                    Ok(())
                },
            )?;
            if executable != (mode == 0o100755) {
                bail!("SSH recapture local mode differs from the verified tree: {relative}");
            }
        }
        root.verify()?;
    }
    Ok(())
}

#[cfg(test)]
type TestRunner = dyn Fn(&ExternalAgentCommand, &ProcessCancellation) -> ExternalAgentRun;

#[cfg(test)]
thread_local! {
    static TEST_RUNNER: RefCell<Option<Box<TestRunner>>> = const { RefCell::new(None) };
    static BEFORE_WRITE: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
}

#[cfg(test)]
pub(crate) fn with_before_write<T>(hook: impl FnOnce() + 'static, test: impl FnOnce() -> T) -> T {
    struct Restore(Option<Box<dyn FnOnce()>>);
    impl Drop for Restore {
        fn drop(&mut self) {
            BEFORE_WRITE.with(|slot| *slot.borrow_mut() = self.0.take());
        }
    }
    let _restore = Restore(BEFORE_WRITE.with(|slot| slot.replace(Some(Box::new(hook)))));
    test()
}

#[cfg(test)]
pub(crate) fn with_test_runner<T>(runner: Box<TestRunner>, test: impl FnOnce() -> T) -> T {
    struct Restore(Option<Box<TestRunner>>);
    impl Drop for Restore {
        fn drop(&mut self) {
            TEST_RUNNER.with(|slot| *slot.borrow_mut() = self.0.take());
        }
    }
    let _restore = Restore(TEST_RUNNER.with(|slot| slot.replace(Some(runner))));
    test()
}
