//! Feed a verified SSH candidate to the existing coordinator-native runner.
//! No remote event, journal or report is converted into native evidence.
use super::*;
use crate::{
    mutation_taxonomy::AssignmentProcessLaunchKind,
    safe_state::{DirectChildType, FileIdentity, RegularFileBindingGuard},
};
use remote_execution::SupervisedSshCoordinator;
use std::os::unix::fs::{MetadataExt, PermissionsExt};

const MAX_RECAPTURE_INDEX_BYTES: u64 = 16 * 1024 * 1024;

pub(super) fn validate(command: &ExternalAgentCommand, result: &CollectedResult) -> Result<()> {
    validate_capabilities(command, result)?;
    command
        .bound_live_token_grant()
        .map_err(anyhow::Error::msg)?;
    Ok(())
}

fn validate_capabilities(command: &ExternalAgentCommand, result: &CollectedResult) -> Result<()> {
    if !CandidateCoordinator.command_uses_canonical_candidate_route(command)
        || command.assignment_process_launch_kind
            != Some(AssignmentProcessLaunchKind::AssignmentChild)
        || command.assignment_process_launch_grant.is_none()
        || command.agent_lifecycle.is_none()
    {
        bail!("remote candidate bytes cannot create native runtime evidence; coordinator recapture requires the parent-bound native assignment command");
    }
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

/// Validate only schema bytes held by the coordinator for this exact stage.
/// The production caller must use this before native intent or admission.
pub(super) fn validate_from_inputs(
    command: &ExternalAgentCommand,
    result: &CollectedResult,
    manifest: &InputManifest,
) -> Result<()> {
    manifest.revalidate()?;
    if manifest.digest() != result.identity().staged_digest() {
        bail!("SSH report schema manifest differs from the frozen execution");
    }
    // Frozen report validation performs no mutable input reads. Native grant
    // authentication remains mandatory separately in the admitted run below.
    validate_capabilities(command, result)?;
    let report: Value = serde_json::from_slice(candidate_report(result)?)?;
    validate_held_schema(command, manifest, &report)
}

struct HeldSchemaResources(BTreeMap<String, Value>);

impl boon::UrlLoader for HeldSchemaResources {
    fn load(&self, url: &str) -> std::result::Result<Value, Box<dyn std::error::Error>> {
        self.0.get(url).cloned().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "schema is outside the frozen manifest",
            )
            .into()
        })
    }
}

fn held_schema(manifest: &InputManifest, path: &str) -> Result<Value> {
    let entry = manifest
        .entries()
        .iter()
        .find(|entry| entry.path().as_str() == path)
        .context("SSH frozen report schema is missing")?;
    if !matches!(
        entry.purpose(),
        ManifestPurpose::Schema | ManifestPurpose::ReadOnlyInput
    ) {
        bail!("SSH frozen report schema has the wrong manifest purpose");
    }
    let bytes = entry
        .input_bytes()
        .context("SSH frozen report schema is not an input")?;
    if bytes.len() as u64 > MAX_INPUT {
        bail!("SSH frozen report schema exceeds the staging limit");
    }
    serde_json::from_slice(bytes).context("SSH frozen report schema is malformed JSON")
}

fn validate_held_schema(
    command: &ExternalAgentCommand,
    manifest: &InputManifest,
    report: &Value,
) -> Result<()> {
    let Some(schema_path) = &command.output_schema else {
        if !command.read_only_input_files.is_empty()
            || manifest
                .entries()
                .iter()
                .any(|entry| entry.path().as_str() == "input/schema")
        {
            bail!("SSH frozen schema lacks its declared output-schema binding");
        }
        return Ok(());
    };
    if command.read_only_input_files.len() > MAX_SCHEMA_INPUTS {
        bail!("SSH frozen schema resource count exceeds the staging limit");
    }
    let name = schema_path
        .file_name()
        .and_then(OsStr::to_str)
        .context("SSH output schema name is not UTF-8")?;
    repository::source_path(name)?;
    let origin = url::Url::parse("https://mars.invalid/ssh-report-schemas/")?;
    let primary = origin.join(name)?;
    let schema = held_schema(manifest, "input/schema")?;
    let canonical = match schema.get("$id").and_then(Value::as_str) {
        Some(id) => primary.join(id)?,
        None => primary.clone(),
    };
    let mut resources = BTreeMap::new();
    let mut register = |url: url::Url, schema: &Value| -> Result<()> {
        if resources
            .get(url.as_str())
            .is_some_and(|previous| previous != schema)
        {
            bail!("SSH frozen schema resource identities collide");
        }
        resources.insert(url.to_string(), schema.clone());
        Ok(())
    };
    register(primary.clone(), &schema)?;
    register(canonical.clone(), &schema)?;
    let mut seen = BTreeSet::new();
    for input in &command.read_only_input_files {
        if input == schema_path || !seen.insert(input) {
            continue;
        }
        let name = input
            .file_name()
            .and_then(OsStr::to_str)
            .filter(|name| name.ends_with(".schema.json"))
            .filter(|_| input.parent() == schema_path.parent())
            .context("SSH schema resource is outside the declared sibling binding")?;
        repository::source_path(name)?;
        let dependency = held_schema(manifest, &format!("input/schemas/{name}"))?;
        let alias = origin.join(name)?;
        register(alias.clone(), &dependency)?;
        if let Ok(relative) = canonical.join(name) {
            register(relative, &dependency)?;
        }
        if let Some(id) = dependency.get("$id").and_then(Value::as_str) {
            register(alias.join(id)?, &dependency)?;
        }
    }
    let mut compiler = boon::Compiler::new();
    compiler.set_default_draft(boon::Draft::V2020_12);
    // This closed loader replaces boon's filesystem loader as well as any
    // network loader. Only the exact held resources above can resolve a ref.
    compiler.use_loader(Box::new(HeldSchemaResources(resources)));
    compiler
        .add_resource(primary.as_str(), schema)
        .map_err(|_| anyhow!("SSH frozen report schema could not be registered"))?;
    let mut schemas = boon::Schemas::new();
    let index = compiler
        .compile(primary.as_str(), &mut schemas)
        .map_err(|_| {
            anyhow!("SSH frozen report schema could not be compiled from held resources")
        })?;
    schemas
        .validate(report, index)
        .map_err(|_| anyhow!("SSH candidate report failed the frozen output schema"))
}

pub(super) fn run(
    custody_root: &SafeRoot,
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
                custody_root,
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
        custody_root,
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
    custody_root: &SafeRoot,
    command: &ExternalAgentCommand,
    result: &CollectedResult,
    manifest: &InputManifest,
    cancellation: &ProcessCancellation,
    remaining: Duration,
    runner: &dyn Fn(&ExternalAgentCommand, &ProcessCancellation) -> ExternalAgentRun,
) -> Result<ExternalAgentRun> {
    if remaining.is_zero() || cancellation.is_cancelled() {
        bail!("SSH native recapture cancelled or assignment deadline exhausted");
    }
    validate_from_inputs(command, result, manifest)?;
    // The live grant seals prompt/input contents, paths and timeout. Do not
    // mutate or rebind it. The parent already admitted this exact unspent local
    // invocation; remote events never consume or manufacture its native grant.
    command
        .bound_live_token_grant()
        .map_err(anyhow::Error::msg)?;
    let admitted_root = command
        .admitted_ssh_worktree_root()
        .map_err(anyhow::Error::msg)
        .context("SSH recapture cannot verify the original admitted worktree")?;
    // Cancellation carries the original live deadline from the coordinator.
    // A converted duration cannot account for suspend on this host.
    let check_stop = || -> Result<()> {
        if cancellation.is_cancelled() {
            bail!("SSH candidate materialization cancelled; tentative state retained");
        }
        Ok(())
    };
    let fence = || -> Result<()> {
        check_stop()?;
        let verified = command
            .admitted_ssh_worktree_root()
            .map_err(anyhow::Error::msg)
            .context("SSH recapture cannot verify the original admitted worktree")?;
        if verified.identity() != admitted_root.identity()
            || verified.path() != admitted_root.path()
        {
            bail!("SSH recapture worktree authority changed");
        }
        // The held Git markers bind the admin and common directories. Git can
        // still redirect its effective workdir through repository config.
        let repo = crate::git_repository::open(admitted_root.path())
            .context("SSH recapture cannot reopen the original admitted worktree")?;
        let workdir = repo
            .workdir()
            .context("SSH recapture Git workdir is missing")?;
        if fs::canonicalize(workdir)? != fs::canonicalize(admitted_root.path())? {
            bail!("SSH effective Git workdir differs from the original admitted worktree");
        }
        admitted_root.verify()?;
        check_stop()
    };
    materialize_candidate(custody_root, &admitted_root, &fence, result, manifest)?;
    custody_root.verify()?;
    if cancellation.is_cancelled() {
        bail!("SSH native recapture cancelled before local launch; tentative candidate retained");
    }
    command
        .bound_live_token_grant()
        .map_err(anyhow::Error::msg)?;
    fence()?;
    // The original task prompt, reports, journal capabilities, account/model,
    // managed cwd, process grant and budget seal all remain exact. This is a
    // normal native continuation from a tentative candidate, like the isolated
    // parent candidate route. Its observations alone enter local acceptance.
    Ok(runner(command, cancellation))
}

fn materialize_candidate(
    custody_root: &SafeRoot,
    root: &SafeRoot,
    fence: &dyn Fn() -> Result<()>,
    result: &CollectedResult,
    manifest: &InputManifest,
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
    fence()?;
    let observed = repository::committed_snapshot_bundle(root.path());
    #[cfg(test)]
    if let Some(hook) = AFTER_BUNDLE.with(|slot| {
        if matches!(&observed, Ok(bytes) if bytes.as_slice() == bundle) {
            slot.take()
        } else {
            None
        }
    }) {
        hook();
    }
    fence()?;
    if observed? != bundle {
        bail!("SSH recapture local HEAD differs from the frozen source");
    }
    let temporary = create_recapture_snapshot_tempdir()?;
    let snapshot = Repository::init_bare(temporary.path())?;
    fence()?;
    let base_commit = repository::fetch_bundle(&snapshot, bundle)?;
    let base = snapshot.find_commit(base_commit)?.tree()?;
    fence()?;
    let candidate_id =
        candidate::apply_candidate(&snapshot, &base, result.patch(), result.changed_paths())?;
    let candidate = snapshot.find_tree(candidate_id)?;
    // Custody must survive the writable candidate and its cleanup. Neither
    // directory may contain the other; held-root verification rejects rebinds.
    let custody_root = custody_root.clone().require_owner_private()?;
    custody_root.verify()?;
    if custody_root.path().starts_with(root.path()) || root.path().starts_with(custody_root.path())
    {
        bail!("SSH original custody overlaps the writable candidate worktree");
    }
    // Check every path before any change, including additions, deletions, modes,
    // symlink ancestors and hard links. Never overwrite preexisting local work.
    fence()?;
    verify_paths(root, &snapshot, &base, result.changed_paths())?;
    let read_index = || -> Result<Option<Vec<u8>>> {
        fence()?;
        let read = (|| {
            let local = crate::git_repository::open(root.path())?;
            // Use the worktree's own Git directory, including linked worktrees.
            // Reading the index bytes also avoids write_tree's object writes.
            let bytes = BoundedRegularReader::read_relative_if_present(
                local.path(),
                "index",
                MAX_RECAPTURE_INDEX_BYTES,
            )?;
            if local.index()?.has_conflicts() {
                bail!("SSH recapture requires a conflict-free local index");
            }
            Ok(bytes)
        })();
        fence()?;
        read
    };
    let index_before = read_index()?;
    for logical in result.changed_paths() {
        fence()?;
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
                    parent.verify()?;
                    fence()?;
                    let created = parent.create_direct_child_directory_pinned(name);
                    fence()?;
                    parent.verify()?;
                    created?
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
        fence()?;
        verify_paths(root, &snapshot, &base, std::slice::from_ref(logical))?;
        #[cfg(test)]
        if let Some(hook) = BEFORE_WRITE.with(|slot| slot.take()) {
            hook();
        }
        materialize_leaf(
            &custody_root,
            &parent,
            name,
            original.as_ref(),
            desired.as_ref().map(|(blob, mode)| (blob.content(), *mode)),
            fence,
        )?;
    }
    verify_paths(root, &snapshot, &candidate, result.changed_paths())?;
    if read_index()? != index_before {
        bail!("SSH tentative candidate changed the local index");
    }
    Ok(())
}

// No source name is replaced or unlinked. An entry moved after the final
// identity check is quarantined, inspected, and restored without replacement.
// Originals remain named outside the writable worktree even on success: an
// editor may still hold a writable descriptor after every generation check.
// Reconciliation must preserve/export that inode and exclude existing writers
// before an operator can authorize retirement. Recapture never retires it.
fn materialize_leaf(
    custody_root: &SafeRoot,
    parent: &SafeRoot,
    name: &OsStr,
    original: Option<&RegularFileBindingGuard>,
    desired: Option<(&[u8], i32)>,
    fence: &dyn Fn() -> Result<()>,
) -> Result<()> {
    parent.verify()?;
    let custody_root = custody_root.clone().require_owner_private()?;
    fence()?;
    let reserved = custody_root.reserve_random_direct_child_directory("ssh-recapture-")?;
    let slot = reserved.bind_owner_private_pinned(&custody_root)?;
    let work = (|| -> Result<()> {
        slot.sync_directory_and_parent_fenced()?;
        fence()?;
        let source = parent.direct_child(name)?;
        let mut original_mode = None;
        if let Some(original) = original {
            original.verify()?;
            BoundedRegularReader::read_direct_validated(parent, name, 2 * MAX_INPUT, |metadata| {
                original_mode = Some(metadata.mode());
                Ok(())
            })?;
            original.verify()?;
        }
        let metadata = serde_json::to_vec(&json!({
            "version": 1,
            "source": source,
            "original_identity": original.map(RegularFileBindingGuard::identity),
            "original_mode": original_mode,
            "retirement": "operator reconciliation and writer quiescence required",
        }))?;
        fence()?;
        slot.create_private_direct_child_file_held(OsStr::new("custody.json"), &metadata)?
            .sync_all()?;
        slot.sync_directory_pinned()?;
        fence()?;
        let staged = if let Some((bytes, mode)) = desired {
            let file =
                slot.create_private_direct_child_file_held(OsStr::new("candidate"), bytes)?;
            let before = file.metadata()?;
            let identity = FileIdentity {
                device: before.dev(),
                file: before.ino(),
            };
            materialize_window(
                MaterializeWindow::BeforeMode,
                &slot.direct_child("candidate")?,
                &parent.direct_child(name)?,
            );
            fence()?;
            // This descriptor was created exclusively above. A substituted name
            // can never redirect chmod to somebody else's generation.
            file.set_permissions(fs::Permissions::from_mode(if mode == 0o100755 {
                0o700
            } else {
                0o600
            }))?;
            file.sync_all()?;
            fence()?;
            slot.bind_owned_direct_child(
                "candidate",
                &identity,
                DirectChildType::SingleLinkRegularFile,
            )?
            .verify(&slot)?;
            if BoundedRegularReader::read_direct(&slot, "candidate", 2 * MAX_INPUT)? != bytes {
                bail!("SSH owned candidate staging bytes changed");
            }
            Some((file, identity))
        } else {
            None
        };
        if let Some(original) = original {
            original.verify()?;
            parent.verify()?;
            let mut generation = None;
            BoundedRegularReader::read_direct_validated(parent, name, 2 * MAX_INPUT, |metadata| {
                generation = Some(metadata.clone());
                Ok(())
            })?;
            original.verify()?;
            let generation = generation.context("SSH original file generation is missing")?;
            materialize_window(
                MaterializeWindow::BeforeQuarantine,
                &slot.direct_child("original")?,
                &parent.direct_child(name)?,
            );
            fence()?;
            let moved =
                parent.rename_direct_child_noreplace_to(name, &slot, OsStr::new("original"));
            materialize_window(
                MaterializeWindow::AfterQuarantine,
                &slot.direct_child("original")?,
                &parent.direct_child(name)?,
            );
            fence()?;
            let verified = (|| -> Result<()> {
                moved?;
                slot.bind_owned_direct_child(
                    "original",
                    original.identity(),
                    DirectChildType::SingleLinkRegularFile,
                )?
                .verify(&slot)?;
                let bytes = BoundedRegularReader::read_direct_validated(
                    &slot,
                    "original",
                    2 * MAX_INPUT,
                    |metadata| {
                        // Rename changes ctime, but not contents, mode, ownership,
                        // link count or mtime. Preserve in-place owner edits too.
                        if metadata.mode() != generation.mode()
                            || metadata.uid() != generation.uid()
                            || metadata.gid() != generation.gid()
                            || metadata.nlink() != generation.nlink()
                            || metadata.mtime() != generation.mtime()
                            || metadata.mtime_nsec() != generation.mtime_nsec()
                        {
                            bail!("SSH original metadata changed while entering quarantine");
                        }
                        Ok(())
                    },
                )?;
                if bytes != original.contents() {
                    bail!("SSH original generation changed while entering quarantine");
                }
                Ok(())
            })();
            if let Err(error) = verified {
                // A failed rename may have taken effect before a flush failed.
                // Never delete what it captured; restore if the source is empty,
                // otherwise retain both entries and their exact inodes.
                if slot.direct_child_exists("original")? {
                    let restored = (|| {
                        fence()?;
                        let restored = slot.rename_direct_child_noreplace_to(
                            OsStr::new("original"),
                            parent,
                            name,
                        );
                        fence()?;
                        restored
                    })();
                    if let Err(restore) = restored {
                        return Err(error.context(format!(
                            "SSH quarantine retained; no-replace restoration refused: {restore:#}"
                        )));
                    }
                }
                return Err(error);
            }
        }
        if let Some((file, identity)) = staged {
            parent.verify()?;
            slot.bind_owned_direct_child(
                "candidate",
                &identity,
                DirectChildType::SingleLinkRegularFile,
            )?
            .verify(&slot)?;
            materialize_window(
                MaterializeWindow::BeforePublish,
                &slot.direct_child("candidate")?,
                &parent.direct_child(name)?,
            );
            fence()?;
            let published =
                slot.rename_direct_child_noreplace_to(OsStr::new("candidate"), parent, name);
            fence()?;
            published?;
            materialize_window(
                MaterializeWindow::AfterPublish,
                &slot.direct_child("candidate")?,
                &parent.direct_child(name)?,
            );
            fence()?;
            // Never reopen this pathname to chmod, overwrite or roll it back.
            // If somebody replaced it, preserve their file and all held state.
            parent
                .bind_owned_direct_child(name, &identity, DirectChildType::SingleLinkRegularFile)?
                .verify(parent)?;
            let held = file.metadata()?;
            if held.dev() != identity.device || held.ino() != identity.file || held.nlink() != 1 {
                bail!("SSH published candidate lost its owned inode");
            }
        } else {
            parent.ensure_direct_child_absent(name)?;
        }
        // This is deliberately after quarantine verification and publication,
        // where retirement used to unlink the original. No check can exclude
        // an editor already holding a writable FD, so retain its named inode.
        materialize_window(
            MaterializeWindow::BeforeRetain,
            &slot.direct_child("original")?,
            &parent.direct_child(name)?,
        );
        slot.verify()?;
        custody_root.verify()?;
        fence()?;
        parent.sync_directory_pinned()?;
        fence()
    })();
    // Reservation Drop performs no cleanup. Keep provenance and any original,
    // candidate or unknown generation for the assignment's reconciliation.
    work.with_context(|| {
        format!(
            "SSH tentative filesystem custody retained at {}",
            slot.path().display()
        )
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum MaterializeWindow {
    BeforeMode,
    BeforeQuarantine,
    AfterQuarantine,
    BeforePublish,
    AfterPublish,
    BeforeRetain,
}

fn materialize_window(window: MaterializeWindow, staged: &Path, target: &Path) {
    #[cfg(test)]
    if let Some(hook) = MATERIALIZE_WINDOW.with(|slot| {
        let matches = slot.borrow().as_ref().is_some_and(|(at, _)| *at == window);
        matches.then(|| slot.borrow_mut().take()).flatten()
    }) {
        hook.1(staged, target);
    }
    #[cfg(not(test))]
    let _ = (window, staged, target);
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

/// Creates the recapture snapshot root with `0o700` at creation time on Unix.
fn create_recapture_snapshot_tempdir() -> std::io::Result<tempfile::TempDir> {
    let mut builder = tempfile::Builder::new();
    builder.prefix("mars-ssh-recapture-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(std::fs::Permissions::from_mode(0o700));
    }
    builder.tempdir()
}

#[cfg(all(test, unix))]
mod recapture_tempdir_mode_tests {
    use super::*;

    #[test]
    fn recapture_snapshot_tempdir_is_mode_0700() -> std::io::Result<()> {
        let dir = create_recapture_snapshot_tempdir()?;
        let mode = std::fs::symlink_metadata(dir.path())?.permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
        Ok(())
    }
}

#[cfg(test)]
type TestRunner = dyn Fn(&ExternalAgentCommand, &ProcessCancellation) -> ExternalAgentRun;

#[cfg(test)]
thread_local! {
    static TEST_RUNNER: RefCell<Option<Box<TestRunner>>> = const { RefCell::new(None) };
    static BEFORE_WRITE: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
    static AFTER_BUNDLE: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
}

#[cfg(test)]
pub(crate) fn with_after_bundle<T>(hook: impl FnOnce() + 'static, test: impl FnOnce() -> T) -> T {
    struct Restore(Option<Box<dyn FnOnce()>>);
    impl Drop for Restore {
        fn drop(&mut self) {
            AFTER_BUNDLE.with(|slot| *slot.borrow_mut() = self.0.take());
        }
    }
    let _restore = Restore(AFTER_BUNDLE.with(|slot| slot.replace(Some(Box::new(hook)))));
    test()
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

#[cfg(test)]
type WindowHook = Box<dyn FnOnce(&Path, &Path)>;
#[cfg(test)]
thread_local! {
    static MATERIALIZE_WINDOW: RefCell<Option<(MaterializeWindow, WindowHook)>> = const { RefCell::new(None) };
}
#[cfg(test)]
pub(crate) fn with_materialize_window<T>(
    at: MaterializeWindow,
    hook: WindowHook,
    test: impl FnOnce() -> T,
) -> T {
    struct Restore(Option<(MaterializeWindow, WindowHook)>);
    impl Drop for Restore {
        fn drop(&mut self) {
            MATERIALIZE_WINDOW.with(|slot| *slot.borrow_mut() = self.0.take());
        }
    }
    let _restore = Restore(MATERIALIZE_WINDOW.with(|slot| slot.replace(Some((at, hook)))));
    test()
}

#[cfg(test)]
#[path = "remote_recapture_tests.rs"]
mod filesystem_and_schema_tests;
