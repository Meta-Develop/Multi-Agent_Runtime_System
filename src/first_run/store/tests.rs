use super::*;
use crate::first_run::{SetupStep, StepStatus};

fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<OsString> {
    let pairs: Vec<(String, String)> = pairs
        .iter()
        .map(|(key, value)| (key.to_string(), value.to_string()))
        .collect();
    move |name| {
        pairs
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| OsString::from(value))
    }
}

/// A platform-valid absolute fixture path.
fn absolute(unix: &str, windows: &str) -> String {
    if cfg!(windows) { windows } else { unix }.to_string()
}

/// A store whose boundary is an isolated temporary root on every platform,
/// standing in for a test-controlled `%LOCALAPPDATA%`.
fn store_in(root: &Path, relative: &str) -> CheckpointStore {
    let mut path = root.to_path_buf();
    path.extend(relative.split('/'));
    CheckpointStore::with_boundary(&path, Some(root.to_path_buf())).unwrap()
}

/// The checkpoint's content without its per-write transition token.
fn content(mut checkpoint: FirstRunCheckpoint) -> FirstRunCheckpoint {
    checkpoint.transition = None;
    checkpoint
}

fn completed(summary: &str) -> StepStatus {
    StepStatus::Completed {
        summary: summary.into(),
    }
}

#[test]
fn default_paths_follow_platform_conventions() {
    let home = absolute("/home/u", r"C:\Users\u");
    let linux = default_checkpoint_path(HostPlatform::Linux, env(&[("HOME", &home)]));
    assert_eq!(
        linux,
        Some(
            PathBuf::from(&home)
                .join(".local")
                .join("state")
                .join("mars")
                .join(FILE_NAME)
        )
    );
    let state = absolute("/srv/state", r"D:\state");
    let xdg = default_checkpoint_path(
        HostPlatform::Linux,
        env(&[("HOME", &home), ("XDG_STATE_HOME", &state)]),
    );
    assert_eq!(
        xdg,
        Some(PathBuf::from(&state).join("mars").join(FILE_NAME))
    );
    let relative = default_checkpoint_path(
        HostPlatform::Linux,
        env(&[("HOME", &home), ("XDG_STATE_HOME", "state")]),
    );
    assert_eq!(relative, linux);
    let mac = default_checkpoint_path(HostPlatform::MacOsInterim, env(&[("HOME", &home)]));
    assert_eq!(
        mac,
        Some(
            PathBuf::from(&home)
                .join("Library")
                .join("Application Support")
                .join("MARS")
                .join(FILE_NAME)
        )
    );
    let local = absolute("/home/u/AppData/Local", r"C:\Users\u\AppData\Local");
    assert_eq!(
        default_checkpoint_path(HostPlatform::WindowsWsl2, env(&[("LOCALAPPDATA", &local)])),
        Some(PathBuf::from(&local).join("MARS").join(FILE_NAME))
    );
    assert_eq!(default_checkpoint_path(HostPlatform::Linux, env(&[])), None);
    assert_eq!(
        default_checkpoint_path(HostPlatform::WindowsWsl2, env(&[("HOME", &home)])),
        None
    );
    assert_eq!(
        default_checkpoint_path(
            HostPlatform::WindowsWsl2,
            env(&[("LOCALAPPDATA", "AppData")])
        ),
        None
    );
}

#[test]
fn store_paths_must_be_absolute_and_plain() {
    let root = tempfile::tempdir().unwrap();
    assert!(CheckpointStore::with_boundary(Path::new("first-run.json"), None).is_err());
    let dotted = root.path().join("state").join("..").join(FILE_NAME);
    assert!(CheckpointStore::with_boundary(&dotted, None).is_err());
}

#[test]
fn save_and_resume_round_trip_through_private_storage() {
    let root = tempfile::tempdir().unwrap();
    let store = store_in(root.path(), "state/mars/first-run.json");
    assert!(store.load().unwrap().is_none());
    // Loading never creates the directory.
    assert!(!root.path().join("state").exists());
    let mut checkpoint = FirstRunCheckpoint::new(HostPlatform::Linux);
    checkpoint
        .record_step_outcome(SetupStep::DetectPrerequisites, completed("observed"))
        .unwrap();
    let created = store.create(&checkpoint).unwrap();
    assert_eq!(content(created.clone()), checkpoint);
    assert!(created.transition.is_some(), "every write records a token");
    assert_eq!(store.load().unwrap(), Some(created.clone()));
    // Creating again resumes the stored checkpoint unchanged.
    assert_eq!(
        store
            .create(&FirstRunCheckpoint::new(HostPlatform::Linux))
            .unwrap(),
        created
    );
    let updated = store
        .update(None, |checkpoint| {
            checkpoint.record_step_outcome(
                SetupStep::PrepareExecutionBackend,
                StepStatus::Blocked {
                    reason: "cgroup v2 delegation missing".into(),
                },
            )?;
            Ok(())
        })
        .unwrap();
    let resumed = store.load().unwrap().unwrap();
    assert_eq!(resumed, updated);
    assert_eq!(
        resumed.next_resumable_step().map(|step| step.step),
        Some(SetupStep::PrepareExecutionBackend)
    );
    let directory = store.path().parent().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(store.path()), 0o600);
        assert_eq!(mode(&store.lock_path()), 0o600);
        assert_eq!(mode(directory), 0o700);
    }
    // Only the checkpoint and its persistent lock remain; no staged files.
    let mut names: Vec<_> = std::fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    names.sort();
    assert_eq!(names, ["first-run.json", "first-run.json.lock"]);
}

#[test]
fn rejected_changes_leave_the_checkpoint_unchanged() {
    let root = tempfile::tempdir().unwrap();
    let store = store_in(root.path(), "state/first-run.json");
    let checkpoint = store
        .create(&FirstRunCheckpoint::new(HostPlatform::Linux))
        .unwrap();
    let error = store
        .update(None, |checkpoint| {
            checkpoint.record_step_outcome(
                SetupStep::DetectPrerequisites,
                StepStatus::Blocked {
                    reason: "x".repeat(MAX_CHECKPOINT_BYTES as usize),
                },
            )?;
            Ok(())
        })
        .unwrap_err();
    assert!(format!("{error:#}").contains("exceed"), "{error:#}");
    assert!(store.update(None, |_| bail!("refused change")).is_err());
    assert_eq!(store.load().unwrap(), Some(checkpoint));
}

#[test]
fn stale_writers_never_overwrite_a_newer_transition() {
    let root = tempfile::tempdir().unwrap();
    let store = store_in(root.path(), "state/first-run.json");
    store
        .create(&FirstRunCheckpoint::new(HostPlatform::Linux))
        .unwrap();
    // A slow observer (for example doctor) snapshots before observing.
    let snapshot = store.load().unwrap().unwrap();
    store
        .update(None, |checkpoint| {
            checkpoint.record_step_outcome(
                SetupStep::DetectPrerequisites,
                StepStatus::Blocked {
                    reason: "restart pending".into(),
                },
            )?;
            Ok(())
        })
        .unwrap();
    let error = store
        .update(Some(&snapshot), |checkpoint| {
            checkpoint.record_step_outcome(SetupStep::DetectPrerequisites, completed("delayed"))?;
            Ok(())
        })
        .unwrap_err();
    assert!(format!("{error:#}").contains("changed while"), "{error:#}");
    let kept = store.load().unwrap().unwrap();
    assert!(matches!(
        kept.next_resumable_step().map(|step| &step.outcome),
        Some(StepStatus::Blocked { .. })
    ));
    // An unchanged snapshot is accepted.
    let cleared = store
        .update(Some(&kept), |checkpoint| {
            checkpoint.clear_blocked_step(SetupStep::DetectPrerequisites)?;
            Ok(())
        })
        .unwrap();
    assert_eq!(store.load().unwrap(), Some(cleared.clone()));

    // A -> B -> A while the observer runs: the content is identical again,
    // but the transition token is not, so the stale result is refused.
    let snapshot = cleared;
    let blocked = store
        .update(None, |checkpoint| {
            checkpoint.record_step_outcome(
                SetupStep::DetectPrerequisites,
                StepStatus::Blocked {
                    reason: "restart pending".into(),
                },
            )?;
            Ok(())
        })
        .unwrap();
    let restored = store
        .update(None, |checkpoint| {
            checkpoint.clear_blocked_step(SetupStep::DetectPrerequisites)?;
            Ok(())
        })
        .unwrap();
    assert_eq!(content(restored.clone()), content(snapshot.clone()));
    assert_ne!(restored.transition, snapshot.transition);
    assert_ne!(restored.transition, blocked.transition);
    let error = store
        .update(Some(&snapshot), |checkpoint| {
            checkpoint.record_step_outcome(SetupStep::DetectPrerequisites, completed("stale"))?;
            Ok(())
        })
        .unwrap_err();
    assert!(format!("{error:#}").contains("changed while"), "{error:#}");
    assert_eq!(store.load().unwrap(), Some(restored));
}

#[test]
fn concurrent_updates_are_serialized_without_lost_transitions() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("state").join(FILE_NAME);
    let store = CheckpointStore::with_boundary(&path, Some(root.path().to_path_buf())).unwrap();
    store
        .create(&FirstRunCheckpoint::new(HostPlatform::Linux))
        .unwrap();
    let workers: Vec<_> = (0..5)
        .map(|_| {
            let store = store.clone();
            std::thread::spawn(move || {
                store
                    .update(None, |checkpoint| {
                        let step = checkpoint
                            .next_resumable_step()
                            .map(|entry| entry.step)
                            .context("complete")?;
                        if step == SetupStep::SelectRepository {
                            checkpoint.select_repository(absolute("/srv/app", r"C:\src\app"))?;
                        }
                        // Widen the race window a lock must close.
                        std::thread::sleep(std::time::Duration::from_millis(20));
                        checkpoint.record_step_outcome(step, completed("observed"))?;
                        Ok(())
                    })
                    .unwrap();
            })
        })
        .collect();
    for worker in workers {
        worker.join().unwrap();
    }
    let checkpoint = store.load().unwrap().unwrap();
    assert_eq!(
        checkpoint.next_resumable_step().map(|step| step.step),
        Some(SetupStep::FirstReviewedTask)
    );
}

#[test]
fn per_user_containment_is_strict_and_component_wise() {
    let base = Path::new("/home/u/AppData/Local");
    assert!(strictly_within(base, &base.join("MARS")));
    assert!(!strictly_within(base, base));
    assert!(!strictly_within(
        base,
        Path::new("/home/u/AppData/LocalShared/MARS")
    ));
    assert!(!strictly_within(base, Path::new("/srv/shared/MARS")));
}

#[test]
fn storage_outside_the_boundary_is_refused_before_anything_is_created() {
    let root = tempfile::tempdir().unwrap();
    let base = root.path().join("local");
    std::fs::create_dir(&base).unwrap();
    let outside = root.path().join("shared").join("MARS").join(FILE_NAME);
    let store = CheckpointStore::with_boundary(&outside, Some(base.clone())).unwrap();
    let checkpoint = FirstRunCheckpoint::new(HostPlatform::WindowsWsl2);
    let error = store.create(&checkpoint).unwrap_err();
    assert!(format!("{error:#}").contains("must be inside"), "{error:#}");
    assert!(!root.path().join("shared").exists());
    assert!(store.load().is_err());
    // The boundary itself is not a valid checkpoint directory.
    let at_base = CheckpointStore::with_boundary(&base.join(FILE_NAME), Some(base)).unwrap();
    assert!(at_base.create(&checkpoint).is_err());
}

#[test]
fn invalid_or_oversized_checkpoints_fail_closed() {
    let root = tempfile::tempdir().unwrap();
    let store = store_in(root.path(), "state/first-run.json");
    store
        .create(&FirstRunCheckpoint::new(HostPlatform::Linux))
        .unwrap();
    // Rewrite in place so the file keeps its private owner and access.
    let rewrite = |text: &str| {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(store.path())
            .unwrap();
        file.write_all(text.as_bytes()).unwrap();
    };
    rewrite("{}");
    assert!(format!("{:#}", store.load().unwrap_err()).contains("invalid"));
    rewrite(&" ".repeat(MAX_CHECKPOINT_BYTES as usize + 1));
    assert!(format!("{:#}", store.load().unwrap_err()).contains("too large"));
}

#[cfg(unix)]
#[test]
fn shared_modes_and_links_are_refused() {
    use std::os::unix::fs::PermissionsExt;
    let root = tempfile::tempdir().unwrap();
    std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let path = root.path().join("state").join(FILE_NAME);
    let checkpoint = FirstRunCheckpoint::new(HostPlatform::Linux);
    save(&path, &checkpoint).unwrap();
    assert_eq!(load(&path).unwrap().map(content), Some(checkpoint.clone()));
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(format!("{:#}", load(&path).unwrap_err()).contains("not accessible"));
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    // A shared parent directory is refused on load, not only on save.
    let directory = path.parent().unwrap();
    std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(format!("{:#}", load(&path).unwrap_err()).contains("not accessible"));
    assert!(save(&path, &checkpoint).is_err());
    std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    // A shared lock file is refused before any update.
    let store = CheckpointStore::with_boundary(&path, None).unwrap();
    std::fs::set_permissions(store.lock_path(), std::fs::Permissions::from_mode(0o666)).unwrap();
    assert!(store.update(None, |_| Ok(())).is_err());
    std::fs::set_permissions(store.lock_path(), std::fs::Permissions::from_mode(0o600)).unwrap();

    let link = directory.join("link.json");
    std::os::unix::fs::symlink(&path, &link).unwrap();
    assert!(format!("{:#}", load(&link).unwrap_err()).contains("symbolic link"));
    let linked_dir = root.path().join("linked");
    std::os::unix::fs::symlink(directory, &linked_dir).unwrap();
    assert!(load(&linked_dir.join(FILE_NAME)).is_err());
    let shared = root.path().join("shared");
    std::fs::create_dir(&shared).unwrap();
    std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(save(&shared.join(FILE_NAME), &checkpoint).is_err());
}

#[cfg(unix)]
#[test]
fn symlinked_ancestors_cannot_escape_the_boundary() {
    let root = tempfile::tempdir().unwrap();
    let base = root.path().join("local");
    let outside = root.path().join("outside");
    std::fs::create_dir(&base).unwrap();
    std::fs::create_dir(&outside).unwrap();
    std::os::unix::fs::symlink(&outside, base.join("MARS")).unwrap();
    let path = base.join("MARS").join("nested").join(FILE_NAME);
    let store = CheckpointStore::with_boundary(&path, Some(base)).unwrap();
    let error = store
        .create(&FirstRunCheckpoint::new(HostPlatform::WindowsWsl2))
        .unwrap_err();
    assert!(format!("{error:#}").contains("must be inside"), "{error:#}");
    assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 0);
}

#[test]
fn transactions_stay_on_the_verified_directory_when_an_ancestor_is_swapped() {
    let root = tempfile::tempdir().unwrap();
    let store = store_in(root.path(), "state/mars/first-run.json");
    let anchored = store.anchor(true).unwrap().expect("created");
    let ancestor = root.path().join("state");
    let moved = root.path().join("moved");
    let swapped = std::fs::rename(&ancestor, &moved);
    if cfg!(windows) {
        // The pinned chain cannot be renamed while the transaction holds it.
        assert!(swapped.is_err(), "a pinned ancestor was renamed");
        return;
    }
    swapped.unwrap();
    // A different directory now occupies the verified path.
    std::fs::create_dir_all(ancestor.join("mars")).unwrap();
    let lock = anchored.open_lock(&store.lock_name()).unwrap();
    drop(lock);
    let checkpoint = store
        .write(&anchored, &FirstRunCheckpoint::new(HostPlatform::Linux))
        .unwrap();
    let verified = moved.join("mars");
    assert!(verified.join(FILE_NAME).is_file());
    assert!(verified.join("first-run.json.lock").is_file());
    assert_eq!(
        std::fs::read_dir(ancestor.join("mars")).unwrap().count(),
        0,
        "nothing reached the swapped-in directory"
    );
    assert_eq!(store.load_file(&anchored).unwrap(), Some(checkpoint));
}

/// Runs macOS `chmod` with ACL arguments on a test fixture.
#[cfg(target_os = "macos")]
fn chmod_acl(arguments: &[&str], path: &Path) {
    let status = std::process::Command::new("/bin/chmod")
        .args(arguments)
        .arg(path)
        .status()
        .unwrap();
    assert!(status.success(), "chmod {arguments:?}");
}

#[cfg(target_os = "macos")]
#[test]
fn macos_acl_grants_are_refused_on_every_opened_object() {
    let root = tempfile::tempdir().unwrap();
    let store = store_in(root.path(), "state/first-run.json");
    store
        .create(&FirstRunCheckpoint::new(HostPlatform::Linux))
        .unwrap();
    let directory = store.path().parent().unwrap().to_path_buf();
    // Deny entries grant nothing and remain acceptable.
    chmod_acl(&["+a", "everyone deny write"], store.path());
    assert!(store.load().unwrap().is_some());
    chmod_acl(&["-N"], store.path());
    // A grant on the checkpoint, its directory or the lock is refused even
    // though every mode is owner-only.
    for path in [
        store.path().to_path_buf(),
        directory.clone(),
        store.lock_path(),
    ] {
        chmod_acl(&["+a", "everyone allow read"], &path);
        let error = if path == store.lock_path() {
            store.update(None, |_| Ok(())).unwrap_err()
        } else {
            store.load().unwrap_err()
        };
        assert!(
            format!("{error:#}").contains("extended ACL"),
            "{}: {error:#}",
            path.display()
        );
        chmod_acl(&["-N"], &path);
    }
    // An inheritable grant on the checkpoint directory is refused before any
    // file can inherit it.
    chmod_acl(
        &[
            "+a",
            "everyone allow read,file_inherit,directory_inherit,only_inherit",
        ],
        &directory,
    );
    assert!(format!("{:#}", store.load().unwrap_err()).contains("extended ACL"));
    chmod_acl(&["-N"], &directory);
    assert!(store.load().unwrap().is_some());
}

#[cfg(target_os = "macos")]
#[test]
fn macos_storage_is_never_created_under_an_inheritable_grant() {
    let root = tempfile::tempdir().unwrap();
    let parent = root.path().join("parent");
    std::fs::create_dir(&parent).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    chmod_acl(
        &["+a", "everyone allow read,file_inherit,directory_inherit"],
        &parent,
    );
    let store = store_in(root.path(), "parent/mars/first-run.json");
    let error = store
        .create(&FirstRunCheckpoint::new(HostPlatform::Linux))
        .unwrap_err();
    assert!(
        format!("{error:#}").contains("inheritable ACL"),
        "{error:#}"
    );
    assert!(!parent.join("mars").exists(), "nothing was created");
    chmod_acl(&["-N"], &parent);
    store
        .create(&FirstRunCheckpoint::new(HostPlatform::Linux))
        .unwrap();
    assert!(store.load().unwrap().is_some());
}
