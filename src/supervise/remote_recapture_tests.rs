//! Focused final-window custody and closed frozen-schema checks. No provider.
use super::*;

fn materialize_leaf(
    custody: &SafeRoot,
    root: &SafeRoot,
    name: &OsStr,
    original: Option<&RegularFileBindingGuard>,
    desired: Option<(&[u8], i32)>,
) -> Result<()> {
    super::materialize_leaf(custody, root, name, original, desired, &|| root.verify())
}

fn root() -> Result<(tempfile::TempDir, SafeRoot, SafeRoot)> {
    let temp = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()?;
    let path = temp.path().canonicalize()?;
    let parent = SafeRoot::open_existing(path)?.require_owner_private()?;
    let root = parent
        .create_direct_child_directory_pinned("workspace")?
        .require_owner_private()?;
    let custody = parent
        .create_direct_child_directory_pinned("custody")?
        .require_owner_private()?;
    Ok((temp, root, custody))
}

#[test]
fn final_quarantine_window_restores_foreign_regular_file_for_replace_and_delete() -> Result<()> {
    for delete in [false, true] {
        let (_temp, root, custody) = root()?;
        root.create_private_direct_child_file_pinned("leaf", b"base")?;
        let original = RegularFileBindingGuard::bind(root.direct_child("leaf")?, 2 * MAX_INPUT)?;
        let saved = root.direct_child("saved-base")?;
        let foreign = Arc::new(Mutex::new(None));
        let observed = foreign.clone();
        let result = with_materialize_window(
            MaterializeWindow::BeforeQuarantine,
            Box::new(move |_, target| {
                fs::rename(target, &saved).unwrap();
                fs::write(target, b"foreign").unwrap();
                *observed.lock().unwrap() = Some(BoundedRegularReader::identity(target).unwrap());
            }),
            || {
                materialize_leaf(
                    &custody,
                    &root,
                    OsStr::new("leaf"),
                    Some(&original),
                    if delete {
                        None
                    } else {
                        Some((b"candidate", 0o100644))
                    },
                )
            },
        );
        assert!(result.is_err());
        assert_eq!(fs::read(root.direct_child("leaf")?)?, b"foreign");
        assert_eq!(
            BoundedRegularReader::identity(root.direct_child("leaf")?)?,
            foreign.lock().unwrap().clone().context("hook missing")?
        );
        assert_eq!(fs::read(root.direct_child("saved-base")?)?, b"base");
    }
    Ok(())
}

#[test]
fn failed_noreplace_restoration_preserves_both_foreign_generations() -> Result<()> {
    let (_temp, root, custody) = root()?;
    root.create_private_direct_child_file_pinned("leaf", b"base")?;
    let original = RegularFileBindingGuard::bind(root.direct_child("leaf")?, 2 * MAX_INPUT)?;
    let saved = root.direct_child("saved-base")?;
    let quarantined = Arc::new(Mutex::new(None));
    let observed = quarantined.clone();
    let result = with_materialize_window(
        MaterializeWindow::BeforeQuarantine,
        Box::new(move |_, target| {
            fs::rename(target, &saved).unwrap();
            fs::write(target, b"first foreign").unwrap();
            let identity = BoundedRegularReader::identity(target).unwrap();
            MATERIALIZE_WINDOW.with(|slot| {
                slot.replace(Some((
                    MaterializeWindow::AfterQuarantine,
                    Box::new(move |quarantine, target| {
                        *observed.lock().unwrap() = Some((quarantine.to_path_buf(), identity));
                        fs::write(target, b"second foreign").unwrap();
                    }),
                )))
            });
        }),
        || materialize_leaf(&custody, &root, OsStr::new("leaf"), Some(&original), None),
    );
    assert!(result.is_err());
    assert_eq!(fs::read(root.direct_child("leaf")?)?, b"second foreign");
    let (path, identity) = quarantined
        .lock()
        .unwrap()
        .clone()
        .context("quarantine hook missing")?;
    assert_eq!(fs::read(&path)?, b"first foreign");
    assert_eq!(BoundedRegularReader::identity(path)?, identity);
    assert_eq!(fs::read(root.direct_child("saved-base")?)?, b"base");
    Ok(())
}

#[test]
fn final_publication_window_never_replaces_an_addition_or_replacement_collision() -> Result<()> {
    for replace in [false, true] {
        let (_temp, root, custody) = root()?;
        let original = if replace {
            root.create_private_direct_child_file_pinned("leaf", b"base")?;
            Some(RegularFileBindingGuard::bind(
                root.direct_child("leaf")?,
                2 * MAX_INPUT,
            )?)
        } else {
            None
        };
        let foreign = Arc::new(Mutex::new(None));
        let observed = foreign.clone();
        let result = with_materialize_window(
            MaterializeWindow::BeforePublish,
            Box::new(move |_, target| {
                assert!(!target.exists());
                fs::write(target, b"publication collision").unwrap();
                *observed.lock().unwrap() = Some(BoundedRegularReader::identity(target).unwrap());
            }),
            || {
                materialize_leaf(
                    &custody,
                    &root,
                    OsStr::new("leaf"),
                    original.as_ref(),
                    Some((b"candidate", 0o100644)),
                )
            },
        );
        assert!(result.is_err());
        assert_eq!(
            fs::read(root.direct_child("leaf")?)?,
            b"publication collision"
        );
        assert_eq!(
            BoundedRegularReader::identity(root.direct_child("leaf")?)?,
            foreign.lock().unwrap().clone().context("hook missing")?
        );
    }
    Ok(())
}

#[test]
fn chmod_uses_owned_staging_descriptor_and_never_a_substituted_name() -> Result<()> {
    let (_temp, root, custody) = root()?;
    let observed = Arc::new(Mutex::new(None));
    let changed = observed.clone();
    let result = with_materialize_window(
        MaterializeWindow::BeforeMode,
        Box::new(move |staged, _| {
            let saved = staged.with_file_name("saved-candidate");
            fs::rename(staged, &saved).unwrap();
            fs::write(staged, b"foreign staging name").unwrap();
            fs::set_permissions(staged, fs::Permissions::from_mode(0o640)).unwrap();
            *changed.lock().unwrap() = Some((
                staged.to_path_buf(),
                BoundedRegularReader::identity(staged).unwrap(),
                saved,
            ));
        }),
        || {
            materialize_leaf(
                &custody,
                &root,
                OsStr::new("leaf"),
                None,
                Some((b"candidate", 0o100755)),
            )
        },
    );
    assert!(result.is_err());
    let (path, identity, saved) = observed
        .lock()
        .unwrap()
        .clone()
        .context("mode hook missing")?;
    assert_eq!(fs::read(&path)?, b"foreign staging name");
    assert_eq!(BoundedRegularReader::identity(&path)?, identity);
    assert_eq!(fs::metadata(path)?.permissions().mode() & 0o777, 0o640);
    assert_eq!(fs::metadata(saved)?.permissions().mode() & 0o777, 0o700);
    assert!(!root.direct_child_exists("leaf")?);
    Ok(())
}

#[test]
fn post_publication_rebinding_preserves_foreign_mode_and_inode() -> Result<()> {
    let (_temp, root, custody) = root()?;
    root.create_private_direct_child_file_pinned("leaf", b"base")?;
    let original = RegularFileBindingGuard::bind(root.direct_child("leaf")?, 2 * MAX_INPUT)?;
    let foreign = Arc::new(Mutex::new(None));
    let observed = foreign.clone();
    let result = with_materialize_window(
        MaterializeWindow::AfterPublish,
        Box::new(move |staged, target| {
            fs::rename(target, target.with_file_name("saved-candidate")).unwrap();
            fs::write(target, b"foreign published leaf").unwrap();
            fs::set_permissions(target, fs::Permissions::from_mode(0o640)).unwrap();
            *observed.lock().unwrap() = Some((
                BoundedRegularReader::identity(target).unwrap(),
                staged.parent().unwrap().join("original"),
            ));
        }),
        || {
            materialize_leaf(
                &custody,
                &root,
                OsStr::new("leaf"),
                Some(&original),
                Some((b"candidate", 0o100755)),
            )
        },
    );
    assert!(result.is_err());
    let path = root.direct_child("leaf")?;
    assert_eq!(fs::read(&path)?, b"foreign published leaf");
    let (identity, quarantine) = foreign.lock().unwrap().clone().context("hook missing")?;
    assert_eq!(BoundedRegularReader::identity(&path)?, identity);
    assert_eq!(fs::metadata(path)?.permissions().mode() & 0o777, 0o640);
    assert_eq!(
        fs::read(root.direct_child("saved-candidate")?)?,
        b"candidate"
    );
    assert_eq!(fs::read(&quarantine)?, b"base");
    assert_eq!(
        BoundedRegularReader::identity(quarantine)?,
        *original.identity()
    );
    Ok(())
}

#[test]
fn final_publication_source_swap_preserves_foreign_payload_and_owned_staging() -> Result<()> {
    let (_temp, root, custody) = root()?;
    let observed = Arc::new(Mutex::new(None));
    let changed = observed.clone();
    let result = with_materialize_window(
        MaterializeWindow::BeforePublish,
        Box::new(move |staged, _| {
            let saved = staged.with_file_name("saved-candidate");
            fs::rename(staged, &saved).unwrap();
            fs::write(staged, b"foreign publication source").unwrap();
            fs::set_permissions(staged, fs::Permissions::from_mode(0o640)).unwrap();
            *changed.lock().unwrap() =
                Some((BoundedRegularReader::identity(staged).unwrap(), saved));
        }),
        || {
            materialize_leaf(
                &custody,
                &root,
                OsStr::new("leaf"),
                None,
                Some((b"candidate", 0o100755)),
            )
        },
    );
    assert!(result.is_err());
    let (identity, saved) = observed
        .lock()
        .unwrap()
        .clone()
        .context("source hook missing")?;
    assert_eq!(
        fs::read(root.direct_child("leaf")?)?,
        b"foreign publication source"
    );
    assert_eq!(
        BoundedRegularReader::identity(root.direct_child("leaf")?)?,
        identity
    );
    assert_eq!(
        fs::metadata(root.direct_child("leaf")?)?
            .permissions()
            .mode()
            & 0o777,
        0o640
    );
    assert_eq!(fs::read(saved)?, b"candidate");
    Ok(())
}

#[test]
fn successful_descriptor_publication_retains_originals_outside_the_worktree() -> Result<()> {
    let (_temp, root, custody) = root()?;
    root.create_private_direct_child_file_pinned("leaf", b"base")?;
    let original = RegularFileBindingGuard::bind(root.direct_child("leaf")?, 2 * MAX_INPUT)?;
    materialize_leaf(
        &custody,
        &root,
        OsStr::new("leaf"),
        Some(&original),
        Some((b"candidate", 0o100755)),
    )?;
    assert_eq!(fs::read(root.direct_child("leaf")?)?, b"candidate");
    assert_eq!(
        fs::metadata(root.direct_child("leaf")?)?
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    let original = RegularFileBindingGuard::bind(root.direct_child("leaf")?, 2 * MAX_INPUT)?;
    materialize_leaf(&custody, &root, OsStr::new("leaf"), Some(&original), None)?;
    assert!(root.direct_child_names_bounded(1)?.is_empty());
    Ok(())
}

#[test]
fn quarantine_flush_error_restores_the_original_and_retains_owned_staging() -> Result<()> {
    let (_temp, root, custody) = root()?;
    root.create_private_direct_child_file_pinned("leaf", b"base")?;
    let original = RegularFileBindingGuard::bind(root.direct_child("leaf")?, 2 * MAX_INPUT)?;
    let path = root.path().to_path_buf();
    let result = with_materialize_window(
        MaterializeWindow::BeforeQuarantine,
        Box::new(move |_, _| {
            crate::safe_state::fail_next_directory_sync(&path);
        }),
        || {
            materialize_leaf(
                &custody,
                &root,
                OsStr::new("leaf"),
                Some(&original),
                Some((b"candidate", 0o100644)),
            )
        },
    );
    assert!(result.is_err());
    assert_eq!(fs::read(root.direct_child("leaf")?)?, b"base");
    assert_eq!(
        BoundedRegularReader::identity(root.direct_child("leaf")?)?,
        *original.identity()
    );
    assert!(custody
        .direct_child_names_bounded(2)?
        .iter()
        .any(|name| name.to_string_lossy().starts_with(".ssh-recapture-")));
    Ok(())
}

#[test]
fn unsupported_noreplace_refuses_without_moving_or_replacing_either_entry() -> Result<()> {
    let (_temp, root, _custody) = root()?;
    let reserved = root.reserve_random_direct_child_directory("test-slot-")?;
    let slot = reserved.bind_owner_private_pinned(&root)?;
    root.create_private_direct_child_file_pinned("leaf", b"owner")?;
    let original = BoundedRegularReader::identity(root.direct_child("leaf")?)?;
    let _unsupported = crate::safe_state::inject_rename_noreplace_errno(libc::ENOSYS);
    assert!(root
        .rename_direct_child_noreplace_to(OsStr::new("leaf"), &slot, OsStr::new("original"))
        .is_err());
    assert_eq!(fs::read(root.direct_child("leaf")?)?, b"owner");
    assert_eq!(
        BoundedRegularReader::identity(root.direct_child("leaf")?)?,
        original
    );
    assert!(!slot.direct_child_exists("original")?);
    assert!(root
        .rename_direct_child_noreplace_to(OsStr::new("../leaf"), &slot, OsStr::new("original"))
        .is_err());
    assert!(slot
        .create_private_direct_child_file_held(OsStr::new("../escape"), b"candidate")
        .is_err());
    assert!(!root.direct_child_exists("escape")?);
    Ok(())
}

#[test]
fn publication_flush_error_retains_published_candidate_and_quarantined_original() -> Result<()> {
    let (_temp, root, custody) = root()?;
    root.create_private_direct_child_file_pinned("leaf", b"base")?;
    let original = RegularFileBindingGuard::bind(root.direct_child("leaf")?, 2 * MAX_INPUT)?;
    let retained = Arc::new(Mutex::new(None));
    let observed = retained.clone();
    let parent = root.path().to_path_buf();
    let result = with_materialize_window(
        MaterializeWindow::BeforePublish,
        Box::new(move |staged, _| {
            *observed.lock().unwrap() = Some((
                BoundedRegularReader::identity(staged).unwrap(),
                staged.with_file_name("original"),
            ));
            crate::safe_state::fail_next_directory_sync(&parent);
        }),
        || {
            materialize_leaf(
                &custody,
                &root,
                OsStr::new("leaf"),
                Some(&original),
                Some((b"candidate", 0o100755)),
            )
        },
    );
    assert!(result.is_err());
    let (candidate, quarantine) = retained
        .lock()
        .unwrap()
        .clone()
        .context("publication hook missing")?;
    assert_eq!(fs::read(root.direct_child("leaf")?)?, b"candidate");
    assert_eq!(
        BoundedRegularReader::identity(root.direct_child("leaf")?)?,
        candidate
    );
    assert_eq!(fs::read(&quarantine)?, b"base");
    assert_eq!(
        BoundedRegularReader::identity(quarantine)?,
        *original.identity()
    );
    Ok(())
}

#[test]
fn in_place_edit_in_quarantine_is_restored_without_retiring_the_inode() -> Result<()> {
    for delete in [false, true] {
        let (_temp, root, custody) = root()?;
        root.create_private_direct_child_file_pinned("leaf", b"base")?;
        let original = RegularFileBindingGuard::bind(root.direct_child("leaf")?, 2 * MAX_INPUT)?;
        let result = with_materialize_window(
            MaterializeWindow::AfterQuarantine,
            Box::new(|quarantined, _| {
                fs::write(quarantined, b"owner edited the held inode").unwrap();
            }),
            || {
                materialize_leaf(
                    &custody,
                    &root,
                    OsStr::new("leaf"),
                    Some(&original),
                    if delete {
                        None
                    } else {
                        Some((b"candidate", 0o100644))
                    },
                )
            },
        );
        assert!(result.is_err());
        assert_eq!(
            fs::read(root.direct_child("leaf")?)?,
            b"owner edited the held inode"
        );
        assert_eq!(
            BoundedRegularReader::identity(root.direct_child("leaf")?)?,
            *original.identity()
        );
    }
    Ok(())
}

#[test]
fn writes_through_preexisting_fd_survive_final_retention_success_and_failure() -> Result<()> {
    use std::io::{Seek, SeekFrom, Write};
    for delete in [false, true] {
        for fail_flush in [false, true] {
            let (_temp, root, custody) = root()?;
            let source = root.direct_child("leaf")?;
            fs::write(&source, b"base")?;
            fs::set_permissions(&source, fs::Permissions::from_mode(0o640))?;
            let writer = Arc::new(Mutex::new(
                fs::OpenOptions::new().write(true).open(&source)?,
            ));
            let original = RegularFileBindingGuard::bind(&source, 2 * MAX_INPUT)?;
            let observed = Arc::new(Mutex::new(None));
            let retained = observed.clone();
            let editor = writer.clone();
            let parent = root.path().to_path_buf();
            let result = with_materialize_window(
                MaterializeWindow::BeforeRetain,
                Box::new(move |quarantined, _| {
                    let mut editor = editor.lock().unwrap();
                    editor.set_len(0).unwrap();
                    editor.write_all(b"late owner edit").unwrap();
                    editor.sync_all().unwrap();
                    *retained.lock().unwrap() = Some(quarantined.to_path_buf());
                    if fail_flush {
                        crate::safe_state::fail_next_directory_sync(&parent);
                    }
                }),
                || {
                    materialize_leaf(
                        &custody,
                        &root,
                        OsStr::new("leaf"),
                        Some(&original),
                        if delete {
                            None
                        } else {
                            Some((b"candidate", 0o100644))
                        },
                    )
                },
            );
            assert_eq!(result.is_err(), fail_flush, "{result:?}");
            let path = observed
                .lock()
                .unwrap()
                .clone()
                .context("retention hook missing")?;
            assert!(path.starts_with(custody.path()));
            assert!(!path.starts_with(root.path()));
            assert_eq!(fs::read(&path)?, b"late owner edit");
            assert_eq!(BoundedRegularReader::identity(&path)?, *original.identity());
            assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, 0o640);
            let provenance: Value =
                serde_json::from_slice(&fs::read(path.with_file_name("custody.json"))?)?;
            assert_eq!(provenance["source"], json!(source));
            assert_eq!(provenance["original_identity"], json!(original.identity()));
            assert_eq!(
                provenance["original_mode"].as_u64().context("mode")? & 0o777,
                0o640
            );
            // Even a write after the operation returns must still have a name.
            let mut writer = writer.lock().unwrap();
            writer.set_len(0)?;
            writer.seek(SeekFrom::Start(0))?;
            writer.write_all(b"later owner edit")?;
            writer.sync_all()?;
            assert_eq!(fs::read(&path)?, b"later owner edit");
            assert_eq!(BoundedRegularReader::identity(&path)?, *original.identity());
            let names = root.direct_child_names_bounded(1)?;
            if delete {
                assert!(names.is_empty());
            } else {
                assert_eq!(names, [std::ffi::OsString::from("leaf")]);
                assert_eq!(fs::read(source)?, b"candidate");
            }
        }
    }
    Ok(())
}

fn schema_context(
    root: &Path,
    schema: Value,
    dependency: Option<Value>,
) -> Result<(ExternalAgentCommand, InputManifest)> {
    let mut command = ExternalAgentCommand::codex(
        "codex",
        root,
        root.join("prompt"),
        root.join("log"),
        root.join("report"),
        Duration::from_secs(60),
    );
    command.output_schema = Some(root.join("report.schema.json"));
    let mut entries = vec![ManifestEntry::input_file(
        LogicalPath::new("input/schema")?,
        ManifestPurpose::Schema,
        serde_json::to_vec(&schema)?,
    )?];
    if let Some(dependency) = dependency {
        command
            .read_only_input_files
            .push(root.join("worker-report.schema.json"));
        entries.push(ManifestEntry::input_file(
            LogicalPath::new("input/schemas/worker-report.schema.json")?,
            ManifestPurpose::ReadOnlyInput,
            serde_json::to_vec(&dependency)?,
        )?);
    }
    Ok((command, InputManifest::new(entries)?))
}

#[test]
fn frozen_report_schema_refuses_empty_object_despite_weakened_or_missing_live_file() -> Result<()> {
    let (_temp, root, _custody) = root()?;
    let schema = json!({"type":"object","required":["status"],"properties":{"status":{"const":"ok"}},"additionalProperties":false});
    let (command, manifest) = schema_context(root.path(), schema, None)?;
    fs::write(command.output_schema.as_ref().context("schema")?, b"{}")?;
    assert!(validate_held_schema(&command, &manifest, &json!({})).is_err());
    validate_held_schema(&command, &manifest, &json!({"status":"ok"}))?;
    fs::remove_file(command.output_schema.as_ref().context("schema")?)?;
    validate_held_schema(&command, &manifest, &json!({"status":"ok"}))?;
    assert!(validate_held_schema(&command, &manifest, &json!({"status":"wrong"})).is_err());
    Ok(())
}

#[test]
fn frozen_declared_sibling_refs_resolve_without_mutable_files() -> Result<()> {
    let (_temp, root, _custody) = root()?;
    let schema = json!({"$id":"https://schemas.invalid/task/report.schema.json","$ref":"worker-report.schema.json"});
    let dependency = json!({"$id":"https://schemas.invalid/task/worker-report.schema.json","type":"object","required":["status"]});
    let (mut command, manifest) = schema_context(root.path(), schema, Some(dependency))?;
    validate_held_schema(&command, &manifest, &json!({"status":"ok"}))?;
    assert!(validate_held_schema(&command, &manifest, &json!({})).is_err());
    command.read_only_input_files.clear();
    assert!(validate_held_schema(&command, &manifest, &json!({"status":"ok"})).is_err());
    Ok(())
}

#[test]
fn frozen_schema_loader_denies_external_file_network_and_missing_manifest_resources() -> Result<()>
{
    let (_temp, root, _custody) = root()?;
    let outside = root.direct_child("outside.schema.json")?;
    fs::write(&outside, b"{}")?;
    for reference in [
        url::Url::from_file_path(outside)
            .map_err(|_| anyhow!("fixture file URL"))?
            .to_string(),
        "https://unavailable.invalid/report.schema.json".into(),
    ] {
        let (command, manifest) = schema_context(root.path(), json!({"$ref":reference}), None)?;
        assert!(validate_held_schema(&command, &manifest, &json!({})).is_err());
    }
    let (command, _) = schema_context(root.path(), json!({}), None)?;
    let empty = InputManifest::new(vec![ManifestEntry::input_file(
        LogicalPath::new("input/prompt")?,
        ManifestPurpose::Prompt,
        vec![],
    )?])?;
    assert!(validate_held_schema(&command, &empty, &json!({})).is_err());
    Ok(())
}
