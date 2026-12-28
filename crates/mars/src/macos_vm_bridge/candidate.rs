//! Committed-only source transport and explicit session/input binding.
use super::*;
#[cfg(target_os = "macos")]
use std::io::Write;
#[cfg(any(target_os = "macos", all(test, unix)))]
use std::process::Command;
#[cfg(target_os = "macos")]
use std::process::Stdio;

#[cfg(target_os = "macos")]
const GUEST_SOURCE: &str = include_str!("guest_candidate.py");
#[cfg(any(target_os = "macos", all(test, unix)))]
const MAX_INPUT_BYTES: u64 = 16 * 1024 * 1024;
#[cfg(target_os = "macos")]
const MAX_SOURCE_OBJECT_BYTES: u64 = 512 * 1024 * 1024;

#[cfg(target_os = "macos")]
#[derive(Debug, serde::Deserialize)]
pub(super) struct Session {
    pub session: String,
    pub repo: String,
    pub head: String,
    host_repo_id: String,
    #[serde(default)]
    pub preview: bool,
    /// Bounded session hygiene the guest performed while creating this session.
    #[serde(default)]
    pub hygiene: Option<Hygiene>,
}

/// Remaining guest sessions at or above this count trigger a footprint notice.
#[cfg(any(target_os = "macos", test))]
const RETAINED_SESSION_NOTICE_COUNT: u64 = 16;
/// Allocated bytes of remaining guest sessions at or above this trigger a footprint notice.
#[cfg(any(target_os = "macos", test))]
const RETAINED_SESSION_NOTICE_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// Guest `~/mars-bridge-sessions` hygiene report. Only abandoned previews and
/// incomplete creations are pruned; remaining guest sessions (candidates,
/// active/fresh previews, and unpruned incomplete creations) are counted.
#[cfg(any(target_os = "macos", test))]
#[derive(Debug, Default, serde::Deserialize)]
pub(super) struct Hygiene {
    #[serde(default)]
    pub pruned: u64,
    #[serde(default)]
    pub retained: u64,
    #[serde(default)]
    pub retained_bytes: u64,
    #[serde(default)]
    pub bytes_complete: bool,
    #[serde(default)]
    pub errors: Vec<String>,
}

/// One stderr line when pruning ran, a guest-session footprint bound is
/// reached, or hygiene reported warnings/errors. Nothing here deletes a candidate.
#[cfg(any(target_os = "macos", test))]
pub(super) fn hygiene_notice(hygiene: &Hygiene) -> Option<String> {
    let mut parts = Vec::new();
    if hygiene.pruned > 0 {
        parts.push(format!(
            "removed {} abandoned preview or incomplete guest session(s) older than 24 hours",
            hygiene.pruned
        ));
    }
    if hygiene.retained >= RETAINED_SESSION_NOTICE_COUNT
        || hygiene.retained_bytes >= RETAINED_SESSION_NOTICE_BYTES
    {
        parts.push(format!(
            "{} guest session(s) remain in ~/mars-bridge-sessions, occupying {}{} MiB of guest disk; \
             candidate sessions are never removed automatically, so retire reviewed sessions as documented in docs/qualification/macos.md",
            hygiene.retained,
            if hygiene.bytes_complete { "" } else { "at least " },
            hygiene.retained_bytes / (1024 * 1024)
        ));
    }
    let mut kept_entries = 0_usize;
    let mut remove_failures = 0_usize;
    for err in &hygiene.errors {
        if err.contains("remove failed")
            || err.contains("partially removed")
            || err.starts_with("prune failed")
        {
            remove_failures += 1;
        } else {
            kept_entries += 1;
        }
    }
    if kept_entries > 0 {
        parts.push(format!(
            "kept {kept_entries} entry(ies) it could not prove safe to prune"
        ));
    }
    if remove_failures > 0 {
        parts.push(format!(
            "encountered {remove_failures} removal/hygiene error(s); inspect ~/mars-bridge-sessions"
        ));
    }
    (!parts.is_empty()).then(|| format!("Lima bridge session hygiene: {}.", parts.join("; ")))
}

pub(super) fn check_session_selection(command: &str, session: Option<&str>) -> anyhow::Result<()> {
    if let Some(session) = session {
        anyhow::ensure!(
            session.len() == 32
                && session
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
            "MARS_LIMA_SESSION must be the printed 32-character lowercase session ID"
        );
    } else {
        anyhow::ensure!(
            !matches!(
                command,
                "status" | "collect" | "resume" | "re-audit" | "steer" | "feedback"
            ),
            "{command} needs MARS_LIMA_SESSION=<printed-session-id> to select preserved guest candidate/evidence; no host or legacy mirror state is imported"
        );
    }
    Ok(())
}

/// Both sides must identify the same clean build. Package-version-only parity
/// would silently admit stale binaries built from another commit.
pub(super) fn verify_version_text(
    host: &crate::build_identity::ExecutableBuildIdentity,
    guest: &str,
) -> anyhow::Result<()> {
    use crate::build_identity::SourceState;
    anyhow::ensure!(
        host.source_state == SourceState::Clean && host.source_revision.is_some(),
        "macOS bridge version parity requires a clean host build with a recorded revision; rebuild from committed source"
    );
    anyhow::ensure!(
        guest.len() <= 4096 && guest.strip_prefix("mars ")
            .is_some_and(|identity| identity.lines().eq(host.long_version_text().lines())),
        "macOS bridge host/guest MARS build mismatch or unknown/dirty guest identity; re-provision the guest from the same committed source before doctor/run"
    );
    Ok(())
}

#[cfg(target_os = "macos")]
pub(super) fn verify_guest_version(limactl: &Path, vm: &str, binary: &str) -> anyhow::Result<()> {
    anyhow::ensure!(
        Path::new(binary).is_absolute(),
        "guest MARS executable must be an absolute path"
    );
    let output = Command::new(limactl)
        .args(["shell", "--workdir", "/", vm, "--", binary, "--version"])
        .output()?;
    anyhow::ensure!(
        output.status.success(),
        "failed to query guest MARS build identity"
    );
    verify_version_text(
        &crate::build_identity::ExecutableBuildIdentity::compiled(),
        std::str::from_utf8(&output.stdout)?,
    )
}

/// Export only the commit, its root tree, nested trees and blobs. Ancestor
/// commits and other refs are deliberately omitted; the guest marks HEAD shallow.
#[cfg(target_os = "macos")]
fn snapshot_pack(repo: &Path, head: &str) -> anyhow::Result<(String, Vec<u8>)> {
    let object_format = source_git(repo)
        .args(["rev-parse", "--show-object-format"])
        .output()?;
    anyhow::ensure!(
        object_format.status.success(),
        "failed to read host Git object format"
    );
    let object_format = std::str::from_utf8(&object_format.stdout)?
        .trim()
        .to_string();
    anyhow::ensure!(
        matches!(object_format.as_str(), "sha1" | "sha256"),
        "unsupported Git object format"
    );
    let root = source_git(repo)
        .args(["rev-parse", &format!("{head}^{{tree}}")])
        .output()?;
    anyhow::ensure!(
        root.status.success(),
        "failed to resolve committed root tree"
    );
    let tree = source_git(repo)
        .args(["ls-tree", "-r", "-t", "-z", head])
        .output()?;
    anyhow::ensure!(
        tree.status.success(),
        "failed to enumerate committed source tree"
    );
    let mut objects = std::collections::BTreeSet::new();
    objects.insert(head.to_string());
    objects.insert(std::str::from_utf8(&root.stdout)?.trim().to_string());
    for entry in tree
        .stdout
        .split(|b| *b == 0)
        .filter(|entry| !entry.is_empty())
    {
        let boundary = entry
            .iter()
            .position(|byte| *byte == b'\t')
            .ok_or_else(|| anyhow::anyhow!("invalid Git tree entry"))?;
        let header = &entry[..boundary];
        let fields = std::str::from_utf8(header)?.split(' ').collect::<Vec<_>>();
        anyhow::ensure!(fields.len() == 3, "invalid Git tree header");
        if fields[1] != "commit" {
            // Gitlinks are retained but never fetched or traversed.
            anyhow::ensure!(
                matches!(fields[1], "tree" | "blob"),
                "unsupported Git object type"
            );
            objects.insert(fields[2].to_string());
        }
    }
    let input = objects
        .into_iter()
        .map(|oid| format!("{oid}\n"))
        .collect::<String>();
    let mut sizes = source_git(repo);
    sizes.args(["cat-file", "--batch-check=%(objectsize)"]);
    let output = run_with_input(sizes, input.as_bytes())?;
    anyhow::ensure!(
        output.status.success(),
        "cannot size committed source objects"
    );
    let mut total = 0_u64;
    for size in std::str::from_utf8(&output.stdout)?.lines() {
        let size: u64 = size.parse().map_err(|_| {
            anyhow::anyhow!("committed source object could not be resolved locally")
        })?;
        total = total.saturating_add(size);
        anyhow::ensure!(
            total <= MAX_SOURCE_OBJECT_BYTES,
            "committed source exceeds the Lima snapshot limit of 512 MiB; use a Linux checkout for this repository"
        );
    }
    let mut command = source_git(repo);
    command.args(["pack-objects", "--stdout"]);
    let output = run_with_input(command, input.as_bytes())?;
    anyhow::ensure!(
        output.status.success(),
        "failed to pack committed host Git objects"
    );
    Ok((object_format, output.stdout))
}

#[cfg(target_os = "macos")]
fn source_git(repo: &Path) -> Command {
    let mut command = host_git_command(repo);
    command
        .arg("--no-replace-objects")
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_GRAFT_FILE", "/dev/null")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1");
    command
}

#[cfg(target_os = "macos")]
fn read_host_repo_config(repo: &Path, key: &str) -> anyhow::Result<Option<String>> {
    // Git refuses `--worktree` (exit 128) in a repository with linked
    // worktrees unless extensions.worktreeConfig is enabled.
    let worktree_config = source_git(repo)
        .args(["config", "--no-includes", "--local", "--type=bool"])
        .args(["--get", "extensions.worktreeConfig"])
        .output()?;
    let scopes: &[&str] =
        if worktree_config.status.success() && worktree_config.stdout.trim_ascii() == b"true" {
            &["--worktree", "--local"]
        } else {
            &["--local"]
        };
    for &scope in scopes {
        let output = source_git(repo)
            .args(["config", "--no-includes", scope, "--get", key])
            .output()?;
        if output.status.success() {
            let value = std::str::from_utf8(&output.stdout)?.trim_end_matches(['\r', '\n']);
            anyhow::ensure!(
                !value.chars().any(char::is_control),
                "repository-local {key} contains control characters"
            );
            return Ok((!value.is_empty()).then(|| value.to_string()));
        }
        anyhow::ensure!(
            output.status.code() == Some(1),
            "cannot read repository-local {key}"
        );
    }
    Ok(None)
}

/// Always reap the transport child, including a broken pipe during setup.
#[cfg(target_os = "macos")]
fn run_with_input(mut command: Command, input: &[u8]) -> anyhow::Result<std::process::Output> {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let Some(mut stdin) = child.stdin.take() else {
        let _ = child.kill();
        let _ = child.wait();
        anyhow::bail!("missing transport stdin");
    };
    std::thread::scope(|scope| {
        let writer = scope.spawn(move || stdin.write_all(input));
        let output = child.wait_with_output();
        writer
            .join()
            .map_err(|_| anyhow::anyhow!("transport input worker failed"))??;
        output.map_err(Into::into)
    })
}

#[cfg(target_os = "macos")]
fn guest_command(limactl: &Path, vm: &str, action: &str, home: &str, host_id: &str) -> Command {
    let mut command = Command::new(limactl);
    command.args([
        "shell",
        "--workdir",
        "/",
        vm,
        "--",
        "/usr/bin/python3",
        "-I",
        "-c",
        GUEST_SOURCE,
        action,
        home,
        host_id,
    ]);
    command
}

#[cfg(target_os = "macos")]
pub(super) fn prepare_session(
    limactl: &Path,
    vm: &str,
    home: &str,
    repo: &Path,
    host_id: &str,
    selected: Option<&str>,
    preview: bool,
) -> anyhow::Result<Session> {
    let output = if let Some(selected) = selected {
        guest_command(limactl, vm, "open", home, host_id)
            .arg(selected)
            .output()?
    } else {
        let head = resolve_host_head_oid(repo)?.ok_or_else(|| anyhow::anyhow!(
            "committed-only macOS candidates require a host HEAD commit; commit source before running"))?;
        let (format, pack) = snapshot_pack(repo, &head)?;
        let action = if preview { "create-preview" } else { "create" };
        let mut command = guest_command(limactl, vm, action, home, host_id);
        command.args([&head, &format]);
        match (
            read_host_repo_config(repo, "user.name")?,
            read_host_repo_config(repo, "user.email")?,
        ) {
            (Some(name), Some(email)) => {
                command.args([name, email]);
            }
            (None, None) => {}
            _ => anyhow::bail!(
                "Lima candidates require both repository-local user.name and user.email when either is set"
            ),
        }
        run_with_input(command, &pack)?
    };
    anyhow::ensure!(
        output.status.success(),
        "guest committed-source session preparation failed"
    );
    let session: Session = serde_json::from_slice(&output.stdout)?;
    check_session_selection("run", Some(&session.session))?;
    anyhow::ensure!(
        session.host_repo_id == host_id && session.preview == preview,
        "guest session host checkout binding mismatch"
    );
    anyhow::ensure!(
        session.repo
            == format!(
                "{}/mars-bridge-sessions/{}/repo",
                home.trim_end_matches('/'),
                session.session
            ),
        "guest session repository path mismatch"
    );
    Ok(session)
}

#[cfg(target_os = "macos")]
pub(super) fn retire_preview(
    limactl: &Path,
    vm: &str,
    home: &str,
    session: &Session,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        session.preview,
        "only fresh Lima preview sessions can be retired"
    );
    let output = guest_command(limactl, vm, "retire-preview", home, &session.host_repo_id)
        .args([&session.session, &session.head])
        .output()?;
    anyhow::ensure!(
        output.status.success(),
        "Lima preview session retirement refused"
    );
    Ok(())
}

#[cfg(any(target_os = "macos", all(test, unix)))]
pub(super) fn read_host_input(path: &Path, cwd: Option<&Path>) -> anyhow::Result<Vec<u8>> {
    let resolved = if path.is_absolute() {
        path.to_path_buf()
    } else {
        cwd.ok_or_else(|| {
            anyhow::anyhow!("cannot stage relative host input without a working directory")
        })?
        .join(path)
    };
    crate::safe_state::BoundedRegularReader::read_tree_no_follow(&resolved, MAX_INPUT_BYTES)
        .map_err(|error| anyhow::anyhow!("cannot stage explicit host input {} (regular single-link file, no symlink ancestors, at most 16 MiB required): {error:#}", path.display()))
}

#[cfg(any(target_os = "macos", all(test, unix)))]
pub(super) fn read_host_inputs(
    host_inputs: &[(PathBuf, PathBuf)],
) -> anyhow::Result<Vec<(PathBuf, Vec<u8>)>> {
    let mut staged = Vec::with_capacity(host_inputs.len());
    for (arg_path, resolved) in host_inputs {
        let bytes = read_host_input(resolved, None)?;
        staged.push((arg_path.clone(), bytes));
    }
    Ok(staged)
}

#[cfg(target_os = "macos")]
pub(super) fn stage_read_files(
    limactl: &Path,
    vm: &str,
    session: Option<&Session>,
    read_inputs: &[(PathBuf, Vec<u8>)],
) -> anyhow::Result<Vec<(PathBuf, String)>> {
    if read_inputs.is_empty() {
        return Ok(Vec::new());
    }
    let session = session.ok_or_else(|| {
        anyhow::anyhow!("host file staging requires a host Git repository; pass --repo")
    })?;
    let home = session
        .repo
        .strip_suffix(&format!("/mars-bridge-sessions/{}/repo", session.session))
        .ok_or_else(|| anyhow::anyhow!("invalid session repository path"))?;
    let mut pairs = Vec::with_capacity(read_inputs.len());
    for (index, (path, bytes)) in read_inputs.iter().enumerate() {
        let mut command = guest_command(limactl, vm, "stage", home, &session.host_repo_id);
        command.args([&session.session, &safe_staged_guest_name(index, path)]);
        let output = run_with_input(command, bytes)?;
        anyhow::ensure!(
            output.status.success(),
            "failed to stage explicit host input {}",
            path.display()
        );
        let value: serde_json::Value = serde_json::from_slice(&output.stdout)?;
        let guest_path = value
            .get("path")
            .and_then(|path| path.as_str())
            .ok_or_else(|| anyhow::anyhow!("missing staged guest input path"))?;
        anyhow::ensure!(
            guest_path.starts_with(&format!("{}/.mars/bridge-inputs/", session.repo)),
            "staged input escaped session"
        );
        pairs.push((path.clone(), guest_path.to_string()));
    }
    Ok(pairs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "macos")]
    fn config_fixture_git(repo: &Path, args: &[&str]) {
        let output = source_git(repo)
            .args([
                "-c",
                "commit.gpgsign=false",
                "-c",
                "core.hooksPath=/dev/null",
            ])
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "fixture git {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[cfg(target_os = "macos")]
    fn linked_config_fixture() -> (tempfile::TempDir, PathBuf) {
        // source_git isolates every fixture command from global/system config,
        // just as it does for the production reader; no process-wide env edits.
        let temp = tempfile::tempdir().unwrap();
        let repo = temp.path().join("repo");
        std::fs::create_dir(&repo).unwrap();
        config_fixture_git(&repo, &["init", "-q", "--template=", "-b", "main"]);
        config_fixture_git(&repo, &["config", "--local", "user.name", "Shared Name"]);
        config_fixture_git(
            &repo,
            &["config", "--local", "user.email", "shared@example.invalid"],
        );
        config_fixture_git(&repo, &["commit", "-q", "--allow-empty", "-m", "fixture"]);
        let worktree = temp.path().join("linked");
        config_fixture_git(
            &repo,
            &[
                "worktree",
                "add",
                "-q",
                "-b",
                "linked",
                worktree.to_str().unwrap(),
            ],
        );
        (temp, worktree)
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn read_host_repo_config_linked_without_worktree_config() {
        let (_temp, worktree) = linked_config_fixture();
        for (key, expected) in [
            ("user.name", "Shared Name"),
            ("user.email", "shared@example.invalid"),
        ] {
            assert_eq!(
                read_host_repo_config(&worktree, key).unwrap().as_deref(),
                Some(expected)
            );
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn read_host_repo_config_enabled_worktree_overrides() {
        let (_temp, worktree) = linked_config_fixture();
        config_fixture_git(
            &worktree,
            &["config", "--local", "extensions.worktreeConfig", "true"],
        );
        for (key, expected) in [
            ("user.name", "Worktree Name"),
            ("user.email", "worktree@example.invalid"),
        ] {
            config_fixture_git(&worktree, &["config", "--worktree", key, expected]);
            assert_eq!(
                read_host_repo_config(&worktree, key).unwrap().as_deref(),
                Some(expected)
            );
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn read_host_repo_config_absent_worktree_key_falls_back() {
        let (_temp, worktree) = linked_config_fixture();
        config_fixture_git(
            &worktree,
            &["config", "--local", "extensions.worktreeConfig", "true"],
        );
        config_fixture_git(
            &worktree,
            &["config", "--worktree", "user.name", "Worktree Name"],
        );
        assert_eq!(
            read_host_repo_config(&worktree, "user.email")
                .unwrap()
                .as_deref(),
            Some("shared@example.invalid")
        );
        assert_eq!(
            read_host_repo_config(&worktree, "user.signingkey").unwrap(),
            None
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn read_host_repo_config_empty_worktree_override_does_not_fall_back() {
        let (_temp, worktree) = linked_config_fixture();
        config_fixture_git(
            &worktree,
            &["config", "--local", "extensions.worktreeConfig", "true"],
        );
        for key in ["user.name", "user.email"] {
            config_fixture_git(&worktree, &["config", "--worktree", key, ""]);
            assert_eq!(read_host_repo_config(&worktree, key).unwrap(), None);
        }
    }

    #[cfg(unix)]
    #[test]
    fn guest_materializer_and_session_protocol_regressions() {
        let status = Command::new("python3")
            .args([
                "-B",
                concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/src/macos_vm_bridge/test_guest_candidate.py"
                ),
            ])
            .status()
            .unwrap();
        assert!(status.success());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn snapshot_pack_round_trips_exact_host_objects_without_history_or_working_tree() {
        let temp = tempfile::tempdir().unwrap();
        let host = temp.path().join("host with ' shell; text");
        std::fs::create_dir(&host).unwrap();
        let git = |args: &[&str]| {
            let output = source_git(&host)
                .env("GIT_AUTHOR_NAME", "Bridge Fixture")
                .env("GIT_AUTHOR_EMAIL", "bridge@example.invalid")
                .env("GIT_COMMITTER_NAME", "Bridge Fixture")
                .env("GIT_COMMITTER_EMAIL", "bridge@example.invalid")
                .args(args)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            String::from_utf8(output.stdout).unwrap().trim().to_string()
        };
        git(&["init", "-q", "--template=", "-b", "main"]);
        std::fs::write(host.join("previous"), "ancestor only").unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "parent"]);
        let parent = git(&["rev-parse", "HEAD"]);
        std::fs::remove_file(host.join("previous")).unwrap();
        std::fs::write(host.join("file"), "committed").unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "snapshot"]);
        let head = git(&["rev-parse", "HEAD"]);
        std::fs::write(host.join("file"), "dirty").unwrap();
        std::fs::write(host.join("untracked"), "private").unwrap();
        let (format, pack) = snapshot_pack(&host, &head).unwrap();
        let guest = temp.path().join("guest");
        let script = GUEST_SOURCE.replace("if __name__ == '__main__':", "if False:")
            + "\nmaterialize(sys.argv[1], sys.argv[2], sys.argv[3], sys.stdin.buffer)\n";
        let mut command = Command::new("python3");
        command
            .args(["-B", "-c", &script])
            .arg(&guest)
            .args([&head, &format]);
        let output = run_with_input(command, &pack).unwrap();
        assert!(output.status.success());
        assert_eq!(
            std::fs::read_to_string(guest.join("file")).unwrap(),
            "committed"
        );
        assert!(!guest.join("untracked").exists());
        assert_eq!(std::fs::read_to_string(host.join("file")).unwrap(), "dirty");
        assert!(!source_git(&guest)
            .args(["cat-file", "-e", &parent])
            .output()
            .unwrap()
            .status
            .success());
        assert_eq!(
            source_git(&guest)
                .args(["rev-list", "--count", "HEAD"])
                .output()
                .unwrap()
                .stdout,
            b"1\n"
        );
        // Pinning an OID survives a host branch/HEAD movement before transport.
        git(&["update-ref", "refs/heads/main", &parent]);
        let (same_format, same_pack) = snapshot_pack(&host, &head).unwrap();
        assert_eq!(format, same_format);
        assert!(!same_pack.is_empty());
    }

    #[test]
    fn version_parity_rejects_stale_unknown_dirty_and_ambiguous_builds() {
        let revision = "a".repeat(40);
        let host = crate::build_identity::resolve_recorded_identity("1.0", &revision, "clean");
        let text = format!("mars {}", host.long_version_text());
        verify_version_text(&host, &text).unwrap();
        for bad in [
            text.replace(&revision, &"b".repeat(40)),
            text.replace("clean", "dirty"),
            text.replace(&revision, ""),
            format!("{text}\nsource_state=clean"),
            host.long_version_text(),
            text.replacen("mars ", "other ", 1),
            "mars 1.0".into(),
        ] {
            assert!(verify_version_text(&host, &bad).is_err(), "{bad}");
        }
        let dirty = crate::build_identity::resolve_recorded_identity("1.0", &revision, "dirty");
        assert!(verify_version_text(&dirty, &text).is_err());
    }

    #[test]
    fn version_parity_accepts_the_mars_cli_version_envelope() -> anyhow::Result<()> {
        use clap::CommandFactory;

        const REVISION: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        const LONG_VERSION: &str = concat!(
            "0.4.0\npackage_version=0.4.0\n",
            "source_revision=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\nsource_state=clean",
        );
        let host = crate::build_identity::resolve_recorded_identity("0.4.0", REVISION, "clean");
        let output = crate::cli::Cli::command()
            .name("mars")
            .bin_name("mars")
            .long_version(LONG_VERSION)
            .render_long_version();
        verify_version_text(&host, &output)
    }

    #[test]
    fn session_hygiene_notice_is_silent_until_a_bound_is_reached_and_never_prunes_candidates() {
        assert_eq!(hygiene_notice(&Hygiene::default()), None);
        let quiet = Hygiene {
            retained: RETAINED_SESSION_NOTICE_COUNT - 1,
            retained_bytes: RETAINED_SESSION_NOTICE_BYTES - 1,
            bytes_complete: true,
            ..Hygiene::default()
        };
        assert_eq!(hygiene_notice(&quiet), None);
        let pruned = Hygiene {
            pruned: 2,
            ..Hygiene::default()
        };
        let text = hygiene_notice(&pruned).unwrap_or_default();
        assert!(
            text.contains("removed 2 abandoned preview or incomplete"),
            "{text}"
        );
        let many = Hygiene {
            retained: RETAINED_SESSION_NOTICE_COUNT,
            retained_bytes: 5 * 1024 * 1024 * 1024,
            bytes_complete: false,
            errors: vec![
                "x: unsafe session manifest; kept".to_string(),
                "y: remove failed (permission denied); inspect entry".to_string(),
            ],
            ..Hygiene::default()
        };
        let text = hygiene_notice(&many).unwrap_or_default();
        assert!(text.contains("16 guest session(s) remain"), "{text}");
        assert!(!text.contains("retained candidate session(s)"), "{text}");
        assert!(text.contains("at least 5120 MiB"), "{text}");
        assert!(
            text.contains("candidate sessions are never removed automatically"),
            "{text}"
        );
        assert!(text.contains("kept 1 entry(ies)"), "{text}");
        assert!(
            text.contains("encountered 1 removal/hygiene error(s)"),
            "{text}"
        );
        let prune_failed = Hygiene {
            errors: vec!["prune failed: boom".to_string()],
            ..Hygiene::default()
        };
        let failed_text = hygiene_notice(&prune_failed).unwrap_or_default();
        assert!(
            failed_text.contains("encountered 1 removal/hygiene error(s)"),
            "{failed_text}"
        );
        assert!(!failed_text.contains("kept 1 entry"), "{failed_text}");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn session_reply_parses_hygiene_and_tolerates_its_absence() -> anyhow::Result<()> {
        let base = r#""session":"0123456789abcdef0123456789abcdef","repo":"/h/mars-bridge-sessions/0123456789abcdef0123456789abcdef/repo","head":"abc","host_repo_id":"h""#;
        let old: Session = serde_json::from_str(&format!("{{{base}}}"))?;
        assert!(old.hygiene.is_none() && !old.preview);
        let new: Session = serde_json::from_str(&format!(
            r#"{{{base},"hygiene":{{"pruned":3,"retained":1,"retained_bytes":4096,"bytes_complete":true,"errors":[]}}}}"#
        ))?;
        let hygiene = new
            .hygiene
            .ok_or_else(|| anyhow::anyhow!("missing hygiene"))?;
        assert_eq!((hygiene.pruned, hygiene.retained), (3, 1));
        Ok(())
    }

    #[test]
    fn session_selection_is_explicit_and_command_path_safe() {
        for command in [
            "status", "collect", "resume", "re-audit", "steer", "feedback",
        ] {
            assert!(check_session_selection(command, None).is_err());
        }
        check_session_selection("run", None).unwrap();
        check_session_selection("collect", Some(&"a".repeat(32))).unwrap();
        for value in [
            "",
            "../session",
            "Aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "a;echo injected",
        ] {
            assert!(check_session_selection("run", Some(value)).is_err());
        }
    }

    #[cfg(unix)]
    #[test]
    fn explicit_inputs_are_bounded_no_follow_and_never_execute_filename_text() {
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(root.path()).unwrap();
        let name = "-goal $(touch marker);'\n.txt";
        std::fs::write(root.join(name), "scoped input").unwrap();
        assert_eq!(
            read_host_input(Path::new(name), Some(&root)).unwrap(),
            b"scoped input"
        );
        symlink(root.join(name), root.join("link")).unwrap();
        symlink(&root, root.join("ancestor")).unwrap();
        for path in [
            root.join("link"),
            root.join("ancestor").join(name),
            root.join("missing"),
            root.clone(),
        ] {
            assert!(read_host_input(&path, None).is_err(), "{}", path.display());
        }
        std::fs::hard_link(root.join(name), root.join("hardlink")).unwrap();
        assert!(read_host_input(&root.join("hardlink"), None).is_err());
        let large = std::fs::File::create(root.join("large")).unwrap();
        large.set_len(MAX_INPUT_BYTES + 1).unwrap();
        assert!(read_host_input(&root.join("large"), None).is_err());
        assert!(!root.join("marker").exists());
    }

    #[cfg(unix)]
    #[test]
    fn read_host_inputs_validates_all_inputs_before_staging() {
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(root.path()).unwrap();

        let first = root.join("goal.md");
        let second = root.join("extra.txt");
        std::fs::write(&first, b"goal payload").unwrap();
        std::fs::write(&second, b"extra payload").unwrap();

        let clean = read_host_inputs(&[
            (PathBuf::from("goal.md"), first.clone()),
            (PathBuf::from("/abs/extra.txt"), second.clone()),
        ])
        .unwrap();
        assert_eq!(
            clean,
            vec![
                (PathBuf::from("goal.md"), b"goal payload".to_vec()),
                (PathBuf::from("/abs/extra.txt"), b"extra payload".to_vec()),
            ]
        );
        assert!(read_host_inputs(&[]).unwrap().is_empty());

        // Reject missing file.
        let missing = root.join("missing.md");
        assert!(read_host_inputs(&[
            (PathBuf::from("goal.md"), first.clone()),
            (PathBuf::from("missing.md"), missing),
        ])
        .is_err());

        // Reject direct symlink.
        let direct_link = root.join("goal-link.md");
        symlink(&first, &direct_link).unwrap();
        assert!(read_host_inputs(&[(PathBuf::from("goal-link.md"), direct_link)]).is_err());

        // Reject symlink-ancestor path.
        let real_dir = root.join("real-dir");
        std::fs::create_dir(&real_dir).unwrap();
        let nested = real_dir.join("nested.md");
        std::fs::write(&nested, b"nested").unwrap();
        let link_dir = root.join("link-dir");
        symlink(&real_dir, &link_dir).unwrap();
        let via_symlink_ancestor = link_dir.join("nested.md");
        assert!(
            read_host_inputs(&[(PathBuf::from("link-dir/nested.md"), via_symlink_ancestor)])
                .is_err()
        );
    }
}
