//! Transparent macOS-to-Lima Linux VM bridge for MARS CLI commands.
//!
//! macOS has no reviewed native writable containment profile. When a user or
//! agent invokes Linux-bound MARS commands (`doctor`, `run`, `plan`, `consult`,
//! `review`, `status`, `collect`, `resume`, `re-audit`, `agents`, etc.) on
//! macOS and a configured Lima Linux VM (`MARS_LIMA_VM`, default `mars-linux`)
//! exists, this bridge:
//! 1. Normalizes CLI arguments through `route_literal_instruction_args` first,
//!    then parses flags with a single value-aware scanner that treats literal
//!    values (such as `--literal-goal`) as opaque tokens.
//! 2. Starts the VM on demand under a kernel-enforced `flock` refcounted host
//!    lease bound to the guest kernel `boot_id`, and stops it cleanly only when
//!    the last bridge invocation exits AND the guest explicitly confirms an idle
//!    token matching that exact `boot_id` (unless `MARS_LIMA_KEEP_ALIVE=1`).
//! 3. Serializes per-repository mirror operations under a per-repo `flock`,
//!    transfers host Git commits additively via `git bundle` (all refs plus
//!    `HEAD`, so detached HEAD commits are included) + `git fetch` into
//!    `refs/remotes/host-mirror/*` with the synthetic `HEAD` ref anchored in the
//!    disjoint bridge-owned `refs/mars-host-mirror/HEAD` namespace (never
//!    overwriting guest refs/worktrees/objects), and syncs only the working tree
//!    with case-insensitive `.git` excludes plus excludes for registered nested
//!    worktree roots. Both normal repositories and verified linked Git worktrees
//!    and submodules (`.git` gitfile with a matching backpointer) are accepted.
//! 4. Preserves the host repository-relative subdirectory as the guest working
//!    directory, stages only explicit external host input files under safe
//!    generated ASCII names, and runs the guest `mars` inside
//!    `systemd-run --user -p Delegate=yes`.

use crate::artifacts::state_auth::sha256_hex;
use crate::cli::route_literal_instruction_args;
use std::ffi::{OsStr, OsString};
use std::path::{Component, Path, PathBuf};

/// Subcommands that require the Linux systemd/cgroup containment backend.
const BRIDGED_SUBCOMMANDS: &[&str] = &[
    "doctor",
    "run",
    "plan",
    "consult",
    "review",
    "status",
    "collect",
    "resume",
    "re-audit",
    "agents",
    "refresh-codex-models",
    "inbox",
    "steer",
    "feedback",
];

/// Bridged subcommands that may run without a host Git repository.
#[cfg(target_os = "macos")]
const REPO_OPTIONAL_SUBCOMMANDS: &[&str] = &["doctor", "agents", "refresh-codex-models", "consult"];

/// Global flags that consume a separate following value token before the subcommand.
const GLOBAL_VALUE_FLAGS: &[&str] = &["--state-dir", "--repo"];

/// Flags whose separate following token is an opaque value (never a flag, subcommand, or help switch).
const OPAQUE_VALUE_FLAGS: &[&str] = &[
    "--literal-goal",
    "--prompt",
    "--repo",
    "--state-dir",
    "--runtime",
    "--model",
    "--machine-global-config",
    "--machine-global-runtime-root-id",
    "--prior-data",
];

/// Explicit flags whose value may reference a host-side input file to stage into the guest.
const FILE_VALUE_FLAGS: &[&str] = &[
    "--from-goal",
    "--prompt-file",
    "--spec",
    "--plan",
    "--task-file",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ArgRole<'a> {
    FlagOrPositional(&'a OsStr),
    OpaqueValue(&'a OsStr),
    FileFlagValue { flag: &'a str, value: &'a OsStr },
    RepoFlagValue(&'a OsStr),
    AfterDoubleDash(&'a OsStr),
}

/// Single value-aware scanner over normalized CLI args (excluding argv[0]).
///
/// Guarantees that literal values (e.g. `--literal-goal '--from-goal=/tmp/x'`)
/// are yielded as `OpaqueValue` and never misinterpreted as `--repo`, file flags,
/// help switches, or subcommands.
fn scan_normalized_args(normalized_args: &[OsString]) -> Vec<ArgRole<'_>> {
    let mut roles = Vec::with_capacity(normalized_args.len());
    let mut after_dd = false;
    let mut pending_opaque = false;
    let mut pending_repo = false;
    let mut pending_file_flag: Option<&'static str> = None;

    for arg in normalized_args.iter().skip(1) {
        if after_dd {
            roles.push(ArgRole::AfterDoubleDash(arg.as_os_str()));
            continue;
        }
        if pending_repo {
            pending_repo = false;
            roles.push(ArgRole::RepoFlagValue(arg.as_os_str()));
            continue;
        }
        if let Some(flag) = pending_file_flag.take() {
            roles.push(ArgRole::FileFlagValue {
                flag,
                value: arg.as_os_str(),
            });
            continue;
        }
        if pending_opaque {
            pending_opaque = false;
            roles.push(ArgRole::OpaqueValue(arg.as_os_str()));
            continue;
        }
        if let Some(text) = arg.to_str() {
            if text == "--" {
                after_dd = true;
                roles.push(ArgRole::FlagOrPositional(arg.as_os_str()));
                continue;
            }
            if text == "--repo" {
                pending_repo = true;
                roles.push(ArgRole::FlagOrPositional(arg.as_os_str()));
                continue;
            }
            if let Some(&flag) = FILE_VALUE_FLAGS.iter().find(|&&f| f == text) {
                pending_file_flag = Some(flag);
                roles.push(ArgRole::FlagOrPositional(arg.as_os_str()));
                continue;
            }
            if OPAQUE_VALUE_FLAGS.contains(&text) {
                pending_opaque = true;
                roles.push(ArgRole::FlagOrPositional(arg.as_os_str()));
                continue;
            }
        }
        roles.push(ArgRole::FlagOrPositional(arg.as_os_str()));
    }
    roles
}

/// Entrypoint called by both `mars` (`src/bin/mars.rs`) and `multi-agent-runtime-system` (`src/main.rs`).
pub fn maybe_bridge_current_process() -> anyhow::Result<Option<i32>> {
    let normalized = route_literal_instruction_args(std::env::args_os());
    maybe_bridge_to_lima(&normalized)
}

/// Decide whether a normalized CLI invocation should be transparently bridged to the Lima Linux VM.
pub fn should_bridge_args(normalized_args: &[OsString]) -> bool {
    if normalized_args.len() < 2 {
        return false;
    }
    if has_cli_help_or_version_flag(normalized_args) {
        return false;
    }
    let Some(subcommand) = first_subcommand(normalized_args) else {
        return false;
    };
    BRIDGED_SUBCOMMANDS.contains(&subcommand)
}

fn has_cli_help_or_version_flag(args: &[OsString]) -> bool {
    for role in scan_normalized_args(args) {
        if let ArgRole::FlagOrPositional(tok) = role {
            if matches!(tok.to_str(), Some("-h" | "--help" | "-V" | "--version")) {
                return true;
            }
        }
    }
    false
}

fn first_subcommand(args: &[OsString]) -> Option<&str> {
    let mut skip_global_val = false;
    for role in scan_normalized_args(args) {
        match role {
            ArgRole::FlagOrPositional(tok) => {
                if skip_global_val {
                    skip_global_val = false;
                    continue;
                }
                let Some(text) = tok.to_str() else {
                    continue;
                };
                if text == "--" {
                    return None;
                }
                if GLOBAL_VALUE_FLAGS.contains(&text) {
                    skip_global_val = true;
                    continue;
                }
                if text.starts_with('-') {
                    continue;
                }
                return Some(text);
            }
            ArgRole::OpaqueValue(_) | ArgRole::RepoFlagValue(_) | ArgRole::FileFlagValue { .. } => {
                skip_global_val = false;
            }
            ArgRole::AfterDoubleDash(_) => return None,
        }
    }
    None
}

/// Deterministic guest-native `ext4` mirror directory for a host repository path.
pub fn guest_mirror_dir(guest_home: &str, host_repo: &Path) -> String {
    let base = host_repo
        .file_name()
        .and_then(OsStr::to_str)
        .unwrap_or("repo");
    let sanitized: String = base
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
                ch
            } else {
                '-'
            }
        })
        .collect();
    let slug = if sanitized.is_empty() {
        "repo".to_string()
    } else {
        sanitized
    };
    let digest = sha256_hex(host_repo.to_string_lossy().as_bytes());
    let home = guest_home.trim_end_matches('/');
    format!("{home}/mars-host-repos/{slug}-{}", &digest[..12])
}

/// Compute the guest working directory, preserving the host's repository-relative
/// subdirectory when the caller invoked `mars` from inside a repo subdirectory.
pub fn guest_workdir_for_host_cwd(
    guest_repo: &str,
    host_repo: &Path,
    host_cwd: Option<&Path>,
) -> String {
    let Some(cwd) = host_cwd else {
        return guest_repo.to_string();
    };
    let Ok(rel) = cwd.strip_prefix(host_repo) else {
        return guest_repo.to_string();
    };
    let parts: Vec<&str> = rel
        .components()
        .filter_map(|comp| match comp {
            Component::Normal(seg) => seg.to_str(),
            _ => None,
        })
        .collect();
    if parts.is_empty() {
        guest_repo.to_string()
    } else {
        format!("{}/{}", guest_repo.trim_end_matches('/'), parts.join("/"))
    }
}

/// Extract an explicit `--repo <PATH>` or `--repo=<PATH>` argument if present,
/// ignoring literal values and tokens after `--`.
pub fn extract_repo_arg(normalized_args: &[OsString]) -> Option<PathBuf> {
    for role in scan_normalized_args(normalized_args) {
        match role {
            ArgRole::RepoFlagValue(val) => return Some(PathBuf::from(val)),
            ArgRole::FlagOrPositional(tok) => {
                if let Some(rest) = tok.to_str().and_then(|s| s.strip_prefix("--repo=")) {
                    if !rest.is_empty() {
                        return Some(PathBuf::from(rest));
                    }
                }
            }
            ArgRole::OpaqueValue(_)
            | ArgRole::FileFlagValue { .. }
            | ArgRole::AfterDoubleDash(_) => {}
        }
    }
    None
}

/// Identify explicit host-side input file arguments (from `FILE_VALUE_FLAGS` only)
/// that must be staged into the guest. Repository-relative files inside `host_repo`
/// are preserved as-is because the guest runs in the matching subdirectory.
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
pub fn collect_host_file_args(
    normalized_args: &[OsString],
    host_repo: Option<&Path>,
    host_cwd: Option<&Path>,
) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for role in scan_normalized_args(normalized_args) {
        match role {
            ArgRole::FileFlagValue { value, .. } => {
                maybe_push_stageable_file(PathBuf::from(value), host_repo, host_cwd, &mut files);
            }
            ArgRole::FlagOrPositional(tok) => {
                if let Some(text) = tok.to_str() {
                    if let Some((_, val)) = FILE_VALUE_FLAGS
                        .iter()
                        .filter_map(|flag| {
                            text.strip_prefix(&format!("{flag}="))
                                .map(|val| (*flag, val))
                        })
                        .next()
                    {
                        maybe_push_stageable_file(
                            PathBuf::from(val),
                            host_repo,
                            host_cwd,
                            &mut files,
                        );
                    }
                }
            }
            ArgRole::OpaqueValue(_) | ArgRole::RepoFlagValue(_) | ArgRole::AfterDoubleDash(_) => {}
        }
    }
    files
}

#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
fn maybe_push_stageable_file(
    candidate: PathBuf,
    host_repo: Option<&Path>,
    host_cwd: Option<&Path>,
    out: &mut Vec<PathBuf>,
) {
    let resolved = if candidate.is_relative() {
        match host_cwd {
            Some(cwd) => cwd.join(&candidate),
            None => candidate.clone(),
        }
    } else {
        candidate.clone()
    };
    if !resolved.is_file() {
        return;
    }
    // Preserve repository-relative paths ONLY when both host_cwd and the resolved
    // file live inside host_repo so the guest working directory reproduces the exact
    // relative resolution. Otherwise stage the file so guest resolution stays valid.
    if candidate.is_relative() {
        if let (Some(repo), Some(cwd)) = (host_repo, host_cwd) {
            let canonical_repo = std::fs::canonicalize(repo).unwrap_or_else(|_| repo.to_path_buf());
            let canonical_cwd = std::fs::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf());
            if canonical_cwd.starts_with(&canonical_repo) {
                if let Ok(canonical_file) = std::fs::canonicalize(&resolved) {
                    if canonical_file.starts_with(&canonical_repo) {
                        return;
                    }
                }
            }
        }
    }
    if !out.contains(&candidate) {
        out.push(candidate);
    }
}

/// Generate a shell-safe ASCII guest filename for a staged host file.
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
pub fn safe_staged_guest_name(index: usize, host_path: &Path) -> String {
    let ext = host_path
        .extension()
        .and_then(OsStr::to_str)
        .filter(|e| !e.is_empty() && e.len() <= 12 && e.chars().all(|c| c.is_ascii_alphanumeric()));
    match ext {
        Some(ext) => format!("input-{index}.{ext}"),
        None => format!("input-{index}"),
    }
}

/// Rewrite normalized CLI arguments (excluding argv[0]) for execution inside the Lima Linux VM.
pub fn rewrite_bridge_args(
    normalized_args: &[OsString],
    guest_repo: Option<&str>,
    staged_files: &[(PathBuf, String)],
    default_machine_global: Option<(&str, &str)>,
) -> Vec<OsString> {
    let subcommand = first_subcommand(normalized_args);
    let mut out = Vec::with_capacity(normalized_args.len() + 4);
    let mut has_machine_global_config = false;
    let mut has_machine_global_root = false;

    for role in scan_normalized_args(normalized_args) {
        match role {
            ArgRole::OpaqueValue(val) | ArgRole::AfterDoubleDash(val) => {
                out.push(val.to_os_string());
            }
            ArgRole::RepoFlagValue(val) => {
                if let Some(repo) = guest_repo {
                    out.push(OsString::from(repo));
                } else {
                    out.push(val.to_os_string());
                }
            }
            ArgRole::FileFlagValue { value, .. } => {
                let path = PathBuf::from(value);
                if let Some((_, guest_path)) = staged_files.iter().find(|(h, _)| h == &path) {
                    out.push(OsString::from(guest_path));
                } else {
                    out.push(value.to_os_string());
                }
            }
            ArgRole::FlagOrPositional(tok) => {
                if let Some(text) = tok.to_str() {
                    if text.starts_with("--repo=") {
                        if let Some(repo) = guest_repo {
                            out.push(OsString::from(format!("--repo={repo}")));
                        } else {
                            out.push(tok.to_os_string());
                        }
                        continue;
                    }
                    if text == "--machine-global-config"
                        || text.starts_with("--machine-global-config=")
                    {
                        has_machine_global_config = true;
                    }
                    if text == "--machine-global-runtime-root-id"
                        || text.starts_with("--machine-global-runtime-root-id=")
                    {
                        has_machine_global_root = true;
                    }
                    if let Some((flag, val)) = FILE_VALUE_FLAGS
                        .iter()
                        .filter_map(|flag| {
                            text.strip_prefix(&format!("{flag}="))
                                .map(|val| (*flag, val))
                        })
                        .next()
                    {
                        let path = PathBuf::from(val);
                        if let Some((_, guest_path)) = staged_files.iter().find(|(h, _)| h == &path)
                        {
                            out.push(OsString::from(format!("{flag}={guest_path}")));
                            continue;
                        }
                    }
                }
                out.push(tok.to_os_string());
            }
        }
    }
    if subcommand == Some("run") && !has_machine_global_config && !has_machine_global_root {
        if let Some((config_path, root_id)) = default_machine_global {
            out.push(OsString::from("--machine-global-config"));
            out.push(OsString::from(config_path));
            out.push(OsString::from("--machine-global-runtime-root-id"));
            out.push(OsString::from(root_id));
        }
    }
    out
}

/// On non-macOS hosts, no Lima VM bridge is needed.
#[cfg(not(target_os = "macos"))]
pub fn maybe_bridge_to_lima(_normalized_args: &[OsString]) -> anyhow::Result<Option<i32>> {
    Ok(None)
}

/// On macOS, transparently bridge Linux-bound MARS commands into the configured
/// Lima Linux VM (`MARS_LIMA_VM`, default `mars-linux`) with kernel-enforced
/// refcounted start/stop lease management and per-repo serialized `ext4` mirroring.
#[cfg(target_os = "macos")]
pub fn maybe_bridge_to_lima(normalized_args: &[OsString]) -> anyhow::Result<Option<i32>> {
    if matches!(
        std::env::var("MARS_MACOS_NO_VM_BRIDGE").as_deref(),
        Ok("1") | Ok("true") | Ok("yes")
    ) {
        return Ok(None);
    }
    if !should_bridge_args(normalized_args) {
        return Ok(None);
    }
    let Some(limactl) = find_limactl() else {
        return Ok(None);
    };
    let vm_name = std::env::var("MARS_LIMA_VM")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| "mars-linux".to_string());
    let Some(mut vm_info) = inspect_lima_vm(&limactl, &vm_name)? else {
        return Ok(None);
    };

    let subcommand = first_subcommand(normalized_args).unwrap_or_default();
    let repo_optional = REPO_OPTIONAL_SUBCOMMANDS.contains(&subcommand);
    let host_cwd = std::env::current_dir()
        .ok()
        .map(|p| std::fs::canonicalize(&p).unwrap_or(p));
    let host_repo = resolve_verified_host_git_repo(normalized_args, repo_optional)?;

    // Install SIGINT/SIGTERM trap BEFORE acquiring VM lease or staging files so
    // interruption at any point during setup, execution, or cleanup allows
    // StageGuard and VmLeaseGuard::drop to run cleanly before signal handlers restore.
    let _sig_guard = BridgeSignalGuard::install()?;
    let lease = VmLeaseGuard::acquire(&limactl, &vm_name)?;

    if vm_info.guest_home.is_none() {
        vm_info.guest_home = query_guest_home(&limactl, &vm_name);
    }
    let guest_home = vm_info.guest_home.as_deref().ok_or_else(|| {
        anyhow::anyhow!("failed to determine guest home directory for Lima VM '{vm_name}'")
    })?;

    let (_repo_lock, guest_repo, workdir) = match host_repo.as_ref() {
        Some(repo) => {
            let repo_hash = sha256_hex(repo.to_string_lossy().as_bytes());
            let repo_lock = lock_repo_mirror(&lease.lease_dir, &repo_hash[..12])?;
            let mirror = guest_mirror_dir(guest_home, repo);
            sync_repo_to_guest(&limactl, &vm_name, &vm_info.ssh_config, repo, &mirror)?;
            let wd = guest_workdir_for_host_cwd(&mirror, repo, host_cwd.as_deref());
            (Some(repo_lock), Some(mirror), wd)
        }
        None => (None, None, guest_home.to_string()),
    };

    let host_files =
        collect_host_file_args(normalized_args, host_repo.as_deref(), host_cwd.as_deref());
    let stage_guard = if host_files.is_empty() {
        None
    } else {
        Some(stage_files_to_guest(
            &limactl,
            &vm_name,
            &vm_info.ssh_config,
            &host_files,
            host_cwd.as_deref(),
        )?)
    };
    let staged_pairs = stage_guard
        .as_ref()
        .map(|guard| guard.pairs.as_slice())
        .unwrap_or(&[]);

    let guest_mars_bin = resolve_guest_mars_bin(&limactl, &vm_name)?;
    let default_mg = detect_guest_machine_global(&limactl, &vm_name, guest_home);
    let default_mg_ref = default_mg
        .as_ref()
        .map(|(cfg, root)| (cfg.as_str(), root.as_str()));
    let rewritten = rewrite_bridge_args(
        normalized_args,
        guest_repo.as_deref(),
        staged_pairs,
        default_mg_ref,
    );

    let mut cmd = std::process::Command::new(&limactl);
    cmd.arg("shell")
        .arg("--workdir")
        .arg(&workdir)
        .arg(&vm_name)
        .arg("--")
        .arg("systemd-run")
        .arg("--user")
        .arg("--wait")
        .arg("--pipe")
        .arg("--collect")
        .arg("-p")
        .arg("Delegate=yes")
        .arg("-p")
        .arg("UMask=0022")
        .arg(format!("--working-directory={workdir}"))
        .arg(&guest_mars_bin)
        .args(&rewritten);
    let code = run_child_preserving_drop(cmd)?;
    drop(stage_guard);
    Ok(Some(code))
}

#[cfg(target_os = "macos")]
static RECEIVED_SIGNAL: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);

#[cfg(target_os = "macos")]
extern "C" fn bridge_signal_handler(sig: libc::c_int) {
    RECEIVED_SIGNAL.store(sig, std::sync::atomic::Ordering::SeqCst);
}

#[cfg(target_os = "macos")]
struct BridgeSignalGuard {
    prev_int: libc::sigaction,
    prev_term: libc::sigaction,
}

#[cfg(target_os = "macos")]
impl BridgeSignalGuard {
    fn install() -> anyhow::Result<Self> {
        RECEIVED_SIGNAL.store(0, std::sync::atomic::Ordering::SeqCst);
        unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = bridge_signal_handler as *const () as usize;
            libc::sigemptyset(&mut action.sa_mask);
            action.sa_flags = 0;
            let mut prev_int: libc::sigaction = std::mem::zeroed();
            let mut prev_term: libc::sigaction = std::mem::zeroed();
            if libc::sigaction(libc::SIGINT, &action, &mut prev_int) != 0 {
                anyhow::bail!(
                    "failed to install SIGINT handler for VM lease cleanup: {}",
                    std::io::Error::last_os_error()
                );
            }
            if libc::sigaction(libc::SIGTERM, &action, &mut prev_term) != 0 {
                let err = std::io::Error::last_os_error();
                let _ = libc::sigaction(libc::SIGINT, &prev_int, std::ptr::null_mut());
                anyhow::bail!("failed to install SIGTERM handler for VM lease cleanup: {err}");
            }
            Ok(Self {
                prev_int,
                prev_term,
            })
        }
    }
}

#[cfg(target_os = "macos")]
impl Drop for BridgeSignalGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = libc::sigaction(libc::SIGINT, &self.prev_int, std::ptr::null_mut());
            let _ = libc::sigaction(libc::SIGTERM, &self.prev_term, std::ptr::null_mut());
        }
    }
}

/// Spawn the bridged `limactl shell` child while `BridgeSignalGuard` is active,
/// forwarding `SIGINT`/`SIGTERM` to the child and returning cleanly so outer
/// `StageGuard` and `VmLeaseGuard::drop` run and release the VM when idle.
#[cfg(target_os = "macos")]
fn run_child_preserving_drop(mut cmd: std::process::Command) -> anyhow::Result<i32> {
    let pre_sig = RECEIVED_SIGNAL.load(std::sync::atomic::Ordering::SeqCst);
    if pre_sig != 0 {
        return Ok(128 + pre_sig);
    }
    let mut child = cmd.spawn()?;
    let mut forwarded = false;
    let mut forwarded_at: Option<std::time::Instant> = None;
    loop {
        if let Some(status) = child.try_wait()? {
            let sig = RECEIVED_SIGNAL.load(std::sync::atomic::Ordering::SeqCst);
            if sig != 0 {
                return Ok(128 + sig);
            }
            return Ok(status.code().unwrap_or(1));
        }
        let sig = RECEIVED_SIGNAL.load(std::sync::atomic::Ordering::SeqCst);
        if sig != 0 && !forwarded {
            let pid = child.id() as libc::pid_t;
            if pid > 0 {
                unsafe {
                    let _ = libc::kill(pid, sig);
                }
            }
            forwarded = true;
            forwarded_at = Some(std::time::Instant::now());
        } else if forwarded
            && forwarded_at.is_some_and(|t| t.elapsed() >= std::time::Duration::from_secs(5))
        {
            let _ = child.kill();
            let _ = child.wait();
            return Ok(128 + sig);
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

#[cfg(target_os = "macos")]
struct LimaVmInfo {
    ssh_config: PathBuf,
    guest_home: Option<String>,
}

#[cfg(target_os = "macos")]
fn find_limactl() -> Option<PathBuf> {
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join("limactl");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    for fallback in ["/opt/homebrew/bin/limactl", "/usr/local/bin/limactl"] {
        let candidate = PathBuf::from(fallback);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn inspect_lima_vm(limactl: &Path, vm_name: &str) -> anyhow::Result<Option<LimaVmInfo>> {
    let output = std::process::Command::new(limactl)
        .args(["list", "--json"])
        .output()?;
    if !output.status.success() {
        return Ok(None);
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    for line in stdout.lines().filter(|line| !line.trim().is_empty()) {
        let Ok(value) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        if value.get("name").and_then(|v| v.as_str()) != Some(vm_name) {
            continue;
        }
        let ssh_config = value
            .get("sshConfigFile")
            .and_then(|v| v.as_str())
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                let home = std::env::var_os("HOME")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from("/tmp"));
                home.join(".lima").join(vm_name).join("ssh.config")
            });
        let guest_home = value
            .pointer("/config/user/home")
            .and_then(|v| v.as_str())
            .filter(|v| !v.trim().is_empty())
            .map(str::to_string);
        return Ok(Some(LimaVmInfo {
            ssh_config,
            guest_home,
        }));
    }
    Ok(None)
}

#[cfg(target_os = "macos")]
fn query_guest_home(limactl: &Path, vm_name: &str) -> Option<String> {
    let output = std::process::Command::new(limactl)
        .args([
            "shell",
            "--workdir",
            "/",
            vm_name,
            "--",
            "sh",
            "-c",
            "printf %s \"$HOME\"",
        ])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let home = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if home.starts_with('/') {
        Some(home)
    } else {
        None
    }
}

#[cfg(target_os = "macos")]
fn query_guest_boot_id(limactl: &Path, vm_name: &str) -> Option<String> {
    let output = std::process::Command::new(limactl)
        .args([
            "shell",
            "--workdir",
            "/",
            vm_name,
            "--",
            "cat",
            "/proc/sys/kernel/random/boot_id",
        ])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let id = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if !id.is_empty() && id.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
        Some(id)
    } else {
        None
    }
}

#[cfg(target_os = "macos")]
fn resolve_guest_mars_bin(limactl: &Path, vm_name: &str) -> anyhow::Result<String> {
    if let Ok(explicit) = std::env::var("MARS_LIMA_GUEST_BIN") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_string());
        }
    }
    let output = std::process::Command::new(limactl)
        .args([
            "shell",
            "--workdir",
            "/",
            vm_name,
            "--",
            "sh",
            "-c",
            "command -v mars || ([ -x /usr/local/bin/mars ] && printf /usr/local/bin/mars)",
        ])
        .output()?;
    if output.status.success() {
        let bin = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if !bin.is_empty() {
            return Ok(bin);
        }
    }
    anyhow::bail!(
        "could not locate `mars` executable inside Lima VM '{vm_name}' (set MARS_LIMA_GUEST_BIN or install mars in PATH)"
    )
}

/// Inherited Git environment variables that can silently redirect repository
/// selection or override configuration. Host-side Git invocations must never
/// inherit them: they would bind metadata lookups to whatever repository the
/// ambient environment happens to point at instead of the selected checkout.
#[cfg(target_os = "macos")]
const INHERITED_GIT_ENV_VARS: &[&str] = &[
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_COMMON_DIR",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_NAMESPACE",
    "GIT_SUPER_PREFIX",
    "GIT_CONFIG",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
];

/// Remove every inherited Git repository-selection and config-override environment
/// variable (including any `GIT_CONFIG_KEY_*` / `GIT_CONFIG_VALUE_*` pairs present
/// in the process environment) from `cmd`, so the child Git process only ever sees
/// the repository selected on the command line.
#[cfg(target_os = "macos")]
fn sanitize_git_env(cmd: &mut std::process::Command) {
    for var in INHERITED_GIT_ENV_VARS {
        cmd.env_remove(var);
    }
    for (key, _) in std::env::vars_os() {
        if let Some(name) = key.to_str() {
            if name.starts_with("GIT_CONFIG_KEY_") || name.starts_with("GIT_CONFIG_VALUE_") {
                cmd.env_remove(key);
            }
        }
    }
}

/// Build a host-side `git` command bound to `root` with all inherited Git
/// repository-selection and config-override environment variables removed. All
/// host Git invocations in this module go through this helper so Git metadata
/// always describes the selected checkout.
#[cfg(target_os = "macos")]
fn host_git_command(root: &Path) -> std::process::Command {
    let mut cmd = std::process::Command::new("git");
    cmd.arg("-C").arg(root);
    sanitize_git_env(&mut cmd);
    cmd
}

/// Resolve a `git rev-parse` path key (such as `--git-dir`) for `root` to a
/// canonical absolute filesystem path.
///
/// Runs a single `git rev-parse <key>` through the sanitized host Git command and
/// resolves the (possibly working-directory-relative) output against `root`.
/// Canonicalization must succeed: broken or malformed `.git` gitfiles, dangling
/// gitdir pointers, and unresolvable keys all fail closed instead of being
/// mirrored into the guest.
#[cfg(target_os = "macos")]
fn rev_parse_absolute_repo_path(root: &Path, key: &str) -> anyhow::Result<PathBuf> {
    let output = host_git_command(root).args(["rev-parse", key]).output()?;
    if !output.status.success() {
        anyhow::bail!(
            "git rev-parse {key} failed for host repository {}: {}",
            root.display(),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    let raw = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if raw.is_empty() {
        anyhow::bail!(
            "git rev-parse {key} returned an empty path for host repository {}",
            root.display()
        );
    }
    // `Path::join` yields `raw` unchanged when it is already absolute.
    let candidate = root.join(&raw);
    std::fs::canonicalize(&candidate).map_err(|err| {
        anyhow::anyhow!(
            "git rev-parse {key} resolved to {} for host repository {}, which cannot be canonicalized: {err}",
            candidate.display(),
            root.display()
        )
    })
}

/// Fail-closed verification that `root` is the top level of a real Git repository
/// whose Git metadata is bound to this exact checkout.
///
/// Accepts normal repositories (`.git` directory) as well as linked Git worktrees
/// and submodules (`.git` regular file containing a `gitdir:` pointer). Symlinks
/// and other non-regular `.git` entries are rejected outright via
/// `symlink_metadata`. For gitfiles, the referenced git dir must carry a
/// backpointer to this exact checkout — linked worktrees via the admin dir's
/// `gitdir` file, submodules via `core.worktree` in the git dir's own config — so
/// a forged `.git` file that borrows another checkout's metadata without a
/// matching backpointer fails closed instead of being mirrored into the guest.
#[cfg(target_os = "macos")]
fn verify_host_git_repo_root(root: &Path) -> anyhow::Result<()> {
    let dot_git = root.join(".git");
    let meta = std::fs::symlink_metadata(&dot_git).map_err(|err| {
        anyhow::anyhow!(
            "verified Git directory .git was not found under {}: {err}",
            root.display()
        )
    })?;
    let file_type = meta.file_type();
    if file_type.is_symlink() || (!file_type.is_dir() && !file_type.is_file()) {
        anyhow::bail!(
            "host repository {} has a .git entry that is neither a real directory nor a regular file; symlinks and special files are rejected fail-closed",
            root.display()
        );
    }
    let canonical_root = std::fs::canonicalize(root).map_err(|err| {
        anyhow::anyhow!(
            "failed to canonicalize host repository {}: {err}",
            root.display()
        )
    })?;
    let canonical_dot_git = std::fs::canonicalize(&dot_git)
        .map_err(|err| anyhow::anyhow!("failed to canonicalize {}: {err}", dot_git.display()))?;
    let git_dir = rev_parse_absolute_repo_path(root, "--git-dir")?;
    let common_dir = rev_parse_absolute_repo_path(root, "--git-common-dir")?;
    for (dir, label) in [(&git_dir, "git dir"), (&common_dir, "git common dir")] {
        if !dir.is_dir() {
            anyhow::bail!(
                "host repository {} resolved {label} to {} which is not an existing directory",
                root.display(),
                dir.display()
            );
        }
    }
    if file_type.is_dir() {
        // Normal repository: the resolved git dir must be exactly this
        // checkout's own .git directory.
        if git_dir != canonical_dot_git {
            anyhow::bail!(
                "host repository {} resolves its git dir to {} which does not match its own .git directory {}",
                root.display(),
                git_dir.display(),
                canonical_dot_git.display()
            );
        }
        return Ok(());
    }
    // `.git` is a regular file (gitfile): linked worktree or submodule. The git
    // dir must carry a backpointer to this exact checkout.
    let backpointer = git_dir.join("gitdir");
    if git_dir != common_dir && backpointer.is_file() {
        // Linked worktree: <common>/worktrees/<name>/gitdir must name this
        // checkout's .git gitfile.
        let raw = std::fs::read_to_string(&backpointer).map_err(|err| {
            anyhow::anyhow!(
                "failed to read worktree backpointer {}: {err}",
                backpointer.display()
            )
        })?;
        let raw = raw.trim();
        if raw.is_empty() {
            anyhow::bail!("worktree backpointer {} is empty", backpointer.display());
        }
        let path = Path::new(raw);
        let resolved = if path.is_absolute() {
            path.to_path_buf()
        } else {
            git_dir.join(path)
        };
        let canonical_back = std::fs::canonicalize(&resolved).map_err(|err| {
            anyhow::anyhow!(
                "worktree backpointer {} resolves to {} which cannot be canonicalized: {err}",
                backpointer.display(),
                resolved.display()
            )
        })?;
        if canonical_back != canonical_dot_git {
            anyhow::bail!(
                "host repository {} borrows git dir {} whose backpointer names {} instead of this checkout's {}",
                root.display(),
                git_dir.display(),
                canonical_back.display(),
                canonical_dot_git.display()
            );
        }
        return Ok(());
    }
    // Submodule-style gitfile: the git dir's own config must carry a
    // `core.worktree` backpointer to this exact checkout root. Any gitfile
    // without a matching backpointer (forged or dangling) fails closed here.
    let config_path = git_dir.join("config");
    let output = host_git_command(root)
        .arg("config")
        .arg("-f")
        .arg(&config_path)
        .args(["--no-includes", "--get", "core.worktree"])
        .output()?;
    if output.status.success() {
        let raw = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if !raw.is_empty() {
            let path = Path::new(&raw);
            let resolved = if path.is_absolute() {
                path.to_path_buf()
            } else {
                git_dir.join(path)
            };
            let canonical_worktree = std::fs::canonicalize(&resolved).map_err(|err| {
                anyhow::anyhow!(
                    "core.worktree {raw:?} in {} resolves to {} which cannot be canonicalized: {err}",
                    config_path.display(),
                    resolved.display()
                )
            })?;
            if canonical_worktree == canonical_root {
                return Ok(());
            }
            anyhow::bail!(
                "host repository {} borrows git dir {} whose core.worktree names {} instead of this checkout",
                root.display(),
                git_dir.display(),
                canonical_worktree.display()
            );
        }
    }
    anyhow::bail!(
        "host repository {} has a .git gitfile pointing at {} but that git dir carries no backpointer (gitdir file or core.worktree) to this checkout; refusing to mirror borrowed Git metadata",
        root.display(),
        git_dir.display()
    )
}

/// Resolve and verify a host Git repository root.
///
/// Never mirrors an arbitrary non-Git directory (such as `$HOME`). Accepts normal
/// repositories (`.git` directory) as well as verified linked Git worktrees and
/// submodules (`.git` regular file with a `gitdir:` pointer whose git dir carries
/// a matching backpointer to this checkout); malformed gitfiles, broken
/// gitdir/common-dir links, forged gitfiles borrowing another checkout's metadata,
/// symlinked `.git` entries, and non-Git directories are rejected fail-closed.
#[cfg(target_os = "macos")]
fn resolve_verified_host_git_repo(
    args: &[OsString],
    repo_optional: bool,
) -> anyhow::Result<Option<PathBuf>> {
    let explicit_repo = extract_repo_arg(args);
    let target = match explicit_repo.clone() {
        Some(path) => path,
        None => std::env::current_dir()?,
    };
    let canonical = std::fs::canonicalize(&target).unwrap_or(target);
    let output = host_git_command(&canonical)
        .args(["rev-parse", "--show-toplevel"])
        .output();
    match output {
        Ok(output) if output.status.success() => {
            let root = String::from_utf8_lossy(&output.stdout).trim().to_string();
            if root.is_empty() {
                if repo_optional && explicit_repo.is_none() {
                    return Ok(None);
                }
                anyhow::bail!(
                    "git rev-parse returned an empty repository root for {}",
                    canonical.display()
                );
            }
            let root_path = std::fs::canonicalize(&root).unwrap_or_else(|_| PathBuf::from(&root));
            verify_host_git_repo_root(&root_path)?;
            Ok(Some(root_path))
        }
        _ => {
            if repo_optional && explicit_repo.is_none() {
                Ok(None)
            } else {
                anyhow::bail!(
                    "target path {} is not inside a verified Git repository; refusing to mirror arbitrary host directories into Lima VM",
                    canonical.display()
                )
            }
        }
    }
}

/// Rev arguments for `git bundle create` that export every host ref plus the
/// checked-out `HEAD` commit.
///
/// `git rev-list --all` already lists `HEAD`, but passing it explicitly guarantees
/// the bundle carries a `HEAD` ref entry even when HEAD is detached at a commit
/// unreachable from any branch or tag, so the guest can always fetch the exact
/// commit it must check out. Verified clean for both attached and detached HEAD.
#[cfg(target_os = "macos")]
const HOST_BUNDLE_REV_ARGS: &[&str] = &["--all", "HEAD"];

/// Guest fetch refspecs mapping the bundle's branches into the additive
/// `refs/remotes/host-mirror/*` namespace and its `HEAD` entry into the disjoint
/// bridge-owned `refs/mars-host-mirror/HEAD` ref.
///
/// The explicit `HEAD` refspec matters when the host repository has no branches
/// at all (for example a detached HEAD with every branch deleted): without it no
/// refspec would match the bundle, the fetch would transfer no objects, and the
/// subsequent `checkout --detach <oid>` would fail. The synthetic HEAD ref must
/// NOT live under `refs/remotes/host-mirror/*`: a host branch named `HEAD/topic`
/// maps to `refs/remotes/host-mirror/HEAD/topic`, which would collide with a
/// `refs/remotes/host-mirror/HEAD` ref (Git cannot hold both a ref and a
/// directory of refs at the same path), so the bridge-owned namespace keeps the
/// two strictly disjoint.
#[cfg(target_os = "macos")]
const GUEST_FETCH_REFSPECS: &[&str] = &[
    "+refs/heads/*:refs/remotes/host-mirror/*",
    "+HEAD:refs/mars-host-mirror/HEAD",
];

/// Resolve the host repository's `HEAD` commit oid.
///
/// Returns `Ok(Some(oid))` when `HEAD` resolves to a commit and `Ok(None)` when
/// `HEAD` is a genuinely unborn branch (a symbolic ref whose target has no
/// commits yet, in which case no bundle is transferred). Any real Git failure —
/// corrupt `HEAD`, detached `HEAD` pointing at a missing object, not a
/// repository — returns `Err` so callers fail closed instead of silently
/// treating errors as an unborn branch.
#[cfg(target_os = "macos")]
fn resolve_host_head_oid(host_repo: &Path) -> anyhow::Result<Option<String>> {
    let output = host_git_command(host_repo)
        .args(["rev-parse", "--verify", "--quiet", "HEAD^{commit}"])
        .output()?;
    if output.status.success() {
        let oid = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if oid.is_empty() {
            anyhow::bail!(
                "git rev-parse HEAD^{{commit}} returned an empty oid for host repository {}",
                host_repo.display()
            );
        }
        return Ok(Some(oid));
    }
    if output.status.code() != Some(1) {
        // Anything other than the quiet "ref does not resolve" exit code is a
        // genuine Git error (corrupt HEAD, not a repository, ...): fail closed.
        anyhow::bail!(
            "failed to resolve HEAD commit for host repository {}: {}",
            host_repo.display(),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    // Exit 1 with --quiet: HEAD does not resolve to a commit. Distinguish a
    // genuinely unborn branch (HEAD is still a symbolic ref) from a broken
    // detached HEAD, which must fail closed.
    let symbolic = host_git_command(host_repo)
        .args(["symbolic-ref", "--quiet", "HEAD"])
        .output()?;
    if symbolic.status.success() {
        return Ok(None);
    }
    anyhow::bail!(
        "HEAD of host repository {} is detached but does not resolve to a commit; refusing to mirror a broken checkout",
        host_repo.display()
    )
}

/// Create an additive Git bundle (raw bytes) of all host refs plus `HEAD`.
#[cfg(target_os = "macos")]
fn create_host_bundle(host_repo: &Path) -> anyhow::Result<Vec<u8>> {
    let output = host_git_command(host_repo)
        .args(["bundle", "create", "-"])
        .args(HOST_BUNDLE_REV_ARGS)
        .output()?;
    if !output.status.success() {
        anyhow::bail!(
            "failed to create Git bundle for host repository {}",
            host_repo.display()
        );
    }
    Ok(output.stdout)
}

/// Read the effective repository-local value of a Git config key from the host
/// repository, strictly isolated from global, system, and included config.
///
/// When `extensions.worktreeConfig` is enabled in the repository-local config,
/// per-worktree values (`$GIT_DIR/config.worktree`) win; otherwise — or when the
/// key is absent from the worktree config — the shared repository-local config is
/// read. `GIT_CONFIG_GLOBAL=/dev/null` and `GIT_CONFIG_NOSYSTEM=1` guarantee that
/// only repository-local config is read, and `--no-includes` guarantees that
/// `[include]` / `[includeIf]` directives are never followed. Returns `Ok(None)`
/// when the key is absent or empty.
#[cfg(target_os = "macos")]
fn read_host_repo_config(host_repo: &Path, key: &str) -> anyhow::Result<Option<String>> {
    // Git only honors $GIT_DIR/config.worktree when extensions.worktreeConfig is
    // enabled in the repository-local config; probe it through the same isolated
    // local scope so the worktree lookup below mirrors Git's own decision.
    let worktree_config_enabled = matches!(
        read_host_repo_config_scope(host_repo, "--local", "extensions.worktreeConfig")?,
        Some(value)
            if value.eq_ignore_ascii_case("true")
                || value.eq_ignore_ascii_case("yes")
                || value.eq_ignore_ascii_case("on")
                || value == "1"
    );
    if worktree_config_enabled {
        // Per-worktree identity wins; fall back to the shared local config when
        // the key is absent from config.worktree.
        if let Some(value) = read_host_repo_config_scope(host_repo, "--worktree", key)? {
            return Ok(Some(value));
        }
    }
    read_host_repo_config_scope(host_repo, "--local", key)
}

/// Read one config key from a single repository-local scope (`--worktree` or
/// `--local`) with global/system config disabled and includes never followed.
/// Returns `Ok(None)` when the key is absent from that scope; any other Git
/// failure is an error so callers fail closed.
#[cfg(target_os = "macos")]
fn read_host_repo_config_scope(
    host_repo: &Path,
    scope: &str,
    key: &str,
) -> anyhow::Result<Option<String>> {
    let output = host_git_command(host_repo)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(["config", scope, "--no-includes", "--get", key])
        .output()?;
    if output.status.success() {
        let value = String::from_utf8_lossy(&output.stdout).trim().to_string();
        return Ok(if value.is_empty() { None } else { Some(value) });
    }
    if output.status.code() == Some(1) {
        // Exit code 1: key is not set in this repository-local scope.
        return Ok(None);
    }
    anyhow::bail!(
        "failed to read repository-local {key} (scope {scope}) from host repository {}: {}",
        host_repo.display(),
        String::from_utf8_lossy(&output.stderr).trim()
    )
}

/// Build the guest-side fetch + checkout script for one mirror sync.
///
/// The bundle bytes are streamed to the script's stdin. Fetching is strictly
/// additive into `refs/remotes/host-mirror/*` (branches) and
/// `refs/mars-host-mirror/HEAD` (the synthetic HEAD ref); the script refuses to
/// overwrite a guest-checked-out branch and only ever runs `checkout --detach`.
#[cfg(target_os = "macos")]
fn guest_fetch_script(guest_repo: &str, guest_bundle: &str, host_head_oid: &str) -> String {
    let refspecs = GUEST_FETCH_REFSPECS
        .iter()
        .map(|refspec| shell_quote(refspec))
        .collect::<Vec<_>>()
        .join(" ");
    format!(
        "set -eu; umask 0077; trap 'rm -f -- {bundle}' EXIT; cat > {bundle}; \
         git -C {dir} fetch -q --no-tags {bundle} {refspecs}; \
         cur=$(git -C {dir} rev-parse --verify -q HEAD || true); \
         if [ -n \"$cur\" ] && git -C {dir} symbolic-ref -q HEAD >/dev/null 2>&1; then \
           echo 'refusing to overwrite guest-checked-out branch in mirror' >&2; exit 1; \
         fi; \
         if [ \"$cur\" != {oid} ]; then \
           git -C {dir} checkout -q --detach {oid}; \
         fi",
        bundle = shell_quote(guest_bundle),
        dir = shell_quote(guest_repo),
        refspecs = refspecs,
        oid = shell_quote(host_head_oid),
    )
}

/// Guest-side guard script for mirror syncs where the host `HEAD` is unborn.
///
/// Runs before `rsync --delete` touches the working tree: when the guest mirror
/// already contains any commit (on a branch or detached), the sync is refused
/// fail-closed rather than overwriting a committed mirror with an unborn host
/// working tree. Only a guest mirror that is itself a valid, unborn repository
/// may be synced.
#[cfg(target_os = "macos")]
fn guest_unborn_guard_script(guest_repo: &str) -> String {
    format!(
        "set -eu; \
         if ! git -C {dir} rev-parse --git-dir >/dev/null 2>&1; then \
           echo 'guest mirror is not a valid git repository' >&2; exit 1; \
         fi; \
         if git -C {dir} rev-parse --verify -q 'HEAD^{{commit}}' >/dev/null 2>&1; then \
           echo 'refusing to overwrite a committed guest mirror with an unborn host repository' >&2; \
           exit 1; \
         fi",
        dir = shell_quote(guest_repo)
    )
}

/// Base rsync exclude patterns for working-tree syncs.
///
/// `.[gG][iI][tT]` matches `.git` case-insensitively so Git metadata is never
/// synced even on case-insensitive macOS volumes where a checkout may contain
/// `.GIT` & friends; the pattern carries no slash, so it applies at every depth.
#[cfg(target_os = "macos")]
const RSYNC_BASE_EXCLUDES: &[&str] = &[
    ".[gG][iI][tT]",
    ".mars",
    ".maco",
    ".worktrees",
    "target",
    "node_modules",
    ".venv",
    ".agents/temp",
    ".agents/storage",
    ".env",
    ".env.*",
];

/// Discover registered linked-worktree roots strictly inside `host_repo` and
/// return rsync exclude patterns for them, anchored at the transfer root.
///
/// A nested linked worktree is a separate checkout: its working tree must not be
/// mirrored as plain files of the outer repository. Paths are canonicalized so
/// symlinked host paths cannot smuggle a nested worktree past the containment
/// check; stale (prunable) registrations whose paths no longer exist are skipped,
/// while any other canonicalization failure aborts the sync fail-closed.
#[cfg(target_os = "macos")]
fn nested_worktree_rsync_excludes(host_repo: &Path) -> anyhow::Result<Vec<String>> {
    let canonical_host = std::fs::canonicalize(host_repo).map_err(|err| {
        anyhow::anyhow!(
            "failed to canonicalize host repository {}: {err}",
            host_repo.display()
        )
    })?;
    let output = host_git_command(host_repo)
        .args(["worktree", "list", "--porcelain"])
        .output()?;
    if !output.status.success() {
        anyhow::bail!(
            "git worktree list failed for host repository {}: {}",
            host_repo.display(),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut patterns: Vec<String> = Vec::new();
    for line in stdout.lines() {
        let Some(path_str) = line.strip_prefix("worktree ") else {
            continue;
        };
        let path = PathBuf::from(path_str);
        let canonical = match std::fs::canonicalize(&path) {
            Ok(canonical) => canonical,
            Err(err) => {
                if !path.exists() {
                    // Stale registration: nothing on disk left to exclude.
                    continue;
                }
                return Err(anyhow::anyhow!(
                    "failed to canonicalize registered worktree {}: {err}",
                    path.display()
                ));
            }
        };
        // Only roots strictly inside this checkout need excluding; the checkout
        // itself and worktrees outside it are left alone.
        if canonical == canonical_host || !canonical.starts_with(&canonical_host) {
            continue;
        }
        let Ok(relative) = canonical.strip_prefix(&canonical_host) else {
            continue;
        };
        let Some(relative_str) = relative.to_str() else {
            anyhow::bail!(
                "registered nested worktree {} has a non-UTF-8 path; refusing to sync without a safe exclude pattern",
                canonical.display()
            );
        };
        let pattern = format!("/{relative_str}");
        if !patterns.contains(&pattern) {
            patterns.push(pattern);
        }
    }
    patterns.sort();
    Ok(patterns)
}

/// Assemble the full rsync exclude argument list for one working-tree sync:
/// the base excludes (case-insensitive `.git` and friends) plus one anchored
/// exclude per registered nested worktree root.
#[cfg(target_os = "macos")]
fn rsync_exclude_args(host_repo: &Path) -> anyhow::Result<Vec<String>> {
    let mut args: Vec<String> = RSYNC_BASE_EXCLUDES
        .iter()
        .map(|pattern| format!("--exclude={pattern}"))
        .collect();
    for pattern in nested_worktree_rsync_excludes(host_repo)? {
        args.push(format!("--exclude={pattern}"));
    }
    Ok(args)
}

/// Synchronize a verified host Git repository into the guest-native `ext4` mirror
/// without ever overwriting guest-owned Git refs, objects, packed-refs, index, or worktrees.
///
/// 1. Transfers host Git history additively via `git bundle` (all refs plus `HEAD`,
///    so detached HEAD commits are included) + `git fetch` into
///    `refs/remotes/host-mirror/*` with the synthetic `HEAD` ref anchored at
///    `refs/mars-host-mirror/HEAD` (leaving all guest `refs/heads/*`, `refs/maco/*`,
///    `.git/worktrees`, and guest objects untouched).
/// 2. When the host `HEAD` is unborn, no bundle is transferred; instead a guest
///    guard refuses fail-closed to sync over a guest mirror that already contains
///    commits.
/// 3. Syncs the working tree via `rsync` with a case-insensitive `.git` exclude
///    (plus `.mars` & friends and one anchored exclude per registered nested
///    worktree root) so Git metadata and nested checkouts are never overwritten
///    or deleted by `rsync`.
#[cfg(target_os = "macos")]
fn sync_repo_to_guest(
    limactl: &Path,
    vm_name: &str,
    ssh_config: &Path,
    host_repo: &Path,
    guest_repo: &str,
) -> anyhow::Result<()> {
    let host_head = resolve_host_head_oid(host_repo)?;

    let init_script = format!(
        "set -eu; umask 0022; mkdir -p -- {dir}; if [ ! -d {dir}/.git ]; then git -C {dir} init -q; fi",
        dir = shell_quote(guest_repo)
    );
    let init_status = std::process::Command::new(limactl)
        .args(["shell", "--workdir", "/", vm_name, "--", "sh", "-c"])
        .arg(&init_script)
        .status()?;
    if !init_status.success() {
        anyhow::bail!("failed to initialize guest repository mirror directory {guest_repo}");
    }

    // Propagate repository-local `user.name` and `user.email` (strictly isolated from
    // global/system Git config) and unset stale guest keys when absent on the host.
    for key in ["user.name", "user.email"] {
        if let Some(value) = read_host_repo_config(host_repo, key)? {
            let set_status = std::process::Command::new(limactl)
                .args([
                    "shell",
                    "--workdir",
                    "/",
                    vm_name,
                    "--",
                    "env",
                    "GIT_CONFIG_GLOBAL=/dev/null",
                    "GIT_CONFIG_NOSYSTEM=1",
                    "git",
                    "-C",
                    guest_repo,
                    "config",
                    "--local",
                    key,
                    &value,
                ])
                .status()?;
            if !set_status.success() {
                anyhow::bail!("failed to set repository-local {key} in guest mirror {guest_repo}");
            }
            continue;
        }
        // Key is absent (or empty) in host repository-local config: clear any stale value in guest mirror.
        let unset_status = std::process::Command::new(limactl)
            .args([
                "shell",
                "--workdir",
                "/",
                vm_name,
                "--",
                "env",
                "GIT_CONFIG_GLOBAL=/dev/null",
                "GIT_CONFIG_NOSYSTEM=1",
                "git",
                "-C",
                guest_repo,
                "config",
                "--local",
                "--unset-all",
                key,
            ])
            .status()?;
        if !unset_status.success() && unset_status.code() != Some(5) {
            anyhow::bail!(
                "failed to clear stale repository-local {key} in guest mirror {guest_repo}"
            );
        }
    }

    match host_head.as_deref() {
        Some(head_oid) => {
            // Export host refs plus HEAD additively via git bundle and fetch in guest.
            let pid = std::process::id();
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let guest_bundle = format!("/tmp/mars-bundle-{pid}-{nanos}.bundle");
            let bundle_bytes = create_host_bundle(host_repo)?;
            // Stream bundle bytes to guest and fetch additively into the mirror
            // namespaces. Never use `checkout -f`: refuse to discard tracked guest
            // edits or clobber a guest branch.
            let fetch_script = guest_fetch_script(guest_repo, &guest_bundle, head_oid);
            let mut child = std::process::Command::new(limactl)
                .args(["shell", "--workdir", "/", vm_name, "--", "sh", "-c"])
                .arg(&fetch_script)
                .stdin(std::process::Stdio::piped())
                .spawn()?;
            if let Some(mut stdin) = child.stdin.take() {
                use std::io::Write;
                stdin.write_all(&bundle_bytes)?;
            }
            let fetch_status = child.wait()?;
            if !fetch_status.success() {
                anyhow::bail!("failed to fetch host Git bundle into guest mirror {guest_repo}");
            }
        }
        None => {
            // Host HEAD is unborn: no bundle is transferred. Before rsync
            // --delete touches the working tree, refuse fail-closed when the
            // guest mirror already contains commits (or is not a valid repo).
            let guard_script = guest_unborn_guard_script(guest_repo);
            let guard_status = std::process::Command::new(limactl)
                .args(["shell", "--workdir", "/", vm_name, "--", "sh", "-c"])
                .arg(&guard_script)
                .status()?;
            if !guard_status.success() {
                anyhow::bail!(
                    "host repository {} has an unborn HEAD but guest mirror {guest_repo} is already committed or invalid; refusing to overwrite it",
                    host_repo.display()
                );
            }
        }
    }

    // Sync only working tree files; Git metadata (case-insensitively), `.mars`
    // & friends, and registered nested worktree roots are completely excluded.
    let exclude_args = rsync_exclude_args(host_repo)?;
    let ssh_cmd = format!(
        "ssh -F {} -o BatchMode=yes",
        shell_quote(&ssh_config.to_string_lossy())
    );
    let src = format!("{}/", host_repo.to_string_lossy().trim_end_matches('/'));
    let dst = format!("lima-{vm_name}:{guest_repo}/");
    let rsync_status = std::process::Command::new("rsync")
        .args(["-a", "--delete", "--chmod=go-w"])
        .args(&exclude_args)
        .args(["-e", &ssh_cmd, "--", &src, &dst])
        .status()?;
    if !rsync_status.success() {
        anyhow::bail!("failed to sync host working tree to Lima guest mirror {guest_repo}");
    }
    Ok(())
}

#[cfg(target_os = "macos")]
struct GuestStagedFilesGuard {
    limactl: PathBuf,
    vm_name: String,
    guest_dir: String,
    pairs: Vec<(PathBuf, String)>,
}

#[cfg(target_os = "macos")]
impl Drop for GuestStagedFilesGuard {
    fn drop(&mut self) {
        let _ = std::process::Command::new(&self.limactl)
            .args([
                "shell",
                "--workdir",
                "/",
                &self.vm_name,
                "--",
                "rm",
                "-rf",
                "--",
                &self.guest_dir,
            ])
            .status();
    }
}

#[cfg(target_os = "macos")]
fn stage_files_to_guest(
    limactl: &Path,
    vm_name: &str,
    ssh_config: &Path,
    host_files: &[PathBuf],
    host_cwd: Option<&Path>,
) -> anyhow::Result<GuestStagedFilesGuard> {
    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let guest_dir = format!("/tmp/mars-bridge-{pid}-{nanos}");
    let status = std::process::Command::new(limactl)
        .args([
            "shell",
            "--workdir",
            "/",
            vm_name,
            "--",
            "sh",
            "-c",
            &format!("umask 0077 && mkdir -p -- {}", shell_quote(&guest_dir)),
        ])
        .status()?;
    if !status.success() {
        anyhow::bail!("failed to create guest staging directory {guest_dir}");
    }
    // Construct guard before copying so partial copy failures still remove the temp dir.
    let mut guard = GuestStagedFilesGuard {
        limactl: limactl.to_path_buf(),
        vm_name: vm_name.to_string(),
        guest_dir: guest_dir.clone(),
        pairs: Vec::with_capacity(host_files.len()),
    };
    let ssh_cmd = format!(
        "ssh -F {} -o BatchMode=yes",
        shell_quote(&ssh_config.to_string_lossy())
    );
    for (idx, host_path) in host_files.iter().enumerate() {
        let resolved = if host_path.is_relative() {
            match host_cwd {
                Some(cwd) => cwd.join(host_path),
                None => host_path.clone(),
            }
        } else {
            host_path.clone()
        };
        let canonical_src = std::fs::canonicalize(&resolved)?;
        let safe_name = safe_staged_guest_name(idx, host_path);
        let guest_path = format!("{guest_dir}/{safe_name}");
        let dst = format!("lima-{vm_name}:{guest_path}");
        let copy_status = std::process::Command::new("rsync")
            .args(["-a", "-e", &ssh_cmd, "--"])
            .arg(&canonical_src)
            .arg(&dst)
            .status()?;
        if !copy_status.success() {
            anyhow::bail!(
                "failed to stage host file {} into guest",
                host_path.display()
            );
        }
        guard.pairs.push((host_path.clone(), guest_path));
    }
    Ok(guard)
}

#[cfg(target_os = "macos")]
fn detect_guest_machine_global(
    limactl: &Path,
    vm_name: &str,
    guest_home: &str,
) -> Option<(String, String)> {
    let config_path = format!(
        "{}/.config/mars/machine-global.json",
        guest_home.trim_end_matches('/')
    );
    let output = std::process::Command::new(limactl)
        .args([
            "shell",
            "--workdir",
            "/",
            vm_name,
            "--",
            "cat",
            &config_path,
        ])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).ok()?;
    let root_id = value
        .get("roots")?
        .as_array()?
        .first()?
        .get("id")?
        .as_str()?
        .to_string();
    Some((config_path, root_id))
}

#[cfg(target_os = "macos")]
fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

#[cfg(target_os = "macos")]
fn query_lima_vm_status(limactl: &Path, vm_name: &str) -> Option<String> {
    let output = std::process::Command::new(limactl)
        .args(["list", "--json"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    for line in stdout.lines().filter(|line| !line.trim().is_empty()) {
        let Ok(value) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        if value.get("name").and_then(|v| v.as_str()) == Some(vm_name) {
            return value
                .get("status")
                .and_then(|v| v.as_str())
                .map(str::to_string);
        }
    }
    None
}

/// Refcounted on-demand Lima VM lifecycle guard.
///
/// Each active invocation holds an exclusive kernel `flock` on its own `.lease`
/// file so process death (`SIGKILL`) releases the lease automatically without
/// PID-reuse races. Ownership is bound to the guest kernel's `/proc/sys/kernel/random/boot_id`
/// in `owned.marker`, and shutdown happens ONLY if the guest emits an explicit
/// `MARS_GUEST_IDLE:<matching_boot_id>` token with exit code 0.
#[cfg(target_os = "macos")]
struct VmLeaseGuard {
    limactl: PathBuf,
    vm_name: String,
    lease_dir: PathBuf,
    lease_file: PathBuf,
    _lease_handle: Option<std::fs::File>,
}

#[cfg(target_os = "macos")]
impl VmLeaseGuard {
    fn acquire(limactl: &Path, vm_name: &str) -> anyhow::Result<Self> {
        let base = std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/tmp"));
        let lease_dir = base
            .join(".cache")
            .join("mars")
            .join("vm-leases")
            .join(vm_name);
        std::fs::create_dir_all(&lease_dir)?;
        let lock_file = lock_file_blocking(&lease_dir.join("lifecycle.lock"))?;

        let pid = std::process::id();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let lease_file = lease_dir.join(format!("{pid}-{nanos}.lease"));
        let lease_handle = lock_file_nonblocking(&lease_file)?
            .ok_or_else(|| anyhow::anyhow!("unexpectedly failed to lock new lease file"))?;

        let status = query_lima_vm_status(limactl, vm_name).unwrap_or_default();
        if status != "Running" {
            let start_status = std::process::Command::new(limactl)
                .args(["start", "--tty=false", vm_name])
                .status()?;
            if !start_status.success() {
                drop(lease_handle);
                let _ = std::fs::remove_file(&lease_file);
                drop(lock_file);
                anyhow::bail!("failed to start Lima VM '{vm_name}' on demand");
            }
            if let Some(boot_id) = query_guest_boot_id(limactl, vm_name) {
                let _ = std::fs::write(lease_dir.join("owned.marker"), format!("{boot_id}\n"));
            }
        }
        drop(lock_file);
        Ok(Self {
            limactl: limactl.to_path_buf(),
            vm_name: vm_name.to_string(),
            lease_dir,
            lease_file,
            _lease_handle: Some(lease_handle),
        })
    }
}

#[cfg(target_os = "macos")]
impl Drop for VmLeaseGuard {
    fn drop(&mut self) {
        let Ok(lock_file) = lock_file_blocking(&self.lease_dir.join("lifecycle.lock")) else {
            self._lease_handle.take();
            let _ = std::fs::remove_file(&self.lease_file);
            return;
        };
        // Release our own lease handle and unlink our lease file under the lifecycle lock.
        self._lease_handle.take();
        let _ = std::fs::remove_file(&self.lease_file);

        let keep_alive = matches!(
            std::env::var("MARS_LIMA_KEEP_ALIVE").as_deref(),
            Ok("1") | Ok("true") | Ok("yes")
        );
        let owned_marker = self.lease_dir.join("owned.marker");
        let expected_boot_id = std::fs::read_to_string(&owned_marker)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        if !keep_alive {
            if let Some(expected_boot_id) = expected_boot_id {
                // Fail closed: stop ONLY if we can prove zero other live leases AND
                // the guest explicitly prints `MARS_GUEST_IDLE:<expected_boot_id>` with exit 0.
                if matches!(count_live_leases_and_prune(&self.lease_dir), Ok(0)) {
                    let probe = std::process::Command::new(&self.limactl)
                        .args([
                            "shell",
                            "--workdir",
                            "/",
                            &self.vm_name,
                            "--",
                            "sh",
                            "-c",
                            "bid=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null) || exit 2; \
                             pgrep -x mars >/dev/null 2>&1; rc=$?; \
                             if [ \"$rc\" -eq 1 ]; then printf 'MARS_GUEST_IDLE:%s\\n' \"$bid\"; \
                             else printf 'MARS_GUEST_BUSY:%s:%s\\n' \"$rc\" \"$bid\"; fi",
                        ])
                        .output();
                    let expected_token = format!("MARS_GUEST_IDLE:{expected_boot_id}");
                    let confirmed_idle = matches!(
                        probe,
                        Ok(ref out) if out.status.success()
                            && String::from_utf8_lossy(&out.stdout).trim() == expected_token
                    );
                    if confirmed_idle {
                        let stop_ok = std::process::Command::new(&self.limactl)
                            .args(["stop", &self.vm_name])
                            .stdout(std::process::Stdio::null())
                            .stderr(std::process::Stdio::null())
                            .status()
                            .is_ok_and(|s| s.success());
                        if stop_ok {
                            let _ = std::fs::remove_file(&owned_marker);
                        }
                    }
                }
            }
        }
        drop(lock_file);
    }
}

#[cfg(target_os = "macos")]
fn lock_repo_mirror(lease_dir: &Path, repo_hash: &str) -> anyhow::Result<std::fs::File> {
    lock_file_blocking(&lease_dir.join(format!("repo-{repo_hash}.lock")))
}

#[cfg(target_os = "macos")]
fn lock_file_blocking(path: &Path) -> anyhow::Result<std::fs::File> {
    use std::os::unix::io::AsRawFd;
    let file = std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(path)?;
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(file)
}

#[cfg(target_os = "macos")]
fn lock_file_nonblocking(path: &Path) -> std::io::Result<Option<std::fs::File>> {
    use std::os::unix::io::AsRawFd;
    let file = std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(path)?;
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc == 0 {
        Ok(Some(file))
    } else {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EWOULDBLOCK) {
            Ok(None)
        } else {
            Err(err)
        }
    }
}

/// Count live `.lease` files using non-blocking `flock` probes, pruning dead ones.
/// Returns `Err` on any unexpected I/O error so callers fail closed.
#[cfg(target_os = "macos")]
fn count_live_leases_and_prune(lease_dir: &Path) -> std::io::Result<usize> {
    let mut live = 0usize;
    for entry_res in std::fs::read_dir(lease_dir)? {
        let entry = entry_res?;
        let path = entry.path();
        if path.extension().and_then(OsStr::to_str) != Some("lease") {
            continue;
        }
        match lock_file_nonblocking(&path)? {
            None => live += 1,
            Some(dead_handle) => {
                drop(dead_handle);
                let _ = std::fs::remove_file(&path);
            }
        }
    }
    Ok(live)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os_args(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    #[test]
    fn should_bridge_respects_literal_routing_global_flags_and_double_dash() {
        assert!(should_bridge_args(&route_literal_instruction_args(
            os_args(&["mars", "doctor"])
        )));
        assert!(should_bridge_args(&route_literal_instruction_args(
            os_args(&[
                "mars",
                "--state-dir",
                "/tmp/state",
                "run",
                "--from-goal",
                "goal.txt"
            ])
        )));
        // Bare literal instruction routes to `run` and bridges.
        assert!(should_bridge_args(&route_literal_instruction_args(
            os_args(&["mars", "fix", "the", "parser"])
        )));
        // `-- review the parser` routes to `run --literal-goal "review the parser"`.
        assert!(should_bridge_args(&route_literal_instruction_args(
            os_args(&["mars", "--", "review", "the", "parser"])
        )));
        // Help-like token inside literal goal does NOT suppress bridging.
        assert!(should_bridge_args(&route_literal_instruction_args(
            os_args(&["mars", "run", "--literal-goal", "--help"])
        )));
        // Real CLI help/version and local subcommands stay local.
        assert!(!should_bridge_args(&route_literal_instruction_args(
            os_args(&["mars", "--version"])
        )));
        assert!(!should_bridge_args(&route_literal_instruction_args(
            os_args(&["mars", "--help"])
        )));
        assert!(!should_bridge_args(&route_literal_instruction_args(
            os_args(&["mars", "doctor", "--help"])
        )));
        assert!(!should_bridge_args(&route_literal_instruction_args(
            os_args(&["mars", "init"])
        )));
        assert!(!should_bridge_args(&route_literal_instruction_args(
            os_args(&["mars", "optimizer"])
        )));
    }

    #[test]
    fn literal_instruction_values_never_trigger_file_staging_or_repo_extraction() {
        let temp = tempfile::tempdir().unwrap();
        let secret = temp.path().join("private.txt");
        std::fs::write(&secret, "secret\n").unwrap();

        let flag_like_goal = format!("--from-goal={}", secret.display());
        let normalized = route_literal_instruction_args(os_args(&["mars", "--", &flag_like_goal]));
        assert_eq!(extract_repo_arg(&normalized), None);
        assert!(collect_host_file_args(&normalized, None, None).is_empty());
        let rewritten = rewrite_bridge_args(&normalized, Some("/guest/repo"), &[], None);
        assert!(rewritten
            .iter()
            .any(|arg| arg == OsStr::new(&flag_like_goal)));

        let repo_like_goal = format!("--repo={}", temp.path().display());
        let normalized_repo =
            route_literal_instruction_args(os_args(&["mars", "--", &repo_like_goal]));
        assert_eq!(extract_repo_arg(&normalized_repo), None);
        let rewritten_repo = rewrite_bridge_args(&normalized_repo, Some("/guest/repo"), &[], None);
        assert!(rewritten_repo
            .iter()
            .any(|arg| arg == OsStr::new(&repo_like_goal)));
    }

    #[test]
    fn guest_mirror_dir_and_subdir_workdir_preserve_relative_paths() {
        let dir = guest_mirror_dir("/home/dev.guest", Path::new("/Users/dev/my repo/app.v1"));
        assert!(dir.starts_with("/home/dev.guest/mars-host-repos/app-v1-"));
        assert_eq!(
            dir,
            guest_mirror_dir("/home/dev.guest/", Path::new("/Users/dev/my repo/app.v1"))
        );

        let repo = tempfile::tempdir().unwrap();
        let docs = repo.path().join("docs");
        std::fs::create_dir_all(&docs).unwrap();
        let goal_in_docs = docs.join("goal.md");
        std::fs::write(&goal_in_docs, "goal\n").unwrap();

        let args = os_args(&["mars", "run", "--from-goal", "goal.md"]);
        // Relative file inside repo/docs is NOT staged when host_cwd is inside repo/docs.
        assert!(collect_host_file_args(&args, Some(repo.path()), Some(&docs)).is_empty());
        assert_eq!(
            guest_workdir_for_host_cwd(
                "/home/dev.guest/mars-host-repos/r-123",
                repo.path(),
                Some(&docs)
            ),
            "/home/dev.guest/mars-host-repos/r-123/docs"
        );

        // When invoked from outside the repo (e.g. parent dir with `--repo repo --from-goal repo/docs/goal.md`),
        // guest runs at mirror root, so the relative path MUST be staged instead of preserved as-is.
        let parent = repo.path().parent().unwrap();
        let repo_name = repo.path().file_name().unwrap().to_str().unwrap();
        let rel_from_outside = format!("{repo_name}/docs/goal.md");
        let outside_args = os_args(&[
            "mars",
            "run",
            "--repo",
            repo_name,
            "--from-goal",
            &rel_from_outside,
        ]);
        assert_eq!(
            collect_host_file_args(&outside_args, Some(repo.path()), Some(parent)),
            vec![PathBuf::from(&rel_from_outside)]
        );
    }

    #[test]
    fn collect_host_file_args_only_stages_explicit_flags_and_sanitizes_guest_names() {
        let temp = tempfile::tempdir().unwrap();
        let outside = temp.path().join("goal.txt");
        std::fs::write(&outside, "goal\n").unwrap();
        let positional = temp.path().join("plan.json");
        std::fs::write(&positional, "{}\n").unwrap();
        let prior = temp.path().join("prior.json");
        std::fs::write(&prior, "{}\n").unwrap();

        let args = vec![
            OsString::from("mars"),
            OsString::from("run"),
            positional.as_os_str().to_os_string(),
            OsString::from("--prior-data"),
            prior.as_os_str().to_os_string(),
            OsString::from("--from-goal"),
            outside.as_os_str().to_os_string(),
        ];
        // Only `--from-goal` is staged; positional `plan.json` and `--prior-data` are NOT touched.
        let collected = collect_host_file_args(&args, None, None);
        assert_eq!(collected, vec![outside.clone()]);

        // Safe staged name strips directory and metacharacters.
        assert_eq!(
            safe_staged_guest_name(0, Path::new("/tmp/weird;name$(id).md")),
            "input-0.md"
        );
        assert_eq!(
            safe_staged_guest_name(1, Path::new("/tmp/noext")),
            "input-1"
        );
    }

    #[test]
    fn rewrite_bridge_args_rewrites_repo_staged_files_and_defaults_machine_global() {
        let temp = tempfile::tempdir().unwrap();
        let goal = temp.path().join("goal.txt");
        std::fs::write(&goal, "test goal\n").unwrap();
        let args = vec![
            OsString::from("mars"),
            OsString::from("run"),
            OsString::from("--repo"),
            OsString::from("/Users/dev/project"),
            OsString::from("--from-goal"),
            goal.as_os_str().to_os_string(),
        ];
        assert_eq!(
            extract_repo_arg(&args),
            Some(PathBuf::from("/Users/dev/project"))
        );
        let collected = collect_host_file_args(&args, None, None);
        assert_eq!(collected, vec![goal.clone()]);

        let rewritten = rewrite_bridge_args(
            &args,
            Some("/home/dev.guest/mars-host-repos/project-1234567890ab"),
            &[(goal, "/tmp/mars-bridge-1/input-0.txt".to_string())],
            Some((
                "/home/dev.guest/.config/mars/machine-global.json",
                "mars-runtime",
            )),
        );
        assert_eq!(
            rewritten,
            os_args(&[
                "run",
                "--repo",
                "/home/dev.guest/mars-host-repos/project-1234567890ab",
                "--from-goal",
                "/tmp/mars-bridge-1/input-0.txt",
                "--machine-global-config",
                "/home/dev.guest/.config/mars/machine-global.json",
                "--machine-global-runtime-root-id",
                "mars-runtime",
            ])
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn lease_counting_prunes_unlocked_files_and_counts_active_flocks() {
        let dir = tempfile::tempdir().expect("tempdir");
        let stale = dir.path().join("99999-1.lease");
        std::fs::write(&stale, "").expect("write stale lease");
        assert_eq!(count_live_leases_and_prune(dir.path()).unwrap(), 0);
        assert!(!stale.exists(), "stale unlocked lease must be pruned");

        let active_path = dir.path().join("12345-2.lease");
        let active_handle = lock_file_nonblocking(&active_path)
            .unwrap()
            .expect("acquire exclusive flock");
        assert_eq!(count_live_leases_and_prune(dir.path()).unwrap(), 1);
        assert!(active_path.exists());

        drop(active_handle);
        assert_eq!(count_live_leases_and_prune(dir.path()).unwrap(), 0);
        assert!(!active_path.exists());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn run_child_preserving_drop_returns_child_exit_code_and_forwards_signals() {
        let _guard = BridgeSignalGuard::install().expect("install signal guard");
        let mut cmd = std::process::Command::new("/usr/bin/true");
        assert_eq!(run_child_preserving_drop(cmd).unwrap(), 0);
        cmd = std::process::Command::new("/usr/bin/false");
        assert_eq!(run_child_preserving_drop(cmd).unwrap(), 1);

        // Verify SIGTERM delivery forwards SIGTERM to a long-running child (recorded by the
        // child's trap), returns 128 + SIGTERM (143), and allows outer Drop guards to execute.
        let dir = tempfile::tempdir().expect("tempdir");
        let ready = dir.path().join("child-ready.marker");
        let marker = dir.path().join("child-sigterm.marker");
        let mut dropped = false;
        {
            struct DropFlag<'a>(&'a mut bool);
            impl Drop for DropFlag<'_> {
                fn drop(&mut self) {
                    *self.0 = true;
                }
            }
            let _flag = DropFlag(&mut dropped);
            let ready_for_thread = ready.clone();
            let sleeper = std::thread::spawn(move || {
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
                while !ready_for_thread.exists() && std::time::Instant::now() < deadline {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                unsafe {
                    libc::raise(libc::SIGTERM);
                }
            });
            let mut long_cmd = std::process::Command::new("/bin/sh");
            long_cmd
                .arg("-c")
                .arg("p=; trap 'test -n \"$p\" && kill $p 2>/dev/null; printf SIGTERM > \"$1\"; exit 0' TERM; sleep 30 & p=$!; printf READY > \"$2\"; wait $p")
                .arg("_")
                .arg(&marker)
                .arg(&ready);
            let started = std::time::Instant::now();
            let code = run_child_preserving_drop(long_cmd).unwrap();
            sleeper.join().unwrap();
            assert_eq!(code, 128 + libc::SIGTERM);
            assert!(
                started.elapsed() < std::time::Duration::from_secs(5),
                "child must terminate promptly on forwarded SIGTERM"
            );
        }
        assert!(dropped, "outer drop guard must execute after signal return");
        assert_eq!(
            std::fs::read_to_string(&marker).unwrap_or_default(),
            "SIGTERM",
            "child must prove it actually received forwarded SIGTERM rather than SIGKILL"
        );
        RECEIVED_SIGNAL.store(0, std::sync::atomic::Ordering::SeqCst);
    }

    #[test]
    fn guest_mirror_dir_distinguishes_main_checkout_from_linked_worktree() {
        // Same directory name under different parents (main checkout vs linked
        // worktree) must never collide on the guest mirror directory or on the
        // per-repo flock key derived from the host path hash.
        let main = Path::new("/Users/dev/a/project");
        let linked = Path::new("/Users/dev/b/project");
        let main_dir = guest_mirror_dir("/home/guest", main);
        let linked_dir = guest_mirror_dir("/home/guest", linked);
        assert_ne!(main_dir, linked_dir);
        assert!(main_dir.starts_with("/home/guest/mars-host-repos/project-"));
        assert!(linked_dir.starts_with("/home/guest/mars-host-repos/project-"));
        // Derivation is stable for the same host path, so the per-repo flock and
        // the mirror directory always agree.
        assert_eq!(main_dir, guest_mirror_dir("/home/guest", main));
        let main_hash = sha256_hex(main.to_string_lossy().as_bytes());
        let linked_hash = sha256_hex(linked.to_string_lossy().as_bytes());
        assert_ne!(&main_hash[..12], &linked_hash[..12]);
    }

    #[cfg(target_os = "macos")]
    fn run_git(dir: &Path, args: &[&str]) -> std::process::Output {
        let mut cmd = std::process::Command::new("git");
        cmd.arg("-C").arg(dir).args(args);
        // Test fixtures must not inherit ambient Git repository-selection or
        // config-override env vars, so results never depend on the environment
        // the test runner happens to be invoked from.
        sanitize_git_env(&mut cmd);
        cmd.env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "Mars Bridge Test")
            .env("GIT_AUTHOR_EMAIL", "mars-bridge@example.com")
            .env("GIT_COMMITTER_NAME", "Mars Bridge Test")
            .env("GIT_COMMITTER_EMAIL", "mars-bridge@example.com");
        let output = cmd.output().expect("spawn git");
        assert!(
            output.status.success(),
            "git {args:?} failed in {}: {}",
            dir.display(),
            String::from_utf8_lossy(&output.stderr)
        );
        output
    }

    /// Build a sanitized `/bin/sh -c` command for running generated guest scripts
    /// locally in tests: no inherited Git env vars, global/system config disabled.
    #[cfg(target_os = "macos")]
    fn guest_script_command(script: &str) -> std::process::Command {
        let mut cmd = std::process::Command::new("/bin/sh");
        cmd.arg("-c").arg(script);
        sanitize_git_env(&mut cmd);
        cmd.env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1");
        cmd
    }

    #[cfg(target_os = "macos")]
    fn run_guest_fetch_script(script: &str, bundle: &[u8]) {
        let mut child = guest_script_command(script)
            .stdin(std::process::Stdio::piped())
            .spawn()
            .expect("spawn sh");
        {
            use std::io::Write;
            child
                .stdin
                .take()
                .expect("piped stdin")
                .write_all(bundle)
                .expect("stream bundle");
        }
        let status = child.wait().expect("wait for sh");
        assert!(status.success(), "guest fetch script failed: {script}");
    }

    /// Serializes tests that mutate the process environment (env mutation is
    /// process-global while tests run on multiple threads).
    #[cfg(target_os = "macos")]
    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Restore process environment variables mutated by a test, even on panic.
    #[cfg(target_os = "macos")]
    struct EnvRestoreGuard(Vec<(OsString, Option<OsString>)>);

    #[cfg(target_os = "macos")]
    impl EnvRestoreGuard {
        fn set(vars: &[(&str, &str)]) -> Self {
            let saved = vars
                .iter()
                .map(|(key, _)| (OsString::from(key), std::env::var_os(key)))
                .collect();
            for (key, value) in vars {
                std::env::set_var(key, value);
            }
            Self(saved)
        }
    }

    #[cfg(target_os = "macos")]
    impl Drop for EnvRestoreGuard {
        fn drop(&mut self) {
            for (key, value) in &self.0 {
                match value {
                    Some(value) => std::env::set_var(key, value),
                    None => std::env::remove_var(key),
                }
            }
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn resolve_verified_host_git_repo_accepts_normal_repo_and_linked_worktree() {
        let temp = tempfile::tempdir().expect("tempdir");
        let repo = temp.path().join("repo");
        std::fs::create_dir_all(&repo).expect("create repo dir");
        run_git(&repo, &["init", "-q", "-b", "main"]);
        run_git(&repo, &["commit", "-q", "--allow-empty", "-m", "init"]);

        // Normal repository (.git directory) is accepted.
        let args = os_args(&["mars", "run", "--repo", repo.to_str().expect("utf8 path")]);
        let resolved = resolve_verified_host_git_repo(&args, false)
            .expect("normal repo resolves")
            .expect("repo present");
        assert_eq!(
            resolved,
            std::fs::canonicalize(&repo).expect("canonicalize")
        );

        // Linked worktree (.git regular file) is accepted.
        let worktree = temp.path().join("wt");
        run_git(
            &repo,
            &[
                "worktree",
                "add",
                "-q",
                "-b",
                "wt-branch",
                worktree.to_str().expect("utf8 path"),
            ],
        );
        assert!(
            worktree.join(".git").is_file(),
            "linked worktree .git must be a regular file"
        );
        let args = os_args(&[
            "mars",
            "run",
            "--repo",
            worktree.to_str().expect("utf8 path"),
        ]);
        let resolved = resolve_verified_host_git_repo(&args, false)
            .expect("linked worktree resolves")
            .expect("repo present");
        assert_eq!(
            resolved,
            std::fs::canonicalize(&worktree).expect("canonicalize")
        );

        // A subdirectory inside the linked worktree resolves to the worktree root.
        let subdir = worktree.join("sub").join("dir");
        std::fs::create_dir_all(&subdir).expect("create subdir");
        let args = os_args(&["mars", "run", "--repo", subdir.to_str().expect("utf8 path")]);
        let resolved = resolve_verified_host_git_repo(&args, false)
            .expect("worktree subdir resolves")
            .expect("repo present");
        assert_eq!(
            resolved,
            std::fs::canonicalize(&worktree).expect("canonicalize")
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn resolve_verified_host_git_repo_rejects_broken_gitfiles_fail_closed() {
        let temp = tempfile::tempdir().expect("tempdir");

        let garbage = temp.path().join("garbage");
        std::fs::create_dir_all(&garbage).expect("create dir");
        std::fs::write(garbage.join(".git"), "garbage content\n").expect("write gitfile");

        let dangling = temp.path().join("dangling");
        std::fs::create_dir_all(&dangling).expect("create dir");
        std::fs::write(
            dangling.join(".git"),
            "gitdir: /nonexistent/mars-bridge-test\n",
        )
        .expect("write gitfile");

        let empty_gitdir = temp.path().join("empty-gitdir");
        std::fs::create_dir_all(&empty_gitdir).expect("create dir");
        std::fs::write(empty_gitdir.join(".git"), "gitdir: \n").expect("write gitfile");

        let plain = temp.path().join("plain");
        std::fs::create_dir_all(&plain).expect("create dir");

        for dir in [&garbage, &dangling, &empty_gitdir, &plain] {
            let args = os_args(&["mars", "run", "--repo", dir.to_str().expect("utf8 path")]);
            assert!(
                resolve_verified_host_git_repo(&args, false).is_err(),
                "expected fail-closed rejection for {}",
                dir.display()
            );
            // repo_optional must not rescue an explicit --repo target.
            assert!(
                resolve_verified_host_git_repo(&args, true).is_err(),
                "expected fail-closed rejection (repo_optional) for {}",
                dir.display()
            );
        }

        // The verifier itself fails closed on a .git directory that is not a
        // valid repository.
        let empty_dot_git = temp.path().join("empty-dot-git");
        std::fs::create_dir_all(empty_dot_git.join(".git")).expect("create .git dir");
        assert!(verify_host_git_repo_root(&empty_dot_git).is_err());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn verify_host_git_repo_root_rejects_forged_gitfiles_and_symlinks_fail_closed() {
        let temp = tempfile::tempdir().expect("tempdir");
        let victim = temp.path().join("victim");
        std::fs::create_dir_all(&victim).expect("create victim dir");
        run_git(&victim, &["init", "-q", "-b", "main"]);
        run_git(&victim, &["commit", "-q", "--allow-empty", "-m", "A"]);

        // Positive control: the victim itself verifies.
        verify_host_git_repo_root(&victim).expect("victim repo verifies");

        // Forged checkout: a .git gitfile pointing at the victim's .git directory
        // with no matching backpointer must be rejected even though Git itself
        // happily resolves it.
        let forged = temp.path().join("forged");
        std::fs::create_dir_all(&forged).expect("create forged dir");
        std::fs::write(
            forged.join(".git"),
            format!("gitdir: {}\n", victim.join(".git").display()),
        )
        .expect("write forged gitfile");
        assert!(
            verify_host_git_repo_root(&forged).is_err(),
            "forged gitfile borrowing another repo's .git dir must be rejected"
        );
        let args = os_args(&["mars", "run", "--repo", forged.to_str().expect("utf8 path")]);
        assert!(
            resolve_verified_host_git_repo(&args, false).is_err(),
            "forged gitfile must be rejected through the full resolver"
        );

        // Forged checkout borrowing a real linked worktree's admin dir: the
        // admin dir's backpointer names the original worktree, not this one.
        let victim_wt = temp.path().join("victim-wt");
        run_git(
            &victim,
            &[
                "worktree",
                "add",
                "-q",
                "-b",
                "vwt",
                victim_wt.to_str().expect("utf8 path"),
            ],
        );
        let gitfile = std::fs::read_to_string(victim_wt.join(".git")).expect("read gitfile");
        let admin_dir = gitfile
            .trim()
            .strip_prefix("gitdir: ")
            .expect("gitdir prefix");
        let forged_wt = temp.path().join("forged-wt");
        std::fs::create_dir_all(&forged_wt).expect("create forged-wt dir");
        std::fs::write(forged_wt.join(".git"), format!("gitdir: {admin_dir}\n"))
            .expect("write forged worktree gitfile");
        assert!(
            verify_host_git_repo_root(&forged_wt).is_err(),
            "gitfile borrowing another checkout's worktree admin dir must be rejected"
        );

        // A symlinked .git must be rejected even though Git itself follows it.
        let symlinked = temp.path().join("symlinked");
        std::fs::create_dir_all(&symlinked).expect("create symlinked dir");
        std::os::unix::fs::symlink(victim.join(".git"), symlinked.join(".git"))
            .expect("symlink .git");
        assert!(
            verify_host_git_repo_root(&symlinked).is_err(),
            "symlinked .git must be rejected fail-closed"
        );
        let args = os_args(&[
            "mars",
            "run",
            "--repo",
            symlinked.to_str().expect("utf8 path"),
        ]);
        assert!(
            resolve_verified_host_git_repo(&args, false).is_err(),
            "symlinked .git must be rejected through the full resolver"
        );

        // Positive control: a genuine linked worktree of the victim still verifies.
        verify_host_git_repo_root(&victim_wt).expect("genuine linked worktree verifies");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn resolve_verified_host_git_repo_accepts_submodule_gitfiles() {
        let temp = tempfile::tempdir().expect("tempdir");
        let sub_src = temp.path().join("sub-src");
        std::fs::create_dir_all(&sub_src).expect("create sub src");
        run_git(&sub_src, &["init", "-q", "-b", "main"]);
        run_git(&sub_src, &["commit", "-q", "--allow-empty", "-m", "sub"]);
        let super_repo = temp.path().join("super");
        std::fs::create_dir_all(&super_repo).expect("create super repo");
        run_git(&super_repo, &["init", "-q", "-b", "main"]);
        run_git(&super_repo, &["commit", "-q", "--allow-empty", "-m", "A"]);
        run_git(
            &super_repo,
            &[
                "-c",
                "protocol.file.allow=always",
                "submodule",
                "add",
                "-q",
                sub_src.to_str().expect("utf8 path"),
                "sub",
            ],
        );

        // A submodule checkout (.git gitfile whose git dir carries a core.worktree
        // backpointer) must be accepted.
        let submodule = super_repo.join("sub");
        assert!(
            submodule.join(".git").is_file(),
            "submodule .git must be a gitfile"
        );
        let args = os_args(&[
            "mars",
            "run",
            "--repo",
            submodule.to_str().expect("utf8 path"),
        ]);
        let resolved = resolve_verified_host_git_repo(&args, false)
            .expect("submodule resolves")
            .expect("repo present");
        assert_eq!(
            resolved,
            std::fs::canonicalize(&submodule).expect("canonicalize")
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn read_host_repo_config_honors_worktree_config_without_leaking_global() {
        let temp = tempfile::tempdir().expect("tempdir");
        let repo = temp.path().join("repo");
        std::fs::create_dir_all(&repo).expect("create repo dir");
        run_git(&repo, &["init", "-q", "-b", "main"]);
        run_git(&repo, &["commit", "-q", "--allow-empty", "-m", "init"]);
        run_git(&repo, &["config", "user.name", "Shared Name"]);
        run_git(&repo, &["config", "user.email", "shared@example.com"]);

        // A linked worktree sees the shared repository-local config.
        let worktree = temp.path().join("wt");
        run_git(
            &repo,
            &[
                "worktree",
                "add",
                "-q",
                "-b",
                "wt-branch",
                worktree.to_str().expect("utf8 path"),
            ],
        );
        assert_eq!(
            read_host_repo_config(&worktree, "user.name").expect("read config"),
            Some("Shared Name".to_string())
        );

        // With extensions.worktreeConfig, worktree-specific values win over the
        // shared config, and shared values still apply when the worktree config
        // does not override them.
        run_git(&repo, &["config", "extensions.worktreeConfig", "true"]);
        run_git(
            &worktree,
            &["config", "--worktree", "user.email", "wt@example.com"],
        );
        assert_eq!(
            read_host_repo_config(&worktree, "user.email").expect("read config"),
            Some("wt@example.com".to_string())
        );
        assert_eq!(
            read_host_repo_config(&worktree, "user.name").expect("read config"),
            Some("Shared Name".to_string())
        );

        // Absent keys are Ok(None), not an error.
        assert_eq!(
            read_host_repo_config(&worktree, "user.signingkey").expect("read config"),
            None
        );

        // Global-config isolation: expose a planted global config through the
        // process environment (GIT_CONFIG_GLOBAL and HOME) so the code under test
        // provably runs with the planted config visible, then prove the helper
        // still reads only repository-local config.
        let _env_lock = ENV_LOCK.lock().expect("env lock");
        let isolated = temp.path().join("isolated");
        std::fs::create_dir_all(&isolated).expect("create dir");
        run_git(&isolated, &["init", "-q", "-b", "main"]);
        let global_config = temp.path().join("global.gitconfig");
        std::fs::write(
            &global_config,
            "[user]\n\tname = Global Name\n\temail = global@example.com\n",
        )
        .expect("write global config");
        let fake_home = temp.path().join("fake-home");
        std::fs::create_dir_all(&fake_home).expect("create fake home");
        std::fs::write(fake_home.join(".gitconfig"), "[user]\n\tname = Home Name\n")
            .expect("write home config");
        let _restore = EnvRestoreGuard::set(&[
            (
                "GIT_CONFIG_GLOBAL",
                global_config.to_str().expect("utf8 path"),
            ),
            ("HOME", fake_home.to_str().expect("utf8 path")),
        ]);

        // Sanity: a normally configured Git in this exact environment DOES see
        // the planted global config (repo-selection env sanitized, config env
        // inherited), so the isolation below is genuinely exercised.
        let mut visible_cmd = std::process::Command::new("git");
        visible_cmd
            .arg("-C")
            .arg(&isolated)
            .args(["config", "--get", "user.name"]);
        sanitize_git_env(&mut visible_cmd);
        let visible = visible_cmd.output().expect("spawn git");
        assert!(
            visible.status.success(),
            "planted global config must be visible to a normally configured git: {}",
            String::from_utf8_lossy(&visible.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&visible.stdout).trim(),
            "Global Name",
            "GIT_CONFIG_GLOBAL must take precedence over the planted HOME config"
        );

        // The helper must not leak it: GIT_CONFIG_GLOBAL=/dev/null plus
        // GIT_CONFIG_NOSYSTEM=1 isolate the read to repository-local config.
        assert_eq!(
            read_host_repo_config(&isolated, "user.name").expect("read config"),
            None,
            "global-only user.name must not leak through repository-local isolation"
        );
        assert_eq!(
            read_host_repo_config(&isolated, "user.email").expect("read config"),
            None,
            "global-only user.email must not leak through repository-local isolation"
        );

        // Repository-local values still read correctly while the planted global
        // config is exposed in the environment.
        run_git(&isolated, &["config", "user.name", "Local Name"]);
        assert_eq!(
            read_host_repo_config(&isolated, "user.name").expect("read config"),
            Some("Local Name".to_string())
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn read_host_repo_config_never_follows_include_directives() {
        let temp = tempfile::tempdir().expect("tempdir");
        let repo = temp.path().join("repo");
        std::fs::create_dir_all(&repo).expect("create repo dir");
        run_git(&repo, &["init", "-q", "-b", "main"]);
        run_git(&repo, &["commit", "-q", "--allow-empty", "-m", "init"]);

        // Plant [include] and [includeIf] directives pointing at an external file.
        let included = temp.path().join("included.gitconfig");
        std::fs::write(&included, "[user]\n\tname = Included Name\n")
            .expect("write included config");
        let config_path = repo.join(".git").join("config");
        let mut config = std::fs::read_to_string(&config_path).expect("read config");
        config.push_str(&format!(
            "[include]\n\tpath = {}\n[includeIf \"gitdir:{}\"]\n\tpath = {}\n",
            included.display(),
            repo.display(),
            included.display()
        ));
        std::fs::write(&config_path, config).expect("write config with includes");

        // Sanity: plain `git config --get` (which follows includes by default)
        // sees the included value, so the isolation below is genuinely exercised.
        let mut visible_cmd = std::process::Command::new("git");
        visible_cmd
            .arg("-C")
            .arg(&repo)
            .args(["config", "--get", "user.name"]);
        sanitize_git_env(&mut visible_cmd);
        visible_cmd
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1");
        let visible = visible_cmd.output().expect("spawn git");
        assert!(
            visible.status.success(),
            "included config must be visible to a normally configured git: {}",
            String::from_utf8_lossy(&visible.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&visible.stdout).trim(),
            "Included Name"
        );

        // The helper must never follow include directives.
        assert_eq!(
            read_host_repo_config(&repo, "user.name").expect("read config"),
            None,
            "included user.name must not leak through --no-includes isolation"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn bundle_rev_args_and_fetch_refspecs_cover_head() {
        assert!(HOST_BUNDLE_REV_ARGS.contains(&"--all"));
        assert!(HOST_BUNDLE_REV_ARGS.contains(&"HEAD"));
        assert!(GUEST_FETCH_REFSPECS.contains(&"+refs/heads/*:refs/remotes/host-mirror/*"));
        // The synthetic HEAD ref must live in a bridge-owned namespace disjoint
        // from refs/remotes/host-mirror/* so host branches like HEAD/topic cannot
        // collide with it.
        assert!(GUEST_FETCH_REFSPECS.contains(&"+HEAD:refs/mars-host-mirror/HEAD"));
        for refspec in GUEST_FETCH_REFSPECS {
            if refspec.contains("refs/remotes/host-mirror/") {
                assert!(
                    !refspec.contains("refs/mars-host-mirror/"),
                    "namespaces must stay disjoint: {refspec}"
                );
            }
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn bundle_and_guest_fetch_script_transfer_detached_head_commit() {
        let temp = tempfile::tempdir().expect("tempdir");
        let host = temp.path().join("host");
        std::fs::create_dir_all(&host).expect("create host dir");
        run_git(&host, &["init", "-q", "-b", "main"]);
        run_git(&host, &["commit", "-q", "--allow-empty", "-m", "A"]);
        // Detach HEAD at a commit reachable from NO ref, then delete every
        // branch: the worst case for a heads-only fetch refspec.
        run_git(&host, &["checkout", "-q", "--detach", "HEAD"]);
        run_git(&host, &["commit", "-q", "--allow-empty", "-m", "B"]);
        let head_oid = resolve_host_head_oid(&host)
            .expect("resolve HEAD")
            .expect("HEAD present");
        run_git(&host, &["update-ref", "-d", "refs/heads/main"]);

        // The bundle must carry a HEAD ref entry for the detached commit.
        let bundle = create_host_bundle(&host).expect("create bundle");
        let bundle_path = temp.path().join("host.bundle");
        std::fs::write(&bundle_path, &bundle).expect("write bundle");
        let mut listing_cmd = std::process::Command::new("git");
        listing_cmd
            .arg("bundle")
            .arg("list-heads")
            .arg(&bundle_path);
        sanitize_git_env(&mut listing_cmd);
        listing_cmd
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1");
        let listing = listing_cmd.output().expect("spawn git");
        assert!(listing.status.success(), "git bundle list-heads failed");
        let listing_stdout = String::from_utf8_lossy(&listing.stdout);
        assert!(
            listing_stdout.contains("HEAD") && listing_stdout.contains(&head_oid),
            "bundle must contain a HEAD entry for {head_oid}: {listing_stdout}"
        );

        // The generated guest fetch script must import the detached commit and
        // check it out, driven exactly like production streams the bundle.
        let guest = temp.path().join("guest");
        std::fs::create_dir_all(&guest).expect("create guest dir");
        run_git(&guest, &["init", "-q", "-b", "main"]);
        let guest_bundle = temp.path().join("guest-input.bundle");
        let script = guest_fetch_script(
            guest.to_str().expect("utf8 path"),
            guest_bundle.to_str().expect("utf8 path"),
            &head_oid,
        );
        run_guest_fetch_script(&script, &bundle);

        let guest_head = run_git(&guest, &["rev-parse", "HEAD"]);
        assert_eq!(
            String::from_utf8_lossy(&guest_head.stdout).trim(),
            head_oid,
            "guest mirror must check out the detached host HEAD commit"
        );
        let mirror_head = run_git(&guest, &["rev-parse", "refs/mars-host-mirror/HEAD"]);
        assert_eq!(
            String::from_utf8_lossy(&mirror_head.stdout).trim(),
            head_oid,
            "guest mirror must anchor the host HEAD under the bridge-owned mars-host-mirror namespace"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn bundle_and_guest_fetch_script_handle_attached_head() {
        let temp = tempfile::tempdir().expect("tempdir");
        let host = temp.path().join("host");
        std::fs::create_dir_all(&host).expect("create host dir");
        run_git(&host, &["init", "-q", "-b", "main"]);
        run_git(&host, &["commit", "-q", "--allow-empty", "-m", "A"]);
        let head_oid = resolve_host_head_oid(&host)
            .expect("resolve HEAD")
            .expect("HEAD present");

        // `--all HEAD` must stay clean when HEAD is attached to a branch.
        let bundle = create_host_bundle(&host).expect("create bundle");
        assert!(!bundle.is_empty());

        let guest = temp.path().join("guest");
        std::fs::create_dir_all(&guest).expect("create guest dir");
        run_git(&guest, &["init", "-q", "-b", "main"]);
        let guest_bundle = temp.path().join("guest-input.bundle");
        let script = guest_fetch_script(
            guest.to_str().expect("utf8 path"),
            guest_bundle.to_str().expect("utf8 path"),
            &head_oid,
        );
        run_guest_fetch_script(&script, &bundle);

        let guest_head = run_git(&guest, &["rev-parse", "HEAD"]);
        assert_eq!(String::from_utf8_lossy(&guest_head.stdout).trim(), head_oid);
        let mirrored_branch = run_git(&guest, &["rev-parse", "refs/remotes/host-mirror/main"]);
        assert_eq!(
            String::from_utf8_lossy(&mirrored_branch.stdout).trim(),
            head_oid,
            "guest mirror must fetch host branches additively"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn guest_fetch_script_separates_synthetic_head_from_head_named_branches() {
        let temp = tempfile::tempdir().expect("tempdir");
        let host = temp.path().join("host");
        std::fs::create_dir_all(&host).expect("create host dir");
        run_git(&host, &["init", "-q", "-b", "main"]);
        run_git(&host, &["commit", "-q", "--allow-empty", "-m", "A"]);
        // A branch whose name would collide with the synthetic HEAD ref if both
        // lived under refs/remotes/host-mirror/.
        run_git(&host, &["checkout", "-q", "-b", "HEAD/topic"]);
        run_git(&host, &["commit", "-q", "--allow-empty", "-m", "B"]);
        let topic_oid = String::from_utf8_lossy(&run_git(&host, &["rev-parse", "HEAD"]).stdout)
            .trim()
            .to_string();
        run_git(&host, &["checkout", "-q", "main"]);
        let head_oid = resolve_host_head_oid(&host)
            .expect("resolve HEAD")
            .expect("HEAD present");

        let bundle = create_host_bundle(&host).expect("create bundle");
        let guest = temp.path().join("guest");
        std::fs::create_dir_all(&guest).expect("create guest dir");
        run_git(&guest, &["init", "-q", "-b", "main"]);
        let guest_bundle = temp.path().join("guest-input.bundle");
        let script = guest_fetch_script(
            guest.to_str().expect("utf8 path"),
            guest_bundle.to_str().expect("utf8 path"),
            &head_oid,
        );
        run_guest_fetch_script(&script, &bundle);

        // Both refs must exist in their disjoint namespaces, and the guest must
        // be detached at the host HEAD commit.
        let mirrored_topic = run_git(
            &guest,
            &["rev-parse", "refs/remotes/host-mirror/HEAD/topic"],
        );
        assert_eq!(
            String::from_utf8_lossy(&mirrored_topic.stdout).trim(),
            topic_oid,
            "host branch HEAD/topic must fetch into refs/remotes/host-mirror/HEAD/topic"
        );
        let mirrored_head = run_git(&guest, &["rev-parse", "refs/mars-host-mirror/HEAD"]);
        assert_eq!(
            String::from_utf8_lossy(&mirrored_head.stdout).trim(),
            head_oid,
            "synthetic HEAD must fetch into the disjoint refs/mars-host-mirror/HEAD"
        );
        let guest_head = run_git(&guest, &["rev-parse", "HEAD"]);
        assert_eq!(String::from_utf8_lossy(&guest_head.stdout).trim(), head_oid);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn resolve_host_head_oid_distinguishes_unborn_head_from_git_errors() {
        let temp = tempfile::tempdir().expect("tempdir");

        // Committed repository resolves to its HEAD oid.
        let committed = temp.path().join("committed");
        std::fs::create_dir_all(&committed).expect("create dir");
        run_git(&committed, &["init", "-q", "-b", "main"]);
        run_git(&committed, &["commit", "-q", "--allow-empty", "-m", "A"]);
        let oid = resolve_host_head_oid(&committed)
            .expect("committed resolves")
            .expect("oid present");
        assert_eq!(
            oid,
            String::from_utf8_lossy(&run_git(&committed, &["rev-parse", "HEAD"]).stdout).trim()
        );

        // A genuinely unborn branch is Ok(None), not an error.
        let unborn = temp.path().join("unborn");
        std::fs::create_dir_all(&unborn).expect("create dir");
        run_git(&unborn, &["init", "-q", "-b", "main"]);
        assert_eq!(
            resolve_host_head_oid(&unborn).expect("unborn resolves"),
            None
        );

        // A corrupt HEAD is a hard error and must not be treated as unborn.
        let corrupt = temp.path().join("corrupt");
        std::fs::create_dir_all(&corrupt).expect("create dir");
        run_git(&corrupt, &["init", "-q", "-b", "main"]);
        std::fs::write(corrupt.join(".git").join("HEAD"), "garbage\n").expect("corrupt HEAD");
        assert!(
            resolve_host_head_oid(&corrupt).is_err(),
            "corrupt HEAD must fail closed"
        );

        // A detached HEAD pointing at a nonexistent object is a hard error too.
        let dangling = temp.path().join("dangling");
        std::fs::create_dir_all(&dangling).expect("create dir");
        run_git(&dangling, &["init", "-q", "-b", "main"]);
        std::fs::write(
            dangling.join(".git").join("HEAD"),
            "0123456789abcdef0123456789abcdef01234567\n",
        )
        .expect("write dangling HEAD");
        assert!(
            resolve_host_head_oid(&dangling).is_err(),
            "dangling detached HEAD must fail closed"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn guest_unborn_guard_script_allows_unborn_mirror_and_refuses_committed() {
        let temp = tempfile::tempdir().expect("tempdir");

        // An unborn guest mirror (freshly initialized) passes the guard.
        let unborn = temp.path().join("unborn");
        std::fs::create_dir_all(&unborn).expect("create dir");
        run_git(&unborn, &["init", "-q", "-b", "main"]);
        let status = guest_script_command(&guest_unborn_guard_script(
            unborn.to_str().expect("utf8 path"),
        ))
        .status()
        .expect("run guard");
        assert!(
            status.success(),
            "unborn guest mirror must pass the unborn guard"
        );

        // A committed guest mirror on a branch fails closed.
        let committed = temp.path().join("committed");
        std::fs::create_dir_all(&committed).expect("create dir");
        run_git(&committed, &["init", "-q", "-b", "main"]);
        run_git(&committed, &["commit", "-q", "--allow-empty", "-m", "A"]);
        let status = guest_script_command(&guest_unborn_guard_script(
            committed.to_str().expect("utf8 path"),
        ))
        .status()
        .expect("run guard");
        assert!(
            !status.success(),
            "committed guest mirror must fail the unborn guard"
        );

        // A committed guest mirror with detached HEAD also fails closed.
        run_git(&committed, &["checkout", "-q", "--detach", "HEAD"]);
        let status = guest_script_command(&guest_unborn_guard_script(
            committed.to_str().expect("utf8 path"),
        ))
        .status()
        .expect("run guard");
        assert!(
            !status.success(),
            "detached committed guest mirror must fail the unborn guard"
        );

        // A directory that is not a Git repository at all fails closed.
        let plain = temp.path().join("plain");
        std::fs::create_dir_all(&plain).expect("create dir");
        let status = guest_script_command(&guest_unborn_guard_script(
            plain.to_str().expect("utf8 path"),
        ))
        .status()
        .expect("run guard");
        assert!(
            !status.success(),
            "non-repository guest dir must fail the unborn guard"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn nested_worktree_rsync_excludes_discovers_only_strictly_inner_worktrees() {
        let temp = tempfile::tempdir().expect("tempdir");
        let repo = temp.path().join("repo");
        std::fs::create_dir_all(&repo).expect("create repo");
        run_git(&repo, &["init", "-q", "-b", "main"]);
        run_git(&repo, &["commit", "-q", "--allow-empty", "-m", "A"]);

        // No registered worktrees: no excludes.
        assert!(nested_worktree_rsync_excludes(&repo)
            .expect("excludes")
            .is_empty());

        // A linked worktree OUTSIDE the repo must not be excluded.
        let outside = temp.path().join("outside-wt");
        run_git(
            &repo,
            &[
                "worktree",
                "add",
                "-q",
                "-b",
                "outside",
                outside.to_str().expect("utf8 path"),
            ],
        );
        assert!(
            nested_worktree_rsync_excludes(&repo)
                .expect("excludes")
                .is_empty(),
            "worktrees outside the repo must not be excluded"
        );

        // A linked worktree strictly INSIDE the repo must be excluded, anchored
        // at the transfer root.
        let inner = repo.join("nested").join("inner-wt");
        std::fs::create_dir_all(inner.parent().expect("parent")).expect("create nested parent");
        run_git(
            &repo,
            &[
                "worktree",
                "add",
                "-q",
                "-b",
                "inner",
                inner.to_str().expect("utf8 path"),
            ],
        );
        let excludes = nested_worktree_rsync_excludes(&repo).expect("excludes");
        assert_eq!(excludes, vec!["/nested/inner-wt".to_string()]);

        // When the host repo is itself a linked worktree, neither its own root
        // nor the main checkout nor sibling worktrees are excluded.
        let outer_excludes = nested_worktree_rsync_excludes(&outside).expect("excludes");
        assert!(
            outer_excludes.is_empty(),
            "linked worktree root must not exclude itself or siblings: {outer_excludes:?}"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn rsync_excludes_case_insensitive_git_metadata_and_nested_worktrees() {
        let temp = tempfile::tempdir().expect("tempdir");
        let repo = temp.path().join("repo");
        std::fs::create_dir_all(&repo).expect("create repo");
        run_git(&repo, &["init", "-q", "-b", "main"]);
        run_git(&repo, &["commit", "-q", "--allow-empty", "-m", "A"]);
        std::fs::write(repo.join("tracked.txt"), "keep\n").expect("write tracked file");
        std::fs::create_dir_all(repo.join("sub")).expect("create sub dir");
        std::fs::write(repo.join("sub").join("keep.txt"), "keep\n").expect("write sub file");

        // Case variants of Git metadata (case-insensitive macOS volumes) at
        // multiple depths must all be excluded.
        for (dir, name) in [
            (repo.clone(), ".GIT"),
            (repo.clone(), ".Git"),
            (repo.join("sub"), ".gIT"),
        ] {
            std::fs::create_dir_all(dir.join(name)).expect("create metadata dir");
            std::fs::write(dir.join(name).join("config"), "secret\n").expect("write metadata");
        }

        // A registered linked worktree nested inside the repo must be excluded.
        let inner = repo.join("inner-wt");
        run_git(
            &repo,
            &[
                "worktree",
                "add",
                "-q",
                "-b",
                "inner",
                inner.to_str().expect("utf8 path"),
            ],
        );
        std::fs::write(inner.join("inner-file.txt"), "nested\n").expect("write inner file");

        let exclude_args = rsync_exclude_args(&repo).expect("exclude args");
        assert!(
            exclude_args
                .iter()
                .any(|arg| arg == "--exclude=.[gG][iI][tT]"),
            "case-insensitive .git exclude must be present: {exclude_args:?}"
        );
        assert!(
            exclude_args.iter().any(|arg| arg == "--exclude=/inner-wt"),
            "nested worktree exclude must be present: {exclude_args:?}"
        );

        // Run a real local rsync with exactly the production exclude arguments.
        let dst = temp.path().join("dst");
        std::fs::create_dir_all(&dst).expect("create dst");
        let status = std::process::Command::new("rsync")
            .arg("-a")
            .args(&exclude_args)
            .arg("--")
            .arg(format!("{}/", repo.to_string_lossy()))
            .arg(&dst)
            .status()
            .expect("spawn rsync");
        assert!(status.success(), "rsync with production excludes failed");

        assert!(dst.join("tracked.txt").is_file());
        assert!(dst.join("sub").join("keep.txt").is_file());
        for name in [".git", ".GIT", ".Git"] {
            assert!(!dst.join(name).exists(), "{name} must not be synced");
        }
        assert!(
            !dst.join("sub").join(".gIT").exists(),
            "nested .gIT must not be synced"
        );
        assert!(
            !dst.join("inner-wt").exists(),
            "nested worktree root must not be synced"
        );
    }
}
