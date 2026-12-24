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
    let digest = sha256_hex(host_repo.as_os_str().as_encoded_bytes());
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
            let repo_hash = sha256_hex(repo.as_os_str().as_encoded_bytes());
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
/// selection, override configuration, or rewrite history interpretation
/// (shallow/graft/replace overrides). Host-side Git invocations must never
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
    "GIT_SHALLOW_FILE",
    "GIT_GRAFT_FILE",
    "GIT_REPLACE_REF_BASE",
    "GIT_NO_REPLACE_OBJECTS",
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

/// Strip exactly one trailing line feed (`\n`) from raw command output bytes.
///
/// Nothing else is removed: in particular a trailing `\r` is kept, because
/// paths and ref names are arbitrary non-NUL Unix byte sequences and any
/// whitespace trimming or lossy UTF-8 conversion could silently rewrite them
/// into a different (attacker-controlled) path or ref.
#[cfg(target_os = "macos")]
fn strip_trailing_lf(bytes: &[u8]) -> &[u8] {
    match bytes.last() {
        Some(b'\n') => &bytes[..bytes.len() - 1],
        _ => bytes,
    }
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
    // Strip exactly one trailing LF from the raw output bytes and keep every
    // other byte intact: paths are arbitrary non-NUL Unix byte sequences, so
    // no lossy UTF-8 conversion or whitespace trimming may touch them.
    let raw = strip_trailing_lf(&output.stdout);
    if raw.is_empty() {
        anyhow::bail!(
            "git rev-parse {key} returned an empty path for host repository {}",
            root.display()
        );
    }
    use std::os::unix::ffi::OsStrExt;
    // `Path::join` yields `raw` unchanged when it is already absolute.
    let candidate = root.join(OsStr::from_bytes(raw));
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
/// The resolved common dir is bound to the checkout as well: normal
/// repositories must resolve it to their own `.git` directory, linked worktree
/// admin dirs must live directly under `<common>/worktrees` with a `commondir`
/// file resolving back to the common dir, and submodule git dirs must BE the
/// common dir, so a detached or forged `commondir` fails closed.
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
        // Normal repository: both the resolved git dir and the resolved common
        // dir must be exactly this checkout's own .git directory. A foreign
        // `commondir` file inside .git would silently detach the common dir
        // (and with it every ref and object) from this checkout, so any
        // mismatch fails closed.
        if git_dir != canonical_dot_git {
            anyhow::bail!(
                "host repository {} resolves its git dir to {} which does not match its own .git directory {}",
                root.display(),
                git_dir.display(),
                canonical_dot_git.display()
            );
        }
        if common_dir != canonical_dot_git {
            anyhow::bail!(
                "host repository {} resolves its git common dir to {} which does not match its own .git directory {}; refusing to mirror a checkout whose common dir is detached from it",
                root.display(),
                common_dir.display(),
                canonical_dot_git.display()
            );
        }
        return Ok(());
    }
    // `.git` is a regular file (gitfile): linked worktree or submodule. The git
    // dir must carry a backpointer to this exact checkout.
    let backpointer = git_dir.join("gitdir");
    if git_dir != common_dir && backpointer.is_file() {
        // Linked worktree: the admin dir must be a direct child of
        // <common>/worktrees, its `commondir` file must resolve back to the
        // common dir, and its `gitdir` backpointer must name this checkout's
        // .git gitfile.
        let worktrees_dir = std::fs::canonicalize(common_dir.join("worktrees")).map_err(|err| {
            anyhow::anyhow!(
                "failed to canonicalize {} for host repository {}: {err}",
                common_dir.join("worktrees").display(),
                root.display()
            )
        })?;
        if git_dir.parent() != Some(worktrees_dir.as_path()) {
            anyhow::bail!(
                "host repository {} borrows git dir {} which is not a direct child of the common dir's worktrees directory {}; refusing to mirror a detached worktree admin dir",
                root.display(),
                git_dir.display(),
                worktrees_dir.display()
            );
        }
        let commondir_file = git_dir.join("commondir");
        let commondir_raw = std::fs::read(&commondir_file).map_err(|err| {
            anyhow::anyhow!(
                "failed to read worktree commondir file {} for host repository {}: {err}",
                commondir_file.display(),
                root.display()
            )
        })?;
        // Keep the raw bytes (minus one trailing LF): the commondir path is an
        // arbitrary non-NUL Unix byte sequence, so no lossy UTF-8 conversion or
        // whitespace trimming may rewrite it into a different path.
        let commondir_bytes = strip_trailing_lf(&commondir_raw);
        if commondir_bytes.is_empty() {
            anyhow::bail!(
                "worktree commondir file {} for host repository {} is empty",
                commondir_file.display(),
                root.display()
            );
        }
        use std::os::unix::ffi::OsStrExt;
        let commondir_path = Path::new(OsStr::from_bytes(commondir_bytes));
        let commondir_resolved = if commondir_path.is_absolute() {
            commondir_path.to_path_buf()
        } else {
            git_dir.join(commondir_path)
        };
        let canonical_commondir = std::fs::canonicalize(&commondir_resolved).map_err(|err| {
            anyhow::anyhow!(
                "worktree commondir file {} resolves to {} which cannot be canonicalized: {err}",
                commondir_file.display(),
                commondir_resolved.display()
            )
        })?;
        if canonical_commondir != common_dir {
            anyhow::bail!(
                "host repository {} borrows git dir {} whose commondir file names {} instead of the resolved common dir {}; refusing to mirror a checkout with a forged common dir",
                root.display(),
                git_dir.display(),
                canonical_commondir.display(),
                common_dir.display()
            );
        }
        // <common>/worktrees/<name>/gitdir must name this checkout's .git gitfile.
        // Read it as raw bytes (minus one trailing LF): the backpointer path is
        // an arbitrary non-NUL Unix byte sequence, so no lossy UTF-8 conversion
        // or whitespace trimming may rewrite it into a different path.
        let raw = std::fs::read(&backpointer).map_err(|err| {
            anyhow::anyhow!(
                "failed to read worktree backpointer {}: {err}",
                backpointer.display()
            )
        })?;
        let raw = OsStr::from_bytes(strip_trailing_lf(&raw));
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
    // Submodule-style gitfile: the git dir must BE the common dir (submodule
    // admin dirs under .git/modules carry no commondir file of their own), and
    // the git dir's own config must carry a `core.worktree` backpointer to this
    // exact checkout root. Any gitfile without a matching backpointer (forged
    // or dangling) fails closed here.
    if common_dir != git_dir {
        anyhow::bail!(
            "host repository {} has a .git gitfile whose git dir {} and common dir {} differ but the git dir carries no worktree backpointer; refusing to mirror borrowed Git metadata",
            root.display(),
            git_dir.display(),
            common_dir.display()
        );
    }
    let config_path = git_dir.join("config");
    let output = host_git_command(root)
        .arg("config")
        .arg("-f")
        .arg(&config_path)
        .args(["--no-includes", "--get", "core.worktree"])
        .output()?;
    if output.status.success() {
        // Keep the raw output bytes (minus one trailing LF): `core.worktree`
        // paths are arbitrary non-NUL Unix byte sequences, so no lossy UTF-8
        // conversion or whitespace trimming may rewrite them.
        use std::os::unix::ffi::OsStrExt;
        let raw = OsStr::from_bytes(strip_trailing_lf(&output.stdout));
        if !raw.is_empty() {
            let path = Path::new(raw);
            let resolved = if path.is_absolute() {
                path.to_path_buf()
            } else {
                git_dir.join(path)
            };
            let canonical_worktree = std::fs::canonicalize(&resolved).map_err(|err| {
                anyhow::anyhow!(
                    "core.worktree {:?} in {} resolves to {} which cannot be canonicalized: {err}",
                    raw,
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
            // Keep the raw output bytes (minus one trailing LF): repository
            // paths are arbitrary non-NUL Unix byte sequences, so no lossy
            // UTF-8 conversion or whitespace trimming may rewrite them.
            use std::os::unix::ffi::OsStrExt;
            let raw = strip_trailing_lf(&output.stdout);
            if raw.is_empty() {
                if repo_optional && explicit_repo.is_none() {
                    return Ok(None);
                }
                anyhow::bail!(
                    "git rev-parse returned an empty repository root for {}",
                    canonical.display()
                );
            }
            let root = PathBuf::from(OsStr::from_bytes(raw));
            let root_path = std::fs::canonicalize(&root).unwrap_or(root);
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
/// `HEAD` is a genuinely unborn branch (a symbolic ref whose target ref does
/// not exist at all, verified with `git show-ref --exists`: exit 2 means
/// genuinely absent, exit 0 means the ref exists, anything else is a Git
/// error). Any real Git failure — corrupt `HEAD`, detached `HEAD` pointing at
/// a missing object, an existing but non-commit ref target, not a repository —
/// returns `Err` so callers fail closed instead of silently treating errors as
/// an unborn branch.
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
    // genuinely unborn branch (HEAD is a symbolic ref whose target does not
    // exist at all) from a broken checkout, which must fail closed.
    let symbolic = host_git_command(host_repo)
        .args(["symbolic-ref", "--quiet", "HEAD"])
        .output()?;
    if !symbolic.status.success() {
        // Detached or corrupt HEAD that does not resolve to a commit.
        anyhow::bail!(
            "HEAD of host repository {} is detached or broken but does not resolve to a commit; refusing to mirror a broken checkout",
            host_repo.display()
        );
    }
    // Keep the symbolic ref target as raw bytes (minus one trailing LF): ref
    // names are arbitrary non-NUL Unix byte sequences, and a lossy UTF-8
    // conversion or whitespace trim could rewrite the name into a different
    // ref, making an existing ref look absent (fail open).
    use std::os::unix::ffi::OsStrExt;
    let symref = OsStr::from_bytes(strip_trailing_lf(&symbolic.stdout));
    if symref.is_empty() {
        anyhow::bail!(
            "git symbolic-ref HEAD returned an empty ref for host repository {}",
            host_repo.display()
        );
    }
    // Check exact existence of the symbolic ref target with
    // `git show-ref --exists` (Git >= 2.43; verified on macOS Git 2.56 and
    // Lima guest Git 2.53): exit 0 = the ref exists, exit 2 = the ref
    // genuinely does not exist, any other exit = a Git error (corrupt or
    // malformed ref state). Only a genuinely absent target is an unborn
    // branch; an existing target or any error fails closed.
    let target = host_git_command(host_repo)
        .arg("show-ref")
        .arg("--exists")
        .arg(symref)
        .output()?;
    match target.status.code() {
        Some(2) => Ok(None),
        Some(0) => {
            anyhow::bail!(
                "HEAD of host repository {} points at {} which exists but HEAD does not resolve to a commit; refusing to mirror a broken checkout",
                host_repo.display(),
                symref.to_string_lossy()
            );
        }
        _ => {
            anyhow::bail!(
                "failed to verify {} for host repository {}: {}",
                symref.to_string_lossy(),
                host_repo.display(),
                String::from_utf8_lossy(&target.stderr).trim()
            );
        }
    }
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
/// read. An explicitly empty per-worktree value is honored as the effective
/// value exactly as Git honors it (it overrides the shared config), so it never
/// falls back to the shared value. `GIT_CONFIG_GLOBAL=/dev/null` and
/// `GIT_CONFIG_NOSYSTEM=1` guarantee that only repository-local config is read,
/// and `--no-includes` guarantees that `[include]` / `[includeIf]` directives are
/// never followed. Returns `Ok(None)` when the key is absent or when the
/// effective value is empty.
#[cfg(target_os = "macos")]
fn read_host_repo_config(host_repo: &Path, key: &str) -> anyhow::Result<Option<String>> {
    // Git only honors $GIT_DIR/config.worktree when extensions.worktreeConfig is
    // enabled in the repository-local config; probe it through the same isolated
    // local scope via Git's own boolean parser so bare keys, yes/on/true/1, and
    // numeric values are interpreted exactly as Git interprets them.
    let worktree_config_enabled =
        read_host_repo_config_bool(host_repo, "extensions.worktreeConfig")?.unwrap_or(false);
    // Select the effective scope first: the per-worktree config wins whenever
    // the key is present there — including an explicitly empty value. Only a
    // key that is absent from config.worktree falls back to the shared local
    // config.
    let effective = if worktree_config_enabled {
        match read_host_repo_config_scope(host_repo, "--worktree", key)? {
            Some(value) => Some(value),
            None => read_host_repo_config_scope(host_repo, "--local", key)?,
        }
    } else {
        read_host_repo_config_scope(host_repo, "--local", key)?
    };
    // Collapse an empty effective value to None only AFTER the scope selection,
    // so an explicitly empty per-worktree value never resurrects the shared one.
    Ok(effective.filter(|value| !value.is_empty()))
}

/// Read one config key from a single repository-local scope (`--worktree` or
/// `--local`) with global/system config disabled and includes never followed.
/// Returns `Ok(Some(value))` whenever Git exits 0 — including an explicitly
/// empty value, which callers must be able to distinguish from an absent key —
/// and `Ok(None)` only when the key is absent from that scope (exit code 1);
/// any other Git failure is an error so callers fail closed.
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
        return Ok(Some(value));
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

/// Read one config key from the repository-local scope through Git's own
/// boolean parser (`git config --local --no-includes --type=bool --get <key>`),
/// so bare keys, `yes`/`on`/`true`/`1`, and numeric values are interpreted
/// exactly as Git interprets them. Returns `Ok(None)` when the key is absent
/// from the repository-local scope; any other Git failure is an error so
/// callers fail closed.
#[cfg(target_os = "macos")]
fn read_host_repo_config_bool(host_repo: &Path, key: &str) -> anyhow::Result<Option<bool>> {
    let output = host_git_command(host_repo)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args([
            "config",
            "--local",
            "--no-includes",
            "--type=bool",
            "--get",
            key,
        ])
        .output()?;
    if output.status.success() {
        return match String::from_utf8_lossy(&output.stdout).trim() {
            "true" => Ok(Some(true)),
            "false" => Ok(Some(false)),
            other => anyhow::bail!(
                "git config --type=bool returned unexpected value {other:?} for {key} in host repository {}",
                host_repo.display()
            ),
        };
    }
    if output.status.code() == Some(1) {
        // Exit code 1: key is not set in this repository-local scope.
        return Ok(None);
    }
    anyhow::bail!(
        "failed to read repository-local boolean {key} from host repository {}: {}",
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
/// already contains any commit or ref (on any branch, remote, or tag), the sync
/// is refused fail-closed rather than overwriting a committed mirror with an
/// unborn host working tree. Only a guest mirror that is itself a valid,
/// non-detached, completely ref-less repository with an unborn HEAD may be
/// synced; every check fails closed with a clear stderr message.
///
/// Every Git interrogation captures stdout into a variable instead of hiding
/// it behind `>/dev/null` or a `[ -n "$(...)" ]` test: under `set -e` a failing
/// command substitution then aborts the script (a substitution inside a test
/// would swallow that exit status), and the captured output is validated
/// exactly. `--is-inside-work-tree` must print `true`; a bare repository or a
/// `.git` directory prints `false` with exit 0 and is rejected.
/// `git show-ref --exists` distinguishes a genuinely absent ref (exit 2) from
/// an existing ref (exit 0) and from any Git error (any other exit), all
/// failing closed; semantics verified on macOS Git 2.56 and Lima guest Git
/// 2.53. The final `for-each-ref` probe captures BOTH stdout and stderr
/// (`2>&1`): under `set -e` a nonzero exit aborts, and any diagnostic output
/// on either stream (such as `warning: ignoring broken ref ...`) makes the
/// captured variable non-empty and fails closed.
#[cfg(target_os = "macos")]
fn guest_unborn_guard_script(guest_repo: &str) -> String {
    format!(
        "set -eu; \
         inside=$(git -C {dir} rev-parse --is-inside-work-tree); \
         if [ \"$inside\" != \"true\" ]; then \
           echo 'guest mirror is not a valid git work tree' >&2; exit 1; \
         fi; \
         symref=$(git -C {dir} symbolic-ref -q HEAD) || {{ \
           echo 'guest mirror HEAD is detached or broken; refusing to sync an unborn host over it' >&2; \
           exit 1; \
         }}; \
         rc=0; \
         git -C {dir} show-ref --exists \"$symref\" || rc=$?; \
         if [ \"$rc\" -eq 0 ]; then \
           echo 'refusing to overwrite a committed guest mirror with an unborn host repository' >&2; \
           exit 1; \
         elif [ \"$rc\" -ne 2 ]; then \
           echo 'failed to verify guest mirror HEAD ref state' >&2; exit 1; \
         fi; \
         refs=$(git -C {dir} for-each-ref --count=1 2>&1); \
         if [ -n \"$refs\" ]; then \
           echo 'refusing to overwrite a guest mirror with existing or broken refs using an unborn host repository' >&2; \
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

/// Host-local package links (`.agents/external/<package>`) at any depth. Their
/// targets are never synced, so in the guest they dangle and the strict sandbox
/// scan rejects the whole tree.
///
/// Unlike `RSYNC_BASE_EXCLUDES` this must not be an `--exclude`: an exclude also
/// protects the receiver's copy from `--delete`, so links mirrored by an earlier
/// sync would stay in the guest forever. It is a sender-side hide rule instead,
/// which skips the host copy and lets `--delete` remove the stale guest one.
#[cfg(target_os = "macos")]
const RSYNC_HIDDEN_EXTERNAL: &str = ".agents/external";

/// Escape rsync filter-pattern metacharacters (`\`, `*`, `?`, `[`, `]`) in a
/// path so the path matches literally when embedded in an anchored
/// `--exclude` pattern. Works on raw bytes so arbitrary valid Unix path bytes
/// survive unchanged.
///
/// Per rsync's pattern matching rules a pattern that contains NONE of `*`,
/// `?`, `[` is matched literally, backslashes included — escape sequences are
/// only interpreted in wildcard mode. Escaping unconditionally would therefore
/// corrupt patterns for names that contain `]` or `\` but no wildcard: the
/// extra backslash becomes part of the literal pattern and the exclude misses
/// the directory entirely. So patterns without wildcard characters are
/// returned unchanged, and only wildcard-containing patterns get escaped.
#[cfg(target_os = "macos")]
fn escape_rsync_glob_pattern(rel: &OsStr) -> OsString {
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    let bytes = rel.as_bytes();
    let has_wildcard = bytes.iter().any(|b| matches!(b, b'*' | b'?' | b'['));
    if !has_wildcard {
        return rel.to_os_string();
    }
    let mut out = Vec::with_capacity(bytes.len() + 8);
    for &byte in bytes {
        if matches!(byte, b'\\' | b'*' | b'?' | b'[' | b']') {
            out.push(b'\\');
        }
        out.push(byte);
    }
    OsString::from_vec(out)
}

/// Build an rsync source argument from a host path's raw bytes: strip any
/// trailing `/` bytes and append exactly one, so arbitrary non-UTF-8 host
/// paths are passed to rsync byte-for-byte without lossy UTF-8 conversion.
#[cfg(target_os = "macos")]
fn rsync_source_arg(host_repo: &Path) -> OsString {
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    let bytes = host_repo.as_os_str().as_bytes();
    let trimmed = bytes
        .iter()
        .rposition(|&b| b != b'/')
        .map_or(&bytes[..0], |i| &bytes[..=i]);
    let mut v = Vec::with_capacity(trimmed.len() + 1);
    v.extend_from_slice(trimmed);
    v.push(b'/');
    OsString::from_vec(v)
}

/// Check whether `dir` directly contains a `.git` regular file (a gitfile, as
/// carried by linked worktrees and submodules), matching the entry name
/// case-insensitively so case-insensitive APFS volumes and case-sensitive
/// volumes behave identically. `.git` directories and symlinks do not count.
/// I/O errors other than a missing `.git` entry abort fail-closed.
#[cfg(target_os = "macos")]
fn contains_git_gitfile(dir: &Path) -> anyhow::Result<bool> {
    use std::os::unix::ffi::OsStrExt;
    // Fast path: a direct lookup. On case-insensitive volumes this also
    // resolves on-disk case variants such as `.GIT`; on case-sensitive volumes
    // it matches the exact `.git` spelling.
    let dot_git = dir.join(".git");
    match std::fs::symlink_metadata(&dot_git) {
        Ok(metadata) => return Ok(metadata.file_type().is_file()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(anyhow::anyhow!(
                "failed to stat {}: {err}",
                dot_git.display()
            ))
        }
    }
    // Slow path (case-sensitive volumes carrying a case variant such as
    // `.GIT`): scan the directory entries for a case-insensitive name match.
    let entries = std::fs::read_dir(dir)
        .map_err(|err| anyhow::anyhow!("failed to read directory {}: {err}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|err| {
            anyhow::anyhow!(
                "failed to read a directory entry of {}: {err}",
                dir.display()
            )
        })?;
        if entry.file_name().as_bytes().eq_ignore_ascii_case(b".git") {
            // `DirEntry::file_type` never follows symlinks, so a symlinked
            // `.git` does not count as a gitfile.
            let file_type = entry.file_type().map_err(|err| {
                anyhow::anyhow!(
                    "failed to stat {} in {}: {err}",
                    entry.path().display(),
                    dir.display()
                )
            })?;
            return Ok(file_type.is_file());
        }
    }
    Ok(false)
}

/// Return true when the static rsync rules (`RSYNC_BASE_EXCLUDES` and
/// `RSYNC_HIDDEN_EXTERNAL`) already keep the directory at `rel` (relative to the transfer root) — or ANY of its
/// non-empty ancestors — out of the mirror, so the foreign-worktree walk prunes
/// it and everything beneath it without scanning.
///
/// The skip set mirrors ALL entries of both constants and must stay in sync
/// with them. rsync matches any pattern that does not START with `/`
/// against the end of the pathname, so the slash-less names (`.mars`, `target`,
/// `.env`, ...) exclude a directory basename at ANY depth, the case-insensitive
/// `.[gG][iI][tT]` pattern excludes Git metadata at any depth, and the
/// interior-slash names (`.agents/temp`, `.agents/storage`,
/// `.agents/external`) exclude any trailing component sequence at any depth. An excluded directory's whole
/// subtree is never synced either, so every non-empty ancestor of `rel` is
/// checked: descendants of an excluded directory (such as `target/private/`
/// or `.env.local/`) are pruned before any `symlink_metadata` or `read_dir`
/// touches them.
#[cfg(target_os = "macos")]
fn statically_excluded_dir(rel: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    for ancestor in rel.ancestors() {
        if ancestor.as_os_str().is_empty() {
            continue;
        }
        if ancestor.ends_with(Path::new(".agents/temp"))
            || ancestor.ends_with(Path::new(".agents/storage"))
            || ancestor.ends_with(Path::new(RSYNC_HIDDEN_EXTERNAL))
        {
            return true;
        }
        let Some(base) = ancestor.file_name() else {
            continue;
        };
        let base = base.as_bytes();
        if base == b".mars"
            || base == b".maco"
            || base == b".worktrees"
            || base == b"target"
            || base == b"node_modules"
            || base == b".venv"
        {
            return true;
        }
        if base == b".env" || base.starts_with(b".env.") {
            return true;
        }
        if base.eq_ignore_ascii_case(b".git") {
            return true;
        }
    }
    false
}

/// Anchor a repository-relative path at the rsync transfer root, escaped so it
/// matches literally.
#[cfg(target_os = "macos")]
fn anchored_rsync_pattern(rel: &Path) -> OsString {
    let mut pattern = OsString::from("/");
    pattern.push(escape_rsync_glob_pattern(rel.as_os_str()));
    pattern
}

/// Untracked and ignored content that needs its own rsync rule.
#[cfg(target_os = "macos")]
#[derive(Debug, Default)]
struct UntrackedScan {
    /// Anchored exclude patterns of foreign linked worktrees.
    foreign_worktrees: Vec<OsString>,
    /// Repository-relative paths of every symlink outside excluded trees.
    symlinks: Vec<PathBuf>,
}

/// Discover untracked or ignored directories strictly inside `host_repo` that
/// are linked Git worktrees of a DIFFERENT repository (`.git` gitfile) and
/// return anchored rsync exclude patterns for them, together with every
/// untracked or ignored symlink met on the way.
///
/// `git worktree list` only reports worktrees registered to the same
/// repository, so a foreign linked worktree placed inside `host_repo` (as an
/// untracked or ignored directory) would otherwise be mirrored as plain files
/// while the base `.git` exclude strips its gitfile, silently detaching the
/// mirrored copy from its own Git metadata. This helper parses NUL-delimited
/// `git status --porcelain=v1 -z` output as raw bytes (no lossy UTF-8
/// conversion). Tracked entries — including tracked
/// submodules — never appear as `??`/`!!`, so they are never excluded, and no
/// tracked tree is walked: Git itself reports the untracked/ignored directory
/// roots and only those are inspected. Paths are canonicalized so symlinked
/// host paths cannot smuggle a nested checkout past the containment check;
/// stale entries whose paths no longer exist are skipped, while any other I/O
/// error aborts the sync fail-closed.
///
/// With `--untracked-files=normal` Git collapses a wholly untracked parent
/// directory into a single `?? <parent>/` entry (and `--ignored=matching`
/// collapses ignored directories likewise), so each reported root is walked
/// iteratively — following no symlinks — to discover foreign worktrees nested
/// arbitrarily deep beneath it. A directory carrying a `.git` gitfile is
/// excluded and never descended into, so ordinary sibling files in the same
/// parent keep syncing; directories already excluded statically by rsync
/// (`.mars`, `target`, `node_modules`, `.env`, ... — and everything beneath
/// them) are pruned before any filesystem access, so even an unreadable
/// excluded directory never aborts the sync.
#[cfg(target_os = "macos")]
fn scan_untracked_tree(host_repo: &Path, canonical_host: &Path) -> anyhow::Result<UntrackedScan> {
    use std::os::unix::ffi::OsStrExt;
    let output = host_git_command(host_repo)
        .args([
            "status",
            "--porcelain=v1",
            "--untracked-files=normal",
            "--ignored=matching",
            "-z",
        ])
        .output()?;
    if !output.status.success() {
        anyhow::bail!(
            "git status failed for host repository {}: {}",
            host_repo.display(),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    let mut scan = UntrackedScan::default();
    for record in output.stdout.split(|&byte| byte == b'\0') {
        // Porcelain v1 entries are `<XY> <path>`. Only untracked (`??`) and
        // ignored (`!!`) entries matter here; the guest checkout owns the rest.
        let Some(path_bytes) = record
            .strip_prefix(b"?? ")
            .or_else(|| record.strip_prefix(b"!! "))
        else {
            continue;
        };
        // Only directories carry a trailing `/`.
        let rel_bytes = path_bytes.strip_suffix(b"/").unwrap_or(path_bytes);
        if rel_bytes.is_empty() {
            continue;
        }
        let rel = Path::new(OsStr::from_bytes(rel_bytes));
        // Roots already excluded statically by rsync — including anything
        // beneath an excluded ancestor such as `target/private/` or
        // `.env.local/` — are pruned BEFORE any filesystem access, so an
        // unreadable excluded directory can never abort the sync.
        if statically_excluded_dir(rel) {
            continue;
        }
        let candidate = host_repo.join(rel);
        // Stale entries whose paths no longer exist are skipped; any other
        // I/O error aborts the sync fail-closed.
        match std::fs::symlink_metadata(&candidate) {
            Ok(metadata) if metadata.file_type().is_dir() => {}
            Ok(metadata) if metadata.file_type().is_symlink() => {
                scan.symlinks.push(rel.to_path_buf());
                continue;
            }
            Ok(_) => continue,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(anyhow::anyhow!(
                    "failed to stat untracked path {}: {err}",
                    candidate.display()
                ))
            }
        }
        let canonical = std::fs::canonicalize(&candidate).map_err(|err| {
            anyhow::anyhow!(
                "failed to canonicalize untracked directory {}: {err}",
                candidate.display()
            )
        })?;
        // Only roots strictly inside this checkout need excluding; the checkout
        // itself and directories outside it are left alone.
        if canonical == canonical_host || !canonical.starts_with(canonical_host) {
            continue;
        }
        let Ok(root_rel) = canonical.strip_prefix(canonical_host) else {
            continue;
        };
        // The canonicalized host-relative path can differ from the reported
        // one (e.g. symlinked host paths), so check it too: roots already
        // excluded statically by rsync never reach the mirror, so skip them —
        // and everything beneath them — without scanning.
        if statically_excluded_dir(root_rel) {
            continue;
        }
        // Git collapses wholly untracked/ignored parents into a single report,
        // so walk each reported root iteratively to discover foreign worktrees
        // nested arbitrarily deep beneath it. The stack carries paths relative
        // to `canonical_host`; symlinks are never followed, so every visited
        // directory stays inside the checkout.
        let mut stack: Vec<PathBuf> = vec![root_rel.to_path_buf()];
        while let Some(relative) = stack.pop() {
            let dir = canonical_host.join(&relative);
            // A foreign linked worktree carries a `.git` gitfile; plain
            // untracked or ignored directories do not (and tracked submodules
            // never appear in this output at all). Exclude a discovered
            // worktree and do NOT descend into it, so ordinary sibling files
            // in the same parent keep syncing.
            if contains_git_gitfile(&dir)? {
                let pattern = anchored_rsync_pattern(&relative);
                if !scan.foreign_worktrees.contains(&pattern) {
                    scan.foreign_worktrees.push(pattern);
                }
                continue;
            }
            let entries = std::fs::read_dir(&dir).map_err(|err| {
                anyhow::anyhow!(
                    "failed to read untracked directory {}: {err}",
                    dir.display()
                )
            })?;
            for entry in entries {
                let entry = entry.map_err(|err| {
                    anyhow::anyhow!(
                        "failed to read a directory entry of {}: {err}",
                        dir.display()
                    )
                })?;
                // `DirEntry::file_type` never follows symlinks, so symlinked
                // directories are not descended into.
                let file_type = entry.file_type().map_err(|err| {
                    anyhow::anyhow!(
                        "failed to stat {} in {}: {err}",
                        entry.path().display(),
                        dir.display()
                    )
                })?;
                if !file_type.is_dir() && !file_type.is_symlink() {
                    continue;
                }
                let child_rel = relative.join(entry.file_name());
                // Subdirectories already excluded statically by rsync (e.g.
                // `node_modules`, `target`) are skipped without scanning.
                if statically_excluded_dir(&child_rel) {
                    continue;
                }
                if file_type.is_symlink() {
                    scan.symlinks.push(child_rel);
                    continue;
                }
                stack.push(child_rel);
            }
        }
    }
    Ok(scan)
}

/// Discover registered linked-worktree roots strictly inside `host_repo` and
/// return rsync exclude patterns for them, anchored at the transfer root.
///
/// A nested linked worktree is a separate checkout: its working tree must not be
/// mirrored as plain files of the outer repository. Worktree records are parsed
/// from NUL-delimited `git worktree list --porcelain -z` output as raw bytes (no
/// lossy UTF-8 conversion or newline splitting, so paths containing newlines or
/// non-UTF-8 bytes parse exactly). Paths are canonicalized so symlinked host
/// paths cannot smuggle a nested worktree past the containment check; stale
/// (prunable) registrations whose paths no longer exist are skipped, while any
/// other I/O error aborts the sync fail-closed. Unregistered nested checkouts —
/// linked worktrees of a different repository placed inside this working tree
/// as untracked or ignored directories — are discovered additionally via
/// `scan_untracked_tree`, whose result is passed in. Returned patterns have rsync glob
/// metacharacters escaped so bracketed or wildcard-containing directory names
/// are excluded literally.
#[cfg(target_os = "macos")]
fn nested_worktree_rsync_excludes(
    host_repo: &Path,
    canonical_host: &Path,
    foreign_worktrees: &[OsString],
) -> anyhow::Result<Vec<OsString>> {
    use std::os::unix::ffi::OsStrExt;
    let output = host_git_command(host_repo)
        .args(["worktree", "list", "--porcelain", "-z"])
        .output()?;
    if !output.status.success() {
        anyhow::bail!(
            "git worktree list failed for host repository {}: {}",
            host_repo.display(),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    let mut patterns: Vec<OsString> = Vec::new();
    for record in output.stdout.split(|&byte| byte == b'\0') {
        let Some(path_bytes) = record.strip_prefix(b"worktree ") else {
            continue;
        };
        if path_bytes.is_empty() {
            continue;
        }
        let wt_path = PathBuf::from(OsStr::from_bytes(path_bytes));
        // Stale (prunable) registrations whose paths no longer exist are
        // skipped; any other I/O error aborts the sync fail-closed.
        if let Err(err) = std::fs::symlink_metadata(&wt_path) {
            if err.kind() == std::io::ErrorKind::NotFound {
                continue;
            }
            return Err(anyhow::anyhow!(
                "failed to stat registered worktree {}: {err}",
                wt_path.display()
            ));
        }
        let canonical = std::fs::canonicalize(&wt_path).map_err(|err| {
            anyhow::anyhow!(
                "failed to canonicalize registered worktree {}: {err}",
                wt_path.display()
            )
        })?;
        // Only roots strictly inside this checkout need excluding; the checkout
        // itself and worktrees outside it are left alone.
        if canonical == canonical_host || !canonical.starts_with(canonical_host) {
            continue;
        }
        let Ok(relative) = canonical.strip_prefix(canonical_host) else {
            continue;
        };
        let pattern = anchored_rsync_pattern(relative);
        if !patterns.contains(&pattern) {
            patterns.push(pattern);
        }
    }
    // Also exclude unregistered nested checkouts: linked worktrees of a
    // DIFFERENT repository placed inside this working tree as untracked or
    // ignored directories, which `git worktree list` never reports.
    for pattern in foreign_worktrees {
        if !patterns.contains(pattern) {
            patterns.push(pattern.clone());
        }
    }
    patterns.sort();
    Ok(patterns)
}

/// Maximum size allowed for an untracked gitignored path during host-to-guest
/// working-tree rsync. Larger gitignored entries (for example `artifacts/` or
/// `data/` holding gigabytes of local SQLite databases or datasets) are
/// excluded so they cannot exhaust the bounded Lima guest VM disk.
#[cfg(target_os = "macos")]
const MAX_SYNCED_GITIGNORED_BYTES: u64 = 64 * 1024 * 1024;

/// Whether the content rsync would transfer from `rel` exceeds `limit` bytes.
///
/// Statically excluded subtrees are never transferred, so they do not count: a
/// small ignored directory is not dropped because of the `node_modules` inside
/// it. Symlinks are never followed and count as empty. An unreadable entry does
/// not count either; rsync itself reports it and fails the sync.
#[cfg(target_os = "macos")]
fn path_exceeds_size_limit(host_repo: &Path, rel: &Path, limit: u64) -> bool {
    let mut stack = vec![rel.to_path_buf()];
    let mut total: u64 = 0;
    while let Some(rel) = stack.pop() {
        if statically_excluded_dir(&rel) {
            continue;
        }
        let path = host_repo.join(&rel);
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.is_file() {
            total = total.saturating_add(meta.len());
            if total > limit {
                return true;
            }
        } else if meta.is_dir() {
            if let Ok(entries) = std::fs::read_dir(&path) {
                stack.extend(entries.flatten().map(|entry| rel.join(entry.file_name())));
            }
        }
    }
    false
}

/// Collect anchored rsync exclude patterns for oversized untracked gitignored
/// paths in `host_repo` (exceeding `max_bytes`).
///
/// Small gitignored files and directories continue to sync (preserving existing
/// working-tree sync contracts), while multi-gigabyte ignored directories such
/// as local artifacts or raw datasets are excluded before exhausting the Lima
/// guest VM disk. Tracked files and plain (non-ignored) untracked files are
/// never excluded because `--others --ignored` lists only untracked ignored
/// entries.
#[cfg(target_os = "macos")]
fn gitignored_rsync_excludes(host_repo: &Path, max_bytes: u64) -> anyhow::Result<Vec<OsString>> {
    use std::os::unix::ffi::OsStrExt;

    let output = host_git_command(host_repo)
        .args([
            "--no-optional-locks",
            "-c",
            "core.quotePath=false",
            "ls-files",
            "--others",
            "--ignored",
            "--exclude-standard",
            "--directory",
            "-z",
        ])
        .output()?;
    if !output.status.success() {
        anyhow::bail!(
            "failed to list gitignored paths in {}: {}",
            host_repo.display(),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    let mut patterns = Vec::new();
    for raw in output.stdout.split(|b| *b == 0) {
        if raw.is_empty() {
            continue;
        }
        let trimmed = raw.strip_suffix(b"/").unwrap_or(raw);
        if trimmed.is_empty() {
            continue;
        }
        let rel = Path::new(OsStr::from_bytes(trimmed));
        if statically_excluded_dir(rel) {
            continue;
        }
        if !path_exceeds_size_limit(host_repo, rel, max_bytes) {
            continue;
        }
        patterns.push(anchored_rsync_pattern(rel));
    }
    patterns.sort();
    patterns.dedup();
    Ok(patterns)
}

/// Anchored rsync patterns for every Git-tracked `.agents/external/<entry>`. The
/// guest checkout owns those, so the sync must not delete them and leave the guest
/// primary dirty.
#[cfg(target_os = "macos")]
fn tracked_external_rsync_patterns(host_repo: &Path) -> anyhow::Result<Vec<OsString>> {
    use std::os::unix::ffi::OsStrExt;

    let output = host_git_command(host_repo)
        .args(["--no-optional-locks", "ls-files", "-z", "--"])
        .arg(format!(":(glob)**/{RSYNC_HIDDEN_EXTERNAL}/**"))
        .output()?;
    if !output.status.success() {
        anyhow::bail!(
            "failed to list tracked {RSYNC_HIDDEN_EXTERNAL} paths in {}: {}",
            host_repo.display(),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    let mut patterns = std::collections::BTreeSet::new();
    for raw in output.stdout.split(|byte| *byte == 0) {
        let entry = Path::new(OsStr::from_bytes(raw)).ancestors().find(|path| {
            path.parent()
                .is_some_and(|parent| parent.ends_with(RSYNC_HIDDEN_EXTERNAL))
        });
        if let Some(entry) = entry {
            patterns.insert(anchored_rsync_pattern(entry));
        }
    }
    Ok(patterns.into_iter().collect())
}

/// Bound on symlink expansions while resolving one link, matching the kernel's.
#[cfg(target_os = "macos")]
const MAX_SYMLINK_EXPANSIONS: usize = 40;

/// Whether the symlink at `link` (repository-relative) leads somewhere the guest
/// mirror cannot provide: an absolute host path, a path outside the repository,
/// an excluded path, or a symlink loop.
///
/// The target is resolved one component at a time with `lstat` and `readlink`,
/// so nothing outside the repository is ever inspected. A link that merely
/// dangles inside the repository is mirrored unchanged, exactly as on the host.
#[cfg(target_os = "macos")]
fn symlink_leaves_mirror(
    host_repo: &Path,
    link: &Path,
    excluded: &std::collections::BTreeSet<OsString>,
) -> anyhow::Result<bool> {
    use std::path::Component;

    let mut resolved = PathBuf::new();
    let mut pending: Vec<OsString> = link
        .iter()
        .rev()
        .map(std::ffi::OsStr::to_os_string)
        .collect();
    let mut expansions = 0;
    while let Some(component) = pending.pop() {
        match Path::new(&component).components().next() {
            Some(Component::Normal(name)) => resolved.push(name),
            Some(Component::ParentDir) => {
                if !resolved.pop() {
                    return Ok(true);
                }
                continue;
            }
            Some(Component::RootDir | Component::Prefix(_)) => return Ok(true),
            Some(Component::CurDir) | None => continue,
        }
        if statically_excluded_dir(&resolved)
            || excluded.contains(&anchored_rsync_pattern(&resolved))
        {
            return Ok(true);
        }
        let path = host_repo.join(&resolved);
        let metadata = match std::fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                // Nothing exists here, but the remaining components may still
                // name an excluded path or climb out of the repository.
                continue;
            }
            Err(err) => {
                return Err(anyhow::anyhow!(
                    "failed to inspect symlink target {}: {err}",
                    path.display()
                ))
            }
        };
        if !metadata.file_type().is_symlink() {
            continue;
        }
        expansions += 1;
        if expansions > MAX_SYMLINK_EXPANSIONS {
            return Ok(true);
        }
        let target = std::fs::read_link(&path)
            .map_err(|err| anyhow::anyhow!("failed to read symlink {}: {err}", path.display()))?;
        resolved.pop();
        pending.extend(
            target
                .components()
                .rev()
                .map(|component| component.as_os_str().to_os_string()),
        );
    }
    Ok(false)
}

/// Resolve ignored paths through host Git, then hide those whose effective rule
/// comes from info/exclude or core.excludesFile. Those sources are not mirrored;
/// small paths ignored by working-tree .gitignore files keep their sync behavior.
#[cfg(target_os = "macos")]
fn host_only_ignored_rsync_patterns(host_repo: &Path) -> anyhow::Result<Vec<OsString>> {
    use std::io::Write;
    use std::os::unix::ffi::OsStrExt;

    let listing = host_git_command(host_repo)
        .args([
            "ls-files",
            "--others",
            "--ignored",
            "--exclude-standard",
            "--directory",
            "-z",
        ])
        .output()?;
    if !listing.status.success() {
        anyhow::bail!("failed to list host-ignored paths for mirror sync");
    }
    if listing.stdout.is_empty() {
        return Ok(Vec::new());
    }
    // Omitted ignore files may carry negations that keep real changes visible.
    // Only add these hide rules for clean hosts; dirty hosts retain the existing
    // filters and ignore files, including for additions staged in the host index.
    let status = host_git_command(host_repo)
        .args(["status", "--porcelain=v1", "--untracked-files=normal", "-z"])
        .output()?;
    if !status.status.success() {
        anyhow::bail!("failed to check host cleanliness for mirror sync");
    }
    if !status.stdout.is_empty() {
        return Ok(Vec::new());
    }
    let mut check = host_git_command(host_repo);
    // Normalize an explicitly configured global source to an absolute path so
    // a relative core.excludesFile named .gitignore cannot be mistaken for a
    // working-tree ignore file in check-ignore's source field.
    let global = host_git_command(host_repo)
        .args(["config", "--path", "-z", "--get", "core.excludesFile"])
        .output()?;
    if global.status.success() {
        let path = global.stdout.strip_suffix(b"\0").unwrap_or(&global.stdout);
        if !path.is_empty() {
            let mut override_arg = OsString::from("core.excludesFile=");
            override_arg.push(host_repo.join(OsStr::from_bytes(path)));
            check.arg("-c").arg(override_arg);
        }
    } else if global.status.code() != Some(1) {
        anyhow::bail!("failed to resolve host core.excludesFile for mirror sync");
    }
    let mut child = check
        .args(["check-ignore", "--verbose", "-z", "--stdin"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| anyhow::anyhow!("missing check-ignore stdin"))?;
    // Drain output while feeding input: verbose output can exceed pipe capacity.
    let output = std::thread::scope(|scope| -> anyhow::Result<_> {
        let writer = scope.spawn(move || stdin.write_all(&listing.stdout));
        let output = child.wait_with_output()?;
        writer
            .join()
            .map_err(|_| anyhow::anyhow!("host ignore writer panicked"))??;
        Ok(output)
    })?;
    if !output.status.success() && output.status.code() != Some(1) {
        anyhow::bail!("failed to classify host-ignored paths for mirror sync");
    }
    let mut hidden = std::collections::BTreeSet::new();
    let mut dependent = Vec::new();
    let bytes = output.stdout.strip_suffix(b"\0").unwrap_or(&output.stdout);
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    let fields: Vec<_> = bytes.split(|&b| b == 0).collect();
    if fields.len() % 4 != 0 {
        anyhow::bail!("malformed host check-ignore output");
    }
    for record in fields.chunks_exact(4) {
        // A rule changed between the two Git reads may now unignore a path.
        if record[2].starts_with(b"!") {
            continue;
        }
        let source = Path::new(OsStr::from_bytes(record[0]));
        let path = record[3].strip_suffix(b"/").unwrap_or(record[3]);
        let path = Path::new(OsStr::from_bytes(path));
        if !path.as_os_str().is_empty() && !statically_excluded_dir(path) {
            if !source.is_absolute() && source.file_name() == Some(OsStr::new(".gitignore")) {
                dependent.push((source.to_path_buf(), path.to_path_buf()));
            } else {
                hidden.insert(path.to_path_buf());
            }
        }
    }
    // An ignored .gitignore can itself be omitted. Hide its dependent paths
    // too, including chains of nested ignore files, until the set is stable.
    loop {
        let before = hidden.len();
        for (source, path) in &dependent {
            if source.ancestors().any(|ancestor| hidden.contains(ancestor)) {
                hidden.insert(path.clone());
            }
        }
        if hidden.len() == before {
            break;
        }
    }
    Ok(hidden
        .iter()
        .map(|path| anchored_rsync_pattern(path))
        .collect())
}

/// Assemble the full rsync filter argument list for one working-tree sync. This
/// is the only place that decides what the guest mirror receives:
///
/// - excludes (host copy skipped, guest copy protected from `--delete`): the
///   base patterns, nested worktree roots and oversized gitignored paths;
/// - hide rules (host copy skipped, stale guest copy deleted): `.agents/external`,
///   host-only ignored paths, and every untracked symlink whose target the guest
///   cannot provide.
///
/// Tracked paths are never hidden by the symlink rule, because the guest checkout
/// materializes them and deleting one would leave the guest primary dirty.
#[cfg(target_os = "macos")]
fn rsync_exclude_args(host_repo: &Path) -> anyhow::Result<Vec<OsString>> {
    fn rule(prefix: &str, pattern: &OsStr) -> OsString {
        let mut arg = OsString::from(prefix);
        arg.push(pattern);
        arg
    }

    let canonical_host = std::fs::canonicalize(host_repo).map_err(|err| {
        anyhow::anyhow!(
            "failed to canonicalize host repository {}: {err}",
            host_repo.display()
        )
    })?;
    let untracked = scan_untracked_tree(host_repo, &canonical_host)?;
    let mut args: Vec<OsString> = RSYNC_BASE_EXCLUDES
        .iter()
        .map(|pattern| rule("--exclude=", OsStr::new(pattern)))
        .collect();
    args.push(rule("--filter=H ", OsStr::new(RSYNC_HIDDEN_EXTERNAL)));
    for pattern in tracked_external_rsync_patterns(host_repo)? {
        args.push(rule("--filter=P ", &pattern));
    }
    let mut excluded = std::collections::BTreeSet::<OsString>::new();
    let nested =
        nested_worktree_rsync_excludes(host_repo, &canonical_host, &untracked.foreign_worktrees)?;
    let host_only: std::collections::BTreeSet<_> = host_only_ignored_rsync_patterns(host_repo)?
        .into_iter()
        .collect();
    // Host-only ignores must also remove stale oversized copies. Static and
    // nested-worktree protections remain ahead of these sender-only hide rules.
    let oversized = gitignored_rsync_excludes(host_repo, MAX_SYNCED_GITIGNORED_BYTES)?
        .into_iter()
        .filter(|pattern| !host_only.contains(pattern));
    for pattern in nested.into_iter().chain(oversized) {
        if !excluded.contains(&pattern) {
            args.push(rule("--exclude=", &pattern));
            excluded.insert(pattern);
        }
    }
    for pattern in host_only {
        args.push(rule("--filter=H ", &pattern));
    }
    for link in &untracked.symlinks {
        // Everything beneath an excluded path is already skipped.
        if link
            .ancestors()
            .any(|ancestor| excluded.contains(&anchored_rsync_pattern(ancestor)))
        {
            continue;
        }
        if symlink_leaves_mirror(&canonical_host, link, &excluded)? {
            args.push(rule("--filter=H ", &anchored_rsync_pattern(link)));
        }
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
///    commits or refs. The history transfer / guard runs immediately after
///    `git init`, before any guest config write, so a rejected sync never
///    mutates the guest mirror's configuration.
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

    // Transfer history (or run the unborn-host guard) BEFORE any guest config
    // write, so a sync rejected by the fetch or the guard never mutates the
    // guest mirror's configuration.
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
            // guest mirror already contains commits or refs (or is not a valid
            // repo).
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

    // Sync only working tree files; Git metadata (case-insensitively), `.mars`
    // & friends, and registered nested worktree roots are completely excluded.
    let exclude_args = rsync_exclude_args(host_repo)?;
    let ssh_cmd = format!(
        "ssh -F {} -o BatchMode=yes",
        shell_quote(&ssh_config.to_string_lossy())
    );
    // Build the rsync source argument from raw path bytes (no lossy UTF-8
    // conversion): strip any trailing slashes and append exactly one, so
    // arbitrary non-UTF-8 host paths are passed to rsync byte-for-byte.
    let src = rsync_source_arg(host_repo);
    let dst = format!("lima-{vm_name}:{guest_repo}/");
    let rsync_status = std::process::Command::new("rsync")
        .args(["-a", "--delete", "--chmod=go-w"])
        .args(&exclude_args)
        .args(["-e", &ssh_cmd, "--"])
        .arg(&src)
        .arg(&dst)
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
        let main_hash = sha256_hex(main.as_os_str().as_encoded_bytes());
        let linked_hash = sha256_hex(linked.as_os_str().as_encoded_bytes());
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

    #[cfg(target_os = "macos")]
    #[test]
    fn rsync_omits_host_only_ignores_without_hiding_real_changes_or_mutating_guest_git() {
        let temp = tempfile::tempdir().expect("tempdir");
        let repo = temp.path().join("repo");
        let guest = temp.path().join("guest");
        for dir in ["private", "small", ".claude", ".agents"] {
            std::fs::create_dir_all(repo.join(dir)).expect("host dirs");
        }
        std::fs::create_dir_all(&guest).expect("guest dir");
        run_git(&repo, &["init", "-q", "-b", "main"]);
        std::fs::write(repo.join(".gitignore"), "/small/\n!/info-negated\n").expect("gitignore");
        // A relative global source named .gitignore must not be confused with
        // a working-tree ignore source. Its root anchors apply globally.
        std::fs::write(repo.join("private/.gitignore"), "/global-only\n*.local\n")
            .expect("global ignores");
        std::fs::write(repo.join("tracked.local"), "tracked\n").expect("tracked");
        run_git(&repo, &["add", "."]);
        run_git(&repo, &["commit", "-q", "-m", "init"]);
        run_git(
            &repo,
            &["config", "core.excludesFile", "private/.gitignore"],
        );
        run_git(&repo, &["config", "core.ignoreCase", "true"]);
        std::fs::write(
            repo.join(".git/info/exclude"),
            "/agents.md\n/.claude/skills\n/.agents\n/info-negated\n",
        )
        .expect("info excludes");
        for file in [
            "AGENTS.md",
            "global-only",
            "odd[1].local",
            "line\nbreak.local",
            "small/note.txt",
            ".agents/settings",
        ] {
            std::fs::write(repo.join(file), "ignored\n").expect("ignored file");
        }
        std::os::unix::fs::symlink("../tracked.local", repo.join(".claude/skills")).expect("link");
        std::fs::File::create(repo.join("oversized.local"))
            .expect("sparse ignored file")
            .set_len(MAX_SYNCED_GITIGNORED_BYTES + 1)
            .expect("set sparse file length");
        run_git(&guest, &["init", "-q"]);
        let head = resolve_host_head_oid(&repo).expect("head").expect("commit");
        run_guest_fetch_script(
            &guest_fetch_script(
                guest.to_str().expect("utf8"),
                temp.path().join("host.bundle").to_str().expect("utf8"),
                &head,
            ),
            &create_host_bundle(&repo).expect("bundle"),
        );
        run_git(&guest, &["config", "core.ignoreCase", "false"]);
        std::fs::write(
            guest.join(".git/info/exclude"),
            "# guest-owned\n/.agents/storage\n",
        )
        .expect("guest excludes");
        let config = std::fs::read(guest.join(".git/config")).expect("config");
        let info = std::fs::read(guest.join(".git/info/exclude")).expect("info");
        // Seed stale content from an older mirror, alongside protected state.
        std::fs::create_dir_all(guest.join(".agents/storage")).expect("guest state dir");
        std::fs::write(guest.join(".agents/storage/state"), "guest state").expect("guest state");
        for file in [
            "AGENTS.md",
            "global-only",
            "odd[1].local",
            "line\nbreak.local",
            "oversized.local",
            ".agents/settings",
        ] {
            std::fs::write(guest.join(file), "stale\n").expect("stale mirror file");
        }
        let sync = || {
            let status = std::process::Command::new("rsync")
                .args(["-a", "--delete", "--chmod=go-w"])
                .args(rsync_exclude_args(&repo).expect("exclude args"))
                .arg("--")
                .arg(rsync_source_arg(&repo))
                .arg(&guest)
                .status()
                .expect("rsync");
            assert!(status.success());
        };
        let status = |path: &Path| {
            run_git(path, &["status", "--porcelain=v1", "--untracked-files=all"]).stdout
        };
        assert!(status(&repo).is_empty());
        assert!(!status(&guest).is_empty(), "reproduce stale dirty mirror");
        for _ in 0..2 {
            sync();
            assert!(status(&guest).is_empty());
            for omitted in [
                "AGENTS.md",
                "global-only",
                "odd[1].local",
                "line\nbreak.local",
                "oversized.local",
                ".claude/skills",
                ".agents/settings",
            ] {
                assert!(guest.join(omitted).symlink_metadata().is_err(), "{omitted}");
            }
            assert!(
                guest.join("small/note.txt").is_file(),
                "small .gitignore files still sync"
            );
            assert!(
                guest.join("tracked.local").is_file(),
                "tracked files are never hidden"
            );
            assert!(
                guest.join(".agents/storage/state").is_file(),
                "guest state stays protected"
            );
            assert_eq!(
                std::fs::read(guest.join(".git/config")).expect("config"),
                config
            );
            assert_eq!(
                std::fs::read(guest.join(".git/info/exclude")).expect("info"),
                info
            );
        }
        for file in ["real [1].txt", "info-negated"] {
            std::fs::write(repo.join(file), "untracked\n").expect("untracked");
        }
        std::fs::write(repo.join("tracked.local"), "modified\n").expect("modified");
        sync();
        assert!(!status(&repo).is_empty());
        assert!(!status(&guest).is_empty());
        let dirty = String::from_utf8(status(&guest)).expect("utf8");
        assert!(dirty.contains(" M tracked.local"));
        assert!(dirty.contains("real [1].txt"));
        assert!(dirty.contains("info-negated"));
        // Changed host rules take effect without guest metadata updates.
        for file in ["real [1].txt", "info-negated"] {
            std::fs::remove_file(repo.join(file)).expect("remove fixture untracked file");
        }
        std::fs::write(repo.join("tracked.local"), "tracked\n")
            .expect("restore fixture tracked file");
        sync();
        assert!(status(&repo).is_empty());
        assert!(status(&guest).is_empty());
        std::fs::write(repo.join(".git/info/exclude"), "").expect("clear info excludes");
        sync();
        assert!(guest.join("AGENTS.md").is_file());
        assert!(String::from_utf8(status(&guest))
            .expect("utf8")
            .contains("AGENTS.md"));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn rsync_omits_dependencies_of_hidden_untracked_gitignore_files() {
        let temp = tempfile::tempdir().expect("tempdir");
        let repo = temp.path().join("repo");
        for dir in ["cache", "nested"] {
            std::fs::create_dir_all(repo.join(dir)).expect("host dirs");
        }
        run_git(&repo, &["init", "-q", "-b", "main"]);
        run_git(&repo, &["config", "core.excludesFile", "/dev/null"]);
        run_git(&repo, &["commit", "-q", "--allow-empty", "-m", "init"]);
        std::fs::write(repo.join(".git/info/exclude"), "/.gitignore\n").expect("host exclude");
        std::fs::write(repo.join(".gitignore"), "/cache/\n/nested/.gitignore\n")
            .expect("ignored root ignore");
        std::fs::write(repo.join("nested/.gitignore"), "/note.txt\n").expect("dependent ignore");
        for file in ["cache/note.txt", "nested/note.txt"] {
            std::fs::write(repo.join(file), "ignored\n").expect("ignored file");
        }
        assert!(run_git(&repo, &["status", "--porcelain"]).stdout.is_empty());
        for name in ["stale", "fresh"] {
            let guest = temp.path().join(name);
            run_git(
                temp.path(),
                &[
                    "clone",
                    "-q",
                    "--",
                    repo.to_str().expect("utf8"),
                    guest.to_str().expect("utf8"),
                ],
            );
            if name == "stale" {
                for dir in ["cache", "nested"] {
                    std::fs::create_dir_all(guest.join(dir)).expect("stale dirs");
                }
                for file in [
                    ".gitignore",
                    "nested/.gitignore",
                    "cache/note.txt",
                    "nested/note.txt",
                ] {
                    std::fs::write(guest.join(file), "stale\n").expect("stale file");
                }
                assert!(!run_git(&guest, &["status", "--porcelain"])
                    .stdout
                    .is_empty());
            }
            let status = std::process::Command::new("rsync")
                .args(["-a", "--delete", "--chmod=go-w"])
                .args(rsync_exclude_args(&repo).expect("exclude args"))
                .arg("--")
                .arg(rsync_source_arg(&repo))
                .arg(&guest)
                .status()
                .expect("rsync");
            assert!(status.success());
            assert!(run_git(&guest, &["status", "--porcelain"])
                .stdout
                .is_empty());
            for file in [
                ".gitignore",
                "nested/.gitignore",
                "cache/note.txt",
                "nested/note.txt",
            ] {
                assert!(
                    !guest.join(file).exists(),
                    "dependent {file} must be omitted"
                );
            }
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn rsync_retains_negated_real_untracked_files_when_the_ignore_source_is_host_ignored() {
        let temp = tempfile::tempdir().expect("tempdir");
        let repo = temp.path().join("repo");
        let guest = temp.path().join("guest");
        std::fs::create_dir_all(repo.join("nested")).expect("host dir");
        run_git(&repo, &["init", "-q", "-b", "main"]);
        run_git(&repo, &["config", "core.excludesFile", "/dev/null"]);
        std::fs::write(repo.join(".gitignore"), "*.tmp\n").expect("tracked ignore");
        run_git(&repo, &["add", ".gitignore"]);
        run_git(&repo, &["commit", "-q", "-m", "init"]);
        run_git(
            temp.path(),
            &[
                "clone",
                "-q",
                "--",
                repo.to_str().expect("utf8"),
                guest.to_str().expect("utf8"),
            ],
        );
        std::fs::write(repo.join(".git/info/exclude"), "/nested/.gitignore\n")
            .expect("host exclude");
        std::fs::write(repo.join("nested/.gitignore"), "!real.tmp\n").expect("negation");
        std::fs::write(repo.join("nested/real.tmp"), "real untracked\n").expect("real file");
        assert_eq!(
            run_git(&repo, &["status", "--porcelain", "--untracked-files=all"]).stdout,
            b"?? nested/real.tmp\n"
        );
        assert!(host_only_ignored_rsync_patterns(&repo)
            .expect("patterns")
            .is_empty());
        let status = std::process::Command::new("rsync")
            .args(["-a", "--delete", "--chmod=go-w"])
            .args(rsync_exclude_args(&repo).expect("exclude args"))
            .arg("--")
            .arg(rsync_source_arg(&repo))
            .arg(&guest)
            .status()
            .expect("rsync");
        assert!(status.success());
        let dirty = run_git(&guest, &["status", "--porcelain", "--untracked-files=all"]);
        assert!(String::from_utf8(dirty.stdout)
            .expect("utf8")
            .contains("?? nested/real.tmp"));
        assert!(
            guest.join("nested/.gitignore").is_file(),
            "preserve the negation source"
        );
        // Host-index additions are absent from the guest's HEAD/index. They
        // must not lose their negation source simply because --others is empty.
        run_git(&repo, &["add", "-f", "nested/real.tmp"]);
        assert!(host_only_ignored_rsync_patterns(&repo)
            .expect("patterns")
            .is_empty());
        let status = std::process::Command::new("rsync")
            .args(["-a", "--delete", "--chmod=go-w"])
            .args(rsync_exclude_args(&repo).expect("exclude args"))
            .arg("--")
            .arg(rsync_source_arg(&repo))
            .arg(&guest)
            .status()
            .expect("rsync after staging");
        assert!(status.success());
        assert!(String::from_utf8(
            run_git(&guest, &["status", "--porcelain", "--untracked-files=all"]).stdout
        )
        .expect("utf8")
        .contains("?? nested/real.tmp"));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn host_only_ignored_paths_honor_linked_worktrees_global_includes_and_xdg_defaults() {
        const CHILD: &str = "MARS_TEST_HOST_IGNORED_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let temp = tempfile::tempdir().expect("tempdir");
            let mut cmd = std::process::Command::new(std::env::current_exe().expect("test binary"));
            sanitize_git_env(&mut cmd);
            let status = cmd.args(["--exact", "macos_vm_bridge::tests::host_only_ignored_paths_honor_linked_worktrees_global_includes_and_xdg_defaults"])
                .env(CHILD, "1").env("HOME", temp.path())
                .env("GIT_CONFIG_GLOBAL", temp.path().join(".gitconfig"))
                .env("XDG_CONFIG_HOME", temp.path().join("xdg"))
                .env("GIT_CONFIG_NOSYSTEM", "1").status().expect("isolated child");
            assert!(status.success());
            return;
        }
        let home = PathBuf::from(std::env::var_os("HOME").expect("fixture home"));
        let repo = home.join("repo");
        let linked = home.join("linked");
        std::fs::create_dir_all(&repo).expect("repo");
        run_git(&repo, &["init", "-q", "-b", "main"]);
        run_git(&repo, &["commit", "-q", "--allow-empty", "-m", "init"]);
        run_git(
            &repo,
            &[
                "worktree",
                "add",
                "-q",
                "-b",
                "linked",
                linked.to_str().expect("utf8"),
            ],
        );
        std::fs::write(repo.join(".git/info/exclude"), "/AGENTS.md\n").expect("info");
        let xdg = home.join("xdg/git");
        std::fs::create_dir_all(&xdg).expect("XDG dir");
        std::fs::write(xdg.join("ignore"), "/xdg-only\n").expect("XDG ignores");
        for root in [&repo, &linked] {
            for file in ["AGENTS.md", "xdg-only"] {
                std::fs::write(root.join(file), "content\n").expect("file");
            }
            assert_eq!(
                host_only_ignored_rsync_patterns(root).expect("patterns"),
                ["/AGENTS.md", "/xdg-only"].map(OsString::from)
            );
        }
        std::fs::write(
            home.join(".gitconfig"),
            "[include]\npath = included.config\n",
        )
        .expect("global config");
        std::fs::write(
            home.join("included.config"),
            "[core]\nexcludesFile = ~/custom-ignore\n",
        )
        .expect("include");
        std::fs::write(home.join("custom-ignore"), "/custom-only\n").expect("custom ignores");
        for root in [&repo, &linked] {
            std::fs::remove_file(root.join("xdg-only")).expect("remove old fixture ignore");
            std::fs::write(root.join("custom-only"), "content\n").expect("custom ignored file");
        }
        assert_eq!(
            host_only_ignored_rsync_patterns(&linked).expect("patterns"),
            ["/AGENTS.md", "/custom-only"].map(OsString::from)
        );
        run_git(&repo, &["config", "core.excludesFile", ""]);
        std::fs::remove_file(linked.join("custom-only")).expect("remove custom ignored fixture");
        assert_eq!(
            host_only_ignored_rsync_patterns(&linked).expect("patterns"),
            [OsString::from("/AGENTS.md")]
        );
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
    fn copy_dir_all(src: &Path, dst: &Path) {
        std::fs::create_dir_all(dst).expect("create copy target");
        for entry in std::fs::read_dir(src).expect("read source dir") {
            let entry = entry.expect("dir entry");
            let target = dst.join(entry.file_name());
            if entry.file_type().expect("file type").is_dir() {
                copy_dir_all(&entry.path(), &target);
            } else {
                std::fs::copy(entry.path(), &target).expect("copy file");
            }
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn verify_host_git_repo_root_rejects_detached_or_forged_common_dir_fail_closed() {
        let temp = tempfile::tempdir().expect("tempdir");

        // Ordinary .git directory whose `commondir` file detaches the common
        // dir to a foreign repository. Git itself resolves this checkout, but
        // the common dir (every ref and object) no longer belongs to it.
        let repo = temp.path().join("repo");
        std::fs::create_dir_all(&repo).expect("create repo dir");
        run_git(&repo, &["init", "-q", "-b", "main"]);
        run_git(&repo, &["commit", "-q", "--allow-empty", "-m", "A"]);
        let foreign_common = temp.path().join("foreign-common");
        std::fs::create_dir_all(&foreign_common).expect("create foreign common dir");
        run_git(&foreign_common, &["init", "-q", "--bare"]);
        std::fs::write(
            repo.join(".git").join("commondir"),
            format!("{}\n", foreign_common.display()),
        )
        .expect("write foreign commondir");
        assert!(
            verify_host_git_repo_root(&repo).is_err(),
            "ordinary .git dir with a foreign commondir must be rejected fail-closed"
        );

        // Forged linked worktree: admin dir copied OUTSIDE <common>/worktrees,
        // with a backpointer naming the forged checkout and a commondir file
        // naming the victim's common dir. Git resolves this checkout, but the
        // admin dir is not bound to the common dir's worktrees directory.
        let victim = temp.path().join("victim");
        std::fs::create_dir_all(&victim).expect("create victim dir");
        run_git(&victim, &["init", "-q", "-b", "main"]);
        run_git(&victim, &["commit", "-q", "--allow-empty", "-m", "A"]);
        let real_wt = temp.path().join("real-wt");
        run_git(
            &victim,
            &[
                "worktree",
                "add",
                "-q",
                "-b",
                "rw",
                real_wt.to_str().expect("utf8 path"),
            ],
        );
        let gitfile = std::fs::read_to_string(real_wt.join(".git")).expect("read gitfile");
        let admin_dir = gitfile
            .trim()
            .strip_prefix("gitdir: ")
            .expect("gitdir prefix");
        let foreign_admin = temp.path().join("foreign-admin");
        copy_dir_all(Path::new(admin_dir), &foreign_admin);
        let forged = temp.path().join("forged-wt");
        std::fs::create_dir_all(&forged).expect("create forged dir");
        std::fs::write(
            forged.join(".git"),
            format!("gitdir: {}\n", foreign_admin.display()),
        )
        .expect("write forged gitfile");
        std::fs::write(
            foreign_admin.join("gitdir"),
            format!("{}\n", forged.join(".git").display()),
        )
        .expect("write forged backpointer");
        std::fs::write(
            foreign_admin.join("commondir"),
            format!("{}\n", victim.join(".git").display()),
        )
        .expect("write forged commondir");
        assert!(
            verify_host_git_repo_root(&forged).is_err(),
            "linked worktree whose git dir is not under <common>/worktrees must be rejected fail-closed"
        );

        // Positive control: the genuine linked worktree still verifies.
        verify_host_git_repo_root(&real_wt).expect("genuine linked worktree verifies");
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
        // Child entry point: when the sentinel is set, this process was spawned
        // by the parent branch below with planted HOME and GIT_CONFIG_GLOBAL
        // visible ONLY in this child's environment. Run the full test body here
        // so the parallel test runner's process-wide env is never mutated.
        if std::env::var_os("MARS_TEST_ISOLATED_CONFIG_CHILD").is_some() {
            run_read_host_repo_config_isolated_body();
            return;
        }

        // Parent: plant a global config and a fake HOME, then spawn a child
        // process (this same test binary, exact test filter) with those env
        // vars set ONLY on the child Command. Sibling tests running in parallel
        // in this process never observe the mutated environment.
        let temp = tempfile::tempdir().expect("tempdir");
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

        let status = std::process::Command::new(std::env::current_exe().expect("current exe"))
            .args([
                "--exact",
                "macos_vm_bridge::tests::read_host_repo_config_honors_worktree_config_without_leaking_global",
                "--nocapture",
            ])
            .env("MARS_TEST_ISOLATED_CONFIG_CHILD", "1")
            .env("HOME", &fake_home)
            .env("GIT_CONFIG_GLOBAL", &global_config)
            .status()
            .expect("spawn isolated child");
        assert!(
            status.success(),
            "isolated child process must pass all assertions: {status}"
        );
    }

    /// Test body for `read_host_repo_config_honors_worktree_config_without_leaking_global`,
    /// executed inside a child process whose `HOME` and `GIT_CONFIG_GLOBAL` point
    /// at planted fixture files. The production `read_host_repo_config` under test
    /// is completely unmodified; only the child's environment carries the planted
    /// global config.
    #[cfg(target_os = "macos")]
    fn run_read_host_repo_config_isolated_body() {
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

        // Global-config isolation: this child process was spawned with planted
        // HOME and GIT_CONFIG_GLOBAL pointing at fixture files, so the code
        // under test provably runs with the planted config visible in its
        // environment. Prove the helper still reads only repository-local
        // config.
        let isolated = temp.path().join("isolated");
        std::fs::create_dir_all(&isolated).expect("create dir");
        run_git(&isolated, &["init", "-q", "-b", "main"]);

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
    fn read_host_repo_config_honors_bare_and_numeric_worktree_config_keys() {
        let temp = tempfile::tempdir().expect("tempdir");
        let repo = temp.path().join("repo");
        std::fs::create_dir_all(&repo).expect("create repo dir");
        run_git(&repo, &["init", "-q", "-b", "main"]);
        run_git(&repo, &["commit", "-q", "--allow-empty", "-m", "init"]);
        run_git(&repo, &["config", "user.name", "Shared Name"]);
        run_git(&repo, &["config", "user.email", "shared@example.com"]);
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

        // A bare `worktreeConfig` key (no value) must enable config.worktree,
        // exactly as Git's own boolean parser interprets it.
        let config_path = repo.join(".git").join("config");
        let mut config = std::fs::read_to_string(&config_path).expect("read config");
        config.push_str("[extensions]\n\tworktreeConfig\n");
        std::fs::write(&config_path, config).expect("write bare extension key");
        run_git(
            &worktree,
            &["config", "--worktree", "user.email", "wt@example.com"],
        );
        assert_eq!(
            read_host_repo_config(&worktree, "user.email").expect("read config"),
            Some("wt@example.com".to_string()),
            "bare worktreeConfig key must honor config.worktree"
        );
        assert_eq!(
            read_host_repo_config(&worktree, "user.name").expect("read config"),
            Some("Shared Name".to_string()),
            "shared config must still apply for keys absent from config.worktree"
        );

        // A numeric value of `2` must also be honored as true.
        run_git(
            &repo,
            &["config", "--local", "extensions.worktreeConfig", "2"],
        );
        run_git(&worktree, &["config", "--worktree", "user.name", "Wt Name"]);
        assert_eq!(
            read_host_repo_config(&worktree, "user.name").expect("read config"),
            Some("Wt Name".to_string()),
            "numeric worktreeConfig=2 must honor config.worktree"
        );

        // An explicit false disables config.worktree again.
        run_git(
            &repo,
            &["config", "--local", "extensions.worktreeConfig", "false"],
        );
        assert_eq!(
            read_host_repo_config(&worktree, "user.name").expect("read config"),
            Some("Shared Name".to_string()),
            "worktreeConfig=false must ignore config.worktree"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn read_host_repo_config_preserves_explicitly_empty_worktree_values() {
        let temp = tempfile::tempdir().expect("tempdir");
        let repo = temp.path().join("repo");
        std::fs::create_dir_all(&repo).expect("create repo dir");
        run_git(&repo, &["init", "-q", "-b", "main"]);
        run_git(&repo, &["commit", "-q", "--allow-empty", "-m", "init"]);
        run_git(&repo, &["config", "user.name", "Shared Name"]);
        run_git(&repo, &["config", "user.email", "shared@example.com"]);
        run_git(&repo, &["config", "extensions.worktreeConfig", "true"]);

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

        // Without a per-worktree override the shared value applies.
        assert_eq!(
            read_host_repo_config(&worktree, "user.name").expect("read config"),
            Some("Shared Name".to_string())
        );

        // An explicitly EMPTY per-worktree value is the effective identity
        // (Git itself lets it override the shared config in its default
        // scope), so it must collapse to None instead of falling back to the
        // shared value.
        run_git(&worktree, &["config", "--worktree", "user.name", ""]);
        let git_default_scope = run_git(
            &worktree,
            &["config", "--no-includes", "--get", "user.name"],
        );
        assert_eq!(
            String::from_utf8_lossy(&git_default_scope.stdout).trim(),
            "",
            "sanity: Git itself honors the empty per-worktree override"
        );
        assert_eq!(
            read_host_repo_config(&worktree, "user.name").expect("read config"),
            None,
            "an explicitly empty config.worktree value must not fall back to the shared value"
        );

        // Keys absent from config.worktree still fall back to the shared
        // config, and a non-empty per-worktree value still wins.
        assert_eq!(
            read_host_repo_config(&worktree, "user.email").expect("read config"),
            Some("shared@example.com".to_string())
        );
        run_git(
            &worktree,
            &["config", "--worktree", "user.email", "wt@example.com"],
        );
        assert_eq!(
            read_host_repo_config(&worktree, "user.email").expect("read config"),
            Some("wt@example.com".to_string())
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

        // A symbolic ref whose target EXISTS but does not resolve to a commit
        // (here: the branch ref points at a blob object) is not genuinely
        // unborn and must fail closed.
        let blob_pointed = temp.path().join("blob-pointed");
        std::fs::create_dir_all(&blob_pointed).expect("create dir");
        run_git(&blob_pointed, &["init", "-q", "-b", "main"]);
        std::fs::write(blob_pointed.join("f.txt"), "hello\n").expect("write file");
        let blob_oid = String::from_utf8_lossy(
            &run_git(&blob_pointed, &["hash-object", "-w", "f.txt"]).stdout,
        )
        .trim()
        .to_string();
        std::fs::write(
            blob_pointed
                .join(".git")
                .join("refs")
                .join("heads")
                .join("main"),
            format!("{blob_oid}\n"),
        )
        .expect("point branch ref at blob");
        assert!(
            resolve_host_head_oid(&blob_pointed).is_err(),
            "HEAD symref resolving to a non-commit object must fail closed"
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

        // A corrupt loose ref at HEAD's symbolic target is a hard error, not
        // an unborn branch.
        let corrupt_ref = temp.path().join("corrupt-ref");
        std::fs::create_dir_all(&corrupt_ref).expect("create dir");
        run_git(&corrupt_ref, &["init", "-q", "-b", "main"]);
        std::fs::write(
            corrupt_ref
                .join(".git")
                .join("refs")
                .join("heads")
                .join("main"),
            "garbage\n",
        )
        .expect("corrupt branch ref");
        assert!(
            resolve_host_head_oid(&corrupt_ref).is_err(),
            "corrupt ref at HEAD target must fail closed"
        );

        // A ref whose name contains non-UTF-8 bytes can exist in packed-refs
        // (those bytes are file content, not a filesystem name). HEAD points
        // at it and it points at a blob, so HEAD does not resolve to a commit.
        // The raw-byte symref must reach `git show-ref --exists` unchanged: a
        // lossy UTF-8 conversion would mangle the name into a nonexistent ref
        // and misclassify this broken checkout as an unborn branch (fail open).
        let non_utf8 = temp.path().join("non-utf8-ref");
        std::fs::create_dir_all(&non_utf8).expect("create dir");
        run_git(&non_utf8, &["init", "-q", "-b", "main"]);
        std::fs::write(non_utf8.join("f.txt"), "hello\n").expect("write file");
        let blob_oid =
            String::from_utf8_lossy(&run_git(&non_utf8, &["hash-object", "-w", "f.txt"]).stdout)
                .trim()
                .to_string();
        std::fs::write(
            non_utf8.join(".git").join("HEAD"),
            b"ref: refs/heads/m\xffain\n",
        )
        .expect("write HEAD with raw-byte refname");
        let mut packed =
            format!("# pack-refs with: peeled fully-peeled sorted \n{blob_oid} refs/heads/m")
                .into_bytes();
        packed.push(0xff);
        packed.extend_from_slice(b"ain\n");
        std::fs::write(non_utf8.join(".git").join("packed-refs"), &packed)
            .expect("write packed-refs with raw-byte refname");
        assert!(
            resolve_host_head_oid(&non_utf8).is_err(),
            "existing ref with a non-UTF-8 name must fail closed, not be misread as unborn"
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

        // An unborn HEAD branch while ANOTHER ref carries a commit must fail
        // closed: the mirror is not ref-less even though HEAD itself is unborn.
        let other_ref = temp.path().join("other-ref");
        std::fs::create_dir_all(&other_ref).expect("create dir");
        run_git(&other_ref, &["init", "-q", "-b", "main"]);
        run_git(&other_ref, &["commit", "-q", "--allow-empty", "-m", "A"]);
        run_git(&other_ref, &["symbolic-ref", "HEAD", "refs/heads/unborn"]);
        let status = guest_script_command(&guest_unborn_guard_script(
            other_ref.to_str().expect("utf8 path"),
        ))
        .status()
        .expect("run guard");
        assert!(
            !status.success(),
            "guest mirror with an unborn HEAD but a commit on another ref must fail the unborn guard"
        );

        // A detached HEAD pointing at a missing object must fail closed.
        let detached = temp.path().join("detached-missing");
        std::fs::create_dir_all(&detached).expect("create dir");
        run_git(&detached, &["init", "-q", "-b", "main"]);
        std::fs::write(
            detached.join(".git").join("HEAD"),
            "0123456789abcdef0123456789abcdef01234567\n",
        )
        .expect("write dangling HEAD");
        let status = guest_script_command(&guest_unborn_guard_script(
            detached.to_str().expect("utf8 path"),
        ))
        .status()
        .expect("run guard");
        assert!(
            !status.success(),
            "detached guest mirror HEAD with a missing object must fail the unborn guard"
        );

        // A BARE repository prints `false` from --is-inside-work-tree with
        // exit 0; the guard must reject it on the printed value, not the exit
        // status.
        let bare = temp.path().join("bare");
        run_git(
            temp.path(),
            &["init", "-q", "--bare", bare.to_str().expect("utf8 path")],
        );
        let status = guest_script_command(&guest_unborn_guard_script(
            bare.to_str().expect("utf8 path"),
        ))
        .status()
        .expect("run guard");
        assert!(
            !status.success(),
            "bare guest repository must fail the unborn guard"
        );

        // The `.git` directory of an unborn repository also prints `false`
        // from --is-inside-work-tree with exit 0 and must be rejected.
        let dot_git = unborn.join(".git");
        let status = guest_script_command(&guest_unborn_guard_script(
            dot_git.to_str().expect("utf8 path"),
        ))
        .status()
        .expect("run guard");
        assert!(
            !status.success(),
            "a .git directory must fail the unborn guard"
        );

        // A corrupt ref at HEAD's symbolic target is invalid ref state and
        // must fail closed.
        let corrupt_ref = temp.path().join("corrupt-ref");
        std::fs::create_dir_all(&corrupt_ref).expect("create dir");
        run_git(&corrupt_ref, &["init", "-q", "-b", "main"]);
        std::fs::write(
            corrupt_ref
                .join(".git")
                .join("refs")
                .join("heads")
                .join("main"),
            "garbage\n",
        )
        .expect("corrupt branch ref");
        let status = guest_script_command(&guest_unborn_guard_script(
            corrupt_ref.to_str().expect("utf8 path"),
        ))
        .status()
        .expect("run guard");
        assert!(
            !status.success(),
            "guest mirror with a corrupt ref must fail the unborn guard"
        );

        // A broken loose ref OUTSIDE HEAD's symbolic target: HEAD points at
        // the unborn `refs/heads/main` (which does not exist, so
        // `show-ref --exists` exits 2 and passes), but a corrupt
        // `.git/refs/heads/broken` makes `git for-each-ref` emit
        // `warning: ignoring broken ref ...` on stderr. Without `2>&1` that
        // warning would escape capture and the guard would fail OPEN; with
        // `2>&1` the captured output is non-empty and the guard fails closed.
        let broken_ref = temp.path().join("broken-ref-outside-head");
        std::fs::create_dir_all(&broken_ref).expect("create dir");
        run_git(&broken_ref, &["init", "-q", "-b", "main"]);
        std::fs::write(
            broken_ref
                .join(".git")
                .join("refs")
                .join("heads")
                .join("broken"),
            b"\xff\xfe invalid bytes\n",
        )
        .expect("write broken loose ref");
        let status = guest_script_command(&guest_unborn_guard_script(
            broken_ref.to_str().expect("utf8 path"),
        ))
        .status()
        .expect("run guard");
        assert!(
            !status.success(),
            "guest mirror with a broken ref outside HEAD must fail the unborn guard"
        );

        // A ref that exists but points at a non-commit object makes
        // `git show-ref --exists` exit 0: the mirror is not ref-less and must
        // be refused.
        let blob_pointed = temp.path().join("blob-pointed");
        std::fs::create_dir_all(&blob_pointed).expect("create dir");
        run_git(&blob_pointed, &["init", "-q", "-b", "main"]);
        std::fs::write(blob_pointed.join("f.txt"), "hello\n").expect("write file");
        let blob_oid = String::from_utf8_lossy(
            &run_git(&blob_pointed, &["hash-object", "-w", "f.txt"]).stdout,
        )
        .trim()
        .to_string();
        std::fs::write(
            blob_pointed
                .join(".git")
                .join("refs")
                .join("heads")
                .join("main"),
            format!("{blob_oid}\n"),
        )
        .expect("point branch ref at blob");
        let status = guest_script_command(&guest_unborn_guard_script(
            blob_pointed.to_str().expect("utf8 path"),
        ))
        .status()
        .expect("run guard");
        assert!(
            !status.success(),
            "guest mirror whose HEAD ref exists must fail the unborn guard"
        );
    }

    /// Nested-worktree patterns exactly as the production filter builder gets them.
    #[cfg(target_os = "macos")]
    fn nested_excludes(repo: &Path) -> anyhow::Result<Vec<OsString>> {
        let canonical = std::fs::canonicalize(repo)?;
        let untracked = scan_untracked_tree(repo, &canonical)?;
        nested_worktree_rsync_excludes(repo, &canonical, &untracked.foreign_worktrees)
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
        assert!(nested_excludes(&repo).expect("excludes").is_empty());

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
            nested_excludes(&repo).expect("excludes").is_empty(),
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
        let excludes = nested_excludes(&repo).expect("excludes");
        assert_eq!(excludes, vec![OsString::from("/nested/inner-wt")]);

        // When the host repo is itself a linked worktree, neither its own root
        // nor the main checkout nor sibling worktrees are excluded.
        let outer_excludes = nested_excludes(&outside).expect("excludes");
        assert!(
            outer_excludes.is_empty(),
            "linked worktree root must not exclude itself or siblings: {outer_excludes:?}"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn nested_worktree_rsync_excludes_discovers_foreign_repo_worktrees() {
        let temp = tempfile::tempdir().expect("tempdir");
        let repo_a = temp.path().join("repo-a");
        let repo_b = temp.path().join("repo-b");
        for repo in [&repo_a, &repo_b] {
            std::fs::create_dir_all(repo).expect("create repo dir");
            run_git(repo, &["init", "-q", "-b", "main"]);
            run_git(repo, &["commit", "-q", "--allow-empty", "-m", "init"]);
        }
        std::fs::write(repo_a.join("tracked.txt"), "keep\n").expect("write tracked file");
        run_git(&repo_a, &["add", "tracked.txt"]);
        run_git(&repo_a, &["commit", "-q", "-m", "tracked"]);

        // A linked worktree of the FOREIGN repository repo_b, nested directly
        // inside repo_a's working tree as an untracked directory. repo_a's
        // `git worktree list` never reports it.
        let foreign = repo_a.join("foreign-wt");
        run_git(
            &repo_b,
            &[
                "worktree",
                "add",
                "-q",
                "-b",
                "foreign",
                foreign.to_str().expect("utf8 path"),
            ],
        );
        std::fs::write(foreign.join("foreign-file.txt"), "foreign\n").expect("write foreign file");

        // A second foreign worktree nested below a TRACKED subdirectory.
        let sub = repo_a.join("sub");
        std::fs::create_dir_all(&sub).expect("create sub dir");
        std::fs::write(sub.join("tracked.txt"), "keep\n").expect("write sub tracked file");
        run_git(&repo_a, &["add", "sub/tracked.txt"]);
        run_git(&repo_a, &["commit", "-q", "-m", "sub"]);
        let foreign_sub = sub.join("foreign-wt");
        run_git(
            &repo_b,
            &[
                "worktree",
                "add",
                "-q",
                "-b",
                "foreign-sub",
                foreign_sub.to_str().expect("utf8 path"),
            ],
        );

        // A third foreign worktree whose root directory is IGNORED. The same
        // .gitignore also wholly ignores the `ignored_parent/` directory used
        // below.
        std::fs::write(repo_a.join(".gitignore"), "ignored-wt/\nignored_parent/\n")
            .expect("write gitignore");
        run_git(&repo_a, &["add", ".gitignore"]);
        run_git(&repo_a, &["commit", "-q", "-m", "gitignore"]);
        let foreign_ignored = repo_a.join("ignored-wt");
        run_git(
            &repo_b,
            &[
                "worktree",
                "add",
                "-q",
                "-b",
                "foreign-ignored",
                foreign_ignored.to_str().expect("utf8 path"),
            ],
        );

        // A plain untracked directory (no gitfile) must NOT be excluded.
        let plain = repo_a.join("plain-dir");
        std::fs::create_dir_all(&plain).expect("create plain dir");
        std::fs::write(plain.join("note.txt"), "note\n").expect("write plain file");

        // A foreign worktree nested beneath a WHOLLY UNTRACKED parent
        // directory, next to an ordinary sibling file. `git status` collapses
        // the whole parent into a single `?? untracked_parent/` entry, so only
        // the recursive walk beneath the collapsed root discovers the
        // worktree while the sibling file keeps syncing.
        let untracked_parent = repo_a.join("untracked_parent");
        let nested_untracked = untracked_parent.join("nested_wt");
        run_git(
            &repo_b,
            &[
                "worktree",
                "add",
                "-q",
                "-b",
                "foreign-nested-untracked",
                nested_untracked.to_str().expect("utf8 path"),
            ],
        );
        std::fs::write(untracked_parent.join("sibling.txt"), "sibling\n")
            .expect("write sibling file");

        // A foreign worktree beneath a subdirectory that rsync already
        // excludes statically (`node_modules`): the walk must skip it without
        // scanning, and no anchored exclude is needed because the base
        // excludes never sync it anyway.
        let nested_skipped = untracked_parent.join("node_modules").join("foreign-wt");
        run_git(
            &repo_b,
            &[
                "worktree",
                "add",
                "-q",
                "-b",
                "foreign-nested-skipped",
                nested_skipped.to_str().expect("utf8 path"),
            ],
        );

        // A foreign worktree nested beneath a WHOLLY IGNORED parent directory,
        // next to an ordinary sibling file, discovered the same way from the
        // collapsed `!! ignored_parent/` report.
        let ignored_parent = repo_a.join("ignored_parent");
        let nested_ignored = ignored_parent.join("nested_wt");
        run_git(
            &repo_b,
            &[
                "worktree",
                "add",
                "-q",
                "-b",
                "foreign-nested-ignored",
                nested_ignored.to_str().expect("utf8 path"),
            ],
        );
        std::fs::write(ignored_parent.join("sibling.txt"), "sibling\n")
            .expect("write sibling file");

        let excludes = nested_excludes(&repo_a).expect("excludes");
        assert_eq!(
            excludes,
            vec![
                OsString::from("/foreign-wt"),
                OsString::from("/ignored-wt"),
                OsString::from("/ignored_parent/nested_wt"),
                OsString::from("/sub/foreign-wt"),
                OsString::from("/untracked_parent/nested_wt"),
            ],
            "foreign linked worktrees must be excluded — including ones nested beneath wholly \\
             untracked or ignored parents — while plain untracked directories and statically \\
             excluded subdirectories (node_modules) must not be"
        );

        // A real local rsync with the production exclude arguments must not
        // copy any foreign worktree file, while tracked and plain untracked
        // files still sync.
        let exclude_args = rsync_exclude_args(&repo_a).expect("exclude args");
        let dst = temp.path().join("dst");
        std::fs::create_dir_all(&dst).expect("create dst");
        let status = std::process::Command::new("rsync")
            .arg("-a")
            .args(&exclude_args)
            .arg("--")
            .arg(rsync_source_arg(&repo_a))
            .arg(&dst)
            .status()
            .expect("spawn rsync");
        assert!(status.success(), "rsync with production excludes failed");
        assert!(dst.join("tracked.txt").is_file());
        assert!(dst.join("sub").join("tracked.txt").is_file());
        assert!(dst.join("plain-dir").join("note.txt").is_file());
        assert!(
            !dst.join("foreign-wt").exists(),
            "untracked foreign worktree must not be synced"
        );
        assert!(
            !dst.join("ignored-wt").exists(),
            "ignored foreign worktree must not be synced"
        );
        assert!(
            !dst.join("sub").join("foreign-wt").exists(),
            "foreign worktree below a tracked subdirectory must not be synced"
        );
        // Foreign worktrees nested beneath wholly untracked/ignored parents
        // must be excluded, while their ordinary sibling files still sync.
        assert!(
            dst.join("untracked_parent").join("sibling.txt").is_file(),
            "ordinary sibling file beneath a wholly untracked parent must still sync"
        );
        assert!(
            !dst.join("untracked_parent").join("nested_wt").exists(),
            "foreign worktree beneath a wholly untracked parent must not be synced"
        );
        assert!(
            dst.join("ignored_parent").join("sibling.txt").is_file(),
            "ordinary sibling file beneath a wholly ignored parent must still sync"
        );
        assert!(
            !dst.join("ignored_parent").join("nested_wt").exists(),
            "foreign worktree beneath a wholly ignored parent must not be synced"
        );
        assert!(
            !dst.join("untracked_parent").join("node_modules").exists(),
            "statically excluded node_modules must not be synced"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn rsync_excludes_case_insensitive_git_metadata_and_nested_worktrees() {
        let temp = tempfile::tempdir().expect("tempdir");

        // Fixture 1: a dedicated PLAIN source directory (not a live Git repo)
        // carrying case variants of Git metadata. On case-insensitive APFS
        // volumes `.GIT`/`.Git` collide with a real `.git` directory, so these
        // variants must never be created inside a live repository fixture.
        let plain = temp.path().join("plain-src");
        std::fs::create_dir_all(plain.join("sub")).expect("create plain sub dir");
        std::fs::write(plain.join("tracked.txt"), "keep\n").expect("write tracked file");
        std::fs::write(plain.join("sub").join("keep.txt"), "keep\n").expect("write sub file");
        for (dir, name) in [
            (plain.clone(), ".git"),
            (plain.clone(), ".GIT"),
            (plain.clone(), ".Git"),
            (plain.join("sub"), ".gIT"),
        ] {
            std::fs::create_dir_all(dir.join(name)).expect("create metadata dir");
            std::fs::write(dir.join(name).join("config"), "secret\n").expect("write metadata");
        }
        let base_exclude_args: Vec<OsString> = RSYNC_BASE_EXCLUDES
            .iter()
            .map(|pattern| OsString::from(format!("--exclude={pattern}")))
            .collect();
        let plain_dst = temp.path().join("plain-dst");
        std::fs::create_dir_all(&plain_dst).expect("create plain dst");
        let status = std::process::Command::new("rsync")
            .arg("-a")
            .args(&base_exclude_args)
            .arg("--")
            .arg(rsync_source_arg(&plain))
            .arg(&plain_dst)
            .status()
            .expect("spawn rsync");
        assert!(status.success(), "rsync with base excludes failed");
        assert!(plain_dst.join("tracked.txt").is_file());
        assert!(plain_dst.join("sub").join("keep.txt").is_file());
        for name in [".git", ".GIT", ".Git"] {
            assert!(!plain_dst.join(name).exists(), "{name} must not be synced");
        }
        assert!(
            !plain_dst.join("sub").join(".gIT").exists(),
            "nested .gIT must not be synced"
        );

        // Fixture 2: a separate real Git repository with a registered nested
        // worktree whose directory name contains rsync glob metacharacters.
        let repo = temp.path().join("repo");
        std::fs::create_dir_all(&repo).expect("create repo");
        run_git(&repo, &["init", "-q", "-b", "main"]);
        run_git(&repo, &["commit", "-q", "--allow-empty", "-m", "A"]);
        std::fs::write(repo.join("tracked.txt"), "keep\n").expect("write tracked file");

        let inner = repo.join("nested[1]");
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

        // Worktrees whose names contain `]` or `\` but NO rsync wildcard
        // character (`*`, `?`, `[`): rsync matches such patterns literally,
        // backslashes included, so their excludes must pass through unchanged.
        let bracket = repo.join("nested]1");
        run_git(
            &repo,
            &[
                "worktree",
                "add",
                "-q",
                "-b",
                "inner-bracket",
                bracket.to_str().expect("utf8 path"),
            ],
        );
        let backslash = repo.join("nested\\1");
        run_git(
            &repo,
            &[
                "worktree",
                "add",
                "-q",
                "-b",
                "inner-backslash",
                backslash.to_str().expect("utf8 path"),
            ],
        );

        let exclude_args = rsync_exclude_args(&repo).expect("exclude args");
        assert!(
            exclude_args
                .iter()
                .any(|arg| arg == "--exclude=.[gG][iI][tT]"),
            "case-insensitive .git exclude must be present: {exclude_args:?}"
        );
        assert!(
            exclude_args
                .iter()
                .any(|arg| arg == OsStr::new("--exclude=/nested\\[1\\]")),
            "bracketed nested worktree exclude must be glob-escaped: {exclude_args:?}"
        );
        assert!(
            exclude_args
                .iter()
                .any(|arg| arg == OsStr::new("--exclude=/nested]1")),
            "bracket-only name has no wildcard, so its exclude must stay literal: {exclude_args:?}"
        );
        assert!(
            exclude_args
                .iter()
                .any(|arg| arg == OsStr::new("--exclude=/nested\\1")),
            "backslash name has no wildcard, so its exclude must stay literal: {exclude_args:?}"
        );

        // Run a real local rsync with exactly the production exclude arguments.
        let dst = temp.path().join("dst");
        std::fs::create_dir_all(&dst).expect("create dst");
        let status = std::process::Command::new("rsync")
            .arg("-a")
            .args(&exclude_args)
            .arg("--")
            .arg(rsync_source_arg(&repo))
            .arg(&dst)
            .status()
            .expect("spawn rsync");
        assert!(status.success(), "rsync with production excludes failed");

        assert!(dst.join("tracked.txt").is_file());
        assert!(!dst.join(".git").exists(), ".git must not be synced");
        assert!(
            !dst.join("nested[1]").exists(),
            "bracketed nested worktree root must not be synced"
        );
        assert!(
            !dst.join("nested]1").exists(),
            "bracket-only nested worktree root must not be synced"
        );
        assert!(
            !dst.join("nested\\1").exists(),
            "backslash nested worktree root must not be synced"
        );

        // Contrast: the UNESCAPED pattern treats [1] as a glob character class
        // and fails to exclude the bracketed directory, proving the escaping
        // above is load-bearing.
        let contrast_dst = temp.path().join("contrast-dst");
        std::fs::create_dir_all(&contrast_dst).expect("create contrast dst");
        let status = std::process::Command::new("rsync")
            .arg("-a")
            .arg("--exclude=/nested[1]")
            .arg("--")
            .arg(rsync_source_arg(&repo))
            .arg(&contrast_dst)
            .status()
            .expect("spawn rsync");
        assert!(status.success(), "contrast rsync run failed");
        assert!(
            contrast_dst.join("nested[1]").exists(),
            "unescaped pattern must NOT exclude the bracketed directory (control)"
        );

        // Contrast: the old UNCONDITIONAL escaping produced /nested\]1 and
        // /nested\\1. Those patterns contain no wildcard character, so rsync
        // matches them literally — backslash included — and they MISS the real
        // directories, proving the conditional escaping above is load-bearing.
        let overescaped_dst = temp.path().join("overescaped-dst");
        std::fs::create_dir_all(&overescaped_dst).expect("create overescaped dst");
        let status = std::process::Command::new("rsync")
            .arg("-a")
            .arg("--exclude=/nested\\]1")
            .arg("--exclude=/nested\\\\1")
            .arg("--")
            .arg(rsync_source_arg(&repo))
            .arg(&overescaped_dst)
            .status()
            .expect("spawn rsync");
        assert!(status.success(), "over-escaped contrast rsync run failed");
        assert!(
            overescaped_dst.join("nested]1").exists(),
            "over-escaped pattern must NOT exclude the bracket-only directory (control)"
        );
        assert!(
            overescaped_dst.join("nested\\1").exists(),
            "over-escaped pattern must NOT exclude the backslash directory (control)"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn statically_excluded_dir_mirrors_all_base_excludes_and_their_descendants() {
        for rel in [
            ".env",
            ".env.local",
            ".env.",
            ".git",
            ".GIT",
            ".Git",
            "target",
            "target/private",
            "target/private/deep/deeper",
            "node_modules",
            "node_modules/pkg",
            ".mars",
            ".mars/nested",
            ".maco",
            ".worktrees",
            ".worktrees/wt",
            ".venv",
            ".venv/lib",
            ".agents/temp",
            ".agents/temp/sub",
            ".agents/temp/sub/nested",
            ".agents/storage",
            ".agents/storage/sub",
            ".agents/external",
            ".agents/external/pkg",
            "projects/a/b/.agents/external",
            "projects/a/b/.agents/external/pkg",
            "a/b/target/c",
            "x/.env.local/y",
            "sub/.GIT/objects",
        ] {
            assert!(
                statically_excluded_dir(Path::new(rel)),
                "{rel} must be statically excluded"
            );
        }
        for rel in [
            "",
            "src",
            "src/main.rs",
            "targeted",
            "mytarget",
            "environment",
            ".envious",
            ".github",
            "git",
            ".agents",
            ".agents/other",
            "external",
            "sub/external/pkg",
            "sub/dir",
        ] {
            assert!(
                !statically_excluded_dir(Path::new(rel)),
                "{rel} must NOT be statically excluded"
            );
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn rsync_drops_stale_external_links_at_every_depth_but_keeps_tracked_ones() {
        let temp = tempfile::tempdir().expect("tempdir");
        let repo = temp.path().join("repo");
        let dst = temp.path().join("dst");
        let nested = "projects/a/b/.agents/external/pkg";
        let root = ".agents/external/pkg";
        let tracked = "projects/t [1]/.agents/external/pkg";
        let link = |base: &Path, rel: &str| {
            let path = base.join(rel);
            std::fs::create_dir_all(path.parent().expect("parent")).expect("create parent");
            std::os::unix::fs::symlink("../../missing/pkg", path).expect("symlink");
        };
        std::fs::create_dir_all(&repo).expect("create repo");
        run_git(&repo, &["init", "-q", "-b", "main"]);
        std::fs::write(repo.join("tracked.txt"), "keep\n").expect("write tracked file");
        link(&repo, tracked);
        run_git(&repo, &["add", "."]);
        run_git(&repo, &["commit", "-q", "-m", "init"]);
        link(&repo, root);
        link(&repo, nested);
        std::fs::write(repo.join("projects/a/b/note.txt"), "keep\n").expect("write note");

        // A guest mirror left by a sync that predates the rule, plus guest-owned
        // state that `--delete` must keep.
        for rel in [root, nested, tracked] {
            link(&dst, rel);
        }
        for guest_owned in [".git", ".mars", ".agents/storage"] {
            std::fs::create_dir_all(dst.join(guest_owned)).expect("create guest dir");
            std::fs::write(dst.join(guest_owned).join("state"), "guest\n").expect("guest state");
        }

        let sync = |dst: &Path| {
            let status = std::process::Command::new("rsync")
                .args(["-a", "--delete", "--chmod=go-w"])
                .args(rsync_exclude_args(&repo).expect("exclude args"))
                .arg("--")
                .arg(rsync_source_arg(&repo))
                .arg(dst)
                .status()
                .expect("spawn rsync");
            assert!(status.success(), "rsync failed");
        };
        let present = |base: &Path, rel: &str| base.join(rel).symlink_metadata().is_ok();

        sync(&dst);
        for rel in [root, nested] {
            assert!(!present(&dst, rel), "stale {rel} must be deleted");
        }
        assert!(present(&dst, tracked), "checkout-owned link must survive");
        for guest_owned in [".git", ".mars", ".agents/storage"] {
            assert!(dst.join(guest_owned).join("state").is_file());
        }
        assert!(dst.join("projects/a/b/note.txt").is_file());

        // rsync itself never transfers any of them into a fresh mirror.
        let fresh = temp.path().join("fresh");
        std::fs::create_dir_all(&fresh).expect("create fresh dst");
        sync(&fresh);
        for rel in [root, nested, tracked] {
            assert!(!present(&fresh, rel), "{rel} must not be synced");
        }
        assert!(fresh.join("tracked.txt").is_file());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn rsync_hides_untracked_links_the_guest_cannot_resolve_in_any_layout() {
        let temp = tempfile::tempdir().expect("tempdir");
        let repo = temp.path().join("repo");
        let dst = temp.path().join("dst");
        let link = |base: &Path, target: &str, rel: &str| {
            let path = base.join(rel);
            std::fs::create_dir_all(path.parent().expect("parent")).expect("create parent");
            std::os::unix::fs::symlink(target, path).expect("symlink");
        };
        std::fs::create_dir_all(repo.join("docs")).expect("create repo");
        run_git(&repo, &["init", "-q", "-b", "main"]);
        std::fs::write(repo.join(".gitignore"), "cache/\n").expect("write gitignore");
        std::fs::write(repo.join("docs/real.md"), "real\n").expect("write real file");
        let tracked = [
            ("/host-only/tracked", "links/tracked-absolute"),
            ("../../outside", "links/tracked-escape"),
            ("../.agents/storage/x", "links/tracked-excluded"),
        ];
        for (target, rel) in tracked {
            link(&repo, target, rel);
        }
        run_git(&repo, &["add", "."]);
        run_git(&repo, &["commit", "-q", "-m", "init"]);

        let absolute_inside = repo.join("docs/real.md");
        let hidden = [
            ("/host-only/tool", "absolute"),
            (
                absolute_inside.to_str().expect("utf8 path"),
                "absolute-inside",
            ),
            ("../../../elsewhere/pkg", "vendor/a [1]/escape"),
            ("../target/debug/app", "bin/app"),
            ("../node_modules/pkg", "deep/pkg"),
            (".env.local", "settings"),
            ("links/tracked-absolute", "through-tracked"),
            ("absolute", "through-untracked"),
            ("loop-b", "loop-a"),
            ("loop-a", "loop-b"),
            ("/host-only/cache", "cache/ignored-absolute"),
        ];
        let kept = [
            ("docs/real.md", "to-file"),
            ("../docs", "vendor/to-dir"),
            ("docs/not-yet-written.md", "dangling-inside"),
            ("0123abcd", "cache/value"),
        ];
        for (target, rel) in hidden.iter().chain(&kept) {
            link(&repo, target, rel);
        }
        // A mirror left by an earlier sync: everything is already there.
        for (target, rel) in hidden.iter().chain(&kept).chain(&tracked) {
            link(&dst, target, rel);
        }

        let args = rsync_exclude_args(&repo).expect("exclude args");
        let status = std::process::Command::new("rsync")
            .args(["-a", "--delete", "--chmod=go-w"])
            .args(&args)
            .arg("--")
            .arg(rsync_source_arg(&repo))
            .arg(&dst)
            .status()
            .expect("spawn rsync");
        assert!(status.success(), "rsync failed");

        for (_, rel) in hidden {
            assert!(
                dst.join(rel).symlink_metadata().is_err(),
                "stale {rel} must be deleted: {args:?}"
            );
        }
        for (target, rel) in kept.iter().chain(&tracked) {
            assert_eq!(
                std::fs::read_link(dst.join(rel)).expect("link must survive"),
                Path::new(target),
                "{rel}"
            );
        }
        assert!(dst.join("docs/real.md").is_file());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn rsync_filter_rules_and_static_prune_agree_on_every_base_pattern() {
        let temp = tempfile::tempdir().expect("tempdir");
        let repo = temp.path().join("repo");
        std::fs::create_dir_all(&repo).expect("create repo");
        run_git(&repo, &["init", "-q", "-b", "main"]);
        let args = rsync_exclude_args(&repo).expect("exclude args");
        for pattern in RSYNC_BASE_EXCLUDES {
            assert!(
                args.contains(&OsString::from(format!("--exclude={pattern}"))),
                "{pattern} missing from {args:?}"
            );
            let sample = pattern
                .replace("[gG][iI][tT]", "git")
                .replace('*', "sample");
            assert!(statically_excluded_dir(Path::new(&sample)), "{sample}");
            assert!(
                statically_excluded_dir(&Path::new("nested").join(&sample)),
                "nested {sample}"
            );
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn gitignored_size_limit_edge_cases_never_drop_tracked_or_small_content() {
        let temp = tempfile::tempdir().expect("tempdir");
        let repo = temp.path().join("repo");
        for dir in ["mixed", "small/node_modules", "split", "links"] {
            std::fs::create_dir_all(repo.join(dir)).expect("create dir");
        }
        run_git(&repo, &["init", "-q", "-b", "main"]);
        std::fs::write(
            repo.join(".gitignore"),
            "mixed/*\nsmall/\nsplit/\nlinks/\nexact.bin\nover.bin\n",
        )
        .expect("write gitignore");
        let write = |rel: &str, len: usize| {
            std::fs::write(repo.join(rel), vec![0u8; len]).expect("write file");
        };
        write("mixed/tracked.bin", 4096);
        run_git(&repo, &["add", "-f", ".gitignore", "mixed/tracked.bin"]);
        run_git(&repo, &["commit", "-q", "-m", "init"]);
        write("mixed/ignored.bin", 4096);
        write("plain-untracked.bin", 4096);
        write("small/edit.txt", 8);
        write("small/node_modules/huge.bin", 4096);
        write("split/a.bin", 600);
        write("split/b.bin", 600);
        write("exact.bin", 1024);
        write("over.bin", 1025);
        std::os::unix::fs::symlink("../over.bin", repo.join("links/big")).expect("symlink");

        let excludes = gitignored_rsync_excludes(&repo, 1024).expect("excludes");
        assert_eq!(
            excludes,
            ["/mixed/ignored.bin", "/over.bin", "/split"].map(OsString::from)
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn scan_untracked_tree_prunes_unreadable_excluded_directories() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().expect("tempdir");
        let repo = temp.path().join("repo");
        std::fs::create_dir_all(&repo).expect("create repo dir");
        run_git(&repo, &["init", "-q", "-b", "main"]);
        run_git(&repo, &["commit", "-q", "--allow-empty", "-m", "init"]);

        // `target/` carries a tracked file so Git reports the untracked
        // `target/private/` root specifically (rather than collapsing all of
        // `target/`), and `private/` holds a readable file next to an
        // UNREADABLE subdirectory.
        std::fs::create_dir_all(repo.join("target/private/secret"))
            .expect("create target/private/secret");
        std::fs::write(repo.join("target/keep.txt"), "keep\n").expect("write tracked file");
        run_git(&repo, &["add", "target/keep.txt"]);
        run_git(&repo, &["commit", "-q", "-m", "tracked"]);
        std::fs::write(repo.join("target/private/f.txt"), "f\n").expect("write file");
        std::fs::write(repo.join("target/private/secret/s.txt"), "s\n").expect("write secret");

        // `.env.local/` likewise holds a readable file next to an UNREADABLE
        // subdirectory, so Git still reports `?? .env.local/`.
        std::fs::create_dir_all(repo.join(".env.local/inner")).expect("create .env.local/inner");
        std::fs::write(repo.join(".env.local/top.txt"), "t\n").expect("write file");
        std::fs::write(repo.join(".env.local/inner/s.txt"), "s\n").expect("write secret");

        // A plain readable untracked directory keeps the walk honest.
        std::fs::create_dir_all(repo.join("plain-dir")).expect("create plain dir");
        std::fs::write(repo.join("plain-dir/note.txt"), "n\n").expect("write note");

        let unreadable = [
            repo.join("target/private/secret"),
            repo.join(".env.local/inner"),
        ];
        for dir in &unreadable {
            let mut perms = std::fs::metadata(dir).expect("metadata").permissions();
            perms.set_mode(0o000);
            std::fs::set_permissions(dir, perms).expect("chmod 000");
        }

        let canonical_host = std::fs::canonicalize(&repo).expect("canonicalize repo");
        let result = scan_untracked_tree(&repo, &canonical_host);

        // Restore permissions immediately so cleanup succeeds even when an
        // assertion below fails.
        for dir in &unreadable {
            let mut perms = std::fs::metadata(dir).expect("metadata").permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(dir, perms).expect("restore chmod");
        }

        let excludes = result.expect(
            "unreadable directories beneath statically excluded roots must be pruned without failing",
        );
        assert!(
            excludes.foreign_worktrees.is_empty(),
            "no foreign worktrees exist, so no excludes are expected: {excludes:?}"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn gitignored_rsync_excludes_skips_oversized_paths_and_keeps_small_ones() {
        let temp = tempfile::tempdir().expect("tempdir");
        let repo = temp.path().join("repo");
        std::fs::create_dir_all(&repo).expect("create repo");
        run_git(&repo, &["init", "-q"]);
        run_git(&repo, &["config", "user.name", "Test"]);
        run_git(&repo, &["config", "user.email", "test@example.com"]);

        std::fs::write(
            repo.join(".gitignore"),
            "artifacts/\nsmall_ign/\n*.local.log\n",
        )
        .expect("gitignore");
        std::fs::write(repo.join("tracked.txt"), "ok\n").expect("tracked");
        std::fs::create_dir_all(repo.join("artifacts")).expect("artifacts dir");
        std::fs::write(repo.join("artifacts/big.sqlite"), vec![0u8; 4096]).expect("big sqlite");
        std::fs::create_dir_all(repo.join("small_ign")).expect("small dir");
        std::fs::write(repo.join("small_ign/note.txt"), "tiny\n").expect("tiny");
        std::fs::write(repo.join("debug.local.log"), vec![1u8; 4096]).expect("big log");
        std::fs::create_dir_all(repo.join("plain")).expect("plain dir");
        std::fs::write(repo.join("plain/note.txt"), "keep\n").expect("note");

        run_git(&repo, &["add", ".gitignore", "tracked.txt"]);
        run_git(&repo, &["commit", "-q", "-m", "init"]);

        let excludes = gitignored_rsync_excludes(&repo, 1024).expect("excludes");
        assert!(
            excludes.contains(&OsString::from("/artifacts")),
            "oversized gitignored dir must be excluded: {excludes:?}"
        );
        assert!(
            excludes.contains(&OsString::from("/debug.local.log")),
            "oversized gitignored file must be excluded: {excludes:?}"
        );
        assert!(
            !excludes.contains(&OsString::from("/small_ign")),
            "small gitignored dir must stay eligible: {excludes:?}"
        );

        let mut rsync_args: Vec<OsString> = RSYNC_BASE_EXCLUDES
            .iter()
            .map(|p| OsString::from(format!("--exclude={p}")))
            .collect();
        for pat in &excludes {
            let mut a = OsString::from("--exclude=");
            a.push(pat);
            rsync_args.push(a);
        }
        let dst = temp.path().join("dst");
        std::fs::create_dir_all(&dst).expect("create dst");
        let status = std::process::Command::new("rsync")
            .arg("-a")
            .args(&rsync_args)
            .arg("--")
            .arg(rsync_source_arg(&repo))
            .arg(&dst)
            .status()
            .expect("spawn rsync");
        assert!(status.success(), "rsync failed");
        assert!(dst.join("tracked.txt").is_file());
        assert!(dst.join("plain/note.txt").is_file());
        assert!(dst.join("small_ign/note.txt").is_file());
        assert!(!dst.join("artifacts").exists());
        assert!(!dst.join("debug.local.log").exists());
    }
}
