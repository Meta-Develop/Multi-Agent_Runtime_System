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
//!    `refs/remotes/host-mirror/*` (never overwriting guest refs/worktrees/objects),
//!    and syncs only the working tree with `--exclude=.git`. Both normal
//!    repositories and verified linked Git worktrees (`.git` gitfile) are accepted.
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

/// Resolve a `git rev-parse` path key (such as `--git-dir`) for `root` to an
/// absolute filesystem path.
///
/// Prefers `--path-format=absolute` (Git 2.31+); falls back to resolving the
/// working-directory-relative output against `root` for older Git (such as the
/// system Git on older macOS releases). Fails closed when Git cannot resolve the
/// key, which is what broken or malformed `.git` gitfiles produce.
#[cfg(target_os = "macos")]
fn rev_parse_absolute_repo_path(root: &Path, key: &str) -> anyhow::Result<PathBuf> {
    // First attempt uses --path-format=absolute (Git 2.31+); the second falls
    // back to the working-directory-relative output for older Git.
    for path_format in [Some("--path-format=absolute"), None] {
        let mut cmd = std::process::Command::new("git");
        cmd.arg("-C").arg(root).arg("rev-parse");
        if let Some(flag) = path_format {
            cmd.arg(flag);
        }
        let output = cmd.arg(key).output();
        let Ok(output) = output else {
            continue;
        };
        if !output.status.success() {
            continue;
        }
        let raw = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if raw.is_empty() {
            continue;
        }
        // `Path::join` yields `raw` unchanged when it is already absolute.
        let candidate = root.join(&raw);
        return Ok(std::fs::canonicalize(&candidate).unwrap_or(candidate));
    }
    anyhow::bail!(
        "git rev-parse {key} failed for host repository {}",
        root.display()
    )
}

/// Fail-closed verification that `root` is the top level of a real Git repository.
///
/// Accepts normal repositories (`.git` directory) as well as linked Git worktrees
/// and submodules (`.git` regular file containing a `gitdir:` pointer). Git itself
/// rejects malformed gitfiles and gitdirs; the resolved git dir and common dir must
/// additionally exist as directories so any remaining inconsistency fails closed
/// instead of being mirrored into the guest.
#[cfg(target_os = "macos")]
fn verify_host_git_repo_root(root: &Path) -> anyhow::Result<()> {
    let dot_git = root.join(".git");
    if !dot_git.is_dir() && !dot_git.is_file() {
        anyhow::bail!(
            "verified Git directory .git was not found under {}",
            root.display()
        );
    }
    for (key, label) in [
        ("--git-dir", "git dir"),
        ("--git-common-dir", "git common dir"),
    ] {
        let dir = rev_parse_absolute_repo_path(root, key)?;
        if !dir.is_dir() {
            anyhow::bail!(
                "host repository {} resolved {label} to {} which is not an existing directory",
                root.display(),
                dir.display()
            );
        }
    }
    Ok(())
}

/// Resolve and verify a host Git repository root.
///
/// Never mirrors an arbitrary non-Git directory (such as `$HOME`). Accepts normal
/// repositories (`.git` directory) as well as verified linked Git worktrees and
/// submodules (`.git` regular file with a `gitdir:` pointer); malformed gitfiles,
/// broken gitdir/common-dir links, and non-Git directories are rejected fail-closed.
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
    let output = std::process::Command::new("git")
        .arg("-C")
        .arg(&canonical)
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

/// Guest fetch refspecs mapping the bundle's branches and `HEAD` entry into the
/// additive `refs/remotes/host-mirror/*` namespace.
///
/// The explicit `HEAD` refspec matters when the host repository has no branches
/// at all (for example a detached HEAD with every branch deleted): without it no
/// refspec would match the bundle, the fetch would transfer no objects, and the
/// subsequent `checkout --detach <oid>` would fail.
#[cfg(target_os = "macos")]
const GUEST_FETCH_REFSPECS: &[&str] = &[
    "+refs/heads/*:refs/remotes/host-mirror/*",
    "+HEAD:refs/remotes/host-mirror/HEAD",
];

/// Resolve the host repository's `HEAD` commit oid, or `None` when `HEAD` is
/// unborn or unresolvable (in which case no bundle is transferred).
#[cfg(target_os = "macos")]
fn resolve_host_head_oid(host_repo: &Path) -> anyhow::Result<Option<String>> {
    let output = std::process::Command::new("git")
        .arg("-C")
        .arg(host_repo)
        .args(["rev-parse", "HEAD"])
        .output()?;
    if !output.status.success() {
        return Ok(None);
    }
    let oid = String::from_utf8_lossy(&output.stdout).trim().to_string();
    Ok(if oid.is_empty() { None } else { Some(oid) })
}

/// Create an additive Git bundle (raw bytes) of all host refs plus `HEAD`.
#[cfg(target_os = "macos")]
fn create_host_bundle(host_repo: &Path) -> anyhow::Result<Vec<u8>> {
    let output = std::process::Command::new("git")
        .arg("-C")
        .arg(host_repo)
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
/// repository, strictly isolated from global and system config.
///
/// Unlike `git config --local --get`, plain `git config --get` also honors
/// `$GIT_DIR/config.worktree` when `extensions.worktreeConfig` is enabled, so
/// linked worktrees with worktree-specific identity propagate correctly.
/// `GIT_CONFIG_GLOBAL=/dev/null` and `GIT_CONFIG_NOSYSTEM=1` guarantee that only
/// repository-local (common + worktree) config is read, never global/system
/// config. Returns `Ok(None)` when the key is absent or empty.
#[cfg(target_os = "macos")]
fn read_host_repo_config(host_repo: &Path, key: &str) -> anyhow::Result<Option<String>> {
    let output = std::process::Command::new("git")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .arg("-C")
        .arg(host_repo)
        .args(["config", "--get", key])
        .output()?;
    if output.status.success() {
        let value = String::from_utf8_lossy(&output.stdout).trim().to_string();
        return Ok(if value.is_empty() { None } else { Some(value) });
    }
    if output.status.code() == Some(1) {
        // Exit code 1: key is not set in any repository-local config file.
        return Ok(None);
    }
    anyhow::bail!(
        "failed to read repository-local {key} from host repository {}",
        host_repo.display()
    )
}

/// Build the guest-side fetch + checkout script for one mirror sync.
///
/// The bundle bytes are streamed to the script's stdin. Fetching is strictly
/// additive into `refs/remotes/host-mirror/*`; the script refuses to overwrite a
/// guest-checked-out branch and only ever runs `checkout --detach`.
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

/// Synchronize a verified host Git repository into the guest-native `ext4` mirror
/// without ever overwriting guest-owned Git refs, objects, packed-refs, index, or worktrees.
///
/// 1. Transfers host Git history additively via `git bundle` (all refs plus `HEAD`,
///    so detached HEAD commits are included) + `git fetch` into
///    `refs/remotes/host-mirror/*` (leaving all guest `refs/heads/*`, `refs/maco/*`,
///    `.git/worktrees`, and guest objects untouched).
/// 2. Syncs the working tree via `rsync --exclude=.git --exclude=.mars` so `.git`
///    (directory or gitfile) is never overwritten or deleted by `rsync`.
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

    if let Some(head_oid) = host_head.as_deref() {
        // Export host refs plus HEAD additively via git bundle and fetch in guest.
        let pid = std::process::id();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let guest_bundle = format!("/tmp/mars-bundle-{pid}-{nanos}.bundle");
        let bundle_bytes = create_host_bundle(host_repo)?;
        // Stream bundle bytes to guest and fetch additively into `refs/remotes/host-mirror/*`.
        // Never use `checkout -f`: refuse to discard tracked guest edits or clobber a guest branch.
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

    // Sync only working tree files; `.git` and `.mars` are completely excluded from rsync.
    let ssh_cmd = format!(
        "ssh -F {} -o BatchMode=yes",
        shell_quote(&ssh_config.to_string_lossy())
    );
    let src = format!("{}/", host_repo.to_string_lossy().trim_end_matches('/'));
    let dst = format!("lima-{vm_name}:{guest_repo}/");
    let rsync_status = std::process::Command::new("rsync")
        .args([
            "-a",
            "--delete",
            "--chmod=go-w",
            "--exclude=.git",
            "--exclude=.mars",
            "--exclude=.maco",
            "--exclude=.worktrees",
            "--exclude=target",
            "--exclude=node_modules",
            "--exclude=.venv",
            "--exclude=.agents/temp",
            "--exclude=.agents/storage",
            "--exclude=.env",
            "--exclude=.env.*",
            "-e",
            &ssh_cmd,
            "--",
            &src,
            &dst,
        ])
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
        let output = std::process::Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "Mars Bridge Test")
            .env("GIT_AUTHOR_EMAIL", "mars-bridge@example.com")
            .env("GIT_COMMITTER_NAME", "Mars Bridge Test")
            .env("GIT_COMMITTER_EMAIL", "mars-bridge@example.com")
            .output()
            .expect("spawn git");
        assert!(
            output.status.success(),
            "git {args:?} failed in {}: {}",
            dir.display(),
            String::from_utf8_lossy(&output.stderr)
        );
        output
    }

    #[cfg(target_os = "macos")]
    fn run_guest_fetch_script(script: &str, bundle: &[u8]) {
        let mut child = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(script)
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

        // With extensions.worktreeConfig, worktree-specific values apply (plain
        // `git config --local --get` would miss them).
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

        // A value that exists only in global config must not leak through the
        // helper's GIT_CONFIG_GLOBAL=/dev/null + GIT_CONFIG_NOSYSTEM=1 isolation.
        let isolated = temp.path().join("isolated");
        std::fs::create_dir_all(&isolated).expect("create dir");
        run_git(&isolated, &["init", "-q", "-b", "main"]);
        let global_config = temp.path().join("global.gitconfig");
        std::fs::write(&global_config, "[user]\n\tname = Global Name\n")
            .expect("write global config");
        let visible = std::process::Command::new("git")
            .env("GIT_CONFIG_GLOBAL", &global_config)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .arg("-C")
            .arg(&isolated)
            .args(["config", "--get", "user.name"])
            .output()
            .expect("spawn git");
        assert!(
            visible.status.success(),
            "global-only user.name should be visible to a normally configured git"
        );
        assert_eq!(
            read_host_repo_config(&isolated, "user.name").expect("read config"),
            None,
            "global-only user.name must not leak through repository-local isolation"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn bundle_rev_args_and_fetch_refspecs_cover_head() {
        assert!(HOST_BUNDLE_REV_ARGS.contains(&"--all"));
        assert!(HOST_BUNDLE_REV_ARGS.contains(&"HEAD"));
        assert!(GUEST_FETCH_REFSPECS
            .iter()
            .any(|refspec| refspec.contains("refs/heads/*")));
        assert!(GUEST_FETCH_REFSPECS
            .iter()
            .any(|refspec| refspec.contains("HEAD")));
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
        let listing = std::process::Command::new("git")
            .arg("bundle")
            .arg("list-heads")
            .arg(&bundle_path)
            .output()
            .expect("spawn git");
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
        let mirror_head = run_git(&guest, &["rev-parse", "refs/remotes/host-mirror/HEAD"]);
        assert_eq!(
            String::from_utf8_lossy(&mirror_head.stdout).trim(),
            head_oid,
            "guest mirror must anchor the host HEAD under host-mirror/HEAD"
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
}
