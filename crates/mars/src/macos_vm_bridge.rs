//! Transparent macOS-to-Lima Linux VM bridge for MARS CLI commands.
//!
//! macOS has no reviewed native writable containment profile. When a user or
//! agent invokes Linux-bound MARS commands (`doctor`, `run`, `plan`, `consult`,
//! `review`, `status`, `collect`, `resume`, `re-audit`, `agents`, etc.) on
//! macOS and a configured Lima Linux VM (`MARS_LIMA_VM`, default `mars-runtime`,
//! with backwards-compatible fallback to existing `mars-linux` when unset)
//! exists, this bridge:
//! 1. Normalizes CLI arguments through `route_literal_instruction_args` first,
//!    then parses flags with a single value-aware scanner that treats literal
//!    values (such as `--literal-goal`) as opaque tokens.
//! 2. Starts the VM on demand under a kernel-enforced `flock` refcounted host
//!    lease bound to the guest kernel `boot_id`, and stops it cleanly only when
//!    the last bridge invocation exits AND the guest explicitly confirms an idle
//!    token matching that exact `boot_id` (unless `MARS_LIMA_KEEP_ALIVE=1`).
//! 3. Materializes only the selected committed Git tree and its exact objects
//!    into a fresh guest-native private session, without reading host worktree
//!    contents, hooks, unrelated refs, or existing guest mirrors. The only copied
//!    Git settings are repository-local author name and email.
//! 4. Stages explicitly named input files with bounded no-follow reads, checks
//!    clean host/guest executable version parity, and runs under delegated Linux
//!    systemd containment. Sessions retain candidate and evidence for explicit
//!    follow-up via `MARS_LIMA_SESSION`; no guest changes are applied to the host.
//!    Each new session first runs bounded guest hygiene: abandoned previews and
//!    incomplete creations older than 24 hours are pruned, retained candidate
//!    sessions are never removed, and their footprint is reported.

#[cfg(target_os = "macos")]
use crate::artifacts::state_auth::sha256_hex;
use crate::cli::route_literal_instruction_args;
use std::ffi::{OsStr, OsString};
use std::path::{Component, Path, PathBuf};

#[cfg(any(target_os = "macos", test))]
mod candidate;

/// Default MARS-managed Lima Linux VM name (unified with Windows WSL2 `mars-runtime`).
#[cfg(any(target_os = "macos", test))]
pub(crate) const DEFAULT_LIMA_VM_NAME: &str = "mars-runtime";

/// Legacy macOS Lima VM name retained for backwards-compatible auto-detection.
#[cfg(any(target_os = "macos", test))]
pub(crate) const LEGACY_LIMA_VM_NAME: &str = "mars-linux";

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

/// Explicit flags whose value may reference a host-side input file to stage into the guest.
const FILE_VALUE_FLAGS: &[&str] = &[
    "--from-goal",
    "--prompt-file",
    "--spec",
    "--plan",
    "--task-file",
    "--prior-data",
    "--quota-config",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ArgRole<'a> {
    FlagOrPositional(&'a OsStr),
    OpaqueValue(&'a OsStr),
    FileFlagValue { flag: &'a str, value: &'a OsStr },
    RepoFlagValue(&'a OsStr),
    PositionalFileValue(&'a OsStr),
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
    use clap::CommandFactory;
    let mut command = crate::cli::Cli::command();
    command.build();
    let mut positional_file_seen = false;

    for arg in normalized_args.iter().skip(1) {
        if after_dd {
            if matches!(command.get_name(), "plan" | "run") && !positional_file_seen {
                positional_file_seen = true;
                roles.push(ArgRole::PositionalFileValue(arg.as_os_str()));
            } else {
                roles.push(ArgRole::AfterDoubleDash(arg.as_os_str()));
            }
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
            let takes_value = command.get_arguments().any(|definition| {
                let matches_long = text.strip_prefix("--").is_some_and(|name| {
                    definition.get_long() == Some(name)
                        || definition
                            .get_all_aliases()
                            .is_some_and(|aliases| aliases.contains(&name))
                });
                let matches_short = text
                    .strip_prefix('-')
                    .filter(|s| s.len() == 1)
                    .and_then(|s| s.chars().next())
                    .is_some_and(|ch| definition.get_short() == Some(ch));
                (matches_long || matches_short) && definition.get_action().takes_values()
            });
            if takes_value {
                pending_opaque = true;
                roles.push(ArgRole::FlagOrPositional(arg.as_os_str()));
                continue;
            }
        }
        if let Some(subcommand) = arg
            .to_str()
            .and_then(|name| command.find_subcommand(name))
            .cloned()
        {
            command = subcommand;
        } else if !arg.as_encoded_bytes().starts_with(b"-")
            && matches!(command.get_name(), "plan" | "run")
            && !positional_file_seen
        {
            positional_file_seen = true;
            roles.push(ArgRole::PositionalFileValue(arg.as_os_str()));
            continue;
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
            ArgRole::OpaqueValue(_)
            | ArgRole::RepoFlagValue(_)
            | ArgRole::FileFlagValue { .. }
            | ArgRole::PositionalFileValue(_) => {
                skip_global_val = false;
            }
            ArgRole::AfterDoubleDash(_) => return None,
        }
    }
    None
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
            | ArgRole::PositionalFileValue(_)
            | ArgRole::FileFlagValue { .. }
            | ArgRole::AfterDoubleDash(_) => {}
        }
    }
    None
}

/// Identify deliberate host input files. Even repository-relative inputs must
/// be staged: the candidate contains committed source, not the host working tree.
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
pub fn collect_host_file_args(
    normalized_args: &[OsString],
    host_repo: Option<&Path>,
    host_cwd: Option<&Path>,
) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for role in scan_normalized_args(normalized_args) {
        match role {
            ArgRole::FileFlagValue { value, .. } | ArgRole::PositionalFileValue(value) => {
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
    _host_repo: Option<&Path>,
    _host_cwd: Option<&Path>,
    out: &mut Vec<PathBuf>,
) {
    if !out.contains(&candidate) {
        out.push(candidate);
    }
}

/// Bind each relative input to its CLI consumer's host base before transport.
/// A single spelling used with two different bases is refused rather than
/// silently staging the wrong file for one of the consumers.
#[cfg(any(target_os = "macos", test))]
fn resolve_host_inputs(
    args: &[OsString],
    repo: Option<&Path>,
    cwd: Option<&Path>,
) -> anyhow::Result<Vec<(PathBuf, PathBuf)>> {
    let mut inputs: Vec<(PathBuf, PathBuf)> = Vec::new();
    let mut bind = |flag: &str, value: &OsStr| -> anyhow::Result<()> {
        let original = PathBuf::from(value);
        let resolved = if original.is_absolute() {
            original.clone()
        } else {
            let base = if matches!(flag, "--prior-data" | "--quota-config") {
                repo
            } else {
                cwd
            };
            base.ok_or_else(|| {
                anyhow::anyhow!(
                    "cannot resolve relative host input {} without its host base",
                    original.display()
                )
            })?
            .join(&original)
        };
        if let Some((_, previous)) = inputs.iter().find(|(input, _)| input == &original) {
            anyhow::ensure!(previous == &resolved, "host input {} is ambiguous between working-directory and repository-relative consumers; use distinct absolute paths", original.display());
        } else {
            inputs.push((original, resolved));
        }
        Ok(())
    };
    for role in scan_normalized_args(args) {
        match role {
            ArgRole::FileFlagValue { flag, value } => bind(flag, value)?,
            ArgRole::PositionalFileValue(value) => bind("", value)?,
            ArgRole::FlagOrPositional(token) => {
                if let Some(text) = token.to_str() {
                    for flag in FILE_VALUE_FLAGS {
                        if let Some(value) = text.strip_prefix(&format!("{flag}=")) {
                            bind(flag, OsStr::new(value))?;
                            break;
                        }
                    }
                }
            }
            _ => {}
        }
    }
    Ok(inputs)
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
    rewrite_bridge_args_with_attachment(
        normalized_args,
        guest_repo,
        staged_files,
        default_machine_global,
        None,
    )
}

fn rewrite_bridge_args_with_attachment(
    normalized_args: &[OsString],
    guest_repo: Option<&str>,
    staged_files: &[(PathBuf, String)],
    default_machine_global: Option<(&str, &str)>,
    attachment_flag: Option<&str>,
) -> Vec<OsString> {
    let subcommand = first_subcommand(normalized_args);
    let mut out = Vec::with_capacity(normalized_args.len() + 4);
    let mut has_machine_global_config = false;
    let mut has_machine_global_root = false;
    let mut option_end = None;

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
            ArgRole::FileFlagValue { flag, value } => {
                out.push(rewrite_staged_input(flag, value, guest_repo, staged_files));
            }
            ArgRole::PositionalFileValue(value) => {
                out.push(rewrite_staged_input("", value, guest_repo, staged_files));
            }
            ArgRole::FlagOrPositional(tok) => {
                if tok == OsStr::new("--") {
                    option_end = Some(out.len());
                }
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
                        if staged_files.iter().any(|(h, _)| h == &path) {
                            let rewritten = rewrite_staged_input(
                                flag,
                                OsStr::new(val),
                                guest_repo,
                                staged_files,
                            );
                            let mut arg = OsString::from(format!("{flag}="));
                            arg.push(rewritten);
                            out.push(arg);
                            continue;
                        }
                    }
                }
                out.push(tok.to_os_string());
            }
        }
    }
    let mut defaults = Vec::new();
    if extract_repo_arg(normalized_args).is_none() {
        if let Some(repo) = guest_repo {
            defaults.push(OsString::from("--repo"));
            defaults.push(OsString::from(repo));
        }
    }
    if subcommand == Some("run") && !has_machine_global_config && !has_machine_global_root {
        if let Some((config_path, root_id)) = default_machine_global {
            defaults.push(OsString::from("--machine-global-config"));
            defaults.push(OsString::from(config_path));
            defaults.push(OsString::from("--machine-global-runtime-root-id"));
            defaults.push(OsString::from(root_id));
        }
    }
    defaults.extend(attachment_flag.map(OsString::from));
    let insert_at = option_end.unwrap_or(out.len());
    out.splice(insert_at..insert_at, defaults);
    out
}

fn rewrite_staged_input(
    flag: &str,
    value: &OsStr,
    guest_repo: Option<&str>,
    staged_files: &[(PathBuf, String)],
) -> OsString {
    let Some((_, path)) = staged_files
        .iter()
        .find(|(host, _)| host == Path::new(value))
    else {
        return value.to_os_string();
    };
    if matches!(flag, "--prior-data" | "--quota-config") {
        if let Some(relative) = guest_repo.and_then(|repo| Path::new(path).strip_prefix(repo).ok())
        {
            return relative.as_os_str().to_os_string();
        }
    }
    OsString::from(path)
}

/// RAII guard that retires a newly created Lima preview session if pre-launch
/// setup or child spawn fails before the guest command exits with a status code.
#[cfg(any(target_os = "macos", test))]
struct PreviewSessionGuard<F>
where
    F: FnOnce() -> anyhow::Result<()>,
{
    session_id: String,
    session_repo: String,
    retire: Option<F>,
}

#[cfg(any(target_os = "macos", test))]
impl<F> PreviewSessionGuard<F>
where
    F: FnOnce() -> anyhow::Result<()>,
{
    fn new(session_id: String, session_repo: String, preview: bool, retire: F) -> Self {
        Self {
            session_id,
            session_repo,
            retire: preview.then_some(retire),
        }
    }

    fn retire_now(&mut self) {
        if let Some(retire) = self.retire.take() {
            if let Err(error) = retire() {
                eprintln!("Lima preview session {} retained: {error}", self.session_id);
            }
        }
    }

    fn finish_with_exit_code(self, code: i32) {
        let keep_failed = std::env::var("MARS_LIMA_KEEP_FAILED_PREVIEW").as_deref() == Ok("1");
        self.finish_with_exit_code_and_keep(code, keep_failed);
    }

    fn finish_with_exit_code_and_keep(mut self, code: i32, keep_failed_preview: bool) {
        if self.retire.is_none() {
            return;
        }
        if code != 0 && keep_failed_preview {
            self.retire = None;
            eprintln!(
                "Lima preview session {} retained at {} (MARS_LIMA_KEEP_FAILED_PREVIEW=1)",
                self.session_id, self.session_repo
            );
        } else {
            self.retire_now();
        }
    }
}

/// Decide whether to invoke `retire-if-untouched` after a bridged command exits.
/// Only freshly created `run` sessions (not resuming `MARS_LIMA_SESSION`) exiting
/// non-zero are checked; if retained (had actual work/evidence), returns `false`.
#[cfg(any(target_os = "macos", test))]
fn maybe_retire_untouched_run_session<F>(
    subcommand: &str,
    selected_session: Option<&str>,
    exit_code: i32,
    session_id: &str,
    session_repo: &str,
    retire_fn: F,
) -> bool
where
    F: FnOnce() -> anyhow::Result<bool>,
{
    if subcommand != "run" || selected_session.is_some() || exit_code == 0 {
        return false;
    }
    match retire_fn() {
        Ok(true) => {
            eprintln!(
                "Lima bridge session {session_id} retired (untouched after exit {exit_code})"
            );
            true
        }
        Ok(false) => {
            eprintln!(
                "macOS bridge session {session_id} retained at {session_repo}; follow up with MARS_LIMA_SESSION={session_id}"
            );
            false
        }
        Err(error) => {
            eprintln!(
                "macOS bridge session {session_id} retained at {session_repo} (untouched check failed: {error}); follow up with MARS_LIMA_SESSION={session_id}"
            );
            false
        }
    }
}

#[cfg(any(target_os = "macos", test))]
impl<F> Drop for PreviewSessionGuard<F>
where
    F: FnOnce() -> anyhow::Result<()>,
{
    fn drop(&mut self) {
        self.retire_now();
    }
}

/// On non-macOS hosts, no Lima VM bridge is needed.
#[cfg(not(target_os = "macos"))]
pub fn maybe_bridge_to_lima(_normalized_args: &[OsString]) -> anyhow::Result<Option<i32>> {
    Ok(None)
}

/// On macOS, transparently bridge Linux-bound MARS commands into the configured
/// Lima Linux VM (`MARS_LIMA_VM`, default `mars-runtime`, falling back to an
/// existing `mars-linux` VM when unset) with kernel-enforced refcounted
/// start/stop leases and serialized private guest-native candidates.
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
    let explicit_vm = std::env::var("MARS_LIMA_VM")
        .ok()
        .filter(|v| !v.trim().is_empty());
    if let Some(name) = explicit_vm.as_deref() {
        anyhow::ensure!(
            is_valid_lima_vm_name(name),
            "MARS_LIMA_VM must name a Lima instance"
        );
    }
    let Some((vm_name, mut vm_info)) = inspect_lima_vm(&limactl, explicit_vm.as_deref())? else {
        return Ok(None);
    };

    anyhow::ensure!(
        !scan_normalized_args(normalized_args)
            .iter()
            .any(|role| matches!(role,
            ArgRole::FlagOrPositional(value) if *value == OsStr::new("--state-dir")
                || value.to_str().is_some_and(|text| text.starts_with("--state-dir=")))),
        "macOS bridge cannot import --state-dir host control state; use the retained guest session's default state"
    );
    let subcommand = first_subcommand(normalized_args).unwrap_or_default();
    let repo_optional = REPO_OPTIONAL_SUBCOMMANDS.contains(&subcommand);
    let host_cwd = std::env::current_dir()
        .ok()
        .map(|p| std::fs::canonicalize(&p).unwrap_or(p));
    let host_repo = resolve_verified_host_git_repo(normalized_args, repo_optional)?;
    let _setup_lock = lock_against_setup(&vm_name)?;

    // Install SIGINT/SIGTERM trap BEFORE acquiring VM lease or staging files so
    // interruption at any point during setup, execution, or cleanup allows
    // StageGuard and VmLeaseGuard::drop to run cleanly before signal handlers restore.
    let _sig_guard = BridgeSignalGuard::install()?;
    let lease = VmLeaseGuard::acquire(&limactl, &vm_name)?;
    verify_guest_isolation(&limactl, &vm_name)?;

    if vm_info.guest_home.is_none() {
        vm_info.guest_home = query_guest_home(&limactl, &vm_name);
    }
    let guest_home = vm_info.guest_home.as_deref().ok_or_else(|| {
        anyhow::anyhow!("failed to determine guest home directory for Lima VM '{vm_name}'")
    })?;

    let guest_mars_bin = resolve_guest_mars_bin(&limactl, &vm_name)?;
    candidate::verify_guest_version(&limactl, &vm_name, &guest_mars_bin)?;
    let explicit_runtime_config = scan_normalized_args(normalized_args).iter().any(|role| {
        matches!(role, ArgRole::FlagOrPositional(value)
            if value.to_str().is_some_and(|text| text == "--machine-global-config"
                || text.starts_with("--machine-global-config=")))
    });
    let default_mg = if subcommand == "doctor" || (subcommand == "run" && !explicit_runtime_config)
    {
        Some(verify_guest_machine_global(&limactl, &vm_name, guest_home)?)
    } else {
        None
    };
    let cam = crate::macos_vm_cam::prepare_bridge_observation(subcommand)?;
    let selected_session = std::env::var("MARS_LIMA_SESSION").ok();
    candidate::check_session_selection(subcommand, selected_session.as_deref())?;
    if host_repo.is_none() {
        anyhow::ensure!(
            selected_session.is_none(),
            "MARS_LIMA_SESSION requires a host repository"
        );
    }
    let host_inputs =
        resolve_host_inputs(normalized_args, host_repo.as_deref(), host_cwd.as_deref())?;
    if !host_inputs.is_empty() {
        anyhow::ensure!(
            host_repo.is_some(),
            "host file staging requires a host Git repository; pass --repo"
        );
    }
    let read_inputs = candidate::read_host_inputs(&host_inputs)?;
    let preview = selected_session.is_none() && matches!(subcommand, "doctor" | "plan");
    let (session, workdir) = match host_repo.as_ref() {
        Some(repo) => {
            let repo_hash = sha256_hex(repo.as_os_str().as_encoded_bytes());
            let session = candidate::prepare_session(
                &limactl,
                &vm_name,
                guest_home,
                repo,
                &repo_hash,
                selected_session.as_deref(),
                preview,
            )?;
            let wd = guest_workdir_for_host_cwd(&session.repo, repo, host_cwd.as_deref());
            if let Some(notice) = session.hygiene.as_ref().and_then(candidate::hygiene_notice) {
                eprintln!("{notice}");
            }
            if session.preview {
                eprintln!(
                    "Lima preview session {} (temporary checkout: {})",
                    session.session, session.repo
                );
            } else {
                eprintln!(
                    "macOS bridge session: {} (committed source {}); candidate/evidence: {}. \
                     Follow up with MARS_LIMA_SESSION={}; guest changes require reviewed host integration.",
                    session.session, session.head, session.repo, session.session
                );
            }
            (Some(session), wd)
        }
        None => (None, guest_home.to_string()),
    };
    let preview_guard = session.as_ref().map(|session| {
        PreviewSessionGuard::new(
            session.session.clone(),
            session.repo.clone(),
            session.preview,
            || candidate::retire_preview(&limactl, &vm_name, guest_home, session),
        )
    });
    let guest_repo = session.as_ref().map(|session| session.repo.as_str());
    let staged_pairs =
        candidate::stage_read_files(&limactl, &vm_name, session.as_ref(), &read_inputs)?;
    let default_mg_ref = default_mg.as_ref().map(|cfg| (cfg.as_str(), "runtime"));
    let rewritten = rewrite_bridge_args_with_attachment(
        normalized_args,
        guest_repo,
        &staged_pairs,
        default_mg_ref,
        cam.as_ref().map(|attachment| attachment.flag),
    );

    let lease_id = lease
        .lease_file
        .file_stem()
        .and_then(OsStr::to_str)
        .ok_or_else(|| anyhow::anyhow!("Lima bridge lease has no unit identifier"))?;
    let mut cmd = std::process::Command::new(&limactl);
    cmd.arg("shell")
        .arg("--tty=false")
        .arg("--workdir")
        .arg(&workdir)
        .arg(&vm_name)
        .arg("--")
        .arg("/usr/bin/systemd-run")
        .arg("--user")
        .arg("--wait")
        .arg("--pipe")
        .arg("--collect")
        .arg("--quiet")
        .arg("--expand-environment=no")
        .arg(format!("--unit=mars-macos-bridge-{lease_id}.service"))
        .arg("-p")
        .arg("Delegate=yes")
        .arg("-p")
        .arg("UMask=0022")
        .arg("-p")
        .arg("KillMode=control-group")
        .arg(format!("--working-directory={workdir}"))
        .arg("--");
    cmd.args([
        "/usr/bin/python3",
        "-I",
        "-c",
        include_str!("macos_vm_bridge/guest_command.py"),
    ]);
    if let Some(session) = session.as_ref() {
        let session_dir = format!(
            "{}/mars-bridge-sessions/{}",
            guest_home.trim_end_matches('/'),
            session.session
        );
        cmd.args(["--session-lock", &session_dir, "--"]);
    }
    cmd.arg(&guest_mars_bin).args(&rewritten);
    if matches!(
        subcommand,
        "run" | "resume" | "re-audit" | "steer" | "feedback"
    ) {
        lease.retain_runtime()?;
    }
    let packet = cam
        .as_ref()
        .map_or(&[][..], |attachment| attachment.packet.as_slice());
    let code = run_child_preserving_drop(cmd, true, packet)?;
    if let Some(guard) = preview_guard {
        guard.finish_with_exit_code(code);
    }
    if let Some(session) = session.as_ref().filter(|s| !s.preview) {
        maybe_retire_untouched_run_session(
            subcommand,
            selected_session.as_deref(),
            code,
            &session.session,
            &session.repo,
            || candidate::retire_if_untouched(&limactl, &vm_name, guest_home, session),
        );
    }
    Ok(Some(code))
}

#[cfg(target_os = "macos")]
fn lock_against_setup(vm_name: &str) -> anyhow::Result<std::fs::File> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let home = PathBuf::from(
        std::env::var_os("HOME").ok_or_else(|| anyhow::anyhow!("Lima bridge requires HOME"))?,
    );
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(home.join(format!(".mars-macos-vm-{vm_name}.lock")))?;
    let info = lock.metadata()?;
    // SAFETY: geteuid has no preconditions and does not access Rust memory.
    let uid = unsafe { libc::geteuid() };
    anyhow::ensure!(
        info.is_file() && info.uid() == uid && info.nlink() == 1 && info.mode() & 0o077 == 0,
        "Lima setup lock failed file-policy validation"
    );
    // SAFETY: lock owns the open descriptor throughout the invocation.
    let acquired = unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) };
    anyhow::ensure!(
        acquired == 0,
        "Lima setup or scripted execution holds the VM lock"
    );
    match home.join(format!(".mars-macos-vm-{vm_name}.active")).symlink_metadata() {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(lock),
        Err(error) => Err(error.into()),
        Ok(_) => anyhow::bail!("Lima has an unresolved setup or execution marker; verify VM ownership and unit clearance before retrying"),
    }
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
fn run_child_preserving_drop(
    mut cmd: std::process::Command,
    guarded: bool,
    packet: &[u8],
) -> anyhow::Result<i32> {
    use std::io::Write;
    use std::os::fd::AsRawFd;
    use std::time::{Duration, Instant};

    let pre_sig = RECEIVED_SIGNAL.load(std::sync::atomic::Ordering::SeqCst);
    if pre_sig != 0 {
        return Ok(128 + pre_sig);
    }
    if guarded {
        cmd.stdin(std::process::Stdio::piped());
    }
    let mut initial = u32::try_from(packet.len())?.to_be_bytes().to_vec();
    initial.extend_from_slice(packet);
    let mut pending = initial.as_slice();
    let mut child = cmd.spawn()?;
    let mut channel = child.stdin.take();
    if let Some(pipe) = &channel {
        // SAFETY: the child stdin handle owns the descriptor. The bridge
        // never blocks on a hung transport while it is handling cancellation.
        let result = unsafe { libc::fcntl(pipe.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) };
        if result == -1 {
            let error = std::io::Error::last_os_error();
            drop(channel);
            let _ = child.kill();
            let _ = child.wait();
            return Err(error.into());
        }
    }
    let mut next_heartbeat = Instant::now();
    let mut forwarded = false;
    let mut forwarded_at = None;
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
            if guarded {
                channel.take();
            } else {
                let pid = child.id() as libc::pid_t;
                if pid > 0 {
                    unsafe {
                        let _ = libc::kill(pid, sig);
                    }
                }
            }
            forwarded = true;
            forwarded_at = Some(Instant::now());
        } else if forwarded
            && forwarded_at
                .is_some_and(|t| t.elapsed() >= Duration::from_secs(if guarded { 25 } else { 5 }))
        {
            let _ = child.kill();
            let _ = child.wait();
            return Ok(128 + sig);
        }
        if !pending.is_empty() {
            if let Some(pipe) = &mut channel {
                match pipe.write(pending) {
                    Ok(written) => pending = &pending[written..],
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(_) => {
                        channel.take();
                    }
                }
            }
        } else if Instant::now() >= next_heartbeat {
            next_heartbeat = Instant::now() + Duration::from_secs(1);
            if let Some(pipe) = &mut channel {
                if let Err(error) = pipe.write_all(b"1") {
                    if error.kind() != std::io::ErrorKind::WouldBlock {
                        channel.take();
                    }
                }
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[cfg(any(target_os = "macos", test))]
#[derive(Debug, Clone, PartialEq, Eq)]
struct LimaVmInfo {
    guest_home: Option<String>,
}

#[cfg(any(target_os = "macos", test))]
fn is_valid_lima_vm_name(vm_name: &str) -> bool {
    (1..=128).contains(&vm_name.len())
        && vm_name
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && vm_name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
}

#[cfg(any(target_os = "macos", test))]
fn parse_lima_vm_entry(value: &serde_json::Value) -> anyhow::Result<LimaVmInfo> {
    let config = value
        .get("config")
        .ok_or_else(|| anyhow::anyhow!("Lima did not report the VM configuration"))?;
    let mounts_empty = match config.get("mounts") {
        None | Some(serde_json::Value::Null) => true,
        Some(serde_json::Value::Array(mounts)) => mounts.is_empty(),
        _ => false,
    };
    anyhow::ensure!(
        mounts_empty
            && config
                .pointer("/ssh/forwardAgent")
                .and_then(serde_json::Value::as_bool)
                == Some(false),
        "Lima bridge requires a VM with no host mounts and SSH agent forwarding disabled"
    );
    let guest_home = value
        .pointer("/config/user/home")
        .and_then(|v| v.as_str())
        .filter(|v| !v.trim().is_empty())
        .map(str::to_string);
    Ok(LimaVmInfo { guest_home })
}

#[cfg(any(target_os = "macos", test))]
fn select_lima_vm_from_list_json(
    stdout: &str,
    explicit_vm: Option<&str>,
) -> anyhow::Result<Option<(String, LimaVmInfo)>> {
    let explicit = explicit_vm.filter(|v| !v.trim().is_empty());
    if let Some(target) = explicit {
        anyhow::ensure!(
            is_valid_lima_vm_name(target),
            "MARS_LIMA_VM must name a Lima instance"
        );
        for line in stdout.lines().filter(|line| !line.trim().is_empty()) {
            let Ok(value) = serde_json::from_str::<serde_json::Value>(line) else {
                continue;
            };
            if value.get("name").and_then(|v| v.as_str()) == Some(target) {
                return Ok(Some((target.to_string(), parse_lima_vm_entry(&value)?)));
            }
        }
        return Ok(None);
    }

    let mut default_entry: Option<serde_json::Value> = None;
    let mut legacy_entry: Option<serde_json::Value> = None;
    for line in stdout.lines().filter(|line| !line.trim().is_empty()) {
        let Ok(value) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        match value.get("name").and_then(|v| v.as_str()) {
            Some(DEFAULT_LIMA_VM_NAME) if default_entry.is_none() => default_entry = Some(value),
            Some(LEGACY_LIMA_VM_NAME) if legacy_entry.is_none() => legacy_entry = Some(value),
            _ => {}
        }
    }
    if let Some(entry) = default_entry {
        return Ok(Some((
            DEFAULT_LIMA_VM_NAME.to_string(),
            parse_lima_vm_entry(&entry)?,
        )));
    }
    if let Some(entry) = legacy_entry {
        return Ok(Some((
            LEGACY_LIMA_VM_NAME.to_string(),
            parse_lima_vm_entry(&entry)?,
        )));
    }
    Ok(None)
}

#[cfg(target_os = "macos")]
fn find_limactl() -> Option<PathBuf> {
    use std::os::unix::fs::PermissionsExt;

    [
        "/opt/homebrew/bin/limactl",
        "/usr/local/bin/limactl",
        "/run/current-system/sw/bin/limactl",
    ]
    .into_iter()
    .map(PathBuf::from)
    .find(|path| {
        path.metadata()
            .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
    })
}

#[cfg(target_os = "macos")]
fn inspect_lima_vm(
    limactl: &Path,
    explicit_vm: Option<&str>,
) -> anyhow::Result<Option<(String, LimaVmInfo)>> {
    let output = std::process::Command::new(limactl)
        .args(["list", "--json"])
        .output()?;
    if !output.status.success() {
        return Ok(None);
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    select_lima_vm_from_list_json(&stdout, explicit_vm)
}

#[cfg(target_os = "macos")]
fn verify_guest_isolation(limactl: &Path, vm_name: &str) -> anyhow::Result<()> {
    let probe = r#"set -eu
test -z "${SSH_AUTH_SOCK:-}" || exit 1
while IFS=' ' read -r source target fstype rest; do
    case "$target" in /Users|/Users/*|/mnt/mac|/mnt/mac/*|/Volumes|/Volumes/*) exit 1 ;; esac
    case "$fstype" in virtiofs|9p|fuse.sshfs|vboxsf|cifs|nfs|nfs4) exit 1 ;; esac
done </proc/mounts
"#;
    let status = std::process::Command::new(limactl)
        .args([
            "shell",
            "--workdir",
            "/",
            vm_name,
            "--",
            "/bin/sh",
            "-c",
            probe,
        ])
        .status()?;
    anyhow::ensure!(
        status.success(),
        "Lima guest isolation check refused host mounts or agent forwarding"
    );
    Ok(())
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
#[cfg(all(target_os = "macos", test))]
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
#[cfg(all(target_os = "macos", test))]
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
#[cfg(all(target_os = "macos", test))]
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

#[cfg(target_os = "macos")]
fn verify_guest_machine_global(
    limactl: &Path,
    vm_name: &str,
    guest_home: &str,
) -> anyhow::Result<String> {
    let config_path = format!(
        "{}/mars-config/machine-global.json",
        guest_home.trim_end_matches('/')
    );
    let status = std::process::Command::new(limactl)
        .args([
            "shell",
            "--workdir",
            "/",
            vm_name,
            "--",
            "/usr/bin/python3",
            "-I",
            "-c",
            include_str!("macos_vm_bridge/guest_runtime.py"),
            &config_path,
        ])
        .status()?;
    anyhow::ensure!(
        status.success(),
        "Lima runtime binding refused; re-apply scripts/macos/mars-macos-setup.py from matching committed source"
    );
    Ok(config_path)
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

    fn retain_runtime(&self) -> anyhow::Result<()> {
        let _lock = lock_file_blocking(&self.lease_dir.join("lifecycle.lock"))?;
        match std::fs::remove_file(self.lease_dir.join("owned.marker")) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(anyhow::anyhow!(
                "could not preserve Lima VM for retained supervisor state: {error}"
            )),
        }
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
    fn subdir_workdir_preserves_relative_paths_and_stages_explicit_inputs() {
        let repo = tempfile::tempdir().unwrap();
        let docs = repo.path().join("docs");
        std::fs::create_dir_all(&docs).unwrap();
        let goal_in_docs = docs.join("goal.md");
        std::fs::write(&goal_in_docs, "goal\n").unwrap();

        let args = os_args(&["mars", "run", "--from-goal", "goal.md"]);
        // Relative input is deliberately staged independently of committed source.
        assert_eq!(
            collect_host_file_args(&args, Some(repo.path()), Some(&docs)),
            vec![PathBuf::from("goal.md")]
        );
        assert_eq!(
            guest_workdir_for_host_cwd(
                "/home/dev.guest/mars-host-repos/r-123",
                repo.path(),
                Some(&docs)
            ),
            "/home/dev.guest/mars-host-repos/r-123/docs"
        );

        // When invoked from outside the repo (e.g. parent dir with `--repo repo --from-goal repo/docs/goal.md`),
        // guest runs at candidate root, so the relative path MUST be staged instead of preserved as-is.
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
        // Positional plans and explicitly named prior data are deliberate inputs too.
        let collected = collect_host_file_args(&args, None, None);
        assert_eq!(collected, vec![positional, prior, outside.clone()]);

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
    fn positional_inputs_respect_value_flags_literal_tokens_and_double_dash() {
        let args = os_args(&[
            "mars",
            "plan",
            "--objective-profile",
            "profile",
            "--repo",
            "/host/repo",
            "--json",
            "/scratch/task ;$(echo x).md",
        ]);
        assert_eq!(
            collect_host_file_args(&args, None, None),
            vec![PathBuf::from("/scratch/task ;$(echo x).md")]
        );
        let args = os_args(&[
            "mars",
            "run",
            "--run-id",
            "run-name",
            "--max-tokens",
            "100",
            "--runtime",
            "fake",
            "--",
            "-plan.json",
        ]);
        assert_eq!(
            collect_host_file_args(&args, None, None),
            vec![PathBuf::from("-plan.json")]
        );
        let args = os_args(&[
            "mars",
            "run",
            "--literal-goal",
            "--from-goal=/private/secret",
            "--run-id",
            "--help",
        ]);
        assert!(should_bridge_args(&args));
        assert!(collect_host_file_args(&args, None, None).is_empty());
    }

    #[test]
    fn input_bases_match_cli_contract_and_refuse_ambiguous_reuse() {
        let args = os_args(&[
            "mars",
            "run",
            "--repo",
            "/repo",
            "--from-goal",
            "goal.md",
            "--prior-data=prior.json",
            "--quota-config",
            "quota.json",
        ]);
        assert_eq!(
            resolve_host_inputs(&args, Some(Path::new("/repo")), Some(Path::new("/cwd"))).unwrap(),
            vec![
                ("goal.md".into(), "/cwd/goal.md".into()),
                ("prior.json".into(), "/repo/prior.json".into()),
                ("quota.json".into(), "/repo/quota.json".into())
            ]
        );
        let args = os_args(&[
            "mars",
            "run",
            "--from-goal",
            "same.json",
            "--prior-data",
            "same.json",
        ]);
        assert!(
            resolve_host_inputs(&args, Some(Path::new("/repo")), Some(Path::new("/cwd"))).is_err()
        );
        assert!(
            resolve_host_inputs(&args, Some(Path::new("/repo")), Some(Path::new("/repo"))).is_ok()
        );
    }

    #[test]
    fn generated_options_precede_double_dash_positional_input() {
        let args = os_args(&["mars", "run", "--", "-plan.json"]);
        let rewritten = rewrite_bridge_args(
            &args,
            Some("/guest/repo"),
            &[(
                PathBuf::from("-plan.json"),
                "/guest/repo/.mars/bridge-inputs/input-0.json".into(),
            )],
            None,
        );
        assert_eq!(
            rewritten,
            os_args(&[
                "run",
                "--repo",
                "/guest/repo",
                "--",
                "/guest/repo/.mars/bridge-inputs/input-0.json"
            ])
        );
    }

    #[test]
    fn staged_repository_inputs_use_each_consumers_path_contract() {
        let args = os_args(&["mars", "plan", "task.md", "--repo", "/host/repo"]);
        let rewritten = rewrite_bridge_args(
            &args,
            Some("/guest/repo"),
            &[(
                PathBuf::from("task.md"),
                "/guest/repo/.mars/bridge-inputs/task.md".into(),
            )],
            None,
        );
        assert_eq!(
            rewritten,
            os_args(&[
                "plan",
                "/guest/repo/.mars/bridge-inputs/task.md",
                "--repo",
                "/guest/repo"
            ])
        );
        let args = os_args(&[
            "mars",
            "run",
            "--from-goal=goal.md",
            "--prior-data",
            "prior.json",
            "--quota-config=quota.json",
        ]);
        let pairs = ["goal.md", "prior.json", "quota.json"].map(|name| {
            (
                PathBuf::from(name),
                format!("/guest/repo/.mars/bridge-inputs/{name}"),
            )
        });
        let rewritten = rewrite_bridge_args(&args, Some("/guest/repo"), &pairs, None);
        assert_eq!(
            rewritten,
            os_args(&[
                "run",
                "--from-goal=/guest/repo/.mars/bridge-inputs/goal.md",
                "--prior-data",
                ".mars/bridge-inputs/prior.json",
                "--quota-config=.mars/bridge-inputs/quota.json",
                "--repo",
                "/guest/repo"
            ])
        );
    }

    #[test]
    fn cam_attachment_inserts_the_private_flag_before_the_option_terminator() {
        let args = vec!["mars".into(), "run".into(), "--".into(), "plan.json".into()];
        let rewritten = rewrite_bridge_args_with_attachment(
            &args,
            None,
            &[],
            None,
            Some("--lima-cam-run-stdin"),
        );
        assert_eq!(
            rewritten,
            ["run", "--lima-cam-run-stdin", "--", "plan.json"]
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
        assert_eq!(run_child_preserving_drop(cmd, false, &[]).unwrap(), 0);
        cmd = std::process::Command::new("/usr/bin/false");
        assert_eq!(run_child_preserving_drop(cmd, false, &[]).unwrap(), 1);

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
            let code = run_child_preserving_drop(long_cmd, false, &[]).unwrap();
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

    #[test]
    fn preview_session_guard_retires_on_pre_launch_error_and_preserves_original_error() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        // Case 1a: preview session + pre-launch Err + retire succeeds -> retire called once, original Err propagated.
        let retire_calls = AtomicUsize::new(0);
        let result: anyhow::Result<i32> = (|| {
            let _guard = PreviewSessionGuard::new(
                "0123456789abcdef0123456789abcdef".to_string(),
                "/home/user/mars-bridge-sessions/0123456789abcdef0123456789abcdef/repo".to_string(),
                true,
                || {
                    retire_calls.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                },
            );
            anyhow::bail!("stage transport failed");
        })();
        assert_eq!(retire_calls.load(Ordering::SeqCst), 1);
        assert!(result
            .expect_err("original error must propagate")
            .to_string()
            .contains("stage transport failed"));

        // Case 1b: preview session + pre-launch Err + retire itself returns Err -> retire called once, original Err not masked.
        let retire_calls = AtomicUsize::new(0);
        let result: anyhow::Result<i32> = (|| {
            let _guard = PreviewSessionGuard::new(
                "0123456789abcdef0123456789abcdef".to_string(),
                "/home/user/mars-bridge-sessions/0123456789abcdef0123456789abcdef/repo".to_string(),
                true,
                || {
                    retire_calls.fetch_add(1, Ordering::SeqCst);
                    anyhow::bail!("retire refused");
                },
            );
            anyhow::bail!("spawn failed");
        })();
        assert_eq!(retire_calls.load(Ordering::SeqCst), 1);
        assert!(result
            .expect_err("original error must not be masked by retire failure")
            .to_string()
            .contains("spawn failed"));
    }

    #[test]
    fn preview_session_guard_exit_code_and_non_preview_semantics() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        // Case 2: preview session + Ok(0) -> retire called once.
        let retire_calls = AtomicUsize::new(0);
        let guard = PreviewSessionGuard::new(
            "0123456789abcdef0123456789abcdef".to_string(),
            "/home/user/mars-bridge-sessions/0123456789abcdef0123456789abcdef/repo".to_string(),
            true,
            || {
                retire_calls.fetch_add(1, Ordering::SeqCst);
                Ok(())
            },
        );
        guard.finish_with_exit_code(0);
        assert_eq!(retire_calls.load(Ordering::SeqCst), 1);

        // Case 3a: preview session + Ok(nonzero) + default (keep_failed_preview=false) -> retired to avoid leaks.
        let retire_calls = AtomicUsize::new(0);
        let guard = PreviewSessionGuard::new(
            "0123456789abcdef0123456789abcdef".to_string(),
            "/home/user/mars-bridge-sessions/0123456789abcdef0123456789abcdef/repo".to_string(),
            true,
            || {
                retire_calls.fetch_add(1, Ordering::SeqCst);
                Ok(())
            },
        );
        guard.finish_with_exit_code_and_keep(1, false);
        assert_eq!(retire_calls.load(Ordering::SeqCst), 1);

        // Case 3b: preview session + Ok(nonzero) + MARS_LIMA_KEEP_FAILED_PREVIEW=1 -> retained for diagnostics.
        let retire_calls = AtomicUsize::new(0);
        let guard = PreviewSessionGuard::new(
            "0123456789abcdef0123456789abcdef".to_string(),
            "/home/user/mars-bridge-sessions/0123456789abcdef0123456789abcdef/repo".to_string(),
            true,
            || {
                retire_calls.fetch_add(1, Ordering::SeqCst);
                Ok(())
            },
        );
        guard.finish_with_exit_code_and_keep(1, true);
        assert_eq!(retire_calls.load(Ordering::SeqCst), 0);

        // Case 4a: non-preview session + Err -> NEVER calls retire.
        let retire_calls = AtomicUsize::new(0);
        let result: anyhow::Result<i32> = (|| {
            let _guard = PreviewSessionGuard::new(
                "0123456789abcdef0123456789abcdef".to_string(),
                "/home/user/mars-bridge-sessions/0123456789abcdef0123456789abcdef/repo".to_string(),
                false,
                || {
                    retire_calls.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                },
            );
            anyhow::bail!("pre-launch failure");
        })();
        assert!(result.is_err());
        assert_eq!(retire_calls.load(Ordering::SeqCst), 0);

        // Case 4b: non-preview session + Ok(0) -> NEVER calls retire.
        let retire_calls = AtomicUsize::new(0);
        let guard = PreviewSessionGuard::new(
            "0123456789abcdef0123456789abcdef".to_string(),
            "/home/user/mars-bridge-sessions/0123456789abcdef0123456789abcdef/repo".to_string(),
            false,
            || {
                retire_calls.fetch_add(1, Ordering::SeqCst);
                Ok(())
            },
        );
        guard.finish_with_exit_code(0);
        assert_eq!(retire_calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn maybe_retire_untouched_run_session_only_checks_fresh_failed_runs() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let sid = "0123456789abcdef0123456789abcdef";
        let repo = "/home/user/mars-bridge-sessions/0123456789abcdef0123456789abcdef/repo";

        // Fresh `run` with non-zero exit invokes check and returns true when retired.
        let calls = AtomicUsize::new(0);
        assert!(maybe_retire_untouched_run_session(
            "run",
            None,
            1,
            sid,
            repo,
            || {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(true)
            }
        ));
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Fresh `run` with non-zero exit returns false when retained (had work/evidence).
        let calls = AtomicUsize::new(0);
        assert!(!maybe_retire_untouched_run_session(
            "run",
            None,
            1,
            sid,
            repo,
            || {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(false)
            }
        ));
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Resumed `MARS_LIMA_SESSION` is NEVER checked for retirement.
        let calls = AtomicUsize::new(0);
        assert!(!maybe_retire_untouched_run_session(
            "run",
            Some(sid),
            1,
            sid,
            repo,
            || {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(true)
            }
        ));
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        // Exit 0 `run` is NEVER checked for retirement.
        let calls = AtomicUsize::new(0);
        assert!(!maybe_retire_untouched_run_session(
            "run",
            None,
            0,
            sid,
            repo,
            || {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(true)
            }
        ));
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        // Non-`run` subcommand is NEVER checked for retirement.
        let calls = AtomicUsize::new(0);
        assert!(!maybe_retire_untouched_run_session(
            "resume",
            None,
            1,
            sid,
            repo,
            || {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(true)
            }
        ));
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn select_lima_vm_prefers_mars_runtime_and_falls_back_to_mars_linux() {
        let mars_runtime = r#"{"name":"mars-runtime","config":{"mounts":[],"ssh":{"forwardAgent":false},"user":{"home":"/home/rt"}}}"#;
        let mars_linux = r#"{"name":"mars-linux","config":{"mounts":[],"ssh":{"forwardAgent":false},"user":{"home":"/home/legacy"}}}"#;
        let both = format!("{mars_linux}\n{mars_runtime}\n");

        // Unset MARS_LIMA_VM prefers mars-runtime when both exist.
        let (name, info) = select_lima_vm_from_list_json(&both, None)
            .unwrap()
            .expect("should select mars-runtime");
        assert_eq!(name, "mars-runtime");
        assert_eq!(info.guest_home.as_deref(), Some("/home/rt"));

        // Unset MARS_LIMA_VM falls back to existing mars-linux when mars-runtime is absent.
        let (name, info) = select_lima_vm_from_list_json(mars_linux, None)
            .unwrap()
            .expect("should fall back to mars-linux");
        assert_eq!(name, "mars-linux");
        assert_eq!(info.guest_home.as_deref(), Some("/home/legacy"));

        // Unset MARS_LIMA_VM returns None when neither exists.
        assert!(select_lima_vm_from_list_json("", None).unwrap().is_none());

        // Explicit MARS_LIMA_VM=mars-linux selects mars-linux even when both exist.
        let (name, info) = select_lima_vm_from_list_json(&both, Some("mars-linux"))
            .unwrap()
            .expect("should honor explicit mars-linux");
        assert_eq!(name, "mars-linux");
        assert_eq!(info.guest_home.as_deref(), Some("/home/legacy"));

        // Explicit MARS_LIMA_VM=mars-runtime does NOT fall back to mars-linux.
        assert!(
            select_lima_vm_from_list_json(mars_linux, Some("mars-runtime"))
                .unwrap()
                .is_none()
        );

        // Invalid explicit MARS_LIMA_VM fails closed.
        assert!(select_lima_vm_from_list_json(&both, Some("../bad")).is_err());

        // Unsafe mars-runtime fails closed rather than silently falling back to mars-linux.
        let unsafe_rt = r#"{"name":"mars-runtime","config":{"mounts":[{"location":"~"}],"ssh":{"forwardAgent":false}}}"#;
        let unsafe_both = format!("{unsafe_rt}\n{mars_linux}\n");
        assert!(select_lima_vm_from_list_json(&unsafe_both, None).is_err());
    }
}
