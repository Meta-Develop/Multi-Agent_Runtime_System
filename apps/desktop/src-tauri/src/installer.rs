//! Allowlisted, non-privileged installer for provider CLIs and host prerequisites.
//!
//! The front end only ever passes dependency *ids*; every command line is built
//! here from a fixed catalog, so no arbitrary command string can cross the IPC
//! boundary. Installers run without elevation, with API/auth environment
//! variables removed, and under a bounded timeout.
//!
//! Detection mirrors the binary checks in `crates/account-manager/src/providers` (a provider is
//! also reported installed there when an official config file exists; this module
//! only decides whether the executable is present, which is what an installer
//! can change).

use serde::{Deserialize, Serialize};
use std::ffi::{OsStr, OsString};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

#[cfg(unix)]
use std::os::unix::process::CommandExt;

/// Wall-clock limit for one dependency install.
const INSTALL_TIMEOUT: Duration = Duration::from_secs(180);
/// Maximum characters of installer output returned to the UI.
const MAX_OUTPUT_CHARS: usize = 2000;
/// Bytes of each output stream retained in memory (the tail is kept).
const MAX_CAPTURE_BYTES: usize = 64 * 1024;
/// How long to wait for output readers once the child is gone.
const READER_GRACE: Duration = Duration::from_secs(2);
const POLL_INTERVAL: Duration = Duration::from_millis(100);

/// Environment variables removed from every installer child process.
const SCRUBBED_ENV_VARS: &[&str] = &[
    "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY",
    "GEMINI_API_KEY",
    "XAI_API_KEY",
    "GH_TOKEN",
    "GITHUB_TOKEN",
    "GOOGLE_API_KEY",
    "MISTRAL_API_KEY",
    "SSH_AUTH_SOCK",
    "SSH_AGENT_PID",
    "SSH_ASKPASS",
    "GIT_ASKPASS",
];

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum DependencyCategory {
    ProviderCli,
    HostPrerequisite,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DependencyStatus {
    pub id: String,
    pub display_name: String,
    pub category: DependencyCategory,
    pub installed: bool,
    pub can_auto_install: bool,
    /// Exact human-readable command the installer runs.
    pub install_command_display: Option<String>,
    /// Shown only when `can_auto_install` is false.
    pub manual_note: Option<String>,
    pub resolved_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct InstallItemResult {
    pub id: String,
    pub display_name: String,
    pub command_display: String,
    pub succeeded: bool,
    pub installed_after: bool,
    pub exit_code: Option<i32>,
    /// Bounded combined stdout/stderr.
    pub output_summary: String,
    pub error: Option<String>,
}

// ---------------------------------------------------------------------------
// Catalog
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Os {
    Mac,
    Windows,
    Linux,
}

impl Os {
    fn current() -> Self {
        if cfg!(target_os = "macos") {
            Os::Mac
        } else if cfg!(windows) {
            Os::Windows
        } else {
            Os::Linux
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum InstallKind {
    /// Node.js and npm via Homebrew (macOS); manual on Windows and Linux.
    Node,
    /// Lima via Homebrew (macOS only).
    Lima,
    /// Never installed automatically.
    Manual(&'static str),
    /// `npm install -g <package>`.
    NpmGlobal(&'static str),
    /// `uv tool install mistral-vibe`.
    Vibe,
    /// `curl -fsSL <url> | <shell>` on Unix; manual on Windows.
    ShellScript {
        shell: &'static str,
        curl_flags: &'static str,
        url: &'static str,
        windows_note: &'static str,
    },
}

#[derive(Debug, Clone, Copy)]
struct Spec {
    id: &'static str,
    display_name: &'static str,
    category: DependencyCategory,
    /// Installed when any of these resolve on the search path.
    binaries: &'static [&'static str],
    macos_only: bool,
    kind: InstallKind,
}

/// Dependency order matters: `node` precedes every npm-based recipe.
const CATALOG: &[Spec] = &[
    Spec {
        id: "node",
        display_name: "Node.js & npm",
        category: DependencyCategory::HostPrerequisite,
        binaries: &["node", "npm"],
        macos_only: false,
        kind: InstallKind::Node,
    },
    Spec {
        id: "lima",
        display_name: "Lima VM (limactl)",
        category: DependencyCategory::HostPrerequisite,
        binaries: &["limactl"],
        macos_only: true,
        kind: InstallKind::Lima,
    },
    Spec {
        id: "mars",
        display_name: "MARS CLI",
        category: DependencyCategory::HostPrerequisite,
        binaries: &["mars"],
        macos_only: false,
        kind: InstallKind::Manual(
            "Install with nix profile install or cargo install --locked --path . --bin mars.",
        ),
    },
    Spec {
        id: "antigravity-cli",
        display_name: "Antigravity CLI (agy)",
        category: DependencyCategory::ProviderCli,
        binaries: &["agy"],
        macos_only: false,
        kind: InstallKind::ShellScript {
            shell: "bash",
            curl_flags: "-fsSL",
            url: "https://antigravity.google/cli/install.sh",
            windows_note:
                "Install the Antigravity CLI manually; see the Antigravity documentation.",
        },
    },
    Spec {
        id: "vibe-cli",
        display_name: "Mistral Vibe (vibe)",
        category: DependencyCategory::ProviderCli,
        binaries: &["vibe"],
        macos_only: false,
        kind: InstallKind::Vibe,
    },
    Spec {
        id: "claude-code",
        display_name: "Claude Code",
        category: DependencyCategory::ProviderCli,
        binaries: &["claude"],
        macos_only: false,
        kind: InstallKind::NpmGlobal("@anthropic-ai/claude-code"),
    },
    Spec {
        id: "codex-cli",
        display_name: "Codex CLI",
        category: DependencyCategory::ProviderCli,
        binaries: &["codex"],
        macos_only: false,
        kind: InstallKind::NpmGlobal("@openai/codex"),
    },
    Spec {
        id: "grok-cli",
        display_name: "Grok CLI",
        category: DependencyCategory::ProviderCli,
        binaries: &["grok"],
        macos_only: false,
        kind: InstallKind::ShellScript {
            shell: "sh",
            curl_flags: "-fsSL",
            url: "https://x.ai/cli/install.sh",
            windows_note: "Follow xAI Grok CLI Windows installation docs.",
        },
    },
    Spec {
        id: "cursor",
        display_name: "Cursor",
        category: DependencyCategory::ProviderCli,
        binaries: &["cursor-agent", "cursor"],
        macos_only: false,
        kind: InstallKind::ShellScript {
            shell: "bash",
            curl_flags: "-fsSL",
            url: "https://cursor.com/install",
            windows_note: "Install Cursor from cursor.com.",
        },
    },
    // The provider adapter detects the `copilot` binary only (not `gh copilot`),
    // so detection here must match or the UI would hide a needed Install button.
    Spec {
        id: "github-copilot",
        display_name: "GitHub Copilot",
        category: DependencyCategory::ProviderCli,
        binaries: &["copilot"],
        macos_only: false,
        kind: InstallKind::NpmGlobal("@github/copilot"),
    },
];

fn catalog(os: Os) -> impl Iterator<Item = &'static Spec> {
    CATALOG
        .iter()
        .filter(move |spec| !spec.macos_only || os == Os::Mac)
}

fn find_spec(os: Os, id: &str) -> Option<&'static Spec> {
    catalog(os).find(|spec| spec.id == id)
}

// ---------------------------------------------------------------------------
// PATH handling
// ---------------------------------------------------------------------------

fn home_dir() -> Option<PathBuf> {
    let var = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    std::env::var_os(var)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

fn extra_search_dirs() -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    let home = home_dir();
    if cfg!(windows) {
        if let Some(appdata) = std::env::var_os("APPDATA") {
            dirs.push(PathBuf::from(appdata).join("npm"));
        }
        if let Some(local) = std::env::var_os("LOCALAPPDATA") {
            dirs.push(PathBuf::from(local).join("Programs"));
        }
        if let Some(program_files) = std::env::var_os("ProgramFiles") {
            dirs.push(PathBuf::from(program_files).join("nodejs"));
        }
        if let Some(home) = &home {
            dirs.push(home.join(".cargo").join("bin"));
            dirs.push(home.join(".local").join("bin"));
        }
    } else {
        for fixed in ["/opt/homebrew/bin", "/opt/homebrew/sbin", "/usr/local/bin"] {
            dirs.push(PathBuf::from(fixed));
        }
        if let Some(home) = &home {
            for relative in [
                ".local/bin",
                ".cargo/bin",
                ".npm-global/bin",
                ".volta/bin",
                ".bun/bin",
                ".nix-profile/bin",
            ] {
                dirs.push(home.join(relative));
            }
        }
        for fixed in ["/run/current-system/sw/bin", "/usr/bin", "/bin"] {
            dirs.push(PathBuf::from(fixed));
        }
    }
    dirs.retain(|dir| dir.is_dir());
    dirs
}

/// Append `extra` to `current` without duplicates or empty entries.
fn merge_path(current: &OsStr, extra: &[PathBuf]) -> OsString {
    let mut dirs: Vec<PathBuf> = Vec::new();
    for dir in std::env::split_paths(current).chain(extra.iter().cloned()) {
        if !dir.as_os_str().is_empty() && !dirs.contains(&dir) {
            dirs.push(dir);
        }
    }
    std::env::join_paths(dirs).unwrap_or_else(|_| current.to_os_string())
}

/// Current `PATH` plus the usual user/package-manager directories that exist.
///
/// A macOS `.app` launched from Finder inherits only `/usr/bin:/bin:/usr/sbin:/sbin`,
/// so Homebrew and user-level tool directories must be added explicitly.
fn augmented_path() -> OsString {
    let current = std::env::var_os("PATH").unwrap_or_default();
    merge_path(&current, &extra_search_dirs())
}

/// Resolve an executable on `path`, honoring `PATHEXT` on Windows.
fn find_binary(binary: &str, path: &OsStr) -> Option<PathBuf> {
    if binary.is_empty() {
        return None;
    }
    let extensions: Vec<String> = if cfg!(windows) && Path::new(binary).extension().is_none() {
        let raw = std::env::var("PATHEXT")
            .ok()
            .filter(|value| !value.trim().is_empty())
            .unwrap_or_else(|| ".COM;.EXE;.BAT;.CMD".to_string());
        raw.split(';')
            .map(str::trim)
            .filter(|ext| ext.starts_with('.') && ext.len() > 1)
            .map(str::to_ascii_lowercase)
            .collect()
    } else {
        Vec::new()
    };
    for dir in std::env::split_paths(path) {
        for ext in &extensions {
            let candidate = dir.join(format!("{binary}{ext}"));
            if is_executable(&candidate) {
                return Some(candidate);
            }
        }
        let direct = dir.join(binary);
        if is_executable(&direct) {
            return Some(direct);
        }
    }
    None
}

fn is_executable(path: &Path) -> bool {
    let Ok(metadata) = path.metadata() else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        metadata.is_file() && metadata.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    metadata.is_file()
}

fn resolve_installed(spec: &Spec, path: &OsStr) -> Option<PathBuf> {
    match spec.id {
        // Node needs both executables.
        "node" => {
            let node = find_binary("node", path)?;
            find_binary("npm", path)?;
            Some(node)
        }
        _ => spec
            .binaries
            .iter()
            .find_map(|binary| find_binary(binary, path)),
    }
}

// ---------------------------------------------------------------------------
// Plans
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
struct Recipe {
    program: &'static str,
    args: Vec<String>,
    display: String,
    /// Needs `npm`, which an earlier `node` install may provide.
    needs_npm: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Plan {
    Auto(Recipe),
    Manual {
        note: String,
        display: Option<String>,
    },
}

fn simple_recipe(program: &'static str, args: &[&str]) -> Recipe {
    let args: Vec<String> = args.iter().map(|arg| (*arg).to_string()).collect();
    let display = std::iter::once(program.to_string())
        .chain(args.iter().cloned())
        .collect::<Vec<_>>()
        .join(" ");
    Recipe {
        program,
        args,
        display,
        needs_npm: false,
    }
}

fn manual(note: &str) -> Plan {
    Plan::Manual {
        note: note.to_string(),
        display: None,
    }
}

fn plan_for(spec: &Spec, os: Os, path: &OsStr) -> Plan {
    let has = |binary: &str| find_binary(binary, path).is_some();
    match spec.kind {
        InstallKind::Manual(note) => manual(note),
        InstallKind::Node => match os {
            Os::Mac if has("brew") => {
                Plan::Auto(simple_recipe("brew", &["install", "node"]))
            }
            Os::Mac => manual("Install Homebrew or Node.js 22+ from nodejs.org"),
            // winget's OpenJS.NodeJS.LTS is a machine-wide MSI that raises UAC, so it is never automated.
            Os::Windows => manual(
                "Install Node.js 22+ from nodejs.org or via nvm-windows before running npm-based installs.",
            ),
            Os::Linux => manual("Install Node.js 22+ via your Linux package manager or nvm."),
        },
        InstallKind::Lima => match os {
            Os::Mac if has("brew") => {
                Plan::Auto(simple_recipe("brew", &["install", "lima"]))
            }
            _ => manual("Install Homebrew first, then run brew install lima."),
        },
        InstallKind::NpmGlobal(package) => {
            let mut recipe = simple_recipe("npm", &["install", "-g", package]);
            recipe.needs_npm = true;
            Plan::Auto(recipe)
        }
        InstallKind::Vibe if has("uv") => {
            Plan::Auto(simple_recipe("uv", &["tool", "install", "mistral-vibe"]))
        }
        InstallKind::Vibe => manual("Install uv and run uv tool install mistral-vibe."),
        InstallKind::ShellScript {
            shell,
            curl_flags,
            url,
            windows_note,
        } => {
            if os == Os::Windows {
                return manual(windows_note);
            }
            let display = format!("curl {curl_flags} {url} | {shell}");
            let flag = "-c";
            if has("curl") && has(shell) {
                Plan::Auto(Recipe {
                    program: shell,
                    args: vec![flag.to_string(), display.clone()],
                    display,
                    needs_npm: false,
                })
            } else {
                Plan::Manual {
                    note: format!(
                        "Requires curl and {shell} on PATH. Run in a terminal: {display}"
                    ),
                    display: Some(display),
                }
            }
        }
    }
}

fn status_for(spec: &Spec, os: Os, path: &OsStr, node_installable: bool) -> DependencyStatus {
    let resolved = resolve_installed(spec, path);
    let installed = resolved.is_some();
    let plan = plan_for(spec, os, path);
    let (can_auto_install, install_command_display, manual_note) = match &plan {
        Plan::Auto(recipe) => {
            let can = if recipe.needs_npm {
                find_binary("npm", path).is_some() || node_installable
            } else {
                true
            };
            if can {
                (true, Some(recipe.display.clone()), None)
            } else {
                (
                    false,
                    Some(recipe.display.clone()),
                    Some("Requires Node.js & npm. Install Node.js 22+ first.".to_string()),
                )
            }
        }
        Plan::Manual { note, display } => (false, display.clone(), Some(note.clone())),
    };
    DependencyStatus {
        id: spec.id.to_string(),
        display_name: spec.display_name.to_string(),
        category: spec.category,
        installed,
        can_auto_install,
        install_command_display,
        manual_note: if can_auto_install { None } else { manual_note },
        resolved_path: resolved.map(|found| found.to_string_lossy().into_owned()),
    }
}

fn statuses(os: Os, path: &OsStr) -> Vec<DependencyStatus> {
    let node_installable = find_spec(os, "node").is_some_and(|node| {
        resolve_installed(node, path).is_none() && matches!(plan_for(node, os, path), Plan::Auto(_))
    });
    catalog(os)
        .map(|spec| status_for(spec, os, path, node_installable))
        .collect()
}

/// Live detection of every dependency in catalog (dependency) order.
pub fn list_dependencies() -> Vec<DependencyStatus> {
    statuses(Os::current(), &augmented_path())
}

// ---------------------------------------------------------------------------
// Execution
// ---------------------------------------------------------------------------

fn is_secret_env_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    SCRUBBED_ENV_VARS.contains(&upper.as_str())
        || [
            "SECRET",
            "TOKEN",
            "PASSWORD",
            "CREDENTIAL",
            "API_KEY",
            "ACCESS_KEY",
            "BW_SESSION",
        ]
        .iter()
        .any(|needle| upper.contains(needle))
        || upper.ends_with("_AUTH")
}

fn build_command(program: &Path, args: &[String], path: &OsStr) -> Command {
    let mut command = Command::new(program);
    command.args(args);
    for name in SCRUBBED_ENV_VARS {
        command.env_remove(name);
    }
    for (name, _) in std::env::vars_os() {
        if name.to_str().is_some_and(is_secret_env_name) {
            command.env_remove(&name);
        }
    }
    command
        .env("PATH", path)
        .env("CI", "true")
        .env("NONINTERACTIVE", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    command.process_group(0);
    command
}

fn spawn_reader<R: Read + Send + 'static>(mut stream: R) -> mpsc::Receiver<Vec<u8>> {
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        let mut kept: Vec<u8> = Vec::new();
        let mut buffer = [0u8; 4096];
        loop {
            match stream.read(&mut buffer) {
                Ok(0) => break,
                Ok(read) => {
                    kept.extend_from_slice(&buffer[..read]);
                    if kept.len() > MAX_CAPTURE_BYTES {
                        let excess = kept.len() - MAX_CAPTURE_BYTES;
                        kept.drain(..excess);
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        let _ = sender.send(kept);
    });
    receiver
}

#[cfg(unix)]
fn installer_exited(child: &mut Child) -> std::io::Result<bool> {
    // Leave the group leader unreaped until after the group has been killed.
    // SAFETY: waitid fills an initialized siginfo_t for this owned child PID.
    unsafe {
        let mut info: libc::siginfo_t = std::mem::zeroed();
        let result = libc::waitid(
            libc::P_PID,
            child.id() as libc::id_t,
            &mut info,
            libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
        );
        if result == 0 {
            Ok(info.si_pid() != 0)
        } else {
            Err(std::io::Error::last_os_error())
        }
    }
}

#[cfg(windows)]
fn installer_exited(child: &mut Child) -> std::io::Result<bool> {
    child.try_wait().map(|status| status.is_some())
}

#[cfg(windows)]
mod windows {
    use std::ffi::c_void;
    use std::io;
    use std::mem::size_of;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
    use std::os::windows::process::CommandExt;
    use std::process::{Child, Command};
    use std::ptr::null_mut;

    const CREATE_SUSPENDED: u32 = 0x0000_0004;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION: u32 = 9;
    const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x2000;
    const TH32CS_SNAPTHREAD: u32 = 0x0000_0004;
    const THREAD_SUSPEND_RESUME: u32 = 0x0002;
    const INVALID_HANDLE_VALUE: RawHandle = -1isize as RawHandle;

    #[repr(C)]
    #[derive(Default)]
    struct BasicJobLimits {
        process_time: i64,
        job_time: i64,
        flags: u32,
        minimum_working_set: usize,
        maximum_working_set: usize,
        active_process_limit: u32,
        affinity: usize,
        priority: u32,
        scheduling: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct ExtendedJobLimits {
        basic: BasicJobLimits,
        io_counters: [u64; 6],
        process_memory: usize,
        job_memory: usize,
        peak_process_memory: usize,
        peak_job_memory: usize,
    }

    #[repr(C)]
    #[derive(Default)]
    struct ThreadEntry {
        size: u32,
        usage: u32,
        thread_id: u32,
        owner_process_id: u32,
        base_priority: i32,
        delta_priority: i32,
        flags: u32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateJobObjectW(attributes: *mut c_void, name: *const u16) -> RawHandle;
        fn SetInformationJobObject(
            job: RawHandle,
            class: u32,
            info: *const c_void,
            length: u32,
        ) -> i32;
        fn AssignProcessToJobObject(job: RawHandle, process: RawHandle) -> i32;
        fn CreateToolhelp32Snapshot(flags: u32, process_id: u32) -> RawHandle;
        fn Thread32First(snapshot: RawHandle, entry: *mut ThreadEntry) -> i32;
        fn Thread32Next(snapshot: RawHandle, entry: *mut ThreadEntry) -> i32;
        fn OpenThread(access: u32, inherit: i32, thread_id: u32) -> RawHandle;
        fn ResumeThread(thread: RawHandle) -> u32;
    }

    fn create_job() -> io::Result<OwnedHandle> {
        // SAFETY: A null security descriptor makes the unnamed job non-inheritable.
        unsafe {
            let job = CreateJobObjectW(null_mut(), std::ptr::null());
            if job.is_null() {
                return Err(io::Error::last_os_error());
            }
            let job = OwnedHandle::from_raw_handle(job);
            let mut limits = ExtendedJobLimits::default();
            limits.basic.flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            if SetInformationJobObject(
                job.as_raw_handle(),
                JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
                (&limits as *const ExtendedJobLimits).cast(),
                size_of::<ExtendedJobLimits>() as u32,
            ) == 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(job)
        }
    }

    fn resume_initial_thread(child: &Child) -> io::Result<()> {
        // Command keeps the primary thread handle private. A suspended process
        // has only its initial thread, which Toolhelp can locate by process ID.
        // SAFETY: The snapshot and thread handles are checked and owned, and the
        // entry size describes the writable, C-layout buffer passed to Toolhelp.
        unsafe {
            let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
            if snapshot == INVALID_HANDLE_VALUE {
                return Err(io::Error::last_os_error());
            }
            let snapshot = OwnedHandle::from_raw_handle(snapshot);
            let mut entry = ThreadEntry {
                size: size_of::<ThreadEntry>() as u32,
                ..ThreadEntry::default()
            };
            let mut found = Thread32First(snapshot.as_raw_handle(), &mut entry);
            while found != 0 {
                // Toolhelp can report a shorter entry on older implementations.
                let owner_field_end =
                    std::mem::offset_of!(ThreadEntry, owner_process_id) + size_of::<u32>();
                if entry.size as usize >= owner_field_end && entry.owner_process_id == child.id() {
                    let thread = OpenThread(THREAD_SUSPEND_RESUME, 0, entry.thread_id);
                    if thread.is_null() {
                        return Err(io::Error::last_os_error());
                    }
                    let thread = OwnedHandle::from_raw_handle(thread);
                    return match ResumeThread(thread.as_raw_handle()) {
                        1 => Ok(()),
                        u32::MAX => Err(io::Error::last_os_error()),
                        _ => Err(io::Error::other(
                            "unexpected installer thread suspend count",
                        )),
                    };
                }
                entry.size = size_of::<ThreadEntry>() as u32;
                found = Thread32Next(snapshot.as_raw_handle(), &mut entry);
            }
            Err(io::Error::last_os_error())
        }
    }

    pub(super) fn spawn(command: &mut Command) -> io::Result<(Child, OwnedHandle)> {
        let job = create_job()?;
        let mut child = command
            .creation_flags(CREATE_SUSPENDED | CREATE_NO_WINDOW)
            .spawn()?;
        // SAFETY: Both handles are live. The child remains suspended until
        // assignment succeeds, so it cannot launch an uncontained descendant.
        let assigned =
            unsafe { AssignProcessToJobObject(job.as_raw_handle(), child.as_raw_handle()) };
        let started = if assigned == 0 {
            Err(io::Error::last_os_error())
        } else {
            resume_initial_thread(&child)
        };
        if let Err(error) = started {
            drop(job);
            let _ = child.kill();
            let _ = child.wait();
            return Err(error);
        }
        Ok((child, job))
    }
}

#[derive(Debug, Default)]
struct RunOutcome {
    success: bool,
    exit_code: Option<i32>,
    output: String,
    error: Option<String>,
}

fn run_command(program: &Path, args: &[String], path: &OsStr, timeout: Duration) -> RunOutcome {
    let mut command = build_command(program, args, path);
    #[cfg(windows)]
    let spawned = windows::spawn(&mut command);
    #[cfg(unix)]
    let spawned = command.spawn().map(|child| (child, ()));
    let (mut child, _job) = match spawned {
        Ok(spawned) => spawned,
        Err(error) => {
            return RunOutcome {
                error: Some(format!("Failed to start installer: {error}")),
                ..RunOutcome::default()
            };
        }
    };
    let stdout = child.stdout.take().map(spawn_reader);
    let stderr = child.stderr.take().map(spawn_reader);
    let deadline = Instant::now() + timeout;
    let mut outcome = RunOutcome::default();
    loop {
        match installer_exited(&mut child) {
            Ok(true) => break,
            Ok(false) if Instant::now() >= deadline => {
                outcome.error = Some(format!(
                    "Installation timed out after {}s",
                    timeout.as_secs()
                ));
                break;
            }
            Ok(false) => std::thread::sleep(POLL_INTERVAL),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => {
                outcome.error = Some(format!("Failed to wait for installer: {error}"));
                break;
            }
        }
    }

    // Terminate remaining descendants before collecting output. A descendant
    // holding a pipe open can outlive even a successful installer.
    #[cfg(windows)]
    drop(_job);
    #[cfg(unix)]
    if let Ok(pid) = libc::pid_t::try_from(child.id()) {
        // SAFETY: The child became its own process group leader before exec.
        unsafe { libc::kill(-pid, libc::SIGKILL) };
    }
    if outcome.error.is_some() {
        let _ = child.kill();
    }
    match child.wait() {
        Ok(status) if outcome.error.is_none() => {
            outcome.success = status.success();
            outcome.exit_code = status.code();
            if !status.success() {
                outcome.error = Some(match status.code() {
                    Some(code) => format!("Installer exited with code {code}"),
                    None => "Installer was terminated by a signal".to_string(),
                });
            }
        }
        Err(error) if outcome.error.is_none() => {
            outcome.error = Some(format!("Failed to reap installer: {error}"));
        }
        _ => {}
    }
    let collect = |receiver: Option<mpsc::Receiver<Vec<u8>>>| {
        receiver
            .and_then(|receiver| receiver.recv_timeout(READER_GRACE).ok())
            .unwrap_or_default()
    };
    let mut combined = collect(stdout);
    combined.extend(collect(stderr));
    outcome.output = clean_output(&String::from_utf8_lossy(&combined));
    outcome
}

/// Drop ANSI escape sequences and normalize carriage returns.
fn strip_ansi(text: &str) -> String {
    let mut cleaned = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(character) = chars.next() {
        if character == '\u{1b}' {
            if chars.peek() == Some(&'[') {
                chars.next();
                for next in chars.by_ref() {
                    if ('\u{40}'..='\u{7e}').contains(&next) {
                        break;
                    }
                }
            }
        } else if character == '\r' {
            if chars.peek() != Some(&'\n') {
                cleaned.push('\n');
            }
        } else {
            cleaned.push(character);
        }
    }
    cleaned
}

fn clean_output(raw: &str) -> String {
    truncate_output(strip_ansi(raw).trim(), MAX_OUTPUT_CHARS)
}

/// Keep the last `max_chars` characters (errors appear at the end), on char boundaries.
fn truncate_output(text: &str, max_chars: usize) -> String {
    let total = text.chars().count();
    if total <= max_chars {
        return text.to_string();
    }
    let skip = total - max_chars;
    let start = text
        .char_indices()
        .nth(skip)
        .map_or(text.len(), |(index, _)| index);
    format!("…{}", &text[start..])
}

struct InstallGuard;

static INSTALL_RUNNING: AtomicBool = AtomicBool::new(false);

impl InstallGuard {
    fn acquire() -> Result<Self, String> {
        INSTALL_RUNNING
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| InstallGuard)
            .map_err(|_| "Another installation is already running.".to_string())
    }
}

impl Drop for InstallGuard {
    fn drop(&mut self) {
        INSTALL_RUNNING.store(false, Ordering::Release);
    }
}

fn failure(spec: &Spec, command_display: String, error: String) -> InstallItemResult {
    InstallItemResult {
        id: spec.id.to_string(),
        display_name: spec.display_name.to_string(),
        command_display,
        succeeded: false,
        installed_after: false,
        exit_code: None,
        output_summary: String::new(),
        error: Some(error),
    }
}

fn install_one(spec: &Spec, os: Os) -> InstallItemResult {
    let path = augmented_path();
    let plan = plan_for(spec, os, &path);
    let display = match &plan {
        Plan::Auto(recipe) => recipe.display.clone(),
        Plan::Manual { display, .. } => display.clone().unwrap_or_default(),
    };
    if resolve_installed(spec, &path).is_some() {
        return InstallItemResult {
            id: spec.id.to_string(),
            display_name: spec.display_name.to_string(),
            command_display: display,
            succeeded: true,
            installed_after: true,
            exit_code: None,
            output_summary: "Already installed.".to_string(),
            error: None,
        };
    }
    let recipe = match plan {
        Plan::Auto(recipe) => recipe,
        Plan::Manual { note, .. } => return failure(spec, display, note),
    };
    let program = match find_binary(recipe.program, &path) {
        Some(program) => program,
        None if recipe.needs_npm => {
            return failure(
                spec,
                display,
                "npm was not found. Install Node.js & npm first.".to_string(),
            )
        }
        None => {
            return failure(
                spec,
                display,
                format!("{} was not found on PATH.", recipe.program),
            )
        }
    };
    let outcome = run_command(&program, &recipe.args, &path, INSTALL_TIMEOUT);
    let installed_after = resolve_installed(spec, &augmented_path()).is_some();
    let succeeded = outcome.success && installed_after;
    let error = if succeeded {
        None
    } else if outcome.error.is_some() {
        outcome.error
    } else {
        Some(
            "Installer finished but the tool was not found on PATH. Open a new terminal or restart the app."
                .to_string(),
        )
    };
    InstallItemResult {
        id: spec.id.to_string(),
        display_name: spec.display_name.to_string(),
        command_display: display,
        succeeded,
        installed_after,
        exit_code: outcome.exit_code,
        output_summary: outcome.output,
        error,
    }
}

fn select_specs(
    os: Os,
    ids: Option<&[String]>,
    path: &OsStr,
) -> Result<Vec<&'static Spec>, String> {
    match ids {
        Some(ids) => {
            // Reject unknown ids before anything is spawned.
            for id in ids {
                if find_spec(os, id).is_none() {
                    let shown: String = id.chars().take(64).collect();
                    return Err(format!("Unknown dependency id: {shown}"));
                }
            }
            Ok(catalog(os)
                .filter(|spec| ids.iter().any(|id| id == spec.id))
                .collect())
        }
        None => {
            let current = statuses(os, path);
            Ok(catalog(os)
                .filter(|spec| {
                    current.iter().any(|status| {
                        status.id == spec.id && !status.installed && status.can_auto_install
                    })
                })
                .collect())
        }
    }
}

/// Install the selected dependencies sequentially, in catalog order.
/// `None` selects every dependency that is missing and auto-installable.
pub fn install_missing_dependencies(
    ids: Option<Vec<String>>,
) -> Result<Vec<InstallItemResult>, String> {
    let os = Os::current();
    let selected = select_specs(os, ids.as_deref(), &augmented_path())?;
    if selected.is_empty() {
        return Ok(Vec::new());
    }
    let _guard = InstallGuard::acquire()?;
    Ok(selected
        .into_iter()
        .map(|spec| install_one(spec, os))
        .collect())
}

/// Install exactly one allowlisted dependency.
pub fn install_dependency(target_id: &str) -> Result<InstallItemResult, String> {
    install_missing_dependencies(Some(vec![target_id.to_string()]))?
        .into_iter()
        .next()
        .ok_or_else(|| "No installer result was produced.".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    fn fake_bin_dir(names: &[&str]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().expect("tempdir");
        for name in names {
            let binary = dir.path().join(name);
            std::fs::write(&binary, b"#!/bin/sh\n").expect("write fake binary");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(binary, std::fs::Permissions::from_mode(0o755))
                    .expect("make fixture executable");
            }
        }
        dir
    }

    fn path_of(dir: &tempfile::TempDir) -> OsString {
        dir.path().as_os_str().to_os_string()
    }

    #[test]
    fn unknown_target_is_rejected_without_spawning() {
        let result = install_missing_dependencies(Some(vec![
            "codex-cli".to_string(),
            "rm -rf /".to_string(),
        ]));
        assert_eq!(result, Err("Unknown dependency id: rm -rf /".to_string()));
        let long = "x".repeat(500);
        let error = install_dependency(&long).expect_err("unknown id");
        assert!(error.len() < 100);
        assert!(!INSTALL_RUNNING.load(Ordering::Acquire));
    }

    #[test]
    fn lima_is_not_a_target_off_macos() {
        assert!(find_spec(Os::Linux, "lima").is_none());
        assert!(find_spec(Os::Windows, "lima").is_none());
        assert!(find_spec(Os::Mac, "lima").is_some());
    }

    #[test]
    fn catalog_places_node_before_npm_recipes() {
        let ids: Vec<&str> = catalog(Os::Mac).map(|spec| spec.id).collect();
        assert_eq!(ids.first(), Some(&"node"));
        let node = ids.iter().position(|id| *id == "node").expect("node");
        for spec in catalog(Os::Mac) {
            if matches!(spec.kind, InstallKind::NpmGlobal(_)) {
                let index = ids.iter().position(|id| *id == spec.id).expect("npm spec");
                assert!(node < index, "{} must follow node", spec.id);
            }
        }
    }

    #[test]
    fn secret_env_predicate_strips_secrets_and_keeps_plain_vars() {
        for name in [
            "AWS_SECRET_ACCESS_KEY",
            "BW_SESSION",
            "NPM_CONFIG__AUTH",
            "GOOGLE_APPLICATION_CREDENTIALS",
            "db_password",
            "AWS_ACCESS_KEY_ID",
        ] {
            assert!(is_secret_env_name(name), "{name} must be stripped");
        }
        for name in [
            "PATH",
            "HOME",
            "USER",
            "TMPDIR",
            "TERM",
            "LANG",
            "LC_ALL",
            "XDG_CONFIG_HOME",
            "HOMEBREW_PREFIX",
            "CI",
            "NONINTERACTIVE",
        ] {
            assert!(!is_secret_env_name(name), "{name} must be preserved");
        }
    }

    #[test]
    fn no_recipe_elevates_privileges() {
        let dir = fake_bin_dir(&["brew", "curl", "bash", "sh", "npm", "winget", "node"]);
        let path = path_of(&dir);
        let banned = ["winget", "sudo", "runas", "gsudo"];
        for os in [Os::Mac, Os::Windows, Os::Linux] {
            for spec in catalog(os) {
                if let Plan::Auto(recipe) = plan_for(spec, os, &path) {
                    let words: Vec<&str> = std::iter::once(recipe.program)
                        .chain(recipe.args.iter().map(String::as_str))
                        .chain(recipe.display.split_whitespace())
                        .collect();
                    for word in words {
                        assert!(!banned.contains(&word), "{} uses {word}", spec.id);
                    }
                }
            }
        }
        assert!(matches!(
            plan_for(
                find_spec(Os::Windows, "node").expect("node"),
                Os::Windows,
                &path
            ),
            Plan::Manual { .. }
        ));
    }

    #[test]
    fn secret_env_scrub_list_covers_api_keys() {
        for name in [
            "ANTHROPIC_API_KEY",
            "OPENAI_API_KEY",
            "GEMINI_API_KEY",
            "XAI_API_KEY",
            "GH_TOKEN",
            "GITHUB_TOKEN",
            "GOOGLE_API_KEY",
            "MISTRAL_API_KEY",
            "SSH_AUTH_SOCK",
            "SSH_AGENT_PID",
            "SSH_ASKPASS",
            "GIT_ASKPASS",
        ] {
            assert!(SCRUBBED_ENV_VARS.contains(&name), "{name}");
            assert!(is_secret_env_name(name));
        }
        assert!(is_secret_env_name("custom_service_token"));
        assert!(!is_secret_env_name("PATH"));
        assert!(!is_secret_env_name("HOME"));

        let command = build_command(Path::new("true"), &[], OsStr::new("/bin"));
        let removed: BTreeSet<String> = command
            .get_envs()
            .filter(|(_, value)| value.is_none())
            .map(|(name, _)| name.to_string_lossy().into_owned())
            .collect();
        for name in SCRUBBED_ENV_VARS {
            assert!(removed.contains(*name), "{name} not removed from child");
        }
        let set: Vec<_> = command
            .get_envs()
            .filter_map(|(name, value)| Some((name.to_str()?, value?.to_str()?)))
            .collect();
        assert!(set.contains(&("CI", "true")));
        assert!(set.contains(&("NONINTERACTIVE", "1")));
        assert!(set.contains(&("GIT_TERMINAL_PROMPT", "0")));
    }

    #[test]
    fn truncation_is_bounded_and_char_boundary_safe() {
        assert_eq!(truncate_output("short", 2000), "short");
        let long = "日本語🦀".repeat(1000);
        let truncated = truncate_output(&long, MAX_OUTPUT_CHARS);
        assert_eq!(truncated.chars().count(), MAX_OUTPUT_CHARS + 1);
        assert!(truncated.starts_with('…'));
        assert!(long.ends_with(&truncated[3..]));
        assert_eq!(truncate_output("", 0), "");
        assert_eq!(truncate_output("abc", 0), "…");
    }

    #[test]
    fn ansi_sequences_and_carriage_returns_are_normalized() {
        assert_eq!(
            strip_ansi("\u{1b}[32mok\u{1b}[0m\r\nnext\rline"),
            "ok\nnext\nline"
        );
    }

    #[test]
    fn list_dependencies_has_unique_ids_and_names() {
        let listed = list_dependencies();
        assert!(!listed.is_empty());
        let ids: BTreeSet<_> = listed.iter().map(|status| status.id.clone()).collect();
        assert_eq!(ids.len(), listed.len());
        for status in &listed {
            assert!(!status.display_name.trim().is_empty());
            assert_eq!(status.installed, status.resolved_path.is_some());
            if status.can_auto_install {
                assert!(status.install_command_display.is_some());
                assert!(status.manual_note.is_none());
            }
        }
        assert_eq!(listed[0].id, "node");
    }

    #[test]
    fn merge_path_deduplicates_and_skips_empty_entries() {
        let current = std::env::join_paths(["/a", "/b"]).expect("join");
        let merged = merge_path(
            &current,
            &[PathBuf::from("/b"), PathBuf::from("/c"), PathBuf::new()],
        );
        let dirs: Vec<_> = std::env::split_paths(&merged).collect();
        assert_eq!(
            dirs,
            [
                PathBuf::from("/a"),
                PathBuf::from("/b"),
                PathBuf::from("/c")
            ]
        );
    }

    #[test]
    fn augmented_path_keeps_current_entries_first() {
        let current = std::env::var_os("PATH").unwrap_or_default();
        let augmented = augmented_path();
        let original: Vec<_> = std::env::split_paths(&current).collect();
        let merged: Vec<_> = std::env::split_paths(&augmented).collect();
        let unique_original: Vec<_> = original.iter().fold(Vec::new(), |mut acc, dir| {
            if !dir.as_os_str().is_empty() && !acc.contains(dir) {
                acc.push(dir.clone());
            }
            acc
        });
        assert_eq!(&merged[..unique_original.len()], &unique_original[..]);
    }

    #[test]
    fn detection_follows_the_search_path_and_node_needs_npm() {
        let only_node = fake_bin_dir(&["node"]);
        let node = find_spec(Os::Linux, "node").expect("node spec");
        assert!(resolve_installed(node, &path_of(&only_node)).is_none());
        let both = fake_bin_dir(&["node", "npm", "cursor"]);
        assert!(resolve_installed(node, &path_of(&both)).is_some());
        let cursor = find_spec(Os::Linux, "cursor").expect("cursor spec");
        assert!(resolve_installed(cursor, &path_of(&both)).is_some());
        let copilot = find_spec(Os::Linux, "github-copilot").expect("copilot spec");
        let only_gh = fake_bin_dir(&["gh"]);
        assert!(resolve_installed(copilot, &path_of(&only_gh)).is_none());
    }

    #[test]
    fn recipes_are_fixed_and_respect_prerequisites() {
        let empty = fake_bin_dir(&[]);
        let with_brew = fake_bin_dir(&["brew", "curl", "bash", "sh"]);
        let node = find_spec(Os::Mac, "node").expect("node");
        assert!(matches!(
            plan_for(node, Os::Mac, &path_of(&empty)),
            Plan::Manual { .. }
        ));
        let Plan::Auto(recipe) = plan_for(node, Os::Mac, &path_of(&with_brew)) else {
            panic!("brew should make node auto-installable");
        };
        assert_eq!(recipe.display, "brew install node");
        assert!(matches!(
            plan_for(
                find_spec(Os::Linux, "node").expect("node"),
                Os::Linux,
                &path_of(&with_brew)
            ),
            Plan::Manual { .. }
        ));

        let codex = find_spec(Os::Mac, "codex-cli").expect("codex");
        let Plan::Auto(recipe) = plan_for(codex, Os::Mac, &path_of(&empty)) else {
            panic!("npm recipe");
        };
        assert_eq!(recipe.display, "npm install -g @openai/codex");
        assert_eq!(recipe.args, ["install", "-g", "@openai/codex"]);

        let grok = find_spec(Os::Mac, "grok-cli").expect("grok");
        let Plan::Auto(recipe) = plan_for(grok, Os::Mac, &path_of(&with_brew)) else {
            panic!("grok script");
        };
        assert_eq!(
            recipe.display,
            "curl -fsSL https://x.ai/cli/install.sh | sh"
        );
        assert_eq!(recipe.program, "sh");
        assert!(matches!(
            plan_for(grok, Os::Mac, &path_of(&empty)),
            Plan::Manual { .. }
        ));
        assert!(matches!(
            plan_for(grok, Os::Windows, &path_of(&with_brew)),
            Plan::Manual { .. }
        ));
        let agy = find_spec(Os::Linux, "antigravity-cli").expect("agy");
        let Plan::Auto(recipe) = plan_for(agy, Os::Linux, &path_of(&with_brew)) else {
            panic!("agy script");
        };
        assert_eq!(
            recipe.display,
            "curl -fsSL https://antigravity.google/cli/install.sh | bash"
        );
        assert_eq!(recipe.args[0], "-c");
    }

    #[test]
    fn canonical_provider_ids_match_the_registry() {
        for (id, binary) in [("vibe-cli", "vibe"), ("antigravity-cli", "agy")] {
            assert_eq!(find_spec(Os::Linux, id).expect(id).binaries, [binary]);
        }
        for id in ["vibe", "antigravity"] {
            assert!(find_spec(Os::Linux, id).is_none());
        }
        for spec in catalog(Os::Mac).filter(|spec| spec.category == DependencyCategory::ProviderCli)
        {
            assert!(crate::providers::find(spec.id).is_some(), "{}", spec.id);
        }
    }

    #[test]
    fn vibe_uses_uv_when_available_and_offers_manual_instructions_otherwise() {
        let with_uv = fake_bin_dir(&["uv"]);
        let empty = fake_bin_dir(&[]);
        for os in [Os::Mac, Os::Linux, Os::Windows] {
            let vibe = find_spec(os, "vibe-cli").expect("vibe");
            let Plan::Auto(recipe) = plan_for(vibe, os, &path_of(&with_uv)) else {
                panic!("uv makes Vibe auto-installable");
            };
            assert_eq!(recipe.display, "uv tool install mistral-vibe");
            assert_eq!(recipe.program, "uv");
            assert_eq!(recipe.args, ["tool", "install", "mistral-vibe"]);
            let Plan::Manual { note, .. } = plan_for(vibe, os, &path_of(&empty)) else {
                panic!("Vibe requires uv");
            };
            assert!(note.contains(&recipe.display));
        }
    }

    #[test]
    fn bulk_selection_distinguishes_explicit_ids_from_automatic_selection() {
        let binaries = fake_bin_dir(&["npm", "uv", "codex"]);
        let path = path_of(&binaries);
        let ids = ["codex-cli", "node", "codex-cli"].map(str::to_string);
        let selected = select_specs(Os::Linux, Some(&ids), &path).expect("valid ids");
        assert_eq!(
            selected.iter().map(|spec| spec.id).collect::<Vec<_>>(),
            ["node", "codex-cli"]
        );
        assert!(install_missing_dependencies(Some(vec![]))
            .expect("explicit empty selection")
            .is_empty());

        let automatic = select_specs(Os::Linux, None, &path).expect("automatic selection");
        assert_eq!(
            automatic.iter().map(|spec| spec.id).collect::<Vec<_>>(),
            ["vibe-cli", "claude-code", "github-copilot"]
        );
    }

    #[test]
    fn npm_recipes_become_installable_when_node_is() {
        let with_brew = fake_bin_dir(&["brew"]);
        let all = statuses(Os::Mac, &path_of(&with_brew));
        let codex = all.iter().find(|s| s.id == "codex-cli").expect("codex");
        assert!(codex.can_auto_install && !codex.installed);
        let linux = fake_bin_dir(&[]);
        let all = statuses(Os::Linux, &path_of(&linux));
        let codex = all.iter().find(|s| s.id == "codex-cli").expect("codex");
        assert!(!codex.can_auto_install);
        assert!(codex.manual_note.is_some());
        let mars = all.iter().find(|s| s.id == "mars").expect("mars");
        assert!(!mars.can_auto_install && mars.manual_note.is_some());
    }

    #[cfg(unix)]
    #[test]
    fn run_command_captures_output_and_exit_code() {
        let outcome = run_command(
            Path::new("/bin/sh"),
            &[
                "-c".to_string(),
                "echo out; echo err >&2; exit 3".to_string(),
            ],
            OsStr::new("/usr/bin:/bin"),
            Duration::from_secs(10),
        );
        assert!(!outcome.success);
        assert_eq!(outcome.exit_code, Some(3));
        assert!(outcome.output.contains("out") && outcome.output.contains("err"));
        assert_eq!(
            outcome.error.as_deref(),
            Some("Installer exited with code 3")
        );
    }

    #[cfg(unix)]
    #[test]
    fn run_command_kills_the_process_group_on_timeout() {
        let started = Instant::now();
        let outcome = run_command(
            Path::new("/bin/sh"),
            &["-c".to_string(), "echo ready; sleep 30 | cat".to_string()],
            OsStr::new("/usr/bin:/bin"),
            Duration::from_millis(300),
        );
        assert!(!outcome.success);
        assert_eq!(
            outcome.error.as_deref(),
            Some("Installation timed out after 0s")
        );
        assert_eq!(outcome.output, "ready");
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[cfg(unix)]
    #[test]
    fn run_command_kills_descendants_when_the_group_leader_exits() {
        let outcome = run_command(
            Path::new("/bin/sh"),
            &["-c".to_string(), "sleep 30 & echo ready".to_string()],
            OsStr::new("/usr/bin:/bin"),
            Duration::from_secs(10),
        );
        assert!(outcome.success, "{outcome:?}");
        // The background sleep inherits the output pipe. The reader can only
        // return its captured output once that descendant has been terminated.
        assert_eq!(outcome.output, "ready");
    }

    #[cfg(unix)]
    #[test]
    fn run_command_reports_spawn_failure() {
        let outcome = run_command(
            Path::new("/nonexistent/installer"),
            &[],
            OsStr::new("/bin"),
            Duration::from_secs(1),
        );
        assert!(!outcome.success);
        assert!(outcome
            .error
            .is_some_and(|error| error.starts_with("Failed to start installer")));
    }
}
